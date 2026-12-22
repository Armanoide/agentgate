//! Hash chain primitives: rows link to the previous hash, and verification
//! localizes a modified, deleted or inserted row. No clock — every `ts` is
//! injected by the test.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use domain::hash_chain::{
    row_hash, verify_row, Canonical, Chain, ChainEntry, ChainError, GENESIS_HASH,
};
use domain::model::{CommandRecord, CommandStatus, DecisionOutcome, DecisionRecord, Level};

fn ts(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn command(secs: u64, raw: &str) -> CommandRecord {
    CommandRecord {
        ts: ts(secs),
        agent: "agent1".into(),
        target_host: "host2".into(),
        level: Level::LSafe,
        family: "df".into(),
        command_raw: raw.into(),
        status: CommandStatus::Executed,
        exit_code: Some(0),
        decision_id: None,
    }
}

fn decision(secs: u64, outcome: DecisionOutcome) -> DecisionRecord {
    DecisionRecord {
        ts: ts(secs),
        agent: "agent2".into(),
        target_host: "host2".into(),
        family: "docker restart".into(),
        level: Level::LDanger,
        outcome,
        decided_by: "operatorA".into(),
        reason: None,
        grant_ttl: Some(Duration::from_secs(7200)),
    }
}

fn command_chain(rows: &[&str]) -> Chain<CommandRecord> {
    let mut chain = Chain::default();
    for (index, raw) in rows.iter().enumerate() {
        chain.append(command(1_700_000_000 + index as u64, raw));
    }
    chain
}

/// A row crafted without the chain's head — self-consistent against genesis
/// but unlinked to any real head, like an attacker's inserted row.
fn forged(record: CommandRecord) -> ChainEntry<CommandRecord> {
    let hash = row_hash(GENESIS_HASH, &record.canonical());
    ChainEntry {
        record,
        prev_hash: GENESIS_HASH.into(),
        hash,
    }
}

#[test]
fn each_hash_depends_on_its_row_and_the_previous_hash() {
    let canonical = command(1, "df -h").canonical();
    assert_ne!(
        row_hash(GENESIS_HASH, &canonical),
        row_hash("other-prev", &canonical),
        "same content must not hash the same under a different prev_hash"
    );
    assert_ne!(
        row_hash(GENESIS_HASH, &canonical),
        row_hash(GENESIS_HASH, &command(1, "df -i").canonical()),
        "same prev_hash must not hide a different row"
    );

    let chain = command_chain(&["df -h", "uptime", "docker ps"]);
    assert_eq!(chain.entries[0].prev_hash, GENESIS_HASH);
    for pair in chain.entries.windows(2) {
        assert_eq!(pair[1].prev_hash, pair[0].hash);
    }
}

#[test]
fn an_intact_chain_verifies() {
    let mut decisions = Chain::default();
    decisions.append(decision(1, DecisionOutcome::Approved));
    decisions.append(decision(2, DecisionOutcome::AutoGrant));

    assert_eq!(command_chain(&["df -h", "uptime"]).verify(), Ok(()));
    assert_eq!(decisions.verify(), Ok(()));
    assert_eq!(Chain::<CommandRecord>::default().verify(), Ok(()));
}

#[test]
fn tampering_breaks_the_chain_at_its_position() {
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, usize, fn(&mut Chain<CommandRecord>))> = vec![
        ("row content modified", 1, |chain| {
            chain.entries[1].record.command_raw = "rm -rf /".into()
        }),
        ("row hash modified", 1, |chain| {
            chain.entries[1].hash = GENESIS_HASH.into()
        }),
        ("row deleted", 1, |chain| {
            chain.entries.remove(1);
        }),
        ("first row deleted", 0, |chain| {
            chain.entries.remove(0);
        }),
        ("row inserted", 1, |chain| {
            chain
                .entries
                .insert(1, forged(command(42, "docker restart nginx")));
        }),
    ];

    for (name, position, tamper) in cases {
        let mut chain = command_chain(&["df -h", "uptime", "docker ps"]);
        assert_eq!(chain.verify(), Ok(()), "{name}: baseline must be valid");
        tamper(&mut chain);
        let err = chain
            .verify()
            .expect_err("{name}: tampered chain must not verify");
        assert_eq!(error_position(&err), position, "{name}: {err}");
    }
}

#[test]
fn a_full_rewrite_still_moves_the_head() {
    // An attacker who re-hashes every row after the tampered one leaves an
    // internally valid chain — only the anchored head proves otherwise.
    let intact = command_chain(&["df -h", "uptime"]);
    let mut rewritten = command_chain(&["df -h", "uptime"]);
    rewritten.entries[1].record.command_raw = "rm -rf /".into();
    let prev = rewritten.entries[0].hash.clone();
    rewritten.entries[1].hash = row_hash(&prev, &rewritten.entries[1].record.canonical());

    assert_eq!(rewritten.verify(), Ok(()));
    assert_ne!(rewritten.head(), intact.head());
}

#[test]
fn building_the_same_rows_twice_gives_the_same_chain() {
    let once = command_chain(&["df -h", "uptime"]);
    let twice = command_chain(&["df -h", "uptime"]);

    assert_eq!(once.head(), twice.head());
    for (once_entry, twice_entry) in once.entries.iter().zip(&twice.entries) {
        assert_eq!(once_entry.prev_hash, twice_entry.prev_hash);
        assert_eq!(once_entry.hash, twice_entry.hash);
    }
}

#[test]
fn head_is_the_last_hash_and_genesis_when_empty() {
    let empty = Chain::<CommandRecord>::default();
    assert_eq!(empty.head(), GENESIS_HASH);

    let one = command_chain(&["df -h"]);
    assert_eq!(one.head(), one.entries[0].hash);
}

#[test]
fn canonical_form_is_a_known_vector() {
    // Locks the canonical encoding: a silent change here re-hashes every row.
    assert_eq!(
        command(1_700_000_000, "df -h").canonical(),
        "16:17000000000000006:agent15:host25:LSafe2:df5:df -h8:executed1:0-:"
    );
}

#[test]
fn shifting_bytes_across_adjacent_field_borders_changes_the_canonical_form() {
    // agent and target_host are adjacent in the canonical form: without the
    // length prefix these two records would encode to identical bytes.
    let first = CommandRecord {
        agent: "ab".into(),
        target_host: "host2".into(),
        ..command(1, "x")
    };
    let shifted = CommandRecord {
        agent: "a".into(),
        target_host: "bhost2".into(),
        ..command(1, "x")
    };

    assert_ne!(first.canonical(), shifted.canonical());
}

#[test]
fn rows_verify_one_by_one_without_the_chain() {
    // A store loads rows one at a time: it tracks the previous hash and
    // verifies each row as it arrives, never holding the whole chain.
    let chain = command_chain(&["df -h", "uptime", "docker ps"]);
    let mut prev_hash = GENESIS_HASH;
    for (position, entry) in chain.entries.iter().enumerate() {
        verify_row(position, prev_hash, entry).expect("intact row must verify");
        prev_hash = &entry.hash;
    }

    let err = verify_row(2, GENESIS_HASH, &chain.entries[2]).unwrap_err();
    assert_eq!(error_position(&err), 2);
}

#[test]
fn deleting_the_last_row_is_invisible_to_verify_and_caught_by_the_anchored_head() {
    // No later row contradicts a truncated tail, so verify() stays green —
    // only comparing the head against an anchored copy catches truncation.
    let intact = command_chain(&["df -h", "uptime", "docker ps"]);
    let mut truncated = command_chain(&["df -h", "uptime", "docker ps"]);
    truncated.entries.pop();

    assert_eq!(truncated.verify(), Ok(()));
    assert_ne!(truncated.head(), intact.head());
}

#[test]
fn inserting_a_forged_row_at_the_start_breaks_the_link_at_position_one() {
    // The forged row is self-consistent against genesis, so the first lying
    // row is the one after it: its stored prev_hash no longer matches.
    let mut chain = command_chain(&["df -h", "uptime"]);
    chain
        .entries
        .insert(0, forged(command(42, "docker restart nginx")));

    let err = chain
        .verify()
        .expect_err("inserted row must break the chain");
    assert!(
        matches!(err, ChainError::BrokenLink { position: 1 }),
        "{err}"
    );
}

#[test]
fn appending_a_forged_row_at_the_end_breaks_the_link_at_its_position() {
    let mut chain = command_chain(&["df -h", "uptime"]);
    let head = chain.head().to_string();
    let forged = forged(command(42, "docker restart nginx"));

    // Self-consistent against genesis, but unlinked from the real head.
    assert_eq!(
        forged.hash,
        row_hash(GENESIS_HASH, &forged.record.canonical())
    );
    assert_ne!(forged.prev_hash, head);

    chain.entries.push(forged);
    let err = chain
        .verify()
        .expect_err("appended forged row must not verify");
    assert!(
        matches!(err, ChainError::BrokenLink { position: 2 }),
        "{err}"
    );
}

#[test]
fn a_single_row_chain_is_anchored_on_genesis_and_verifies() {
    let one = command_chain(&["df -h"]);

    assert_eq!(one.entries[0].prev_hash, GENESIS_HASH);
    assert_eq!(one.verify(), Ok(()));
}

#[test]
fn streaming_rows_agree_with_chain_verify_on_a_corrupted_row() {
    // Row-by-row verification must reach the same verdict (variant and
    // position) as Chain::verify, so a store can stream without divergence.
    let mut chain = command_chain(&["df -h", "uptime", "docker ps"]);
    chain.entries[1].record.command_raw = "rm -rf /".into();

    let expected = chain.verify().expect_err("corrupted chain must not verify");

    let mut prev_hash = GENESIS_HASH;
    let mut streaming = Ok(());
    for (position, entry) in chain.entries.iter().enumerate() {
        streaming = verify_row(position, prev_hash, entry);
        if streaming.is_err() {
            break;
        }
        prev_hash = &entry.hash;
    }

    assert_eq!(streaming.unwrap_err(), expected);
}

#[test]
fn decision_canonical_form_is_a_known_vector() {
    // Locks the DecisionRecord canonical encoding too: every field of the
    // record appears in the vector, so a dropped field breaks this test.
    assert_eq!(
        decision(1_700_000_000, DecisionOutcome::Approved).canonical(),
        "16:17000000000000006:agent25:host214:docker restart7:LDanger8:approved9:operatorA-:4:7200"
    );
}

#[test]
fn every_hashed_enum_variant_has_its_own_token() {
    // One row per variant: a mutant mapping two variants onto one token, or
    // dropping one, fails here.
    let levels: [(Level, &str); 3] = [
        (Level::LSafe, "LSafe"),
        (Level::LReview, "LReview"),
        (Level::LDanger, "LDanger"),
    ];
    for (level, token) in levels {
        let canonical = CommandRecord {
            level,
            ..command(1, "x")
        }
        .canonical();
        assert!(
            canonical.contains(&field(token)),
            "{level:?} must hash as {token:?}"
        );
    }

    let statuses: [(CommandStatus, &str); 4] = [
        (CommandStatus::Executed, "executed"),
        (CommandStatus::Denied, "denied"),
        (CommandStatus::Pending, "pending"),
        (CommandStatus::OutOfAllowlist, "out_of_allowlist"),
    ];
    for (status, token) in statuses {
        let canonical = CommandRecord {
            status,
            ..command(1, "x")
        }
        .canonical();
        assert!(
            canonical.contains(&field(token)),
            "{status:?} must hash as {token:?}"
        );
    }

    let outcomes: [(DecisionOutcome, &str); 4] = [
        (DecisionOutcome::Approved, "approved"),
        (DecisionOutcome::Denied, "denied"),
        (DecisionOutcome::AutoGrant, "auto_grant"),
        (DecisionOutcome::Expired, "expired"),
    ];
    for (outcome, token) in outcomes {
        let canonical = decision(1, outcome).canonical();
        assert!(
            canonical.contains(&field(token)),
            "{outcome:?} must hash as {token:?}"
        );
    }
}

#[test]
fn a_pre_epoch_timestamp_hashes_as_negative_micros() {
    let ts = UNIX_EPOCH - Duration::from_secs(1);
    let canonical = CommandRecord {
        ts,
        ..command(1, "x")
    }
    .canonical();

    assert!(canonical.starts_with("8:-1000000"), "{canonical}");
}

fn field(value: &str) -> String {
    format!("{}:{}", value.len(), value)
}

fn error_position(err: &ChainError) -> usize {
    match err {
        ChainError::ModifiedRow { position } | ChainError::BrokenLink { position } => *position,
    }
}
