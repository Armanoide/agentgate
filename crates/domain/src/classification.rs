//! Classification LSafe/LReview/LDanger and family normalization: command text in, level +
//! family out. Pure logic — no I/O.
//!
//! Fail-closed: the tables below list *known reads* only. Every write, every
//! unknown verb and every ambiguous shell construct lands on LDanger.

use crate::model::Level;

/// What `classify` decided about one command text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub level: Level,
    /// Normalized family: `verb` or `verb subcommand` (e.g. `docker restart`).
    pub family: String,
}

/// Shell constructs that make a command ambiguous — never auto-approved.
const AMBIGUOUS_MARKERS: &[&str] = &["|", ";", "&", "`", "$(", ">", "<", "\n"];

/// Leading wrappers to see through so the real verb heads the family. `env` is
/// deliberately absent: its assignments rewrite what the verb does (`LD_PRELOAD`)
/// and hide the program it runs.
const WRAPPERS: &[&str] = &["sudo", "time", "nice", "ionice"];

/// Verbs whose family carries a subcommand (`docker restart`, not `docker`).
const SUBCOMMAND_VERBS: &[&str] = &["docker", "systemctl", "service", "git", "kubectl"];

/// Path fragments naming secret files — pulls a known read out of LSafe.
const SECRET_MARKERS: &[&str] = &[
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pgpass",
    ".netrc",
    "id_rsa",
    "id_ed25519",
    "shadow",
    "credentials",
];

/// Known reads only: `(verb, subcommand)` → LSafe or LReview. Absent from this table
/// means LDanger, so writes (`docker restart`, `rm`) and unknowns need approval.
const READ_LEVELS: &[(&str, Option<&str>, Level)] = &[
    // Safe consultation.
    ("df", None, Level::LSafe),
    ("du", None, Level::LSafe),
    ("ls", None, Level::LSafe),
    ("pwd", None, Level::LSafe),
    ("free", None, Level::LSafe),
    ("ps", None, Level::LSafe),
    ("uptime", None, Level::LSafe),
    ("whoami", None, Level::LSafe),
    ("hostname", None, Level::LSafe),
    ("uname", None, Level::LSafe),
    ("date", None, Level::LSafe),
    ("journalctl", None, Level::LSafe),
    ("docker", Some("ps"), Level::LSafe),
    ("docker", Some("images"), Level::LSafe),
    ("docker", Some("logs"), Level::LSafe),
    ("docker", Some("stats"), Level::LSafe),
    ("docker", Some("version"), Level::LSafe),
    ("systemctl", Some("status"), Level::LSafe),
    ("service", Some("status"), Level::LSafe),
    ("git", Some("status"), Level::LSafe),
    ("git", Some("log"), Level::LSafe),
    ("git", Some("diff"), Level::LSafe),
    // Sensitive: file content dumps, secret stores, network egress.
    ("cat", None, Level::LReview),
    ("head", None, Level::LReview),
    ("tail", None, Level::LReview),
    ("less", None, Level::LReview),
    ("more", None, Level::LReview),
    ("grep", None, Level::LReview),
    ("rg", None, Level::LReview),
    ("strings", None, Level::LReview),
    ("od", None, Level::LReview),
    ("base64", None, Level::LReview),
    ("env", None, Level::LReview),
    ("printenv", None, Level::LReview),
    ("curl", None, Level::LReview),
    ("wget", None, Level::LReview),
];

/// Classify raw command text. Infallible by design: an unrecognized command is
/// LDanger, never LSafe, so nothing slips through as auto-approved consultation.
#[must_use]
pub fn classify(command: &str) -> Classification {
    // A compound command must not inherit a grantable family: `df -h; rm -rf /tmp/x`
    // reporting family `df` would run both segments on a `df` grant. Collapsed raw
    // text matches no matrix entry, so policy refuses it before any approval request.
    if is_ambiguous(command) {
        return Classification {
            level: Level::LDanger,
            family: compound_family(command),
        };
    }

    let mut tokens: Vec<&str> = command.split_whitespace().collect();
    let elevated = skip_wrappers(&mut tokens);
    let Some(verb) = tokens.first().map(|token| base_name(token)) else {
        return Classification {
            level: Level::LDanger,
            family: String::new(),
        };
    };
    let args = &tokens[1..];

    // `env VAR=x prog` hides a program behind an environment rewrite (`LD_PRELOAD`).
    // The bare `env` dump is a known LReview read; the wrapper form fails closed.
    if verb == "env" && !args.is_empty() {
        return Classification {
            level: Level::LDanger,
            family: compound_family(command),
        };
    }

    // Flags first (`systemctl --no-pager status x`) still resolve the subcommand.
    let sub = if SUBCOMMAND_VERBS.contains(&verb) {
        args.iter().copied().find(|token| !token.starts_with('-'))
    } else {
        None
    };
    let family = match sub {
        Some(sub) => format!("{verb} {sub}"),
        None => verb.to_string(),
    };

    let mut level = lookup(verb, sub);
    // Root and secrets are never auto-approved consultation; the bare read stays LSafe.
    if level == Level::LSafe && (elevated || touches_secret(args)) {
        level = Level::LReview;
    }

    Classification { level, family }
}

/// Drop leading wrappers and their flags so the real verb heads the list.
/// Reports whether `sudo` was one of them — running as root is never a safe
/// consultation.
/// shortcut: a flag's value is dropped with it — `sudo -u postgres pg_dump`
/// reads as verb `postgres` and `docker -H host ps` as family `docker host`
/// (both unknown ⇒ LDanger); safe, but refused. Upgrade when a real agent needs
/// those shapes.
fn skip_wrappers(tokens: &mut Vec<&str>) -> bool {
    let mut elevated = false;
    while tokens.first().is_some_and(|token| {
        let name = base_name(token);
        WRAPPERS.contains(&name) || token.starts_with('-')
    }) {
        elevated |= base_name(tokens[0]) == "sudo";
        tokens.remove(0);
    }
    elevated
}

fn lookup(verb: &str, sub: Option<&str>) -> Level {
    READ_LEVELS
        .iter()
        .find(|(table_verb, table_sub, _)| *table_verb == verb && *table_sub == sub)
        // A subcommand verb never falls back to the bare verb: `docker foo` is unknown.
        .or_else(|| {
            if SUBCOMMAND_VERBS.contains(&verb) {
                None
            } else {
                READ_LEVELS
                    .iter()
                    .find(|(table_verb, table_sub, _)| *table_verb == verb && table_sub.is_none())
            }
        })
        .map_or(Level::LDanger, |(_, _, level)| *level)
}

fn is_ambiguous(command: &str) -> bool {
    AMBIGUOUS_MARKERS
        .iter()
        .any(|marker| command.contains(marker))
}

/// Family of a command that reduces to no single verb: the collapsed raw text,
/// which matches no matrix entry — so it can never be granted, only refused.
fn compound_family(command: &str) -> String {
    command.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn touches_secret(args: &[&str]) -> bool {
    args.iter()
        .any(|arg| SECRET_MARKERS.iter().any(|marker| arg.contains(marker)))
}

/// `/usr/bin/docker` → `docker`: the sudoers rules spell full paths, the
/// family does not.
fn base_name(token: &str) -> &str {
    token.rsplit('/').next().unwrap_or(token)
}
