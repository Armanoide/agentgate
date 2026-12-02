//! Classification L1/L2/L3 and family normalization: command text in, level +
//! family out. Pure logic — no I/O.
//!
//! Fail-closed: the tables below list *known reads* only. Every write, every
//! unknown verb and every ambiguous shell construct lands on L3.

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

/// Path fragments naming secret files — pulls a known read out of L1.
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

/// Known reads only: `(verb, subcommand)` → L1 or L2. Absent from this table
/// means L3, so writes (`docker restart`, `rm`) and unknowns need approval.
const READ_LEVELS: &[(&str, Option<&str>, Level)] = &[
    // Safe consultation.
    ("df", None, Level::L1),
    ("du", None, Level::L1),
    ("ls", None, Level::L1),
    ("pwd", None, Level::L1),
    ("free", None, Level::L1),
    ("ps", None, Level::L1),
    ("uptime", None, Level::L1),
    ("whoami", None, Level::L1),
    ("hostname", None, Level::L1),
    ("uname", None, Level::L1),
    ("date", None, Level::L1),
    ("journalctl", None, Level::L1),
    ("docker", Some("ps"), Level::L1),
    ("docker", Some("images"), Level::L1),
    ("docker", Some("logs"), Level::L1),
    ("docker", Some("stats"), Level::L1),
    ("docker", Some("version"), Level::L1),
    ("systemctl", Some("status"), Level::L1),
    ("service", Some("status"), Level::L1),
    ("git", Some("status"), Level::L1),
    ("git", Some("log"), Level::L1),
    ("git", Some("diff"), Level::L1),
    // Sensitive: file content dumps, secret stores, network egress.
    ("cat", None, Level::L2),
    ("head", None, Level::L2),
    ("tail", None, Level::L2),
    ("less", None, Level::L2),
    ("more", None, Level::L2),
    ("grep", None, Level::L2),
    ("rg", None, Level::L2),
    ("strings", None, Level::L2),
    ("od", None, Level::L2),
    ("base64", None, Level::L2),
    ("env", None, Level::L2),
    ("printenv", None, Level::L2),
    ("curl", None, Level::L2),
    ("wget", None, Level::L2),
];

/// Classify raw command text. Infallible by design: an unrecognized command is
/// L3, never L1, so nothing slips through as auto-approved consultation.
#[must_use]
pub fn classify(command: &str) -> Classification {
    // A compound command must not inherit a grantable family: `df -h; rm -rf /tmp/x`
    // reporting family `df` would run both segments on a `df` grant. Collapsed raw
    // text matches no matrix entry, so policy refuses it before any approval request.
    if is_ambiguous(command) {
        return Classification {
            level: Level::L3,
            family: compound_family(command),
        };
    }

    let mut tokens: Vec<&str> = command.split_whitespace().collect();
    let elevated = skip_wrappers(&mut tokens);
    let Some(verb) = tokens.first().map(|token| base_name(token)) else {
        return Classification {
            level: Level::L3,
            family: String::new(),
        };
    };
    let args = &tokens[1..];

    // `env VAR=x prog` hides a program behind an environment rewrite (`LD_PRELOAD`).
    // The bare `env` dump is a known L2 read; the wrapper form fails closed.
    if verb == "env" && !args.is_empty() {
        return Classification {
            level: Level::L3,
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
    // Root and secrets are never auto-approved consultation; the bare read stays L1.
    if level == Level::L1 && (elevated || touches_secret(args)) {
        level = Level::L2;
    }

    Classification { level, family }
}

/// Drop leading wrappers and their flags so the real verb heads the list.
/// Reports whether `sudo` was one of them — running as root is never a safe
/// consultation.
/// shortcut: a flag's value is dropped with it — `sudo -u postgres pg_dump`
/// reads as verb `postgres` and `docker -H host ps` as family `docker host`
/// (both unknown ⇒ L3); safe, but refused. Upgrade when a real agent needs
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
        .map_or(Level::L3, |(_, _, level)| *level)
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
