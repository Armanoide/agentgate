//! Output and command_raw redaction: private keys, tokens, bearer headers
//! and password pairs are masked before output goes back to an agent or text
//! reaches the journal/queue.
//! Pure `&str → String`; text without secrets passes through byte-identical.

use std::borrow::Cow;
use std::sync::OnceLock;

use regex::Regex;

const MASK: &str = "[REDACTED]";

fn pem_blocks() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // fail-closed: an unterminated BEGIN block masks to end of output
    RE.get_or_init(|| {
        Regex::new(r"(?s)-----BEGIN [A-Z ]*KEY-----.*?(?:-----END [A-Z ]*KEY-----|\z)")
            .expect("invalid static pattern")
    })
}

fn token_values() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // webhooks carry ghs_/gho_ in clear, so match all five GitHub prefixes; none occur in normal output
    RE.get_or_init(|| {
        Regex::new(r"gh[pousr]_[A-Za-z0-9]+|xoxb-[A-Za-z0-9-]+").expect("invalid static pattern")
    })
}

fn bearer_headers() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // stop before a closing quote so `-H "Authorization: Bearer x"` stays balanced
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(authorization:\s*bearer\s+)[^\s"']+"#).expect("invalid static pattern")
    })
}

fn secret_pairs() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // key name kept, value masked to whitespace or closing quote; the key must
    // *end* with password/token so "password_reset_page=x" stays untouched
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(\w*(?:password|token))=("[^"]*"|'[^']*'|\S+)"#)
            .expect("invalid static pattern")
    })
}

/// Mask PEM key blocks, GitHub/Slack tokens, `Authorization: Bearer` values
/// and `password=`/`token=` values in command output or command text.
pub fn redact_secrets(output: &str) -> String {
    let masked: Cow<'_, str> = pem_blocks().replace_all(output, MASK);
    let masked: Cow<'_, str> = token_values().replace_all(&masked, MASK);
    let masked: Cow<'_, str> = bearer_headers().replace_all(&masked, format!("${{1}}{MASK}"));
    secret_pairs()
        .replace_all(&masked, format!("${{1}}={MASK}"))
        .into_owned()
}
