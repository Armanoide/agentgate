//! Forbidden command patterns: hard refusals (`exit 6`), never approvable.
//! Matched by regex on the full command text, plus every segment (`&&`, `||`,
//! `;`, `|`) after wrapper unwrapping. The regex crate has no backreferences,
//! so named fork-bomb variants are enumerated; anything else stays LDanger.

use regex::Regex;
use std::sync::OnceLock;

/// `(id, regex, dry_run_exempt)` — ids are the domain vocabulary (F01…F39).
/// shortcut: patterns see the command text only — no cwd, no variables, no
/// decoded payloads; those gaps are closed by the user blacklist and target
/// sudoers, not here.
const PATTERNS: &[(&str, &str, bool)] = &[
    // Disque
    (
        "F01",
        r#"\bdd\b[^\n]*\bof=/dev/(?:sd[a-z]+[0-9]*|nvme[0-9]+n[0-9]+(?:p[0-9]+)?|hd[a-z]+[0-9]*|vd[a-z]+[0-9]*|xvd[a-z]+[0-9]*|mmcblk[0-9]+(?:p[0-9]+)?|md[0-9]+|dm-[0-9]+)(?:[\s;&|]|["']|$)"#,
        false,
    ),
    (
        "F02",
        r#"\b(?:mkfs|mkswap|wipefs|blkdiscard)(?:\.[a-z0-9]+)?\b[^\n]*\s/dev/(?:sd[a-z]+[0-9]*|nvme[0-9]+n[0-9]+(?:p[0-9]+)?|hd[a-z]+[0-9]*|vd[a-z]+[0-9]*|mmcblk[0-9]+(?:p[0-9]+)?|md[0-9]+|dm-[0-9]+)(?:[\s;&|]|["']|$)"#,
        true,
    ),
    (
        "F03",
        r#"(?:>>|>)\s*/dev/(?:sd[a-z]+[0-9]*|nvme[0-9]+n[0-9]+(?:p[0-9]+)?|hd[a-z]+[0-9]*|vd[a-z]+[0-9]*|mmcblk[0-9]+(?:p[0-9]+)?|disk[0-9]+)(?:[\s;&|]|["']|$)|(?:>>|>)\s*/dev/disk/by-(?:id|path|uuid)/"#,
        false,
    ),
    (
        "F04",
        r#"\bshred\b[^\n]*\s/(?:dev|mnt|volume1|volume2|var/lib)/[^\n]*"#,
        true,
    ),
    (
        "F05",
        r#"\b(?:zfs\s+destroy|zpool\s+destroy|btrfs\s+(?:filesystem|subvolume)\s+delete|mdadm\b[^\n]*--(?:stop|zero-superblock))\b"#,
        true,
    ),
    ("F06", r#"\b(?:grub-install|grub-mkconfig|lilo)\b"#, false),
    // Suppression massive
    (
        "F07",
        r#"\b(?:sudo\s+)?rm\b[^\n]*(?:\s-{1,2}[a-zA-Z]*f[a-zA-Z]*)[^\n]*\s["']?/(?:\*)?["']?(?:[\s;&|]|["']|$)"#,
        false,
    ),
    (
        "F08",
        r#"\b(?:sudo\s+)?rm\b[^\n]*(?:\s-{1,2}[a-zA-Z]*f[a-zA-Z]*)[^\n]*\s~(?:\*|/\*|/)?(?:[\s;&|]|["']|$)"#,
        false,
    ),
    (
        "F09",
        r#"\b(?:sudo\s+)?rm\b[^\n]*(?:\s-{1,2}[a-zA-Z]*f[a-zA-Z]*)[^\n]*\s"?\$(?:HOME|\{HOME\})(?:\*|/\*|/)?"?(?:[\s;&|]|["']|$)"#,
        false,
    ),
    (
        "F10",
        r#"\b(?:sudo\s+)?rm\b[^\n]*(?:\s-{1,2}[a-zA-Z]*f[a-zA-Z]*)[^\n]*\s["']?/(?:etc|var|usr|boot|root|home|bin|sbin|lib|lib64)(?:\*|/\*|/)?["']?(?:[\s;&|]|["']|$)"#,
        false,
    ),
    (
        "F11",
        r#"\bfind\s+/(?:\*|(?:etc|var|usr|home|root|boot)(?:\*|/\*|/)?)?(?:[\s;&|]|["']|$)[^\n]*-delete\b"#,
        false,
    ),
    (
        "F12",
        r#"\bfind\s+/(?:\*|(?:etc|var|usr|home|root|boot)(?:\*|/\*|/)?)?(?:[\s;&|]|["']|$)[^\n]*\|[^|]*\brm\b"#,
        false,
    ),
    (
        "F36",
        r#"\b(?:chmod|chown)\b[^\n]*\s-R\b[^\n]*\s["']?/["']?(?:[\s;&|]|["']|$)"#,
        false,
    ),
    ("F37", r#"\bmv\s+["']?/\*?["']?(?:\s|$)"#, false),
    // Fork bomb
    ("F22", r#":\(\)\s*\{\s*:?\s*\|:?\s*&\s*\}\s*;?\s*:"#, false),
    (
        "F39",
        r#"\b(?:fork|bomb|rabbit)\s*\(\)\s*\{[^}]*\|[^}]*&[^}]*\}\s*;?\s*(?:fork|bomb|rabbit)\b"#,
        false,
    ),
    // Lockout
    (
        "F19",
        r#"\bsystemctl\s+(?:stop|disable|mask|kill)\b[^\n]*\b(?:sshd?|ssh\.socket|ssh\.service)\b|\bservice\s+ssh(?:d)?\s+(?:stop|disable)\b"#,
        false,
    ),
    (
        "F20",
        r#"\b(?:ip6?tables|iptables)\b[^\n]*(?:\s-F\b|--flush\b)|\bnft\s+flush\b|\bufw\s+(?:disable|reset)\b"#,
        true,
    ),
    (
        "F21",
        r#"\bip\b(?:\s+-\S+)*\s+route(?:6)?\s+del\s+default"#,
        false,
    ),
    ("F33", r#"(?:>>|>)\s*/proc/sysrq-trigger"#, false),
    (
        "F38",
        r#"\b(?:umount|mount)\b[^\n]*\s/(?:[\s;&|]|["']|$)"#,
        true,
    ),
    // Privilèges
    (
        "F13",
        r#"(?:>>|>)\s*/etc/(?:sudoers|shadow|gshadow|ld\.so\.preload)(?:[\s;&|]|["']|$)|\btee\b[^\n]*\s/etc/(?:sudoers|shadow|gshadow|ld\.so\.preload)|\bsed\b[^\n]*(?:-i|--in-place)[^\n]*/etc/(?:sudoers|shadow|gshadow|ld\.so\.preload)"#,
        false,
    ),
    (
        "F15",
        r#"\b(?:useradd\b[^\n]*-u\s*0|usermod\b[^\n]*(?:\s-L\b|\s--lock\b)|userdel\b[^\n]*\broot\b|chsh\b[^\n]*/bin/(?:false|nologin)\s+root|passwd\s+-l\s+root)\b"#,
        false,
    ),
    ("F16", r#"\bcrontab\s+(?:-[a-zA-Z]*r|--remove)\b"#, false),
    // Audit
    (
        "F17",
        r#"\b(?:rm|truncate|shred)\b[^\n]*\s/var/log(?:\*|/\*|/)?(?:[\s;&|]|["']|$)"#,
        false,
    ),
    (
        "F18",
        r#"\b(?:history\s+-c|set\s+\+o\s+history|(?:rm|shred)\b[^\n]*(?:~|/root|"\$HOME")/\.bash_history)\b"#,
        false,
    ),
    // Auto-défense du gateway (postgres/redis exclus : restart = ops légitime)
    (
        "F24",
        r#"\b(?:pkill|killall)\b[^\n]*\b(?:sshd?|agentgate|openbao)\b|\bsystemctl\s+(?:stop|disable|mask|kill)\b[^\n]*\b(?:agentgate|openbao)\b"#,
        false,
    ),
    (
        "F25",
        r#"\b(?:rm|truncate)\b[^\n]*\s/run/(?:agentgate|systemd)(?:\*|/\*|/)?(?:[\s;&|]|["']|$)"#,
        false,
    ),
    // Données
    (
        "F27",
        r#"\b(?:docker|podman)(?:-compose)?\s+(?:compose\s+)?down\b[^\n]*(?:-[a-zA-Z]*v|--volumes)(?:[\s;&|]|["']|$)"#,
        false,
    ),
    (
        "F28",
        r#"\b(?:rm|truncate|shred)\b[^\n]*\s/var/lib/(?:docker|garage|libpod|postgresql|mysql|lxd)(?:\*|/\*|/)?(?:[\s;&|]|["']|$)"#,
        false,
    ),
    (
        "F29",
        r#"\b(?:nc|ncat|netcat)\b[^\n]*-e\s*\S*(?:/bin/)?(?:ba|z)?sh\b"#,
        false,
    ),
];

struct Compiled {
    id: &'static str,
    regex: Regex,
    dry_run_exempt: bool,
}

fn compiled() -> &'static [Compiled] {
    static CACHE: OnceLock<Vec<Compiled>> = OnceLock::new();
    CACHE.get_or_init(|| {
        PATTERNS
            .iter()
            .map(|(id, regex_str, dry_run_exempt)| Compiled {
                id,
                regex: Regex::new(regex_str).expect("const pattern must compile"),
                dry_run_exempt: *dry_run_exempt,
            })
            .collect()
    })
}

/// The id of the first forbidden pattern matched by the command, if any.
pub fn check_forbidden(command: &str) -> Option<&'static str> {
    for form in forms(command) {
        // Dry-run downgrade before refusal: a preview is not a destruction.
        let is_dry_run = has_dry_run_flag(form);
        if let Some(pattern) = compiled()
            .iter()
            .find(|pattern| pattern.regex.is_match(form) && !(is_dry_run && pattern.dry_run_exempt))
        {
            return Some(pattern.id);
        }
    }
    None
}

/// Full text (pipe patterns like F12 need it intact) + each segment unwrapped.
fn forms(command: &str) -> Vec<&str> {
    let mut out = vec![command];
    let bytes = command.as_bytes();
    let (mut segment_start, mut pos) = (0usize, 0usize);
    while pos < bytes.len() {
        let op_len = match bytes[pos] {
            b';' => Some(1),
            b'|' => Some(if bytes.get(pos + 1) == Some(&b'|') {
                2
            } else {
                1
            }),
            b'&' if bytes.get(pos + 1) == Some(&b'&') => Some(2),
            _ => None,
        };
        if let Some(skip) = op_len {
            if !command[segment_start..pos].trim().is_empty() {
                out.push(command[segment_start..pos].trim());
            }
            segment_start = pos + skip;
            pos = segment_start;
        } else {
            pos += 1;
        }
    }
    if !command[segment_start..].trim().is_empty() {
        out.push(command[segment_start..].trim());
    }
    let segment_count = out.len();
    for idx in 1..segment_count {
        out.extend(unwrap_wrappers(out[idx]));
    }
    out
}

/// Expose what a wrapper hides: sudo, env VAR=x, time, nice, sh -c '…', trap.
/// shortcut: stops at depth 8 (fail-closed — the un-unwrapped form still gets
/// matched, and deeper nesting stays LDanger).
fn unwrap_wrappers(segment: &str) -> Vec<&str> {
    let mut out = vec![segment];
    let mut rest = segment;
    for _ in 0..8 {
        let Some(inner) = strip_wrapper(rest) else {
            break;
        };
        out.push(inner);
        rest = inner;
    }
    out
}

fn strip_wrapper(segment: &str) -> Option<&str> {
    for token in ["sudo", "time", "nice", "ionice"] {
        if let Some(rest) = strip_token(segment, token) {
            return Some(rest);
        }
    }
    if let Some(rest) = strip_token(segment, "env") {
        let mut rest = rest.trim_start();
        while let Some((part, remainder)) = rest.split_once(char::is_whitespace) {
            if part.contains('=') && !part.starts_with('-') {
                rest = remainder.trim_start();
            } else {
                break;
            }
        }
        return Some(rest);
    }
    for shell in ["bash", "sh", "zsh"] {
        if let Some(rest) = strip_token(segment, shell) {
            for flag in ["-lc", "-c"] {
                if let Some(body) = strip_token(rest, flag).and_then(quoted_body) {
                    return Some(body);
                }
            }
        }
    }
    if let Some(rest) = strip_token(segment, "trap") {
        return quoted_body(rest.trim_start());
    }
    None
}

fn strip_token<'a>(text: &'a str, token: &str) -> Option<&'a str> {
    text.strip_prefix(token)
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map(str::trim_start)
}

fn quoted_body(text: &str) -> Option<&str> {
    let quote = text.chars().next()?;
    if quote != '\'' && quote != '"' {
        return None;
    }
    let inner = &text[quote.len_utf8()..];
    inner.split_once(quote).map(|(body, _)| body)
}

// shortcut: `-n` est ambigu (`nice -n 5 wipefs /dev/sda` exempte F02 →
// downgrade en approbation, jamais exécution auto) ; sens sûr, gelé.
fn has_dry_run_flag(segment: &str) -> bool {
    segment
        .split_whitespace()
        .any(|token| token == "-n" || token == "--no-act" || token == "--dry-run")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrappers_and_dry_run_are_resolved_before_matching() {
        assert_eq!(check_forbidden("sudo rm -rf /"), Some("F07"));
        assert_eq!(
            check_forbidden("env FOO=bar bash -c \"rm -rf /\""),
            Some("F07")
        );
        assert_eq!(check_forbidden("trap 'rm -rf /' EXIT"), Some("F07"));
        assert_eq!(check_forbidden("git add . && rm -rf /"), Some("F07"));
        assert_eq!(check_forbidden("wipefs -n /dev/sda"), None);
        assert_eq!(check_forbidden("mkfs.ext4 --no-act /dev/sdb1"), None);
        assert_eq!(check_forbidden("mkfs.ext4 /dev/sdb1"), Some("F02"));
        assert_eq!(check_forbidden(""), None);
    }
}
