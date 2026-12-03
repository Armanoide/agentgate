//! Classification behaviour: command text → level + family, fail-closed. Pure
//! logic — no SSH, Redis, Postgres or OpenBao in the path.

use domain::classification::classify;
use domain::config::GatewayConfig;
use domain::forbidden::check_forbidden;
use domain::model::Level;
use domain::policy::{Decision, PolicyCheck, Refusal};

#[test]
fn safe_consultation_is_lsafe() {
    let cases = [
        "df",
        "df -h",
        "/usr/bin/docker ps",
        "docker ps -a",
        "docker logs nginx",
        "journalctl -u nginx --no-pager",
        "systemctl status nginx",
        "systemctl --no-pager status nginx",
        "free -m",
        "ps aux",
        "ls -la /var/log",
        "du -sh /var/lib",
        "uptime",
        "whoami",
        "git status --short",
    ];
    for command in cases {
        let got = classify(command);
        assert_eq!(got.level, Level::LSafe, "{command} must be LSafe");
    }
}

#[test]
fn sensitive_reads_are_lreview() {
    let cases = [
        "cat /etc/agentgate/.env",
        "cat /etc/shadow",
        "head -n 20 /root/.ssh/id_rsa",
        "tail -f /var/log/syslog",
        "grep -r token /etc/agentgate",
        "strings /usr/bin/agentgate",
        "printenv",
        "curl -s https://api.armanoide.net/health",
        "wget -O /tmp/index.html https://example.com",
        "head -n 5 /etc/ssl/private/wildcard.pem",
    ];
    for command in cases {
        let got = classify(command);
        assert_eq!(got.level, Level::LReview, "{command} must be LReview");
    }
}

#[test]
fn a_known_read_touching_a_secret_file_leaves_lsafe() {
    let cases = [
        "ls -la /root/.aws/credentials",
        "df -h /run/secrets/app.pem",
        "du -sh /root/.ssh/id_ed25519",
    ];
    for command in cases {
        let got = classify(command);
        assert_eq!(got.level, Level::LReview, "{command} must be LReview");
    }
}

#[test]
fn writes_and_destruction_are_ldanger() {
    let cases = [
        "docker restart nginx",
        "systemctl stop nginx",
        "systemctl restart agentgate",
        "docker exec nginx sh",
        "rm -rf /tmp/cache",
        "kill -9 4242",
        "dd if=/dev/zero of=/dev/sda1",
        "mkfs.ext4 /dev/sdb1",
        "chmod -R 777 /etc",
        "sudo systemctl restart nginx",
    ];
    for command in cases {
        let got = classify(command);
        assert_eq!(got.level, Level::LDanger, "{command} must be LDanger");
    }
}

#[test]
fn unknown_or_ambiguous_commands_are_ldanger_never_lsafe() {
    let cases = [
        "frobnicate --all",
        "some-random-tool --do-things",
        "docker ps | wc -l",
        "df -h; rm -rf /tmp/x",
        "echo $(rm -rf /tmp/cache)",
        "cat report.txt > /etc/passwd",
        "ls && reboot",
        "docker restart `cat host.txt`",
        "journalctl -u nginx\nsystemctl stop nginx",
    ];
    for command in cases {
        let got = classify(command);
        assert_eq!(got.level, Level::LDanger, "{command:?} must fail closed");
        assert_ne!(got.level, Level::LSafe, "{command:?} must never be LSafe");
    }
}

#[test]
fn no_shell_marker_ever_yields_lsafe() {
    for marker in ["|", ";", "&", "`", "$(", ">", "<", "\n"] {
        let command = format!("df {marker} ls");
        assert_eq!(
            classify(&command).level,
            Level::LDanger,
            "marker {marker:?} must force LDanger"
        );
    }
}

#[test]
fn family_is_verb_plus_subcommand() {
    let cases = [
        ("docker restart nginx", "docker restart"),
        ("/usr/bin/docker stop api", "docker stop"),
        ("systemctl restart nginx", "systemctl restart"),
        ("systemctl --no-pager status nginx", "systemctl status"),
        ("docker ps -a", "docker ps"),
        ("/usr/bin/docker ps", "docker ps"),
        ("git log --oneline", "git log"),
        ("journalctl -u nginx --no-pager", "journalctl"),
        ("df -h", "df"),
        ("cat /etc/agentgate/.env", "cat"),
        ("frobnicate --all", "frobnicate"),
    ];
    for (command, expected) in cases {
        assert_eq!(classify(command).family, expected, "{command} family");
    }
}

#[test]
fn same_family_commands_share_one_family() {
    let families: Vec<String> = [
        "docker restart nginx",
        "docker restart postgres",
        "docker stop api",
    ]
    .iter()
    .map(|command| classify(command).family)
    .collect();
    assert_eq!(
        families[0], families[1],
        "same verb+subcommand, same family"
    );
    assert_ne!(
        families[0], families[2],
        "restart and stop are different families"
    );
}

#[test]
fn empty_command_fails_closed() {
    for command in ["", "   "] {
        let got = classify(command);
        assert_eq!(got.level, Level::LDanger, "{command:?} must be LDanger");
        assert!(got.family.is_empty(), "{command:?} has no family");
    }
}

#[test]
fn wrappers_do_not_hide_the_family() {
    let cases = [
        (
            "sudo docker restart nginx",
            "docker restart",
            Level::LDanger,
        ),
        (
            "sudo -n /usr/bin/docker restart api",
            "docker restart",
            Level::LDanger,
        ),
        ("/usr/bin/sudo docker ps", "docker ps", Level::LReview),
        (
            "sudo systemctl status nginx",
            "systemctl status",
            Level::LReview,
        ),
        ("time df -h", "df", Level::LSafe),
    ];
    for (command, expected_family, expected_level) in cases {
        let got = classify(command);
        assert_eq!(got.family, expected_family, "{command} family");
        assert_eq!(got.level, expected_level, "{command} level");
    }
}

#[test]
fn sudo_is_never_an_auto_approved_read() {
    // Unwrapping the wrapper must not hand root to LSafe: a sudo-prefixed read is
    // still executed as root, so it asks first.
    for command in [
        "sudo df -h",
        "sudo journalctl -u nginx",
        "/usr/bin/sudo ps aux",
    ] {
        let got = classify(command);
        assert_eq!(
            got.level,
            Level::LReview,
            "{command} must not run unattended"
        );
        assert_ne!(got.level, Level::LSafe, "{command} must never be LSafe");
    }
}

#[test]
fn a_wrapper_flag_value_is_not_the_verb() {
    // `sudo -u postgres pg_dump`: the flag's value reads as the verb — unknown,
    // so LDanger. Refused rather than guessed.
    let got = classify("sudo -u postgres pg_dump db");
    assert_eq!(got.level, Level::LDanger);
}

#[test]
fn env_assignments_are_never_seen_through() {
    // An assignment can rewrite what the verb does (`LD_PRELOAD`) and hides the
    // program it runs: unknown family, LDanger, ungrantable.
    let got = classify("env LD_PRELOAD=/tmp/e.so df -h");
    assert_eq!(got.level, Level::LDanger);
    assert_eq!(got.family, "env LD_PRELOAD=/tmp/e.so df -h");
    assert_eq!(
        classify("env").level,
        Level::LReview,
        "the bare dump stays LReview"
    );
}

#[test]
fn an_ambiguous_command_never_carries_a_grantable_family() {
    // A compound command must not inherit its first segment's family, or a grant
    // on `df` would execute every segment of `df -h; rm …`.
    let cases = [
        ("df -h; ls", "df"),
        ("docker ps | wc -l", "docker ps"),
        ("ls && reboot", "ls"),
    ];
    for (command, first_segment_family) in cases {
        let got = classify(command);
        assert_eq!(got.level, Level::LDanger, "{command} must be LDanger");
        assert_ne!(got.family, first_segment_family, "{command} family");
        assert!(
            got.family.contains(['|', ';', '&']),
            "{command} family {:?} must stay compound",
            got.family
        );
    }
}

#[test]
fn blacklisted_verbs_keep_their_exact_family() {
    // The blacklist matches families verbatim, so the derived family must be the
    // bare verb — `shutdown now` and `kill -9 4242` included.
    let cases = [
        ("shutdown now", "shutdown"),
        ("reboot -f", "reboot"),
        ("kill -9 4242", "kill"),
    ];
    for (command, expected) in cases {
        assert_eq!(classify(command).family, expected, "{command} family");
    }
}

const CONFIG: &str = r#"
listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
blacklist = ["shutdown", "reboot", "kill"]
# Family enforcement on — these cases prove the matrix.
enforce_allowed_families = true

[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_TEST agent1"
allowed_hosts = ["host1"]
allowed_families = ["df", "docker restart"]
"#;

/// The gateway hands `classify` output straight to `evaluate`: the family must
/// be the exact string the matrix and the blacklist are written in.
#[test]
fn classification_output_feeds_the_policy_matrix() {
    let cfg = GatewayConfig::from_toml(CONFIG).expect("config must parse");
    let cases = [
        ("df -h", false, Decision::Execute),
        ("docker restart nginx", false, Decision::ApprovalRequired),
        // sudo is invisible to the matrix: the grant on `docker restart` covers it.
        ("sudo docker restart nginx", true, Decision::Execute),
        ("shutdown now", true, Decision::Refused(Refusal::Forbidden)),
        // A grant on `df` must not carry a compound command through.
        (
            "df -h; rm -rf /tmp/x",
            true,
            Decision::Refused(Refusal::NotAuthorized),
        ),
        // `cat` is not in this agent's matrix: an LReview secret read never asks, it refuses.
        (
            "cat /etc/agentgate/.env",
            true,
            Decision::Refused(Refusal::NotAuthorized),
        ),
    ];
    for (command, has_grant, expected) in cases {
        let got = classify(command);
        let decision = cfg.evaluate(&PolicyCheck {
            agent: "agent1",
            target_host: "host1",
            family: &got.family,
            command,
            level: got.level,
            has_grant,
            has_signature: false,
        });
        assert_eq!(decision, expected, "{command}");
    }
}

/// End-to-end: the matrix below allows `df` and `docker ps`, so only a
/// family leak could let these compounds execute on a first-verb grant. The
/// second segment is deliberately not forbidden — the refusal must come from
/// the matrix, before any approval request.
#[test]
fn compound_commands_with_grant_are_refused_by_the_matrix() {
    const CONFIG_GRANT: &str = r#"
listen = "127.0.0.1:8443"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
blacklist = ["shutdown"]
# Family enforcement on — these cases prove the matrix.
enforce_allowed_families = true

[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_TEST agent1"
allowed_hosts = ["host1"]
allowed_families = ["df", "docker ps"]
"#;
    let cfg = GatewayConfig::from_toml(CONFIG_GRANT).expect("config must parse");
    for command in ["df -h; touch /tmp/x", "docker ps | grep x"] {
        assert!(
            check_forbidden(command).is_none(),
            "{command} must not be caught by the blacklist"
        );
        let got = classify(command);
        assert_eq!(got.level, Level::LDanger, "{command} must be LDanger");
        let decision = cfg.evaluate(&PolicyCheck {
            agent: "agent1",
            target_host: "host1",
            family: &got.family,
            command,
            level: got.level,
            has_grant: true,
            has_signature: false,
        });
        assert_eq!(
            decision,
            Decision::Refused(Refusal::NotAuthorized),
            "{command} with a grant on its first verb must be refused before approval"
        );
    }
}
