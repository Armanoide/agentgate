//! Output redaction: known secrets masked, clean output untouched.

use domain::redact::redact_secrets;

const DF: &str = "Filesystem      Size  Used Avail Use% Mounted on\
                  /dev/nvme0n1p2  1.8T  640G  1.1T  37% /\n\
                  tmpfs           7.8G     0  7.8G   0% /dev/shm\n";

const DOCKER_PS: &str = "CONTAINER ID   IMAGE          COMMAND                  \
                         STATUS         PORTS                    NAMES\n\
                         a1b2c3d4e5f6   nginx:latest   \"/docker-entrypoint.…\"   \
                         Up 3 hours   0.0.0.0:80->80/tcp   nginx\n";

const RSA_KEY: &str = "-----BEGIN RSA PRIVATE KEY-----\n\
                       MIIEowIBAAKCAQEAyP6cMz1q0lB3nXh7vT9w\n\
                       -----END RSA PRIVATE KEY-----";

#[test]
fn secrets_are_masked() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "rsa private key block",
            &format!("dump:\n{RSA_KEY}\ndone\n"),
            "dump:\n[REDACTED]\ndone\n",
        ),
        (
            "openssh private key block",
            "key:\n-----BEGIN OPENSSH PRIVATE KEY-----\nbG9uZ2Jhc2U2\n-----END OPENSSH PRIVATE KEY-----",
            "key:\n[REDACTED]",
        ),
        (
            "public key block also masked",
            "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKo\n-----END PUBLIC KEY-----",
            "[REDACTED]",
        ),
        (
            "two blocks masked separately",
            &format!("{RSA_KEY}\nnoise\n{RSA_KEY}"),
            "[REDACTED]\nnoise\n[REDACTED]",
        ),
        (
            "unterminated block fails closed to end of output",
            "-----BEGIN PRIVATE KEY-----\nb64junk\ntrailing lines",
            "[REDACTED]",
        ),
        (
            "github token",
            "auth: ghp_1a2B3c4D5e6F7g8H9i0JkLmNoPqRsTuVwXyZ\n",
            "auth: [REDACTED]\n",
        ),
        (
            "github app token",
            "webhook delivery ghs_1a2B3c4D5e6F7g8H9i0JkLmNoPqRs\n",
            "webhook delivery [REDACTED]\n",
        ),
        (
            "github oauth token",
            "oauth grant gho_1a2B3c4D5e6F7g8H9i0JkLmNoPqRs\n",
            "oauth grant [REDACTED]\n",
        ),
        (
            "slack bot token",
            "hook xoxb-123456789012-1234567890abcdef-T4Ji7KkLmNoPqRs\n",
            "hook [REDACTED]\n",
        ),
        (
            "password pair",
            "mysql --user=root --password=S3cr3t!\n",
            "mysql --user=root --password=[REDACTED]\n",
        ),
        (
            "token pair",
            "api: token=abc123XYZ\n",
            "api: token=[REDACTED]\n",
        ),
        (
            "uppercase prefixed key, case-insensitive",
            "export DB_PASSWORD=hunter2\n",
            "export DB_PASSWORD=[REDACTED]\n",
        ),
        (
            "quoted value with spaces",
            r#"export PASSWORD="hunter two""#,
            "export PASSWORD=[REDACTED]",
        ),
        (
            "value containing equals signs",
            "token=a=b=c",
            "token=[REDACTED]",
        ),
        (
            "single-quoted value with spaces",
            "export PASSWORD='hunter two'",
            "export PASSWORD=[REDACTED]",
        ),
        (
            "multiple secrets on one line all masked",
            "login password=alpha token=beta ghp_1a2B3c4D xoxb-123-456\n",
            "login password=[REDACTED] token=[REDACTED] [REDACTED] [REDACTED]\n",
        ),
        (
            "pair wrapping a github token masked once",
            "conn password=ghp_1a2B3c4D5e6F\n",
            "conn password=[REDACTED]\n",
        ),
        (
            "token at end of output without trailing newline",
            "no trailing newline ghp_1a2B3c4D",
            "no trailing newline [REDACTED]",
        ),
        (
            "authorization bearer header",
            r#"curl -H "Authorization: Bearer secret-token" https://example.com"#,
            r#"curl -H "Authorization: Bearer [REDACTED]" https://example.com"#,
        ),
        (
            "lowercase bearer header",
            "authorization:bearer abc123XYZ",
            "authorization:bearer [REDACTED]",
        ),
        (
            "bearer header with extra spaces",
            "Authorization:   Bearer   tok_123 rest",
            "Authorization:   Bearer   [REDACTED] rest",
        ),
    ];
    for (name, input, expected) in cases {
        assert_eq!(redact_secrets(input), *expected, "case: {name}");
    }
}

#[test]
fn clean_output_passes_through_byte_identical() {
    let cases: &[(&str, &str)] = &[
        ("df -h", DF),
        ("docker ps", DOCKER_PS),
        (
            "near-miss words and plain config",
            "tokenizer=5 tokens=3 passwdless login password_reset_page=/login\n\
             listen = \"127.0.0.1:8443\" redis_addr = \"127.0.0.1:6379\"\n",
        ),
        (
            "flag paths and verb suffixes near-miss",
            "--token-file=/chemin/keys tokenize=on tokeniser=1\n",
        ),
        (
            "authorization without bearer",
            "Authorization: Basic dXNlcjpwYXNz\n",
        ),
        ("empty string", ""),
    ];
    for (name, input) in cases {
        assert_eq!(redact_secrets(input), *input, "case: {name}");
    }
}

#[test]
fn redaction_is_idempotent() {
    let mixed = format!("dump:\n{RSA_KEY}\nauth ghp_1a2B3c4D token=abc PASSWORD=\"hunter two\"\n");
    let once = redact_secrets(&mixed);
    assert_eq!(once, redact_secrets(&once));
}

#[test]
fn unclosed_quote_masks_up_to_whitespace() {
    // shortcut: the tail after the first space stays visible; upgrade to a whole-line mask.
    let out = redact_secrets("export PASSWORD=\"hunter two");
    assert!(out.contains("PASSWORD=[REDACTED]"), "got: {out}");
    assert!(!out.contains('"'), "opening quote must not survive: {out}");
}
