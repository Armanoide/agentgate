//! The `setup` subcommand: generate deployment secrets and configs locally
//! (no root). Secrets stay on disk at mode 0600 and are never printed.

use rand_core::{OsRng, RngCore};
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;

/// Errors carry their exit code: usage/refusal 2, I/O failure 9.
type Failure = (u8, String);

pub fn setup(dir: &str, force: bool, image_tag: &str) -> ExitCode {
    match run_setup(Path::new(dir), force, image_tag) {
        Ok(print) => {
            print!("{print}");
            ExitCode::SUCCESS
        }
        Err((code, message)) => {
            eprintln!("{message}");
            ExitCode::from(code)
        }
    }
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn validate_image_tag(tag: &str) -> Result<(), Failure> {
    if tag.is_empty()
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
    {
        return Err((2, format!("invalid image tag: {tag}")));
    }
    Ok(())
}

fn env_content(pg: &str, redis: &str, image_tag: &str) -> String {
    format!(
        "DOMAIN=armanoide.net\nTZ=Europe/Paris\nPOSTGRES_PASSWORD={pg}\nREDIS_PASSWORD={redis}\nIMAGE_TAG={image_tag}\n"
    )
}

fn signer_toml_content(redis: &str) -> String {
    format!(
        "socket_path = \"/run/agentgate/signer.sock\"\n\
         redis_addr = \"127.0.0.1:6379\"\n\
         redis_password = \"{redis}\"\n\
         key_path = \"/etc/agentgate/signer_ed25519\"\n\
         socket_group = \"agentgate-signer\"\n"
    )
}

fn gateway_toml_content(pg: &str, redis: &str) -> String {
    format!(
        "listen = \"0.0.0.0:8443\"\n\
         bao_addr = \"https://mtls.vault.ia.armanoide.net\"\n\
         bao_client_cert = \"/etc/agentgate/vault-client.crt\"\n\
         bao_client_key = \"/etc/agentgate/vault-client.key\"\n\
         bao_ca_cert = \"/etc/agentgate/client-ca.pem\"\n\
         postgres_addr = \"postgres:5432\"\n\
         postgres_password = \"{pg}\"\n\
         redis_addr = \"valkey:6379\"\n\
         redis_password = \"{redis}\"\n\
         signer_socket = \"/run/agentgate/signer.sock\"\n\
         operator_token_file = \"/etc/agentgate/operator.token\"\n\
         operator_name = \"operator\"\n\
         blacklist = [\"shutdown\", \"reboot\", \"kill\"]\n\
         \n\
         # Optional TLS for the agent-facing API (both or neither):\n\
         # tls_cert = \"/etc/agentgate/gateway.crt\"\n\
         # tls_key = \"/etc/agentgate/gateway.key\"\n\
         \n\
         # Optional ntfy alerts (all four required):\n\
         # ntfy_url = \"https://notif.armanoide.net\"\n\
         # ntfy_topic = \"agentgate\"\n\
         # ntfy_user = \"agentgate\"\n\
         # ntfy_password_file = \"/etc/agentgate/ntfy.pass\"\n\
         \n\
         # Authorization matrix — uncomment and fill once keys are known:\n\
         # [[agents]]\n\
         # name = \"agent1\"\n\
         # public_key = \"ssh-ed25519 AAAA_REPLACE_WITH_REAL_KEY agent1\"\n\
         # allowed_hosts = [\"host1\"]\n\
         # allowed_families = [\"agentgate-dispatch\", \"df\"]\n\
         # allowed_operations = [\"restart docker nginx\", \"restart systemctl cron.service\"]\n\
         \n\
         # [[hosts]]\n\
         # host = \"host1\"\n\
         # host_key = \"ssh-ed25519 AAAA_REPLACE_WITH_PINNED_HOST_KEY host1\"\n"
    )
}

fn open_secret(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn write_secret(path: &Path, content: &str) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let written = open_secret(&tmp).and_then(|mut file| {
        file.write_all(content.as_bytes())?;
        file.sync_all()
    });
    if let Err(error) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(())
}

fn run_setup(dir: &Path, force: bool, image_tag: &str) -> Result<String, Failure> {
    validate_image_tag(image_tag)?;
    let env = dir.join(".env");
    let config_dir = dir.join("config");
    let token_path = config_dir.join("operator.token");
    let key_path = config_dir.join("signer_ed25519");
    let signer_toml_path = config_dir.join("signer.toml");
    let gateway_toml_path = config_dir.join("gateway.toml");
    let paths: [&Path; 5] = [
        &env,
        &token_path,
        &key_path,
        &signer_toml_path,
        &gateway_toml_path,
    ];
    if !force {
        if let Some(existing) = paths.iter().find(|p| p.exists()) {
            return Err((
                2,
                format!(
                    "{} already exists — pass --force to overwrite",
                    existing.display()
                ),
            ));
        }
    }
    std::fs::create_dir_all(&config_dir)
        .map_err(|e| (9, format!("create {}: {e}", config_dir.display())))?;
    std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| (9, format!("chmod {}: {e}", config_dir.display())))?;

    let pg = random_hex(24);
    let redis = random_hex(24);
    let token = random_hex(32);
    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .map_err(|e| (9, format!("keygen: {e}")))?;
    let pem = key
        .to_openssh(LineEnding::LF)
        .map_err(|e| (9, format!("encode key: {e}")))?;

    let generated = [
        (env.as_path(), env_content(&pg, &redis, image_tag)),
        (token_path.as_path(), format!("{token}\n")),
        (key_path.as_path(), pem.to_string()),
        (signer_toml_path.as_path(), signer_toml_content(&redis)),
        (
            gateway_toml_path.as_path(),
            gateway_toml_content(&pg, &redis),
        ),
    ];
    for (path, content) in &generated {
        write_secret(path, content).map_err(|e| (9, format!("write {}: {e}", path.display())))?;
    }
    Ok(next_steps(dir, &paths))
}

fn next_steps(dir: &Path, paths: &[&Path]) -> String {
    let mut out = String::new();
    for path in paths {
        out.push_str(&format!("wrote {}\n", path.display()));
    }
    let d = dir.display();
    out.push_str(&format!(
        "\nnext:\n\
         \x20 sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin agentgate-signer\n\
         \x20 sudo install -d -m 0750 -o root -g agentgate-signer /etc/agentgate\n\
         \x20 sudo install -m 0755 agentgate-signer /usr/local/bin/agentgate-signer\n\
         \x20 sudo install -m 0640 -o root -g agentgate-signer {d}/config/signer.toml /etc/agentgate/signer.toml\n\
         \x20 sudo install -m 0600 -o agentgate-signer -g agentgate-signer {d}/config/signer_ed25519 /etc/agentgate/signer_ed25519\n\
         \x20 sudo install -m 0600 -o root -g root {d}/config/operator.token /etc/agentgate/operator.token\n\
         \x20 sudo cp prod/signer/agentgate-signer.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now agentgate-signer\n\
         \x20 # copy vault-client.crt, vault-client.key, client-ca.pem into {d}/config/\n\
         \x20 # uncomment [[agents]]/[[hosts]], allowed_operations, optional tls/ntfy in {d}/config/gateway.toml\n\
         \x20 ln -sfn /run/agentgate {d}/run\n\
         \x20 docker compose -f {d}/docker-compose.yaml up -d\n\
         \x20 # on each target host: sudo agentgate target install\n\
         \x20 # then: agentgate policy apply --host <host>\n"
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use domain::config::GatewayConfig;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("agentgate-setup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    }

    #[test]
    fn generates_secret_files_with_owner_only_modes_and_parseable_configs() {
        let dir = temp_dir("ok");
        let print = run_setup(&dir, false, "0.1.0-alpha.8").expect("setup");
        assert_eq!(mode(&dir.join(".env")), 0o600);
        assert_eq!(mode(&dir.join("config")), 0o700);
        for name in [
            "operator.token",
            "signer_ed25519",
            "signer.toml",
            "gateway.toml",
        ] {
            assert_eq!(mode(&dir.join("config").join(name)), 0o600, "{name}");
        }

        let env = std::fs::read_to_string(dir.join(".env")).expect(".env");
        assert!(env.contains("DOMAIN=armanoide.net"));
        assert!(env.contains("TZ=Europe/Paris"));
        assert!(env.contains("IMAGE_TAG=0.1.0-alpha.8"));
        let field = |name: &str| {
            env.lines()
                .find_map(|line| line.strip_prefix(&format!("{name}=")))
                .expect("field")
                .to_string()
        };
        let pg = field("POSTGRES_PASSWORD");
        let redis = field("REDIS_PASSWORD");
        assert_eq!(pg.len(), 48);
        assert_eq!(redis.len(), 48);
        assert!(pg.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(redis.chars().all(|c| c.is_ascii_hexdigit()));

        let token = std::fs::read_to_string(dir.join("config/operator.token")).expect("token");
        let token = token.trim();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));

        let key_pem =
            std::fs::read_to_string(dir.join("config/signer_ed25519")).expect("signer key");
        let key = PrivateKey::from_openssh(&key_pem).expect("openssh key parses");
        assert_eq!(key.algorithm(), Algorithm::Ed25519);

        let signer_toml =
            std::fs::read_to_string(dir.join("config/signer.toml")).expect("signer.toml");
        assert!(signer_toml.contains("socket_path = \"/run/agentgate/signer.sock\""));
        assert!(signer_toml.contains("redis_addr = \"127.0.0.1:6379\""));
        assert!(signer_toml.contains(&format!("redis_password = \"{redis}\"")));
        assert!(signer_toml.contains("key_path = \"/etc/agentgate/signer_ed25519\""));
        assert!(signer_toml.contains("socket_group = \"agentgate-signer\""));

        let gateway_toml =
            std::fs::read_to_string(dir.join("config/gateway.toml")).expect("gateway.toml");
        let cfg = GatewayConfig::from_toml(&gateway_toml).expect("gateway.toml parses");
        assert_eq!(cfg.listen, "0.0.0.0:8443");
        assert_eq!(cfg.bao_addr, "https://mtls.vault.ia.armanoide.net");
        assert_eq!(cfg.postgres_addr, "postgres:5432");
        assert_eq!(cfg.postgres_password.as_deref(), Some(pg.as_str()));
        assert_eq!(cfg.redis_addr, "valkey:6379");
        assert_eq!(cfg.redis_password.as_deref(), Some(redis.as_str()));
        assert_eq!(cfg.operator_name, "operator");
        assert_eq!(cfg.blacklist, ["shutdown", "reboot", "kill"]);
        assert!(cfg.agents.is_empty() && cfg.hosts.is_empty());
        assert!(gateway_toml.contains("# [[agents]]"));
        assert!(gateway_toml.contains("# allowed_operations ="));
        assert!(gateway_toml.contains("# ntfy_url ="));
        assert!(gateway_toml.contains("# tls_cert ="));

        // Never print secrets.
        for secret in [&pg, &redis, &token.to_string(), &key_pem] {
            assert!(!print.contains(secret), "secret leaked in output");
        }
        assert!(print.contains("wrote"));
        assert!(print.contains("agentgate target install"));
        assert!(print.contains("agentgate policy apply"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_existing_file_without_force_and_keeps_it() {
        let dir = temp_dir("refuse");
        std::fs::write(dir.join(".env"), "keep\n").expect("seed");
        let (code, message) = run_setup(&dir, false, "0.1.0-alpha.8").expect_err("must refuse");
        assert_eq!(code, 2);
        assert!(message.contains("already exists — pass --force to overwrite"));
        assert_eq!(std::fs::read_to_string(dir.join(".env")).unwrap(), "keep\n");
        assert!(!dir.join("config").exists());

        std::fs::remove_file(dir.join(".env")).expect("remove seed");
        std::fs::create_dir_all(dir.join("config")).expect("config");
        std::fs::write(dir.join("config/signer.toml"), "keep\n").expect("seed");
        let (code, message) = run_setup(&dir, false, "0.1.0-alpha.8").expect_err("must refuse");
        assert_eq!(code, 2);
        assert!(message.contains("signer.toml"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn force_overwrites_existing_files_with_fresh_secrets() {
        let dir = temp_dir("force");
        run_setup(&dir, false, "0.1.0-alpha.8").expect("first setup");
        let old_env = std::fs::read_to_string(dir.join(".env")).unwrap();
        let (code, _) = run_setup(&dir, false, "0.1.0-alpha.8").expect_err("refuse second");
        assert_eq!(code, 2);
        let print = run_setup(&dir, true, "0.2.0").expect("forced setup");
        let new_env = std::fs::read_to_string(dir.join(".env")).unwrap();
        assert_ne!(old_env, new_env);
        assert!(new_env.contains("IMAGE_TAG=0.2.0"));
        assert_eq!(mode(&dir.join(".env")), 0o600);
        assert_eq!(mode(&dir.join("config/signer_ed25519")), 0o600);
        assert!(!print.contains("POSTGRES_PASSWORD="));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_image_tag_exits_two_without_writing() {
        let dir = temp_dir("tag");
        for tag in ["", "bad tag", "bad\ntag"] {
            let (code, message) = run_setup(&dir, false, tag).expect_err("invalid tag must refuse");
            assert_eq!(code, 2, "{tag:?}");
            assert!(message.contains("invalid image tag"), "{message}");
        }
        assert!(std::fs::read_dir(&dir).unwrap().next().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
