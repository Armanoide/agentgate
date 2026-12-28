//! `agentgate` — single binary: gateway daemon (`serve`), agent client (`run`),
//! the terminal approve/deny fallback, and `identity` keygen.

mod app;

use clap::Parser;
use cli::{Cli, Commands, PolicyAction, TargetAction};
use std::process::ExitCode;

/// The `--version` block. `--verbose` adds what the subcommand would actually
/// use — values resolved from flag/env/file, nothing executed, no network.
fn version_text(verbose: bool, command: Option<&Commands>) -> String {
    let mut text = format!(
        "agentgate {} (commit {}, built {})",
        env!("CARGO_PKG_VERSION"),
        option_env!("AGENTGATE_COMMIT").unwrap_or("unknown"),
        option_env!("AGENTGATE_BUILD_TS").unwrap_or("unknown"),
    );
    if !verbose {
        return text;
    }
    let client_detail = |config: Option<&str>, gateway: Option<&str>, agent_key: Option<&str>| {
        match client::resolve_client_config(config, gateway, agent_key, None) {
            Ok(resolved) => format!(
                "\ngateway: {}\nagent key: {}",
                resolved.gateway_url, resolved.agent_key
            ),
            Err(error) => format!("\nclient config unresolved: {error}"),
        }
    };
    match command {
        Some(Commands::Serve { config }) => {
            text.push_str(&format!(
                "\nconfig: {}",
                app::shared::resolve_config(config.as_deref())
            ));
        }
        Some(Commands::Run {
            gateway, agent_key, ..
        }) => {
            text.push_str(&client_detail(
                None,
                gateway.as_deref(),
                agent_key.as_deref(),
            ));
        }
        Some(Commands::Approve { config, .. }) | Some(Commands::Deny { config, .. }) => {
            text.push_str(&client_detail(config.as_deref(), None, None));
        }
        Some(Commands::Identity { .. })
        | Some(Commands::Policy { .. })
        | Some(Commands::Setup { .. })
        | Some(Commands::Target { .. })
        | None => {}
    }
    text
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.version {
        println!("{}", version_text(cli.verbose, cli.command.as_ref()));
        return ExitCode::SUCCESS;
    }
    match cli.command {
        Some(Commands::Serve { config }) => app::serve::serve(config).await,
        Some(Commands::Run {
            command,
            host,
            user,
            gateway,
            agent_key,
            gateway_ca,
        }) => app::run::run_command(command, host, user, gateway, agent_key, gateway_ca).await,
        Some(Commands::Approve { id, config }) => app::approve::approve(id, config).await,
        Some(Commands::Deny { id, reason, config }) => app::deny::deny(id, reason, config).await,
        Some(Commands::Identity { kind, name, force }) => {
            app::identity::identity(&kind, &name, force)
        }
        Some(Commands::Policy { action }) => match action {
            PolicyAction::Show {
                host,
                gateway,
                gateway_ca,
            } => app::policy::show(host, gateway, gateway_ca).await,
            PolicyAction::Apply {
                host,
                gateway,
                gateway_ca,
                file,
            } => app::policy::apply(host, gateway, gateway_ca, file).await,
        },
        Some(Commands::Setup {
            dir,
            force,
            image_tag,
        }) => app::setup::setup(&dir, force, &image_tag),
        Some(Commands::Target { action }) => match action {
            TargetAction::Install { force } => app::target::install(force),
        },
        // arg_required_else_help only fires with no args at all — a lone
        // `--verbose` (or any flag without a subcommand) still lands here.
        None => {
            eprintln!("missing subcommand — try `agentgate --help`");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_block_carries_commit_and_build_time() {
        let text = version_text(false, None);
        let head = format!("agentgate {} (commit ", env!("CARGO_PKG_VERSION"));
        assert!(text.starts_with(&head), "{text}");
        assert!(text.contains(", built "), "{text}");
        let commit = text
            .split("commit ")
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap();
        // a git-less build (docker context) is the only honest "unknown"
        assert_ne!(commit, "unknown", "{text}");
        assert!(
            !text.contains('\n'),
            "no detail lines without --verbose: {text}"
        );
    }

    #[test]
    fn verbose_adds_the_resolved_serve_config() {
        let text = version_text(
            true,
            Some(&Commands::Serve {
                config: Some("/tmp/gw.toml".into()),
            }),
        );
        assert!(text.contains("\nconfig: /tmp/gw.toml"), "{text}");
    }

    #[test]
    fn verbose_adds_the_resolved_client_targets_without_network() {
        let text = version_text(
            true,
            Some(&Commands::Run {
                command: "echo hi".into(),
                host: "host1".into(),
                user: "agent".into(),
                gateway: Some("https://gw.test:8443".into()),
                agent_key: Some("/keys/agent1".into()),
                gateway_ca: None,
            }),
        );
        assert!(text.contains("\ngateway: https://gw.test:8443"), "{text}");
        assert!(text.contains("\nagent key: /keys/agent1"), "{text}");
    }
}
