//! Grammar for the single `agentgate` binary — a slim main dispatches to the
//! crate's run() functions.

use clap::{Parser, Subcommand};

/// Gateway daemon, agent client and approve/deny fallback in one binary.
#[derive(Parser)]
#[command(
    name = "agentgate",
    about,
    disable_version_flag = true,
    arg_required_else_help = true
)]
pub struct Cli {
    /// Print the version, commit and build time, then exit.
    #[arg(short = 'V', long = "version", alias = "V")]
    pub version: bool,
    /// With --version: also print the resolved config and targets.
    #[arg(long)]
    pub verbose: bool,
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Boot the gateway daemon (server).
    Serve {
        /// Path to the gateway TOML config (default: $AGENTGATE_CONFIG)
        #[arg(long)]
        config: Option<String>,
    },
    /// Run one command through the gateway (client).
    Run {
        /// The command to run.
        command: String,
        /// The target host.
        host: String,
        /// Target unix user.
        #[arg(long, default_value = "agent")]
        user: String,
        /// Gateway URL (default: $AGENTGATE_GATEWAY_URL)
        #[arg(long)]
        gateway: Option<String>,
        /// Path to the OpenSSH Ed25519 agent key (default: $AGENTGATE_AGENT_KEY)
        #[arg(long)]
        agent_key: Option<String>,
        /// CA/self-signed gateway cert to trust, https:// URLs only (default: $AGENTGATE_GATEWAY_CA, else system roots)
        #[arg(long)]
        gateway_ca: Option<String>,
    },
    /// Approve an open request (human fallback, terminal).
    #[command(override_usage = "agentgate approve <request-id>")]
    Approve {
        /// Request id (xxxx-xxxx) from the pending answer.
        #[arg(required = true)]
        id: String,
        /// Path to the client TOML config (default: $AGENTGATE_CONFIG or ~/.config/agentgate/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Deny an open request with a motif (human fallback, terminal).
    #[command(override_usage = "agentgate deny <request-id> --reason <motif>")]
    Deny {
        /// Request id (xxxx-xxxx) from the pending answer.
        #[arg(required = true)]
        id: String,
        /// The denial motif.
        #[arg(long)]
        reason: String,
        /// Path to the client TOML config (default: $AGENTGATE_CONFIG or ~/.config/agentgate/config.toml)
        #[arg(long)]
        config: Option<String>,
    },
    /// Create an agent key locally, or print the host-key discovery steps.
    #[command(override_usage = "agentgate identity <agent|host> <name>")]
    Identity {
        /// What to create: an agent key, or the host-key discovery steps.
        #[arg(value_parser = ["agent", "host"])]
        kind: String,
        /// Agent name (the key file name), or the host to discover.
        name: String,
        /// Overwrite an existing agent key (gateway.toml registration goes stale).
        #[arg(long)]
        force: bool,
    },
    /// Show a host's allowed operations, or write them to the target policy.conf.
    #[command(override_usage = "agentgate policy <show|apply> --host <host>")]
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Generate deployment secrets and configs locally (no root needed).
    #[command(override_usage = "agentgate setup [--dir <path>] [--force] [--image-tag <tag>]")]
    Setup {
        /// Deployment directory to populate (default: .)
        #[arg(long, default_value = ".")]
        dir: String,
        /// Overwrite existing generated files.
        #[arg(long)]
        force: bool,
        /// Image tag written to .env (default: 0.1.0-alpha.10).
        #[arg(long, default_value = "0.1.0-alpha.10")]
        image_tag: String,
    },
    /// Install the root-owned target dispatcher, sudoers rule and policy file.
    #[command(override_usage = "agentgate target install [--force]")]
    Target {
        #[command(subcommand)]
        action: TargetAction,
    },
}

#[derive(Subcommand)]
pub enum TargetAction {
    /// Install dispatcher, sudoers rule and policy.conf (root on the target).
    Install {
        /// Overwrite existing dispatcher, sudoers and policy files.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum PolicyAction {
    /// Print the host's allowed operations, one per line.
    Show {
        /// The target host.
        #[arg(long)]
        host: String,
        /// Gateway URL (default: $AGENTGATE_GATEWAY_URL)
        #[arg(long)]
        gateway: Option<String>,
        /// CA/self-signed gateway cert to trust, https:// URLs only (default: $AGENTGATE_GATEWAY_CA, else system roots)
        #[arg(long)]
        gateway_ca: Option<String>,
    },
    /// Fetch the host policy and write it atomically to policy.conf.
    Apply {
        /// The target host.
        #[arg(long)]
        host: String,
        /// Gateway URL (default: $AGENTGATE_GATEWAY_URL)
        #[arg(long)]
        gateway: Option<String>,
        /// CA/self-signed gateway cert to trust, https:// URLs only (default: $AGENTGATE_GATEWAY_CA, else system roots)
        #[arg(long)]
        gateway_ca: Option<String>,
        /// Policy file to write (default: /etc/agentgate/policy.conf).
        #[arg(long, default_value = "/etc/agentgate/policy.conf")]
        file: String,
    },
}
