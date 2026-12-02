//! Grammar for the single `agentgate` binary — a slim main dispatches to the
//! crate's run() functions.

use clap::{Parser, Subcommand};

/// Gateway daemon, agent client and approve/deny fallback in one binary.
#[derive(Parser)]
#[command(name = "agentgate", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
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
        commande: String,
        /// The target host.
        cible: String,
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
    /// Create an agent key locally, or print machine host-key discovery steps.
    #[command(override_usage = "agentgate identity <agent|machine> <name>")]
    Identity {
        /// What to create: an agent key, or the discovery steps for a machine.
        #[arg(value_parser = ["agent", "machine"])]
        kind: String,
        /// Agent name (the key file name), or the target host for machine.
        name: String,
        /// Overwrite an existing agent key (gateway.toml registration goes stale).
        #[arg(long)]
        force: bool,
    },
}
