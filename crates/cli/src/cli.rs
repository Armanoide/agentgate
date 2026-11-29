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
        /// CA/self-signed gateway cert to trust (default: $AGENTGATE_GATEWAY_CA, else system roots)
        #[arg(long)]
        gateway_ca: Option<String>,
    },
    /// Approve an open request (human fallback, terminal).
    Approve {
        agent: String,
        family: String,
        host: String,
    },
    /// Deny an open request with a motif (human fallback, terminal).
    Deny {
        agent: String,
        family: String,
        host: String,
        /// The denial motif.
        #[arg(long)]
        reason: String,
    },
}
