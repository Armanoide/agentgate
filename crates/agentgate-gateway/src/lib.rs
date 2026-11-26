//! I/O adapters for the gateway ports. Core defines the ports; every concrete
//! backend (vault, redis, postgres, ssh) lives here.

pub mod creds_openbao;

pub use creds_openbao::build_creds_provider;
