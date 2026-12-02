//! In-memory adapters for every port, so the application services run without
//! Redis, Postgres, OpenBao or SSH.

mod approval;
mod clock;
mod creds;
pub mod error;
mod grant;
mod log;
mod signer;
mod target;

pub use approval::MemoryApprovalStore;
pub use clock::{Clock, MemoryClock, SystemClock};
pub use creds::MemoryCredsProvider;
pub use grant::MemoryGrantStore;
pub use log::MemoryLogStore;
pub use signer::MemorySignerClient;
pub use target::MemoryTargetExecutor;
