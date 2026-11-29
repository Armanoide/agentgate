//! In-memory fakes for every port, so pure logic runs without Redis,
//! Postgres, OpenBao or SSH.

mod approval;
mod clock;
mod creds;
pub mod error;
mod grant;
mod log;
mod signer;
mod target;

pub use approval::FakeApprovalStore;
pub use clock::{Clock, FakeClock, SystemClock};
pub use creds::FakeCredsProvider;
pub use grant::FakeGrantStore;
pub use log::FakeLogStore;
pub use signer::FakeSignerClient;
pub use target::FakeTargetExecutor;
