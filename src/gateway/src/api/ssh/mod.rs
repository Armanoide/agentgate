//! Internal execution layer — no HTTP route of its own, called by the
//! command controller after policy says Execute.

mod execute;
mod granted;

pub(crate) use execute::execute_and_journal;
pub(crate) use granted::execute_granted;
