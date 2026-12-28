//! `GET /api/policy?host=<host>` — the host's allowed operations for the target policy.

mod controller;
mod route;

pub(crate) use route::routes;
