//! `POST /api/decision` — the operator's round-2 answer on an open request.

mod auth;
mod controller;
mod route;

pub(crate) use route::routes;
