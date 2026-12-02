//! `POST /api/command` — the agent submission resource.

mod controller;
mod pending;
mod route;

pub(crate) use route::routes;
