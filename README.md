# AgentGate

SSH gateway for AI agents with human approval. Agents connect only to the gateway; the gateway classifies every command and enforces what may run, where, and who said yes.

- **Reads go through.** Known consultation commands (`df -h`, `docker ps`, `git log`) are classified LSafe and executed automatically.
- **Writes need approval.** Anything sensitive (LReview) or unknown/destructive (LDanger) creates a time-boxed approval request; the operator approves or denies it from the terminal.
- **Approval is in-session for the AI.** The `agentgate-mcp` server lets opencode call the gateway through MCP — LReview/LDanger commands open a native approval form in the session; the agent never sees or answers it.
- **No agent holds persistent secrets.** Agents sign requests with their own Ed25519 key; SSH access on targets uses throwaway certificates (10-minute TTL) minted by OpenBao. The gateway itself holds no approval key — a separate signer process refuses to sign without a valid grant.

## Status

**Alpha — not production-ready.** The gateway, signer, client, terminal approve/deny flow and the web console (operator account bootstrap + session) are implemented. Expect breaking changes.

## Quick start

```sh
cargo build --release
```

This produces three binaries: `agentgate` (gateway daemon, agent client, approve/deny), `agentgate-signer` (the signing process) and `agentgate-mcp` (MCP server exposing one `run` tool).

Docker image: `armanoide/agentgate:latest` — the two gateway binaries, multi-arch (linux/amd64 + linux/arm64).

Install the MCP server (`agentgate-mcp`): `curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install-mcp.sh | sh` — one-liner, auto-detects the latest `v0.1.0-alpha.*` tag from origin (`AGENTGATE_TAG` overrides it). From a checkout: `./install-mcp.sh` (same behavior — downloads the tag into `/tmp`). No root, no download.

Start with the [quickstart guide](docs/guide/quickstart.md), and see [`config/gateway.example.toml`](config/gateway.example.toml) and [`config/signer.example.toml`](config/signer.example.toml) for the two configuration files.

## Web console

The operator console (login, first-account bootstrap) is a React + TypeScript SPA built with Vite from `web/`. The same gateway binary, on the same port and TLS, serves both `/api` (agents) and `/api/console/*` (the console JSON surface); any other GET falls back to the SPA's `index.html`.

- **Bootstrap policy:** registration is open only while no account exists — the first account created is the operator, and signup answers `403 Registration closed` for everyone after it.
- **Passwords:** argon2id with a random 16-byte salt, stored in Postgres (`users` table, migration `0002_users`) — never in clear.
- **Sessions:** sliding 1 h TTL tokens renewed on authenticated console requests, with a 12 h absolute cap after which re-login is required ([Decision 004](docs/decisions.md)); stored in Redis (`agentgate:session:<token>`) and carried to the browser as an `HttpOnly; SameSite=Lax` cookie. A wrong password and an unknown user answer identically — no username enumeration.
- **Account lifecycle:** the console can change the password (every session revoked and a fresh cookie minted for the caller; throttled like login), log out all sessions, and list active sessions (creation time + current flag, no tokens) ([Decision 005](docs/decisions.md)). Single-operator by design — no self-service recovery: with host/DB access, delete the `users` row to reopen bootstrap or update `password_hash`.
- **Queue:** client-side search, level filter and column sort over the pending requests; decisions stay one at a time (no bulk approve/deny, no approval motif) ([Decision 006](docs/decisions.md)).
- **Static files:** served from `/srv/agentgate/console` (baked into the image from `web/dist`). When the directory is absent, `/` answers `console unavailable` (200) and static paths 404 — the agent API keeps working regardless.
- **fake-backend builds:** the console runs fully in memory (no Postgres, no Redis) for demo and test use.

Build the console: `cd web && npm ci && npm run build` → `web/dist`.

## Boot and schema

`agentgate serve` applies pending schema migrations at boot, before the first job tick or request: each migration listed in `crates/stores/src/migrations.rs` runs in its own transaction and is journalled in `schema_migrations`. Idempotent — a second boot is a no-op; a failed migration aborts the boot (fail-closed, nothing is served). Data surgery on hash-chained rows (the past L1/L2/L3 rename) stays a manual, disclosed operation.

`agentgate --V` (`-V` / `--version`) prints version, commit and build time; `--verbose` adds the resolved config (`serve`) or the gateway URL and agent key (`run` / `approve` / `deny`).

## Documentation

- [docs/README.md](docs/README.md) — documentation index: architecture, configuration, threat model, FAQ.
- [docs/commands.md](docs/commands.md) — terse examples for every command.
- [docs/guide/quickstart.md](docs/guide/quickstart.md) — full guide: build, config, approval flow, MCP approval surface.

## License

[MIT](LICENSE) — see `LICENSE`.
