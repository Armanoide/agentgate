# AgentGate

SSH gateway for AI agents with human approval. Agents connect only to the gateway; the gateway classifies every command and enforces what may run, where, and who said yes.

- **Reads go through.** Known consultation commands (`df -h`, `docker ps`, `git log`) are classified LSafe and executed automatically.
- **Writes need approval.** Anything sensitive (LReview) or unknown/destructive (LDanger) creates a time-boxed approval request; the operator approves or denies it from the terminal.
- **Approval is in-session for the AI.** The `agentgate-mcp` server lets opencode call the gateway through MCP — LReview/LDanger commands open a native approval form in the session; the agent never sees or answers it.
- **No agent holds persistent secrets.** Agents sign requests with their own Ed25519 key; SSH access on targets uses throwaway certificates (10-minute TTL) minted by OpenBao. The gateway itself holds no approval key — a separate signer process refuses to sign without a valid grant.

## Status

**Alpha — not production-ready.** The gateway, signer, client and terminal approve/deny flow are implemented; the web console is planned, not implemented. Expect breaking changes.

## Quick start

```sh
cargo build --release
```

This produces three binaries: `agentgate` (gateway daemon, agent client, approve/deny), `agentgate-signer` (the signing process) and `agentgate-mcp` (MCP server exposing one `run` tool).

Docker image: `armanoide/agentgate:latest` — the two gateway binaries, multi-arch (linux/amd64 + linux/arm64).

Install the MCP server (`agentgate-mcp`): `curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install-mcp.sh | sh` — one-liner, auto-detects the latest `v0.1.0-alpha.*` tag from origin (`AGENTGATE_TAG` overrides it). From a checkout: `./install-mcp.sh` (same behavior — downloads the tag into `/tmp`). No root, no download.

Start with the [quickstart guide](docs/guide/quickstart.md), and see [`config/gateway.example.toml`](config/gateway.example.toml) and [`config/signer.example.toml`](config/signer.example.toml) for the two configuration files.

## Boot and schema

`agentgate serve` applies pending schema migrations at boot, before the first job tick or request: each migration listed in `src/db/src/migrations.rs` runs in its own transaction and is journalled in `schema_migrations`. Idempotent — a second boot is a no-op; a failed migration aborts the boot (fail-closed, nothing is served). Data surgery on hash-chained rows (the past L1/L2/L3 rename) stays a manual, disclosed operation.

`agentgate --V` (`-V` / `--version`) prints version, commit and build time; `--verbose` adds the resolved config (`serve`) or the gateway URL and agent key (`run` / `approve` / `deny`).

## Documentation

- [docs/README.md](docs/README.md) — documentation index: architecture, configuration, threat model, FAQ.
- [docs/commands.md](docs/commands.md) — terse examples for every command.
- [docs/guide/quickstart.md](docs/guide/quickstart.md) — full guide: build, config, approval flow, MCP approval surface.

## License

[MIT](LICENSE) — see `LICENSE`.
