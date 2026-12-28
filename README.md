# AgentGate

SSH gateway for AI agents with human approval. Agents submit commands to the gateway over TLS; the gateway classifies them, enforces policy, and executes approved commands on target hosts.

- LSafe reads (`df -h`, `docker ps`, `git log`) run automatically.
- LReview/LDanger writes and unknown commands open a time-boxed approval request for the operator (terminal, web console, or MCP form in the session — the agent never sees or answers it).
- Agents sign requests with their own Ed25519 key. SSH targets get throwaway OpenBao certificates (10-minute TTL). A separate signer holds the signing key and refuses to sign without a valid grant.

## Status

Alpha — not production-ready. Gateway, signer, client, terminal approve/deny, web console and hash-chained audit are implemented. High availability is not. Expect breaking changes.

## Quick start

Prebuilt binaries (`agentgate`, `agentgate-signer`, `agentgate-mcp`) are attached to each [GitHub release](https://github.com/Armanoide/agentgate/releases) for Linux/macOS (x86_64, aarch64) only for now, with `SHA256SUMS`:

```sh
curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install.sh | sh -s -- --version <tag>
```

Installs all three under `~/.local/bin` (`/usr/local/bin` when root; `PREFIX` overrides; `--version` or `AGENTGATE_VERSION` selects the tag, default latest release). Release tags come from the root [`VERSION`](VERSION) file (must start with `v`, e.g. `v0.1.0`): bump the version by editing that one file. Or build from source:

```sh
cargo build --release
```

Produces `agentgate` (gateway daemon, client, approve/deny), `agentgate-signer` and `agentgate-mcp`. Docker image for containers: `armanoide/agentgate:latest` (gateway binaries, linux/amd64 + linux/arm64).

Install the MCP server: `curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install-mcp.sh | sh` (downloads the prebuilt `agentgate-mcp` asset into `~/.local/bin`; `AGENTGATE_TAG` overrides the latest release tag; `./install-mcp.sh` from a checkout).

Web console build: `cd web && npm ci && npm run build` → `web/dist`, served from `/srv/agentgate/console`.

## Documentation

- [docs/index.md](docs/index.md) — documentation index.
- [docs/guide/getting-started.md](docs/guide/getting-started.md) — build, configure, boot, approve.
- [docs/reference/commands.md](docs/reference/commands.md) — command reference.
- [`config/gateway.example.toml`](config/gateway.example.toml) and [`config/signer.example.toml`](config/signer.example.toml) — configuration examples.

## License

MIT — see [`LICENSE`](LICENSE).
