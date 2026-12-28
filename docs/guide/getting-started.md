# Getting started

Get a gateway, a signer and one agent command running end to end.

## Prerequisites

- Rust 1.89+ (workspace pins `rust-version = "1.89"`).
- Postgres 16 (journal), Redis (grants and approval requests), OpenBao with an SSH CA engine.
- An Ed25519 agent key: `agentgate identity agent <name>` writes `~/.config/agentgate/keys/<name>`; register the printed public key in the gateway config.
- A target SSH host whose host key you can pin.

## Steps

1. **Build** — `cargo build --release` produces `target/release/agentgate` (gateway `serve`, client `run`, operator `approve`/`deny`), `agentgate-signer` and `agentgate-mcp`.

2. **Configure the gateway** — copy [`config/gateway.example.toml`](../../config/gateway.example.toml). Mandatory keys: `listen`, `bao_addr`, `postgres_addr`, `redis_addr`, `signer_socket`. Set `tls_cert` + `tls_key` for TLS (both or neither; one aborts boot), `operator_token_file`, `[[agents]]` (`name`, `public_key`, `allowed_hosts`, `allowed_families`) and `[[hosts]]` (`host`, pinned `host_key`). Full reference: [gateway configuration](../configuration/gateway.md).

3. **Configure the signer** — copy [`config/signer.example.toml`](../../config/signer.example.toml) (`socket_path`, `redis_addr`, `key_path`, optional `socket_group`). Generate the approval key and lock it down — the signer refuses a group-readable key:
   ```sh
   ssh-keygen -t ed25519 -f /etc/agentgate/signer_ed25519 -N ''
   chmod 0600 /etc/agentgate/signer_ed25519
   ```
   Full reference: [signer configuration](../configuration/signer.md).

4. **Boot** — run both as separate processes, ideally under two Unix users (share the socket via `socket_group`):
   ```sh
   agentgate serve --config /etc/agentgate/gateway.toml
   agentgate-signer /etc/agentgate/signer.toml
   ```
   `serve`: `--config` → `$AGENTGATE_CONFIG` → `/etc/agentgate/gateway.toml`. Signer: first argument, else `$AGENTGATE_CONFIG`.

5. **Run a command** — LSafe reads execute immediately:
   ```sh
   agentgate run "df -h" host1 \
     --gateway https://gateway.example:8443 \
     --agent-key /home/agent1/identity_ed25519 \
     --gateway-ca /etc/agentgate/gateway-ca.pem
   ```
   `--user` selects the target user (default `agent`). Each value resolves flag > env (`$AGENTGATE_GATEWAY_URL`, `$AGENTGATE_AGENT_KEY`, `$AGENTGATE_GATEWAY_CA`) > client config file (`gateway_url`, `agent_key`, optional `gateway_ca`). Client config path: `--config` (on `approve`/`deny`), `$AGENTGATE_CONFIG`, or `~/.config/agentgate/config.toml` (Windows `%APPDATA%\agentgate\config.toml`). `--gateway-ca` applies to https:// only. The agent key must be owner-only (`chmod 600`) Ed25519.

6. **Approve or deny** — an LReview/LDanger command without a grant returns `pending`; the client prints `[waiting approval a7f2-9c3d]` and polls `/api/status`. From any terminal that can reach the gateway:
   ```sh
   AGENTGATE_OPERATOR_TOKEN_FILE=/etc/agentgate/operator.token agentgate approve a7f2-9c3d
   AGENTGATE_OPERATOR_TOKEN_FILE=/etc/agentgate/operator.token agentgate deny a7f2-9c3d --reason "not today"
   ```
   Approval places a grant for (agent, family, host) with `grant_ttl_secs` (default 5 min); the waiting client re-submits and executes. Denial exits 6. Unanswered requests expire after `request_ttl_secs` (default 5 min), exit 7. The CLI never opens Redis or Postgres or reads `gateway.toml`.

7. **MCP (optional)** — install `agentgate-mcp`:
   ```sh
   curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install-mcp.sh | sh
   # from a checkout: ./install-mcp.sh
   ```
   Installs to `~/.local/bin/agentgate-mcp` from the latest GitHub release (`AGENTGATE_TAG` overrides; downloads the prebuilt asset, no Rust needed). The server exposes one tool, `run(command, host, user)`; LReview/LDanger opens a native approval form in the session that the agent never sees or answers. Host-local client config (`~/.config/agentgate/config.toml`) carries `gateway_url`, `agent_key`, optional `gateway_ca`; opencode config:
   ```jsonc
   {"mcp":{"agentgate":{"type":"local","command":["agentgate-mcp"],"environment":{"USER":"<operator>","AGENTGATE_OPERATOR_TOKEN_FILE":"<path/to/operator.token>"}}}}
   ```
   `AGENTGATE_OPERATOR_TOKEN_FILE` is required (exit 2 if missing/unreadable/empty); `USER` is advisory. The server refuses to start without URL and key (exit 2) and uses the same env fallbacks.

8. **Exit codes** — `0` ok (target exit code in `code_retour`), `2` usage/missing config, `6` refused, `7` approval required or pending expired, `9` SSH/backend error.

9. **Build, test, lint** — `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`. Sandbox integration tests are `#[ignore]` and need Docker: `cargo test --workspace -- --include-ignored` (defaults `tcp://dind:2375` and host `dind`; override with `AGENTGATE_TEST_DOCKER_HOST`, `AGENTGATE_TEST_HOST`).
