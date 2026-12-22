# Quickstart

Get a gateway, a signer and one agent command running end to end.

## Prerequisites

- **Rust 1.89+** (the workspace pins `rust-version = "1.89"`).
- **Postgres 16** — the command/decision journal.
- **Redis** — grants and open approval requests (native TTL).
- **OpenBao** with an SSH CA engine — mints the throwaway SSH certificates the gateway uses to reach targets.
- An Ed25519 **agent key** per agent — create it with `agentgate identity agent <name>` (writes `~/.config/agentgate/keys/<name>`, owner-only), then register the printed public key in the gateway config.
- A target host running an SSH server, reachable by the gateway, whose host key you can pin.

## Build

```sh
cargo build --release
```

Three binaries come out of it:

- `target/release/agentgate` — gateway daemon (`serve`), agent client (`run`) and the operator's `approve` / `deny`.
- `target/release/agentgate-signer` — the signing process, run under its own Unix user.
- `target/release/agentgate-mcp` — the MCP server exposing the `run` tool (see [MCP approval surface](#mcp-approval-surface)).

## Configure the gateway

Copy [`config/gateway.example.toml`](../../config/gateway.example.toml) and adjust the addresses. The five keys without defaults are mandatory: `listen`, `bao_addr`, `postgres_addr`, `redis_addr`, `signer_socket`. TLS is optional: when `tls_cert` and `tls_key` are both set the agent API serves TLS (the example shows this, recommended for production); when both are absent it serves plain HTTP — trusted LAN only, nothing else. Exactly one of the two aborts the boot (fail-closed).

```toml
listen = "127.0.0.1:8443"
tls_cert = "/etc/agentgate/gateway.crt"
tls_key  = "/etc/agentgate/gateway.key"
bao_addr = "https://127.0.0.1:8200"
postgres_addr = "127.0.0.1:5432"
redis_addr = "127.0.0.1:6379"
signer_socket = "/run/agentgate/signer.sock"
operator_name = "operator"
operator_token_file = "/etc/agentgate/operator.token"

[[agents]]
name = "agent1"
public_key = "ssh-ed25519 AAAA_REPLACE_WITH_REAL_KEY agent1"
allowed_hosts = ["host1"]
allowed_families = ["docker restart", "systemctl restart"]

[[hosts]]
host = "host1"
host_key = "ssh-ed25519 AAAA_REPLACE_WITH_PINNED_HOST_KEY host1"
```

The full key reference is in [gateway configuration](../configuration/gateway.md).

## Configure the signer

Copy [`config/signer.example.toml`](../../config/signer.example.toml):

```toml
socket_path = "/run/agentgate/signer.sock"
redis_addr  = "127.0.0.1:6379"
key_path    = "/etc/agentgate/signer_ed25519"
# socket_group = "agentgate"
```

Generate the approval key and lock it down — the signer refuses to boot if group or other can read it:

```sh
ssh-keygen -t ed25519 -f /etc/agentgate/signer_ed25519 -N ''
chmod 0600 /etc/agentgate/signer_ed25519
```

The full key reference is in [signer configuration](../configuration/signer.md).

## Boot

Run the gateway and the signer as two separate processes, ideally under **two different Unix users** (the socket group is how they share the socket — see the signer config):

```sh
agentgate serve --config /etc/agentgate/gateway.toml
agentgate-signer /etc/agentgate/signer.toml
```

`--config` may be omitted for `serve` if `$AGENTGATE_CONFIG` is set; otherwise it falls back to `/etc/agentgate/gateway.toml`. For `agentgate-signer`, the config path is the first argument, or `$AGENTGATE_CONFIG`.

## Run a command from an agent

An LSafe read executes immediately:

```sh
agentgate run "df -h" host1 \
  --gateway https://gateway.example:8443 \
  --agent-key /home/agent1/identity_ed25519 \
  --gateway-ca /etc/agentgate/gateway-ca.pem
```

- `--gateway` may come from `$AGENTGATE_GATEWAY_URL`; `--agent-key` from `$AGENTGATE_AGENT_KEY`; `--gateway-ca` from `$AGENTGATE_GATEWAY_CA` (applies to https:// URLs only; omit it to trust system roots).
- `--user` selects the target Unix user (default `agent`).
- The agent key must be owner-only (`chmod 600`) and Ed25519 — the client refuses anything else.
- Every value also resolves from a **client config file** (`gateway_url`, `agent_key`, optional `gateway_ca`): pass `--config <path>` on `approve`/`deny`, or set `$AGENTGATE_CONFIG`, or drop a `config.toml` in `~/.config/agentgate/` (Windows: `%APPDATA%\agentgate\config.toml`). Files in `~/.config` live in a per-tool folder — `~/.config/agentgate/config.toml`, not directly in the config root. Precedence per value: flag > env > file; a missing file is fine. This file is the client's own — never the gateway's `gateway.toml`.

## Approval flow

An LReview/LDanger command without a valid grant returns `pending` and the client blocks:

```text
[waiting approval a7f2-9c3d]
```

The client polls `/api/status` until the operator resolves. From any terminal that can reach the gateway:

```sh
AGENTGATE_OPERATOR_TOKEN_FILE=/etc/agentgate/operator.token agentgate approve a7f2-9c3d
# or
AGENTGATE_OPERATOR_TOKEN_FILE=/etc/agentgate/operator.token agentgate deny a7f2-9c3d --reason "not today"
```

The CLI sends the operator token from `$AGENTGATE_OPERATOR_TOKEN_FILE` as `X-Operator-Token`; the gateway compares it with `operator_token_file` in `gateway.toml`. Approval places a **grant** for (agent, family, host) with the configured grant TTL (default 5 min) and journals the decision under the gateway's `operator_name` (the body's `$USER` claim is advisory); the waiting client then re-submits the command and it executes. Denial journals the refusal with your reason and the client exits 6. If nobody answers, the request expires after the configured request TTL (default 5 min) and the client exits 7 — resubmit to ask again.

`approve` / `deny` POST `/api/decision` with the request id — the gateway resolves the id to its scope, guards the host pin and runs the flow. The CLI never opens Redis or Postgres and never reads `gateway.toml`; it needs only the client config (URL + key, see above) plus the operator token file. The request id is the only accepted form — the legacy `<agent> <family> <host>` scope arguments are gone.

## Install (agentgate-mcp)

One-liner — script hosted on `main` in this public repo. It auto-detects the latest `v0.1.0-alpha.*` tag from origin and builds that source (the one-liner becomes live on `main` once this script is merged there; use the checkout path meanwhile):

```sh
curl -sL https://raw.githubusercontent.com/Armanoide/agentgate/main/install-mcp.sh | sh
```

or, from a checkout:

```sh
./install-mcp.sh
```

Both forms download the tagged source into a scratch dir under `/tmp` (removed on exit), build the `agentgate-mcp` crate and install it to `~/.cargo/bin/agentgate-mcp` (make sure `~/.cargo/bin` is on your `PATH`). No root, no repo checkout required. Set `AGENTGATE_TAG` to pin a different tag (default: latest `v0.1.0-alpha.*` tag, auto-detected from origin). Once the crate is published on crates.io, `cargo install agentgate-mcp` will be the equivalent one-command install.

## MCP approval surface

`agentgate-mcp` — an MCP server that exposes one tool, `run(command, host, user)` — lets opencode (or any MCP client) call the gateway through the session. For LSafe commands the tool returns immediately. For LReview/LDanger commands, the server opens a native approval form in the session: the operator sees the command, the level and the decision (`approve` / `deny`) — the agent never sees or answers that form.

Enrollment is host-local and never belongs in a shared or public repository. The server resolves its values flag → env → client config file, so the host-specific gateway URL, key and CA live in the user's client config (`~/.config/agentgate/config.toml`) — the same file `agentgate run` uses, and never the gateway's `gateway.toml`:

```toml
# ~/.config/agentgate/config.toml (Windows: %APPDATA%\agentgate\config.toml)
gateway_url = "https://<your-gateway-host>:8443"
agent_key   = "<path/to/agent-key>"
gateway_ca  = "<path/to/gateway-ca>"   # optional, https:// only — omit for plain HTTP
```

The global opencode config (`~/.config/opencode/opencode.json`) then only needs to launch the server and carry the operator identity:

```jsonc
{
  "mcp": {
    "agentgate": {
      "type": "local",
      "command": ["agentgate-mcp"],
      "environment": {
        "USER": "<operator>",
        "AGENTGATE_OPERATOR_TOKEN_FILE": "<path/to/operator.token>"
      }
    }
  }
}
```

The command must match the installed artifact (default `~/.cargo/bin/agentgate-mcp`). `AGENTGATE_OPERATOR_TOKEN_FILE` is required: the server sends its trimmed contents as `X-Operator-Token` on `/api/decision` and refuses to start when missing, unreadable or empty (exit 2). `USER` is advisory — the gateway overrides `decided_by` with its configured `operator_name`. The agent signature under `agentgate-decision` proves transport/replay authenticity; the operator token is the human boundary ([Decision 001](../decisions.md)).

The server reads the same env fallbacks (`AGENTGATE_GATEWAY_URL`, `AGENTGATE_AGENT_KEY`, `AGENTGATE_GATEWAY_CA` — optional, and it only applies to https:// URLs: drop it when the gateway serves plain HTTP, the server ignores it on http:// and warns); it refuses to start without URL and key from any source, exit code 2.

The key (`AGENTGATE_AGENT_KEY`) must be owner-only and Ed25519 — the client refuses anything else. The server is a thin façade: classification, grants, journal and enforcement stay gateway-side. An approval decided in the form is POSTed to the gateway's `/api/decision` endpoint — the same guarded flow as the CLI (grant, journal, hash chain, host-pin guard) — the TTL is the same 5 minutes as the CLI flow.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | ok — command executed on the target (its own exit code is reported in `code_retour`) |
| `2` | usage error — missing gateway URL, key path, operator identity (`$USER`), operator token file (`$AGENTGATE_OPERATOR_TOKEN_FILE`), bad arguments |
| `6` | refused — forbidden pattern, blacklisted family, or agent not authorized on (host, family); definitive, never approvable |
| `7` | approval required — request created and pending; also returned when a pending request expires unresolved |
| `9` | SSH / connection error — gateway backend unreachable or execution failed |

## Build, test, lint

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check
```

Sandbox integration tests are marked `#[ignore]` (they need Docker); run them with `cargo test --workspace -- --include-ignored`. Defaults target a dind daemon at `tcp://dind:2375` and host `dind`; override with `AGENTGATE_TEST_DOCKER_HOST` (e.g. `unix:///var/run/docker.sock`) and `AGENTGATE_TEST_HOST` (e.g. `127.0.0.1`).
