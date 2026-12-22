# Command reference

Terse reference for the two binaries built by `cargo build --release`: `agentgate` (gateway daemon, agent client, operator approve/deny) and `agentgate-signer`. Every flag and output line below is taken from the source.

## agentgate --version

Print the build stamp and exit — no config read, no network.

- `agentgate -V` / `agentgate --V` / `agentgate --version`

```sh
agentgate --version
```

```text
agentgate 0.1.0 (commit 0efaa3e, built 2026-12-05T02:06:50+0000)
```

- Exit `0`. The commit is the short git SHA, the timestamp the build time (UTC); a build without `.git` (tarball, docker context) prints `unknown` for both.
- `--verbose` before the subcommand adds what that subcommand would actually target (flag/env/file resolved, nothing executed): `config:` for `serve`, `gateway:` and `agent key:` for `run` / `approve` / `deny`. With a subcommand but without `--version` it is accepted and changes nothing; alone it is the usual usage error (exit 2).

```sh
agentgate --verbose --version serve --config /etc/agentgate/gateway.toml
```

```text
agentgate 0.1.0 (commit 0efaa3e, built 2026-12-05T02:06:50+0000)
config: /etc/agentgate/gateway.toml
```

## agentgate serve

Boot the gateway daemon and serve the agent API over TLS (when configured) or plain HTTP.

- `agentgate serve [--config <path>]`

```sh
agentgate serve --config /etc/agentgate/gateway.toml
AGENTGATE_CONFIG=/etc/agentgate/gateway.toml agentgate serve
```

- Config resolution order: `--config` → `$AGENTGATE_CONFIG` → `/etc/agentgate/gateway.toml`. An empty value counts as missing and falls through to the next source.
- Boot applies pending schema migrations before serving: each migration runs in its own transaction and is journalled in `schema_migrations` (idempotent); a failed migration aborts the boot (exit 1).
- TLS is optional: `tls_cert` and `tls_key` both set → the agent API serves TLS; both absent → plain HTTP, logged with `gateway serving plain HTTP — trusted LAN only` (trusted LAN only, nothing else). Exactly one set aborts the boot with `tls_cert and tls_key must be set together — half a TLS config is refused` (fail-closed).
- The same port also serves the web console: `/api/console/*` JSON (bootstrap, signup, login, session, logout, password, logout-all, sessions, queue, decide, events — SSE) and the static SPA from `/srv/agentgate/console` (absent directory: `/` answers `console unavailable`, static paths 404). Sessions slide 1 h per authenticated request (cookie refreshed on renewal) up to a 12 h absolute cap; SSE revalidation does not renew. Password change revokes every session and mints a fresh token/cookie for the caller (throttled 5 failures/5 min like login), logout-all revokes every session, and sessions lists creation times plus a current flag without exposing tokens. Recovery is manual with host/DB access (delete the `users` row to reopen bootstrap, or update `password_hash`) — [Decision 004](decisions.md) / [Decision 005](decisions.md).
- `GET /healthz` is an unauthenticated liveness probe: `200` with `{"status":"ok"}`, no dependency data, no session.
- `GET /api/console/health` (session required) returns `version`, `uptime_sec`, `queue_depth` (`null` when the queue store is unreachable), and `dependencies` with `postgres`, `valkey`, `signer`, `openbao` each `"ok"` or `"error"` (probes bounded to 2 s; error details stay in logs).
- On success the daemon logs `gateway serving TLS` or `gateway serving plain HTTP — trusted LAN only` with its `listen` address and agent count, then blocks forever.
- Any boot failure prints `gateway: <error>` on stderr and exits 1.

## agentgate run

Submit one command to the gateway and wait for its outcome (the agent client).

- `agentgate run <command> <host> [--user <user>] [--gateway <url>] [--agent-key <path>] [--gateway-ca <path>]`

```sh
agentgate run "df -h" host1 \
  --gateway https://host2:8443 \
  --agent-key /home/agent1/identity_ed25519 \
  --gateway-ca /etc/agentgate/gateway-ca.pem
```

- `<command>` is the command text, `<host>` the target host. `--user` selects the target Unix user (default `agent`).
- Flag wins, then env, then the client config file: `--gateway` ← `$AGENTGATE_GATEWAY_URL` ← `gateway_url`, `--agent-key` ← `$AGENTGATE_AGENT_KEY` ← `agent_key`, `--gateway-ca` ← `$AGENTGATE_GATEWAY_CA` ← `gateway_ca` (https:// URLs only, unset means system roots). Missing gateway URL or agent key after all three sources: `missing gateway URL — pass --gateway, set $AGENTGATE_GATEWAY_URL or add gateway_url to <path>` / `missing agent key — …`, exit 2.
- The agent key must be an owner-only (`chmod 600`) OpenSSH Ed25519 key — the client refuses anything else, exit 2.
- LSafe read: the gateway answers `executed`, stdout carries the target command's output (secrets redacted) and the exit code is the target command's own.

Approval wait — an LReview/LDanger command with no valid grant comes back `pending` and the client blocks:

```text
[waiting approval a7f2-9c3d]
```

- The id is 4+4 hex, assigned by the gateway (the line reads `[waiting approval]` when no id is present).
- The client then polls `POST /api/status` every 750 ms until the operator resolves:
  - `granted` → re-submits `/api/command`, the gateway executes through the grant, output is printed, exit code is the target's;
  - `declined` → stderr `[approval declined]`, exit 6;
  - `expired` (nobody answered within the configured request TTL (default 5 min)) → stderr `[approval request expired]`, exit 7.

## agentgate approve

Approve an open approval request: POST `/api/decision` with the request id — the gateway resolves the id to its scope, guards the host pin, places a grant for (agent, family, host) with the configured grant TTL (default 5 min) and journals the decision under the gateway-configured `operator_name`. The CLI never opens Redis or Postgres.

- `agentgate approve <request-id> [--config <path>]`

```sh
agentgate approve a7f2-9c3d
```

- Exactly one positional — the request id the gateway handed the agent. Any other count is a usage error (exit 2); the legacy `<agent> <family> <host>` scope form is gone.
- Client config resolution per value: flag > env (`$AGENTGATE_GATEWAY_URL`, `$AGENTGATE_AGENT_KEY`, `$AGENTGATE_GATEWAY_CA`) > client config file (`--config` → `$AGENTGATE_CONFIG` → `~/.config/agentgate/config.toml`, per-tool folder convention; Windows `%APPDATA%\agentgate\config.toml`). A missing file is fine; the gateway's `gateway.toml` is never read here.
- The body is signed under the `agentgate-decision` namespace with a fresh `ts`; `decided_by` in the body comes from `$USER` (advisory — the gateway overrides it with its configured `operator_name`; missing `$USER`: `missing operator identity: set $USER`, exit 2). The CLI also sends the operator token as `X-Operator-Token`, read from `$AGENTGATE_OPERATOR_TOKEN_FILE` (missing/unreadable/empty: exit 2).
- Success output (stdout):

```text
approved
```

- `expired` and `refused` print `refused: <reason>` on stderr and exit 6 — the gateway's reasons include `unknown request id — no open request`, `no open request`, `request id no longer open — resubmit`, `operator authentication not configured`, `operator token required`, `operator token refused`, `missing operator identity`, `request expired — resubmit the command`, `host key changed since the request — re-approve`, `host host1 not pinned in config — refusing`.
- Gateway store failures arrive as `refused: backend error: <error>` followed by `warning: a grant may be live — check/revoke stores` and exit 9 — a grant may be live; a connection failure to the gateway also exits 9, a config/usage problem exits 2.

## agentgate deny

Deny an open approval request with a reason: POST `/api/decision` — the gateway journals the denial and closes the request. No grant is placed.

- `agentgate deny <request-id> --reason <motif> [--config <path>]`

```sh
agentgate deny a7f2-9c3d --reason "not today"
```

- `--reason` is required (empty counts as missing, exit 2). Same config resolution, signing and operator token (`$AGENTGATE_OPERATOR_TOKEN_FILE`, `X-Operator-Token`) as approve.
- Success output (stdout):

```text
denied: not today
```

- Same exit-code shape as approve: 0 denied, 2 usage, 6 refused/expired (the gateway also refuses a blank `--reason` with `deny requires a reason`), 9 store or gateway connection failure.

## agentgate identity

Create an identity: generate an agent key locally, or print the discovery steps for a host key. Nothing is auto-registered — you paste into `gateway.toml` by hand; the CLI never touches the gateway, its config or the stores.

- `agentgate identity <agent|host> <name> [--force]`

```sh
agentgate identity agent agent1
agentgate identity host host2
```

- `identity agent <name>` — generates an Ed25519 keypair and writes the private key to `~/.config/agentgate/keys/<name>` (owner-only `0600`; Windows `%APPDATA%\agentgate\keys\` — the same per-tool folder as the client config), with `<name>.pub` alongside (`0644`). An existing key file is refused (exit 2); `--force` rewrites it atomically and warns that the `gateway.toml` registration is stale. The private key is never printed — only its path and the public key line (stdout):

```text
agent key ready: /home/agent1/.config/agentgate/keys/agent1 (owner-only, 600)

public key (paste into gateway.toml [[agents]]):
ssh-ed25519 AAAA… agent1

snippet (paste into gateway.toml):
name = "agent1"
public_key = "ssh-ed25519 AAAA… agent1"
```

- `identity host <host>` — the host key belongs to the host: no generation, no network probe. Prints the discovery command and the `[[hosts]]` snippet to complete once you hold the discovered key (stdout):

```text
host identity — the host key belongs to the host, not to the CLI.
discover it:
  ssh-keyscan host2

then add to gateway.toml:
host = "host2"
host_key = "ssh-ed25519 <REPLACE_WITH_DISCOVERED_KEY> host2"
```

- Exit codes: `0` ok; `2` usage — empty name/host, or the key file exists without `--force`; `9` I/O failure (key not writable).

## agentgate-signer

The enforcement point: loads its TOML config and serves the signing socket. The gateway talks to it over that Unix socket; the signing key never leaves this process, and a request without a valid grant in Redis is not signed.

- `agentgate-signer <config.toml>` — the config path is the first argument, else `$AGENTGATE_CONFIG`; with neither it prints `usage: agentgate-signer <config.toml>  (or set $AGENTGATE_CONFIG)` and exits 2.
- `agentgate-signer --healthcheck <socket-path>` — connects to the socket (2 s bound) and exits `0` on success, `1` on failure; loads no keys and binds nothing. Missing argument prints usage and exits 2.

```sh
agentgate-signer /etc/agentgate/signer.toml
```

- Boot prints exactly one line, `agentgate-signer serving <socket path>`, then nothing more — per-request answers go back on the socket, never to stdout.
- The socket is created owner-only (`0600`, or `0660` to `socket_group` when configured); an unreadable key file aborts before the bind.

## Environment

| Variable | Used by | Purpose |
|---|---|---|
| `AGENTGATE_CONFIG` | `serve`, `agentgate-signer` | Gateway/signer config path when `--config` (or the signer's first argument) is absent. The CLI `serve` falls through to `/etc/agentgate/gateway.toml`; the signer has no default — empty means usage error. |
| `AGENTGATE_CONFIG` | `run`, `approve`, `deny`, `agentgate-mcp` | Client config file path when no flag is given (else `~/.config/agentgate/config.toml`, Windows `%APPDATA%\agentgate\config.toml`) — carries `gateway_url`, `agent_key`, optional `gateway_ca`. Never the gateway's `gateway.toml`. |
| `AGENTGATE_GATEWAY_URL` | `run`, `approve`, `deny`, `agentgate-mcp` | Gateway URL when the flag/env chain needs a fallback to the client config file. |
| `AGENTGATE_AGENT_KEY` | `run`, `approve`, `deny`, `agentgate-mcp` | Path to the agent's OpenSSH Ed25519 key. |
| `AGENTGATE_GATEWAY_CA` | `run`, `approve`, `deny`, `agentgate-mcp` | PEM of the gateway certificate to trust; unset trusts system roots. https:// URLs only — ignored (with a warning) when the gateway URL is http://. |
| `AGENTGATE_OPERATOR_TOKEN_FILE` | `approve`, `deny`, `agentgate-mcp` | Path to the file holding the operator token sent as `X-Operator-Token` on `/api/decision` (trimmed). Missing, unreadable or empty: exit 2. |
| `USER` | `approve`, `deny`, `agentgate-mcp` | Advisory operator identity sent in the signed body as `decided_by` — the gateway overrides it with its configured `operator_name` in the decision journal. Missing or empty: `approve`/`deny` exit 2 with `missing operator identity: set $USER`; `agentgate-mcp` surfaces the same message as an MCP tool error when answering the approval form. |

## Exit codes

| Code | Meaning | Where |
|---|---|---|
| `0` | ok — executed, approved or denied as asked | all |
| `1` | gateway boot failure (config, TLS material, listen address), signer healthcheck failure | `serve`, `agentgate-signer --healthcheck` |
| `2` | usage — bad arguments, missing gateway URL or agent key, missing operator token file (`$AGENTGATE_OPERATOR_TOKEN_FILE`), missing operator identity (`$USER`) for `approve`/`deny`, unreadable or invalid config | all |
| `6` | refused — policy refusal, no open request, expired request, host-key mismatch, host not pinned | `run`, `approve`, `deny` |
| `7` | approval required — pending, or a pending request that expired unresolved | `run` only |
| `9` | backend failure — grant/approval/log store, signer, or SSH/connection error | all |

`run` returns the target command's own exit code once it executes; `6`, `7` and `9` are the gateway's semantic answers, not SSH statuses.
