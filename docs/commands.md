# Command reference

Terse reference for the two binaries built by `cargo build --release`: `agentgate` (gateway daemon, agent client, operator approve/deny) and `agentgate-signer`. Every flag and output line below is taken from the source.

## agentgate serve

Boot the gateway daemon and serve the agent API over TLS (when configured) or plain HTTP.

- `agentgate serve [--config <path>]`

```sh
agentgate serve --config /etc/agentgate/gateway.toml
AGENTGATE_CONFIG=/etc/agentgate/gateway.toml agentgate serve
```

- Config resolution order: `--config` → `$AGENTGATE_CONFIG` → `/etc/agentgate/gateway.toml`. An empty value counts as missing and falls through to the next source.
- TLS is optional: `tls_cert` and `tls_key` both set → the agent API serves TLS; both absent → plain HTTP, logged with `gateway serving plain HTTP — trusted LAN only` (trusted LAN only, nothing else). Exactly one set aborts the boot with `tls_cert and tls_key must be set together — half a TLS config is refused` (fail-closed).
- On success the daemon logs `gateway serving TLS` or `gateway serving plain HTTP — trusted LAN only` with its `listen` address and agent count, then blocks forever.
- Any boot failure prints `gateway: <error>` on stderr and exits 1.

## agentgate run

Submit one command to the gateway and wait for its outcome (the agent client).

- `agentgate run <commande> <cible> [--user <user>] [--gateway <url>] [--agent-key <path>] [--gateway-ca <path>]`

```sh
agentgate run "df -h" machineA \
  --gateway https://machineB:8443 \
  --agent-key /home/harnessA/identity_ed25519 \
  --gateway-ca /etc/agentgate/gateway-ca.pem
```

- `<commande>` is the command text, `<cible>` the target host. `--user` selects the target Unix user (default `agent`).
- Flag wins, env is the fallback: `--gateway` ← `$AGENTGATE_GATEWAY_URL`, `--agent-key` ← `$AGENTGATE_AGENT_KEY`, `--gateway-ca` ← `$AGENTGATE_GATEWAY_CA` (https:// URLs only, unset means system roots). Missing gateway URL or agent key: `missing gateway URL — pass --gateway or set $AGENTGATE_GATEWAY_URL` / `missing agent key — pass --agent-key or set $AGENTGATE_AGENT_KEY`, exit 2.
- The agent key must be an owner-only (`chmod 600`) OpenSSH Ed25519 key — the client refuses anything else, exit 2.
- L1 read: the gateway answers `executed`, stdout carries the target command's output (secrets redacted) and the exit code is the target command's own.

Approval wait — an L2/L3 command with no valid grant comes back `pending` and the client blocks:

```text
[waiting approval a7f2-9c3d]
```

- The id is 4+4 hex, assigned by the gateway (the line reads `[waiting approval]` when no id is present).
- The client then polls `POST /status` every 750 ms until the operator resolves:
  - `granted` → re-submits `/command`, the gateway executes through the grant, output is printed, exit code is the target's;
  - `declined` → stderr `[approval declined]`, exit 6;
  - `expired` (nobody answered within the request's 5-minute TTL) → stderr `[approval request expired]`, exit 7.

## agentgate approve

Approve an open approval request: places a grant for (agent, family, host) with a 2-hour TTL and journals the decision under `$USER`.

- `agentgate approve <request-id> | <agent> <family> <host> [--config <path>]`

```sh
agentgate approve a7f2-9c3d
# legacy exact-scope form
agentgate approve harnessA "docker restart" machineA
```

Verified success output (stdout):

```text
approved: grant placed (TTL 2 h) for (harnessA, docker restart, machineA)
```

- One positional is the request id the gateway handed the agent; three are the legacy exact scope. Any other count is a usage error (exit 2).
- Config resolution: `--config` → `$AGENTGATE_CONFIG` → `/etc/agentgate/gateway.toml`.
- The host must be pinned in the config, otherwise: `host machineA not pinned in config — refusing approval`, exit 6.
- Refusals print `refused: <reason>` and exit 6 — the reasons in the code are `no open request for (agent, family, host)`, `unknown request id — no open request`, `request expired — resubmit the command`, `host key changed since the request — re-approve`.
- A store failure is reported honestly, exit 9: `approve failed: <error> — the grant may already be placed; check Redis/Postgres before re-running`.

## agentgate deny

Deny an open approval request with a reason: journals the denial and closes the request. No grant is placed.

- `agentgate deny <request-id> | <agent> <family> <host> --reason <motif> [--config <path>]`

```sh
agentgate deny a7f2-9c3d --reason "not today"
# legacy exact-scope form
agentgate deny harnessA "docker restart" machineA --reason "not today"
```

Verified success output (stdout):

```text
denied: not today
```

- `--reason` is required. Same exit-code shape as approve: 0 denied, 2 usage, 6 refused (including the not-pinned host), 9 store failure (`deny failed: <error>`).

## agentgate-signer

The enforcement point: loads its TOML config and serves the signing socket. The gateway talks to it over that Unix socket; the signing key never leaves this process, and a request without a valid grant in Redis is not signed.

- `agentgate-signer <config.toml>` — the config path is the first argument, else `$AGENTGATE_CONFIG`; with neither it prints `usage: agentgate-signer <config.toml>  (or set $AGENTGATE_CONFIG)` and exits 2.

```sh
agentgate-signer /etc/agentgate/signer.toml
```

- Boot prints exactly one line, `agentgate-signer serving <socket path>`, then nothing more — per-request answers go back on the socket, never to stdout.
- The socket is created owner-only (`0600`, or `0660` to `socket_group` when configured); an unreadable key file aborts before the bind.

## Environment

| Variable | Used by | Purpose |
|---|---|---|
| `AGENTGATE_CONFIG` | `serve`, `approve`, `deny`, `agentgate-signer` | Config path when `--config` (or the signer's first argument) is absent. The CLI falls through to `/etc/agentgate/gateway.toml`; the signer has no default — empty means usage error. |
| `AGENTGATE_GATEWAY_URL` | `run` | Gateway URL when `--gateway` is absent. |
| `AGENTGATE_AGENT_KEY` | `run` | Path to the agent's OpenSSH Ed25519 key when `--agent-key` is absent. |
| `AGENTGATE_GATEWAY_CA` | `run` | PEM of the gateway certificate to trust when `--gateway-ca` is absent; unset trusts system roots. https:// URLs only — ignored (with a warning) when the gateway URL is http://. |
| `USER` | `approve`, `deny` | Operator identity recorded in the decision journal. Missing or empty: `missing operator identity: set $USER`, exit 2. |

## Exit codes

| Code | Meaning | Where |
|---|---|---|
| `0` | ok — executed, approved or denied as asked | all |
| `1` | gateway boot failure (config, TLS material, listen address) | `serve` |
| `2` | usage — bad arguments, missing gateway URL or agent key, missing operator identity (`$USER`), unreadable or invalid config | all |
| `6` | refused — policy refusal, no open request, expired request, host-key mismatch, host not pinned | `run`, `approve`, `deny` |
| `7` | approval required — pending, or a pending request that expired unresolved | `run` only |
| `9` | backend failure — grant/approval/log store, signer, or SSH/connection error | all |

`run` returns the target command's own exit code once it executes; `6`, `7` and `9` are the gateway's semantic answers, not SSH statuses.
