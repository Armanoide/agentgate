# Architecture overview

## The big picture

```text
agent (agent1)                      gateway                          target (host1)
    │  HTTP or TLS, signed body, ts    │                                  │
    ├──── POST /api/command ──────────▶ classify LSafe/LReview/LDanger │
    │                                   ├─ forbidden/blacklist → refuse(6) │
    │                                   ├─ LSafe clean ──────────── SSH creds ─ execute ─▶
    │                                   ├─ LReview/LDanger + grant ─ ask signer ──── SSH creds ─ execute ─▶
    │  ◀── pending <id> (7) ──────────┤ no grant → open request       │
    ├──── poll POST /api/status ─────▶ granted? pending? expired?     │
```

1. **Agent → gateway.** The agent POSTs a JSON body `{command, host, user, ts}` over TLS when the gateway has TLS configured (plain HTTP — trusted LAN only — when it does not), signed with its registered Ed25519 key (`X-Agent-Signature` header, sshsig namespace `agentgate-auth`). The embedded `ts` must be within 300 seconds of the gateway clock — a captured request cannot be replayed forever.
2. **Classification.** Pure, fail-closed logic maps the command text to a level and an operation family (`docker restart`, not `docker`). Only a table of *known reads* reaches LSafe; every write, unknown verb and ambiguous shell construct (`|`, `;`, `&`, `$()`, redirection) lands on LDanger.
3. **Policy.** Forbidden patterns and the family blacklist refuse commands outright (exit 6) — before any approval request, so they can never be approved. The agent matrix checks (agent, host, family). LSafe executes; LReview/LDanger with a valid grant execute; LReview/LDanger without one open an approval request (exit 7).
4. **Approval.** The operator approves or denies from the terminal (`agentgate approve <id>`), the MCP form or the web console — terminal/MCP fronts POST `/api/decision` with the agent signature and the operator token (`X-Operator-Token` from `$AGENTGATE_OPERATOR_TOKEN_FILE`); the gateway checks both, resolves the id, guards the host pin and runs the flow. Approval places a grant — (agent, family, host), 5-minute TTL, in Redis — and journals the decision under the gateway-configured `operator_name` (the body's `decided_by` is ignored). The waiting client re-submits `/api/command`; this time the grant is there, and the command executes. The console's `/api/console/decide` uses its session identity instead. See [Decision 001](../decisions.md).
5. **Execution.** The gateway obtains throwaway SSH credentials (OpenBao-signed certificate, 10-minute TTL) and connects to the target as user `agent`, accepting only the pinned host key. Output and journaled `command_raw` are redacted (PEM blocks, tokens, Bearer headers, `password=`/`token=` values) before they are stored or go back to the agent ([Decision 002](../decisions.md)).

## The crates

| Crate | Responsibility |
|---|---|
| `domain` | Pure logic, zero I/O: command model, levels, exit codes, classification, forbidden patterns, policy, grant matching, hash chain, redaction, config types, the wire contract. |
| `application` | Use-cases and ports: the eight port traits (`ports`), the approve/deny flows (`decisions`, `decision`), the submit flow (`command`), the console accounts and sessions (`console`). Orchestration over the ports — no HTTP types, no store implementations. |
| `gateway` | Transport + I/O adapters: HTTP/TLS front (`/api/command`, `/api/status`, `/api/decision`, plus `/api/console/*` JSON with the SPA served at `/`), signature auth (one namespace per endpoint), OpenBao creds provider, SSH executor, signer socket client, the background verification job. |
| `stores` | Storage adapters: Postgres 16 journal (hash-chained `commands` + `decisions`), Postgres users table (console accounts, argon2id), Redis grant store, Redis approval-request store, Redis sessions. |
| `signer` | The enforcement point: a separate binary under a dedicated Unix user that answers signing requests over a Unix socket, only with a valid grant in Redis. |
| `client` | The agent-facing library behind `agentgate run`: sign, POST (`/api/command`, `/api/status`, `/api/decision`), poll, wait, exit code; client config resolution (flag > env > file). |
| `cli` | Terminal glue: the single `agentgate` binary dispatching `serve` / `run` / `approve` / `deny` / `identity` — approve/deny POST `/api/decision`, the CLI never touches the stores. Honest exit codes. |
| `mcp` | The MCP server front for operators: tools over stdio calling the same client API. |
| `memory` | In-memory adapters for every port — the whole flow runs in tests without Postgres, Redis, OpenBao or SSH. Also linked into the gateway binary behind the `fake-backend` feature (demo mode). |
| `fixtures` | Shared typed test fixtures (dev-dependency only, never linked into a binary). |

## Ports & adapters

`application::ports` defines eight traits; the adapter crates implement them. The domain and application crates never touch the network, a disk or a socket — which is why the entire authorization path is testable against `memory`.

| Port | Adapter | Notes |
|---|---|---|
| `CredsProvider` | OpenBao (only one implemented) | mTLS login → sign-only token → SSH CA signs an in-memory keypair; throwaway cert, 10-min TTL. `local` / `bitwarden` / `infisical` parse in config but refuse at construction. |
| `GrantStore` | Redis | Native TTL; key `agentgate:grant:<agent>:<family>:<host>`. |
| `ApprovalStore` | Redis | Open requests, 5-min TTL, one per (agent, family, host); id→scope mapping for `approve <id>`. |
| `LogStore` | Postgres 16 | `commands` + `decisions`, every row hash-chained. |
| `UserStore` / `SessionStore` | Postgres 16 / Redis | Console accounts (`users`, argon2id hashes, first account = operator; password change + logout-all + session listing); sessions `agentgate:session:<token>`, sliding 1 h TTL renewed on authenticated use (cookie refreshed on renewal), 12 h absolute cap. |
| `SignerClient` | Unix socket | The gateway asks; the signer decides. |
| `TargetExecutor` | SSH (russh) | Connects as `agent`, trusts exactly the pinned host key. |

## The signer flow — why the gateway cannot forge approval

The gateway holds **no signing key**. When a granted LReview/LDanger command reaches the execution point:

1. The gateway sends `{agent, family, target_host, host_key, command_raw}` as one JSON line over the Unix socket.
2. The signer re-checks the grant **directly in Redis** (`PTTL` + `GET`, fresh connection per request) — it does not trust the gateway's word, only the store.
3. Only with a live grant of exact scope does it produce a raw 64-byte Ed25519 signature over a canonical, versioned payload (`agentgate-sign:v1`, including the grant's remaining TTL).
4. Without a valid grant — missing, expired, wrong scope, malformed — it refuses. A forged or simulated signature changes no outcome anywhere in the policy: identity signatures prove *who*, only grants (checked twice, gateway and signer) permit *what*.

The socket is born owner-only (`0600`, or `0660` to a shared group); the key file must be owner-readable (`0600`) or the signer refuses to boot.

## The hash-chain verification job

Every journal row stores `prev_hash` and `hash = SHA-256(prev_hash ‖ canonical(row))`. A background job (default every 3600 s; `jobs_interval_secs = 0` disables) re-reads both chains, recomputes every row and reports the first position that lies — modified, inserted or deleted rows. An optional anchor file (`chain_state_file`) persists the last-seen tip per table, so tail deletion or a full chain rewrite is caught too. On any breach the job publishes an ntfy alert (when the four `ntfy_*` keys are configured). It is read-only, never on the authorization path: a job failure is a log line, never a gateway halt.

## Trust boundaries

- **Agent → gateway:** Ed25519 signature over the body + 300 s freshness window. No shared secret, no password.
- **Operator → gateway:** operator token header on `/api/decision` (constant-time check against `operator_token_file`) or the console session cookie; `decided_by` is gateway-configured on `/api/decision`.
- **Gateway → OpenBao:** mTLS with its own client certificate; the gateway holds paths, not secret values, in its config.
- **Gateway → signer:** Unix socket permissions + the signer's independent Redis check.
- **Gateway → target:** pinned SSH host key, throwaway certificate, single user `agent`.
- **Operator → audit:** every command and decision is journaled, hash-chained and periodically verified. Console policy/agent/host/blacklist views are read-only by design — changes are file config plus restart ([Decision 003](../decisions.md)).
