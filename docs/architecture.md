# Architecture

An agent POSTs a signed command to the gateway. The gateway classifies and authorizes it, then executes over SSH with a throwaway certificate. A human approves writes, and a separate signer enforces grants.

## Request flow

1. **Submit** — `POST /api/command` with JSON `{command, host, user, ts}`, signed by the agent's Ed25519 key (`X-Agent-Signature`, sshsig namespace `agentgate-auth`). TLS when configured, plain HTTP otherwise (trusted LAN only). `ts` must be within 300 s of the gateway clock.
2. **Classify** — pure, fail-closed logic maps the command to LSafe / LReview / LDanger and an operation family (`docker restart`, not `docker`). Only known reads reach LSafe; writes, unknown verbs and shell constructs (`|`, `;`, `&`, `$()`, redirection) land on LDanger.
3. **Policy** — forbidden patterns and the family blacklist refuse outright (exit 6), before any approval request. The agent matrix checks (agent, host, family). LSafe executes; LReview/LDanger need a grant or open an approval request (exit 7). The agents' `allowed_operations` for a host are served on `GET /api/policy` (operator token) and written to the target's `/etc/agentgate/policy.conf` by `agentgate policy apply`.
4. **Approve** — terminal (`agentgate approve <id>`), MCP form or console. Terminal/MCP POST `/api/decision` with the agent signature and `X-Operator-Token` from `$AGENTGATE_OPERATOR_TOKEN_FILE`; the gateway journals its configured `operator_name`. Approval places a grant for (agent, family, host), 5-minute TTL, in Redis. The console's `/api/console/decide` uses the session identity instead.
5. **Execute** — the gateway gets an OpenBao-signed SSH certificate (10-minute TTL) and connects as user `agent` to the pinned host key. Output and journaled `command_raw` are redacted.

## Crates

- `domain` — pure logic, zero I/O: command model, levels, exit codes, classification, forbidden patterns, policy, grant matching, hash chain, redaction, config types, wire contract.
- `application` — use-cases and eight port traits: submit flow, approve/deny flows, console accounts and sessions.
- `gateway` — HTTP/TLS front (`/api/command`, `/api/status`, `/api/decision`, `/api/policy`, `/api/console/*`, SPA at `/`), signature auth, OpenBao creds, SSH executor, signer client, verification job.
- `stores` — Postgres 16 journal (`commands`, `decisions`, hash-chained) and `users`; Redis grants, approval requests and sessions.
- `signer` — separate binary under its own Unix user, serves a Unix socket, signs only with a valid grant in Redis.
- `client` — agent library behind `agentgate run`: sign, POST, poll, wait, exit codes; config resolution flag > env > file. `cli` — `agentgate` binary dispatching `serve` / `run` / `approve` / `deny` / `policy show|apply` / `identity`. `mcp` — MCP server over stdio exposing the `run` tool.
- `memory` — in-memory adapters for tests and the `fake-backend` demo feature. `fixtures` — typed test fixtures (dev only).

Ports: `CredsProvider` (OpenBao only; `local`, `bitwarden`, `infisical` parse but refuse at construction), `GrantStore` (key `agentgate:grant:<agent>:<family>:<host>`), `ApprovalStore` (5-min TTL, one per scope), `LogStore`, `UserStore`/`SessionStore` (`agentgate:session:<token>`, sliding 1 h TTL, 12 h cap), `SignerClient`, `TargetExecutor` (SSH, user `agent`, pinned host key).

## Signer

The gateway holds no signing key. It sends `{agent, family, target_host, host_key, command_raw}` as one JSON line over the Unix socket. The signer re-checks the grant directly in Redis (`PTTL` + `GET`, fresh connection), then signs a canonical versioned payload (`agentgate-sign:v1`, including the grant's remaining TTL). Without a valid grant it refuses. Socket mode is `0600`, or `0660` with a shared group; the key file must be `0600`.

## Audit chain

Every journal row stores `prev_hash` and `hash = SHA-256(prev_hash ‖ canonical(row))`. A background job (default every 3600 s; `jobs_interval_secs = 0` disables) recomputes both chains and reports the first lying row. `chain_state_file` anchors the last-seen tip per table to catch tail deletion or full rewrites. Breaches publish an ntfy alert when all four `ntfy_*` keys are configured. The job is read-only and off the authorization path.

## Trust boundaries

Agent → gateway: Ed25519 signature + 300 s window. Operator → gateway: operator token or console session cookie. Gateway → OpenBao: mTLS. Gateway → signer: socket permissions + independent Redis check. Gateway → target: pinned host key, throwaway certificate, user `agent`. Audit: every command and decision is hash-chained and periodically verified; console policy/agent/host/blacklist views are read-only.
