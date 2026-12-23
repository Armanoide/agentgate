# Threat model

What AgentGate guarantees and what it does not. Derived from implemented behavior.

## Guarantees

- **Fail-closed classification.** Only known reads reach LSafe. Writes, unknown verbs and shell constructs (`|`, `;`, `&`, backticks, `$()`, redirections) land on LDanger. A compound command matches no allowlist entry.
- **Hard refusals are definitive.** Forbidden patterns and blacklisted families refuse with exit 6 before any approval request; they cannot be approved. Patterns see through wrappers (`sudo`, `env`, `time`, `nice`, `sh -c`, `trap`); a dry-run flag downgrades to approval, never auto-execution.
- **Signature proves identity, not approval.** The Ed25519 signature authenticates the agent and unlocks nothing. Requests older or newer than 300 s are refused.
- **Signer is separate.** The gateway holds no signing key; it asks over a Unix socket. The signer re-checks the grant in Redis (`PTTL` + `GET`, exact scope) and signs a canonical versioned payload bound to the pinned host key and remaining TTL. A compromised gateway cannot mint an approval signature.
- **Grants and requests expire.** A grant is one (agent, family, host) scope, default 5 min, Redis native TTL. An open request lives 5 min; stale approvals are refused and journaled as expired; a rotated host key invalidates open requests; an approved id dies with its request.
- **Throwaway SSH credentials.** In-memory keypair certified by the OpenBao SSH CA for user `agent`, 10-minute TTL. Config holds paths, not secret values; the optional DB/Redis passwords are the exception (redacted in `Debug`). Gateway → OpenBao is mTLS.
- **Pinned host keys.** Exactly one pinned OpenSSH key per target; other keys and unpinned hosts are refused.
- **Decisions need an operator token.** `/api/decision` checks the agent signature and `X-Operator-Token` in constant time against `operator_token_file`; journals configured `operator_name`. Console decisions use the session.
- **Tamper-evident audit.** Every command and decision row is SHA-256 hash-chained; a periodic job recomputes chains, finds the first lying row, can anchor tips in `chain_state_file`, alerts over ntfy. Read-only, off the authorization path. Every attempt lands in Postgres.

## Non-guarantees

- **Classification is a heuristic.** Command text only (no cwd, variables, decoded payloads). A safe novel read may need approval; the blacklist and target sudoers close gaps.
- **LSafe is auto-execution.** No human sees the individual command; the audit trail records it after the fact.
- **Single gateway, no HA.** Gateway, Redis or Postgres down → nothing runs. No clustering or queueing.
- **Partial console hardening.** HttpOnly SameSite=Lax cookie (1 h sliding, 12 h cap; SSE does not renew). `Origin` checked on POSTs (absent passes). Login throttle 5 failures/5 min, in-memory (resets on restart, no cross-gateway sharing; username lockout can be abused, accepted alpha limits). CSP, nosniff, DENY framing, no-referrer, HSTS under TLS. Operator token is shared and rotated manually; per-operator identity open (ticket 26).
- **Single-operator account.** No self-service recovery; host/DB access resets via deleting the `users` row or updating `password_hash`.
- **Postgres trust auth today.** Local trust authentication, sandbox posture.
- **Redaction is partial.** PEM blocks, GitHub/Slack token shapes, Bearer headers, `password=`/`token=` pairs masked in output and journaled `command_raw`; arbitrary secrets not detected.
- **Signer socket has no read timeout.** A silent local client can pin a task; the socket is permission-guarded.
- **Operator identity is shared-token based.** `$USER` is advisory; console trusts the session.
- **Config file permissions are the operator's responsibility.** The gateway does not check the config file mode; the file holds private key paths and optional DB/Redis passwords.
