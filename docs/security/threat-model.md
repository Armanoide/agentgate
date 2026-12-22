# Threat model

What AgentGate guarantees, and — just as important — what it does not. Everything below is derived from the implemented behavior; anything planned is marked as such.

## Guarantees

**Fail-closed classification.** Only a built-in table of *known reads* can reach LSafe. Every write, every unknown verb, every ambiguous shell construct (`|`, `;`, `&`, backticks, `$()`, redirections) lands on LDanger and needs approval. A compound command collapses to a family that matches no allowlist entry, so it can never inherit a grant.

**Hard refusals are definitive.** Forbidden patterns (disk destruction, mass deletion, fork bombs, sshd/firewall lockout, privilege tampering, audit destruction, gateway self-defense) and blacklisted families are refused with exit 6 **before any approval request exists** — they cannot be approved, not even by an operator. Patterns see through wrappers (`sudo`, `env VAR=…`, `time`, `nice`, `sh -c '…'`, `trap`); a matching pattern with an explicit dry-run flag downgrades to approval, never to auto-execution.

**A signature proves identity, never approval.** The agent's Ed25519 signature over the request body authenticates *who*; it unlocks nothing. A forged or simulated signature changes no policy outcome.

**The signer is separate and cannot be bypassed from the gateway.** The gateway holds no signing key. It asks over a Unix socket; the signer independently re-checks the grant in Redis (`PTTL` + `GET`, exact scope match) and only then signs Ed25519 over a canonical, versioned payload bound to the pinned host key and the grant's remaining TTL. A compromised gateway can stop serving — it cannot mint an approval signature.

**Grants are exact and expiring.** A grant covers exactly one (agent, family, host) scope — it never leaks to another agent, family or host. Default lifetime 5 minutes; Redis native TTL.

**Approval requests expire.** An open request lives 5 minutes; approving a stale request is refused and journaled as expired. A rotated host key invalidates open requests for that host. An approved id dies with its request — no double approval.

**Throwaway SSH credentials, 10-minute TTL.** The gateway generates an ephemeral keypair in memory per execution and has the OpenBao SSH CA certify it for the single user `agent`. No keys at rest; the private key never touches disk. The gateway's own vault identity is mTLS, and its config holds paths, not secret values.

**Pinned host keys.** The gateway trusts exactly one key per target — the pinned OpenSSH key in config. A different key (even a CA-signed certificate wrapping the same subject) refuses the connection; a host with no pin can never be executed against.

**Replay window.** The signed body embeds a timestamp; anything older or newer than 300 seconds is refused.

**Decisions need an operator token.** `/api/decision` checks the agent signature for transport/replay authenticity and then requires `X-Operator-Token`, compared in constant time against `operator_token_file` (absent/unreadable/empty file refuses fail-closed). On success the gateway journals its configured `operator_name` as `decided_by`, overriding the signed body; the console's `/api/console/decide` is session-authenticated instead ([Decision 001](../decisions.md)).

**Tamper-evident audit.** Every command and decision row is hash-chained (SHA-256 over the previous row's hash plus canonical content). A periodic job recomputes both chains, locates the first lying row (modified / inserted / deleted), can anchor the tip in a state file to catch tail deletion, and alerts over ntfy when configured. The job is read-only and off the authorization path.

**Centralized journal.** Every attempt — executed, pending, refused, denied — lands in Postgres before or as its outcome is returned.

## Non-guarantees

- **Classification is a heuristic, fail-closed — not perfectly complete.** It reads command text only: no cwd, no expanded variables, no decoded payloads. A novel read that happens to be safe may demand approval; the reverse (a dangerous command slipping to LSafe) is structurally excluded by the known-read table, but the blacklist and target-side sudoers close the remaining gaps.
- **LSafe is auto-execution.** Approved-by-policy means no human sees the individual command. The audit trail records it after the fact.
- **Single gateway — no high availability.** If the gateway, Redis or Postgres is down, nothing runs. There is no clustering, failover or queueing.
- **The web console's HTTP hardening is partial.** The SPA is served at `/` and authenticated by an HttpOnly, SameSite=Lax session cookie (sliding 1 h TTL renewed on authenticated console requests with the cookie refreshed on renewal, 12 h absolute cap after which re-login is required; SSE revalidation does not renew — [Decision 004](../decisions.md)). Console POSTs check `Origin` against `Host`/`:authority` and refuse cross-origin requests (requests without `Origin` pass); login locks a username after 5 failures in a 5-minute window (in-memory per process — resets on restart, no cross-gateway sharing; the map is capped at 1024 entries with oldest eviction, so flooding distinct usernames can evict a lockout and cycling usernames allows 5 attempts each; an attacker who knows the operator username can deny login for the window — accepted alpha limits), and password-change attempts share the same 5-failure/5-minute throttle under `password:<username>`; responses carry CSP (including the inline theme script hash), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and HSTS under TLS. The operator token is a shared secret, not a per-operator credential — a holder of both the agent key and the token can decide; rotation is manual (per-operator identity remains open work — ticket 26).
- **Single-operator account, no self-service recovery.** Registration closes behind the first account by design (the `users` table allows multiple rows for future multi-operator work). Password change (new session token minted, old and other sessions revoked), logout-all and session listing exist in the console, but there is no email or self-service recovery: an operator with host/DB access resets by deleting the user row (bootstrap reopens) or updating `password_hash` ([Decision 005](../decisions.md)).
- **Postgres trust auth today.** The journal connects with local trust authentication (no password) — a sandbox shape, not a hardened production posture.
- **Redaction covers obvious secrets, not everything.** PEM key blocks, GitHub/Slack token shapes, `Authorization: Bearer` headers and `password=`/`token=` pairs are masked in output and in the journaled/queued `command_raw` (classification and execution still use the raw command); arbitrary secrets in ordinary text are not detected ([Decision 002](../decisions.md)).
- **The signer's socket has no read timeout.** A silent local client can pin a task; the socket is permission-guarded, so the exposure is local.
- **Operator identity is shared-token based.** Terminal/MCP decisions prove possession of the operator token; `$USER` is advisory only and the gateway journals its configured `operator_name`. Console decisions trust the logged-in session.
