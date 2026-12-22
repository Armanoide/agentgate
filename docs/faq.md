# FAQ

**Why is the default grant TTL 5 minutes?**
An approval covers a short burst of repetitions on one exact scope — (agent, family, host) — so the operator is not pinged for every retry of the same operation. The grant still expires on its own (Redis native TTL), so a forgotten approval cannot outlive the task it was meant to cover. The TTL is set when the grant is placed and bound into the signer's signature; a shifted TTL does not verify. Both TTLs are config knobs — `grant_ttl_secs` and `request_ttl_secs`, 300 s each by default.

**Why one grant per host?**
A grant covers exactly one (agent, family, host) triple and never leaks to another agent, family or host. Approving `docker restart` on host1 says nothing about host2 — least privilege is the default shape, not an opt-in. The approval request has the same granularity, so what you approve is exactly what runs.

**Why does approval expire?**
Two clocks, two jobs. An open **approval request** lives 5 minutes: a stale ask describes a command nobody is waiting for anymore, so approving it later would be rubber-stamping the past — the operator's approve on an expired request is refused and journaled as `expired`. The resulting **grant** lives 5 minutes: the permission to execute repeats until it lapses. A rotated host key also invalidates open requests for that host immediately.

**Why are refused commands never approvable?**
Forbidden patterns (`rm -rf /`, `mkfs` on a disk, sshd lockout, audit destruction…) and blacklisted families are refused **before any approval request exists** — exit 6, definitive. The point is a floor the operator cannot be talked past, even by their own fatigue: approval can only ever widen what runs within policy, never below the floor.

**Who approves?**
The operator — a human at a terminal (`agentgate approve <request-id>` / `agentgate deny <request-id> --reason "…"`, which POST `/api/decision` to the gateway), in the MCP approval form, or in the web console (session-authenticated `/api/console/decide`). Terminal and MCP fronts send the operator token (`$AGENTGATE_OPERATOR_TOKEN_FILE`) as `X-Operator-Token`; the gateway checks it in constant time and journals its configured `operator_name` as `decided_by`, overriding the body's `$USER` claim. Without a configured token file every `/api/decision` call is refused (`operator authentication not configured`). There is no automated approver: `auto_grant` in the journal means "a valid grant already existed", never "a host said yes". The token is a shared secret, not a per-operator credential — a holder of both the agent key and the token can decide; per-operator identity is still open work (ticket 26, [Decision 001](decisions.md)).

**Is the web console available?**
Yes — implemented. The gateway serves the SPA at `/`; the operator signs up once (first account = bootstrap, then registration closes), logs in with an HttpOnly session cookie, and approves/denies from the queue. It also shows grants, history/audit, agents and status. The terminal CLI and MCP approval form remain available.

**Can I search or sort the queue, or approve several requests at once?**
The queue supports client-side search (agent, command, target host), an All/LSafe/LReview/LDanger level filter, and sortable Agent/Command/Risk/Age column headers; the server list endpoint is unchanged ([Decision 006](decisions.md)). Bulk approve/deny is deliberately not offered — every decision is its own journaled row with the operator's identity, so acting on several at once would multiply the blast radius without per-item review. Approval has no free-text motif (the grant is the record); denial keeps an optional reason.

**How long does a console session last?**
The session cookie has a sliding 1 h TTL renewed on each authenticated console request (the cookie itself is refreshed on renewal), with a 12 h absolute cap — after 12 h the operator logs in again. An idle open SSE stream does not renew the session ([Decision 004](decisions.md)). The console's Account settings let the operator change the password (every session is signed out and a fresh session cookie is minted for the caller; attempts are throttled like login), log out all sessions, and list active sessions by creation time and current marker ([Decision 005](decisions.md)).

**How do I recover the operator account?**
There is no self-service recovery (no email channel) and registration stays closed behind the first account. An operator with host/DB access resets directly in Postgres: delete the `users` row (bootstrap reopens and the next signup becomes the operator) or update `password_hash` with a fresh argon2id hash ([Decision 005](decisions.md)).

**Can an agent just sign its own approval?**
No. Its signature alone does not unlock execution: LReview/LDanger requires a grant in Redis, the separate signer process re-checks that store itself before signing, and `/api/decision` requires the operator token (`X-Operator-Token`) in addition to the agent key's signature — an agent key holder without the token cannot place a grant. `decided_by` is the gateway's configured `operator_name`, never a body claim. The remaining caveat is that the token is shared: whoever holds both the agent key and the operator token can decide (per-operator identity remains open work — ticket 26, [Decision 001](decisions.md)).

**What does the agent see while waiting?**
`[waiting approval a7f2-9c3d]` on stdout, then the client polls until the operator resolves: approved → the command executes and its output comes back; denied → `[approval declined]`, exit 6; unanswered → `[approval request expired]`, exit 7 — resubmit to ask again.

**Why two binaries?**
Separation of powers. `agentgate` is the gateway, client and operator CLI; `agentgate-signer` runs as a different Unix user with the only signing key. Compromising the gateway stops service but cannot mint an approval signature.
