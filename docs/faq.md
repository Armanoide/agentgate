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
The operator — a human at a terminal (`agentgate approve <request-id>` / `agentgate deny <request-id> --reason "…"`, which POST `/api/decision` to the gateway) or in the MCP approval form. The decision is journaled under `$USER`; both fronts refuse to decide without an operator identity. There is no automated approver: `auto_grant` in the journal means "a valid grant already existed", never "a host said yes". Caveat, honestly: `/api/decision` authenticates the host (the agent key's signature under `agentgate-decision`), not the human — `$USER` is self-reported, so a holder of that host's key can decide under any name. A hard per-operator identity boundary is open work.

**Is the web console available?**
No — planned, not implemented. Today the approval paths are the terminal CLI and the MCP approval form above; both POST `/api/decision` to the gateway.

**Can an agent just sign its own approval?**
No. The agent's signature proves identity only; it unlocks nothing. Execution of LReview/LDanger requires a grant in Redis, and the separate signer process re-checks that store itself before signing — neither the agent nor the gateway holds the approval key.

**What does the agent see while waiting?**
`[waiting approval a7f2-9c3d]` on stdout, then the client polls until the operator resolves: approved → the command executes and its output comes back; denied → `[approval declined]`, exit 6; unanswered → `[approval request expired]`, exit 7 — resubmit to ask again.

**Why two binaries?**
Separation of powers. `agentgate` is the gateway, client and operator CLI; `agentgate-signer` runs as a different Unix user with the only signing key. Compromising the gateway stops service but cannot mint an approval signature.
