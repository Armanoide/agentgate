# AgentGate documentation

AgentGate is an SSH gateway for AI agents with human approval: agents sign commands, the gateway classifies them (LSafe / LReview / LDanger), checks policy, and either executes them with throwaway SSH credentials or opens an approval request.

**Status:** alpha, not production-ready. Implemented: gateway, signer, client, terminal approve/deny, web console, hash-chained audit. Not implemented: high availability.

- [Getting started](guide/getting-started.md) — build, configure, boot, run and approve a command.
- [Production deployment](guide/production.md) — node2 stack, signer unit, watchdog, gates and rollback.
- [Architecture](architecture.md) — crates, ports and adapters, signer flow, audit chain.
- [Gateway configuration](configuration/gateway.md) — `gateway.toml` keys, defaults, validation.
- [Signer configuration](configuration/signer.md) — `signer.toml` keys.
- [Command reference](reference/commands.md) — terse examples for every command.
- [Threat model](../THREAT_MODEL.md) — guarantees and non-guarantees.
- [FAQ](faq.md) — grants, approvals, scope, console.
- Docker image: `armanoide/agentgate:latest` (gateway binaries, multi-arch).
- [License](../LICENSE) — MIT.
