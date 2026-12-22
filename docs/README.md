# AgentGate documentation

AgentGate is an SSH gateway for AI agents with human approval. An agent submits a command to the gateway over TLS with an Ed25519 signature; the gateway classifies it (LSafe / LReview / LDanger), evaluates policy, and either executes it through SSH with throwaway credentials or creates an approval request for the operator to resolve.

## Status

**Alpha — not production-ready.** Implemented: gateway, signer, client, terminal approve/deny, web console (operator account, queue approve/deny, grants, history/audit, agents, status), hash-chain audit. Planned, not implemented: high availability.

## Where to start

- [Quickstart](guide/quickstart.md) — build, configure, boot, run your first command, approve it.

## Reference

- [Architecture overview](architecture/overview.md) — how the crates, ports & adapters, signer and audit chain fit together.
- [Gateway configuration](configuration/gateway.md) — every `gateway.toml` key, with defaults and validation rules.
- [Signer configuration](configuration/signer.md) — every `signer.toml` key.
- [Threat model](security/threat-model.md) — what AgentGate guarantees, and what it does not.
- [Decisions](decisions.md) — recorded design decisions (operator identity on `/api/decision`, `command_raw` redaction, read-only console configuration).
- [FAQ](faq.md) — common questions about grants, approvals and scope.
- [Command reference (tldr)](commands.md) — terse examples for every command.
- Docker image — `armanoide/agentgate:latest` (gateway + signer, multi-arch).
- [License](../LICENSE) — MIT.

## Feature map

| Area | State | Where |
|---|---|---|
| Command classification (LSafe/LReview/LDanger, fail-closed) | implemented | `crates/domain` |
| Policy: forbidden patterns, blacklist, agent matrix | implemented | `crates/domain` |
| HTTPS API (`POST /api/command`, `POST /api/status`, `POST /api/decision`) | implemented | `crates/gateway` |
| Throwaway SSH certs via OpenBao (10 min) | implemented | `crates/gateway` |
| SSH execution with pinned host keys | implemented | `crates/gateway` |
| Grant + approval storage (Redis) | implemented | `crates/stores` |
| Hash-chained journal (Postgres 16) | implemented | `crates/stores` |
| Separate signer over Unix socket | implemented | `crates/signer` |
| Agent client with approval wait | implemented | `crates/client` |
| Terminal approve/deny | implemented | `crates/cli` |
| Output and `command_raw` redaction (keys, tokens, bearer headers, password pairs) | implemented | `crates/domain` |
| ntfy alerts on audit tampering | implemented | `crates/gateway` |
| Web console | implemented | `crates/gateway` (console) + `web/` |
| Console policies/agents/hosts/blacklist | read-only by design — config file + restart ([Decision 003](decisions.md)) | `gateway.toml` + `web/` |
| Alternative creds providers (local, Bitwarden, Infisical) | parse in config, refuse at boot | `crates/domain` |
