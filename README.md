# AgentGate

SSH gateway for AI agents with human approval. Every agent (harnessA, harnessB, …) runs commands on the homelab through one Rust binary on machineB: reads go straight through, writes wait for a human approval, and no agent ever holds a persistent secret.

- Agent identity = OpenBao mTLS client certificate (per agent)
- SSH access = throwaway certs signed on demand (10 min TTL, user `agent` only)
- Final arbiter = the deterministic jail on each target (unchanged, server-side)
- The gateway holds no secrets: it pipes each agent's own certificate into the OpenBao login

Project docs (vision, decisions, research) live in the Obsidian vault: `projects/AgentGate/`.
This repo is code + tracker only.

## Status

Cadré — spec à venir (Matt Pocock flow: `mp-to-spec` → `mp-to-tickets` → `mp-implement`).
