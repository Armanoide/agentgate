# Gateway configuration (`gateway.toml`)

Reference for the file read by `agentgate serve`. Example: [`config/gateway.example.toml`](../../config/gateway.example.toml). Path: `--config <path>` → `$AGENTGATE_CONFIG` → `/etc/agentgate/gateway.toml` (empty counts as unset). Unknown keys are rejected at boot.

## Core keys

- `listen` — `host:port`, parsed as a socket address at boot.
- `bao_addr` — OpenBao URL (e.g. `https://127.0.0.1:8200`).
- `postgres_addr` — Postgres 16 journal, `host:port`.
- `postgres_password` — optional; absent = trust auth (sandbox shape). Percent-encoded automatically when building the connection URL.
- `redis_addr` — Redis `host:port` for grants and approval requests.
- `redis_password` — optional; absent = no AUTH. Same percent-encoding in the Redis connection URL.
- `signer_socket` — path to the `agentgate-signer` Unix socket.
- `tls_cert` / `tls_key` — optional paths: both set serves TLS; both absent serves plain HTTP (trusted LAN only); exactly one aborts the boot.

## Credentials

- `creds_provider` — default `"openbao"`; one of `openbao`, `local`, `bitwarden`, `infisical`. Only `openbao` is implemented; others parse but refuse at construction.
- `ssh_cert_ttl_secs` — default `600`; must stay ≤ the OpenBao role's `max_ttl` (a longer TTL fails signatures with 400).
- `grant_ttl_secs` — default `300`; grant lifetime after approval, `1..=3600`.
- `request_ttl_secs` — default `300`; open approval request lifetime, `1..=3600`.
- `bao_ssh_sign_role` — default `"ai-agent-role"`; role on `/v1/ssh/sign/<role>`.
- `bao_client_cert`, `bao_client_key`, `bao_ca_cert` — paths, not secrets; mandatory for `openbao`. `bao_ca_cert` is the only trust anchor (system roots disabled).

## Operator authentication (`/api/decision`, `/api/policy`)

- `operator_token_file` — path to the token expected in `X-Operator-Token`. Absent, unreadable or empty refuses every decision and policy request.
- `operator_name` — default `"operator"`; journaled as `decided_by`, overriding the signed body.

Console `/api/console/decide` is session-authenticated and journals the session username. CLI `approve`/`deny` and `agentgate-mcp` read the token from `$AGENTGATE_OPERATOR_TOKEN_FILE`.

## Policy

- `blacklist` — default `[]`; family-level hard refusals (e.g. `shutdown`, `reboot`, `kill`), exact match on normalized family; never approvable.
- `enforce_allowed_families` — default `false`; `false` allows any family on an allowed host (levels still gate), `true` only `allowed_families`.

Policy, agents, hosts and blacklist are read-only in the console — edit this file and restart.

## `[[agents]]`

- `name` — required; identity for policy and grants.
- `public_key` — required; OpenSSH Ed25519 public key. An unparsable key fails the boot.
- `allowed_hosts` — default `[]`; exact match on `host` (`host1` or `host1:2222`).
- `allowed_families` — default `[]`; enforced when `enforce_allowed_families = true`.
- `allowed_operations` — default `[]`; target dispatcher lines (`restart docker <name>` or `restart systemctl <unit>.service`), validated at boot. `GET /api/policy?host=<host>` returns the sorted union for that host; `agentgate policy apply` writes it to `/etc/agentgate/policy.conf`.

An empty matrix is valid (nothing authorized). Revocation = remove the entry and restart.

## `[[hosts]]`

- `host` — required; `host` or `host:port`, exact match.
- `host_key` — required; pinned OpenSSH public key. Other keys are refused at connect; an unpinned host can never execute or be approved.

## Audit & alerts

- `jobs_interval_secs` — default `3600`; hash-chain verification interval, first tick at startup, `0` disables.
- `chain_state_file` — unset; tip-hash anchor per table (`commands`, `decisions`), catches tail deletion and full rewrites.
- `ntfy_url`, `ntfy_topic`, `ntfy_user`, `ntfy_password_file` — unset; alerts fire only when all four are present. `ntfy_topic` is non-empty `[A-Za-z0-9._-]`; `ntfy_password_file` is a path.
