# Gateway configuration (`gateway.toml`)

Reference for the file read by `agentgate serve`. The tracked, commented example is [`config/gateway.example.toml`](../../config/gateway.example.toml) — copy it and adjust.

**Config path resolution:** `--config <path>` wins, then `$AGENTGATE_CONFIG`, then the default `/etc/agentgate/gateway.toml`. An empty value counts as unset and falls through.

**Strict parsing:** unknown keys are rejected — a typo in a key name fails the boot instead of being silently ignored.

## Required keys (no default)

| Key | Type | Validation |
|---|---|---|
| `listen` | string `host:port` | Parsed as a socket address at boot. |
| `bao_addr` | string URL | OpenBao address (e.g. `https://127.0.0.1:8200`). |
| `postgres_addr` | string `host:port` | Postgres 16 journal. |
| `redis_addr` | string `host:port` | Grants + approval requests. |
| `signer_socket` | path | Unix socket of `agentgate-signer`. |

## TLS (optional)

| Key | Type | Validation |
|---|---|---|
| `tls_cert` | path | When set **with** `tls_key`, the agent API serves TLS. Path, not secret. |
| `tls_key` | path | Same rule as `tls_cert`. |

Both absent → the agent API serves plain HTTP — trusted LAN only, nothing else. Exactly one set → the boot aborts (fail-closed: half a TLS config is refused).

## Credentials provider

| Key | Type | Default | Validation |
|---|---|---|---|
| `creds_provider` | string | `"openbao"` | One of `openbao`, `local`, `bitwarden`, `infisical`. **Only `openbao` is implemented** — the others parse but refuse at construction. |
| `ssh_cert_ttl_secs` | integer | `600` | Throwaway SSH cert validity (10 min). Must stay ≤ the OpenBao role's `max_ttl` — a longer TTL fails every signature with a 400. |
| `grant_ttl_secs` | integer | `300` | Lifetime of a grant placed on a successful approval. Must be in `1..=3600` (the store safety TTL). |
| `request_ttl_secs` | integer | `300` | Lifetime of an open approval request. Must be in `1..=3600` — the store's safety TTL: an honest `expires_at` beyond it would vanish before the payload lapses. |
| `bao_ssh_sign_role` | string | `"ai-agent-role"` | Role on the OpenBao SSH CA sign endpoint (`/v1/ssh/sign/<role>`). |
| `bao_client_cert` | path | unset | mTLS client certificate of the gateway's vault identity. Path, not secret value. Mandatory for the `openbao` provider. |
| `bao_client_key` | path | unset | Private key of that client cert. Path, not value. Mandatory for `openbao`. |
| `bao_ca_cert` | path | unset | CA verifying the OpenBao server certificate — the only trust anchor (system roots are disabled for this client). Mandatory for `openbao`. |

No secret values ever appear in this file — the three `bao_*` keys are filesystem paths.

## Operator authentication (`/api/decision`)

| Key | Type | Default | Validation / behavior |
|---|---|---|---|
| `operator_token_file` | path | unset | File holding the operator token expected in `X-Operator-Token` on `/api/decision` — a path, not the value. Absent, unreadable or empty refuses every decision with `operator authentication not configured` (fail-closed). |
| `operator_name` | string | `"operator"` | Identity journaled as `decided_by` on `/api/decision`. The gateway overrides the signed body's `decided_by` with this value. |

The console's `/api/console/decide` remains session-authenticated and journals the session username instead. Operator fronts (CLI `approve`/`deny`, `agentgate-mcp`) read the token from `$AGENTGATE_OPERATOR_TOKEN_FILE`. See [Decision 001](../decisions.md).

## Policy knobs

| Key | Type | Default | Validation / behavior |
|---|---|---|---|
| `blacklist` | array of strings | `[]` | Family-level hard refusals (e.g. `["shutdown", "reboot", "kill"]`). Exact match on the normalized family. Refused directly — **never approvable**, even with a grant. |
| `enforce_allowed_families` | bool | `false` | `false`: any command family is allowed for a host listed in an agent's `allowed_hosts` (level gates still apply). `true`: only families listed in `allowed_families` pass. |

Policies, agents, hosts and blacklist are read-only in the console by design — edit this file and restart the gateway ([Decision 003](../decisions.md)).

## `[[agents]]` — the authorization matrix

One entry per agent; an empty matrix is valid (nothing is authorized). Revocation = remove the entry and restart.

| Key | Type | Required | Notes |
|---|---|---|---|
| `name` | string | yes | The identity policy and grants are scoped to. |
| `public_key` | string | yes | Registered OpenSSH Ed25519 public key. An unparsable key fails the whole boot — a gateway that cannot tell its agents apart must not start. |
| `allowed_hosts` | array of strings | default `[]` | Hosts this agent may target. Exact match on the `host` string (`host1` or `host1:2222`). |
| `allowed_families` | array of strings | default `[]` | Families this agent may run (e.g. `"docker restart"`). Enforced when `enforce_allowed_families = true`. |

## `[[hosts]]` — pinned target hosts

| Key | Type | Required | Notes |
|---|---|---|---|
| `host` | string | yes | `host` or `host:port`, matched exactly against the submitted target. |
| `host_key` | string | yes | Pinned host public key, **OpenSSH format**. The gateway refuses any other key at connect time, and the signer binds its signature to it. A host absent from this list can never be executed against, and an open approval for it cannot be approved. |

## Audit & alerts

| Key | Type | Default | Validation / behavior |
|---|---|---|---|
| `jobs_interval_secs` | integer | `3600` (absent) | Interval between hash-chain verifications; the first tick runs at startup. `0` disables the job. |
| `chain_state_file` | path | unset | Anchor file persisting the last-seen tip hash per table (`commands`, `decisions`), so tail deletion and full-chain rewrites are detected. Absent → anchor disabled (interior tampering is still detected). |
| `ntfy_url` | string URL | unset | ntfy base URL. |
| `ntfy_topic` | string | unset | Topic to publish breaches to. Validated: non-empty, letters/digits/`-`/`_`/`.` only. |
| `ntfy_user` | string | unset | Basic-auth user. |
| `ntfy_password_file` | path | unset | File holding the ntfy password — a path, not the value. |

Alerts fire only when **all four** `ntfy_*` keys are present; otherwise the job logs breaches and never sends.

## Example

See [`config/gateway.example.toml`](../../config/gateway.example.toml) for a complete, parseable file with every section populated.
