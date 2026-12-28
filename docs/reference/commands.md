# Command reference

Terse reference for `agentgate` (gateway daemon, client, operator approve/deny) and `agentgate-signer`, built by `cargo build --release`.

## `agentgate --version`

`agentgate -V` / `--V` / `--version` prints the build stamp and exits 0:

```text
agentgate <version> (commit <short-sha>, built <timestamp>)
```

`--verbose` before a subcommand prints the resolved target (`config:` for `serve`, `gateway:` and `agent key:` for `run`/`approve`/`deny`); alone it is a usage error (exit 2). A build without `.git` prints `unknown`.

## `agentgate serve [--config <path>]`

Boot the gateway. Config: `--config` → `$AGENTGATE_CONFIG` → `/etc/agentgate/gateway.toml`. Applies pending schema migrations at boot (idempotent; failure aborts with exit 1). TLS: both `tls_cert`/`tls_key` or neither (one aborts). Boot failure prints `gateway: <error>` and exits 1.

Same port serves `/api/console/*` JSON and the SPA from `/srv/agentgate/console` (absent: `/` answers `console unavailable`, static paths 404). Sessions slide 1 h, 12 h absolute cap, SSE revalidation does not renew; password change revokes every session, logout-all revokes all, sessions lists creation time + current flag without tokens.

- `GET /healthz` — unauthenticated: `200 {"status":"ok"}`.
- `GET /api/console/health` (session) — `version`, `uptime_sec`, `queue_depth` (`null` if unreachable), `dependencies` (`postgres`, `valkey`, `signer`, `openbao`: `"ok"`/`"error"`, 2 s probes).

## `agentgate run <command> <host> [--user <user>] [--gateway <url>] [--agent-key <path>] [--gateway-ca <path>]`

```sh
agentgate run "df -h" host1 \
  --gateway https://host2:8443 \
  --agent-key /home/agent1/identity_ed25519 \
  --gateway-ca /etc/agentgate/gateway-ca.pem
```

`--user` defaults to `agent`. Resolution per value: flag > env (`$AGENTGATE_GATEWAY_URL`, `$AGENTGATE_AGENT_KEY`, `$AGENTGATE_GATEWAY_CA`) > client config file (`gateway_url`, `agent_key`, `gateway_ca`; `--config` → `$AGENTGATE_CONFIG` → `~/.config/agentgate/config.toml`, Windows `%APPDATA%\agentgate\config.toml`). Missing URL or key: exit 2. Key must be owner-only Ed25519. `gateway_ca` applies to https:// only.

LReview/LDanger without a grant: `[waiting approval a7f2-9c3d]` (4+4 hex), then polls `/api/status` every 750 ms. `granted` → re-submit and execute (exit code = target's); `declined` → `[approval declined]`, exit 6; `expired` → `[approval request expired]`, exit 7.

## `agentgate approve <request-id> [--config <path>]`

Example: `agentgate approve a7f2-9c3d`.

POST `/api/decision`: the gateway resolves the id, guards the host pin, places a grant (agent, family, host) with `grant_ttl_secs` (default 5 min) and journals `operator_name`. Needs the agent signature and `X-Operator-Token` from `$AGENTGATE_OPERATOR_TOKEN_FILE`; `decided_by` comes from `$USER` (advisory; missing exit 2). The CLI never opens Redis or Postgres.

Output `approved`. Exactly one positional id (legacy `<agent> <family> <host>` form is gone). Refused/expired: `refused: <reason>` on stderr, exit 6. Store failure: `refused: backend error: <error>` + `warning: a grant may be live — check/revoke stores`, exit 9. Usage/config: exit 2.

## `agentgate deny <request-id> --reason <motif> [--config <path>]`

Example: `agentgate deny a7f2-9c3d --reason "not today"`.

POST `/api/decision`; journals the denial and closes the request. Same config, signing and operator token as approve. `--reason` is required (empty = exit 2). Output `denied: <motif>`. Exit 0 denied, 2 usage, 6 refused (including blank reason), 9 backend/connection failure.

## `agentgate policy show --host <host> [--gateway <url>] [--gateway-ca <path>]`

GET `/api/policy?host=<host>` with `X-Operator-Token` from `$AGENTGATE_OPERATOR_TOKEN_FILE`; prints the host's allowed operations, one per line. `--host` required (trimmed). Missing token/config/empty host: exit 2. Gateway refusal or connection failure: exit 9.

## `agentgate policy apply --host <host> [--file <path>] [--gateway <url>] [--gateway-ca <path>]`

Root only (non-root exit 2). Fetches the same policy, re-validates every line (`restart docker <name>` or `restart systemctl <unit>.service`), backs up an existing file to `/var/backups/agentgate/<name>.<ISO8601 UTC>`, then fsyncs a temp file and renames it over the target (default `/etc/agentgate/policy.conf`). Prints `wrote <path> (<n> operations)` and `backup <path>` when an old file existed. Exit 0 ok, 2 usage/root/token/config, 9 connection/write/invalid gateway operation.

## `agentgate setup [--dir <path>] [--force] [--image-tag <tag>]`

No root needed. Generates under `--dir` (default `.`): `.env` (`DOMAIN`, `TZ`, random hex `POSTGRES_PASSWORD`/`REDIS_PASSWORD`, `IMAGE_TAG` default: the release tag in `VERSION`) and `config/` (0700) with `operator.token` (32-byte random hex), `signer_ed25519` (Ed25519 OpenSSH key), `signer.toml` (matching `redis_password`, `socket_group = "agentgate-signer"`) and `gateway.toml` (production addresses, matching passwords, commented `[[agents]]`/`[[hosts]]`/`allowed_operations`/ntfy/TLS placeholders). Files are 0600; secrets are never printed. Existing files are refused without `--force`. Prints the written paths and next steps (signer user/install, certs, compose, target install, policy apply). Exit 0 ok, 2 usage/refusal/invalid tag, 9 write/keygen failure.

## `agentgate target install [--force]`

Root only (non-root exit 2). Installs the embedded templates from `prod/target/`: `/usr/local/libexec/agentgate-dispatch` (0755 root:root), `/etc/sudoers.d/agentgate` (0440 root:root, validated with `visudo -cf` before any write) and `/etc/agentgate/policy.conf` (0644 root, comment-only template). Parent dirs are created 0755 root; writes are atomic temp+rename. Existing dispatcher or sudoers is refused without `--force`; an existing policy is kept unless `--force`. Prints each installed/kept path and `next: agentgate policy apply --host <host>`. Exit 0 ok, 2 root/refusal, 9 visudo/write failure.

## `agentgate identity <agent|host> <name> [--force]`

Examples: `agentgate identity agent agent1`, `agentgate identity host host2`.

`identity agent <name>` generates an Ed25519 key and writes `~/.config/agentgate/keys/<name>` (`0600`; Windows `%APPDATA%\agentgate\keys\`) plus `<name>.pub` (`0644`), printing the key path and `[[agents]]` snippet. Existing key refused (exit 2); `--force` rewrites it and warns registration is stale. `identity host <host>` prints `ssh-keyscan` steps and the `[[hosts]]` snippet — no generation, no probe. Nothing is auto-registered. Exit 0 ok, 2 usage, 9 I/O failure.

## `agentgate-signer`

Example: `agentgate-signer /etc/agentgate/signer.toml`.

Config path is the first argument, else `$AGENTGATE_CONFIG`; neither prints usage and exits 2. `agentgate-signer --healthcheck <socket-path>` connects to the socket (2 s) and exits 0/1; loads no keys. Boot prints `agentgate-signer serving <socket path>`. Socket mode `0600`, or `0660` with `socket_group`; an unreadable key aborts before the bind.

## Environment

| Variable | Used by | Purpose |
|---|---|---|
| `AGENTGATE_CONFIG` | `serve`, signer, client commands | Gateway/signer config path (signer has no default), or client config path (else `~/.config/agentgate/config.toml`, Windows `%APPDATA%\agentgate\config.toml`). |
| `AGENTGATE_GATEWAY_URL` | `run`, `approve`, `deny`, `policy`, `agentgate-mcp` | Gateway URL fallback. |
| `AGENTGATE_AGENT_KEY` | `run`, `approve`, `deny`, `agentgate-mcp` | Path to the agent's OpenSSH Ed25519 key. |
| `AGENTGATE_GATEWAY_CA` | `run`, `approve`, `deny`, `policy`, `agentgate-mcp` | Gateway CA PEM; https:// only, ignored with a warning on http://. |
| `AGENTGATE_OPERATOR_TOKEN_FILE` | `approve`, `deny`, `policy show`/`apply`, `agentgate-mcp` | Operator token file sent as `X-Operator-Token` (trimmed); missing/unreadable/empty exit 2. |
| `USER` | `approve`, `deny`, `agentgate-mcp` | Advisory `decided_by`; missing or empty exits 2. |

## Exit codes

| Code | Meaning | Where |
|---|---|---|
| `0` | ok — executed, approved or denied | all |
| `1` | gateway boot failure, signer healthcheck failure | `serve`, `agentgate-signer --healthcheck` |
| `2` | usage — bad arguments, missing config/URL/key/token file/operator identity | all |
| `6` | refused — policy, no/expired request, host-key mismatch, unpinned host | `run`, `approve`, `deny` |
| `7` | approval required — pending, or pending request expired | `run` only |
| `9` | backend failure — stores, signer, SSH/connection error | all |

`run` returns the target command's own exit code once executed; `6`, `7` and `9` are gateway answers.
