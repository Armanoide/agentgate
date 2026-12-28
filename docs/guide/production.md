# Production deployment (node2)

Templates live in [`prod/`](../../prod/README.md): 3 Docker services (`postgres`, `valkey`, `gateway`) and the signer as a host systemd unit under the dedicated `agentgate-signer` user. Real `.env`, `config/`, `data/`, `run/` are gitignored. The required files under `prod/config/` — `gateway.toml`, `vault-client.crt`, `vault-client.key`, `client-ca.pem`, `operator.token` — must exist before `docker compose up`: a missing bind source makes Docker create a directory. Optional: `gateway.crt`/`gateway.key` (TLS) and `ntfy.pass` (gateway ntfy alerts); the template does not mount them — when you enable one of those features, add the matching bind mount to `docker-compose.yaml`.

## Gates

- **OpenBao** — cert identity `agentgate` (policy `ai-agent-sign`, no `bound_cidrs` — LAN-only vault); mTLS listener reachable as `https://mtls.vault.ia.armanoide.net` (no port) — DNS `mtls.vault.ia.armanoide.net` → NAS, Traefik TCP passthrough TLS/SNI on 443 → `node2.home:3021`; listener cert SANs include `vault.ia.armanoide.net` + `mtls.vault.ia.armanoide.net` (restart OpenBao → re-seal → unseal); `vault-client.crt`, `vault-client.key`, `client-ca.pem` in `config/`.
- **Traefik (NAS)** — route `agentgate.armanoide.net` → `node2.home:3022` + `ipAllowList` (Norbert). The gateway is published only on `10.0.10.6:3022` (node2 LAN IP); node2 firewall must restrict 3022 to the NAS (Traefik) and node2 itself (watchdog/health checks) using a `DOCKER-USER`/nftables rule (Docker-published ports bypass ufw `PREROUTING`), so LAN clients cannot bypass Traefik `ipAllowList` — no direct LAN access once enforced.
- **DNS** — `agentgate.armanoide.net` root record.
- **ntfy** — write-only user + topic; password file at `config/ntfy.pass` (gateway alerts) and `/etc/agentgate/ntfy.netrc` (watchdog, 0600). The watchdog netrc is required: if it is missing/unreadable, `notify` fails loudly on stderr and the watchdog exits non-zero.
- **Targets** — user `agent` + root-owned static dispatcher `/usr/local/libexec/agentgate-dispatch` validating its single operation line against root-owned `/etc/agentgate/policy.conf` (`restart docker <name>` or `restart systemctl <unit>.service`, one per line), then `exec` docker/systemctl; fixed sudoers `/etc/sudoers.d/agentgate` allows only the dispatcher (`agent ALL=(root) NOPASSWD: /usr/local/libexec/agentgate-dispatch *`) with sudo logging (`logfile=/var/log/sudo-agent.log, log_input, log_output`); no `docker` group. The gateway's `allowed_operations` is the central source of truth: `agentgate policy show --host <host>` prints the host's union, `agentgate policy apply --host <host>` (root) fetches it and atomically writes `/etc/agentgate/policy.conf`, backing up the old file to `/var/backups/agentgate/policy.conf.<ISO8601>`.
- **Signer** — dedicated `agentgate-signer` user/group; host `/etc/agentgate/signer.toml` and `signer_ed25519` (0600, owned by signer).
- **Postgres** — fresh `data/postgres` volume; **operator** — bootstrap first console account.

## Steps

1. **Signer binary** — extract from the pinned image (`docker run --rm --entrypoint cat armanoide/agentgate:${IMAGE_TAG:-0.1.0-alpha.8} /usr/local/bin/agentgate-signer > /usr/local/bin/agentgate-signer`, `chmod 0755`) or build `cargo build --release --locked --bin agentgate-signer`.
2. **Signer host** — `useradd --system --user-group --no-create-home --shell /usr/sbin/nologin agentgate-signer`; `install -d -m 0750 -o root -g agentgate-signer /etc/agentgate`; `install -m 0755 agentgate-signer /usr/local/bin/agentgate-signer`; install `/etc/agentgate/signer.toml` (`install -m 0640 -o root -g agentgate-signer`) with `socket_path = "/run/agentgate/signer.sock"`, `redis_addr = "127.0.0.1:6379"`, `redis_password` matching `REDIS_PASSWORD` in `.env`, `socket_group = "agentgate-signer"`, `key_path = "/etc/agentgate/signer_ed25519"`; install the key `0600` owned by `agentgate-signer`; install `prod/signer/agentgate-signer.service` to `/etc/systemd/system/`; `systemctl daemon-reload && systemctl enable --now agentgate-signer`.
3. **Deploy directory** — copy `prod/` to `/home/norbert/docker/agentgate/prod`; copy `.env.example` → `.env` (secrets + optional `IMAGE_TAG`); create `prod/config/` files before `up`:
   - `gateway.toml` — `listen = "0.0.0.0:8443"` (published as `10.0.10.6:3022:8443`; network `agentgate` uses fixed subnet `10.200.0.0/24`), `bao_addr = "https://mtls.vault.ia.armanoide.net"` (mTLS listener via NAS Traefik, no port) with `bao_client_cert = "/etc/agentgate/vault-client.crt"`, `bao_client_key = "/etc/agentgate/vault-client.key"`, `bao_ca_cert = "/etc/agentgate/client-ca.pem"`, `postgres_addr = "postgres:5432"` + `postgres_password` matching `POSTGRES_PASSWORD` in `.env`, `redis_addr = "valkey:6379"` + `redis_password` matching `REDIS_PASSWORD` in `.env`, `signer_socket = "/run/agentgate/signer.sock"`, `tls_cert`/`tls_key` optional (both or neither), `operator_token_file = "/etc/agentgate/operator.token"`, `[[agents]]`/`[[hosts]]` (agent `allowed_families = ["agentgate-dispatch", "df"]` and `allowed_operations = ["restart systemctl cron.service"]` — commands go through the static dispatcher under `sudo`; sudo commands are never LSafe, so they always need approval; write the host policy with `agentgate policy apply --host <host>`); ntfy alerts (optional): `ntfy_url = "https://notif.armanoide.net"`, `ntfy_topic = "agentgate"`, `ntfy_user`, `ntfy_password_file = "/etc/agentgate/ntfy.pass"`.
   - certs (required): `vault-client.crt`, `vault-client.key`, `client-ca.pem`; optional `gateway.crt`/`gateway.key` (TLS, add their compose mounts when enabled) and `ntfy.pass` (gateway ntfy alerts, add its compose mount when enabled).
   - `openssl rand -hex 32 > config/operator.token && chmod 600 config/operator.token` — must exist before `up` (the bind mount is `:ro`, missing source becomes a directory).
   - `ln -sfn /run/agentgate run`.
4. **Stack** — `docker compose -f docker-compose.yaml up -d`; wait healthy: `curl -fsS http://10.0.10.6:3022/healthz` (plain HTTP) or `curl -kfsS https://10.0.10.6:3022/healthz` (with TLS). Verify OpenBao cert login **from the gateway container** — see the Verify command below.
5. **Watchdog** — install `prod/watchdog/agentgate-watchdog.sh` to `/usr/local/bin/` (0755) and `prod/watchdog/agentgate-watchdog.service` + `agentgate-watchdog.timer` to `/etc/systemd/system/`; create `/etc/agentgate/ntfy.netrc` (`machine notif.armanoide.net login agentgate password <pass>`, chmod 600); `systemctl daemon-reload && systemctl enable --now agentgate-watchdog.timer`. Optional overrides in `/etc/agentgate/watchdog.env`.
6. **Operator** — open `https://agentgate.armanoide.net/` and create the first account (bootstrap); the operator token is already in `config/operator.token` for CLI/MCP approvals.

## Verify

```sh
curl -fsS http://10.0.10.6:3022/healthz      # plain HTTP
curl -kfsS https://10.0.10.6:3022/healthz    # TLS variant
docker compose -f /home/norbert/docker/agentgate/prod/docker-compose.yaml ps
# cert login: run inside the gateway container
docker compose -f /home/norbert/docker/agentgate/prod/docker-compose.yaml exec gateway \
  curl --cacert /etc/agentgate/client-ca.pem --cert /etc/agentgate/vault-client.crt \
       --key /etc/agentgate/vault-client.key -X POST https://mtls.vault.ia.armanoide.net/v1/auth/cert/login
systemctl status agentgate-signer agentgate-watchdog.timer
```

`${IMAGE_TAG}` defaults to `0.1.0-alpha.8` in `docker-compose.yaml`; override it in `prod/.env` and run compose from `prod/` (or pass `--env-file prod/.env`). Shell commands in the steps use the same default when `IMAGE_TAG` is unset.

## Rollback

- Stop automation first: `systemctl disable --now agentgate-watchdog.timer`, `systemctl stop agentgate-signer`.
- Restore the previous `.env`/`config/` or `IMAGE_TAG`, then `docker compose up -d gateway` (or `docker compose down`).
- `docker compose down` keeps `data/`; deleting `data/postgres` destroys the journal and requires a fresh bootstrap.
