# Production deployment (node2)

Templates live in [`prod/`](../../prod/README.md): 3 Docker services (`postgres`, `valkey`, `gateway`) and the signer as a host systemd unit under the dedicated `agentgate-signer` user. Real `.env`, `config/`, `data/`, `run/` are gitignored. The files under `prod/config/` must exist before `docker compose up`: a missing bind source makes Docker create a directory.

## Gates

- **OpenBao** — cert identity `agentgate` (policy `ai-agent-sign`, `bound_cidrs` covering the gateway container's source address); mTLS listener reachable from the container (e.g. `https://10.0.10.6:3021`); `vault-client.crt`, `vault-client.key`, `client-ca.pem` in `config/`.
- **Traefik (NAS)** — route `agentgate.armanoide.net` → `node2.home:3022` + `ipAllowList` (Norbert).
- **DNS** — `agentgate.armanoide.net` root record.
- **ntfy** — write-only user + topic; password file at `config/ntfy.pass` (gateway alerts) and `/etc/agentgate/ntfy.netrc` (watchdog, 0600).
- **Targets** — user `agent` + bounded sudoers per target host.
- **Signer** — dedicated `agentgate-signer` user/group; host `/etc/agentgate/signer.toml` and `signer_ed25519` (0600, owned by signer).
- **Postgres** — fresh `data/postgres` volume; **operator** — bootstrap first console account.

## Steps

1. **Signer binary** — extract from the pinned image (`docker run --rm --entrypoint cat armanoide/agentgate:${IMAGE_TAG} /usr/local/bin/agentgate-signer > /usr/local/bin/agentgate-signer`, `chmod 0755`) or build `cargo build --release --locked --bin agentgate-signer`.
2. **Signer host** — `useradd --system --user-group --no-create-home --shell /usr/sbin/nologin agentgate-signer`; `install -d -m 0750 -o root -g agentgate-signer /etc/agentgate`; `install -m 0755 agentgate-signer /usr/local/bin/agentgate-signer`; install `/etc/agentgate/signer.toml` (`install -m 0640 -o root -g agentgate-signer`) with `socket_path = "/run/agentgate/signer.sock"`, `redis_addr = "127.0.0.1:6379"`, `redis_password` matching `REDIS_PASSWORD` in `.env`, `socket_group = "agentgate-signer"`, `key_path = "/etc/agentgate/signer_ed25519"`; install the key `0600` owned by `agentgate-signer`; install `prod/signer/agentgate-signer.service`; `systemctl daemon-reload && systemctl enable --now agentgate-signer`.
3. **Deploy directory** — copy `prod/` to `/home/norbert/docker/agentgate/prod`; copy `.env.example` → `.env` (secrets + optional `IMAGE_TAG`); create `prod/config/` files before `up`:
   - `gateway.toml` — `listen = "0.0.0.0:8443"` (published as `3022:8443`), `bao_addr = "https://10.0.10.6:3021"` (container-reachable mTLS listener), `postgres_addr = "postgres:5432"` + `postgres_password` matching `POSTGRES_PASSWORD` in `.env`, `redis_addr = "valkey:6379"` + `redis_password` matching `REDIS_PASSWORD` in `.env`, `signer_socket = "/run/agentgate/signer.sock"`, `tls_cert`/`tls_key` optional (both or neither), `operator_token_file = "/etc/agentgate/operator.token"`, `[[agents]]`/`[[hosts]]`.
   - certs: `vault-client.crt`, `vault-client.key`, `client-ca.pem`; optional `gateway.crt`/`gateway.key`; optional `ntfy.pass`.
   - `openssl rand -hex 32 > config/operator.token && chmod 600 config/operator.token` — must exist before `up` (the bind mount is `:ro`, missing source becomes a directory).
   - `ln -sfn /run/agentgate run`.
4. **Stack** — `docker compose -f docker-compose.yaml up -d`; wait healthy: `curl -fsS http://127.0.0.1:3022/healthz` (plain HTTP) or `curl -kfsS https://127.0.0.1:3022/healthz` (with TLS).
5. **Watchdog** — install `prod/watchdog/agentgate-watchdog.sh` to `/usr/local/bin/` (0755) and the service/timer units; create `/etc/agentgate/ntfy.netrc` (`machine notif.armanoide.net login agentgate password <pass>`, chmod 600); `systemctl daemon-reload && systemctl enable --now agentgate-watchdog.timer`. Optional overrides in `/etc/agentgate/watchdog.env`.
6. **Operator** — open `https://agentgate.armanoide.net/` and create the first account (bootstrap); the operator token is already in `config/operator.token` for CLI/MCP approvals.

## Verify

```sh
curl -fsS http://127.0.0.1:3022/healthz      # plain HTTP
curl -kfsS https://127.0.0.1:3022/healthz    # TLS variant
docker compose -f /home/norbert/docker/agentgate/prod/docker-compose.yaml ps
systemctl status agentgate-signer agentgate-watchdog.timer
```

`${IMAGE_TAG}` lives in `prod/.env`: run compose from `prod/` (or pass `--env-file prod/.env`), or export it first.

## Rollback

- Stop automation first: `systemctl disable --now agentgate-watchdog.timer`, `systemctl stop agentgate-signer`.
- Restore the previous `.env`/`config/` or `IMAGE_TAG`, then `docker compose up -d gateway` (or `docker compose down`).
- `docker compose down` keeps `data/`; deleting `data/postgres` destroys the journal and requires a fresh bootstrap.
