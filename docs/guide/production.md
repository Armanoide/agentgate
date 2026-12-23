# Production deployment (node2)

Templates live in [`prod/`](../../prod/README.md): 3 Docker services (`postgres`, `valkey`, `gateway`) and the signer as a host systemd unit under the dedicated `agentgate-signer` user. Real `.env`, `config/`, `data/`, `run/` are gitignored.

## Gates

- **OpenBao** — cert identity `agentgate` (policy `ai-agent-sign`, `bound_cidrs` covering the gateway container's source address); mTLS reachable from the container; `vault-client.crt`, `vault-client.key`, `client-ca.pem` in `config/`.
- **Traefik (NAS)** — route `agentgate.armanoide.net` → `node2.home:3022` + `ipAllowList` (Norbert).
- **DNS** — `agentgate.armanoide.net` root record.
- **ntfy** — write-only user + topic; password file at `config/ntfy.pass`.
- **Targets** — user `agent` + bounded sudoers per target host.
- **Signer** — dedicated `agentgate-signer` user/group; host `/etc/agentgate/signer.toml` and `signer_ed25519` (0600, owned by signer).
- **Postgres** — fresh `data/postgres` volume; **operator** — bootstrap first console account.

## Steps

1. **Signer binary** — extract from the pinned image (`docker run --rm --entrypoint cat armanoide/agentgate:${IMAGE_TAG} /usr/local/bin/agentgate-signer > /usr/local/bin/agentgate-signer`, `chmod 0755`) or build `cargo build --release --locked --bin agentgate-signer`.
2. **Signer host** — `useradd --system --user-group --no-create-home --shell /usr/sbin/nologin agentgate-signer`; install `/etc/agentgate/signer.toml` (set `socket_group = "agentgate-signer"`, `key_path = "/etc/agentgate/signer_ed25519"`) and the key `0600`; install `prod/signer/agentgate-signer.service`; `systemctl daemon-reload && systemctl enable --now agentgate-signer`.
3. **Deploy directory** — copy `prod/` to `/home/norbert/docker/agentgate/prod`; copy `.env.example` → `.env` (secrets + `IMAGE_TAG`); fill `config/` (`gateway.toml`, certs, `operator.token`, `ntfy.pass`); `ln -sfn /run/agentgate run`. Gateway config points `postgres_addr` at `postgres:5432`, `redis_addr` at `valkey:6379`, `signer_socket` at `/run/agentgate/signer.sock`.
4. **Stack** — `docker compose -f docker-compose.yaml up -d`; wait healthy: `curl -fsS http://127.0.0.1:3022/healthz` (or `curl -kfsS https://...` with TLS).
5. **Watchdog** — install `prod/watchdog/agentgate-watchdog.sh` to `/usr/local/bin/` (0755) and the service/timer units; `systemctl daemon-reload && systemctl enable --now agentgate-watchdog.timer`. Optional overrides in `/etc/agentgate/watchdog.env`.
6. **Operator** — open `https://agentgate.armanoide.net/` and create the first account (bootstrap); write the operator token to `config/operator.token` for CLI/MCP approvals.

## Verify

```sh
curl -fsS http://127.0.0.1:3022/healthz
docker compose -f /home/norbert/docker/agentgate/prod/docker-compose.yaml ps
systemctl status agentgate-signer agentgate-watchdog.timer
```

## Rollback

- Stop automation first: `systemctl disable --now agentgate-watchdog.timer`, `systemctl stop agentgate-signer`.
- Restore the previous `.env`/`config/` or `IMAGE_TAG`, then `docker compose up -d gateway` (or `docker compose down`).
- `docker compose down` keeps `data/`; deleting `data/postgres` destroys the journal and requires a fresh bootstrap.
