# AgentGate production templates (node2)

Tracked templates only — real `.env`, `config/`, `data/`, `run/` are gitignored. The gateway runs in Docker (3 services); the signer is a host systemd process under `agentgate-signer`.

## Gates (before deploy)

- **OpenBao** — cert identity `agentgate` (policy `ai-agent-sign`, `bound_cidrs` covering the gateway container's source address) and mTLS endpoint reachable from the container; `vault-client.crt`, `vault-client.key`, `client-ca.pem` in `config/`.
- **Traefik (NAS)** — route `agentgate.armanoide.net` → `node2.home:3022` + `ipAllowList` (Norbert).
- **DNS** — `agentgate.armanoide.net` root record.
- **ntfy** — write-only user + topic; password file at `config/ntfy.pass`.
- **Targets** — user `agent` + bounded sudoers provisioned on each target host.
- **Signer host** — dedicated `agentgate-signer` user/group, binary, `signer.toml`, key `0600`.
- **Postgres** — fresh `data/postgres` volume (no pre-existing data).
- **Operator** — bootstrap first console account after the gateway is healthy.

## Config layout

`config/` (gitignored): `gateway.toml`, `vault-client.{crt,key}`, `client-ca.pem`, `gateway.{crt,key}` (optional TLS), `operator.token`, `ntfy.pass`.
Host `/etc/agentgate/` (mode 0750 root:agentgate-signer): `signer.toml`, `signer_ed25519` (0600 agentgate-signer). The gateway container never mounts this directory.
`run` is a symlink to `/run/agentgate` so the gateway container sees the signer socket.

## Deployment order

1. Extract/install `/usr/local/bin/agentgate-signer` from the pinned image (`docker run --rm --entrypoint cat armanoide/agentgate:${IMAGE_TAG} /usr/local/bin/agentgate-signer > /usr/local/bin/agentgate-signer`, `chmod 0755`).
2. Create `agentgate-signer` user/group, `/etc/agentgate`, `signer.toml`, `signer_ed25519`; install `signer/agentgate-signer.service`; `systemctl enable --now agentgate-signer`.
3. Copy `prod/` to `/home/norbert/docker/agentgate/prod`; copy `.env.example` to `.env` and fill secrets; populate `config/`; `ln -sfn /run/agentgate run`.
4. `docker compose -f docker-compose.yaml up -d`; wait for healthy (`curl -fsS http://127.0.0.1:3022/healthz`).
5. Install `watchdog/agentgate-watchdog.sh` to `/usr/local/bin/` (0755), units to `/etc/systemd/system/`; `systemctl daemon-reload && systemctl enable --now agentgate-watchdog.timer`.
6. Open `https://agentgate.armanoide.net/` and create the first operator account (bootstrap); put the operator token in `config/operator.token`.

## Rollback

- `systemctl disable --now agentgate-watchdog.timer` and `systemctl stop agentgate-signer`.
- Restore the previous `.env`/`config/` or `IMAGE_TAG`, then `docker compose -f docker-compose.yaml up -d gateway` (or `down`).
- `docker compose down` keeps `data/`; deleting `data/postgres` destroys the journal (fresh volume = new bootstrap).
