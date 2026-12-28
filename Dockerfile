# AgentGate public image — binaries only. Config, TLS material and keys are
# never baked in: they arrive as read-only mounts at runtime (see README).
# Multi-arch (linux/amd64 + linux/arm64) is produced by the CI release
# workflow (.github/workflows/release.yml); a plain `docker build .` here
# builds only the native architecture of the build host.

FROM rust:1.89-bookworm AS builder
WORKDIR /workspace
COPY Cargo.toml Cargo.lock ./
COPY VERSION ./VERSION
COPY crates ./crates
COPY prod/target ./prod/target
RUN cargo build --release --locked --bin agentgate --bin agentgate-signer

# Web console — SPA built once, served by the gateway binary at runtime.
FROM node:22-bookworm AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# Binaries use rustls + ring (no openssl-sys); curl is installed for the
# compose healthcheck (it pulls libcurl/libssl).
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tini \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /workspace/target/release/agentgate /usr/local/bin/agentgate
COPY --from=builder /workspace/target/release/agentgate-signer /usr/local/bin/agentgate-signer
COPY --from=web /web/dist /srv/agentgate/console

# MIT — see LICENSE.
LABEL org.opencontainers.image.title="AgentGate" \
      org.opencontainers.image.source="https://github.com/Armanoide/agentgate" \
      org.opencontainers.image.description="SSH gateway for AI agents with human approval: gateway daemon and separate signing process" \
      org.opencontainers.image.licenses="MIT"

EXPOSE 8443
# tini as PID 1 — reaps zombies and forwards signals.
# No CMD — the deployment passes the command; tini forwards it.
ENTRYPOINT ["/usr/bin/tini", "--"]
