# Signer configuration (`signer.toml`)

Reference for the file read by `agentgate-signer`. The tracked, commented example is [`config/signer.example.toml`](../../config/signer.example.toml).

The signer is the enforcement point: it runs under a **dedicated Unix user**, serves a local socket only, and has one function — signing commands backed by a valid grant in Redis. No TLS, no HTTP, no SSH; the only network it touches is Redis.

**Invocation:** `agentgate-signer <config.toml>` — the config path is the first argument; if absent, `$AGENTGATE_CONFIG` is used. With neither, it prints usage and exits 2.

## Keys

| Key | Type | Required | Validation / behavior |
|---|---|---|---|
| `socket_path` | path | yes | Unix socket the signer serves. Must be non-empty. A stale socket file is removed at boot; a parent directory that cannot be bound fails the boot. |
| `redis_addr` | string `host:port` | yes | **Bare `host:port`** (same shape as the gateway's `redis_addr`) — the `redis://` scheme is added by the signer. The port must parse as a u16 or the config is refused. Read-only use: `PTTL` + `GET` on grant keys, fresh connection per request. |
| `key_path` | path | yes | Ed25519 signing key, OpenSSH format. **Mode 0600 or stricter — the signer refuses to boot if any group/other permission bit is set** (read or write). Non-Ed25519 keys are refused. |
| `socket_group` | string | no (absent) | Group the socket is granted to, mode `0660`. Use when the signer and the gateway run under different Unix users and connect through a shared group. Absent → socket mode `0600`, owner only (correct when they share a user). An unknown group name refuses the boot. |

## Example

```toml
socket_path = "/run/agentgate/signer.sock"
redis_addr  = "127.0.0.1:6379"
key_path    = "/etc/agentgate/signer_ed25519"
# socket_group = "agentgate"
```

## Boot order (fail-closed)

The key is loaded and checked **before** the socket is bound — a bad or group-readable key file never produces a live signer. The socket is created owner-only (umask applied around the bind), then widened to `0660` + group if configured. Nothing but the socket path is ever logged; request content on the socket is never logged.

## Socket protocol

One JSON request per connection, newline-terminated, 64 KiB cap:

```json
{"agent":"harnessA","family":"docker restart","target_host":"machineA","host_key":"ssh-ed25519 AAAA... machineA","command_raw":"docker restart nginx"}
```

The signer re-checks the grant in Redis and answers either `{"signature":"<base64>"}` (raw 64-byte Ed25519 over the canonical versioned payload) or `{"error":"..."}`. Fields containing newlines are refused — the line-delimited contract must never be ambiguous.
