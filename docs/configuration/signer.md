# Signer configuration (`signer.toml`)

Reference for the file read by `agentgate-signer`. Example: [`config/signer.example.toml`](../../config/signer.example.toml).

Invocation: `agentgate-signer <config.toml>`, else `$AGENTGATE_CONFIG`; with neither it prints usage and exits 2. The signer runs under a dedicated Unix user, serves a Unix socket only, and touches only Redis on the network.

| Key | Required | Validation / behavior |
|---|---|---|
| `socket_path` | yes | Unix socket to serve; non-empty. A stale socket is removed at boot; an unbindable parent fails boot. |
| `redis_addr` | yes | Bare `host:port` (no `redis://`); port must parse as u16. Read-only `PTTL` + `GET` on grant keys, fresh connection per request. |
| `redis_password` | no | Redis/Valkey AUTH password; the binary percent-encodes it when building the connection URL; absent = no AUTH. |
| `key_path` | yes | OpenSSH Ed25519 signing key, mode `0600` or stricter; any group/other bit refuses boot. |
| `socket_group` | no | Shared group for mode `0660`; absent = `0600` owner-only. Unknown group refuses boot. |

Boot loads and checks the key before binding the socket. Only the socket path is logged.

Protocol: one newline-terminated JSON line per connection (64 KiB cap), fields `agent`, `family`, `target_host`, `host_key`, `command_raw`. The signer re-checks the grant in Redis and answers `{"signature":"<base64>"}` (raw 64-byte Ed25519 over the canonical versioned payload) or `{"error":"..."}`. Newlines in fields are refused.
