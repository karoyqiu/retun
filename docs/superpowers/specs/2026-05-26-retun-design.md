# retun - Rust Reverse Proxy Design Spec

## Overview

**retun** is a fast reverse proxy implemented in Rust, inspired by [fatedier/frp](https://github.com/fatedier/frp). It exposes local services behind NAT/firewalls to the internet via a publicly reachable server. Architecture is client-server: `retuns` (server) runs on a public machine, `retunc` (client) runs on internal machines.

This is a clean-slate implementation with its own wire protocol (not compatible with frp).

## Scope

### Included

- **Proxy types**: STCP (secret TCP — authenticated TCP relay with shared key), XTCP (P2P with NAT hole punching, fallback to STCP)
- **Transports**: TCP, KCP, QUIC
- **Security**: AES-256-GCM / XChaCha20-Poly1305 encryption — serves as both authentication and confidentiality. No separate TLS layer.
- **Compression**: Snappy compression on control messages
- **Config**: TOML configuration files
- **Auth**: Token-based shared secret authentication
- **Observability**: REST API, Prometheus metrics endpoint
- **NAT traversal**: STUN-based NAT type detection, coordinated hole punching for XTCP

### Excluded

- Plain TCP proxying (replaced by STCP)
- HTTP/HTTPS vhost proxying
- SUDP proxy type
- TCP multiplexer (tcpmux)
- WebSocket transport
- OIDC authentication
- SSH tunnel gateway
- Virtual networking (TUN devices)
- Client/server plugin system
- Web dashboard UI
- Kubernetes integration
- Config templates (Go template support)
- Dynamic config sources (file watching, API-driven updates)

## Project Structure

Cargo workspace with shared library + two binary crates:

```
retun/
├── Cargo.toml              # workspace root
├── retun-core/
│   ├── src/
│   │   ├── lib.rs
│   │   ├── config/
│   │   │   ├── mod.rs      # config loading, format detection
│   │   │   ├── client.rs   # client config structs (retunc.toml)
│   │   │   ├── server.rs   # server config structs (retuns.toml)
│   │   │   └── proxy.rs    # proxy/visitor config structs
│   │   ├── proto/
│   │   │   ├── mod.rs
│   │   │   ├── frame.rs    # Frame read/write (4-byte len + 2-byte type + 2-byte flags + payload)
│   │   │   ├── msg.rs      # Message types with Serialize/Deserialize
│   │   │   ├── handshake.rs # ClientHello/ServerHello exchange
│   │   │   └── crypto.rs   # AEAD session encryption, BLAKE3 key derivation
│   │   ├── transport/
│   │   │   ├── mod.rs      # Transport trait: connect / listen
│   │   │   ├── tcp.rs
│   │   │   ├── kcp.rs
│   │   │   └── quic.rs
│   │   ├── proxy/
│   │   │   ├── mod.rs      # Proxy trait
│   │   │   ├── stcp.rs     # STCP proxy handler (authenticated TCP relay)
│   │   │   └── xtcp.rs     # XTCP proxy handler (P2P with STCP fallback)
│   │   ├── nathole/
│   │   │   ├── mod.rs
│   │   │   ├── discover.rs # STUN-based NAT type detection
│   │   │   ├── classify.rs # NAT behavior classification
│   │   │   └── punch.rs    # Coordinated hole punching
│   │   ├── metrics/
│   │   │   └── mod.rs      # Prometheus metrics definitions
│   │   ├── auth/
│   │   │   └── mod.rs      # Token verification
│   │   └── util/
│   │       └── mod.rs      # Shared helpers
├── retuns/
│   ├── Cargo.toml
│   ├── src/
│   │   ├── main.rs         # CLI entrypoint (clap)
│   │   ├── service.rs      # Server orchestrator: bind listeners, accept clients
│   │   ├── control.rs      # Per-client control session (heartbeat, message dispatch)
│   │   ├── proxy.rs        # Server-side proxy management (STCP/XTCP registration, route traffic)
│   │   └── api.rs          # REST API + Prometheus metrics endpoint (axum)
├── retunc/
│   ├── Cargo.toml
│   ├── src/
│   │   ├── main.rs         # CLI entrypoint (clap)
│   │   ├── service.rs      # Client orchestrator: connect, reconnect, manage proxies
│   │   ├── control.rs      # Control session: login, heartbeat, handle ReqWorkConn
│   │   ├── connector.rs    # Transport connection factory (TCP/KCP/QUIC)
│   │   ├── proxy.rs        # Client-side proxy handlers (STCP/XTCP relay to local service)
│   │   └── visitor.rs      # STCP/XTCP visitor: connect to remote proxy
```

## Wire Protocol

### Frame Format

```
[4 bytes: payload length (big-endian u32)]
[2 bytes: message type (big-endian u16)]
[2 bytes: flags (big-endian u16)]
[N bytes: payload]
```

Flags:
- Bit 0 (0x01): payload is Snappy-compressed
- Bits 1-15: reserved

### Handshake

Unencrypted exchange before session encryption begins. Uses the same frame format with dedicated type IDs:

1. **ClientHello** (frame type `0xFFFE`, bincode payload): `version: String`, `client_random: [u8; 32]`, `crypto_algorithms: Vec<String>` (e.g. `["aes-256-gcm", "xchacha20-poly1305"]`)
2. **ServerHello** (frame type `0xFFFF`, bincode payload): `server_random: [u8; 32]`, `selected_algorithm: String`
3. **Key derivation**: `session_key = BLAKE3(token || client_random || server_random)` — 32-byte key
4. All subsequent frames encrypted with selected AEAD algorithm using session_key

### Message Types

Payload serialization: **bincode** (compact, Rust-native).

| ID | Type | Direction | Fields |
|----|------|-----------|--------|
| 1 | Login | C→S | `name`, `version`, `proxies: Vec<ProxyConfig>` (no token — auth is at key derivation layer) |
| 2 | LoginResp | S→C | `session_id`, `error` |
| 3 | NewProxy | C→S | `name`, `proxy_type`, `secret_key`, `config` |
| 4 | NewProxyResp | S→C | `name`, `error` |
| 5 | CloseProxy | C→S | `name` |
| 6 | NewVisitor | C→S | `name`, `proxy_name`, `secret_key`, `bind_addr`, `bind_port` |
| 7 | NewVisitorResp | S→C | `name`, `error` |
| 8 | ReqWorkConn | S→C | (empty) |
| 9 | NewWorkConn | C→S | `session_id` |
| 10 | StartWorkConn | S→C | `proxy_name` |
| 11 | Ping | C→S | `timestamp` |
| 12 | Pong | S→C | `timestamp` |
| 13 | NatHoleVisitor | C→S | `transaction_id`, `proxy_name`, `protocol`, `sign_key`, `timestamp`, `mapped_addrs`, `assisted_addrs` |
| 14 | NatHoleClient | C→S | `transaction_id`, `proxy_name`, `sid`, `mapped_addrs`, `assisted_addrs` |
| 15 | NatHoleResp | S→C | `sid`, `candidate_addrs`, `assisted_addrs`, `detect_behavior` (role, mode, TTL, timeouts, port ranges) |
| 16 | NatHoleSid | S→C | `sid` (delivered via work connection to notify server-side client of new session) |

### Encryption

- Algorithm negotiated in handshake: AES-256-GCM or XChaCha20-Poly1305
- Each frame gets a unique nonce: u64 counter per direction (client→server, server→client), zero-padded to 12 bytes. Starts at 0.
- Receiver rejects any frame with nonce <= last-seen nonce (strictly increasing, no replay window). Lost frame = connection dead (AEAD auth fails anyway).
- AEAD provides authentication + encryption in one step
- Applied to control connection always. For work connections: when `use_encryption = false`, work connections skip handshake and are raw byte relay. When `use_encryption = true`, work connections perform their own ClientHello/ServerHello handshake, deriving an independent session key per connection.
- No key reuse across connections — each encrypted work connection has its own encryption context

### Compression

- When flag bit 0x01 set, payload is Snappy-compressed before encryption
- Applied to control messages only by default
- Per-proxy `use_compression` enables compression on work connection data frames

## Data Flow

### Connection Lifecycle

1. `retunc` connects to `retuns` via configured transport (TCP/KCP/QUIC)
2. Protocol handshake: ClientHello → ServerHello
3. Session key derived via BLAKE3
4. Login message (encrypted): client name, version, proxy list
5. LoginResp: session ID, server config
6. Heartbeat loop: client sends Ping at configurable interval (default 30s), server replies Pong. If no Pong within 3x interval, client considers connection dead and reconnects. Server drops client session if no Ping received within 3x interval. Interval is client-configured, no negotiation.

### STCP Proxying

1. `retunc` (server-side) sends NewProxy(name, type=stcp, secret_key)
2. `retuns` registers the STCP proxy (no public listener — visitors connect by name)
3. `retunc` (visitor-side) opens local listener on bind_port, then sends NewVisitor(name, proxy_name, secret_key) via control connection to signal readiness
4. `retuns` verifies secret_key matches, sends ReqWorkConn to server-side `retunc`
5. Server-side `retunc` opens new connection to server bind_port, sends NewWorkConn
6. `retuns` sends StartWorkConn(proxy_name) on work connection
7. External connection on visitor's bind_port → byte relay through server → server-side local service

Work connections and control connections share the same server bind_port. Server distinguishes them by reading the first frame: NewWorkConn vs Login.

### XTCP (NAT Hole Punching)

**Phase 0 — Independent STUN detection:** Both visitor-side and server-side clients independently detect their public addresses via STUN and classify their NAT type (EasyNAT/HardNAT). This happens before contacting the server.

**Phase 1 — Coordination via server:**

1. `retunc` (visitor-side) sends NatHoleVisitor(proxy_name, sign_key, mapped_addrs, assisted_addrs) via control connection
2. `retuns` generates session ID (sid), sends NatHoleSid(sid) to server-side client via work connection
3. `retunc` (server-side) receives sid, does its own STUN detection, sends NatHoleClient(proxy_name, sid, mapped_addrs, assisted_addrs)
4. `retuns` analyzes both clients' NAT profiles, assigns sender/receiver roles and punch strategy
5. `retuns` sends NatHoleResp to BOTH clients — each receives the other peer's addresses + its assigned detect behavior (role, mode, TTL, timeouts, port ranges)

**Phase 2 — Simultaneous hole punch:**

6. Receiver sends low-TTL UDP probes to peer's candidate addresses (opens NAT without packet arriving)
7. Sender (after delay) sends normal UDP probes to peer's candidate addresses
8. When probe arrives, receiver echoes back. Hole is punched.
9. Both peers wrap the UDP connection in KCP for reliable streaming.

**Phase 3 — Fallback:**

10. If hole punch fails (timeout), visitor falls back to STCP connection through server (via `fallback_to` config field pointing to an STCP proxy name)

XTCP P2P transport: after successful hole punch, peers communicate over KCP (reliable, ordered) running over the hole-punched UDP socket. Same KCP library used for client↔server transport.

## Configuration

### Server Config (retuns.toml)

```toml
bind_addr = "0.0.0.0"
bind_port = 7000

[kcp]
enabled = true
bind_port = 7001

[quic]
enabled = true
bind_port = 7002

[auth]
token = "your-token"

[web]
addr = "127.0.0.1"
port = 7500
user = "admin"
password = "admin"

[log]
level = "info"          # trace, debug, info, warn, error
file = ""
max_days = 3
```

### Client Config (retunc.toml)

```toml
server_addr = "x.x.x.x"
server_port = 7000
transport = "tcp"        # tcp | kcp | quic

[auth]
token = "your-token"

[nat]
stun_server = "stun.easyvoip.com:3478"

[log]
level = "info"
file = ""

[[proxy]]
name = "ssh"
type = "stcp"
secret_key = "abc123"
local_ip = "127.0.0.1"
local_port = 22
use_encryption = false
use_compression = false

[[visitor]]
name = "ssh"
type = "stcp"
secret_key = "abc123"
bind_addr = "127.0.0.1"
bind_port = 6000
server_name = "peer-name"

[[proxy]]
name = "p2p-ssh"
type = "xtcp"
secret_key = "def456"
local_ip = "127.0.0.1"
local_port = 22

[[visitor]]
name = "p2p-ssh"
type = "xtcp"
secret_key = "def456"
bind_addr = "127.0.0.1"
bind_port = 6001
server_name = "peer-name"
fallback_to = "ssh"
```

Config validation on startup: required fields present, port ranges valid, proxy names unique.

## Client Name Uniqueness

Server rejects a second client connecting with the same name. LoginResp returns error "client name already connected". First client keeps its session.

## CLI Structure

```
retuns -c retuns.toml          # start server (default: ./retuns.toml)
retuns status                   # GET /api/status
retuns proxies                  # GET /api/proxies
retuns clients                  # GET /api/clients

retunc -c retunc.toml           # start client (default: ./retunc.toml)
retunc status                   # client status
retunc verify                   # validate config file, exit
```

Common flags: `-c` (config path), `--log-level`, `--log-format`.

## Rust Version

- Edition: 2024
- MSRV: 1.95.0

## Rust Dependencies

| Purpose | Crate |
|---------|-------|
| Async runtime | `tokio` (full features) |
| CLI | `clap` (derive) |
| TOML parsing | `toml` + `serde` |
| Binary serialization | `bincode` |
| Encryption (AEAD) | `aes-gcm`, `chacha20poly1305` |
| Key derivation | `blake3` |
| Compression | `snap` |
| QUIC | `quinn` |
| KCP | `tokio-kcp` |
| HTTP REST API | `axum` |
| Prometheus metrics | `prometheus` |
| STUN/NAT | `stun-rs` |
| Logging | `tracing` + `tracing-subscriber` |
| Error handling | `anyhow` (apps), `thiserror` (lib) |
| Random bytes | `rand` |

## Error Handling

- `retun-core`: domain error enums via `thiserror` — `ProtoError`, `TransportError`, `ConfigError`, `CryptoError`
- `retuns`/`retunc`: `anyhow` for application-level error propagation
- Fatal errors (invalid config, bind failure) → log error + exit with non-zero code
- Transient errors (connection lost) → reconnect with exponential backoff (max 60s)
- On client disconnect: server immediately closes all proxy registrations for that client. In-flight work connections finish current relay but no new ones accepted. Client name can reconnect with fresh session — no state recovery.
- Work connection failures → retry with new work connection, log warning

## Testing Strategy

- **Unit tests**: protocol framing, crypto round-trip, config parsing, bincode serialization/deserialization
- **Integration tests**: spin up `retuns` + `retunc` in-process on localhost, verify TCP proxying end-to-end
- **NAT hole punching tests**: mock STUN server for deterministic NAT type simulation
- **Benchmarks**: frame encode/decode throughput, encryption overhead

## Logging

- `tracing` spans for connection lifecycle, proxy events, work connections
- Structured fields: connection_id, proxy_name, client_name
- Configurable log levels and file output with rotation
- Default: plain text (human-readable). `--log-format json` CLI flag for machine-parseable output

## Graceful Shutdown

On SIGTERM/SIGINT:
1. Stop accepting new connections
2. Send CloseProxy for all registered proxies (server-side client)
3. Wait for in-flight work connections to finish (10s deadline)
4. Close control connection
5. Exit
