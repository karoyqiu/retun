# retun

A fast reverse proxy written in Rust, inspired by [frp](https://github.com/fatedier/frp).

retun exposes local services behind NAT or firewalls to other authenticated clients via a publicly reachable server.

## Features

- **STCP** — authenticated TCP relay with shared secret key
- **XTCP** — peer-to-peer connections with STUN-based NAT hole punching and automatic STCP fallback
- **Transports** — TCP, KCP, QUIC
- **Encryption** — AES-256-GCM / XChaCha20-Poly1305 (authentication + confidentiality in one layer)
- **Compression** — Snappy compression on control messages
- **Observability** — REST API, Prometheus metrics

## Quick Start

### Server

```bash
# Install
cargo install --path retuns

# Configure
cp retuns.toml.example retuns.toml

# Run
retuns -c retuns.toml
```

### Client

```bash
# Install
cargo install --path retunc

# Configure
cp retunc.toml.example retunc.toml

# Run
retunc -c retunc.toml
```

## Configuration

### Server (`retuns.toml`)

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
```

### Client (`retunc.toml`)

```toml
server_addr = "x.x.x.x"
server_port = 7000
transport = "tcp"

[auth]
token = "your-token"

# Expose a local service (server-side)
[[proxy]]
name = "ssh"
type = "stcp"
secret_key = "abc123"
local_ip = "127.0.0.1"
local_port = 22

# Connect to a remote service (visitor-side)
[[visitor]]
name = "ssh"
type = "stcp"
secret_key = "abc123"
bind_addr = "127.0.0.1"
bind_port = 6000
server_name = "peer-name"
```

## CLI

```
retuns -c retuns.toml     # start server
retuns status              # server status
retuns proxies             # list proxies
retuns clients             # list clients

retunc -c retunc.toml      # start client
retunc status               # client status
retunc verify               # validate config
```

## How It Works

1. `retunc` connects to `retuns` and authenticates via a shared token
2. Server-side clients register STCP proxies with a secret key
3. Visitor-side clients connect to registered proxies by name + secret key
4. Server relays traffic between the two clients
5. For XTCP, clients attempt direct P2P via NAT hole punching, falling back to STCP relay

## License

MIT
