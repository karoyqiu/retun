# retun Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement a Rust reverse proxy (retun) supporting STCP and XTCP proxying over TCP/KCP transports with AEAD encryption.

**Architecture:** Cargo workspace with three crates: `retun-core` (shared library), `retuns` (server binary), `retunc` (client binary). Layered design — protocol/transport at the bottom, proxy logic in the middle, CLI/server/client orchestration on top.

**Tech Stack:** Rust 2024 edition, tokio, clap, bincode, aes-gcm, chacha20poly1305, blake3, snap, tokio-kcp, axum, prometheus, stun-rs, tracing

---

## File Structure

### retun-core/
| File | Responsibility |
|------|---------------|
| `src/lib.rs` | Crate root, re-exports |
| `src/config/mod.rs` | Config loading, validation |
| `src/config/client.rs` | Client config structs |
| `src/config/server.rs` | Server config structs |
| `src/config/proxy.rs` | Proxy/visitor config structs |
| `src/proto/frame.rs` | Frame read/write on async streams |
| `src/proto/msg.rs` | Message type enums and structs (bincode) |
| `src/proto/handshake.rs` | ClientHello/ServerHello exchange |
| `src/proto/crypto.rs` | AEAD encrypt/decrypt, BLAKE3 key derivation, nonce management |
| `src/transport/mod.rs` | Transport trait (connect/listen) |
| `src/transport/tcp.rs` | TCP transport |
| `src/transport/kcp.rs` | KCP transport |
| `src/proxy/mod.rs` | Proxy trait |
| `src/proxy/stcp.rs` | STCP proxy handler |
| `src/proxy/xtcp.rs` | XTCP proxy handler |
| `src/nathole/discover.rs` | STUN-based NAT detection |
| `src/nathole/classify.rs` | NAT behavior classification |
| `src/nathole/punch.rs` | Coordinated hole punching |
| `src/metrics/mod.rs` | Prometheus metric definitions |
| `src/auth/mod.rs` | Token verification |
| `src/util/mod.rs` | Shared helpers |

### retuns/
| File | Responsibility |
|------|---------------|
| `src/main.rs` | CLI entrypoint (clap) |
| `src/service.rs` | Server orchestrator |
| `src/control.rs` | Per-client control session |
| `src/proxy.rs` | Server-side proxy registry |
| `src/api.rs` | REST API + Prometheus endpoint |

### retunc/
| File | Responsibility |
|------|---------------|
| `src/main.rs` | CLI entrypoint (clap) |
| `src/service.rs` | Client orchestrator |
| `src/control.rs` | Control session |
| `src/connector.rs` | Transport connection factory |
| `src/proxy.rs` | Client-side proxy handlers |
| `src/visitor.rs` | Visitor handlers |

---

## Task 1: Workspace Skeleton

**Files:**
- Create: `Cargo.toml`
- Create: `retun-core/Cargo.toml`
- Create: `retun-core/src/lib.rs`
- Create: `retuns/Cargo.toml`
- Create: `retuns/src/main.rs`
- Create: `retunc/Cargo.toml`
- Create: `retunc/src/main.rs`

- [ ] **Step 1: Create workspace root Cargo.toml**

```toml
[workspace]
members = ["retun-core", "retuns", "retunc"]
resolver = "3"
```

- [ ] **Step 2: Create retun-core/Cargo.toml**

```toml
[package]
name = "retun-core"
version = "0.1.0"
edition = "2024"
rust-version = "1.95.0"

[dependencies]
tokio = { version = "1", features = ["full"] }
serde = { version = "1", features = ["derive"] }
bincode = "2"
aes-gcm = "0.11"
chacha20poly1305 = "0.10"
blake3 = "1"
snap = "1"
toml = "0.8"
thiserror = "2"
tracing = "0.1"
rand = "0.9"
prometheus = "0.14"
stun-rs = "0.1"
bytes = "1"
tokio-util = { version = "0.7", features = ["codec"] }
futures = "0.3"

[dev-dependencies]
tokio = { version = "1", features = ["full", "test-util"] }
```

- [ ] **Step 3: Create retun-core/src/lib.rs**

```rust
pub mod config;
pub mod proto;
pub mod transport;
pub mod auth;
pub mod util;
```

- [ ] **Step 4: Create retuns/Cargo.toml**

```toml
[package]
name = "retuns"
version = "0.1.0"
edition = "2024"
rust-version = "1.95.0"

[dependencies]
retun-core = { path = "../retun-core" }
tokio = { version = "1", features = ["full"] }
clap = { version = "4", features = ["derive"] }
anyhow = "1"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }
axum = "0.8"
prometheus = "0.14"
serde_json = "1"
rand = "0.9"
```

- [ ] **Step 5: Create retuns/src/main.rs**

```rust
fn main() {
    println!("retuns server placeholder");
}
```

- [ ] **Step 6: Create retunc/Cargo.toml**

```toml
[package]
name = "retunc"
version = "0.1.0"
edition = "2024"
rust-version = "1.95.0"

[dependencies]
retun-core = { path = "../retun-core" }
tokio = { version = "1", features = ["full"] }
clap = { version = "4", features = ["derive"] }
anyhow = "1"
tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }
```

- [ ] **Step 7: Create retunc/src/main.rs**

```rust
fn main() {
    println!("retunc client placeholder");
}
```

- [ ] **Step 8: Create placeholder modules for retun-core**

Create `retun-core/src/config/mod.rs`:
```rust
```

Create `retun-core/src/proto/mod.rs`:
```rust
```

Create `retun-core/src/transport/mod.rs`:
```rust
```

Create `retun-core/src/auth/mod.rs`:
```rust
```

Create `retun-core/src/util/mod.rs`:
```rust
```

- [ ] **Step 9: Verify workspace compiles**

Run: `cargo build`
Expected: compiles with warnings about empty modules, no errors

- [ ] **Step 10: Commit**

```bash
git add Cargo.toml Cargo.lock retun-core/ retuns/ retunc/
git commit -m "feat: initialize cargo workspace with retun-core, retuns, retunc"
```

---

## Task 2: Configuration System

**Files:**
- Create: `retun-core/src/config/mod.rs`
- Create: `retun-core/src/config/client.rs`
- Create: `retun-core/src/config/server.rs`
- Create: `retun-core/src/config/proxy.rs`
- Test: `retun-core/src/config/mod.rs` (inline tests)

- [ ] **Step 1: Write failing test for server config parsing**

In `retun-core/src/config/mod.rs`:

```rust
mod client;
mod server;
mod proxy;

pub use client::ClientConfig;
pub use server::ServerConfig;
pub use proxy::{ProxyConfig, VisitorConfig};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_server_config_minimal() {
        let toml_str = r#"
bind_addr = "0.0.0.0"
bind_port = 7000

[auth]
token = "test-token"
"#;
        let config: ServerConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.bind_addr, "0.0.0.0");
        assert_eq!(config.bind_port, 7000);
        assert_eq!(config.auth.token, "test-token");
    }

    #[test]
    fn parse_server_config_rejects_empty_token() {
        let toml_str = r#"
bind_addr = "0.0.0.0"
bind_port = 7000

[auth]
token = ""
"#;
        let config: ServerConfig = toml::from_str(toml_str).unwrap();
        assert!(config.validate().is_err());
    }
}
```

- [ ] **Step 2: Run test, verify it fails**

Run: `cargo test -p retun-core -- config`
Expected: compile error (ServerConfig not defined)

- [ ] **Step 3: Implement server config**

In `retun-core/src/config/server.rs`:

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub bind_port: u16,

    #[serde(default)]
    pub kcp: Option<KcpConfig>,

    #[serde(default)]
    pub web: Option<WebConfig>,

    pub auth: AuthConfig,

    #[serde(default)]
    pub log: Option<LogConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KcpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub bind_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebConfig {
    #[serde(default = "default_web_addr")]
    pub addr: String,
    #[serde(default = "default_web_port")]
    pub port: u16,
    #[serde(default = "default_admin")]
    pub user: String,
    #[serde(default = "default_admin")]
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub file: String,
    #[serde(default = "default_max_days")]
    pub max_days: u32,
}

fn default_true() -> bool { true }
fn default_web_addr() -> String { "127.0.0.1".into() }
fn default_web_port() -> u16 { 7500 }
fn default_admin() -> String { "admin".into() }
fn default_log_level() -> String { "info".into() }
fn default_max_days() -> u32 { 3 }

impl ServerConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.auth.token.is_empty() {
            return Err("auth.token must not be empty".into());
        }
        if self.bind_port == 0 {
            return Err("bind_port must not be 0".into());
        }
        Ok(())
    }
}
```

- [ ] **Step 4: Run test, verify it passes**

Run: `cargo test -p retun-core -- config`
Expected: PASS

- [ ] **Step 5: Write failing test for client config parsing**

Add to `retun-core/src/config/mod.rs` tests:

```rust
    #[test]
    fn parse_client_config_with_proxies() {
        let toml_str = r#"
server_addr = "1.2.3.4"
server_port = 7000
transport = "tcp"

[auth]
token = "test-token"

[[proxy]]
name = "ssh"
type = "stcp"
secret_key = "abc123"
local_ip = "127.0.0.1"
local_port = 22

[[visitor]]
name = "ssh-visit"
type = "stcp"
secret_key = "abc123"
bind_addr = "127.0.0.1"
bind_port = 6000
server_name = "my-server"
"#;
        let config: ClientConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(config.server_addr, "1.2.3.4");
        assert_eq!(config.proxies.len(), 1);
        assert_eq!(config.visitors.len(), 1);
        assert_eq!(config.proxies[0].name, "ssh");
        assert_eq!(config.visitors[0].server_name, "my-server");
    }
```

- [ ] **Step 6: Implement client config**

In `retun-core/src/config/client.rs`:

```rust
use serde::{Deserialize, Serialize};
use super::proxy::{ProxyConfig, VisitorConfig};
use super::server::AuthConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server_addr: String,
    pub server_port: u16,

    #[serde(default = "default_transport")]
    pub transport: String,

    pub auth: AuthConfig,

    #[serde(default)]
    pub nat: Option<NatConfig>,

    #[serde(default)]
    pub log: Option<super::server::LogConfig>,

    #[serde(default)]
    pub proxies: Vec<ProxyConfig>,

    #[serde(default)]
    pub visitors: Vec<VisitorConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatConfig {
    #[serde(default = "default_stun_server")]
    pub stun_server: String,
}

fn default_transport() -> String { "tcp".into() }
fn default_stun_server() -> String { "stun.easyvoip.com:3478".into() }

impl ClientConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.auth.token.is_empty() {
            return Err("auth.token must not be empty".into());
        }
        if self.server_addr.is_empty() {
            return Err("server_addr must not be empty".into());
        }
        let mut names = std::collections::HashSet::new();
        for p in &self.proxies {
            if !names.insert(&p.name) {
                return Err(format!("duplicate proxy name: {}", p.name));
            }
            p.validate()?;
        }
        for v in &self.visitors {
            if !names.insert(&v.name) {
                return Err(format!("duplicate visitor name: {}", v.name));
            }
            v.validate()?;
        }
        Ok(())
    }
}
```

- [ ] **Step 7: Implement proxy/visitor config**

In `retun-core/src/config/proxy.rs`:

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub secret_key: String,
    pub local_ip: String,
    pub local_port: u16,

    #[serde(default)]
    pub use_encryption: bool,

    #[serde(default)]
    pub use_compression: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisitorConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub secret_key: String,
    pub bind_addr: String,
    pub bind_port: u16,
    pub server_name: String,

    #[serde(default)]
    pub fallback_to: Option<String>,
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("proxy name must not be empty".into());
        }
        if self.secret_key.is_empty() {
            return Err(format!("proxy '{}' secret_key must not be empty", self.name));
        }
        if self.local_port == 0 {
            return Err(format!("proxy '{}' local_port must not be 0", self.name));
        }
        Ok(())
    }
}

impl VisitorConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("visitor name must not be empty".into());
        }
        if self.secret_key.is_empty() {
            return Err(format!("visitor '{}' secret_key must not be empty", self.name));
        }
        if self.bind_port == 0 {
            return Err(format!("visitor '{}' bind_port must not be 0", self.name));
        }
        Ok(())
    }
}
```

- [ ] **Step 8: Run all config tests**

Run: `cargo test -p retun-core -- config`
Expected: all PASS

- [ ] **Step 9: Commit**

```bash
git add retun-core/src/config/
git commit -m "feat: add config system with TOML parsing and validation"
```

---

## Task 3: Protocol — Frame Read/Write

**Files:**
- Create: `retun-core/src/proto/frame.rs`
- Modify: `retun-core/src/proto/mod.rs`
- Test: inline tests in `frame.rs`

- [ ] **Step 1: Write failing test for frame encode/decode**

In `retun-core/src/proto/frame.rs`:

```rust
use bytes::{Bytes, BytesMut, Buf, BufMut};
use tokio_util::codec::{Encoder, Decoder};
use std::io;

pub const FRAME_HEADER_SIZE: usize = 8;

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub msg_type: u16,
    pub flags: u16,
    pub payload: Bytes,
}

impl Frame {
    pub fn new(msg_type: u16, payload: impl Into<Bytes>) -> Self {
        Self { msg_type, flags: 0, payload: payload.into() }
    }

    pub fn with_flags(mut self, flags: u16) -> Self {
        self.flags = flags;
        self
    }

    pub fn is_compressed(&self) -> bool {
        self.flags & 0x01 != 0
    }
}

#[derive(Debug, Default)]
pub struct FrameCodec;

impl Decoder for FrameCodec {
    type Item = Frame;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>, io::Error> {
        if src.len() < FRAME_HEADER_SIZE {
            return Ok(None);
        }
        let mut header = &src[..FRAME_HEADER_SIZE];
        let len = header.get_u32() as usize;
        let msg_type = header.get_u16();
        let flags = header.get_u16();

        let total = FRAME_HEADER_SIZE + len;
        if src.len() < total {
            src.reserve(total - src.len());
            return Ok(None);
        }
        src.advance(FRAME_HEADER_SIZE);
        let payload = src.split_to(len).freeze();
        Ok(Some(Frame { msg_type, flags, payload }))
    }
}

impl Encoder<Frame> for FrameCodec {
    type Error = io::Error;

    fn encode(&mut self, frame: Frame, dst: &mut BytesMut) -> Result<(), io::Error> {
        let total = FRAME_HEADER_SIZE + frame.payload.len();
        dst.reserve(total);
        dst.put_u32(frame.payload.len() as u32);
        dst.put_u16(frame.msg_type);
        dst.put_u16(frame.flags);
        dst.put_slice(&frame.payload);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::codec::{Decoder, Encoder};

    #[test]
    fn roundtrip_simple_frame() {
        let frame = Frame::new(1, b"hello".as_slice());
        let mut codec = FrameCodec;
        let mut buf = BytesMut::new();
        codec.encode(frame.clone(), &mut buf).unwrap();

        let decoded = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.msg_type, 1);
        assert_eq!(decoded.flags, 0);
        assert_eq!(&decoded.payload[..], b"hello");
    }

    #[test]
    fn decode_incomplete_header() {
        let mut codec = FrameCodec;
        let mut buf = BytesMut::from(&b"\x00\x00\x00\x05\x00"[..]);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[test]
    fn decode_incomplete_payload() {
        let mut codec = FrameCodec;
        let mut buf = BytesMut::from(&b"\x00\x00\x00\x05\x00\x01\x00\x00hi"[..]);
        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[test]
    fn frame_with_flags() {
        let frame = Frame::new(42, b"data".as_slice()).with_flags(0x01);
        assert!(frame.is_compressed());
        assert!(!Frame::new(42, b"data".as_slice()).is_compressed());
    }
}
```

- [ ] **Step 2: Update proto/mod.rs**

```rust
pub mod frame;
pub mod msg;

pub use frame::{Frame, FrameCodec};
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p retun-core -- proto::frame`
Expected: all PASS

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/proto/
git commit -m "feat: add frame codec with tokio Decoder/Encoder"
```

---

## Task 4: Protocol — Message Types

**Files:**
- Create: `retun-core/src/proto/msg.rs`
- Test: inline tests

- [ ] **Step 1: Write failing test for message serialization**

In `retun-core/src/proto/msg.rs`:

```rust
use serde::{Deserialize, Serialize};

pub const MSG_LOGIN: u16 = 1;
pub const MSG_LOGIN_RESP: u16 = 2;
pub const MSG_NEW_PROXY: u16 = 3;
pub const MSG_NEW_PROXY_RESP: u16 = 4;
pub const MSG_CLOSE_PROXY: u16 = 5;
pub const MSG_NEW_VISITOR: u16 = 6;
pub const MSG_NEW_VISITOR_RESP: u16 = 7;
pub const MSG_REQ_WORK_CONN: u16 = 8;
pub const MSG_NEW_WORK_CONN: u16 = 9;
pub const MSG_START_WORK_CONN: u16 = 10;
pub const MSG_PING: u16 = 11;
pub const MSG_PONG: u16 = 12;
pub const MSG_NAT_HOLE_VISITOR: u16 = 13;
pub const MSG_NAT_HOLE_CLIENT: u16 = 14;
pub const MSG_NAT_HOLE_RESP: u16 = 15;
pub const MSG_NAT_HOLE_SID: u16 = 16;

pub const MSG_CLIENT_HELLO: u16 = 0xFFFE;
pub const MSG_SERVER_HELLO: u16 = 0xFFFF;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Login {
    pub name: String,
    pub version: String,
    pub proxies: Vec<ProxyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxyEntry {
    pub name: String,
    pub proxy_type: String,
    pub secret_key: String,
    pub local_ip: String,
    pub local_port: u16,
    pub use_encryption: bool,
    pub use_compression: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LoginResp {
    pub session_id: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewProxy {
    pub name: String,
    pub proxy_type: String,
    pub secret_key: String,
    pub local_ip: String,
    pub local_port: u16,
    pub use_encryption: bool,
    pub use_compression: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewProxyResp {
    pub name: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CloseProxy {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewVisitor {
    pub name: String,
    pub proxy_name: String,
    pub secret_key: String,
    pub bind_addr: String,
    pub bind_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewVisitorResp {
    pub name: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReqWorkConn;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewWorkConn {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StartWorkConn {
    pub proxy_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Ping {
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Pong {
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClientHello {
    pub version: String,
    pub client_random: [u8; 32],
    pub crypto_algorithms: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServerHello {
    pub server_random: [u8; 32],
    pub selected_algorithm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NatHoleVisitor {
    pub transaction_id: String,
    pub proxy_name: String,
    pub protocol: String,
    pub sign_key: String,
    pub timestamp: u64,
    pub mapped_addrs: Vec<String>,
    pub assisted_addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NatHoleClient {
    pub transaction_id: String,
    pub proxy_name: String,
    pub sid: String,
    pub mapped_addrs: Vec<String>,
    pub assisted_addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NatHoleResp {
    pub sid: String,
    pub candidate_addrs: Vec<String>,
    pub assisted_addrs: Vec<String>,
    pub detect_behavior: DetectBehavior,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetectBehavior {
    pub role: String,
    pub mode: u8,
    pub ttl: u8,
    pub timeout_ms: u64,
    pub port_range_start: u16,
    pub port_range_end: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NatHoleSid {
    pub sid: String,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Login(Login),
    LoginResp(LoginResp),
    NewProxy(NewProxy),
    NewProxyResp(NewProxyResp),
    CloseProxy(CloseProxy),
    NewVisitor(NewVisitor),
    NewVisitorResp(NewVisitorResp),
    ReqWorkConn(ReqWorkConn),
    NewWorkConn(NewWorkConn),
    StartWorkConn(StartWorkConn),
    Ping(Ping),
    Pong(Pong),
    ClientHello(ClientHello),
    ServerHello(ServerHello),
    NatHoleVisitor(NatHoleVisitor),
    NatHoleClient(NatHoleClient),
    NatHoleResp(NatHoleResp),
    NatHoleSid(NatHoleSid),
}

impl Message {
    pub fn msg_type(&self) -> u16 {
        match self {
            Message::Login(_) => MSG_LOGIN,
            Message::LoginResp(_) => MSG_LOGIN_RESP,
            Message::NewProxy(_) => MSG_NEW_PROXY,
            Message::NewProxyResp(_) => MSG_NEW_PROXY_RESP,
            Message::CloseProxy(_) => MSG_CLOSE_PROXY,
            Message::NewVisitor(_) => MSG_NEW_VISITOR,
            Message::NewVisitorResp(_) => MSG_NEW_VISITOR_RESP,
            Message::ReqWorkConn(_) => MSG_REQ_WORK_CONN,
            Message::NewWorkConn(_) => MSG_NEW_WORK_CONN,
            Message::StartWorkConn(_) => MSG_START_WORK_CONN,
            Message::Ping(_) => MSG_PING,
            Message::Pong(_) => MSG_PONG,
            Message::ClientHello(_) => MSG_CLIENT_HELLO,
            Message::ServerHello(_) => MSG_SERVER_HELLO,
            Message::NatHoleVisitor(_) => MSG_NAT_HOLE_VISITOR,
            Message::NatHoleClient(_) => MSG_NAT_HOLE_CLIENT,
            Message::NatHoleResp(_) => MSG_NAT_HOLE_RESP,
            Message::NatHoleSid(_) => MSG_NAT_HOLE_SID,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let config = bincode::config::standard();
        match self {
            Message::Login(m) => bincode::serde::encode_to_vec(m, config),
            Message::LoginResp(m) => bincode::serde::encode_to_vec(m, config),
            Message::NewProxy(m) => bincode::serde::encode_to_vec(m, config),
            Message::NewProxyResp(m) => bincode::serde::encode_to_vec(m, config),
            Message::CloseProxy(m) => bincode::serde::encode_to_vec(m, config),
            Message::NewVisitor(m) => bincode::serde::encode_to_vec(m, config),
            Message::NewVisitorResp(m) => bincode::serde::encode_to_vec(m, config),
            Message::ReqWorkConn(m) => bincode::serde::encode_to_vec(m, config),
            Message::NewWorkConn(m) => bincode::serde::encode_to_vec(m, config),
            Message::StartWorkConn(m) => bincode::serde::encode_to_vec(m, config),
            Message::Ping(m) => bincode::serde::encode_to_vec(m, config),
            Message::Pong(m) => bincode::serde::encode_to_vec(m, config),
            Message::ClientHello(m) => bincode::serde::encode_to_vec(m, config),
            Message::ServerHello(m) => bincode::serde::encode_to_vec(m, config),
            Message::NatHoleVisitor(m) => bincode::serde::encode_to_vec(m, config),
            Message::NatHoleClient(m) => bincode::serde::encode_to_vec(m, config),
            Message::NatHoleResp(m) => bincode::serde::encode_to_vec(m, config),
            Message::NatHoleSid(m) => bincode::serde::encode_to_vec(m, config),
        }.expect("bincode encode should not fail")
    }

    pub fn decode(msg_type: u16, payload: &[u8]) -> Result<Self, bincode::error::DecodeError> {
        let config = bincode::config::standard();
        match msg_type {
            MSG_LOGIN => Ok(Message::Login(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_LOGIN_RESP => Ok(Message::LoginResp(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NEW_PROXY => Ok(Message::NewProxy(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NEW_PROXY_RESP => Ok(Message::NewProxyResp(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_CLOSE_PROXY => Ok(Message::CloseProxy(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NEW_VISITOR => Ok(Message::NewVisitor(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NEW_VISITOR_RESP => Ok(Message::NewVisitorResp(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_REQ_WORK_CONN => Ok(Message::ReqWorkConn(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NEW_WORK_CONN => Ok(Message::NewWorkConn(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_START_WORK_CONN => Ok(Message::StartWorkConn(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_PING => Ok(Message::Ping(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_PONG => Ok(Message::Pong(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_CLIENT_HELLO => Ok(Message::ClientHello(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_SERVER_HELLO => Ok(Message::ServerHello(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NAT_HOLE_VISITOR => Ok(Message::NatHoleVisitor(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NAT_HOLE_CLIENT => Ok(Message::NatHoleClient(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NAT_HOLE_RESP => Ok(Message::NatHoleResp(bincode::serde::decode_from_slice(payload, config)?.0)),
            MSG_NAT_HOLE_SID => Ok(Message::NatHoleSid(bincode::serde::decode_from_slice(payload, config)?.0)),
            _ => Err(bincode::error::DecodeError::UnexpectedVariant {
                allowed: &bincode::error::AllowedVariants::None,
                found: msg_type as u32,
                type_name: "Message",
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_login() {
        let msg = Message::Login(Login {
            name: "test-client".into(),
            version: "0.1.0".into(),
            proxies: vec![],
        });
        let encoded = msg.encode();
        let decoded = Message::decode(msg.msg_type(), &encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn roundtrip_client_hello() {
        let msg = Message::ClientHello(ClientHello {
            version: "0.1.0".into(),
            client_random: [42u8; 32],
            crypto_algorithms: vec!["aes-256-gcm".into(), "xchacha20-poly1305".into()],
        });
        let encoded = msg.encode();
        let decoded = Message::decode(msg.msg_type(), &encoded).unwrap();
        assert_eq!(msg, decoded);
    }

    #[test]
    fn roundtrip_nat_hole_visitor() {
        let msg = Message::NatHoleVisitor(NatHoleVisitor {
            transaction_id: "tx-001".into(),
            proxy_name: "p2p-ssh".into(),
            protocol: "tcp".into(),
            sign_key: "secret".into(),
            timestamp: 1234567890,
            mapped_addrs: vec!["1.2.3.4:5000".into()],
            assisted_addrs: vec!["10.0.0.1:5000".into()],
        });
        let encoded = msg.encode();
        let decoded = Message::decode(msg.msg_type(), &encoded).unwrap();
        assert_eq!(msg, decoded);
    }
}
```

- [ ] **Step 2: Update proto/mod.rs to export msg**

```rust
pub mod frame;
pub mod msg;

pub use frame::{Frame, FrameCodec};
pub use msg::*;
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p retun-core -- proto::msg`
Expected: all PASS

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/proto/msg.rs retun-core/src/proto/mod.rs
git commit -m "feat: add all message types with bincode serialization"
```

---

## Task 5: Protocol — Crypto (AEAD + Key Derivation)

**Files:**
- Create: `retun-core/src/proto/crypto.rs`
- Modify: `retun-core/src/proto/mod.rs`
- Test: inline tests

- [ ] **Step 1: Write failing test for key derivation and encrypt/decrypt roundtrip**

In `retun-core/src/proto/crypto.rs`:

```rust
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use chacha20poly1305::ChaCha20Poly1305;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("encryption failed: {0}")]
    Encrypt(String),
    #[error("decryption failed: {0}")]
    Decrypt(String),
    #[error("unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("nonce overflow")]
    NonceOverflow,
}

pub const AES_256_GCM: &str = "aes-256-gcm";
pub const XCHACHA20_POLY1305: &str = "xchacha20-poly1305";

pub fn derive_session_key(token: &str, client_random: &[u8; 32], server_random: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(token.as_bytes());
    hasher.update(client_random);
    hasher.update(server_random);
    *hasher.finalize().as_bytes()
}

pub struct SessionCrypto {
    cipher: Cipher,
    encrypt_counter: u64,
    decrypt_counter: u64,
}

enum Cipher {
    Aes256Gcm(Aes256Gcm),
    XChaCha20Poly1305(ChaCha20Poly1305),
}

impl SessionCrypto {
    pub fn new(algorithm: &str, key: &[u8; 32]) -> Result<Self, CryptoError> {
        let cipher = match algorithm {
            AES_256_GCM => {
                let key = aes_gcm::Key::<Aes256Gcm>::from_slice(key);
                Cipher::Aes256Gcm(Aes256Gcm::new(key))
            }
            XCHACHA20_POLY1305 => {
                let key = chacha20poly1305::Key::from_slice(key);
                Cipher::XChaCha20Poly1305(ChaCha20Poly1305::new(key))
            }
            _ => return Err(CryptoError::UnsupportedAlgorithm(algorithm.into())),
        };
        Ok(Self {
            cipher,
            encrypt_counter: 0,
            decrypt_counter: 0,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = self.nonce_from_counter(self.encrypt_counter)?;
        self.encrypt_counter = self.encrypt_counter.checked_add(1).ok_or(CryptoError::NonceOverflow)?;
        match &self.cipher {
            Cipher::Aes256Gcm(c) => c.encrypt(&nonce, plaintext).map_err(|e| CryptoError::Encrypt(e.to_string())),
            Cipher::XChaCha20Poly1305(c) => c.encrypt(&nonce, plaintext).map_err(|e| CryptoError::Encrypt(e.to_string())),
        }
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let nonce = self.nonce_from_counter(self.decrypt_counter)?;
        self.decrypt_counter = self.decrypt_counter.checked_add(1).ok_or(CryptoError::NonceOverflow)?;
        match &self.cipher {
            Cipher::Aes256Gcm(c) => c.decrypt(&nonce, ciphertext).map_err(|e| CryptoError::Decrypt(e.to_string())),
            Cipher::XChaCha20Poly1305(c) => c.decrypt(&nonce, ciphertext).map_err(|e| CryptoError::Decrypt(e.to_string())),
        }
    }

    fn nonce_from_counter(&self, counter: u64) -> Result<Nonce, CryptoError> {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&counter.to_be_bytes());
        Ok(Nonce::from(nonce_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_deterministic() {
        let key1 = derive_session_key("token", &[1u8; 32], &[2u8; 32]);
        let key2 = derive_session_key("token", &[1u8; 32], &[2u8; 32]);
        assert_eq!(key1, key2);
    }

    #[test]
    fn derive_key_differs_for_different_tokens() {
        let key1 = derive_session_key("token1", &[1u8; 32], &[2u8; 32]);
        let key2 = derive_session_key("token2", &[1u8; 32], &[2u8; 32]);
        assert_ne!(key1, key2);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_aes() {
        let key = derive_session_key("test-token", &[1u8; 32], &[2u8; 32]);
        let mut crypto = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let plaintext = b"hello world";
        let encrypted = crypto.encrypt(plaintext).unwrap();
        assert_ne!(&encrypted[..], plaintext);
        let decrypted = crypto.decrypt(&encrypted).unwrap();
        assert_eq!(&decrypted[..], plaintext);
    }

    #[test]
    fn encrypt_decrypt_roundtrip_chacha() {
        let key = derive_session_key("test-token", &[1u8; 32], &[2u8; 32]);
        let mut crypto = SessionCrypto::new(XCHACHA20_POLY1305, &key).unwrap();
        let plaintext = b"hello world";
        let encrypted = crypto.encrypt(plaintext).unwrap();
        let decrypted = crypto.decrypt(&encrypted).unwrap();
        assert_eq!(&decrypted[..], plaintext);
    }

    #[test]
    fn wrong_key_fails_decrypt() {
        let key1 = derive_session_key("token1", &[1u8; 32], &[2u8; 32]);
        let key2 = derive_session_key("token2", &[1u8; 32], &[2u8; 32]);
        let mut encryptor = SessionCrypto::new(AES_256_GCM, &key1).unwrap();
        let mut decryptor = SessionCrypto::new(AES_256_GCM, &key2).unwrap();
        let encrypted = encryptor.encrypt(b"secret").unwrap();
        assert!(decryptor.decrypt(&encrypted).is_err());
    }

    #[test]
    fn decrypt_rejects_replay() {
        let key = derive_session_key("token", &[1u8; 32], &[2u8; 32]);
        let mut crypto = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let encrypted = crypto.encrypt(b"msg1").unwrap();
        let _ = crypto.encrypt(b"msg2").unwrap();
        let mut replay = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let _ = replay.decrypt(&encrypted).unwrap();
        let encrypted_again = replay.encrypt(b"msg3").unwrap();
        assert!(replay.decrypt(&encrypted_again).is_err());
    }

    #[test]
    fn multiple_messages_ordering() {
        let key = derive_session_key("token", &[1u8; 32], &[2u8; 32]);
        let mut encryptor = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let mut decryptor = SessionCrypto::new(AES_256_GCM, &key).unwrap();
        let msgs: Vec<&[u8]> = vec![b"one", b"two", b"three"];
        let encrypted: Vec<Vec<u8>> = msgs.iter().map(|m| encryptor.encrypt(m).unwrap()).collect();
        for (i, enc) in encrypted.iter().enumerate() {
            let dec = decryptor.decrypt(enc).unwrap();
            assert_eq!(&dec[..], msgs[i]);
        }
    }
}
```

- [ ] **Step 2: Update proto/mod.rs**

```rust
pub mod frame;
pub mod msg;
pub mod crypto;

pub use frame::{Frame, FrameCodec};
pub use msg::*;
pub use crypto::{SessionCrypto, derive_session_key, CryptoError, AES_256_GCM, XCHACHA20_POLY1305};
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p retun-core -- proto::crypto`
Expected: all PASS

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/proto/crypto.rs retun-core/src/proto/mod.rs
git commit -m "feat: add AEAD crypto with BLAKE3 key derivation and nonce management"
```

---

## Task 6: Protocol — Compression

**Files:**
- Create: `retun-core/src/proto/compress.rs`
- Modify: `retun-core/src/proto/mod.rs`
- Test: inline tests

- [ ] **Step 1: Write compress/decompress helpers with tests**

In `retun-core/src/proto/compress.rs`:

```rust
use std::io;

pub fn compress(data: &[u8]) -> io::Result<Vec<u8>> {
    use snap::raw::{Encoder, max_compress_len};
    let mut encoder = Encoder::new();
    let mut compressed = vec![0u8; max_compress_len(data.len())];
    let len = encoder.compress(data, &mut compressed).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    compressed.truncate(len);
    Ok(compressed)
}

pub fn decompress(data: &[u8]) -> io::Result<Vec<u8>> {
    use snap::raw::{Decoder, decompress_len};
    let (expected_len, _) = decompress_len(data).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    let mut decoder = Decoder::new();
    let mut decompressed = vec![0u8; expected_len];
    let len = decoder.decompress(data, &mut decompressed).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    decompressed.truncate(len);
    Ok(decompressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data = b"hello world, this is some compressible text that repeats. hello world.";
        let compressed = compress(data).unwrap();
        let decompressed = decompress(&compressed).unwrap();
        assert_eq!(&decompressed[..], data);
    }

    #[test]
    fn compressed_is_smaller_for_repetitive_data() {
        let data = "aaaa".repeat(1000);
        let compressed = compress(data.as_bytes()).unwrap();
        assert!(compressed.len() < data.len());
    }

    #[test]
    fn roundtrip_empty() {
        let compressed = compress(b"").unwrap();
        let decompressed = decompress(&compressed).unwrap();
        assert!(decompressed.is_empty());
    }
}
```

- [ ] **Step 2: Update proto/mod.rs to export compress**

```rust
pub mod frame;
pub mod msg;
pub mod crypto;
pub mod compress;

pub use frame::{Frame, FrameCodec};
pub use msg::*;
pub use crypto::{SessionCrypto, derive_session_key, CryptoError, AES_256_GCM, XCHACHA20_POLY1305};
pub use compress::{compress, decompress};
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p retun-core -- proto::compress`
Expected: all PASS

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/proto/compress.rs retun-core/src/proto/mod.rs
git commit -m "feat: add Snappy compress/decompress helpers"
```

---

## Task 7: Protocol — Handshake

**Files:**
- Create: `retun-core/src/proto/handshake.rs`
- Modify: `retun-core/src/proto/mod.rs`
- Test: inline tests

- [ ] **Step 1: Write handshake logic with tests**

In `retun-core/src/proto/handshake.rs`:

```rust
use crate::proto::crypto::{derive_session_key, SessionCrypto, AES_256_GCM, XCHACHA20_POLY1305};
use crate::proto::frame::{Frame, FrameCodec};
use crate::proto::msg::{ClientHello, ServerHello, Message};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::Framed;

#[derive(Debug)]
pub struct HandshakeResult {
    pub crypto: SessionCrypto,
    pub selected_algorithm: String,
}

pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    framed: &mut Framed<S, FrameCodec>,
    token: &str,
    supported_algorithms: &[&str],
) -> anyhow::Result<HandshakeResult> {
    let mut client_random = [0u8; 32];
    rand::rng().fill_bytes(&mut client_random);

    let hello = ClientHello {
        version: env!("CARGO_PKG_VERSION").into(),
        client_random,
        crypto_algorithms: supported_algorithms.iter().map(|s| (*s).into()).collect(),
    };
    let payload = Message::ClientHello(hello).encode();
    framed.send(Frame::new(crate::proto::msg::MSG_CLIENT_HELLO, payload)).await?;

    let server_frame = framed.next().await.ok_or_else(|| anyhow::anyhow!("connection closed during handshake"))??;
    if server_frame.msg_type != crate::proto::msg::MSG_SERVER_HELLO {
        anyhow::bail!("expected ServerHello, got type {}", server_frame.msg_type);
    }

    let server_hello: ServerHello = bincode::serde::decode_from_slice(&server_frame.payload, bincode::config::standard())?.0;

    if !supported_algorithms.contains(&server_hello.selected_algorithm.as_str()) {
        anyhow::bail!("server selected unsupported algorithm: {}", server_hello.selected_algorithm);
    }

    let key = derive_session_key(token, &client_random, &server_hello.server_random);
    let crypto = SessionCrypto::new(&server_hello.selected_algorithm, &key)?;

    Ok(HandshakeResult {
        crypto,
        selected_algorithm: server_hello.selected_algorithm,
    })
}

pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    framed: &mut Framed<S, FrameCodec>,
    token: &str,
    preferred_algorithm: &str,
) -> anyhow::Result<(HandshakeResult, ClientHello)> {
    let client_frame = framed.next().await.ok_or_else(|| anyhow::anyhow!("connection closed during handshake"))??;
    if client_frame.msg_type != crate::proto::msg::MSG_CLIENT_HELLO {
        anyhow::bail!("expected ClientHello, got type {}", client_frame.msg_type);
    }

    let client_hello: ClientHello = bincode::serde::decode_from_slice(&client_frame.payload, bincode::config::standard())?.0;

    let selected = if client_hello.crypto_algorithms.contains(&preferred_algorithm.to_string()) {
        preferred_algorithm
    } else if client_hello.crypto_algorithms.contains(&AES_256_GCM.to_string()) {
        AES_256_GCM
    } else {
        anyhow::bail!("no supported algorithm found");
    };

    let mut server_random = [0u8; 32];
    rand::rng().fill_bytes(&mut server_random);

    let server_hello = ServerHello {
        server_random,
        selected_algorithm: selected.into(),
    };
    let payload = Message::ServerHello(server_hello.clone()).encode();
    framed.send(Frame::new(crate::proto::msg::MSG_SERVER_HELLO, payload)).await?;

    let key = derive_session_key(token, &client_hello.client_random, &server_random);
    let crypto = SessionCrypto::new(selected, &key)?;

    Ok((HandshakeResult {
        crypto,
        selected_algorithm: selected.into(),
    }, client_hello))
}

use futures::StreamExt;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{DuplexStream, duplex};
    use tokio_util::codec::Framed;

    async fn setup_framed_pair() -> (Framed<DuplexStream, FrameCodec>, Framed<DuplexStream, FrameCodec>) {
        let (client_io, server_io) = duplex(4096);
        let client = Framed::new(client_io, FrameCodec);
        let server = Framed::new(server_io, FrameCodec);
        (client, server)
    }

    #[tokio::test]
    async fn handshake_roundtrip() {
        let (mut client_framed, mut server_framed) = setup_framed_pair().await;
        let token = "test-token";

        let client_handle = tokio::spawn(async move {
            client_handshake(&mut client_framed, token, &[AES_256_GCM]).await
        });
        let server_handle = tokio::spawn(async move {
            server_handshake(&mut server_framed, token, AES_256_GCM).await
        });

        let client_result = client_handle.await.unwrap().unwrap();
        let (server_result, _) = server_handle.await.unwrap().unwrap();

        assert_eq!(client_result.selected_algorithm, AES_256_GCM);
        assert_eq!(server_result.selected_algorithm, AES_256_GCM);

        let test_data = b"test message";
        let encrypted = client_result.crypto.encrypt(test_data).unwrap();
        let decrypted = server_result.crypto.decrypt(&encrypted).unwrap();
        assert_eq!(&decrypted[..], test_data);
    }

    #[tokio::test]
    async fn handshake_wrong_token_fails_decrypt() {
        let (mut client_framed, mut server_framed) = setup_framed_pair().await;

        let client_handle = tokio::spawn(async move {
            client_handshake(&mut client_framed, "token-a", &[AES_256_GCM]).await
        });
        let server_handle = tokio::spawn(async move {
            server_handshake(&mut server_framed, "token-b", AES_256_GCM).await
        });

        let client_result = client_handle.await.unwrap().unwrap();
        let (server_result, _) = server_handle.await.unwrap().unwrap();

        let encrypted = client_result.crypto.encrypt(b"secret").unwrap();
        assert!(server_result.crypto.decrypt(&encrypted).is_err());
    }
}
```

- [ ] **Step 2: Update proto/mod.rs**

Add `pub mod handshake;` and `pub use handshake::{client_handshake, server_handshake, HandshakeResult};`

- [ ] **Step 3: Run tests**

Run: `cargo test -p retun-core -- proto::handshake`
Expected: all PASS

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/proto/handshake.rs retun-core/src/proto/mod.rs
git commit -m "feat: add client/server handshake with key derivation"
```

---

## Task 8: Transport — TCP

**Files:**
- Create: `retun-core/src/transport/mod.rs`
- Create: `retun-core/src/transport/tcp.rs`
- Test: inline tests

- [ ] **Step 1: Define Transport trait and implement TCP transport**

In `retun-core/src/transport/mod.rs`:

```rust
pub mod tcp;

use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait Transport: Send + Sync + 'static {
    type Listener: Listener;
    type Stream: AsyncRead + AsyncWrite + Send + Unpin;

    async fn bind(&self, addr: SocketAddr) -> std::io::Result<Self::Listener>;
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<Self::Stream>;
}

pub trait Listener: Send {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin;

    async fn accept(&mut self) -> std::io::Result<(Self::Stream, SocketAddr)>;
    fn local_addr(&self) -> std::io::Result<SocketAddr>;
}
```

In `retun-core/src/transport/tcp.rs`:

```rust
use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncRead, AsyncWrite};
use super::{Transport, Listener};

pub struct TcpTransport;

pub struct TcpListenerWrapper {
    inner: TcpListener,
}

impl Transport for TcpTransport {
    type Listener = TcpListenerWrapper;
    type Stream = TcpStream;

    async fn bind(&self, addr: SocketAddr) -> std::io::Result<Self::Listener> {
        TcpListener::bind(addr).await.map(|inner| TcpListenerWrapper { inner })
    }

    async fn connect(&self, addr: SocketAddr) -> std::io::Result<Self::Stream> {
        TcpStream::connect(addr).await
    }
}

impl Listener for TcpListenerWrapper {
    type Stream = TcpStream;

    async fn accept(&mut self) -> std::io::Result<(Self::Stream, SocketAddr)> {
        self.inner.accept().await
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tcp_connect_and_echo() {
        let transport = TcpTransport;
        let mut listener = transport.bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
        });

        let mut client = transport.connect(addr).await.unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");

        server.await.unwrap();
    }
}
```

- [ ] **Step 2: Run tests**

Run: `cargo test -p retun-core -- transport::tcp`
Expected: PASS

- [ ] **Step 3: Commit**

```bash
git add retun-core/src/transport/
git commit -m "feat: add Transport trait and TCP transport implementation"
```

---

## Task 9: Transport — KCP

**Files:**
- Create: `retun-core/src/transport/kcp.rs`
- Modify: `retun-core/src/transport/mod.rs`

- [ ] **Step 1: Implement KCP transport**

KCP runs over UDP. The `tokio-kcp` crate provides a `KcpStream`/`KcpListener` similar to TCP.

In `retun-core/src/transport/kcp.rs`:

```rust
use std::net::SocketAddr;
use tokio_kcp::{KcpListener, KcpStream};
use super::{Transport, Listener};

pub struct KcpTransport {
    pub token: String,
}

pub struct KcpListenerWrapper {
    inner: KcpListener,
}

impl Transport for KcpTransport {
    type Listener = KcpListenerWrapper;
    type Stream = KcpStream;

    async fn bind(&self, addr: SocketAddr) -> std::io::Result<Self::Listener> {
        KcpListener::bind(addr, self.token.as_str()).await.map(|inner| KcpListenerWrapper { inner })
    }

    async fn connect(&self, addr: SocketAddr) -> std::io::Result<Self::Stream> {
        KcpStream::connect(addr, self.token.as_str()).await
    }
}

impl Listener for KcpListenerWrapper {
    type Stream = KcpStream;

    async fn accept(&mut self) -> std::io::Result<(Self::Stream, SocketAddr)> {
        self.inner.accept().await
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}
```

- [ ] **Step 2: Update transport/mod.rs**

Add `pub mod kcp;` and re-export.

- [ ] **Step 3: Verify compilation**

Run: `cargo build -p retun-core`
Expected: compiles

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/transport/
git commit -m "feat: add KCP transport implementation"
```

---

## Task 10: Auth Module

**Files:**
- Create: `retun-core/src/auth/mod.rs`
- Test: inline tests

- [ ] **Step 1: Implement token auth with tests**

In `retun-core/src/auth/mod.rs`:

```rust
#[derive(Debug, Clone)]
pub struct TokenAuth {
    pub token: String,
}

impl TokenAuth {
    pub fn new(token: &str) -> Self {
        Self { token: token.into() }
    }

    pub fn verify(&self, token: &str) -> bool {
        // Constant-time comparison to prevent timing attacks
        crate::util::constant_time_eq(&self.token.as_bytes(), token.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_token_passes() {
        let auth = TokenAuth::new("my-secret");
        assert!(auth.verify("my-secret"));
    }

    #[test]
    fn wrong_token_fails() {
        let auth = TokenAuth::new("my-secret");
        assert!(!auth.verify("wrong"));
    }

    #[test]
    fn empty_token_fails() {
        let auth = TokenAuth::new("my-secret");
        assert!(!auth.verify(""));
    }
}
```

- [ ] **Step 2: Implement constant_time_eq in util**

In `retun-core/src/util/mod.rs`:

```rust
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_strings() {
        assert!(constant_time_eq(b"hello", b"hello"));
    }

    #[test]
    fn different_strings() {
        assert!(!constant_time_eq(b"hello", b"world"));
    }

    #[test]
    fn different_lengths() {
        assert!(!constant_time_eq(b"hello", b"hell"));
    }
}
```

- [ ] **Step 3: Run tests**

Run: `cargo test -p retun-core -- auth util`
Expected: all PASS

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/auth/ retun-core/src/util/
git commit -m "feat: add token auth with constant-time comparison"
```

---

## Task 11: Metrics Module

**Files:**
- Create: `retun-core/src/metrics/mod.rs`

- [ ] **Step 1: Define Prometheus metrics**

In `retun-core/src/metrics/mod.rs`:

```rust
use prometheus::{IntCounter, IntGauge, Histogram, Registry, opts, histogram_opts};

pub struct Metrics {
    pub registry: Registry,

    pub clients_connected: IntGauge,
    pub proxies_active: IntGauge,
    pub visitors_active: IntGauge,

    pub bytes_relayed_total: IntCounter,
    pub connections_total: IntCounter,
    pub connection_errors_total: IntCounter,

    pub relay_duration: Histogram,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new();

        let clients_connected = IntGauge::new("retun_clients_connected", "Number of connected clients").unwrap();
        let proxies_active = IntGauge::new("retun_proxies_active", "Number of active proxies").unwrap();
        let visitors_active = IntGauge::new("retun_visitors_active", "Number of active visitors").unwrap();

        let bytes_relayed_total = IntCounter::new("retun_bytes_relayed_total", "Total bytes relayed").unwrap();
        let connections_total = IntCounter::new("retun_connections_total", "Total connections handled").unwrap();
        let connection_errors_total = IntCounter::new("retun_connection_errors_total", "Total connection errors").unwrap();

        let relay_duration = Histogram::with_opts(
            histogram_opts!("retun_relay_duration_seconds", "Duration of relay connections")
        ).unwrap();

        registry.register(Box::new(clients_connected.clone())).unwrap();
        registry.register(Box::new(proxies_active.clone())).unwrap();
        registry.register(Box::new(visitors_active.clone())).unwrap();
        registry.register(Box::new(bytes_relayed_total.clone())).unwrap();
        registry.register(Box::new(connections_total.clone())).unwrap();
        registry.register(Box::new(connection_errors_total.clone())).unwrap();
        registry.register(Box::new(relay_duration.clone())).unwrap();

        Self {
            registry,
            clients_connected,
            proxies_active,
            visitors_active,
            bytes_relayed_total,
            connections_total,
            connection_errors_total,
            relay_duration,
        }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
```

- [ ] **Step 2: Update lib.rs to include metrics**

```rust
pub mod config;
pub mod proto;
pub mod transport;
pub mod auth;
pub mod metrics;
pub mod util;
```

- [ ] **Step 3: Verify compilation**

Run: `cargo build -p retun-core`
Expected: compiles

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/metrics/ retun-core/src/lib.rs
git commit -m "feat: add Prometheus metrics definitions"
```

---

## Task 12: Server CLI + Service Skeleton

**Files:**
- Modify: `retuns/src/main.rs`
- Create: `retuns/src/service.rs`

- [ ] **Step 1: Implement server CLI with clap**

In `retuns/src/main.rs`:

```rust
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "retuns", version, about = "retun reverse proxy server")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(short = 'c', long, default_value = "retuns.toml")]
    config: PathBuf,

    #[arg(long)]
    log_level: Option<String>,

    #[arg(long, default_value = "text")]
    log_format: String,
}

#[derive(Subcommand)]
enum Commands {
    Status,
    Proxies,
    Clients,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let config_str = std::fs::read_to_string(&cli.config)
        .map_err(|e| anyhow::anyhow!("failed to read config {}: {}", cli.config.display(), e))?;
    let config: retun_core::config::ServerConfig = toml::from_str(&config_str)?;
    config.validate().map_err(|e| anyhow::anyhow!("invalid config: {}", e))?;

    init_tracing(
        cli.log_level.as_deref().or_else(|| config.log.as_ref().map(|l| l.level.as_str())).unwrap_or("info"),
        &cli.log_format,
    );

    match cli.command {
        Some(Commands::Status) => api_get(&config, "/api/status").await?,
        Some(Commands::Proxies) => api_get(&config, "/api/proxies").await?,
        Some(Commands::Clients) => api_get(&config, "/api/clients").await?,
        None => {
            tracing::info!("starting retuns server on {}:{}", config.bind_addr, config.bind_port);
            retuns::service::run(config).await?;
        }
    }
    Ok(())
}

fn init_tracing(level: &str, format: &str) {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(level));

    match format {
        "json" => {
            fmt().json().with_env_filter(filter).init();
        }
        _ => {
            fmt().with_env_filter(filter).init();
        }
    }
}

async fn api_get(config: &retun_core::config::ServerConfig, path: &str) -> anyhow::Result<()> {
    let web = config.web.as_ref();
    let addr = web.map(|w| w.addr.as_str()).unwrap_or("127.0.0.1");
    let port = web.map(|w| w.port).unwrap_or(7500);

    let mut stream = tokio::net::TcpStream::connect(format!("{}:{}", addr, port)).await?;
    let request = format!("GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n", path, addr, port);
    tokio::io::AsyncWriteExt::write_all(&mut stream, request.as_bytes()).await?;

    let mut response = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut response).await?;
    let body = String::from_utf8_lossy(&response);
    // Skip HTTP headers (find blank line)
    if let Some(idx) = body.find("\r\n\r\n") {
        println!("{}", &body[idx + 4..]);
    } else {
        println!("{}", body);
    }
    Ok(())
}
```

Note: No reqwest needed — uses raw TCP + HTTP/1.1 for CLI commands.

- [ ] **Step 2: Create service.rs placeholder**

```rust
pub async fn run(config: retun_core::config::ServerConfig) -> anyhow::Result<()> {
    let transport = retun_core::transport::tcp::TcpTransport;
    let mut listener = transport.bind(format!("{}:{}", config.bind_addr, config.bind_port).parse()?).await?;
    tracing::info!("listening on {}", listener.local_addr()?);

    // TODO: accept loop, control sessions, proxy management
    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down");
    Ok(())
}
```

- [ ] **Step 3: Verify compilation**

Run: `cargo build -p retuns`
Expected: compiles

- [ ] **Step 4: Commit**

```bash
git add retuns/
git commit -m "feat: add server CLI with clap and service skeleton"
```

---

## Task 13: Client CLI + Service Skeleton

**Files:**
- Modify: `retunc/src/main.rs`
- Create: `retunc/src/service.rs`

- [ ] **Step 1: Implement client CLI with clap**

In `retunc/src/main.rs`:

```rust
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "retunc", version, about = "retun reverse proxy client")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(short = 'c', long, default_value = "retunc.toml")]
    config: PathBuf,

    #[arg(long)]
    log_level: Option<String>,

    #[arg(long, default_value = "text")]
    log_format: String,
}

#[derive(Subcommand)]
enum Commands {
    Verify,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let config_str = std::fs::read_to_string(&cli.config)
        .map_err(|e| anyhow::anyhow!("failed to read config {}: {}", cli.config.display(), e))?;
    let config: retun_core::config::ClientConfig = toml::from_str(&config_str)?;

    match cli.command {
        Some(Commands::Verify) => {
            config.validate().map_err(|e| anyhow::anyhow!("invalid config: {}", e))?;
            println!("config valid");
        }
        None => {
            config.validate().map_err(|e| anyhow::anyhow!("invalid config: {}", e))?;
            init_tracing(
                cli.log_level.as_deref().or_else(|| config.log.as_ref().map(|l| l.level.as_str())).unwrap_or("info"),
                &cli.log_format,
            );
            tracing::info!("starting retunc client, connecting to {}:{}", config.server_addr, config.server_port);
            retunc::service::run(config).await?;
        }
    }
    Ok(())
}

fn init_tracing(level: &str, format: &str) {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(level));

    match format {
        "json" => {
            fmt().json().with_env_filter(filter).init();
        }
        _ => {
            fmt().with_env_filter(filter).init();
        }
    }
}
```

- [ ] **Step 2: Create service.rs placeholder**

```rust
pub async fn run(config: retun_core::config::ClientConfig) -> anyhow::Result<()> {
    let addr = format!("{}:{}", config.server_addr, config.server_port);
    tracing::info!("connecting to {}", addr);

    // TODO: transport connect, handshake, login, proxy/visitor management
    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down");
    Ok(())
}
```

- [ ] **Step 3: Verify compilation**

Run: `cargo build -p retunc`
Expected: compiles

- [ ] **Step 4: Commit**

```bash
git add retunc/
git commit -m "feat: add client CLI with clap and service skeleton"
```

---

## Task 14: Server Proxy Manager

**Files:**
- Create: `retuns/src/proxy.rs`

- [ ] **Step 1: Implement proxy registry and visitor routing**

In `retuns/src/proxy.rs`:

```rust
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use retun_core::proto::frame::Frame;
use retun_core::proto::msg::*;
use retun_core::metrics::Metrics;

pub struct ProxyEntry {
    pub name: String,
    pub proxy_type: String,
    pub secret_key: String,
    pub client_name: String,
    pub client_tx: mpsc::Sender<Frame>,
}

pub struct ProxyManager {
    proxies: RwLock<HashMap<String, ProxyEntry>>,
    metrics: Arc<Metrics>,
}

impl ProxyManager {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            proxies: RwLock::new(HashMap::new()),
            metrics,
        }
    }

    pub async fn register_proxy(
        &self,
        name: String,
        proxy_type: String,
        secret_key: String,
        client_name: String,
        client_tx: mpsc::Sender<Frame>,
    ) -> NewProxyResp {
        tracing::info!(client = %client_name, proxy = %name, "new proxy registered");

        let entry = ProxyEntry {
            name: name.clone(),
            proxy_type,
            secret_key,
            client_name,
            client_tx,
        };
        self.proxies.write().await.insert(name.clone(), entry);
        self.metrics.proxies_active.inc();

        NewProxyResp { name, error: String::new() }
    }

    pub async fn unregister_proxy(&self, name: &str, client_name: &str) {
        let mut proxies = self.proxies.write().await;
        if let Some(entry) = proxies.get(name) {
            if entry.client_name == client_name {
                proxies.remove(name);
                self.metrics.proxies_active.dec();
                tracing::info!(client = %client_name, proxy = %name, "proxy closed");
            }
        }
    }

    pub async fn unregister_all_for_client(&self, client_name: &str) {
        let names: Vec<String> = self.proxies.read().await
            .iter()
            .filter(|(_, v)| v.client_name == client_name)
            .map(|(k, _)| k.clone())
            .collect();
        let mut proxies = self.proxies.write().await;
        for name in &names {
            proxies.remove(name);
            self.metrics.proxies_active.dec();
        }
    }

    pub async fn handle_visitor(&self, nv: NewVisitor) -> NewVisitorResp {
        tracing::info!(visitor = %nv.name, proxy = %nv.proxy_name, "new visitor");

        let (secret_key_match, client_tx) = {
            let proxies = self.proxies.read().await;
            match proxies.get(&nv.proxy_name) {
                Some(entry) => (entry.secret_key == nv.secret_key, entry.client_tx.clone()),
                None => {
                    return NewVisitorResp { name: nv.name, error: "proxy not found".into() };
                }
            }
        };

        if !secret_key_match {
            return NewVisitorResp { name: nv.name, error: "invalid secret_key".into() };
        }

        let req_frame = Frame::new(MSG_REQ_WORK_CONN, Vec::new());
        if let Err(e) = client_tx.send(req_frame).await {
            return NewVisitorResp { name: nv.name, error: format!("failed to request work conn: {}", e) };
        }

        NewVisitorResp { name: nv.name, error: String::new() }
    }
}
```

- [ ] **Step 2: Commit**

```bash
git add retuns/src/proxy.rs
git commit -m "feat: add server proxy manager with registry and visitor routing"
```

---

## Task 14b: Server Control Session

**Files:**
- Create: `retuns/src/control.rs`

- [ ] **Step 1: Implement per-client control session (protocol layer)**

In `retuns/src/control.rs`:

```rust
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, RwLock, Mutex};
use tokio_util::codec::Framed;
use retun_core::proto::frame::{Frame, FrameCodec};
use retun_core::proto::msg::*;
use retun_core::proto::crypto::SessionCrypto;
use retun_core::auth::TokenAuth;
use retun_core::metrics::Metrics;
use futures::StreamExt;
use crate::proxy::ProxyManager;

pub struct SharedState {
    pub proxy_manager: Arc<ProxyManager>,
    pub clients: RwLock<HashMap<String, mpsc::Sender<Frame>>>,
    pub metrics: Arc<Metrics>,
    pub auth: TokenAuth,
}

pub struct ControlSession<S: AsyncRead + AsyncWrite + Unpin> {
    framed: Framed<S, FrameCodec>,
    crypto: SessionCrypto,
    client_name: String,
    state: Arc<SharedState>,
    work_conn_tx: mpsc::Sender<Frame>,
    work_conn_rx: Mutex<mpsc::Receiver<Frame>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ControlSession<S> {
    pub fn new(
        framed: Framed<S, FrameCodec>,
        crypto: SessionCrypto,
        client_name: String,
        state: Arc<SharedState>,
    ) -> Self {
        let (work_conn_tx, work_conn_rx) = mpsc::channel(32);
        Self {
            framed,
            crypto,
            client_name,
            state,
            work_conn_tx,
            work_conn_rx: Mutex::new(work_conn_rx),
        }
    }

    pub fn work_conn_sender(&self) -> mpsc::Sender<Frame> {
        self.work_conn_tx.clone()
    }

    pub async fn run(&mut self) -> anyhow::Result<()> {
        self.state.metrics.clients_connected.inc();
        self.state.clients.write().await.insert(self.client_name.clone(), self.work_conn_sender());

        let result = self.message_loop().await;

        self.state.clients.write().await.remove(&self.client_name);
        self.state.metrics.clients_connected.dec();
        self.state.proxy_manager.unregister_all_for_client(&self.client_name).await;

        result
    }

    async fn message_loop(&mut self) -> anyhow::Result<()> {
        loop {
            tokio::select! {
                frame = self.framed.next() => {
                    match frame {
                        Some(Ok(frame)) => self.handle_frame(frame).await?,
                        Some(Err(e)) => return Err(e.into()),
                        None => return Ok(()),
                    }
                }
                work_frame = async {
                    let mut rx = self.work_conn_rx.lock().await;
                    rx.recv().await
                } => {
                    match work_frame {
                        Some(frame) => {
                            let payload = self.crypto.encrypt(&frame.payload)?;
                            self.framed.send(Frame::new(frame.msg_type, payload)).await?;
                        }
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    async fn handle_frame(&mut self, frame: Frame) -> anyhow::Result<()> {
        let decrypted = self.crypto.decrypt(&frame.payload)?;
        let msg = Message::decode(frame.msg_type, &decrypted)?;

        match msg {
            Message::Login(login) => self.handle_login(login).await,
            Message::NewProxy(np) => self.handle_new_proxy(np).await,
            Message::CloseProxy(cp) => self.handle_close_proxy(cp).await,
            Message::NewVisitor(nv) => self.handle_new_visitor(nv).await,
            Message::Ping(ping) => self.handle_ping(ping).await,
            _ => {
                tracing::warn!(client = %self.client_name, "unexpected message type: {}", frame.msg_type);
                Ok(())
            }
        }
    }

    async fn handle_login(&mut self, login: Login) -> anyhow::Result<()> {
        tracing::info!(client = %login.name, "client logged in");
        let resp = LoginResp {
            session_id: format!("{:016x}", rand::rng().next_u64()),
            error: String::new(),
        };
        self.send_message(Message::LoginResp(resp)).await
    }

    async fn handle_new_proxy(&mut self, np: NewProxy) -> anyhow::Result<()> {
        let resp = self.state.proxy_manager.register_proxy(
            np.name.clone(),
            np.proxy_type.clone(),
            np.secret_key,
            self.client_name.clone(),
            self.work_conn_sender(),
        ).await;
        self.send_message(Message::NewProxyResp(resp)).await
    }

    async fn handle_close_proxy(&mut self, cp: CloseProxy) -> anyhow::Result<()> {
        self.state.proxy_manager.unregister_proxy(&cp.name, &self.client_name).await;
        Ok(())
    }

    async fn handle_new_visitor(&mut self, nv: NewVisitor) -> anyhow::Result<()> {
        let resp = self.state.proxy_manager.handle_visitor(nv).await;
        self.send_message(Message::NewVisitorResp(resp)).await
    }

    async fn handle_ping(&mut self, ping: Ping) -> anyhow::Result<()> {
        let pong = Pong { timestamp: ping.timestamp };
        self.send_message(Message::Pong(pong)).await
    }

    async fn send_message(&mut self, msg: Message) -> anyhow::Result<()> {
        let payload = msg.encode();
        let encrypted = self.crypto.encrypt(&payload)?;
        let frame = Frame::new(msg.msg_type(), encrypted);
        self.framed.send(frame).await?;
        Ok(())
    }
}
```

- [ ] **Step 2: Verify compilation**

Run: `cargo build -p retuns`
Expected: compiles

- [ ] **Step 3: Commit**

```bash
git add retuns/src/control.rs
git commit -m "feat: add server control session (protocol layer)"
```

---

## Task 15: Server Accept Loop + API

**Files:**
- Modify: `retuns/src/service.rs`
- Create: `retuns/src/api.rs`

- [ ] **Step 1: Implement server accept loop**

Update `retuns/src/service.rs` to accept connections, perform handshake, and spawn control sessions.

- [ ] **Step 2: Implement REST API with axum**

Create `retuns/src/api.rs` with `/api/status`, `/api/proxies`, `/api/clients`, and `/metrics` endpoints.

- [ ] **Step 3: Wire accept loop + API into service.rs**

- [ ] **Step 4: Run manual test**

Start server: `cargo run -p retuns -- -c retuns.toml`
Verify: `curl http://127.0.0.1:7500/api/status`
Expected: JSON response with server status

- [ ] **Step 5: Commit**

```bash
git add retuns/src/
git commit -m "feat: add server accept loop and REST API"
```

---

## Task 16: Client Control Session

**Files:**
- Create: `retunc/src/control.rs`
- Create: `retunc/src/connector.rs`

- [ ] **Step 1: Implement connector (transport factory)**

Create `retunc/src/connector.rs` — takes transport type string + address, returns connected stream.

- [ ] **Step 2: Implement client control session**

Create `retunc/src/control.rs` — connects to server, performs handshake, sends Login, handles ReqWorkConn by opening work connections, maintains heartbeat.

- [ ] **Step 3: Implement reconnect with exponential backoff**

On connection failure: wait 1s, 2s, 4s, ... up to 60s, then retry.

- [ ] **Step 4: Verify compilation**

Run: `cargo build -p retunc`
Expected: compiles

- [ ] **Step 5: Commit**

```bash
git add retunc/src/
git commit -m "feat: add client control session with heartbeat and reconnect"
```

---

## Task 17: Client Proxy + Visitor Handlers

**Files:**
- Create: `retunc/src/proxy.rs`
- Create: `retunc/src/visitor.rs`

- [ ] **Step 1: Implement STCP proxy handler (client-side)**

When work connection arrives (StartWorkConn), relay bytes between work connection and local service (local_ip:local_port).

- [ ] **Step 2: Implement STCP visitor handler (client-side)**

Open local listener on bind_addr:bind_port. When external connection arrives, request work connection through control session, relay bytes.

- [ ] **Step 3: Wire into service.rs**

Service spawns proxy and visitor handlers after login succeeds.

- [ ] **Step 4: Commit**

```bash
git add retunc/src/
git commit -m "feat: add STCP proxy and visitor handlers"
```

---

## Task 18: Integration Test — STCP End-to-End

**Files:**
- Create: `tests/integration_stcp.rs`

- [ ] **Step 1: Write integration test**

Spin up retuns + retunc in-process. Open TCP connection to visitor's bind_port. Send data. Verify data arrives at local service. Test both directions.

- [ ] **Step 2: Run integration test**

Run: `cargo test --test integration_stcp`
Expected: PASS

- [ ] **Step 3: Commit**

```bash
git add tests/
git commit -m "test: add STCP end-to-end integration test"
```

---

## Task 19: NAT Hole Punching — STUN Discovery

**Files:**
- Create: `retun-core/src/nathole/discover.rs`
- Create: `retun-core/src/nathole/classify.rs`
- Create: `retun-core/src/nathole/mod.rs`

- [ ] **Step 1: Implement STUN-based NAT type detection**

Use `stun-rs` to send STUN Binding Requests and extract mapped addresses.

- [ ] **Step 2: Implement NAT behavior classification**

Classify NAT as EasyNAT (endpoint-independent mapping) or HardNAT (address/port-dependent mapping).

- [ ] **Step 3: Write unit tests with mock STUN responses**

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/nathole/
git commit -m "feat: add STUN NAT detection and classification"
```

---

## Task 20: NAT Hole Punching — Coordinated Punch

**Files:**
- Create: `retun-core/src/nathole/punch.rs`
- Modify: `retunc/src/visitor.rs`

- [ ] **Step 1: Implement hole punching logic**

Based on NAT types, assign sender/receiver roles. Send low-TTL probes, then normal probes. Detect success when probe received.

- [ ] **Step 2: Implement KCP wrapping after successful punch**

Wrap hole-punched UDP socket in KCP for reliable streaming.

- [ ] **Step 3: Implement XTCP visitor with fallback to STCP**

When hole punch times out, fall back to STCP connection using `fallback_to` config.

- [ ] **Step 4: Commit**

```bash
git add retun-core/src/nathole/ retunc/src/visitor.rs
git commit -m "feat: add coordinated NAT hole punching with KCP and STCP fallback"
```

---

## Task 21: XTCP Integration Test

**Files:**
- Create: `tests/integration_xtcp.rs`

- [ ] **Step 1: Write XTCP integration test**

Test with localhost (no NAT — punch should succeed). Verify P2P data relay works.

- [ ] **Step 2: Write fallback test**

Simulate punch failure, verify STCP fallback activates.

- [ ] **Step 3: Commit**

```bash
git add tests/integration_xtcp.rs
git commit -m "test: add XTCP integration test with fallback"
```

---

## Task 22: Final Wiring and Polish

**Files:**
- Modify: `retunc/src/service.rs`
- Modify: `retuns/src/service.rs`

- [ ] **Step 1: Wire graceful shutdown**

Both retuns and retunc handle SIGTERM/SIGINT: stop accepting, close proxies, wait for work connections (10s deadline), exit.

- [ ] **Step 2: Add example config files**

Create `retuns.toml.example` and `retunc.toml.example` in project root.

- [ ] **Step 3: Full build and test**

Run: `cargo test && cargo build --release`
Expected: all tests pass, release binaries build

- [ ] **Step 4: Commit**

```bash
git add .
git commit -m "feat: add graceful shutdown, example configs, final polish"
```
