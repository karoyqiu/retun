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
                allowed: &bincode::error::AllowedEnumVariants::Range { min: 0, max: 0 },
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
