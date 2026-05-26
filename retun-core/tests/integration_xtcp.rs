//! XTCP integration test.
//!
//! Since actual NAT hole punching requires real network conditions, this test
//! focuses on:
//!   1. NAT classification (single and multi-observation)
//!   2. Punch role assignment logic
//!   3. The fallback path (XTCP -> STCP relay)

use retun_core::nathole::classify::{NatType, classify_nat, classify_nat_multi};
use retun_core::nathole::punch::{PunchRole, assign_roles};
use std::net::SocketAddr;

// ---------------------------------------------------------------------------
// NAT classification tests
// ---------------------------------------------------------------------------

#[test]
fn nat_classification_no_nat() {
    let addr: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    assert_eq!(classify_nat(addr, addr), NatType::NoNAT);
}

#[test]
fn nat_classification_with_nat() {
    let local: SocketAddr = "192.168.1.100:5000".parse().unwrap();
    let mapped: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    // Single observation cannot distinguish EasyNAT from HardNAT; defaults to EasyNAT.
    assert_eq!(classify_nat(local, mapped), NatType::EasyNAT);
}

#[test]
fn nat_multi_classification_hard() {
    let local: SocketAddr = "192.168.1.100:5000".parse().unwrap();
    let mapped1: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    let mapped2: SocketAddr = "1.2.3.4:5001".parse().unwrap();
    // Different mapped ports = endpoint-dependent mapping = HardNAT.
    assert_eq!(classify_nat_multi(local, &[mapped1, mapped2]), NatType::HardNAT);
}

#[test]
fn nat_multi_classification_easy() {
    let local: SocketAddr = "192.168.1.100:5000".parse().unwrap();
    let mapped1: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    let mapped2: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    // Same mapped address = endpoint-independent mapping = EasyNAT.
    assert_eq!(classify_nat_multi(local, &[mapped1, mapped2]), NatType::EasyNAT);
}

// ---------------------------------------------------------------------------
// Punch role assignment tests
// ---------------------------------------------------------------------------

#[test]
fn punch_role_assignment_easy_hard() {
    let local_addr: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    let peer_addr: SocketAddr = "5.6.7.8:6000".parse().unwrap();
    let (local_role, peer_role) =
        assign_roles(NatType::EasyNAT, NatType::HardNAT, local_addr, peer_addr);
    // EasyNAT side becomes Receiver (sends low-TTL probes to open NAT).
    assert_eq!(local_role, PunchRole::Receiver);
    assert_eq!(peer_role, PunchRole::Sender);
}

#[test]
fn punch_role_assignment_hard_easy() {
    let local_addr: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    let peer_addr: SocketAddr = "5.6.7.8:6000".parse().unwrap();
    let (local_role, peer_role) =
        assign_roles(NatType::HardNAT, NatType::EasyNAT, local_addr, peer_addr);
    // HardNAT side becomes Sender.
    assert_eq!(local_role, PunchRole::Sender);
    assert_eq!(peer_role, PunchRole::Receiver);
}

#[test]
fn punch_role_assignment_same_both_easy() {
    let local_addr: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    let peer_addr: SocketAddr = "5.6.7.8:6000".parse().unwrap();
    let (local_role, _) =
        assign_roles(NatType::EasyNAT, NatType::EasyNAT, local_addr, peer_addr);
    // Same type: alphabetical tiebreaker. "1.2.3.4:5000" < "5.6.7.8:6000" => Sender.
    assert_eq!(local_role, PunchRole::Sender);
}

#[test]
fn punch_role_assignment_no_nat() {
    let local_addr: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    let peer_addr: SocketAddr = "5.6.7.8:6000".parse().unwrap();
    let (local_role, _) =
        assign_roles(NatType::NoNAT, NatType::NoNAT, local_addr, peer_addr);
    // NoNAT falls through to the same tiebreaker as same-type.
    assert_eq!(local_role, PunchRole::Sender);
}

// ---------------------------------------------------------------------------
// XTCP fallback-to-STCP relay test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn xtcp_fallback_to_stcp() {
    // When P2P hole punching fails, XTCP falls back to the STCP relay path.
    // This test exercises the same data-plane flow (work connection + echo relay)
    // that would be used in the fallback scenario.

    use bytes::BufMut;
    use retun_core::proto::msg::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Set up a TCP listener as a mock server.
    let server_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap();
    let server_addr = server_listener.local_addr().unwrap();

    // Set up a local echo service.
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();

    let echo_handle = tokio::spawn(async move {
        let (mut stream, _) = echo_listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.unwrap();
        stream.write_all(&buf[..n]).await.unwrap();
    });

    // Client connects to server.
    let mut client_conn = tokio::net::TcpStream::connect(server_addr)
        .await
        .unwrap();
    let (mut server_conn, _) = server_listener.accept().await.unwrap();

    // Client -> Server: NewWorkConn frame.
    let msg = Message::NewWorkConn(NewWorkConn {
        session_id: "xtcp-test".into(),
    });
    let payload = msg.encode();
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.put_u32(payload.len() as u32);
    buf.put_u16(MSG_NEW_WORK_CONN);
    buf.put_u16(0); // padding
    buf.extend_from_slice(&payload);
    client_conn.write_all(&buf).await.unwrap();

    // Server reads the NewWorkConn frame.
    let mut header = [0u8; 8];
    server_conn.read_exact(&mut header).await.unwrap();
    let len = u32::from_be_bytes(header[0..4].try_into().unwrap()) as usize;
    let msg_type = u16::from_be_bytes(header[4..6].try_into().unwrap());
    assert_eq!(msg_type, MSG_NEW_WORK_CONN);
    let mut payload_buf = vec![0u8; len];
    server_conn.read_exact(&mut payload_buf).await.unwrap();

    // Server -> Client: StartWorkConn frame.
    let swc = Message::StartWorkConn(StartWorkConn {
        proxy_name: "xtcp-proxy".into(),
    });
    let swc_payload = swc.encode();
    let mut buf = Vec::with_capacity(8 + swc_payload.len());
    buf.put_u32(swc_payload.len() as u32);
    buf.put_u16(MSG_START_WORK_CONN);
    buf.put_u16(0);
    buf.extend_from_slice(&swc_payload);
    server_conn.write_all(&buf).await.unwrap();

    // Client reads the StartWorkConn frame (header + payload).
    let mut header = [0u8; 8];
    client_conn.read_exact(&mut header).await.unwrap();
    assert_eq!(
        u16::from_be_bytes(header[4..6].try_into().unwrap()),
        MSG_START_WORK_CONN
    );
    let swc_len = u32::from_be_bytes(header[0..4].try_into().unwrap()) as usize;
    let mut swc_payload = vec![0u8; swc_len];
    client_conn.read_exact(&mut swc_payload).await.unwrap();

    // Relay data: client -> server -> echo -> server -> client.
    let test_data = b"xtcp fallback data";
    client_conn.write_all(test_data).await.unwrap();

    let mut buf = [0u8; 1024];
    let n = server_conn.read(&mut buf).await.unwrap();

    // Server forwards to echo service.
    let mut echo_conn = tokio::net::TcpStream::connect(echo_addr)
        .await
        .unwrap();
    echo_conn.write_all(&buf[..n]).await.unwrap();
    let mut response = [0u8; 1024];
    let rn = echo_conn.read(&mut response).await.unwrap();

    // Echo response back to client.
    server_conn.write_all(&response[..rn]).await.unwrap();

    // Client reads echoed data.
    let mut client_buf = [0u8; 1024];
    let cn = client_conn.read(&mut client_buf).await.unwrap();
    assert_eq!(&client_buf[..cn], test_data);

    echo_handle.await.unwrap();
}
