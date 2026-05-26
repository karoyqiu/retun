//! STCP end-to-end integration test.
//!
//! Tests the full protocol flow using retun-core primitives:
//!   1. Handshake (ClientHello / ServerHello) → session key derivation
//!   2. Encrypted Login / LoginResp
//!   3. Encrypted NewProxy / NewProxyResp
//!   4. Encrypted ReqWorkConn from server → client
//!   5. Work connection: NewWorkConn / StartWorkConn
//!   6. Data relay through work connections to a local echo service

use bytes::BytesMut;
use futures::{SinkExt, StreamExt};
use retun_core::proto::crypto::{derive_session_key, SessionCrypto, AES_256_GCM};
use retun_core::proto::frame::{Frame, FrameCodec};
use retun_core::proto::msg::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::codec::Framed;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Build a Framed pair connected via an in-memory duplex channel.
fn framed_pair() -> (
    Framed<tokio::io::DuplexStream, FrameCodec>,
    Framed<tokio::io::DuplexStream, FrameCodec>,
) {
    let (a, b) = tokio::io::duplex(8192);
    (Framed::new(a, FrameCodec), Framed::new(b, FrameCodec))
}

/// Send a Message on a Framed stream. The message is encrypted if `crypto` is
/// provided and the message type is *not* a handshake message.
async fn send_msg<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    framed: &mut Framed<S, FrameCodec>,
    msg: &Message,
    crypto: &mut Option<SessionCrypto>,
) -> anyhow::Result<()> {
    let payload = match crypto {
        Some(c) if !is_handshake(msg) => c.encrypt(&msg.encode())?,
        _ => msg.encode(),
    };
    framed.send(Frame::new(msg.msg_type(), payload)).await?;
    Ok(())
}

/// Receive a Message from a Framed stream. Decrypts if `crypto` is provided
/// and the message type is not a handshake message.
async fn recv_msg<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    framed: &mut Framed<S, FrameCodec>,
    expected_type: u16,
    crypto: &mut Option<SessionCrypto>,
) -> anyhow::Result<Message> {
    let frame = framed
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("stream ended"))??
    ;
    assert_eq!(frame.msg_type, expected_type, "unexpected message type");
    let plain = match crypto {
        Some(c) if !is_handshake_type(expected_type) => c.decrypt(&frame.payload)?,
        _ => frame.payload.to_vec(),
    };
    Ok(Message::decode(expected_type, &plain)?)
}

fn is_handshake(msg: &Message) -> bool {
    matches!(msg, Message::ClientHello(_) | Message::ServerHello(_))
}

fn is_handshake_type(t: u16) -> bool {
    t == MSG_CLIENT_HELLO || t == MSG_SERVER_HELLO
}

// ---------------------------------------------------------------------------
// Test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stcp_e2e_relay() {
    let token = "test-token";

    // -- local echo service --------------------------------------------------
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();

    let echo_handle = tokio::spawn(async move {
        // Accept one connection, echo back whatever is received, then close.
        let (mut sock, _) = echo_listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
    });

    // -- Step 1: Handshake over the control connection -----------------------
    let (mut client_ctl, mut server_ctl) = framed_pair();

    // Client → Server: ClientHello
    let client_random = [0xAA_u8; 32];
    send_msg(
        &mut client_ctl,
        &Message::ClientHello(ClientHello {
            version: "0.1.0".into(),
            client_random,
            crypto_algorithms: vec![AES_256_GCM.into()],
        }),
        &mut None,
    )
    .await
    .unwrap();

    // Server reads ClientHello
    let client_hello_msg = recv_msg(&mut server_ctl, MSG_CLIENT_HELLO, &mut None)
        .await
        .unwrap();
    let client_hello = match client_hello_msg {
        Message::ClientHello(ch) => ch,
        _ => panic!("expected ClientHello"),
    };
    assert_eq!(client_random, client_hello.client_random);

    // Server → Client: ServerHello
    let server_random = [0xBB_u8; 32];
    send_msg(
        &mut server_ctl,
        &Message::ServerHello(ServerHello {
            server_random,
            selected_algorithm: AES_256_GCM.into(),
        }),
        &mut None,
    )
    .await
    .unwrap();

    // Client reads ServerHello
    let server_hello_msg = recv_msg(&mut client_ctl, MSG_SERVER_HELLO, &mut None)
        .await
        .unwrap();
    let _server_hello = match server_hello_msg {
        Message::ServerHello(sh) => sh,
        _ => panic!("expected ServerHello"),
    };

    // Both sides derive the same session key.
    let key = derive_session_key(token, &client_random, &server_random);
    let mut client_crypto = SessionCrypto::new(AES_256_GCM, &key).unwrap();
    let mut server_crypto = SessionCrypto::new(AES_256_GCM, &key).unwrap();

    let mut cc = Some(client_crypto);
    let mut sc = Some(server_crypto);

    // -- Step 2: Login -------------------------------------------------------
    let login = Login {
        name: "test-client".into(),
        version: "0.1.0".into(),
        proxies: vec![ProxyEntry {
            name: "stcp-echo".into(),
            proxy_type: "stcp".into(),
            secret_key: "s3cret".into(),
            local_ip: echo_addr.ip().to_string(),
            local_port: echo_addr.port(),
            use_encryption: false,
            use_compression: false,
        }],
    };
    send_msg(&mut client_ctl, &Message::Login(login), &mut cc)
        .await
        .unwrap();

    let login_msg = recv_msg(&mut server_ctl, MSG_LOGIN, &mut sc)
        .await
        .unwrap();
    let login_data = match login_msg {
        Message::Login(l) => l,
        _ => panic!("expected Login"),
    };
    assert_eq!(login_data.name, "test-client");
    assert_eq!(login_data.proxies.len(), 1);
    assert_eq!(login_data.proxies[0].proxy_type, "stcp");

    // Server → Client: LoginResp
    let session_id = "session-001";
    send_msg(
        &mut server_ctl,
        &Message::LoginResp(LoginResp {
            session_id: session_id.into(),
            error: String::new(),
        }),
        &mut sc,
    )
    .await
    .unwrap();

    let resp = recv_msg(&mut client_ctl, MSG_LOGIN_RESP, &mut cc)
        .await
        .unwrap();
    match resp {
        Message::LoginResp(r) => assert_eq!(r.session_id, session_id),
        _ => panic!("expected LoginResp"),
    }

    // -- Step 3: NewProxy ----------------------------------------------------
    send_msg(
        &mut client_ctl,
        &Message::NewProxy(NewProxy {
            name: "stcp-echo".into(),
            proxy_type: "stcp".into(),
            secret_key: "s3cret".into(),
            local_ip: echo_addr.ip().to_string(),
            local_port: echo_addr.port(),
            use_encryption: false,
            use_compression: false,
        }),
        &mut cc,
    )
    .await
    .unwrap();

    let np_msg = recv_msg(&mut server_ctl, MSG_NEW_PROXY, &mut sc)
        .await
        .unwrap();
    match &np_msg {
        Message::NewProxy(np) => assert_eq!(np.name, "stcp-echo"),
        _ => panic!("expected NewProxy"),
    }

    // Server → Client: NewProxyResp
    send_msg(
        &mut server_ctl,
        &Message::NewProxyResp(NewProxyResp {
            name: "stcp-echo".into(),
            error: String::new(),
        }),
        &mut sc,
    )
    .await
    .unwrap();

    let np_resp = recv_msg(&mut client_ctl, MSG_NEW_PROXY_RESP, &mut cc)
        .await
        .unwrap();
    match np_resp {
        Message::NewProxyResp(r) => assert!(r.error.is_empty()),
        _ => panic!("expected NewProxyResp"),
    }

    // -- Step 4: Server requests a work connection ---------------------------
    send_msg(
        &mut server_ctl,
        &Message::ReqWorkConn(ReqWorkConn),
        &mut sc,
    )
    .await
    .unwrap();

    let rwc = recv_msg(&mut client_ctl, MSG_REQ_WORK_CONN, &mut cc)
        .await
        .unwrap();
    assert!(matches!(rwc, Message::ReqWorkConn(_)));

    // -- Step 5: Work connection flow ----------------------------------------
    // A work connection is a separate TCP (or duplex) connection that carries
    // a NewWorkConn header and then relays raw bytes.

    let (mut client_work, mut server_work) = framed_pair();

    // Client → Server: NewWorkConn (unencrypted, on the work connection)
    send_msg(
        &mut client_work,
        &Message::NewWorkConn(NewWorkConn {
            session_id: session_id.into(),
        }),
        &mut None, // work-conn header is NOT encrypted
    )
    .await
    .unwrap();

    let nwc = recv_msg(&mut server_work, MSG_NEW_WORK_CONN, &mut None)
        .await
        .unwrap();
    match nwc {
        Message::NewWorkConn(n) => assert_eq!(n.session_id, session_id),
        _ => panic!("expected NewWorkConn"),
    }

    // Server → Client: StartWorkConn (also unencrypted on work conn)
    send_msg(
        &mut server_work,
        &Message::StartWorkConn(StartWorkConn {
            proxy_name: "stcp-echo".into(),
        }),
        &mut None,
    )
    .await
    .unwrap();

    let swc = recv_msg(&mut client_work, MSG_START_WORK_CONN, &mut None)
        .await
        .unwrap();
    match swc {
        Message::StartWorkConn(s) => assert_eq!(s.proxy_name, "stcp-echo"),
        _ => panic!("expected StartWorkConn"),
    }

    // -- Step 6: Data relay through work connection --------------------------
    // Drop the Framed wrappers so we can use raw read/write on the underlying
    // DuplexStreams.  Framed doesn't expose a clean way to send arbitrary bytes
    // outside the frame protocol, and after the handshake phase the work
    // connection carries raw TCP data.
    let mut client_raw = client_work.into_inner();
    let mut server_raw = server_work.into_inner();

    // Client sends data that should be relayed to the local echo service.
    let test_payload = b"hello stcp relay!";
    client_raw.write_all(test_payload).await.unwrap();

    // Server reads from the work connection, forwards to echo, reads response,
    // sends it back on the work connection.
    let mut buf = vec![0u8; 4096];
    let n = server_raw.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], test_payload);

    // Forward to echo service.
    let mut echo_sock = tokio::net::TcpStream::connect(echo_addr)
        .await
        .unwrap();
    echo_sock.write_all(&buf[..n]).await.unwrap();

    let mut echo_buf = vec![0u8; 4096];
    let rn = echo_sock.read(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf[..rn], test_payload);

    // Send echo response back to client via work connection.
    server_raw.write_all(&echo_buf[..rn]).await.unwrap();

    // Client reads the echoed data.
    let mut client_buf = vec![0u8; 4096];
    let cn = client_raw.read(&mut client_buf).await.unwrap();
    assert_eq!(&client_buf[..cn], test_payload);

    // Wait for echo server to finish.
    echo_handle.await.unwrap();
}
