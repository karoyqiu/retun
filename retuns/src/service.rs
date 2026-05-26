use std::net::SocketAddr;
use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use rand::RngCore;
use retun_core::auth::TokenAuth;
use retun_core::metrics::Metrics;
use retun_core::proto::crypto::{derive_session_key, AES_256_GCM, SessionCrypto};
use retun_core::proto::frame::{Frame, FrameCodec};
use retun_core::proto::msg::*;
use retun_core::transport::tcp::TcpTransport;
use retun_core::transport::{Listener, Transport};
use tokio_util::codec::Framed;

use crate::control::{ControlSession, SharedState};
use crate::proxy::ProxyManager;

pub async fn run(config: retun_core::config::ServerConfig) -> anyhow::Result<()> {
    let metrics = Arc::new(Metrics::new());
    let proxy_manager = Arc::new(ProxyManager::new(metrics.clone()));
    let auth = TokenAuth::new(&config.auth.token);

    let state = Arc::new(SharedState {
        proxy_manager,
        clients: Default::default(),
        session_to_client: Default::default(),
        relay_slots: Default::default(),
        pending_proxy_work: Default::default(),
        visitor_sessions: Default::default(),
        metrics,
        auth,
    });

    // Start API server
    let api_state = state.clone();
    let web_addr = config
        .web
        .as_ref()
        .map(|w| format!("{}:{}", w.addr, w.port))
        .unwrap_or_else(|| "127.0.0.1:7500".to_string());
    let api_addr: SocketAddr = web_addr.parse()?;
    let api_handle = tokio::spawn(async move {
        let app = crate::api::create_router(api_state);
        let listener = tokio::net::TcpListener::bind(api_addr).await.unwrap();
        tracing::info!("API listening on {}", listener.local_addr().unwrap());
        axum::serve(listener, app).await.unwrap();
    });

    // Accept loop
    let transport = TcpTransport;
    let bind_addr: SocketAddr = format!("{}:{}", config.bind_addr, config.bind_port).parse()?;
    let mut listener = transport.bind(bind_addr).await?;
    tracing::info!("listening on {}", listener.local_addr()?);

    let accept_result: anyhow::Result<()> = tokio::select! {
        result = async {
            loop {
                let (stream, addr) = listener.accept().await.map_err(anyhow::Error::from)?;
                let state = state.clone();
                let token = config.auth.token.clone();

                tokio::spawn(async move {
                    if let Err(e) = handle_new_connection(stream, addr, state, &token).await {
                        tracing::warn!(peer = %addr, "connection error: {e}");
                    }
                });
            }
        } => result,
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown signal received, stopping server");
            api_handle.abort();
            Ok(())
        }
    };

    accept_result
}

/// Read the first frame from a new connection and route it:
/// - ClientHello (0xFFFE) → control connection (handshake + ControlSession)
/// - NewWorkConn (9) → work connection (relay)
async fn handle_new_connection(
    stream: tokio::net::TcpStream,
    addr: SocketAddr,
    state: Arc<SharedState>,
    token: &str,
) -> anyhow::Result<()> {
    let mut framed = Framed::new(stream, FrameCodec);

    // Read first frame to determine connection type
    let first_frame = framed
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("connection closed before first frame"))?
        .map_err(|e| anyhow::anyhow!("frame read error: {e}"))?;

    match first_frame.msg_type {
        MSG_CLIENT_HELLO => handle_control(framed, first_frame, addr, state, token).await,
        MSG_NEW_WORK_CONN => handle_work_conn(framed, first_frame, state).await,
        _ => anyhow::bail!(
            "unexpected first frame type: {}",
            first_frame.msg_type
        ),
    }
}

/// Handle a control connection: complete handshake, create ControlSession.
async fn handle_control(
    mut framed: Framed<tokio::net::TcpStream, FrameCodec>,
    client_hello_frame: Frame,
    addr: SocketAddr,
    state: Arc<SharedState>,
    token: &str,
) -> anyhow::Result<()> {
    tracing::info!(peer = %addr, "new control connection");

    // Parse ClientHello
    let client_hello: ClientHello =
        bincode::serde::decode_from_slice(&client_hello_frame.payload, bincode::config::standard())?.0;

    // Select algorithm
    let selected = if client_hello
        .crypto_algorithms
        .contains(&AES_256_GCM.to_string())
    {
        AES_256_GCM
    } else {
        anyhow::bail!("no supported algorithm found");
    };

    // Generate server_random and send ServerHello
    let mut server_random = [0u8; 32];
    rand::rng().fill_bytes(&mut server_random);
    let server_hello = ServerHello {
        server_random,
        selected_algorithm: selected.into(),
    };
    let payload = Message::ServerHello(server_hello).encode();
    framed.send(Frame::new(MSG_SERVER_HELLO, payload)).await?;

    // Derive session key
    let key = derive_session_key(token, &client_hello.client_random, &server_random);
    let mut crypto = SessionCrypto::new(selected, &key)
        .map_err(|e| anyhow::anyhow!("crypto init failed: {e}"))?;

    // Read encrypted Login
    let login_frame = framed
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("connection closed before Login"))?
        .map_err(|e| anyhow::anyhow!("frame read error: {e}"))?;

    let decrypted = crypto.decrypt(&login_frame.payload)?;
    let msg = Message::decode(login_frame.msg_type, &decrypted)?;

    let login = match msg {
        Message::Login(l) => l,
        _ => anyhow::bail!("expected Login, got type {}", login_frame.msg_type),
    };

    let mut session = ControlSession::new(framed, crypto, login, state);
    session.run().await
}

/// Handle a work connection: pair it with a pending relay slot and relay bytes.
async fn handle_work_conn(
    framed: Framed<tokio::net::TcpStream, FrameCodec>,
    nwc_frame: Frame,
    state: Arc<SharedState>,
) -> anyhow::Result<()> {
    // Parse NewWorkConn (unencrypted)
    let nwc: NewWorkConn =
        bincode::serde::decode_from_slice(&nwc_frame.payload, bincode::config::standard())?.0;

    // Try visitor path: visitor_sessions maps visitor session_id → proxy_name
    let proxy_name = {
        let mut vs = state.visitor_sessions.lock().await;
        vs.remove(&nwc.session_id)
    };

    let proxy_name = match proxy_name {
        Some(pn) => pn,
        None => {
            // Proxy client path: session_id → client_name → pending work req → proxy_name
            let client_name = {
                let map = state.session_to_client.lock().await;
                map.get(&nwc.session_id).cloned()
            };

            match client_name {
                Some(cn) => {
                    let mut pending = state.pending_proxy_work.lock().await;
                    match pending.get_mut(&cn).and_then(|q| q.pop_front()) {
                        Some(pn) => pn,
                        None => {
                            tracing::warn!(
                                session_id = %nwc.session_id,
                                "no pending work request for client"
                            );
                            return Ok(());
                        }
                    }
                }
                None => {
                    tracing::warn!(session_id = %nwc.session_id, "unknown session");
                    return Ok(());
                }
            }
        }
    };

    // Send StartWorkConn
    let swc = StartWorkConn {
        proxy_name: proxy_name.clone(),
    };
    let payload = Message::StartWorkConn(swc).encode();
    let mut framed = framed;
    framed.send(Frame::new(MSG_START_WORK_CONN, payload)).await?;

    // Extract raw stream and queue for pairing
    let stream = framed_into_stream(framed);

    let mut slots = state.relay_slots.lock().await;
    let queue = slots.entry(proxy_name.clone()).or_default();
    queue.push_back(stream);
    tracing::info!(proxy = %proxy_name, "work conn queued, {} pending", queue.len());

    if queue.len() >= 2 {
        let a = queue.pop_front().unwrap();
        let b = queue.pop_front().unwrap();
        drop(slots);
        tracing::info!(proxy = %proxy_name, "pairing work connections");
        tokio::spawn(relay_bytes(a, b));
    }

    Ok(())
}

/// Extract the raw TcpStream from a Framed.
fn framed_into_stream(
    framed: Framed<tokio::net::TcpStream, FrameCodec>,
) -> tokio::net::TcpStream {
    framed.into_parts().io
}

/// Bidirectional byte relay between two TCP streams.
async fn relay_bytes(a: tokio::net::TcpStream, b: tokio::net::TcpStream) {
    let (mut ar, mut aw) = a.into_split();
    let (mut br, mut bw) = b.into_split();
    let a_to_b = tokio::spawn(async move { tokio::io::copy(&mut ar, &mut bw).await });
    let b_to_a = tokio::spawn(async move { tokio::io::copy(&mut br, &mut aw).await });
    let _ = tokio::join!(a_to_b, b_to_a);
}
