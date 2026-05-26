use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use retun_core::config::VisitorConfig;
use retun_core::proto::msg::*;

use crate::proxy::{read_frame, write_frame};

/// Run a visitor listener.
///
/// Listens on the visitor's `bind_addr:bind_port`. For each incoming external
/// connection, opens a work connection to the server, sends `NewWorkConn`,
/// waits for `StartWorkConn`, then relays bytes between the external
/// connection and the work connection.
pub async fn run_visitor(
    config: &VisitorConfig,
    server_addr: &str,
    server_port: u16,
    session_id: &str,
) -> anyhow::Result<()> {
    let bind_addr = format!("{}:{}", config.bind_addr, config.bind_port);
    let listener = TcpListener::bind(&bind_addr).await?;
    tracing::info!(visitor = %config.name, "listening on {bind_addr}");

    loop {
        let (external_conn, peer) = listener.accept().await?;
        tracing::info!(visitor = %config.name, peer = %peer, "new external connection");

        let server_addr = server_addr.to_string();
        let session_id = session_id.to_string();
        let visitor_name = config.name.clone();

        tokio::spawn(async move {
            if let Err(e) =
                handle_visitor_connection(external_conn, &server_addr, server_port, &session_id, &visitor_name).await
            {
                tracing::warn!(visitor = %visitor_name, "connection error: {e}");
            }
        });
    }
}

pub async fn handle_visitor_connection(
    external_conn: TcpStream,
    server_addr: &str,
    server_port: u16,
    session_id: &str,
    visitor_name: &str,
) -> anyhow::Result<()> {
    // Open a work connection to the server
    let addr = format!("{server_addr}:{server_port}");
    let mut server_conn = TcpStream::connect(&addr).await?;

    // Send NewWorkConn
    let msg = Message::NewWorkConn(NewWorkConn {
        session_id: session_id.into(),
    });
    let payload = msg.encode();
    write_frame(&mut server_conn, MSG_NEW_WORK_CONN, &payload).await?;

    // Wait for StartWorkConn
    let (msg_type, payload) = read_frame(&mut server_conn).await?;
    let start_msg = Message::decode(msg_type, &payload)?;
    match start_msg {
        Message::StartWorkConn(swc) => {
            tracing::debug!(visitor = %visitor_name, proxy = %swc.proxy_name, "work conn started");
        }
        _ => {
            anyhow::bail!("expected StartWorkConn, got message type {msg_type}");
        }
    }

    // Bidirectional byte relay
    let (mut sr, mut sw) = server_conn.into_split();
    let (mut er, mut ew) = external_conn.into_split();

    let up = tokio::spawn(async move { tokio::io::copy(&mut er, &mut sw).await });
    let down = tokio::spawn(async move { tokio::io::copy(&mut sr, &mut ew).await });

    let _ = tokio::join!(up, down);
    Ok(())
}

/// Run an XTCP visitor listener with STCP fallback.
///
/// Listens on the visitor's `bind_addr:bind_port`. For each incoming external
/// connection, attempts P2P via UDP hole punching. On failure, falls back to
/// relaying through the server via STCP using the name in `fallback_to`.
pub async fn run_xtcp_visitor(
    config: &VisitorConfig,
    server_addr: &str,
    server_port: u16,
    session_id: &str,
) -> anyhow::Result<()> {
    let bind_addr = format!("{}:{}", config.bind_addr, config.bind_port);
    let listener = TcpListener::bind(&bind_addr).await?;
    tracing::info!(visitor = %config.name, "XTCP listening on {}", bind_addr);

    loop {
        let (mut external_conn, peer) = listener.accept().await?;
        tracing::info!(visitor = %config.name, peer = %peer, "new XTCP connection");

        let server_addr = server_addr.to_string();
        let session_id = session_id.to_string();
        let visitor_name = config.name.clone();
        let fallback_to = config.fallback_to.clone();

        tokio::spawn(async move {
            // Attempt P2P (simplified — full implementation coordinates via server)
            let p2p_success = false; // TODO: implement actual P2P attempt

            if !p2p_success {
                if let Some(ref fallback) = fallback_to {
                    tracing::info!(visitor = %visitor_name, fallback = %fallback, "falling back to STCP");
                    // Fall back to STCP relay through server
                    match handle_visitor_connection(
                        external_conn,
                        &server_addr,
                        server_port,
                        &session_id,
                        &visitor_name,
                    )
                    .await
                    {
                        Ok(()) => {}
                        Err(e) => {
                            tracing::warn!(visitor = %visitor_name, "STCP fallback error: {}", e)
                        }
                    }
                } else {
                    tracing::warn!(visitor = %visitor_name, "P2P failed and no fallback configured");
                    let _ = external_conn.shutdown().await;
                }
            }
        });
    }
}
