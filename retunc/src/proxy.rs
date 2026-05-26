use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use retun_core::config::ProxyConfig;
use retun_core::proto::frame::{FRAME_HEADER_SIZE, MAX_FRAME_SIZE};
use retun_core::proto::msg::*;

/// Read a single frame from a raw TCP stream.
/// Returns (msg_type, payload).
pub async fn read_frame(stream: &mut TcpStream) -> anyhow::Result<(u16, Vec<u8>)> {
    let mut header = [0u8; FRAME_HEADER_SIZE];
    stream.read_exact(&mut header).await?;
    let len = u32::from_be_bytes(header[0..4].try_into()?) as usize;
    if len > MAX_FRAME_SIZE {
        anyhow::bail!("frame too large: {len} bytes (max {MAX_FRAME_SIZE})");
    }
    let msg_type = u16::from_be_bytes(header[4..6].try_into()?);
    let _flags = u16::from_be_bytes(header[6..8].try_into()?);
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).await?;
    }
    Ok((msg_type, payload))
}

/// Write a single frame to a raw TCP stream.
pub async fn write_frame(
    stream: &mut TcpStream,
    msg_type: u16,
    payload: &[u8],
) -> anyhow::Result<()> {
    let mut buf = Vec::with_capacity(FRAME_HEADER_SIZE + payload.len());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&msg_type.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // flags
    buf.extend_from_slice(payload);
    stream.write_all(&buf).await?;
    Ok(())
}

/// Handle a work connection on the proxy (server) side.
///
/// Called when the server requests a work connection via `ReqWorkConn`.
/// Connects to the server, sends `NewWorkConn`, receives `StartWorkConn`,
/// then relays bytes between the work connection and the local service.
pub async fn handle_work_conn_for_proxy(
    mut server_stream: TcpStream,
    proxy_configs: &[ProxyConfig],
    session_id: &str,
) -> anyhow::Result<()> {
    // Send NewWorkConn
    let msg = Message::NewWorkConn(NewWorkConn {
        session_id: session_id.into(),
    });
    let payload = msg.encode();
    write_frame(&mut server_stream, MSG_NEW_WORK_CONN, &payload).await?;

    // Receive StartWorkConn
    let (msg_type, payload) = read_frame(&mut server_stream).await?;
    let start_msg = Message::decode(msg_type, &payload)?;
    let proxy_name = match start_msg {
        Message::StartWorkConn(swc) => swc.proxy_name,
        _ => {
            anyhow::bail!("expected StartWorkConn, got message type {msg_type}");
        }
    };

    // Find the matching proxy config
    let proxy = proxy_configs
        .iter()
        .find(|p| p.name == proxy_name)
        .ok_or_else(|| anyhow::anyhow!("unknown proxy: {proxy_name}"))?;

    // Connect to the local service
    let local_addr = format!("{}:{}", proxy.local_ip, proxy.local_port);
    let local_stream = TcpStream::connect(&local_addr).await?;

    tracing::info!(proxy = %proxy_name, "relaying work conn to {local_addr}");

    // Bidirectional byte relay
    let (mut sr, mut sw) = server_stream.into_split();
    let (mut lr, mut lw) = local_stream.into_split();

    let up = tokio::spawn(async move { tokio::io::copy(&mut lr, &mut sw).await });
    let down = tokio::spawn(async move { tokio::io::copy(&mut sr, &mut lw).await });

    let _ = tokio::join!(up, down);
    Ok(())
}
