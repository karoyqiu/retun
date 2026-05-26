use std::net::SocketAddr;

use retun_core::transport::tcp::TcpTransport;
use retun_core::transport::Transport;

pub async fn connect(transport: &str, addr: SocketAddr) -> anyhow::Result<tokio::net::TcpStream> {
    match transport {
        "kcp" => {
            tracing::warn!("KCP transport not yet fully supported, using TCP");
            let tcp = TcpTransport;
            let stream = tcp.connect(addr).await?;
            Ok(stream)
        }
        _ => {
            let tcp = TcpTransport;
            let stream = tcp.connect(addr).await?;
            Ok(stream)
        }
    }
}
