pub mod kcp;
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
