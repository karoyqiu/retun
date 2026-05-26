use std::net::SocketAddr;
use tokio_kcp::{KcpConfig, KcpListener, KcpStream};

use super::{Listener, Transport};

pub struct KcpTransport {
    pub config: KcpConfig,
}

impl Transport for KcpTransport {
    type Listener = KcpListenerWrapper;
    type Stream = KcpStream;

    async fn bind(&self, addr: SocketAddr) -> std::io::Result<Self::Listener> {
        KcpListener::bind(self.config, addr)
            .await
            .map(|inner| KcpListenerWrapper { inner })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    }

    async fn connect(&self, addr: SocketAddr) -> std::io::Result<Self::Stream> {
        KcpStream::connect(&self.config, addr)
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    }
}

pub struct KcpListenerWrapper {
    inner: KcpListener,
}

impl Listener for KcpListenerWrapper {
    type Stream = KcpStream;

    async fn accept(&mut self) -> std::io::Result<(Self::Stream, SocketAddr)> {
        self.inner
            .accept()
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}
