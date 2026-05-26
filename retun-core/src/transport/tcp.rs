use std::net::SocketAddr;
use tokio::net::{TcpListener, TcpStream};

use super::{Listener, Transport};

pub struct TcpTransport;

pub struct TcpListenerWrapper {
    inner: TcpListener,
}

impl Transport for TcpTransport {
    type Listener = TcpListenerWrapper;
    type Stream = TcpStream;

    async fn bind(&self, addr: SocketAddr) -> std::io::Result<Self::Listener> {
        TcpListener::bind(addr)
            .await
            .map(|inner| TcpListenerWrapper { inner })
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
        let mut listener = transport
            .bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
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
