use crate::proto::crypto::{derive_session_key, AES_256_GCM, SessionCrypto};
use crate::proto::frame::{Frame, FrameCodec};
use crate::proto::msg::{ClientHello, ServerHello, Message, MSG_CLIENT_HELLO, MSG_SERVER_HELLO};
use futures::{SinkExt, StreamExt};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::Framed;

#[derive(Debug)]
pub struct HandshakeResult {
    pub crypto: SessionCrypto,
    pub selected_algorithm: String,
}

pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    framed: &mut Framed<S, FrameCodec>,
    token: &str,
    supported_algorithms: &[&str],
) -> anyhow::Result<HandshakeResult> {
    let mut client_random = [0u8; 32];
    rand::rng().fill_bytes(&mut client_random);

    let hello = ClientHello {
        version: env!("CARGO_PKG_VERSION").into(),
        client_random,
        crypto_algorithms: supported_algorithms.iter().map(|s| (*s).into()).collect(),
    };
    let payload = Message::ClientHello(hello).encode();
    framed.send(Frame::new(MSG_CLIENT_HELLO, payload)).await?;

    let server_frame = framed
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("connection closed during handshake"))?
        .map_err(|e| anyhow::anyhow!("frame read error: {}", e))?;
    if server_frame.msg_type != MSG_SERVER_HELLO {
        anyhow::bail!(
            "expected ServerHello, got type {}",
            server_frame.msg_type
        );
    }

    let server_hello: ServerHello =
        bincode::serde::decode_from_slice(&server_frame.payload, bincode::config::standard())?.0;

    if !supported_algorithms.contains(&server_hello.selected_algorithm.as_str()) {
        anyhow::bail!(
            "server selected unsupported algorithm: {}",
            server_hello.selected_algorithm
        );
    }

    let key = derive_session_key(token, &client_random, &server_hello.server_random);
    let crypto = SessionCrypto::new(&server_hello.selected_algorithm, &key)
        .map_err(|e| anyhow::anyhow!("crypto init failed: {}", e))?;

    Ok(HandshakeResult {
        crypto,
        selected_algorithm: server_hello.selected_algorithm,
    })
}

pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    framed: &mut Framed<S, FrameCodec>,
    token: &str,
    preferred_algorithm: &str,
) -> anyhow::Result<(HandshakeResult, ClientHello)> {
    let client_frame = framed
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("connection closed during handshake"))?
        .map_err(|e| anyhow::anyhow!("frame read error: {}", e))?;
    if client_frame.msg_type != MSG_CLIENT_HELLO {
        anyhow::bail!(
            "expected ClientHello, got type {}",
            client_frame.msg_type
        );
    }

    let client_hello: ClientHello =
        bincode::serde::decode_from_slice(&client_frame.payload, bincode::config::standard())?.0;

    let selected = if client_hello
        .crypto_algorithms
        .contains(&preferred_algorithm.to_string())
    {
        preferred_algorithm
    } else if client_hello
        .crypto_algorithms
        .contains(&AES_256_GCM.to_string())
    {
        AES_256_GCM
    } else {
        anyhow::bail!("no supported algorithm found");
    };

    let mut server_random = [0u8; 32];
    rand::rng().fill_bytes(&mut server_random);

    let server_hello = ServerHello {
        server_random,
        selected_algorithm: selected.into(),
    };
    let payload = Message::ServerHello(server_hello.clone()).encode();
    framed.send(Frame::new(MSG_SERVER_HELLO, payload)).await?;

    let key = derive_session_key(token, &client_hello.client_random, &server_random);
    let crypto = SessionCrypto::new(selected, &key)
        .map_err(|e| anyhow::anyhow!("crypto init failed: {}", e))?;

    Ok((
        HandshakeResult {
            crypto,
            selected_algorithm: selected.into(),
        },
        client_hello,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn setup_framed_pair() -> (
        Framed<tokio::io::DuplexStream, FrameCodec>,
        Framed<tokio::io::DuplexStream, FrameCodec>,
    ) {
        let (client_io, server_io) = duplex(4096);
        let client = Framed::new(client_io, FrameCodec);
        let server = Framed::new(server_io, FrameCodec);
        (client, server)
    }

    #[tokio::test]
    async fn handshake_roundtrip() {
        let (mut client_framed, mut server_framed) = setup_framed_pair().await;
        let token = "test-token";

        let client_handle = tokio::spawn(async move {
            client_handshake(&mut client_framed, token, &[AES_256_GCM]).await
        });
        let server_handle = tokio::spawn(async move {
            server_handshake(&mut server_framed, token, AES_256_GCM).await
        });

        let mut client_result = client_handle.await.unwrap().unwrap();
        let (mut server_result, _) = server_handle.await.unwrap().unwrap();

        assert_eq!(client_result.selected_algorithm, AES_256_GCM);
        assert_eq!(server_result.selected_algorithm, AES_256_GCM);

        let test_data = b"test message";
        let encrypted = client_result.crypto.encrypt(test_data).unwrap();
        let decrypted = server_result.crypto.decrypt(&encrypted).unwrap();
        assert_eq!(&decrypted[..], test_data);
    }

    #[tokio::test]
    async fn handshake_wrong_token_fails_decrypt() {
        let (mut client_framed, mut server_framed) = setup_framed_pair().await;

        let client_handle = tokio::spawn(async move {
            client_handshake(&mut client_framed, "token-a", &[AES_256_GCM]).await
        });
        let server_handle = tokio::spawn(async move {
            server_handshake(&mut server_framed, "token-b", AES_256_GCM).await
        });

        let mut client_result = client_handle.await.unwrap().unwrap();
        let (mut server_result, _) = server_handle.await.unwrap().unwrap();

        let encrypted = client_result.crypto.encrypt(b"secret").unwrap();
        assert!(server_result.crypto.decrypt(&encrypted).is_err());
    }
}
