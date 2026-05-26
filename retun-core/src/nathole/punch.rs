use std::net::SocketAddr;
use std::time::Duration;

use crate::nathole::classify::NatType;

#[derive(Debug, Clone)]
pub struct PunchConfig {
    pub role: PunchRole,
    pub peer_addrs: Vec<SocketAddr>,
    pub timeout: Duration,
    pub ttl: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchRole {
    /// Sends probes to peer after a delay.
    Sender,
    /// Sends low-TTL probes first to open NAT, then waits for peer.
    Receiver,
}

/// Attempt UDP hole punching.
/// Returns the connected UdpSocket on success.
pub async fn punch_hole(
    config: &PunchConfig,
    local_socket: std::net::UdpSocket,
) -> anyhow::Result<tokio::net::UdpSocket> {
    let socket = tokio::net::UdpSocket::from_std(local_socket)?;

    match config.role {
        PunchRole::Receiver => punch_receiver(socket, config).await,
        PunchRole::Sender => punch_sender(socket, config).await,
    }
}

async fn punch_receiver(
    socket: tokio::net::UdpSocket,
    config: &PunchConfig,
) -> anyhow::Result<tokio::net::UdpSocket> {
    // Receiver: send low-TTL probes to open NAT
    socket.set_ttl(config.ttl as u32)?;
    for addr in &config.peer_addrs {
        let _ = socket.send_to(b"PUNCH_PROBE", addr).await;
    }

    // Then wait for incoming probe from peer
    let result = tokio::time::timeout(config.timeout, async {
        let mut buf = [0u8; 64];
        loop {
            let (n, addr) = socket.recv_from(&mut buf).await?;
            if buf[..n].starts_with(b"PUNCH_PROBE") {
                socket.send_to(b"PUNCH_ACK", addr).await?;
                return Ok::<_, std::io::Error>(addr);
            }
        }
    })
    .await;

    match result {
        Ok(Ok(peer_addr)) => {
            tracing::info!("hole punch successful, peer: {}", peer_addr);
            Ok(socket)
        }
        _ => anyhow::bail!("hole punch timed out"),
    }
}

async fn punch_sender(
    socket: tokio::net::UdpSocket,
    config: &PunchConfig,
) -> anyhow::Result<tokio::net::UdpSocket> {
    // Sender: wait briefly, then send probes
    tokio::time::sleep(Duration::from_millis(500)).await;

    socket.set_ttl(64)?; // Normal TTL for actual probes
    for addr in &config.peer_addrs {
        socket.send_to(b"PUNCH_PROBE", addr).await?;
    }

    // Wait for ACK
    let result = tokio::time::timeout(config.timeout, async {
        let mut buf = [0u8; 64];
        loop {
            let (n, _) = socket.recv_from(&mut buf).await?;
            if buf[..n].starts_with(b"PUNCH_ACK") {
                return Ok::<_, std::io::Error>(());
            }
        }
    })
    .await;

    match result {
        Ok(Ok(())) => {
            tracing::info!("hole punch acknowledged");
            Ok(socket)
        }
        _ => anyhow::bail!("hole punch timed out"),
    }
}

/// Assign sender/receiver roles based on NAT types.
/// EasyNAT peer becomes receiver, HardNAT peer becomes sender.
/// If both same type, use alphabetical comparison of addresses as tiebreaker.
pub fn assign_roles(
    local_nat: NatType,
    peer_nat: NatType,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
) -> (PunchRole, PunchRole) {
    match (local_nat, peer_nat) {
        (NatType::EasyNAT, NatType::HardNAT) => (PunchRole::Receiver, PunchRole::Sender),
        (NatType::HardNAT, NatType::EasyNAT) => (PunchRole::Sender, PunchRole::Receiver),
        _ => {
            // Same NAT type — use address as tiebreaker
            if local_addr.to_string() < peer_addr.to_string() {
                (PunchRole::Sender, PunchRole::Receiver)
            } else {
                (PunchRole::Receiver, PunchRole::Sender)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assign_roles_easy_hard() {
        let local = NatType::EasyNAT;
        let peer = NatType::HardNAT;
        let (local_role, peer_role) = assign_roles(
            local,
            peer,
            "1.2.3.4:5000".parse().unwrap(),
            "5.6.7.8:5000".parse().unwrap(),
        );
        assert_eq!(local_role, PunchRole::Receiver);
        assert_eq!(peer_role, PunchRole::Sender);
    }

    #[test]
    fn assign_roles_hard_easy() {
        let local = NatType::HardNAT;
        let peer = NatType::EasyNAT;
        let (local_role, peer_role) = assign_roles(
            local,
            peer,
            "1.2.3.4:5000".parse().unwrap(),
            "5.6.7.8:5000".parse().unwrap(),
        );
        assert_eq!(local_role, PunchRole::Sender);
        assert_eq!(peer_role, PunchRole::Receiver);
    }

    #[test]
    fn assign_roles_same_type() {
        let local = NatType::EasyNAT;
        let peer = NatType::EasyNAT;
        let (local_role, _) = assign_roles(
            local,
            peer,
            "1.2.3.4:5000".parse().unwrap(),
            "5.6.7.8:5000".parse().unwrap(),
        );
        // 1.2.3.4:5000 < 5.6.7.8:5000, so local is Sender
        assert_eq!(local_role, PunchRole::Sender);
    }
}
