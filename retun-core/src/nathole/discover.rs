use std::net::SocketAddr;

use anyhow::{anyhow, bail};
use rand::RngCore;

/// Information discovered about the NAT via STUN.
#[derive(Debug, Clone)]
pub struct NatInfo {
    /// The public (mapped) IP:port as seen by the STUN server.
    pub mapped_addr: SocketAddr,
    /// The local IP:port of the UDP socket used for discovery.
    pub local_addr: SocketAddr,
}

/// Discover the public IP:port mapping via a STUN Binding Request/Response.
///
/// `stun_server` must be a `host:port` or `ip:port` string reachable over UDP.
/// Standard STUN port is 3478.
pub async fn discover_nat(stun_server: &str) -> anyhow::Result<NatInfo> {
    let stun_addr: SocketAddr = stun_server
        .parse()
        .map_err(|e| anyhow!("invalid STUN server address: {e}"))?;

    // Bind an ephemeral UDP socket.
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let local_addr = socket.local_addr()?;

    // Build a minimal STUN Binding Request (RFC 5389).
    // Header: 20 bytes — type (2) + length (2) + magic cookie (4) + transaction ID (12).
    let mut request = vec![0u8; 20];
    request[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Type: Binding Request
    request[2..4].copy_from_slice(&0u16.to_be_bytes()); // Length: 0 attributes
    request[4..8].copy_from_slice(&0x2112_a442u32.to_be_bytes()); // Magic cookie
    rand::rng().fill_bytes(&mut request[8..20]); // Transaction ID

    socket.send_to(&request, stun_addr).await?;

    // Await response with a 5-second timeout.
    let mut buf = [0u8; 576];
    let (len, _from) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        socket.recv_from(&mut buf),
    )
    .await
    .map_err(|_| anyhow!("STUN request timed out"))??;

    let mapped_addr = parse_stun_response(&buf[..len], &request[4..20])?;

    Ok(NatInfo {
        mapped_addr,
        local_addr,
    })
}

/// Parse a STUN Binding Response and extract the mapped address.
///
/// Prefers XOR-MAPPED-ADDRESS (0x0020) per RFC 5389, falls back to
/// MAPPED-ADDRESS (0x0001) per RFC 3489.
fn parse_stun_response(data: &[u8], transaction_id: &[u8]) -> anyhow::Result<SocketAddr> {
    if data.len() < 20 {
        bail!("STUN response too short ({} bytes)", data.len());
    }

    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    if msg_type != 0x0101 {
        bail!("not a STUN Binding Response: type 0x{msg_type:04x}");
    }

    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if data.len() < 20 + msg_len {
        bail!("STUN response truncated: header says {msg_len} bytes of attributes but only {} bytes available", data.len() - 20);
    }

    // Validate transaction ID matches.
    if &data[4..8] != &0x2112_a442u32.to_be_bytes()[..] {
        bail!("STUN response has wrong magic cookie");
    }
    if data[8..20] != transaction_id[4..16] {
        bail!("STUN response transaction ID mismatch");
    }

    // Walk attributes looking for XOR-MAPPED-ADDRESS (0x0020) or
    // MAPPED-ADDRESS (0x0001) as a fallback.
    let mut xor_mapped: Option<SocketAddr> = None;
    let mut mapped: Option<SocketAddr> = None;

    let mut offset = 20;
    while offset + 4 <= 20 + msg_len {
        let attr_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let attr_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;

        if offset + 4 + attr_len > data.len() {
            break;
        }

        let attr_data = &data[offset + 4..offset + 4 + attr_len];

        match attr_type {
            0x0020 => {
                // XOR-MAPPED-ADDRESS
                if let Ok(addr) = parse_xor_mapped_address(attr_data, &data[4..20]) {
                    xor_mapped = Some(addr);
                }
            }
            0x0001 => {
                // MAPPED-ADDRESS (legacy, non-XOR)
                if let Ok(addr) = parse_mapped_address(attr_data) {
                    mapped = Some(addr);
                }
            }
            _ => {}
        }

        // Attributes are padded to a 4-byte boundary.
        offset += 4 + ((attr_len + 3) / 4) * 4;
    }

    // Prefer XOR-MAPPED-ADDRESS.
    if let Some(addr) = xor_mapped.or(mapped) {
        Ok(addr)
    } else {
        bail!("no XOR-MAPPED-ADDRESS or MAPPED-ADDRESS attribute found in STUN response")
    }
}

/// Parse an XOR-MAPPED-ADDRESS attribute value (RFC 5389 Section 15.2).
fn parse_xor_mapped_address(attr: &[u8], cookie_and_txn_id: &[u8]) -> anyhow::Result<SocketAddr> {
    if attr.len() < 4 {
        bail!("XOR-MAPPED-ADDRESS attribute too short");
    }

    let _reserved = attr[0];
    let family = attr[1];
    let port = u16::from_be_bytes([attr[2] ^ 0x21, attr[3] ^ 0x12]);

    match family {
        0x01 => {
            // IPv4 — XOR with magic cookie (first 4 bytes of cookie_and_txn_id).
            if attr.len() < 8 {
                bail!("XOR-MAPPED-ADDRESS IPv4 data truncated");
            }
            let cookie = &cookie_and_txn_id[..4];
            let ip = std::net::Ipv4Addr::new(
                attr[4] ^ cookie[0],
                attr[5] ^ cookie[1],
                attr[6] ^ cookie[2],
                attr[7] ^ cookie[3],
            );
            Ok(SocketAddr::new(std::net::IpAddr::V4(ip), port))
        }
        0x02 => {
            // IPv6 — XOR with magic cookie + transaction ID (16 bytes).
            if attr.len() < 20 {
                bail!("XOR-MAPPED-ADDRESS IPv6 data truncated");
            }
            let mut ip_bytes = [0u8; 16];
            for i in 0..16 {
                ip_bytes[i] = attr[4 + i] ^ cookie_and_txn_id[i];
            }
            let ip = std::net::Ipv6Addr::from(ip_bytes);
            Ok(SocketAddr::new(std::net::IpAddr::V6(ip), port))
        }
        _ => bail!("unknown STUN address family: 0x{family:02x}"),
    }
}

/// Parse a MAPPED-ADDRESS attribute value (RFC 3489, non-XOR).
fn parse_mapped_address(attr: &[u8]) -> anyhow::Result<SocketAddr> {
    if attr.len() < 4 {
        bail!("MAPPED-ADDRESS attribute too short");
    }

    let _reserved = attr[0];
    let family = attr[1];
    let port = u16::from_be_bytes([attr[2], attr[3]]);

    match family {
        0x01 => {
            if attr.len() < 8 {
                bail!("MAPPED-ADDRESS IPv4 data truncated");
            }
            let ip = std::net::Ipv4Addr::new(attr[4], attr[5], attr[6], attr[7]);
            Ok(SocketAddr::new(std::net::IpAddr::V4(ip), port))
        }
        0x02 => {
            if attr.len() < 20 {
                bail!("MAPPED-ADDRESS IPv6 data truncated");
            }
            let mut ip_bytes = [0u8; 16];
            ip_bytes.copy_from_slice(&attr[4..20]);
            let ip = std::net::Ipv6Addr::from(ip_bytes);
            Ok(SocketAddr::new(std::net::IpAddr::V6(ip), port))
        }
        _ => bail!("unknown STUN address family: 0x{family:02x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic STUN Binding Response with XOR-MAPPED-ADDRESS for IPv4.
    ///
    /// `full_id` is the 16-byte "cookie + transaction ID" slice (bytes 4..20 of the request).
    fn build_stun_response(full_id: &[u8], mapped_ip: [u8; 4], mapped_port: u16) -> Vec<u8> {
        assert_eq!(full_id.len(), 16);
        let cookie = &full_id[..4]; // first 4 bytes are the magic cookie
        let txn_id = &full_id[4..]; // last 12 bytes are the transaction ID

        // XOR the address.
        let xor_port = mapped_port ^ 0x2112;
        let xor_ip: [u8; 4] = std::array::from_fn(|i| mapped_ip[i] ^ cookie[i]);

        // Attribute: XOR-MAPPED-ADDRESS (0x0020), 8 bytes value.
        let attr_len: u16 = 8;
        let mut attr = vec![];
        attr.extend_from_slice(&0x0020u16.to_be_bytes());
        attr.extend_from_slice(&attr_len.to_be_bytes());
        attr.push(0x00); // reserved
        attr.push(0x01); // IPv4 family
        attr.extend_from_slice(&xor_port.to_be_bytes());
        attr.extend_from_slice(&xor_ip);

        // Message header.
        let msg_len = attr.len() as u16;
        let mut msg = vec![0u8; 20];
        msg[0..2].copy_from_slice(&0x0101u16.to_be_bytes()); // Binding Response
        msg[2..4].copy_from_slice(&msg_len.to_be_bytes());
        msg[4..8].copy_from_slice(cookie);
        msg[8..20].copy_from_slice(txn_id);
        msg.extend(attr);
        msg
    }

    #[test]
    fn parse_xor_mapped_address_ipv4() {
        let mut full_id = [0u8; 16];
        full_id[..4].copy_from_slice(&0x2112_a442u32.to_be_bytes());
        rand::rng().fill_bytes(&mut full_id[4..]);

        let ip = [203, 0, 113, 1];
        let port = 12345u16;
        let response = build_stun_response(&full_id, ip, port);

        let result = parse_stun_response(&response, &full_id).unwrap();
        assert_eq!(result.ip().to_string(), "203.0.113.1");
        assert_eq!(result.port(), 12345);
    }

    #[test]
    fn parse_mapped_address_ipv4() {
        // MAPPED-ADDRESS (0x0001) — non-XOR.
        let ip = [198, 51, 100, 2];
        let port = 50000u16;

        let mut attr = vec![];
        attr.extend_from_slice(&0x0001u16.to_be_bytes()); // attr type
        attr.extend_from_slice(&8u16.to_be_bytes()); // attr len
        attr.push(0x00); // reserved
        attr.push(0x01); // IPv4
        attr.extend_from_slice(&port.to_be_bytes());
        attr.extend_from_slice(&ip);

        let cookie = 0x2112_a442u32.to_be_bytes();
        let mut txn_id = [0xABu8; 12];
        let mut full_id = vec![];
        full_id.extend_from_slice(&cookie);
        full_id.extend_from_slice(&txn_id);

        let msg_len = attr.len() as u16;
        let mut msg = vec![0u8; 20];
        msg[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        msg[2..4].copy_from_slice(&msg_len.to_be_bytes());
        msg[4..8].copy_from_slice(&cookie);
        msg[8..20].copy_from_slice(&txn_id);
        msg.extend(attr);

        let result = parse_stun_response(&msg, &full_id).unwrap();
        assert_eq!(result.ip().to_string(), "198.51.100.2");
        assert_eq!(result.port(), 50000);
    }

    #[test]
    fn response_too_short() {
        let result = parse_stun_response(&[0u8; 10], &[0u8; 16]);
        assert!(result.is_err());
    }

    #[test]
    fn wrong_message_type() {
        let mut msg = vec![0u8; 20];
        msg[0..2].copy_from_slice(&0x0111u16.to_be_bytes()); // wrong type
        let result = parse_stun_response(&msg, &[0u8; 16]);
        assert!(result.is_err());
    }
}
