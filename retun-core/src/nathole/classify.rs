use std::net::SocketAddr;

/// Classification of the NAT type discovered via STUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatType {
    /// No NAT detected — the local address matches the mapped address (public IP).
    NoNAT,
    /// Endpoint-independent mapping (EIM). This NAT maps the same internal
    /// address/port to the same external address/port regardless of the
    /// destination. Hole-punching is straightforward.
    EasyNAT,
    /// Address-dependent or port-dependent mapping. The external mapping
    /// changes when the destination changes, making hole-punching harder.
    HardNAT,
}

/// Classify the NAT type based on a single local-to-mapped address comparison.
///
/// A single observation can reliably detect `NoNAT`. Distinguishing `EasyNAT`
/// from `HardNAT` requires multiple STUN queries from the same local socket
/// to different servers — see [`classify_nat_multi`].
pub fn classify_nat(local_addr: SocketAddr, mapped_addr: SocketAddr) -> NatType {
    if local_addr.ip() == mapped_addr.ip() && local_addr.port() == mapped_addr.port() {
        NatType::NoNAT
    } else {
        // Cannot determine EasyNAT vs HardNAT from a single observation.
        // Default to EasyNAT — the punch phase will refine this.
        NatType::EasyNAT
    }
}

/// Classify the NAT type using multiple mapped addresses observed from the
/// same local socket talking to different STUN servers.
///
/// If all mapped addresses are identical, the mapping is endpoint-independent
/// (EasyNAT). If they differ, the mapping is address-dependent (HardNAT).
pub fn classify_nat_multi(local_addr: SocketAddr, mapped_addrs: &[SocketAddr]) -> NatType {
    if mapped_addrs.is_empty() {
        return NatType::EasyNAT; // no data, assume best case
    }

    // Check for NoNAT first.
    if mapped_addrs
        .iter()
        .all(|m| m.ip() == local_addr.ip() && m.port() == local_addr.port())
    {
        return NatType::NoNAT;
    }

    // If all mapped addresses are the same, the mapping is endpoint-independent.
    let first = mapped_addrs[0];
    if mapped_addrs.iter().all(|m| *m == first) {
        NatType::EasyNAT
    } else {
        NatType::HardNAT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(ip.parse().unwrap()), port)
    }

    #[test]
    fn no_nat_detected() {
        let local = addr("1.2.3.4", 5000);
        let mapped = addr("1.2.3.4", 5000);
        assert_eq!(classify_nat(local, mapped), NatType::NoNAT);
    }

    #[test]
    fn nat_detected_defaults_to_easy() {
        let local = addr("192.168.1.10", 5000);
        let mapped = addr("203.0.113.1", 12345);
        assert_eq!(classify_nat(local, mapped), NatType::EasyNAT);
    }

    #[test]
    fn multi_same_mapped_is_easy() {
        let local = addr("192.168.1.10", 5000);
        let mapped = vec![addr("203.0.113.1", 12345), addr("203.0.113.1", 12345)];
        assert_eq!(classify_nat_multi(local, &mapped), NatType::EasyNAT);
    }

    #[test]
    fn multi_different_mapped_is_hard() {
        let local = addr("192.168.1.10", 5000);
        let mapped = vec![addr("203.0.113.1", 12345), addr("203.0.113.1", 12346)];
        assert_eq!(classify_nat_multi(local, &mapped), NatType::HardNAT);
    }

    #[test]
    fn multi_all_public_is_no_nat() {
        let local = addr("1.2.3.4", 5000);
        let mapped = vec![addr("1.2.3.4", 5000), addr("1.2.3.4", 5000)];
        assert_eq!(classify_nat_multi(local, &mapped), NatType::NoNAT);
    }

    #[test]
    fn multi_empty_defaults_to_easy() {
        let local = addr("192.168.1.10", 5000);
        assert_eq!(classify_nat_multi(local, &[]), NatType::EasyNAT);
    }
}
