//! AllowedIPs CIDR matching and inner IPv4/IPv6 header inspection.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingError {
    PacketTooShort,
    UnknownIpVersion(u8),
    InvalidTotalLength,
}

/// CIDR prefix allowed for a peer (cryptokey routing entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowedIp {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl AllowedIp {
    pub const fn v4(addr: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            addr: IpAddr::V4(addr),
            prefix_len: if prefix_len > 32 { 32 } else { prefix_len },
        }
    }

    pub const fn v6(addr: Ipv6Addr, prefix_len: u8) -> Self {
        Self {
            addr: IpAddr::V6(addr),
            prefix_len: if prefix_len > 128 { 128 } else { prefix_len },
        }
    }

    /// Returns `true` if `ip` falls within this CIDR prefix.
    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(target)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix_len);
                (u32::from_be_bytes(net.octets()) & mask)
                    == (u32::from_be_bytes(target.octets()) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix_len);
                (u128::from_be_bytes(net.octets()) & mask)
                    == (u128::from_be_bytes(target.octets()) & mask)
            }
            _ => false,
        }
    }
}

/// Extracted metadata from a decrypted inner IPv4/IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InnerIpHeader {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub total_len: usize,
}

/// Parses IP version, source/destination addresses, and unpadded IP length.
pub fn parse_inner_ip(buf: &[u8]) -> Result<InnerIpHeader, RoutingError> {
    if buf.is_empty() {
        return Err(RoutingError::PacketTooShort);
    }
    match buf[0] >> 4 {
        4 => {
            if buf.len() < 20 {
                return Err(RoutingError::PacketTooShort);
            }
            let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if total_len < 20 || total_len > buf.len() {
                return Err(RoutingError::InvalidTotalLength);
            }
            let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
            let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
            Ok(InnerIpHeader {
                src: IpAddr::V4(src),
                dst: IpAddr::V4(dst),
                total_len,
            })
        }
        6 => {
            if buf.len() < 40 {
                return Err(RoutingError::PacketTooShort);
            }
            let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            let total_len = 40usize
                .checked_add(payload_len)
                .ok_or(RoutingError::InvalidTotalLength)?;
            if total_len > buf.len() {
                return Err(RoutingError::InvalidTotalLength);
            }
            let mut src_bytes = [0u8; 16];
            let mut dst_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&buf[8..24]);
            dst_bytes.copy_from_slice(&buf[24..40]);
            Ok(InnerIpHeader {
                src: IpAddr::V6(Ipv6Addr::from(src_bytes)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                total_len,
            })
        }
        v => Err(RoutingError::UnknownIpVersion(v)),
    }
}

/// Returns the longest matching prefix length for `ip` among `allowed`.
pub fn longest_match(allowed: &[AllowedIp], ip: IpAddr) -> Option<u8> {
    let mut best: Option<u8> = None;
    for entry in allowed {
        if entry.matches(ip) && best.is_none_or(|b| entry.prefix_len > b) {
            best = Some(entry.prefix_len);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching_v4_and_v6() {
        let net = AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 0), 24);
        assert!(net.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))));
        assert!(!net.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))));

        let any = AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0);
        assert!(any.matches(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!any.matches(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let v6 = AllowedIp::v6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 16);
        assert!(v6.matches(IpAddr::V6(Ipv6Addr::new(0xfd00, 1, 2, 3, 4, 5, 6, 7))));
        assert!(!v6.matches(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))));
    }
}
