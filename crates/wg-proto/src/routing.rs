//! AllowedIPs CIDR matching and inner IPv4/IPv6 header inspection.

use core::net::IpAddr;
use core::net::Ipv4Addr;
use core::net::Ipv6Addr;

/// Failure while parsing an inner IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RoutingError {
    /// Buffer is shorter than the minimum IP header.
    PacketTooShort,
    /// IP version nibble is not 4 or 6.
    UnknownIpVersion(u8),
    /// IPv4 IHL is smaller than 5 (20 bytes).
    InvalidHeaderLength,
    /// IP total length is inconsistent with the header or buffer.
    InvalidTotalLength,
}

impl core::fmt::Display for RoutingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PacketTooShort => f.write_str("packet too short"),
            Self::UnknownIpVersion(v) => write!(f, "unknown IP version {v}"),
            Self::InvalidHeaderLength => f.write_str("invalid IPv4 header length"),
            Self::InvalidTotalLength => f.write_str("invalid IP total length"),
        }
    }
}

impl core::error::Error for RoutingError {}

/// CIDR prefix allowed for a peer (cryptokey routing entry).
///
/// Constructors clamp `prefix_len` to the address width, so entries are always
/// valid and [`matches`](Self::matches) cannot panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AllowedIp {
    addr: IpAddr,
    prefix_len: u8,
}

impl AllowedIp {
    /// Creates an entry for `addr`, clamping `prefix_len` to the address width.
    pub const fn new(addr: IpAddr, prefix_len: u8) -> Self {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self { addr, prefix_len: if prefix_len > max { max } else { prefix_len } }
    }

    /// Creates an IPv4 CIDR entry.
    pub const fn v4(addr: Ipv4Addr, prefix_len: u8) -> Self {
        Self::new(IpAddr::V4(addr), prefix_len)
    }

    /// Creates an IPv6 CIDR entry.
    pub const fn v6(addr: Ipv6Addr, prefix_len: u8) -> Self {
        Self::new(IpAddr::V6(addr), prefix_len)
    }

    /// Returns the network address.
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Returns the prefix length in bits.
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `ip` falls within this CIDR prefix.
    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(target)) => {
                let mask = v4_mask(self.prefix_len);
                (u32::from_be_bytes(net.octets()) & mask)
                    == (u32::from_be_bytes(target.octets()) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => {
                let mask = v6_mask(self.prefix_len);
                (u128::from_be_bytes(net.octets()) & mask)
                    == (u128::from_be_bytes(target.octets()) & mask)
            }
            _ => false,
        }
    }
}

/// Network mask for `prefix_len`, clamped to 32 bits.
const fn v4_mask(prefix_len: u8) -> u32 {
    let prefix = if prefix_len > 32 { 32 } else { prefix_len };
    if prefix == 0 { 0 } else { !0u32 << (32 - prefix) }
}

/// Network mask for `prefix_len`, clamped to 128 bits.
const fn v6_mask(prefix_len: u8) -> u128 {
    let prefix = if prefix_len > 128 { 128 } else { prefix_len };
    if prefix == 0 { 0 } else { !0u128 << (128 - prefix) }
}

/// Extracted metadata from a decrypted inner IPv4/IPv6 packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct InnerIpHeader {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// Unpadded IP packet length.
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
            let ihl = ((buf[0] & 0x0f) as usize) * 4;
            if ihl < 20 {
                return Err(RoutingError::InvalidHeaderLength);
            }
            let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if total_len < ihl || total_len > buf.len() {
                return Err(RoutingError::InvalidTotalLength);
            }
            let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
            let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
            Ok(InnerIpHeader { src: IpAddr::V4(src), dst: IpAddr::V4(dst), total_len })
        }
        6 => {
            if buf.len() < 40 {
                return Err(RoutingError::PacketTooShort);
            }
            let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            let total_len =
                40usize.checked_add(payload_len).ok_or(RoutingError::InvalidTotalLength)?;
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

    fn ipv4_total(total_len: u16) -> [u8; 40] {
        let mut buf = [0u8; 40];
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&total_len.to_be_bytes());
        buf[12..16].copy_from_slice(&[10, 0, 0, 1]);
        buf[16..20].copy_from_slice(&[10, 0, 0, 2]);
        buf
    }

    fn ipv6_payload_len(payload_len: u16) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0] = 0x60;
        buf[4..6].copy_from_slice(&payload_len.to_be_bytes());
        buf[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 1, 2, 3, 4, 5, 6, 7).octets());
        buf[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 8, 9, 10, 11, 12, 13, 14).octets());
        buf
    }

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

    #[test]
    fn prefix_lengths_are_clamped_to_address_width() {
        assert_eq!(AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 0), 99).prefix_len(), 32);
        assert_eq!(AllowedIp::v6(Ipv6Addr::LOCALHOST, 200).prefix_len(), 128);

        let host = AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 1), 99);
        assert!(host.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!host.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));

        let any_v6 = AllowedIp::v6(Ipv6Addr::UNSPECIFIED, 0);
        assert!(any_v6.matches(IpAddr::V6(Ipv6Addr::new(1, 2, 3, 4, 5, 6, 7, 8))));
        assert!(!any_v6.matches(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn new_clamps_prefix_len_per_address_family() {
        let v4_addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let v4 = AllowedIp::new(v4_addr, 255);
        assert_eq!(v4.addr(), v4_addr);
        assert_eq!(v4.prefix_len(), 32);
        assert!(v4.matches(v4_addr));
        assert!(!v4.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));

        let v6_addr = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let v6 = AllowedIp::new(v6_addr, 255);
        assert_eq!(v6.addr(), v6_addr);
        assert_eq!(v6.prefix_len(), 128);
        assert!(v6.matches(v6_addr));
        assert!(!v6.matches(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2))));
    }

    #[test]
    fn oversized_prefix_len_never_widens_the_match() {
        // Regression for H1: an oversized prefix used to underflow the mask
        // shift (panic in debug, /1-like match in release).
        let host = AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 1), 33);
        assert_eq!(host.prefix_len(), 32);
        assert!(host.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!host.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
        assert!(!host.matches(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));

        let host6 = AllowedIp::v6(Ipv6Addr::LOCALHOST, 129);
        assert_eq!(host6.prefix_len(), 128);
        assert!(host6.matches(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!host6.matches(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2))));
    }

    #[test]
    fn matches_is_total_for_invalid_prefix_lengths() {
        // Fields are private, but `matches` must stay panic-free even if an
        // invariant is ever violated internally.
        let v4 = AllowedIp { addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), prefix_len: 33 };
        assert!(v4.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!v4.matches(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));

        let v6 = AllowedIp { addr: IpAddr::V6(Ipv6Addr::LOCALHOST), prefix_len: 200 };
        assert!(v6.matches(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!v6.matches(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 2))));
    }

    #[test]
    fn longest_match_prefers_the_most_specific_prefix() {
        let allowed = [
            AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 0), 8),
            AllowedIp::v4(Ipv4Addr::new(10, 1, 0, 0), 16),
            AllowedIp::v4(Ipv4Addr::new(10, 1, 2, 0), 24),
        ];

        assert_eq!(longest_match(&allowed, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 9))), Some(24));
        assert_eq!(longest_match(&allowed, IpAddr::V4(Ipv4Addr::new(10, 1, 9, 9))), Some(16));
        assert_eq!(longest_match(&allowed, IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))), Some(8));
        assert_eq!(longest_match(&allowed, IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))), None);
        assert_eq!(longest_match(&[], IpAddr::V4(Ipv4Addr::LOCALHOST)), None);
    }

    #[test]
    fn parse_inner_ip_rejects_short_and_malformed_packets() {
        assert_eq!(parse_inner_ip(&[]).err(), Some(RoutingError::PacketTooShort));

        let v4 = ipv4_total(20);
        assert_eq!(parse_inner_ip(&v4[..19]).err(), Some(RoutingError::PacketTooShort));
        assert_eq!(parse_inner_ip(&ipv4_total(19)).err(), Some(RoutingError::InvalidTotalLength));
        // The IP total length must not exceed the actual buffer.
        assert_eq!(parse_inner_ip(&ipv4_total(41)).err(), Some(RoutingError::InvalidTotalLength));

        // IPv4 IHL must be at least 5 words and fit within total_len.
        let mut bad_ihl = v4;
        bad_ihl[0] = 0x44;
        assert_eq!(parse_inner_ip(&bad_ihl).err(), Some(RoutingError::InvalidHeaderLength));
        let mut short_total = v4;
        short_total[0] = 0x46;
        short_total[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(parse_inner_ip(&short_total).err(), Some(RoutingError::InvalidTotalLength));
        let mut valid_ihl = v4;
        valid_ihl[0] = 0x46;
        valid_ihl[2..4].copy_from_slice(&24u16.to_be_bytes());
        assert_eq!(parse_inner_ip(&valid_ihl).unwrap().total_len, 24);

        let v6 = ipv6_payload_len(24);
        assert_eq!(parse_inner_ip(&v6[..39]).err(), Some(RoutingError::PacketTooShort));
        assert_eq!(
            parse_inner_ip(&ipv6_payload_len(25)).err(),
            Some(RoutingError::InvalidTotalLength)
        );

        let mut unknown = v4;
        unknown[0] = 0x70;
        assert_eq!(parse_inner_ip(&unknown).err(), Some(RoutingError::UnknownIpVersion(7)));
    }

    #[test]
    fn parse_inner_ip_extracts_addresses_and_lengths() {
        let hdr = parse_inner_ip(&ipv4_total(20)).unwrap();
        assert_eq!(hdr.src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(hdr.dst, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(hdr.total_len, 20);

        // Trailing padding beyond the IP total length is ignored.
        let padded = parse_inner_ip(&ipv4_total(24)).unwrap();
        assert_eq!(padded.total_len, 24);

        let hdr = parse_inner_ip(&ipv6_payload_len(24)).unwrap();
        assert_eq!(hdr.src, IpAddr::V6(Ipv6Addr::new(0xfd00, 1, 2, 3, 4, 5, 6, 7)));
        assert_eq!(hdr.dst, IpAddr::V6(Ipv6Addr::new(0xfd00, 8, 9, 10, 11, 12, 13, 14)));
        assert_eq!(hdr.total_len, 64);
    }
}
