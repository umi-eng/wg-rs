//! WireGuard wire packet layouts and zero-copy framing.

use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;
use zerocopy::Unaligned;
use zerocopy::byteorder::little_endian::U32;
use zerocopy::byteorder::little_endian::U64;

/// WireGuard message type 1 (Handshake Initiation).
pub const MSG_HANDSHAKE_INITIATION: u8 = 1;
/// WireGuard message type 2 (Handshake Response).
pub const MSG_HANDSHAKE_RESPONSE: u8 = 2;
/// WireGuard message type 3 (Cookie Reply).
pub const MSG_COOKIE_REPLY: u8 = 3;
/// WireGuard message type 4 (Transport Data).
pub const MSG_TRANSPORT_DATA: u8 = 4;

/// Size of a Handshake Initiation message.
pub const HANDSHAKE_INIT_SIZE: usize = 148;
/// Size of a Handshake Response message.
pub const HANDSHAKE_RESP_SIZE: usize = 92;
/// Size of a Cookie Reply message.
pub const COOKIE_REPLY_SIZE: usize = 64;
/// Size of the Transport Data header.
pub const TRANSPORT_HEADER_SIZE: usize = 16;
/// Size of the Poly1305 authentication tag.
pub const AEAD_TAG_SIZE: usize = 16;
/// Transport header plus authentication tag.
pub const TRANSPORT_OVERHEAD: usize = TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE;
/// Transport plaintext padding alignment.
pub const PADDING_MULTIPLE: usize = 16;

/// Failure while parsing or framing a WireGuard packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum WireError {
    /// Packet is shorter than the minimum framing requires.
    TooShort,
    /// Packet length does not match the message type.
    InvalidLength,
    /// Message type byte is not a known WireGuard message type.
    InvalidMessageType(u8),
    /// Reserved header bytes are not zero.
    NonZeroReserved,
}

impl core::fmt::Display for WireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("packet too short"),
            Self::InvalidLength => f.write_str("invalid packet length"),
            Self::InvalidMessageType(t) => write!(f, "invalid message type {t}"),
            Self::NonZeroReserved => f.write_str("non-zero reserved bytes"),
        }
    }
}

impl core::error::Error for WireError {}

/// Classified WireGuard packet kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PacketKind {
    /// Handshake Initiation.
    HandshakeInitiation,
    /// Handshake Response.
    HandshakeResponse,
    /// Cookie Reply.
    CookieReply,
    /// Transport Data.
    TransportData,
}

/// WireGuard message type 1: Handshake Initiation (148 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct HandshakeInitiation {
    /// Message type byte.
    pub msg_type: u8,
    /// Reserved bytes (must be zero).
    pub reserved: [u8; 3],
    /// Initiator's sender index.
    pub sender_index: U32,
    /// Initiator's ephemeral public key.
    pub unencrypted_ephemeral: [u8; 32],
    /// Encrypted initiator static public key.
    pub encrypted_static: [u8; 48],
    /// Encrypted TAI64N timestamp.
    pub encrypted_timestamp: [u8; 28],
    /// MAC1 authentication tag.
    pub mac1: [u8; 16],
    /// MAC2 cookie authentication tag.
    pub mac2: [u8; 16],
}

/// WireGuard message type 2: Handshake Response (92 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct HandshakeResponse {
    /// Message type byte.
    pub msg_type: u8,
    /// Reserved bytes (must be zero).
    pub reserved: [u8; 3],
    /// Responder's sender index.
    pub sender_index: U32,
    /// Initiator's sender index.
    pub receiver_index: U32,
    /// Responder's ephemeral public key.
    pub unencrypted_ephemeral: [u8; 32],
    /// Encrypted empty payload.
    pub encrypted_nothing: [u8; 16],
    /// MAC1 authentication tag.
    pub mac1: [u8; 16],
    /// MAC2 cookie authentication tag.
    pub mac2: [u8; 16],
}

/// WireGuard message type 3: Cookie Reply (64 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct CookieReply {
    /// Message type byte.
    pub msg_type: u8,
    /// Reserved bytes (must be zero).
    pub reserved: [u8; 3],
    /// Sender index of the handshake being answered.
    pub receiver_index: U32,
    /// XChaCha20-Poly1305 nonce.
    pub nonce: [u8; 24],
    /// Encrypted cookie and authentication tag.
    pub encrypted_cookie: [u8; 32],
}

/// WireGuard message type 4 header: Transport Data (16 bytes, followed by ciphertext + 16-byte tag).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct TransportHeader {
    /// Message type byte.
    pub msg_type: u8,
    /// Reserved bytes (must be zero).
    pub reserved: [u8; 3],
    /// Receiver index of the target session.
    pub receiver_index: U32,
    /// Transport message counter.
    pub counter: U64,
}

const _: () = {
    assert!(core::mem::size_of::<HandshakeInitiation>() == HANDSHAKE_INIT_SIZE);
    assert!(core::mem::size_of::<HandshakeResponse>() == HANDSHAKE_RESP_SIZE);
    assert!(core::mem::size_of::<CookieReply>() == COOKIE_REPLY_SIZE);
    assert!(core::mem::size_of::<TransportHeader>() == TRANSPORT_HEADER_SIZE);
};

impl HandshakeInitiation {
    /// Parses and validates a Handshake Initiation message.
    pub fn from_bytes(buf: &[u8]) -> Result<&Self, WireError> {
        if buf.len() != HANDSHAKE_INIT_SIZE {
            return Err(WireError::InvalidLength);
        }
        let msg = Self::ref_from_bytes(buf).map_err(|_| WireError::InvalidLength)?;
        if msg.msg_type != MSG_HANDSHAKE_INITIATION {
            return Err(WireError::InvalidMessageType(msg.msg_type));
        }
        if msg.reserved != [0; 3] {
            return Err(WireError::NonZeroReserved);
        }
        Ok(msg)
    }

    /// Returns a mutable view over the first 148 bytes of `buf`.
    pub fn from_bytes_mut(buf: &mut [u8]) -> Result<&mut Self, WireError> {
        if buf.len() < HANDSHAKE_INIT_SIZE {
            return Err(WireError::TooShort);
        }
        let (head, _) = buf.split_at_mut(HANDSHAKE_INIT_SIZE);
        Self::mut_from_bytes(head).map_err(|_| WireError::InvalidLength)
    }

    /// Slice covered by `mac1` (`[0..116]`).
    pub fn mac1_input(&self) -> &[u8] {
        &self.as_bytes()[..HANDSHAKE_INIT_SIZE - 32]
    }

    /// Slice covered by `mac2` (`[0..132]`).
    pub fn mac2_input(&self) -> &[u8] {
        &self.as_bytes()[..HANDSHAKE_INIT_SIZE - 16]
    }
}

impl HandshakeResponse {
    /// Parses and validates a Handshake Response message.
    pub fn from_bytes(buf: &[u8]) -> Result<&Self, WireError> {
        if buf.len() != HANDSHAKE_RESP_SIZE {
            return Err(WireError::InvalidLength);
        }
        let msg = Self::ref_from_bytes(buf).map_err(|_| WireError::InvalidLength)?;
        if msg.msg_type != MSG_HANDSHAKE_RESPONSE {
            return Err(WireError::InvalidMessageType(msg.msg_type));
        }
        if msg.reserved != [0; 3] {
            return Err(WireError::NonZeroReserved);
        }
        Ok(msg)
    }

    /// Returns a mutable view over the first 92 bytes of `buf`.
    pub fn from_bytes_mut(buf: &mut [u8]) -> Result<&mut Self, WireError> {
        if buf.len() < HANDSHAKE_RESP_SIZE {
            return Err(WireError::TooShort);
        }
        let (head, _) = buf.split_at_mut(HANDSHAKE_RESP_SIZE);
        Self::mut_from_bytes(head).map_err(|_| WireError::InvalidLength)
    }

    /// Slice covered by `mac1` (`[0..60]`).
    pub fn mac1_input(&self) -> &[u8] {
        &self.as_bytes()[..HANDSHAKE_RESP_SIZE - 32]
    }

    /// Slice covered by `mac2` (`[0..76]`).
    pub fn mac2_input(&self) -> &[u8] {
        &self.as_bytes()[..HANDSHAKE_RESP_SIZE - 16]
    }
}

impl CookieReply {
    /// Parses and validates a Cookie Reply message.
    pub fn from_bytes(buf: &[u8]) -> Result<&Self, WireError> {
        if buf.len() != COOKIE_REPLY_SIZE {
            return Err(WireError::InvalidLength);
        }
        let msg = Self::ref_from_bytes(buf).map_err(|_| WireError::InvalidLength)?;
        if msg.msg_type != MSG_COOKIE_REPLY {
            return Err(WireError::InvalidMessageType(msg.msg_type));
        }
        if msg.reserved != [0; 3] {
            return Err(WireError::NonZeroReserved);
        }
        Ok(msg)
    }

    /// Returns a mutable view over the first 64 bytes of `buf`.
    pub fn from_bytes_mut(buf: &mut [u8]) -> Result<&mut Self, WireError> {
        if buf.len() < COOKIE_REPLY_SIZE {
            return Err(WireError::TooShort);
        }
        let (head, _) = buf.split_at_mut(COOKIE_REPLY_SIZE);
        Self::mut_from_bytes(head).map_err(|_| WireError::InvalidLength)
    }
}

impl TransportHeader {
    /// Parses and validates a Transport Data header.
    pub fn parse(buf: &[u8]) -> Result<&Self, WireError> {
        if buf.len() < TRANSPORT_OVERHEAD {
            return Err(WireError::TooShort);
        }
        let (hdr, _) = Self::ref_from_prefix(buf).map_err(|_| WireError::TooShort)?;
        if hdr.msg_type != MSG_TRANSPORT_DATA {
            return Err(WireError::InvalidMessageType(hdr.msg_type));
        }
        if hdr.reserved != [0; 3] {
            return Err(WireError::NonZeroReserved);
        }
        Ok(hdr)
    }

    /// Splits `buf` into a mutable header and the remaining body.
    pub fn split_mut(buf: &mut [u8]) -> Result<(&mut Self, &mut [u8]), WireError> {
        if buf.len() < TRANSPORT_OVERHEAD {
            return Err(WireError::TooShort);
        }
        Self::mut_from_prefix(buf).map_err(|_| WireError::TooShort)
    }
}

/// Validates message header and length, returning its packet kind.
pub fn classify(buf: &[u8]) -> Result<PacketKind, WireError> {
    if buf.len() < 4 {
        return Err(WireError::TooShort);
    }
    if buf[1..4] != [0, 0, 0] {
        return Err(WireError::NonZeroReserved);
    }
    match buf[0] {
        MSG_HANDSHAKE_INITIATION => {
            if buf.len() != HANDSHAKE_INIT_SIZE {
                return Err(WireError::InvalidLength);
            }
            Ok(PacketKind::HandshakeInitiation)
        }
        MSG_HANDSHAKE_RESPONSE => {
            if buf.len() != HANDSHAKE_RESP_SIZE {
                return Err(WireError::InvalidLength);
            }
            Ok(PacketKind::HandshakeResponse)
        }
        MSG_COOKIE_REPLY => {
            if buf.len() != COOKIE_REPLY_SIZE {
                return Err(WireError::InvalidLength);
            }
            Ok(PacketKind::CookieReply)
        }
        MSG_TRANSPORT_DATA => {
            if buf.len() < TRANSPORT_OVERHEAD {
                return Err(WireError::TooShort);
            }
            Ok(PacketKind::TransportData)
        }
        other => Err(WireError::InvalidMessageType(other)),
    }
}

/// Rounds a plaintext length up to a multiple of 16 bytes (0 stays 0 for keepalives).
///
/// Saturates at `usize::MAX` instead of overflowing.
#[inline]
pub const fn padded_len(len: usize) -> usize {
    if len == 0 { 0 } else { len.saturating_add(PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1) }
}

/// Wire size of a transport data packet carrying `plaintext_len` bytes.
///
/// Saturates at `usize::MAX` instead of overflowing.
#[inline]
pub const fn transport_packet_len(plaintext_len: usize) -> usize {
    TRANSPORT_OVERHEAD.saturating_add(padded_len(plaintext_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initiation_rejects_bad_length_type_and_reserved() {
        let mut buf = [0u8; HANDSHAKE_INIT_SIZE];
        buf[0] = MSG_HANDSHAKE_INITIATION;

        let msg = HandshakeInitiation::from_bytes(&buf).unwrap();
        assert_eq!(msg.msg_type, MSG_HANDSHAKE_INITIATION);
        assert_eq!(msg.mac1_input().len(), HANDSHAKE_INIT_SIZE - 32);
        assert_eq!(msg.mac2_input().len(), HANDSHAKE_INIT_SIZE - 16);

        assert_eq!(
            HandshakeInitiation::from_bytes(&buf[..HANDSHAKE_INIT_SIZE - 1]).err(),
            Some(WireError::InvalidLength)
        );
        let mut long = [0u8; HANDSHAKE_INIT_SIZE + 1];
        long[HANDSHAKE_INIT_SIZE] = MSG_HANDSHAKE_INITIATION;
        assert_eq!(HandshakeInitiation::from_bytes(&long).err(), Some(WireError::InvalidLength));

        buf[0] = MSG_HANDSHAKE_RESPONSE;
        assert_eq!(
            HandshakeInitiation::from_bytes(&buf).err(),
            Some(WireError::InvalidMessageType(MSG_HANDSHAKE_RESPONSE))
        );

        buf[0] = MSG_HANDSHAKE_INITIATION;
        buf[1] = 1;
        assert_eq!(HandshakeInitiation::from_bytes(&buf).err(), Some(WireError::NonZeroReserved));
    }

    #[test]
    fn initiation_from_bytes_mut_uses_fixed_prefix() {
        assert_eq!(
            HandshakeInitiation::from_bytes_mut(&mut [0u8; HANDSHAKE_INIT_SIZE - 1]).err(),
            Some(WireError::TooShort)
        );

        let mut buf = [0u8; HANDSHAKE_INIT_SIZE + 4];
        buf[0] = MSG_HANDSHAKE_INITIATION;
        buf[HANDSHAKE_INIT_SIZE..].fill(0xFF);
        HandshakeInitiation::from_bytes_mut(&mut buf).unwrap().sender_index.set(7);
        assert_eq!(
            HandshakeInitiation::from_bytes(&buf[..HANDSHAKE_INIT_SIZE])
                .unwrap()
                .sender_index
                .get(),
            7
        );
        // Bytes beyond the fixed layout are left untouched.
        assert_eq!(&buf[HANDSHAKE_INIT_SIZE..], &[0xFF; 4]);
    }

    #[test]
    fn response_rejects_bad_length_type_and_reserved() {
        let mut buf = [0u8; HANDSHAKE_RESP_SIZE];
        buf[0] = MSG_HANDSHAKE_RESPONSE;
        let msg = HandshakeResponse::from_bytes(&buf).unwrap();
        assert_eq!(msg.mac1_input().len(), HANDSHAKE_RESP_SIZE - 32);
        assert_eq!(msg.mac2_input().len(), HANDSHAKE_RESP_SIZE - 16);

        assert_eq!(
            HandshakeResponse::from_bytes(&buf[..HANDSHAKE_RESP_SIZE - 1]).err(),
            Some(WireError::InvalidLength)
        );
        buf[0] = MSG_HANDSHAKE_INITIATION;
        assert_eq!(
            HandshakeResponse::from_bytes(&buf).err(),
            Some(WireError::InvalidMessageType(MSG_HANDSHAKE_INITIATION))
        );
        buf[0] = MSG_HANDSHAKE_RESPONSE;
        buf[3] = 9;
        assert_eq!(HandshakeResponse::from_bytes(&buf).err(), Some(WireError::NonZeroReserved));
        assert_eq!(
            HandshakeResponse::from_bytes_mut(&mut buf[..HANDSHAKE_RESP_SIZE - 1]).err(),
            Some(WireError::TooShort)
        );
        assert!(HandshakeResponse::from_bytes_mut(&mut buf).is_ok());
    }

    #[test]
    fn cookie_reply_rejects_bad_length_type_and_reserved() {
        let mut buf = [0u8; COOKIE_REPLY_SIZE];
        buf[0] = MSG_COOKIE_REPLY;
        assert!(CookieReply::from_bytes(&buf).is_ok());

        assert_eq!(
            CookieReply::from_bytes(&buf[..COOKIE_REPLY_SIZE - 1]).err(),
            Some(WireError::InvalidLength)
        );
        buf[0] = MSG_TRANSPORT_DATA;
        assert_eq!(
            CookieReply::from_bytes(&buf).err(),
            Some(WireError::InvalidMessageType(MSG_TRANSPORT_DATA))
        );
        buf[0] = MSG_COOKIE_REPLY;
        buf[2] = 1;
        assert_eq!(CookieReply::from_bytes(&buf).err(), Some(WireError::NonZeroReserved));
        assert_eq!(
            CookieReply::from_bytes_mut(&mut buf[..COOKIE_REPLY_SIZE - 1]).err(),
            Some(WireError::TooShort)
        );
    }

    #[test]
    fn transport_header_parses_prefix_and_rejects_bad_framing() {
        let mut buf = [0u8; TRANSPORT_OVERHEAD + 8];
        buf[0] = MSG_TRANSPORT_DATA;
        buf[4] = 0x11;
        buf[5] = 0x22;
        buf[6] = 0x33;
        buf[7] = 0x44;
        buf[8] = 5;

        let hdr = TransportHeader::parse(&buf).unwrap();
        assert_eq!(hdr.receiver_index.get(), 0x4433_2211);
        assert_eq!(hdr.counter.get(), 5);

        assert_eq!(
            TransportHeader::parse(&buf[..TRANSPORT_OVERHEAD - 1]).err(),
            Some(WireError::TooShort)
        );
        buf[0] = MSG_HANDSHAKE_INITIATION;
        assert_eq!(
            TransportHeader::parse(&buf).err(),
            Some(WireError::InvalidMessageType(MSG_HANDSHAKE_INITIATION))
        );
        buf[0] = MSG_TRANSPORT_DATA;
        buf[2] = 1;
        assert_eq!(TransportHeader::parse(&buf).err(), Some(WireError::NonZeroReserved));
    }

    #[test]
    fn transport_header_split_mut_returns_body() {
        assert_eq!(
            TransportHeader::split_mut(&mut [0u8; TRANSPORT_OVERHEAD - 1]).err(),
            Some(WireError::TooShort)
        );

        let mut buf = [0u8; TRANSPORT_OVERHEAD + 16];
        let buf_ptr = buf.as_ptr() as usize;
        let (hdr, body) = TransportHeader::split_mut(&mut buf).unwrap();
        hdr.receiver_index.set(3);
        assert_eq!(body.len(), 32);
        // The body aliases the bytes immediately after the 16-byte header.
        assert_eq!(body.as_ptr() as usize - buf_ptr, TRANSPORT_HEADER_SIZE);
        body[0] = 0xAA;

        assert_eq!(&buf[4..8], &3u32.to_le_bytes());
        assert_eq!(buf[TRANSPORT_HEADER_SIZE], 0xAA);
    }

    #[test]
    fn classify_checks_reserved_type_and_length() {
        assert_eq!(classify(&[0u8; 3]).err(), Some(WireError::TooShort));
        assert_eq!(
            classify(&[MSG_TRANSPORT_DATA, 0, 0, 1]).err(),
            Some(WireError::NonZeroReserved)
        );
        assert_eq!(classify(&[9, 0, 0, 0]).err(), Some(WireError::InvalidMessageType(9)));

        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        init[0] = MSG_HANDSHAKE_INITIATION;
        assert_eq!(classify(&init).unwrap(), PacketKind::HandshakeInitiation);
        assert_eq!(
            classify(&init[..HANDSHAKE_INIT_SIZE - 1]).err(),
            Some(WireError::InvalidLength)
        );

        let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
        resp[0] = MSG_HANDSHAKE_RESPONSE;
        assert_eq!(classify(&resp).unwrap(), PacketKind::HandshakeResponse);
        assert_eq!(
            classify(&resp[..HANDSHAKE_RESP_SIZE - 1]).err(),
            Some(WireError::InvalidLength)
        );

        let mut cookie = [0u8; COOKIE_REPLY_SIZE];
        cookie[0] = MSG_COOKIE_REPLY;
        assert_eq!(classify(&cookie).unwrap(), PacketKind::CookieReply);
        assert_eq!(
            classify(&cookie[..COOKIE_REPLY_SIZE - 1]).err(),
            Some(WireError::InvalidLength)
        );

        let mut transport = [0u8; TRANSPORT_OVERHEAD + 16];
        transport[0] = MSG_TRANSPORT_DATA;
        assert_eq!(classify(&transport).unwrap(), PacketKind::TransportData);
        assert_eq!(classify(&transport[..TRANSPORT_OVERHEAD - 1]).err(), Some(WireError::TooShort));
    }

    #[test]
    fn padding_rounds_up_except_for_keepalives() {
        assert_eq!(padded_len(0), 0);
        assert_eq!(padded_len(1), 16);
        assert_eq!(padded_len(15), 16);
        assert_eq!(padded_len(16), 16);
        assert_eq!(padded_len(17), 32);
        assert_eq!(padded_len(255), 256);

        assert_eq!(transport_packet_len(0), TRANSPORT_OVERHEAD);
        assert_eq!(transport_packet_len(1), TRANSPORT_OVERHEAD + 16);
        assert_eq!(transport_packet_len(17), TRANSPORT_OVERHEAD + 32);
    }

    #[test]
    fn padding_saturates_instead_of_overflowing() {
        assert_eq!(padded_len(usize::MAX), usize::MAX - (PADDING_MULTIPLE - 1));
        assert_eq!(transport_packet_len(usize::MAX), usize::MAX);
        assert_eq!(transport_packet_len(usize::MAX - 1), usize::MAX);
    }
}
