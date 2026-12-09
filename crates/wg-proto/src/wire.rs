//! WireGuard wire packet layouts and zero-copy framing.

use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
    byteorder::little_endian::{U32, U64},
};

pub const MSG_HANDSHAKE_INITIATION: u8 = 1;
pub const MSG_HANDSHAKE_RESPONSE: u8 = 2;
pub const MSG_COOKIE_REPLY: u8 = 3;
pub const MSG_TRANSPORT_DATA: u8 = 4;

pub const HANDSHAKE_INIT_SIZE: usize = 148;
pub const HANDSHAKE_RESP_SIZE: usize = 92;
pub const COOKIE_REPLY_SIZE: usize = 64;
pub const TRANSPORT_HEADER_SIZE: usize = 16;
pub const AEAD_TAG_SIZE: usize = 16;
pub const TRANSPORT_OVERHEAD: usize = TRANSPORT_HEADER_SIZE + AEAD_TAG_SIZE;
pub const PADDING_MULTIPLE: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    TooShort,
    InvalidLength,
    InvalidMessageType(u8),
    NonZeroReserved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
    HandshakeInitiation,
    HandshakeResponse,
    CookieReply,
    TransportData,
}

/// WireGuard message type 1: Handshake Initiation (148 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct HandshakeInitiation {
    pub msg_type: u8,
    pub reserved: [u8; 3],
    pub sender_index: U32,
    pub unencrypted_ephemeral: [u8; 32],
    pub encrypted_static: [u8; 48],
    pub encrypted_timestamp: [u8; 28],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

/// WireGuard message type 2: Handshake Response (92 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct HandshakeResponse {
    pub msg_type: u8,
    pub reserved: [u8; 3],
    pub sender_index: U32,
    pub receiver_index: U32,
    pub unencrypted_ephemeral: [u8; 32],
    pub encrypted_nothing: [u8; 16],
    pub mac1: [u8; 16],
    pub mac2: [u8; 16],
}

/// WireGuard message type 3: Cookie Reply (64 bytes).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct CookieReply {
    pub msg_type: u8,
    pub reserved: [u8; 3],
    pub receiver_index: U32,
    pub nonce: [u8; 24],
    pub encrypted_cookie: [u8; 32],
}

/// WireGuard message type 4 header: Transport Data (16 bytes, followed by ciphertext + 16-byte tag).
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct TransportHeader {
    pub msg_type: u8,
    pub reserved: [u8; 3],
    pub receiver_index: U32,
    pub counter: U64,
}

const _: () = {
    assert!(core::mem::size_of::<HandshakeInitiation>() == HANDSHAKE_INIT_SIZE);
    assert!(core::mem::size_of::<HandshakeResponse>() == HANDSHAKE_RESP_SIZE);
    assert!(core::mem::size_of::<CookieReply>() == COOKIE_REPLY_SIZE);
    assert!(core::mem::size_of::<TransportHeader>() == TRANSPORT_HEADER_SIZE);
};

impl HandshakeInitiation {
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

    pub fn from_bytes_mut(buf: &mut [u8]) -> Result<&mut Self, WireError> {
        if buf.len() < COOKIE_REPLY_SIZE {
            return Err(WireError::TooShort);
        }
        let (head, _) = buf.split_at_mut(COOKIE_REPLY_SIZE);
        Self::mut_from_bytes(head).map_err(|_| WireError::InvalidLength)
    }
}

impl TransportHeader {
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
#[inline]
pub const fn padded_len(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        (len + (PADDING_MULTIPLE - 1)) & !(PADDING_MULTIPLE - 1)
    }
}

/// Wire size of a transport data packet carrying `plaintext_len` bytes.
#[inline]
pub const fn transport_packet_len(plaintext_len: usize) -> usize {
    TRANSPORT_OVERHEAD + padded_len(plaintext_len)
}
