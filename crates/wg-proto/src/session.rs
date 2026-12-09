//! Active WireGuard transport session with in-place AEAD and replay protection.

use crate::{
    crypto::{Crypto, CryptoError, counter_nonce},
    replay::ReplayFilter,
    time::Instant,
    timers::{REJECT_AFTER_MESSAGES, REJECT_AFTER_TIME},
    wire::{
        AEAD_TAG_SIZE, MSG_TRANSPORT_DATA, TRANSPORT_HEADER_SIZE, TRANSPORT_OVERHEAD,
        TransportHeader, WireError, padded_len, transport_packet_len,
    },
};
use zerocopy::byteorder::little_endian::{U32, U64};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionError {
    BufferTooSmall,
    SessionExpired,
    NonceExhausted,
    Replay,
    Wire(WireError),
    Crypto(CryptoError),
}

impl From<WireError> for SessionError {
    fn from(err: WireError) -> Self {
        Self::Wire(err)
    }
}

impl From<CryptoError> for SessionError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

/// Transport keypair and per-session anti-replay state.
pub struct Session<const REPLAY_WORDS: usize = 32> {
    pub local_index: u32,
    pub remote_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    pub send_nonce: u64,
    replay: ReplayFilter<REPLAY_WORDS>,
    pub created_at: Instant,
    pub is_initiator: bool,
}

impl<const REPLAY_WORDS: usize> Drop for Session<REPLAY_WORDS> {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

impl<const REPLAY_WORDS: usize> Session<REPLAY_WORDS> {
    pub fn new(
        local_index: u32,
        remote_index: u32,
        send_key: [u8; 32],
        recv_key: [u8; 32],
        created_at: Instant,
        is_initiator: bool,
    ) -> Self {
        Self {
            local_index,
            remote_index,
            send_key,
            recv_key,
            send_nonce: 0,
            replay: ReplayFilter::new(),
            created_at,
            is_initiator,
        }
    }

    #[inline]
    pub fn is_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created_at) >= REJECT_AFTER_TIME
    }

    /// Encrypts plaintext located at `buf[16..16 + plaintext_len]` in place.
    ///
    /// Returns the total wire packet length (`32 + padded_len(plaintext_len)`).
    pub fn encrypt_in_place<C: Crypto>(
        &mut self,
        crypto: &mut C,
        buf: &mut [u8],
        plaintext_len: usize,
        now: Instant,
    ) -> Result<usize, SessionError> {
        if self.is_expired(now) {
            return Err(SessionError::SessionExpired);
        }
        if self.send_nonce >= REJECT_AFTER_MESSAGES {
            return Err(SessionError::NonceExhausted);
        }

        let padded = padded_len(plaintext_len);
        let wire_len = transport_packet_len(plaintext_len);
        if buf.len() < wire_len {
            return Err(SessionError::BufferTooSmall);
        }

        // Zero-pad plaintext tail to a 16-byte boundary.
        let pad_start = TRANSPORT_HEADER_SIZE + plaintext_len;
        let pad_end = TRANSPORT_HEADER_SIZE + padded;
        buf[pad_start..pad_end].fill(0);

        let counter = self.send_nonce;
        let (hdr, rest) = TransportHeader::split_mut(&mut buf[..wire_len])?;
        hdr.msg_type = MSG_TRANSPORT_DATA;
        hdr.reserved = [0; 3];
        hdr.receiver_index = U32::new(self.remote_index);
        hdr.counter = U64::new(counter);

        let (payload, tag_slot) = rest.split_at_mut(padded);
        let nonce = counter_nonce(counter);
        let tag = crypto.aead_encrypt_in_place(&self.send_key, &nonce, &[], payload);
        tag_slot[..AEAD_TAG_SIZE].copy_from_slice(&tag);

        self.send_nonce += 1;
        Ok(wire_len)
    }

    /// Decrypts a transport packet in place.
    ///
    /// On success, the padded plaintext resides at `buf[16..16 + ret]` and `ret` is returned.
    pub fn decrypt_in_place<C: Crypto>(
        &mut self,
        crypto: &mut C,
        buf: &mut [u8],
        now: Instant,
    ) -> Result<usize, SessionError> {
        if self.is_expired(now) {
            return Err(SessionError::SessionExpired);
        }
        if buf.len() < TRANSPORT_OVERHEAD {
            return Err(SessionError::Wire(WireError::TooShort));
        }

        let hdr = TransportHeader::parse(buf)?;
        let counter = hdr.counter.get();
        if !self.replay.check(counter) {
            return Err(SessionError::Replay);
        }

        let body_len = buf.len() - TRANSPORT_HEADER_SIZE;
        let ciphertext_len = body_len - AEAD_TAG_SIZE;
        let (ciphertext, tag_slice) = buf[TRANSPORT_HEADER_SIZE..].split_at_mut(ciphertext_len);
        let mut tag = [0u8; AEAD_TAG_SIZE];
        tag.copy_from_slice(tag_slice);

        let nonce = counter_nonce(counter);
        crypto.aead_decrypt_in_place(&self.recv_key, &nonce, &[], ciphertext, &tag)?;

        self.replay.update(counter);
        Ok(ciphertext_len)
    }
}
