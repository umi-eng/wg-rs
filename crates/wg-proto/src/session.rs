//! Active WireGuard transport session with in-place AEAD and replay protection.

use crate::crypto::Crypto;
use crate::crypto::CryptoError;
use crate::crypto::counter_nonce;
use crate::replay::ReplayFilter;
use crate::time::Instant;
use crate::timers::REJECT_AFTER_MESSAGES;
use crate::timers::REJECT_AFTER_TIME;
use crate::wire::AEAD_TAG_SIZE;
use crate::wire::MSG_TRANSPORT_DATA;
use crate::wire::TRANSPORT_HEADER_SIZE;
use crate::wire::TRANSPORT_OVERHEAD;
use crate::wire::TransportHeader;
use crate::wire::WireError;
use crate::wire::padded_len;
use crate::wire::transport_packet_len;
use core::num::NonZeroU16;
use managed::ManagedSlice;
use zerocopy::byteorder::little_endian::U32;
use zerocopy::byteorder::little_endian::U64;
use zeroize::Zeroize;

/// Failure while encrypting or decrypting a transport packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SessionError {
    /// Output buffer is too small for the transport packet.
    BufferTooSmall,
    /// The session is past `REJECT_AFTER_TIME`.
    SessionExpired,
    /// The send counter reached `REJECT_AFTER_MESSAGES`.
    NonceExhausted,
    /// The packet counter was already seen or is outside the replay window.
    Replay,
    /// Malformed wire framing.
    Wire(WireError),
    /// Cryptographic operation failed.
    Crypto(CryptoError),
}

impl core::fmt::Display for SessionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("buffer too small"),
            Self::SessionExpired => f.write_str("session expired"),
            Self::NonceExhausted => f.write_str("nonce exhausted"),
            Self::Replay => f.write_str("replayed packet"),
            Self::Wire(e) => write!(f, "wire error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
        }
    }
}

impl core::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Wire(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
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
pub struct Session<const REPLAY_WORDS: usize = 16> {
    /// Local receiver index.
    pub local_index: u32,
    /// Remote receiver index.
    pub remote_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    /// Next outbound transport counter.
    pub send_nonce: u64,
    replay: ReplayFilter<REPLAY_WORDS>,
    /// Time the session was created.
    pub created_at: Instant,
    /// Whether this side initiated the handshake.
    pub is_initiator: bool,
}

impl<const REPLAY_WORDS: usize> Drop for Session<REPLAY_WORDS> {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

/// Handle to a session slot owned by a [`SessionPool`].
///
/// The handle is a small `NonZeroU16` so `Option<SessionSlot>` stays two bytes.
/// Only the pool can mint or free a slot, which prevents accidentally passing a
/// raw index from one pool to another.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct SessionSlot(NonZeroU16);

impl SessionSlot {
    fn from_index(idx: usize) -> Option<Self> {
        let idx = u16::try_from(idx).ok()?;
        NonZeroU16::new(idx.checked_add(1)?).map(Self)
    }

    fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

/// Shared pool of active sessions, indexed by small slot numbers stored in [`crate::peer::Peer`].
pub(crate) struct SessionPool<'a, const REPLAY_WORDS: usize> {
    slots: ManagedSlice<'a, Option<Session<REPLAY_WORDS>>>,
}

impl<'a, const REPLAY_WORDS: usize> SessionPool<'a, REPLAY_WORDS> {
    pub(crate) fn new(slots: ManagedSlice<'a, Option<Session<REPLAY_WORDS>>>) -> Self {
        Self { slots }
    }

    /// Stores `session` in the first free slot and returns a handle to it.
    pub(crate) fn alloc(&mut self, session: Session<REPLAY_WORDS>) -> Option<SessionSlot> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                let handle = SessionSlot::from_index(idx)?;
                *slot = Some(session);
                return Some(handle);
            }
        }
        None
    }

    pub(crate) fn get(&self, slot: SessionSlot) -> Option<&Session<REPLAY_WORDS>> {
        self.slots.get(slot.index()).and_then(Option::as_ref)
    }

    pub(crate) fn get_mut(&mut self, slot: SessionSlot) -> Option<&mut Session<REPLAY_WORDS>> {
        self.slots.get_mut(slot.index()).and_then(Option::as_mut)
    }

    /// Drops the session in `slot`, zeroizing its keys.
    pub(crate) fn free(&mut self, slot: SessionSlot) {
        if let Some(entry) = self.slots.get_mut(slot.index()) {
            *entry = None;
        }
    }
}

impl<const REPLAY_WORDS: usize> Session<REPLAY_WORDS> {
    /// Creates a fresh session with an empty replay filter.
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

    /// Returns `true` once the session is past `REJECT_AFTER_TIME`.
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
        let tag = crypto.aead_encrypt_in_place(&self.send_key, &nonce, &[], payload)?;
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
        // Accept unaligned ciphertext lengths: some implementations omit the
        // 16-byte padding, and the AEAD tag still authenticates the packet.
        let (ciphertext, tag_slice) = buf[TRANSPORT_HEADER_SIZE..].split_at_mut(ciphertext_len);
        let mut tag = [0u8; AEAD_TAG_SIZE];
        tag.copy_from_slice(tag_slice);

        let nonce = counter_nonce(counter);
        crypto.aead_decrypt_in_place(&self.recv_key, &nonce, &[], ciphertext, &tag)?;

        self.replay.update(counter);
        Ok(ciphertext_len)
    }
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use crate::crypto::SoftwareCrypto;
    use crate::time::Duration;

    const SEND_KEY: [u8; 32] = [0x0a; 32];
    const RECV_KEY: [u8; 32] = [0x0b; 32];

    /// Two sessions that talk to each other (A sends with `SEND_KEY`, B receives with it).
    fn session_pair(now: Instant) -> (Session<4>, Session<4>) {
        (
            Session::<4>::new(1, 2, SEND_KEY, RECV_KEY, now, true),
            Session::<4>::new(2, 1, RECV_KEY, SEND_KEY, now, false),
        )
    }

    #[test]
    fn error_conversions_wrap_inner_causes() {
        assert_eq!(
            SessionError::from(WireError::TooShort),
            SessionError::Wire(WireError::TooShort)
        );
        assert_eq!(
            SessionError::from(CryptoError::DecryptionFailed),
            SessionError::Crypto(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn encrypt_frames_pads_and_counts_packets() {
        let mut crypto = SoftwareCrypto;
        let now = Instant::from_secs(1);
        let (mut session, mut peer) = session_pair(now);

        let mut buf = [0xFFu8; 64];
        buf[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + 5].copy_from_slice(b"hello");
        let len = session.encrypt_in_place(&mut crypto, &mut buf, 5, now).unwrap();

        assert_eq!(len, transport_packet_len(5));
        assert_eq!(session.send_nonce, 1);
        let header = TransportHeader::parse(&buf[..len]).unwrap();
        assert_eq!(header.msg_type, MSG_TRANSPORT_DATA);
        assert_eq!(header.reserved, [0; 3]);
        assert_eq!(header.receiver_index.get(), 2);
        assert_eq!(header.counter.get(), 0);

        let plaintext_len = peer.decrypt_in_place(&mut crypto, &mut buf[..len], now).unwrap();
        assert_eq!(plaintext_len, 16);
        assert_eq!(&buf[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + 5], b"hello");
        // The plaintext tail was zero-padded to the 16-byte boundary.
        assert_eq!(
            &buf[TRANSPORT_HEADER_SIZE + 5..TRANSPORT_HEADER_SIZE + plaintext_len],
            &[0u8; 11]
        );
    }

    #[test]
    fn keepalive_encrypts_to_bare_header_and_tag() {
        let mut crypto = SoftwareCrypto;
        let now = Instant::from_secs(1);
        let (mut session, mut peer) = session_pair(now);

        let mut buf = [0u8; TRANSPORT_OVERHEAD];
        let len = session.encrypt_in_place(&mut crypto, &mut buf, 0, now).unwrap();
        assert_eq!(len, TRANSPORT_OVERHEAD);

        let plaintext_len = peer.decrypt_in_place(&mut crypto, &mut buf[..len], now).unwrap();
        assert_eq!(plaintext_len, 0);
    }

    #[test]
    fn encrypt_rejects_expired_exhausted_and_small_buffers() {
        let mut crypto = SoftwareCrypto;
        let now = Instant::from_secs(1);
        let (mut session, _) = session_pair(now);

        let mut buf = [0u8; 64];
        assert_eq!(
            session.encrypt_in_place(
                &mut crypto,
                &mut buf,
                32,
                now.saturating_add(REJECT_AFTER_TIME)
            ),
            Err(SessionError::SessionExpired)
        );

        session.send_nonce = REJECT_AFTER_MESSAGES;
        assert_eq!(
            session.encrypt_in_place(&mut crypto, &mut buf, 32, now),
            Err(SessionError::NonceExhausted)
        );

        session.send_nonce = 0;
        assert_eq!(
            session.encrypt_in_place(&mut crypto, &mut buf[..31], 32, now),
            Err(SessionError::BufferTooSmall)
        );
    }

    #[test]
    fn encrypt_rejects_overflowing_plaintext_length() {
        let mut crypto = SoftwareCrypto;
        let now = Instant::from_secs(1);
        let (mut session, _) = session_pair(now);

        let mut buf = [0u8; 64];
        assert_eq!(
            session.encrypt_in_place(&mut crypto, &mut buf, usize::MAX, now),
            Err(SessionError::BufferTooSmall)
        );
        assert_eq!(session.send_nonce, 0, "a failed encryption must not consume a nonce");
    }

    #[test]
    fn decrypt_rejects_expired_truncated_and_untyped_packets() {
        let mut crypto = SoftwareCrypto;
        let now = Instant::from_secs(1);
        let (mut sender, mut receiver) = session_pair(now);

        let mut buf = [0u8; 64];
        let len = sender.encrypt_in_place(&mut crypto, &mut buf, 0, now).unwrap();

        assert_eq!(
            receiver.decrypt_in_place(
                &mut crypto,
                &mut buf[..len],
                now.saturating_add(REJECT_AFTER_TIME)
            ),
            Err(SessionError::SessionExpired)
        );
        assert_eq!(
            receiver.decrypt_in_place(&mut crypto, &mut buf[..TRANSPORT_OVERHEAD - 1], now),
            Err(SessionError::Wire(WireError::TooShort))
        );

        buf[0] = MSG_TRANSPORT_DATA + 1;
        assert_eq!(
            receiver.decrypt_in_place(&mut crypto, &mut buf[..len], now),
            Err(SessionError::Wire(WireError::InvalidMessageType(MSG_TRANSPORT_DATA + 1)))
        );
    }

    #[test]
    fn decrypt_rejects_replays_and_tampered_ciphertext() {
        let mut crypto = SoftwareCrypto;
        let now = Instant::from_secs(1);
        let (mut sender, mut receiver) = session_pair(now);

        let mut buf = [0u8; 64];
        buf[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + 3].copy_from_slice(b"abc");
        let len = sender.encrypt_in_place(&mut crypto, &mut buf, 3, now).unwrap();
        let mut wire = buf;

        assert_eq!(receiver.decrypt_in_place(&mut crypto, &mut wire[..len], now), Ok(16));
        assert_eq!(
            receiver.decrypt_in_place(&mut crypto, &mut wire[..len], now),
            Err(SessionError::Replay)
        );

        // Fresh session, but flip a ciphertext byte: the AEAD tag must catch it.
        let (_, mut receiver) = session_pair(now);
        let mut tampered = wire;
        tampered[TRANSPORT_HEADER_SIZE] ^= 0x01;
        assert_eq!(
            receiver.decrypt_in_place(&mut crypto, &mut tampered[..len], now),
            Err(SessionError::Crypto(CryptoError::DecryptionFailed))
        );
    }

    #[test]
    fn unauthenticated_packets_do_not_advance_the_replay_window() {
        let mut crypto = SoftwareCrypto;
        let now = Instant::from_secs(1);
        let (mut sender, mut receiver) = session_pair(now);

        // A forged packet with a high counter passes the window check (it is in
        // the future) but fails authentication, so the window must not move.
        let mut forged = [0u8; TRANSPORT_OVERHEAD];
        forged[0] = MSG_TRANSPORT_DATA;
        forged[8..16].copy_from_slice(&1_000_000u64.to_le_bytes());
        assert_eq!(
            receiver.decrypt_in_place(&mut crypto, &mut forged, now),
            Err(SessionError::Crypto(CryptoError::DecryptionFailed))
        );

        // The legitimate first packet is still accepted afterwards.
        let mut buf = [0u8; 64];
        let len = sender.encrypt_in_place(&mut crypto, &mut buf, 4, now).unwrap();
        assert_eq!(receiver.decrypt_in_place(&mut crypto, &mut buf[..len], now), Ok(16));
    }

    #[test]
    fn expiry_boundary_is_reject_after_time() {
        let now = Instant::from_secs(1);
        let (session, _) = session_pair(now);

        assert!(!session.is_expired(now));
        assert!(!session.is_expired(now.saturating_add(Duration(REJECT_AFTER_TIME.0 - 1))));
        assert!(session.is_expired(now.saturating_add(REJECT_AFTER_TIME)));
    }
}
