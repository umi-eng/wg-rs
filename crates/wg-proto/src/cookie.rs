//! WireGuard MAC1/MAC2 computation and DoS cookie handling.

use crate::{
    crypto::{Crypto, CryptoError, Random, ct_eq},
    time::Instant,
    timers::{COOKIE_LIFETIME, COOKIE_SECRET_MAX_AGE},
    wire::{CookieReply, MSG_COOKIE_REPLY},
};
use zerocopy::byteorder::little_endian::U32;
use zeroize::Zeroize;

pub const LABEL_MAC1: &[u8; 8] = b"mac1----";
pub const LABEL_COOKIE: &[u8; 8] = b"cookie--";

pub fn derive_mac1_key<C: Crypto>(crypto: &mut C, public_key: &[u8; 32]) -> [u8; 32] {
    crypto.blake2s_256(&[LABEL_MAC1, public_key])
}

pub fn derive_cookie_key<C: Crypto>(crypto: &mut C, public_key: &[u8; 32]) -> [u8; 32] {
    crypto.blake2s_256(&[LABEL_COOKIE, public_key])
}

pub fn compute_mac1<C: Crypto>(
    crypto: &mut C,
    mac1_key: &[u8; 32],
    msg_without_macs: &[u8],
) -> [u8; 16] {
    crypto.blake2s_mac_128(mac1_key, &[msg_without_macs])
}

pub fn compute_mac2<C: Crypto>(
    crypto: &mut C,
    cookie: &[u8; 16],
    msg_without_mac2: &[u8],
) -> [u8; 16] {
    crypto.blake2s_mac_128(cookie, &[msg_without_mac2])
}

/// Per-peer state for receiving CookieReply messages and attaching MAC2 to outgoing handshakes.
#[derive(Clone, Default)]
pub struct CookieState {
    cookie: [u8; 16],
    received_at: Option<Instant>,
    last_mac1: [u8; 16],
    has_last_mac1: bool,
}

impl Drop for CookieState {
    fn drop(&mut self) {
        self.cookie.zeroize();
        self.last_mac1.zeroize();
    }
}

impl CookieState {
    pub const fn new() -> Self {
        Self {
            cookie: [0; 16],
            received_at: None,
            last_mac1: [0; 16],
            has_last_mac1: false,
        }
    }

    pub fn set_last_mac1(&mut self, mac1: [u8; 16]) {
        self.last_mac1 = mac1;
        self.has_last_mac1 = true;
    }

    /// Returns the stored cookie if it has not expired.
    pub fn valid_cookie(&self, now: Instant) -> Option<&[u8; 16]> {
        let received_at = self.received_at?;
        if now.saturating_duration_since(received_at) < COOKIE_LIFETIME {
            Some(&self.cookie)
        } else {
            None
        }
    }

    /// Decrypts and stores a cookie from a `CookieReply` message.
    pub fn consume_reply<C: Crypto>(
        &mut self,
        crypto: &mut C,
        remote_cookie_key: &[u8; 32],
        reply: &CookieReply,
        now: Instant,
    ) -> Result<(), CryptoError> {
        if !self.has_last_mac1 {
            return Err(CryptoError::DecryptionFailed);
        }
        let mut cookie = [0u8; 16];
        let mut tag = [0u8; 16];
        cookie.copy_from_slice(&reply.encrypted_cookie[..16]);
        tag.copy_from_slice(&reply.encrypted_cookie[16..32]);

        crypto.xaead_decrypt_in_place(
            remote_cookie_key,
            &reply.nonce,
            &self.last_mac1,
            &mut cookie,
            &tag,
        )?;

        self.cookie = cookie;
        self.received_at = Some(now);
        self.has_last_mac1 = false;
        Ok(())
    }
}

/// Per-tunnel generator for DoS-mitigation cookies and MAC2 verification when under load.
pub struct CookieGenerator {
    secret: [u8; 32],
    secret_set_at: Option<Instant>,
    cookie_key: [u8; 32],
}

impl Drop for CookieGenerator {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.cookie_key.zeroize();
    }
}

impl CookieGenerator {
    pub fn new<C: Crypto>(crypto: &mut C, local_public: &[u8; 32]) -> Self {
        Self {
            secret: [0; 32],
            secret_set_at: None,
            cookie_key: derive_cookie_key(crypto, local_public),
        }
    }

    fn current_secret(&mut self, rng: &mut impl Random, now: Instant) -> &[u8; 32] {
        let needs_rotation = match self.secret_set_at {
            None => true,
            Some(ts) => now.saturating_duration_since(ts) >= COOKIE_SECRET_MAX_AGE,
        };
        if needs_rotation {
            rng.fill_bytes(&mut self.secret);
            self.secret_set_at = Some(now);
        }
        &self.secret
    }

    fn compute_cookie<C: Crypto>(
        &mut self,
        crypto: &mut C,
        rng: &mut impl Random,
        src_addr: &[u8],
        now: Instant,
    ) -> [u8; 16] {
        let secret = *self.current_secret(rng, now);
        crypto.blake2s_mac_128(&secret, &[src_addr])
    }

    /// Verifies `mac2` against the expected cookie for `src_addr`.
    pub fn verify_mac2<C: Crypto>(
        &mut self,
        crypto: &mut C,
        rng: &mut impl Random,
        msg_without_mac2: &[u8],
        mac2: &[u8; 16],
        src_addr: &[u8],
        now: Instant,
    ) -> bool {
        if self.secret_set_at.is_none() {
            return false;
        }
        let cookie = self.compute_cookie(crypto, rng, src_addr, now);
        let expected = compute_mac2(crypto, &cookie, msg_without_mac2);
        ct_eq(&expected, mac2)
    }

    /// Formats a `CookieReply` for a triggering handshake message.
    #[allow(clippy::too_many_arguments)]
    pub fn create_reply<C: Crypto>(
        &mut self,
        crypto: &mut C,
        rng: &mut impl Random,
        sender_index: u32,
        mac1: &[u8; 16],
        src_addr: &[u8],
        now: Instant,
        out: &mut CookieReply,
    ) {
        let mut cookie = self.compute_cookie(crypto, rng, src_addr, now);
        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);

        let tag = crypto.xaead_encrypt_in_place(&self.cookie_key, &nonce, mac1, &mut cookie);

        out.msg_type = MSG_COOKIE_REPLY;
        out.reserved = [0; 3];
        out.receiver_index = U32::new(sender_index);
        out.nonce = nonce;
        out.encrypted_cookie[..16].copy_from_slice(&cookie);
        out.encrypted_cookie[16..32].copy_from_slice(&tag);
        cookie.zeroize();
    }
}
