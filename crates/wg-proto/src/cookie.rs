//! WireGuard MAC1/MAC2 computation and DoS cookie handling.

use crate::crypto::Crypto;
use crate::crypto::CryptoError;
use crate::crypto::Random;
use crate::crypto::RandomError;
use crate::crypto::ct_eq;
use crate::time::Instant;
use crate::timers::COOKIE_LIFETIME;
use crate::timers::COOKIE_SECRET_MAX_AGE;
use crate::wire::CookieReply;
use crate::wire::MSG_COOKIE_REPLY;
use zerocopy::byteorder::little_endian::U32;
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// BLAKE2s label for deriving the MAC1 key from a public key.
pub const LABEL_MAC1: &[u8; 8] = b"mac1----";
/// BLAKE2s label for deriving the cookie key from a public key.
pub const LABEL_COOKIE: &[u8; 8] = b"cookie--";

/// Failure while generating a cookie or MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CookieError {
    /// Randomness source failed.
    Random(RandomError),
    /// Cryptographic operation failed.
    Crypto(CryptoError),
}

impl core::fmt::Display for CookieError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Random(e) => write!(f, "random error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
        }
    }
}

impl core::error::Error for CookieError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Random(e) => Some(e),
            Self::Crypto(e) => Some(e),
        }
    }
}

impl From<RandomError> for CookieError {
    fn from(e: RandomError) -> Self {
        Self::Random(e)
    }
}

impl From<CryptoError> for CookieError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// Derives the MAC1 key for a peer's public key.
pub fn derive_mac1_key<C: Crypto>(crypto: &mut C, public_key: &[u8; 32]) -> [u8; 32] {
    crypto.blake2s_256(&[LABEL_MAC1, public_key])
}

/// Derives the cookie encryption key for a peer's public key.
pub fn derive_cookie_key<C: Crypto>(crypto: &mut C, public_key: &[u8; 32]) -> [u8; 32] {
    crypto.blake2s_256(&[LABEL_COOKIE, public_key])
}

/// Computes the 16-byte MAC1 over a handshake message prefix.
pub fn compute_mac1<C: Crypto>(
    crypto: &mut C,
    mac1_key: &[u8; 32],
    msg_without_macs: &[u8],
) -> Result<[u8; 16], CryptoError> {
    crypto.blake2s_mac_128(mac1_key, &[msg_without_macs])
}

/// Computes the 16-byte MAC2 over a handshake message prefix.
pub fn compute_mac2<C: Crypto>(
    crypto: &mut C,
    cookie: &[u8; 16],
    msg_without_mac2: &[u8],
) -> Result<[u8; 16], CryptoError> {
    crypto.blake2s_mac_128(cookie, &[msg_without_mac2])
}

/// Constant-time verification of a handshake message's `mac1`.
pub fn verify_mac1<C: Crypto>(
    crypto: &mut C,
    mac1_key: &[u8; 32],
    msg_without_macs: &[u8],
    mac1: &[u8; 16],
) -> bool {
    let Ok(expected) = compute_mac1(crypto, mac1_key, msg_without_macs) else {
        return false;
    };
    ct_eq(&expected, mac1)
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
    /// Creates an empty cookie state.
    pub const fn new() -> Self {
        Self { cookie: [0; 16], received_at: None, last_mac1: [0; 16], has_last_mac1: false }
    }

    /// Records the MAC1 of the last outgoing handshake for cookie binding.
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
        let mut cookie = Zeroizing::new([0u8; 16]);
        let mut tag = [0u8; 16];
        cookie.copy_from_slice(&reply.encrypted_cookie[..16]);
        tag.copy_from_slice(&reply.encrypted_cookie[16..32]);

        crypto.xaead_decrypt_in_place(
            remote_cookie_key,
            &reply.nonce,
            &self.last_mac1,
            &mut cookie[..],
            &tag,
        )?;

        self.cookie = *cookie;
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
    /// Creates a generator bound to the local public key.
    pub fn new<C: Crypto>(crypto: &mut C, local_public: &[u8; 32]) -> Self {
        Self {
            secret: [0; 32],
            secret_set_at: None,
            cookie_key: derive_cookie_key(crypto, local_public),
        }
    }

    fn current_secret(
        &mut self,
        rng: &mut impl Random,
        now: Instant,
    ) -> Result<&[u8; 32], RandomError> {
        let needs_rotation = match self.secret_set_at {
            None => true,
            Some(ts) => now.saturating_duration_since(ts) >= COOKIE_SECRET_MAX_AGE,
        };
        if needs_rotation {
            rng.try_fill_bytes(&mut self.secret)?;
            self.secret_set_at = Some(now);
        }
        Ok(&self.secret)
    }

    fn compute_cookie<C: Crypto>(
        &mut self,
        crypto: &mut C,
        rng: &mut impl Random,
        src_addr: &[u8],
        now: Instant,
    ) -> Result<[u8; 16], CookieError> {
        let secret = Zeroizing::new(*self.current_secret(rng, now)?);
        Ok(crypto.blake2s_mac_128(&secret[..], &[src_addr])?)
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
        let Ok(cookie) = self.compute_cookie(crypto, rng, src_addr, now) else {
            return false;
        };
        let Ok(expected) = compute_mac2(crypto, &cookie, msg_without_mac2) else {
            return false;
        };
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
    ) -> Result<(), CookieError> {
        let mut cookie = Zeroizing::new(self.compute_cookie(crypto, rng, src_addr, now)?);
        let mut nonce = [0u8; 24];
        rng.try_fill_bytes(&mut nonce)?;

        let tag = crypto.xaead_encrypt_in_place(&self.cookie_key, &nonce, mac1, &mut cookie[..])?;

        out.msg_type = MSG_COOKIE_REPLY;
        out.reserved = [0; 3];
        out.receiver_index = U32::new(sender_index);
        out.nonce = nonce;
        out.encrypted_cookie[..16].copy_from_slice(&cookie[..]);
        out.encrypted_cookie[16..32].copy_from_slice(&tag);
        Ok(())
    }
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use crate::crypto::SoftwareCrypto;
    use crate::time::Duration;
    use crate::wire::COOKIE_REPLY_SIZE;

    struct TestRng(u64);

    impl Random for TestRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            for byte in dest.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *byte = (self.0 >> 33) as u8;
            }
            Ok(())
        }
    }

    struct FailingRng;

    impl Random for FailingRng {
        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }

    const MAC1: [u8; 16] = [0x11; 16];
    const SRC: &[u8] = b"10.0.0.2:51820";
    const OTHER_SRC: &[u8] = b"10.0.0.3:51820";

    #[test]
    fn key_derivation_and_macs_use_wireguard_labels() {
        let mut crypto = SoftwareCrypto;
        let public = [0x77u8; 32];

        assert_eq!(
            derive_mac1_key(&mut crypto, &public),
            crypto.blake2s_256(&[LABEL_MAC1, &public])
        );
        assert_eq!(
            derive_cookie_key(&mut crypto, &public),
            crypto.blake2s_256(&[LABEL_COOKIE, &public])
        );
        assert_ne!(derive_mac1_key(&mut crypto, &public), derive_cookie_key(&mut crypto, &public));

        let key = [0x88u8; 32];
        let msg = [0x99u8; 60];
        assert_eq!(
            compute_mac1(&mut crypto, &key, &msg).unwrap(),
            crypto.blake2s_mac_128(&key, &[&msg]).unwrap()
        );
        let cookie = [0xAAu8; 16];
        assert_eq!(
            compute_mac2(&mut crypto, &cookie, &msg).unwrap(),
            crypto.blake2s_mac_128(&cookie, &[&msg]).unwrap()
        );
    }

    #[test]
    fn cookie_round_trip_expires_after_lifetime() {
        let mut crypto = SoftwareCrypto;
        let remote_public = crypto.public_key(&[0x22u8; 32]);
        let cookie_key = derive_cookie_key(&mut crypto, &remote_public);
        let now = Instant::from_secs(1_000);
        let mut rng = TestRng(7);
        let mut generator = CookieGenerator::new(&mut crypto, &remote_public);

        let mut reply_buf = [0u8; COOKIE_REPLY_SIZE];
        let reply = CookieReply::from_bytes_mut(&mut reply_buf).unwrap();
        generator.create_reply(&mut crypto, &mut rng, 42, &MAC1, SRC, now, reply).unwrap();
        assert_eq!(reply.msg_type, MSG_COOKIE_REPLY);
        assert_eq!(reply.reserved, [0; 3]);
        assert_eq!(reply.receiver_index.get(), 42);
        assert_ne!(reply.encrypted_cookie, [0u8; 32]);

        let mut state = CookieState::new();
        assert_eq!(state.valid_cookie(now), None, "no cookie before any reply");
        state.set_last_mac1(MAC1);
        assert_eq!(state.valid_cookie(now), None, "mac1 alone is not a cookie");

        state.consume_reply(&mut crypto, &cookie_key, reply, now).unwrap();
        let cookie = *state.valid_cookie(now).unwrap();
        assert_ne!(cookie, [0u8; 16]);
        assert_eq!(state.valid_cookie(now.saturating_add(COOKIE_LIFETIME)), None);
        assert!(
            state
                .valid_cookie(now.saturating_add(COOKIE_LIFETIME).saturating_add(Duration(1)))
                .is_none()
        );

        // The decrypted cookie is the one the generator MACs with.
        let msg = [0x5Au8; 44];
        let expected = compute_mac2(&mut crypto, &cookie, &msg).unwrap();
        assert!(generator.verify_mac2(&mut crypto, &mut rng, &msg, &expected, SRC, now));
        assert!(!generator.verify_mac2(&mut crypto, &mut rng, &msg, &expected, OTHER_SRC, now));

        let mut wrong_mac2 = expected;
        wrong_mac2[0] ^= 0x01;
        assert!(!generator.verify_mac2(&mut crypto, &mut rng, &msg, &wrong_mac2, SRC, now));

        // The secret rotates, invalidating previously issued cookies.
        let later = now.saturating_add(COOKIE_SECRET_MAX_AGE);
        assert!(!generator.verify_mac2(&mut crypto, &mut rng, &msg, &expected, SRC, later));
    }

    #[test]
    fn verify_mac2_fails_before_a_secret_is_established() {
        let mut crypto = SoftwareCrypto;
        let remote_public = crypto.public_key(&[0x22u8; 32]);
        let mut generator = CookieGenerator::new(&mut crypto, &remote_public);
        let mut rng = TestRng(3);
        let msg = [0x5Au8; 44];

        assert!(!generator.verify_mac2(&mut crypto, &mut rng, &msg, &[0u8; 16], SRC, Instant(0)));
    }

    #[test]
    fn consume_reply_rejects_missing_mac1_wrong_key_and_tampering() {
        let mut crypto = SoftwareCrypto;
        let remote_public = crypto.public_key(&[0x22u8; 32]);
        let cookie_key = derive_cookie_key(&mut crypto, &remote_public);
        let now = Instant::from_secs(10);
        let mut rng = TestRng(11);
        let mut generator = CookieGenerator::new(&mut crypto, &remote_public);

        let mut reply_buf = [0u8; COOKIE_REPLY_SIZE];
        let reply = CookieReply::from_bytes_mut(&mut reply_buf).unwrap();
        generator.create_reply(&mut crypto, &mut rng, 1, &MAC1, SRC, now, reply).unwrap();

        // Without a recorded MAC1 there is nothing to bind the cookie to.
        let mut state = CookieState::new();
        assert_eq!(
            state.consume_reply(&mut crypto, &cookie_key, reply, now),
            Err(CryptoError::DecryptionFailed)
        );

        // A different cookie key fails authentication.
        state.set_last_mac1(MAC1);
        assert_eq!(
            state.consume_reply(&mut crypto, &[0xFFu8; 32], reply, now),
            Err(CryptoError::DecryptionFailed)
        );

        // Tampering with the encrypted cookie is detected.
        reply.encrypted_cookie[0] ^= 0x01;
        assert_eq!(
            state.consume_reply(&mut crypto, &cookie_key, reply, now),
            Err(CryptoError::DecryptionFailed)
        );
        assert_eq!(state.valid_cookie(now), None);

        // A consumed reply cannot be replayed because last_mac1 is cleared.
        reply.encrypted_cookie[0] ^= 0x01;
        state.consume_reply(&mut crypto, &cookie_key, reply, now).unwrap();
        assert_eq!(
            state.consume_reply(&mut crypto, &cookie_key, reply, now),
            Err(CryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn cookie_generation_fails_closed_when_rng_fails() {
        let mut crypto = SoftwareCrypto;
        let remote_public = crypto.public_key(&[0x22u8; 32]);
        let now = Instant::from_secs(1_000);
        let mut generator = CookieGenerator::new(&mut crypto, &remote_public);
        let mut reply_buf = [0u8; COOKIE_REPLY_SIZE];
        let reply = CookieReply::from_bytes_mut(&mut reply_buf).unwrap();

        assert_eq!(
            generator.create_reply(&mut crypto, &mut FailingRng, 42, &MAC1, SRC, now, reply),
            Err(CookieError::Random(RandomError))
        );

        // Establish a secret, then force rotation at expiry with a failing source.
        let mut rng = TestRng(7);
        generator.create_reply(&mut crypto, &mut rng, 42, &MAC1, SRC, now, reply).unwrap();
        let later = now.saturating_add(COOKIE_SECRET_MAX_AGE);
        assert!(!generator.verify_mac2(
            &mut crypto,
            &mut FailingRng,
            &[0x5Au8; 44],
            &[0u8; 16],
            SRC,
            later,
        ));
    }
}
