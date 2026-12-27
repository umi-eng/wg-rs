//! Noise_IKpsk2 handshake protocol for WireGuard.

use crate::cookie::CookieState;
use crate::cookie::compute_mac1;
use crate::cookie::compute_mac2;
use crate::cookie::verify_mac1;
use crate::crypto::Crypto;
use crate::crypto::CryptoError;
use crate::crypto::PublicKey;
use crate::crypto::Random;
use crate::crypto::RandomError;
use crate::crypto::SecretKey;
use crate::crypto::kdf1;
use crate::crypto::kdf2;
use crate::crypto::kdf3;
use crate::time::Instant;
use crate::time::Tai64n;
use crate::wire::HandshakeInitiation;
use crate::wire::HandshakeResponse;
use crate::wire::MSG_HANDSHAKE_INITIATION;
use crate::wire::MSG_HANDSHAKE_RESPONSE;
use zerocopy::byteorder::little_endian::U32;
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// Noise protocol construction string.
pub const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// WireGuard protocol identifier string.
pub const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

/// `BLAKE2s-256(CONSTRUCTION)`.
pub const INITIAL_CHAIN_KEY: [u8; 32] = [
    0x60, 0xe2, 0x6d, 0xae, 0xf3, 0x27, 0xef, 0xc0, 0x2e, 0xc3, 0x35, 0xe2, 0xa0, 0x25, 0xd2, 0xd0,
    0x16, 0xeb, 0x42, 0x06, 0xf8, 0x72, 0x77, 0xf5, 0x2d, 0x38, 0xd1, 0x98, 0x8b, 0x78, 0xcd, 0x36,
];

/// `BLAKE2s-256(INITIAL_CHAIN_KEY || IDENTIFIER)`.
pub const INITIAL_HASH: [u8; 32] = [
    0x22, 0x11, 0xb3, 0x61, 0x08, 0x1a, 0xc5, 0x66, 0x69, 0x12, 0x43, 0xdb, 0x45, 0x8a, 0xd5, 0x32,
    0x2d, 0x9c, 0x6c, 0x66, 0x22, 0x93, 0xe8, 0xb7, 0x0e, 0xe1, 0x9c, 0x65, 0xba, 0x07, 0x9e, 0xf3,
];

const ZERO_NONCE: [u8; 12] = [0u8; 12];

/// Failure while creating or consuming a handshake message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HandshakeError {
    /// MAC1 did not authenticate the handshake message.
    InvalidMac1,
    /// Cryptographic operation failed.
    Crypto(CryptoError),
    /// Randomness source failed.
    Random(RandomError),
    /// Handshake names a peer that is not configured.
    UnknownPeer,
    /// Initiation timestamp is not newer than the last accepted one.
    ReplayTimestamp,
    /// Response does not match any pending initiation.
    UnexpectedResponse,
}

impl core::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidMac1 => f.write_str("invalid MAC1"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Random(e) => write!(f, "random error: {e}"),
            Self::UnknownPeer => f.write_str("unknown peer"),
            Self::ReplayTimestamp => f.write_str("replayed handshake timestamp"),
            Self::UnexpectedResponse => f.write_str("unexpected handshake response"),
        }
    }
}

impl core::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            Self::Random(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CryptoError> for HandshakeError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<RandomError> for HandshakeError {
    fn from(err: RandomError) -> Self {
        Self::Random(err)
    }
}

/// Active initiator handshake state awaiting a Handshake Response.
pub struct PendingInitiation {
    /// Noise chaining key.
    pub chaining_key: [u8; 32],
    /// Noise handshake hash.
    pub hash: [u8; 32],
    /// Ephemeral private key for this initiation.
    pub ephemeral_private: [u8; 32],
    /// Local sender index for this initiation.
    pub local_index: u32,
    /// Time the initiation was created.
    pub created_at: Instant,
}

impl Drop for PendingInitiation {
    fn drop(&mut self) {
        self.chaining_key.zeroize();
        self.hash.zeroize();
        self.ephemeral_private.zeroize();
    }
}

/// Intermediate state after decrypting `encrypted_static` on the responder side.
pub struct ParsedInitiation {
    /// Noise chaining key.
    pub chaining_key: [u8; 32],
    /// Noise handshake hash.
    pub hash: [u8; 32],
    /// Initiator's ephemeral public key.
    pub remote_ephemeral: [u8; 32],
    /// Initiator's static public key.
    pub remote_static: PublicKey,
    /// Initiator's sender index.
    pub remote_index: u32,
    /// Encrypted TAI64N timestamp.
    pub encrypted_timestamp: [u8; 28],
}

impl Drop for ParsedInitiation {
    fn drop(&mut self) {
        self.chaining_key.zeroize();
        self.hash.zeroize();
        self.remote_ephemeral.zeroize();
        self.encrypted_timestamp.zeroize();
    }
}

/// Transport keys derived at handshake completion.
pub struct TransportKeys {
    /// Key for outbound transport packets.
    pub send_key: [u8; 32],
    /// Key for inbound transport packets.
    pub recv_key: [u8; 32],
}

impl Drop for TransportKeys {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
    }
}

/// Builds a Handshake Initiation message and returns the pending initiator state.
#[allow(clippy::too_many_arguments)]
pub fn create_initiation<C: Crypto>(
    crypto: &mut C,
    rng: &mut impl Random,
    local_public: &PublicKey,
    remote_public: &PublicKey,
    static_dh: &[u8; 32],
    remote_mac1_key: &[u8; 32],
    cookie_state: &mut CookieState,
    local_index: u32,
    tai64n: Tai64n,
    now: Instant,
    out: &mut HandshakeInitiation,
) -> Result<PendingInitiation, HandshakeError> {
    let mut c = Zeroizing::new(INITIAL_CHAIN_KEY);
    let mut h = Zeroizing::new(crypto.blake2s_256(&[&INITIAL_HASH, remote_public.as_bytes()]));

    let mut ephemeral_private = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(&mut ephemeral_private[..])?;
    let ephemeral_public = crypto.public_key(&ephemeral_private);

    *c = kdf1(crypto, &c, &ephemeral_public);
    *h = crypto.blake2s_256(&[&h[..], &ephemeral_public]);

    let ss = Zeroizing::new(crypto.dh(&ephemeral_private, remote_public.as_bytes())?);
    let (new_c, k) = kdf2(crypto, &c, &ss[..]);
    let k = Zeroizing::new(k);
    *c = new_c;

    let mut enc_static = [0u8; 48];
    enc_static[..32].copy_from_slice(local_public.as_bytes());
    let tag = crypto.aead_encrypt_in_place(&k, &ZERO_NONCE, &h[..], &mut enc_static[..32])?;
    enc_static[32..48].copy_from_slice(&tag);
    *h = crypto.blake2s_256(&[&h[..], &enc_static]);

    let (new_c, k) = kdf2(crypto, &c, static_dh);
    let k = Zeroizing::new(k);
    *c = new_c;

    let mut enc_ts = [0u8; 28];
    enc_ts[..12].copy_from_slice(tai64n.as_bytes());
    let tag = crypto.aead_encrypt_in_place(&k, &ZERO_NONCE, &h[..], &mut enc_ts[..12])?;
    enc_ts[12..28].copy_from_slice(&tag);
    *h = crypto.blake2s_256(&[&h[..], &enc_ts]);

    out.msg_type = MSG_HANDSHAKE_INITIATION;
    out.reserved = [0; 3];
    out.sender_index = U32::new(local_index);
    out.unencrypted_ephemeral = ephemeral_public;
    out.encrypted_static = enc_static;
    out.encrypted_timestamp = enc_ts;
    out.mac1 = [0; 16];
    out.mac2 = [0; 16];

    let mac1 = compute_mac1(crypto, remote_mac1_key, out.mac1_input())?;
    out.mac1 = mac1;
    cookie_state.set_last_mac1(mac1);

    if let Some(cookie) = cookie_state.valid_cookie(now) {
        out.mac2 = compute_mac2(crypto, cookie, out.mac2_input())?;
    }

    Ok(PendingInitiation {
        chaining_key: *c,
        hash: *h,
        ephemeral_private: *ephemeral_private,
        local_index,
        created_at: now,
    })
}

/// Validates MAC1 and decrypts the initiator's static public key.
///
/// The caller uses `ParsedInitiation::remote_static` to look up the peer before
/// calling [`finish_consume_initiation`].
pub fn begin_consume_initiation<C: Crypto>(
    crypto: &mut C,
    local_private: &SecretKey,
    local_public: &PublicKey,
    local_mac1_key: &[u8; 32],
    msg: &HandshakeInitiation,
) -> Result<ParsedInitiation, HandshakeError> {
    if !verify_mac1(crypto, local_mac1_key, msg.mac1_input(), &msg.mac1) {
        return Err(HandshakeError::InvalidMac1);
    }
    begin_consume_initiation_unchecked(crypto, local_private, local_public, msg)
}

/// Like [`begin_consume_initiation`], but assumes MAC1 was already verified.
pub(crate) fn begin_consume_initiation_unchecked<C: Crypto>(
    crypto: &mut C,
    local_private: &SecretKey,
    local_public: &PublicKey,
    msg: &HandshakeInitiation,
) -> Result<ParsedInitiation, HandshakeError> {
    let mut c = Zeroizing::new(INITIAL_CHAIN_KEY);
    let mut h = Zeroizing::new(crypto.blake2s_256(&[&INITIAL_HASH, local_public.as_bytes()]));

    *c = kdf1(crypto, &c, &msg.unencrypted_ephemeral);
    *h = crypto.blake2s_256(&[&h[..], &msg.unencrypted_ephemeral]);

    let ss = Zeroizing::new(crypto.dh(local_private.as_bytes(), &msg.unencrypted_ephemeral)?);
    let (new_c, k) = kdf2(crypto, &c, &ss[..]);
    let k = Zeroizing::new(k);
    *c = new_c;

    let mut remote_static = [0u8; 32];
    remote_static.copy_from_slice(&msg.encrypted_static[..32]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&msg.encrypted_static[32..48]);

    crypto.aead_decrypt_in_place(&k, &ZERO_NONCE, &h[..], &mut remote_static, &tag)?;

    *h = crypto.blake2s_256(&[&h[..], &msg.encrypted_static]);

    Ok(ParsedInitiation {
        chaining_key: *c,
        hash: *h,
        remote_ephemeral: msg.unencrypted_ephemeral,
        remote_static: PublicKey(remote_static),
        remote_index: msg.sender_index.get(),
        encrypted_timestamp: msg.encrypted_timestamp,
    })
}

/// Verifies the initiator's TAI64N timestamp against `last_timestamp` and advances Noise state.
pub fn finish_consume_initiation<C: Crypto>(
    crypto: &mut C,
    parsed: &mut ParsedInitiation,
    static_dh: &[u8; 32],
    last_timestamp: &Tai64n,
) -> Result<Tai64n, HandshakeError> {
    let (new_c, mut k) = kdf2(crypto, &parsed.chaining_key, static_dh);
    parsed.chaining_key = new_c;

    let mut ts_bytes = [0u8; 12];
    ts_bytes.copy_from_slice(&parsed.encrypted_timestamp[..12]);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&parsed.encrypted_timestamp[12..28]);

    let decrypt_res =
        crypto.aead_decrypt_in_place(&k, &ZERO_NONCE, &parsed.hash, &mut ts_bytes, &tag);
    k.zeroize();
    decrypt_res?;

    let ts = Tai64n(ts_bytes);
    if !ts.is_newer_than(last_timestamp) {
        return Err(HandshakeError::ReplayTimestamp);
    }

    parsed.hash = crypto.blake2s_256(&[&parsed.hash, &parsed.encrypted_timestamp]);
    Ok(ts)
}

/// Builds a Handshake Response message and derives the responder's transport keys.
#[allow(clippy::too_many_arguments)]
pub fn create_response<C: Crypto>(
    crypto: &mut C,
    rng: &mut impl Random,
    parsed: &ParsedInitiation,
    preshared_key: &SecretKey,
    remote_mac1_key: &[u8; 32],
    cookie_state: &mut CookieState,
    local_index: u32,
    now: Instant,
    out: &mut HandshakeResponse,
) -> Result<TransportKeys, HandshakeError> {
    let mut c = Zeroizing::new(parsed.chaining_key);
    let mut h = Zeroizing::new(parsed.hash);

    let mut ephemeral_private = Zeroizing::new([0u8; 32]);
    rng.try_fill_bytes(&mut ephemeral_private[..])?;
    let ephemeral_public = crypto.public_key(&ephemeral_private);

    *c = kdf1(crypto, &c, &ephemeral_public);
    *h = crypto.blake2s_256(&[&h[..], &ephemeral_public]);

    let ss_ee = Zeroizing::new(crypto.dh(&ephemeral_private, &parsed.remote_ephemeral)?);
    *c = kdf1(crypto, &c, &ss_ee[..]);

    let ss_es = Zeroizing::new(crypto.dh(&ephemeral_private, parsed.remote_static.as_bytes())?);
    *c = kdf1(crypto, &c, &ss_es[..]);

    let (new_c, tau, k) = kdf3(crypto, &c, preshared_key.as_bytes());
    let tau = Zeroizing::new(tau);
    let k = Zeroizing::new(k);
    *c = new_c;
    *h = crypto.blake2s_256(&[&h[..], &tau[..]]);

    let mut empty = [];
    let tag = crypto.aead_encrypt_in_place(&k, &ZERO_NONCE, &h[..], &mut empty)?;

    out.msg_type = MSG_HANDSHAKE_RESPONSE;
    out.reserved = [0; 3];
    out.sender_index = U32::new(local_index);
    out.receiver_index = U32::new(parsed.remote_index);
    out.unencrypted_ephemeral = ephemeral_public;
    out.encrypted_nothing = tag;
    out.mac1 = [0; 16];
    out.mac2 = [0; 16];

    let mac1 = compute_mac1(crypto, remote_mac1_key, out.mac1_input())?;
    out.mac1 = mac1;
    cookie_state.set_last_mac1(mac1);

    if let Some(cookie) = cookie_state.valid_cookie(now) {
        out.mac2 = compute_mac2(crypto, cookie, out.mac2_input())?;
    }

    // Responder: recv_key = T_i_send, send_key = T_r_send.
    let (t_i_send, t_r_send) = kdf2(crypto, &c, &[]);

    Ok(TransportKeys { send_key: t_r_send, recv_key: t_i_send })
}

/// Validates a Handshake Response against the initiator's pending state and derives transport keys.
pub fn consume_response<C: Crypto>(
    crypto: &mut C,
    local_private: &SecretKey,
    local_mac1_key: &[u8; 32],
    preshared_key: &SecretKey,
    pending: &PendingInitiation,
    msg: &HandshakeResponse,
) -> Result<TransportKeys, HandshakeError> {
    if !verify_mac1(crypto, local_mac1_key, msg.mac1_input(), &msg.mac1) {
        return Err(HandshakeError::InvalidMac1);
    }
    consume_response_unchecked(crypto, local_private, preshared_key, pending, msg)
}

/// Like [`consume_response`], but assumes MAC1 was already verified.
pub(crate) fn consume_response_unchecked<C: Crypto>(
    crypto: &mut C,
    local_private: &SecretKey,
    preshared_key: &SecretKey,
    pending: &PendingInitiation,
    msg: &HandshakeResponse,
) -> Result<TransportKeys, HandshakeError> {
    if msg.receiver_index.get() != pending.local_index {
        return Err(HandshakeError::UnexpectedResponse);
    }

    let mut c = Zeroizing::new(pending.chaining_key);
    let mut h = Zeroizing::new(pending.hash);

    *c = kdf1(crypto, &c, &msg.unencrypted_ephemeral);
    *h = crypto.blake2s_256(&[&h[..], &msg.unencrypted_ephemeral]);

    let ss_ee = Zeroizing::new(crypto.dh(&pending.ephemeral_private, &msg.unencrypted_ephemeral)?);
    *c = kdf1(crypto, &c, &ss_ee[..]);

    let ss_se = Zeroizing::new(crypto.dh(local_private.as_bytes(), &msg.unencrypted_ephemeral)?);
    *c = kdf1(crypto, &c, &ss_se[..]);

    let (new_c, tau, k) = kdf3(crypto, &c, preshared_key.as_bytes());
    let tau = Zeroizing::new(tau);
    let k = Zeroizing::new(k);
    *c = new_c;
    *h = crypto.blake2s_256(&[&h[..], &tau[..]]);

    let mut empty = [];
    crypto.aead_decrypt_in_place(&k, &ZERO_NONCE, &h[..], &mut empty, &msg.encrypted_nothing)?;

    // Initiator: send_key = T_i_send, recv_key = T_r_send.
    let (t_i_send, t_r_send) = kdf2(crypto, &c, &[]);

    Ok(TransportKeys { send_key: t_i_send, recv_key: t_r_send })
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use crate::cookie::CookieGenerator;
    use crate::cookie::derive_cookie_key;
    use crate::cookie::derive_mac1_key;
    use crate::crypto::SoftwareCrypto;
    use crate::wire::COOKIE_REPLY_SIZE;
    use crate::wire::CookieReply;
    use crate::wire::HANDSHAKE_INIT_SIZE;
    use crate::wire::HANDSHAKE_RESP_SIZE;

    /// Deterministic RNG that spreads successive bytes so repeated ephemeral keys differ.
    struct StepRng(u8);

    impl Random for StepRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            for byte in dest.iter_mut() {
                *byte = self.0;
                self.0 = self.0.wrapping_add(37);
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

    fn parties() -> (SecretKey, PublicKey, SecretKey, PublicKey) {
        let private_a = SecretKey::from([0x11; 32]);
        let private_b = SecretKey::from([0x22; 32]);
        let public_a = PublicKey(SoftwareCrypto.public_key(private_a.as_bytes()));
        let public_b = PublicKey(SoftwareCrypto.public_key(private_b.as_bytes()));
        (private_a, public_a, private_b, public_b)
    }

    fn static_dh(private: &SecretKey, public: &PublicKey) -> [u8; 32] {
        SoftwareCrypto.dh(private.as_bytes(), public.as_bytes()).unwrap()
    }

    fn mac1_key(public: &PublicKey) -> [u8; 32] {
        derive_mac1_key(&mut SoftwareCrypto, public.as_bytes())
    }

    #[test]
    fn initial_constants_match_blake2s() {
        let mut c = SoftwareCrypto;
        assert_eq!(c.blake2s_256(&[CONSTRUCTION]), INITIAL_CHAIN_KEY);
        assert_eq!(c.blake2s_256(&[&INITIAL_CHAIN_KEY, IDENTIFIER]), INITIAL_HASH);
    }

    #[test]
    fn handshake_error_wraps_crypto_errors() {
        assert_eq!(
            HandshakeError::from(CryptoError::InvalidKey),
            HandshakeError::Crypto(CryptoError::InvalidKey)
        );
        assert_eq!(HandshakeError::from(RandomError), HandshakeError::Random(RandomError));
    }

    #[test]
    fn handshake_creation_fails_closed_when_rng_fails() {
        let mut crypto = SoftwareCrypto;
        let (private_a, public_a, private_b, public_b) = parties();
        let dh_a = static_dh(&private_a, &public_b);
        let mac1_a = mac1_key(&public_a);
        let mac1_b = mac1_key(&public_b);
        let now = Instant::from_secs(5);
        let tai = Tai64n::from_unix(1_700_000_000, 42);

        let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
        let init = HandshakeInitiation::from_bytes_mut(&mut init_buf).unwrap();
        assert_eq!(
            create_initiation(
                &mut crypto,
                &mut FailingRng,
                &public_a,
                &public_b,
                &dh_a,
                &mac1_b,
                &mut CookieState::new(),
                111,
                tai,
                now,
                init,
            )
            .err(),
            Some(HandshakeError::Random(RandomError))
        );

        // Build a valid parsed initiation, then fail response generation.
        let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
        let init = HandshakeInitiation::from_bytes_mut(&mut init_buf).unwrap();
        create_initiation(
            &mut crypto,
            &mut StepRng(3),
            &public_a,
            &public_b,
            &dh_a,
            &mac1_b,
            &mut CookieState::new(),
            111,
            tai,
            now,
            init,
        )
        .unwrap();
        let parsed =
            begin_consume_initiation(&mut crypto, &private_b, &public_b, &mac1_b, init).unwrap();

        let mut resp_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let resp = HandshakeResponse::from_bytes_mut(&mut resp_buf).unwrap();
        assert_eq!(
            create_response(
                &mut crypto,
                &mut FailingRng,
                &parsed,
                &SecretKey::ZERO,
                &mac1_a,
                &mut CookieState::new(),
                222,
                now,
                resp,
            )
            .err(),
            Some(HandshakeError::Random(RandomError))
        );
    }

    #[test]
    fn full_handshake_derives_matching_transport_keys() {
        let mut crypto = SoftwareCrypto;
        let (private_a, public_a, private_b, public_b) = parties();
        let dh_a = static_dh(&private_a, &public_b);
        let dh_b = static_dh(&private_b, &public_a);
        let mac1_a = mac1_key(&public_a);
        let mac1_b = mac1_key(&public_b);
        let now = Instant::from_secs(5);
        let tai = Tai64n::from_unix(1_700_000_000, 42);
        let mut rng_a = StepRng(3);
        let mut rng_b = StepRng(9);
        let mut cookie_a = CookieState::new();
        let mut cookie_b = CookieState::new();

        let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
        let init = HandshakeInitiation::from_bytes_mut(&mut init_buf).unwrap();
        let pending = create_initiation(
            &mut crypto,
            &mut rng_a,
            &public_a,
            &public_b,
            &dh_a,
            &mac1_b,
            &mut cookie_a,
            111,
            tai,
            now,
            init,
        )
        .unwrap();

        assert_eq!(pending.local_index, 111);
        assert_eq!(init.msg_type, MSG_HANDSHAKE_INITIATION);
        assert_eq!(init.sender_index.get(), 111);
        assert_eq!(init.mac1, compute_mac1(&mut crypto, &mac1_b, init.mac1_input()).unwrap());
        assert_eq!(init.mac2, [0u8; 16], "no cookie means MAC2 stays zero");

        let mut parsed =
            begin_consume_initiation(&mut crypto, &private_b, &public_b, &mac1_b, init).unwrap();
        assert_eq!(parsed.remote_static, public_a);
        assert_eq!(parsed.remote_index, 111);
        let timestamp =
            finish_consume_initiation(&mut crypto, &mut parsed, &dh_b, &Tai64n::ZERO).unwrap();
        assert_eq!(timestamp, tai);

        let mut resp_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let resp = HandshakeResponse::from_bytes_mut(&mut resp_buf).unwrap();
        let keys_b = create_response(
            &mut crypto,
            &mut rng_b,
            &parsed,
            &SecretKey::ZERO,
            &mac1_a,
            &mut cookie_b,
            222,
            now,
            resp,
        )
        .unwrap();

        assert_eq!(resp.msg_type, MSG_HANDSHAKE_RESPONSE);
        assert_eq!(resp.sender_index.get(), 222);
        assert_eq!(resp.receiver_index.get(), 111);
        assert_eq!(resp.mac1, compute_mac1(&mut crypto, &mac1_a, resp.mac1_input()).unwrap());

        let keys_a =
            consume_response(&mut crypto, &private_a, &mac1_a, &SecretKey::ZERO, &pending, resp)
                .unwrap();

        // Each side sends with its own key and receives with the peer's.
        assert_eq!(keys_a.send_key, keys_b.recv_key);
        assert_eq!(keys_a.recv_key, keys_b.send_key);
        assert_ne!(keys_a.send_key, keys_a.recv_key);
    }

    #[test]
    fn initiation_rejects_bad_mac1_corrupt_ciphertext_and_replayed_timestamp() {
        let mut crypto = SoftwareCrypto;
        let (private_a, public_a, private_b, public_b) = parties();
        let dh_a = static_dh(&private_a, &public_b);
        let dh_b = static_dh(&private_b, &public_a);
        let mac1_b = mac1_key(&public_b);
        let now = Instant::from_secs(5);
        let tai = Tai64n::from_unix(1_700_000_000, 1);

        let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
        let init = HandshakeInitiation::from_bytes_mut(&mut init_buf).unwrap();
        create_initiation(
            &mut crypto,
            &mut StepRng(1),
            &public_a,
            &public_b,
            &dh_a,
            &mac1_b,
            &mut CookieState::new(),
            7,
            tai,
            now,
            init,
        )
        .unwrap();

        let good_mac1 = init.mac1;
        init.mac1[0] ^= 0x01;
        assert_eq!(
            begin_consume_initiation(&mut crypto, &private_b, &public_b, &mac1_b, init).err(),
            Some(HandshakeError::InvalidMac1)
        );
        init.mac1 = good_mac1;

        // Tampering with the encrypted static key is caught by the AEAD tag.
        let good_static = init.encrypted_static;
        init.encrypted_static[0] ^= 0x01;
        init.mac1 = compute_mac1(&mut crypto, &mac1_b, init.mac1_input()).unwrap();
        assert_eq!(
            begin_consume_initiation(&mut crypto, &private_b, &public_b, &mac1_b, init).err(),
            Some(HandshakeError::Crypto(CryptoError::DecryptionFailed))
        );
        init.encrypted_static = good_static;
        init.mac1 = compute_mac1(&mut crypto, &mac1_b, init.mac1_input()).unwrap();

        let mut parsed =
            begin_consume_initiation(&mut crypto, &private_b, &public_b, &mac1_b, init).unwrap();
        assert_eq!(
            finish_consume_initiation(&mut crypto, &mut parsed, &dh_b, &tai).err(),
            Some(HandshakeError::ReplayTimestamp),
            "timestamps must be strictly newer than the last accepted one"
        );

        let mut parsed =
            begin_consume_initiation(&mut crypto, &private_b, &public_b, &mac1_b, init).unwrap();
        assert_eq!(
            finish_consume_initiation(&mut crypto, &mut parsed, &dh_b, &Tai64n::ZERO).unwrap(),
            tai
        );
    }

    #[test]
    fn response_is_rejected_on_foreign_index_or_bad_mac1() {
        let mut crypto = SoftwareCrypto;
        let (private_a, public_a, private_b, public_b) = parties();
        let dh_a = static_dh(&private_a, &public_b);
        let dh_b = static_dh(&private_b, &public_a);
        let mac1_a = mac1_key(&public_a);
        let mac1_b = mac1_key(&public_b);
        let now = Instant::from_secs(5);

        let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
        let init = HandshakeInitiation::from_bytes_mut(&mut init_buf).unwrap();
        let pending = create_initiation(
            &mut crypto,
            &mut StepRng(2),
            &public_a,
            &public_b,
            &dh_a,
            &mac1_b,
            &mut CookieState::new(),
            333,
            Tai64n::from_unix(1_700_000_000, 2),
            now,
            init,
        )
        .unwrap();

        let mut parsed =
            begin_consume_initiation(&mut crypto, &private_b, &public_b, &mac1_b, init).unwrap();
        finish_consume_initiation(&mut crypto, &mut parsed, &dh_b, &Tai64n::ZERO).unwrap();

        let mut resp_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let resp = HandshakeResponse::from_bytes_mut(&mut resp_buf).unwrap();
        create_response(
            &mut crypto,
            &mut StepRng(4),
            &parsed,
            &SecretKey::ZERO,
            &mac1_a,
            &mut CookieState::new(),
            4444,
            now,
            resp,
        )
        .unwrap();

        // Authentic MAC1 (we can compute it) but addressed to another initiation.
        resp.receiver_index.set(pending.local_index + 1);
        resp.mac1 = compute_mac1(&mut crypto, &mac1_a, resp.mac1_input()).unwrap();
        assert_eq!(
            consume_response(&mut crypto, &private_a, &mac1_a, &SecretKey::ZERO, &pending, resp)
                .err(),
            Some(HandshakeError::UnexpectedResponse)
        );

        // MAC1 is verified before the receiver index is even inspected.
        resp.receiver_index.set(pending.local_index);
        resp.mac1[0] ^= 0x01;
        assert_eq!(
            consume_response(&mut crypto, &private_a, &mac1_a, &SecretKey::ZERO, &pending, resp)
                .err(),
            Some(HandshakeError::InvalidMac1)
        );
    }

    #[test]
    fn outgoing_handshakes_attach_cookie_mac2() {
        let mut crypto = SoftwareCrypto;
        let (private_a, public_a, private_b, public_b) = parties();
        let dh_a = static_dh(&private_a, &public_b);
        let dh_b = static_dh(&private_b, &public_a);
        let mac1_a = mac1_key(&public_a);
        let mac1_b = mac1_key(&public_b);
        let now = Instant::from_secs(50);
        let mut rng = StepRng(21);
        let last_mac1 = [0x33u8; 16];

        // Cookie from B, as consumed by A after a CookieReply.
        let mut reply_buf = [0u8; COOKIE_REPLY_SIZE];
        let reply = CookieReply::from_bytes_mut(&mut reply_buf).unwrap();
        let mut generator_b = CookieGenerator::new(&mut crypto, public_b.as_bytes());
        generator_b
            .create_reply(&mut crypto, &mut rng, 1, &last_mac1, b"a-endpoint", now, reply)
            .unwrap();

        let cookie_key_a = derive_cookie_key(&mut crypto, public_b.as_bytes());
        let mut cookie_a = CookieState::new();
        cookie_a.set_last_mac1(last_mac1);
        cookie_a.consume_reply(&mut crypto, &cookie_key_a, reply, now).unwrap();
        let cookie_for_a = *cookie_a.valid_cookie(now).unwrap();

        let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
        let init = HandshakeInitiation::from_bytes_mut(&mut init_buf).unwrap();
        create_initiation(
            &mut crypto,
            &mut rng,
            &public_a,
            &public_b,
            &dh_a,
            &mac1_b,
            &mut cookie_a,
            9,
            Tai64n::from_unix(5, 0),
            now,
            init,
        )
        .unwrap();
        assert_eq!(init.mac2, compute_mac2(&mut crypto, &cookie_for_a, init.mac2_input()).unwrap());
        assert_ne!(init.mac2, [0u8; 16]);

        // Cookie from A, as consumed by B before answering.
        let mut reply_buf = [0u8; COOKIE_REPLY_SIZE];
        let reply = CookieReply::from_bytes_mut(&mut reply_buf).unwrap();
        let mut generator_a = CookieGenerator::new(&mut crypto, public_a.as_bytes());
        generator_a
            .create_reply(&mut crypto, &mut rng, 2, &last_mac1, b"b-endpoint", now, reply)
            .unwrap();

        let cookie_key_b = derive_cookie_key(&mut crypto, public_a.as_bytes());
        let mut cookie_b = CookieState::new();
        cookie_b.set_last_mac1(last_mac1);
        cookie_b.consume_reply(&mut crypto, &cookie_key_b, reply, now).unwrap();
        let cookie_for_b = *cookie_b.valid_cookie(now).unwrap();

        let mut parsed =
            begin_consume_initiation(&mut crypto, &private_b, &public_b, &mac1_b, init).unwrap();
        finish_consume_initiation(&mut crypto, &mut parsed, &dh_b, &Tai64n::ZERO).unwrap();

        let mut resp_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let resp = HandshakeResponse::from_bytes_mut(&mut resp_buf).unwrap();
        create_response(
            &mut crypto,
            &mut rng,
            &parsed,
            &SecretKey::ZERO,
            &mac1_a,
            &mut cookie_b,
            12,
            now,
            resp,
        )
        .unwrap();
        assert_eq!(resp.mac2, compute_mac2(&mut crypto, &cookie_for_b, resp.mac2_input()).unwrap());
        assert_ne!(resp.mac2, [0u8; 16]);
    }
}
