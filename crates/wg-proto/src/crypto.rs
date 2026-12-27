//! Cryptographic traits for hardware or software backends, plus Noise KDF helpers.

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Failure from a [`Crypto`] backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CryptoError {
    /// DH shared secret was the all-zero low-order point.
    InvalidKey,
    /// A keyed MAC was given a key longer than 32 bytes.
    InvalidKeyLength,
    /// AEAD encryption failed (for example, the input exceeded the cipher's limit).
    EncryptionFailed,
    /// AEAD authentication tag verification failed.
    DecryptionFailed,
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("invalid key"),
            Self::InvalidKeyLength => f.write_str("invalid key length"),
            Self::EncryptionFailed => f.write_str("encryption failed"),
            Self::DecryptionFailed => f.write_str("decryption failed"),
        }
    }
}

impl core::error::Error for CryptoError {}

/// 32-byte WireGuard secret key (static private key or preshared key), zeroized on drop.
#[derive(Clone)]
pub struct SecretKey([u8; 32]);

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SecretKey {
    /// All-zero secret key.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Creates a secret key from raw bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw key bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for SecretKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// 32-byte WireGuard Curve25519 public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PublicKey(
    /// Raw public key bytes.
    pub [u8; 32],
);

impl PublicKey {
    /// Creates a public key from raw bytes.
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw key bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for PublicKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// Error returned when a [`Random`] source cannot produce output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RandomError;

impl core::fmt::Display for RandomError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("randomness source failed")
    }
}

impl core::error::Error for RandomError {}

/// Cryptographically secure randomness source.
///
/// WireGuard derives ephemeral X25519 keys, sender indices, cookie secrets,
/// and cookie nonces from this output. Implementations MUST use a CSPRNG;
/// predictable bytes break handshake confidentiality and authentication.
pub trait Random {
    /// Fills `dest` with cryptographically secure random bytes.
    ///
    /// Returns an error if the source cannot produce randomness. Callers must
    /// not substitute predictable output.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError>;

    /// Fills `dest`, panicking if the source fails.
    ///
    /// Convenience for tests and examples; prefer [`Random::try_fill_bytes`].
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).expect("randomness source failed");
    }
}

/// WireGuard cryptographic primitives.
///
/// Methods take `&mut self` so microcontroller hardware peripheral drivers
/// can own registers or DMA channels directly.
pub trait Crypto {
    /// Computes X25519(private, public), returning [`CryptoError::InvalidKey`] if all-zero.
    fn dh(&mut self, private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], CryptoError>;

    /// Derives the X25519 public key for `private`.
    fn public_key(&mut self, private: &[u8; 32]) -> [u8; 32];

    /// Unkeyed BLAKE2s-256 over the concatenation of `inputs`.
    fn blake2s_256(&mut self, inputs: &[&[u8]]) -> [u8; 32];

    /// Keyed BLAKE2s-128 (16-byte MAC) with `key` (16 or 32 bytes) over `inputs`.
    ///
    /// Returns [`CryptoError::InvalidKeyLength`] if `key` is longer than 32 bytes.
    fn blake2s_mac_128(&mut self, key: &[u8], inputs: &[&[u8]]) -> Result<[u8; 16], CryptoError>;

    /// ChaCha20-Poly1305 in-place encryption, returning the 16-byte authentication tag.
    ///
    /// Returns [`CryptoError::EncryptionFailed`] if the buffer exceeds the cipher's limit.
    fn aead_encrypt_in_place(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError>;

    /// ChaCha20-Poly1305 in-place decryption with detached 16-byte tag.
    fn aead_decrypt_in_place(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError>;

    /// XChaCha20-Poly1305 in-place encryption (used for CookieReply).
    ///
    /// Returns [`CryptoError::EncryptionFailed`] if the buffer exceeds the cipher's limit.
    fn xaead_encrypt_in_place(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<[u8; 16], CryptoError>;

    /// XChaCha20-Poly1305 in-place decryption (used for CookieReply).
    fn xaead_decrypt_in_place(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), CryptoError>;
}

/// Constant-time equality check.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Constructs the 12-byte WireGuard AEAD nonce from a 64-bit little-endian counter.
#[inline]
pub fn counter_nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// RFC 2104 HMAC-BLAKE2s-256 built atop [`Crypto::blake2s_256`].
///
/// Accepts at most three input chunks; passing more is a compile-time error.
pub fn hmac_blake2s<C: Crypto, const N: usize>(
    crypto: &mut C,
    key: &[u8],
    inputs: [&[u8]; N],
) -> [u8; 32] {
    const { assert!(N <= 3, "HMAC-BLAKE2s supports at most 3 input chunks") };
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() <= BLOCK_SIZE {
        key_block[..key.len()].copy_from_slice(key);
    } else {
        let mut hashed = crypto.blake2s_256(&[key]);
        key_block[..32].copy_from_slice(&hashed);
        hashed.zeroize();
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    // Four slots cover the ipad plus the maximum of three input chunks.
    let mut inner_slices: [&[u8]; 4] = [&[]; 4];
    inner_slices[0] = &ipad;
    inner_slices[1..N + 1].copy_from_slice(&inputs);
    let mut inner_hash = crypto.blake2s_256(&inner_slices[..N + 1]);
    let out = crypto.blake2s_256(&[&opad, &inner_hash]);

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_hash.zeroize();
    out
}

/// WireGuard KDF1: derives one 32-byte key from `key` and `input`.
pub fn kdf1<C: Crypto>(crypto: &mut C, key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut t0 = hmac_blake2s(crypto, key, [input]);
    let t1 = hmac_blake2s(crypto, &t0, [&[0x01]]);
    t0.zeroize();
    t1
}

/// WireGuard KDF2: derives two 32-byte keys from `key` and `input`.
pub fn kdf2<C: Crypto>(crypto: &mut C, key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(crypto, key, [input]);
    let t1 = hmac_blake2s(crypto, &t0, [&[0x01]]);
    let t2 = hmac_blake2s(crypto, &t0, [&t1, &[0x02]]);
    t0.zeroize();
    (t1, t2)
}

/// WireGuard KDF3: derives three 32-byte keys from `key` and `input`.
pub fn kdf3<C: Crypto>(
    crypto: &mut C,
    key: &[u8; 32],
    input: &[u8],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(crypto, key, [input]);
    let t1 = hmac_blake2s(crypto, &t0, [&[0x01]]);
    let t2 = hmac_blake2s(crypto, &t0, [&t1, &[0x02]]);
    let t3 = hmac_blake2s(crypto, &t0, [&t2, &[0x03]]);
    t0.zeroize();
    (t1, t2, t3)
}

#[cfg(feature = "software-crypto")]
mod software {
    use super::Crypto;
    use super::CryptoError;
    use blake2::Blake2s256;
    use blake2::Blake2sMac;
    use blake2::digest::Digest;
    use blake2::digest::KeyInit as DigestKeyInit;
    use blake2::digest::Mac;
    use blake2::digest::consts::U16;
    use chacha20poly1305::ChaCha20Poly1305;
    use chacha20poly1305::XChaCha20Poly1305;
    use chacha20poly1305::aead::AeadInOut;
    use x25519_dalek::PublicKey as X25519Public;
    use x25519_dalek::StaticSecret;

    /// Pure-Rust `no_std` software implementation of [`Crypto`].
    #[derive(Debug, Default, Clone, Copy)]
    pub struct SoftwareCrypto;

    impl Crypto for SoftwareCrypto {
        fn dh(&mut self, private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
            let secret = StaticSecret::from(*private);
            let public = X25519Public::from(*public);
            let shared = secret.diffie_hellman(&public);
            if !shared.was_contributory() {
                return Err(CryptoError::InvalidKey);
            }
            Ok(shared.to_bytes())
        }

        fn public_key(&mut self, private: &[u8; 32]) -> [u8; 32] {
            let secret = StaticSecret::from(*private);
            X25519Public::from(&secret).to_bytes()
        }

        fn blake2s_256(&mut self, inputs: &[&[u8]]) -> [u8; 32] {
            let mut hasher = Blake2s256::new();
            for input in inputs {
                hasher.update(input);
            }
            hasher.finalize().into()
        }

        fn blake2s_mac_128(
            &mut self,
            key: &[u8],
            inputs: &[&[u8]],
        ) -> Result<[u8; 16], CryptoError> {
            let mut mac = Blake2sMac::<U16>::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            for input in inputs {
                mac.update(input);
            }
            Ok(mac.finalize().into_bytes().into())
        }

        fn aead_encrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> Result<[u8; 16], CryptoError> {
            let cipher = ChaCha20Poly1305::new(key.into());
            cipher
                .encrypt_inout_detached(nonce.into(), aad, buffer.into())
                .map(|tag| tag.into())
                .map_err(|_| CryptoError::EncryptionFailed)
        }

        fn aead_decrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
            tag: &[u8; 16],
        ) -> Result<(), CryptoError> {
            let cipher = ChaCha20Poly1305::new(key.into());
            cipher
                .decrypt_inout_detached(nonce.into(), aad, buffer.into(), tag.into())
                .map_err(|_| CryptoError::DecryptionFailed)
        }

        fn xaead_encrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 24],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> Result<[u8; 16], CryptoError> {
            let cipher = XChaCha20Poly1305::new(key.into());
            cipher
                .encrypt_inout_detached(nonce.into(), aad, buffer.into())
                .map(|tag| tag.into())
                .map_err(|_| CryptoError::EncryptionFailed)
        }

        fn xaead_decrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 24],
            aad: &[u8],
            buffer: &mut [u8],
            tag: &[u8; 16],
        ) -> Result<(), CryptoError> {
            let cipher = XChaCha20Poly1305::new(key.into());
            cipher
                .decrypt_inout_detached(nonce.into(), aad, buffer.into(), tag.into())
                .map_err(|_| CryptoError::DecryptionFailed)
        }
    }
}

#[cfg(feature = "software-crypto")]
pub use software::SoftwareCrypto;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_accessors_round_trip_raw_bytes() {
        let raw = [7u8; 32];

        let secret = SecretKey::from_bytes(raw);
        assert_eq!(secret.as_bytes(), &raw);
        assert_eq!(SecretKey::from(raw).as_bytes(), &raw);
        assert_eq!(SecretKey::ZERO.as_bytes(), &[0u8; 32]);

        let public = PublicKey::from_bytes(raw);
        assert_eq!(public.as_bytes(), &raw);
        assert_eq!(PublicKey::from(raw).as_bytes(), &raw);
        assert_eq!(PublicKey::default().as_bytes(), &[0u8; 32]);
        assert_ne!(PublicKey::from([1u8; 32]), PublicKey::from([2u8; 32]));
    }

    #[test]
    fn ct_eq_compares_contents_and_length() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"constant", b"constant"));
        assert!(!ct_eq(b"constant", b"constanT"));
        assert!(!ct_eq(b"constant", b"constan"));
    }

    #[test]
    fn counter_nonce_is_zero_padded_little_endian() {
        assert_eq!(counter_nonce(0), [0u8; 12]);

        let nonce = counter_nonce(0x0102_0304_0506_0708);
        assert_eq!(&nonce[..4], &[0, 0, 0, 0]);
        assert_eq!(&nonce[4..], &0x0102_0304_0506_0708u64.to_le_bytes());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn hmac_hashes_keys_longer_than_the_block() {
        // RFC 2104: keys longer than the block size are replaced by their hash.
        let mut crypto = SoftwareCrypto;
        let long_key = [0xABu8; 65];
        let hashed_key = crypto.blake2s_256(&[&long_key]);
        assert_eq!(
            hmac_blake2s(&mut crypto, &long_key, [b"payload"]),
            hmac_blake2s(&mut crypto, &hashed_key, [b"payload"])
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn hmac_accepts_three_input_chunks() {
        let mut crypto = SoftwareCrypto;
        let key = [0x11u8; 32];

        // Manual HMAC-BLAKE2s over ipad || one || two || three.
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for (i, b) in key.iter().enumerate() {
            ipad[i] ^= b;
            opad[i] ^= b;
        }
        let inner = crypto.blake2s_256(&[&ipad, b"one", b"two", b"three"]);
        let expected = crypto.blake2s_256(&[&opad, &inner]);

        assert_eq!(hmac_blake2s(&mut crypto, &key, [b"one", b"two", b"three"]), expected);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn kdf_outputs_are_prefix_consistent() {
        let mut crypto = SoftwareCrypto;
        let key = [0x11u8; 32];
        let input = [0x22u8; 32];

        let t1 = kdf1(&mut crypto, &key, &input);
        let (u1, u2) = kdf2(&mut crypto, &key, &input);
        let (v1, v2, v3) = kdf3(&mut crypto, &key, &input);

        // WireGuard derives T1/T2/T3 as one chain; the shorter KDFs must agree.
        assert_eq!(t1, u1);
        assert_eq!(t1, v1);
        assert_eq!(u2, v2);
        assert_ne!(u2, v3);
        assert_ne!(t1, u2);
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn software_dh_is_symmetric_and_rejects_low_order_points() {
        let mut crypto = SoftwareCrypto;
        let priv_a = [0x31u8; 32];
        let priv_b = [0x32u8; 32];
        let pub_a = crypto.public_key(&priv_a);
        let pub_b = crypto.public_key(&priv_b);

        assert_eq!(crypto.dh(&priv_a, &pub_b).unwrap(), crypto.dh(&priv_b, &pub_a).unwrap());

        // All-zero (and other small-order) public keys yield a zero shared secret.
        assert_eq!(crypto.dh(&priv_a, &[0u8; 32]), Err(CryptoError::InvalidKey));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(crypto.dh(&priv_a, &one), Err(CryptoError::InvalidKey));
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn software_hash_concatenates_inputs() {
        let mut crypto = SoftwareCrypto;
        assert_eq!(crypto.blake2s_256(&[b"ab", b"cd", b"ef"]), crypto.blake2s_256(&[b"abcdef"]));
        assert_eq!(
            crypto.blake2s_mac_128(&[0x01u8; 16], &[b"ab", b"cd"]).unwrap(),
            crypto.blake2s_mac_128(&[0x01u8; 16], &[b"abcd"]).unwrap()
        );
        assert_ne!(
            crypto.blake2s_mac_128(&[0x01u8; 32], &[b"abcd"]).unwrap(),
            crypto.blake2s_mac_128(&[0x02u8; 32], &[b"abcd"]).unwrap()
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn blake2s_mac_rejects_keys_longer_than_32_bytes() {
        let mut crypto = SoftwareCrypto;
        assert_eq!(
            crypto.blake2s_mac_128(&[0u8; 33], &[b"payload"]),
            Err(CryptoError::InvalidKeyLength)
        );
        assert!(crypto.blake2s_mac_128(&[0u8; 32], &[b"payload"]).is_ok());
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn software_aead_round_trip_and_authentication_failures() {
        let mut crypto = SoftwareCrypto;
        let key = [0x44u8; 32];
        let nonce = counter_nonce(7);
        let plaintext = *b"attack at dawn!!";

        let mut buf = plaintext;
        let tag = crypto.aead_encrypt_in_place(&key, &nonce, b"aad", &mut buf).unwrap();
        let ciphertext = buf;
        assert_ne!(ciphertext, plaintext);

        crypto.aead_decrypt_in_place(&key, &nonce, b"aad", &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);

        let mut tampered_tag = tag;
        tampered_tag[0] ^= 0x01;
        let mut buf = ciphertext;
        assert_eq!(
            crypto.aead_decrypt_in_place(&key, &nonce, b"aad", &mut buf, &tampered_tag),
            Err(CryptoError::DecryptionFailed)
        );

        // The associated data is authenticated too.
        let mut buf = ciphertext;
        assert_eq!(
            crypto.aead_decrypt_in_place(&key, &nonce, b"bad", &mut buf, &tag),
            Err(CryptoError::DecryptionFailed)
        );
    }

    #[cfg(feature = "software-crypto")]
    #[test]
    fn software_xaead_round_trip_and_failures() {
        let mut crypto = SoftwareCrypto;
        let key = [0x55u8; 32];
        let nonce = [0x66u8; 24];
        let plaintext = *b"cookie-cookie-12";

        let mut buf = plaintext;
        let tag = crypto.xaead_encrypt_in_place(&key, &nonce, b"mac1", &mut buf).unwrap();
        let ciphertext = buf;

        crypto.xaead_decrypt_in_place(&key, &nonce, b"mac1", &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);

        let mut buf = ciphertext;
        assert_eq!(
            crypto.xaead_decrypt_in_place(&key, &nonce, b"bad", &mut buf, &tag),
            Err(CryptoError::DecryptionFailed)
        );
    }

    struct FailingRng;

    impl Random for FailingRng {
        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }

    #[test]
    fn random_try_fill_bytes_reports_failure() {
        let mut buf = [0u8; 4];
        assert_eq!(FailingRng.try_fill_bytes(&mut buf), Err(RandomError));
    }

    #[test]
    #[should_panic(expected = "randomness source failed")]
    fn random_fill_bytes_panics_on_failure() {
        FailingRng.fill_bytes(&mut [0u8; 4]);
    }
}
