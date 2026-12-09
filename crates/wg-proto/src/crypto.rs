//! Cryptographic traits for hardware or software backends, plus Noise KDF helpers.

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// DH shared secret was the all-zero low-order point.
    InvalidKey,
    /// AEAD authentication tag verification failed.
    DecryptionFailed,
}

/// 32-byte WireGuard secret key (static private key or preshared key), zeroized on drop.
#[derive(Clone)]
pub struct SecretKey([u8; 32]);

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SecretKey {
    pub const ZERO: Self = Self([0u8; 32]);

    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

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
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    #[inline]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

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

/// Randomness source for ephemeral keys, sender indices, cookie secrets, and nonces.
pub trait Random {
    fn fill_bytes(&mut self, dest: &mut [u8]);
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
    fn blake2s_mac_128(&mut self, key: &[u8], inputs: &[&[u8]]) -> [u8; 16];

    /// ChaCha20-Poly1305 in-place encryption, returning the 16-byte authentication tag.
    fn aead_encrypt_in_place(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> [u8; 16];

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
    fn xaead_encrypt_in_place(
        &mut self,
        key: &[u8; 32],
        nonce: &[u8; 24],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> [u8; 16];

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
pub fn hmac_blake2s<C: Crypto>(crypto: &mut C, key: &[u8], inputs: &[&[u8]]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() <= BLOCK_SIZE {
        key_block[..key.len()].copy_from_slice(key);
    } else {
        let hashed = crypto.blake2s_256(&[key]);
        key_block[..32].copy_from_slice(&hashed);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    // Up to 4 input chunks cover all WireGuard KDF call sites without heap allocation.
    debug_assert!(inputs.len() <= 3);
    let mut inner_slices: [&[u8]; 4] = [&[]; 4];
    inner_slices[0] = &ipad;
    for (i, s) in inputs.iter().enumerate() {
        inner_slices[i + 1] = s;
    }
    let inner_hash = crypto.blake2s_256(&inner_slices[..inputs.len() + 1]);
    let out = crypto.blake2s_256(&[&opad, &inner_hash]);

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    out
}

pub fn kdf1<C: Crypto>(crypto: &mut C, key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut t0 = hmac_blake2s(crypto, key, &[input]);
    let t1 = hmac_blake2s(crypto, &t0, &[&[0x01]]);
    t0.zeroize();
    t1
}

pub fn kdf2<C: Crypto>(crypto: &mut C, key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(crypto, key, &[input]);
    let t1 = hmac_blake2s(crypto, &t0, &[&[0x01]]);
    let t2 = hmac_blake2s(crypto, &t0, &[&t1, &[0x02]]);
    t0.zeroize();
    (t1, t2)
}

pub fn kdf3<C: Crypto>(
    crypto: &mut C,
    key: &[u8; 32],
    input: &[u8],
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(crypto, key, &[input]);
    let t1 = hmac_blake2s(crypto, &t0, &[&[0x01]]);
    let t2 = hmac_blake2s(crypto, &t0, &[&t1, &[0x02]]);
    let t3 = hmac_blake2s(crypto, &t0, &[&t2, &[0x03]]);
    t0.zeroize();
    (t1, t2, t3)
}

#[cfg(feature = "software-crypto")]
mod software {
    use super::{Crypto, CryptoError};
    use blake2::{
        Blake2s256, Blake2sMac,
        digest::{Digest, KeyInit as DigestKeyInit, Mac, consts::U16},
    };
    use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, aead::AeadInOut};
    use x25519_dalek::{PublicKey as X25519Public, StaticSecret};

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

        fn blake2s_mac_128(&mut self, key: &[u8], inputs: &[&[u8]]) -> [u8; 16] {
            let mut mac = Blake2sMac::<U16>::new_from_slice(key)
                .expect("WireGuard BLAKE2s MAC key must be <= 32 bytes");
            for input in inputs {
                mac.update(input);
            }
            mac.finalize().into_bytes().into()
        }

        fn aead_encrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> [u8; 16] {
            let cipher = ChaCha20Poly1305::new(key.into());
            cipher
                .encrypt_inout_detached(nonce.into(), aad, buffer.into())
                .expect("ChaCha20-Poly1305 buffer size within limits")
                .into()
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
        ) -> [u8; 16] {
            let cipher = XChaCha20Poly1305::new(key.into());
            cipher
                .encrypt_inout_detached(nonce.into(), aad, buffer.into())
                .expect("XChaCha20-Poly1305 buffer size within limits")
                .into()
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
