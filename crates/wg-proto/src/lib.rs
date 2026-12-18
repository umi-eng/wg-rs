//! `no_std` WireGuard wire protocol implementation for embedded systems.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cookie;
pub mod crypto;
pub mod noise;
pub mod peer;
pub mod replay;
pub mod routing;
pub mod session;
pub mod time;
pub mod timers;
pub mod tunnel;
pub mod wire;

pub use cookie::CookieError;
pub use crypto::Crypto;
pub use crypto::CryptoError;
pub use crypto::PublicKey;
pub use crypto::Random;
pub use crypto::RandomError;
pub use crypto::SecretKey;
#[cfg(feature = "software-crypto")]
pub use crypto::SoftwareCrypto;
pub use managed::ManagedSlice;
pub use peer::Peer;
pub use peer::PeerConfig;
pub use routing::AllowedIp;
pub use time::Duration;
pub use time::Instant;
pub use time::Tai64n;
pub use timers::TimerAction;
pub use tunnel::DecapResult;
pub use tunnel::EncapResult;
pub use tunnel::Tunnel;
pub use tunnel::TunnelError;
pub use tunnel::TunnelTimerEvent;
pub use wire::COOKIE_REPLY_SIZE;
pub use wire::HANDSHAKE_INIT_SIZE;
pub use wire::HANDSHAKE_RESP_SIZE;
pub use wire::TRANSPORT_HEADER_SIZE;
pub use wire::TRANSPORT_OVERHEAD;
pub use wire::padded_len;
pub use wire::transport_packet_len;
