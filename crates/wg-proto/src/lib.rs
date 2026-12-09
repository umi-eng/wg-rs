//! `no_std` WireGuard wire protocol implementation for embedded systems.

#![no_std]
#![forbid(unsafe_code)]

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

pub use crypto::{Crypto, CryptoError, PublicKey, Random, SecretKey};
#[cfg(feature = "software-crypto")]
pub use crypto::SoftwareCrypto;
pub use managed::ManagedSlice;
pub use peer::{Peer, PeerConfig};
pub use routing::AllowedIp;
pub use time::{Duration, Instant, Tai64n};
pub use timers::TimerAction;
pub use tunnel::{DecapResult, EncapResult, Tunnel, TunnelError, TunnelTimerEvent};
pub use wire::{
    COOKIE_REPLY_SIZE, HANDSHAKE_INIT_SIZE, HANDSHAKE_RESP_SIZE, TRANSPORT_HEADER_SIZE,
    TRANSPORT_OVERHEAD, padded_len, transport_packet_len,
};
