//! Monotonic time primitives and TAI64N handshake timestamps.

/// Monotonic timestamp in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Instant(pub u64);

/// Duration in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Duration(pub u64);

impl Duration {
    pub const ZERO: Self = Self(0);

    #[inline]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    #[inline]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs * 1_000)
    }

    #[inline]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn as_secs(self) -> u64 {
        self.0 / 1_000
    }
}

impl Instant {
    #[inline]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    #[inline]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs * 1_000)
    }

    #[inline]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn saturating_add(self, dur: Duration) -> Self {
        Self(self.0.saturating_add(dur.0))
    }

    #[inline]
    pub const fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration(self.0.saturating_sub(earlier.0))
    }
}

/// 12-byte big-endian TAI64N timestamp used to prevent handshake initiation replays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tai64n(pub [u8; 12]);

/// `2^62 + 10` (TAI offset at Unix epoch).
const TAI64_EPOCH_OFFSET: u64 = 0x4000_0000_0000_000a;

impl Tai64n {
    pub const ZERO: Self = Self([0u8; 12]);

    /// Constructs a TAI64N timestamp from Unix seconds and sub-second nanoseconds.
    pub const fn from_unix(secs: u64, nanos: u32) -> Self {
        let tai_secs = secs.wrapping_add(TAI64_EPOCH_OFFSET);
        let s = tai_secs.to_be_bytes();
        let n = nanos.to_be_bytes();
        Self([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], n[0], n[1], n[2], n[3],
        ])
    }

    /// Returns `true` if `self` is strictly newer than `other`.
    #[inline]
    pub fn is_newer_than(&self, other: &Self) -> bool {
        self.0 > other.0
    }

    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 12] {
        &self.0
    }
}
