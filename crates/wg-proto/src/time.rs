//! Monotonic time primitives and TAI64N handshake timestamps.

/// Monotonic timestamp in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Instant(
    /// Milliseconds since an arbitrary monotonic epoch.
    pub u64,
);

/// Duration in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Duration(
    /// Milliseconds.
    pub u64,
);

impl Duration {
    /// Zero duration.
    pub const ZERO: Self = Self(0);

    /// Creates a duration from milliseconds.
    #[inline]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Converts seconds to milliseconds, saturating at `u64::MAX`.
    #[inline]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1_000))
    }

    /// Returns the duration in milliseconds.
    #[inline]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Returns the duration in whole seconds.
    #[inline]
    pub const fn as_secs(self) -> u64 {
        self.0 / 1_000
    }
}

impl From<Duration> for core::time::Duration {
    #[inline]
    fn from(d: Duration) -> Self {
        core::time::Duration::from_millis(d.0)
    }
}

impl TryFrom<core::time::Duration> for Duration {
    type Error = core::num::TryFromIntError;

    /// Converts a `core::time::Duration` to milliseconds.
    ///
    /// Sub-millisecond precision is truncated, and durations that do not fit in
    /// a `u64` millisecond count return an error.
    #[inline]
    fn try_from(d: core::time::Duration) -> Result<Self, Self::Error> {
        u64::try_from(d.as_millis()).map(Duration)
    }
}

impl Instant {
    /// Creates an instant from milliseconds.
    #[inline]
    pub const fn from_millis(ms: u64) -> Self {
        Self(ms)
    }

    /// Converts seconds to milliseconds, saturating at `u64::MAX`.
    #[inline]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1_000))
    }

    /// Returns the instant in milliseconds.
    #[inline]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Adds `dur`, saturating at `u64::MAX`.
    #[inline]
    pub const fn saturating_add(self, dur: Duration) -> Self {
        Self(self.0.saturating_add(dur.0))
    }

    /// Returns the elapsed time since `earlier`, saturating at zero.
    #[inline]
    pub const fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration(self.0.saturating_sub(earlier.0))
    }
}

/// 12-byte big-endian TAI64N timestamp used to prevent handshake initiation replays.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Tai64n(
    /// Raw big-endian TAI64N bytes.
    pub [u8; 12],
);

/// `2^62 + 10` (TAI offset at Unix epoch).
const TAI64_EPOCH_OFFSET: u64 = 0x4000_0000_0000_000a;

impl Tai64n {
    /// Zero timestamp, older than any real TAI64N value.
    pub const ZERO: Self = Self([0u8; 12]);

    /// Constructs a TAI64N timestamp from Unix seconds and sub-second nanoseconds.
    pub const fn from_unix(secs: u64, nanos: u32) -> Self {
        let tai_secs = secs.wrapping_add(TAI64_EPOCH_OFFSET);
        let s = tai_secs.to_be_bytes();
        let n = nanos.to_be_bytes();
        Self([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], n[0], n[1], n[2], n[3]])
    }

    /// Returns `true` if `self` is strictly newer than `other`.
    #[inline]
    pub fn is_newer_than(&self, other: &Self) -> bool {
        self.0 > other.0
    }

    /// Returns the raw 12-byte timestamp.
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 12] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_conversions() {
        assert_eq!(Duration::ZERO, Duration::default());
        assert_eq!(Duration::from_millis(1_500).as_millis(), 1_500);
        assert_eq!(Duration::from_millis(1_500).as_secs(), 1);
        assert_eq!(Duration::from_millis(999).as_secs(), 0);
        assert_eq!(Duration::from_secs(3).as_millis(), 3_000);
        assert!(Duration::from_secs(1) > Duration::from_millis(999));
    }

    #[test]
    fn from_secs_saturates_instead_of_overflowing() {
        assert_eq!(Duration::from_secs(u64::MAX).as_millis(), u64::MAX);
        assert_eq!(Instant::from_secs(u64::MAX).as_millis(), u64::MAX);
        assert_eq!(Duration::from_secs(u64::MAX / 1_000).as_millis(), (u64::MAX / 1_000) * 1_000);
    }

    #[test]
    fn duration_converts_to_and_from_core_duration() {
        let core = core::time::Duration::from_millis(1_500);
        assert_eq!(core::time::Duration::from(Duration::from_millis(1_500)), core);
        assert_eq!(Duration::try_from(core), Ok(Duration::from_millis(1_500)));
        assert_eq!(core::time::Duration::from(Duration::ZERO), core::time::Duration::ZERO);

        // Sub-millisecond precision is truncated.
        assert_eq!(
            Duration::try_from(core::time::Duration::from_micros(1_500)),
            Ok(Duration::from_millis(1))
        );

        // Durations that do not fit in a `u64` millisecond count are rejected.
        assert!(Duration::try_from(core::time::Duration::from_secs(u64::MAX)).is_err());
    }

    #[test]
    fn instant_saturates_at_both_ends() {
        let t = Instant::from_secs(2);
        assert_eq!(t.as_millis(), 2_000);
        assert_eq!(Instant::from_millis(5), Instant(5));
        assert_eq!(Instant::default(), Instant(0));

        assert_eq!(t.saturating_add(Duration::from_secs(1)), Instant::from_secs(3));
        assert_eq!(Instant(u64::MAX).saturating_add(Duration::from_millis(1)), Instant(u64::MAX));
        assert_eq!(t.saturating_duration_since(Instant::from_secs(1)), Duration::from_secs(1));
        // Earlier timestamps saturate to zero instead of wrapping.
        assert_eq!(Instant::from_secs(1).saturating_duration_since(t), Duration::ZERO);
    }

    #[test]
    fn tai64n_from_unix_encodes_offset_and_nanos() {
        // Unix epoch 0 maps to the TAI64 label 0x400000000000000a.
        assert_eq!(
            Tai64n::from_unix(0, 0x1234_5678).as_bytes(),
            &[0x40, 0, 0, 0, 0, 0, 0, 0x0a, 0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(Tai64n::from_unix(1, 0), Tai64n([0x40, 0, 0, 0, 0, 0, 0, 0x0b, 0, 0, 0, 0]));
        assert_eq!(Tai64n::default(), Tai64n::ZERO);
    }

    #[test]
    fn tai64n_ordering_compares_bytes() {
        let base = Tai64n::from_unix(1_700_000_000, 0);
        assert!(Tai64n::from_unix(1_700_000_001, 0).is_newer_than(&base));
        assert!(Tai64n::from_unix(1_700_000_000, 1).is_newer_than(&base));
        assert!(!base.is_newer_than(&base));
        assert!(!Tai64n::ZERO.is_newer_than(&base));
        assert!(base.is_newer_than(&Tai64n::ZERO));
    }
}
