//! RFC 6479 sliding-window anti-replay filter.

use crate::timers::REJECT_AFTER_MESSAGES;

const BITS_PER_WORD: u64 = 64;

/// Sliding-window anti-replay bitmap.
///
/// Defaults to 16 words (960 bits, 136 bytes), suitable for Wi-Fi/MCU links.
/// Use `WORDS = 128` (8192 bits, 1024 bytes) to match wireguard-go on
/// gateways/servers. `WORDS` must be a power of two >= 1; any other value is a
/// compile-time error.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ReplayFilter<const WORDS: usize = 16> {
    last: u64,
    bitmap: [u64; WORDS],
}

impl<const WORDS: usize> Default for ReplayFilter<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const WORDS: usize> ReplayFilter<WORDS> {
    const WINDOW_BITS: u64 = (WORDS as u64 - 1) * BITS_PER_WORD;
    const VALID: () = assert!(WORDS > 0 && WORDS.is_power_of_two());

    /// Creates an empty replay filter.
    pub const fn new() -> Self {
        let () = Self::VALID;
        Self { last: 0, bitmap: [0; WORDS] }
    }

    /// Clears all recorded counters.
    pub fn reset(&mut self) {
        self.last = 0;
        self.bitmap = [0; WORDS];
    }

    /// Returns `true` if `counter` would be accepted without modifying filter state.
    ///
    /// Call before AEAD decryption to avoid unnecessary work; call [`Self::update`]
    /// only after authentication succeeds.
    pub fn check(&self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if counter > self.last {
            return true;
        }
        if self.last - counter >= Self::WINDOW_BITS && WORDS > 1 {
            return false;
        }
        if WORDS == 1 && self.last - counter >= BITS_PER_WORD {
            return false;
        }
        let block = (counter / BITS_PER_WORD) as usize & (WORDS - 1);
        let bit = 1u64 << (counter & (BITS_PER_WORD - 1));
        (self.bitmap[block] & bit) == 0
    }

    /// Records `counter` as seen. Must only be called after AEAD verification succeeds.
    pub fn update(&mut self, counter: u64) -> bool {
        if !self.check(counter) {
            return false;
        }
        let index = counter / BITS_PER_WORD;
        let last_index = self.last / BITS_PER_WORD;

        if counter > self.last {
            let diff = index - last_index;
            if diff >= WORDS as u64 {
                self.bitmap = [0; WORDS];
            } else {
                for i in 1..=diff {
                    let slot = ((last_index + i) as usize) & (WORDS - 1);
                    self.bitmap[slot] = 0;
                }
            }
            self.last = counter;
        }

        let block = (index as usize) & (WORDS - 1);
        let bit = 1u64 << (counter & (BITS_PER_WORD - 1));
        self.bitmap[block] |= bit;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_sequential_and_rejects_duplicates() {
        let mut f = ReplayFilter::<32>::new();
        assert!(f.update(0));
        assert!(!f.update(0));
        assert!(f.update(1));
        assert!(f.update(5));
        assert!(f.update(3));
        assert!(!f.update(3));
    }

    #[test]
    fn wireguard_go_window_matches() {
        let mut f = ReplayFilter::<128>::new();
        let window = 127 * 64;
        assert!(f.update(window + 10));
        assert!(!f.check(10));
        assert!(f.check(11));
    }

    #[test]
    fn enforces_window_and_limit() {
        let mut f = ReplayFilter::<32>::new();
        let window = 31 * 64;
        assert!(f.update(window + 10));
        assert!(!f.check(10));
        assert!(f.check(11));
        assert!(f.update(11));
        assert!(!f.check(REJECT_AFTER_MESSAGES));
    }

    #[test]
    fn large_jump_clears_bitmap() {
        let mut f = ReplayFilter::<4>::new();
        assert!(f.update(1));
        assert!(f.update(10_000));
        assert!(!f.check(1));
        assert!(f.update(9_999));
        assert!(!f.update(9_999));
    }

    #[test]
    fn single_word_window_spans_one_word() {
        let mut f = ReplayFilter::<1>::new();
        assert!(f.update(100));
        assert!(!f.check(100));
        assert!(f.check(99));
        // 100 - 36 == 64, which is once around the single word.
        assert!(!f.check(36));
        assert!(f.check(37));
    }

    #[test]
    fn reset_clears_window_and_accepts_old_counters() {
        let mut f = ReplayFilter::<4>::default();
        assert!(f.update(0));
        assert!(f.update(500));
        assert!(!f.check(0));

        f.reset();
        assert!(f.check(0));
        assert!(f.update(0));
        assert!(!f.update(0));
    }

    #[test]
    fn counters_past_reject_limit_are_refused() {
        let mut f = ReplayFilter::<4>::new();
        assert!(!f.check(REJECT_AFTER_MESSAGES));
        assert!(!f.update(REJECT_AFTER_MESSAGES));
        assert!(f.update(REJECT_AFTER_MESSAGES - 1));
    }
}
