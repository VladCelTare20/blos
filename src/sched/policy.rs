//! The learned scheduling policy — all integer / fixed-point (the kernel has no FP).
//!
//! Two pieces:
//! * [`ewma_update`] — an exponentially-weighted moving average used to track each core's
//!   load without storing history.
//! * [`Bandit`] — an ε-greedy multi-armed bandit that *learns*, per core, which peers are
//!   worth stealing from. Random victim choice wastes cache and cycles chasing empty
//!   deques; the bandit concentrates steals on cores that actually pay out while still
//!   exploring, so it adapts online to shifting load — genuinely "learned", yet O(1) and
//!   FP-free, so it's safe on the scheduler hot path.

use crate::percpu::MAX_CPUS;

/// Fixed-point scale (`1.0`) for reward/load values.
pub const SCALE: u64 = 1 << 12;
/// EWMA smoothing shift: alpha = 1 / 2^SHIFT.
const SHIFT: u32 = 3;
/// Explore probability, in percent.
const EPSILON_PERCENT: u64 = 10;

/// One EWMA step in fixed point: `new = old - old/2^shift + sample/2^shift`. Converges to
/// a constant `sample`; reacts to changes with time constant ~2^shift updates.
pub fn ewma_update(old: u64, sample: u64, shift: u32) -> u64 {
    old - (old >> shift) + (sample >> shift)
}

/// Per-core ε-greedy bandit over "which peer to steal from".
pub struct Bandit {
    /// Learned reward (EWMA of steal success, fixed point) for each candidate victim.
    reward: [u32; MAX_CPUS],
    rng: u64,
    self_idx: usize,
    num_cpus: usize,
}

impl Bandit {
    pub fn new(self_idx: usize, num_cpus: usize) -> Self {
        Bandit {
            // Optimistic init (0.5) so every arm is tried before being written off.
            reward: [(SCALE / 2) as u32; MAX_CPUS],
            // Deterministic per-core seed (no RNG source in a kernel); never zero.
            rng: (self_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            self_idx,
            num_cpus,
        }
    }

    /// xorshift64 — fast, integer, good enough for exploration jitter.
    fn next_rand(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        x
    }

    /// Choose a victim core to steal from (never self), or `None` if we're alone.
    /// ε-greedy: explore a random peer occasionally, otherwise exploit the best learned arm.
    pub fn choose_victim(&mut self) -> Option<usize> {
        if self.num_cpus < 2 {
            return None;
        }
        let r = self.next_rand();
        if r % 100 < EPSILON_PERCENT {
            let mut v = (r >> 8) as usize % self.num_cpus;
            if v == self.self_idx {
                v = (v + 1) % self.num_cpus;
            }
            return Some(v);
        }
        // Exploit: the highest-reward peer.
        let mut best: Option<usize> = None;
        let mut best_reward = 0u32;
        for v in 0..self.num_cpus {
            if v == self.self_idx {
                continue;
            }
            if best.is_none() || self.reward[v] > best_reward {
                best = Some(v);
                best_reward = self.reward[v];
            }
        }
        best
    }

    /// Update the learned reward for `victim` from a steal outcome (EWMA of success).
    pub fn record(&mut self, victim: usize, success: bool) {
        if victim >= self.num_cpus {
            return;
        }
        let sample = if success { SCALE } else { 0 };
        self.reward[victim] = ewma_update(self.reward[victim] as u64, sample, SHIFT) as u32;
    }
}

/// Adapts how hard a core tries to steal. When steals pay off (the system is imbalanced)
/// it scans more victims; when they keep coming up empty (balanced) it backs off toward
/// parking — so a balanced machine wastes no cycles chasing empty deques, and an
/// imbalanced one rebalances fast. A learned, self-tuning knob on the steal path.
#[derive(Default)]
pub struct StealTuner {
    /// Fixed-point EWMA of steal success.
    success: u64,
}

impl StealTuner {
    /// How many victims to try this round: 1 when balanced, up to `num_cpus - 1` when steals
    /// are paying off.
    pub fn victim_budget(&self, num_cpus: usize) -> usize {
        if num_cpus < 2 {
            return 0;
        }
        let max = num_cpus - 1;
        let frac = (self.success as usize).min(SCALE as usize);
        1 + frac * (max - 1) / SCALE as usize
    }

    /// Fold a steal outcome into the success estimate.
    pub fn record(&mut self, success: bool) {
        let sample = if success { SCALE } else { 0 };
        self.success = ewma_update(self.success, sample, 4);
    }
}

/// Observable per-core scheduler counters.
#[derive(Default, Clone, Copy)]
pub struct SchedStats {
    /// Tasks polled on this core.
    pub tasks_run: u64,
    /// Successful steals this core performed.
    pub steals: u64,
    /// Times this core parked (went idle).
    pub parks: u64,
    /// Fixed-point EWMA of this core's run-queue depth (see [`SCALE`]).
    pub load: u64,
}

/// Per-core scheduler-local state: the learned bandit plus counters. Lives in the core's
/// PerCpu block behind a mutex; the owner touches it in the hot path (uncontended), other
/// cores only when dumping stats.
pub struct SchedLocal {
    pub bandit: Bandit,
    pub tuner: StealTuner,
    pub stats: SchedStats,
    pub num_cpus: usize,
}

impl SchedLocal {
    pub fn new(self_idx: usize, num_cpus: usize) -> Self {
        SchedLocal {
            bandit: Bandit::new(self_idx, num_cpus),
            tuner: StealTuner::default(),
            stats: SchedStats::default(),
            num_cpus,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ewma_update, Bandit, StealTuner, SCALE};

    #[test_case]
    fn steal_tuner_backs_off_when_balanced_and_ramps_when_not() {
        let mut t = StealTuner::default();
        for _ in 0..50 {
            t.record(false);
        }
        assert_eq!(t.victim_budget(8), 1, "balanced → minimal budget");
        for _ in 0..50 {
            t.record(true);
        }
        assert!(
            t.victim_budget(8) >= 6,
            "steals paying off → near-max budget"
        );
    }

    #[test_case]
    fn ewma_converges_to_a_constant_sample() {
        let target = 100 * SCALE;
        let mut v = 0u64;
        for _ in 0..200 {
            v = ewma_update(v, target, 3);
        }
        let diff = target.abs_diff(v);
        assert!(
            diff < target / 100,
            "EWMA did not converge: {v} vs {target}"
        );
    }

    #[test_case]
    fn bandit_learns_to_prefer_the_rewarding_victim() {
        let mut b = Bandit::new(0, 4);
        // Teach it: victim 2 always pays out, others never do.
        for _ in 0..100 {
            b.record(1, false);
            b.record(2, true);
            b.record(3, false);
        }
        // Now the exploit path should almost always choose victim 2.
        let mut chose_2 = 0;
        for _ in 0..1000 {
            if b.choose_victim() == Some(2) {
                chose_2 += 1;
            }
        }
        assert!(
            chose_2 > 850,
            "bandit did not concentrate on victim 2: {chose_2}/1000"
        );
    }

    #[test_case]
    fn bandit_never_picks_self() {
        let mut b = Bandit::new(1, 4);
        for _ in 0..1000 {
            assert_ne!(b.choose_victim(), Some(1));
        }
    }

    #[test_case]
    fn bandit_still_explores() {
        // With everyone equal, exploration must reach more than one arm over time.
        let mut b = Bandit::new(0, 4);
        let mut seen = [false; 4];
        for _ in 0..1000 {
            if let Some(v) = b.choose_victim() {
                seen[v] = true;
            }
        }
        let distinct = seen.iter().filter(|&&s| s).count();
        assert!(
            distinct >= 2,
            "bandit never explored: only {distinct} arm(s)"
        );
    }
}
