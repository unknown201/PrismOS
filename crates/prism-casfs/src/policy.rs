//! When to commit (proposal Section 6). Explicit durability points and `sync` nodes are
//! decided by the pool itself; this is the heuristic part, a pure function of counters so it
//! can be tested and tuned without a device.

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trigger {
    /// fsync, close of a written handle, a replace, tag/attr changes, deletion, shutdown.
    Explicit,
    /// A write to a node tagged `sync` or through a synchronous handle.
    Sync,
    /// No writes for `quiet_ms`.
    Quiet,
    /// Too much dirty data or too many dirty metadata pages.
    Pressure,
    /// The oldest uncommitted change is `age_ms` old.
    Age,
}

pub const TRIGGERS: usize = 5;

impl Trigger {
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn name(self) -> &'static str {
        ["explicit", "sync", "quiet", "pressure", "age"][self as usize]
    }
}

#[derive(Clone, Copy, Debug)]
pub struct CommitPolicy {
    pub quiet_ms: u64,
    pub age_ms: u64,
    pub dirty_bytes: u64,
    pub dirty_pages: usize,
    /// Minimum gap between heuristic commits (never delays an explicit one).
    pub min_gap_ms: u64,
}

impl Default for CommitPolicy {
    fn default() -> CommitPolicy {
        CommitPolicy { quiet_ms: 250, age_ms: 5000, dirty_bytes: 32 << 20, dirty_pages: 1024, min_gap_ms: 20 }
    }
}

/// What the pool has been doing since the last commit.
#[derive(Clone, Copy, Debug, Default)]
pub struct Activity {
    pub now: u64,
    /// Time of the most recent change, if anything is uncommitted.
    pub last_change: Option<u64>,
    /// Time of the oldest uncommitted change.
    pub oldest_change: Option<u64>,
    pub dirty_bytes: u64,
    pub dirty_pages: usize,
    pub last_commit: u64,
}

impl CommitPolicy {
    pub fn decide(&self, a: &Activity) -> Option<Trigger> {
        let (Some(last), Some(oldest)) = (a.last_change, a.oldest_change) else { return None };
        if a.now < a.last_commit + self.min_gap_ms {
            return None;
        }
        if a.dirty_bytes >= self.dirty_bytes || a.dirty_pages >= self.dirty_pages {
            return Some(Trigger::Pressure);
        }
        if a.now >= oldest + self.age_ms {
            return Some(Trigger::Age);
        }
        if a.now >= last + self.quiet_ms {
            return Some(Trigger::Quiet);
        }
        None
    }

    /// Milliseconds until `decide` could next return a trigger without further activity
    /// (`None` when nothing is dirty): how long `casd` may sleep.
    pub fn next_deadline(&self, a: &Activity) -> Option<u64> {
        let (Some(last), Some(oldest)) = (a.last_change, a.oldest_change) else { return None };
        let at = (last + self.quiet_ms).min(oldest + self.age_ms).max(a.last_commit + self.min_gap_ms);
        Some(at.saturating_sub(a.now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn act(now: u64, last: u64, oldest: u64) -> Activity {
        Activity { now, last_change: Some(last), oldest_change: Some(oldest), ..Activity::default() }
    }

    #[test]
    fn quiet_age_pressure_gap() {
        let p = CommitPolicy::default();
        assert_eq!(p.decide(&Activity { now: 10_000, ..Activity::default() }), None, "nothing dirty");
        assert_eq!(p.decide(&act(1100, 1000, 1000)), None, "still busy");
        assert_eq!(p.decide(&act(1250, 1000, 1000)), Some(Trigger::Quiet));
        assert_eq!(p.decide(&act(6000, 5990, 1000)), Some(Trigger::Age), "a stream that never goes quiet");
        let busy = Activity { dirty_bytes: 32 << 20, ..act(1001, 1000, 1000) };
        assert_eq!(p.decide(&busy), Some(Trigger::Pressure));
        let soon = Activity { last_commit: 1250, ..act(1260, 1000, 1000) };
        assert_eq!(p.decide(&soon), None, "minimum gap");
        assert_eq!(p.next_deadline(&act(1100, 1000, 1000)), Some(150));
    }
}
