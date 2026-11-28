//! Hashed timer wheel for per-core multi-connection QUIC deadline scheduling.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

use quon_buf::InstantNs;

/// Compact per-core timer wheel mapping connection keys to their earliest active deadline.
///
/// Supports O(log N) deadline rescheduling/cancellation and O(k) batch expiration without
/// scanning idle connections on every event-loop tick.
#[derive(Debug)]
pub struct TimerWheel<K: Copy + Eq + Hash> {
    key_deadlines: HashMap<K, u64>,
    buckets: BTreeMap<u64, Vec<K>>,
}

impl<K: Copy + Eq + Hash> Default for TimerWheel<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Copy + Eq + Hash> TimerWheel<K> {
    /// Creates an empty timer wheel.
    #[must_use]
    pub fn new() -> Self {
        Self {
            key_deadlines: HashMap::new(),
            buckets: BTreeMap::new(),
        }
    }

    /// Schedules or updates `key` to expire at `deadline`.
    pub fn schedule(&mut self, key: K, deadline: InstantNs) {
        let ns = deadline.as_nanos();
        if let Some(&prev) = self.key_deadlines.get(&key) {
            if prev == ns {
                return;
            }
            self.remove_from_bucket(prev, key);
        }
        self.key_deadlines.insert(key, ns);
        self.buckets.entry(ns).or_default().push(key);
    }

    /// Cancels any scheduled deadline for `key`.
    pub fn cancel(&mut self, key: K) {
        if let Some(prev) = self.key_deadlines.remove(&key) {
            self.remove_from_bucket(prev, key);
        }
    }

    /// Returns the earliest scheduled deadline across all tracked connections.
    #[must_use]
    pub fn next_deadline(&self) -> Option<InstantNs> {
        self.buckets
            .keys()
            .next()
            .copied()
            .map(InstantNs::from_nanos)
    }

    /// Pops and returns all keys whose deadline is `<= now`.
    pub fn pop_expired(&mut self, now: InstantNs) -> Vec<K> {
        let now_ns = now.as_nanos();
        let mut expired = Vec::new();
        while let Some(&ts) = self.buckets.keys().next() {
            if ts > now_ns {
                break;
            }
            if let Some(keys) = self.buckets.remove(&ts) {
                for key in keys {
                    if self.key_deadlines.get(&key) == Some(&ts) {
                        self.key_deadlines.remove(&key);
                        expired.push(key);
                    }
                }
            }
        }
        expired
    }

    /// Returns the number of currently scheduled keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.key_deadlines.len()
    }

    /// Returns `true` if no deadlines are scheduled.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.key_deadlines.is_empty()
    }

    fn remove_from_bucket(&mut self, ts: u64, key: K) {
        if let Some(vec) = self.buckets.get_mut(&ts) {
            vec.retain(|&k| k != key);
            if vec.is_empty() {
                self.buckets.remove(&ts);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_wheel_schedules_reschedules_cancels_and_pops_in_order() {
        let mut wheel: TimerWheel<u64> = TimerWheel::new();
        assert!(wheel.is_empty());

        wheel.schedule(1, InstantNs::from_nanos(300));
        wheel.schedule(2, InstantNs::from_nanos(100));
        wheel.schedule(3, InstantNs::from_nanos(200));
        assert_eq!(wheel.len(), 3);
        assert_eq!(wheel.next_deadline(), Some(InstantNs::from_nanos(100)));

        wheel.schedule(2, InstantNs::from_nanos(400));
        wheel.cancel(3);
        assert_eq!(wheel.len(), 2);
        assert_eq!(wheel.next_deadline(), Some(InstantNs::from_nanos(300)));

        assert!(wheel.pop_expired(InstantNs::from_nanos(299)).is_empty());
        assert_eq!(wheel.pop_expired(InstantNs::from_nanos(300)), vec![1]);
        assert_eq!(wheel.pop_expired(InstantNs::from_nanos(500)), vec![2]);
        assert!(wheel.is_empty());
    }
}
