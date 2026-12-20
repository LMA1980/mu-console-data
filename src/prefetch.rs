// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded LRU speculative view prefetch queue for the data worker.
//!
//! Anticipates adjacent tab or drill-down transitions while strictly enforcing:
//! - hard LRU cache capacity (`max_entries`);
//! - `PolicyFolio` / area access gating (fail-closed `PrefetchOutcome::Denied`);
//! - immediate cancellation on navigation (`cancel`);
//! - immediate scrubbing on `RoleLease` expiry or session drop (`scrub_for_auth`).

use std::collections::VecDeque;

use mu_console_protocol::{
    Area, AuthState, PrefetchOutcome, PrefetchPriority, PrefetchStatus, Route,
};

use crate::store::auth_can_access_area;

/// Default maximum speculative prefetch entries held in memory.
pub const DEFAULT_PREFETCH_CAPACITY: usize = 8;
/// Hard ceiling on configured prefetch queue capacity.
pub const MAX_PREFETCH_CAPACITY: usize = 32;

/// One cached speculative prefetch slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefetchEntry {
    pub route_key: String,
    pub area: Area,
    pub priority: PrefetchPriority,
    pub enqueued_at_ms: u64,
    pub last_used_seq: u64,
}

/// Bounded LRU speculative prefetch queue.
#[derive(Debug, Clone)]
pub struct PrefetchQueue {
    max_entries: usize,
    seq: u64,
    entries: VecDeque<PrefetchEntry>,
}

impl Default for PrefetchQueue {
    fn default() -> Self {
        Self::new(DEFAULT_PREFETCH_CAPACITY)
    }
}

impl PrefetchQueue {
    /// Construct a bounded queue clamped to `1..=MAX_PREFETCH_CAPACITY`.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_PREFETCH_CAPACITY),
            seq: 0,
            entries: VecDeque::new(),
        }
    }

    /// Configured entry bound.
    #[must_use]
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Current cached entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return `true` when zero entries are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn status(&self, route_key: String, outcome: PrefetchOutcome) -> PrefetchStatus {
        PrefetchStatus {
            route_key,
            outcome,
            cached_entries: u32::try_from(self.entries.len()).unwrap_or(u32::MAX),
            max_entries: u32::try_from(self.max_entries).unwrap_or(u32::MAX),
        }
    }

    /// Enqueue or promote a speculative route prefetch if permitted by `auth`.
    pub fn enqueue(
        &mut self,
        route: &Route,
        priority: PrefetchPriority,
        auth: &AuthState,
        now_ms: u64,
    ) -> PrefetchStatus {
        let route_key = route.to_hash();
        if !auth_can_access_area(auth, route.area) {
            return self.status(route_key, PrefetchOutcome::Denied);
        }

        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;

        if let Some(pos) = self.entries.iter().position(|e| e.route_key == route_key) {
            if let Some(mut existing) = self.entries.remove(pos) {
                existing.last_used_seq = seq;
                existing.priority = priority;
                self.entries.push_back(existing);
            }
            return self.status(route_key, PrefetchOutcome::Hit);
        }

        let evicted = if self.entries.len() >= self.max_entries {
            self.entries.pop_front().is_some()
        } else {
            false
        };

        self.entries.push_back(PrefetchEntry {
            route_key: route_key.clone(),
            area: route.area,
            priority,
            enqueued_at_ms: now_ms,
            last_used_seq: seq,
        });

        let outcome = if evicted {
            PrefetchOutcome::Evicted
        } else {
            PrefetchOutcome::Queued
        };
        self.status(route_key, outcome)
    }

    /// Cancel one route key or all queued prefetches (`None`).
    pub fn cancel(&mut self, route_key: Option<&str>) -> PrefetchStatus {
        match route_key {
            Some(key) => {
                if let Some(pos) = self.entries.iter().position(|e| e.route_key == key) {
                    self.entries.remove(pos);
                }
                self.status(key.to_owned(), PrefetchOutcome::Cancelled)
            }
            None => {
                self.entries.clear();
                self.status(String::from("*"), PrefetchOutcome::Cancelled)
            }
        }
    }

    /// Drop every cached entry whose [`Area`] is no longer accessible under `auth`.
    pub fn scrub_for_auth(&mut self, auth: &AuthState) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|entry| auth_can_access_area(auth, entry.area));
        before.saturating_sub(self.entries.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mu_console_protocol::AuthStatus;

    fn active_auth(policies: &[&str]) -> AuthState {
        AuthState {
            status: AuthStatus::Active,
            active_policies: policies.iter().map(|s| (*s).to_owned()).collect(),
            active_folios: vec!["test".to_owned()],
            ..AuthState::default()
        }
    }

    #[test]
    fn enforces_lru_eviction_and_hit_promotion() {
        let auth = active_auth(&[
            "obs:metrics.read",
            "ci:jobs.read",
            "cd:runs.read",
            "reg:crates.read",
        ]);
        let mut q = PrefetchQueue::new(2);

        let r_obs = Route::for_area(Area::Observability);
        let r_ci = Route::for_area(Area::Ci);
        let r_cd = Route::for_area(Area::Cd);

        assert_eq!(
            q.enqueue(&r_obs, PrefetchPriority::AdjacentTab, &auth, 10)
                .outcome,
            PrefetchOutcome::Queued
        );
        assert_eq!(
            q.enqueue(&r_ci, PrefetchPriority::Hover, &auth, 20).outcome,
            PrefetchOutcome::Queued
        );
        // Promote obs as MRU so ci becomes LRU.
        assert_eq!(
            q.enqueue(&r_obs, PrefetchPriority::DrillDown, &auth, 30)
                .outcome,
            PrefetchOutcome::Hit
        );
        // Inserting cd evicts ci, keeping len bounded at 2.
        let status = q.enqueue(&r_cd, PrefetchPriority::AdjacentTab, &auth, 40);
        assert_eq!(status.outcome, PrefetchOutcome::Evicted);
        assert_eq!(status.cached_entries, 2);
        assert_eq!(status.max_entries, 2);
        assert_eq!(q.len(), 2);
    }

    #[test]
    fn denies_unauthorized_and_scrubs_on_lease_loss() {
        let admin = active_auth(&["platform:admin", "obs:metrics.read"]);
        let mut q = PrefetchQueue::new(4);
        assert_eq!(
            q.enqueue(
                &Route::for_area(Area::Platform),
                PrefetchPriority::AdjacentTab,
                &admin,
                100
            )
            .outcome,
            PrefetchOutcome::Queued
        );

        let anon = AuthState {
            status: AuthStatus::Anonymous,
            ..AuthState::default()
        };
        assert_eq!(
            q.enqueue(
                &Route::for_area(Area::Platform),
                PrefetchPriority::Hover,
                &anon,
                110
            )
            .outcome,
            PrefetchOutcome::Denied
        );

        let dropped = q.scrub_for_auth(&anon);
        assert_eq!(dropped, 1);
        assert!(q.is_empty());
    }

    #[test]
    fn cancels_single_and_all_entries() {
        let auth = active_auth(&["obs:metrics.read", "ci:jobs.read"]);
        let mut q = PrefetchQueue::new(4);
        let r_obs = Route::for_area(Area::Observability);
        let r_ci = Route::for_area(Area::Ci);
        q.enqueue(&r_obs, PrefetchPriority::AdjacentTab, &auth, 1);
        q.enqueue(&r_ci, PrefetchPriority::AdjacentTab, &auth, 2);

        let one = q.cancel(Some(&r_obs.to_hash()));
        assert_eq!(one.outcome, PrefetchOutcome::Cancelled);
        assert_eq!(q.len(), 1);

        let all = q.cancel(None);
        assert_eq!(all.outcome, PrefetchOutcome::Cancelled);
        assert!(q.is_empty());
    }
}
