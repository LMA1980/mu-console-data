// SPDX-License-Identifier: AGPL-3.0-only
//! Snapshot / Patch emission with ≤ 10 Hz coalescing and hidden-tab
//! heartbeat throttling.
//!
//! The engine calls [`Coalescer::poll`] on every timer tick. Store changes
//! that land between two emissions are merged into one [`DataEvent::Patch`]
//! computed by [`mu_console_protocol::diff`] against the last view the UI
//! received, so the UI never sees more than one message per
//! [`MIN_INTERVAL_MS`]. While the tab is hidden only
//! [`DataEvent::Heartbeat`]s go out; the first poll after the tab becomes
//! visible again sends a full [`DataEvent::Snapshot`].

use mu_console_protocol::{diff, AuthState, DataEvent, Delta, DialogModel, ViewModel};

/// Minimum spacing of view emissions (10 Hz).
pub const MIN_INTERVAL_MS: u64 = 100;
/// Minimum spacing of view emissions under `prefers-reduced-motion` (2 Hz).
pub const REDUCED_MOTION_INTERVAL_MS: u64 = 500;
/// Heartbeat period while hidden.
pub const HEARTBEAT_MS: u64 = 15_000;

/// Rate limiter and diff source for UI updates.
#[derive(Debug)]
pub struct Coalescer {
    sent: Option<ViewModel>,
    last_emit_ms: Option<u64>,
    last_heartbeat_ms: u64,
    heartbeat_seq: u32,
    hidden: bool,
    force_snapshot: bool,
    min_interval_ms: u64,
}

impl Default for Coalescer {
    fn default() -> Self {
        Self {
            sent: None,
            last_emit_ms: None,
            last_heartbeat_ms: 0,
            heartbeat_seq: 0,
            hidden: false,
            force_snapshot: false,
            min_interval_ms: MIN_INTERVAL_MS,
        }
    }
}

impl Coalescer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_hidden(&self) -> bool {
        self.hidden
    }

    /// Last view the UI received.
    #[must_use]
    pub fn sent(&self) -> Option<&ViewModel> {
        self.sent.as_ref()
    }

    /// Tab visibility changed.
    pub fn set_hidden(&mut self, hidden: bool, now_ms: u64) {
        if hidden && !self.hidden {
            self.last_heartbeat_ms = now_ms;
        }
        if !hidden && self.hidden {
            self.force_snapshot = true;
        }
        self.hidden = hidden;
    }

    /// Send a full snapshot on the next eligible poll.
    pub fn force_snapshot(&mut self) {
        self.force_snapshot = true;
    }

    /// Toggle reduced-motion coalescing cadence (`500 ms` / `2 Hz` vs `100 ms` / `10 Hz`).
    pub fn set_reduced_motion(&mut self, reduced: bool) {
        self.min_interval_ms = if reduced {
            REDUCED_MOTION_INTERVAL_MS
        } else {
            MIN_INTERVAL_MS
        };
    }

    /// Effective minimum emission interval in milliseconds (`>= 100 ms`).
    #[must_use]
    pub const fn min_interval_ms(&self) -> u64 {
        self.min_interval_ms
    }

    /// Whether a view emission is allowed at `now_ms`.
    #[must_use]
    pub fn ready(&self, now_ms: u64) -> bool {
        !self.hidden
            && self
                .last_emit_ms
                .is_none_or(|t| now_ms.saturating_sub(t) >= self.min_interval_ms)
    }

    /// Whether the next view emission must be a snapshot.
    #[must_use]
    pub fn needs_snapshot(&self) -> bool {
        self.force_snapshot || self.sent.is_none()
    }

    /// Emit at most one event. `view` is only called when a view emission is
    /// due (`dirty`, a forced snapshot, or the first emission).
    pub fn poll(
        &mut self,
        now_ms: u64,
        dirty: bool,
        view: impl FnOnce() -> ViewModel,
    ) -> Option<DataEvent> {
        if self.hidden {
            if now_ms.saturating_sub(self.last_heartbeat_ms) >= HEARTBEAT_MS {
                self.last_heartbeat_ms = now_ms;
                self.heartbeat_seq = self.heartbeat_seq.wrapping_add(1);
                return Some(DataEvent::Heartbeat {
                    seq: self.heartbeat_seq,
                });
            }
            return None;
        }
        if !self.ready(now_ms) || !(dirty || self.needs_snapshot()) {
            return None;
        }
        let next = view();
        let event = match self.sent.as_ref() {
            Some(prev) if !self.force_snapshot => {
                let patch = diff(prev, &next);
                if patch.is_empty() {
                    return None;
                }
                DataEvent::Patch(patch)
            }
            _ => DataEvent::Snapshot(next.clone()),
        };
        self.force_snapshot = false;
        self.sent = Some(next);
        self.last_emit_ms = Some(now_ms);
        Some(event)
    }

    /// Emit a lightweight `DataEvent::Patch` carrying only auth/session-dialog updates
    /// without cloning or diffing the full [`ViewModel`].
    pub fn poll_auth_only(
        &mut self,
        now_ms: u64,
        auth: &AuthState,
        active_dialog: &Option<DialogModel>,
    ) -> Option<DataEvent> {
        if self.hidden || !self.ready(now_ms) || self.needs_snapshot() {
            return None;
        }
        let prev = self.sent.as_mut()?;
        let mut patch = Vec::new();
        if &prev.auth != auth {
            prev.auth = auth.clone();
            patch.push(Delta::Auth(auth.clone()));
        }
        if &prev.active_dialog != active_dialog {
            prev.active_dialog = active_dialog.clone();
            patch.push(Delta::ActiveDialog(active_dialog.clone()));
        }
        if patch.is_empty() {
            return None;
        }
        self.last_emit_ms = Some(now_ms);
        Some(DataEvent::Patch(patch))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mu_console_protocol::{apply_all, FabricNode};

    fn vm(n: u32) -> ViewModel {
        ViewModel {
            nodes: (0..n)
                .map(|i| FabricNode::new(format!("node-{i:02}"), true))
                .collect(),
            ..ViewModel::default()
        }
    }

    #[test]
    fn first_poll_is_a_snapshot_then_patches() {
        let mut c = Coalescer::new();
        assert!(matches!(
            c.poll(0, false, || vm(1)),
            Some(DataEvent::Snapshot(_))
        ));
        assert_eq!(c.poll(100, false, || vm(2)), None, "not dirty");
        assert!(matches!(
            c.poll(100, true, || vm(2)),
            Some(DataEvent::Patch(p)) if p.len() == 1
        ));
        assert_eq!(c.poll(300, true, || vm(2)), None, "empty diff");
    }

    #[test]
    fn rate_is_capped_at_ten_hz_and_changes_merge() {
        let mut c = Coalescer::new();
        let mut mirror = ViewModel::default();
        let mut emissions: Vec<u64> = Vec::new();
        // The store changes every 7 ms (49 ms under Miri) for 2 s.
        let step = if cfg!(miri) { 49 } else { 7 };
        for (n, now) in (0..2_000_u64).step_by(step).enumerate() {
            let target = vm(u32::try_from(n % 50).unwrap_or(0));
            if let Some(ev) = c.poll(now, true, || target) {
                emissions.push(now);
                match ev {
                    DataEvent::Snapshot(v) => mirror = v,
                    DataEvent::Patch(p) => apply_all(&mut mirror, &p),
                    other => panic!("unexpected {other:?}"),
                }
            }
        }
        assert!(emissions.len() <= 21, "{} emissions", emissions.len());
        assert!(emissions.windows(2).all(|w| w[1] - w[0] >= MIN_INTERVAL_MS));
        assert_eq!(Some(&mirror), c.sent());
    }

    #[test]
    fn hidden_tab_sends_heartbeats_only_then_resyncs() {
        let mut c = Coalescer::new();
        c.poll(0, true, || vm(1));
        c.set_hidden(true, 1_000);
        assert!(c.is_hidden());
        let mut beats = 0;
        for now in (1_000..61_000).step_by(100) {
            match c.poll(now, true, || vm(5)) {
                Some(DataEvent::Heartbeat { .. }) => beats += 1,
                None => {}
                Some(other) => panic!("unexpected while hidden: {other:?}"),
            }
        }
        assert_eq!(beats, 3);
        c.set_hidden(false, 61_000);
        assert!(matches!(
            c.poll(61_000, false, || vm(5)),
            Some(DataEvent::Snapshot(v)) if v.nodes.len() == 5
        ));
    }

    #[test]
    fn poll_auth_only_emits_only_auth_and_dialog_deltas_and_updates_sent_mirror() {
        use mu_console_protocol::{AuthStatus, RoleLeaseView};

        let mut c = Coalescer::new();
        assert_eq!(
            c.poll_auth_only(0, &AuthState::default(), &None),
            None,
            "must wait until initial snapshot is sent"
        );
        let initial = vm(3);
        let Some(DataEvent::Snapshot(mut mirror)) = c.poll(0, true, || initial) else {
            panic!("expected initial snapshot");
        };

        let mut next_auth = mirror.auth.clone();
        next_auth.status = AuthStatus::Active;
        next_auth.leases.push(RoleLeaseView {
            role_id: "super-operator".into(),
            seconds_remaining: 899,
            idle_timer: 299,
            ..RoleLeaseView::default()
        });

        // Respects MIN_INTERVAL_MS coalescing window.
        assert_eq!(c.poll_auth_only(50, &next_auth, &None), None);

        let ev = c
            .poll_auth_only(100, &next_auth, &None)
            .expect("expected auth-only patch");
        match &ev {
            DataEvent::Patch(deltas) => {
                assert_eq!(deltas.len(), 1);
                assert!(matches!(&deltas[0], Delta::Auth(a) if a == &next_auth));
                apply_all(&mut mirror, deltas);
            }
            other => panic!("expected Patch, got {other:?}"),
        }
        assert_eq!(Some(&mirror), c.sent());
        assert_eq!(c.poll_auth_only(250, &next_auth, &None), None);
    }

    #[test]
    fn reduced_motion_throttles_coalescer_to_two_hz() {
        let mut c = Coalescer::new();
        assert_eq!(c.min_interval_ms(), MIN_INTERVAL_MS);
        assert!(c.poll(0, true, || vm(1)).is_some());
        c.set_reduced_motion(true);
        assert_eq!(c.min_interval_ms(), REDUCED_MOTION_INTERVAL_MS);
        assert!(c.poll(100, true, || vm(2)).is_none());
        assert!(c.poll(499, true, || vm(2)).is_none());
        assert!(c.poll(500, true, || vm(2)).is_some());
    }
}
