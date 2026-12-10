//! De-duplication: which alerts become Slack notices.
//!
//! # The rule
//!
//! State is kept per **(script, kind)** ([`crate::classify`]), in one Durable Object per
//! deployment (`src/lib.rs`), which serialises every update:
//!
//! - **First occurrence** (no record, or the last notice for it failed): a `FIRING` notice.
//! - **Repeats** are counted, and posted as one `STILL FIRING` notice (with the count since the
//!   last notice) at most once per [`ALERT_REPEAT_HOURS`]. A publisher alert repeating every
//!   trigger (`P_seal` = 10 min) therefore posts once, then every 6 hours, instead of 36 times.
//! - **Cleared**: a clean seal publisher run ([`crate::classify::Observation::clean_runs`])
//!   clears every active record of that script, with one `CLEARED` notice for those that were
//!   posted. The sequencer has no such signal (a successful request doesn't show that the
//!   condition behind another request's error is gone), so its records, and any record never
//!   cleared, **expire silently** after [`ALERT_QUIET_HOURS`] without an occurrence; a later
//!   occurrence is a new `FIRING`.
//! - **Rate cap**: at most [`MAX_POSTS_PER_HOUR`] Slack messages per hour (one message per tail
//!   batch, however many notices it holds). Over the cap, the batch's notices are counted as
//!   suppressed, their records are marked unposted (so the next occurrence posts again), and
//!   the next message says how many were suppressed. At most [`MAX_RECORDS`] records are kept;
//!   a new kind beyond that evicts the least recently seen one.
//!
//! A failed post ([`unposted`]) marks the batch's `FIRING` and `STILL FIRING` records unposted,
//! so the next occurrence (normally the next trigger) posts again: a retry driven by the
//! producer's own schedule, never a loop. A `CLEARED` notice that fails to post is lost (the
//! Worker's own log says so).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::classify::Observation;

/// Hours between two notices for the same (script, kind) while it keeps occurring.
pub const ALERT_REPEAT_HOURS: u64 = 6;

/// Hours without an occurrence after which a record expires silently.
pub const ALERT_QUIET_HOURS: u64 = 24;

/// The most Slack messages per rolling hour window.
pub const MAX_POSTS_PER_HOUR: u32 = 20;

/// The most records kept.
pub const MAX_RECORDS: usize = 128;

const HOUR_MS: u64 = 3_600_000;

/// One (script, kind) seen recently.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The producer's script name.
    pub script: String,
    /// The kind.
    pub kind: String,
    /// The latest occurrence's context.
    pub context: String,
    /// The latest occurrence's line.
    pub text: String,
    /// When the record was created (this Worker's clock, ms).
    pub first_ms: u64,
    /// When it last occurred.
    pub last_seen_ms: u64,
    /// When a notice for it was last posted, if one was.
    pub last_posted_ms: Option<u64>,
    /// Occurrences since that notice.
    pub since_post: u64,
    /// Occurrences since the record was created.
    pub total: u64,
}

/// The de-duplication state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// The records, by `script` U+001F `kind`.
    pub records: BTreeMap<String, Record>,
    /// The start of the rate cap's current window.
    pub window_start_ms: u64,
    /// Messages posted in it.
    pub posts_in_window: u32,
    /// Notices suppressed by the cap since the last message.
    pub suppressed: u64,
}

/// What a notice says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeKind {
    /// A new alert.
    Firing,
    /// An alert still occurring, [`ALERT_REPEAT_HOURS`] or more after its last notice.
    StillFiring,
    /// An alert a clean run cleared.
    Cleared,
}

/// One notice of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    /// What it says.
    pub what: NoticeKind,
    /// The record, as updated.
    pub record: Record,
    /// The occurrences it reports: in this batch (`Firing`), since the last notice
    /// (`StillFiring`), or in all (`Cleared`).
    pub count: u64,
    /// When the line was logged, if the event says (`Firing`, `StillFiring`).
    pub at_ms: Option<u64>,
}

/// A message to post: its notices and the count suppressed before it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    /// The notices.
    pub notices: Vec<Notice>,
    /// Notices the rate cap suppressed since the last message.
    pub suppressed: u64,
}

fn key(script: &str, kind: &str) -> String {
    format!("{script}\u{1f}{kind}")
}

/// Applies a batch's observation at `now_ms`: updates `state` and returns the message to post,
/// if any.
#[must_use]
pub fn apply(state: &mut State, obs: &Observation, now_ms: u64) -> Option<Message> {
    let quiet = ALERT_QUIET_HOURS * HOUR_MS;
    let repeat = ALERT_REPEAT_HOURS * HOUR_MS;
    state
        .records
        .retain(|_, r| now_ms.saturating_sub(r.last_seen_ms) < quiet);
    let mut notices = Vec::new();
    for a in &obs.alerts {
        let k = key(&a.script, &a.kind);
        if !state.records.contains_key(&k) && state.records.len() >= MAX_RECORDS {
            let oldest = state
                .records
                .iter()
                .min_by_key(|(_, r)| r.last_seen_ms)
                .map(|(k, _)| k.clone());
            if let Some(o) = oldest {
                state.records.remove(&o);
            }
        }
        let r = state.records.entry(k).or_insert_with(|| Record {
            script: a.script.clone(),
            kind: a.kind.clone(),
            context: String::new(),
            text: String::new(),
            first_ms: now_ms,
            last_seen_ms: now_ms,
            last_posted_ms: None,
            since_post: 0,
            total: 0,
        });
        r.context.clone_from(&a.context);
        r.text.clone_from(&a.text);
        r.last_seen_ms = now_ms;
        r.total = r.total.saturating_add(a.count);
        r.since_post = r.since_post.saturating_add(a.count);
        let what = match r.last_posted_ms {
            None => Some(NoticeKind::Firing),
            Some(t) if now_ms.saturating_sub(t) >= repeat => Some(NoticeKind::StillFiring),
            Some(_) => None,
        };
        if let Some(what) = what {
            let count = r.since_post;
            r.last_posted_ms = Some(now_ms);
            r.since_post = 0;
            notices.push(Notice {
                what,
                record: r.clone(),
                count,
                at_ms: a.at_ms,
            });
        }
    }
    for script in &obs.clean_runs {
        let cleared: Vec<String> = state
            .records
            .iter()
            .filter(|(_, r)| &r.script == script)
            .map(|(k, _)| k.clone())
            .collect();
        for k in cleared {
            if let Some(r) = state.records.remove(&k)
                && r.last_posted_ms.is_some()
            {
                let count = r.total;
                notices.push(Notice {
                    what: NoticeKind::Cleared,
                    record: r,
                    count,
                    at_ms: None,
                });
            }
        }
    }
    if notices.is_empty() {
        return None;
    }
    if now_ms.saturating_sub(state.window_start_ms) >= HOUR_MS {
        state.window_start_ms = now_ms;
        state.posts_in_window = 0;
    }
    if state.posts_in_window >= MAX_POSTS_PER_HOUR {
        state.suppressed = state.suppressed.saturating_add(notices.len() as u64);
        unposted(state, &notices);
        return None;
    }
    state.posts_in_window += 1;
    let suppressed = core::mem::take(&mut state.suppressed);
    Some(Message {
        notices,
        suppressed,
    })
}

/// Marks a message's `FIRING` and `STILL FIRING` records unposted (its post failed or was
/// suppressed), so their next occurrence posts again.
pub fn unposted(state: &mut State, notices: &[Notice]) {
    for n in notices {
        if n.what == NoticeKind::Cleared {
            continue;
        }
        if let Some(r) = state
            .records
            .get_mut(&key(&n.record.script, &n.record.kind))
        {
            r.last_posted_ms = None;
            r.since_post = r.since_post.saturating_add(n.count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::Alert;

    const MIN: u64 = 60_000;

    fn alert(script: &str, kind: &str) -> Alert {
        Alert {
            script: script.into(),
            context: "scheduled".into(),
            kind: kind.into(),
            text: format!("{kind} (line)"),
            at_ms: Some(7),
            count: 1,
        }
    }

    fn obs(alerts: &[Alert], clean: &[&str]) -> Observation {
        Observation {
            alerts: alerts.to_vec(),
            clean_runs: clean.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn whats(m: Option<&Message>) -> Vec<(NoticeKind, String, u64)> {
        m.map(|m| {
            m.notices
                .iter()
                .map(|n| (n.what, n.record.kind.clone(), n.count))
                .collect()
        })
        .unwrap_or_default()
    }

    /// An alert every trigger for 13 hours: one FIRING, then one STILL FIRING at 6 h and at
    /// 12 h with the counts in between, then CLEARED by a clean run.
    #[test]
    fn a_repeating_alert_posts_once_per_window_then_clears() {
        let mut s = State::default();
        let a = alert("rpl-publisher", "ALERT: # consecutive failed runs");
        let mut posted = Vec::new();
        for i in 0..=78u64 {
            let t = 1_000_000 + i * 10 * MIN;
            if let Some(m) = apply(&mut s, &obs(std::slice::from_ref(&a), &[]), t) {
                posted.push((i, whats(Some(&m))));
            }
        }
        assert_eq!(
            posted,
            vec![
                (0, vec![(NoticeKind::Firing, a.kind.clone(), 1)]),
                (36, vec![(NoticeKind::StillFiring, a.kind.clone(), 36)]),
                (72, vec![(NoticeKind::StillFiring, a.kind.clone(), 36)]),
            ]
        );
        let m = apply(
            &mut s,
            &obs(&[], &["rpl-publisher"]),
            1_000_000 + 79 * 10 * MIN,
        );
        assert_eq!(
            whats(m.as_ref()),
            vec![(NoticeKind::Cleared, a.kind.clone(), 79)]
        );
        assert!(s.records.is_empty());
        // A second clean run says nothing.
        assert!(
            apply(
                &mut s,
                &obs(&[], &["rpl-publisher"]),
                1_000_000 + 80 * 10 * MIN
            )
            .is_none()
        );
    }

    #[test]
    fn kinds_and_scripts_are_independent() {
        let mut s = State::default();
        let m = apply(
            &mut s,
            &obs(
                &[
                    alert("rpl-publisher", "STOPPED"),
                    alert("rpl-log", "STOPPED"),
                    alert("rpl-publisher", "ALERT: x"),
                ],
                &[],
            ),
            0,
        )
        .unwrap();
        assert_eq!(m.notices.len(), 3);
        // A clean publisher run clears only the publisher's records.
        let m = apply(&mut s, &obs(&[], &["rpl-publisher"]), MIN).unwrap();
        assert_eq!(m.notices.len(), 2);
        assert!(m.notices.iter().all(|n| n.what == NoticeKind::Cleared));
        assert_eq!(s.records.len(), 1);
    }

    #[test]
    fn records_expire_silently_after_the_quiet_period() {
        let mut s = State::default();
        let a = alert("rpl-log", "receipt batch");
        assert!(apply(&mut s, &obs(std::slice::from_ref(&a), &[]), 0).is_some());
        let later = ALERT_QUIET_HOURS * HOUR_MS;
        // Expired: the next occurrence is new again.
        let m = apply(&mut s, &obs(std::slice::from_ref(&a), &[]), later).unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::Firing, a.kind.clone(), 1)]
        );
        // Just before expiry it is a repeat.
        let m = apply(
            &mut s,
            &obs(std::slice::from_ref(&a), &[]),
            later + later - 1,
        )
        .unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::StillFiring, a.kind.clone(), 1)]
        );
        // An observation without alerts prunes too.
        assert!(apply(&mut s, &obs(&[], &[]), 10 * later).is_none());
        assert!(s.records.is_empty());
    }

    #[test]
    fn a_failed_post_reposts_on_the_next_occurrence() {
        let mut s = State::default();
        let a = alert("rpl-publisher", "SAFETY STOP");
        let m = apply(&mut s, &obs(std::slice::from_ref(&a), &[]), 0).unwrap();
        unposted(&mut s, &m.notices);
        let m = apply(&mut s, &obs(std::slice::from_ref(&a), &[]), 10 * MIN).unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::Firing, a.kind.clone(), 2)]
        );
        // Posted now: the third is quiet.
        assert!(apply(&mut s, &obs(&[a], &[]), 20 * MIN).is_none());
    }

    #[test]
    fn an_unposted_record_clears_silently() {
        let mut s = State::default();
        let a = alert("rpl-publisher", "ALERT: x");
        let m = apply(&mut s, &obs(&[a], &[]), 0).unwrap();
        unposted(&mut s, &m.notices);
        assert!(apply(&mut s, &obs(&[], &["rpl-publisher"]), MIN).is_none());
        assert!(s.records.is_empty());
    }

    #[test]
    fn the_rate_cap() {
        let mut s = State::default();
        let mut sent = 0;
        for i in 0..30u64 {
            let a = alert("rpl-log", &format!("kind {i}"));
            if apply(&mut s, &obs(&[a], &[]), i * MIN).is_some() {
                sent += 1;
            }
        }
        assert_eq!(sent, MAX_POSTS_PER_HOUR);
        assert_eq!(s.suppressed, 10);
        // Suppressed records are unposted: their next occurrence, in the next window, posts.
        let m = apply(&mut s, &obs(&[alert("rpl-log", "kind 29")], &[]), HOUR_MS).unwrap();
        assert_eq!(m.suppressed, 10);
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::Firing, "kind 29".into(), 2)]
        );
        assert_eq!(s.suppressed, 0);
    }

    #[test]
    fn the_record_cap_evicts_the_least_recently_seen() {
        let mut s = State::default();
        for i in 0..MAX_RECORDS as u64 {
            let _ = apply(&mut s, &obs(&[alert("rpl-log", &format!("k{i}"))], &[]), i);
        }
        let _ = apply(&mut s, &obs(&[alert("rpl-log", "new")], &[]), 1_000);
        assert_eq!(s.records.len(), MAX_RECORDS);
        assert!(!s.records.contains_key(&key("rpl-log", "k0")));
        assert!(s.records.contains_key(&key("rpl-log", "new")));
    }

    #[test]
    fn the_state_round_trips_as_json() {
        let mut s = State::default();
        let _ = apply(&mut s, &obs(&[alert("rpl-log", "x")], &[]), 5);
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<State>(&json).unwrap(), s);
    }
}
