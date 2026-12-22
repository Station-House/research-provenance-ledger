//! De-duplication: which alerts become Slack notices.
//!
//! # The rule
//!
//! State is kept per **(script, kind)** ([`crate::classify`]), in one Durable Object per
//! deployment (`src/lib.rs`), which serialises every update:
//!
//! - **First occurrence** (no record, or no notice for it ever delivered): a `FIRING` notice.
//! - **Repeats** are counted, and posted as one `STILL FIRING` notice (with the count since the
//!   last notice) at most once per [`ALERT_REPEAT_HOURS`]. A publisher alert repeating every
//!   trigger (`P_seal` = 10 min) therefore posts once, then every 6 hours, instead of 36 times.
//! - **Burst-only kinds** ([`crate::classify::BURST_KINDS`]): an occurrence posts, as `FIRING` or
//!   `STILL FIRING`, only if it is at least the [`BURST_COUNT`]th within
//!   [`BURST_WINDOW_MINUTES`]. Until then it is only counted.
//! - **Cleared**: a clean seal publisher run ([`crate::classify::Observation::clean_runs`])
//!   clears every active record of that script, with one `CLEARED` notice for those that were
//!   posted. The sequencer has no such signal (a successful request doesn't show that the
//!   condition behind another request's error is gone), so its records, and any record never
//!   cleared, **expire silently** after [`ALERT_QUIET_HOURS`] without an occurrence; a later
//!   occurrence is a new `FIRING`.
//! - **Rate cap**, **per script**: at most [`MAX_POSTS_PER_HOUR`] Slack messages an hour carry a
//!   given script's notices (one message per tail batch, however many notices it holds), so a
//!   noisy sequencer (Internet-facing) can never use up the seal publisher's budget. Over a
//!   script's cap, its notices are counted as suppressed, their records are marked unposted
//!   (so the next occurrence posts again), and the next message says how many were suppressed.
//!   A **critical** alert ([`crate::classify::Alert::critical`]: the seal publisher's
//!   `SAFETY STOP` and `STOPPED`) is never capped: it is bounded by the rule above anyway (one
//!   notice per [`ALERT_REPEAT_HOURS`] while the latch is set). At most [`MAX_RECORDS`] records
//!   are kept; a new kind beyond that evicts the least recently seen one.
//!
//! A failed post ([`post_failed`]) puts every `FIRING` and `STILL FIRING` record back as it was
//! before the notice ([`unposted`]: its previous `last_posted_ms`, its count), and the
//! suppressed count back too, so the next occurrence (normally the next trigger) posts again,
//! as `FIRING` if no notice was ever delivered and as `STILL FIRING` otherwise, and a clean run
//! after a delivered `FIRING` still posts `CLEARED`: a retry driven by the producer's own
//! schedule, never a loop. A `CLEARED` notice that fails to post (or is capped) is lost (the
//! Worker's own log says so).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::classify::Observation;

/// Hours between two notices for the same (script, kind) while it keeps occurring.
pub const ALERT_REPEAT_HOURS: u64 = 6;

/// Hours without an occurrence after which a record expires silently.
pub const ALERT_QUIET_HOURS: u64 = 24;

/// Occurrences of a burst-only kind ([`crate::classify::BURST_KINDS`]) within
/// [`BURST_WINDOW_MINUTES`] that make it page.
pub const BURST_COUNT: usize = 3;

/// The window those occurrences must fall in, in minutes.
pub const BURST_WINDOW_MINUTES: u64 = 10;

/// The most Slack messages carrying one script's notices per hour window (critical alerts
/// excepted).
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
    /// Whether it is critical (never rate-capped): [`crate::classify::Alert::critical`].
    #[serde(default)]
    pub critical: bool,
    /// A burst-only kind's latest occurrences within [`BURST_WINDOW_MINUTES`] (this Worker's
    /// clock, ms), at most [`BURST_COUNT`]; empty for any other kind.
    #[serde(default)]
    pub recent_ms: Vec<u64>,
}

impl Record {
    /// Notes `count` occurrences of a burst-only kind at `now_ms`; whether they complete a burst.
    fn burst(&mut self, count: u64, now_ms: u64) -> bool {
        let window = BURST_WINDOW_MINUTES * 60_000;
        self.recent_ms
            .retain(|t| now_ms.saturating_sub(*t) < window);
        let new = usize::try_from(count).map_or(BURST_COUNT, |c| c.min(BURST_COUNT));
        self.recent_ms.extend(core::iter::repeat_n(now_ms, new));
        let excess = self.recent_ms.len().saturating_sub(BURST_COUNT);
        self.recent_ms.drain(..excess);
        self.recent_ms.len() == BURST_COUNT
    }
}

/// One script's rate-cap window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    /// When the window started (its first message).
    pub start_ms: u64,
    /// Messages carrying the script's notices posted in it.
    pub posts: u32,
}

/// The de-duplication state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// The records, by `script` U+001F `kind`.
    pub records: BTreeMap<String, Record>,
    /// The rate cap's current window per script (expired windows are dropped).
    pub windows: BTreeMap<String, Window>,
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
    /// The occurrences it reports: since the record was created (`Firing`: this batch's, and any
    /// earlier ones not posted), since the last notice (`StillFiring`), or in all (`Cleared`).
    pub count: u64,
    /// When the line was logged, if the event says (`Firing`, `StillFiring`).
    pub at_ms: Option<u64>,
    /// The record's `last_posted_ms` before this notice (`None` for `Firing`, the previous
    /// notice's time for `StillFiring`): what [`unposted`] restores if it isn't delivered.
    pub prev_posted_ms: Option<u64>,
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
    state
        .windows
        .retain(|_, w| now_ms.saturating_sub(w.start_ms) < HOUR_MS);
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
            critical: false,
            recent_ms: Vec::new(),
        });
        r.critical = a.critical;
        r.context.clone_from(&a.context);
        r.text.clone_from(&a.text);
        r.last_seen_ms = now_ms;
        r.total = r.total.saturating_add(a.count);
        r.since_post = r.since_post.saturating_add(a.count);
        let due = !a.burst_only || r.burst(a.count, now_ms);
        let what = match r.last_posted_ms {
            _ if !due => None,
            None => Some(NoticeKind::Firing),
            Some(t) if now_ms.saturating_sub(t) >= repeat => Some(NoticeKind::StillFiring),
            Some(_) => None,
        };
        if let Some(what) = what {
            let count = r.since_post;
            let prev_posted_ms = r.last_posted_ms;
            r.last_posted_ms = Some(now_ms);
            r.since_post = 0;
            notices.push(Notice {
                what,
                record: r.clone(),
                count,
                at_ms: a.at_ms,
                prev_posted_ms,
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
                let prev_posted_ms = r.last_posted_ms;
                notices.push(Notice {
                    what: NoticeKind::Cleared,
                    record: r,
                    count,
                    at_ms: None,
                    prev_posted_ms,
                });
            }
        }
    }
    rate_cap(state, notices, now_ms)
}

/// The rate cap, per script: the message of the `notices` the cap lets through, if any, with
/// the suppressed count; critical notices are never capped. Capped notices are [`unposted`]
/// and counted as suppressed.
fn rate_cap(state: &mut State, notices: Vec<Notice>, now_ms: u64) -> Option<Message> {
    let (notices, capped): (Vec<Notice>, Vec<Notice>) = notices.into_iter().partition(|n| {
        n.record.critical
            || state
                .windows
                .get(&n.record.script)
                .is_none_or(|w| w.posts < MAX_POSTS_PER_HOUR)
    });
    if !capped.is_empty() {
        state.suppressed = state.suppressed.saturating_add(capped.len() as u64);
        unposted(state, &capped);
    }
    if notices.is_empty() {
        return None;
    }
    let scripts: BTreeSet<&str> = notices.iter().map(|n| n.record.script.as_str()).collect();
    for s in scripts {
        let w = state.windows.entry(s.to_owned()).or_insert(Window {
            start_ms: now_ms,
            posts: 0,
        });
        w.posts = w.posts.saturating_add(1);
    }
    let suppressed = core::mem::take(&mut state.suppressed);
    Some(Message {
        notices,
        suppressed,
    })
}

/// Puts the `FIRING` and `STILL FIRING` records of undelivered notices (a failed post, or the
/// rate cap) back as they were before them: `last_posted_ms` to the notice's
/// [`Notice::prev_posted_ms`] and its count back into `since_post`. So the next occurrence posts
/// again (`FIRING` if no notice was ever delivered, else `STILL FIRING`, since the previous
/// notice is still [`ALERT_REPEAT_HOURS`] old), and a clean run after a delivered `FIRING` still
/// posts `CLEARED`.
pub fn unposted(state: &mut State, notices: &[Notice]) {
    for n in notices {
        if n.what == NoticeKind::Cleared {
            continue;
        }
        if let Some(r) = state
            .records
            .get_mut(&key(&n.record.script, &n.record.kind))
        {
            r.last_posted_ms = n.prev_posted_ms;
            r.since_post = r.since_post.saturating_add(n.count);
        }
    }
}

/// A message's post failed: its notices are [`unposted`], and the count of notices the cap
/// suppressed before it, which it was to report, is put back for the next message.
pub fn post_failed(state: &mut State, message: &Message) {
    unposted(state, &message.notices);
    state.suppressed = state.suppressed.saturating_add(message.suppressed);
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
            critical: false,
            burst_only: false,
        }
    }

    /// The sequencer's burst-only alert.
    fn upload() -> Alert {
        Alert {
            burst_only: true,
            ..alert("rpl-log", crate::classify::BURST_KINDS[0])
        }
    }

    fn critical(script: &str, kind: &str) -> Alert {
        Alert {
            critical: true,
            ..alert(script, kind)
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

    /// Feeds one [`upload`] at each time; the notices posted, with the index that posted them.
    fn uploads(s: &mut State, times: &[u64]) -> Vec<(usize, NoticeKind, u64)> {
        let mut posted = Vec::new();
        for (i, t) in times.iter().enumerate() {
            if let Some(m) = apply(s, &obs(&[upload()], &[]), *t) {
                posted.extend(m.notices.iter().map(|n| (i, n.what, n.count)));
            }
        }
        posted
    }

    /// `rpl-log`'s failed checkpoint writes in production, 2026-12-15 to 2026-12-22 (Workers
    /// Logs), as days since 2026-12-15, hours, minutes and seconds (UTC). Only the burst of 2026-12-16 pages, at its
    /// third failure; paging on the first occurrence posted six times.
    #[test]
    fn a_week_of_failed_checkpoint_writes_pages_once() {
        const DAY: u64 = 86_400;
        let at = |d: u64, h: u64, m: u64, s: u64| (d * DAY + h * 3_600 + m * 60 + s) * 1_000;
        let times = [
            at(0, 4, 9, 44),
            at(1, 17, 12, 48),
            at(1, 17, 13, 4),
            at(1, 17, 14, 34),
            at(1, 17, 29, 42),
            at(1, 17, 33, 58),
            at(1, 17, 35, 48),
            at(1, 17, 36, 24),
            at(1, 21, 49, 26),
            at(3, 2, 2, 19),
            at(3, 14, 1, 4),
            at(5, 21, 47, 7),
            at(7, 0, 22, 51),
        ];
        assert_eq!(
            uploads(&mut State::default(), &times),
            vec![(3, NoticeKind::Firing, 3)]
        );
        let mut s = State::default();
        let first = Alert {
            burst_only: false,
            ..upload()
        };
        let posts = times
            .iter()
            .filter(|t| apply(&mut s, &obs(std::slice::from_ref(&first), &[]), **t).is_some())
            .count();
        assert_eq!(posts, 6);
    }

    /// An outage fails every 5 s round: it pages at the third, then every 6 hours.
    #[test]
    fn an_r2_outage_pages_within_three_rounds() {
        let rounds: Vec<u64> = (0..=4_330).map(|i| i * 5_000).collect();
        assert_eq!(
            uploads(&mut State::default(), &rounds),
            vec![
                (2, NoticeKind::Firing, 3),
                (2 + 4_320, NoticeKind::StillFiring, 4_320),
            ]
        );
    }

    #[test]
    fn the_burst_window() {
        let w = BURST_WINDOW_MINUTES * MIN;
        // The first has left the window when the third arrives; the fourth completes a burst.
        assert_eq!(
            uploads(&mut State::default(), &[0, w - 1, w, w + 1]),
            vec![(3, NoticeKind::Firing, 4)]
        );
        assert_eq!(
            uploads(&mut State::default(), &[0, 1, w - 1]),
            vec![(2, NoticeKind::Firing, 3)]
        );
        // Three in one batch are a burst.
        let three = Alert {
            count: 3,
            ..upload()
        };
        let m = apply(&mut State::default(), &obs(&[three], &[]), 0);
        assert_eq!(m.unwrap().notices[0].count, 3);
        // After a page, a lone failure past the repeat interval stays quiet; a new burst posts.
        let six = ALERT_REPEAT_HOURS * HOUR_MS;
        assert_eq!(
            uploads(
                &mut State::default(),
                &[0, 1, 2, six + MIN, six + 2 * MIN, six + 3 * MIN]
            ),
            vec![(2, NoticeKind::Firing, 3), (5, NoticeKind::StillFiring, 3),]
        );
    }

    /// A burst whose post fails posts again at the next failure.
    #[test]
    fn a_burst_that_fails_to_post() {
        let mut s = State::default();
        assert_eq!(uploads(&mut s, &[0, 5_000]), Vec::new());
        let m = apply(&mut s, &obs(&[upload()], &[]), 10_000).unwrap();
        post_failed(&mut s, &m);
        assert_eq!(uploads(&mut s, &[15_000]), vec![(0, NoticeKind::Firing, 4)]);
    }

    /// The state the Worker saved before burst-only kinds existed still decodes.
    #[test]
    fn a_record_saved_without_recent_ms_decodes() {
        let mut s = State::default();
        let _ = apply(&mut s, &obs(&[alert("rpl-log", "x")], &[]), 0);
        let mut v = serde_json::to_value(&s).unwrap();
        for r in v["records"].as_object_mut().unwrap().values_mut() {
            assert!(r.as_object_mut().unwrap().remove("recent_ms").is_some());
        }
        assert_eq!(serde_json::from_value::<State>(v).unwrap(), s);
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

    /// Review M1: a `STILL FIRING` that fails to post keeps the earlier, delivered `FIRING`'s
    /// time, so (a) the next occurrence is `STILL FIRING` again (not a new `FIRING`), with the
    /// counts of both, and (b) a clean run instead still posts `CLEARED`.
    #[test]
    fn a_failed_still_firing_keeps_the_delivered_firing() {
        let a = alert("rpl-publisher", "ALERT: x");
        let six = ALERT_REPEAT_HOURS * HOUR_MS;
        let start = |s: &mut State| {
            let m = apply(s, &obs(std::slice::from_ref(&a), &[]), 0).unwrap();
            assert_eq!(m.notices[0].what, NoticeKind::Firing);
            for i in 1..36 {
                assert!(apply(s, &obs(std::slice::from_ref(&a), &[]), i * 10 * MIN).is_none());
            }
            let m = apply(s, &obs(std::slice::from_ref(&a), &[]), six).unwrap();
            assert_eq!(
                whats(Some(&m)),
                vec![(NoticeKind::StillFiring, a.kind.clone(), 36)]
            );
            assert_eq!(m.notices[0].prev_posted_ms, Some(0));
            post_failed(s, &m);
            assert_eq!(s.records[&key(&a.script, &a.kind)].last_posted_ms, Some(0));
        };
        // (a) The next occurrence.
        let mut s = State::default();
        start(&mut s);
        let m = apply(&mut s, &obs(std::slice::from_ref(&a), &[]), six + 10 * MIN).unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::StillFiring, a.kind.clone(), 37)]
        );
        assert_eq!(m.notices[0].record.first_ms, 0);
        // (b) A clean run.
        let mut s = State::default();
        start(&mut s);
        let m = apply(&mut s, &obs(&[], &["rpl-publisher"]), six + 10 * MIN).unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::Cleared, a.kind.clone(), 37)]
        );
    }

    /// Review M1: a `STILL FIRING` the rate cap suppresses behaves the same way.
    #[test]
    fn a_capped_still_firing_keeps_the_delivered_firing() {
        let mut s = State::default();
        let a = alert("rpl-log", "receipt batch");
        let six = ALERT_REPEAT_HOURS * HOUR_MS;
        assert!(apply(&mut s, &obs(std::slice::from_ref(&a), &[]), 0).is_some());
        // Use up rpl-log's window just before the repeat is due.
        for i in 0..u64::from(MAX_POSTS_PER_HOUR) {
            let other = alert("rpl-log", &format!("other {i}"));
            assert!(apply(&mut s, &obs(&[other], &[]), six - 10 * MIN + i).is_some());
        }
        assert!(apply(&mut s, &obs(std::slice::from_ref(&a), &[]), six).is_none());
        assert_eq!(s.suppressed, 1);
        assert_eq!(s.records[&key(&a.script, &a.kind)].last_posted_ms, Some(0));
        let m = apply(&mut s, &obs(std::slice::from_ref(&a), &[]), six + HOUR_MS).unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::StillFiring, a.kind.clone(), 2)]
        );
        assert_eq!(m.suppressed, 1);
    }

    /// Review M1: a failed post puts back the suppressed count it was to report.
    #[test]
    fn a_failed_post_keeps_the_suppressed_count() {
        let mut s = State {
            suppressed: 4,
            ..State::default()
        };
        let m = apply(&mut s, &obs(&[alert("rpl-log", "x")], &[]), 0).unwrap();
        assert_eq!((m.suppressed, s.suppressed), (4, 0));
        post_failed(&mut s, &m);
        assert_eq!(s.suppressed, 4);
        let m = apply(&mut s, &obs(&[alert("rpl-log", "x")], &[]), MIN).unwrap();
        assert_eq!(m.suppressed, 4);
        assert_eq!(whats(Some(&m)), vec![(NoticeKind::Firing, "x".into(), 2)]);
    }

    /// Review M4: the cap is per script, and the publisher's critical alerts are never capped.
    #[test]
    fn a_noisy_sequencer_never_silences_the_publisher() {
        let mut s = State::default();
        for i in 0..30u64 {
            let _ = apply(
                &mut s,
                &obs(&[alert("rpl-log", &format!("kind {i}"))], &[]),
                i,
            );
        }
        assert_eq!(s.windows["rpl-log"].posts, MAX_POSTS_PER_HOUR);
        // The sequencer's own tagged line is capped (it isn't critical)...
        assert!(apply(&mut s, &obs(&[alert("rpl-log", "SAFETY STOP")], &[]), 31).is_none());
        // ...the publisher's SAFETY STOP posts, and so does its ordinary alert: its own budget.
        let m = apply(
            &mut s,
            &obs(
                &[
                    alert("rpl-log", "kind 99"),
                    critical("rpl-publisher", "SAFETY STOP"),
                ],
                &[],
            ),
            32,
        )
        .unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::Firing, "SAFETY STOP".into(), 1)]
        );
        let m = apply(&mut s, &obs(&[alert("rpl-publisher", "ALERT: x")], &[]), 33).unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::Firing, "ALERT: x".into(), 1)]
        );
        // A critical alert posts even over its own script's cap.
        for i in 0..u64::from(MAX_POSTS_PER_HOUR) {
            let _ = apply(
                &mut s,
                &obs(&[alert("rpl-publisher", &format!("p{i}"))], &[]),
                40 + i,
            );
        }
        assert_eq!(s.windows["rpl-publisher"].posts, MAX_POSTS_PER_HOUR);
        let m = apply(
            &mut s,
            &obs(&[critical("rpl-publisher", "STOPPED")], &[]),
            99,
        )
        .unwrap();
        assert_eq!(
            whats(Some(&m)),
            vec![(NoticeKind::Firing, "STOPPED".into(), 1)]
        );
        // The windows roll over after an hour.
        assert!(apply(&mut s, &obs(&[alert("rpl-log", "late")], &[]), HOUR_MS + 31).is_some());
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
