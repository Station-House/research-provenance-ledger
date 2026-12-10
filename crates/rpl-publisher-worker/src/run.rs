//! One Cron Trigger: the safety latch, the daily forced full rescan, one
//! `rpl_publisher::seal_once_with_state`, and what the run leaves in the state bucket.
//!
//! Host-agnostic like the core: the bucket ([`Bucket`]), the log lines ([`Logger`]) and the I/O
//! are traits, so the unit tests run it natively.
//!
//! # The state bucket
//!
//! A dedicated R2 bucket (the `publisher_state` binding; never the log's public tile bucket),
//! every key under the configured `state_prefix`:
//!
//! | Key | Holds | Written |
//! |---|---|---|
//! | `scan-state` | the seal scan's saved state (`rpl-seal-scan-state/v1`) | by the core ([`BucketScanState`]) |
//! | `stopped` | **the safety latch**: when set, why | on a safety stop |
//! | `mirror-tip` | the mirror's trusted commit (`crate::github`) | after a run that changed it |
//! | `consecutive-failures` | failed runs in a row (decimal) | on each failure, and reset on success |
//! | `last-full-scan` | the UTC day (days since the epoch) of the last completed forced rescan | after it |
//!
//! The bucket is trusted like the configuration (the core's `ScanStateStore` contract): whoever
//! can rewrite `scan-state` can make a resumed scan count what a full scan wouldn't. The daily
//! forced rescan is the audit for that, in place of a MAC over the state.
//!
//! # The safety latch
//!
//! A run that stops with a **safety** error (`rpl_publisher::ErrorClass::Safety`: a fork, a
//! rollback, a scan alarm, a seal record that doesn't count, a head copy no publish wrote, a log
//! that doesn't extend the saved scan's head) or whose forced rescan disagrees with the saved
//! state writes `stopped` with the error, and logs at error level. Every later trigger reads
//! `stopped` first and, while it exists, does nothing but log at error level: no request to the
//! log, an authority or GitHub. Only an operator clears it, by deleting the object once the
//! cause is understood. If `stopped` can't be read, the run doesn't start either.
//!
//! Any other failure (transient, refused, mirror, configuration) is logged at warning level and
//! counted in `consecutive-failures`; the next trigger retries. At `alert_after_failures` in a
//! row the line is at error level.
//!
//! **The operator alert:** page on **any error-level line** from this Worker. They are exactly:
//! a safety stop (`SAFETY STOP`), a run refused by the latch (`STOPPED`), `alert_after_failures`
//! or more consecutive failures (`ALERT`; with `P_seal` = 10 min and `P_mmd` = 60 min, 3 failures
//! leave about half of `P_mmd` to act), and an unreadable state bucket (`ALERT`).
//!
//! **Overlapping triggers** (a run longer than `P_seal`) are safe: the mirror's compare-and-swap
//! lets one publish win (the other fails with `HeadMoved`, counted as a failure), and either
//! run saves only a scan state for a checkpoint the mirror holds.
//!
//! # The daily forced full rescan
//!
//! The first trigger whose **scheduled time** is at or after `full_rescan_hour_utc` on a UTC day
//! for which `last-full-scan` doesn't name that day runs with the saved scan state ignored (a scan
//! from leaf 0; the state it reaches is saved as usual) and with no trusted mirror commit (the
//! mirror lists `checkpoints/` and checks the largest-entry rule). If the run succeeds, the counted
//! seals of the state that was saved before it are compared with the fresh scan's, below the
//! smaller of the two heads ([`audit`]): they must be identical (a resumed scan has exactly a full
//! scan's verdicts), else it is a safety stop. Only then is the day recorded; a failed rescan is
//! retried by the next trigger.

use core::{cell::RefCell, fmt::Write as _};

use rpl_publisher::{
    Clock, Entropy, ErrorClass, Http, PublishError, PublisherConfig, ScanStateEvent,
    ScanStateStore, SealOutcome, SealSummary, seal_once_with_state,
};
use rpl_tlog::SealScanState;

use crate::{
    config::Config,
    github::{GitHubHttp, GitHubMirror},
};

/// The saved scan state's key.
pub const SCAN_STATE: &str = "scan-state";
/// The safety latch's key.
pub const STOPPED: &str = "stopped";
/// The mirror's trusted commit's key.
pub const MIRROR_TIP: &str = "mirror-tip";
/// The consecutive failures' key.
pub const FAILURES: &str = "consecutive-failures";
/// The last forced rescan's day's key.
pub const LAST_FULL_SCAN: &str = "last-full-scan";

const DAY_MS: u64 = 86_400_000;
const HOUR_MS: u64 = 3_600_000;

/// The Worker's state bucket.
#[allow(async_fn_in_trait)]
pub trait Bucket {
    /// The object at `key`, if any.
    ///
    /// # Errors
    ///
    /// A storage error.
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String>;

    /// Writes `value` at `key` (an R2 put is atomic: a reader sees the old object or the new).
    ///
    /// # Errors
    ///
    /// A storage error.
    async fn put(&self, key: &str, value: &[u8]) -> Result<(), String>;
}

/// A log line's level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// What a run did.
    Info,
    /// A failure below the alert threshold, or a non-fatal problem.
    Warn,
    /// Page the operator.
    Error,
}

/// Where log lines go (the Workers console, or a test's buffer).
pub trait Logger {
    /// Logs `message` at `level`.
    fn log(&self, level: Level, message: &str);
}

/// The core's [`ScanStateStore`] over the bucket's `scan-state`. In a forced rescan, `load` finds
/// nothing (a scan from leaf 0); saves are kept for [`audit`] either way.
pub struct BucketScanState<'a, B, L> {
    bucket: &'a B,
    key: String,
    log: &'a L,
    forced: bool,
    saved: RefCell<Option<Vec<u8>>>,
}

impl<'a, B: Bucket, L: Logger> BucketScanState<'a, B, L> {
    /// The state at `key` in `bucket`; with `forced`, never loaded.
    pub fn new(bucket: &'a B, key: String, log: &'a L, forced: bool) -> Self {
        Self {
            bucket,
            key,
            log,
            forced,
            saved: RefCell::new(None),
        }
    }

    /// The last state saved in this run, if any.
    pub fn saved(&self) -> Option<Vec<u8>> {
        self.saved.borrow().clone()
    }
}

impl<B: Bucket, L: Logger> ScanStateStore for BucketScanState<'_, B, L> {
    type Error = String;

    async fn load(&self) -> Result<Option<Vec<u8>>, String> {
        if self.forced {
            return Ok(None);
        }
        self.bucket.get(&self.key).await
    }

    async fn save(&self, state: &[u8]) -> Result<(), String> {
        self.bucket.put(&self.key, state).await?;
        *self.saved.borrow_mut() = Some(state.to_vec());
        Ok(())
    }

    fn event(&self, event: &ScanStateEvent) {
        let level = match event {
            ScanStateEvent::SaveFailed { .. } => Level::Warn,
            _ => Level::Info,
        };
        let line = match (event, self.forced) {
            (ScanStateEvent::Discarded { .. }, true) => {
                "scan state: not used (the daily forced full rescan); full scan".to_owned()
            }
            _ => event.to_string(),
        };
        self.log.log(level, &line);
    }
}

/// Whether the trigger scheduled at `scheduled_ms` is the day's forced full rescan: at or after
/// `hour_utc` on a UTC day that `last_full_day` (the last completed rescan's day) isn't.
#[must_use]
pub fn forced_full_rescan(scheduled_ms: u64, hour_utc: u8, last_full_day: Option<u64>) -> bool {
    let day = scheduled_ms / DAY_MS;
    let hour = (scheduled_ms % DAY_MS) / HOUR_MS;
    hour >= u64::from(hour_utc) && last_full_day != Some(day)
}

/// The forced rescan's audit of the state saved before it (`old`) against the one the rescan
/// saved (`new`). `Ok(true)`: done (identical counted seals below the smaller head, the same
/// checkpoint at an equal head; or nothing comparable: no old state, an undecodable one, or
/// another log's, verifier's or policy's, which no resumed scan would use). `Ok(false)`: not done
/// (the rescan saved nothing to compare with). `Err`: they disagree.
///
/// # Errors
///
/// What disagrees.
pub fn audit(old: Option<&[u8]>, new: Option<&[u8]>) -> Result<bool, String> {
    let Some(old) = old.and_then(|b| SealScanState::from_bytes(b).ok()) else {
        return Ok(true);
    };
    let Some(new) = new else {
        return Ok(false);
    };
    let new = SealScanState::from_bytes(new)
        .map_err(|e| format!("the forced rescan's own state doesn't decode: {e}"))?;
    if old.binding() != new.binding()
        || old.verifier() != new.verifier()
        || old.policy() != new.policy()
    {
        return Ok(true);
    }
    let (o, n) = (old.head(), new.head());
    if o.size == n.size && o != n {
        return Err(format!(
            "the saved scan state's head and a full scan's differ at size {}",
            o.size
        ));
    }
    let bound = o.size.min(n.size);
    let below = |s: &SealScanState| -> Vec<(u64, u64)> {
        s.counted_at()
            .iter()
            .filter(|(_, leaf)| **leaf < bound)
            .map(|(size, leaf)| (*size, *leaf))
            .collect()
    };
    let (saved, full) = (below(&old), below(&new));
    if saved != full {
        let first = saved
            .iter()
            .zip(&full)
            .position(|(a, b)| a != b)
            .unwrap_or(saved.len().min(full.len()));
        return Err(format!(
            "the saved scan state counts {} seal(s) below size {bound}, a full scan {}; they \
             first differ at the {}th: saved {:?}, full scan {:?} (size, record index)",
            saved.len(),
            full.len(),
            first + 1,
            saved.get(first),
            full.get(first),
        ));
    }
    Ok(true)
}

/// What a trigger did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The safety latch is set: nothing ran.
    Stopped,
    /// The state bucket couldn't be read: nothing ran.
    NoState,
    /// The run completed (sealed, caught up or idle).
    Done {
        /// Whether it was the day's forced full rescan (and its audit passed).
        forced: bool,
    },
    /// A failure other than a safety stop: the next trigger retries.
    Failed {
        /// Failed runs in a row, this one included.
        consecutive: u32,
    },
    /// A safety stop: the latch was set (or, if `written` is false, couldn't be).
    Latched {
        /// Whether the latch was written.
        written: bool,
    },
}

fn describe(seal: &SealSummary) -> String {
    format!(
        "size={} record_index={} authorities={} t_ckpt_ms={} t_late_ms={}",
        seal.checkpoint.size,
        seal.leaf_index,
        seal.authorities.join(","),
        seal.t_ckpt_ms.map_or_else(|| "-".into(), |t| t.to_string()),
        seal.t_late_ms.map_or_else(|| "-".into(), |t| t.to_string()),
    )
}

/// The outcome's log line.
fn summary(outcome: &SealOutcome) -> String {
    match outcome {
        SealOutcome::Idle {
            log,
            mirrored,
            head_repaired,
            ..
        } => format!(
            "idle: log size {}, mirrored size {}{}",
            log.size,
            mirrored
                .as_ref()
                .map_or_else(|| "-".into(), |m| m.size.to_string()),
            if *head_repaired {
                "; repaired the mirror's head copy"
            } else {
                ""
            }
        ),
        SealOutcome::CaughtUp { mirrored, seal } => format!(
            "caught up: mirrored size {} covering {}",
            mirrored.size,
            describe(seal)
        ),
        SealOutcome::Sealed {
            seal,
            mirrored,
            tokens,
            caught_up,
            recovered,
        } => {
            let mut line = format!(
                "sealed: {}; mirrored size {}",
                describe(seal),
                mirrored.size
            );
            if let Some(c) = caught_up {
                let _ = write!(line, "; caught up first to size {}", c.size);
            }
            if let Some(r) = recovered {
                let _ = write!(
                    line,
                    "; recovered from the seal floor {} (nudged: {})",
                    r.floor, r.nudged
                );
            }
            for (name, why) in &tokens.failures {
                let _ = write!(line, "; authority {name}: no token: {why}");
            }
            for (name, len) in &tokens.dropped {
                let _ = write!(line, "; authority {name}: {len}-byte token dropped");
            }
            line
        }
        other => format!("{other:?}"),
    }
}

/// A run's error line, with each authority's failure when too few gave a token.
fn failure_line(e: &PublishError) -> String {
    let mut line = format!("{:?}: {e}", e.class());
    if let PublishError::Tokens(rpl_publisher::TokenError::Insufficient { failures, .. }) = e {
        for (name, why) in failures {
            let _ = write!(line, "; authority {name}: no token: {why}");
        }
    }
    line
}

/// One trigger's context.
pub struct Trigger<'a, B, H, C, E, L> {
    /// The Worker's configuration (keys, the rescan hour, the alert threshold).
    pub config: &'a Config,
    /// The state bucket.
    pub bucket: &'a B,
    /// HTTP for the log and the authorities.
    pub http: &'a H,
    /// The clock.
    pub clock: &'a C,
    /// The nonces' entropy.
    pub entropy: &'a E,
    /// The log.
    pub log: &'a L,
    /// The trigger's scheduled time, in Unix ms (`ScheduledEvent::schedule`).
    pub scheduled_ms: u64,
}

impl<B: Bucket, H: Http, C: Clock, E: Entropy, L: Logger> Trigger<'_, B, H, C, E, L> {
    /// Runs the trigger with `setup` (the publisher's configuration and the mirror, or why they
    /// couldn't be built, for example a missing secret).
    pub async fn run<G: GitHubHttp>(
        &self,
        setup: Result<(PublisherConfig, GitHubMirror<G>), String>,
    ) -> Verdict {
        if let Some(stop) = self.check_latch().await {
            return stop;
        }
        let (publisher, mirror) = match setup {
            Ok(s) => s,
            Err(e) => return self.failed(&format!("Config: {e}")).await,
        };
        let last_full = match self
            .bucket
            .get(&self.config.state_key(LAST_FULL_SCAN))
            .await
        {
            Ok(b) => b.and_then(|b| String::from_utf8(b).ok()?.trim().parse::<u64>().ok()),
            // Unknown: rescan (the safe direction).
            Err(_) => None,
        };
        let forced = forced_full_rescan(
            self.scheduled_ms,
            self.config.full_rescan_hour_utc,
            last_full,
        );
        let tip_key = self.config.state_key(MIRROR_TIP);
        let state_key = self.config.state_key(SCAN_STATE);
        let mut old_tip = None;
        // The state the forced rescan audits (`Err`: unreadable, so no audit today).
        let mut old_state = Ok(None);
        if forced {
            self.log.log(
                Level::Info,
                "the daily forced full rescan: the saved scan state and the trusted mirror \
                 commit are ignored",
            );
            old_state = self.bucket.get(&state_key).await;
        } else if let Ok(Some(tip)) = self.bucket.get(&tip_key).await
            && let Ok(tip) = String::from_utf8(tip)
        {
            mirror.trust_tip(tip.trim());
            old_tip = Some(tip.trim().to_owned());
        }

        let store = BucketScanState::new(self.bucket, state_key, self.log, forced);
        let result = seal_once_with_state(
            &publisher,
            self.http,
            &mirror,
            &store,
            self.clock,
            self.entropy,
        )
        .await;

        if result
            .as_ref()
            .map_or_else(|e| e.class() != ErrorClass::Safety, |_| true)
            && let Some(tip) = mirror.trusted_tip()
            && old_tip.as_deref() != Some(tip.as_str())
            && let Err(e) = self.bucket.put(&tip_key, tip.as_bytes()).await
        {
            self.log.log(
                Level::Warn,
                &format!("the mirror's trusted commit wasn't saved ({e}): the next run lists"),
            );
        }

        match result {
            Ok(outcome) => {
                self.log.log(Level::Info, &summary(&outcome));
                if forced && let Err(why) = self.finish_rescan(old_state, &store).await {
                    return self
                        .latch(&format!("the forced rescan's audit: {why}"))
                        .await;
                }
                self.succeeded().await;
                Verdict::Done { forced }
            }
            Err(e) if e.class() == ErrorClass::Safety => self.latch(&failure_line(&e)).await,
            Err(e) => self.failed(&failure_line(&e)).await,
        }
    }

    /// The latch check every trigger starts with: `Some` (and the error line) if the run must
    /// not start, because the latch is set or can't be read.
    async fn check_latch(&self) -> Option<Verdict> {
        let key = self.config.state_key(STOPPED);
        match self.bucket.get(&key).await {
            Err(e) => {
                self.log.log(
                    Level::Error,
                    &format!(
                        "ALERT: the state bucket can't be read ({e}): not running, since the \
                         safety latch {key} can't be checked"
                    ),
                );
                Some(Verdict::NoState)
            }
            Ok(Some(latch)) => {
                self.log.log(
                    Level::Error,
                    &format!(
                        "STOPPED: the safety latch {key} is set; nothing runs until an \
                         operator has resolved the cause and deleted it. It says: {}",
                        String::from_utf8_lossy(&latch)
                            .trim_end()
                            .replace('\n', "; ")
                    ),
                );
                Some(Verdict::Stopped)
            }
            Ok(None) => None,
        }
    }

    /// After a successful forced rescan: the audit of the state saved before it (`old`) against
    /// the one it saved, then the day recorded.
    ///
    /// # Errors
    ///
    /// What disagrees ([`audit`]).
    async fn finish_rescan<B2: Bucket, L2: Logger>(
        &self,
        old: Result<Option<Vec<u8>>, String>,
        store: &BucketScanState<'_, B2, L2>,
    ) -> Result<(), String> {
        let old = match old {
            Ok(old) => old,
            Err(e) => {
                self.log.log(
                    Level::Warn,
                    &format!(
                        "the daily forced full rescan couldn't read the saved state to audit \
                         ({e}): the next trigger tries again"
                    ),
                );
                return Ok(());
            }
        };
        if !audit(old.as_deref(), store.saved().as_deref())? {
            self.log.log(
                Level::Warn,
                "the daily forced full rescan saved no state to audit: the next trigger tries \
                 again",
            );
            return Ok(());
        }
        let day = self.scheduled_ms / DAY_MS;
        match self
            .bucket
            .put(
                &self.config.state_key(LAST_FULL_SCAN),
                day.to_string().as_bytes(),
            )
            .await
        {
            Ok(()) => self
                .log
                .log(Level::Info, "the daily forced full rescan passed its audit"),
            Err(e) => self.log.log(
                Level::Warn,
                &format!("the forced rescan's day wasn't saved ({e})"),
            ),
        }
        Ok(())
    }

    /// Writes the latch with `why` and logs the safety stop.
    async fn latch(&self, why: &str) -> Verdict {
        let key = self.config.state_key(STOPPED);
        let text = format!(
            "rpl-publisher-worker safety latch\nset_at_ms: {}\nscheduled_ms: {}\nerror: {why}\n",
            self.clock.now_ms(),
            self.scheduled_ms
        );
        match self.bucket.put(&key, text.as_bytes()).await {
            Ok(()) => {
                self.log.log(
                    Level::Error,
                    &format!(
                        "SAFETY STOP: {why}. The safety latch {key} is set: every later run does \
                         nothing until an operator has resolved the cause and deleted it"
                    ),
                );
                Verdict::Latched { written: true }
            }
            Err(e) => {
                self.log.log(
                    Level::Error,
                    &format!(
                        "SAFETY STOP: {why}. The safety latch {key} could NOT be written ({e}): \
                         the next run will try again from scratch"
                    ),
                );
                Verdict::Latched { written: false }
            }
        }
    }

    async fn failures(&self) -> u32 {
        match self.bucket.get(&self.config.state_key(FAILURES)).await {
            Ok(Some(b)) => String::from_utf8(b)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0),
            _ => 0,
        }
    }

    /// Counts a failure, and logs it (at error level from the alert threshold on).
    async fn failed(&self, why: &str) -> Verdict {
        let consecutive = self.failures().await.saturating_add(1);
        if let Err(e) = self
            .bucket
            .put(
                &self.config.state_key(FAILURES),
                consecutive.to_string().as_bytes(),
            )
            .await
        {
            self.log.log(
                Level::Warn,
                &format!("the failure count wasn't saved ({e})"),
            );
        }
        let threshold = self.config.alert_after_failures;
        if consecutive >= threshold {
            self.log.log(
                Level::Error,
                &format!(
                    "ALERT: {consecutive} consecutive failed runs (alert at {threshold}): \
                     receipted entries stay unsealed and can pass P_mmd. Last: {why}"
                ),
            );
        } else {
            self.log.log(
                Level::Warn,
                &format!("run failed ({consecutive} in a row; alert at {threshold}): {why}"),
            );
        }
        Verdict::Failed { consecutive }
    }

    /// Resets the failure count, if it isn't zero.
    async fn succeeded(&self) {
        if self.failures().await != 0
            && let Err(e) = self
                .bucket
                .put(&self.config.state_key(FAILURES), b"0")
                .await
        {
            self.log.log(
                Level::Warn,
                &format!("the failure count wasn't reset ({e})"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_forced_rescan_is_the_first_trigger_at_or_after_the_hour() {
        let day = 20_432u64;
        let at = |h: u64, m: u64| day * DAY_MS + h * HOUR_MS + m * 60_000;
        // Before the hour: never.
        assert!(!forced_full_rescan(at(2, 50), 3, None));
        assert!(!forced_full_rescan(at(2, 50), 3, Some(day - 1)));
        // At or after it, unless today's is done.
        assert!(forced_full_rescan(at(3, 0), 3, Some(day - 1)));
        assert!(forced_full_rescan(at(3, 0), 3, None));
        assert!(forced_full_rescan(at(17, 40), 3, Some(day - 3)));
        assert!(!forced_full_rescan(at(3, 10), 3, Some(day)));
        assert!(!forced_full_rescan(at(23, 50), 3, Some(day)));
        // A day in the future (a rewritten bucket) doesn't suppress it.
        assert!(forced_full_rescan(at(3, 0), 3, Some(day + 5)));
        // Hour 0: the first trigger of the day.
        assert!(forced_full_rescan(at(0, 0), 0, Some(day - 1)));
    }

    #[test]
    fn an_audit_with_nothing_to_compare_passes_and_one_with_nothing_saved_waits() {
        assert_eq!(audit(None, None), Ok(true));
        assert_eq!(audit(Some(b"garbage"), None), Ok(true));
        assert_eq!(audit(Some(b"garbage"), Some(b"also garbage")), Ok(true));
    }
}
