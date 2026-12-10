//! One Cron Trigger: the safety latch, the mirror's history proven from its verified commit, one
//! `rpl_publisher::seal_once_with_state`, one step of the rolling audit, and what the run leaves
//! in the state bucket.
//!
//! Host-agnostic like the core: the bucket ([`Bucket`]), the log lines ([`Logger`]) and the I/O
//! are traits, so the unit tests run it natively.
//!
//! # The state bucket
//!
//! A dedicated R2 bucket (the `publisher_state` binding; never the log's public tile bucket),
//! every key under the configured `state_prefix`:
//!
//! | Key | Holds | Authenticated | Written |
//! |---|---|---|---|
//! | `scan-state` | the seal scan's saved state (`rpl-seal-scan-state/v1`) | yes | by the core ([`BucketScanState`]) |
//! | `audit-scan-state` | the rolling audit's progress (`rpl-publisher-audit-state/v1`) | yes | after each audit step |
//! | `mirror-tip` | the mirror's verified commit and its head's size | yes | after a run that moved it |
//! | `stopped` | **the safety latch**: when set, why | no | on a safety stop |
//! | `consecutive-failures` | failed runs in a row (decimal) | no | on each failure, and reset on success |
//!
//! **Authentication.** Every object the Worker trusts from the bucket carries an HMAC-SHA256
//! tag under the Worker secret `STATE_HMAC_KEY`, domain-separated by its full key, verified in
//! constant time before use (`rpl_publisher::worker_state`). An object whose tag doesn't verify is
//! **evidence of tampering**: a safety stop, never a reason to discard it. This closes forgery by
//! whoever can write the bucket without the key (a leaked R2 token, a misconfigured binding); it
//! doesn't close replay or deletion (an older object the Worker wrote is still true of a prefix of
//! the log: a replay costs work, never a wrong verdict), nor a Cloudflare account compromise,
//! which holds the key with every other secret (SPEC §21). The latch needs no tag: deleting it is
//! the operator's action, and forging it only stops the Worker; nor does the failure count, which
//! only pages.
//!
//! A state that **can't be read** (an R2 error) is never a reason to start over: the run stops
//! there, counted as a failure, and the next trigger reads again. Only an absent object means
//! "nothing saved".
//!
//! # The safety latch
//!
//! A run that stops with a **safety** error writes `stopped` with the error and logs at error
//! level: a `rpl_publisher::ErrorClass::Safety` error from the core (a fork, a rollback, a scan
//! alarm, a seal record that doesn't count, a head copy no publish wrote, a log that doesn't
//! extend the saved scan's head), a mirror history the publisher couldn't have written
//! (`crate::github`: a deletion, a modified entry, another path, a merge, too long a chain, a
//! copy that isn't the largest entry), a non-empty mirror with no verified commit, a state object
//! that fails its tag, or a rolling audit that disagrees with the saved state or meets a fork or
//! an alarm. Every later trigger reads `stopped` first and, while it exists, does nothing but log
//! at error level: no request to the log, an authority or GitHub. Only an operator clears it (the
//! runbook is in the README). If `stopped` can't be read, the run doesn't start either.
//!
//! Any other failure (transient, refused, mirror, configuration, a state object that can't be
//! read or written) is logged at warning level and counted in `consecutive-failures`; the next
//! trigger retries. At `alert_after_failures` in a row the line is at error level.
//!
//! **The operator alert:** page on **any error-level line** from this Worker. They are exactly:
//! a safety stop (`SAFETY STOP`), a run refused by the latch (`STOPPED`), `alert_after_failures`
//! or more consecutive failures (`ALERT: N consecutive failed runs`; with `P_seal` = 10 min and
//! `P_mmd` = 60 min, 3 failures leave about half of `P_mmd` to act), an unreadable state bucket
//! (`ALERT: the state bucket`), an audit state that can't be read or doesn't decode (`ALERT: the
//! rolling audit`), no audit progress for `audit.stall_alert_hours` (`ALERT: the rolling audit
//! has made no progress`), and an audit cycle past its budget, [`cycle_budget_hours`], which
//! scales with the log (`ALERT: the rolling audit's cycle`).
//!
//! **Overlapping triggers** (a run longer than `P_seal`) are safe: the mirror's compare-and-swap
//! lets one publish win (the other fails with `HeadMoved` or `TipMoved`, counted as a failure),
//! either run saves only a scan state for a checkpoint the mirror holds, and a verified commit
//! saved by the slower run is an ancestor the next run walks from.
//!
//! # The rolling audit
//!
//! After every successful run, one step of `rpl_publisher::audit_step` (a scan from leaf 0 in
//! bounded steps, `audit` in the config) audits the saved scan state: the cycle's target is the
//! saved state's head when the cycle starts; every step proves the log extends the target and
//! the audit's progress, and at the target the counted seals below it must equal the saved
//! state's. Its progress is kept in `audit-scan-state`, never in `scan-state`, and authenticated
//! like it, so whoever can write the bucket without the key can't make the audit agree with a
//! forged state. It replaces a daily single-shot rescan, which one invocation can't finish on a
//! large log.

use core::{cell::RefCell, fmt::Write as _};

use rpl_publisher::{
    AuditOutcome, AuditState, AuditStep, Clock, Entropy, ErrorClass, Http, PublishError,
    PublisherConfig, ScanStateEvent, ScanStateStore, SealOutcome, SealSummary, audit_step,
    seal_once_with_state,
    worker_state::{self, MirrorTip, StateKey, open_object, seal_object},
};
use rpl_tlog::SealScanState;

use crate::{
    config::{AuditConfig, Config},
    github::{GitHubHttp, GitHubMirror},
};

/// The saved scan state's key.
pub const SCAN_STATE: &str = worker_state::SCAN_STATE;
/// The rolling audit's progress's key.
pub const AUDIT_STATE: &str = worker_state::AUDIT_STATE;
/// The mirror's verified commit's key.
pub const MIRROR_TIP: &str = worker_state::MIRROR_TIP;
/// The safety latch's key.
pub const STOPPED: &str = "stopped";
/// The consecutive failures' key.
pub const FAILURES: &str = "consecutive-failures";

/// The most characters of the latch's text a `STOPPED` line quotes.
const MAX_LATCH_QUOTE: usize = 512;

const HOUR_MS: u64 = 3_600_000;

/// The interval between triggers, so between rolling-audit steps: `P_seal`, the Cron Trigger
/// `*/10 * * * *` (`wrangler.jsonc`). Only the cycle budget's estimate uses it.
pub const STEP_INTERVAL_MS: u64 = 10 * 60_000;

/// The slack on a cycle's expected duration before its budget pages ([`cycle_budget_hours`]):
/// a cycle may take twice the steps its size needs (steps cut short by the tile-fetch bound, a
/// seal record cutting a bundle, runs that failed) before it is late.
pub const CYCLE_BUDGET_FACTOR: u64 = 2;

/// A rolling-audit cycle's budget in hours, for a target of `target_size` entries of which
/// `seals` are counted seal records (the saved state's, below the target):
/// `max(audit.alert_after_hours, CYCLE_BUDGET_FACTOR × expected)`, where `expected` is the
/// steps the cycle needs at least (`target_size / max_entries` or `seals / max_seal_records`,
/// rounded up, whichever is more) times [`STEP_INTERVAL_MS`], in whole hours rounded up. A
/// fixed budget would page forever on a log grown past it; this one grows with the log.
#[must_use]
pub fn cycle_budget_hours(audit: &AuditConfig, target_size: u64, seals: u64) -> u64 {
    let steps = target_size
        .div_ceil(audit.max_entries.max(1))
        .max(seals.div_ceil(u64::from(audit.max_seal_records.max(1))));
    let expected = steps.saturating_mul(STEP_INTERVAL_MS).div_ceil(HOUR_MS);
    u64::from(audit.alert_after_hours).max(CYCLE_BUDGET_FACTOR.saturating_mul(expected))
}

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

/// Why an authenticated state object couldn't be used.
enum StateError {
    /// The bucket couldn't be read: retry, never start over.
    Unreadable(String),
    /// The tag doesn't verify, or the authenticated payload doesn't decode: a safety stop.
    Tampered(String),
}

/// The core's [`ScanStateStore`] over the bucket's `scan-state`: loads the payload the trigger
/// read and authenticated before the run (so a read error or a bad tag never reaches the core
/// as "nothing saved"), and saves with a fresh tag.
pub struct BucketScanState<'a, B, L> {
    bucket: &'a B,
    key: String,
    log: &'a L,
    state_key: &'a StateKey,
    loaded: Option<Vec<u8>>,
    current: RefCell<Option<Vec<u8>>>,
}

impl<'a, B: Bucket, L: Logger> BucketScanState<'a, B, L> {
    /// The state at `key` in `bucket`, whose authenticated payload `loaded` was read before the
    /// run.
    pub fn new(
        bucket: &'a B,
        key: String,
        log: &'a L,
        state_key: &'a StateKey,
        loaded: Option<Vec<u8>>,
    ) -> Self {
        Self {
            bucket,
            key,
            log,
            state_key,
            current: RefCell::new(loaded.clone()),
            loaded,
        }
    }

    /// The state the bucket holds now: the last saved in this run, else the one loaded.
    pub fn current(&self) -> Option<Vec<u8>> {
        self.current.borrow().clone()
    }
}

impl<B: Bucket, L: Logger> ScanStateStore for BucketScanState<'_, B, L> {
    type Error = String;

    fn load(&self) -> impl Future<Output = Result<Option<Vec<u8>>, String>> {
        core::future::ready(Ok(self.loaded.clone()))
    }

    async fn save(&self, state: &[u8]) -> Result<(), String> {
        self.bucket
            .put(&self.key, &seal_object(self.state_key, &self.key, state))
            .await?;
        *self.current.borrow_mut() = Some(state.to_vec());
        Ok(())
    }

    fn event(&self, event: &ScanStateEvent) {
        let level = match event {
            ScanStateEvent::SaveFailed { .. } => Level::Warn,
            _ => Level::Info,
        };
        self.log.log(level, &event.to_string());
    }
}

/// What a trigger did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The safety latch is set: nothing ran.
    Stopped,
    /// The state bucket couldn't be read: nothing ran.
    NoState,
    /// The run completed (sealed, caught up or idle), and the audit took its step (or had
    /// nothing to do, or failed without evidence, which the next trigger retries).
    Done,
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

/// The publisher's configuration, the mirror and the state key, for one trigger.
pub struct Setup<G> {
    /// The publisher's configuration (with `SEAL_TOKEN`).
    pub publisher: PublisherConfig,
    /// The mirror (with `GITHUB_TOKEN`).
    pub mirror: GitHubMirror<G>,
    /// The state objects' key (`STATE_HMAC_KEY`).
    pub state_key: StateKey,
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

/// An audit step's outcome: the progress to save, if any, and the log line.
fn audit_line(outcome: AuditOutcome, scheduled_ms: u64) -> (Option<AuditState>, String) {
    match outcome {
        AuditOutcome::Progress {
            state,
            from,
            to,
            seal_records,
            tile_fetches,
            restarted,
        } => {
            let line = format!(
                "audit: read entries {from}..{to} of the cycle to size {} ({seal_records} seal \
                 record(s), {tile_fetches} fetch(es)){}",
                state.target().size,
                restarted.map_or_else(String::new, |r| format!("; a new cycle: {r}"))
            );
            (Some(state), line)
        }
        AuditOutcome::Completed {
            state,
            from,
            seal_records,
            tile_fetches,
            counted,
        } => {
            let line = format!(
                "audit: cycle complete at size {}: a scan from leaf 0 counts the saved state's \
                 {counted} seal(s) (this step read {from}..{}, {seal_records} seal record(s), \
                 {tile_fetches} fetch(es); the cycle took {} hours)",
                state.target().size,
                state.target().size,
                scheduled_ms.saturating_sub(state.started_ms()) / HOUR_MS
            );
            (Some(state), line)
        }
        AuditOutcome::Waiting { reason } => (None, format!("audit: waiting: {reason}")),
        other => (None, format!("audit: {other:?}")),
    }
}

/// One trigger's context.
pub struct Trigger<'a, B, H, C, E, L> {
    /// The Worker's configuration (keys, the audit, the alert threshold).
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
    /// Runs the trigger with `setup` (the publisher's configuration, the mirror and the state
    /// key, or why they couldn't be built, for example a missing secret).
    pub async fn run<G: GitHubHttp>(&self, setup: Result<Setup<G>, String>) -> Verdict {
        if let Some(stop) = self.check_latch().await {
            return stop;
        }
        let Setup {
            publisher,
            mirror,
            state_key,
        } = match setup {
            Ok(s) => s,
            Err(e) => return self.failed(&format!("Config: {e}")).await,
        };

        // The mirror's history, from the verified commit the last run saved.
        let saved_tip = match self.read_state(&state_key, MIRROR_TIP).await {
            Ok(None) => None,
            Ok(Some(bytes)) => match MirrorTip::from_bytes(&bytes) {
                Ok(t) => Some(t),
                Err(e) => {
                    return self
                        .latch(&format!(
                            "the state object {MIRROR_TIP} is authenticated but doesn't decode \
                             ({e})"
                        ))
                        .await;
                }
            },
            Err(e) => return self.state_error(e).await,
        };
        if let Err(e) = mirror
            .verify_tip(saved_tip.as_ref(), publisher.log().policy())
            .await
        {
            return if e.is_safety() {
                self.latch(&format!("Safety: {e}")).await
            } else {
                self.failed(&format!("Mirror: {e}")).await
            };
        }

        // The saved scan state, authenticated, for the core.
        let loaded = match self.read_state(&state_key, SCAN_STATE).await {
            Ok(l) => l,
            Err(e) => return self.state_error(e).await,
        };
        let store = BucketScanState::new(
            self.bucket,
            self.config.state_key(SCAN_STATE),
            self.log,
            &state_key,
            loaded,
        );
        let result = seal_once_with_state(
            &publisher,
            self.http,
            &mirror,
            &store,
            self.clock,
            self.entropy,
        )
        .await;

        // A safety error, or evidence the mirror found that the core classed as a mirror fault.
        let safety = match &result {
            Err(e) if e.class() == ErrorClass::Safety => Some(failure_line(e)),
            _ => mirror.safety_fault().map(|f| format!("Safety: {f}")),
        };
        if let Some(why) = safety {
            return self.latch(&why).await;
        }
        let tip_saved = self.save_tip(&state_key, &mirror, saved_tip.as_ref()).await;
        let outcome = match result {
            Ok(o) => o,
            Err(e) => return self.failed(&failure_line(&e)).await,
        };
        self.log.log(Level::Info, &summary(&outcome));

        if let Some(why) = self.audit(&publisher, &state_key, &store).await {
            return self.latch(&why).await;
        }
        if let Err(e) = tip_saved {
            return self
                .failed(&format!(
                    "the mirror's verified commit couldn't be saved ({e}): the next run walks \
                     from the last one saved"
                ))
                .await;
        }
        self.succeeded().await;
        Verdict::Done
    }

    /// The authenticated payload of `name`, `None` if absent.
    async fn read_state(
        &self,
        state_key: &StateKey,
        name: &str,
    ) -> Result<Option<Vec<u8>>, StateError> {
        let key = self.config.state_key(name);
        let Some(bytes) = self
            .bucket
            .get(&key)
            .await
            .map_err(|e| StateError::Unreadable(format!("{key}: {e}")))?
        else {
            return Ok(None);
        };
        open_object(state_key, &key, &bytes)
            .map(|p| Some(p.to_vec()))
            .map_err(|e| {
                StateError::Tampered(format!(
                    "the state object {key} fails its authentication ({e}): it was written \
                     without STATE_HMAC_KEY (tampering), or the key changed"
                ))
            })
    }

    /// A state object that couldn't be used: a failure to retry, or a safety stop.
    async fn state_error(&self, e: StateError) -> Verdict {
        match e {
            StateError::Unreadable(e) => {
                self.failed(&format!(
                    "Transient: the state bucket can't be read ({e}): not running rather than \
                     starting over"
                ))
                .await
            }
            StateError::Tampered(e) => self.latch(&format!("Safety: {e}")).await,
        }
    }

    /// Writes `payload` at `name`, authenticated.
    async fn put_state(
        &self,
        state_key: &StateKey,
        name: &str,
        payload: &[u8],
    ) -> Result<(), String> {
        let key = self.config.state_key(name);
        self.bucket
            .put(&key, &seal_object(state_key, &key, payload))
            .await
    }

    /// Saves the mirror's verified commit if it moved.
    async fn save_tip<G: GitHubHttp>(
        &self,
        state_key: &StateKey,
        mirror: &GitHubMirror<G>,
        saved: Option<&MirrorTip>,
    ) -> Result<(), String> {
        match mirror.verified_tip() {
            Some(tip) if Some(&tip) != saved => {
                self.put_state(state_key, MIRROR_TIP, &tip.to_bytes()).await
            }
            _ => Ok(()),
        }
    }

    /// One step of the rolling audit of the saved scan state. Returns why to latch, if it must.
    async fn audit<B2: Bucket, L2: Logger>(
        &self,
        publisher: &PublisherConfig,
        state_key: &StateKey,
        store: &BucketScanState<'_, B2, L2>,
    ) -> Option<String> {
        let Some(main) = store
            .current()
            .and_then(|b| SealScanState::from_bytes(&b).ok())
        else {
            self.log
                .log(Level::Info, "audit: no saved scan state to audit yet");
            return None;
        };
        let progress = match self.read_state(state_key, AUDIT_STATE).await {
            Ok(None) => None,
            Ok(Some(bytes)) => match AuditState::from_bytes(&bytes) {
                Ok(p) => Some(p),
                Err(e) => {
                    self.log.log(
                        Level::Error,
                        &format!(
                            "ALERT: the rolling audit's state is authenticated but doesn't decode \
                             ({e}): starting a new cycle"
                        ),
                    );
                    None
                }
            },
            Err(StateError::Unreadable(e)) => {
                self.log.log(
                    Level::Error,
                    &format!(
                        "ALERT: the rolling audit's state can't be read ({e}): no audit step this \
                         run"
                    ),
                );
                return None;
            }
            Err(StateError::Tampered(e)) => return Some(format!("Safety: {e}")),
        };
        let step = AuditStep {
            main: &main,
            progress: progress.as_ref(),
            now_ms: self.scheduled_ms,
            bounds: self.config.audit.bounds(),
        };
        let outcome = match audit_step(
            publisher.log(),
            publisher.options(),
            self.http,
            self.clock,
            step,
        )
        .await
        {
            Ok(o) => Some(o),
            Err(e) if e.class() == ErrorClass::Safety => {
                return Some(format!("the rolling audit: {}", failure_line(&e)));
            }
            Err(e) => {
                self.log.log(
                    Level::Warn,
                    &format!(
                        "audit: the step failed ({}); the next trigger retries",
                        failure_line(&e)
                    ),
                );
                None
            }
        };
        // The progress as saved now: this step's if it was saved, else the last one.
        let mut saved = progress;
        if let Some(outcome) = outcome {
            let (state, line) = audit_line(outcome, self.scheduled_ms);
            self.log.log(Level::Info, &line);
            if let Some(state) = state {
                match self
                    .put_state(state_key, AUDIT_STATE, &state.to_bytes())
                    .await
                {
                    Ok(()) => saved = Some(state),
                    Err(e) => self.log.log(
                        Level::Warn,
                        &format!("audit: its progress wasn't saved ({e}); the next step redoes it"),
                    ),
                }
            }
        }
        if let Some(p) = &saved {
            self.audit_alerts(p, &main);
        }
        None
    }

    /// The rolling audit's two alerts on the progress as saved: no step has made progress for
    /// `audit.stall_alert_hours` (the stall timer), or the cycle has run past its budget
    /// ([`cycle_budget_hours`], which scales with the target's size).
    fn audit_alerts(&self, p: &AuditState, main: &SealScanState) {
        let audit = &self.config.audit;
        let idle = self.scheduled_ms.saturating_sub(p.last_progress_ms()) / HOUR_MS;
        if idle >= u64::from(audit.stall_alert_hours) {
            self.log.log(
                Level::Error,
                &format!(
                    "ALERT: the rolling audit has made no progress for {idle} hours \
                     (audit.stall_alert_hours {}): the cycle to size {} is at size {}",
                    audit.stall_alert_hours,
                    p.target().size,
                    p.scan().head().size
                ),
            );
        }
        if !p.is_complete() {
            let target = p.target().size;
            let seals = main
                .counted_at()
                .values()
                .filter(|leaf| **leaf < target)
                .count();
            let budget = cycle_budget_hours(audit, target, seals as u64);
            let hours = self.scheduled_ms.saturating_sub(p.started_ms()) / HOUR_MS;
            if hours >= budget {
                self.log.log(
                    Level::Error,
                    &format!(
                        "ALERT: the rolling audit's cycle to size {target} started {hours} hours \
                         ago and hasn't completed (at size {}): its budget is {budget} hours",
                        p.scan().head().size
                    ),
                );
            }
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
                let text: String = String::from_utf8_lossy(&latch)
                    .trim_end()
                    .replace('\n', "; ")
                    .chars()
                    .take(MAX_LATCH_QUOTE)
                    .collect();
                self.log.log(
                    Level::Error,
                    &format!(
                        "STOPPED: the safety latch {key} is set; nothing runs until an \
                         operator has resolved the cause and deleted it. It says: {text}"
                    ),
                );
                Some(Verdict::Stopped)
            }
            Ok(None) => None,
        }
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
                         the next run checks everything again and stops the same way"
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
