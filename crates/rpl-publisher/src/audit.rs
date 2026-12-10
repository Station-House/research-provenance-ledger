//! The **rolling audit** of the publisher's saved scan state ([`audit_step`]): a scan from leaf
//! 0, spread over many runs in bounded steps, that must count exactly the seals the saved state
//! counts.
//!
//! # Why
//!
//! A resumed scan ([`crate::seal_once_with_state`]) trusts the saved state: whoever can rewrite
//! it can make a resumed scan count a record that a scan from leaf 0 wouldn't (see
//! [`crate::scan_state`]). A scan from leaf 0 re-derives the state from the log alone, but on a
//! large log one host invocation (a Worker's CPU time and subrequests) can't finish it. The
//! rolling audit does the same scan in steps, each bounded, keeping its own progress (an
//! [`AuditState`]) between them; the host keeps that progress apart from the saved scan state and
//! never lets one overwrite the other.
//!
//! # A cycle
//!
//! - **The target is pinned** when a cycle starts: the saved scan state's head (`main.head`, a
//!   checkpoint the mirror holds). The audit never chases a moving head, so a busy log can't
//!   starve it.
//! - **Each step** reads the log's current checkpoint `L` (opened under the genesis policy),
//!   proves from `L`'s tiles that `L` extends the target and the audit's own progress (a fork or
//!   a rollback is a safety stop, [`crate::PublishError::Inconsistent`] or
//!   [`crate::PublishError::Rollback`]), resumes the audit's scan against `L`, and reads on from
//!   where it stopped, at most [`AuditBounds::max_entries`] entries (ending on a 256-entry bundle
//!   boundary, so no bundle is fetched twice across steps), at most
//!   [`AuditBounds::max_seal_records`] seal records verified, and, checked at each bundle
//!   boundary, about [`AuditBounds::max_tile_fetches`] tile fetches. Every tile comes from `L`'s
//!   tree, so tiles the log has since superseded are never needed. Any alarm is a safety stop
//!   at once ([`crate::PublishError::ScanAlarms`]), not at the end of the cycle. The step's
//!   progress is the scan's state at the size it reached, its root computed from `L`'s
//!   authenticated tiles ([`rpl_tlog::tiles::TileSet::root_at`],
//!   [`rpl_tlog::SealScanner::state_at`]).
//! - **On reaching the target**, the audit proves from `L`'s tiles that `L` also extends the
//!   saved state's current head (so the two heads are prefixes of one tree, and a saved head at
//!   least as large as the target extends it), and compares: the same log, verifier and policy;
//!   the same counted seals (size and record index) below the smaller of the target's and the
//!   saved head's sizes; and, if the saved head is still the target, the same state outright. Any
//!   difference is a safety stop ([`crate::PublishError::AuditMismatch`]). The next step starts a
//!   new cycle with the saved state's head then.
//!
//! A resumed scan has exactly a scan from leaf 0's verdicts ([`rpl_tlog::SealScanner::resume`]),
//! so the comparison holds for an honest state, however the saved state's head has moved since
//! the cycle started (the counted seals below an earlier head never change).
//!
//! # What the host must do
//!
//! Keep the [`AuditState`] **apart from** the saved scan state, and authenticate both (a host
//! whose state an attacker could rewrite would let the attacker rewrite the audit's progress to
//! match a forged state). Start a cycle only from a saved scan state the host trusts. An audit
//! state that can't be read or doesn't decode is an operator alert, not a silent restart.

use core::fmt;

use rpl_tlog::{
    Checkpoint, CosignedCheckpoint, Hash, SealError, SealScanState, SealScanner, TileError,
    scan_state::scan_state_verifier,
    seal::SEAL_RECORD_MAGIC,
    tiles::{TileSet, root_tiles},
};

use crate::{
    config::{LogConfig, Options},
    error::PublishError,
    io::{Clock, Http, HttpError, HttpResponse},
    log::{LogClient, tile_error},
};

/// Entries per entry bundle (`tlog-tiles`).
const BUNDLE: u64 = 256;

/// The most tile-fetch rounds computing one root may take (each fetches a tile it proved it
/// needs and doesn't hold).
const MAX_ROOT_ROUNDS: usize = 64;

/// How much one [`audit_step`] may do. The defaults are the orchestrator's choices (SPEC
/// Appendix A, for the CTO to confirm).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditBounds {
    /// The most entries read per step: a positive multiple of 256 (one entry bundle). A step
    /// ends on a bundle boundary unless the seal-record bound cuts it short.
    pub max_entries: u64,
    /// The most seal records verified per step (each is a composite signature and up to the
    /// policy's tokens): at least 1. A hard bound: a step stops before the record past it.
    pub max_seal_records: u32,
    /// The tile fetches after which a step stops, checked at each bundle boundary (so a step
    /// can exceed it by one bundle's fetches: the bundle, its hash tiles and the root tiles of
    /// its seal records): at least 1.
    pub max_tile_fetches: u32,
}

impl Default for AuditBounds {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            max_seal_records: 64,
            max_tile_fetches: 128,
        }
    }
}

impl AuditBounds {
    /// Checks the bounds.
    ///
    /// # Errors
    ///
    /// A message naming the first bound out of range.
    pub fn check(&self) -> Result<(), String> {
        if self.max_entries == 0 || !self.max_entries.is_multiple_of(BUNDLE) {
            return Err("audit max_entries: a positive multiple of 256".into());
        }
        if self.max_seal_records == 0 {
            return Err("audit max_seal_records: at least 1".into());
        }
        if self.max_tile_fetches == 0 {
            return Err("audit max_tile_fetches: at least 1".into());
        }
        Ok(())
    }
}

/// The rolling audit's progress between steps: the cycle's pinned target, when the cycle
/// started, when a step last made progress, and the state of a scan from leaf 0 up to some size
/// at most the target's (its head's root computed from the log's authenticated tiles). A
/// complete cycle's state has its head at the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditState {
    target: Checkpoint,
    started_ms: u64,
    last_progress_ms: u64,
    scan: SealScanState,
}

/// The first line of an encoded [`AuditState`].
const AUDIT_MAGIC: &str = "rpl-publisher-audit-state/v1";

/// Why an [`AuditState`] doesn't decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditStateError(String);

impl fmt::Display for AuditStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed audit state: {}", self.0)
    }
}

impl core::error::Error for AuditStateError {}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use core::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A decimal `u64` without sign or leading zeros (`0` itself allowed).
pub(crate) fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

impl AuditState {
    /// The cycle's pinned target (the saved scan state's head when the cycle started).
    #[must_use]
    pub fn target(&self) -> &Checkpoint {
        &self.target
    }

    /// When the cycle started (the host's clock, Unix ms).
    #[must_use]
    pub fn started_ms(&self) -> u64 {
        self.started_ms
    }

    /// When a step last made progress (the host's clock, Unix ms; at least
    /// [`AuditState::started_ms`]). Every step that returns a state read at least one entry
    /// (or completed the cycle), so this is the step's time: a host alerts when it is old (the
    /// audit stalled, whatever the log's size).
    #[must_use]
    pub fn last_progress_ms(&self) -> u64 {
        self.last_progress_ms
    }

    /// The audit's scan so far (its head is the size reached).
    #[must_use]
    pub fn scan(&self) -> &SealScanState {
        &self.scan
    }

    /// Whether the cycle reached its target (the next step starts a new one).
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.scan.head() == &self.target
    }

    /// The encoding: `rpl-publisher-audit-state/v1`, the target's size, its root (hex), the
    /// cycle's start and the last progress (decimal ms), one line each, then the scan's
    /// `rpl-seal-scan-state/v1`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!(
            "{AUDIT_MAGIC}\n{}\n{}\n{}\n{}\n",
            self.target.size,
            hex(&self.target.root.0),
            self.started_ms,
            self.last_progress_ms
        )
        .into_bytes();
        out.extend_from_slice(&self.scan.to_bytes());
        out
    }

    /// Decodes [`AuditState::to_bytes`]'s encoding, strictly: the scan's head is at most the
    /// target, and equal to it at the target's size; the last progress is no earlier than the
    /// start.
    ///
    /// # Errors
    ///
    /// [`AuditStateError`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuditStateError> {
        let bad = |why: &str| AuditStateError(why.to_owned());
        let mut rest = bytes;
        let mut line = || -> Result<&str, AuditStateError> {
            let i = rest
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| bad("truncated"))?;
            let l = core::str::from_utf8(&rest[..i]).map_err(|_| bad("not UTF-8"))?;
            rest = &rest[i + 1..];
            Ok(l)
        };
        if line()? != AUDIT_MAGIC {
            return Err(bad("magic"));
        }
        let size = parse_u64(line()?).ok_or_else(|| bad("target size"))?;
        let root = unhex32(line()?).ok_or_else(|| bad("target root"))?;
        let started_ms = parse_u64(line()?).ok_or_else(|| bad("start"))?;
        let last_progress_ms = parse_u64(line()?)
            .filter(|t| *t >= started_ms)
            .ok_or_else(|| bad("last progress"))?;
        let scan = SealScanState::from_bytes(rest).map_err(|e| AuditStateError(e.to_string()))?;
        let target = Checkpoint {
            origin: scan.head().origin.clone(),
            size,
            root: Hash(root),
        };
        if scan.head().size > size || (scan.head().size == size && scan.head() != &target) {
            return Err(bad("the scan is past its target"));
        }
        Ok(Self {
            target,
            started_ms,
            last_progress_ms,
            scan,
        })
    }
}

/// One [`audit_step`]'s input besides the I/O.
#[derive(Clone, Copy, Debug)]
pub struct AuditStep<'s> {
    /// The publisher's saved scan state, as the host holds it now (authenticated).
    pub main: &'s SealScanState,
    /// The last step's progress (authenticated), `None` before the first.
    pub progress: Option<&'s AuditState>,
    /// The host's clock (Unix ms): stamps a new cycle, and the progress this step makes.
    pub now_ms: u64,
    /// The step's bounds.
    pub bounds: AuditBounds,
}

/// What one [`audit_step`] did.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The step read entries `from..to` and the cycle goes on: save `state` (apart from the
    /// saved scan state).
    Progress {
        /// The progress to save.
        state: AuditState,
        /// The first entry read.
        from: u64,
        /// The size reached.
        to: u64,
        /// Seal records verified.
        seal_records: u32,
        /// Tile fetches.
        tile_fetches: u32,
        /// Why a new cycle started at this step, if one did (`None`: the saved progress went
        /// on).
        restarted: Option<String>,
    },
    /// The cycle reached its target and agrees with the saved scan state: save `state` (the
    /// next step starts a new cycle).
    Completed {
        /// The complete cycle's state.
        state: AuditState,
        /// The first entry this step read.
        from: u64,
        /// Seal records verified in this step.
        seal_records: u32,
        /// Tile fetches in this step.
        tile_fetches: u32,
        /// Counted seals below the target.
        counted: usize,
    },
    /// Nothing to audit yet: the saved scan state is of another log, verifier or policy (the
    /// next run replaces it) or is empty.
    Waiting {
        /// Why.
        reason: String,
    },
}

/// `Http` that counts the `GET`s (tile fetches and checkpoint reads) it passes on.
struct Counting<'h, H> {
    inner: &'h H,
    gets: core::cell::Cell<u32>,
}

impl<H: Http> Http for Counting<'_, H> {
    async fn get(&self, url: &str, max_len: usize) -> Result<HttpResponse, HttpError> {
        self.gets.set(self.gets.get().saturating_add(1));
        self.inner.get(url, max_len).await
    }

    async fn post(
        &self,
        url: &str,
        content_type: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        max_len: usize,
    ) -> Result<HttpResponse, HttpError> {
        self.inner
            .post(url, content_type, headers, body, max_len)
            .await
    }
}

/// Whether `state` is this policy's, this verifier's and this log's.
fn usable(log: &LogConfig, state: &SealScanState) -> Result<(), String> {
    let policy = log.policy();
    if state.binding() != policy.binding() {
        return Err("it is another log's".into());
    }
    if state.verifier() != scan_state_verifier() {
        return Err(format!("it was reached by {}", state.verifier()));
    }
    if state.policy() != policy.policy_digest() {
        return Err("it was reached under another policy".into());
    }
    Ok(())
}

/// The counted seals (size, record index) of `state` with a record below `bound`.
fn counted_below(state: &SealScanState, bound: u64) -> Vec<(u64, u64)> {
    state
        .counted_at()
        .iter()
        .filter(|(_, leaf)| **leaf < bound)
        .map(|(size, leaf)| (*size, *leaf))
        .collect()
}

/// One step of the rolling audit (see the [module documentation](self)) of `step.main`, the
/// publisher's saved scan state as the host holds it now, from `step.progress` (the last step's
/// state, `None` before the first), within `step.bounds`.
///
/// A new cycle starts (target: `main`'s head, stamped `step.now_ms`) when there is no
/// progress, when it is complete, or when it is another log's, verifier's or policy's (a new
/// verifier must rescan); the outcome says why.
///
/// # Errors
///
/// [`PublishError`]: a safety error ([`ErrorClass::Safety`](crate::ErrorClass::Safety)) for a
/// rollback or fork against the target or the audit's progress, a scan alarm, or a mismatch
/// with `main` at the end of the cycle ([`PublishError::AuditMismatch`]); a transient one for a
/// read failure or a tile that doesn't authenticate; [`PublishError::Config`] or
/// [`PublishError::ScanFailed`] for options or bounds out of range.
pub async fn audit_step<H: Http, C: Clock>(
    log_config: &LogConfig,
    options: &Options,
    http: &H,
    clock: &C,
    step: AuditStep<'_>,
) -> Result<AuditOutcome, PublishError> {
    let AuditStep {
        main,
        progress,
        now_ms,
        bounds,
    } = step;
    options.check()?;
    bounds.check().map_err(PublishError::ScanFailed)?;
    if let Err(reason) = usable(log_config, main) {
        return Ok(AuditOutcome::Waiting {
            reason: format!("the saved scan state can't be audited: {reason}"),
        });
    }
    if main.head().size == 0 {
        return Ok(AuditOutcome::Waiting {
            reason: "the saved scan state is empty".into(),
        });
    }
    let (restart, target, started_ms, saved) = cycle(log_config, main, progress, now_ms);

    let counting = Counting {
        inner: http,
        gets: core::cell::Cell::new(0),
    };
    let log = LogClient::new(log_config, options, &counting, clock);
    let mut tiles = TileSet::default();
    let l = log.checkpoint().await?;
    let l_cp = l.checkpoint().clone();
    // The pinned target must still be a prefix of the log: a rollback or a fork stops at once.
    let proof_t_l = log.prove_extends(&target, &l_cp, &mut tiles).await?;
    let mut scan = match saved {
        None => SealScanner::new(log.policy(), &l).map_err(PublishError::Scan)?,
        Some(state) => {
            let proof = log.prove_extends(state.head(), &l_cp, &mut tiles).await?;
            SealScanner::resume(log.policy(), state, &l, &proof).map_err(|e| match e {
                SealError::ResumeInconsistent { saved, new } => {
                    PublishError::Inconsistent { old: saved, new }
                }
                e => PublishError::Scan(e),
            })?
        }
    };
    let from = scan.observed();
    let (to, seal_records) = read_bounded(
        &log,
        &mut scan,
        &l,
        from,
        target.size,
        &bounds,
        &counting,
        &mut tiles,
    )
    .await?;
    if !scan.alarms().is_empty() {
        return Err(PublishError::ScanAlarms(scan.alarms().to_vec()));
    }

    // `read_bounded` reads at least one entry below the target: this step made progress.
    let last_progress_ms = now_ms.max(started_ms);
    if to < target.size {
        let state = state_at(&log, &scan, &l_cp, to, &mut tiles).await?;
        return Ok(AuditOutcome::Progress {
            state: AuditState {
                target,
                started_ms,
                last_progress_ms,
                scan: state,
            },
            from,
            to,
            seal_records,
            tile_fetches: counting.gets.get(),
            restarted: restart,
        });
    }

    // The target: the audit's state there, against the saved state as it is now.
    let state = scan
        .state_at(&target, &proof_t_l)
        .map_err(PublishError::Scan)?;
    // Both heads must be prefixes of the log (so of one tree).
    log.prove_extends(main.head(), &l_cp, &mut tiles).await?;
    compare(&state, main)?;
    let counted = state.counted_at().len();
    Ok(AuditOutcome::Completed {
        state: AuditState {
            target,
            started_ms,
            last_progress_ms,
            scan: state,
        },
        from,
        seal_records,
        tile_fetches: counting.gets.get(),
        counted,
    })
}

/// The cycle a step works on: `progress`'s, or a new one (with why) pinned at `main`'s head.
fn cycle<'p>(
    log_config: &LogConfig,
    main: &SealScanState,
    progress: Option<&'p AuditState>,
    now_ms: u64,
) -> (Option<String>, Checkpoint, u64, Option<&'p SealScanState>) {
    let restart = match progress {
        None => Some("no audit in progress".to_owned()),
        Some(p) if p.is_complete() => Some(format!(
            "the last cycle completed at size {}",
            p.target.size
        )),
        Some(p) => usable(log_config, &p.scan)
            .err()
            .map(|r| format!("the audit's progress can't be resumed: {r}")),
    };
    match (restart, progress) {
        (None, Some(p)) => (None, p.target.clone(), p.started_ms, Some(&p.scan)),
        (restart, _) => (restart, main.head().clone(), now_ms, None),
    }
}

/// The end of a cycle: the audit's state at its target against the saved state `main`.
fn compare(audit: &SealScanState, main: &SealScanState) -> Result<(), PublishError> {
    let mismatch = |why: String| Err(PublishError::AuditMismatch(why));
    if audit.binding() != main.binding()
        || audit.verifier() != main.verifier()
        || audit.policy() != main.policy()
    {
        return mismatch("another log, verifier or policy than the audit's".into());
    }
    let (t, m) = (audit.head(), main.head());
    let bound = t.size.min(m.size);
    let (full, saved) = (counted_below(audit, bound), counted_below(main, bound));
    if full != saved {
        let first = saved
            .iter()
            .zip(&full)
            .position(|(a, b)| a != b)
            .unwrap_or(saved.len().min(full.len()));
        return mismatch(format!(
            "the saved scan state counts {} seal(s) with a record below size {bound}, a scan \
             from leaf 0 {}; they first differ at the {}th: saved {:?}, scan from leaf 0 {:?} \
             (size, record index)",
            saved.len(),
            full.len(),
            first + 1,
            saved.get(first),
            full.get(first),
        ));
    }
    if t.size == m.size && audit != main {
        return mismatch(format!(
            "at the target (size {}), the saved state isn't the state of a scan from leaf 0 (its \
             root or floor differs)",
            t.size
        ));
    }
    Ok(())
}

/// Reads `scan` (against `l`) on from `from`, towards `target`, within `bounds`: returns the
/// size reached (above `from` unless `from` is `target`) and the seal records verified.
#[allow(clippy::too_many_arguments)] // one step's context, all borrowed
async fn read_bounded<'a, H: Http, C: Clock>(
    log: &LogClient<'a, Counting<'_, H>, C>,
    scan: &mut SealScanner<'a>,
    l: &CosignedCheckpoint,
    from: u64,
    target: u64,
    bounds: &AuditBounds,
    counting: &Counting<'_, H>,
    tiles: &mut TileSet,
) -> Result<(u64, u32), PublishError> {
    // Saturating: a library caller's `max_entries` may be any multiple of 256, up to the top.
    let end_cap = target.min(((from / BUNDLE) * BUNDLE).saturating_add(bounds.max_entries));
    let (mut at, mut records) = (from, 0u32);
    while at < end_cap {
        if at > from
            && (records >= bounds.max_seal_records
                || counting.gets.get() >= bounds.max_tile_fetches)
        {
            break;
        }
        let bundle_end = end_cap.min((at / BUNDLE + 1).saturating_mul(BUNDLE));
        let entries = log.entries(l.checkpoint(), at..bundle_end, tiles).await?;
        let mut stop = bundle_end;
        for (index, entry) in (at..).zip(&entries) {
            if index > 0 && entry.starts_with(SEAL_RECORD_MAGIC) {
                if records == bounds.max_seal_records {
                    stop = index;
                    break;
                }
                records += 1;
            }
        }
        log.scan_to(scan, stop, tiles).await?;
        // An alarm stops the step at once (the caller stops the run).
        if !scan.alarms().is_empty() {
            return Ok((stop, records));
        }
        at = stop;
        if stop < bundle_end {
            break;
        }
    }
    Ok((at, records))
}

/// The state of `scan` (against `l`, read up to `size`) at the earlier checkpoint of size `size`,
/// whose root is computed from `l`'s authenticated tiles.
async fn state_at<H: Http, C: Clock>(
    log: &LogClient<'_, H, C>,
    scan: &SealScanner<'_>,
    l: &Checkpoint,
    size: u64,
    tiles: &mut TileSet,
) -> Result<SealScanState, PublishError> {
    let root = root_at(log, l, size, tiles).await?;
    let at = Checkpoint {
        origin: l.origin.clone(),
        size,
        root,
    };
    let proof = log.prove_extends(&at, l, tiles).await?;
    scan.state_at(&at, &proof).map_err(PublishError::Scan)
}

/// The root of the first `size` entries of `l`'s tree, from its tiles (fetched as needed),
/// each checked against `l`'s signed root.
async fn root_at<H: Http, C: Clock>(
    log: &LogClient<'_, H, C>,
    l: &Checkpoint,
    size: u64,
    tiles: &mut TileSet,
) -> Result<Hash, PublishError> {
    log.fetch_tiles(
        tiles,
        root_tiles(size, l.size).map_err(PublishError::Tiles)?,
    )
    .await?;
    for _ in 0..MAX_ROOT_ROUNDS {
        match tiles.root_at(l, size) {
            Ok(root) => return Ok(root),
            Err(TileError::MissingTile(path)) if !tiles.contains(&path) => {
                log.fetch_tiles(tiles, vec![path]).await?;
            }
            Err(e) => return Err(tile_error(e)),
        }
    }
    Err(PublishError::ScanFailed("too many tile rounds".into()))
}
