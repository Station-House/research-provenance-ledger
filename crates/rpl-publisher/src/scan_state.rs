//! Where the publisher keeps its seal scan's progress between runs ([`ScanStateStore`]), so that
//! a run reads only the entries appended since the last one.
//!
//! # Contract
//!
//! A store holds at most one value, opaque bytes (an `rpl-tlog`
//! [`rpl_tlog::SealScanState`], `rpl-seal-scan-state/v1`), written only by
//! [`crate::seal_once_with_state`]. [`ScanStateStore::save`] should replace it atomically: a
//! torn or partial write is read back as undecodable, which costs one full scan and nothing else.
//!
//! The store is **trusted** like the publisher's configuration: whoever can rewrite it can make a
//! resumed scan count a record a scan from leaf 0 wouldn't (a dropped counted size lets a later
//! duplicate count). Keep it where only the publisher writes it. `check-mirror`
//! ([`crate::check_mirror`]) never reads it: it scans from leaf 0, the audit for this.
//!
//! What the publisher does with it ([`crate::seal_once_with_state`]):
//!
//! - **No state, bytes that don't decode, a state for another log, another verifier or another
//!   policy, or one whose head is above the mirror's head (or with an empty mirror):** a scan
//!   from leaf 0, as without a store ([`ScanStateEvent::Discarded`] says why). The store is the
//!   publisher's own, so none of these is evidence of anything.
//! - **A load failure** (the store can't be read): the run stops,
//!   [`crate::PublishError::ScanStateUnreadable`], transient. A read error is no reason to scan
//!   from leaf 0, which on a large log one run (a Worker invocation) may not finish; the next run
//!   reads the store again.
//! - **The log's checkpoint doesn't extend the saved head** (a fork):
//!   [`crate::PublishError::ScanStateFork`], a safety stop. The saved head is a checkpoint the
//!   log signed, an earlier run verified and the mirror held, and it is at most the mirror's
//!   head, which the log's checkpoint must extend anyway: so a stale checkpoint read is a
//!   rollback against the mirror, as without state, and this stop means the saved head and the
//!   mirror's are on different branches (or the state was rewritten).
//! - **A resumed scan** reads only the entries after the saved head. The latest counted seal,
//!   if it counted before the resume, is re-verified from its entry
//!   ([`rpl_tlog::SealScanner::reverify_counted`]); if that fails, the state is discarded and the
//!   run scans from leaf 0.
//! - **Saving: only for a checkpoint the mirror holds**, from a complete scan of it with no
//!   alarm: at the mirror's head `H` once the scan of `S` has reached it clean (before any token
//!   is fetched), at `S` once a catch-up has mirrored it, at `M` once it is mirrored. Never
//!   anything past the part of a run that hit an error or an alarm: a token failure, a refused
//!   seal, an alarm in the scan of `M` or a mirror failure leaves the state at `H`. With an empty
//!   mirror nothing is saved until the first checkpoint is mirrored. A failed save is reported
//!   ([`ScanStateEvent::SaveFailed`]), not fatal: the next run scans from wherever the store is.

use core::fmt;

/// A store for the publisher's saved seal scan state. See the [module documentation](self).
#[allow(async_fn_in_trait)]
pub trait ScanStateStore {
    /// A storage error.
    type Error: fmt::Display;

    /// The saved bytes, or `None` if nothing is saved.
    ///
    /// # Errors
    ///
    /// A storage error: the run stops with [`crate::PublishError::ScanStateUnreadable`]
    /// (transient) and doesn't scan from leaf 0. Return `Ok(None)` only when nothing is saved.
    async fn load(&self) -> Result<Option<Vec<u8>>, Self::Error>;

    /// Replaces the saved bytes with `state`, atomically.
    ///
    /// # Errors
    ///
    /// A storage error (reported, not fatal).
    async fn save(&self, state: &[u8]) -> Result<(), Self::Error>;

    /// What the run did with the saved state, for the host to log. The default ignores it.
    fn event(&self, event: &ScanStateEvent) {
        let _ = event;
    }
}

/// What a run did with its saved scan state ([`ScanStateStore::event`]).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanStateEvent {
    /// The saved state wasn't used: the run scanned from leaf 0.
    Discarded {
        /// Why: nothing saved, undecodable bytes, another log, verifier or
        /// policy, a head the mirror doesn't hold, or a failed re-verification of the latest
        /// counted seal.
        reason: String,
    },
    /// The scan resumed from the saved head and read only the entries after it.
    Resumed {
        /// The saved head's size: the first entry read.
        from: u64,
        /// The checkpoint scanned to.
        to: u64,
    },
    /// The state was saved.
    Saved {
        /// The saved head's size.
        size: u64,
    },
    /// Saving failed (not fatal).
    SaveFailed {
        /// The storage error.
        error: String,
    },
}

impl fmt::Display for ScanStateEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discarded { reason } => write!(f, "scan state: not used ({reason}); full scan"),
            Self::Resumed { from, to } => write!(
                f,
                "scan state: resumed at size {from}, read entries {from}..{to}"
            ),
            Self::Saved { size } => write!(f, "scan state: saved at size {size}"),
            Self::SaveFailed { error } => write!(f, "scan state: not saved: {error}"),
        }
    }
}

/// No store: every run scans from leaf 0 and saves nothing ([`crate::seal_once`]).
#[derive(Clone, Copy, Debug, Default)]
pub struct NoScanState;

impl ScanStateStore for NoScanState {
    type Error = core::convert::Infallible;

    fn load(&self) -> impl Future<Output = Result<Option<Vec<u8>>, Self::Error>> {
        core::future::ready(Ok(None))
    }

    fn save(&self, _state: &[u8]) -> impl Future<Output = Result<(), Self::Error>> {
        core::future::ready(Ok(()))
    }
}
