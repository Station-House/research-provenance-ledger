//! `POST /seal`: appending one seal record (SPEC §7.2, D57), and `POST /seal/nudge`: appending
//! one seal nudge when the log is stuck at the seal floor; independent of the Workers runtime so
//! they can be tested natively. The Sequencer Durable Object runs [`Sealer::seal`] and
//! [`Sealer::nudge`] over its R2 bucket, its Durable Object storage and its own pool.
//!
//! # What is checked before anything is appended
//!
//! Every failure means no append (and nothing signed):
//!
//! 1. no other seal is in progress in this Durable Object, and no earlier seal record is still
//!    waiting in the pool for its sequencing round ([`SealGate`]);
//! 2. the genesis is in the timestamp-authority phase;
//! 3. the body is a well-formed `rpl-seal-request/v1` (`rpl_tlog::seal`);
//! 4. `size(S)` is above the persisted **seal floor** (the size of the last seal record this
//!    log appended); the `409` for `size(S) ≤ floor` names the floor ([`Refusal::floor`], the
//!    `rpl-seal-floor` response header), so the operator can tell it from the gate's `409`;
//! 5. `S` names the log's origin, `0 < size(S) ≤` the log's current size, and `S`'s root is the
//!    log's own root at `size(S)`, computed from the hash tiles the log has written and
//!    authenticated against the log's current checkpoint (never taken from the request);
//! 6. every token is valid over `S` under the genesis's authorities, no authority appears twice,
//!    at most `|P_tsa_list|` tokens and at least `P_k_tsa`
//!    (`rpl_tlog::SealRequest::check_for_append`);
//! 7. the record fits `max_entry_size` (computed exactly before signing).
//!
//! Then the record is signed (kind 3, with the log signer itself, not the idle-checkpoint
//! cache), the floor is set to `size(S)` in Durable Object storage, and only then is the record
//! added to the pool.
//!
//! # Strict monotonicity
//!
//! The log never holds two seal records whose sizes don't strictly increase:
//!
//! - **One at a time.** A Durable Object runs one isolate, and [`SealGate`] admits one seal
//!   request at a time: a second request while one is in flight (across all of its awaits,
//!   including the wait for its sequencing round) is refused with `409`, never queued.
//! - **One record in the pool at a time, even if its request is dropped.** Once the floor is
//!   written, the append runs as a **detached** task ([`Detach`]) that owns the gate's pool latch
//!   ([`SealGate`]'s `pooled`): the latch is set before the record can enter the pool and
//!   released only when the append itself completes, which Azul signals only once the entry has
//!   left the pool: sequenced (its round committed), or never pooled or dropped by a failed
//!   round (an error). The HTTP request awaits the same task but doesn't own it, so a request
//!   that times out or disconnects leaves the latch set, and every `/seal` is refused with `409`
//!   until that record's round has run, however long it waits (a round that skips a partial tile
//!   under `max_sequence_skips`, or a stalled checkpoint callback, keeps it closed). So two seal
//!   records are never in one pool, and their log order is their append order, whatever order
//!   Azul drains a pool in.
//! - **Floor first.** The floor is written, and the write awaited, before the record enters the
//!   pool; a request with `size(S) ≤ floor` is refused. So once a record for a size can be in
//!   the pool, no later request for that or a smaller size gets past step 4. With the latch,
//!   any later record enters a later pool, after this one is sequenced or gone: logged sizes
//!   strictly increase.
//! - **Crashes.** If the isolate dies after the floor write and before the record is sequenced
//!   (the pool is in memory), the record is lost and the floor has moved: the operator takes a
//!   later, larger seal (on an idle log, after a nudge: below). A missing seal only delays; a
//!   duplicate would be a misbehaviour proof.
//!   The pool and the latch are both in memory, so a restart loses both together: no record is
//!   left in a pool without its latch. If the floor write fails, nothing is appended. If the Durable Object's storage were lost,
//!   Azul's sequencer refuses to run at all (its checkpoint is kept in the same storage).
//! - **Nothing else appends seal records.** `POST /add-entry` refuses any entry that starts with
//!   `rpl-seal-record/` (`rpl_tlog::seal::is_reserved_entry`), so a copy of a valid record can't be
//!   resubmitted as a duplicate.
//!
//! # The seal nudge
//!
//! A lost record leaves the floor at `size(S)` while the log's size may stay at `size(S)`: on an
//! idle log every later seal is refused, and the entries `S` covered stay unsealed past their
//! merge deadlines. The floor rule is **not** relaxed. Instead [`Sealer::nudge`] (the operator's
//! `POST /seal/nudge`, with `SEAL_TOKEN`) appends one ordinary entry,
//! `rpl-seal-nudge/v1\n<floor>\n` (`rpl_tlog::seal::seal_nudge_entry`), so that a seal of the
//! larger tree passes the floor. It runs under the same [`SealGate`] as a seal, and the same
//! checks bound it:
//!
//! - it reads the floor and the log's current checkpoint exactly as a seal does (Durable Object
//!   storage; the bucket's checkpoint opened under the genesis), and refuses with `409` unless
//!   `size ≤ floor`, so it can never add entries to a log that is not stuck;
//! - it holds the pool latch until its entry leaves the pool, like a seal record, so at most one
//!   nudge (or seal record) is in a pool at a time: one nudge per stuck floor and round.
//!
//! **Safety.** A nudge is not a seal record (it doesn't start with `rpl-seal-record/`, and it
//! carries no signature), so it can't count, alarm or move the floor. In the race where the
//! bucket's checkpoint is stale and the "lost" record was in fact sequenced, a nudge only appends
//! one harmless entry after it: the next seal is for a larger size, and sizes still strictly
//! increase. `POST /add-entry` refuses entries starting with `rpl-seal-nudge/`, so only the
//! operator appends one.

use std::{cell::Cell, future::Future, pin::Pin, rc::Rc};

use futures_util::{
    FutureExt as _,
    future::{LocalBoxFuture, Shared},
};

use rpl_tlog::{
    Checkpoint, LogSigner, SealError, SealRequest, WitnessPolicy,
    genesis::BootstrapPhase,
    rpl_sig::rand_core::CryptoRng,
    tiles::{self, TileError, TileSet},
};
use serde::{Deserialize, Serialize};

use crate::{RplSequenceMetadata, batch_writer::BatchStore};

/// The Sequencer Durable Object's internal path for a seal request (not a public route).
pub(crate) const SEAL_ENDPOINT: &str = "/rpl_seal";

/// The Sequencer Durable Object's internal path for a seal nudge (not a public route).
pub(crate) const SEAL_NUDGE_ENDPOINT: &str = "/rpl_seal_nudge";

/// **TEST-ONLY.** The request header that, with `crate::test_only_hooks`, makes `/seal` drop
/// its record after the floor write ([`Sealer::test_only_drop_record`]). Ignored otherwise; only
/// in a build with the `test-only-hooks` feature (or unit tests).
#[cfg(any(test, feature = "test-only-hooks"))]
pub(crate) const TEST_ONLY_DROP_RECORD_HEADER: &str = "rpl-test-only-drop-seal-record";

/// The Durable Object storage key of the seal floor (a decimal string).
pub(crate) const SEAL_FLOOR_KEY: &str = "rpl_seal_floor";

/// The Durable Object storage holding the seal floor.
pub(crate) trait FloorStore {
    /// The floor, or `None` before the first seal record.
    fn get_floor(&self) -> impl Future<Output = Result<Option<u64>, String>>;

    /// Sets the floor, durably.
    fn put_floor(&self, size: u64) -> impl Future<Output = Result<(), String>>;
}

/// Adds an entry to the sequencer's pool and waits for its sequencing round.
pub(crate) trait Appender {
    /// The entry's metadata once sequenced, or why it wasn't. The future owns what it needs
    /// (`'static`): it runs detached from the request ([`Detach`]). It must complete only once
    /// the entry is no longer in the pool: sequenced, never added, or dropped by a failed round.
    fn append(
        &self,
        entry: Vec<u8>,
    ) -> impl Future<Output = Result<RplSequenceMetadata, String>> + 'static;
}

/// What an append resolves to: the entry's metadata once sequenced, or why it wasn't.
type AppendResult = Result<RplSequenceMetadata, String>;

/// A task, run to completion independently of the request that started it.
pub(crate) type Task = Pin<Box<dyn Future<Output = ()>>>;

/// Runs tasks detached from the request: the Durable Object's event loop
/// (`wasm_bindgen_futures::spawn_local`), so a dropped request doesn't drop the append.
pub(crate) trait Detach {
    /// Starts `task`; it keeps running if the request that started it is dropped.
    fn detach(&self, task: Task);
}

/// The floor as Durable Object storage holds it: a decimal string (a JS number can't hold every
/// `u64`).
///
/// # Errors
///
/// A message if it isn't canonical decimal.
pub(crate) fn parse_floor(s: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return Err(format!("the stored seal floor {s:?} isn't a decimal"));
    }
    s.parse()
        .map_err(|_| format!("the stored seal floor {s:?} overflows"))
}

/// What a successful seal returns to the frontend: the record's sequencing metadata and the
/// record itself (to build its receipt).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct SealOutcome {
    /// The record's sequencing metadata.
    pub metadata: RplSequenceMetadata,
    /// The record's bytes.
    pub record: Vec<u8>,
}

/// Why a seal or nudge request was refused: an HTTP status and a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The status.
    pub status: u16,
    /// The message (one line, ending with a newline).
    pub message: String,
    /// The seal floor, on (and only on) the `409` refusing `size(S) ≤ floor`: sent as the
    /// `rpl-seal-floor` response header, so the operator can tell that refusal from the gate's.
    pub floor: Option<u64>,
}

fn refuse(status: u16, message: impl std::fmt::Display) -> Refusal {
    Refusal {
        status,
        message: format!("{message}\n"),
        floor: None,
    }
}

/// The `409` for `size(S) ≤ floor`, naming the floor ([`Refusal::floor`]).
fn below_floor(size: u64, floor: u64) -> Refusal {
    Refusal {
        floor: Some(floor),
        ..refuse(
            409,
            format!(
                "seal sizes must strictly increase: size {size} is not above the seal floor {floor}"
            ),
        )
    }
}

/// Admits one seal request at a time, and none while a seal record is in the pool (a Durable
/// Object runs one isolate, so [`Cell`]s are enough).
///
/// Two latches: `busy`, held by the request ([`SealPass`], released however the request
/// ends), and `pooled`, held by the detached append ([`PoolHold`], released only when the
/// append completes, that is when the record has left the pool). A request is admitted only
/// when both are clear.
#[derive(Debug, Default)]
pub(crate) struct SealGate {
    busy: Cell<bool>,
    pooled: Rc<Cell<bool>>,
}

/// Holds the [`SealGate`]'s request latch until dropped.
pub(crate) struct SealPass<'a>(&'a SealGate);

/// Holds the [`SealGate`]'s pool latch until dropped: owned by the detached append.
pub(crate) struct PoolHold(Rc<Cell<bool>>);

impl SealGate {
    /// The pass, or the `409` refusal if a seal is in progress or a seal record is still in the
    /// pool.
    pub(crate) fn try_enter(&self) -> Result<SealPass<'_>, Refusal> {
        if self.pooled.get() {
            return Err(refuse(
                409,
                "a seal record or nudge is still waiting for its sequencing round; retry",
            ));
        }
        if self.busy.replace(true) {
            return Err(refuse(409, "another seal or nudge is in progress; retry"));
        }
        Ok(SealPass(self))
    }

    /// Sets the pool latch, before a record can enter the pool.
    fn hold_pool(&self) -> PoolHold {
        self.pooled.set(true);
        PoolHold(Rc::clone(&self.pooled))
    }
}

impl Drop for SealPass<'_> {
    fn drop(&mut self) {
        self.0.busy.set(false);
    }
}

impl Drop for PoolHold {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Reads the tiles at `paths` into `set`.
async fn fetch_tiles<S: BatchStore>(
    store: &S,
    set: &mut TileSet,
    paths: Vec<String>,
) -> Result<(), Refusal> {
    for path in paths {
        if set.contains(&path) {
            continue;
        }
        let bytes = store
            .get(&path)
            .await
            .map_err(|e| refuse(500, format!("reading {path}: {e}")))?
            .ok_or_else(|| refuse(500, format!("missing tile {path}")))?;
        set.insert(path, bytes);
    }
    Ok(())
}

/// The log's current checkpoint, from the public bucket, opened under the genesis policy.
pub(crate) async fn current_head<S: BatchStore>(
    store: &S,
    policy: &WitnessPolicy,
) -> Result<Checkpoint, Refusal> {
    let Some(note) = store
        .get("checkpoint")
        .await
        .map_err(|e| refuse(500, format!("reading the checkpoint: {e}")))?
    else {
        return Err(refuse(409, "the log has no checkpoint yet"));
    };
    let opened = policy
        .open(&note)
        .map_err(|e| refuse(500, format!("the log's own checkpoint doesn't open: {e}")))?;
    Ok(opened.checkpoint().clone())
}

/// `S`'s root against the log's own root at `size(S)`, from the hash tiles under `head`, and the
/// consistency proof from `S` to `head` (both authenticated against `head.root`).
async fn log_consistency<S: BatchStore>(
    store: &S,
    sealed: &Checkpoint,
    head: &Checkpoint,
) -> Result<Vec<rpl_tlog::Hash>, Refusal> {
    let mut set = TileSet::default();
    let plan = |e: TileError| refuse(500, format!("planning tiles: {e}"));
    let mut paths = tiles::root_tiles(sealed.size, head.size).map_err(plan)?;
    paths.extend(tiles::consistency_tiles(sealed.size, head.size).map_err(plan)?);
    fetch_tiles(store, &mut set, paths).await?;
    let root = set
        .root_at(head, sealed.size)
        .map_err(|e| refuse(500, format!("the log's tiles: {e}")))?;
    if root != sealed.root {
        return Err(refuse(
            422,
            format!(
                "{}: S's root isn't the log's root at its size",
                SealError::InconsistentRoot
            ),
        ));
    }
    set.consistency_proof(sealed, head)
        .map_err(|e| refuse(500, format!("the log's tiles: {e}")))
}

/// What a seal needs: the gate, the bucket (tiles and checkpoint), the floor, the pool, the
/// detached runner, the log signer, the genesis policy and the entry limit.
pub(crate) struct Sealer<'a, S, F, A, D, R> {
    /// One seal at a time.
    pub gate: &'a SealGate,
    /// The public bucket: the log's tiles and checkpoint.
    pub store: &'a S,
    /// The seal floor.
    pub floor: &'a F,
    /// The sequencer's pool.
    pub appender: &'a A,
    /// Runs the append detached from the request.
    pub detach: &'a D,
    /// The log signer (kind 3).
    pub signer: &'a LogSigner<R>,
    /// The genesis policy.
    pub policy: &'a WitnessPolicy,
    /// The configured `max_entry_size`.
    pub max_entry_size: usize,
    /// **TEST-ONLY** (the dev configuration's `test_only_hooks`, with a TEST-ONLY genesis, and a
    /// request header; see `crate::test_only_hooks`): after the floor write, drop the record
    /// instead of appending it, as a crash before its round would. Always `false` otherwise;
    /// only in a build with the `test-only-hooks` feature (or unit tests).
    #[cfg(any(test, feature = "test-only-hooks"))]
    pub test_only_drop_record: bool,
}

impl<S: BatchStore, F: FloorStore, A: Appender, D: Detach, R: CryptoRng> Sealer<'_, S, F, A, D, R> {
    /// Handles one `POST /seal` body (see the [module documentation](self)): returns the
    /// appended record and its metadata, or the refusal.
    ///
    /// # Errors
    ///
    /// `404` outside the timestamp-authority phase; `409` while another seal is in progress or
    /// an earlier seal record is still in the pool, for `size(S) ≤` the floor, or for a log with
    /// no checkpoint; `400` for a malformed body; `422`
    /// for a request the log refuses (origin, size, root, tokens); `413` for a record over
    /// `max_entry_size`; `503` when the floor can't be written (nothing appended) or the append
    /// fails after the floor moved (take a later seal); `500` for an internal failure.
    pub(crate) async fn seal(&self, body: &[u8]) -> Result<SealOutcome, Refusal> {
        let _pass = self.gate.try_enter()?;
        self.seal_exclusive(body).await
    }

    /// Handles one `POST /seal/nudge` (see the [module documentation](self)): appends the seal
    /// nudge for the current floor, only while the log's size is at most the floor, and returns
    /// it with its metadata.
    ///
    /// # Errors
    ///
    /// `404` outside the timestamp-authority phase; `409` while a seal or nudge is in progress
    /// or in the pool, when the log's size is above the floor (nothing to unstick), or for a log
    /// with no checkpoint; `413` if the nudge is over `max_entry_size`; `503` if the append
    /// fails; `500` for an internal failure.
    pub(crate) async fn nudge(&self) -> Result<SealOutcome, Refusal> {
        let _pass = self.gate.try_enter()?;
        if self.policy.bootstrap() != BootstrapPhase::TimestampAuthority {
            return Err(refuse(
                404,
                "seal nudges exist only in the timestamp-authority phase",
            ));
        }
        let current = self
            .floor
            .get_floor()
            .await
            .map_err(|e| refuse(500, e))?
            .unwrap_or(0);
        let head = current_head(self.store, self.policy).await?;
        // A stuck floor is at least 1 (`/seal` refuses size 0) and the log is at it. No floor
        // yet (0) or an empty log is nothing to unstick: no `rpl-seal-nudge/v1\n0\n`, ever.
        if current == 0 {
            return Err(refuse(409, "no seal floor is set: no nudge needed"));
        }
        if head.size == 0 {
            return Err(refuse(409, "the log is empty: no nudge needed"));
        }
        if head.size > current {
            return Err(refuse(
                409,
                format!(
                    "the log's size {} is above the seal floor {current}: no nudge needed",
                    head.size
                ),
            ));
        }
        let entry = rpl_tlog::seal::seal_nudge_entry(current);
        if entry.len() > self.max_entry_size {
            return Err(refuse(
                413,
                format!(
                    "the nudge would be {} bytes, over max_entry_size {}",
                    entry.len(),
                    self.max_entry_size
                ),
            ));
        }
        let metadata = self
            .append_detached(entry.clone())
            .await
            .map_err(|e| refuse(503, format!("the nudge's append failed ({e}); retry")))?;
        Ok(SealOutcome {
            metadata,
            record: entry,
        })
    }

    /// Appends `entry` from a **detached** task that owns the gate's pool latch until the append
    /// completes (the entry has left the pool), and awaits it. A dropped request can't reopen the
    /// gate while the entry waits for its round. No await separates the caller's last check from
    /// starting the task.
    fn append_detached(&self, entry: Vec<u8>) -> Shared<LocalBoxFuture<'static, AppendResult>> {
        let hold = self.gate.hold_pool();
        let append = self.appender.append(entry);
        let task = async move {
            let result = append.await;
            drop(hold);
            result
        }
        .boxed_local()
        .shared();
        self.detach.detach(Box::pin(task.clone().map(drop)));
        task
    }

    async fn seal_exclusive(&self, body: &[u8]) -> Result<SealOutcome, Refusal> {
        let Self {
            gate: _,
            store,
            floor,
            appender: _,
            detach: _,
            signer,
            policy,
            max_entry_size,
            #[cfg(any(test, feature = "test-only-hooks"))]
            test_only_drop_record,
        } = *self;
        if policy.bootstrap() != BootstrapPhase::TimestampAuthority {
            return Err(refuse(
                404,
                "seal records exist only in the timestamp-authority phase",
            ));
        }
        let request = SealRequest::from_bytes(body).map_err(|e| refuse(400, e))?;
        let sealed = &request.checkpoint;
        if sealed.size == 0 {
            return Err(refuse(422, SealError::SizeOutOfRange { size: 0, bound: 0 }));
        }
        if sealed.origin != policy.origin() {
            return Err(refuse(
                422,
                SealError::OriginMismatch {
                    expected: policy.origin().to_owned(),
                    got: sealed.origin.clone(),
                },
            ));
        }
        let current = floor
            .get_floor()
            .await
            .map_err(|e| refuse(500, e))?
            .unwrap_or(0);
        if sealed.size <= current {
            return Err(below_floor(sealed.size, current));
        }
        let head = current_head(store, policy).await?;
        if sealed.size > head.size {
            return Err(refuse(
                422,
                SealError::SizeOutOfRange {
                    size: sealed.size,
                    bound: head.size,
                },
            ));
        }
        let consistency = log_consistency(store, sealed, &head).await?;
        request
            .check_for_append(policy, &head, &consistency)
            .map_err(|e| refuse(422, e))?;
        let len = request.record_len(signer.public_key().algorithm());
        if len > max_entry_size {
            return Err(refuse(
                413,
                format!(
                    "the seal record would be {len} bytes, over max_entry_size {max_entry_size}"
                ),
            ));
        }
        let record = request.sign(signer).map_err(|e| refuse(500, e))?;
        let record = record.as_bytes().to_vec();
        if record.len() > max_entry_size {
            return Err(refuse(500, "the signed record is longer than computed"));
        }
        floor.put_floor(sealed.size).await.map_err(|e| {
            refuse(
                503,
                format!("writing the seal floor failed, nothing appended: {e}"),
            )
        })?;
        #[cfg(any(test, feature = "test-only-hooks"))]
        if test_only_drop_record {
            // TEST-ONLY: the floor moved and the record is lost, as after a crash before its
            // round (an idle log is then stuck at the floor until a nudge).
            return Err(refuse(
                503,
                "TEST-ONLY: the seal record was dropped after the floor write",
            ));
        }
        // From here the record can be in the pool. The append runs detached, owning the pool
        // latch until it completes (the record has left the pool), so a dropped request can't
        // reopen /seal while the record waits for its round. No await separates the floor
        // write above from starting the task.
        let metadata = self.append_detached(record.clone()).await.map_err(|e| {
            refuse(
                503,
                format!(
                    "the seal floor is now {} but the append failed ({e}); take a later seal",
                    sealed.size
                ),
            )
        })?;
        Ok(SealOutcome { metadata, record })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        cell::RefCell,
        collections::BTreeMap,
        rc::Weak,
        task::{Context, Poll, Waker},
    };

    use rpl_tlog::{
        Genesis, GenesisParams, GenesisWitness, SealRecord, SealScanner, WitnessAlg,
        memlog::MemLog, rpl_sig::SigningKey,
    };

    use super::*;
    use crate::{batch_writer::tests::fast_key, test_only_tsa as tsa};

    type TestRng = getrandom::rand_core::UnwrapErr<getrandom::SysRng>;

    /// Yields once, so concurrent requests interleave on a single-threaded executor.
    struct YieldOnce(bool);

    impl Future for YieldOnce {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                Poll::Ready(())
            } else {
                self.0 = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn block_on<T>(fut: impl Future<Output = T>) -> T {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    type Slot = Rc<RefCell<Option<Result<RplSequenceMetadata, String>>>>;

    /// Waits until its slot is filled (by a round).
    struct Waiting(Slot);

    impl Future for Waiting {
        type Output = Result<RplSequenceMetadata, String>;
        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let filled = self.0.borrow_mut().take();
            if let Some(r) = filled {
                Poll::Ready(r)
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    /// The log, its bucket (tiles and checkpoint), its floor, its pool and the detached tasks,
    /// in memory. Like Azul's, the pool's entries wait for a round; by default every append
    /// runs one at once, and with `manual_rounds` the test runs them ([`Fake::run_round`]).
    struct Fake {
        me: Weak<Fake>,
        policy: WitnessPolicy,
        /// The genesis's log keys' signers; `active` signs (the `LOG_SIGNING_KEY` secret).
        signers: Vec<LogSigner<TestRng>>,
        active: Cell<usize>,
        log: RefCell<MemLog>,
        objects: RefCell<BTreeMap<String, Vec<u8>>>,
        floor: RefCell<Option<String>>,
        floor_fails: Cell<bool>,
        append_fails: Cell<bool>,
        /// The entries sequenced, in log order.
        appended: RefCell<Vec<Vec<u8>>>,
        pool: RefCell<Vec<(Vec<u8>, Slot)>>,
        manual_rounds: Cell<bool>,
        tasks: RefCell<Vec<Task>>,
        gate: SealGate,
    }

    impl BatchStore for Fake {
        async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
            YieldOnce(false).await;
            Ok(self.objects.borrow().get(key).cloned())
        }

        fn put_if_absent(
            &self,
            _key: &str,
            _bytes: Vec<u8>,
        ) -> impl Future<Output = Result<bool, String>> {
            std::future::ready(Err("seals never write objects".into()))
        }
    }

    impl FloorStore for Fake {
        async fn get_floor(&self) -> Result<Option<u64>, String> {
            YieldOnce(false).await;
            self.floor.borrow().as_deref().map(parse_floor).transpose()
        }

        async fn put_floor(&self, size: u64) -> Result<(), String> {
            YieldOnce(false).await;
            if self.floor_fails.get() {
                return Err("storage unavailable".into());
            }
            *self.floor.borrow_mut() = Some(size.to_string());
            Ok(())
        }
    }

    impl Appender for Fake {
        fn append(
            &self,
            entry: Vec<u8>,
        ) -> impl Future<Output = Result<RplSequenceMetadata, String>> + 'static {
            let me = self.me.upgrade().unwrap();
            async move {
                YieldOnce(false).await;
                if me.append_fails.get() {
                    return Err("pool full".into());
                }
                let slot = Slot::default();
                me.pool.borrow_mut().push((entry, Rc::clone(&slot)));
                if !me.manual_rounds.get() {
                    me.run_round();
                }
                Waiting(slot).await
            }
        }
    }

    impl Detach for Fake {
        fn detach(&self, task: Task) {
            self.tasks.borrow_mut().push(task);
        }
    }

    impl Fake {
        fn new(phase: BootstrapPhase) -> Rc<Self> {
            Self::with_keys(phase, vec![fast_key(31)])
        }

        /// A log whose genesis pins `keys`, signing with the first.
        fn with_keys(phase: BootstrapPhase, keys: Vec<SigningKey>) -> Rc<Self> {
            let mut params = GenesisParams {
                origin: crate::CONFIG.origin.clone(),
                log_keys: keys.iter().map(|k| k.public_key().clone()).collect(),
                witnesses: vec![],
                k: 0,
                timestamp_authorities: tsa::authorities(),
                k_tsa: 3,
                bootstrap: BootstrapPhase::TimestampAuthority,
            };
            if phase == BootstrapPhase::Witnessed {
                params.witnesses = vec![GenesisWitness {
                    name: "witness.example".into(),
                    alg: WitnessAlg::SubtreeV1MlDsa44,
                    key: vec![7; 1312],
                }];
                params.k = 1;
                params.bootstrap = BootstrapPhase::Witnessed;
            }
            let genesis = Genesis::new(params).unwrap();
            // Unattested (an external-genesis log's policy, which no RPL genesis has): the
            // same keys, no witnesses, no authorities.
            let policy = if phase == BootstrapPhase::Unattested {
                WitnessPolicy::from_parts(
                    rpl_tlog::LogBinding::rpl(genesis.origin(), genesis.pin()).unwrap(),
                    genesis.log_keys(),
                    &[],
                    0,
                    &[],
                    0,
                    BootstrapPhase::Unattested,
                )
                .unwrap()
            } else {
                WitnessPolicy::from_genesis(&genesis).unwrap()
            };
            let signers = keys
                .into_iter()
                .map(|key| {
                    LogSigner::new(
                        &genesis,
                        key,
                        getrandom::rand_core::UnwrapErr(getrandom::SysRng),
                    )
                    .unwrap()
                })
                .collect();
            let mut log = MemLog::new(genesis.origin());
            log.append(genesis.as_bytes());
            for i in 1..12u8 {
                log.append(format!("entry {i}").as_bytes());
            }
            let fake = Rc::new_cyclic(|me| Self {
                me: me.clone(),
                policy,
                signers,
                active: Cell::new(0),
                log: RefCell::new(log),
                objects: RefCell::default(),
                floor: RefCell::default(),
                floor_fails: Cell::new(false),
                append_fails: Cell::new(false),
                appended: RefCell::default(),
                pool: RefCell::default(),
                manual_rounds: Cell::new(false),
                tasks: RefCell::default(),
                gate: SealGate::default(),
            });
            fake.publish();
            fake
        }

        /// A sequencing round: the pool's entries, in order, are appended and published, and
        /// their waiters get their metadata.
        fn run_round(&self) {
            let entries = std::mem::take(&mut *self.pool.borrow_mut());
            let old = self.log.borrow().size();
            for (entry, slot) in entries {
                let leaf_index = self.log.borrow_mut().append(&entry);
                self.appended.borrow_mut().push(entry);
                *slot.borrow_mut() = Some(Ok(RplSequenceMetadata {
                    leaf_index,
                    timestamp: 1,
                    old_tree_size: old,
                }));
            }
            self.publish();
        }

        /// Polls the detached tasks once each, as the event loop would; drops finished ones.
        fn drive(&self) {
            let mut cx = Context::from_waker(Waker::noop());
            let mut tasks = std::mem::take(&mut *self.tasks.borrow_mut());
            tasks.retain_mut(|t| t.as_mut().poll(&mut cx).is_pending());
            self.tasks.borrow_mut().extend(tasks);
        }

        /// Writes the log's tiles and signed checkpoint to the bucket, as a round does.
        fn publish(&self) {
            let log = self.log.borrow();
            let mut objects = self.objects.borrow_mut();
            for (path, bytes) in log.tiles_for(log.size()) {
                objects.insert(path, bytes);
            }
            let note = self.signer().sign_checkpoint(&log.checkpoint()).unwrap();
            objects.insert("checkpoint".into(), note);
        }

        /// The active signer.
        fn signer(&self) -> &LogSigner<TestRng> {
            &self.signers[self.active.get()]
        }

        fn cp(&self, size: u64) -> Checkpoint {
            self.log.borrow().checkpoint_at(size)
        }

        fn body(&self, size: u64, certs: &[&str]) -> Vec<u8> {
            Self::body_over(&self.cp(size), certs)
        }

        fn body_over(cp: &Checkpoint, certs: &[&str]) -> Vec<u8> {
            let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
            SealRequest {
                checkpoint: cp.clone(),
                tokens: certs
                    .iter()
                    .map(|c| tsa::token(c, &imprint, 1_800_000_000))
                    .collect(),
            }
            .to_bytes()
            .unwrap()
        }

        fn sealer(&self, max_entry_size: usize) -> Sealer<'_, Self, Self, Self, Self, TestRng> {
            Sealer {
                gate: &self.gate,
                store: self,
                floor: self,
                appender: self,
                detach: self,
                signer: self.signer(),
                policy: &self.policy,
                max_entry_size,
                test_only_drop_record: false,
            }
        }

        async fn nudge_async(&self) -> Result<SealOutcome, Refusal> {
            self.sealer(usize::try_from(crate::config::MAX_ENTRY_LEN).unwrap())
                .nudge()
                .await
        }

        fn nudge(&self) -> Result<SealOutcome, Refusal> {
            block_on(self.nudge_async())
        }

        /// A seal whose record is lost after the floor write (a crash before its round).
        fn lose_seal(&self, size: u64) {
            let body = self.body(size, ABC);
            let sealer = Sealer {
                test_only_drop_record: true,
                ..self.sealer(usize::try_from(crate::config::MAX_ENTRY_LEN).unwrap())
            };
            let r = block_on(sealer.seal(&body)).unwrap_err();
            assert_eq!(r.status, 503);
            assert!(r.message.contains("TEST-ONLY"), "{}", r.message);
            assert_eq!(self.floor(), Some(size));
        }

        async fn seal_async(&self, body: &[u8]) -> Result<SealOutcome, Refusal> {
            self.sealer(usize::try_from(crate::config::MAX_ENTRY_LEN).unwrap())
                .seal(body)
                .await
        }

        fn seal(&self, body: &[u8]) -> Result<SealOutcome, Refusal> {
            block_on(self.seal_async(body))
        }

        fn status(&self, body: &[u8]) -> u16 {
            self.seal(body).unwrap_err().status
        }

        /// The log-order scan of the whole log, against its current checkpoint.
        fn scan(&self) -> SealScanner<'_> {
            let log = self.log.borrow();
            let m = self
                .policy
                .open(&self.signer().sign_checkpoint(&log.checkpoint()).unwrap())
                .unwrap();
            let mut tiles = TileSet::default();
            for (p, b) in log.tiles_for(log.size()) {
                tiles.insert(p, b);
            }
            SealScanner::scan_tiles(&self.policy, &m, &tiles).unwrap()
        }

        fn floor(&self) -> Option<u64> {
            self.floor
                .borrow()
                .as_deref()
                .map(|f| parse_floor(f).unwrap())
        }
    }

    const ABC: &[&str] = &["a", "b", "c"];

    #[test]
    fn a_seal_appends_one_verifiable_record_and_moves_the_floor() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let out = f.seal(&f.body(4, ABC)).unwrap();
        assert_eq!(f.floor(), Some(4));
        assert_eq!(*f.appended.borrow(), std::slice::from_ref(&out.record));
        assert_eq!(out.metadata.leaf_index, 12);
        let record = SealRecord::from_bytes(&out.record).unwrap();
        assert_eq!(record.checkpoint(), &f.cp(4));
        // Once a later checkpoint covers it, it verifies and counts.
        f.log.borrow_mut().append(b"later");
        f.publish();
        let log = f.log.borrow();
        let m = f
            .policy
            .open(&f.signer().sign_checkpoint(&log.checkpoint()).unwrap())
            .unwrap();
        let mut tiles = TileSet::default();
        for (p, b) in log.tiles_for(log.size()) {
            tiles.insert(p, b);
        }
        let scan = SealScanner::scan_tiles(&f.policy, &m, &tiles).unwrap();
        assert_eq!(scan.counted().len(), 1);
        assert_eq!(scan.alarms(), []);
        let inclusion = log.inclusion_proof(12, log.size()).unwrap();
        let consistency = tlog_core::consistency_proof(log.size(), 4, &*log).unwrap();
        assert!(
            record
                .verify(12, &f.policy, &m, &inclusion, &consistency)
                .is_ok()
        );
        // A later, larger seal is accepted; it counts after the first.
        drop(log);
        f.seal(&f.body(7, ABC)).unwrap();
        assert_eq!(f.floor(), Some(7));
        assert_eq!(f.appended.borrow().len(), 2);
    }

    /// A failover from genesis key A to genesis key B: `/seal` opens the bucket's checkpoint,
    /// still A's, as its trusted head under the genesis (not under B only), and signs the record
    /// with B; records of both keys count in one scan from genesis.
    #[test]
    fn seals_follow_a_failover() {
        let f = Fake::with_keys(
            BootstrapPhase::TimestampAuthority,
            vec![fast_key(41), fast_key(42)],
        );
        let ids: Vec<u32> = f.signers.iter().map(LogSigner::key_id).collect();
        let record_key = |record: &[u8]| {
            let record = SealRecord::from_bytes(record).unwrap();
            let note = rpl_tlog::Note::from_bytes(record.note()).unwrap();
            let lines: Vec<u32> = note
                .signatures()
                .iter()
                .map(rpl_tlog::NoteSignature::id)
                .collect();
            assert_eq!(lines.len(), 1);
            lines[0]
        };
        let a = f.seal(&f.body(4, ABC)).unwrap();
        assert_eq!(record_key(&a.record), ids[0]);
        // The failover: B is the secret; the bucket's checkpoint is still A's.
        f.active.set(1);
        let head = f.objects.borrow()["checkpoint"].clone();
        let b = f.seal(&f.body(7, ABC)).unwrap();
        assert_eq!(record_key(&b.record), ids[1]);
        assert_ne!(
            f.objects.borrow()["checkpoint"],
            head,
            "B's round published"
        );
        // A checkpoint signed by B now; a later seal still works.
        let c = f.seal(&f.body(9, ABC)).unwrap();
        assert_eq!(record_key(&c.record), ids[1]);
        f.log.borrow_mut().append(b"later");
        f.publish();
        let scan = f.scan();
        assert_eq!(scan.counted().len(), 3, "A's seal and B's both count");
        assert_eq!(scan.alarms(), []);
        // A key outside the genesis signing the head: refused, nothing appended.
        let outside = LogSigner::with_binding(
            f.policy.binding().clone(),
            fast_key(43),
            getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        );
        let forged = outside
            .sign_checkpoint(&f.log.borrow().checkpoint())
            .unwrap();
        f.objects.borrow_mut().insert("checkpoint".into(), forged);
        assert_eq!(f.status(&f.body(10, ABC)), 500);
        assert_eq!(f.appended.borrow().len(), 3, "nothing appended");
    }

    /// A failover on a stuck log: the seal was lost under key A (the bucket's checkpoint is
    /// A's), and the secret is now key B. `/seal/nudge` opens A's checkpoint under the genesis
    /// policy and appends the nudge; the next round is B's, and a larger seal under B follows
    /// with no alarm.
    #[test]
    fn a_nudge_follows_a_failover() {
        let f = Fake::with_keys(
            BootstrapPhase::TimestampAuthority,
            vec![fast_key(44), fast_key(45)],
        );
        let ids: Vec<u32> = f.signers.iter().map(LogSigner::key_id).collect();
        let head_key = |f: &Fake| {
            let note = rpl_tlog::Note::from_bytes(&f.objects.borrow()["checkpoint"]).unwrap();
            let lines: Vec<u32> = note
                .signatures()
                .iter()
                .map(rpl_tlog::NoteSignature::id)
                .collect();
            assert_eq!(lines.len(), 1);
            lines[0]
        };
        let size = f.log.borrow().size();
        f.lose_seal(size);
        f.active.set(1);
        assert_eq!(head_key(&f), ids[0], "the bucket's checkpoint is still A's");
        let out = f.nudge().unwrap();
        assert_eq!(out.record, rpl_tlog::seal::seal_nudge_entry(size));
        assert_eq!(out.metadata.leaf_index, size);
        assert_eq!(head_key(&f), ids[1], "the nudge's round is B's");
        let sealed = f.seal(&f.body(size + 1, ABC)).unwrap();
        f.log.borrow_mut().append(b"cover");
        let scan = f.scan();
        let counted: Vec<u64> = scan
            .counted()
            .iter()
            .map(rpl_tlog::SealAttestedCheckpoint::leaf_index)
            .collect();
        assert_eq!(counted, [sealed.metadata.leaf_index]);
        assert_eq!(scan.alarms(), []);
    }

    #[test]
    fn the_floor_refuses_duplicates_and_smaller_sizes() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        f.seal(&f.body(4, ABC)).unwrap();
        // The same size again (even with other tokens), or a smaller one: 409, nothing appended.
        assert_eq!(f.status(&f.body(4, ABC)), 409);
        assert_eq!(f.status(&f.body(4, &["b", "c", "d"])), 409);
        assert_eq!(f.status(&f.body(3, ABC)), 409);
        assert_eq!(f.appended.borrow().len(), 1);
        assert_eq!(f.floor(), Some(4));
    }

    #[test]
    fn concurrent_seals_for_one_size_append_exactly_one_record() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let body = f.body(4, ABC);
        let (a, b) = block_on(futures_util::future::join(
            f.seal_async(&body),
            f.seal_async(&body),
        ));
        let statuses = [&a, &b].map(|r| r.as_ref().map_or_else(|e| e.status, |_| 200));
        assert_eq!(statuses, [200, 409], "{b:?}");
        assert!(b.unwrap_err().message.contains("in progress"));
        assert_eq!(f.appended.borrow().len(), 1);
        // And for two different sizes: still one at a time; the refused one can retry.
        let (a, b) = block_on(futures_util::future::join(
            f.seal_async(&f.body(7, ABC)),
            f.seal_async(&f.body(8, ABC)),
        ));
        assert!(a.is_ok());
        assert_eq!(b.unwrap_err().status, 409);
        assert_eq!(f.appended.borrow().len(), 2);
        f.seal(&f.body(8, ABC)).unwrap();
        // The gate is released after a refusal too.
        assert_eq!(f.status(&f.body(8, ABC)), 409);
        assert!(f.seal(&f.body(9, ABC)).is_ok());
    }

    /// M1: a request dropped after its record entered the pool leaves `/seal` closed until that
    /// record's round has run; then it opens again, and the log's seal sizes still increase.
    #[test]
    fn a_dropped_request_keeps_seal_closed_until_its_round() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        f.manual_rounds.set(true);
        {
            let body = f.body(4, ABC);
            let mut fut = std::pin::pin!(f.seal_async(&body));
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..1_000 {
                if !f.pool.borrow().is_empty() {
                    break;
                }
                assert!(fut.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(f.pool.borrow().len(), 1, "the record is in the pool");
            assert_eq!(f.floor(), Some(4));
            // The request is dropped here (a timeout or a disconnect).
        }
        // Bounded polling, so a regression fails instead of waiting forever for a round.
        let closed = |f: &Fake| {
            let body = f.body(7, ABC);
            let mut fut = std::pin::pin!(f.seal_async(&body));
            let mut cx = Context::from_waker(Waker::noop());
            let r = (0..1_000)
                .find_map(|_| match fut.as_mut().poll(&mut cx) {
                    Poll::Ready(r) => Some(r),
                    Poll::Pending => None,
                })
                .expect("a second seal was admitted while the first is in the pool")
                .unwrap_err();
            assert_eq!(r.status, 409);
            assert!(r.message.contains("sequencing round"), "{}", r.message);
        };
        closed(&f);
        // However long the round waits (skipped rounds, a stalled callback), it stays closed.
        for _ in 0..10 {
            f.drive();
            closed(&f);
        }
        assert_eq!(f.pool.borrow().len(), 1);
        assert_eq!(*f.appended.borrow(), Vec::<Vec<u8>>::new());
        // The round runs; the detached append completes and releases the latch.
        f.run_round();
        f.drive();
        assert!(f.tasks.borrow().is_empty());
        assert_eq!(f.appended.borrow().len(), 1);
        f.manual_rounds.set(false);
        let out = f.seal(&f.body(7, ABC)).unwrap();
        assert_eq!(f.appended.borrow().len(), 2);
        assert_eq!(f.appended.borrow()[1], out.record);
        // Both count, in order, with no alarm.
        f.log.borrow_mut().append(b"cover");
        let scan = f.scan();
        let sizes: Vec<u64> = scan.counted().iter().map(|s| s.checkpoint().size).collect();
        assert_eq!(sizes, [4, 7]);
        assert_eq!(scan.alarms(), []);
    }

    /// M1: an append that fails (a full pool: nothing pooled) releases the latch too.
    #[test]
    fn a_failed_append_releases_the_pool_latch() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        f.append_fails.set(true);
        assert_eq!(f.status(&f.body(4, ABC)), 503);
        f.append_fails.set(false);
        assert!(f.seal(&f.body(5, ABC)).is_ok());
    }

    /// m4: `size(S)` equal to the log's size (no tile needed: the root is the head's own).
    #[test]
    fn a_seal_of_the_whole_log() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let size = f.log.borrow().size();
        let forged = Fake::body_over(
            &Checkpoint {
                root: rpl_tlog::Hash([5; 32]),
                ..f.cp(size)
            },
            ABC,
        );
        assert_eq!(f.status(&forged), 422);
        assert_eq!(f.floor(), None);
        let out = f.seal(&f.body(size, ABC)).unwrap();
        assert_eq!(out.metadata.leaf_index, size);
        assert_eq!(
            SealRecord::from_bytes(&out.record).unwrap().checkpoint(),
            &f.cp(size)
        );
    }

    /// m4: a log of more than one tile; seals inside the first tile, at its edge and past it.
    #[test]
    fn seals_in_a_multi_tile_log() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        for i in 0..300u32 {
            f.log.borrow_mut().append(format!("bulk {i}").as_bytes());
        }
        f.publish();
        for size in [100, 256, 257, 300] {
            let forged = Fake::body_over(
                &Checkpoint {
                    root: rpl_tlog::Hash([5; 32]),
                    ..f.cp(size)
                },
                ABC,
            );
            assert_eq!(f.status(&forged), 422, "forged root at {size}");
            f.seal(&f.body(size, ABC)).unwrap();
        }
        f.log.borrow_mut().append(b"cover");
        let scan = f.scan();
        let sizes: Vec<u64> = scan.counted().iter().map(|s| s.checkpoint().size).collect();
        assert_eq!(sizes, [100, 256, 257, 300]);
        assert_eq!(scan.alarms(), []);
    }

    /// m4: the Worker trusts neither its bucket's hash tiles nor its checkpoint object: a
    /// corrupted tile or a checkpoint that doesn't open under the genesis fails closed.
    #[test]
    fn corrupted_tiles_and_forged_checkpoints_fail_closed() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        for i in 0..300u32 {
            f.log.borrow_mut().append(format!("bulk {i}").as_bytes());
        }
        f.publish();
        let head = f.log.borrow().size();
        // Every hash tile the root and consistency checks read, corrupted in turn.
        for size in [4, 257] {
            let mut paths = tiles::root_tiles(size, head).unwrap();
            paths.extend(tiles::consistency_tiles(size, head).unwrap());
            paths.sort();
            paths.dedup();
            assert_ne!(paths, Vec::<String>::new());
            for path in paths {
                let saved = f.objects.borrow()[&path].clone();
                let mut bad = saved.clone();
                bad[0] ^= 1;
                f.objects.borrow_mut().insert(path.clone(), bad);
                let r = f.seal(&f.body(size, ABC)).unwrap_err();
                assert_eq!(r.status, 500, "size {size}, {path}: {}", r.message);
                f.objects.borrow_mut().insert(path, saved);
            }
        }
        // A checkpoint signed by another key, a checkpoint of another log, and junk.
        let other_key: SigningKey = fast_key(32);
        let other = Genesis::new(GenesisParams {
            origin: crate::CONFIG.origin.clone(),
            log_keys: vec![other_key.public_key().clone()],
            witnesses: vec![],
            k: 0,
            timestamp_authorities: tsa::authorities(),
            k_tsa: 3,
            bootstrap: BootstrapPhase::TimestampAuthority,
        })
        .unwrap();
        let other_signer = LogSigner::new(
            &other,
            other_key,
            getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        )
        .unwrap();
        let cp = f.log.borrow().checkpoint();
        let wrong_key = other_signer.sign_checkpoint(&cp).unwrap();
        let saved = f.objects.borrow()["checkpoint"].clone();
        for (what, note) in [
            ("another key", wrong_key),
            ("junk", b"not a checkpoint\n".to_vec()),
            ("truncated", saved[..saved.len() - 10].to_vec()),
        ] {
            f.objects.borrow_mut().insert("checkpoint".into(), note);
            let r = f.seal(&f.body(4, ABC)).unwrap_err();
            assert_eq!(r.status, 500, "{what}: {}", r.message);
        }
        // A checkpoint for a forged root, signed by the log's own key, doesn't match the
        // tiles: refused too.
        let forged = Checkpoint {
            root: rpl_tlog::Hash([6; 32]),
            ..cp
        };
        f.objects.borrow_mut().insert(
            "checkpoint".into(),
            f.signer().sign_checkpoint(&forged).unwrap(),
        );
        assert_eq!(f.status(&f.body(4, ABC)), 500);
        f.objects.borrow_mut().insert("checkpoint".into(), saved);
        assert_eq!(*f.appended.borrow(), Vec::<Vec<u8>>::new());
        assert_eq!(f.floor(), None);
        assert!(f.seal(&f.body(4, ABC)).is_ok());
    }

    #[test]
    fn every_refusal_appends_nothing() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let ok = f.body(4, ABC);
        let cases: Vec<(&str, Vec<u8>, u16)> = vec![
            ("malformed", b"rpl-seal-request/v1\n".to_vec(), 400),
            ("empty", Vec::new(), 400),
            ("trailing", [&ok[..], b"x"].concat(), 400),
            (
                "another origin",
                Fake::body_over(
                    &Checkpoint {
                        origin: "other.example/log".into(),
                        ..f.cp(4)
                    },
                    ABC,
                ),
                422,
            ),
            (
                "size 0",
                Fake::body_over(&Checkpoint::genesis(f.policy.origin()), ABC),
                422,
            ),
            (
                "beyond the tree",
                Fake::body_over(
                    &Checkpoint {
                        size: 99,
                        ..f.cp(4)
                    },
                    ABC,
                ),
                422,
            ),
            (
                "inconsistent root",
                Fake::body_over(
                    &Checkpoint {
                        root: rpl_tlog::Hash([1; 32]),
                        ..f.cp(4)
                    },
                    ABC,
                ),
                422,
            ),
            ("too few authorities", f.body(4, &["a", "b"]), 422),
            ("repeated authority", f.body(4, &["a", "b", "a"]), 422),
            (
                "one pin each, one authority",
                f.body(4, &["d", "d2", "a", "b"]),
                422,
            ),
            (
                "too many tokens",
                f.body(4, &["a", "b", "c", "d", "d2"]),
                422,
            ),
        ];
        for (what, body, status) in cases {
            let r = f.seal(&body).unwrap_err();
            assert_eq!(r.status, status, "{what}: {}", r.message);
        }
        // A token over another checkpoint, or junk, among valid ones.
        let mut req = SealRequest::from_bytes(&f.body(4, ABC)).unwrap();
        let other = SealRequest::from_bytes(&f.body(3, &["d"])).unwrap();
        req.tokens.push(other.tokens[0].clone());
        assert_eq!(f.status(&req.to_bytes().unwrap()), 422);
        req.tokens.pop();
        req.tokens.push(b"junk".to_vec());
        assert_eq!(f.status(&req.to_bytes().unwrap()), 422);
        assert_eq!(*f.appended.borrow(), Vec::<Vec<u8>>::new());
        assert_eq!(f.floor(), None);
        assert!(f.seal(&ok).is_ok());
    }

    #[test]
    fn storage_failures_fail_closed() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        // The floor can't be written: nothing appended, floor unchanged.
        f.floor_fails.set(true);
        assert_eq!(f.status(&f.body(4, ABC)), 503);
        assert_eq!(f.appended.borrow().len(), 0);
        assert_eq!(f.floor(), None);
        f.floor_fails.set(false);
        // The append fails after the floor moved: refused, and that size is spent.
        f.append_fails.set(true);
        let r = f.seal(&f.body(4, ABC)).unwrap_err();
        assert_eq!(r.status, 503);
        assert!(r.message.contains("take a later seal"));
        assert_eq!(f.floor(), Some(4));
        f.append_fails.set(false);
        assert_eq!(f.status(&f.body(4, ABC)), 409);
        assert!(f.seal(&f.body(5, ABC)).is_ok());
        // A corrupt floor, a missing tile or a missing checkpoint: 500 / 409, nothing appended.
        *f.floor.borrow_mut() = Some("05".into());
        assert_eq!(f.status(&f.body(6, ABC)), 500);
        *f.floor.borrow_mut() = Some("5".into());
        let size = f.log.borrow().size();
        let tile = tiles::root_tiles(6, size).unwrap().remove(0);
        let saved = f.objects.borrow_mut().remove(&tile).unwrap();
        assert_eq!(f.status(&f.body(6, ABC)), 500);
        f.objects.borrow_mut().insert(tile, saved);
        let cp = f.objects.borrow_mut().remove("checkpoint").unwrap();
        assert_eq!(f.status(&f.body(6, ABC)), 409);
        f.objects.borrow_mut().insert("checkpoint".into(), cp);
        assert_eq!(f.appended.borrow().len(), 1);
    }

    #[test]
    fn oversize_records_are_refused_before_signing() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let body = f.body(4, ABC);
        let req = SealRequest::from_bytes(&body).unwrap();
        let len = req.record_len(f.signer().public_key().algorithm());
        let r = block_on(f.sealer(len - 1).seal(&body)).unwrap_err();
        assert_eq!(r.status, 413);
        assert_eq!(f.floor(), None);
        let out = block_on(f.sealer(len).seal(&body)).unwrap();
        assert_eq!(out.record.len(), len);
    }

    #[test]
    fn outside_the_timestamp_authority_phase_there_are_no_seals() {
        // Witnessed, and Unattested (an external-genesis log): neither a seal nor a nudge, and
        // the floor untouched.
        for phase in [BootstrapPhase::Witnessed, BootstrapPhase::Unattested] {
            let f = Fake::new(phase);
            assert_eq!(f.status(&f.body(4, ABC)), 404, "{phase:?}");
            assert_eq!(f.nudge().unwrap_err().status, 404, "{phase:?}");
            assert_eq!(f.appended.borrow().len(), 0, "{phase:?}");
            assert_eq!(f.floor(), None, "{phase:?}");
        }
    }

    #[test]
    fn floors_parse_strictly() {
        assert_eq!(parse_floor("0"), Ok(0));
        assert_eq!(parse_floor("18446744073709551615"), Ok(u64::MAX));
        for bad in ["", "01", "-1", "1 ", "18446744073709551616", "x"] {
            assert!(parse_floor(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn records_are_recognised_by_the_scanner_only_when_signed() {
        // The scanner treats a record the Worker appended as a seal record; an entry that only
        // starts with the magic is ignored (and add-entry refuses such entries anyway).
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let out = f.seal(&f.body(4, ABC)).unwrap();
        assert!(rpl_tlog::seal::is_reserved_entry(&out.record));
        f.log.borrow_mut().append(b"rpl-seal-record/v1\njunk");
        f.log.borrow_mut().append(b"cover");
        let log = f.log.borrow();
        let m = f
            .policy
            .open(&f.signer().sign_checkpoint(&log.checkpoint()).unwrap())
            .unwrap();
        let mut tiles = TileSet::default();
        for (p, b) in log.tiles_for(log.size()) {
            tiles.insert(p, b);
        }
        let scan = SealScanner::scan_tiles(&f.policy, &m, &tiles).unwrap();
        assert_eq!(scan.counted().len(), 1);
        assert_eq!(scan.alarms(), []);
    }
    /// The floor refusal names the floor; the gate's refusal doesn't.
    #[test]
    fn the_floor_refusal_names_the_floor() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        f.seal(&f.body(4, ABC)).unwrap();
        let r = f.seal(&f.body(4, ABC)).unwrap_err();
        assert_eq!((r.status, r.floor), (409, Some(4)));
        let r = f.seal(&f.body(3, ABC)).unwrap_err();
        assert_eq!((r.status, r.floor), (409, Some(4)));
        // Every other refusal, including the gate's 409, carries no floor.
        let (a, b) = block_on(futures_util::future::join(
            f.seal_async(&f.body(7, ABC)),
            f.seal_async(&f.body(8, ABC)),
        ));
        assert!(a.is_ok());
        let gate = b.unwrap_err();
        assert_eq!((gate.status, gate.floor), (409, None));
        let beyond = Fake::body_over(
            &Checkpoint {
                size: 99,
                ..f.cp(9)
            },
            ABC,
        );
        assert_eq!(f.seal(&beyond).unwrap_err().floor, None);
        assert_eq!(f.seal(b"junk").unwrap_err().floor, None);
    }

    /// Stuck at the floor (the record lost, the log idle): every seal is refused at the floor; a
    /// nudge appends exactly the canonical entry; then a seal of the larger tree succeeds and
    /// counts, with no alarm.
    #[test]
    fn a_nudge_unsticks_an_idle_log_and_a_larger_seal_follows() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let size = f.log.borrow().size();
        f.lose_seal(size);
        assert_eq!(
            *f.appended.borrow(),
            Vec::<Vec<u8>>::new(),
            "the record is lost"
        );
        let r = f.seal(&f.body(size, ABC)).unwrap_err();
        assert_eq!((r.status, r.floor), (409, Some(size)));
        // The nudge.
        let out = f.nudge().unwrap();
        assert_eq!(out.record, rpl_tlog::seal::seal_nudge_entry(size));
        assert_eq!(out.metadata.leaf_index, size);
        assert_eq!(*f.appended.borrow(), std::slice::from_ref(&out.record));
        assert_eq!(f.floor(), Some(size), "a nudge moves no floor");
        // The log is past the floor now: a second nudge is refused (it can't spam a live log).
        let r = f.nudge().unwrap_err();
        assert_eq!((r.status, r.floor), (409, None));
        assert!(r.message.contains("no nudge needed"), "{}", r.message);
        assert_eq!(f.appended.borrow().len(), 1);
        // A seal of the larger tree passes the floor and counts.
        let sealed = f.seal(&f.body(size + 1, ABC)).unwrap();
        assert_eq!(f.floor(), Some(size + 1));
        f.log.borrow_mut().append(b"cover");
        let scan = f.scan();
        let counted: Vec<(u64, u64)> = scan
            .counted()
            .iter()
            .map(|c| (c.checkpoint().size, c.leaf_index()))
            .collect();
        assert_eq!(counted, [(size + 1, sealed.metadata.leaf_index)]);
        assert_eq!(scan.alarms(), []);
    }

    /// A nudge is refused whenever the log's size is above the floor: before any seal (floor 0),
    /// after a successful seal (its record follows the floor), and outside the phase.
    #[test]
    fn a_nudge_is_refused_unless_the_log_is_stuck() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let r = f.nudge().unwrap_err();
        assert_eq!((r.status, r.floor), (409, None));
        f.seal(&f.body(4, ABC)).unwrap();
        assert_eq!(f.nudge().unwrap_err().status, 409);
        // Sealed the whole log: its record still puts the size above the floor.
        let size = f.log.borrow().size();
        f.seal(&f.body(size, ABC)).unwrap();
        assert_eq!(f.nudge().unwrap_err().status, 409);
        assert_eq!(f.appended.borrow().len(), 2, "only the two records");
        // No checkpoint: 409, nothing appended.
        let cp = f.objects.borrow_mut().remove("checkpoint").unwrap();
        assert_eq!(f.nudge().unwrap_err().status, 409);
        f.objects.borrow_mut().insert("checkpoint".into(), cp);
        // A corrupt floor fails closed.
        *f.floor.borrow_mut() = Some("01".into());
        assert_eq!(f.nudge().unwrap_err().status, 500);
        assert_eq!(f.appended.borrow().len(), 2);
        let w = Fake::new(BootstrapPhase::Witnessed);
        assert_eq!(w.nudge().unwrap_err().status, 404);
        // Too small an entry limit: 413, nothing appended.
        let g = Fake::new(BootstrapPhase::TimestampAuthority);
        let size = g.log.borrow().size();
        g.lose_seal(size);
        let r = block_on(g.sealer(5).nudge()).unwrap_err();
        assert_eq!(r.status, 413);
        assert_eq!(*g.appended.borrow(), Vec::<Vec<u8>>::new());
    }

    /// N2: no floor set (or a floor of 0) or an empty log: nothing to unstick, never a nudge for
    /// floor 0, nothing appended, the floor untouched.
    #[test]
    fn a_nudge_is_refused_without_a_floor_or_on_an_empty_log() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        // An empty log (a size-0 checkpoint), as before the genesis is sequenced.
        let empty = rpl_tlog::memlog::MemLog::new(f.policy.origin());
        let note = f.signer().sign_checkpoint(&empty.checkpoint()).unwrap();
        f.objects.borrow_mut().insert("checkpoint".into(), note);
        for floor in [None, Some("0"), Some("5")] {
            *f.floor.borrow_mut() = floor.map(str::to_owned);
            let r = f.nudge().unwrap_err();
            assert_eq!((r.status, r.floor), (409, None), "{floor:?}");
            assert!(r.message.contains("no nudge needed"), "{}", r.message);
            assert_eq!(f.appended.borrow().len(), 0, "{floor:?}");
            assert_eq!(*f.floor.borrow(), floor.map(str::to_owned));
        }
        // No floor yet, on a non-empty log: refused for the floor, not for the size.
        let g = Fake::new(BootstrapPhase::TimestampAuthority);
        let r = g.nudge().unwrap_err();
        assert_eq!(r.status, 409);
        assert!(r.message.contains("no seal floor"), "{}", r.message);
        assert_eq!(g.appended.borrow().len(), 0);
    }

    /// The gate: two concurrent nudges, one runs.
    #[test]
    fn concurrent_nudges_append_one() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let size = f.log.borrow().size();
        f.lose_seal(size);
        // Concurrently: one nudge runs, the other request (nudge or seal) is refused by the gate.
        let (a, b) = block_on(futures_util::future::join(f.nudge_async(), f.nudge_async()));
        assert!(a.is_ok());
        let gate = b.unwrap_err();
        assert_eq!((gate.status, gate.floor), (409, None));
        assert!(gate.message.contains("in progress"), "{}", gate.message);
        assert_eq!(f.appended.borrow().len(), 1);
    }

    /// A nudge and a seal exclude each other: the seal is refused by the gate, not the floor.
    #[test]
    fn a_nudge_and_a_seal_exclude_each_other() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let size = f.log.borrow().size();
        f.lose_seal(size);
        let body = f.body(size, ABC);
        let (nudged, sealed) = block_on(futures_util::future::join(
            f.nudge_async(),
            f.seal_async(&body),
        ));
        assert!(nudged.is_ok());
        assert_eq!(
            sealed.unwrap_err().floor,
            None,
            "the gate refused it, not the floor"
        );
    }

    /// A nudge whose request is dropped while its entry waits in the pool keeps the gate closed
    /// until its round: at most one nudge per round.
    #[test]
    fn a_dropped_nudge_keeps_the_gate_closed_until_its_round() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let size = f.log.borrow().size();
        f.lose_seal(size);
        f.manual_rounds.set(true);
        {
            let mut fut = std::pin::pin!(f.nudge_async());
            let mut cx = Context::from_waker(Waker::noop());
            for _ in 0..1_000 {
                if !f.pool.borrow().is_empty() {
                    break;
                }
                assert!(fut.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(f.pool.borrow().len(), 1, "the nudge is in the pool");
        }
        let closed = |f: &Fake| {
            let mut fut = std::pin::pin!(f.nudge_async());
            let mut cx = Context::from_waker(Waker::noop());
            let r = (0..1_000)
                .find_map(|_| match fut.as_mut().poll(&mut cx) {
                    Poll::Ready(r) => Some(r),
                    Poll::Pending => None,
                })
                .expect("a second nudge was admitted while the first is in the pool")
                .unwrap_err();
            assert_eq!(r.status, 409);
            assert!(r.message.contains("sequencing round"), "{}", r.message);
        };
        closed(&f);
        f.drive();
        closed(&f);
        f.run_round();
        f.drive();
        assert!(f.tasks.borrow().is_empty());
        assert_eq!(
            *f.appended.borrow(),
            [rpl_tlog::seal::seal_nudge_entry(size)]
        );
        f.manual_rounds.set(false);
        assert!(f.seal(&f.body(size + 1, ABC)).is_ok());
    }

    /// The stale-read race: the "lost" record was in fact sequenced, but the bucket's checkpoint
    /// still shows the size at the floor. A nudge then only appends one ordinary entry after the
    /// record; the next seal is for a larger size; both records count, and nothing alarms.
    #[test]
    fn a_nudge_in_the_stale_checkpoint_race_raises_no_alarm() {
        let f = Fake::new(BootstrapPhase::TimestampAuthority);
        let size = f.log.borrow().size();
        let stale = f.objects.borrow()["checkpoint"].clone();
        let first = f.seal(&f.body(size, ABC)).unwrap();
        assert_eq!(first.metadata.leaf_index, size);
        // The bucket serves the checkpoint from before the record.
        f.objects.borrow_mut().insert("checkpoint".into(), stale);
        let nudge = f.nudge().unwrap();
        assert_eq!(nudge.metadata.leaf_index, size + 1);
        assert_eq!(nudge.record, rpl_tlog::seal::seal_nudge_entry(size));
        // The round republished the real checkpoint; a seal of the larger tree follows.
        let later = f.log.borrow().size();
        f.seal(&f.body(later, ABC)).unwrap();
        f.log.borrow_mut().append(b"cover");
        let scan = f.scan();
        let sizes: Vec<u64> = scan.counted().iter().map(|c| c.checkpoint().size).collect();
        assert_eq!(sizes, [size, later]);
        assert_eq!(scan.alarms(), []);
        assert_eq!(f.floor(), Some(later));
    }
}
