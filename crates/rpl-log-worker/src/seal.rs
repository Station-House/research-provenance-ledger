//! `POST /seal`: appending one seal record (SPEC §7.2, D57), independent of the Workers runtime
//! so it can be tested natively. The Sequencer Durable Object runs [`handle_seal`] over its R2
//! bucket, its Durable Object storage and its own pool ([`Sealer`]).
//!
//! # What is checked before anything is appended
//!
//! Every failure means no append (and nothing signed):
//!
//! 1. no other seal is in progress in this Durable Object ([`SealGate`]);
//! 2. the genesis is in the timestamp-authority phase;
//! 3. the body is a well-formed `rpl-seal-request/v1` (`rpl_tlog::seal`);
//! 4. `size(S)` is above the persisted **seal floor** (the size of the last seal record this
//!    log appended);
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
//! - **Floor first.** The floor is written, and the write awaited, before the record enters the
//!   pool; a request with `size(S) ≤ floor` is refused. So once a record for a size can be in
//!   the pool, no later request for that or a smaller size gets past step 4.
//! - **Crashes.** If the isolate dies after the floor write and before the record is sequenced
//!   (the pool is in memory), the record is lost and the floor has moved: the operator takes a
//!   later, larger seal. A missing seal only delays; a duplicate would be a misbehaviour proof.
//!   If the floor write fails, nothing is appended. If the Durable Object's storage were lost,
//!   Azul's sequencer refuses to run at all (its checkpoint is kept in the same storage).
//! - **Nothing else appends seal records.** `POST /add-entry` refuses any entry that starts with
//!   `rpl-seal-record/` (`rpl_tlog::seal::is_reserved_entry`), so a copy of a valid record can't be
//!   resubmitted as a duplicate.

use std::{cell::Cell, future::Future};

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
    /// The entry's metadata once sequenced, or why it wasn't.
    fn append(&self, entry: Vec<u8>) -> impl Future<Output = Result<RplSequenceMetadata, String>>;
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

/// Why a seal request was refused: an HTTP status and a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The status.
    pub status: u16,
    /// The message (one line, ending with a newline).
    pub message: String,
}

fn refuse(status: u16, message: impl std::fmt::Display) -> Refusal {
    Refusal {
        status,
        message: format!("{message}\n"),
    }
}

/// Admits one seal request at a time (a Durable Object runs one isolate, so a [`Cell`] is
/// enough; the guard releases it however the request ends).
#[derive(Debug, Default)]
pub(crate) struct SealGate {
    busy: Cell<bool>,
}

/// Holds the [`SealGate`] until dropped.
pub(crate) struct SealPass<'a>(&'a SealGate);

impl SealGate {
    /// The pass, or `None` if a seal is in progress.
    pub(crate) fn try_enter(&self) -> Option<SealPass<'_>> {
        if self.busy.replace(true) {
            None
        } else {
            Some(SealPass(self))
        }
    }
}

impl Drop for SealPass<'_> {
    fn drop(&mut self) {
        self.0.busy.set(false);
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
async fn current_head<S: BatchStore>(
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

/// What a seal needs: the gate, the bucket (tiles and checkpoint), the floor, the pool, the log
/// signer, the genesis policy and the entry limit.
pub(crate) struct Sealer<'a, S, F, A, R> {
    /// One seal at a time.
    pub gate: &'a SealGate,
    /// The public bucket: the log's tiles and checkpoint.
    pub store: &'a S,
    /// The seal floor.
    pub floor: &'a F,
    /// The sequencer's pool.
    pub appender: &'a A,
    /// The log signer (kind 3).
    pub signer: &'a LogSigner<R>,
    /// The genesis policy.
    pub policy: &'a WitnessPolicy,
    /// The configured `max_entry_size`.
    pub max_entry_size: usize,
}

impl<S: BatchStore, F: FloorStore, A: Appender, R: CryptoRng> Sealer<'_, S, F, A, R> {
    /// Handles one `POST /seal` body (see the [module documentation](self)): returns the
    /// appended record and its metadata, or the refusal.
    ///
    /// # Errors
    ///
    /// `404` outside the timestamp-authority phase; `409` while another seal is in progress, for
    /// `size(S) ≤` the floor, or for a log with no checkpoint; `400` for a malformed body; `422`
    /// for a request the log refuses (origin, size, root, tokens); `413` for a record over
    /// `max_entry_size`; `503` when the floor can't be written (nothing appended) or the append
    /// fails after the floor moved (take a later seal); `500` for an internal failure.
    pub(crate) async fn seal(&self, body: &[u8]) -> Result<SealOutcome, Refusal> {
        let Some(_pass) = self.gate.try_enter() else {
            return Err(refuse(409, "another seal is in progress; retry"));
        };
        self.seal_exclusive(body).await
    }

    async fn seal_exclusive(&self, body: &[u8]) -> Result<SealOutcome, Refusal> {
        let Self {
            store,
            floor,
            appender,
            signer,
            policy,
            max_entry_size,
            ..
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
            return Err(refuse(
                409,
                format!(
                    "seal sizes must strictly increase: size {} is not above the seal floor {current}",
                    sealed.size
                ),
            ));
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
        let metadata = appender.append(record.clone()).await.map_err(|e| {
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
        pin::Pin,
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

    /// The log, its bucket (tiles and checkpoint), its floor and its pool, in memory.
    struct Fake {
        policy: WitnessPolicy,
        signer: LogSigner<TestRng>,
        log: RefCell<MemLog>,
        objects: RefCell<BTreeMap<String, Vec<u8>>>,
        floor: RefCell<Option<String>>,
        floor_fails: Cell<bool>,
        append_fails: Cell<bool>,
        appended: RefCell<Vec<Vec<u8>>>,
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
        async fn append(&self, entry: Vec<u8>) -> Result<RplSequenceMetadata, String> {
            YieldOnce(false).await;
            if self.append_fails.get() {
                return Err("pool full".into());
            }
            self.appended.borrow_mut().push(entry.clone());
            let mut log = self.log.borrow_mut();
            let old = log.size();
            let leaf_index = log.append(&entry);
            drop(log);
            self.publish();
            Ok(RplSequenceMetadata {
                leaf_index,
                timestamp: 1,
                old_tree_size: old,
            })
        }
    }

    impl Fake {
        fn new(phase: BootstrapPhase) -> Self {
            let key: SigningKey = fast_key(31);
            let mut params = GenesisParams {
                origin: crate::CONFIG.origin.clone(),
                log_keys: vec![key.public_key().clone()],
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
            let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
            let signer = LogSigner::new(
                &genesis,
                key,
                getrandom::rand_core::UnwrapErr(getrandom::SysRng),
            )
            .unwrap();
            let mut log = MemLog::new(genesis.origin());
            log.append(genesis.as_bytes());
            for i in 1..12u8 {
                log.append(format!("entry {i}").as_bytes());
            }
            let fake = Self {
                policy,
                signer,
                log: RefCell::new(log),
                objects: RefCell::default(),
                floor: RefCell::default(),
                floor_fails: Cell::new(false),
                append_fails: Cell::new(false),
                appended: RefCell::default(),
                gate: SealGate::default(),
            };
            fake.publish();
            fake
        }

        /// Writes the log's tiles and signed checkpoint to the bucket, as a round does.
        fn publish(&self) {
            let log = self.log.borrow();
            let mut objects = self.objects.borrow_mut();
            for (path, bytes) in log.tiles_for(log.size()) {
                objects.insert(path, bytes);
            }
            let note = self.signer.sign_checkpoint(&log.checkpoint()).unwrap();
            objects.insert("checkpoint".into(), note);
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

        fn sealer(&self, max_entry_size: usize) -> Sealer<'_, Self, Self, Self, TestRng> {
            Sealer {
                gate: &self.gate,
                store: self,
                floor: self,
                appender: self,
                signer: &self.signer,
                policy: &self.policy,
                max_entry_size,
            }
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
            .open(&f.signer.sign_checkpoint(&log.checkpoint()).unwrap())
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
        let len = req.record_len(f.signer.public_key().algorithm());
        let r = block_on(f.sealer(len - 1).seal(&body)).unwrap_err();
        assert_eq!(r.status, 413);
        assert_eq!(f.floor(), None);
        let out = block_on(f.sealer(len).seal(&body)).unwrap();
        assert_eq!(out.record.len(), len);
    }

    #[test]
    fn outside_the_timestamp_authority_phase_there_are_no_seals() {
        let f = Fake::new(BootstrapPhase::Witnessed);
        assert_eq!(f.status(&f.body(4, ABC)), 404);
        assert_eq!(f.appended.borrow().len(), 0);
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
            .open(&f.signer.sign_checkpoint(&log.checkpoint()).unwrap())
            .unwrap();
        let mut tiles = TileSet::default();
        for (p, b) in log.tiles_for(log.size()) {
            tiles.insert(p, b);
        }
        let scan = SealScanner::scan_tiles(&f.policy, &m, &tiles).unwrap();
        assert_eq!(scan.counted().len(), 1);
        assert_eq!(scan.alarms(), []);
    }
}
