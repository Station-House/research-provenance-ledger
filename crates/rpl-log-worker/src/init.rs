//! `POST /init`: makes sure the log has started, for a log that never receives an `add-entry`
//! (a deployment whose `SUBMIT_TOKEN` is unset, so `add-entry` fails closed), independent of the
//! Workers runtime so it can be tested natively. The Sequencer Durable Object runs [`init`] over
//! Azul's sequencer and its R2 bucket.
//!
//! # Why it is needed
//!
//! Azul's `GenericSequencer` creates the log (its size-0 checkpoint), queues the log's initial
//! entry (the genesis, entry 0) and sets the sequencing alarm only in its private `initialize`,
//! which runs from its `fetch` or `alarm`; and the alarm is first set by `initialize`. Only
//! `add-entry` reaches Azul's `fetch`: `/seal` and `/seal/nudge` are handled by our own `Sealer`,
//! which reads the log's checkpoint first and refuses with `409` while there is none. So
//! without a submission nothing starts the log, and nothing can be sealed.
//!
//! # What it does
//!
//! 1. [`Initialize::initialize`]: the Sequencer sends Azul's `fetch` an internal request for
//!    [`INIT_ENDPOINT`], a path Azul doesn't route. Azul's `fetch` runs `initialize` first (if
//!    this instance hasn't), returning its error if it fails, and only then matches the path:
//!    neither `ENTRY_ENDPOINT` nor `BATCH_ENDPOINT`, so it answers `404 unknown endpoint`
//!    without reading a body or touching the pool. A `404` therefore means the sequencer is
//!    initialized; anything else is an error.
//! 2. The log's current checkpoint, read from the bucket and opened under the genesis policy
//!    (as `/seal` reads it), gives the size reported in the answer ([`InitStatus`]).
//!
//! # Why it is safe
//!
//! - **It appends nothing of its own.** The only entry that can enter the pool is the one
//!   Azul's `initialize` queues itself: the genesis, and only when the log is empty. The internal
//!   request carries no entry, and Azul never adds one for an unknown path.
//! - **Idempotent.** Azul's `initialize` runs once per Durable Object instance (its `initialized`
//!   flag, under its init mutex; and it creates the log only if no checkpoint exists). A repeat
//!   `/init` finds it done and only reads the checkpoint. A new instance (after an eviction or a
//!   deployment) initializes on its first request or alarm anyway, `/init` or not.
//! - **No gate bypassed.** `/init` is gated in the frontend by `SEAL_TOKEN` (the same
//!   constant-time, fail-closed check as `/seal`); `SUBMIT_TOKEN` never opens it. It doesn't go
//!   through `/seal`'s gate or floor because it never appends a seal record or a nudge.

use rpl_tlog::WitnessPolicy;

use crate::{
    batch_writer::BatchStore,
    seal::{Refusal, current_head},
};

/// The Sequencer Durable Object's internal path for `/init` (not a public route, and not a path
/// Azul's sequencer routes: see the module documentation).
pub(crate) const INIT_ENDPOINT: &str = "/rpl_init";

/// Makes sure Azul's sequencer is initialized (the log created, the genesis queued if it is
/// empty, the sequencing alarm set).
pub(crate) trait Initialize {
    /// `Ok` once the sequencer is initialized, or why it couldn't be.
    fn initialize(&self) -> impl Future<Output = Result<(), String>>;
}

/// What `/init` reports: the size of the log's current checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InitStatus {
    /// The current checkpoint's size: `0` until the first round has sequenced the genesis.
    pub size: u64,
}

impl InitStatus {
    /// The `200` body: `initializing: checkpoint size 0` before the first round, else
    /// `initialized: checkpoint size <n>`, then a newline.
    pub(crate) fn body(self) -> String {
        if self.size == 0 {
            "initializing: checkpoint size 0\n".to_owned()
        } else {
            format!("initialized: checkpoint size {}\n", self.size)
        }
    }
}

/// `/init`, inside the Durable Object: initializes the sequencer, then reports the size of the
/// log's checkpoint. Reads only; the store is never written.
///
/// # Errors
///
/// `503` if the sequencer couldn't initialize (retry; the error is the sequencer's, logged by
/// the caller); otherwise `500`: the checkpoint can't be read or doesn't open under the genesis
/// policy (as `/seal` reads it), or there is none although the sequencer reported itself
/// initialized. That last one is `/seal`'s `409` (the log hasn't started), but once `initialize`
/// has succeeded it can only be a fault on the server's side (the bucket lost the checkpoint, or
/// Azul answered before initializing), never the client's.
pub(crate) async fn init<I: Initialize, S: BatchStore>(
    sequencer: &I,
    store: &S,
    policy: &WitnessPolicy,
) -> Result<InitStatus, Refusal> {
    sequencer.initialize().await.map_err(|e| Refusal {
        status: 503,
        message: format!("the sequencer couldn't initialize ({e}); retry\n"),
        floor: None,
    })?;
    let head = current_head(store, policy).await.map_err(|r| {
        if r.status == 409 {
            Refusal {
                status: 500,
                message: "the sequencer reported initialized, but the log has no checkpoint\n"
                    .to_owned(),
                floor: None,
            }
        } else {
            r
        }
    })?;
    Ok(InitStatus { size: head.size })
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell},
        collections::BTreeMap,
        task::{Context, Poll, Waker},
    };

    use rpl_tlog::{BootstrapPhase, Genesis, GenesisParams, LogSigner, memlog::MemLog};

    use super::*;
    use crate::{batch_writer::tests::fast_key, test_only_tsa as tsa};

    fn block_on<T>(fut: impl Future<Output = T>) -> T {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
                return v;
            }
        }
    }

    type TestRng = getrandom::rand_core::UnwrapErr<getrandom::SysRng>;

    /// A model of Azul's sequencer and its bucket, as `/init` sees them: `initialize` creates the
    /// log (a size-0 checkpoint) if there is none and queues the genesis on an empty log, once
    /// per instance; a round sequences the pool. The bucket refuses writes from `/init`.
    struct Fake {
        genesis: Genesis,
        policy: WitnessPolicy,
        signer: LogSigner<TestRng>,
        log: RefCell<MemLog>,
        objects: RefCell<BTreeMap<String, Vec<u8>>>,
        pool: RefCell<Vec<Vec<u8>>>,
        initialized: Cell<bool>,
        initialize_calls: Cell<u32>,
        fail: Cell<bool>,
        reads: Cell<u32>,
    }

    impl Fake {
        fn new() -> Self {
            let key = fast_key(41);
            let genesis = Genesis::new(GenesisParams {
                origin: crate::CONFIG.origin.clone(),
                log_keys: vec![key.public_key().clone()],
                witnesses: vec![],
                k: 0,
                timestamp_authorities: tsa::authorities(),
                k_tsa: 3,
                bootstrap: BootstrapPhase::TimestampAuthority,
            })
            .unwrap();
            let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
            let signer = LogSigner::new(
                &genesis,
                key,
                getrandom::rand_core::UnwrapErr(getrandom::SysRng),
            )
            .unwrap();
            Self {
                log: RefCell::new(MemLog::new(genesis.origin())),
                genesis,
                policy,
                signer,
                objects: RefCell::default(),
                pool: RefCell::default(),
                initialized: Cell::new(false),
                initialize_calls: Cell::new(0),
                fail: Cell::new(false),
                reads: Cell::new(0),
            }
        }

        fn publish(&self) {
            let log = self.log.borrow();
            let mut objects = self.objects.borrow_mut();
            for (path, bytes) in log.tiles_for(log.size()) {
                objects.insert(path, bytes);
            }
            let note = self.signer.sign_checkpoint(&log.checkpoint()).unwrap();
            objects.insert("checkpoint".into(), note);
        }

        /// A sequencing round (the alarm): the pool's entries, in order.
        fn run_round(&self) {
            for entry in std::mem::take(&mut *self.pool.borrow_mut()) {
                self.log.borrow_mut().append(&entry);
            }
            self.publish();
        }

        fn init(&self) -> Result<InitStatus, Refusal> {
            block_on(init(self, self, &self.policy))
        }
    }

    impl Initialize for Fake {
        fn initialize(&self) -> impl Future<Output = Result<(), String>> {
            std::future::ready(self.initialize_now())
        }
    }

    impl Fake {
        fn initialize_now(&self) -> Result<(), String> {
            self.initialize_calls.set(self.initialize_calls.get() + 1);
            if self.fail.get() {
                return Err("failed to create: storage unavailable".into());
            }
            if self.initialized.get() {
                return Ok(());
            }
            if !self.objects.borrow().contains_key("checkpoint") {
                self.publish();
            }
            if self.log.borrow().size() == 0 {
                self.pool
                    .borrow_mut()
                    .push(self.genesis.as_bytes().to_vec());
            }
            self.initialized.set(true);
            Ok(())
        }
    }

    impl BatchStore for Fake {
        fn get(&self, key: &str) -> impl Future<Output = Result<Option<Vec<u8>>, String>> {
            self.reads.set(self.reads.get() + 1);
            std::future::ready(Ok(self.objects.borrow().get(key).cloned()))
        }

        fn put_if_absent(
            &self,
            _key: &str,
            _bytes: Vec<u8>,
        ) -> impl Future<Output = Result<bool, String>> {
            std::future::ready(Err("/init never writes objects".into()))
        }
    }

    /// The first `/init` starts the log (initializing, size 0, the genesis queued); after the
    /// first round it reports size 1; repeat calls change nothing and queue nothing.
    #[test]
    fn init_starts_the_log_once_and_reports_its_size() {
        let fake = Fake::new();
        assert_eq!(fake.init().unwrap(), InitStatus { size: 0 });
        assert_eq!(
            fake.init().unwrap().body(),
            "initializing: checkpoint size 0\n"
        );
        assert_eq!(*fake.pool.borrow(), vec![fake.genesis.as_bytes().to_vec()]);
        fake.run_round();
        let after = fake.objects.borrow().clone();
        for _ in 0..3 {
            let status = fake.init().unwrap();
            assert_eq!(status, InitStatus { size: 1 });
            assert_eq!(status.body(), "initialized: checkpoint size 1\n");
        }
        assert_eq!(*fake.objects.borrow(), after, "/init wrote nothing");
        assert!(
            fake.pool.borrow().is_empty(),
            "nothing queued after the genesis"
        );
        fake.run_round();
        assert_eq!(fake.log.borrow().size(), 1);
        assert_eq!(fake.initialize_calls.get(), 5);
        // Leaf 0 is the genesis, and the size-1 root is its pin.
        assert_eq!(fake.log.borrow().checkpoint().root, fake.genesis.pin());
    }

    /// A sequencer that can't initialize: `503`, and the checkpoint isn't read.
    #[test]
    fn a_failed_initialization_is_503_and_reads_nothing() {
        let fake = Fake::new();
        fake.fail.set(true);
        let refusal = fake.init().unwrap_err();
        assert_eq!(refusal.status, 503);
        assert!(
            refusal.message.contains("storage unavailable"),
            "{refusal:?}"
        );
        assert!(refusal.message.ends_with("; retry\n"));
        assert_eq!(refusal.floor, None);
        assert_eq!(fake.reads.get(), 0);
        assert!(fake.objects.borrow().is_empty() && fake.pool.borrow().is_empty());
        // Retried once the sequencer can initialize.
        fake.fail.set(false);
        assert_eq!(fake.init().unwrap(), InitStatus { size: 0 });
    }

    /// The checkpoint is read as `/seal` reads it: one that doesn't open under the genesis
    /// policy is a `500`, never a size.
    #[test]
    fn a_checkpoint_that_does_not_open_is_500() {
        let fake = Fake::new();
        fake.init().unwrap();
        let mut cp = fake.objects.borrow()["checkpoint"].clone();
        let last = cp.len() - 2;
        cp[last] ^= 1;
        fake.objects.borrow_mut().insert("checkpoint".into(), cp);
        assert_eq!(fake.init().unwrap_err().status, 500);
    }

    /// A sequencer that reports itself initialized without having created the log (here, a
    /// no-op): the missing checkpoint is a server fault, `500`, not `/seal`'s `409`.
    #[test]
    fn no_checkpoint_after_initializing_is_500() {
        struct NoOp;
        impl Initialize for NoOp {
            fn initialize(&self) -> impl Future<Output = Result<(), String>> {
                std::future::ready(Ok(()))
            }
        }
        let fake = Fake::new();
        let refusal = block_on(init(&NoOp, &fake, &fake.policy)).unwrap_err();
        assert_eq!(refusal.status, 500);
        assert_eq!(
            refusal.message,
            "the sequencer reported initialized, but the log has no checkpoint\n"
        );
        assert_eq!(refusal.floor, None);
        assert_eq!(fake.reads.get(), 1);
        assert!(fake.objects.borrow().is_empty() && fake.pool.borrow().is_empty());
    }

    /// The internal path is one Azul's sequencer doesn't route, so its `fetch` answers it with
    /// `404` after initializing, and never as an entry or a batch; and it isn't `/seal`'s.
    #[test]
    fn the_internal_path_is_not_one_azul_routes() {
        assert_ne!(INIT_ENDPOINT, generic_log_worker::ENTRY_ENDPOINT);
        // Azul's `BATCH_ENDPOINT` is private: its value at the pinned rev.
        assert_ne!(INIT_ENDPOINT, "/add_batch");
        assert_ne!(INIT_ENDPOINT, crate::seal::SEAL_ENDPOINT);
        assert_ne!(INIT_ENDPOINT, crate::seal::SEAL_NUDGE_ENDPOINT);
    }
}
