// The Durable Object classes follow the shape of Azul's `ct_worker` (Copyright (c) 2025
// Cloudflare, Inc.; BSD-3-Clause, https://opensource.org/licenses/BSD-3-Clause).

//! The Sequencer Durable Object: Azul's `GenericSequencer`, signing checkpoints with the
//! composite key and writing one signed receipt batch per sequencing round from its checkpoint
//! callback; the operator's seal requests (`/seal`, D57) and seal nudges (`/seal/nudge`),
//! serialised here so the seal floor holds ([`crate::seal`]); and the operator's `/init`, which
//! starts a log that receives no `add-entry` ([`crate::init`]).

use std::{rc::Rc, time::Duration};

use generic_log_worker::{
    CheckpointCallbacker, ENTRY_ENDPOINT, GenericSequencer, SequencerConfig, deserialize,
    load_public_bucket, serialize,
};
use rpl_tlog::WitnessPolicy;
use signed_note::KeyName;
use tlog_checkpoint::UnixTimestampMillis;
use tlog_entry::{PendingLogEntry as _, PendingLogEntryBlob, TlogTilesPendingLogEntry};
#[allow(clippy::wildcard_imports)]
use worker::*;

#[cfg(any(test, feature = "test-only-hooks"))]
use crate::seal::TEST_ONLY_DROP_RECORD_HEADER;
use crate::{
    CONFIG, RplLogEntry, RplSequenceMetadata,
    batch_writer::{Round, write_receipt_batch},
    init::{INIT_ENDPOINT, Initialize},
    seal::{
        Appender, Detach, FloorStore, Refusal, SEAL_ENDPOINT, SEAL_FLOOR_KEY, SEAL_NUDGE_ENDPOINT,
        SealGate, SealOutcome, Sealer, Task, parse_floor,
    },
    signer::{GenesisCheckpointKeys, RplCheckpointSource, RplSigner, build_signer},
    storage::{BucketCheckpoint, R2Store, SequencerCheckpoints},
};

type Inner =
    GenericSequencer<RplLogEntry, RplSequenceMetadata, RplCheckpointSource<SequencerCheckpoints>>;

/// A running sequencer: Azul's, plus what `/seal` needs.
struct Running {
    /// Shared with `/seal`'s detached appends ([`PoolAppender`]).
    seq: Rc<Inner>,
    signer: Rc<RplSigner>,
    policy: Rc<WitnessPolicy>,
    store: R2Store,
    storage: Storage,
    gate: SealGate,
}

/// The sequencer, or why it refused to start (a bad key or configuration). A refused sequencer
/// answers every request and alarm with an error and never signs.
#[durable_object(alarm)]
struct Sequencer(std::result::Result<Running, String>);

impl DurableObject for Sequencer {
    fn new(state: State, env: Env) -> Self {
        let signer = match build_signer(&env) {
            Ok(s) => s,
            Err(e) => {
                log::error!("{}: sequencer refusing to start: {e}", CONFIG.name);
                return Sequencer(Err(e));
            }
        };
        // `build_signer` ran `check_config`, so the log is built.
        let policy = match crate::log().policy() {
            Ok(p) => Rc::new(p),
            Err(e) => return Sequencer(Err(format!("genesis policy: {e}"))),
        };
        let keys = match GenesisCheckpointKeys::of_log(crate::log()) {
            Ok(k) => Rc::new(k),
            Err(e) => return Sequencer(Err(format!("genesis log keys: {e}"))),
        };
        let bucket = match load_public_bucket(&env, &CONFIG.name) {
            Ok(b) => b,
            Err(e) => return Sequencer(Err(format!("public bucket: {e}"))),
        };
        let origin = match KeyName::new(CONFIG.origin.clone()) {
            Ok(o) => o,
            Err(e) => return Sequencer(Err(format!("origin: {e}"))),
        };
        let storage = state.storage();
        let store = R2Store(bucket.clone());
        let config = SequencerConfig {
            name: CONFIG.name.clone(),
            origin,
            checkpoint_source: RplCheckpointSource::new(
                Rc::clone(&signer),
                keys,
                SequencerCheckpoints {
                    storage: state.storage(),
                    bucket: BucketCheckpoint(R2Store(bucket.clone())),
                },
            ),
            checkpoint_extension: Box::new(|_| vec![]),
            sequence_interval: Duration::from_millis(CONFIG.p_batch_millis),
            max_sequence_skips: CONFIG.max_sequence_skips,
            sequence_skip_threshold_millis: CONFIG.sequence_skip_threshold_millis,
            enable_dedup: true,
            max_tree_size: None,
            location_hint: CONFIG.location_hint.clone(),
            checkpoint_callback: receipt_batch_callback(
                Rc::clone(&signer),
                Rc::clone(&policy),
                bucket,
            ),
            durable_checkpoint_callback: true,
            checkpoint_callback_on_idle: false,
        };
        Sequencer(Ok(Running {
            seq: Rc::new(GenericSequencer::new(state, env, config)),
            signer,
            policy,
            store,
            storage,
            gate: SealGate::default(),
        }))
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match &self.0 {
            Ok(running) if req.path() == SEAL_ENDPOINT => running.seal(req).await,
            Ok(running) if req.path() == SEAL_NUDGE_ENDPOINT => running.nudge().await,
            Ok(running) if req.path() == INIT_ENDPOINT => running.init().await,
            Ok(running) => running.seq.fetch(req).await,
            Err(e) => Err(Error::RustError(format!("sequencer refused to start: {e}"))),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        match &self.0 {
            Ok(running) => running.seq.alarm().await,
            Err(e) => Err(Error::RustError(format!("sequencer refused to start: {e}"))),
        }
    }
}

impl Running {
    /// The seal handler over this object's gate, bucket, floor, pool and signer.
    fn sealer<'a>(
        &'a self,
        floor: &'a DoFloor<'a>,
        appender: &'a PoolAppender,
    ) -> Sealer<'a, R2Store, DoFloor<'a>, PoolAppender, SpawnLocal, crate::signer::Rng> {
        Sealer {
            gate: &self.gate,
            store: &self.store,
            floor,
            appender,
            detach: &SpawnLocal,
            signer: &self.signer,
            policy: &self.policy,
            max_entry_size: usize::try_from(CONFIG.max_entry_size).unwrap_or(usize::MAX),
            #[cfg(any(test, feature = "test-only-hooks"))]
            test_only_drop_record: false,
        }
    }

    /// `/seal`, inside the Durable Object: one at a time, floor first ([`crate::seal`]).
    async fn seal(&self, mut req: Request) -> Result<Response> {
        // TEST-ONLY (compiled only with the `test-only-hooks` feature): honoured only when
        // `crate::test_only_hooks` holds (the configuration's flag and a genesis pinning only
        // TEST-ONLY authorities); the frontend forwards the header only then, and it is checked
        // again here.
        #[cfg(any(test, feature = "test-only-hooks"))]
        let test_only_drop_record = crate::test_only_hooks()
            && req.headers().get(TEST_ONLY_DROP_RECORD_HEADER)?.as_deref() == Some("1");
        let body = req.bytes().await?;
        let floor = DoFloor(&self.storage);
        let appender = PoolAppender(Rc::clone(&self.seq));
        let sealer = self.sealer(&floor, &appender);
        #[cfg(any(test, feature = "test-only-hooks"))]
        let sealer = Sealer {
            test_only_drop_record,
            ..sealer
        };
        let result = sealer.seal(&body).await;
        respond("seal record", result)
    }

    /// `/seal/nudge`, inside the Durable Object, under the same gate ([`crate::seal`]).
    async fn nudge(&self) -> Result<Response> {
        let floor = DoFloor(&self.storage);
        let appender = PoolAppender(Rc::clone(&self.seq));
        let result = self.sealer(&floor, &appender).nudge().await;
        respond("seal nudge", result)
    }

    /// `/init`, inside the Durable Object ([`crate::init`]): `200` with the checkpoint's size,
    /// or the refusal's status and message.
    async fn init(&self) -> Result<Response> {
        match crate::init::init(&AzulInit(&self.seq), &self.store, &self.policy).await {
            Ok(status) => {
                log::info!(
                    "{}: init: the sequencer is initialized; checkpoint size {}",
                    CONFIG.name,
                    status.size
                );
                Response::ok(status.body())
            }
            Err(refusal) => {
                log::error!(
                    "{}: init failed: {}",
                    CONFIG.name,
                    refusal.message.trim_end()
                );
                Response::error(refusal.message, refusal.status)
            }
        }
    }
}

/// Initializes Azul's sequencer through its own `fetch`, with an internal request for
/// [`INIT_ENDPOINT`], a path it doesn't route: its `fetch` runs `initialize` first (returning
/// its error if that fails) and then answers the unknown path with `404`, reading no body and
/// adding nothing to the pool. So `404` means initialized ([`crate::init`]).
struct AzulInit<'a>(&'a Inner);

impl Initialize for AzulInit<'_> {
    async fn initialize(&self) -> std::result::Result<(), String> {
        let req = Request::new_with_init(
            &format!("http://fake_url.com{INIT_ENDPOINT}"),
            &RequestInit {
                method: Method::Post,
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;
        let resp = self.0.fetch(req).await.map_err(|e| e.to_string())?;
        match resp.status_code() {
            404 => Ok(()),
            code => Err(format!(
                "Azul's sequencer answered {code} to {INIT_ENDPOINT}, not 404"
            )),
        }
    }
}

/// The Durable Object's answer to `/seal` or `/seal/nudge`: the serialised outcome, or the
/// refusal's status and message, with the floor as the `rpl-seal-floor` header on a floor
/// refusal.
fn respond(what: &str, result: std::result::Result<SealOutcome, Refusal>) -> Result<Response> {
    match result {
        Ok(outcome) => {
            log::info!(
                "{}: {what} appended at {}",
                CONFIG.name,
                outcome.metadata.leaf_index
            );
            Response::from_bytes(serialize(&outcome)?)
        }
        Err(refusal) => {
            if refusal.status >= 500 {
                log::error!(
                    "{}: {what} refused: {}",
                    CONFIG.name,
                    refusal.message.trim_end()
                );
            } else {
                log::warn!(
                    "{}: {what} refused: {}",
                    CONFIG.name,
                    refusal.message.trim_end()
                );
            }
            let mut resp = Response::error(refusal.message, refusal.status)?;
            if let Some(floor) = refusal.floor {
                resp.headers_mut()
                    .set(rpl_tlog::api::SEAL_FLOOR_HEADER, &floor.to_string())?;
            }
            Ok(resp)
        }
    }
}

/// The seal floor in the Sequencer's Durable Object storage (a decimal string).
struct DoFloor<'a>(&'a Storage);

impl FloorStore for DoFloor<'_> {
    async fn get_floor(&self) -> std::result::Result<Option<u64>, String> {
        let v: Option<String> = self
            .0
            .get(SEAL_FLOOR_KEY)
            .await
            .map_err(|e| format!("reading the seal floor: {e}"))?;
        v.as_deref().map(parse_floor).transpose()
    }

    async fn put_floor(&self, size: u64) -> std::result::Result<(), String> {
        self.0
            .put(SEAL_FLOOR_KEY, size.to_string())
            .await
            .map_err(|e| format!("writing the seal floor: {e}"))
    }
}

/// Adds a seal record to Azul's pool through its own `add_entry` path (as the frontend would,
/// but from inside the Durable Object), and waits for its round.
///
/// Azul's `add_entry` resolves only once the entry has left the pool: with its metadata when
/// its round is sequenced, or with an error (`429`) when the pool was full (never added) or
/// the round failed (the entries are dropped). Until then it waits, across skipped rounds
/// (`max_sequence_skips`) and a stalled checkpoint callback. That is what `/seal`'s pool latch
/// relies on ([`crate::seal`]).
struct PoolAppender(Rc<Inner>);

impl Appender for PoolAppender {
    fn append(
        &self,
        entry: Vec<u8>,
    ) -> impl Future<Output = std::result::Result<RplSequenceMetadata, String>> + 'static {
        let seq = Rc::clone(&self.0);
        async move {
            let pending = TlogTilesPendingLogEntry { data: entry };
            let blob = PendingLogEntryBlob {
                lookup_key: pending.lookup_key(),
                data: serialize(&pending).map_err(|e| e.to_string())?,
            };
            let req = Request::new_with_init(
                &format!("http://fake_url.com{ENTRY_ENDPOINT}"),
                &RequestInit {
                    method: Method::Post,
                    body: Some(serialize(&blob).map_err(|e| e.to_string())?.into()),
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
            let mut resp = seq.fetch(req).await.map_err(|e| e.to_string())?;
            match resp.status_code() {
                200 => deserialize(&resp.bytes().await.map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string()),
                code => Err(format!("the sequencer answered {code}")),
            }
        }
    }
}

/// Runs `/seal`'s append on the Durable Object's event loop, detached from the request: it
/// keeps running if the request is dropped, for as long as the object lives (an evicted object
/// loses its pool and the latch together).
struct SpawnLocal;

impl Detach for SpawnLocal {
    fn detach(&self, task: Task) {
        wasm_bindgen_futures::spawn_local(task);
    }
}

/// The checkpoint callback: one signed receipt batch per sequencing round `[old_size,
/// new_size)`, written to the public bucket by [`write_receipt_batch`] (create-only, verified;
/// see `batch_writer`).
///
/// Azul runs it after the round's tiles and checkpoint are uploaded and before it releases the
/// round's metadata to the waiting `add-entry` requests; with `durable_checkpoint_callback` it
/// records the call first and retries it, before the next round, until it succeeds. An error
/// here (including an existing object that isn't exactly this round's batch) is logged with
/// `error!` and keeps the log from sequencing further: safety over liveness.
fn receipt_batch_callback(
    signer: Rc<RplSigner>,
    policy: Rc<WitnessPolicy>,
    bucket: Bucket,
) -> CheckpointCallbacker {
    Box::new(
        move |_old_time: UnixTimestampMillis,
              new_time: UnixTimestampMillis,
              old_size: u64,
              new_size: u64,
              checkpoint: &[u8]| {
            let signer = Rc::clone(&signer);
            let policy = Rc::clone(&policy);
            let store = R2Store(bucket.clone());
            let checkpoint = checkpoint.to_vec();
            Box::pin(async move {
                let round = Round {
                    origin: &CONFIG.origin,
                    p_mmd_millis: CONFIG.p_mmd_millis,
                    sequenced_at: new_time,
                    old_size,
                    new_size,
                };
                match write_receipt_batch(&store, &signer, &policy, round, &checkpoint).await {
                    Ok(outcome) => {
                        log::debug!(
                            "{}: receipt batch [{old_size}, {new_size}): {outcome:?}",
                            CONFIG.name
                        );
                        Ok(())
                    }
                    Err(e) => {
                        log::error!(
                            "{}: receipt batch [{old_size}, {new_size}) failed; the log stalls \
                             until it succeeds: {e}",
                            CONFIG.name
                        );
                        Err(Error::RustError(format!(
                            "receipt batch [{old_size}, {new_size}): {e}"
                        )))
                    }
                }
            })
        },
    )
}
