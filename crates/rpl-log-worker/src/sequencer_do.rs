// The Durable Object classes follow the shape of Azul's `ct_worker` (Copyright (c) 2025
// Cloudflare, Inc.; BSD-3-Clause, https://opensource.org/licenses/BSD-3-Clause).

//! The Sequencer Durable Object: Azul's `GenericSequencer`, signing checkpoints with the
//! composite key and writing one signed receipt batch per sequencing round from its checkpoint
//! callback.

use std::{rc::Rc, time::Duration};

use generic_log_worker::{
    CheckpointCallbacker, GenericSequencer, SequencerConfig, load_public_bucket,
};
use rpl_tlog::WitnessPolicy;
use signed_note::KeyName;
use tlog_checkpoint::UnixTimestampMillis;
#[allow(clippy::wildcard_imports)]
use worker::*;

use crate::{
    CONFIG, RplLogEntry, RplSequenceMetadata,
    batch_writer::{BatchStore, Round, write_receipt_batch},
    signer::{RplCheckpointSource, RplSigner, build_signer},
};

/// The sequencer, or why it refused to start (a bad key or configuration). A refused sequencer
/// answers every request and alarm with an error and never signs.
#[durable_object(alarm)]
struct Sequencer(
    std::result::Result<
        GenericSequencer<RplLogEntry, RplSequenceMetadata, RplCheckpointSource>,
        String,
    >,
);

impl DurableObject for Sequencer {
    fn new(state: State, env: Env) -> Self {
        let signer = match build_signer(&env) {
            Ok(s) => s,
            Err(e) => {
                log::error!("{}: sequencer refusing to start: {e}", CONFIG.name);
                return Sequencer(Err(e));
            }
        };
        let policy = match WitnessPolicy::from_genesis(&crate::GENESIS) {
            Ok(p) => Rc::new(p),
            Err(e) => return Sequencer(Err(format!("genesis policy: {e}"))),
        };
        let bucket = match load_public_bucket(&env, &CONFIG.name) {
            Ok(b) => b,
            Err(e) => return Sequencer(Err(format!("public bucket: {e}"))),
        };
        let origin = match KeyName::new(CONFIG.origin.clone()) {
            Ok(o) => o,
            Err(e) => return Sequencer(Err(format!("origin: {e}"))),
        };
        let config = SequencerConfig {
            name: CONFIG.name.clone(),
            origin,
            checkpoint_source: RplCheckpointSource(Rc::clone(&signer)),
            checkpoint_extension: Box::new(|_| vec![]),
            sequence_interval: Duration::from_millis(CONFIG.sequence_interval_millis),
            max_sequence_skips: CONFIG.max_sequence_skips,
            sequence_skip_threshold_millis: CONFIG.sequence_skip_threshold_millis,
            enable_dedup: true,
            max_tree_size: None,
            location_hint: CONFIG.location_hint.clone(),
            checkpoint_callback: receipt_batch_callback(signer, policy, bucket),
            durable_checkpoint_callback: true,
            checkpoint_callback_on_idle: false,
        };
        Sequencer(Ok(GenericSequencer::new(state, env, config)))
    }

    async fn fetch(&self, req: Request) -> Result<Response> {
        match &self.0 {
            Ok(seq) => seq.fetch(req).await,
            Err(e) => Err(Error::RustError(format!("sequencer refused to start: {e}"))),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        match &self.0 {
            Ok(seq) => seq.alarm().await,
            Err(e) => Err(Error::RustError(format!("sequencer refused to start: {e}"))),
        }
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

/// The public bucket as a [`BatchStore`]: reads, and create-only writes through an R2
/// conditional put (`onlyIf: { etagDoesNotMatch: "*" }`).
struct R2Store(Bucket);

impl BatchStore for R2Store {
    async fn get(&self, key: &str) -> std::result::Result<Option<Vec<u8>>, String> {
        let Some(obj) = self.0.get(key).execute().await.map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let body = obj.body().ok_or_else(|| format!("{key}: no body"))?;
        body.bytes().await.map(Some).map_err(|e| e.to_string())
    }

    async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> std::result::Result<bool, String> {
        let written = self
            .0
            .put(key, bytes)
            .http_metadata(HttpMetadata {
                content_type: Some("text/plain; charset=utf-8".into()),
                cache_control: Some("public, max-age=604800, immutable".into()),
                ..Default::default()
            })
            .only_if(Conditional {
                etag_does_not_match: Some("*".into()),
                ..Default::default()
            })
            .execute()
            .await
            .map_err(|e| e.to_string())?;
        Ok(written.is_some())
    }
}
