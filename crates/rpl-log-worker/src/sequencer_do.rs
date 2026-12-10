// The Durable Object classes follow the shape of Azul's `ct_worker` (Copyright (c) 2025
// Cloudflare, Inc.; BSD-3-Clause, https://opensource.org/licenses/BSD-3-Clause).

//! The Sequencer Durable Object: Azul's `GenericSequencer`, signing checkpoints with the
//! composite key and writing one signed receipt batch per sequencing round from its checkpoint
//! callback.

use std::{rc::Rc, time::Duration};

use generic_log_worker::{
    CheckpointCallbacker, GenericSequencer, ObjectBackend, ObjectBucket, SequencerConfig,
    load_public_bucket,
};
use rpl_tlog::{BatchTree, Checkpoint, tiles};
use signed_note::{KeyName, Note};
use tlog_checkpoint::{CheckpointText, UnixTimestampMillis};
#[allow(clippy::wildcard_imports)]
use worker::*;

use crate::{
    CONFIG, RplLogEntry, RplSequenceMetadata,
    batch::{BatchObject, MAX_BATCH_LEN, batch_key},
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
            checkpoint_callback: receipt_batch_callback(signer, bucket),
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
/// new_size)`, uploaded to the public bucket.
///
/// Azul runs it after the round's tiles and checkpoint are uploaded and before it releases the
/// round's metadata to the waiting `add-entry` requests; with `durable_checkpoint_callback` it
/// records the call first and retries it, before the next round, until it succeeds. So it must
/// be idempotent: a batch object that already exists is checked against the round and kept,
/// never re-signed or overwritten.
fn receipt_batch_callback(signer: Rc<RplSigner>, bucket: Bucket) -> CheckpointCallbacker {
    Box::new(
        move |_old_time: UnixTimestampMillis,
              new_time: UnixTimestampMillis,
              old_size: u64,
              new_size: u64,
              checkpoint: &[u8]| {
            let signer = Rc::clone(&signer);
            let bucket = bucket.clone();
            let checkpoint = checkpoint.to_vec();
            Box::pin(async move {
                write_receipt_batch(&signer, bucket, new_time, old_size, new_size, &checkpoint)
                    .await
                    .map_err(|e| {
                        Error::RustError(format!("receipt batch [{old_size}, {new_size}): {e}"))
                    })
            })
        },
    )
}

/// The checkpoint the sequencer just signed, as `rpl_tlog` reads it.
fn parse_checkpoint(note: &[u8]) -> std::result::Result<Checkpoint, String> {
    let note = Note::from_bytes(note).map_err(|e| format!("checkpoint note: {e}"))?;
    let text = CheckpointText::from_bytes(note.text()).map_err(|e| format!("checkpoint: {e}"))?;
    Ok(Checkpoint::from_text(&text))
}

async fn write_receipt_batch(
    signer: &RplSigner,
    bucket: Bucket,
    sequenced_at: UnixTimestampMillis,
    old_size: u64,
    new_size: u64,
    checkpoint: &[u8],
) -> std::result::Result<(), String> {
    if new_size <= old_size {
        // An empty round: no batch.
        return Ok(());
    }
    let count = new_size - old_size;
    if count > MAX_BATCH_LEN {
        return Err(format!(
            "{count} entries exceed MAX_BATCH_LEN = {MAX_BATCH_LEN}; the receipt lookup assumes it"
        ));
    }
    let cp = parse_checkpoint(checkpoint)?;
    if cp.size != new_size || cp.origin != CONFIG.origin {
        return Err("the checkpoint doesn't match the round".into());
    }
    let merge_deadline = sequenced_at
        .checked_add(CONFIG.p_mmd_millis)
        .ok_or("sequenced_at + P_mmd overflows")?;

    let objects = ObjectBucket::new(bucket);
    let key = batch_key(old_size);

    // The leaf hashes of the round's entries, read back from the hash tiles just written and
    // checked against the new checkpoint's root.
    let range = old_size..new_size;
    let mut set = tiles::TileSet::default();
    for path in tiles::leaf_hash_tiles(range.clone(), new_size).map_err(|e| e.to_string())? {
        let bytes = objects
            .fetch(&path)
            .await
            .map_err(|e| format!("reading {path}: {e}"))?
            .ok_or_else(|| format!("missing tile {path}"))?;
        set.insert(path, bytes);
    }
    let leaf_hashes = set
        .leaf_hashes(&cp, range)
        .map_err(|e| format!("leaf hashes: {e}"))?;
    let tree = BatchTree::new(&leaf_hashes).map_err(|e| e.to_string())?;
    let batch = tree.batch(&CONFIG.origin, old_size, sequenced_at, merge_deadline);

    // Idempotent: a batch already written for this round is kept if it covers the same entries
    // (origin, range and root). Its times are those of the round as first delivered; a retry
    // carries the same `sequenced_at`, so they differ only if `P_mmd` was reconfigured in
    // between, and then the batch already served stands.
    if let Some(existing) = objects
        .fetch(&key)
        .await
        .map_err(|e| format!("reading {key}: {e}"))?
    {
        let existing = BatchObject::from_bytes(&existing)?;
        let same = existing.batch.origin == batch.origin
            && existing.batch.first_index == batch.first_index
            && existing.batch.count == batch.count
            && existing.batch.batch_root == batch.batch_root
            && existing.leaf_hashes == leaf_hashes;
        return if same {
            Ok(())
        } else {
            Err(format!(
                "{key} exists and states another batch; refusing to overwrite it"
            ))
        };
    }

    let note = batch.sign(signer).map_err(|e| format!("signing: {e}"))?;
    let object = BatchObject::new(note, leaf_hashes)?;
    objects
        .upload(
            &key,
            object.to_bytes(),
            &generic_log_worker::log_ops::UploadOptions {
                content_type: Some("text/plain; charset=utf-8".into()),
                immutable: true,
            },
        )
        .await
        .map_err(|e| format!("uploading {key}: {e}"))?;
    log::debug!(
        "{}: receipt batch {key}: {count} entries, sequenced_at {sequenced_at}",
        CONFIG.name
    );
    Ok(())
}
