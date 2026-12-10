//! The Worker's storage: the public R2 bucket as a [`BatchStore`], and the stored copies of
//! Azul's checkpoint ([`CheckpointCopies`]) that the Sequencer and the Cleaner open.

use generic_log_worker::log_ops::CHECKPOINT_KEY;
#[allow(clippy::wildcard_imports)]
use worker::*;

use crate::{batch_writer::BatchStore, signer::CheckpointCopies};

/// The public bucket as a [`BatchStore`]: reads, and create-only writes through an R2
/// conditional put (`onlyIf: { etagDoesNotMatch: "*" }`).
pub(crate) struct R2Store(pub(crate) Bucket);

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

/// The public bucket's copy of the checkpoint (Azul's `checkpoint` object), read through any
/// [`BatchStore`]: what the Cleaner opens.
pub(crate) struct BucketCheckpoint<S>(pub(crate) S);

impl<S: BatchStore> CheckpointCopies for BucketCheckpoint<S> {
    async fn read(&self) -> std::result::Result<Vec<Vec<u8>>, String> {
        let copy = self
            .0
            .get(CHECKPOINT_KEY)
            .await
            .map_err(|e| format!("reading the bucket's checkpoint: {e}"))?;
        Ok(copy.into_iter().collect())
    }
}

/// The Sequencer's two copies of the checkpoint, the two Azul opens when it loads the log: its
/// Durable Object storage copy (Azul's lock backend, the same key), which must exist (Azul's
/// load requires it too), then the public bucket's.
pub(crate) struct SequencerCheckpoints {
    pub(crate) storage: Storage,
    pub(crate) bucket: BucketCheckpoint<R2Store>,
}

impl CheckpointCopies for SequencerCheckpoints {
    async fn read(&self) -> std::result::Result<Vec<Vec<u8>>, String> {
        let stored: Vec<u8> = self
            .storage
            .get::<Vec<u8>>(CHECKPOINT_KEY)
            .await
            .map_err(|e| format!("reading the stored checkpoint: {e}"))?
            .ok_or("no checkpoint in Durable Object storage")?;
        let mut copies = vec![stored];
        copies.extend(self.bucket.read().await?);
        Ok(copies)
    }
}
