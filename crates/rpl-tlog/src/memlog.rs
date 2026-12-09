//! An in-memory reference log: the Merkle tree of a list of entries, with real RFC 6962 proofs.
//!
//! Kept public intentionally as the reference log fixture for tests and for conformance against
//! the formal model (`spec/quint/log.qnt`); not a production sequencer.

use tlog_core::{
    Hash, HashReader, LeafIndex, Proof, TlogError, consistency_proof, inclusion_proof, record_hash,
    stored_hash_count, stored_hashes, tree_hash,
};
use tlog_tiles::{PathElem, TlogTile};

use crate::{checkpoint::Checkpoint, client::ConsistencyProofs, tiles::TilePath};

/// One history of one log.
#[derive(Clone, Debug)]
pub struct MemLog {
    origin: String,
    entries: Vec<Vec<u8>>,
    hashes: Vec<Hash>,
}

impl HashReader for MemLog {
    fn read_hashes(&self, indexes: &[u64]) -> Result<Vec<Hash>, TlogError> {
        indexes
            .iter()
            .map(|&i| {
                usize::try_from(i)
                    .ok()
                    .and_then(|i| self.hashes.get(i).copied())
                    .ok_or(TlogError::BadMath)
            })
            .collect()
    }
}

impl MemLog {
    /// An empty log named `origin`.
    #[must_use]
    pub fn new(origin: &str) -> Self {
        Self {
            origin: origin.to_owned(),
            entries: Vec::new(),
            hashes: Vec::new(),
        }
    }

    /// The number of entries.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.entries.len() as u64
    }

    /// Appends an entry and returns its leaf index.
    ///
    /// # Panics
    ///
    /// Only on an internal error of `tlog_core`'s hash storage.
    pub fn append(&mut self, entry: &[u8]) -> LeafIndex {
        let n = self.size();
        let new = stored_hashes(n, entry, self).expect("stored hashes of an in-memory log");
        self.hashes.extend(new);
        self.entries.push(entry.to_vec());
        n
    }

    /// The history's first `size` entries, as a log of its own (to fork it).
    ///
    /// # Panics
    ///
    /// If `size` exceeds the log's size.
    #[must_use]
    pub fn truncated(&self, size: u64) -> Self {
        assert!(size <= self.size());
        let keep = usize::try_from(stored_hash_count(size).expect("hash count")).expect("fits");
        Self {
            origin: self.origin.clone(),
            entries: self.entries[..usize::try_from(size).expect("fits")].to_vec(),
            hashes: self.hashes[..keep].to_vec(),
        }
    }

    /// The checkpoint of the first `size` entries.
    ///
    /// # Panics
    ///
    /// If `size` exceeds the log's size.
    #[must_use]
    pub fn checkpoint_at(&self, size: u64) -> Checkpoint {
        assert!(size <= self.size());
        Checkpoint {
            origin: self.origin.clone(),
            size,
            root: tree_hash(size, self).expect("tree hash"),
        }
    }

    /// The checkpoint of the whole history.
    #[must_use]
    pub fn checkpoint(&self) -> Checkpoint {
        self.checkpoint_at(self.size())
    }

    /// Whether `cp` is a checkpoint of this history.
    #[must_use]
    pub fn has(&self, cp: &Checkpoint) -> bool {
        cp.origin == self.origin && cp.size <= self.size() && self.checkpoint_at(cp.size) == *cp
    }

    /// The inclusion proof of leaf `index` in the tree of `size`.
    ///
    /// # Errors
    ///
    /// An index or size out of range.
    pub fn inclusion_proof(&self, index: u64, size: u64) -> Result<Proof, TlogError> {
        inclusion_proof(size, index, self)
    }

    /// The leaf hash of entry `index`.
    ///
    /// # Panics
    ///
    /// If `index` is out of range.
    #[must_use]
    pub fn leaf_hash(&self, index: u64) -> Hash {
        record_hash(&self.entries[usize::try_from(index).expect("fits")])
    }

    /// All C2SP `tlog-tiles` hash tiles and entry bundles for the first `size` entries.
    ///
    /// Returns an empty vector when `size == 0`.
    ///
    /// # Panics
    ///
    /// If `size` exceeds the log's size or any entry in `0..size` exceeds
    /// [`crate::api::MAX_ENTRY_LEN`].
    #[must_use]
    pub fn tiles_for(&self, size: u64) -> Vec<(TilePath, Vec<u8>)> {
        assert!(size <= self.size());
        if size == 0 {
            return Vec::new();
        }

        let hash_tiles = TlogTile::new_tiles(0, size);
        let size_usize = usize::try_from(size).expect("fits");
        let full_width = TlogTile::FULL_WIDTH as usize;
        let bundle_count = size_usize.div_ceil(full_width);
        let mut out = Vec::with_capacity(hash_tiles.len() + bundle_count);

        for tile in hash_tiles {
            let data = tile
                .read_data(self)
                .expect("tile hash data of an in-memory log");
            out.push((tile.path(), data));
        }

        for (bundle_idx, chunk) in self.entries[..size_usize].chunks(full_width).enumerate() {
            let width = u32::try_from(chunk.len()).expect("chunk len <= 256");
            let tile = TlogTile::new(0, bundle_idx as u64, width, Some(PathElem::Entries));
            let bundle_len: usize = chunk.iter().map(|e| 2 + e.len()).sum();
            let mut bundle = Vec::with_capacity(bundle_len);
            for entry in chunk {
                let len =
                    u16::try_from(entry.len()).expect("entry exceeds MAX_ENTRY_LEN (65535 bytes)");
                bundle.extend_from_slice(&len.to_be_bytes());
                bundle.extend_from_slice(entry);
            }
            out.push((tile.path(), bundle));
        }

        out
    }
}

/// An honest proof source over one history: a proof exists iff both checkpoints are of it.
impl ConsistencyProofs for MemLog {
    type Error = std::convert::Infallible;

    fn consistency_proof(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Option<Proof>, Self::Error> {
        Ok((self.has(old) && self.has(new) && old.size < new.size)
            .then(|| consistency_proof(new.size, old.size, self).ok())
            .flatten())
    }
}

/// An honest proof source over several histories (a forked log): a proof exists iff both
/// checkpoints are of one history, which is the model's `proof(a, b)`.
impl ConsistencyProofs for [MemLog] {
    type Error = std::convert::Infallible;

    fn consistency_proof(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Option<Proof>, Self::Error> {
        for log in self {
            if let Some(p) = log.consistency_proof(old, new)? {
                return Ok(Some(p));
            }
        }
        Ok(None)
    }
}
