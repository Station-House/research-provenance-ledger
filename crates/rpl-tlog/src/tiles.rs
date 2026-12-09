//! Reading a tiled log, sans I/O: ask which tiles an operation needs, fetch them however the
//! application fetches (blocking, async, a Worker's `fetch`), then compute from the [`TileSet`].

use std::{collections::BTreeMap, ops::Range};

use tlog_core::{Proof, TlogError};

use crate::checkpoint::Checkpoint;

/// A tile path relative to the log's prefix, as C2SP `tlog-tiles` names it (`tile/0/x001/234`,
/// `tile/entries/005.p/7`).
pub type TilePath = String;

/// The tiles a consistency proof from `old_size` to `new_size` needs, read at tree size
/// `new_size`.
#[must_use]
pub fn consistency_tiles(_old_size: u64, _new_size: u64) -> Vec<TilePath> {
    todo!("hash tiles covering tlog_core::consistency_proof_indexes")
}

/// The tiles an inclusion proof of leaf `index` in a tree of `size` needs.
#[must_use]
pub fn inclusion_tiles(_index: u64, _size: u64) -> Vec<TilePath> {
    todo!("hash tiles covering tlog_core::inclusion_proof_indexes")
}

/// The entry bundles holding entries `range` of a tree of `size`.
#[must_use]
pub fn entry_bundles(_range: Range<u64>, _size: u64) -> Vec<TilePath> {
    todo!("data tile paths")
}

/// Fetched tiles, from which proofs and entries are computed.
#[derive(Clone, Debug, Default)]
pub struct TileSet {
    tiles: BTreeMap<TilePath, Vec<u8>>,
}

impl TileSet {
    /// Adds a fetched tile.
    pub fn insert(&mut self, path: TilePath, bytes: Vec<u8>) {
        self.tiles.insert(path, bytes);
    }

    /// The consistency proof from `old` to `new`, from the hash tiles of tree `new`; the hashes
    /// are checked against `new.root`.
    ///
    /// # Errors
    ///
    /// A missing tile, or tiles that don't hash to `new.root`.
    pub fn consistency_proof(
        &self,
        _old: &Checkpoint,
        _new: &Checkpoint,
    ) -> Result<Proof, TlogError> {
        todo!()
    }

    /// The inclusion proof of leaf `index` in `cp`.
    ///
    /// # Errors
    ///
    /// A missing tile, or tiles that don't hash to `cp.root`.
    pub fn inclusion_proof(&self, _cp: &Checkpoint, _index: u64) -> Result<Proof, TlogError> {
        todo!()
    }

    /// Entries `range` of `cp`, each checked against `cp.root` through the hash tiles.
    ///
    /// # Errors
    ///
    /// A missing tile, a malformed bundle, or entries that don't hash to `cp.root`.
    pub fn entries(&self, _cp: &Checkpoint, _range: Range<u64>) -> Result<Vec<Vec<u8>>, TlogError> {
        todo!()
    }
}
