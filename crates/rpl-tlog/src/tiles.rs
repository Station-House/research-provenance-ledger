//! Reading a tiled log, sans I/O: ask which tiles an operation needs, fetch them however the
//! application fetches (blocking, async, a Worker's `fetch`), then compute from the [`TileSet`].

use std::{collections::BTreeMap, ops::Range};

use thiserror::Error;
use tlog_core::{Proof, TlogError};

use crate::{checkpoint::Checkpoint, client::ConsistencyProofs};

/// A tile path relative to the log's prefix, as C2SP `tlog-tiles` names it (`tile/0/x001/234`,
/// `tile/entries/005.p/7`).
pub type TilePath = String;

/// Why planning tile fetches or reading from a [`TileSet`] failed.
#[derive(Debug, Error)]
pub enum TileError {
    /// A required tile has not been inserted into the [`TileSet`].
    #[error("missing tile: {0}")]
    MissingTile(TilePath),
    /// An entry bundle is malformed.
    #[error("malformed entry bundle")]
    MalformedBundle,
    /// The tiles' hashes do not match the checkpoint's root.
    #[error("tiles are inconsistent with the checkpoint root")]
    InconsistentRoot,
    /// A requested size, leaf index, or entry range is invalid.
    #[error("invalid tile range or tree size")]
    InvalidRange,
    /// An error from `tlog_core`.
    #[error("tlog: {0}")]
    Tlog(#[from] TlogError),
}

/// The tiles a consistency proof from `old_size` to `new_size` needs, read at tree size
/// `new_size`.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `old_size > new_size`, or [`TileError::Tlog`] on an invalid tree
/// size.
pub fn consistency_tiles(_old_size: u64, _new_size: u64) -> Result<Vec<TilePath>, TileError> {
    todo!("hash tiles covering tlog_core::consistency_proof_indexes")
}

/// The tiles an inclusion proof of leaf `index` in a tree of `size` needs.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `index >= size`, or [`TileError::Tlog`] on an invalid tree size.
pub fn inclusion_tiles(_index: u64, _size: u64) -> Result<Vec<TilePath>, TileError> {
    todo!("hash tiles covering tlog_core::inclusion_proof_indexes")
}

/// The entry bundles holding entries `range` of a tree of `size`.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `range.start > range.end` or `range.end > size`.
pub fn entry_bundles(_range: Range<u64>, _size: u64) -> Result<Vec<TilePath>, TileError> {
    todo!("data tile paths")
}

/// The entry bundles holding `range` and the hash tiles needed to verify them against a checkpoint
/// of `size`.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `range.start > range.end` or `range.end > size`, or
/// [`TileError::Tlog`] on an invalid tree size.
pub fn entry_tiles(_range: Range<u64>, _size: u64) -> Result<Vec<TilePath>, TileError> {
    todo!("data and hash tile paths covering range")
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

    /// Whether a tile at `path` is already present.
    #[must_use]
    pub fn contains(&self, path: &str) -> bool {
        self.tiles.contains_key(path)
    }

    /// The bytes of the tile at `path`, if present.
    #[must_use]
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.tiles.get(path).map(Vec::as_slice)
    }

    /// The consistency proof from `old` to `new`, from the hash tiles of tree `new`; the hashes
    /// are checked against `new.root`.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed tile isn't in the set,
    /// [`TileError::InconsistentRoot`] if the tiles don't hash to `new.root`,
    /// [`TileError::InvalidRange`] if `old` and `new` have different origins or `old.size > new.size`,
    /// or [`TileError::Tlog`].
    pub fn consistency_proof(
        &self,
        _old: &Checkpoint,
        _new: &Checkpoint,
    ) -> Result<Proof, TileError> {
        todo!()
    }

    /// The inclusion proof of leaf `index` in `cp`.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed tile isn't in the set,
    /// [`TileError::InconsistentRoot`] if the tiles don't hash to `cp.root`,
    /// [`TileError::InvalidRange`] if `index >= cp.size`, or [`TileError::Tlog`].
    pub fn inclusion_proof(&self, _cp: &Checkpoint, _index: u64) -> Result<Proof, TileError> {
        todo!()
    }

    /// Entries `range` of `cp`, each checked against `cp.root` through the hash tiles.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed bundle or hash tile isn't in the set,
    /// [`TileError::MalformedBundle`] if a bundle fails to decode,
    /// [`TileError::InconsistentRoot`] if the entries or tiles don't hash to `cp.root`,
    /// [`TileError::InvalidRange`] if `range.start > range.end` or `range.end > cp.size`,
    /// or [`TileError::Tlog`].
    pub fn entries(&self, _cp: &Checkpoint, _range: Range<u64>) -> Result<Vec<Vec<u8>>, TileError> {
        todo!()
    }
}

/// Adapts a [`TileSet`] as a [`ConsistencyProofs`] source.
///
/// A missing tile surfaces as `Err(TileError::MissingTile(_))` so the caller can fetch it and
/// retry; [`TileError::InconsistentRoot`] maps to `Ok(None)` because tiles that don't match the
/// checkpoint's root are equivalent to the log having no valid proof.
impl ConsistencyProofs for TileSet {
    type Error = TileError;

    fn consistency_proof(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Option<Proof>, Self::Error> {
        match TileSet::consistency_proof(self, old, new) {
            Ok(proof) => Ok(Some(proof)),
            Err(TileError::InconsistentRoot) => Ok(None),
            Err(err) => Err(err),
        }
    }
}
