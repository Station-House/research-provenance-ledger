//! Reading a tiled log, sans I/O: ask which tiles an operation needs, fetch them however the
//! application fetches (blocking, async, a Worker's `fetch`), then compute from the [`TileSet`].

use std::{cell::RefCell, collections::BTreeMap, ops::Range};

use thiserror::Error;
use tlog_core::{
    EMPTY_HASH, HASH_SIZE, Hash, HashReader, Proof, TlogError, consistency_proof, inclusion_proof,
    record_hash, stored_hash_count, stored_hash_index, tree_hash, verify_consistency_proof,
};
use tlog_tiles::{PathElem, Tile, TileHashReader, TileReader, TlogTile, TlogTileRecorder};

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

/// Computes the entry-bundle coordinates (`tile/entries/<N>[.p/<W>]`) covering a validated,
/// non-empty `range` in a tree of `size`.
fn bundle_tiles_for_range(range: &Range<u64>, size: u64) -> Result<Vec<TlogTile>, TileError> {
    if range.is_empty() || range.end > size {
        return Err(TileError::InvalidRange);
    }
    let start_bundle = range.start >> TlogTile::HEIGHT;
    let end_bundle = (range.end - 1) >> TlogTile::HEIGHT;
    let full_bundles = size >> TlogTile::HEIGHT;
    let partial_mask = u64::from(TlogTile::FULL_WIDTH - 1);

    let mut tiles = Vec::new();
    for n in start_bundle..=end_bundle {
        let width = if n < full_bundles {
            TlogTile::FULL_WIDTH
        } else {
            u32::try_from(size & partial_mask).map_err(|_| TileError::InvalidRange)?
        };
        tiles.push(TlogTile::new(0, n, width, Some(PathElem::Entries)));
    }
    Ok(tiles)
}

/// Records the hash tiles that `TileHashReader` requests when running `op`.
fn record_hash_tiles<T>(
    size: u64,
    op: impl FnOnce(&TileHashReader<'_>) -> Result<T, TlogError>,
) -> Result<Vec<TilePath>, TileError> {
    let recorder = TlogTileRecorder::default();
    let reader = TileHashReader::new(size, EMPTY_HASH, &recorder);
    match op(&reader) {
        Ok(_) | Err(TlogError::RecordedTilesOnly) => {
            Ok(recorder.0.borrow().iter().map(TlogTile::path).collect())
        }
        Err(err) => Err(TileError::Tlog(err)),
    }
}

/// A [`TileReader`] backed by a [`TileSet`], preserving the exact missing path for
/// [`TileError::MissingTile`] and rejecting wrong-length hash tiles as inconsistent.
struct TileSetReader<'a> {
    set: &'a TileSet,
    missing: RefCell<Option<TilePath>>,
}

impl<'a> TileSetReader<'a> {
    fn new(set: &'a TileSet) -> Self {
        Self {
            set,
            missing: RefCell::new(None),
        }
    }

    fn map_error(&self, err: TlogError) -> TileError {
        if let Some(path) = self.missing.borrow_mut().take() {
            return TileError::MissingTile(path);
        }
        match err {
            TlogError::InconsistentTile => TileError::InconsistentRoot,
            other => TileError::Tlog(other),
        }
    }
}

impl TileReader for TileSetReader<'_> {
    fn height(&self) -> u8 {
        TlogTile::HEIGHT
    }

    fn read_tiles(&self, tiles: &[Tile]) -> Result<Vec<Vec<u8>>, TlogError> {
        let mut out = Vec::with_capacity(tiles.len());
        for tile in tiles {
            let path = tile.path(false);
            let Some(bytes) = self.set.get(&path) else {
                *self.missing.borrow_mut() = Some(path);
                return Err(TlogError::InvalidTile);
            };
            let expected_len = usize::try_from(tile.width())
                .ok()
                .and_then(|w| w.checked_mul(HASH_SIZE));
            if Some(bytes.len()) != expected_len {
                return Err(TlogError::InconsistentTile);
            }
            out.push(bytes.to_vec());
        }
        Ok(out)
    }

    fn save_tiles(&self, _tiles: &[Tile], _data: &[Vec<u8>]) {}
}

/// Parses a C2SP `tlog-tiles` entry bundle of `expected_count` big-endian `u16` length-prefixed
/// entries, requiring exact consumption of `bytes`.
fn parse_entry_bundle(bytes: &[u8], expected_count: usize) -> Result<Vec<&[u8]>, TileError> {
    let mut entries = Vec::with_capacity(expected_count);
    let mut rest = bytes;
    for _ in 0..expected_count {
        let Some((len_bytes, after_len)) = rest.split_first_chunk::<2>() else {
            return Err(TileError::MalformedBundle);
        };
        let len = usize::from(u16::from_be_bytes(*len_bytes));
        let Some((entry, after_entry)) = after_len.split_at_checked(len) else {
            return Err(TileError::MalformedBundle);
        };
        entries.push(entry);
        rest = after_entry;
    }
    if !rest.is_empty() {
        return Err(TileError::MalformedBundle);
    }
    Ok(entries)
}

/// The tiles a consistency proof from `old_size` to `new_size` needs, read at tree size
/// `new_size`.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `old_size > new_size`, or [`TileError::Tlog`] on an invalid tree
/// size.
pub fn consistency_tiles(old_size: u64, new_size: u64) -> Result<Vec<TilePath>, TileError> {
    if old_size > new_size {
        return Err(TileError::InvalidRange);
    }
    stored_hash_count(new_size)?;
    if old_size == 0 || old_size == new_size {
        return Ok(Vec::new());
    }
    record_hash_tiles(new_size, |reader| {
        consistency_proof(new_size, old_size, reader)
    })
}

/// The tiles an inclusion proof of leaf `index` in a tree of `size` needs.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `index >= size`, or [`TileError::Tlog`] on an invalid tree size.
pub fn inclusion_tiles(index: u64, size: u64) -> Result<Vec<TilePath>, TileError> {
    if index >= size {
        return Err(TileError::InvalidRange);
    }
    stored_hash_count(size)?;
    if size == 1 {
        return Ok(Vec::new());
    }
    record_hash_tiles(size, |reader| inclusion_proof(size, index, reader))
}

/// The hash tiles needed to compute the root of the first `size` entries of a tree of
/// `tree_size` ([`TileSet::root_at`]), read at tree size `tree_size`.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `size > tree_size`, or [`TileError::Tlog`] on an invalid tree
/// size.
pub fn root_tiles(size: u64, tree_size: u64) -> Result<Vec<TilePath>, TileError> {
    if size > tree_size {
        return Err(TileError::InvalidRange);
    }
    stored_hash_count(tree_size)?;
    if size == 0 || size == tree_size {
        return Ok(Vec::new());
    }
    record_hash_tiles(tree_size, |reader| tree_hash(size, reader))
}

/// The entry bundles holding entries `range` of a tree of `size`.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `range` is empty (`range.start >= range.end`) or
/// `range.end > size`.
pub fn entry_bundles(range: Range<u64>, size: u64) -> Result<Vec<TilePath>, TileError> {
    Ok(bundle_tiles_for_range(&range, size)?
        .iter()
        .map(TlogTile::path)
        .collect())
}

/// The entry bundles holding `range` and the hash tiles needed to verify them against a checkpoint
/// of `size`.
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `range` is empty (`range.start >= range.end`) or
/// `range.end > size`, or [`TileError::Tlog`] on an invalid tree size.
pub fn entry_tiles(range: Range<u64>, size: u64) -> Result<Vec<TilePath>, TileError> {
    if range.is_empty() || range.end > size {
        return Err(TileError::InvalidRange);
    }
    stored_hash_count(size)?;
    let bundles = bundle_tiles_for_range(&range, size)?;

    // Every leaf in a bundle maps to the same level-0 hash tile and parent chain, so querying one
    // leaf per touched bundle records the exact hash tiles `TileSet::entries` will read.
    let rep_indexes: Vec<u64> = bundles
        .iter()
        .map(|tile| stored_hash_index(0, tile.level_index() << TlogTile::HEIGHT))
        .collect();
    let hash_tiles = record_hash_tiles(size, |reader| reader.read_hashes(&rep_indexes))?;

    let mut paths = Vec::with_capacity(bundles.len() + hash_tiles.len());
    paths.extend(bundles.iter().map(TlogTile::path));
    paths.extend(hash_tiles);
    Ok(paths)
}

/// The hash tiles holding the leaf hashes of entries `range` of a tree of `size`, and those
/// needed to verify them against a checkpoint of `size` (for [`TileSet::leaf_hashes`]).
///
/// # Errors
///
/// [`TileError::InvalidRange`] if `range` is empty (`range.start >= range.end`) or
/// `range.end > size`, or [`TileError::Tlog`] on an invalid tree size.
pub fn leaf_hash_tiles(range: Range<u64>, size: u64) -> Result<Vec<TilePath>, TileError> {
    if range.is_empty() || range.end > size {
        return Err(TileError::InvalidRange);
    }
    stored_hash_count(size)?;
    // Every leaf of a level-0 tile maps to the same hash tile and parent chain, so one
    // representative per touched tile records the same tiles (as in `entry_tiles`), in
    // O(range / 256) rather than O(range).
    let first_tile = range.start >> TlogTile::HEIGHT;
    let last_tile = (range.end - 1) >> TlogTile::HEIGHT;
    let rep_indexes: Vec<u64> = (first_tile..=last_tile)
        .map(|n| stored_hash_index(0, (n << TlogTile::HEIGHT).max(range.start)))
        .collect();
    record_hash_tiles(size, |reader| reader.read_hashes(&rep_indexes))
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
    /// This conflates two different failures under [`TileError::InconsistentRoot`]: a tile that
    /// doesn't authenticate against `new.root` (a corrupted or tampered tile from any party on
    /// the path, which says nothing about the log), and authenticated tiles showing that `new`
    /// doesn't extend `old` (evidence about the log). [`TileSet::prove_consistency`] tells them
    /// apart; use it wherever the answer becomes a verdict.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed tile isn't in the set,
    /// [`TileError::InconsistentRoot`] if the tiles don't hash to `new.root` or don't prove `old`,
    /// [`TileError::InvalidRange`] if `old` and `new` have different origins or `old.size > new.size`,
    /// or [`TileError::Tlog`].
    pub fn consistency_proof(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Proof, TileError> {
        self.prove_consistency(old, new)?
            .ok_or(TileError::InconsistentRoot)
    }

    /// Whether `new` extends `old`, from the hash tiles of tree `new`: the consistency proof
    /// (`Ok(Some(_))`), or `Ok(None)` when the tiles, every one authenticated against
    /// `new.root`, show that `new`'s tree has another root at `old.size`. A tile that doesn't
    /// authenticate is a read error, never a verdict.
    ///
    /// `Ok(None)` covers equal sizes with different roots, an empty `old` whose root isn't
    /// [`EMPTY_HASH`] (or an empty `new` whose root isn't), and a proof computed from
    /// authenticated tiles that doesn't verify. Every hash the proof is built from is read
    /// through `tlog_tiles`' `TileHashReader`, which recomputes `new.root` from the tiles holding
    /// the tree's subtree roots and checks every other tile it reads against its authenticated
    /// parent before returning any hash; so the proof is `new`'s tree's own, and if it doesn't
    /// verify, `new`'s tree at `old.size` doesn't have root `old.root`.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed tile isn't in the set (fetch it and retry),
    /// [`TileError::InconsistentRoot`] if a tile doesn't authenticate against `new.root` (or a
    /// hash tile has the wrong length): no verdict, retry or fetch it elsewhere,
    /// [`TileError::InvalidRange`] if `old` and `new` have different origins or `old.size > new.size`,
    /// or [`TileError::Tlog`].
    pub fn prove_consistency(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Option<Proof>, TileError> {
        if old.origin != new.origin || old.size > new.size {
            return Err(TileError::InvalidRange);
        }
        stored_hash_count(new.size)?;
        if old.size == 0 {
            if old.root != EMPTY_HASH || (new.size == 0 && new.root != EMPTY_HASH) {
                return Ok(None);
            }
            return Ok(Some(Vec::new()));
        }
        if old.size == new.size {
            return Ok((old.root == new.root).then(Vec::new));
        }

        let tile_reader = TileSetReader::new(self);
        let hash_reader = TileHashReader::new(new.size, new.root, &tile_reader);
        // A tile that fails authentication surfaces here, as `InconsistentRoot` (a read error).
        let proof = consistency_proof(new.size, old.size, &hash_reader)
            .map_err(|err| tile_reader.map_error(err))?;
        // From here on every hash in `proof` is authenticated against `new.root`: a proof that
        // doesn't verify is evidence that `new`'s tree has another root at `old.size`.
        Ok(
            verify_consistency_proof(&proof, new.size, new.root, old.size, old.root)
                .is_ok()
                .then_some(proof),
        )
    }

    /// The root of the first `size` entries of `cp`'s tree, from its hash tiles
    /// ([`root_tiles`]), every tile read checked against `cp.root`: the log's own root at
    /// `size`, which a sealed checkpoint of that size must equal.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed tile isn't in the set,
    /// [`TileError::InconsistentRoot`] if the tiles don't hash to `cp.root` (or `cp` is empty
    /// with a root other than [`EMPTY_HASH`]), [`TileError::InvalidRange`] if `size > cp.size`,
    /// or [`TileError::Tlog`].
    pub fn root_at(&self, cp: &Checkpoint, size: u64) -> Result<Hash, TileError> {
        if size > cp.size {
            return Err(TileError::InvalidRange);
        }
        stored_hash_count(cp.size)?;
        if cp.size == 0 && cp.root != EMPTY_HASH {
            return Err(TileError::InconsistentRoot);
        }
        if size == cp.size {
            return Ok(cp.root);
        }
        if size == 0 {
            return Ok(EMPTY_HASH);
        }
        let tile_reader = TileSetReader::new(self);
        let hash_reader = TileHashReader::new(cp.size, cp.root, &tile_reader);
        tree_hash(size, &hash_reader).map_err(|err| tile_reader.map_error(err))
    }

    /// The inclusion proof of leaf `index` in `cp`.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed tile isn't in the set,
    /// [`TileError::InconsistentRoot`] if the tiles don't hash to `cp.root`,
    /// [`TileError::InvalidRange`] if `index >= cp.size`, or [`TileError::Tlog`].
    pub fn inclusion_proof(&self, cp: &Checkpoint, index: u64) -> Result<Proof, TileError> {
        if index >= cp.size {
            return Err(TileError::InvalidRange);
        }
        stored_hash_count(cp.size)?;
        if cp.size == 1 {
            return Ok(Vec::new());
        }

        let tile_reader = TileSetReader::new(self);
        let hash_reader = TileHashReader::new(cp.size, cp.root, &tile_reader);
        inclusion_proof(cp.size, index, &hash_reader).map_err(|err| tile_reader.map_error(err))
    }

    /// The leaf hashes of entries `range` of `cp`, read from the hash tiles
    /// ([`leaf_hash_tiles`]) and checked against `cp.root`.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed hash tile isn't in the set,
    /// [`TileError::InconsistentRoot`] if the tiles don't hash to `cp.root`,
    /// [`TileError::InvalidRange`] if `range` is empty (`range.start >= range.end`) or
    /// `range.end > cp.size`, or [`TileError::Tlog`].
    pub fn leaf_hashes(&self, cp: &Checkpoint, range: Range<u64>) -> Result<Vec<Hash>, TileError> {
        if range.is_empty() || range.end > cp.size {
            return Err(TileError::InvalidRange);
        }
        stored_hash_count(cp.size)?;
        let indexes: Vec<u64> = range.map(|i| stored_hash_index(0, i)).collect();
        let tile_reader = TileSetReader::new(self);
        let hash_reader = TileHashReader::new(cp.size, cp.root, &tile_reader);
        hash_reader
            .read_hashes(&indexes)
            .map_err(|err| tile_reader.map_error(err))
    }

    /// Entries `range` of `cp`, each checked against `cp.root` through the hash tiles.
    ///
    /// # Errors
    ///
    /// [`TileError::MissingTile`] if a needed bundle or hash tile isn't in the set,
    /// [`TileError::MalformedBundle`] if a bundle fails to decode,
    /// [`TileError::InconsistentRoot`] if the entries or tiles don't hash to `cp.root`,
    /// [`TileError::InvalidRange`] if `range` is empty (`range.start >= range.end`) or
    /// `range.end > cp.size`, or [`TileError::Tlog`].
    pub fn entries(&self, cp: &Checkpoint, range: Range<u64>) -> Result<Vec<Vec<u8>>, TileError> {
        if range.is_empty() || range.end > cp.size {
            return Err(TileError::InvalidRange);
        }
        stored_hash_count(cp.size)?;
        let bundles = bundle_tiles_for_range(&range, cp.size)?;

        let mut leaf_indexes = Vec::new();
        for tile in &bundles {
            let base = tile.level_index() << TlogTile::HEIGHT;
            for offset in 0..u64::from(tile.width()) {
                leaf_indexes.push(stored_hash_index(0, base + offset));
            }
        }

        let tile_reader = TileSetReader::new(self);
        let hash_reader = TileHashReader::new(cp.size, cp.root, &tile_reader);
        let expected_hashes = hash_reader
            .read_hashes(&leaf_indexes)
            .map_err(|err| tile_reader.map_error(err))?;

        let count =
            usize::try_from(range.end - range.start).map_err(|_| TileError::InvalidRange)?;
        let mut out = Vec::with_capacity(count);
        let mut hash_cursor = 0usize;

        for tile in &bundles {
            let path = tile.path();
            let Some(bytes) = self.get(&path) else {
                return Err(TileError::MissingTile(path));
            };
            let width = usize::try_from(tile.width()).map_err(|_| TileError::InvalidRange)?;
            let parsed = parse_entry_bundle(bytes, width)?;
            let base = tile.level_index() << TlogTile::HEIGHT;

            for (offset, entry) in parsed.into_iter().enumerate() {
                let expected = expected_hashes[hash_cursor];
                hash_cursor += 1;
                if record_hash(entry) != expected {
                    return Err(TileError::InconsistentRoot);
                }
                let leaf_index = base + offset as u64;
                if range.contains(&leaf_index) {
                    out.push(entry.to_vec());
                }
            }
        }

        Ok(out)
    }
}

/// Adapts a [`TileSet`] as a [`ConsistencyProofs`] source, through
/// [`TileSet::prove_consistency`].
///
/// `Ok(None)` ("no proof") only when tiles authenticated against `new.root` show that `new`
/// doesn't extend `old`, so a client raises an alarm only on evidence about the log. A missing
/// tile surfaces as `Err(TileError::MissingTile(_))` so the caller can fetch it and retry, and a
/// tile that doesn't authenticate against `new.root` as `Err(TileError::InconsistentRoot)`: a
/// read error with no verdict (a corrupted or tampered tile from a CDN, a mirror or storage),
/// to retry or fetch elsewhere.
impl ConsistencyProofs for TileSet {
    type Error = TileError;

    fn consistency_proof(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
    ) -> Result<Option<Proof>, Self::Error> {
        self.prove_consistency(old, new)
    }
}
