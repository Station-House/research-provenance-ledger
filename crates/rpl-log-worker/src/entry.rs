//! The log's entries: opaque byte strings in the C2SP `tlog-tiles` entry format (data tiles at
//! `tile/entries/...`, each entry prefixed by its big-endian `u16` length), with the deployment's
//! genesis as entry 0.
//!
//! This wraps Azul's [`TlogTilesLogEntry`] and changes one thing: [`LogEntry::initial_entry`]
//! returns the embedded genesis, which Azul's sequencer adds to the pool of an empty log before
//! any submission (`GenericSequencer::initialize`) and asserts is leaf 0 when it sequences index
//! 0 (`log_ops::sequence_entries`).

use std::io::Read;

use tlog_checkpoint::UnixTimestampMillis;
use tlog_core::{Hash, LeafIndex};
use tlog_entry::{LogEntry, TlogTilesLogEntry, TlogTilesPendingLogEntry};

/// A sequenced entry of the RPL log.
#[derive(Debug, Clone, PartialEq)]
pub struct RplLogEntry(pub TlogTilesLogEntry);

impl LogEntry for RplLogEntry {
    /// Checkpoints carry only the log's composite signature, which has no timestamp.
    const REQUIRE_CHECKPOINT_TIMESTAMP: bool = false;
    type Pending = TlogTilesPendingLogEntry;
    type ParseError = std::io::Error;

    /// The deployment's genesis: entry 0 of the log.
    fn initial_entry() -> Option<Self::Pending> {
        Some(TlogTilesPendingLogEntry {
            data: crate::GENESIS_BYTES.to_vec(),
        })
    }

    fn new(pending: Self::Pending, leaf_index: LeafIndex, timestamp: UnixTimestampMillis) -> Self {
        Self(TlogTilesLogEntry::new(pending, leaf_index, timestamp))
    }

    fn merkle_tree_leaf(&self) -> Hash {
        self.0.merkle_tree_leaf()
    }

    fn to_data_tile_entry(&self) -> std::io::Result<Vec<u8>> {
        self.0.to_data_tile_entry()
    }

    fn parse_from_tile_entry<R: Read>(input: &mut R) -> Result<Self, Self::ParseError> {
        TlogTilesLogEntry::parse_from_tile_entry(input).map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rpl_tlog::Genesis;
    use tlog_entry::PendingLogEntry;

    #[test]
    fn the_initial_entry_is_the_embedded_genesis() {
        let pending = RplLogEntry::initial_entry().unwrap();
        let genesis = Genesis::from_bytes(&pending.data).unwrap();
        assert_eq!(genesis.origin(), crate::CONFIG.origin);
        // Its leaf hash is the genesis pin, and its lookup key the full SHA-256 of its bytes.
        let entry = RplLogEntry::new(pending.clone(), 0, 0);
        assert_eq!(entry.merkle_tree_leaf(), genesis.pin());
        let digest: [u8; 32] = sha2::Digest::finalize(sha2::Digest::chain_update(
            <sha2::Sha256 as sha2::Digest>::new(),
            &pending.data,
        ))
        .into();
        assert_eq!(pending.lookup_key(), digest);
        // The tile encoding round-trips.
        let tile = entry.to_data_tile_entry().unwrap();
        assert_eq!(
            usize::from(u16::from_be_bytes([tile[0], tile[1]])),
            pending.data.len()
        );
        let back = RplLogEntry::parse_from_tile_entry(&mut tile.as_slice()).unwrap();
        assert_eq!(back, entry);
    }
}
