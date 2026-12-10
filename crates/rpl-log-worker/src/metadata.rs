//! [`RplSequenceMetadata`]: what the sequencer returns for each entry, and what the
//! deduplication caches hold.

use generic_log_worker::SequencerMetadata;
use serde::{Deserialize, Serialize};
use tlog_checkpoint::UnixTimestampMillis;
use tlog_core::LeafIndex;
use tlog_entry::{LOOKUP_KEY_LEN, LookupKey};

/// Sequencer metadata for an RPL entry: its leaf index, the sequencing round's timestamp, and
/// the tree size before that round, which is the `first_index` of the entry's receipt batch (so
/// the frontend reads `receipt-batch/<old_tree_size>` directly).
///
/// Wire formats (don't change one without a migration):
///
/// 1. **Durable Object dedup ring buffer**: a fixed 52-byte record, `[32-byte lookup key |
///    8-byte leaf_index BE | 8-byte timestamp BE | 4-byte offset BE]`, where `offset =
///    leaf_index − old_tree_size` (less than Azul's pool limit of 2500). At most 2500 records
///    per round, 130 000 bytes, stay under the 128 KiB per-value limit that Azul's own 48-byte
///    records are sized for.
/// 2. **KV long-term dedup cache metadata** and 3. **DO→Worker RPC**: `serde` (JSON in KV,
///    `bitcode` over RPC) of the three fields.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RplSequenceMetadata {
    /// The entry's leaf index.
    pub leaf_index: LeafIndex,
    /// The sequencing round's timestamp (the receipt batch's `sequenced_at`), in milliseconds.
    pub timestamp: UnixTimestampMillis,
    /// The tree size before the round: the receipt batch's `first_index`.
    pub old_tree_size: u64,
}

/// The length of one dedup-ring record.
pub const CACHE_RECORD_LEN: usize = LOOKUP_KEY_LEN + 8 + 8 + 4;

impl SequencerMetadata for RplSequenceMetadata {
    fn new(
        leaf_index: LeafIndex,
        timestamp: UnixTimestampMillis,
        old_tree_size: u64,
        _new_tree_size: u64,
    ) -> Self {
        Self {
            leaf_index,
            timestamp,
            old_tree_size,
        }
    }

    fn serialize_cache_entries(entries: &[(LookupKey, Self)]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(CACHE_RECORD_LEN * entries.len());
        for (key, m) in entries {
            // The offset is below the pool limit; a record whose offset doesn't fit (never
            // produced) is written with `u32::MAX` and dropped when loaded.
            let offset = m
                .leaf_index
                .checked_sub(m.old_tree_size)
                .and_then(|o| u32::try_from(o).ok())
                .unwrap_or(u32::MAX);
            buf.extend_from_slice(key);
            buf.extend_from_slice(&m.leaf_index.to_be_bytes());
            buf.extend_from_slice(&m.timestamp.to_be_bytes());
            buf.extend_from_slice(&offset.to_be_bytes());
        }
        buf
    }

    fn deserialize_cache_entries(buf: &[u8]) -> Result<Vec<(LookupKey, Self)>, String> {
        if !buf.len().is_multiple_of(CACHE_RECORD_LEN) {
            return Err("invalid buffer length".into());
        }
        Ok(buf
            .as_chunks::<CACHE_RECORD_LEN>()
            .0
            .iter()
            .filter_map(|rec| {
                let (key, rest) = rec.split_first_chunk::<LOOKUP_KEY_LEN>()?;
                let (idx, rest) = rest.split_first_chunk::<8>()?;
                let (ts, rest) = rest.split_first_chunk::<8>()?;
                let offset = u32::from_be_bytes(*rest.first_chunk::<4>()?);
                if offset == u32::MAX {
                    return None;
                }
                let leaf_index = u64::from_be_bytes(*idx);
                Some((
                    *key,
                    Self {
                        leaf_index,
                        timestamp: u64::from_be_bytes(*ts),
                        old_tree_size: leaf_index.checked_sub(u64::from(offset))?,
                    },
                ))
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_records_round_trip_in_52_bytes() {
        let entries = vec![
            (
                [1u8; LOOKUP_KEY_LEN],
                RplSequenceMetadata::new(7, 1000, 5, 9),
            ),
            (
                [2u8; LOOKUP_KEY_LEN],
                RplSequenceMetadata::new(2504, 2000, 5, 2505),
            ),
        ];
        let buf = RplSequenceMetadata::serialize_cache_entries(&entries);
        assert_eq!(buf.len(), 2 * 52);
        assert_eq!(&buf[32..40], &7u64.to_be_bytes());
        assert_eq!(&buf[40..48], &1000u64.to_be_bytes());
        assert_eq!(&buf[48..52], &2u32.to_be_bytes());
        assert_eq!(
            RplSequenceMetadata::deserialize_cache_entries(&buf).unwrap(),
            entries
        );
        assert!(RplSequenceMetadata::deserialize_cache_entries(&buf[..51]).is_err());
        // 2500 records fit in 128 KiB.
        const { assert!(2500 * CACHE_RECORD_LEN < 128 * 1024) };
    }

    #[test]
    fn an_impossible_offset_is_dropped_not_misread() {
        let bad = RplSequenceMetadata {
            leaf_index: 1,
            timestamp: 0,
            old_tree_size: 5,
        };
        let buf = RplSequenceMetadata::serialize_cache_entries(&[([3; 32], bad)]);
        assert_eq!(
            RplSequenceMetadata::deserialize_cache_entries(&buf).unwrap(),
            []
        );
    }

    #[test]
    fn kv_and_rpc_forms() {
        let m = RplSequenceMetadata::new(42, 1000, 40, 50);
        assert_eq!(
            serde_json::to_string(&m).unwrap(),
            r#"{"leaf_index":42,"timestamp":1000,"old_tree_size":40}"#
        );
        let rpc = generic_log_worker::serialize(&m).unwrap();
        assert_eq!(
            generic_log_worker::deserialize::<RplSequenceMetadata>(&rpc).unwrap(),
            m
        );
    }
}
