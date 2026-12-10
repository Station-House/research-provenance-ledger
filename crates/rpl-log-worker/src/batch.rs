//! Receipt-batch objects in the public bucket: the signed batch note plus the batch's leaf
//! hashes, from which any frontend rebuilds every entry's receipt.
//!
//! # Object key
//!
//! `receipt-batch/<first_index>`, with `first_index` in decimal **zero-padded to 20 digits**
//! (`u64::MAX` has 20), so keys sort in index order and the batch holding entry `i` is the last
//! key at or before `receipt-batch/<i>` (an R2 list over at most [`MAX_BATCH_LEN`] keys).
//!
//! # Object contents (`rpl-receipt-batch-object/v1`)
//!
//! ```text
//! rpl-receipt-batch-object/v1
//! <count>
//! <base64 leaf_hash[0]>
//! …
//! <base64 leaf_hash[count − 1]>
//!
//! <the signed rpl-receipt-batch/v1 note, verbatim>
//! ```
//!
//! The header follows the receipt wire format's conventions (`rpl_tlog::receipt`): each line
//! ends with a newline, `count` is decimal without leading zeros, each hash is 32 bytes in
//! canonical standard base64 with padding, one empty line follows the hashes, and the rest of
//! the object is the signed note exactly as signed. A well-formed object's `count` equals the
//! note's, and the RFC 6962 tree over the hashes has the note's `batch_root`. The object is
//! written once per batch, before any `add-entry` response for the batch is released, and never
//! overwritten.

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_tlog::{BatchTree, Hash, LeafIndex, Note, ReceiptBatch, ReceiptWire, record_hash};

/// The object-key prefix of receipt batches.
pub const BATCH_KEY_PREFIX: &str = "receipt-batch/";

/// The first line of a batch object.
pub const BATCH_OBJECT_VERSION: &str = "rpl-receipt-batch-object/v1";

/// The most entries in one batch: Azul's pool limit (`log_ops::MAX_POOL_SIZE`, private to
/// `generic_log_worker`), since one sequencing round takes at most one pool. Review this when
/// moving Azul's rev; the checkpoint callback refuses a larger batch rather than write one the
/// receipt lookup can't find.
pub const MAX_BATCH_LEN: u64 = 2500;

/// The object key of the batch starting at `first_index`.
#[must_use]
pub fn batch_key(first_index: LeafIndex) -> String {
    format!("{BATCH_KEY_PREFIX}{first_index:020}")
}

/// The `first_index` of a batch object key, if `key` is exactly one.
#[must_use]
pub fn parse_batch_key(key: &str) -> Option<LeafIndex> {
    let digits = key.strip_prefix(BATCH_KEY_PREFIX)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The lowest `first_index` a batch holding entry `index` can have.
#[must_use]
pub fn lookup_window_start(index: LeafIndex) -> LeafIndex {
    index.saturating_sub(MAX_BATCH_LEN - 1)
}

/// A batch object: the signed note, its parsed batch and the leaf hashes.
#[derive(Clone, Debug, PartialEq)]
pub struct BatchObject {
    /// The signed `rpl-receipt-batch/v1` note.
    pub note: Vec<u8>,
    /// The note's batch.
    pub batch: ReceiptBatch,
    /// The batch's leaf hashes, in order.
    pub leaf_hashes: Vec<Hash>,
}

fn decimal(s: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(s).ok()?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn hash_line(line: &[u8]) -> Option<Hash> {
    if line.len() != 44 {
        return None;
    }
    let bytes: [u8; 32] = BASE64_STANDARD.decode(line).ok()?.try_into().ok()?;
    (BASE64_STANDARD.encode(bytes).as_bytes() == line).then_some(Hash(bytes))
}

impl BatchObject {
    /// A batch object from a signed note and its leaf hashes, checked for consistency.
    ///
    /// # Errors
    ///
    /// A message if the note doesn't parse as a canonical signed batch note, or the hashes
    /// don't match its count and root.
    pub fn new(note: Vec<u8>, leaf_hashes: Vec<Hash>) -> Result<Self, String> {
        let parsed = Note::from_bytes(&note).map_err(|e| format!("batch note: {e}"))?;
        if parsed.to_bytes() != note {
            return Err("batch note isn't canonical".into());
        }
        let batch = ReceiptBatch::from_text(parsed.text()).map_err(|e| e.to_string())?;
        if u64::try_from(leaf_hashes.len()).ok() != Some(batch.count) {
            return Err("leaf hash count doesn't match the batch".into());
        }
        if BatchTree::new(&leaf_hashes)
            .map_err(|e| e.to_string())?
            .root()
            != batch.batch_root
        {
            return Err("leaf hashes don't match the batch root".into());
        }
        Ok(Self {
            note,
            batch,
            leaf_hashes,
        })
    }

    /// The object's bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 45 * self.leaf_hashes.len() + self.note.len());
        out.extend_from_slice(BATCH_OBJECT_VERSION.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(self.leaf_hashes.len().to_string().as_bytes());
        out.push(b'\n');
        for h in &self.leaf_hashes {
            out.extend_from_slice(BASE64_STANDARD.encode(h.0).as_bytes());
            out.push(b'\n');
        }
        out.push(b'\n');
        out.extend_from_slice(&self.note);
        out
    }

    /// Parses an object strictly and checks it ([`BatchObject::new`]).
    ///
    /// # Errors
    ///
    /// A message describing the first problem.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let bad = |what: &str| format!("malformed batch object: {what}");
        let mut rest = bytes;
        let mut line = || -> Result<&[u8], String> {
            let end = rest
                .iter()
                .position(|&b| b == b'\n')
                .ok_or_else(|| bad("truncated"))?;
            let (l, r) = rest.split_at(end);
            rest = &r[1..];
            Ok(l)
        };
        if line()? != BATCH_OBJECT_VERSION.as_bytes() {
            return Err(bad("version"));
        }
        let count = decimal(line()?)
            .filter(|&c| (1..=MAX_BATCH_LEN).contains(&c))
            .ok_or_else(|| bad("count"))?;
        let mut leaf_hashes = Vec::with_capacity(usize::try_from(count).unwrap_or(0));
        for _ in 0..count {
            leaf_hashes.push(hash_line(line()?).ok_or_else(|| bad("hash"))?);
        }
        if !line()?.is_empty() {
            return Err(bad("separator"));
        }
        Self::new(rest.to_vec(), leaf_hashes)
    }

    /// The next index after the batch.
    #[must_use]
    pub fn end(&self) -> LeafIndex {
        // `ReceiptBatch::from_text` checked that this doesn't overflow.
        self.batch.first_index + self.batch.count
    }

    /// Whether the batch holds entry `index`.
    #[must_use]
    pub fn contains(&self, index: LeafIndex) -> bool {
        (self.batch.first_index..self.end()).contains(&index)
    }

    /// Entry `index`'s receipt, or `None` if the batch doesn't hold it. When `entry` is given,
    /// it must be the entry's bytes (its leaf hash must match).
    #[must_use]
    pub fn receipt(&self, index: LeafIndex, entry: Option<&[u8]>) -> Option<ReceiptWire> {
        if !self.contains(index) {
            return None;
        }
        let offset = index - self.batch.first_index;
        let entry_hash = *self.leaf_hashes.get(usize::try_from(offset).ok()?)?;
        if entry.is_some_and(|e| record_hash(e) != entry_hash) {
            return None;
        }
        let proof = BatchTree::new(&self.leaf_hashes).ok()?.proof(offset).ok()?;
        Some(ReceiptWire {
            leaf_index: index,
            entry_hash,
            proof,
            batch_note: self.note.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rpl_tlog::{
        Genesis, LogSigner, Receipt, WitnessPolicy,
        rpl_sig::{Algorithm, SigningKey},
    };

    fn fixture(count: u64) -> (WitnessPolicy, BatchObject, Vec<Vec<u8>>) {
        let key = SigningKey::from_seeds(
            Algorithm::MlDsa87SlhDsaSha2_128f,
            &[5; 32],
            &[6; 16],
            &[7; 16],
            &[8; 16],
        )
        .unwrap();
        let mut params = Genesis::from_bytes(crate::GENESIS_BYTES)
            .unwrap()
            .params()
            .clone();
        params.log_keys = vec![key.public_key().clone()];
        let genesis = Genesis::new(params).unwrap();
        let signer = LogSigner::new(
            &genesis,
            key,
            getrandom::rand_core::UnwrapErr(getrandom::SysRng),
        )
        .unwrap();
        let entries: Vec<Vec<u8>> = (0..count).map(|i| format!("e{i}").into_bytes()).collect();
        let hashes: Vec<Hash> = entries.iter().map(|e| record_hash(e)).collect();
        let tree = BatchTree::new(&hashes).unwrap();
        let note = tree
            .batch(genesis.origin(), 40, 1000, 61_000)
            .sign(&signer)
            .unwrap();
        let object = BatchObject::new(note, hashes).unwrap();
        (
            WitnessPolicy::from_genesis(&genesis).unwrap(),
            object,
            entries,
        )
    }

    #[test]
    fn keys_sort_in_index_order() {
        assert_eq!(batch_key(0), "receipt-batch/00000000000000000000");
        assert_eq!(batch_key(u64::MAX), "receipt-batch/18446744073709551615");
        assert!(batch_key(9) < batch_key(10));
        assert_eq!(parse_batch_key(&batch_key(12_345)), Some(12_345));
        assert_eq!(parse_batch_key("receipt-batch/12345"), None);
        assert_eq!(parse_batch_key("receipt-batch/0000000000000000000x"), None);
        assert_eq!(parse_batch_key("receipt-batch/99999999999999999999"), None);
        assert_eq!(lookup_window_start(10), 0);
        assert_eq!(lookup_window_start(10_000), 7501);
    }

    #[test]
    fn objects_round_trip_and_give_verifiable_receipts() {
        for count in [1, 2, 5] {
            let (policy, object, entries) = fixture(count);
            let bytes = object.to_bytes();
            assert_eq!(BatchObject::from_bytes(&bytes).unwrap(), object);
            assert!(!object.contains(39));
            assert!(object.receipt(40 + count, None).is_none());
            for (i, e) in entries.iter().enumerate() {
                let index = 40 + i as u64;
                let wire = object.receipt(index, Some(e)).unwrap();
                let receipt = Receipt::from_wire(&wire.to_bytes().unwrap(), &policy).unwrap();
                assert_eq!(receipt.leaf_index(), index);
                assert_eq!(receipt.entry_hash(), record_hash(e));
                assert!(object.receipt(index, Some(b"another entry")).is_none());
            }
        }
    }

    #[test]
    fn objects_are_checked() {
        let (_, object, _) = fixture(3);
        let bytes = object.to_bytes();
        let text = String::from_utf8(bytes.clone()).unwrap();
        for bad in [
            text.replacen(
                "rpl-receipt-batch-object/v1",
                "rpl-receipt-batch-object/v2",
                1,
            ),
            text.replacen("\n3\n", "\n03\n", 1),
            text.replacen("\n3\n", "\n2\n", 1),
            format!("{text}x"),
            text[..text.len() - 1].to_owned(),
        ] {
            assert!(BatchObject::from_bytes(bad.as_bytes()).is_err(), "{bad:?}");
        }
        // Hashes that don't match the root.
        let mut swapped = object.leaf_hashes.clone();
        swapped.swap(0, 1);
        assert!(BatchObject::new(object.note.clone(), swapped).is_err());
        assert!(BatchObject::new(object.note.clone(), object.leaf_hashes[..2].to_vec()).is_err());
    }
}
