//! Tests for v0.3.1 (additive): the receipt wire format `rpl-entry-receipt/v1`, with test vectors, and
//! reading leaf hashes from hash tiles (`tiles::leaf_hash_tiles`, `TileSet::leaf_hashes`).

mod common;

use std::{collections::BTreeMap, fmt::Write as _, path::PathBuf};

use base64::{Engine, prelude::BASE64_STANDARD};
use rpl_tlog::{
    BatchTree, BootstrapPhase, Genesis, GenesisParams, Hash, KeyName, LogSigner, Receipt,
    ReceiptBatch, ReceiptError, ReceiptWire, SignatureKind, TileError, WitnessPolicy,
    composite::{note_key_id, signed_message},
    memlog::MemLog,
    receipt::{MAX_RECEIPT_WIRE_LEN, MAX_WIRE_PROOF_LEN, RECEIPT_WIRE_VERSION},
    record_hash,
    rpl_sig::{Algorithm, SigningKey},
    tiles::{TilePath, TileSet, leaf_hash_tiles},
};
use sha2::{Digest, Sha256};
use signed_note::{Note, NoteSignature};

use common::{CODE1, CODE3, ORIGIN, composite_key, rng, tsas};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").unwrap();
        s
    })
}

fn seq(start: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| start + u8::try_from(i).unwrap()).collect()
}

/// The composite-v1 vector key: `ξ = 00..1f`, `SK.seed = 20..`, `SK.prf = 30..`,
/// `PK.seed = 40..`.
fn vector_key(alg: Algorithm) -> SigningKey {
    let n = alg.slh_dsa_n();
    let xi: [u8; 32] = seq(0x00, 32).try_into().unwrap();
    SigningKey::from_seeds(alg, &xi, &seq(0x20, n), &seq(0x30, n), &seq(0x40, n)).unwrap()
}

const VECTOR_ORIGIN: &str = "example.org/rpl-vector-log";

/// The wire vector's genesis: the code-1 vector key, the timestamp-authority phase with three
/// authorities, no witnesses. In format 2, as the vector was made before format 3 (0.6.0);
/// `Genesis::new` encodes format 3, which differs only in the format byte.
fn vector_genesis() -> Genesis {
    let mut bytes = vector_params_genesis().to_bytes();
    bytes[0] = rpl_tlog::genesis::GENESIS_FORMAT;
    Genesis::from_bytes(&bytes).unwrap()
}

fn vector_params_genesis() -> Genesis {
    Genesis::new(GenesisParams {
        origin: VECTOR_ORIGIN.into(),
        log_keys: vec![vector_key(CODE1).public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: tsas(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    })
    .unwrap()
}

fn vector_entries() -> Vec<Vec<u8>> {
    (0..3u8)
        .map(|i| format!("rpl wire vector entry {i}").into_bytes())
        .collect()
}

/// The vector batch: entries 5..8, signed deterministically with the vector key (kind 2).
fn vector_batch_note(genesis: &Genesis) -> (ReceiptBatch, BatchTree, Vec<u8>) {
    let leaves: Vec<Hash> = vector_entries().iter().map(|e| record_hash(e)).collect();
    let tree = BatchTree::new(&leaves).unwrap();
    let batch = tree.batch(VECTOR_ORIGIN, 5, 1_765_000_000_000, 1_765_000_060_000);
    let key = vector_key(CODE1);
    let binding = rpl_tlog::LogBinding::rpl(VECTOR_ORIGIN, genesis.pin()).unwrap();
    let text = batch.to_text();
    let m = signed_message(
        CODE1,
        SignatureKind::ReceiptBatch,
        &binding.key_id(key.public_key()),
        text.as_bytes(),
    )
    .unwrap();
    let sig = key.sign_deterministic(&m, &binding.context()).unwrap();
    let name = KeyName::new(VECTOR_ORIGIN.into()).unwrap();
    let id = note_key_id(&name, key.public_key());
    let note = Note::new(text.as_bytes(), &[NoteSignature::new(name, id, sig)])
        .unwrap()
        .to_bytes();
    (batch, tree, note)
}

fn vectors_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

/// Compares `got` with the vector file `name`, or rewrites it when `RPL_REGEN_VECTORS=1`.
fn check_vector_file(name: &str, got: &str) {
    let path = vectors_path(name);
    if std::env::var("RPL_REGEN_VECTORS").as_deref() == Ok("1") {
        std::fs::write(&path, got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        got, want,
        "{name} differs; regenerate with RPL_REGEN_VECTORS=1 if intended"
    );
}

/// The vector receipt: entry 6 (offset 1) of the vector batch.
fn vector_wire() -> (Genesis, Vec<u8>) {
    let genesis = vector_genesis();
    let (_, tree, note) = vector_batch_note(&genesis);
    let entry = &vector_entries()[1];
    let wire = ReceiptWire {
        leaf_index: 6,
        entry_hash: record_hash(entry),
        proof: tree.proof(1).unwrap(),
        batch_note: note,
    };
    (genesis, wire.to_bytes().unwrap())
}

#[test]
fn receipt_wire_test_vector() {
    let genesis = vector_genesis();
    let (batch, tree, note) = vector_batch_note(&genesis);
    let (_, wire) = vector_wire();
    let mut file = String::from(
        "# rpl-tlog rpl-entry-receipt/v1 wire receipt test vector. See crates/rpl-tlog/src/receipt.rs.\n\
         # Hex unless named otherwise. The batch note is signed with sign_deterministic by the\n\
         # composite-v1 vector key (code 1; see composite-v1.txt); the log signs hedged, so only\n\
         # verification is portable. The receipt is entry 6's, offset 1 of the batch 5..8.\n\n",
    );
    writeln!(file, "genesis: {}", hex(genesis.as_bytes())).unwrap();
    writeln!(file, "genesis_pin: {}", hex(&genesis.pin().0)).unwrap();
    for (i, e) in vector_entries().iter().enumerate() {
        writeln!(file, "entry_{}: {}", 5 + i, hex(e)).unwrap();
        writeln!(file, "leaf_hash_{}: {}", 5 + i, hex(&record_hash(e).0)).unwrap();
    }
    writeln!(file, "batch_root: {}", hex(&tree.root().0)).unwrap();
    writeln!(
        file,
        "batch_text_base64: {}",
        BASE64_STANDARD.encode(batch.to_text())
    )
    .unwrap();
    writeln!(file, "batch_note_base64: {}", BASE64_STANDARD.encode(&note)).unwrap();
    writeln!(
        file,
        "wire_receipt_base64: {}",
        BASE64_STANDARD.encode(&wire)
    )
    .unwrap();
    writeln!(file, "sha256_wire_receipt: {}", hex(&Sha256::digest(&wire))).unwrap();
    check_vector_file("entry-receipt-v1.txt", &file);

    // The header, spelled out.
    let header = format!(
        "rpl-entry-receipt/v1\n6\n{}\n2\n{}\n{}\n\n",
        BASE64_STANDARD.encode(record_hash(&vector_entries()[1]).0),
        BASE64_STANDARD.encode(record_hash(&vector_entries()[0]).0),
        BASE64_STANDARD.encode(record_hash(&vector_entries()[2]).0),
    );
    assert_eq!(&wire[..header.len()], header.as_bytes());
    assert_eq!(&wire[header.len()..], note.as_slice());

    // It opens under the genesis, and round-trips.
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let receipt = Receipt::from_wire(&wire, &policy).unwrap();
    assert_eq!(receipt.leaf_index(), 6);
    assert_eq!(receipt.entry_hash(), record_hash(&vector_entries()[1]));
    assert_eq!(receipt.batch(), &batch);
    assert_eq!(receipt.sequenced_at(), 1_765_000_000_000);
    assert_eq!(receipt.merge_deadline(), 1_765_000_060_000);
    assert_eq!(receipt.to_wire(), wire);
    assert_eq!(
        ReceiptWire::from_bytes(&wire).unwrap().to_bytes().unwrap(),
        wire
    );
}

#[test]
fn receipt_wire_round_trips_for_every_offset_and_batch_size() {
    let key = composite_key(CODE3, 3);
    let genesis = Genesis::new(GenesisParams {
        origin: ORIGIN.into(),
        log_keys: vec![key.public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: tsas(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    })
    .unwrap();
    let signer = LogSigner::new(&genesis, key, rng(7)).unwrap();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    for count in [1u64, 2, 3, 7, 8, 9, 33] {
        let leaves: Vec<Hash> = (0..count)
            .map(|i| record_hash(format!("e{count}-{i}").as_bytes()))
            .collect();
        let tree = BatchTree::new(&leaves).unwrap();
        let first = 100 * count;
        let note = tree.batch(ORIGIN, first, 10, 20).sign(&signer).unwrap();
        for offset in 0..count {
            let wire = ReceiptWire {
                leaf_index: first + offset,
                entry_hash: leaves[usize::try_from(offset).unwrap()],
                proof: tree.proof(offset).unwrap(),
                batch_note: note.clone(),
            };
            let bytes = wire.to_bytes().unwrap();
            assert_eq!(ReceiptWire::from_bytes(&bytes).unwrap(), wire);
            let receipt = Receipt::from_wire(&bytes, &policy).unwrap();
            assert_eq!(receipt.to_wire(), bytes);
            assert_eq!(receipt.leaf_index(), first + offset);
        }
    }
}

/// Replaces the first occurrence of `from` in `wire` with `to`.
fn edit(wire: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let pos = wire
        .windows(from.len())
        .position(|w| w == from)
        .expect("pattern present");
    let mut out = wire[..pos].to_vec();
    out.extend_from_slice(to);
    out.extend_from_slice(&wire[pos + from.len()..]);
    out
}

#[test]
fn receipt_wire_parsing_is_strict() {
    let (genesis, wire) = vector_wire();
    let parsed = ReceiptWire::from_bytes(&wire).unwrap();
    let h0 = BASE64_STANDARD.encode(parsed.proof[0].0);
    let entry = BASE64_STANDARD.encode(parsed.entry_hash.0);
    let malformed = |bytes: &[u8]| {
        assert!(
            matches!(
                ReceiptWire::from_bytes(bytes),
                Err(ReceiptError::MalformedWire)
            ),
            "accepted: {:?}",
            String::from_utf8_lossy(&bytes[..bytes.len().min(300)])
        );
        let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
        assert!(matches!(
            Receipt::from_wire(bytes, &policy),
            Err(ReceiptError::MalformedWire)
        ));
    };

    malformed(b"");
    malformed(&wire[..10]);
    // Header lines.
    malformed(&edit(&wire, b"rpl-entry-receipt/v1\n", b"rpl-receipt/v2\n"));
    // The retired v0.2 name is not this format.
    malformed(&edit(&wire, b"rpl-entry-receipt/v1\n", b"rpl-receipt/v1\n"));
    malformed(&edit(
        &wire,
        b"rpl-entry-receipt/v1\n",
        b"rpl-receipt-batch/v1\n",
    ));
    malformed(&edit(&wire, b"\n6\n", b"\n06\n"));
    malformed(&edit(&wire, b"\n6\n", b"\n+6\n"));
    malformed(&edit(&wire, b"\n6\n", b"\n\n"));
    malformed(&edit(&wire, b"\n6\n", b"\n18446744073709551616\n"));
    malformed(&edit(&wire, b"\n6\n", b"\n6 \n"));
    malformed(&edit(
        &wire,
        b"rpl-entry-receipt/v1\n",
        b"rpl-entry-receipt/v1\r\n",
    ));
    malformed(&edit(&wire, b"\n2\n", b"\n02\n"));
    malformed(&edit(&wire, b"\n2\n", b"\n3\n"));
    malformed(&edit(&wire, b"\n2\n", b"\n1\n"));
    malformed(&edit(&wire, b"\n2\n", b"\n65\n"));
    // Hashes: short, long, unpadded, non-canonical trailing bits, another alphabet.
    malformed(&edit(&wire, entry.as_bytes(), &entry.as_bytes()[..43]));
    malformed(&edit(
        &wire,
        entry.as_bytes(),
        format!("{entry}A").as_bytes(),
    ));
    malformed(&edit(
        &wire,
        h0.as_bytes(),
        h0.trim_end_matches('=').as_bytes(),
    ));
    let mut noncanonical = h0.clone().into_bytes();
    // The character before the padding carries 2 unused bits; set one.
    let last = noncanonical[42];
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let v = alphabet.iter().position(|&c| c == last).unwrap();
    noncanonical[42] = alphabet[v ^ 1];
    malformed(&edit(&wire, h0.as_bytes(), &noncanonical));
    malformed(&edit(
        &wire,
        h0.as_bytes(),
        h0.replace('+', "-").replace('/', "_").as_bytes(),
    ));
    // The separator line and the note.
    malformed(&edit(
        &wire,
        b"\n\nrpl-receipt-batch/v1",
        b"\nrpl-receipt-batch/v1",
    ));
    malformed(&edit(
        &wire,
        b"\n\nrpl-receipt-batch/v1",
        b"\n\n\nrpl-receipt-batch/v1",
    ));
    let mut trailing = wire.clone();
    trailing.push(b'\n');
    malformed(&trailing);
    let mut garbage = wire.clone();
    garbage.extend_from_slice(b"x");
    malformed(&garbage);
    malformed(&wire[..wire.len() - 1]);
    let header_len = wire.windows(2).position(|w| w == b"\n\n").unwrap() + 2;
    malformed(&wire[..header_len]);
    // A note that isn't canonical: a signature line with a non-canonical base64 encoding would
    // re-serialize differently; a note text over the body limit; a note over the note limit.
    let mut big = wire[..header_len].to_vec();
    big.extend(std::iter::repeat_n(b'a', MAX_RECEIPT_WIRE_LEN));
    malformed(&big);

    // to_bytes refuses what from_bytes would refuse.
    let mut long = parsed.clone();
    long.proof = vec![Hash([0; 32]); MAX_WIRE_PROOF_LEN + 1];
    assert!(matches!(long.to_bytes(), Err(ReceiptError::MalformedWire)));
    let mut bad_note = parsed.clone();
    bad_note.batch_note.push(b'x');
    assert!(matches!(
        bad_note.to_bytes(),
        Err(ReceiptError::MalformedWire)
    ));
    // 64 hashes is the bound, and parses (it won't open: the proof is wrong).
    let mut max = parsed.clone();
    max.proof = vec![Hash([7; 32]); MAX_WIRE_PROOF_LEN];
    let bytes = max.to_bytes().unwrap();
    assert_eq!(ReceiptWire::from_bytes(&bytes).unwrap(), max);
    assert!(bytes.starts_with(format!("{RECEIPT_WIRE_VERSION}\n6\n").as_bytes()));
}

#[test]
fn receipt_wire_open_verifies_signature_index_and_proof() {
    let (genesis, wire) = vector_wire();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let parsed = ReceiptWire::from_bytes(&wire).unwrap();

    // Another genesis (same key and origin, other policy): the signature doesn't verify.
    let mut params = genesis.params().clone();
    params.timestamp_authorities.reverse();
    let other = WitnessPolicy::from_genesis(&Genesis::new(params).unwrap()).unwrap();
    assert!(matches!(
        Receipt::from_wire(&wire, &other),
        Err(ReceiptError::MissingLogSignature)
    ));

    // An index outside the batch 5..8.
    for index in [4, 8, u64::MAX] {
        let mut w = parsed.clone();
        w.leaf_index = index;
        assert!(matches!(
            w.open(&policy),
            Err(ReceiptError::NotInBatch { .. })
        ));
    }
    // Another offset, another entry hash, a tampered or truncated proof.
    let mut w = parsed.clone();
    w.leaf_index = 5;
    assert!(matches!(w.open(&policy), Err(ReceiptError::InvalidProof)));
    let mut w = parsed.clone();
    w.entry_hash = record_hash(b"not the entry");
    assert!(matches!(w.open(&policy), Err(ReceiptError::InvalidProof)));
    let mut w = parsed.clone();
    w.proof[0].0[0] ^= 1;
    assert!(matches!(w.open(&policy), Err(ReceiptError::InvalidProof)));
    let mut w = parsed.clone();
    w.proof.pop();
    assert!(matches!(w.open(&policy), Err(ReceiptError::InvalidProof)));
    // A tampered batch text (the deadline): the signature fails.
    let tampered = String::from_utf8(wire.clone())
        .unwrap()
        .replace("\n1765000060000\n", "\n1765000060001\n");
    assert!(matches!(
        Receipt::from_wire(tampered.as_bytes(), &policy),
        Err(ReceiptError::MissingLogSignature)
    ));
    assert_eq!(parsed.open(&policy).unwrap().to_wire(), wire);
}

fn tile_map(log: &MemLog, size: u64) -> BTreeMap<TilePath, Vec<u8>> {
    log.tiles_for(size).into_iter().collect()
}

#[test]
fn leaf_hashes_from_hash_tiles() {
    let mut log = MemLog::new(ORIGIN);
    for i in 0..700u32 {
        log.append(format!("entry {i}").as_bytes());
    }
    for (size, range) in [
        (1u64, 0..1u64),
        (5, 2..5),
        (256, 0..256),
        (257, 250..257),
        (600, 255..513),
        (700, 699..700),
        (700, 0..700),
    ] {
        let cp = log.checkpoint_at(size);
        let all = tile_map(&log, size);
        let paths = leaf_hash_tiles(range.clone(), size).unwrap();
        let mut set = TileSet::default();
        for p in &paths {
            set.insert(p.clone(), all[p].clone());
        }
        let got = set.leaf_hashes(&cp, range.clone()).unwrap();
        let want: Vec<Hash> = range.clone().map(|i| log.leaf_hash(i)).collect();
        assert_eq!(got, want, "size {size} range {range:?}");

        // Each planned tile is needed.
        for p in &paths {
            let mut partial = TileSet::default();
            for q in paths.iter().filter(|q| *q != p) {
                partial.insert(q.clone(), all[q].clone());
            }
            assert!(
                matches!(partial.leaf_hashes(&cp, range.clone()), Err(TileError::MissingTile(m)) if m == *p),
                "size {size} range {range:?} without {p}"
            );
        }
        // A corrupted tile is caught against the root (when the root depends on it).
        if size > 1 {
            let mut bad = set.clone();
            let p = &paths[0];
            let mut bytes = all[p].clone();
            bytes[0] ^= 1;
            bad.insert(p.clone(), bytes);
            assert!(matches!(
                bad.leaf_hashes(&cp, range.clone()),
                Err(TileError::InconsistentRoot)
            ));
        }
        // The wrong root.
        let mut other = cp.clone();
        other.root = Hash([9; 32]);
        if size > 1 {
            assert!(matches!(
                set.leaf_hashes(&other, range.clone()),
                Err(TileError::InconsistentRoot)
            ));
        }
    }
    // A wide range plans in O(range / 256): one tile per 256 leaves plus their parents.
    let wide = leaf_hash_tiles(0..(1u64 << 24), 1u64 << 24).unwrap();
    assert!(
        (65_536..=65_536 + 300).contains(&wide.len()),
        "{}",
        wide.len()
    );
    let narrow = leaf_hash_tiles(5..(1u64 << 20), 1u64 << 20).unwrap();
    assert!(narrow.iter().any(|p| p == "tile/0/000"));
    for (range, size) in [(0..0u64, 5u64), (3..3, 5), (4..6, 5), (5..6, 5)] {
        assert!(matches!(
            leaf_hash_tiles(range.clone(), size),
            Err(TileError::InvalidRange)
        ));
        let cp = log.checkpoint_at(size);
        assert!(matches!(
            TileSet::default().leaf_hashes(&cp, range),
            Err(TileError::InvalidRange)
        ));
    }
}
