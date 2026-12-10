//! Tests for v0.4.2 (additive): the seal nudge (`rpl-seal-nudge/v1`), the ordinary entry the
//! operator appends to move an idle log past a stuck seal floor, and the seal API's new names.
//!
//! The timestamp tokens are TEST-ONLY tokens signed with the fixture authorities in
//! `tests/fixtures/tsa` (`common::tsa`).

mod common;

use rpl_tlog::{
    BootstrapPhase, Genesis, GenesisParams, LogSigner, SealRequest, SealScanner, WitnessPolicy,
    api::{SEAL_FLOOR_HEADER, SEAL_NUDGE_PATH, SEAL_PATH},
    memlog::MemLog,
    seal::{
        SEAL_NUDGE_MAGIC, SEAL_NUDGE_PREFIX, SEAL_RECORD_PREFIX, is_reserved_entry, is_seal_nudge,
        seal_nudge_entry,
    },
    tiles::TileSet,
};

use common::{CODE3, composite_key, rng, tsa};

const ORIGIN: &str = "nudge.example/log";
/// A `genTime` inside the fixture certificates' validity.
const T0: u64 = 1_800_000_000;

#[test]
fn the_nudge_format() {
    assert_eq!(seal_nudge_entry(0), b"rpl-seal-nudge/v1\n0\n");
    assert_eq!(seal_nudge_entry(42), b"rpl-seal-nudge/v1\n42\n");
    assert_eq!(
        seal_nudge_entry(u64::MAX),
        b"rpl-seal-nudge/v1\n18446744073709551615\n"
    );
    assert!(seal_nudge_entry(7).starts_with(SEAL_NUDGE_MAGIC));
    assert!(SEAL_NUDGE_MAGIC.starts_with(SEAL_NUDGE_PREFIX));
    // A nudge is not a seal record (the publisher's skip rule and the scan treat it as an
    // ordinary entry), and add-entry refuses the nudge prefix.
    assert!(!is_reserved_entry(&seal_nudge_entry(7)));
    assert!(!SEAL_NUDGE_PREFIX.starts_with(SEAL_RECORD_PREFIX));
    assert!(is_seal_nudge(&seal_nudge_entry(7)));
    assert!(is_seal_nudge(b"rpl-seal-nudge/v2\nanything"));
    assert!(is_seal_nudge(b"rpl-seal-nudge/"));
    assert!(!is_seal_nudge(b"rpl-seal-nudge"));
    assert!(!is_seal_nudge(b" rpl-seal-nudge/v1\n1\n"));
    assert!(!is_seal_nudge(b"rpl-seal-record/v1\n"));
    assert!(!is_seal_nudge(b""));
    assert_eq!(SEAL_NUDGE_PATH, format!("{SEAL_PATH}/nudge"));
    assert_eq!(SEAL_FLOOR_HEADER, "rpl-seal-floor");
}

/// A log with a seal record for size `s`, then a nudge for floor `s` (as after a lost record:
/// here the record was in fact sequenced, the stale-read race), then a seal of the larger tree:
/// both records count, in order, and nothing alarms. The nudge is ignored by the scan.
#[test]
fn a_nudge_is_an_ordinary_entry_to_the_scan() {
    let key = composite_key(CODE3, 93);
    let genesis = Genesis::new(GenesisParams {
        origin: ORIGIN.into(),
        log_keys: vec![key.public_key().clone()],
        witnesses: vec![],
        k: 0,
        timestamp_authorities: tsa::authorities(),
        k_tsa: 3,
        bootstrap: BootstrapPhase::TimestampAuthority,
    })
    .unwrap();
    let policy = WitnessPolicy::from_genesis(&genesis).unwrap();
    let signer = LogSigner::new(&genesis, key, rng(93)).unwrap();
    let mut log = MemLog::new(ORIGIN);
    log.append(genesis.as_bytes());
    for i in 1..4u8 {
        log.append(format!("entry {i}").as_bytes());
    }
    let seal = |log: &MemLog, size: u64| {
        let cp = log.checkpoint_at(size);
        let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(&cp.origin, cp.size, &cp.root.0);
        SealRequest {
            checkpoint: cp,
            tokens: ["a", "b", "c"]
                .iter()
                .map(|c| tsa::token(c, &imprint, T0))
                .collect(),
        }
        .sign(&signer)
        .unwrap()
    };
    let first = seal(&log, 4);
    let first_index = log.append(first.as_bytes());
    let floor = 4;
    log.append(&seal_nudge_entry(floor));
    let size = log.size();
    let second = seal(&log, size);
    let second_index = log.append(second.as_bytes());
    log.append(b"cover");

    let size = log.size();
    let m = policy
        .open(&signer.sign_checkpoint(&log.checkpoint()).unwrap())
        .unwrap();
    let mut tiles = TileSet::default();
    for (p, b) in log.tiles_for(size) {
        tiles.insert(p, b);
    }
    let scan = SealScanner::scan_tiles(&policy, &m, &tiles).unwrap();
    let counted: Vec<(u64, u64)> = scan
        .counted()
        .iter()
        .map(|c| (c.checkpoint().size, c.leaf_index()))
        .collect();
    assert_eq!(counted, [(4, first_index), (6, second_index)]);
    assert_eq!(scan.alarms(), []);
}
