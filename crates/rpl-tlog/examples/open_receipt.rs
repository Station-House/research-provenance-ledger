//! Opens an entry's wire receipt (`rpl-entry-receipt/v1`) under a log's genesis, checks that it
//! is the given entry's, and says what the entry is (`rpl_tlog::record::classify`). An operator's
//! check (docs/DEPLOY.md, "Deploying records to production"), not a test fixture.
//!
//! ```sh
//! cargo run -q -p rpl-tlog --example open_receipt -- <genesis.bin> <receipt file> <entry file>
//! ```
//!
//! The receipt opens only if its batch note carries a valid composite signature by one of the
//! genesis's log keys, bound to that genesis, and its inclusion proof leads from the entry's leaf
//! hash to the signed batch root. Prints the leaf index, the entry's leaf hash, the receipt's
//! times and, for a record, its fields; exits 1, with the reason, if anything doesn't check.

use std::{fmt::Write as _, process::ExitCode};

use rpl_tlog::{
    Genesis, Receipt, WitnessPolicy,
    record::{EntryClass, Record, classify},
    record_hash,
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Opens `receipt` (wire bytes) under `genesis` (bytes) for `entry`, and returns the lines to
/// print, or why it doesn't check. `tests/v0_7_0.rs` includes this file to test it.
///
/// # Errors
///
/// A message if the genesis doesn't decode, the receipt doesn't open under it, the receipt is
/// another entry's, or the entry is a malformed record.
pub fn open(genesis: &[u8], receipt: &[u8], entry: &[u8]) -> Result<Vec<String>, String> {
    let genesis = Genesis::from_bytes(genesis).map_err(|e| format!("the genesis: {e}"))?;
    let policy = WitnessPolicy::from_genesis(&genesis).map_err(|e| format!("the policy: {e}"))?;
    let receipt = Receipt::from_wire(receipt, &policy)
        .map_err(|e| format!("the receipt doesn't open under this genesis: {e}"))?;
    let leaf_hash = record_hash(entry);
    if receipt.entry_hash() != leaf_hash {
        return Err(format!(
            "the receipt is for another entry: its leaf hash is {}, the entry's {}",
            hex(&receipt.entry_hash().0),
            hex(&leaf_hash.0)
        ));
    }
    let mut lines = vec![format!(
        "receipt ok: origin {}, genesis pin {}, leaf {}, leaf hash {}, sequenced_at {} ms, \
         merge_deadline {} ms",
        genesis.origin(),
        hex(&genesis.pin().0),
        receipt.leaf_index(),
        hex(&leaf_hash.0),
        receipt.sequenced_at(),
        receipt.merge_deadline()
    )];
    if receipt.leaf_index() == 0 {
        lines.push("entry: the genesis (leaf 0)".into());
        return Ok(lines);
    }
    lines.push(match classify(entry) {
        EntryClass::Record(Record::AssessmentCommitment(r)) => format!(
            "entry: record kind assessment-commitment/1, tier platform-recorded, writer {}, \
             context {}, incident {}, commitment-version {}, commitment {}",
            r.writer(),
            r.context(),
            r.incident(),
            r.commitment_version(),
            hex(&r.commitment())
        ),
        EntryClass::MalformedRecord(e) => {
            return Err(format!("entry: a malformed record ({e})"));
        }
        other => format!("entry: {other:?}"),
    });
    Ok(lines)
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [genesis, receipt, entry] = args.as_slice() else {
        return Err("usage: open_receipt <genesis.bin> <receipt file> <entry file>".into());
    };
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("reading {p}: {e}"));
    for line in open(&read(genesis)?, &read(receipt)?, &read(entry)?)? {
        println!("{line}");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
