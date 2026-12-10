//! **TEST-ONLY.** Builds an `rpl-seal-request/v1` body for a checkpoint, with RFC 3161 tokens
//! signed by the TEST-ONLY fixture authorities in `tests/fixtures/tsa` (whose private keys are
//! committed on purpose). For local development against a `wrangler dev` sequencer whose dev
//! genesis pins those authorities (`rpl-ops dev-setup --test-only-tsa-dir`); never for a real log.
//!
//! ```sh
//! curl -s http://localhost:8787/checkpoint > /tmp/cp
//! cargo run -q -p rpl-tlog --example test_only_seal_request -- /tmp/cp a,b,c > /tmp/seal-req
//! curl -s -X POST -H "Authorization: Bearer $SEAL_TOKEN" --data-binary @/tmp/seal-req \
//!   http://localhost:8787/seal
//! ```
//!
//! Arguments: the checkpoint note file (only its first three lines, the checkpoint text, are
//! read; the signature isn't checked), then a comma-separated list of fixture certificates (`a`,
//! `b`, `c`, `d` or `d2`; default `a,b,c`). Every token's `genTime` is the current time. The
//! request goes to stdout.

#[path = "../tests/common/tsa.rs"]
mod tsa;

use std::io::Write as _;

use rpl_tlog::{Checkpoint, Note, SealRequest};
use tlog_checkpoint::CheckpointText;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .expect("usage: test_only_seal_request <checkpoint note file> [a,b,c]");
    let certs = args.next().unwrap_or_else(|| "a,b,c".into());
    let note_bytes = std::fs::read(&path).expect("reading the checkpoint note");
    let note = Note::from_bytes(&note_bytes).expect("a signed checkpoint note");
    let text = CheckpointText::from_bytes(note.text()).expect("a checkpoint");
    let checkpoint = Checkpoint::from_text(&text);
    let imprint = rpl_tlog::rpl_tsa::checkpoint_imprint(
        &checkpoint.origin,
        checkpoint.size,
        &checkpoint.root.0,
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_secs();
    let tokens = certs
        .split(',')
        .map(|c| tsa::token(c, &imprint, now))
        .collect();
    let request = SealRequest { checkpoint, tokens };
    let bytes = request.to_bytes().expect("a well-formed request");
    std::io::stdout()
        .write_all(&bytes)
        .expect("writing the request");
}
