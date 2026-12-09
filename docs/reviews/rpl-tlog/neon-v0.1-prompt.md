# Review: rpl-tlog API skeleton (tag tlog-api-v0.1.0)

You are reviewing `crates/rpl-tlog`, the verifier library for the Research Provenance Ledger's
transparency log (SPEC.md §7 in this repository). Other code will **pin to this API** by git tag, so
API shape matters as much as correctness. Azul's sources for the crates it builds on are in
`review/azul/` (tlog_core, tlog_checkpoint, signed_note, tlog_cosignature; BSD-3-Clause, pinned rev
21edb38).

## The model the client follows

The client state machine (`src/client.rs`) is meant to match this abstract log model, action for
action. A checkpoint is (size, root). `proof(a, b)` holds iff a's history is a prefix of b's.

- **serve(c, cp):** with `l` the client's latest accepted checkpoint:
  - if `proof(l, cp)`, accept `cp` (append it to the held chain if `cp ≠ l`); `checked` stays true
    only if `cp == l`;
  - else if `proof(cp, l)`, it is stale: ignore it;
  - else raise the alarm.
- **compare(c):** enabled only when `l ≠ GENESIS`. With the mirror an append-only list of signed
  checkpoints:
  - `mirrored` = some mirrored checkpoint m has `proof(l, m)`;
  - `clash` = some m is inconsistent with l;
  - `forked` = two mirrored checkpoints are inconsistent.

  `checked := checked ∨ mirrored ∨ clash ∨ forked`, and the alarm is raised if `clash ∨ forked`.
- **dispatch** (the relying party): act on a decision's checkpoint only if some mirrored checkpoint
  equals or extends it, and the mirror is not forked.
- **Proved properties:**
  - the accepted checkpoints form a prefix chain;
  - two seen checkpoints with no consistency proof between them ⇒ alarm;
  - two clients holding inconsistent checkpoints, both checked ⇒ at least one alarmed;
  - a client whose comparison saw a forked mirror is alarmed;
  - no false alarm on an honest log;
  - k-of-n: two inconsistent k-cosigned checkpoints need ≥ 2k − n compromised witnesses;
  - n − k + 1 withholding witnesses stall the log;
  - the relying party never dispatches unmirrored or on a forked mirror.
- **Beyond the model, the implementation adds:**
  - a mirror-head pin (entries seen at the last comparison must still be there unchanged);
  - an incremental chain check (every mirrored checkpoint must be a prefix of the largest);
  - a timing alarm for a checkpoint unmirrored past a bound.

## What to check

1. **Correctness against the model.** Does `ClientState::{serve, compare, gate}` implement the rules
   above exactly? In particular, is `compare`'s reduction of "pairwise consistent mirror" to
   "every entry a prefix of the largest" sound, and is its incremental form (only new entries
   proved against the running maximum) sound across calls? Is `checked` updated as the model says?
   Are there paths where a transport error leaves the state half-updated?
2. **Crypto and parsing on Azul's API.**
   - Is `WitnessPolicy::open` sound? Check: k-of-n counted by distinct witness names, the log's
     signature required, unknown keys ignored, timestamps taken from verified cosignatures only.
   - Can a note with duplicated, grease or malformed signature lines make it accept fewer than k
     honest-looking cosigners, or reject a valid note?
   - Is `verify_extends` right for every size relation (0, equal, smaller, larger) given
     tlog_core's argument order?
   - Is `receipt_status` right for inclusion?
3. **The time rule** (`time::committed_before` on the *latest* cosignature timestamp). Is it sound,
   with fewer than k compromised witnesses, for "the entries existed by then"? Are there edge cases
   (second-granularity timestamps, `saturating_add`, an unwitnessed checkpoint)?
4. **API shape for dependants.**
   - Is the sans-I/O design (sync `ConsistencyProofs`, `ProofCache` with fetch-and-retry, `TileSet`)
     workable for async Workers and for native CLIs?
   - Is anything missing that a CLI, a replayer or a relying party will need, which would force a
     breaking change later?
   - Are any names, types or signatures likely to change once `tiles`, receipts and the sequencer
     are implemented?
5. **Tests.** Do `tests/model_runs.rs` exercise each rule, and fail if it breaks? Name any mutant of
   `client.rs` or `witness.rs` you think would survive.

You may run `cargo test`, `cargo clippy --all-targets` and `cargo build --target
wasm32-unknown-unknown -p rpl-tlog` if the toolchain is available to you.

## Output

Write `review/REVIEW.md`:
- **Blockers (B1…):** wrong behaviour or an API mistake that dependants would pin.
- **Major (M1…):** should fix before the next tag.
- **Minor and nits.**

Each finding gives its file and line, a concrete failing scenario where there is one, and a
suggested fix. Then a one-paragraph verdict. Commit only `review/REVIEW.md`. Do not edit the code.
