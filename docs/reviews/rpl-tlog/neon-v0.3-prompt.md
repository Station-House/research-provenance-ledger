# Review: `rpl-tlog` v0.3.0 (post-quantum, genesis-bound; branch `rust/tlog-api-v0.3`)

This release moves the transparency-log verifier to post-quantum signatures and binds every signature to one log. A consensus engine will pin it, as will this ledger. Read:
- `SPEC.md` §7, v0.3.2: D46–D52, especially §7.1's Signatures bullet, §7.2 and §7.4;
- `crates/rpl-tlog/CHANGELOG.md`;
- the module docs of `composite`, `genesis`, `witness` and `receipt`;
- `crates/rpl-sig/README.md`.

**Agreed construction (between the two logs; review it, but changes need both sides):**
- `M = u8 1 ‖ u16be alg ‖ u16be kind ‖ key_id[32] ‖ u16be len ‖ body`; kind 1 = checkpoint note text, 2 = receipt-batch note text.
- `ctx = ctx_prefix ‖ origin ‖ genesis_pin` (at most 255 bytes); `key_id = SHA-256(domain ‖ 0x00 ‖ u16be alg ‖ u16be len ‖ pk)`.
- RPL uses `stationhouse/rpl/1/` and `stationhouse/rpl-key/1`; the engine uses `stationhouse/engine-tlog/1/` and `stationhouse/key/1`.
- The C2SP signed-note embedding is type `0xff` plus the identifier `stationhouse.ai/rpl/composite-v1/<code>`.
- Witnesses use ML-DSA-44 `subtree/v1`. Ed25519 is ignored: it counts for nothing and gives no time.

## Check
1. **Encoding soundness.**
   - Are `M`, `ctx`, the key ID and the note embedding unambiguous, with no two distinct inputs encoding the same way?
   - Are they correctly implemented and decoded strictly?
   - Can a signature cross kinds, logs (`genesis_pin`), tenants (prefix), key-ID domains or algorithm codes?
   - Check the test vectors in `crates/rpl-tlog/tests/vectors/` against the documented spec.
2. **Genesis.**
   - Is the encoding strict and canonical?
   - Are policy validation and the phase rules right? (TSA phase: `3 ≤ k_tsa ≤ m`. Witnessed: `k ≥ 1`, `2k > n`. Unattested: `from_parts` only.)
   - Is the pin computed as the tlog-tiles leaf hash?
3. **`WitnessPolicy::open`.**
   - Does it require a valid composite log signature, and count only `subtree/v1` witnesses by name?
   - Is Ed25519 fully ignored, with no effect on the count, on time or on errors?
   - What happens with corrupted lines, duplicates or unknown keys, and with timestamp overflow?
4. **Receipts.** Check the batch note format, the batch root (an independent RFC 6962 tree), per-entry inclusion, the opening path, the `check_terms` and `receipt_status` semantics, and the cross-binding rejection.
5. **API.**
   - Is `from_parts` and `LogBinding` what a second tenant needs?
   - Is anything missing that would force a breaking change soon?
   - Do the stable APIs (`ClientState`, `Checkpoint`, `ConsistencyProofs`, `tiles`, `time`, `memlog`) really keep their signatures?
6. **Panics and DoS** on untrusted input (notes, genesis bytes, receipts).

Run: `export PATH=/opt/homebrew/opt/rustup/bin:$PATH CARGO_HOME=$PWD/.cargo-home; cargo test --offline --all-features; cargo clippy --offline --all-targets --all-features -- -D warnings; cargo build --offline --target wasm32-unknown-unknown -p rpl-tlog`.

## Output
Write `review/REVIEW.md` (blockers, majors and minors, each with file and line, a scenario and a fix; a verdict). Commit only that file.
