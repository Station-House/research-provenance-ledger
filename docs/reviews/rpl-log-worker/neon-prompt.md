# Review: the RPL sequencer (`worker/sequencer` branch)

This branch adds three things:
- `crates/rpl-log-worker`: a Cloudflare Worker sequencer built on Cloudflare Azul's `generic_log_worker`;
- `crates/rpl-ops`: the operator CLI for keygen, genesis and dev setup;
- `rpl-tlog` 0.3.1: the `rpl-receipt/v1` wire format and leaf-hash read-back from tiles.

The brief is `review/BRIEF.md`, and the builder's report is `review/REPORT.md`. See the diff with `git diff origin/main`. Every dependency, Azul included, is vendored under `review/vendor/`. To build offline, use `cargo --config review/vendor-config.toml ...`; the Rust toolchain is at `<rustup>` and `~/.cargo/bin`.

Since the brief was written, the CTO has ruled (SPEC v0.3.3, D53) that the sequencer closes a batch every `P_batch` (seconds): one log-signed checkpoint plus one signed receipt batch per round. A **seal** is the batch checkpoint the operator takes every `P_seal`, attests and mirrors, outside this Worker. So the Worker's sequencing interval is `P_batch`.

Review for correctness and security, as an adversary would. Three examples of the kind of thing to look for:
- Can a receipt be issued for an entry that never reaches the published tree?
- Can a receipt's batch object be overwritten or confused with another batch?
- Can a crash or redelivery of the callback produce two different signed batches for the same range? That would be an equivocation on receipts.

Check in particular:
1. **Ordering.** The receipt-batch callback runs before the waiting `add-entry` responses are released. It must be idempotent under Azul's durable-callback redelivery, and must handle a conflict safely. Verify both against the vendored Azul source (`log_ops.rs`, `sequencer_do.rs`).
2. **Genesis.** Genesis must be leaf 0 of an empty log. The startup checks (the key is in the genesis, the origin matches) must hold. A Worker must not be able to sign under the wrong genesis.
3. **Signing.** The `CheckpointSource` must produce exactly the composite kind-1 signatures, and the kind-2 batch notes must use the same binding. Also look at Azul's grease signature lines and what clients will see.
4. **The `rpl-receipt/v1` wire format and the batch object format.** Both must parse strictly: no trailing bytes, canonical base64, bounds. Check that `Receipt::from_wire` can't accept a receipt that `Receipt::open` would reject.
5. **The lookup.** `GET /receipt/<index>` must find the right batch, including the `start_after` branch for indices ≥ 2500 (`MAX_BATCH_LEN` mirrors Azul's private `MAX_POOL_SIZE`). What happens if a batch is missing?
6. **The HTTP surface.** Check the bearer-token gate (constant time, fail closed), body size handling and the drain, the status codes, and the cache headers on public objects.
7. **Secrets.** Check `rpl-ops`: the key file is created 0600 with no overwrite, `.dev.vars` and `.dev/` are gitignored, and no secret is logged. Also check the Worker's secret handling.
8. **CI.** Check the new jobs: action pinning, and whether the e2e job is sound.
9. **Public-repo hygiene:** no local paths, private names or account IDs.

Write `review/REVIEW.md`:
- blockers (B), majors (M) and minors (m), each with the file and line and a concrete fix;
- a verdict.

You may run the tests, offline with the vendor config. Don't run `wrangler dev`: it needs network access for npm. Commit only `review/REVIEW.md`.
