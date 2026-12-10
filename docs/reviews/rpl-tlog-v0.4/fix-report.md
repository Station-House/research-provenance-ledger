# Fix round 1 (Neon's review of `4bca8a3`: 0 blockers, 2 majors, 6 minors, all accepted)

I pushed once, as normal commits on top of `cf96f57` with no history rewrite. The head is **`68db2c9`**, and the branch is frozen again for the confirmation round.

| Finding | Commit | Change | Tests |
|---|---|---|---|
| **M1** A verified `leaf_at_index` equal to the receipt's leaf fell through to a false `Overdue` after the deadline | `8a9a760` | Neon's code shape: a verified `leaf_at_index` returns `Included` if `*leaf == receipt.entry_hash`, else `Overdue`. The docs list both cases. | The existing pre-deadline case now expects `Included`. New post-deadline case: a seal at `[62_000; 3]` with the receipt's own leaf is `Included`, while `receipt_status` with no proof is still `Overdue`. |
| **M2** Workflow jargon in public rustdoc | `267dce1` | `time.rs` now reads "(SPEC §7.2; to be pinned by O23's Lean proof, which follows)". A grep of `crates/rpl-tlog` (src and CHANGELOG) found no other use. | n/a |
| **m1** Stale `genesis-v1.txt` reference in the `composite.rs` docs | `267dce1` | Points to `genesis-v2.txt` | n/a |
| **m2** Branch name in the CHANGELOG | `267dce1` | Removed | n/a |
| **m3** `latest_time` relied on the sort order | `09bfe57` | `.into_iter().max()` | Existing tests |
| **m4** `?Sized` | `09bfe57` | `cp: &(impl AttestedTimes + ?Sized)` on `checkpoint_time`, `latest_time`, `committed_before`, `receipt_status` and `receipt_status_with_leaf`. The CHANGELOG is updated; existing calls compile unchanged. | `committed_before_and_latest_time_on_a_witnessed_seal` now also calls them through a `&dyn AttestedTimes` |
| **m5** Unattested replacement in the docs | `8a9a760` | Docs: a replacement is `Overdue` even on an unattested log-signed checkpoint, because the log's own kind-2 and kind-1 signatures prove the contradiction | New `replacement_on_an_unattested_checkpoint`: `Overdue` before the deadline with `checkpoint_time == None`, while plain `receipt_status` is `Pending` |
| **m6** Redundant `k` loop; the 64/65 boundary | `68db2c9` | The O23 test loops over `m` and `f ≤ ⌊(m−1)/2⌋`, and asserts the `2f == m` counterexample (`lower_median(&[2, 0]) == Some(0)`). `genesis_v2_pins`: 64 authorities round-trip through `new` and `from_bytes`; 65 are rejected by `new` and, as a hand-extended encoding, by `from_bytes`. | Those two tests |

**Bar on `68db2c9`:**

| Command | Result |
|---|---|
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | pass |
| `cargo test --workspace --all-features` | pass: 218 passed, 0 failed (`v0_4_0`: 10 tests) |
| `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` | pass |
| `cargo build --target wasm32-unknown-unknown` for `rpl-tlog`, `rpl-sig` and `rpl-tsa` | pass |

I didn't re-run e2e: the worker didn't change. I checked that each intermediate commit's `v0_4_0` tests pass on its own.

Note for the confirmation round: Neon reviewed the feature-gated `4bca8a3`, and the lead asked for `rpl-tsa` as a plain dependency. So at `68db2c9`, `MAX_TSA_PINS` and `MAX_TSAS` come from `rpl_tsa::limits`, the `PinnedAuthority` impl is unconditional, and the worker README notes the transitive RustCrypto dependencies. That is the `cf96f57` difference the lead is showing him.
