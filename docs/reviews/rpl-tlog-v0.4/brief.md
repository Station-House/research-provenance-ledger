# Brief: `rpl-tlog` 0.4.0: timestamp-authority attestations, the median `T_ckpt`, genesis format 2

- **Repo:** the **public** `Station-House/research-provenance-ledger`.
- **Worktree:** `<workspace>`.
- **Branch:** `rust/tlog-api-v0.4`, from main at `db980f6`. Main has `rpl-tlog` 0.3.1, `rpl-tsa` 0.1.0, `rpl-log-worker` and `rpl-ops`.
- **Commit and push the branch.** Don't open a PR, merge or tag.
- **Report:** `<scratch>`.

Rust: `export PATH=<rustup>:$HOME/.cargo/bin:$PATH`. The bar is the workspace's five commands:
- fmt;
- clippy pedantic with `-D warnings` and all features;
- `cargo test --workspace --all-features`;
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`;
- the wasm32 builds of `rpl-tlog`, `rpl-sig` and `rpl-tsa`.

Also re-run `crates/rpl-log-worker/scripts/e2e.sh` (`PORT=8799`), because the worker and `rpl-ops` depend on the genesis format.

## Read first
- `SPEC.md` on branch `spec/v0.3.4`: `git fetch origin spec/v0.3.4 && git show origin/spec/v0.3.4:SPEC.md`. That version is in review and may change in details. Read:
  - §7.2: Attestations, Granularity, `T_ckpt` and `T_late`;
  - §7.1: receipts and O9a;
  - §7.8: genesis;
  - §22: D53–D58.
- `docs/reviews/rpl-tsa/neon-review.md` §9, the integration constraints, and the "proposed integration API" section in `docs/reviews/rpl-tsa/fix-report.md`.
- `crates/rpl-tsa/README.md` and its public API.
- `crates/rpl-tlog/src/{genesis,witness,time,receipt,lib}.rs`.

## The CTO's rulings to implement (don't relitigate)
- **D54:** overdue receipts are judged on the seal's **median `T_ckpt`**, the **lower-middle** element `t_{⌊(m−1)/2⌋}` of the sorted attestation times. `receipt_status` switches from `earliest_cosign_time()` to it.
  - The check is `T_ckpt − 1 s > merge_deadline + skew` (`t.saturating_sub(1000)`).
  - Keep the signature of `receipt_status`, and keep the replacement case: a seal with `size > leaf_index` whose leaf at `leaf_index` differs is `Overdue` immediately. Add it if it's missing. It needs the leaf hash at `leaf_index`, so take an optional inclusion proof for the receipt's index, or add a sibling function. Choose the additive route.
  - Document the local stall alarm (`now > deadline + skew` with no post-deadline seal). It is the caller's job; say so.
- **D55 (one organisation per entry):** documentation only. It can't be checked in code.
- **D56:** a genesis timestamp authority carries **one to four** certificate pins, counted once by name. No hash appears twice anywhere in the list.
  - This is **genesis format 2**: format byte `0x02`, with the authority entry encoded as `str8 name`, `u8 pin count (1..=4)`, then `pin count × u8[32]`. Every other field is as in format 1.
  - **Format 1 is retired: reject it**, since nothing is deployed.
  - New test vectors (`genesis-v2.txt`); remove `genesis-v1.txt`.
  - `TimestampAuthority` gets the list of pins. This breaks the public API, hence 0.4.0. Implement `rpl_tsa::PinnedAuthority` for it.
- **D57: only logged tokens count.**
  - Define a **token record**, a log entry `rpl-tsa-token/v1`. Specify a strict text header, a blank line, then the raw DER token, something like:
    ```text
    rpl-tsa-token/v1
    <origin>
    <size>
    <base64 root>
    <authority name>

    <DER token bytes>
    ```
    The whole record must fit in one log entry (≤ 65 535 bytes). Document it normatively in the module docs and add a vector.
  - The attestations of seal `S` are the valid token records for `S` (same origin, size and root) at log indices `[size(S), size(next_seal))`, in log order, first valid per authority by name. `S` is attested only if their number is at least `k_tsa`.
  - Provide a sans-I/O API taking:
    - the opened log-signed checkpoint `S`;
    - the next seal's size;
    - an iterator of `(index, entry bytes)` that the caller has proven to be the log's entries in that range. The proof is by inclusion against a checkpoint the client has already accepted, or by the tiles read through `tiles`/`TileSet` (offer a helper that reads them from a `TileSet` for a checkpoint).

    It returns a `TsaAttestedCheckpoint`.
  - Records that aren't token records, or that name another checkpoint, are skipped; tokens that fail verification are skipped too, and reported.
  - Tokens are verified with `rpl_tsa::verify_token` against the genesis pins and `rpl_tsa::checkpoint_imprint`.
  - The phase must be `TimestampAuthority`. A post-cutover `ParamChange` is out of scope; note it.
- **Times, for both kinds of attested checkpoint:**
  - `TsaAttestedCheckpoint` has private fields with getters, mirroring `CosignedCheckpoint`: checkpoint, note, binding, genesis pin, log algorithms, attestations and failures.
  - Add a **sealed** trait (for example `AttestedTimes`) implemented by `CosignedCheckpoint` and `TsaAttestedCheckpoint`, giving their attestation times in ms.
  - Add:
    - `checkpoint_time(&impl AttestedTimes) -> Option<UnixMillis>`, the lower-middle median;
    - `latest_time`, which gives `T_late`;
    - `committed_before` over either kind.

    Each returns `None` when there are no attestations.
  - `receipt_status` and the O3 helpers in `time.rs` accept either kind. Keep the existing `CosignedCheckpoint`-based signatures, generalised or as thin wrappers, so dependents need minimal changes; list the exact changes.

## Constraints
- **API stability:**
  - `ClientState`, `Checkpoint`, `ConsistencyProofs`/`ProofCache`, the `tiles` planners, `time::committed_before`'s semantics, `memlog`, `LogBinding`/`from_parts` and `CosignedCheckpoint` keep their signatures where possible.
  - A consensus engine depends on `from_parts(binding, keys, witnesses, k, tsas, k_tsa, phase)`. If `TimestampAuthority` changes shape, keep that call compiling for an empty `&[]` TSA list.
  - Put every breaking change in CHANGELOG 0.4.0, with a migration note.
- **The worker and `rpl-ops`:** update both for genesis format 2. `rpl-ops genesis` JSON gets `"pins": [..]` per authority. Regenerate `genesis.dev.bin`, and make dev-setup's placeholder authorities have one pin each. All workspace tests and e2e must pass.
- **Lean:** O23 is "to be pinned by O23's proof". **Don't do the Lean proof here.** Add a Rust property test (proptest, or exhaustive over small m) showing the lower-middle median lies within `[min honest, max honest]` whenever `2f < k ≤ m`. Note that the Lean O23 proof follows.
- **Public repo:** no local paths, no private names. Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Tests
- **Genesis v2:** round trip, strict decoding, rejection of format 1, 0 or 5 pins, and a duplicate pin within or across authorities; a pinned vector.
- **Token records:** round trip, strict parsing, the maximum size, and malformed input.
- **TSA attestation:** use `rpl-tsa`'s local OpenSSL fixture machinery (TEST-ONLY authorities), or tokens built over a test checkpoint. Cover:
  - `k_tsa` met or not;
  - a duplicate authority, where the first token in log order counts;
  - a token for another checkpoint, or another size;
  - a token outside the window, ignored;
  - an out-of-band token, never counted;
  - an authority with two pins, either of which works;
  - the wrong phase.
- **Median:** m = 1..7, including even m and the lower middle; the property test.
- **`receipt_status`:** on the median, with witnessed and TSA-attested seals; the replacement case; the boundary at exactly `deadline + skew + 1 s`.
- **Existing tests:** all still pass, ported as needed.

## Report
The report covers:
- the API diff from 0.3.1, with a migration note for dependents;
- the formats (genesis v2, the token record);
- the attestation algorithm, and how it meets each of Neon's §9 constraints;
- the test list;
- the bar results and the e2e result;
- open questions.

End with a short summary.
