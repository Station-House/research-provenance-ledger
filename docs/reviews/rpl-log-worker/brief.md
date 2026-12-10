# Brief: the RPL sequencer (Cloudflare Workers, on Azul's `generic_log_worker`), local only

Repo: the **public** `Station-House/research-provenance-ledger`, worktree `<workspace>`, branch `worker/sequencer` (from main at `92ded4e`, which has `crates/rpl-tlog` v0.3.0 and `crates/rpl-sig` v0.1.0). Commit and push the branch. **Don't open a PR, merge, tag or deploy anything.** No `wrangler deploy`, no `wrangler login`, no `cf` commands that touch an account, no R2/KV/DO creation in any account: everything runs under `wrangler dev` locally (Miniflare). Your report goes to `<scratch>`.

Rust: `export PATH=<rustup>:$HOME/.cargo/bin:$PATH`. Node 26 and npx are installed. Use a project-local wrangler: add a `package.json` in the worker crate with wrangler as a devDependency and a lockfile, and invoke it with `npx wrangler`. Installing `worker-build` with `cargo install` is fine, since Azul's own wrangler build command does the same.

## The bar
These five commands must pass:
- `cargo fmt --all --check`;
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` (pedantic, as the workspace configures it);
- `cargo test --workspace --all-features`;
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`;
- the wasm builds: `cargo build --target wasm32-unknown-unknown -p rpl-tlog -p rpl-sig`, plus the worker's own build through `worker-build`.

On top of those, an **end-to-end run under `wrangler dev`**: the integration test below must pass against it.

## Read first
- `SPEC.md` §7: v0.3.2, D46–D52. Read §7.1 most closely: the sequencer, the Signatures bullet, receipts and `P_mmd`.
- `crates/rpl-tlog/src/{composite,receipt,genesis}.rs` module docs.
- `crates/rpl-sig/README.md`.
- Azul at the pinned rev. It's in `~/.cargo/git/checkouts/azul-7c267cb265b95c6e/21edb38/`. Read:
  - its `AGENTS.md`;
  - `crates/generic_log_worker/src/{sequencer_do.rs,log_ops.rs,lib.rs,batcher_do.rs,cleaner_do.rs,frontend.rs}`;
  - `crates/tlog_entry/src/lib.rs`;
  - `crates/bootstrap_mtc_worker` and `crates/ct_worker`, as patterns for a worker crate: build.rs, config, wrangler.jsonc, the DO classes, the axum frontend.

## What to build

### 1. `crates/rpl-log-worker` (cdylib, a Worker)
- **The log** runs on `generic_log_worker`'s `GenericSequencer`, Batcher and Cleaner Durable Objects, plus an axum frontend, following Azul's patterns.
- **Entries** are opaque byte strings of 1 to 65 535 bytes, in the C2SP `tlog-tiles` entry format: data tiles at `tile/entries/...`, u16 length-prefixed. Wrap or reuse `tlog_entry::TlogTiles{Pending,}LogEntry`. `REQUIRE_CHECKPOINT_TIMESTAMP = false`.
  - The dedup lookup key is the full SHA-256 of the entry bytes.
  - Turn dedup on.
  - A configurable maximum entry size, at most 65 535.
- **Genesis is entry 0.**
  - The deployment's `rpl_tlog::Genesis` bytes are embedded at build time, selected by `DEPLOY_ENV` through build.rs, as Azul selects its per-environment config. They are returned from `LogEntry::initial_entry()`.
  - Check in the generic worker code that `initial_entry` is sequenced as leaf 0 of an empty log. If it isn't, find the right hook and explain it.
  - At startup the worker checks that its signing key is one of `genesis.log_keys()` (use `LogSigner::new(&genesis, key, rng)`, which enforces it). It also checks that the configured origin equals `genesis.origin()`. Either failure means it refuses to start.
- **Checkpoint signing.**
  - Implement `generic_log_worker::CheckpointSource` with `rpl_tlog::composite::LogSigner`: one composite kind-1 signature per checkpoint, using `sign_line` or whatever the existing API offers.
  - The `verifiers()` it returns must verify those signatures.
  - The signer is built once per DO instance, because building a `SigningKey` costs both key generations.
  - RNG: getrandom with `wasm_js`, as `rpl-tlog` already sets up for wasm32.
  - A checkpoint fetched from the worker must open with `rpl_tlog`'s client verification (`CosignedCheckpoint` / `WitnessPolicy::from_genesis`) under the embedded genesis. It will have no cosignatures yet, so test at the level the API allows: the log signature verifies, the genesis pin binds, and `Genesis::is_entry_zero_of` holds.
- **The signing key** comes from a Worker secret, `LOG_SIGNING_KEY`: hex of `rpl_sig::SigningKey::to_bytes()`, code 1. For dev it's in `.dev.vars`, which must be gitignored; check this. Never log the key. Don't keep copies of the decoded key beyond what `SigningKey` already zeroizes.
- **Receipt batches** (SPEC §7.1, `rpl_tlog::receipt`).
  - In the `checkpoint_callback`, with `durable_checkpoint_callback = true`, every sequencing round `[old_size, new_size)` gets one `ReceiptBatch`. Its fields:
    - `first_index = old_size`;
    - `count = new_size − old_size`;
    - `batch_root` from `BatchTree` over the entries' leaf hashes, read back from the level-0 hash tiles or data tiles just written;
    - `sequenced_at` = the round's timestamp;
    - `merge_deadline = sequenced_at + P_mmd`, from config in milliseconds, with checked arithmetic.
  - Sign the batch with kind 2 and upload it to the public bucket before the callback returns. Azul's code runs the callback before releasing metadata to the waiting `add-entry` requests, so verify that and rely on it.
  - The callback must be idempotent, because Azul may redeliver it.
  - Choose and document the object layout: for example, the key `receipt-batch/<first_index, zero-padded to 20 digits>` holding the signed note plus the batch's leaf hashes, so any frontend can rebuild per-entry proofs.
  - An empty round produces no batch (`checkpoint_callback_on_idle = false`).
- **SequencerMetadata.**
  - Define the log's metadata so an `add-entry` response can find its batch: `leaf_index`, `timestamp`, and `old_tree_size` (= the batch's `first_index`).
  - A resubmitted entry dedups to the cached metadata and gets the same receipt.
- **HTTP API.** Document it in the crate README.
  - `POST /add-entry`
    - Body: the raw entry bytes (`application/octet-stream`).
    - Auth: `Authorization: Bearer <token>`, compared in constant time against the secret `SUBMIT_TOKEN`. Fail closed if the secret is unset. This is an interim operator gate; record-level authentication comes with SPEC §9 records.
    - On success, 200 with the entry's receipt in the receipt wire format below.
    - Errors: 400 for size/empty; 401 for auth; 429 when the pool is full (map Azul's RateLimited); 503 if the batch object can't be read yet. In the 503 case the client retries `GET /receipt/<index>`.
  - `GET /receipt/<index>`: the receipt for any sequenced index, rebuilt from the batch object. Find the batch for `index` efficiently, for example with an R2 list over zero-padded keys bounded by the maximum pool size. Return 404 if the index isn't sequenced.
  - `GET /checkpoint`, `GET /tile/...` and `GET /receipt-batch/...` are served from the public bucket, with the `tlog-tiles` cache semantics: full tiles are immutable, the checkpoint is short-lived.
- **Config:**
  - origin;
  - `P_mmd` in ms;
  - the sequencing interval in ms (Azul's `sequence_interval`);
  - max entry size;
  - pool limits, as Azul exposes them.

  Every number is a named config field with a doc comment. The defaults are dev values, marked as such. **Don't invent spec parameter values**: SPEC Appendix A has `P_seal` and `P_mmd` as TBD. Note in the README that the mapping of `P_seal` onto the sequencing interval and the mirror's seal cadence is an open spec item.
- **wrangler.jsonc**: only a `dev` environment, with no account_id or routes, so local dev works without login.

### 2. `rpl-tlog` additions (additive only, v0.3.1)
- **Receipt wire format** `rpl-receipt/v1`, with `Receipt::to_wire()` and `Receipt::from_wire(bytes, policy)` (or `ReceiptWire` parse then `Receipt::open`). Define it precisely in the module doc, strict, with no trailing garbage. A suggested layout:
  - header lines `rpl-receipt/v1`, `<leaf_index>`, `<base64 entry_hash>`, `<n>`, then n lines of `<base64 hash>`;
  - a blank line;
  - the signed batch note verbatim.

  Bound n at 63, and the note by the existing body/note limits. Add test vectors.
- Anything else the worker needs, such as a `CheckpointSource`-friendly accessor, **must be additive**: don't change any existing signature. A consensus engine pins `tlog-api-v0.3.0`'s API. Bump `rpl-tlog` to 0.3.1 and add a CHANGELOG entry.

### 3. `crates/rpl-ops` (a native CLI; not built for wasm)
- `keygen --out <file>`: a code-1 composite key. It writes the `to_bytes` hex to a new file with mode 0600, refusing to overwrite, and prints the public key (base64) and the RPL key ID.
- `genesis --params <file.json> --out <genesis.bin>`: builds `Genesis` from a JSON description covering origin, log public keys, witnesses, k, TSAs, k_tsa and bootstrap phase. It prints the pin. The JSON schema is documented.
- `dev-setup`: generates a dev key, a dev genesis and `.dev.vars` for the worker in one step. The dev genesis uses the TSA bootstrap phase with three clearly-labelled **placeholder** TSA descriptors ("dev-placeholder-1".."3", with zero cert hashes), so it never looks like a real authority list.
- **Commit only the dev genesis binary** and its params JSON, if build.rs needs them. Don't commit the dev key or `.dev.vars`.

### 4. End-to-end test
- Write a Rust integration test, `#[ignore]` by default, that runs against `BASE_URL` (default `http://localhost:8787`) as Azul's `integration_tests` do. It should:
  - submit N entries concurrently, including one duplicate and one of maximum size;
  - open every receipt with `Receipt::from_wire` under `WitnessPolicy::from_genesis(dev genesis)`;
  - fetch the checkpoint and tiles;
  - verify each entry's inclusion in the checkpoint (via `rpl_tlog` / `tlog_core`);
  - check that leaf 0 is the genesis and that `merge_deadline − sequenced_at = P_mmd`;
  - get back the same receipt from `GET /receipt/<index>`;
  - check that a wrong token gives 401 and an oversize entry 400.
- Add a script, `crates/rpl-log-worker/scripts/e2e.sh`, that runs `dev-setup`, starts `wrangler dev` with local state in a temp dir, waits until it's ready, runs the test and stops wrangler.
- Run it and put its output in the report.
- If it can run in GitHub Actions within reason, add a CI job for it. If not, say why.

### 5. CI
- Extend `.github/workflows/rust.yml` so clippy, test and doc cover the new crates.
- Add the worker's wasm build. Pin the action and tool versions as the existing workflows do.
- The worker crate may need a higher `rust-version` than 1.88. If it does, set it per crate and say why; keep `rpl-tlog`'s at 1.88 and `rpl-sig`'s at 1.87.

## Constraints
- **Azul is BSD-3-Clause.**
  - Prefer depending on it, at the pinned rev, to copying.
  - Where you must copy (for example, the shape of a DO class), keep it small and keep the copyright notice.
  - If the workspace needs Azul's `[patch]` sections or matching dependency versions, mirror them and explain.
- **Prefer stable Rust.** If Azul's `--panic-unwind` or the legacy-EH RUSTFLAGS need nightly, build without them and document the choice: panic=abort means a panic kills the isolate, which a durable DO recovers from.
- **Don't weaken anything in `rpl-tlog`/`rpl-sig`** to make the worker easier.
- **Security notes go in the README:**
  - what the sequencer trusts;
  - that `SUBMIT_TOKEN` is interim;
  - key custody to be decided before deployment;
  - that nothing here is deployed.
- **Public repo:** no local paths, no private names, and no account IDs. Refer to "a consensus engine that depends on this crate" if needed.
- **Commits:** commit in logical steps. Each message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Report
The report covers:
- the architecture, with a diagram in text;
- the HTTP API;
- the receipt wire format and batch object layout;
- how genesis becomes entry 0, with a code citation in Azul;
- where the receipt callback runs relative to the response release, also with a code citation;
- the config fields and their dev defaults;
- the five commands' results and the e2e output;
- the CI changes;
- deviations from this brief;
- open questions.

At the end, send a short summary.
