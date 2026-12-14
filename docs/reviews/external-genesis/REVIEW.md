# Review: `rpl-log-worker` 0.5.0 external-genesis mode

**Verdict: Approve**

The implementation is clean, minimal, and faithful to the brief. RPL's own mode is preserved without behavioural changes, `rpl-tlog` is untouched, the cryptographic separation between external-genesis bindings and RPL's binding is sound, and build-time / startup isolation prevents a stale `RPL_EXTERNAL_DIR` from affecting RPL's own environments. No Blocker or Major issues were found; the Minor and Nit items below are defense-in-depth, documentation, and test-coverage improvements.

## Verification run

- `cargo --config review/vendor-config.toml test -p rpl-log-worker --offline`: 83 passed, 0 failed (5 ignored e2e tests).
- `cargo --config review/vendor-config.toml test -p rpl-log-worker --features test-only-hooks --offline`: 83 passed, 0 failed.
- `cargo --config review/vendor-config.toml clippy -p rpl-log-worker --all-targets --offline -- -D warnings`: clean.
- `cargo --config review/vendor-config.toml clippy -p rpl-log-worker --all-targets --features test-only-hooks --offline -- -D warnings`: clean.
- `cargo --config review/vendor-config.toml clippy -p rpl-log-worker --target wasm32-unknown-unknown --offline -- -D warnings`: clean.

---

## Findings

### Blocker

None.

### Major

None.

### Minor

1. **Allowing `key_id_domain == "stationhouse/rpl-key/1"` drops the second defense-in-depth separation layer.**
   - **Location:** `crates/rpl-log-worker/src/config.rs:348-352` (and test at `crates/rpl-log-worker/src/config.rs:740-743`).
   - **Details:** `context_prefix` already guarantees `ctx_E != ctx_R` for all origins and pins (see checklist #3), so a signature under an external log can never verify as RPL's even if `key_id_domain` equals `RPL_KEY_ID_DOMAIN`. However, `rpl_tlog::composite` explicitly notes that *"The key-ID domain, inside `M`, separates tenants a second time."* Allowing `stationhouse/rpl-key/1` in `external_genesis.key_id_domain` silently loses that second layer and fails to catch a copy-paste mistake from RPL's docs. Because `key_id` hashes `key_id_domain ‖ 0x00 ‖ ...` and `0x00` is excluded, exact equality is the only collision condition.
   - **Fix:** In `ExternalGenesis::resolve`, reject `self.key_id_domain.as_bytes() == rpl_tlog::composite::RPL_KEY_ID_DOMAIN` with a clear error message, and update the test at `crates/rpl-log-worker/src/config.rs:743` to assert rejection.

2. **README's external-genesis failover bullet points "(below)" instead of "(above)" and omits that `rpl-ops resign-checkpoint` is RPL-only.**
   - **Location:** `crates/rpl-log-worker/README.md:518-520`.
   - **Details:** Line 519 says *"failover works as in RPL's mode (below), with the configured keys in place of the genesis's."* The failover section ("Several genesis log keys, and failover", lines 329–445) is **above**, not below. More importantly, its stall-recovery runbook (lines 399–402) invokes `rpl-ops resign-checkpoint --genesis genesis.bin`, which parses an RPL `Genesis` and signs under `LogBinding::rpl` (`crates/rpl-ops/src/resign.rs:54`)—it will reject an opaque external leaf 0 and cannot recover a first-round-after-failover crash stall on an external-genesis log.
   - **Fix:** Change `(below)` to `(above)` and note explicitly that routine failover works identically, while the stall-recovery CLI (`rpl-ops resign-checkpoint`) currently supports RPL geneses only.

3. **Minor unit-test coverage gaps for external-genesis mode.**
   - **Locations:**
     - `crates/rpl-log-worker/src/batch_writer.rs`: no unit test exercises `write_receipt_batch` / `check_existing` under an external `Log` (including failover and verifying a kind-2 receipt batch does not open under `LogBinding::rpl`). `tests/e2e_external.rs:344-348` checks cross-binding rejection on checkpoints, not receipts.
     - `crates/rpl-log-worker/src/config.rs:782-794`: `grease_key_ids_are_recognised` checks only byte `0xff` (not `0x00` or all 256 bytes) and does not exercise the grease-rejection branch inside `ExternalGenesis::resolve`.
     - `crates/rpl-log-worker/src/seal.rs:1385-1389`: `outside_the_timestamp_authority_phase_there_are_no_seals` tests `BootstrapPhase::Witnessed` on `seal` only, not `BootstrapPhase::Unattested` on both `seal` and `nudge`.
   - **Fix:** Add a `batch_writer` unit test under `signer::tests::external_log` (checking receipt-batch verification, failover, and cross-binding refusal); test `0x00`..=`0xff` (and an injected grease predicate helper if desired, matching `rpl-ops`) in `config::tests::external`; and cover `BootstrapPhase::Unattested` for both `seal` and `nudge` in `seal::tests`.

### Nit

1. **Bare `"/"` is accepted as `context_prefix`.**
   - **Location:** `crates/rpl-log-worker/src/config.rs:333` (test at `crates/rpl-log-worker/src/config.rs:723-726`).
   - **Details:** `"/"` diverges from `"stationhouse/rpl/1/"` at byte 0 and passes `LogBinding::new`, so it poses no cross-verification risk with RPL, but it carries no tenant namespace before the trailing slash and is a prefix of every `/.../` prefix.
   - **Fix:** Optional—require `self.context_prefix.len() >= 2` (or at least one non-`/` byte) if you want to prevent accidental bare-slash prefixes.

2. **Minor doc staleness / precision.**
   - `crates/rpl-log-worker/src/config.rs:105`: `Config::origin` doc says *"Must equal the embedded genesis's origin."* without mentioning that in external-genesis mode it defines the origin.
   - `crates/rpl-log-worker/src/signer.rs:1-3,75-78`: module and `build_signer` docs still describe only RPL's embedded genesis / `LogSigner::new`, whereas `signer_for` and `GenesisCheckpointKeys::of_log` right below document both modes.
   - `crates/rpl-log-worker/README.md:511,513`: describes `context_prefix` and `key_id_domain` as "printable ASCII" without "(no spaces)" (whereas `config.rs:258,335,350` checks `0x21..=0x7e`, graphic ASCII, and says "printable ASCII (no spaces)").

3. **Duplicated `WitnessPolicy::from_parts` construction.**
   - **Location:** `crates/rpl-log-worker/src/lib.rs:101-110` vs `crates/rpl-log-worker/src/config.rs:219-230`.
   - **Details:** `Log::policy()` repeats the exact `WitnessPolicy::from_parts(..., BootstrapPhase::Unattested)` call from `ExternalLog::policy()`.
   - **Fix:** Extract a shared `config::external_policy(&binding, &keys)` helper called by both `ExternalLog::policy()` and `Log::policy()` so the two cannot drift.

---

## Checklist summary

1. **RPL's mode unchanged:** Verified. With `external_genesis: None`, `check_config` produces identical error messages (and safely returns `Err` instead of panicking if `LOG` fails to build), `signer_for` delegates to `LogSigner::new`, `Log::policy` delegates to `WitnessPolicy::from_genesis`, `GenesisCheckpointKeys::of_log` delegates to `GenesisCheckpointKeys::new`, `frontend.rs` keeps reserved-prefix checks and `BootstrapPhase` gates identical, and `test_only_hooks()` is unchanged in RPL mode (and safely `false` without panicking in external mode). Every call to `crate::log()` in `frontend.rs`, `sequencer_do.rs`, `cleaner_do.rs`, and `signer.rs` is strictly preceded by `crate::check_config()`.
2. **Pin and leaf 0:** Verified. `ExternalGenesis::resolve` checks `1..=65_535` bytes and `rpl_tlog::record_hash(leaf0).0 == pin` (`SHA-256(0x00 ‖ leaf0)`) in `build.rs` and via `LOG` / `check_config()` at startup of the frontend, Sequencer, and Cleaner. Leaf 0 is never parsed in external mode (`GENESIS` is `#[cfg(test)]` only). The 65 535-byte bound matches `TlogTilesPendingLogEntry::MAX_DATA_LEN` (`u16::MAX`), `rpl_tlog::api::MAX_ENTRY_LEN`, and `RplLogEntry::initial_entry` -> `to_data_tile_entry`.
3. **Binding separation:** Verified. Because `ctx = ctx_prefix ‖ origin ‖ genesis_pin[32]` has a fixed 32-byte suffix, `ctx_E == ctx_R` requires `ctx_prefix_E ‖ origin_E == RPL_CONTEXT_PREFIX ‖ origin_R`, which is possible if and only if one prefix is a prefix of the other. Rejecting `prefix.starts_with(rpl) || rpl.starts_with(prefix)` is both necessary and sufficient to guarantee `ctx_E != ctx_R` for all origins and pins, preventing cross-verification in either direction. `0x21..=0x7e` excludes `0x00`, whitespace, control characters, and non-ASCII cleanly; see Minor #1 regarding `key_id_domain`.
4. **Keys:** Verified. Code 1 only (`k.alg == 1`), canonical padded base64 (`BASE64_STANDARD`), validated via `PublicKey::from_bytes`, duplicates and shared signed-note key IDs rejected by `WitnessPolicy::from_parts` and `GenesisCheckpointKeys::with_binding`. `is_grease_key_id` computes `u32::from_be_bytes(SHA-256(b"grease\n" ‖ [b])[..4])` over `0..=255`, matching `tlog_checkpoint::gen_grease_signatures` and `signed_note::NoteSignature::from_bytes` byte for byte. `LOG_SIGNING_KEY` membership and multi-key failover work identically across Sequencer, Cleaner, and `batch_writer`.
5. **Opaque entries:** Verified. `add_entry` skips `is_reserved_entry` and `is_seal_nudge` only when `crate::log().genesis.is_none()`. `/seal` and `/seal/nudge` return `404` in `frontend.rs` and inside `Sealer::seal_exclusive` / `Sealer::nudge` (`policy.bootstrap() != TimestampAuthority`), before touching `floor`, `store`, `signer`, or `appender`. Neither `batch_writer`, `entry`, `cleaner_do`, nor `init` inspects entry contents.
6. **`build.rs` and `RPL_EXTERNAL_DIR`:** Verified. `check_external_dir` runs before any file reads and refuses `RPL_EXTERNAL_DIR` (using `env::var_os`, so even non-UTF-8 counts as set) for `DEPLOY_ENV=dev` and for any `DEPLOY_ENV` whose `config.<DEPLOY_ENV>.json` exists in the crate directory (`dev`, `staging`, `production`). `Config::check_mode` requires external mode from `RPL_EXTERNAL_DIR` and RPL mode for the crate's own deployed environments. `check_placeholders` checks `$RPL_EXTERNAL_DIR/wrangler.jsonc`. All env vars (`DEPLOY_ENV`, `RPL_GENESIS_FILE`, `RPL_CONFIG_FILE`, `RPL_EXTERNAL_DIR`) and read files (`config_path`, `genesis_path`, `src/config.rs`, `wrangler.jsonc`, `$RPL_EXTERNAL_DIR/wrangler.jsonc`) have `rerun-if-*` directives.
7. **Tests:** Verified. Unit tests cover all major config checks, signer separation in both directions, and Cleaner failover/rejection. `tests/e2e_external.rs` imports only `rpl_tlog` and `tlog_core` (completely independent of `rpl-log-worker`) and exercises `/init`, `/seal` `404`, auth/size gates, opaque entries including RPL reserved prefixes, dedup, receipts, checkpoints, tiles, leaf 0, RPL cross-binding rejection, failover to key B with consistency proof, and refusal of unlisted key C. See Minor #3 for small unit-test additions.
8. **Docs:** Mostly accurate; see Minor #2 and Nit #2.
9. **Public-repo hygiene:** Clean. No secrets, account IDs, local paths, or private tenant configs; `rpl-tlog` is unchanged; `Cargo.lock` only bumps `rpl-log-worker` from `0.4.3` to `0.5.0`; `scripts/e2e-external.sh` is mode `0755` and writes `.dev.vars` under `umask 077`, saving and restoring any pre-existing `.dev.vars` on exit.
