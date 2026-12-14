# Confirmation: `rpl-log-worker` 0.5.0 external-genesis mode (fix round `fdc8ecf` / `0026bb0`)

**Final verdict: Approve**

Every Minor and Nit finding from `review/REVIEW.md` is resolved cleanly, RPL's own mode remains untouched, `rpl-tlog` is unchanged, and no new issues were introduced.

## Verification run

- `cargo --config review/vendor-config.toml test -p rpl-log-worker --offline`: 84 passed, 0 failed (5 ignored e2e tests).
- `cargo --config review/vendor-config.toml clippy -p rpl-log-worker --all-targets --offline -- -D warnings`: clean.
- `cargo --config review/vendor-config.toml clippy -p rpl-log-worker --all-targets --features test-only-hooks --offline -- -D warnings`: clean.
- `cargo --config review/vendor-config.toml clippy -p rpl-log-worker --target wasm32-unknown-unknown --offline -- -D warnings`: clean.

## Finding status

- **Minor 1 (`key_id_domain == RPL_KEY_ID_DOMAIN`):** **Resolved**
  - `crates/rpl-log-worker/src/config.rs:383-389`: `resolve_with` rejects `self.key_id_domain.as_bytes() == rpl_tlog::composite::RPL_KEY_ID_DOMAIN`.
  - `crates/rpl-log-worker/src/config.rs:777-779`: unit test verifies `"stationhouse/rpl-key/1"` is refused (`"is RPL's own"`) and a sibling (`"stationhouse/rpl-key/2"`) is accepted.
  - Documented in `crates/rpl-log-worker/src/config.rs:186-187`, `crates/rpl-log-worker/README.md:514-515`, and `crates/rpl-log-worker/CHANGELOG.md:20`.

- **Minor 2 (README "(above)" and `rpl-ops resign-checkpoint` limit):** **Resolved**
  - `crates/rpl-log-worker/README.md:520-524`: fixes `(below)` to `(above)` and explicitly documents that `rpl-ops resign-checkpoint` parses an RPL genesis and signs under RPL's binding, so it cannot recover an external-genesis log stalled in the first round after a failover.
  - `crates/rpl-log-worker/CHANGELOG.md:42-46`: records the same under `### Known limit`.

- **Minor 3 (Unit test gaps):** **Resolved**
  - `crates/rpl-log-worker/src/batch_writer.rs:478-561` (`receipt_batches_under_an_external_binding`): tests signing and opening a receipt batch under a tenant's binding, refusal under `LogBinding::rpl` (same origin/pin/keys), failover from key A to key B, and refusal to keep/overwrite an existing object signed under RPL's binding.
  - `crates/rpl-log-worker/src/config.rs:318-329,416` and `818-845` (`grease_key_ids_are_recognised`): checks all 256 grease IDs (`0..=u8::MAX`), a non-grease ID (`ids[0] ^ 1`), and `resolve_with`'s rejection path with an injected predicate naming `log_keys[1]`.
  - `crates/rpl-log-worker/src/seal.rs:724-739` and `1400-1410` (`outside_the_timestamp_authority_phase_there_are_no_seals`): builds a sound `BootstrapPhase::Unattested` `WitnessPolicy::from_parts` (empty witnesses, `k = 0`, empty TSAs, `k_tsa = 0`, matching log keys) and checks that both `seal` and `nudge` return `404` for both `Witnessed` and `Unattested`, leaving `appended` empty and `floor` untouched (`None`, proving `nudge` hits the phase `404` before the unset-floor `409`).

- **Nit 1 (Reject slash-only `context_prefix`):** **Resolved**
  - `crates/rpl-log-worker/src/config.rs:359-368`: rejects `self.context_prefix.bytes().all(|b| b == b'/')`.
  - `crates/rpl-log-worker/src/config.rs:760-764`: tests `""`, `"/"`, `"//"` rejected and `"t/"` accepted.
  - Documented in `crates/rpl-log-worker/src/config.rs:180-181`, `crates/rpl-log-worker/README.md:511`, and `crates/rpl-log-worker/CHANGELOG.md:19`.

- **Nit 2 (Doc staleness / precision):** **Resolved**
  - `crates/rpl-log-worker/src/config.rs:105-106`: `Config::origin` documents both RPL and external-genesis modes.
  - `crates/rpl-log-worker/src/signer.rs:1-4,76-80`: module and `build_signer` docs cover both modes.
  - `crates/rpl-log-worker/README.md:511,514`: adds `(no spaces)` for `context_prefix` and `key_id_domain`.

- **Nit 3 (Share `external_policy` helper):** **Resolved**
  - `crates/rpl-log-worker/src/config.rs:222-246` and `crates/rpl-log-worker/src/lib.rs:98-102`: `config::external_policy` is now the single place the external `Unattested` `WitnessPolicy` is built, used by `ExternalLog::policy`, `Log::policy`, and `batch_writer::tests`.

## New findings

None. RPL's own mode (`external_genesis: None`) is completely untouched by this commit (only external-genesis checks/helpers, docs, and unit tests were modified).
