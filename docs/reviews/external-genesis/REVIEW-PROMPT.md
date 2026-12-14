# Review: external-genesis mode for the sequencer Worker (`rpl-log-worker` 0.5.0)

You are Neon, a cross-model reviewer. Review `git diff base...HEAD` (one commit). The brief is
`review/BRIEF.md`. Read the crate README's new section "External-genesis mode" and the CHANGELOG
0.5.0 entry first.

Dependencies are vendored: use `cargo --config review/vendor-config.toml <cmd> --offline`. You may
run `cargo --config review/vendor-config.toml test -p rpl-log-worker --offline` and clippy
(`--all-targets`, and `--target wasm32-unknown-unknown` if the target is installed). Don't run the
e2e scripts or anything that opens ports; the builder ran them (see "Evidence" below).

Review it as an adversary would. Check:

1. **RPL's mode is truly unchanged.** With no `external_genesis` block, is every path (startup
   checks and their messages, the signer, the Sequencer's policy and checkpoint keys, the Cleaner,
   `/seal`, `/seal/nudge`, `/init`, `add-entry`'s reserved prefixes, the TEST-ONLY hooks) the same
   as at `base`? Anything that now reads `crate::log()` before `check_config` has run, or could
   panic where it didn't?
2. **Pin and leaf 0.** Is the pin the `tlog-tiles` leaf hash, checked at build and at every
   component's startup (Sequencer, Cleaner, frontend)? Is leaf 0 never parsed in external mode?
   Is the 65 535-byte bound right for leaf 0 (it enters through Azul's `initial_entry`, not
   `add-entry`)?
3. **Binding separation.** Can an external log's signatures ever verify as RPL's, or the reverse?
   Is the "no prefix relation with `stationhouse/rpl/1/`" rule the right rule (see
   `rpl_tlog::composite`'s module docs)? Should the key-ID domain also be restricted? Is
   printable-ASCII validation of prefix and domain too strict or too loose?
4. **Keys.** Code 1 only, duplicates, shared signed-note key IDs, grease-ID collisions (does
   `is_grease_key_id` match Azul's `gen_grease_signatures` in the vendored `tlog_checkpoint`?),
   `LOG_SIGNING_KEY` membership, failover between configured keys.
5. **Opaque entries.** In external mode `add-entry` no longer refuses RPL's `rpl-seal-record/` and
   `rpl-seal-nudge/` prefixes. Since the policy has no timestamp authorities, is there any path
   (the seal gate, the floor, the Sequencer's `/seal` handling, the batch writer) where such an
   entry is still interpreted?
6. **`build.rs` and `RPL_EXTERNAL_DIR`.** Is it impossible for a stale value in the operator's
   shell to change what RPL's `staging` or `production` build embeds? Are the rules
   (`check_external_dir`, `Config::check_mode`, the placeholder check on the external
   `wrangler.jsonc`) sound, and do the `rerun-if-*` lines cover every input?
7. **Tests.** Do the unit tests (`config::tests::external`, the signer's and the Cleaner's
   external tests) and `tests/e2e_external.rs` prove the brief's properties? Is the e2e's reader
   really independent of the Worker's code? Missing cases?
8. **Docs.** README, CHANGELOG, `build.rs` and `config.rs` docs accurate?
9. **Public-repo hygiene.**

Evidence the builder reports (local runs on this commit, modulo formatting/lint fixes made after
the e2e runs): 83 unit tests pass; `scripts/e2e-external.sh` passes (key A, failover to key B
with a consistency proof, an unlisted key C refused); RPL's `scripts/e2e.sh` passes unchanged;
`build.rs` refusals exercised by hand (production or dev with `RPL_EXTERNAL_DIR`, wrong pin,
RPL-mode config in the external dir, placeholder); a `wrangler deploy --dry-run` from an outside
`wrangler.jsonc` with `build.cwd` set to this crate builds.

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker,
Major, Minor, Nit, each with file:line and a concrete fix. Don't edit other files. Commit only
that file. Don't push.
