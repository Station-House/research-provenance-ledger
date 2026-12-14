# Confirmation round: external-genesis mode, fix round (`rpl-log-worker` 0.5.0)

Your review (`review/REVIEW.md`) approved with three minors and three nits. The fix round is the
commit `fix round: 0026bb0`: see `git diff HEAD~1 HEAD -- . ':!review'` (the review commit sits
between the head and the fix).

The builder's account of each finding:

- **m1:** `ExternalGenesis::resolve` refuses `key_id_domain == RPL_KEY_ID_DOMAIN`; test updated
  (a sibling domain is accepted).
- **m2:** README "(above)"; the stall-recovery limit of `rpl-ops resign-checkpoint` stated in the
  README and as a "Known limit" in the CHANGELOG (no new tool in this PR).
- **m3:** `batch_writer::tests::receipt_batches_under_an_external_binding`; all 256 grease IDs
  plus `resolve`'s grease branch via `resolve_with` and an injected predicate;
  `seal::tests::outside_the_timestamp_authority_phase_there_are_no_seals` now covers Witnessed
  and Unattested for both seal and nudge (floor untouched).
- **n1:** prefixes of only `/` refused. **n2:** docs. **n3:** `config::external_policy` shared.

Builder's evidence: 84 unit tests pass; each new guard's test fails with the guard removed;
clippy native and wasm32 clean; `scripts/e2e-external.sh` passes again.

Check that each finding is resolved and that the fixes introduce nothing new (in particular,
that RPL's mode is still untouched and the new `seal` test's Unattested policy setup is sound).
You may run `cargo --config review/vendor-config.toml test -p rpl-log-worker --offline` and
clippy. **Write `review/CONFIRM.md`:** per finding Resolved / Not resolved with file:line, any new
finding ranked as before, and a final verdict. Commit only that file. Don't push.
