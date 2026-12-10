# Review: SPEC v0.3.3 (two-tier batches and seals, O9a on the earliest attestation, genesis)

This branch patches `SPEC.md` from v0.3.2 (tag `spec-v0.3.2`, which you reviewed and confirmed) to v0.3.3. See the diff with `git diff origin/main -- SPEC.md`. Two rulings by the CTO (2026-12-09) are written in:

- **D53, two tiers.** The sequencer (Cloudflare Azul's tiled-log sequencer) signs a checkpoint every sequencing round. To get receipts back within seconds, a round closes every `P_batch` (seconds), and each produces a log-signed checkpoint plus one signed receipt batch. A **seal** is the batch checkpoint the operator takes every `P_seal` (minutes): it is attested (TSA tokens, later witness cosignatures) and mirrored. Only seals count for `T_ckpt`/`T_late`, `P_mmd`/O9a, seal-counted periods and the verifier's "verified". `P_batch` is operator-only, with the hard bound `P_batch ≤ P_seal_min`.
- **D54.** An overdue receipt is judged on a seal's **earliest** attestation time: `t_early − 1 s > merge_deadline + P_clock_skew`. This matches `crates/rpl-tlog/src/receipt.rs` `receipt_status`.
- The genesis entry is specified in a new §7.8, pointing to `crates/rpl-tlog/src/genesis.rs` for the normative byte layout.

Read `SPEC.md` in full, then check:
1. **Soundness of D53.**
   - Does anything in the spec still assume one checkpoint per seal, or read a batch checkpoint's time? Look at §7.2–§7.6, §10–§16, O-obligations, §20.1 and §21. Examples: O12's "checkpoint sequence number"; O10's "release before its record is in a checkpoint"; §16 release-after-logging rules; the verifier CLI's mirror alarm `P_seal + P_mmd`; `P_release_sla`.
   - Is there an attack where the operator benefits from the unattested batch checkpoints? For example: signing two inconsistent batch checkpoints, or using batch checkpoints to fake liveness, or to front-run (XF).
   - Do the guarantees still hold? If a gap must be stated (in §21 or §7.1), give exact wording.
2. **Soundness of D54**, including the TSA phase (`f_tsa < P_k_tsa`) and the case of no seal yet.
3. **§7.8.** Is it accurate against `crates/rpl-tlog/src/genesis.rs` and its tests? Is anything missing that an independent implementer needs from the spec itself?
4. **Consistency and staleness:** the header, Appendix A (are the `P_batch` hard bound and the allowlist consistent with §7.5?), §22 and Appendix F.

Write `review/REVIEW.md`:
- blockers (B), majors (M) and minors (m), each with exact replacement wording;
- a verdict.

Commit only that file. Don't edit `SPEC.md`.
