# Confirmation: the O23 Lean proof after the fix round

Your review is in `review/REVIEW.md` (findings 1–6, on `23f308f`). The fix round is commit `605edcc`, now checked out. Read `git diff 23f308f 605edcc -- lean/`.

Confirm, finding by finding, whether each one is resolved:
1. **Major 1.** Attester identities plus `Nodup` distinctness plus a set of at most `f` faulty attesters, reduced by `faulty_view_le`.
2. **Major 2.** `wit` now applies the theorems, and the README rows are scoped.
3. **Minor 3.** `tCkpt_eq_lowerMedian`.
4. **Minor 4.** Nonempty under-quorum `drop_hm`.
5. **Minor 5.** The doc attribution and "minimum and maximum honest".
6. **Nit 6.** The unused lemmas and the `AxiomCheck.lean` doc.

Also check adversarially:
- Do the new `O23_ckpt` and `O23_late` statements match SPEC O23 and A-witness/A-tsa? In particular, is `hbad` (every faulty attester *in the seal* is in `bad`, `|bad| ≤ f`) the right reading of "at most f faulty attesters"?
- Does each `drop_` counterexample really instantiate the weakened statement at a boundary?
- Is the Boolean-reflection trick (`hbad_of`, `not_between`, `no_honest` taking `List.all … = true`) sound and free of new assumptions?
- Is anything misleading in the new docs?

`lake build --wfail` and `lake env lean AxiomCheck.lean` (782 theorems, propext and Quot.sound only) should pass. You may re-run them.

Write `review/CONFIRM.md` with:
- a verdict: Confirm, or Request changes;
- per-finding status;
- any new findings, ranked, each with file:line and a concrete fix.

Don't edit other files. Don't push.
