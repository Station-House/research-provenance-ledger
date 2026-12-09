# Fix round: PR #2 (your review, triaged)

Thank you. Work on branch `fix/log-lift`, in commits; don't touch `SPEC.md` or `review/REVIEW.md`. Tools:
- `cd lean && lake build --wfail && lake env lean -DwarningAsError=true AxiomCheck.lean`;
- `quint typecheck spec/quint/log.qnt` and `quint test --main=<m> spec/quint/log.qnt` for m in `log`, `log_k1`, `log_v2`, `log_rely` (Quint 0.35's default Rust backend; never `--backend=typescript`);
- for any Quint change, rerun `quint run` on `inv` for the touched instance (at least 100 000 samples × 40 steps), and rerun the vacuity witnesses it affects.

Rust is checked by the orchestrator (no toolchain here). Keep Rust edits to doc comments only.

## Accepted, to do

- **M1.** Remove `1 ≤ w.f` from `WitnessOk` (SPEC §7.4 allows `f = 0`, the bootstrap case). Then:
  - update `ok_WitnessOk` and every theorem and witness that relied on it;
  - add `WitnessOk ⟨1, 1, 0, 0⟩ = true` (bootstrap) and keep the 4-of-5 facts;
  - reword `log.qnt`'s 2-of-3 comment: 2-of-3 can't tolerate any colluding witness (`f ≥ 1`).
- **M2.** Strengthen the relying party's invariant to the mirror prefix it saw when it acted:
  - in Quint, `inv_relyMirrored` uses `mirror.indices().exists(i => i < actLen and proof(relyCp, mirror[i]))`;
  - in Lean, `Inv.rely` and `relyMirrored` use `∃ m ∈ s.mirror.take s.actLen.toNat, prefixOf s.relyCp m`.

  Keep the old weaker conclusion available as a corollary, `relyMirrored_now`: `mirrored s s.relyCp`. Then add your proposed corollary as a theorem: if the relying party acted on `relyCp` and a client `c` holds an inconsistent checkpoint and is checked, then `c` has alarmed. Prove it if it follows in reasonable effort, as `log_split` does for two clients. If it needs more than the invariant gives, say exactly why in the report instead. Give the corollary witnesses and drop-proofs in the file's style.
- **M3.** Add an "Assumptions and scope" table to `spec/quint/README.md`, mapping each assumption to its SPEC §6 id: A-hash and the ideal root, A-sig (`issued` and `cosigned` only by their actions), A-mirror (one shared append-only mirror, the same for every reader, collapsing §7.3's per-witness mirrors), A-witness, A-clock (out of model: O23), and a static witness set and static compromised/withheld sets. Also list what is out of model: proof withholding (the model's `proof` is a pure predicate, so `noFalseAlarm` assumes an honest proof source), receipts and the maximum merge delay, the timing alarm, and the persistent client cache. Point to the table from `log.qnt`'s header and `Log.lean`'s module docstring.
- **M4.** In `crates/rpl-tlog/src/lib.rs` and `client.rs` doc comments, `dispatch` → `act` (and `relyServe` where it applies). Doc comments only.
- **m1, m2.** Document both in the README table (decoupled v1/v2; a one-shot relying party; `compare` disabled at genesis, unlike `ClientState::compare`). No model change.
- **m3.** A comment on `equiv_bound_ok.drop_hw` pointing to `equiv_bound_of_lt`.
- **m5.**
  - Use `https://elan.lean-lang.org/elan-init.sh`, cache `~/.elan` keyed on `lean/lean-toolchain`, and pass `-DwarningAsError=true` to the axiom step.
  - In `quint.yml`, add a short `inv` smoke simulation per instance (about 5 000 samples) and replay the fast vacuity witnesses with their recorded seeds, expecting each to be violated.
  - Keep CI under about 10 minutes.
- **m6.** Say "unwitnessed / witnessed layer" (or define v1/v2 as model layers once, in the README) and "SPEC §7.4's 4-of-5 example".
- **Nits.** All five (n1–n5).

## Not now, recorded as follow-ups

m4 (constructive liveness) and your follow-up obligations 1–12. List them in `spec/quint/README.md` under "Follow-up obligations", one line each, as you wrote them.

## Report

Write `review/FIX-REPORT.md`: for each item, what you did; build and test results; anything you could not do. Commit it.
