# Confirmation: SPEC v0.3.2 after your review and fix round, plus three CTO rulings

Your review is at `docs/reviews/spec-v0.3.2/neon-review.md`, and its fix round is applied. Since then:
- **D50:** the TSA-phase operator-grinding residual was accepted.
- **O27** is marked proved (PR #3 merged: `lean/ProvenanceLedger/Merkle.lean`).
- **D49** is confirmed by the CTO.
- **D51:** post-quantum signatures:
  - the log's key is a composite of ML-DSA-87 and SLH-DSA, in signed notes under type `0xff` plus an identifier;
  - receipts are signed per batch;
  - witnesses count only with ML-DSA-44 `subtree/v1` or the composite; Ed25519 counts for nothing;
  - TSAs are RSA-3072+ or P-384, with their tokens logged.
- **D52:** drand stays, and its BLS12-381 exposure is a residual.

Read `SPEC.md` on this branch in full, focusing on the changes since your review (`git log` and `git diff` against `origin/main`).

Confirm that:
1. each review finding is resolved;
2. the new rulings are written in consistently everywhere they apply (§6, §7, §16's pinned witness keys, §20, §21, §22, Appendices A and E);
3. nothing is contradictory or stale (for example, text that still assumes Ed25519, or "pending" markers).

Write `review/CONFIRM.md` (blockers, if any; minor fixes with exact wording; a verdict) and commit only that file.
