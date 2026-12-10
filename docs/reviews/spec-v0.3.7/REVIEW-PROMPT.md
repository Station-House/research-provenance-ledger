# Review: SPEC v0.3.7 (branch `spec/v0.3.7`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD -- SPEC.md`. It is a patch release with no code change. It records two things (Appendix J):
- the CTO's confirmation of D59 and D60;
- the first deployment's choices (D61).

**Context:**
- **What the CTO decided** (2026-12-10). She confirmed D59 and D60, and accepted these deployment recommendations:
  - the log key is a Cloudflare Worker secret, with an encrypted offline backup she holds and a standby key pinned at genesis;
  - `P_tsa_list` = DigiCert, Sectigo, GlobalSign, Microsoft, Certum, IdenTrust;
  - `P_k_tsa` = 3;
  - `P_clock_skew` = 2 s;
  - `P_batch` = 5 s;
  - `P_seal` = 10 min;
  - `P_seal_max` = 15 min;
  - `P_mmd` = 60 min;
  - the checkpoint mirror is a public GitHub repository;
  - the seal publisher is a Cloudflare Cron Trigger Worker.
- **Not her decision.** The protected mirror branch (no force-push or deletion; a contents-only token that can't bypass the protection) was added afterwards by the orchestrator. It must stay marked *the orchestrator's reading*. Don't attribute it to the CTO.
- **Relevant code:**
  - `crates/rpl-tlog/src/genesis.rs`: the genesis key list, and how verification uses every listed key;
  - `crates/rpl-tlog/src/seal.rs`;
  - `crates/rpl-publisher/`.

**Check:**
1. **Attribution.** Is each statement attributed correctly: the CTO's decisions versus *the orchestrator's reading*? Are any stale "to be confirmed" marks left for D59 or D60?
2. **Values and bounds.** Are the Appendix A values consistent with every hard bound and relation in the spec? Check at least:
   - `0 < P_batch ≤ P_seal_min`;
   - `P_seal_min ≤ P_seal ≤ P_seal_max < P_mmd`, with the token-fetch, `P_batch` and mirroring margin;
   - `3 ≤ P_k_tsa ≤ m ≤ 64`;
   - D58 (`P_clock_skew` ≥ stated accuracies);
   - D55 (distinct organisations);
   - the `P_beacon_lag` bound;
   - `P_release_sla`.
3. **Key custody honesty.** Does the text claim more than the code gives? Cover:
   - whether a pinned standby key protects against loss versus compromise;
   - whether key rotation after genesis exists;
   - whether "every key pinned at genesis keeps verifying" matches the code.
4. **Mirror independence honesty.** The push token lives on Cloudflare beside the log key. Is the §7.3 and §21 reasoning sound, given what a fine-grained GitHub token and branch protection can actually enforce? Is anything missing, for example GitHub admin compromise, or the history being readable only if clients check it?
5. **Consistency.** Check against:
   - §6 (A-mirror, A-tsa);
   - §7.1–§7.8;
   - §21 and §22;
   - Appendix A;
   - the header, the version line and the appendix range "B–J".
6. **Clarity.**

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked, each with the line and **exact replacement wording**.

Don't edit other files. Don't push.
