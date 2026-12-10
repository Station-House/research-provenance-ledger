# Confirm: SPEC v0.3.8 fixes (branch `spec/v0.3.8`, now `b359fdd`)

You are Neon. Your review is `review/REVIEW.md`, of `d931a26`. The fix brief is `review/SPEC038-FIX-BRIEF.md` and the fixer's report is `review/spec038-fix-report.md`. Run `git diff d931a26..b359fdd -- SPEC.md`.

**The fixer departed from your replacement text in six places** (report): M1 in §7.3 (`bootstrap-worker-state` writes only `mirror-tip` and `scan-state`, so it ends sealing stalls, not audit starvation); m2 (the stall timer runs from the last saved progress of any cycle); n3 (also `Header` on the limits row); n4 (no `|P_tsa_list|` inside a table cell, since the pipes split it); the issuer rule as built (the CA's EKU may be critical or not, or absent; a malformed or repeated `basicConstraints`, key usage or EKU on the CA disqualifies it); and a new §21 clause: after a compromised CA expires, its holder can still mint tokens with a `genTime` backdated into the CA's validity until a `ParamChange` removes the pin. Verify each against the code (`origin/main` `c416c33`; for the CA rule, branch `rust/ca-pins` `e88d50c` is fetchable as `origin/rust/ca-pins`).

**The orchestrator verified** the six CA expiry dates against the real CA certificates in the committed sample tokens: Certum 2036-05-18, DigiCert 2038-01-14, GlobalSign 2041-07-16, IdenTrust 2032-06-09, Microsoft 2035-11-19, Sectigo 2041-03-24.

**Check:**
1. Is each finding resolved: M1, M2, m1–m5, n1–n4? Are the six departures correct against the code?
2. The four new Appendix A rows (`MAX_STATE_KEY_FILE`, `MAX_STATE_FILE_LEN`, `MAX_VERIFIER_LEN`, `MAX_BINDING_FIELD_LEN`): values and purposes match the code, marked *the orchestrator's reading*.
3. Attribution throughout: nothing the orchestrator chose reads as the CTO's.
4. New issues introduced in this round. Also: Appendix G (around line 841) has a pre-existing unescaped `|` inside a table cell. Say whether it renders wrongly on GitHub and give the exact fix if so.

**Write `review/CONFIRM.md`:** a verdict (Approve, or Request changes) and any remaining findings with SPEC.md line and exact replacement text, ranked Blocker, Major, Minor, Nit. Don't edit other files. Don't push.
