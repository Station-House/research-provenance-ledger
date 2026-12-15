# Review: SPEC v0.3.11 (branch `spec/v0.3.11`, head `53b9a44`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD -- SPEC.md`. It is a patch release with no code change (Appendix N).

**The CTO's ruling (2026-12-14), and only this:** she confirmed v0.3.10's four readings: how `POST /init` starts the log (§7.9, D71); the Workers' per-invocation CPU limits (§7.9.1, D71, Appendix A); external-genesis mode's rules (D72); the paging thresholds (§7.9.2, D73, the nine Appendix A rows). She confirmed nothing else: D62, D63, D64 beyond the HMAC and its limits, D69's `SUBMIT_TOKEN` mechanism and the `ParamChange` priority stay *the orchestrator's reading*.

**Check:**
1. Every reading mark v0.3.10 added for those four is removed or marked confirmed, and no other reading mark changed (compare against tag `spec-v0.3.10`).
2. The header, §7.9, §7.9.1, §7.9.2, §22 (D71–D73), Appendix A, Appendix M and Appendix N agree; no other content changed.
3. No private names, paths or identifiers.

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker, Major, Minor, Nit, each with the SPEC.md line and exact replacement text. Don't edit other files. Don't push.
