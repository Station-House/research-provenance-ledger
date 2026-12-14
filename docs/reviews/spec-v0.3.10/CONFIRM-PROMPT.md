# Confirm: SPEC v0.3.10 fixes (branch `spec/v0.3.10`, now `73afcd7`)

You are Neon. Your review is `review/REVIEW.md`, of `3044b8c`. Run `git diff 3044b8c..73afcd7 -- SPEC.md`.

**The fixer's departures from your replacement text:**
- M2/M3: §7.9.1 lists the first deployment's versions (publisher 0.1.2) from `a655c4d`, then the publisher's upgrade to 0.2.0 from `878cca8` in its own sentence; Appendix A says the alert Worker "wasn't measured, and its work per invocation is small" rather than citing its README's estimate.
- M4: rewritten in shorter sentences. It also fixes an overclaim the orchestrator found before your review: on an idle log the freshness check can't expose a forged heartbeat ping. The shared webhook leaves "the outside heartbeat's own integrations" (Healthchecks.io's Slack integration is its own, not the shared webhook), rather than only email.
- m1: the Skip rule covers "a verifier, the freshness check or another outside client", with a parenthesis that the publisher Worker's same-zone subrequests skip WAF rules anyway.
- n1: names the silent triggers ("finds the latch set, can't read its state or fails").
- A review-fix row was added to Appendix M.

**Check:**
1. Each of M1–M4, m1, m2, n1–n4 resolved, and each departure correct against the sources.
2. Attribution unchanged except where your findings required it.
3. New issues introduced by the fixes; no private names, paths or identifiers.

**Write `review/CONFIRM.md`:** a verdict (Approve, or Request changes) and any remaining findings with SPEC.md line and exact replacement text, ranked. Don't edit other files. Don't push.
