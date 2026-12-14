# Review: SPEC v0.3.10 (branch `spec/v0.3.10`, head `3044b8c`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD -- SPEC.md`. It is a patch release with no code change (Appendix M): it brings the spec up to the first deployment (live since 2026-12-11) and to what was built since v0.3.9.

**Sources of truth in this checkout** (check the spec against them; the spec must not promise more than they do):
- `docs/DEPLOYMENTS.md` (what is deployed, from which commit, what was verified, the measured CPU, "Decided on the way"), `docs/DEPLOY.md` (the runbook, including P10, the outside heartbeat), `docs/ALERTING.md`.
- `crates/rpl-log-worker/README.md` ("Starting the log (`POST /init`)", "External-genesis mode") and `CHANGELOG.md` (0.4.2, 0.4.3, 0.5.0); `src/init.rs`, `src/config.rs`, `build.rs`.
- `crates/rpl-publisher-worker/README.md` ("The outside heartbeat"), `src/heartbeat.rs`, `src/run.rs` (`Verdict`); `crates/rpl-alert-worker/README.md`, `src/dedup.rs`; `tools/rpl-freshness/rpl_freshness.py`; `.github/workflows/rpl-freshness.yml`; each crate's `wrangler.jsonc` (`limits.cpu_ms`).

**Attribution.** These are the CTO's, and only these:
- 2026-12-10: the region `wnam`; paging through a Tail Worker plus an independent freshness check;
- 2026-12-11: the zone rule as a WAF custom rule with the Skip action for the log's hostnames (the zone's plan refusing a configuration rule); the mirror's push token as a fine-grained token of the CTO's own account limited to one mirror's contents, a GitHub App per environment the planned replacement; one Slack webhook for every environment; and the request that the consensus engine's log run on this repository's sequencer (which became external-genesis mode);
- 2026-12-14: Healthchecks.io as the outside heartbeat; keeping the freshness check alongside it as long as it costs nothing.

Everything else is *the orchestrator's reading* and must be marked so: `POST /init`'s design, the CPU limits, external-genesis mode's rules, and every paging threshold in Appendix A. Earlier readings (D62, D63, D64 beyond the HMAC and limits) stay readings; this patch confirms none of them.

**Check:**
1. **Faithfulness to the sources:** every fact in §7.9.1, §7.9.2, D71–D73 and the new Appendix A rows (versions, tags, commit, dates and times, Worker names, region, limits, measurements, thresholds, which verdict pings and which reports a failure). Name any statement the code or docs don't support.
2. **External-genesis mode (§7.1, §7.8, D72):** stated correctly and without weakening any RPL guarantee; RPL's own mode unchanged; the claim that its signatures never verify under an RPL binding supported by the binding rules.
3. **Honesty of §21's new residuals:** the paging blind spots, `/init`'s dependency on Azul's routing, the push token on a person's account, the Skip rule. Is any missing (for example, a residual the sources state that the spec doesn't)? Does any overclaim?
4. **Consistency:** the header, §7.1's import bullet, §7.3, §7.8.1, §7.9, §21, §22 and Appendices A and M agree with each other; no stale "not deployed" statement outside the historical version paragraphs; Appendix M lists every change with the right sections and attribution.
5. **Public-repository hygiene:** no private names, paths, account identifiers or secrets; no outside organisation or person names beyond those already in the spec and the services the sources name (Cloudflare, GitHub, Slack, Healthchecks.io).

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker, Major, Minor, Nit, each with the SPEC.md line and exact replacement text. Don't edit other files. Don't push.
