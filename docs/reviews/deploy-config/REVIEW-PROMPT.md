# Review: staging and production deployment configuration (branch `deploy/config`, head `26f4db4`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD`. The brief is `review/DEPLOYCFG-BRIEF.md` and the builder's report `review/deploycfg-report.md`. Nothing has been deployed; this PR adds the configuration and the runbook the CTO will follow.

**Context.** SPEC v0.3.9 (on main) records the decisions: D61 (deployment values), D69 (substrate first: production `SUBMIT_TOKEN` unset), D70 (the approved production genesis, §7.8.1, pin `f7e3b32d…e202d893`). A separate PR (`rust/log-init`, approved by you, in a small fix round) adds `POST /init`; this branch's runbook already calls it and marks it as depending on that PR.

**Check:**
1. **The production genesis:** the committed bytes and JSON match D70 / §7.8.1 exactly (origin, key IDs in order, the six authorities and CA pins in order, `k_tsa`, bootstrap, the pin); the guard test that rebuilds every committed genesis byte for byte from its JSON.
2. **No test-only code in staging/production builds:** no `test-only-*` feature, no `test_only_*` config true, no fake GitHub, and the dev environment unchanged.
3. **Configs:** every staging/production value in both Workers against D61 and Appendix A (`P_batch` 5 s, cron `*/10 * * * *` = `P_seal`, `P_mmd` 60 min, the audit limits, `alert_after_failures` 3), the six authority URLs and their order, the mirror repos (`Station-House/rpl-checkpoints`, `-staging`), the log hostnames.
4. **`wrangler.jsonc` envs:** names, routes (log custom domains; publisher cron only), Durable Object bindings and migrations, R2 buckets (the publisher's state bucket dedicated and never the tile bucket; buckets private, reads only through the log Worker), KV, `limits.cpu_ms`. The placeholder refusal in `build.rs`: can a staging/production build ever succeed with a placeholder?
5. **`docs/DEPLOY.md`:** is it complete, ordered and safe? Secrets never on the command line or in git (production `LOG_SIGNING_KEY` piped from the age backup; `SEAL_TOKEN`, `STATE_HMAC_KEY`, `GITHUB_TOKEN`); production `SUBMIT_TOKEN` never set; `/init` then verification (size 1, root = pin, leaf 0 = the genesis); the publisher's first seal and mirror commit; `check-mirror`; stop and rollback (the latch, disabling the cron); the staging smoke test. Every step that creates or changes a Cloudflare or GitHub resource marked. Anything irreversible (region, Durable Object class names, bucket names) flagged before it's done.
6. **The builder's answers** to items 4 (Worker-to-Worker fetch on a custom domain in the same zone, and the WAF-bypass caveat), 5 (public read path) and 7 (first seal), and its open questions: recommend on each.
7. **Public-repo hygiene:** no secrets, no account IDs, no local paths.

You may run `cargo test --workspace --all-features` here. Don't run the e2e, wrangler, or anything that opens ports or touches Cloudflare.

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker, Major, Minor, Nit, each with file:line and a concrete fix. Don't edit other files. Don't push.
