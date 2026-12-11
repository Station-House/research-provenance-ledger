# Confirm: Slack alerting fixes (branch `rust/alerting`, now `0771172`)

You are Neon. Your review is `review/REVIEW.md`, of `b79484d` (Request changes: M1–M4, m1–m5, 5 Nits). The fix brief is `review/ALERTING-FIX-BRIEF.md` and the fixer's report `review/alerting-fix-report.md`. Run `git diff b79484d..0771172`. The range includes a merge of main (`a670f32`: the deployment configuration and `docs/DEPLOY.md`, which you approved on `deploy/config`, and `POST /init`); look at the merge only for how it was resolved.

**Decisions since your review:**
- the orchestrator's: the freshness check pages once the oldest unsealed entry has waited `EARLY_PAGE_MINUTES` = 30 (3 × `P_seal`), or at its merge deadline if sooner (alarm renamed `unsealed-too-long`); a weekly heartbeat (Mondays from 09:00 UTC, scheduled runs only, recorded only after a successful post); the `RPL_FRESHNESS_SCHEDULE` switch moved to after production is deployed (step P9); a manual staging run of the freshness workflow is always a dry run that saves no state;
- the CTO's: two Slack channels (staging's and production's alert Workers each have their own `SLACK_WEBHOOK_URL`; the repository secret `RPL_SLACK_WEBHOOK_URL` is production's); two CI steps in the **existing** Rust job of `rust.yml` (the alert Worker's wasm32 clippy with `--all-features`; the freshness tests with the runner's `python3`); `actionlint` is now available.

**Check:**
1. Each of M1–M4, m1–m5 and the Nits resolved as you specified; M4 done both ways (per-script hourly cap; `SAFETY STOP`/`STOPPED` from the seal publisher never capped, the sequencer's lines still capped). The fixer says every new test fails with its fix reverted; spot-check a few.
2. The early-page, heartbeat and staging-dry-run logic: correct, no false page on an idle log, no lost page, state handled when the Actions cache is evicted.
3. **`rust.yml`:** the two approved steps only, in the existing job — plus one change beyond the approval: the fixer rewrote the two existing `worker-build` version-check lines to clear actionlint's SC2337. Confirm that change is behaviour-preserving (install when the version differs or is absent; skip when it matches) and that nothing else in CI changed. Run `actionlint` on the workflows if you can.
4. `docs/DEPLOY.md` and `docs/ALERTING.md` consistent with the code: two webhooks, step 0.8, S4/P4 prompts, S11/S12, P9 (schedule switch and heartbeat), the cron-disable note.
5. New issues; public-repo hygiene (no secrets, webhook URLs, workspace or channel names, local paths).

You may run `cargo test -p rpl-alert-worker --all-features` and `python3 -m unittest discover -s tools/rpl-freshness -p 'test_*.py'` here. Don't run anything that opens ports or calls the network.

**Write `review/CONFIRM.md`:** a verdict (Approve, or Request changes) and any remaining findings with file:line and concrete fixes, ranked. Don't edit other files. Don't push.
