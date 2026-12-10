# Review: `POST /init` for the sequencer Worker (branch `rust/log-init`, head `51c769e`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD` (`rpl-log-worker` 0.4.2). The brief is `review/LOGINIT-BRIEF.md` and the builder's report `review/loginit-report.md`.

**Background.** The first production deployment appends no record entries: `SUBMIT_TOKEN` stays unset, so `POST /add-entry` fails closed (SPEC D69, §7.9). But Azul initializes the log (the size-0 checkpoint, the genesis queued as entry 0, the alarm) only from its own `fetch` or `alarm`, and our `/seal` routes never reach Azul's `fetch`. So a production log would never start. The builder adds `POST /init`, gated by `SEAL_TOKEN`, which sends Azul's `fetch` an internal request for an unrouted path (`/rpl_init`), relying on Azul running `initialize` before routing and answering unknown paths with 404.

**Check:**
1. **Soundness against Azul at rev `21edb38`** (in the cargo git checkouts): does Azul's `fetch` really initialize before routing; does the unknown-path request read no body and add nothing to the pool; is `initialize` idempotent per instance; can the internal request be confused with any real endpoint, now or after a plausible Azul change? Is "any non-404 → error (503)" truly fail-closed?
2. **The gate:** constant-time compare, fail-closed when `SEAL_TOKEN` is unset or empty, more than one `Authorization` header refused, `SUBMIT_TOKEN` not accepted; that a refused request never reaches the Durable Object. Is gating `/init` in every bootstrap phase (unlike `/seal`) right?
3. **No other behaviour change** to `/add-entry`, `/seal`, `/seal/nudge`, the GETs, the Cleaner, or the batch and alarm cycle. In particular, can `/init` be used to append anything, move the seal floor, trigger an early sequencing round, or race the first round badly (two concurrent `/init`s, `/init` concurrent with the alarm)?
4. **Tests:** do the gate tests and the new first e2e phase (fresh state, `SUBMIT_TOKEN` absent, `/init`, size 1 with leaf 0 the genesis and its pin, a seal of size 1 into an empty mirror, `check-mirror` clean) prove the property? The unit tests for idempotence use a model of Azul; is the e2e enough to cover the real thing?
5. **Docs:** the README endpoint table and first-start runbook; the CHANGELOG.
6. **The builder's open questions** (report §7): give a recommendation on each.

You may run `cargo test -p rpl-log-worker --all-features` here. Don't run the e2e or anything that opens ports.

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker, Major, Minor, Nit, each with file:line and a concrete fix. Don't edit other files. Don't push.
