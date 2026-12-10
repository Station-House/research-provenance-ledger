# Confirmation: `POST /init` fixes (`rust/log-init` @ `5e5a2e5`)

**Reviewer:** Neon
**Diff reviewed:** `git diff 51c769e..5e5a2e5` (5 files, +66 / -15)
**Local verification:** `cargo test -p rpl-log-worker --all-features` — 69 passed, 0 failed (2 ignored e2e tests; includes `init::tests::no_checkpoint_after_initializing_is_500`).
**Verdict:** **Approve**

All three findings from `review/REVIEW.md` (`m1`, `n1`, `n2`) are cleanly resolved, with no remaining findings and no regressions introduced.

---

## Verification of Fixes

1. **m1 (`500` on missing checkpoint after successful `initialize`) — Verified:**
   - `crates/rpl-log-worker/src/init.rs:97-108` remaps `current_head`'s `409` to `Refusal { status: 500, message: "the sequencer reported initialized, but the log has no checkpoint\n", floor: None }`, while leaving other refusals (`500` on read or verification error) intact.
   - `crates/rpl-log-worker/src/seal.rs` is untouched, so `/seal` and `/seal/nudge` keep returning `409` before initialization. `Running::init` (`crates/rpl-log-worker/src/sequencer_do.rs:200-207`) logs the refusal with `log::error!`.
   - Doc comment (`crates/rpl-log-worker/src/init.rs:82-86`) and HTTP API table (`crates/rpl-log-worker/README.md:178`) match the implementation.
   - Unit test `init::tests::no_checkpoint_after_initializing_is_500` (`crates/rpl-log-worker/src/init.rs:319-336`) runs a no-op `Initialize` against an empty store and asserts `status == 500`, exact message, `floor == None`, one read, and no writes/pool entries. Without the remap, `current_head` returns `409` and the test fails. Passes locally.

2. **n1 (`SUBMIT_TOKEN` in publisher e2e script) — Verified:**
   - `crates/rpl-publisher-worker/scripts/e2e.sh:30-35` checks `BASE_URL`, `SEAL_TOKEN`, and `RPL_PUBLISHER_GENESIS` unconditionally, and enforces `: "${SUBMIT_TOKEN:?}"` only when `e2e_test != publisher_worker_first_start`; `:141` forwards `SUBMIT_TOKEN="${SUBMIT_TOKEN:-}"` cleanly under `set -u`. Env comment (`:21-22`) updated.
   - `crates/rpl-log-worker/scripts/e2e.sh:172` no longer passes `SUBMIT_TOKEN` to the publisher Worker's first-start run, while `:169` still passes it to `first_start_with_init` so it verifies the unset token is refused (`401`).

3. **n2 (first-start runbook `curl`) — Verified:**
   - `crates/rpl-log-worker/README.md:293-305` uses:
     ```sh
     printf 'header = "Authorization: Bearer %s"\n' "$SEAL_TOKEN" |
         curl -sS -i -X POST -K - https://<log>/init
     ```
   - `-i` displays the HTTP status line alongside the body (and `-sS` hides the progress meter without hiding transport errors).
   - `printf` is a shell builtin and `-K -` reads the config from stdin, keeping the token off external process `argv` and out of shell history (only `$SEAL_TOKEN` appears). The `\n` is outside the double quotes, terminating the curl config line cleanly without adding a trailing newline to the header value (safe for standard hex/base64url bearer tokens that contain neither `"` nor `\`).

4. **CHANGELOG, scope, and regressions — Verified:**
   - `crates/rpl-log-worker/CHANGELOG.md:43-47` accurately records all three fixes under `0.4.2` (`Added`), marking the e2e script change `**TEST-ONLY:**`.
   - No other behavior changes, no version bumps, no `SPEC.md`/CI edits, and no local paths or secrets in the diff.

---

## Remaining Findings

None (0 Blocker, 0 Major, 0 Minor, 0 Nit). Ready to merge.
