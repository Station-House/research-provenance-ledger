# Confirm, round 2: publisher Worker fixes (branch `rust/publisher-worker`, now `b9e021e`)

You are Neon. Your confirmation of `800f550` is `review/CONFIRM.md` (Request changes: F1–F4, N1–N4). The fix round is `git diff 800f550..b9e021e` (two commits: code, then docs). The fixer was stopped before writing a report, so read the diff, the two CHANGELOGs and the commit messages. The orchestrator has read the diff once and maps the findings as follows; verify this, don't trust it:

- **F1:** `crates/rpl-publisher-worker/src/github.rs`, `read_path` (parse as `Value`; an array is `Corrupt`; invalid JSON or a wrong shape is `Malformed`), test `read_path_latches_only_on_a_well_formed_answer_that_isnt_a_file`.
- **F2:** `rpl_publisher::worker_state::key_material` and `StateKey::from_secret` (exactly one trailing `\n` or `\r\n` removed); the Worker (`crates/rpl-publisher-worker/src/lib.rs`) and `bootstrap-worker-state --state-key-file` (bounded read into `Zeroizing`, env fallback) both use it; README with `umask 077`. Tests in `worker_state.rs` and `crates/rpl-publisher/tests/cli.rs`.
- **F3 (the orchestrator's choice: both checks):** `AuditState::last_progress_ms` and a stall alert at `audit.stall_alert_hours`; a size-scaled cycle budget `cycle_budget_hours` = `max(alert_after_hours, CYCLE_BUDGET_FACTOR × expected)`, in `crates/rpl-publisher-worker/src/run.rs`. Tests in `src/tests.rs` and `crates/rpl-publisher/tests/audit.rs`.
- **F4:** `verify_tip(saved, policy)`; each added entry opened under the policy with its size checked (`open_entry`), the largest reused by `snapshot_at`, which also opens it; empty commits refused in `check_files`. Tests `every_entry_the_walk_meets_must_open_under_the_genesis_policy`, `the_largest_entry_opens_too_and_each_entry_is_read_once`.
- **N1:** saturating arithmetic in `read_bounded`. **N2:** `--ignored` in the bootstrap's `git status`. **N3:** `has_next_link`. **N4:** `bootstrap_worker_state_writes_objects_the_worker_opens`.

**Check:**
1. Is each of F1–F4 and N1–N4 resolved as you specified, with tests that would fail without the fix?
2. **F4's soundness.** Can a GitHub-only writer still get a commit past `verify_tip` that `check-mirror` would reject, other than a genuine log-signed but unsealed checkpoint (the documented §7.3 residual)? Is reusing the largest entry's bytes from the commit that added it sound (the walk's allowlist forbids later modification)? Is the request cost bounded (`MAX_CATCHUP_COMMITS`)?
3. **F3's alerts.** Can the stall alert fire falsely on a healthy Worker, for example when the log stops growing or right after a cycle completes? Can either alert stay silent on a genuinely stuck audit? Are the defaults (in `config.dev.json` and the README) reasonable?
4. **Formats.** `rpl-publisher-audit-state/v1` gained a line (`last_progress_ms`) under the same magic. Nothing is deployed yet. Is keeping `v1` acceptable, or should the magic change?
5. **New issues** from this round: a transient error that latches, a latch that can be bypassed, a key-derivation mismatch between the Worker and the CLI, unbounded reads.

You may run `cargo test -p rpl-publisher -p rpl-publisher-worker --all-features` in this clone (toolchain: `/opt/homebrew/opt/rustup/bin` and `~/.cargo/bin`). Don't run the e2e or anything that opens ports; the orchestrator runs it.

**Write `review/CONFIRM2.md`:**
- a verdict: Approve, or Request changes;
- any remaining findings, with concrete fixes, each marked Blocker, Major, Minor or Nit.

Don't edit other files. Don't push.
