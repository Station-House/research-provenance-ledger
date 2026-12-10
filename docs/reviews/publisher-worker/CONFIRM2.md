# Confirmation review, round 2: `rpl-publisher-worker` (`800f550..b9e021e`)

**Reviewer:** Neon
**Scope:** `git diff 800f550..b9e021e` (commits `93e704f` and `b9e021e`, addressing F1–F4 and N1–N4 from `review/CONFIRM.md`).

## Verdict: Approve

All four minors (**F1–F4**) and all four nits (**N1–N4**) from `review/CONFIRM.md` are cleanly resolved, with targeted tests that fail without each fix, no new bugs or regressions introduced, and clean docs/changelogs. Ready to merge once the orchestrator's e2e run passes.

---

## Verification

### 1. Findings F1–F4 and N1–N4
- **F1 (`read_path` JSON parse vs. non-file):** **Resolved.** `crates/rpl-publisher-worker/src/github.rs:830-843` parses the `200` body into `serde_json::Value` first: invalid JSON and non-matching object shapes return `GitHubError::Malformed` (`!is_safety()`, retried); only a JSON array (`Value::Array`, GitHub's directory answer) or `c.kind != "file" || c.path != file` returns `GitHubError::Corrupt` (`is_safety()`, latches). `github::tests::read_path_latches_only_on_a_well_formed_answer_that_isnt_a_file` (`:1528-1565`) covers truncated JSON, HTML error pages, empty bodies, wrong-shape JSON, directory arrays, symlinks, and wrong-path answers.
- **F2 (`--state-key-file` and shared line-ending rule):** **Resolved.** `rpl_publisher::worker_state::key_material` and `StateKey::from_secret` (`crates/rpl-publisher/src/worker_state.rs:65-85`) strip at most one trailing `\r\n` or `\n` and nothing else. Both the Worker (`crates/rpl-publisher-worker/src/lib.rs:91-94`) and `bootstrap-worker-state` (`crates/rpl-publisher/src/bin/rpl-publisher.rs:476-495`, supporting `--state-key-file` with a single-allocation bounded read of `<= 4096` bytes into `Zeroizing` and env fallback into `Zeroizing`) call `StateKey::from_secret`. Both READMEs document `umask 077` + `--state-key-file` and the key rule. Covered by `a_stored_secret_loses_exactly_one_line_ending`, `a_bad_key_file_is_exit_1`, and `bootstrap_worker_state_writes_objects_the_worker_opens`.
- **F3 (stall alert + size-scaled cycle budget):** **Resolved.** `AuditState` (`crates/rpl-publisher/src/audit.rs:129`, `:198`, `:256`, `:465`) records `last_progress_ms` (`>= started_ms`, enforced on decode and stamped with `now_ms.max(started_ms)`). `Trigger::audit_alerts` (`crates/rpl-publisher-worker/src/run.rs:671-706`) checks both `stall_alert_hours` (default 6) and `cycle_budget_hours` (`:125-131`: `max(alert_after_hours (24), 2 × expected_hours)`). Covered by `each_step_stamps_its_progress`, `an_unreadable_undecodable_or_stalled_audit_alerts`, and `the_cycle_budget_scales_with_the_log`.
- **F4 (open walked entries under genesis policy + refuse empty commits):** **Resolved.** `check_files` (`github.rs:515-517`) refuses empty commits; `verify_tip` (`:923-986`) takes `&WitnessPolicy`, runs the allowlist over the whole chain first, then opens every added `checkpoints/<size>` via `open_entry` (`:1024-1048`, using `read_path` + `policy.open` + exact size check), reuses the largest entry's bytes in `snapshot_at` (`:1086-1089`), and opens `checkpoints/<max>` under `policy.open` at the tip (`:1091`). Covered by `every_entry_the_walk_meets_must_open_under_the_genesis_policy` (junk, unsigned, foreign key, wrong size, oversize, symlink) and `the_largest_entry_opens_too_and_each_entry_is_read_once`.
- **N1–N4:** All resolved—saturating addition in `audit.rs:580` (`a_huge_entries_bound_saturates`); `--ignored` in `git status` at `bin/rpl-publisher.rs:529` (tested in `cli.rs` with a gitignored stray file); RFC 8288 `has_next_link` at `github.rs:459-473` (`a_next_link_is_found_however_it_is_written`); full `bootstrap-worker-state` happy-path test in `cli.rs` (`bootstrap_worker_state_writes_objects_the_worker_opens`).

### 2. F4 soundness
- **No remaining gap for a GitHub-only writer:** Aside from copying a genuine log-signed, unsealed batch checkpoint from `GET /checkpoint` (`MirroredWithoutSeal`, the documented SPEC §7.3 residual), a GitHub-only writer (without the log key) cannot land any commit past `verify_tip` that `rpl-publisher check-mirror` (over `DirMirror`) would reject. Every path, status, size, regular-file check, genesis signature, and tip copy equality is enforced.
- **Reusing the largest entry's bytes is sound:** `verify_now` (`github.rs:960-966`) validates every commit in the linear single-parent chain against `check_files` *before* calling `open_entry` and `snapshot_at`. No commit after the one that added `checkpoints/<max>` can modify, delete, rename, mode-change, or re-add `checkpoints/<max>`, so its bytes and file type at `tip` are provably identical to the commit that added it.
- **Request cost is bounded:** Worst case is `1` (`read_ref`) + `MAX_CATCHUP_COMMITS` (`32` `GET /commits/{sha}`) + `MAX_CATCHUP_COMMITS` (`32` `GET /contents/...`, at most one added entry per commit) + `3` (`commit_tree`, root `list_tree`, copy `read_blob`) = **68 requests** (steady state: 5 requests; 1-commit catch-up: 6 requests, reading the new entry once).

### 3. F3 alerts
- **No false stall alerts on healthy runs:**
  - *Idle log:* `seal_once_with_state` returns `Ok(Idle)`, `Trigger::audit` still runs, starts a new cycle once the previous one is complete, makes progress, and updates `last_progress_ms = scheduled_ms` before `audit_alerts` runs.
  - *Right after cycle completion:* `Completed` stamps `last_progress_ms = now_ms.max(started_ms)` (`idle = 0`) and `p.is_complete()` skips the cycle-budget check.
  - *Recovery after a sealing outage:* During the outage, `consecutive-failures` pages at 30 minutes; on the first succeeding trigger, `audit_step` runs and updates `last_progress_ms` before `audit_alerts`, so no stale stall alert fires on recovery.
- **Stuck-audit coverage:** Once any audit step has saved `audit-scan-state`, persistent `audit_step` or `put_state` failures trip `stall_alert_hours` (6 h); slow intermittent progress trips `cycle_budget_hours`; unreadable/undecodable `audit-scan-state` alerts immediately; a bad HMAC tag latches immediately. The one edge case (no step has *ever* saved `audit-scan-state` on a brand-new deployment) is explicitly documented in `README.md:222-223`.
- **Defaults:** `stall_alert_hours = 6` and `alert_after_hours = 24` (floor with `2×` size-scaled budget) in `config.dev.json` and `README.md` are well balanced.

### 4. Format versioning (`rpl-publisher-audit-state/v1`)
Keeping `v1` is appropriate: nothing is deployed and `rpl-publisher` 0.2.1 has not been released or merged to `main`. Any stray local dev object in the old 4-line format fails `parse_u64` cleanly in `AuditState::from_bytes`, logs `ALERT`, and restarts a cycle in the 5-line format.

### 5. New issues & local test run
- No new transient-error-latching bugs, latch bypasses, key-derivation mismatches, or unbounded reads found.
- Ran all non-port tests locally:
  - `cargo test -p rpl-publisher --all-features --lib --test audit --test scan_state --bin rpl-publisher`: 49 passed, 0 failed.
  - `cargo test -p rpl-publisher --all-features --test cli -- --skip writes_objects_the_worker_opens`: 4 passed, 0 failed.
  - `cargo test -p rpl-publisher-worker --lib -- config:: github:: authorization_values_are_redacted`: 9 passed, 0 failed.

---

## Remaining Findings

None (no Blockers, Majors, or Minors). One optional nit only:
- **Nit (`crates/rpl-publisher-worker/tests/e2e.rs:281`):** Use `StateKey::from_secret` instead of `StateKey::new` in the e2e test for uniformity with the Worker and CLI (no functional impact since `scripts/e2e.sh` generates `STATE_HMAC_KEY` without a trailing newline).
