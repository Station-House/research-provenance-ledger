# Review: `POST /init` for the sequencer Worker (`rust/log-init` @ `51c769e`)

**Reviewer:** Neon
**Target:** `git diff origin/main...HEAD` (`d2b795d..51c769e`, `rpl-log-worker` `0.4.2`)
**Local verification:** `cargo test -p rpl-log-worker --all-features` — 68 passed, 0 failed (plus 2 ignored e2e tests in `tests/e2e.rs`).
**Verdict:** **Approve**

No Blockers or Majors. The design is sound against Azul rev `21edb38`, the `SEAL_TOKEN` gate is strict and fails closed before reaching the Durable Object, no existing routes or sequencing behavior change, and the combination of native unit tests and the real-Azul first-start e2e phase proves the property end to end. Below are one Minor finding, two Nits, detailed verification notes against the checklist, and recommendations on the builder's five open questions.

---

## Findings

### Blocker
None.

### Major
None.

### Minor

#### m1. `POST /init` propagates `409` from `current_head` instead of mapping a post-init missing checkpoint to `5xx` (code/doc mismatch)
- **Where:** `crates/rpl-log-worker/src/init.rs:83,94` and `crates/rpl-log-worker/README.md:176-178` (`crates/rpl-log-worker/CHANGELOG.md:27-30`).
- **What:** After `sequencer.initialize().await` returns `Ok(())`, `init::init` calls `seal::current_head(store, policy).await?`. On `Ok(None)` from R2, `current_head` (`crates/rpl-log-worker/src/seal.rs:288-294`) returns `Refusal { status: 409, message: "the log has no checkpoint yet\n", floor: None }`, which `init::init` passes straight through to the HTTP client.
  - For `/seal`, `409 Conflict` is a genuine client/precondition error (the operator called `/seal` before initializing the log).
  - For `/init`, `sequencer.initialize()` just returned `Ok(())`, so a missing checkpoint in R2 is a **server-side invariant violation** (either R2 lost the object `create_log` wrote and `SequenceState::load` read back, or a future Azul upgrade stopped running `initialize` before returning `404` on unknown paths). Returning `409` misclassifies a server/dependency failure as a `4xx` client error, contradicts the HTTP API table (`README.md:176-178`, which documents only `200`, `401`, `503`, `500`), and is not covered by `init::tests`.
- **Fix:** Remap `current_head`'s `409` inside `crates/rpl-log-worker/src/init.rs:94` to `500` (or `503`), e.g.:
  ```rust
  let head = current_head(store, policy).await.map_err(|r| {
      if r.status == 409 {
          Refusal {
              status: 500,
              message: "the sequencer reported initialized, but the log has no checkpoint\n"
                  .to_owned(),
              floor: None,
          }
      } else {
          r
      }
  })?;
  ```
  Update the doc comment at `init.rs:82-83` accordingly, and add a unit test in `init::tests` where a no-op `Initialize` on an empty store produces `500`.

### Nit

#### n1. `rpl-publisher-worker/scripts/e2e.sh` still requires `SUBMIT_TOKEN` when running `publisher_worker_first_start`
- **Where:** `crates/rpl-publisher-worker/scripts/e2e.sh:30,138` and `crates/rpl-log-worker/scripts/e2e.sh:172`.
- **What:** `publisher_worker_first_start` (`crates/rpl-publisher-worker/tests/e2e.rs:432-500`) tests a log with `SUBMIT_TOKEN` unset and never reads `SUBMIT_TOKEN`, yet `rpl-publisher-worker/scripts/e2e.sh:30` unconditionally enforces `: "${SUBMIT_TOKEN:?}"`, forcing `rpl-log-worker/scripts/e2e.sh:172` to pass the removed dev token through anyway. Harmless during the combined run, mildly confusing if someone invokes `E2E_TEST=publisher_worker_first_start` standalone.
- **Fix:** Check `SUBMIT_TOKEN` only when `e2e_test != publisher_worker_first_start` and pass `SUBMIT_TOKEN="${SUBMIT_TOKEN:-}"` at `crates/rpl-publisher-worker/scripts/e2e.sh:138`, then drop `SUBMIT_TOKEN="$token"` from `crates/rpl-log-worker/scripts/e2e.sh:172`.

#### n2. First-start runbook `curl` command does not display HTTP status on `503`
- **Where:** `crates/rpl-log-worker/README.md:293`.
- **What:** Step 1 shows `curl -X POST -H "Authorization: Bearer $SEAL_TOKEN" https://<log>/init`, while the paragraph below (`:301`) instructs the operator how to act on a `503`. Plain `curl` hides the status code and exits 0 on `503` (though the error body is printed).
- **Fix:** Use `curl -i -X POST ...` (or `--fail-with-body`) in the runbook snippet so the operator sees the status code immediately. (When copying into `docs/DEPLOY.md`, consider `curl -K -` so `$SEAL_TOKEN` stays out of process `argv`.)

---

## Checklist Verification

### 1. Soundness against Azul rev `21edb38`
Verified directly in the Cargo checkout (`azul-7c267cb265b95c6e/21edb38/crates/generic_log_worker/src/`):
- **Initializes before routing:** `GenericSequencer::fetch` (`sequencer_do.rs:155-158`) runs `with_obs` → `fetch_impl` (`:160-205`). Lines `:165-168` check `if !*self.initialized.borrow()` and await `self.initialize(&metrics).await?` strictly before `req.path()` (`:173`) and the endpoint `match` (`:175-196`). Any initialization error propagates as `Err(WorkerError)`, which `AzulInit::initialize` (`crates/rpl-log-worker/src/sequencer_do.rs:228`) surfaces as `Err` → `503`.
- **Unknown path reads no body and touches nothing:** Azul routes only `ENTRY_ENDPOINT` (`"/add_entry"`, `lib.rs:51`) and `BATCH_ENDPOINT` (`"/add_batch"`, `lib.rs:50`). `INIT_ENDPOINT` (`"/rpl_init"`, `init.rs:48`) hits `_ => { endpoint = "unknown"; Response::error("unknown endpoint", 404) }` (`sequencer_do.rs:192-195`). It never reads the body, never touches `pool_state`, and never calls `add_batch` or `add_leaf_to_pool`.
- **Idempotence per DO instance:** `initialize` (`sequencer_do.rs:282-365`) locks `self.init_mux` (`:284`) and re-checks `if *self.initialized.borrow() { return Ok(()); }` (`:288-290`). On a fresh/cold DO, `create_log` (`log_ops.rs:298-351`) checks DO storage first and returns `CreateError::LogExists` (`:313-315`) if a checkpoint exists, `SequenceState::load` loads the tree size, and `L::initial_entry()` (our embedded genesis, `entry.rs:27-31`) is queued only when `tree_size() == 0` (`sequencer_do.rs:350-354`). Once `initialized` is `true`, subsequent `/init` calls never re-enter `initialize` and never touch `set_alarm`.
- **Endpoint confusion & fail-closed `404` check:** Because `AzulInit` calls `self.0.fetch(req)` directly in-process (no HTTP proxy or router in between), `404` can only come from `fetch_impl`'s `_` arm. Any non-`404` status (e.g., if a future Azul changed the unknown-path status or matched `/rpl_init`) fails closed with `Err` → `503`. The only future Azul change that could still return `404` is moving `initialize` *after* path matching; on a fresh log, `current_head` still rejects that with a non-`200` error (and cleanly as `500` with m1 applied), and `first_start_with_init` catches it in e2e.

### 2. The Gate
Verified in `crates/rpl-log-worker/src/frontend.rs`:
- **Constant-time compare:** `authorized` (`:129-147`) hashes both given and expected tokens with SHA-256 and compares the 32-byte digests with `subtle::ConstantTimeEq::ct_eq` (no length leak).
- **Fail-closed when unset or empty:** `authorized_by_secret` (`:243-256`) logs an error if the secret is `None` or empty, and `authorized` (`:130-132`) returns `false`.
- **Multiple `Authorization` headers refused:** `authorized` (`:133-137`) requires `(Some(only), None)` from `headers.get_all(header::AUTHORIZATION)`.
- **`SUBMIT_TOKEN` not accepted:** `init_gated` (`:377`) checks only `SEAL_TOKEN_SECRET` (`"SEAL_TOKEN"`).
- **Refused requests never reach the DO:** `init_gated` (`:377-380`) returns `unauthorized()` (`401` + `WWW-Authenticate: Bearer`, `no-store`) before invoking the `forward` closure (`|| init_sequencer(&env)`). `POST /rpl_init` is not routed by the frontend Axum router (`:83-92`), and `GET /init` gets `405` before hitting `init`.
- **Every bootstrap phase:** Correct — unlike `/seal` and `/seal/nudge` (TSA-phase only), a witnessed-phase log with `SUBMIT_TOKEN` unset still needs to start and sequence its genesis.

### 3. No Other Behavior Change & Concurrency
- `/add-entry`, `/seal`, `/seal/nudge`, the `GET` handlers, the Cleaner, and the batch/alarm/callback path are unchanged in behavior (`authorized_by` and `refusal_response` were cleanly refactored without changing semantics or headers; `seal::current_head` became `pub(crate)`).
- `/seal` and `/seal/nudge` still refuse with `409` on an uninitialized log (confirmed by `first_start_with_init`).
- `/init` never touches `self.storage` (`rpl_seal_floor`), `self.gate` (`SealGate`), `alarm()`, or `pool_state`, and sends an empty-body internal request.
- **Concurrency (two `/init`s, `/init` + `alarm`):**
  - Lock ordering in Azul is acyclic: `with_obs` takes and immediately releases `public_bucket.write()` (`sequencer_do.rs:267`); `initialize` takes `init_mux` → `public_bucket.read()`; `alarm_impl` takes `alarm_mux` → `initialize` → `public_bucket.read()`. No deadlock is possible.
  - Two concurrent `/init`s serialize on `init_mux`; the second observes `*self.initialized.borrow() == true` and returns without re-running `create_log`, `add_leaf_to_pool`, or `set_alarm`.
  - `/init` concurrent with the first alarm either serializes on `init_mux` (if cold) or waits on `public_bucket.write()` until `log_ops::sequence` finishes and drops its read guard, then reads a valid size-0 or size-1 checkpoint from R2.

### 4. Tests
- **Unit tests:** `frontend::tests::init_is_gated_by_the_seal_token_only` (`frontend.rs:826-864`) exercises the real `init_gated` across missing header, wrong token, `SUBMIT_TOKEN`, two identical valid `Authorization` headers, `SEAL_TOKEN` unset and empty, valid token, and forwarding error, asserting both status/`WWW-Authenticate` and that `forwarded` stays `false` on every refusal. `init::tests` (`init.rs:242-311`) covers initial size-0/size-1 transitions, repeated-call idempotence and no writes, `503` without bucket reads on init failure, `500` on a bad checkpoint, and non-collision of `INIT_ENDPOINT`.
- **Real-Azul e2e coverage:** Using a fake model in `init::tests` is appropriate for native unit tests, and the new first-start phase in `crates/rpl-log-worker/scripts/e2e.sh:157-201` (`first_start_with_init` + `publisher_worker_first_start` + `rpl-publisher check-mirror`) plus `check_init` in the main run fully cover the real `GenericSequencer` at rev `21edb38`: fresh state with `SUBMIT_TOKEN` absent, `add-entry` `401`, `/seal` & `/seal/nudge` `409`, `/init` refusals, 3 s idle wait proving nothing started the log, two concurrent `/init` calls, genesis sequenced as leaf 0 with expected pin and valid receipt, three repeat `/init`s + 3 s wait appending nothing, publisher Worker sealing size 1 into an empty mirror in one commit (`rpl-publisher: checkpoint 2`, 4 TSA requests) with the next trigger idle, and `rpl-publisher check-mirror` reporting `head size 2, log size 2, 1 counted seal(s)`.

### 5. Docs & Hygiene
- `crates/rpl-log-worker/README.md` accurately updates the architecture diagram, HTTP API table (aside from m1), `SEAL_TOKEN` note, "Starting the log (`POST /init`)" section, first-start runbook, and e2e description.
- `crates/rpl-log-worker/CHANGELOG.md` (`0.4.2`) accurately records Fixed, Added, and Changed items and clearly marks e2e changes as `TEST-ONLY`.
- No local paths, secrets, or edits to `SPEC.md`, CI, `rpl-tlog`, or `rpl-sig` in the diff.

---

## Recommendations on Builder's Open Questions (Report §7)

1. **`/init` in every bootstrap phase (`SEAL_TOKEN` vs `INIT_TOKEN`):** **Keep as built.** Any log (TSA or witnessed) deployed with `SUBMIT_TOKEN` unset needs a way to initialize. Reusing `SEAL_TOKEN` as the operator credential avoids operational sprawl with no security downside, since `/init` cannot append chosen data or touch seal state, and a witnessed-phase log that leaves `SEAL_TOKEN` unset simply fails closed (`401`). Mention this reading when updating SPEC §7.9 / D69.
2. **Depending on Azul's unknown-path `404`:** **Accept at rev `21edb38`, and propose an upstream `pub async fn initialize(&self)` on `GenericSequencer`.** At the pinned rev this is sound and well-guarded (especially with m1 + `first_start_with_init`), and an upstream method will later remove both the ordering coupling and the spurious `req_count{endpoint="unknown"}` metric bump.
3. **Publisher Worker version and changelog:** **Do not bump `rpl-publisher-worker` (leave at `0.1.1`).** Only its `TEST-ONLY` e2e test and runner script changed; its compiled Worker and dependencies are identical. Documenting the e2e addition in `rpl-log-worker`'s `0.4.2` changelog is the right call.
4. **Deployment runbook (`docs/DEPLOY.md` on `deploy/config`):** **Add the `POST /init` step there after merge**, between deploying the sequencer Worker (with secrets set) and running the publisher Worker, following `crates/rpl-log-worker/README.md`'s first-start runbook (incorporating n2).
5. **`400` vs `409` order on `/seal` before init:** **Keep as-is.** Rejecting malformed or oversize bodies (`400`) in the frontend before waking the Sequencer DO (`409 no checkpoint yet`) is standard and preserves existing behavior.
