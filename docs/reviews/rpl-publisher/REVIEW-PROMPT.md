# Review: `rpl-publisher` 0.1.0, the host-agnostic seal publisher core (branch `rust/publisher`, head `5397914`)

You are Neon, a cross-model reviewer. Review adversarially the diff `git diff origin/main...HEAD`. It adds the new crate `crates/rpl-publisher`, test-only additions in `crates/rpl-tlog/tests/common/tsa.rs`, and the publisher's e2e in `crates/rpl-log-worker/scripts/e2e.sh`.

**Context:**
- SPEC.md v0.3.5:
  - §7.1, the Seals bullet;
  - §7.2: Attestations and seal records (D57, D59);
  - §7.3: the mirror and the verifier;
  - D49, D53–D59;
  - §21: the TSA phase and the operator-hosted mirror.
- What the publisher is for: every `P_seal` it does the following.
  1. Takes the latest batch checkpoint `S`.
  2. Fetches RFC 3161 tokens from the configured authorities (verified with `rpl-tsa` under the genesis pins, with nonces).
  3. POSTs `/seal`.
  4. Waits for a checkpoint `M` that covers the record.
  5. Checks that `M` is consistent with the mirror's head and that the record **counts** (a full scan from genesis).
  6. Then, and only then, mirrors `M`.
- The host (Cloudflare Cron Worker, GitHub Actions or VM) and the mirror (git or R2) are not chosen yet. The core is therefore trait-based and wasm-buildable, with a native CLI and a directory mirror.

**Attack it.** Look especially for:
1. **Never mirror a fork or an uncounted seal.** Check every path to `Mirror::publish`, including the "catch-up mirroring" path that the builder added for crash recovery.
2. **Idempotence and crash safety at each step.** Concurrency: two publishers, or a host retry. The CAS semantics of `DirMirror`: is the rename atomic, are partial files left behind, and can a different note be written at the same size?
3. **The skip rule.** Seal only when an entry that is not itself a seal record lies at or above the latest counted seal's size. Is it right? Can it starve sealing, or re-seal forever?
4. **Known liveness gap, to assess.** Suppose the sequencer's floor moved but the record was lost, and the log is then idle. Every `/seal` returns 409. The entries in `[last counted seal, floor]` then stay unsealed past `P_mmd`, so an honest operator's crash could produce O9a overdue alarms. Is that right? Which fix is soundest? Options:
   - the publisher appends a heartbeat entry and then seals;
   - the sequencer accepts `size(S) = floor` when no record at that size counts (unsafe?);
   - something else.

   Give a concrete recommendation.
5. **Token fetching.** Check nonce freshness and binding; that verification uses only genesis pins; no redirects; response size caps; timeouts; garbage or partial responses; dropping tokens over the size budget beyond `P_k_tsa` (deterministically); authority names against `P_tsa_list`.
6. **Secrets.** `SEAL_TOKEN` must only go over https (loopback excepted) and must never be logged. Check the error messages too.
7. **The CLI.** Config parsing strictness, exit codes, and that `check-mirror` is correct.
8. **TEST-ONLY material** stays out of the release build and the wasm build.
9. **Tests and docs.** Missing tests; misleading docs; the README's example authority URLs (D55: DigiCert/QuoVadis and Sectigo/Entrust each count as one organisation).

`cargo` may be unavailable in your sandbox. If so, review by reading.

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked blocker, major, minor or nit, each with file:line, a failure scenario and a concrete fix;
- your recommendation on item 4;
- a short "checked and sound" section.

Don't edit other files. Don't push.
