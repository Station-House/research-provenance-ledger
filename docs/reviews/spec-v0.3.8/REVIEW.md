# Cross-Model Review: SPEC v0.3.8 (`spec/v0.3.8`, `d931a26`)

**Verdict: Request changes**

The spec patch is thorough, well-structured, clean on public-repo hygiene, and faithful to the D66 design and most of D62–D64. There are **no Blockers**. Requesting changes for **two Majors** (overstating what HMAC protects on replay/deletion of authenticated R2 state, and unconfirmed *orchestrator's readings* placed inside CTO-attributed rows without attribution marks), **five Minors**, and **four Nits**.

**Pre-decided fix-round items:** I agree with all five items already decided by the orchestrator (trigger interval coupled to `P_seal` as a stated deployment rule; unauthenticated latch and failure counter accepted as a §21 residual; adding `MAX_STATE_FILE_LEN`, the 4096-byte key-file cap, `MAX_VERIFIER_LEN`, and `MAX_BINDING_FIELD_LEN` to Appendix A while keeping GitHub's own limits out; replacing "roughly 6 to 15 years" with the six CAs' actual expiry dates 2032-06 to 2041-07; and no D-row for the tile-auth fix). None is re-raised below.

---

## Findings

### Blocker

None.

---

### Major

#### M1. Overstatement of what HMAC protects on replay/deletion of authenticated R2 state (`SPEC.md:200`, `SPEC.md:592`)

- **Problem:** Both §7.3 (line 200: `It doesn't stop replaying or deleting an older object the Worker wrote (true of a prefix of the same log: it costs work, never a wrong verdict)`) and §21 (line 592: `Replaying or deleting an older authenticated object only costs work.`) understate the availability impact of an R2-only writer without `STATE_HMAC_KEY`. Safety is indeed preserved (never a wrong verdict), but replay or deletion does **not** merely cost work:
  1. Deleting `mirror-tip` on a non-empty mirror causes `GitHubMirror::verify_tip` to return `GitHubError::NotBootstrapped` (`crates/rpl-publisher-worker/src/github.rs:947`), and replaying an older `mirror-tip` more than `MAX_CATCHUP_COMMITS` (32) commits behind the tip returns `GitHubError::History` (`github.rs:998-1003`). Both are safety-class errors that **set the safety latch** (`crates/rpl-publisher-worker/src/run.rs:446-447`) and halt sealing until an operator runs `bootstrap-worker-state` and clears the latch.
  2. Deleting `scan-state` (or replaying a much older one) causes `load_state` (`crates/rpl-publisher/src/seal.rs:354`) to fall back to a scan from index 0 (or from the old head) in one invocation — which line 200 itself notes cannot finish on a large log — stalling sealing (and paging after `alert_after_failures`) until `bootstrap-worker-state` restores it.
  3. Repeatedly deleting `audit-scan-state` restarts a fresh cycle (`started_ms = last_progress_ms = now_ms`, `crates/rpl-publisher/src/audit.rs:513,524`), preventing the rolling audit from completing and suppressing both the stall timer and the cycle budget (safety still holds because `scan-state` cannot be forged without `STATE_HMAC_KEY`).
- **Replacement for `SPEC.md:200` (last sentence):**
  > It doesn't stop replaying or deleting an older object the Worker wrote, nor a Cloudflare account compromise (§21): an older object is true of a prefix of the same log, so replay or deletion never causes a wrong verdict, though it can stall sealing or starve the rolling audit until the operator restores state with `bootstrap-worker-state` (§21).
- **Replacement for `SPEC.md:592` (`Replaying or deleting ...` sentence):**
  > Replaying or deleting an older authenticated object never causes a wrong verdict (each is true of a prefix of the same log), but it can disrupt liveness rather than merely cost work: deleting `mirror-tip` on a non-empty mirror or replaying one more than `MAX_CATCHUP_COMMITS` commits behind the branch tip latches the Worker; deleting `scan-state` (or replaying a much older one) forces a scan from index 0 (or that head) that cannot finish in one invocation on a large log; and repeatedly deleting `audit-scan-state` restarts the cycle and prevents the rolling audit from completing (suppressing its stall and budget alerts, though `scan-state` still cannot be forged without `STATE_HMAC_KEY`). Each sealing stall is recovered by `bootstrap-worker-state`.

#### M2. Unconfirmed *orchestrator's readings* placed inside CTO-attributed rows without attribution marks (`SPEC.md:658`, `SPEC.md:661`, `SPEC.md:694`, `SPEC.md:831`)

- **Problem:** Under `Conventions` (line 22), rulings marked *the CTO* are decided and new proposals are marked *the orchestrator's reading* until confirmed. In four edited table rows, an unconfirmed v0.3.8 reading is appended inside a CTO-attributed row without marking it as *the orchestrator's reading*:
  - `SPEC.md:658` (D56, `By: the CTO (2026-12-10)`): `Amended in v0.3.8 by D66: the pins are issuing-CA hashes, genesis format 3` reads as if the CTO ruled issuing-CA hashes and format 3 (the CTO ruled only to follow accepted best practice).
  - `SPEC.md:661` (D59 (4), `By: the CTO (2026-12-10), confirming ...`): `(since v0.3.8 a scan may resume from its saved state with the same verdicts, D62)` lacks `*the orchestrator's reading*`.
  - `SPEC.md:694` (Appendix A `P_tsa_list`): `one to four issuing-CA pins each, genesis format 3, D56, D66` sits beside CTO-confirmed D61/D51/D55/D56 with no `*the orchestrator's reading*` mark (unlike lines 683–692, which each carry one).
  - `SPEC.md:831` (Appendix G, D56 row): `(amended in v0.3.8: issuing-CA pins, genesis format 3, D66)` lacks `*the orchestrator's reading*`.
- **Replacement for `SPEC.md:658`:**
  > `| D56 | A timestamp authority is pinned by one to four signing-certificate hashes, counted once by name, so a certificate rotation is pinned ahead of time and needs no \`ParamChange\`; genesis format 2. Amended in v0.3.8 by D66 (the CTO ruled accepted best practice; issuing-CA hashes and genesis format 3 are *the orchestrator's reading*, awaiting confirmation) | the CTO (2026-12-10) |`
- **Replacement for `SPEC.md:661` (clause 4):**
  > `(4) only the counted record, found by a contiguous, authenticated scan from index 0 (the genesis), gives a seal's times (since v0.3.8 a scan may resume from its saved state with the same verdicts, D62, *the orchestrator's reading*)`
- **Replacement for `SPEC.md:694` (Value column):**
  > `**DigiCert, Sectigo, GlobalSign, Microsoft, Certum, IdenTrust** (D61; each signing with RSA-3072 or larger, or P-384, D51; at most one per organisation, D55; one to four issuing-CA pins each, genesis format 3, D56 and D66 — *the orchestrator's reading* of the CTO's best-practice ruling); pinned at genesis; changes by \`ParamChange\` (§7.2, §7.5)`
- **Replacement for `SPEC.md:831` (ending parenthetical):**
  > `(amended in v0.3.8 to issuing-CA pins, genesis format 3, D66, *the orchestrator's reading* of the CTO's best-practice ruling)`

---

### Minor

#### m1. D66 "if and only if" omits the cross-authority fail-closed clause and its order relative to `genTime` (`SPEC.md:243-248`)

- **Problem:** Line 243 says `A token counts for authority A if and only if:` followed by three bullets (CMS/TSTInfo, signer `S`, issuer `I`), omitting the fourth necessary condition: that no valid pinned issuer in the token's bag belongs to another authority (`AmbiguousAuthority`). Putting that rule only in the next paragraph makes the "if" direction of "if and only if" literally over-inclusive, and leaves unstated that `rpl-tsa` checks `AmbiguousAuthority` **before** filtering issuers by `genTime` validity (`crates/rpl-tsa/src/verify.rs:321` vs `:355` — the stricter fail-closed order, so even an expired cross-signed CA pinned under another authority rejects the token).
- **Replacement for `SPEC.md:243-248`:**
  Add a fourth bullet to the list on line 246 (before line 248):
  > - **no ambiguity across authorities:** every pinned CA in the bag that passes the issuer checks above (before filtering by `genTime`, the stricter fail-closed order) belongs to `A` alone; if valid pinned issuers in the bag belong to two authorities (for instance, two CA certificates sharing a subject and key, such as a re-issued or cross-signed CA, pinned by two authorities), the token counts for neither.

  And tighten line 248's third sentence to avoid repetition:
  > Counting fails closed: the genesis refuses a pin repeated within or across authorities, and a token matching valid pinned issuers of two authorities counts for neither (above).

#### m2. Unreadable-state and rolling-audit alert details slightly diverge from `run.rs` / `audit.rs` (`SPEC.md:200`, `SPEC.md:201`)

- **Problem:**
  1. Line 200 states `a state object that can't be read stops the run (counted as a failure, never a scan from index 0, which one invocation couldn't finish on a large log)`. In `crates/rpl-publisher-worker/src/run.rs`, that holds for `mirror-tip` (`:440`) and `scan-state` (`:456`). For `audit-scan-state`, an unreadable object logs an `ALERT` and skips the audit step without failing the sealing run (`:602-611`), and an authenticated `audit-scan-state` that doesn't decode logs an `ALERT` and restarts the cycle (`:591-600`), whereas an authenticated `mirror-tip` that doesn't decode latches (`:431-438`). If the latch `stopped` itself can't be read (`:713-721`), the run stops and logs `ALERT` immediately without touching `consecutive-failures`.
  2. Line 201 states `at the target the counted seals must equal the saved state's`. Because the saved state advances while a cycle runs, `crates/rpl-publisher/src/audit.rs:537-564` proves the log extends the saved state's current head and compares the counted seals **below** the smaller of the target and the saved head (and requires full equality when the two sizes match).
  3. Line 201 lists only two audit alerts (`stall timer` and `cycle budget`), omitting the unreadable/undecodable `audit-scan-state` `ALERT`s (`run.rs:592,603`) and noting that the stall timer measures from the last saved audit progress (`run.rs:662`; if no step has ever saved progress, failed steps log warnings but the stall timer has no anchor).
- **Replacement for `SPEC.md:200` (first sentence, clause after semicolon):**
  > a tag that doesn't verify is evidence of tampering, a safety stop, never a reason to discard the object; an unreadable verified commit or saved scan state stops the run (counted as a failure, never a scan from index 0, which one invocation couldn't finish on a large log), an unreadable latch stops the run and pages at once, and an unreadable audit state pages and skips the audit step without failing the sealing run.
- **Replacement for `SPEC.md:201` (last three sentences):**
  > A cycle's target is the saved state's checkpoint when the cycle starts, so a busy log can't starve it; each step proves that the log extends the target and the audit's progress, and at the target the audit proves the log extends the saved state's current head and requires the counted seals below the smaller of the two heads (and the whole state when they match) to agree with the saved state's. A disagreement, a fork or a scan alarm latches at once. Audit alerts page on an unreadable or undecodable audit state (skipping the step or restarting the cycle), on the **stall timer** (no step has made progress for `audit.stall_alert_hours`, once a cycle has saved progress), and on the **cycle budget** (a cycle has run longer than `max(audit.alert_after_hours, CYCLE_BUDGET_FACTOR × expected)` hours, `expected` being the steps its target needs at least times the trigger interval, rounded up to an hour), which grows with the log so a large log never pages for its size alone.

#### m3. Clarify what `check-mirror` reports on a planted genuine unsealed checkpoint (`SPEC.md:199`, `SPEC.md:592`)

- **Problem:** Lines 199 and 592 are literally accurate (`rpl-publisher check-mirror` reports a mirrored checkpoint that "covers no counted seal record", matching `crates/rpl-publisher/src/seal.rs:1022`: `!scan.counted().iter().any(|c| c.leaf_index() < size)`), and rightly avoid claiming that `check-mirror` catches every planted unsealed checkpoint. Still, "covers no counted seal record" is easy to misread as "covers no *new* counted seal record". Once the log has even one earlier counted seal record, a planted genuine log-signed checkpoint at a larger size still covers that earlier seal record and passes `check-mirror` (it remains harmless: genuine log history, no seal time, and the publisher's next run still seals the unsealed entries).
- **Replacement for `SPEC.md:199` (second sentence):**
  > It can mirror a genuine log-signed checkpoint that was never sealed (from the log's served checkpoint): that is genuine log history, which the seal scan (§7.2) never counts as a seal (and the publisher's next run still seals the unsealed entries); `rpl-publisher check-mirror` reports a mirrored checkpoint only if it covers no counted seal record at all (so once an earlier seal exists, a later unsealed checkpoint passes `check-mirror`).
- **Replacement for `SPEC.md:592` (last sentence):**
  > A mirror commit that adds a genuine log-signed checkpoint that was never sealed passes the Worker's history check (§7.3); `rpl-publisher check-mirror` reports one only if it covers no counted seal record at all (once an earlier seal exists, a later unsealed checkpoint passes `check-mirror`, gives no seal time, and is sealed past on the next run).

#### m4. Note `rpl-ops resign-checkpoint`'s timestamp-authority-phase scope (`SPEC.md:591`)

- **Problem:** `crates/rpl-ops/src/resign.rs:19-21` documents that `resign-checkpoint` opens the stored checkpoint under `WitnessPolicy::from_genesis`, so it refuses in the witnessed phase (where `P_k_wit ≥ 1` and the sequencer's own R2 checkpoint carries no witness cosignatures). Mentioning this keeps §21's failover-stall residual faithful to the code.
- **Replacement for `SPEC.md:591` (parenthetical on `rpl-ops resign-checkpoint`):**
  > (`rpl-ops resign-checkpoint`, which refuses any change to the checkpoint text, so it can't equivocate; timestamp-authority phase only, since it opens the note under the genesis policy)

#### m5. Consistent inline `*the orchestrator's reading*` marks in §7.1 and §7.2 (`SPEC.md:175`, `SPEC.md:176`, `SPEC.md:184`)

- **Problem:** §7.3 (line 196) and §7.8 (line 243) mark unconfirmed readings inline as `*the orchestrator's reading*`, whereas §7.1 (line 175 for D62 and the tile-auth fix; line 176 for `Failover (D63)` immediately following the CTO's D65 key-ceremony sentence) and §7.2 (line 184 for D62 and D66) omit the inline mark. Adding inline marks keeps attribution unambiguous in body text, especially on line 176 directly after D65.
- **Replacement for `SPEC.md:175`:**
  > `(or resumed from the publisher's own saved scan state, with the same verdicts, D62, *the orchestrator's reading*)`
  and at the end of the tile-auth sentence:
  > `(only tiles authenticated against the newer checkpoint that show another root at the older size are; \`rpl-tlog\` 0.4.3, \`rpl-publisher\` 0.1.1, *the orchestrator's reading*)`
- **Replacement for `SPEC.md:176`:**
  > `**Failover (D63, *the orchestrator's reading*):**`
- **Replacement for `SPEC.md:184`:**
  > `verify under their issuing-CA pins (D66, *the orchestrator's reading*: a CA carried in the token directly issues its signing certificate, under the rule of §7.8)`
  and:
  > `A scan may instead resume from saved progress (D62, *the orchestrator's reading*):`

---

### Nit

#### n1. §7.5 hard-bounds list cites D56 without D66 (`SPEC.md:217`, `SPEC.md:884`)

- **Problem:** `SPEC.md:217` says `the D55 and D56 uniqueness invariants`, whereas §7.2 (`SPEC.md:184`) was updated to `D55 ..., D56 and D66`.
- **Replacement for `SPEC.md:217`:**
  > `the D55, D56 and D66 uniqueness invariants`
- **Replacement for `SPEC.md:884` (`Where` column):**
  > `Header, §6 (\`A-tsa\`), §7.1, §7.2, §7.5, §7.8, §22, Appendix A, Appendix G`

#### n2. Header review-round range stops at v0.3.7 (`SPEC.md:19`)

- **Problem:** `SPEC.md:19` reads `v0.3.2–v0.3.7 had review and confirmation rounds (docs/reviews/spec-v0.3.2/ through docs/reviews/spec-v0.3.7/)`. Update to `v0.3.8` once this review round is archived.
- **Replacement for `SPEC.md:19`:**
  > `and v0.3.2–v0.3.8 had review and confirmation rounds (\`docs/reviews/spec-v0.3.2/\` through \`docs/reviews/spec-v0.3.8/\`). Appendices B–K map each round's changes.`

#### n3. Appendix K D64 rows omit `Header` in `Where` (`SPEC.md:878-880`)

- **Problem:** Header line 5 summarizes D64's history proof, authenticated state, and rolling audit, but none of Appendix K's D64 rows (lines 878–881) lists `Header` in its `Where` column.
- **Replacement for `SPEC.md:878-880` (`Where` column):**
  Prepend `Header, ` to the `Where` column of lines 878, 879, and 880.

#### n4. Crate versions in §7.1 Import bullet after `rust/ca-pins` merges (`SPEC.md:180`), and D66 token-verification wording in `audit.max_seal_records` (`SPEC.md:686`)

- **Problem:**
  1. `SPEC.md:180` lists `rpl-tlog` 0.6.0, `rpl-tsa` 0.1.2, and `rpl-ops` 0.2.0 for D66, while leaving `rpl-log-worker` at `v0.4.0` and `rpl-publisher` at `v0.2.1`. Because `rust/ca-pins` also bumps `rpl-log-worker` (`0.4.1`) and `rpl-publisher` (`0.2.2`) to depend on `rpl-tlog` 0.6.0 and pass `tsa_pin_kind()` when fetching tokens (`review/capin-report.md:20,22`), align those two versions with the merged `rust/ca-pins` branch before merging this PR.
  2. `SPEC.md:686` (`audit.max_seal_records`) says `each record costs a composite signature and up to six RSA or ECDSA token verifications`. Under D66 each token verifies both the CMS signature and the leaf certificate's signature under its issuing CA, and the upper bound is `|P_tsa_list|` (six under D61).
- **Replacement for `SPEC.md:180` (once `rust/ca-pins` merges with `0.4.1` / `0.2.2`):**
  Update `crates/rpl-log-worker` `v0.4.0` → `v0.4.1` and `crates/rpl-publisher` `v0.2.1` → `v0.2.2` (or whatever final versions `rust/ca-pins` lands).
- **Replacement for `SPEC.md:686` (clause):**
  > `each record costs a composite signature and up to |P_tsa_list| (six under D61) token verifications (each verifying the token and its issuing-CA signature, D66), so this bounds a step's CPU.`

---

## Checklist Verification

1. **Attribution:** The CTO is credited only with D65 (origin `rpl.stationhouse.ai/log`, key ceremony) and D66's ruling ("follow accepted best practice"). Header line 5 and Appendix K cover every orchestrator reading and list all five highlighted confirmation items (`To confirm`). Flagged M2 (CTO-attributed rows D56, D59, `P_tsa_list`, Appendix G carrying unconfirmed readings without marks) and m5 (inline marks in §7.1–§7.2).
2. **Faithfulness to `origin/main` (`c416c33`) for D62–D64:** Checked `crates/rpl-tlog/src/scan_state.rs`, `crates/rpl-tlog/src/seal.rs`, `crates/rpl-publisher/src/{seal,scan_state,audit,worker_state,file_state}.rs` and `src/bin/rpl-publisher.rs`, `crates/rpl-log-worker/{README.md,build.rs,src/signer.rs,src/cleaner_do.rs}`, `crates/rpl-ops/src/resign.rs`, and `crates/rpl-publisher-worker/{README.md,config.dev.json,wrangler.jsonc,src/github.rs,src/run.rs,src/config.rs}`. `verify_tip`'s allowlist/walk/opening, atomic commit with CAS, `rpl-seal-scan-state/v1` fields and resume checks, tile-auth read-fault handling, and multi-key failover match the code. Flagged M1 (replay/deletion liveness impact), m2 (unreadable/undecodable state and audit comparison/alert nuances), m3 (`check-mirror` reporting scope on planted unsealed checkpoints), and m4 (`resign-checkpoint` phase scope).
3. **D66 soundness and completeness:** Checked against `review/capin-report.md` and `review/CAPIN-REVIEW.md`. One-level direct issuance from the token's own bag, offline verification, leaf-profile and not-a-CA checks on unique `S` only (CVE-2026-39984), issuer checks including the issuer-EKU rule (`id-kp-timeStamping` or `anyExtendedKeyUsage` when present) and allowlisted algorithms with `S.signatureAlgorithm == S.tbsCertificate.signature`, format 2 superseded but still decoded, `policy_digest` binding pin kind, and the re-measured budget (37,041 token bytes, 54,359-byte record with 128-byte origin, under 65,535) are all accurately captured, subject to m1 (`iff` and `AmbiguousAuthority` ordering).
4. **Residuals (§21):** Failover stall, saved-state trust and unauthenticated latch/counter, genuine unsealed checkpoint in the mirror, and compromised issuing-CA blast radius are all present and candid, subject to M1 (replay/deletion liveness), m3 (`check-mirror` clarity), and m4 (`resign-checkpoint` phase scope).
5. **Consistency:** Verified all Appendix A arithmetic and bounds (`32` commits ≈ 5 h; `4096` entries = 16 bundles ≈ 590k/day; `64` records ≈ 9k records / 18k entries per day; `6 h` = 36 steps; `CYCLE_BUDGET_FACTOR` 2 and 168 h ≈ 64k seals; `alert_after_failures` 3 ≈ half of `P_mmd`; `MIN_STATE_KEY_LEN` 32 bytes). Verified no stale "one-key limit" or stale "format 2" statements remain as present fact. Flagged n1, n2, n3, n4.
6. **Public-repo hygiene:** Confirmed zero local paths, private project/person names, email addresses, key IDs, or genesis pins in `SPEC.md`.
