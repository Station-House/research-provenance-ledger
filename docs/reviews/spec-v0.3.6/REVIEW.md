# Review: SPEC v0.3.6 (`spec/v0.3.6`, `f812625`)

**Verdict: Request changes.**

0 blockers, 2 majors, 3 minors, 1 nit.

**Summary of checks:**
- **Attribution:** Clean. D60 is never attributed to the CTO — both the header (line 5) and §22 (line 641) mark it *the orchestrator's reading*, to be confirmed by the CTO. (One nit below suggests also marking its first inline citation in §7.2, matching D59.)
- **Soundness:** Sound. A seal nudge (`rpl-seal-nudge/v1\n<floor>\n`) does not start with `rpl-seal-record/` and carries no kind-3 signature, so `SealScanner::observe` returns `NotASealRecord` unconditionally: a nudge can never raise any D59 alarm, count as a seal, or move the floor. Because the seal-floor rule keeps no exception, even in the stale-read race where the "lost" seal record was actually sequenced, a nudge appends one ordinary entry after it and the next seal is strictly larger — no duplicate or non-increasing seal record is possible. Treating a nudge as an ordinary entry at the tlog/publisher layer (so the publisher seals it rather than skipping it, even after a crash between nudge and seal) while record readers skip it at the §9 layer is consistent.
- **Code fidelity (against `origin/main`, PR #17):** Two major gaps against `crates/rpl-log-worker/src/seal.rs` and `crates/rpl-publisher/src/seal.rs`:
  1. §7.2 and §22 omit `Sealer::nudge`'s refusal of an unset floor (`floor = 0`) and an empty log (`size = 0`), say `"serialised with seal requests"` instead of `SealGate`'s non-queuing refusal and detached pool latch, and scope the `rpl-seal-nudge/` refusal to `"ordinary submissions"` rather than every non-nudge append path (**M1**).
  2. §7.1's description of `seal_once` / `Run::recover` omits the safety check proving the re-read checkpoint extends `S` *before* posting any nudge (`N4`), omits the already-grown recovery path (sealing in the same run without nudging), and omits the no-alarms requirement before mirroring (**M2**).
  3. §7.3's mirror head-copy rule says `"matches"` rather than `"byte-identical"` and omits both idle-run repair (`M2`) and the empty-mirror foreign-copy alarm (`N3`) (**m1**).
- **Consistency, §6, §20, §21, Appendix A, staleness:**
  - **§6 (`A-mirror`) & §20:** Consistent; no changes needed. D60 adds no new signature kind, timestamp source, or formal obligation.
  - **§21 (residuals):** No new or altered residual is needed. `/seal/nudge` grants an adversarial operator no power beyond appending an ordinary entry (which a sequencer can already do), linear scanning is already covered under D59, and operator-hosted mirror rewriting (where an operator could edit both `checkpoints/` and `checkpoint`) is already covered under D49.
  - **Appendix A & §7.4–§7.8:** Consistent; publisher poll/timeout/concurrency bounds are deployment options, not `ParamChange` parameters, and same-run recovery keeps `P_seal_max < P_mmd` sufficient without requiring `2·P_seal_max < P_mmd`.
  - **Staleness & terminology:** Header (lines 5, 15) and §7.1 (line 176) omit `crates/rpl-tlog` 0.4.2 (`tlog-api-v0.4.2`) and `v0.3.5`'s review directory (`docs/reviews/spec-v0.3.5/`) (**m2**); §9 (line 283) uses `"record replayers"`, colliding with the defined §3/§12 `Replayer` actor (**m3**).

---

## Blockers

None.

---

## Majors

### M1. §7.2 and §22 misstate `Sealer::nudge`'s preconditions, gate semantics, and prefix-refusal scope

**Lines:** `SPEC.md` §7.2 (line 180), §22 D60 (line 641), Appendix I (line 817).

**Problem:**
1. **Unset floor and empty log omitted (`crates/rpl-log-worker/src/seal.rs:400-417`):** §7.2 says `"the sequencer appends it only while the log's size is at most its floor"` and §22 says `"appended only while the log's size is at most the seal floor"`. Literally read, that permits nudging when no floor has been set (`floor = 0`) and the log is empty (`size = 0`), emitting `rpl-seal-nudge/v1\n0\n`. In code, `Sealer::nudge` explicitly refuses (`409`) an unset floor (`current == 0`), an empty log (`head.size == 0`) or a log with no checkpoint, as well as `head.size > current` (and refuses outside the timestamp-authority phase with `404` or over `max_entry_size` with `413`). It appends a nudge only when a seal floor is set (`floor ≥ 1`) and `0 < size ≤ floor`, with `<floor>` in canonical unsigned decimal without leading zeros.
2. **Non-queuing gate and pool latch (`seal.rs:234-252, 387, 429-432`):** §7.2 says `"serialised with seal requests"`, which reads as queuing and omits the pool latch (the exact looseness fixed for `/seal` in v0.3.5). In code, `/seal/nudge` shares `SealGate` and its detached pool latch with `/seal`: either request is **refused (`409`), not queued**, while another seal or nudge is in flight or waiting unsequenced in the pool (even if the submitting request has gone), guaranteeing at most one seal record or nudge per pool. The preceding D59 sentence in §7.2 (`"The sequencer admits one seal request at a time..."`) is also now slightly stale because `SealGate` gates both seal and nudge requests.
3. **Header status and prefix-refusal scope (`frontend.rs:277-282, 405-410`, `seal.rs:200-210`):**
   - §7.2 says `"A floor refusal carries the response header rpl-seal-floor: <floor>, and no other refusal does"` without noting it is a `409` with `<floor>` in decimal (distinguishing it from `SealGate`'s `409`s).
   - §7.2 says `"Ordinary submissions beginning with rpl-seal-nudge/ are refused"` (and Appendix I repeats `"refused from ordinary submissions"`), whereas §9 says `"Only the operator's seal and nudge requests can append the last two"` and D59 uses `"every append path other than ..."`. Matching D59's phrasing keeps §7.2, §9, and Appendix I consistent.

**Exact replacement wording:**

- **§7.2 (line 180)** — replace:
  > ``The sequencer admits one seal request at a time (a request is refused, not queued, while another is in flight or an earlier seal record waits unsequenced, even if the request that submitted it has gone) and keeps a **seal floor**, the size of the last seal record it accepted, in durable state. It writes the floor before the record can be sequenced and refuses any seal request with `size(S) ≤` the floor. A crash or failed append after the floor moves loses that seal and the operator takes a later one: a missing seal only delays, while two records with non-increasing sizes would be evidence of misbehaviour. The floor rule has no exception (D60). A floor refusal carries the response header `rpl-seal-floor: <floor>`, and no other refusal does. If the log then stays at or below the floor, the operator may append one **seal nudge**, the entry `rpl-seal-nudge/v1\n<floor>\n`, through an operator-only request: the sequencer appends it only while the log's size is at most its floor, serialised with seal requests, and otherwise refuses. A seal nudge is an ordinary entry: it is not a seal record, carries no signature, never counts, raises no alarm and moves no floor, and it is sealed like any other entry. Ordinary submissions beginning with `rpl-seal-nudge/` are refused, so every nudge is the operator's. If the record thought lost was in fact sequenced (a stale read of the log's size), the nudge only adds one ordinary entry after it, and sizes still strictly increase.``

  with:
  > ``The sequencer admits one seal or nudge request at a time (a request is refused, not queued, while another seal or nudge is in flight or waiting unsequenced, even if the request that submitted it has gone) and keeps a **seal floor**, the size of the last seal record it accepted, in durable state. It writes the floor before the record can be sequenced and refuses any seal request with `size(S) ≤` the floor. A crash or failed append after the floor moves loses that seal and the operator takes a later one: a missing seal only delays, while two records with non-increasing sizes would be evidence of misbehaviour. The floor rule has no exception (D60, *the orchestrator's reading*). A floor refusal is a `409` carrying the response header `rpl-seal-floor: <floor>` (unsigned decimal without leading zeros), and no other refusal does. If the log then stays at or below the floor, the operator may append one **seal nudge**, the entry `rpl-seal-nudge/v1\n<floor>\n` (unsigned decimal without leading zeros, timestamp-authority phase only, at most `max_entry_size` bytes), through an operator-only request: the sequencer appends it only when a seal floor is set (`floor ≥ 1`) and the log has a non-empty checkpoint with `0 < size ≤ floor` (refusing an unset floor, an empty or uncheckpointed log, or `size > floor` with `409`), sharing the seal gate and detached pool latch (at most one seal record or nudge per pool). A seal nudge is an ordinary entry: it is not a seal record, carries no signature, never counts, raises no alarm and moves no floor, and it is sealed like any other entry. Every append path other than the operator's nudge request refuses entries beginning with `rpl-seal-nudge/`, so every nudge is the operator's. If the record thought lost was in fact sequenced (a stale read of the log's size), the nudge only adds one ordinary entry after it, and sizes still strictly increase.``

- **§22 (D60, line 641)** — combined replacement with **m1** below.
- **Appendix I (line 817)** — combined replacement with **n1** below.

---

### M2. §7.1's publisher recovery and mirroring rules omit the extend-before-nudge check, the already-grown path, and the no-alarms gate

**Lines:** `SPEC.md` §7.1 (line 171), Appendix I (line 818).

**Problem:**
§7.1 (line 171) states:
> The publisher mirrors a checkpoint only if it extends the mirror's head and a scan from the genesis counts the seal record (§7.2); after an interruption it catches the mirror up on its next run. If a seal is refused because `size(S)` is at or below the sequencer's seal floor (a `409` carrying `rpl-seal-floor: <floor>`) and the log hasn't grown past the floor, the publisher posts one seal nudge (§7.2, D60), waits (bounded) for a checkpoint past the floor that extends `S` and the mirror's head, and completes the seal and the mirror in the same run, at most once per run: only `P_seal_max < P_mmd` is required, so waiting a further `P_seal` could pass the entries' merge deadlines.

Three deviations from `crates/rpl-publisher/src/seal.rs` (`seal_once`, `attempt`, `recover`, `verify_sealed`):
1. **Extend-before-nudge safety check (`seal.rs:419-424`):** Before deciding whether to nudge, `Run::recover` re-reads `GET /checkpoint` and proves that it extends the refused `S`. If the log rolled back or forked, recovery stops with a safety error and sends **no** nudge.
2. **Already-grown path (`seal.rs:425-430`):** Because `"and the log hasn't grown past the floor"` is placed inside the `If` condition, the text implies same-run recovery happens only when a nudge is posted. In code, on any `409` carrying `rpl-seal-floor: <floor>` with `size(S) ≤ floor`, if the re-read checkpoint is already past `floor`, the publisher skips the nudge and still seals that larger checkpoint in the same run; otherwise it posts **one** nudge (tolerating `409` if the log grew meanwhile or the gate was busy) and polls (bounded) for a checkpoint past `floor`. Either way, recovery runs **at most once per run** (a second floor refusal stops the run).
3. **No alarms and exact-record verification before mirroring (`seal.rs:316-330, 466-495`):** The publisher mirrors a checkpoint only if a contiguous scan from the genesis raises **no alarm** (not merely that the seal record counts), and for a new seal that the mirrored checkpoint extends both the mirror's head and `S` and the counted record at the receipt's index matches `S` and the tokens sent.

**Exact replacement wording:**

- **§7.1 (line 171)** — replace:
  > ``The publisher mirrors a checkpoint only if it extends the mirror's head and a scan from the genesis counts the seal record (§7.2); after an interruption it catches the mirror up on its next run. If a seal is refused because `size(S)` is at or below the sequencer's seal floor (a `409` carrying `rpl-seal-floor: <floor>`) and the log hasn't grown past the floor, the publisher posts one seal nudge (§7.2, D60), waits (bounded) for a checkpoint past the floor that extends `S` and the mirror's head, and completes the seal and the mirror in the same run, at most once per run: only `P_seal_max < P_mmd` is required, so waiting a further `P_seal` could pass the entries' merge deadlines.``

  with:
  > ``The publisher mirrors a checkpoint only if it extends the mirror's head (and `S`, for a new seal) and a contiguous scan from the genesis raises no alarm and counts the seal record (§7.2; for a new seal, matching `S` and the tokens sent); after an interruption it catches the mirror up on its next run. If a seal is refused at the sequencer's seal floor (a `409` carrying `rpl-seal-floor: <floor>` with `size(S) ≤ floor`), the publisher re-reads the log's checkpoint and first proves it extends `S` (stopping on a rollback or fork without nudging); if the log is still at or below the floor, it posts one seal nudge (§7.2, D60) and waits (bounded) for a checkpoint past the floor; either way it verifies that the new checkpoint extends `S` and the mirror's head, fetches fresh tokens, and completes the seal and the mirror in the same run, at most once per run (a second floor refusal stops the run): only `P_seal_max < P_mmd` is required, so waiting a further `P_seal` could pass the entries' merge deadlines.``

- **Appendix I (line 818)** — combined replacement with **n1** below.

---

## Minors

### m1. §7.3 head-copy rules should state byte-identity for stale vs. foreign copies, idle-run repair, and the empty-mirror alarm

**Lines:** `SPEC.md` §7.3 (line 189), §22 D60 (line 641), Appendix I (line 819).

**Problem:**
§7.3 (line 189) states:
> A mirror whose readers see a separate copy of its head (a `checkpoint` or "latest" object beside the immutable per-size checkpoints) keeps it byte-identical to the largest mirrored checkpoint. The publisher repairs a missing or stale copy on its next run; a copy that matches no mirrored checkpoint is a safety alarm, and is never overwritten (D60).

Compared against `crates/rpl-publisher/src/dir_mirror.rs:20-27, 285-305, 401-456`, `mirror.rs:24-31`, and `seal.rs:233-245, 522-556`:
1. `"a copy that matches no mirrored checkpoint"` (and `"matches"` in §22 and Appendix I) can be misread as matching checkpoint text (`origin`, `size`, `root`), whereas the code requires **byte-identity**: even a re-signed copy of an existing checkpoint is `ForeignHeadCopy` / `BadHeadCopy`, and only a **missing** copy or one **byte-identical to an earlier mirrored checkpoint** is stale (what an interrupted publish can leave) and repaired.
2. Two concrete rules from the implementation are omitted: the largest immutable checkpoint is authoritative, repair runs on the next run **even when the log is idle**, and **any head copy present on an empty mirror** (no immutable checkpoints) is also a foreign-copy safety alarm, never overwritten.

**Exact replacement wording:**

- **§7.3 (line 189)** — replace the entire line with:
  > ``- A mirror whose readers see a separate copy of its head (a `checkpoint` or "latest" object beside the immutable per-size checkpoints) treats the largest immutable checkpoint as authoritative and keeps the copy byte-identical to it. After an interrupted publish, the publisher repairs a missing or stale copy (one byte-identical to an earlier mirrored checkpoint) on its next run, even when idle; any copy byte-identical to no mirrored checkpoint (including any copy on an empty mirror) is a safety alarm and is never overwritten (D60).``

- **§22 (D60, line 641)** — replace the row with (combining **M1** and **m1**):
  > ``| D60 | A lost seal on an idle log is recovered by a **seal nudge**: an operator-only ordinary entry `rpl-seal-nudge/v1\n<floor>\n`, appended only when a seal floor is set (`floor ≥ 1`) and `0 < size ≤ floor` (refusing `rpl-seal-nudge/` on every other append path), after which the publisher seals past it in the same run (at most once per run). The seal-floor rule keeps no exception. A mirror's separate head copy is kept byte-identical to its largest immutable checkpoint; a foreign copy (byte-identical to no mirrored checkpoint, or present on an empty mirror) is a safety alarm and is never overwritten | *the orchestrator's reading* (2026-12-10), from building the seal publisher, following Neon's recommendation. Accepting a seal at `size(S) = floor` when no record there counts was rejected: under a stale read of the log's size it appends a duplicate record, a D59 misbehaviour proof. To be confirmed by the CTO |``

---

### m2. Stale crate version (`crates/rpl-tlog` 0.4.2) and review-rounds list (`v0.3.5`)

**Lines:** `SPEC.md` Header (lines 5, 15), §7.1 (line 176), §7.2 (line 180).

**Problem:**
1. On `origin/main` (PR #17), `crates/rpl-tlog` is **0.4.2** (tag `tlog-api-v0.4.2`), adding the normative seal-nudge format (`rpl-seal-nudge/v1`), helpers (`seal_nudge_entry`, `is_seal_nudge`), and API constants (`SEAL_FLOOR_HEADER`, `SEAL_NUDGE_PATH`). Header line 5 lists only `crates/rpl-publisher` 0.1.0 and `crates/rpl-log-worker` 0.3.0; §7.1 line 176 still stops `crates/rpl-tlog` at `v0.4.1`; and §7.2's normative layout pointer names only the seal record's layout in `crates/rpl-tlog` (`seal.rs`).
2. Header line 15 updated `"Appendices B–H"` to `"Appendices B–I"`, but left the review list at `v0.3.2, v0.3.3 and v0.3.4`, omitting `v0.3.5` (`docs/reviews/spec-v0.3.5/`), which has both `REVIEW.md` and `CONFIRM.md` in the repository.

**Exact replacement wording:**

- **Header (line 5)** — combined replacement with **n1** below.
- **Header (line 15)** — replace:
  > ``and v0.3.2, v0.3.3 and v0.3.4 had review and confirmation rounds (`docs/reviews/spec-v0.3.2/`, `docs/reviews/spec-v0.3.3/`, `docs/reviews/spec-v0.3.4/`). Appendices B–I map each round's changes.``

  with:
  > ``and v0.3.2–v0.3.5 had review and confirmation rounds (`docs/reviews/spec-v0.3.2/` through `docs/reviews/spec-v0.3.5/`). Appendices B–I map each round's changes.``

- **§7.1 (line 176)** — replace:
  > ``seal records and scanning (D57, D59) in v0.4.1); RFC 3161 token verification is `crates/rpl-tsa` v0.1.0;``

  with:
  > ``seal records and scanning (D57, D59) in v0.4.1, seal nudge and floor-header names (D60) in v0.4.2); RFC 3161 token verification is `crates/rpl-tsa` v0.1.0;``

- **§7.2 (line 180)** — replace:
  > ``The seal record's byte layout is specified normatively in `crates/rpl-tlog` (`seal.rs`, with a pinned test vector; seal records are *the orchestrator's reading* of D57, confirmed in outline by the CTO, 2026-12-10).``

  with:
  > ``The seal record's and seal nudge's byte layouts are specified normatively in `crates/rpl-tlog` (`seal.rs`, with a pinned seal-record test vector; seal records are *the orchestrator's reading* of D57, confirmed in outline by the CTO, 2026-12-10).``

---

### m3. §9's `"record replayers"` collides with the defined `Replayer` actor (§3, §12)

**Line:** `SPEC.md` §9 (line 283).

**Problem:**
Line 283 writes `**Log-level entries (not records; record replayers skip them):**`. Everywhere else in `SPEC.md` (§3, §4.1, §7.6, §11, §12, O5, Appendix A), **Replayer** is the defined protocol actor that re-executes sampled work (§12). Using `"record replayers"` here for log/record-layer readers overloads that term; `"record readers"` avoids the collision and matches §3 (`Reader`) and `crates/rpl-tlog/src/seal.rs:154`.

**Exact replacement wording:**

- **§9 (line 283)** — replace the entire line with:
  > ``- **Log-level entries (not records; record readers skip them):** the genesis (entry 0, §7.8), seal records (`rpl-seal-record/v1`, §7.2, D57, D59) and seal nudges (`rpl-seal-nudge/v1`, §7.2, D60). Only the operator's seal and nudge requests can append the last two.``

---

## Nits

### n1. Align Header summary and Appendix I cross-references with all three parts of D60

**Lines:** `SPEC.md` Header (line 5), Appendix I (lines 817–819).

**Problem:**
1. Header line 5 summarises the seal nudge but omits both `crates/rpl-tlog` 0.4.2 (**m2**) and the mirror head-copy rule (the second half of D60).
2. In Appendix I, the `Where` column omits `§7.1` from row 1 (`rpl-seal-floor` and the nudge are described there), omits `Header, §22` from row 2, and omits `§22` (and `Header`, once added) from row 3.

**Exact replacement wording:**

- **Header (line 5)** — replace the entire line with:
  > ``**v0.3.6** (D60, Appendix I) comes from building the seal publisher (`crates/rpl-publisher` 0.1.0, `crates/rpl-log-worker` 0.3.0, `crates/rpl-tlog` 0.4.2). If a seal record is lost after the sequencer's floor moved and the log then goes idle, every seal is refused and receipted entries would pass `P_mmd` unsealed. The floor rule stays strict; instead the operator appends one **seal nudge**, an ordinary entry, and seals past it in the same run. A mirror's separate head copy is kept byte-identical to its largest immutable checkpoint, and a foreign copy is a safety alarm (D60, *the orchestrator's reading*, to be confirmed by the CTO).``

- **Appendix I (lines 817–819)** — replace all three rows with:
  > ``| The seal-floor rule keeps no exception; a floor refusal is a `409` carrying `rpl-seal-floor`; a lost seal on an idle log is recovered by one operator-only seal nudge (`0 < size ≤ floor`, `floor ≥ 1`, sharing the seal gate and pool latch; an ordinary entry, refused on every other append path) | Header, §7.1, §7.2, §9, §22 | D60 |``
  > ``| The publisher mirrors only a checkpoint that extends the mirror's head (and `S`, for a new seal) and passes a clean scan from the genesis counting the seal record; it catches the mirror up after an interruption and recovers a floor-refused seal in the same run (proving extension before nudging, at most once per run) | Header, §7.1, §22 | D60 |``
  > ``| A mirror's separate head copy is kept byte-identical to its largest immutable checkpoint (repaired on the next run, even when idle); a foreign copy (including any copy on an empty mirror) is a safety alarm and is never overwritten | Header, §7.3, §22 | D60 |``
