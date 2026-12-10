# Review: SPEC v0.3.5 (`spec/v0.3.5`, `7bb4fae`)

**Verdict: Request changes.**

0 blockers, 5 majors, 4 minors, 3 nits.

**Summary of checks:**
- **Attribution:** Clean. D59 is never attributed to the CTO — the header (line 5) and §22 (line 636) explicitly mark it *the orchestrator's reading*, to be confirmed by the CTO, and O23's lower-middle median remains marked *the orchestrator's reading*. (One nit below suggests also marking D59's first inline citation in §7.2.)
- **Code fidelity & staleness:** The core design matches `origin/rust/seal-records` (`crates/rpl-tlog` 0.4.1, `crates/rpl-log-worker` 0.2.0) and `lean/ProvenanceLedger/Time.lean`, including all nine `SealAlarm` variants, the non-alarm on a token shortfall, the durable floor + detached pool latch, and `O23_ckpt`/`O23_late`. However, leftover v0.3.4 sentences in §7.2 and §7.3 directly contradict D59's strict counting and contiguous full-log scan (**M1**), §7.2's validity definition omits `DuplicateToken` and `TokenHashMismatch` (**M2**), §7.2 contradicts itself in the same paragraph on whether removing a compromised pin invalidates historical seals (**M4**), and §7.1 still lists seal records as future work (**m2**).
- **Soundness of the framing argument:** Incomplete in two respects (**M3**): replay alarms (`DuplicateSize`, `NonIncreasing`) depend on the prefix refusal just as much as defects outside the signed note do, and the refusal must cover *every* non-seal append path (not only "ordinary submissions"), with entry 0 (the genesis) accounted for explicitly.
- **Consistency & clarity:** Adding `max_entry_size` to Appendix A collides with §7.5's rule that every Appendix A parameter requires custodian cosignatures and cites §7.2 where `max_entry_size` is never named (**M5**); §7.2's entry-budget prose makes `54.4 KB` look like the tokens' size rather than the full record's (**m1**); and §21 should note the TSA phase's linear full-log scan cost (**m4**).

---

## Blockers

None.

---

## Majors

### M1. Stale v0.3.4 counting and scanning rules in §7.2 and §7.3 contradict D59 and `SealScanner`

**Lines:** `SPEC.md` §7.2 (line 178), §7.3 (line 187), Appendix H (line 804).

**Problem:**
1. **§7.2 (line 178)** still states:
   > **`S` is a seal exactly when the log holds a valid seal record for it. Scanning valid seal records in log order, the first for a size is the one that counts, and each must name a size strictly larger than every earlier valid seal record's** (a later record for the same or a smaller size is ignored and raises an alarm).

   This contradicts both D59 (four sentences later in the same paragraph) and `crates/rpl-tlog/src/seal.rs`:
   - **`S` is a seal only when its record *counts*** (`seal.rs:35`), not merely when the log holds a valid seal record for it: a valid record whose size is `≤` an earlier counted size does not count (and gives no times).
   - **"Scanning valid seal records in log order"** contradicts D59's mandatory scan of **every entry from index 0 (the genesis) in log order**, authenticating every leaf against a mirrored checkpoint and inspecting every seal-record-prefixed entry (including invalid/defective kind-3 records, which raise alarms).
   - **"(a later record for the same or a smaller size is ignored and raises an alarm)"** is both redundant with the structural-defect list in the very next sentence and misleading under "valid seal records": in `SealScanner::judge` (`seal.rs:1538-1567`), `size <= self.floor` is checked *before* `record.attest`, so any structurally sound kind-3 record with `size(S) ≤` the floor raises `DuplicateSize` or `NonIncreasing` even if its tokens fall short of `P_k_tsa`.
2. **§7.3 (line 187)** has two stale phrases:
   - `"scanning seal records in log order against a mirrored checkpoint"` omits scanning and authenticating **every entry from index 0 (the genesis)** (scanning only seal records without authenticating intervening leaves allows hiding an earlier seal record).
   - `"which in the timestamp-authority phase means no new valid seal record, D57"` contradicts D59: a valid duplicate or smaller-size record does not count and produces no new seal. It must be `"no new counted seal record"`.
3. **Appendix H (line 804)** repeats `"relying parties scan seal records in log order"`.

**Exact replacement wording:**

- **§7.2 (line 178)** — replace:
  > ``**`S` is a seal exactly when the log holds a valid seal record for it. Scanning valid seal records in log order, the first for a size is the one that counts, and each must name a size strictly larger than every earlier valid seal record's** (a later record for the same or a smaller size is ignored and raises an alarm).``

  with:
  > ``**`S` is a seal exactly when its record counts** (D59): scanning every entry from index 0 (verified as the log's pinned genesis, §7.8) in log order with no gaps, each authenticated against a mirrored checkpoint, a valid seal record counts iff its size is strictly larger than every earlier counted record's (so at most one record — the first valid one — counts for any size).``

- **§7.3 (line 187)** — replace the entire line with:
  > `- The verifier CLI checks consistency proofs, pins the last mirror head it saw, never treats an unattested batch checkpoint as verified on its own, and treats a served checkpoint as unverified until a mirrored **seal** equal to or extending it is checked against the mirror (in the timestamp-authority phase: scanning every entry from index 0, verified as the genesis, in log order with no gaps against a mirrored checkpoint, a seal record that counts whose sealed checkpoint `S` equals or extends the served one, §7.2; entries past `size(S)` are covered by the mirror but not sealed by `S`), alarming if a served checkpoint stays uncovered (or the mirror produces no new seal, which in the timestamp-authority phase means no new counted seal record, D57, D59) past `P_seal + P_mmd`.`

- **Appendix H (line 804)** — replace the row with:
  > `| Only the counted record gives a seal's times; relying parties scan every entry contiguously from index 0 (the genesis), each authenticated against a mirrored checkpoint | Header, §7.2, §7.3, §21, §22 | D59 |`

---

### M2. §7.2's seal-record validity definition omits well-formedness, origin, pairwise distinct tokens, and token-hash matching

**Line:** `SPEC.md` §7.2 (line 178).

**Problem:**
Line 178 defines validity as:
> A seal record at index `i` is valid if its kind-3 signature verifies, `0 < size(S) ≤ i`, `S` is consistent with the log (O27: its root is the log's root at its size), it carries at most `|P_tsa_list|` tokens, and at least `P_k_tsa` distinct authorities verify under their pins, taking the first valid token per authority by name (`crates/rpl-tsa`; invalid tokens and further tokens from an already-counted authority are ignored).

This omits three checks enforced by `SealRecord::from_bytes`, `SealRecord::verify` (`seal.rs:844-868, 936-944, 1004-1022`), and `SealScanner::judge` (`seal.rs:1482-1537`) — and listed as structural defects two sentences later in §7.2:
1. the record and signed note are well-formed and `S` names the log's origin;
2. the tokens' SHA-256 hashes are pairwise distinct (`DuplicateToken`);
3. each carried token's SHA-256 matches the hash its signed note lists (`TokenHashMismatch`).

As written, a record with a duplicate token or a tampered carried token (whose other tokens still cover `P_k_tsa` authorities) satisfies the validity sentence while simultaneously being rejected as a structural defect two sentences later.

**Exact replacement wording:**

- **§7.2 (line 178)** — replace:
  > ``A seal record at index `i` is valid if its kind-3 signature verifies, `0 < size(S) ≤ i`, `S` is consistent with the log (O27: its root is the log's root at its size), it carries at most `|P_tsa_list|` tokens, and at least `P_k_tsa` distinct authorities verify under their pins, taking the first valid token per authority by name (`crates/rpl-tsa`; invalid tokens and further tokens from an already-counted authority are ignored).``

  with:
  > ``A seal record at index `i` is valid if it and its signed note are well-formed, its kind-3 signature verifies under a log key and binding, `S` names the log's origin, `0 < size(S) ≤ i`, `S` is consistent with the log (O27: its root is the log's root at its size), it carries at most `|P_tsa_list|` tokens with pairwise distinct SHA-256 hashes each matching the hash listed in the signed note, and at least `P_k_tsa` distinct authorities verify under their pins, taking the first valid token per authority by name (`crates/rpl-tsa`; invalid tokens and further tokens from an already-counted authority are ignored).``

---

### M3. Framing-evidence argument is incomplete (replay alarms, non-ordinary append paths, and genesis)

**Lines:** `SPEC.md` §7.2 (line 178), §22 D59 (line 636), Appendix H (line 800).

**Problem:**
Line 178 argues:
> **Only the seal request can append one** (D59): the sequencer refuses any ordinary submission whose bytes begin with `rpl-seal-record/`, so nobody can resubmit a copy of a valid record, which would otherwise read as a duplicate seal.
> ...
> The defects in bytes outside the signed note (the framing and the carried tokens) are evidence only because ordinary submissions can't begin with the seal-record prefix.

Two gaps make this argument incomplete:
1. **Which alarms depend on the prefix refusal:** It is not only defects outside the signed note (`TokenHashMismatch` and framing `Malformed` — including extra or non-canonical signature lines appended to an honest note, which `signed_note_in` still accepts). **Replay alarms (`DuplicateSize` and `NonIncreasing`) depend on the exact same prefix refusal**, because a kind-3 signed note does not bind its leaf index `i`. Anyone who could append `rpl-seal-record/` bytes could replay an honest operator's already-published valid seal record untouched at a later leaf index and trigger `DuplicateSize` or `NonIncreasing`. (Only defects inside the signed note text — `OriginMismatch`, `SizeOutOfRange` since replay can only increase `i`, `InconsistentRoot`, `TooManyTokens`, `DuplicateToken`, and malformed note text — are pure kind-3 signature evidence independent of the prefix refusal.)
2. **Scope of append paths (and genesis):** Saying only "ordinary submissions" leaves ambiguous whether other non-seal append paths (e.g., batchers, internal/custodian/governance/enclave submission paths, or opaque engine records) could bypass the check. The argument holds because **no append path other than the operator-authenticated seal request** (which validates inputs and constructs the record itself) accepts bytes starting with `rpl-seal-record/`, and **entry 0 (the genesis)** is operator-created and pinned, starts with format byte `0x02` (never `rpl-seal-record/`), and is never read as a seal record by the scan (`SealScanner::observe` and `scan_tiles` verify leaf 0 against the genesis pin and skip it).

**Exact replacement wording:**

- **§7.2 (line 178)** — replace:
  > ``**Only the seal request can append one** (D59): the sequencer refuses any ordinary submission whose bytes begin with `rpl-seal-record/`, so nobody can resubmit a copy of a valid record, which would otherwise read as a duplicate seal.``

  with:
  > ``**Only the seal request can append one** (D59, *the orchestrator's reading*): the sequencer refuses any entry beginning with `rpl-seal-record/` on every append path other than the operator-authenticated seal request (and entry 0, the operator-pinned genesis, starts with format byte `0x02` and is skipped by the seal scan, §7.8), so nobody can replay a valid record as a duplicate seal or wrap its signed kind-3 note in altered framing or tokens.``

- **§7.2 (line 178)** — replace:
  > `The defects in bytes outside the signed note (the framing and the carried tokens) are evidence only because ordinary submissions can't begin with the seal-record prefix.`

  with:
  > ``Defects in bytes outside the signed note text (framing, extra or non-canonical signature lines, and carried tokens) and replay alarms (a duplicate or non-increasing size, since the signed note does not bind its leaf index) are operator-attributable evidence because no append path other than the operator's seal request accepts entries starting with `rpl-seal-record/` (and leaf 0 is the pinned genesis, never scanned as a seal record).``

- **§22 (D59, line 636)** — see combined replacement under **m3** below.
- **Appendix H (line 800)** — replace the row with:
  > ``| Only the seal request appends a seal record; every other append path refuses entries beginning with `rpl-seal-record/` (closing replay and framing/token-tampering attacks; leaf 0 is the pinned genesis) | Header, §7.2, §22 | D59 |``

---

### M4. Self-contradiction in §7.2 on whether removing a compromised pin causes a token shortfall

**Line:** `SPEC.md` §7.2 (line 178).

**Problem:**
Line 178 says:
> **A structurally sound record whose tokens don't reach `P_k_tsa` valid authorities is ignored without an alarm** and doesn't move the floor: tokens can stop verifying with no fault by the operator (a stricter verifier, or a compromised pin removed later, §21).

Ten sentences later in the **same paragraph**, line 178 says:
> Historical seals verify under the `P_tsa_list` and `P_k_tsa` active at their size, so removing a retired or compromised pin never invalidates past seals.

And §21 (line 567) likewise states only that a compromised pin remains valid until a `ParamChange` removes it and `P_param_delay` seals elapse — not that removing it invalidates past seals. Under `ParamChange` semantics, removing a compromised pin does not cause historical seal records to stop verifying; that happens only under a stricter verifier (`crates/rpl-tsa`) or if a verifier explicitly distrusts a compromised pin *retroactively* out-of-band (or before post-genesis `ParamChange` history is implemented).

**Exact replacement wording:**

- **§7.2 (line 178)** — replace:
  > ``**A structurally sound record whose tokens don't reach `P_k_tsa` valid authorities is ignored without an alarm** and doesn't move the floor: tokens can stop verifying with no fault by the operator (a stricter verifier, or a compromised pin removed later, §21).``

  with:
  > ``**A structurally sound record whose tokens don't reach `P_k_tsa` valid authorities is ignored without an alarm** and doesn't move the floor: tokens can stop verifying with no fault by the operator (a stricter verifier, or a verifier distrusting a compromised pin retroactively, §21).``

---

### M5. `max_entry_size` in Appendix A conflicts with §7.5 custodian governance and cites §7.2 without appearing there

**Lines:** `SPEC.md` §7.2 (line 178), §7.5 (line 202), Appendix A (line 650).

**Problem:**
1. **§7.5 (line 202)** states: `**Every Appendix A parameter needs cosignatures from P_k_cust custodians as well as the operator**, except a narrow operational allowlist: P_seal, P_batch, P_cert, P_budget.` Placing `max_entry_size` — the only non-`P_*` entry in Appendix A — inside the Appendix A parameter table without carving out deployment settings makes §7.5 claim that changing the Worker's `max_entry_size` config requires `P_k_cust` custodian cosignatures via `ParamChange`, contradicting both `crates/rpl-log-worker/src/config.rs` and Appendix A's own `"Deployment setting ... (operator-checked)"`.
2. **Dangling reference / missing code fidelity in §7.2:** Appendix A cites `§7.2, D59`, yet `max_entry_size` is never mentioned in §7.2 (nor in D59), and §7.2 mentions only the 65 535-byte `tlog-tiles` maximum without noting that `Sealer::seal_exclusive` (`crates/rpl-log-worker/src/seal.rs:372`) refuses records exceeding the deployment's configured `max_entry_size` (at most 65 535).
3. **Value column in Appendix A (line 650):** Lists `65 535` as if fixed, whereas `config.rs:447` allows `1..=65_535`.

**Exact replacement wording:**

- **§7.2 (line 178)** — see combined entry-budget replacement under **m1** below (names `max_entry_size`).
- **§7.5 (line 202)** — replace:
  > ``- **Every Appendix A parameter needs cosignatures from `P_k_cust` custodians as well as the operator**, except a narrow operational allowlist: `P_seal`, `P_batch`, `P_cert`, `P_budget`.``

  with:
  > ``- **Every `P_*` parameter in Appendix A needs cosignatures from `P_k_cust` custodians as well as the operator**, except a narrow operational allowlist: `P_seal`, `P_batch`, `P_cert`, `P_budget`. (Deployment settings such as `max_entry_size` are sequencer configuration, not `ParamChange` parameters.)``

- **Appendix A (line 650)** — replace the row with:
  > ``| `max_entry_size` | Deployment setting (not a `ParamChange` parameter, §7.5): the largest log entry the sequencer accepts, `1..=65 535` (`tlog-tiles`); in the timestamp-authority phase, must leave room for a seal record with at least `P_k_tsa` tokens (operator-checked; §7.2, D59) | `≤ 65 535` (default 65 535) |``

---

## Minors

### m1. Entry-budget sentence in §7.2 reads as if six tokens are 54.4 KB inside a 48.7 KB budget

**Lines:** `SPEC.md` §7.2 (line 178), Appendix H (line 802).

**Problem:**
Line 178 states:
> With the code-1 log key about 48.7 KB remain for tokens: at least six public tokens with their certificates (all six D51-compliant organisations measured 2026-12-10 fit, at 54.4 KB), and the sequencer refuses a record that wouldn't fit.

Read literally, `"48.7 KB remain for tokens ... all six ... fit, at 54.4 KB"` looks self-contradictory (`54.4 > 48.7`). In `crates/rpl-tlog/src/seal.rs:142-157`, `48 735` bytes (~48.7 KB for a 19-byte origin; 48 517 bytes for a 128-byte origin) is the space remaining at `max_entry_size = 65 535` for the tokens *and their per-token length and hash lines*, the six measured tokens total `37 095` bytes (37.1 KB), and `54 413` bytes (54.4 KB) is the **whole seal record** (including the ~17 KB fixed framing and code-1 signature, with a 128-byte origin and 20-digit size). This replacement also integrates `max_entry_size` from **M5**.

**Exact replacement wording:**

- **§7.2 (line 178)** — replace:
  > ``A seal record is one `tlog-tiles` entry of at most 65 535 bytes. It signs (kind 3) a note listing `S`'s checkpoint text and the SHA-256 of each token, and carries the tokens beside the note. With the code-1 log key about 48.7 KB remain for tokens: at least six public tokens with their certificates (all six D51-compliant organisations measured 2026-12-10 fit, at 54.4 KB), and the sequencer refuses a record that wouldn't fit.``

  with:
  > ``A seal record is one `tlog-tiles` entry of at most `max_entry_size` bytes (at most 65 535, Appendix A). It signs (kind 3) a note listing `S`'s checkpoint text and the SHA-256 of each token, and carries the tokens beside the note. At 65 535 bytes with the code-1 log key, about 48.7 KB remain for tokens and their per-token lines: at least six public tokens with their certificates (all six D51-compliant organisations measured 2026-12-10 total 37.1 KB of tokens, making a 54.4 KB record), and the sequencer refuses a record exceeding `max_entry_size` before signing.``

- **Appendix H (line 802)** — replace the row with:
  > ``| The seal-record entry budget (`max_entry_size ≤ 65 535` bytes; about 48.7 KB for tokens and their lines with the code-1 key; all six compliant authorities fit in a 54.4 KB record) | §7.2, §7.5, Appendix A | D59 |``

---

### m2. Stale implementation status in §7.1 still says seal records follow and omits O23

**Line:** `SPEC.md` §7.1 (line 174).

**Problem:**
Line 174 still says:
> the log model, its non-equivocation proofs, and the Merkle bridge are in `spec/quint/log.qnt` and `lean/` (O26, O27); ... and the sequencer in `crates/rpl-log-worker` v0.1.0; seal records (D57), reserved composite witness cosignatures and post-genesis `ParamChange` follow

This is contradicted by the v0.3.5 header (line 5): seal records are now built in `crates/rpl-tlog` 0.4.1 and `crates/rpl-log-worker` 0.2.0, and O23 is proved in `lean/ProvenanceLedger/Time.lean`.

**Exact replacement wording:**

- **§7.1 (line 174)** — replace the entire line with:
  > ``- **Import (D3, done in v0.3.2, D46):** the log model, its non-equivocation proofs, the Merkle bridge, and the time-accuracy proof are in `spec/quint/log.qnt` and `lean/` (O23, O26, O27); the verifier is `crates/rpl-tlog`, built on Cloudflare Azul's C2SP crates (tile reading, post-quantum composite and `subtree/v1` verification and per-batch receipts in v0.3, genesis format 2 (D56) and the median `T_ckpt` with `receipt_status` on it (D54) in v0.4.0, seal records and scanning (D57, D59) in v0.4.1; RFC 3161 token verification in `crates/rpl-tsa` v0.1.0; the sequencer in `crates/rpl-log-worker` v0.2.0 with `POST /seal` and prefix refusal; reserved composite witness cosignatures and post-genesis `ParamChange` follow). The tlog Rust is built here; the consensus engine depends on it.``

---

### m3. Minor code-fidelity omissions in §7.2 and §22 (D59) on `SealGate` refusal and contiguous genesis-checked scanning

**Lines:** `SPEC.md` §7.2 (line 178), §22 D59 (line 636), Appendix H (line 801).

**Problem:**
1. `SealGate::try_enter` (`crates/rpl-log-worker/src/seal.rs:176-187`) refuses concurrent seal requests (`409`, never queues) while **either** another seal request is in flight (`busy`) **or** an earlier seal record is still waiting in the pool (`pooled`, held by the detached append task even if the submitting request disconnects). In §7.2 (line 178), `"serialises seal requests (a seal request is refused while an earlier seal record waits unsequenced...)"` can be read as queuing concurrent in-flight requests, and D59 (§22 line 636) omits the pool latch altogether.
2. In §7.2 (line 178), `"scanning every entry from index 0 (the genesis) in log order"` does not explicitly state that index 0 is *verified* to be the log's pinned genesis (`check_genesis` -> `GenesisMismatch`) with *no gaps* (`OutOfOrder`), and D59 clause (4) omits the contiguous scan.
3. In §7.2 (line 178), `"computed from the valid tokens in the record that counts"` is slightly loose (a record can carry two valid tokens from the same authority, and only the first valid token per authority counts).

**Exact replacement wording:**

- **§7.2 (line 178)** — replace:
  > `The sequencer serialises seal requests (a seal request is refused while an earlier seal record waits unsequenced, even if the request that submitted it has gone) and keeps a **seal floor**, the size of the last seal record it accepted, in durable state.`

  with:
  > `The sequencer admits one seal request at a time (a request is refused, not queued, while another is in flight or an earlier seal record waits unsequenced, even if the request that submitted it has gone) and keeps a **seal floor**, the size of the last seal record it accepted, in durable state.`

- **§7.2 (line 178)** — replace:
  > `` `S`'s `T_ckpt` and `T_late` are computed from the valid tokens in the record that counts (the `T_ckpt` and `T_late` bullets below). **A record that is valid but doesn't count gives no times** (D59): relying parties find the counted record by scanning **every** entry from index 0 (the genesis) in log order, each authenticated by inclusion in a mirrored checkpoint, so that no seal record can be hidden from the scan, and all parties reach the same O3 and O9a verdicts.``

  with:
  > `` `S`'s `T_ckpt` and `T_late` are computed from the counted tokens (the first valid token per authority) in the record that counts (the `T_ckpt` and `T_late` bullets below). **A record that is valid but doesn't count gives no times** (D59): relying parties find the counted record by scanning **every** entry contiguously from index 0 (verified as the log's pinned genesis, §7.8) in log order with no gaps, each authenticated against a mirrored checkpoint, so that no seal record can be hidden from the scan, and all parties reach the same O3 and O9a verdicts.``

- **§22 (D59, line 636)** — replace the row with:
  > ``| D59 | Seal records, as built: (1) only the seal request appends a seal record, and every other append path refuses entries beginning with `rpl-seal-record/`; (2) the sequencer keeps a durable seal floor, written before sequencing, and admits one seal request at a time (refusing new requests while one is in flight or an earlier seal record waits unsequenced); (3) every structural defect under a valid kind-3 signature raises an alarm, while a token shortfall alone doesn't; (4) only the counted record — found by a contiguous, authenticated scan from index 0 (the genesis) — gives a seal's times | *the orchestrator's reading* (2026-12-10), from building seal records: (1) closes a framing attack found in the build (replaying a valid record via `/add-entry` would fake a duplicate seal, or altering its framing/tokens would fake a structural defect); to be confirmed by the CTO |``

- **Appendix H (line 801)** — replace the row with:
  > `| The sequencer's durable seal floor, written before sequencing; one seal request at a time (refused while in flight or while a record waits unsequenced); a lost append only delays | Header, §7.2, §22 | D59 |`

---

### m4. §21 `Timestamp-authority phase` residual should note the full-log linear scan cost under D59

**Line:** `SPEC.md` §21 (line 569).

**Problem:**
Under D59, because a `tlog-tiles` Merkle tree has no index of its seal records, every fresh relying party in the timestamp-authority phase must read and authenticate every log entry from index 0 to the mirrored head (`O(size)` bandwidth and hashing) to determine which seal records count. This is an explicit operational trade-off of the timestamp-authority phase (closed at cutover to witness phase 2 or 3, where checkpoints carry cosignatures directly) and belongs in §21's `Timestamp-authority phase` bullet.

**Exact replacement wording:**

- **§21 (line 569)** — replace the entire line with:
  > `- **Timestamp-authority phase** (D48): time rests on `P_k_tsa` of `P_tsa_list` public timestamp authorities, not partner witnesses. The operator sets the initial `P_tsa_list` and `P_k_tsa` at genesis and, until custodians exist, can change them only with `P_param_delay` seals' notice (once custodians exist, `ParamChange` requires `P_k_cust` custodian cosignatures; §7.2, §7.5). Distinct-organisation compliance (D55) and stated-accuracy coverage (D58) can't be enforced in code and rest on public audit of the genesis and `ParamChange` documentation. Because the tree has no index of its seal records, a fresh relying party must scan and authenticate every entry from index 0 to find the counted seals (D59), which scales linearly with log size until witness cutover. Timestamp authorities don't check consistency, so (a) equivocation needs only the sequencer's key, (b) an adversarial operator can bypass O3 by pre-timestamping multiple forks before `round_time(r)` and publishing only the winning fork afterward (accepted as a residual by the CTO (2026-12-09, D50)), and (c) §16 held-out custody does not operate in this phase.`

---

## Nits

### n1. Precision on O23's Lean proof claim and §20 table consistency

**Lines:** `SPEC.md` §7.2 (line 180), §20 O23 (line 535), Appendix H (line 805).

**Problem:**
1. Line 180 says `"which also shows it is what crates/rpl-tlog computes"` (and Appendix H line 805: `"T_ckpt shown to be what crates/rpl-tlog computes"`). Strictly, Lean does not verify Rust source: `tCkpt_eq_lowerMedian` proves `tCkpt` equals `lowerMedian` (sort-then-index on bare times), which models what `rpl_tlog::time::lower_median` computes (cf. O27's careful `"as modelled from crates/rpl-tlog"`).
2. In §20 O23 (line 535), the `Where` column writes `Lean (proved: ...)` whereas O26 and O27 bold `**Proved**` at the front; the obligation text can also say `"counted seal record"` (D59), and the `Where` column can cite `tCkpt_eq_lowerMedian` and `Witness/Time.lean`.

**Exact replacement wording:**

- **§7.2 (line 180)** — replace:
  > ``pinned by O23's Lean proof, `lean/ProvenanceLedger/Time.lean`, which also shows it is what `crates/rpl-tlog` computes``

  with:
  > ``pinned by O23's Lean proof, `lean/ProvenanceLedger/Time.lean`, whose `tCkpt_eq_lowerMedian` shows it matches `crates/rpl-tlog`'s sort-and-index computation``

- **§20 (O23, line 535)** — replace the row with:
  > ``| O23 | Time accuracy: for a seal with `m ≥ k` distinct attestations (witness cosignatures with `k = P_k_wit`, or the first valid token per authority name in its counted seal record with `k = P_k_tsa`, D56, D57, D59), if `2·f < k` then `T_ckpt` (the lower middle element `t_{⌊(m−1)/2⌋}` of the sorted attestation times, *the orchestrator's reading*) lies between the minimum and maximum honest attestation times; and if `f < k` then `T_late` is no earlier than some honest attestation time | **Proved** (Lean, `lean/ProvenanceLedger/Time.lean`: `O23_ckpt`, `O23_late`, `tCkpt_eq_lowerMedian`, with attester distinctness as a hypothesis; vacuity witnesses in `lean/ProvenanceLedger/Witness/Time.lean`) |``

- **Appendix H (line 805)** — replace the row with:
  > ``| O23 proved in Lean (attester distinctness as a hypothesis; `tCkpt_eq_lowerMedian` matches `crates/rpl-tlog`'s sort-and-index computation; vacuity witnesses) | Header, §7.1, §7.2, §20 (O23) | O23 |``

---

### n2. Align mirror-stall wording in §7.2 with §7.3 ("counted seal records")

**Line:** `SPEC.md` §7.2 (line 178).

**Problem:**
Line 178 says `"and a mirror that advances without new seal records alarms after P_seal + P_mmd (§7.3)."` Aligning this to `"new counted seal records"` matches **M1**'s fix in §7.3.

**Exact replacement wording:**

- **§7.2 (line 178)** — replace:
  > ``and a mirror that advances without new seal records alarms after `P_seal + P_mmd` (§7.3).``

  with:
  > ``and a mirror that advances without new counted seal records alarms after `P_seal + P_mmd` (§7.3).``

---

### n3. Crate path consistency in Header and `Where` column in Appendix H

**Lines:** `SPEC.md` Header (line 5), Appendix H (line 803).

**Problem:**
1. Line 5 writes `` `crates/rpl-tlog` 0.4.1, `rpl-log-worker` 0.2.0 `` (omitting `crates/` on the second crate, unlike §7.1) and `"ordinary submissions that look like one are refused, so nobody can replay a record to fake operator misbehaviour"` (can align with **M3**).
2. Appendix H row 4 (line 803) omits `Header` from its `Where` column even though line 5 summarises that rule.

**Exact replacement wording:**

- **Header (line 5)** — replace:
  > ``**v0.3.5** (D59, Appendix H) comes from building seal records (`crates/rpl-tlog` 0.4.1, `rpl-log-worker` 0.2.0) and proving O23 in Lean. Only the operator's seal request can append a seal record: ordinary submissions that look like one are refused, so nobody can replay a record to fake operator misbehaviour.``

  with:
  > ``**v0.3.5** (D59, Appendix H) comes from building seal records (`crates/rpl-tlog` 0.4.1, `crates/rpl-log-worker` 0.2.0) and proving O23 in Lean. Only the operator's seal request can append a seal record: every other append path refuses entries beginning with its prefix, so nobody can replay or tamper with a record to fake operator misbehaviour.``

- **Appendix H (line 803)** — replace the row with:
  > `| Alarms on every structural defect under a valid kind-3 signature; no alarm for a token shortfall alone | Header, §7.2, §22 | D59 |`
