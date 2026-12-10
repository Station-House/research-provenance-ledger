# Review: SPEC v0.3.7 (`spec/v0.3.7`, `d753fe3`)

**Verdict: Request changes.**

0 blockers, 3 majors, 2 minors.

**Summary of checks:**
- **Attribution:** D59 and D60 confirmations are clean — every stale `"to be confirmed"` and `*the orchestrator's reading*` mark for D59 and D60 has been removed across the Header (lines 5, 7, 9), §7.2 (line 182), and §22 (lines 643–644), while older unconfirmed readings (O3's `≥` boundary and `T_ckpt`'s lower-middle median) remain untouched. D61 in §22 (line 645) accurately records only the CTO's 2026-12-10 decisions. However, the orchestrator's protected-mirror-branch / contents-only-token design leaks into §21's `Hosted log key (D61)` bullet without an `*the orchestrator's reading*` mark, and Appendix J's `Decision` column labels that row plain `D61` (**M2**).
- **Values and bounds:** All D61 values satisfy the spec's hard bounds and invariants:
  - `0 < P_batch (5 s) ≤ P_seal_min ≤ P_seal (10 min) ≤ P_seal_max (15 min) < P_mmd (60 min)` (45-minute headroom between `P_seal_max` and `P_mmd`, comfortably covering token fetch + `P_batch` + mirroring + a same-run D60 floor recovery);
  - `3 ≤ P_k_tsa (3) ≤ m (6) ≤ 64`, with all six authorities fitting in one 65 535-byte entry (54.4 KB worst-case with code-1 key, `crates/rpl-tlog/src/seal.rs:168-172`);
  - D55 satisfied: DigiCert, Sectigo, GlobalSign, Microsoft, Certum (Asseco), and IdenTrust are six distinct organisations (QuoVadis and Entrust are excluded);
  - D58 satisfied: `P_clock_skew = 2 s ≥ 1 s` (largest stated accuracy is 1 s; IdenTrust states none, with RFC 3628 baseline 1 s);
  - `P_beacon_lag` arithmetic is exact (`15 min + 2·2 s + 1 s = 15 min 5 s`; `60 min + 2·2 s + 1 s = 60 min 5 s`).
  - Two Appendix A omissions (**m1**): `P_seal_min` (line 657) states only `≥ P_batch` and omits its upper bound `≤ P_seal` (10 min), and `P_release_sla` (line 685) was not updated with D61's implied bounds (`> 60 min 5 s`, conservatively `> 75 min`, plus custodian processing time) to match `P_beacon_lag`.
- **Key custody honesty:** `crates/rpl-tlog` matches `"every key pinned at genesis keeps verifying"` (`Genesis` accepts ≥ 1 log keys in `genesis.rs:330-343`; `WitnessPolicy::from_parts` registers every genesis log key for kinds 1, 2, and 3 in `witness.rs:231-254`; `WitnessPolicy::open` and `verify_log_note` accept any listed key in `witness.rs:341-403`; `LogSigner::new` accepts any key in `genesis.log_keys()` in `composite.rs:634-643`). Post-genesis key rotation/removal does not exist (`genesis.rs:14-16`, SPEC §7.8), so the spec is right that a standby key covers loss and not compromise. Two honesty gaps remain (**M3**): (1) §7.1 (line 174) cites losing `"the Cloudflare account"` as the example of *loss*, blurring loss with compromise (losing the account without compromise does not lose the active key given the CTO's offline backup, whereas losing it via takeover is a *compromise* that the standby key cannot cure); and (2) §7.1 (line 178) cites `crates/rpl-log-worker` v0.3.0 right below D61's two-key genesis without noting that `crates/rpl-log-worker` v0.3.0's `Cleaner` refuses to start with more than one genesis log key (`cleaner_do.rs:33-39`) and `RplCheckpointSource::verifiers` (`signer.rs:153-157`) verifies only the active signer's key (and that the Cloudflare Cron Trigger / GitHub mirror adapter for `rpl-publisher` v0.1.0 is not yet built).
- **Mirror independence honesty:** §7.3 (line 193) and §21 (line 574) overstate what a fine-grained `contents: write` token and branch protection against force-pushes/deletion actually enforce (**M1**): (1) a `contents: write` token can still push a **fast-forward commit** overwriting or deleting `checkpoint` and `checkpoints/*` at `HEAD` with a forged fork, so earlier checkpoints survive a Cloudflare-only compromise *only in prior Git commits*, not at `HEAD`; (2) a fine-grained PAT owned by a repo admin bypasses classic branch protection unless admin bypass is explicitly disabled (or a non-admin bot/App identity is used); (3) detection from Git history works *only* if clients/auditors explicitly inspect prior Git commits (raw-URL reads, shallow clones, and `rpl-publisher check-mirror`'s `DirMirror::history()` read only `HEAD` and would miss it); and (4) GitHub repo/org admin compromise (or an adversarial operator) can disable branch protection, force-push, roll back to an earlier genuine checkpoint, withhold newer seals, or delete the repository and its history.
- **Consistency & clarity:** §6 (`A-mirror`, `A-tsa`, `A-sig`), §7.4–§7.8, the version line (tag `spec-v0.3.6` exists), and the appendix range `Appendices B–J` are consistent (noting `docs/reviews/spec-v0.3.7/` will exist once this review/confirmation round is archived before tagging, matching v0.3.6). Minor clarity nits in Header (line 5), §7.2 (line 182), Appendix A (line 662), and Appendix J (line 830) are grouped in **m2**.

---

## Blockers

None.

---

## Majors

### M1. §7.3 and §21 overstate GitHub branch-protection guarantees and omit fast-forward `HEAD` rewrites, Git-commit-history auditing, and GitHub admin compromise

**Lines:** `SPEC.md` §7.3 (line 193), §21 (line 574), Appendix J (line 833).

**Problem:**
§7.3 (line 193) states:
> The publisher's push token is a Cloudflare secret too, so the mirror's independence rests on Git history: the mirror branch is protected against force-pushes and deletion, and the push token has contents rights only, with no right to bypass that protection (*the orchestrator's reading*). A GitHub compromise alone can't sign checkpoints, and a Cloudflare compromise can append to the mirror but can't erase a checkpoint it already holds from the public history.

And §21 (line 574) states:
> Because the publisher's push token is also a Cloudflare secret, a Cloudflare compromise can append forged checkpoints to the mirror, but the protected branch's public history keeps every earlier mirrored checkpoint (§7.3), so a fork is detected by any client that pinned a head or reads the history; first-time readers who don't are covered only as far as the operator-hosted mirror residual below allows.

Four technical gaps weaken the honesty of this reasoning:
1. **`contents: write` allows replacing `HEAD`, not merely appending.** GitHub branch protection / rulesets that block force-pushes and branch deletion prevent *non-fast-forward* history rewrites, not file modifications or deletions. Because the Cron Trigger Worker must push commits directly without human PR review, a compromised `contents: write` token plus the compromised log key on Cloudflare can push a single **fast-forward commit** that overwrites `checkpoint` and deletes or replaces `checkpoints/*` at `HEAD` with a clean, consistent forged fork. Saying `"can append to the mirror"` understates the attacker's capability.
2. **Earlier checkpoints survive only in prior Git commits, and only if clients actually inspect them.** Any client reading `HEAD` (via `raw.githubusercontent.com`, a shallow clone, or `rpl-publisher check-mirror` on a checked-out working tree, where `Mirror::history()` reads only the files currently in `checkpoints/`) will see only the forged fork and detect nothing. Using `"reads the history"` in §21 is also ambiguous with `Mirror::history()` (`crates/rpl-publisher/src/mirror.rs:107`). Detecting a fast-forward overwrite without a previously pinned head requires explicitly walking **prior Git commits** (`git log`), which current verifier and publisher code does not implement.
3. **Bypass conditions for fine-grained GitHub tokens.** A fine-grained PAT inherits its owning user's repository role unless constrained: an admin's token with `contents: write` can bypass classic branch protection if admin bypass is not disabled (or if admins are in a ruleset's bypass list). The requirement is specifically a **non-bypassing identity** (e.g., a GitHub App or non-admin bot, or ruleset/protection with no admin bypass).
4. **GitHub admin / operator compromise is missing.** Saying `"A GitHub compromise alone can't sign checkpoints"` omits what a GitHub repo/org admin compromise (or an adversarial operator, since the repo is operator-hosted under D49) *can* do: disable branch protection, force-push, delete the repository (erasing even prior Git commits), roll back the mirror to an earlier genuine checkpoint, or withhold newer seals (stalling verification or hiding a seal that would trigger O9a). Thus branch protection + a contents-only token is a narrow **single-provider compromise boundary** against a Cloudflare-only compromise — not mirror independence.

**Exact replacement wording:**

- **§7.3 (line 193)** — replace:
  > ``**The first deployment's checkpoint mirror is a public GitHub repository** (D61), held with a different provider from the log's Cloudflare host. The publisher's push token is a Cloudflare secret too, so the mirror's independence rests on Git history: the mirror branch is protected against force-pushes and deletion, and the push token has contents rights only, with no right to bypass that protection (*the orchestrator's reading*). A GitHub compromise alone can't sign checkpoints, and a Cloudflare compromise can append to the mirror but can't erase a checkpoint it already holds from the public history. It is still operator-hosted, so this paragraph's limits apply.``

  with:
  > ``**The first deployment's checkpoint mirror is a public GitHub repository** (D61), held with a different provider from the log's Cloudflare host. Because the publisher's push token is also a Cloudflare secret, separating providers does not by itself stop a Cloudflare compromise from overwriting the mirror's current tree. To preserve prior checkpoints against a Cloudflare-only compromise, the mirror branch is protected against force-pushes and deletion and the push token has contents-write rights only, under a non-bypassing identity (no admin bypass; *the orchestrator's reading*). Even so, a `contents: write` token can still push a fast-forward commit that overwrites or deletes `checkpoint` and `checkpoints/*` at `HEAD` with a forged fork, so earlier mirrored checkpoints survive a Cloudflare-only compromise only in **prior Git commits** — detectable only by returning clients that pinned a head or by readers/auditors that explicitly inspect prior Git commit history (not by raw-URL fetches, shallow clones, or working-tree checks of `HEAD`). Conversely, a GitHub repo/org admin compromise (or an adversarial operator) can't forge log signatures alone, but can disable branch protection, force-push, roll back the mirror to an earlier genuine checkpoint, withhold newer seals, or delete the repository and its history. It is still operator-hosted, so this paragraph's limits apply.``

- **§21 (line 574)** — combined replacement with **M2** and **M3** below.
- **Appendix J (line 833)** — combined replacement with **M2** below.

---

### M2. Protected mirror branch is not marked *the orchestrator's reading* in §21, and Appendix J's `Decision` column labels it plain `D61`

**Lines:** `SPEC.md` §21 (line 574), Appendix J (line 833).

**Problem:**
The CTO decided D61 (a public GitHub repository as checkpoint mirror), not the branch-protection and contents-only push-token design, which was added afterwards by the orchestrator and must remain marked *the orchestrator's reading*.
- **§7.3 (line 193)** marks it `(*the orchestrator's reading*)` properly.
- **§21 (line 574)** opens the bullet with `**Hosted log key** (D61):` and then cites `"the protected branch's public history keeps every earlier mirrored checkpoint (§7.3)"` with **no** `*the orchestrator's reading*` mark, making it read as part of the CTO's D61 decision.
- **Appendix J (line 833)** marks `(*the orchestrator's reading*)` in the `Change` column but puts plain `D61` in the `Decision` column, whereas the other D61 rows are the CTO's own decisions.

**Exact replacement wording:**

- **§21 (line 574)** — replace the entire line with (combining **M1**, **M2**, and **M3**'s standby-key clarification):
  > ``- **Hosted log key** (D61): the log key is a Cloudflare Worker secret, so whoever controls the operator's Cloudflare account can sign checkpoints, receipts and seal records. In the timestamp-authority phase G1 already rests on clients' checkpoint caches and the mirror (§7.2), and the mirror is held with a different provider. Because the publisher's push token is also a Cloudflare secret, a Cloudflare compromise can push a fast-forward commit that overwrites or deletes `checkpoint` and `checkpoints/*` at `HEAD` with forged checkpoints. Under the branch-protection and non-bypassing contents-only token design (*the orchestrator's reading*, §7.3), a Cloudflare-only compromise cannot rewrite or delete prior Git commits, so earlier mirrored checkpoints remain in the branch's Git commit history; however, a fork is detected only by a client that already pinned a head or explicitly audits prior Git commits (which current verifier/publisher code does not yet do), not by a reader that inspects only `HEAD` (and an adversarial operator or compromised GitHub repo/org admin can remove branch protection, roll back, or delete the history altogether; see the operator-hosted mirror residual below). An external signer was declined for now (it would protect signatures but not availability, at a network hop per round). The encrypted offline backup and the standby key pinned at genesis cover loss of the active key, not compromise: every key pinned at genesis (both active and standby) keeps verifying, and post-genesis key changes are not yet specified, so recovering from a compromise of either pinned key needs a new log and genesis until they are.``

- **Appendix J (line 833)** — replace:
  > ``| The mirror branch is protected against force-pushes and deletion, with a contents-only push token that can't bypass it, because the token is a Cloudflare secret beside the log key (*the orchestrator's reading*) | §7.3, §21 | D61 |``

  with:
  > ``| The mirror branch is protected against force-pushes and deletion, with a non-bypassing contents-only push token, to keep prior Git commits intact against a Cloudflare-only compromise (stating fast-forward `HEAD` rewrites, Git-commit-history auditing, and GitHub admin compromise; *the orchestrator's reading*) | §7.3, §21 | — (*the orchestrator's reading*, extending D61) |``

---

### M3. Key-custody wording blurs Cloudflare-account loss with compromise and omits `crates/rpl-log-worker` v0.3.0's single-key limit

**Lines:** `SPEC.md` §7.1 (lines 174, 178), §21 (line 574).

**Problem:**
1. **Misleading loss example (§7.1 line 174):**
   > so the log can keep signing under the standby key if the active key is lost (for example, with the Cloudflare account), without a new genesis. A pinned key can't yet be removed after genesis, so recovering from a compromised key still needs a new log (§21).

   Using losing `"the Cloudflare account"` as the example of *key loss* blurs the exact boundary the next sentence tries to draw:
   - If the Cloudflare account is merely lost or locked without key exposure, the CTO already holds the encrypted offline backup of the active key, so the active key is not lost unless the backup is also lost or unrecoverable.
   - If the Cloudflare account is lost through compromise/takeover, the active key is **compromised**, not merely lost, and switching to the standby key does **not** recover safely because the compromised active key keeps verifying forever.
   - In addition, §21 (line 574) should state explicitly that *both* pinned keys (active and standby) keep verifying indefinitely, so compromising either one requires a new log and genesis.
2. **Code-readiness gap in `crates/rpl-log-worker` v0.3.0 (§7.1 line 178):**
   While `crates/rpl-tlog` (`genesis.rs`, `witness.rs`, `composite.rs`, `receipt.rs`, `seal.rs`) already supports multiple genesis log keys and keeps verifying every pinned key, §7.1 line 178 cites `crates/rpl-log-worker` v0.3.0 as the sequencer right after D61 pins a two-key genesis — without noting that:
   - `crates/rpl-log-worker/src/cleaner_do.rs:33-39` **refuses to start** if `GENESIS.log_keys().len() != 1` (`"the Cleaner supports exactly one until key rotation is designed"`);
   - `crates/rpl-log-worker/src/signer.rs:153-157` (`RplCheckpointSource::verifiers`) passes only the active signer's verifier to Azul, so failing over an existing bucket from the active key to the standby key also requires multi-key verifier support in `rpl-log-worker`.
   - Similarly, `crates/rpl-publisher` v0.1.0 is currently the host-agnostic core + native `DirMirror`; its Cloudflare Cron Trigger Worker and GitHub mirror adapter are not yet built.

**Exact replacement wording:**

- **§7.1 (line 174)** — replace:
  > ``**Key custody (D61):** in the first deployment the log key is a secret of the sequencer's Cloudflare Worker, with an encrypted offline backup held by the CTO and a second, standby key pinned in the genesis key list whose private half stays offline, so the log can keep signing under the standby key if the active key is lost (for example, with the Cloudflare account), without a new genesis. A pinned key can't yet be removed after genesis, so recovering from a compromised key still needs a new log (§21).``

  with:
  > ``**Key custody (D61):** in the first deployment the log key is a secret of the sequencer's Cloudflare Worker, with an encrypted offline backup held by the CTO and a second, standby key pinned in the genesis key list whose private half stays offline, so the log can keep signing under the standby key if the active key is lost (for example, if both the Worker secret and the offline backup are lost or unrecoverable without key exposure), without a new genesis. Every key pinned at genesis verifies checkpoints, receipts and seal records indefinitely (`crates/rpl-tlog`), and a pinned key can't yet be removed after genesis, so recovering from a compromised key still needs a new log (§21).``

- **§7.1 (line 178)** — replace:
  > ``the sequencer is `crates/rpl-log-worker` v0.3.0, with `POST /seal`, the seal nudge (D60) and the prefix refusals; the seal publisher's host-agnostic core is `crates/rpl-publisher` v0.1.0 (the first deployment runs it as a Cloudflare Cron Trigger Worker mirroring to a public GitHub repository, D61); reserved composite witness cosignatures and post-genesis `ParamChange` follow.``

  with:
  > ``the sequencer is `crates/rpl-log-worker` v0.3.0, with `POST /seal`, the seal nudge (D60) and the prefix refusals (multi-key genesis support in the Cleaner and sequencer checkpoint verifier follows before deploying D61's two-key genesis); the seal publisher's host-agnostic core is `crates/rpl-publisher` v0.1.0 (the first deployment runs it as a Cloudflare Cron Trigger Worker mirroring to a public GitHub repository, D61; that Worker and GitHub mirror adapter follow); reserved composite witness cosignatures and post-genesis `ParamChange` follow.``

- **§21 (line 574)** — included in the combined replacement under **M2** above.

---

## Minors

### m1. Appendix A omits `P_seal_min`'s upper bound (`≤ P_seal`) and `P_release_sla`'s D61-implied bounds

**Lines:** `SPEC.md` Appendix A (lines 657, 685).

**Problem:**
1. **Line 657 (`P_seal_min` / `P_seal_max`):** Lists `` `P_seal_min` TBD, ≥ `P_batch` ``, omitting the upper bound `≤ P_seal` (from the §7.5 hard bound `P_seal_min ≤ P_seal ≤ P_seal_max`, echoed on line 655). With D61's `P_batch = 5 s` and `P_seal = 10 min`, `P_seal_min` must lie in `[5 s, 10 min]` (a value like 12 min would satisfy `≥ P_batch` while violating `P_seal_min ≤ P_seal`).
2. **Line 685 (`P_release_sla`):** Unlike `P_beacon_lag` (line 663), which was updated with D61's implied numeric bounds (`> 15 min 5 s`; `> 60 min 5 s` for the note), `P_release_sla` (`> P_batch + P_mmd`, conservatively `> P_seal_max + P_mmd`, plus custodian processing time) was left as bare `TBD`. With D61's values (`P_batch = 5 s`, `P_seal_max = 15 min`, `P_mmd = 60 min`), the implied bounds are `> 60 min 5 s`, conservatively `> 75 min`, plus custodian processing time.

**Exact replacement wording:**

- **Appendix A (line 657)** — replace:
  > ``| `P_seal_min` / `P_seal_max` | **Hard bounds** on `P_seal` (`P_seal_min` also upper-bounds `P_batch`; `P_seal_max < P_mmd` with attestation/mirroring margin, confirmed by the CTO, 2026-12-10, D58; in the timestamp-authority phase that margin is token fetch + `P_batch` + mirroring, D57) | `P_seal_max` = **15 min** (D61); `P_seal_min` TBD, ≥ `P_batch` |``

  with:
  > ``| `P_seal_min` / `P_seal_max` | **Hard bounds** on `P_seal` (`P_seal_min` also upper-bounds `P_batch`; `P_seal_max < P_mmd` with attestation/mirroring margin, confirmed by the CTO, 2026-12-10, D58; in the timestamp-authority phase that margin is token fetch + `P_batch` + mirroring, D57) | `P_seal_max` = **15 min** (D61); `P_seal_min` TBD, within `[P_batch, P_seal]` (5 s to 10 min with D61's values) |``

- **Appendix A (line 685)** — replace:
  > ``| `P_release_sla` | Response time for a custodian service's automated release (`> P_batch + P_mmd`, conservatively `> P_seal_max + P_mmd`, plus custodian processing time) | TBD |``

  with:
  > ``| `P_release_sla` | Response time for a custodian service's automated release (`> P_batch + P_mmd`, conservatively `> P_seal_max + P_mmd`, plus custodian processing time) | TBD (with D61's values, `> 60 min 5 s`, conservatively `> 75 min`, plus custodian processing time) |``

---

### m2. Minor clarity and consistency edits in Header, §7.2, Appendix A (`P_k_tsa`), and Appendix J

**Lines:** `SPEC.md` Header (line 5), §7.2 (line 182), Appendix A (line 662), Appendix J (line 830).

**Problem:**
1. **Header (line 5) & Appendix J (line 830):** Both say `"offline backup"` while §7.1, §21, and §22 specify `"encrypted offline backup"`. Header line 5 also says `"The sequencer batches every 5 s and seals every 10 minutes"`, whereas per D53 / §7.1 the *sequencer* batches every 5 s and the *publisher* (operator) seals every 10 minutes.
2. **§7.2 (line 182):** `"The seal record's and seal nudge's byte layouts are specified normatively in crates/rpl-tlog (seal.rs, with a pinned seal-record test vector; seal records follow D57 and D59, both confirmed by the CTO, 2026-12-10)."` — the sentence covers both seal records and seal nudges, so citing D60 alongside D57 and D59 keeps the parenthetical aligned with the sentence's subject.
3. **Appendix A (line 662, `P_k_tsa`):** `**3** (D61), ≥ 3 (**hard bound**; pinned at genesis; so 2·f_tsa < P_k_tsa tolerates at least one faulty authority for T_ckpt, and three of six may be unavailable)` mixes the general `≥ 3` hard-bound rationale (`"at least one faulty authority"`) with the D61-specific value (`"three of six"`). Separating the concrete D61 tolerance (one faulty authority for `T_ckpt`, two for `T_late`, three of six unavailable) from the `≥ 3` hard bound is clearer.

**Exact replacement wording:**

- **Header (line 5)** — replace:
  > ``**v0.3.7** (D59–D61, Appendix J) records the CTO's confirmation of D59 and D60 and the first deployment's choices (D61). The log key is a Cloudflare Worker secret, with an offline backup the CTO holds and a standby key pinned at genesis. The genesis pins all six compliant timestamp authorities with `P_k_tsa = 3`, and `P_clock_skew` is 2 s. The sequencer batches every 5 s and seals every 10 minutes, with `P_seal_max` 15 minutes and `P_mmd` 60 minutes. The checkpoint mirror is a public GitHub repository, and the seal publisher runs as a Cloudflare Cron Trigger Worker.``

  with:
  > ``**v0.3.7** (D59–D61, Appendix J) records the CTO's confirmation of D59 and D60 and the first deployment's choices (D61). The log key is a Cloudflare Worker secret, with an encrypted offline backup the CTO holds and a standby key pinned at genesis. The genesis pins all six compliant timestamp authorities with `P_k_tsa = 3`, and `P_clock_skew` is 2 s. The sequencer batches every 5 s and the publisher seals every 10 minutes, with `P_seal_max` 15 minutes and `P_mmd` 60 minutes. The checkpoint mirror is a public GitHub repository, and the seal publisher runs as a Cloudflare Cron Trigger Worker.``

- **§7.2 (line 182)** — replace:
  > ``The seal record's and seal nudge's byte layouts are specified normatively in `crates/rpl-tlog` (`seal.rs`, with a pinned seal-record test vector; seal records follow D57 and D59, both confirmed by the CTO, 2026-12-10).``

  with:
  > ``The seal record's and seal nudge's byte layouts are specified normatively in `crates/rpl-tlog` (`seal.rs`, with a pinned seal-record test vector; seal records and seal nudges follow D57, D59 and D60, all confirmed by the CTO, 2026-12-10).``

- **Appendix A (line 662)** — replace:
  > ``| `P_k_tsa` | Timestamp tokens a seal needs in the timestamp-authority phase | **3** (D61), ≥ 3 (**hard bound**; pinned at genesis; so `2·f_tsa < P_k_tsa` tolerates at least one faulty authority for `T_ckpt`, and three of six may be unavailable) |``

  with:
  > ``| `P_k_tsa` | Timestamp tokens a seal needs in the timestamp-authority phase | **3** (D61; tolerates one faulty authority for `T_ckpt`, two for `T_late`, and three of six unavailable), ≥ 3 (**hard bound**; pinned at genesis; so `2·f_tsa < P_k_tsa` tolerates at least one faulty authority for `T_ckpt`) |``

- **Appendix J (line 830)** — replace:
  > ``| The first deployment's log-key custody (Worker secret, offline backup the CTO holds, standby key pinned at genesis), stated with its residual | Header, §7.1, §21, §22 | D61 |``

  with:
  > ``| The first deployment's log-key custody (Worker secret, encrypted offline backup the CTO holds, standby key pinned at genesis), stated with its residual | Header, §7.1, §21, §22 | D61 |``
