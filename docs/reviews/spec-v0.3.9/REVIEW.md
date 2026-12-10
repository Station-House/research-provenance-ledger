# Review of SPEC v0.3.9 (`spec/v0.3.9`, head `28f0efa`)

**Reviewer:** Neon
**Scope:** `git diff origin/main...HEAD -- SPEC.md` (no code change)
**Verdict:** **Request changes**

One Major finding (curated public science's trust limits are missing from §5 and §21 and imprecise in §2), four Minor findings (attribution precision on closed labs and §7.3's authenticated-state bullet, a wrong defection ID `XB′` in §21, and Appendix L `Where`/`Decision` omissions), and three Nits. No Blockers.

---

## Summary of checks

1. **Attribution:** All five CTO confirmations of 2026-12-10 are applied where v0.3.8 marked them (Header, §7.2, §7.3, §7.8, §21, §22 D56/D61/D64/D66, Appendix A's 14 limit rows and `P_tsa_list`, Appendix G, Appendix J, Appendix K), and D62, D63, D64 beyond HMAC/limits, the tile read-fault reading, and earlier v0.3.2/v0.3.3 readings remain marked *the orchestrator's reading*. Two minor attribution tightenings needed (**m1**, **m2**; plus Appendix L's `Decision` cell for D67 in **m4**).
2. **D67–D70 faithfulness and honesty:** D67–D70 faithfully record the CTO's rulings and defer records-layer mechanics to §9 without promising code capabilities that don't exist. However, §5 and §21 omit **curated public science** even though §2 cross-references them for it, and §2's "who claimed what and when" doesn't distinguish a curator recording third-party work from an author self-reporting (**M1**); §21 also mis-cites `XB′` instead of `XB` (**m3**).
3. **§7.8.1 production genesis:** Verified every fact against the genesis facts, §7.8's layout, and `crates/rpl-tlog/src/genesis.rs` / `composite.rs` / `rpl-sig`: origin `rpl.stationhouse.ai/log` (23 B), format `3`, two code-1 log keys (active then standby, distinct 64-hex RPL key IDs under `stationhouse/rpl-key/1`), `n = 0`, `P_k_wit = 0`, `P_k_tsa = 3`, all six authorities in order (`digicert`, `sectigo`, `globalsign`, `microsoft`, `certum`, `identrust`) with distinct 64-hex issuing-CA pins, bootstrap phase `1`, `ops-v0.2.0`, genesis pin `f7e3b32d…e202d893` (identical in §7.8.1 and D70). The wire size matches `genesis.rs` to the exact byte: `1 + (1+23) + 2 + 2×(2+2+2624) + 2 + 2 + 2 + (42+41+44+43+40+43) + 2 + 1 = 5,545` bytes. No findings.
4. **§7.9 deployment plan:** What needs more than a redeploy (`ParamChange`, compromised log key) is stated accurately; the `SUBMIT_TOKEN`-unset mechanism matches `crates/rpl-log-worker/README.md` (and `src/frontend.rs`: unset `SUBMIT_TOKEN` fails closed with `401` on `POST /add-entry` while separate `SEAL_TOKEN` keeps `/seal` and `/seal/nudge` working) and is properly marked *the orchestrator's reading*. One nit on narrowing "registry changes" to `(§8.3)` (**N2**).
5. **Consistency:** No stale "to confirm" marks anywhere in `SPEC.md`. No new outside organisation or person names, emails, or local paths (only the six allowed authority identifiers in §7.8.1). A few `Where` and `Decision` cells in Appendix L need alignment with the actual edits (**m4**).

---

## Findings

### Blocker

None.

---

### Major

#### M1. Curated public science's trust limits are missing from §5 and §21, and conflated with author claims in §2

- **Where:** `SPEC.md` lines 60 (§2), 125 (§5), and 654 (§21).
- **Problem:**
  1. §2 (L60) groups own-hardware experiments and curated public science together as "for such work the log proves who claimed what and when, not that it ran as described" and points readers to `(D68, §5, §21)`.
  2. Neither §5 (L125) nor §21 (L654) mentions curated public science at all — both cover only self-reported own-hardware experiments.
  3. Moreover, "who claimed what and when" is imprecise for curated public science: a curated record is entered by a **curator**, not the originating lab. For curated work, G1 and G6 prove **what the curator recorded and when** — neither how the originating lab ran the work, nor that the lab authored or endorsed the record, nor that the summary faithfully represents the source; §11 recording, §13 compute accounting, and off-platform selective-reporting visibility do not cover it either. Stating this honestly does not pre-empt the open §9 item on which tier curated work carries.
- **Exact replacement text:**

**`SPEC.md` line 60:**
```markdown
- Vouching for how work done off the platform was run. Experiments contributors ran on their own hardware and curated public science are recorded (D67), but for an author's off-platform work the log proves only who claimed what and when (staying self-reported until replication upgrades it), and for curated public science only what the curator recorded and when — not that the work ran as described, nor that the originating lab endorsed the record (D68, §5, §21).
```

**`SPEC.md` line 125:**
```markdown
**Trust tiers (D68).** Every result carries a trust tier, at least (in ascending order) *self-reported*, *platform-recorded* or *replicated* (§9). G1 and G6 hold for every record whatever its tier. For a **self-reported** result (declared by its author, such as an experiment run on the contributor's own hardware, D67) that is all the log gives: it proves who claimed what and when, not that the work ran as described. Likewise, for **curated public science** (D67), G1 and G6 prove only what the curator recorded and when — neither how the originating lab ran the work nor that the lab authored or endorsed the record (its tier and curator rules are future work, §9). A *platform-recorded* result was run through the platform's recording (§11), and a *replicated* one was confirmed under §12; replication upgrades a self-reported result. Higher tiers carry more weight in the platform's consensus and reputation systems.
```

**`SPEC.md` line 654** (incorporating **m3** below as well):
```markdown
- **Self-reported and curated results** (D67, D68): for an experiment a contributor ran on their own hardware, the log proves who claimed what and when (G1, G6), not that the work ran as described: the platform's recording (§11) and compute accounting (§13) don't cover it, and off-platform selective reporting (unmitigated XB, without O1's live run-family count or §10's plan visibility) isn't visible in the log; it carries the self-reported tier's weight in the platform's consensus and reputation systems until replication upgrades it (§12). For curated public science, G1 and G6 likewise prove only what the curator recorded and when — not how the originating lab ran the work, not that the lab authored or endorsed the record, and not that the summary faithfully represents the source; §11 recording, §13 accounting and off-platform completeness don't cover it (its tier and curator rules are future work, §9).
```

*(If M1 is applied, also update Appendix L line 977's Change text from "the self-reported tier's limit stated in §5 and as a §21 residual" to "the self-reported and curated limits stated in §5 and as a §21 residual".)*

---

### Minor

#### m1. §2 line 61 asserts "aligned open-science labs only" before marking the closed-labs exclusion as an orchestrator's reading

- **Where:** `SPEC.md` line 61 (§2).
- **Problem:** Whether a curator may record closed labs' *published* work is still pending with the CTO. Line 61 currently reads:
  `- Research by closed labs: curated public science covers aligned open-science labs only (D67; that closed labs' work stays out is *the orchestrator's reading* of D67's scope).`
  Stating "aligned open-science labs **only**" as a declarative clause before the parenthetical reads slightly too settled and risks pre-empting the CTO's ruling. Leading with the reading mark makes clear the exclusion is provisional and awaiting confirmation.
- **Exact replacement text (`SPEC.md` line 61):**
```markdown
- Research by closed labs (*the orchestrator's reading* of D67's scope, awaiting confirmation): D67 names aligned open-science labs for curated public science; whether a curator may record closed labs' published work is undecided.
```

---

#### m2. §7.3 line 207 places `(confirmed by the CTO, 2026-12-10)` on the whole `Authenticated state` bullet rather than the HMAC alone

- **Where:** `SPEC.md` line 207 (§7.3).
- **Problem:** Line 203 accurately narrows the confirmation to `except the HMAC on its state and its Appendix A limits, both confirmed by the CTO, 2026-12-10`. However, line 207 puts `(confirmed by the CTO, 2026-12-10)` on the entire `**Authenticated state**` bullet, which also describes the Worker's unconfirmed D64 error-handling rules for unreadable objects (unreadable verified commit/scan state counted as a failure, unreadable latch paging immediately, unreadable audit state skipping the audit step). Scoping the parenthetical to the HMAC keeps line 207 strictly aligned with line 203, D64 (line 733), and Appendix K (line 954).
- **Exact replacement text (`SPEC.md` line 207):**
```markdown
  - **Authenticated state** (HMAC confirmed by the CTO, 2026-12-10). The saved scan state, the audit's progress and the verified commit live in a dedicated R2 bucket, each authenticated with HMAC-SHA256 under the Worker secret `STATE_HMAC_KEY` (at least `MIN_STATE_KEY_LEN` bytes), domain-separated by the object's key; a tag that doesn't verify is evidence of tampering, a safety stop, never a reason to discard the object; an unreadable verified commit or saved scan state stops the run (counted as a failure, never a scan from index 0, which one invocation couldn't finish on a large log), an unreadable latch stops the run and pages at once, and an unreadable audit state pages and skips the audit step without failing the sealing run. Saved scan state is trusted input (D62), and the bucket is writable by anyone with the Cloudflare account's storage access (a leaked R2 token, a misconfigured binding), a weaker boundary than the Worker's secrets; the HMAC makes forging state need the Worker secret. It doesn't stop replaying or deleting an older object the Worker wrote, nor a Cloudflare account compromise (§21): an older object is true of a prefix of the same log, so replay or deletion never causes a wrong verdict, though it can stall sealing until the operator restores state with `bootstrap-worker-state`, or keep the rolling audit from completing (§21).
```

---

#### m3. §21 line 654 mis-cites `XB′` for off-platform selective reporting on own-hardware experiments

- **Where:** `SPEC.md` line 654 (§21).
- **Problem:** Line 654 cites `(XB′)` for off-platform selective reporting on an own-hardware experiment. In §4.1 (lines 99–100), `XB` is "Selective reporting (best of N)" (mitigated on-platform by O1's live run-family count and §10's plan visibility), whereas `XB′` is specifically "Search off-platform, 'confirm' once on-platform" (mitigated by O3 beacon seeds and §16 sealed holdouts). An own-hardware experiment is never confirmed through on-platform dispatch, so unmonitored best-of-N selection off-platform is unmitigated `XB`, not `XB′`.
- **Exact replacement text (`SPEC.md` line 654):**
  *(If applied without M1; if applied with M1, use the combined M1 replacement above.)*
```markdown
- **Self-reported results** (D67, D68): for an experiment a contributor ran on their own hardware, the log proves who claimed what and when (G1, G6), not that the work ran as described: the platform's recording (§11) and compute accounting (§13) don't cover it, and selective reporting off the platform (unmitigated XB, without O1's live run-family count or §10's plan visibility) isn't visible in the log. It carries the self-reported tier's weight in the platform's consensus and reputation systems until replication upgrades it (§12).
```

---

#### m4. Appendix L `Where` and `Decision` omissions against the actual edits

- **Where:** `SPEC.md` lines 973, 975, 976, and 977 (Appendix L).
- **Problem:**
  - Line 973 (Appendix A limits): `Where` omits `§7.3` (line 203 was edited to except the Appendix A limits).
  - Line 975 (§21 CA-compromise residual): `Where` omits `Header` (lines 5 and 7 were edited).
  - Line 976 (D67 interaction models): `Where` omits `Header` (line 5) and `§5` (line 125 cites D67); and `Decision` says `D67, the CTO` even though the row also covers the closed-labs exclusion marked `*the orchestrator's reading*` (compare lines 979–980 for D69, where the reading is separated in `Decision`).
  - Line 977 (D68 trust tiers): `Where` omits `Header` (line 5).
- **Exact replacement text (`SPEC.md` lines 973 and 975–977):**

**Line 973:**
```markdown
| The v0.3.8 Appendix A limits confirmed (the trigger interval, `MAX_CATCHUP_COMMITS`, the `audit.*` settings, `CYCLE_BUDGET_FACTOR`, `alert_after_failures`, `MIN_STATE_KEY_LEN`, `MAX_STATE_KEY_FILE`, `MAX_STATE_FILE_LEN`, `MAX_VERIFIER_LEN`, `MAX_BINDING_FIELD_LEN`); their reading marks removed (D62's design stays *the orchestrator's reading*) | Header, §7.3, Appendix A, §22 (D64), Appendix K | D62, D64, the CTO |
```

**Lines 975–977:**
```markdown
| The §21 residual of a compromised issuing CA accepted | Header, §21, §22 (D66), Appendix K | D66, the CTO |
| All four interaction models in scope; the §2 non-goal on off-platform and closed-lab research replaced by one on vouching for off-platform work (and one keeping closed labs' work out, *the orchestrator's reading*); Q8 tombstoned | Header, §1, §2, §5, §8, §9, §19, §21, §22 | D67, the CTO (closed-labs exclusion: *the orchestrator's reading*) |
| Trust tiers (self-reported, platform-recorded, replicated), part of the record envelope from the start; the self-reported and curated limits stated in §5 and as a §21 residual | Header, §1, §2, §5, §9, §11, §12, §19, §21, §22 | D68, the CTO |
```

---

### Nit

#### N1. §11 line 379 "Every run" jars slightly with the newly added own-hardware sentence

- **Where:** `SPEC.md` line 379 (§11).
- **Problem:** Opening with "Every run goes through a logging fetch proxy in record mode" now slightly conflicts with the added closing clause "an experiment a contributor ran on their own hardware isn't recorded here". Qualifying it as "Every platform run" reads cleanly.
- **Exact replacement text (`SPEC.md` line 379):**
```markdown
- **Record-then-replay (D11).** Every platform run goes through a logging fetch proxy in record mode. Packages, model revisions (auto-pinned to content hashes), datasets, URLs and API responses are recorded as digests, producing a lockfile automatically. Promoting a run means replaying it hermetically against that lockfile. **v1 ships record mode only (D5).** A run recorded this way gives a *platform-recorded* result (D68); an experiment a contributor ran on their own hardware isn't recorded here and is *self-reported* (§9).
```

---

#### N2. §7.9 line 293 narrows D69's "registry changes" to `(§8.3)` without noting `RecipientRegistry` (§15)

- **Where:** `SPEC.md` line 293 (§7.9).
- **Problem:** D69 (line 738) refers generally to "registry changes", whereas §7.9 (line 293) narrows the citation to `(§8.3)` (the extension registry, which §8.3 calls "logged records, effective after `P_param_delay`" rather than `ParamChange`), leaving out §15's `RecipientRegistry`. Writing `(§8.3, and §15's RecipientRegistry if governed the same way)` or `(for example §8.3)` avoids quietly narrowing D69 before §9's schema settles record governance.
- **Exact replacement text (`SPEC.md` line 293):**
```markdown
- **Post-genesis `ParamChange`** (§7.5), not yet built (§7.1). It is needed to rotate timestamp-authority pins before the first pinned issuing CA expires in 2032-06 (§21), to add witnesses (the cutover from the timestamp-authority phase, §7.2, §7.4), and for registry changes (for example §8.3). Until it exists, an authority whose tokens come from an issuing CA it isn't pinned by stops counting; for liveness, `P_k_tsa = 3` of six tolerates three authorities that don't count (Appendix A).
```

---

#### N3. Make the ascending tier order explicit in §9 (and §5)

- **Where:** `SPEC.md` line 344 (§9; see also line 125 in M1 above).
- **Problem:** §9 lists self-reported, platform-recorded, and replicated and then says "Higher tiers carry more weight", leaving the ordering `self-reported < platform-recorded < replicated` implicit in bullet order. Saying "(in ascending order)" makes D68's ordering explicit even as future tiers are added.
- **Exact replacement text (`SPEC.md` line 344):**
```markdown
**Trust tiers (D68, the CTO, 2026-12-10).** Every result carries a trust tier, at least (in ascending order):
```
