# Cross-model review: SPEC v0.3.11 (`spec/v0.3.11`, `53b9a44`)

**Reviewer:** Neon
**Scope:** `git diff origin/main...HEAD -- SPEC.md` (compared against `spec-v0.3.10` / `4903fe0` and `spec-v0.3.9`..`spec-v0.3.10`)

## Verdict

**Request changes.**

There are **no Blockers**, **no Majors**, and **no public-repository hygiene leaks**. Every substantive confirmation matches the CTO's 2026-12-14 ruling, all ten Appendix A rows (`limits.cpu_ms` plus the nine paging-threshold rows) and all inline §7.9 / §7.9.1 / §7.9.2 marks are updated cleanly, no other reading mark changed, and no non-spec files or unrelated content changed.

Three **Minor** findings (and one **Nit**) need small text fixes so the Header, §22, Appendix M, and Appendix N agree without stale provisional markers:

1. Appendix M's intro sentence still states that `*the orchestrator's reading*` rows await confirmation, even though all four v0.3.10 readings are now confirmed (**m1**).
2. §22 (D71–D73) and Appendix M retain the italic `*the orchestrator's reading*` marker on confirmed items, contradicting `Conventions`, Appendix N's "reading marks removed", and every prior confirmation in the spec (**m2**).
3. Header line 5's enumeration of unchanged readings omits D67's still-unconfirmed schema constraint and legal review (from v0.3.9) and earlier unconfirmed readings (**m3**).

---

## Summary of checks

1. **Reading marks (against `spec-v0.3.10`):**
   - Verified every reading mark added in `spec-v0.3.9..spec-v0.3.10`: Header v0.3.10 paragraph (3 marks removed + confirmation sentence added), §7.9 (`POST /init`, confirmed), §7.9.1 (Workers' CPU limits, confirmed), §7.9.2 (paging thresholds, confirmed), §22 (D71–D73, marked confirmed, italics issue in **m2**), Appendix A (`limits.cpu_ms` + 9 paging-threshold rows, all 10 marked `value confirmed by the CTO, 2026-12-14`), Appendix M (4 rows marked confirmed, stale intro in **m1** and italics issue in **m2**).
   - Verified no other reading mark changed anywhere in `SPEC.md`: D62, D63, D64 beyond HMAC & limits, D67's schema constraint and legal review, D69's `SUBMIT_TOKEN` mechanism and `ParamChange` priority, the tile read-fault reading, and the v0.3.2 O3/O23 readings are all untouched.
2. **Cross-section agreement & scope:**
   - Only `SPEC.md` changed (`git diff --stat origin/main...HEAD`: 1 file, +36 / −23). Only the Header, Frozen paragraph, §7.9, §7.9.1, §7.9.2, §22 (D71–D73), Appendix A (10 rows), Appendix M, and Appendix N were touched.
   - Appendix N's `Where` and `Decision` cells match the edited sections (once **m1** and **m2** are applied). Header line 5 has one omission (**m3**) and one minor cross-reference asymmetry (**n1**).
3. **Public-repository hygiene:**
   - Clean. No private names, paths, emails, account IDs, or secrets appear anywhere in the diff.

---

## Findings

### Blocker

None.

---

### Major

None.

---

### Minor

#### m1. Appendix M's intro sentence still says v0.3.10's readings await the CTO's confirmation

- **Location:** `SPEC.md` line 1036
- **Problem:** Line 1036 still reads in the present tense: `Every change here records a ruling of the CTO's (dated in its row), a deployment fact, or *the orchestrator's reading*, which awaits the CTO's confirmation.` All four of v0.3.10's readings in Appendix M (lines 1040, 1045, 1046, 1048) were confirmed on 2026-12-14 (v0.3.11), so zero rows in Appendix M await confirmation anymore. Leaving line 1036 unchanged creates a direct disagreement between Appendix M's intro, its own rows, and Appendix N (compare Appendix K line 991, which v0.3.9 updated to past tense and noted the confirmation date and appendix).
- **Exact replacement text (`SPEC.md` line 1036):**

```markdown
Every change here records a ruling of the CTO's (dated in its row), a deployment fact, or a reading of the orchestrator's; the CTO confirmed all four of v0.3.10's readings on 2026-12-14 (v0.3.11, Appendix N).
```

---

#### m2. Confirmed rows in §22 (D71–D73) and Appendix M retain the italic `*the orchestrator's reading*` marker

- **Location:** `SPEC.md` lines 773–775 (§22 D71–D73) and lines 1040, 1045, 1046, 1048 (Appendix M)
- **Problem:** Per **Conventions** (`SPEC.md` line 28), `New proposals are marked *the orchestrator's reading* until confirmed.` Across the entire rest of `SPEC.md`, every confirmed reading drops the italics to plain roman `the orchestrator's reading` once confirmed (Header line 11; §7.3 line 206; §7.8 line 254; §22 D49 line 751, D56 line 758, D58–D61 lines 760–763, D66 line 768; Appendix A line 815; Appendix G line 952; Appendix J line 987; Appendix K lines 1000, 1002, 1005, 1007–1008), keeping italic `*the orchestrator's reading*` strictly for unconfirmed proposals. Moreover, Appendix N (lines 1057–1060) states `its reading marks removed` / `their reading marks removed` for `§22 (D71)`–`§22 (D73)` and `Appendix M`, yet all seven confirmed lines still carry the italic marker. Dropping the italics matches D61 (line 763), Appendix J (line 987), and Appendix K (lines 1000, 1002, 1005, 1007–1008).
- **Exact replacement text:**

**`SPEC.md` lines 773–775:**
```markdown
| D71 | The first deployment (§7.9.1), live since 2026-12-11: the sequencer, the seal publisher and the alert Tail Worker in one Cloudflare account, the one holding the `stationhouse.ai` zone, deployed from tag `deploy-production-v1`; the region `wnam` for the Durable Objects and the R2 buckets; a WAF Skip rule exempting only the log's hostnames from the zone's Security Level and Browser Integrity Check; the mirror's push token a fine-grained token of the CTO's own account, limited to the mirror's contents, until a GitHub App per environment replaces it; the log started by an operator-only `POST /init` that appends nothing but the genesis (§7.9); per-invocation CPU limits of 30 s (sequencer), 60 s (publisher) and 5 s (alert Worker) | the CTO: the region (2026-12-10), the Skip rule and the push token (2026-12-11, the zone's plan refusing a configuration rule and no machine account existing). `POST /init` and the CPU limits, the orchestrator's reading in v0.3.10, were confirmed by the CTO on 2026-12-14 (v0.3.11) |
| D72 | External-genesis mode (`rpl-log-worker` 0.5.0): the sequencer can run another tenant's log, whose leaf 0 is opaque bytes pinned by its `tlog-tiles` leaf hash, under that tenant's own context prefix and key-ID domain (neither RPL's, and no prefix relation with RPL's prefix in either direction) and its own code-1 keys, with an unattested policy (no witnesses or authorities, so no seals); with no such configuration, RPL's mode is unchanged byte for byte. `rpl-ops resign-checkpoint` stays RPL-only | built at the CTO's request (2026-12-11), so that the consensus engine's log runs on this code; the mode's rules, the orchestrator's reading in v0.3.10, were confirmed by the CTO on 2026-12-14 (v0.3.11) |
| D73 | Monitoring and paging (§7.9.2): a Tail Worker inside Cloudflare, a freshness check on GitHub reading only the public endpoints, and an outside heartbeat on Healthchecks.io, which the seal publisher pings after every completed run and to which it reports a safety stop at once; one Slack webhook for every environment | the CTO: the Tail Worker and the freshness check (2026-12-10), one webhook (2026-12-11), Healthchecks.io, and keeping the freshness check alongside it while it costs nothing (2026-12-14). The thresholds (Appendix A), the orchestrator's reading in v0.3.10, were confirmed by the CTO on 2026-12-14 (v0.3.11) |
```

**`SPEC.md` line 1040:**
```markdown
| The log is started by an operator-only `POST /init` (gated by `SEAL_TOKEN` in every bootstrap phase) that appends nothing but the genesis, is idempotent and touches neither the seal floor nor the seal gate; its dependency on Azul's routing a §21 residual | Header, §7.1, §7.9, §21, §22 (D71) | D71, the orchestrator's reading; confirmed by the CTO (2026-12-14, v0.3.11) |
```

**`SPEC.md` lines 1045–1046:**
```markdown
| The Workers' per-invocation CPU limits (the alert Worker's included), with the staging measurements | §7.9.1, §22 (D71), Appendix A | D71, the orchestrator's reading; confirmed by the CTO (2026-12-14, v0.3.11) |
| External-genesis mode: another tenant's log on the sequencer under its own binding and keys, with an unattested policy; RPL's mode unchanged, and an RPL genesis still forbidding the unattested phase | Header, §7.1, §7.8, §22 | D72, built at the CTO's request (2026-12-11); its rules the orchestrator's reading, confirmed by the CTO (2026-12-14, v0.3.11) |
```

**`SPEC.md` line 1048:**
```markdown
| The paging thresholds: the freshness schedule, `EARLY_PAGE_MINUTES`, `CONSECUTIVE_FAILURES`, the weekly post, the repeat and quiet hours, `MAX_POSTS_PER_HOUR`, the heartbeat's period and grace and its `TIMEOUT_MS` | Header, §7.9.2, §22 (D73), Appendix A | D73, the orchestrator's reading; confirmed by the CTO (2026-12-14, v0.3.11) |
```

---

#### m3. Header v0.3.11 summary omits D67's still-unconfirmed reading (and earlier unconfirmed readings) when listing what stays `*the orchestrator's reading*`

- **Location:** `SPEC.md` line 5
- **Problem:** Line 5 reads: `No other reading changes: D62 and D63, and D64 beyond the HMAC and its limits, stay *the orchestrator's reading*, as do the SUBMIT_TOKEN mechanism of D69 and the ParamChange priority.` Because it enumerates v0.3.8's D62–D64 and v0.3.9's D69 immediately after `No other reading changes:`, omitting v0.3.9's D67 reading (that nothing goes into the log that could ever have to be removed, plus a pre-launch legal review of the §9 schema) makes the list read as exhaustive while disagreeing with Header line 9, §2 line 65, §9 lines 376 & 385 (`awaiting the CTO's confirmation`), §21 Q12 line 711, §22 D67 line 769, and Appendix L lines 1024 & 1027. Earlier unconfirmed readings (the tile read-fault reading in §7.1 / Appendix K line 996, O3's `+ 1 s` bound, and O23's lower-middle median) also remain marked `*the orchestrator's reading*`.
- **Exact replacement text (`SPEC.md` line 5, also incorporating n1 below):**

```markdown
**v0.3.11** (Appendix N) records the CTO's confirmation (2026-12-14) of v0.3.10's four readings: how `POST /init` starts the log (§7.9), the Workers' CPU limits (§7.9.1, Appendix A), external-genesis mode's rules (D72) and the paging thresholds (§7.9.2, Appendix A). No other reading changes: D62 and D63, D64 beyond the HMAC and its limits, D67's schema constraint and legal review, D69's `SUBMIT_TOKEN` mechanism and `ParamChange` priority, and earlier unconfirmed readings stay *the orchestrator's reading*.
```

---

### Nit

#### n1. Header v0.3.11 summary omits `Appendix A` on the Workers' CPU limits

- **Location:** `SPEC.md` line 5
- **Problem:** Line 5 cites `(§7.9.2, Appendix A)` for the paging thresholds but only `(§7.9.1)` for the Workers' CPU limits, even though `limits.cpu_ms` is updated in Appendix A (line 804) and Appendix N (line 1058) cites `Appendix A` for it.
- **Exact replacement text (`SPEC.md` line 5):** See the combined replacement in **m3** above. (Standalone without **m3**, change `the Workers' CPU limits (§7.9.1)` to `the Workers' CPU limits (§7.9.1, Appendix A)`.)
