# Cross-model review: SPEC v0.3.10 (`spec/v0.3.10`, `3044b8c`)

**Reviewer:** Neon
**Scope:** `git diff origin/main...HEAD -- SPEC.md` against the checked-in deployment docs, runbook, alerting docs, worker READMEs/changelogs, Rust/Python sources, workflow, and `wrangler.jsonc` files.

## Verdict

**Request changes.**

There are no blockers and no public-repository hygiene leaks. Attribution of CTO rulings vs. *the orchestrator's reading* is accurate (and earlier D62–D64 readings remain unconfirmed), external-genesis mode is stated without weakening any RPL guarantee and its cross-tenant signature separation holds unconditionally under `crates/rpl-tlog/src/composite.rs` and `crates/rpl-log-worker/src/config.rs`, and no stale "not deployed" statements remain outside historical version paragraphs.

Four **Major** findings require fixes before merge: two factual deployment discrepancies (`rpl-publisher-worker` was first deployed as `0.1.2`, not `0.1.1`; `rpl-publisher` `0.2.0` was deployed from `878cca8` / `publisher-worker-v0.2.0`, not `a655c4d` / `deploy-production-v1`), the omission of `rpl-alert`'s 5 s `limits.cpu_ms` and unmeasured staging CPU status, and an overclaim plus two missing source-documented blind spots in §21's "Paging blind spots".

---

## Findings

### Blocker

None.

---

### Major

#### M1. §7.1 Import bullet names `rpl-publisher-worker` `v0.1.1` as the version deployed on 2026-12-11, but production was deployed from `v0.1.2`

- **Location:** `SPEC.md` line 189
- **Evidence:** At tag `deploy-production-v1` (`a655c4d`), `crates/rpl-publisher-worker/Cargo.toml` is `version = "0.1.2"`. Per `crates/rpl-publisher-worker/CHANGELOG.md`, `0.1.1` only updated Cargo dependencies and still had `env.dev` only; `0.1.2` added `env.staging`, `env.production`, their committed configs, and `tail_consumers`.
- **Replacement (`SPEC.md` line 189):**

```markdown
- **Import (D3, done in v0.3.2, D46):** the log model, its non-equivocation proofs, the Merkle bridge and the time-accuracy proof are in `spec/quint/log.qnt` and `lean/` (O23, O26, O27); the verifier is `crates/rpl-tlog`, built on Cloudflare Azul's C2SP crates (tile reading, post-quantum composite and `subtree/v1` verification and per-batch receipts in v0.3, genesis format 2 (D56) and the median `T_ckpt` with `receipt_status` on it (D54) in v0.4.0, seal records and scanning (D57, D59) in v0.4.1, seal nudge and floor-header names (D60) in v0.4.2, tampered tiles reported as read faults rather than forks in v0.4.3, resumable seal scans (D62) in v0.5.0, and genesis format 3 with issuing-CA pins (D66) in v0.6.0); RFC 3161 token verification is `crates/rpl-tsa` (v0.1.0; issuing-CA pins in v0.1.2, D66); the sequencer is `crates/rpl-log-worker` v0.5.0, with `POST /seal`, the seal nudge (D60), the prefix refusals, any number of genesis log keys with failover (D63, from v0.4.0; v0.3.0 accepted a genesis with exactly one log key and verified only the active key's checkpoints, a limit lifted in v0.3.8), tokens verified under the genesis's pin kind (D66, v0.4.1), `POST /init` (v0.4.2, §7.9), the deployed environments' configuration (v0.4.3, the version deployed, D71) and an external-genesis mode for another tenant's log (v0.5.0, D72); the seal publisher's host-agnostic core is `crates/rpl-publisher` v0.2.2 (resumed scans, D62; the rolling audit and the authenticated Worker state, D64; tokens verified under the genesis's pin kind, D66), and the Cloudflare Cron Trigger Worker that runs it, mirroring to a public GitHub repository (D61), is `crates/rpl-publisher-worker` v0.2.0 (D64, built on `rpl-tlog` 0.6.0; deployed as v0.1.2 on 2026-12-11, and as v0.2.0, with the outside heartbeat, D73, on 2026-12-14); the alert Tail Worker is `crates/rpl-alert-worker` v0.1.0 and the freshness check `tools/rpl-freshness` (D73); the operator tool `crates/rpl-ops` builds the genesis (format 3 from v0.2.0, with `ca_pins`, D66) and re-signs a published checkpoint for the failover runbook (`resign-checkpoint`, v0.1.2, D63); reserved composite witness cosignatures and post-genesis `ParamChange` follow. The tlog Rust is built here; the consensus engine depends on it.
```

---

#### M2. §7.9.1 attributes `rpl-publisher` `0.2.0` to `a655c4d` (`deploy-production-v1`) instead of `878cca8` (`publisher-worker-v0.2.0`)

- **Location:** `SPEC.md` line 303
- **Evidence:** `docs/DEPLOYMENTS.md` (lines 10, 12, 34–35) records that `rpl-log` (0.4.3), `rpl-alert` (0.1.0), and initially `rpl-publisher` (0.1.2) were deployed from `main` at `a655c4d` (tag `deploy-production-v1`), and on 2026-12-14 `rpl-publisher` was upgraded to `0.2.0` from `main` at `878cca8` (tag `publisher-worker-v0.2.0`). Grouping `0.2.0 since 2026-12-14` under `deployed from main at a655c4d (tag deploy-production-v1)` misstates what commit and tag production's publisher runs.
- **Replacement (`SPEC.md` line 303, combined with M3 below):**

```markdown
- **Workers:** the sequencer `rpl-log` (`rpl-log-worker` 0.4.3) at `https://rpl.stationhouse.ai`, the seal publisher `rpl-publisher` (`rpl-publisher-worker` 0.1.2 initially; 0.2.0 since 2026-12-14, deployed from `main` at `878cca8`, tag `publisher-worker-v0.2.0`) and the alert Tail Worker `rpl-alert` (0.1.0), all in one Cloudflare account, the one that holds the `stationhouse.ai` zone; the first deployment was from `main` at `a655c4d` (tag `deploy-production-v1`). Each invocation's CPU limit is a deployment setting (Appendix A, *the orchestrator's reading*), more than ten times the heaviest invocation measured on staging for the sequencer and the publisher.
```

---

#### M3. `limits.cpu_ms` omits `rpl-alert`'s 5 s limit, and §7.9.1 / Appendix A overstate staging CPU measurements

- **Location:** `SPEC.md` lines 303, 771, 802
- **Evidence:**
  1. `crates/rpl-alert-worker/wrangler.jsonc` (lines 73–75 and 109–111) sets `"limits": { "cpu_ms": 5000 }` (**5 s**) for `rpl-alert-staging` and `rpl-alert`. Appendix A says `each Worker's wrangler.jsonc` and §7.9.1 says `Each invocation's CPU limit` directly after listing all three Workers, yet both D71 and Appendix A omit `rpl-alert`'s 5 s limit.
  2. `docs/DEPLOYMENTS.md` ("Measured CPU", lines 60–71) measured only the sequencer and the publisher on staging (not `rpl-alert`, whose README estimates "about a millisecond of CPU"), so §7.9.1's "more than ten times the heaviest invocation measured" should be scoped to the sequencer and the publisher (and marked *the orchestrator's reading* inline for consistency).
  3. In `docs/DEPLOYMENTS.md`, sequencer initialization measured `1.4 to 1.8 s` — heavier than a seal's `1.4 s` — so Appendix A's "The heaviest measured" should include initialization alongside rounds and seals.
- **Replacements:**
  - `SPEC.md` line 303: see combined replacement in M2 above.
  - `SPEC.md` line 771:

```markdown
| D71 | The first deployment (§7.9.1), live since 2026-12-11: the sequencer, the seal publisher and the alert Tail Worker in one Cloudflare account, the one holding the `stationhouse.ai` zone, deployed from tag `deploy-production-v1`; the region `wnam` for the Durable Objects and the R2 buckets; a WAF Skip rule exempting only the log's hostnames from the zone's Security Level and Browser Integrity Check; the mirror's push token a fine-grained token of the CTO's own account, limited to the mirror's contents, until a GitHub App per environment replaces it; the log started by an operator-only `POST /init` that appends nothing but the genesis (§7.9); per-invocation CPU limits of 30 s (sequencer), 60 s (publisher) and 5 s (alert Worker) | the CTO: the region (2026-12-10), the Skip rule and the push token (2026-12-11, the zone's plan refusing a configuration rule and no machine account existing). `POST /init` and the CPU limits are *the orchestrator's reading* |
```

  - `SPEC.md` line 802:

```markdown
| `limits.cpu_ms` | Deployment setting (each Worker's `wrangler.jsonc`): the CPU limit of one invocation. The heaviest measured (staging, 2026-12-11): a sequencer round that signs a checkpoint 2.2 to 2.6 s, initialization 1.4 to 1.8 s, a seal 1.4 s, a publisher run 0.27 to 0.58 s (`rpl-alert` was not measured separately; its README estimates about 1 ms per invocation) (§7.9.1; D71; *the orchestrator's reading*) | **30 s** (sequencer), **60 s** (publisher), **5 s** (alert Worker) |
```

---

#### M4. §21 "Paging blind spots" overclaims what the freshness check catches and omits two documented blind spots

- **Location:** `SPEC.md` line 687
- **Evidence:**
  1. **Overclaim:** Line 687 says: `Whoever holds the heartbeat's ping URL (a Cloudflare account compromise does) can ping it to hide a stopped publisher, though not from the freshness check.` That fails in two cases established by the sources:
     - On an **idle** log (`L = M`, production's current state under D69), the freshness check never pages (contradicting the very next sentence of line 687).
     - On a **non-idle** log under a **Cloudflare account compromise**, the attacker also holds `LOG_SIGNING_KEY` and `GITHUB_TOKEN` (§21 line 684) and can push unsealed log-signed checkpoints to the mirror; `tools/rpl-freshness/README.md` (lines 62, 87–89) and `rpl_freshness.py` (line 39) explicitly state that the freshness check verifies no signatures and checks only the mirror's head size (not counted seals), so unsealed checkpoints satisfy it. Thus the freshness check catches a spoofed heartbeat only while new entries stay uncovered by the mirror.
  2. **Missing source-documented residual (shared Slack webhook):** `crates/rpl-alert-worker/README.md` ("Limits and residuals", lines 214–216) states that `rpl-alert` and `rpl-freshness` share the single production Slack incoming webhook (the CTO, 2026-12-11), so a Slack outage or a revoked webhook silences **both** at once, leaving only Healthchecks.io's email integration.
  3. **Missing source-documented residual (no signature/seal verification in freshness check):** `tools/rpl-freshness/README.md` (lines 62, 87–89) states as "Missed by design" that `rpl-freshness` verifies no signatures and reads mirror head size rather than counted seals, so a GitHub-only writer mirroring a genuine unsealed log checkpoint makes entries look covered to it.
- **Replacement (`SPEC.md` line 687):**

```markdown
- **Paging blind spots** (D73, §7.9.2): the Tail Worker runs in the same Cloudflare account as the log, so a Cloudflare outage or account compromise silences it; both the Tail Worker and the freshness check post to the same Slack webhook, so a Slack outage or a revoked webhook silences both, leaving only the outside heartbeat's email integration; the freshness check runs only when GitHub's scheduler fires it, which can delay or skip runs (and stops a public repository's schedules after 60 days without activity, which the missing weekly post shows), and it verifies no signatures and reads the mirror's head size rather than counted seals, so mirroring an unsealed log-signed checkpoint makes entries look covered to it; the outside heartbeat shows only that the publisher completes runs, not that the log answers relying parties. Whoever holds the heartbeat's ping URL (a Cloudflare account compromise does) can ping it to hide a stopped publisher: the freshness check catches that only when new entries stay uncovered by the mirror, not on an idle log and not if a Cloudflare compromise (which also holds `GITHUB_TOKEN`) pushes unsealed checkpoints to the mirror. Neither the Tail Worker nor the freshness check pages about an idle log, since nothing asks how old the newest seal is; the heartbeat pages if the publisher stops completing runs, idle or not.
```

---

### Minor

#### m1. §7.9.1's Skip rule implies the Cloudflare publisher Worker relies on it

- **Location:** `SPEC.md` line 306
- **Evidence:** `docs/DEPLOY.md` (lines 141–145, 896) states that the Skip rule protects automated external `GET` clients (researchers' tools, monitors, the freshness check, `rpl-publisher check-mirror`), whereas the publisher Worker's same-zone subrequests already skip WAF rules. Writing "a verifier or the publisher" suggests the publisher Worker depends on the Skip rule.
- **Replacement (`SPEC.md` line 306):**

```markdown
- **The zone rule** (the CTO, 2026-12-11): a WAF custom rule with the Skip action exempts only the log's hostnames from the zone's Security Level and Browser Integrity Check, so a challenge page never answers a verifier, the freshness check or an outside publisher. (The zone's plan refuses a configuration rule that turns Security Level off.)
```

---

#### m2. Appendix M intro wording and `Where` column omissions

- **Location:** `SPEC.md` lines 1034, 1039–1042, 1046
- **Evidence:**
  1. Line 1034 states `Every change here records a ruling of the CTO's, dated in its row, except those marked *the orchestrator's reading*`, but line 1039 (`The first deployment recorded as deployment facts...`) carries `D71` with neither a CTO date nor a reading mark because it records deployment facts.
  2. Lines 1040, 1041, and 1042 (region `wnam`, WAF Skip rule, push token) omit `Header` from `Where`, even though the Header's v0.3.10 paragraph (line 5) explicitly records all three. Likewise line 1046 (paging thresholds) omits `Header` and `§22 (D73)` (both state that the thresholds are *the orchestrator's reading*).
- **Replacements:**
  - `SPEC.md` line 1034:

```markdown
Every change here records a ruling of the CTO's (dated in its row), a deployment fact, or *the orchestrator's reading*, which awaits the CTO's confirmation.
```

  - `SPEC.md` lines 1039–1042:

```markdown
| The first deployment recorded as deployment facts: Workers, account, commits and tags, the committed genesis, the first seal, staging run and torn down; the "not yet deployed" statements replaced | Header, §7.1, §7.8.1, §7.9.1, §22 (D70, D71) | D71 (deployment facts) |
| The region `wnam` for the Durable Objects and the R2 buckets | Header, §7.9.1, §22 (D71) | D71, the CTO (2026-12-10) |
| The zone's WAF Skip rule for only the log's hostnames; its availability cost a §21 residual | Header, §7.9.1, §21, §22 (D71) | D71, the CTO (2026-12-11) |
| The mirror's push token a fine-grained token of the CTO's own account, limited to the mirror's contents, until a GitHub App per environment replaces it; its expiry and its tie to one account a §21 residual | Header, §7.9.1, §21, §22 (D71) | D71, the CTO (2026-12-11) |
```

  - `SPEC.md` line 1046:

```markdown
| The paging thresholds: the freshness schedule, `EARLY_PAGE_MINUTES`, `CONSECUTIVE_FAILURES`, the weekly post, the repeat and quiet hours, `MAX_POSTS_PER_HOUR`, the heartbeat's period and grace and its `TIMEOUT_MS` | Header, §7.9.2, §22 (D73), Appendix A | D73, *the orchestrator's reading* |
```

---

### Nit

#### n1. §7.9.2 can state explicitly which verdicts send no heartbeat ping

- **Location:** `SPEC.md` line 315
- **Evidence:** In `crates/rpl-publisher-worker/src/heartbeat.rs` (lines 74–78) and `src/run.rs` (lines 240–258), `Verdict::Done` pings `<url>`, `Verdict::Latched` reports to `<url>/fail`, and `Verdict::Stopped`, `Verdict::NoState`, and `Verdict::Failed` send nothing. Naming the silent verdicts makes the parenthetical self-contained.
- **Replacement (`SPEC.md` line 315):**

```markdown
3. **Outside both:** the seal publisher pings its own check on Healthchecks.io, a dead-man's switch, after every completed run, and reports a safety stop to the check's failure endpoint at once; already-latched, failed and unreadable-state runs send nothing (so the check stays down until a run completes); the service pages (Slack and email) when no ping has arrived for the check's period plus its grace, or on a failure report. The ping URL is a Worker secret.
```

#### n2. §7.9.2 says "first 25 hours" where `docs/DEPLOY.md` says "about 25 hours"

- **Location:** `SPEC.md` line 317
- **Evidence:** `docs/DEPLOY.md` (line 760) says `one scheduled run in about 25 hours` (and `docs/DEPLOYMENTS.md` line 20 shows the schedule was enabled at `2026-12-12 00:08 UTC`, 27 minutes after `POST /init`).
- **Replacement (`SPEC.md` line 317):**

```markdown
The CTO chose the Tail Worker and the freshness check (2026-12-10), one Slack webhook for every environment, each message naming its environment (2026-12-11), and Healthchecks.io for the outside heartbeat, keeping the freshness check alongside it as long as it costs nothing (2026-12-14; the repository is public, so its scheduled runs use no paid minutes). The thresholds are *the orchestrator's reading* (Appendix A). The heartbeat lives outside both providers because GitHub's scheduler proved unreliable: it fired one scheduled run in about 25 hours of the first deployment (§21).
```

#### n3. §7.9 first paragraph omits `/init` from the `SEAL_TOKEN` list

- **Location:** `SPEC.md` line 292
- **Evidence:** Line 294 immediately explains that `SEAL_TOKEN` also gates `POST /init`, so updating line 292 avoids a momentary inconsistency.
- **Replacement (`SPEC.md` line 292):**

```markdown
**The first deployment is the log substrate only** (the CTO, 2026-12-10): the genesis (§7.8.1), the sequencer (§7.1), sealing (§7.2), the checkpoint mirror (§7.3) and the publisher Worker's audit (§7.3). The records layer, meaning the §9 schema, the consensus engine integration and the contracts of the interaction models (D67), is deployed in later versions. Until then no record entries are appended, so the log holds only log-level entries: the genesis, seal records and any seal nudges (§9). *The orchestrator's reading* of how: the production sequencer's `SUBMIT_TOKEN` stays unset, so `POST /add-entry` fails closed (`401`), while the operator's separate `SEAL_TOKEN` keeps `/seal`, `/seal/nudge` and `/init` working.
```

#### n4. §7.5 parenthetical on deployment settings still names only sequencer or publisher configuration

- **Location:** `SPEC.md` line 225
- **Evidence:** Appendix A now includes deployment settings for the alert Worker, freshness check, and outside heartbeat check (D71, D73) in addition to sequencer and publisher settings.
- **Replacement (`SPEC.md` line 225):**

```markdown
- **Every `P_*` parameter in Appendix A needs cosignatures from `P_k_cust` custodians as well as the operator**, except a narrow operational allowlist: `P_seal`, `P_batch`, `P_cert`, `P_budget`. (Deployment settings such as `max_entry_size`, the Workers' limits and the paging thresholds (Appendix A, D64, D71, D73) are operational configuration, not `ParamChange` parameters.) (Before custodians exist, `P_tsa_list` and `P_k_tsa` may change by operator-signed `ParamChange` with `P_param_delay` seals' notice as a bootstrap residual; once custodians exist, this rule applies in full; §7.2, §21.)
```

---

## Checks Verified Clean

1. **Attribution:** All CTO rulings (2026-12-10 `wnam`, Tail Worker + freshness check; 2026-12-11 WAF Skip rule, fine-grained push token on the CTO's account / GitHub App replacement, one Slack webhook, external-genesis request; 2026-12-14 Healthchecks.io and keeping the freshness check while free) are attributed with exact dates. `POST /init`'s design, the CPU limits, external-genesis mode's rules, and every new paging threshold in Appendix A are marked *the orchestrator's reading*. Earlier readings (D62, D63, and D64 beyond HMAC and limits) remain unconfirmed.
2. **External-genesis mode (§7.1, §7.8, D72):** Verified against `crates/rpl-log-worker/src/config.rs`, `build.rs`, and `crates/rpl-tlog/src/composite.rs`. `ExternalGenesis::resolve_with` enforces `!(prefix.starts_with(RPL_CONTEXT_PREFIX) || RPL_CONTEXT_PREFIX.starts_with(prefix))` (so `ctx = ctx_prefix ‖ origin ‖ genesis_pin` differs from any RPL `ctx` at some byte `< min(len)` unconditionally, even for identical origin/pin/key) and `key_id_domain != RPL_KEY_ID_DOMAIN` without `0x00` (a second separation inside `M`). `Config::check_mode` and `check_external_dir` prevent `RPL_EXTERNAL_DIR` from affecting RPL's own environments, and RPL's genesis format still forbids `BootstrapPhase::Unattested`.
3. **Other facts in §7.8.1, §7.9, §7.9.1, §7.9.2, Appendix A:** Production genesis bytes (`crates/rpl-log-worker/genesis.production.bin`, 5,545 bytes) and pin (`f7e3b32d710af49abca2fdd15caeb22f8789346e10839c473a077c90e202d893`), live timestamp (`2026-12-11, 23:41 UTC`), first seal (`2026-12-12 00:00 UTC`, size 1, all six authorities), staging dates (`2026-12-11` / `2026-12-12`), `POST /init` semantics and §21 Azul routing residual, and all nine paging threshold rows (`7,22,37,52`, `30 min`, `2 runs`, `Mondays, 09:00 UTC`, `6 h`, `24 h`, `20 messages`, `10 min / 40 min`, `10 s`) match the code and docs verbatim.
4. **No stale "not deployed" statements:** Every "not deployed" / "not yet deployed" statement outside the historical v0.3.9 paragraph and Appendix L has been replaced.
5. **Public-repository hygiene:** No private names, local paths, Cloudflare account IDs, KV namespace IDs, webhook/ping URLs, or secrets appear in the diff; only the services already named in the sources (`Cloudflare`, `GitHub`, `Slack`, `Healthchecks.io`) and public repo identifiers appear.
