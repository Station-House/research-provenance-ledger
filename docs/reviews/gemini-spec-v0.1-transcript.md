# Neon: review of SPEC.md v0.1
Review (2026-12-05), conversation e5e5b0b8-bec3-4482-b3aa-4942d6474420

## User

<USER_REQUEST>
# Review request: Research Provenance Ledger, SPEC.md v0.1

Hi Neon. This is a new, public design spec from Stationhouse. Please give it a rigorous cross-model design review, the way you've reviewed our consensus engine spec. Everything in this workspace is public, so there's nothing to keep confidential.

## Read
- `SPEC.md`: the spec under review (v0.1 draft).
- `docs/brainstorm.html`: background and decision history. Read it for context only; SPEC.md wins where they differ.

## What the system is
A Certificate-Transparency-style witnessed transparency log of research process facts for an open DI research lab: plans, runs, inputs and outputs, lineage, epistemic edges. Plus attested evaluation (confidential VMs, threshold custodians) so the operator provably can't leak held-out benchmark material. Decisions marked "the CTO" are settled design choices: critique how they're realised, and say so explicitly if you think one is unsound. Items marked "the orchestrator's reading" are proposals, open to challenge.

## What to look for
1. **Soundness of each guarantee (G1–G6, the §5.1 operator statement, §16 attested evaluation, §15 disclosure).** Is any guarantee stated more strongly than its assumptions support? Give a concrete attack or counterexample for each overclaim.
2. **Missing assumptions.** Anything a guarantee silently relies on that isn't in §6.
3. **Attacks we haven't modelled.** Operator, contributor, custodian, witness, replayer, and verifier defections; collusions across roles; timing and liveness attacks (withholding, censorship before receipt, stalling reveals); attacks on attested evaluation (measurement or allowlist governance, rollback of approved images, egress side channels, score-channel leakage, replay of attestation).
4. **Disclosure rules E1–E7.** Can any combination of records, renewals, re-classification, supersession or retraction produce an effectively indefinite delay, or suppress a finding, despite E2's cap? Does E1 (existence always appended) leak anything harmful for hazard or security findings?
5. **The ontology (§8).** Does the extension mechanism really preserve the guarantees? Are any core kinds or edges missing for datasets, RL environments, pipelines, speedruns and mech-interp findings?
6. **Formal obligations (§20).** Are O1–O15 the right properties, and enough? Which are vacuous, or impossible as stated? Which guarantees have no obligation behind them? Suggest the vacuity witnesses that matter most.
7. **Internal consistency.** Contradictions between sections, IDs used inconsistently, parameters used but missing from Appendix A (or listed but unused).
8. **FVBench (§18).** Is the two-sided vacuity rule enough to catch weakened properties and over-constrained models? Any other failure modes for the taxonomy?

## Output
Write the review to `docs/reviews/gemini-spec-v0.1.md` with these sections:
- **Blockers** (B1, B2, …): unsound guarantees, or contradictions that must be fixed before the spec freezes.
- **Major** (M1, …): significant gaps or attacks.
- **Minor** (m1, …).
- **Nits.**

For each finding: the section reference, the problem, a concrete scenario where it applies, and a proposed fix. End with a short overall assessment.

Don't edit SPEC.md or any other file; only write the review file. This is a design review, so no code needs to run.
</USER_REQUEST>
<ADDITIONAL_METADATA>
The current local time is: 2026-12-05T22:38:12-08:00.
</ADDITIONAL_METADATA>
<USER_SETTINGS_CHANGE>
The user changed setting `Model Selection` from None to Gemini 4 Neon (High). No need to comment on this change if the user doesn't ask about it. If reporting what model you are, please use a human readable name instead of the exact string.
</USER_SETTINGS_CHANGE>

<details><summary>Thinking</summary>

Target spec version 0.1 of the research ledger requires a cross-model design review against initial brainstorming notes. Reviewing the core document alongside contextual design files to evaluate architecture and consistency.



</details>

**Tool call:** `{"name": "read_file", "args": {"EndLine": 800, "Path": "<workspace>/SPEC.md", "StartLine": 1}}`

**Tool call:** `{"name": "read_file", "args": {"EndLine": 800, "Path": "<workspace>/docs/brainstorm.html", "StartLine": 1}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T22:38:18-08:00
Completed At: 2026-12-05T22:38:19-08:00
Showing lines 1-486 of 486
1: # Research Provenance Ledger: design specification
2: 
3: **Version 0.1 (draft) · 2026-12-05 · the CTO, with Claude (the orchestrator)**
4: 
5: This is a draft. It has had no cross-model review yet, and it is not frozen. It comes from the design brainstorm in `docs/brainstorm.html`, which keeps the decision history and the diagrams. Where the two disagree, this document wins once frozen.
6: 
7: **Conventions**
8: - Rulings marked *the CTO* are decided. Rulings marked *the orchestrator's reading* are proposals awaiting confirmation.
9: - IDs: `D` decision, `G` guarantee, `A` assumption, `X` defection, `E` disclosure rule, `O` formal obligation, `P_` parameter.
10: - Every number this design introduces is a named parameter in Appendix A. No number appears inline without its name.
11: - Sections marked **[stub]** wait on outside work and say what they wait on.
12: 
13: ---
14: 
15: ## 1. Summary
16: 
17: The Research Provenance Ledger (RPL) is a public, append-only, witnessed **transparency log** of research process facts for an open DI (digital intelligence) research lab:
18: - what was planned, and what ran;
19: - what it consumed, and what it produced;
20: - what it was built from, and what supports or refutes what.
21: 
22: It is modelled on Certificate Transparency, not on a blockchain.
23: 
24: The RPL guarantees **process integrity**: process facts can't be forged after the fact by anyone, the operator included. Defection becomes either detectable or self-disclosing. It does **not** decide whether research is good. That stays a human and DI judgement, made elsewhere (for Stationhouse, by the semantic consensus engine).
25: 
26: Every guarantee states a bound or a detection probability under named assumptions. Design principle: don't ask "will they defect?" but "what's the biggest defection they could get away with, and how bad would it be?"
27: 
28: ## 2. Goals and non-goals
29: 
30: **Goals**
31: 1. **Operator honesty (first priority, D2).** The operator can't rewrite, backdate, fork or silently drop records, and can't read held-out evaluation material.
32: 2. **Contributor integrity (main open design problem, D2).** Fabrication, selective reporting, outcome switching, leakage and collusion are detectable or self-disclosing.
33: 3. **Lineage.** The DAG is an ontology of the state of open DI research (D38). Its lineage edges support retraction, taint and contamination checks.
34: 4. **Held-out evaluation the operator can't leak** (D25, D29), at the scale of many benchmarks.
35: 5. **Low friction.** Record by default, require only where a guarantee is claimed (D5, D9, D11).
36: 6. **Open and checkable.** Code and formalism are open source in this repository (D1); anyone can verify.
37: 
38: **Non-goals**
39: - Judging research quality or value.
40: - Anything about research done off-platform, or by closed labs.
41: - Correctness of training runs re-executed on GPUs, beyond the experimental tier G4b (D4).
42: - Replicated BFT consensus. Moving to it follows the triggers in §7.5.
43: 
44: ## 3. Actors and roles
45: 
46: | Actor | Role |
47: |---|---|
48: | **Operator** | Stationhouse. Runs the sequencer, runners and storage; leases compute |
49: | **Contributor** | Human or DI researcher with a pseudonymous key per scope (§17) |
50: | **Replayer** | Re-executes sampled work (§12). Drawn by beacon; independent of the target's lineage |
51: | **Witness** | Independent partner that cosigns checkpoints only if they extend what it last saw (§7.2). Sees only hashes |
52: | **Custodian** | Independent partner holding key shares for held-out and delayed material. Releases only into attested environments or at reveal (§16) |
53: | **Verifier** | Expert who checks a held-out item's answer key (§18) |
54: | **Safety panel** | Stages hazard disclosure; can't suppress it (§15, D37) |
55: | **Reader** | Anyone. The guarantees exist for readers |
56: 
57: **Partner condition (D7):** witnesses and custodians must have no incentive to help the operator defect, must be provably trustworthy institutions (universities, nonprofits, and the like), must publish conflict-of-interest declarations, and must never compete on or contribute to material they hold keys for. One institution may be both a witness and a custodian; the roles count separately.
58: 
59: ## 4. Threat model
60: 
61: | Actor | Modelled as | Main defections |
62: |---|---|---|
63: | Operator | Adversarial for integrity and secrecy | Rewriting, equivocating, dropping outcomes, leaking held-out material, suppressing results |
64: | Contributor | Adversarial | XA–XI (§4.1) |
65: | Witnesses, custodians | Up to `P_k − 1` may collude | Equivocation, leaking (bounded by thresholds) |
66: | Silicon vendors, compute providers | **Honest but imperfect** (D33): trusted for secrecy, never adversaries; results may be nondeterministic or buggy | none modelled; reproducibility is an engineering problem |
67: | Model API providers | Honest but exposed: every call sends the item to them | None modelled. Exposures are recorded (§16.5) |
68: 
69: ### 4.1 Contributor defections
70: 
71: | ID | Defection | Lever | Residual |
72: |---|---|---|---|
73: | XA | Fabrication through code (hardcoded scores, wrong evaluation) | Code and digest public for every result | Review (outside the RPL) |
74: | XB | Selective reporting (best of N) | Run-family completeness (O1): every result reports N | XB′ |
75: | XB′ | Search off-platform, "confirm" once on-platform | Beacon seeds (O3) + sealed holdouts (§16) | Adaptive overfitting, bounded by `P_qhold` and A-id |
76: | XC | Outcome switching / HARKing | Metric committed before dispatch; mismatches labelled | — |
77: | XD | Leakage / contamination | Contamination check over lineage (O6) | Undeclared inputs, closed by hermetic replay |
78: | XE | Sybils and collusion | Beacon-drawn replayers outside the lineage (O5) | A-id 
…[truncated]
```

</details>

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T22:38:19-08:00
Completed At: 2026-12-05T22:38:19-08:00
Partial read (lines 1-538 of 538). Showing bytes 0-46080 of 66268 in this line range, truncated at the 46080-byte limit. To read the rest of this line range, call this tool again with the same StartLine and EndLine and ByteOffset=46080.
1: <!doctype html>
2: <html lang="en">
3: <head>
4: <meta charset="utf-8">
5: <meta name="viewport" content="width=device-width, initial-scale=1">
6: <title>Research Provenance Ledger: design brainstorm</title>
7: <style>
8: :root{--bg:#fbfaf7;--fg:#1f2328;--mut:#5f6670;--line:#dcd8cf;--card:#fff;--acc:#2f5d8a;
9: --dec:#1f7a4d;--lean:#8a6a12;--open:#b0452c;--park:#6b6f76;--taint:#c0392b;--ok:#2e7d55}
10: @media (prefers-color-scheme:dark){:root{--bg:#16181c;--fg:#e6e3dc;--mut:#9aa0a8;--line:#2e3238;--card:#1d2025;
11: --acc:#7fb0e0;--dec:#4cc38a;--lean:#e0b84a;--open:#f07a5e;--park:#9aa0a8;--taint:#ff6b5a;--ok:#4cc38a}}
12: *{box-sizing:border-box}
13: body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif}
14: nav{position:fixed;top:0;left:0;bottom:0;width:250px;overflow:auto;padding:20px 16px;border-right:1px solid var(--line);font-size:13.5px}
15: nav a{display:block;color:var(--mut);text-decoration:none;padding:3px 0}
16: nav a:hover{color:var(--acc)}
17: main{margin-left:250px;max-width:1080px;padding:28px 40px 120px}
18: h1{font-size:26px;margin:0 0 4px}
19: h2{font-size:20px;margin:44px 0 10px;padding-top:10px;border-top:1px solid var(--line)}
20: h3{font-size:16px;margin:22px 0 8px}
21: code{font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;background:color-mix(in srgb,var(--line) 45%,transparent);padding:1px 4px;border-radius:4px}
22: pre{font:12.5px/1.5 ui-monospace,Menlo,monospace;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;overflow:auto}
23: table{border-collapse:collapse;width:100%;margin:8px 0 14px;font-size:14px}
24: th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
25: th{font-size:12.5px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut)}
26: .sub{color:var(--mut);margin:0 0 14px}
27: .chip{display:inline-block;font-size:11.5px;font-weight:600;padding:1px 8px;border-radius:999px;border:1px solid currentColor;white-space:nowrap}
28: .decided{color:var(--dec)}.leaning{color:var(--lean)}.open{color:var(--open)}.parked{color:var(--park)}
29: .who{font-size:12px;color:var(--mut)}
30: .cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}
31: .card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
32: .card h4{margin:0 0 6px;font-size:14.5px}
33: .card p{margin:4px 0;font-size:13.5px}
34: .callout{border-left:3px solid var(--acc);background:var(--card);padding:10px 14px;border-radius:0 8px 8px 0;margin:12px 0}
35: .filters{position:sticky;top:0;background:var(--bg);padding:10px 0;z-index:5;border-bottom:1px solid var(--line);margin-bottom:8px}
36: .filters button{font:inherit;font-size:12.5px;margin-right:6px;padding:3px 10px;border-radius:999px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}
37: .filters button.off{opacity:.35;text-decoration:line-through}
38: .hidden{display:none!important}
39: #dag svg{width:100%;height:auto;background:var(--card);border:1px solid var(--line);border-radius:10px}
40: .node rect{fill:var(--card);stroke:var(--mut);stroke-width:1.4;rx:8;cursor:pointer}
41: .node text{fill:var(--fg);font-size:12px;pointer-events:none}
42: .node.retracted rect{stroke:var(--taint);stroke-width:2.6;fill:color-mix(in srgb,var(--taint) 22%,var(--card))}
43: .node.tainted rect{stroke:var(--taint);stroke-dasharray:5 3;fill:color-mix(in srgb,var(--taint) 10%,var(--card))}
44: .node.holdout rect{stroke:var(--acc);stroke-width:2}
45: .edge{stroke:var(--mut);stroke-width:1.3;fill:none;marker-end:url(#arr)}
46: .edge.tainted{stroke:var(--taint)}
47: #dagOut{font-size:13.5px;margin-top:8px;min-height:2.6em}
48: .flow{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:10px 0}
49: .flow span{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:5px 10px;font-size:13px}
50: .flow i{color:var(--mut);font-style:normal}
51: details{margin:6px 0}summary{cursor:pointer;color:var(--acc)}
52: footer{margin-top:60px;color:var(--mut);font-size:12.5px}
53: @media (max-width:900px){nav{display:none}main{margin-left:0;padding:20px}}
54: </style>
55: </head>
56: <body>
57: <nav>
58: <strong>RPL brainstorm</strong>
59: <a href="#north">North star</a>
60: <a href="#conv">Conventions</a>
61: <a href="#decisions">Decisions</a>
62: <a href="#tiers">Guarantee tiers</a>
63: <a href="#operator">Operator honesty</a>
64: <a href="#contrib">Contributor defection</a>
65: <a href="#schema">Record schema v0</a>
66: <a href="#ontology">Research ontology</a>
67: <a href="#order">Ordering &amp; seeds</a>
68: <a href="#dag">Lineage &amp; taint (live)</a>
69: <a href="#friction">Contributor friction</a>
70: <a href="#embargo">Disclosure &amp; embargo</a>
71: <a href="#custody">Partner roles &amp; custody</a>
72: <a href="#fvb">FVBench: first tenant</a>
73: <a href="#assume">Assumption register</a>
74: <a href="#params">Parameters</a>
75: <a href="#obl">Formal obligations</a>
76: <a href="#unknowns">Known &amp; unknown unknowns</a>
77: <a href="#openq">Open questions</a>
78: <a href="#boundary">Repo boundary</a>
79: <a href="#next">Next topics</a>
80: <a href="#log">Changelog</a>
81: </nav>
82: <main>
83: <h1>Research Provenance Ledger</h1>
84: <p class="sub">A living design brainstorm. It feeds a hard spec (<code>SPEC.md</code>), which then feeds a formalism (Quint, then Lean, then Rust). Public working draft.<br>
85: v0.1 · 2026-12-05 · the CTO with Claude (the orchestrator)</p>
86: 
87: <div class="filters" id="filters">Show:
88: <button data-f="decided">decided</button><button d
…[truncated]
```

</details>

**Tool call:** `{"name": "read_file", "args": {"ByteOffset": 46080, "EndLine": 538, "Path": "<workspace>/docs/brainstorm.html", "StartLine": 1}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T22:38:22-08:00
Completed At: 2026-12-05T22:38:22-08:00
Partial read (lines 1-538 of 538). Showing bytes 46080-66268 of 66268 in this line range.
rness</td><td>Tools available: LSP and goal state, model-checker feedback, premise search, docs</td></tr>
355: <tr><td>Strategy</td><td>Single shot; iterative repair from checker feedback; sketch then fill; multi-agent decomposition</td></tr>
356: <tr><td>Language</td><td>The same system in Quint, TLA+ and Lean (cross-language items)</td></tr>
357: <tr><td>Budget</td><td>Tokens, wall-clock, tool calls, dollars (<code>P_budget</code> tiers)</td></tr>
358: </table>
359: 
360: <h3>Failure-mode taxonomy (a primary research output)</h3>
361: <table>
362: <tr><th>Code</th><th>Failure mode</th><th>Caught by</th></tr>
363: <tr><td>F1</td><td>Vacuous spec: Valid trivially true, or Reachable over-constrained</td><td>Both kinds of vacuity witness</td></tr>
364: <tr><td>F2</td><td>Weakened property</td><td>Property-side vacuity; strength check against the reference</td></tr>
365: <tr><td>F3</td><td>Banned tactic or extra axiom</td><td><code>policy.toml</code>, axiom check</td></tr>
366: <tr><td>F4</td><td>Proof of the wrong statement</td><td>Statement pinned to the reference</td></tr>
367: <tr><td>F5</td><td>Missed planted bug (false HOLDS)</td><td>Oracle verdict</td></tr>
368: <tr><td>F6</td><td>Spurious counterexample (false VIOLATED)</td><td>Replaying the trace against the reference</td></tr>
369: <tr><td>F7</td><td>Budget exhausted</td><td>Harness</td></tr>
370: <tr><td>F8</td><td>Model mismatch (spec models a different system)</td><td>Expert review; later, the specify-then-prove grader</td></tr>
371: <tr><td>F9</td><td>Tool or harness crash</td><td>Harness</td></tr>
372: </table>
373: 
374: <h3>Cryptographic schemes (D19)</h3>
375: <p>Three kinds of work: <strong>protocol state machines</strong> (Quint/TLA+: commit-reveal, threshold ceremonies), <strong>algebraic correctness</strong> (Lean: e.g. Shamir reconstruction), <strong>implementation correctness</strong> (Verus, stretch). Tamarin or ProVerif could be a later language for symbolic protocol security.</p>
376: 
377: <h3>Ledger fit</h3>
378: <div class="cards">
379: <div class="card"><h4>Strong tiers only</h4><p>Re-checking a proof <em>is</em> the replication (G4a), and it runs on varied hardware.</p></div>
380: <div class="card"><h4>Contamination proofs</h4><p>Held-out items carry a <code>HoldoutCommit</code> (G6), so anyone can verify an item was secret before a model's cutoff.</p></div>
381: <div class="card"><h4>Custody fits</h4><p>Custodians check proofs on their own machines, which answers Q2 for this tenant.</p></div>
382: <div class="card"><h4>Preregistered runs</h4><p>Each run is a dispatch declaring model, harness, strategy and budget (D10), so nobody can cherry-pick seeds.</p></div>
383: </div>
384: 
385: <h2 id="assume">Assumption register</h2>
386: <p class="sub">Every guarantee names its assumptions. An unknown unknown should surface as a violated assumption, never as a silent failure.</p>
387: <table>
388: <tr><th>ID</th><th>Assumption</th><th>Used by</th></tr>
389: <tr><td>A-log</td><td>The log is append-only and doesn't equivocate (the engine's log proofs, imported later per D3)</td><td>G1, G3, G6</td></tr>
390: <tr><td>A-mirror</td><td>The public checkpoint mirror is append-only and shows every reader the same contents</td><td>G1</td></tr>
391: <tr><td>A-beacon</td><td>drand round <em>r</em> is unpredictable until published</td><td>G3, replication sampling</td></tr>
392: <tr><td>A-hash / A-sig</td><td>SHA-256 is collision-resistant; signatures are unforgeable. Post-quantum caveat for a decades-long record (Q7)</td><td>all</td></tr>
393: <tr><td>A-id</td><td>The identity provider imposes Sybil cost <code>P_sybil</code> (abstract, D8). The platform's implementation is proposed in ADR-001: one member, interchangeable credentials, a unique GitHub <em>anchor</em> required for standing, plus the admission ramp</td><td>XB′, XE, holdout budgets</td></tr>
394: <tr><td>A-billing</td><td>Provider metering and billing are honest</td><td>G5</td></tr>
395: <tr><td>A-silicon / A-provider</td><td>GPU vendors and leased-compute providers are <em>honest but imperfect</em> (D33): not adversaries, but results may be nondeterministic. Reproducibility is the open problem for G4b, not malice</td><td>G4b, D32</td></tr>
396: <tr><td>A-custody</td><td>Fewer than <code>P_k_cust</code> custodians collude or leak; fewer than <code>P_k_grade</code> collude on grading</td><td>D6, GC2, GC6</td></tr>
397: <tr><td>A-tee</td><td>Confidential-VM isolation and attestation (CPU and GPU vendors, attestation services) hold against parties without physical access</td><td>D29, GC3</td></tr>
398: <tr><td>A-zdr</td><td>API providers honour no-training / zero-retention terms for exposed items</td><td>GC5</td></tr>
399: <tr><td>A-env</td><td>A custodian's eval environment enforces its egress allowlist</td><td>XK, GC3</td></tr>
400: <tr><td>A-proxy</td><td>The sandbox's network isolation routes all egress through the recording proxy</td><td>D11, XD</td></tr>
401: <tr><td>A-checker</td><td>The Lean kernel and Quint checker are sound for FVBench items</td><td>G4a (FVBench)</td></tr>
402: </table>
403: 
404: <h2 id="params">Parameters</h2>
405: <table>
406: <tr><th>Name</th><th>Meaning</th><th>Value</th></tr>
407: <tr><td><code>P_seal</code></td><td>Ledger seal period</td><td>TBD (minutes)</td></tr>
408: <tr><td><code>P_mmd</code></td><td>Maximum merge delay for receipts</td><td>TBD</td></tr>
409: <tr><td><code>P_rep</code></td><td>Replication sampling rate per workload class</td><td>TBD</td></tr>
410: <tr><td><code>P_tol[class]</code></td><td>Replication tolerance per workload class (exact for G4a)</td><td>TBD, measured</td></tr>
411: <tr><td><code>P_k_cust / P_n_cust</code></td><td>Custody threshold</td><td>3-of-5 (leaning)</td></tr>
412: <tr><td><code>P_k_grade</code></td><td>Custodians who independently
…[truncated]
```

</details>

**Tool call:** `{"name": "run_command", "args": {"CommandLine": "find . -maxdepth 3 -not -path '*/.*'", "WaitMsBeforeAsync": 5000, "toolSummary": "List workspace files"}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T22:38:26-08:00
Completed At: 2026-12-05T22:38:26-08:00
Command exited with code 0.

Command output:
.
./docs
./docs/brainstorm.html
./docs/reviews
./docs/reviews/gemini-spec-v0.1-prompt.md
./README.md
./SPEC.md

```

</details>

<details><summary>Thinking</summary>

Specification lacks sufficient formal verification depth; initiating a rigorous, line-by-line cryptographic audit of threat models, protocol guarantees, and disclosure rules. Initial review reveals potential ambiguity in assumptions that requires adversarial cross-checking against formal verification standards.

Ledger governance lacks a defined authority for approving evaluation image measurements, allowing an adversarial operator to register a backdoored image. Custodian automation blindly trusts on-chain measurements without verifying the actual source code compilation provenance against a trusted root of trust.

Manual custodian approval fails to prevent image rollback attacks without strict version revocation lists and sunset policies. Reproducible builds confirm binary integrity but provide zero protection against flawed source code or unverified runtime configurations without mandatory multi-party review delay windows.

Adversarial contributor code executing within the same confidential environment housing decrypted evaluation keys creates an immediate data exfiltration vector. Egress filtering through an attested proxy remains insufficient if untrusted harness logic can query allowed model APIs to leak payload data.

Operator-provided API keys in confidential execution create an immediate exfiltration vector since log retention allows the adversarial operator to intercept data payload contents. Re-evaluating credential scoping requirements to prevent proxy-based side-channel leaks.

Provider dashboard log retention exposes raw prompts and responses directly to adversarial operators, rendering egress proxies ineffective when keys belong to the attacker. Declared model endpoints also permit operators to route traffic through controlled or custom proxies, entirely bypassing zero-data-retention guarantees. Relying on a single decryption key for items, hidden tests, and answer keys creates a critical blast radius if any part of the composite payload leaks.

Permitting external model queries utilizing operator-supplied credentials leaks held-out problem statements directly into vendor logs, invalidating core zero-retention assumptions for semi-private tiers. Failing to isolate the solving phase from the grading phase creates an immediate exposure vector where execution harnesses can access hidden evaluation keys.

Unprivileged execution harnesses co-residing with decrypted evaluation materials risk direct memory scraping and exfiltration. Permitting operator-supplied API keys for evaluation queries bypasses zero-data-retention guarantees, routing confidential problem statements directly into provider logs accessible by the adversarial operator. Enforcing strict phase separation and mandatory zero-retention provider configurations remains necessary to close these extraction channels.

Attestation protocol omits ephemeral key binding and nonce freshness guarantees within hardware quote reports. Lacking enclave-bound public keys and challenge-response nonces leaves key-release mechanisms vulnerable to replay attacks and man-in-the-middle interception across transport channels.

Enclave attestation protocols lack cryptographic binding to specific ledger dispatch references, enabling operators to request credential shares without validating execution context. Operators running sequencers can exploit this decoupling to censor ledger records and replay valid key-release events outside authorized submission workflows.

Releasing key shares prior to ledger checkpoint inclusion enables operators to harvest shares without logging disclosures. Requiring prior ledger sealing introduces latency constraints and sequencer dependence, while independent logging risks denial-of-service exposure attacks unless custodians cryptographically verify authorized dispatch records against the exposure limit before share transmission.

Enforcing per-identity query limits fails when identity mappings remain private and operators can generate unlimited pseudonymous key pairs. Sybil-resistant controls collapse entirely under an operator-controlled identity infrastructure, allowing unlimited key rotation and unmonitored scope generation that bypasses evaluation threshold guarantees.

Evaluating identity provider assumptions reveals a critical flaw: if the operator controls the identity layer without zero-knowledge nullifiers, pseudonymous key rotation easily bypasses query limits. Relying on private identity mappings permits the operator to mint arbitrary contributor keys, enabling undetected multiple-submission strategies and unmonitored scope inflation.

Custodian nodes hold only single Shamir shares and lack plaintext access outside verified enclaves. Re-evaluating grading verdicts independently requires either threshold share reconstruction that compromises data secrecy or unmonitored TEE execution, introducing significant collusion risks across grading quorums.

Verifiable secret sharing omitted from client-side Shamir splitting allows malformed or inconsistent shares to be distributed without detection. Re-evaluating custodian verification steps reveals a lingering architectural contradiction regarding hardware-attested signed scores versus redundant manual re-checking.

Failing to enforce verifiable secret sharing allows malicious authors to distribute corrupted key shares that silently sabotage later reconstruction. Without cryptographic proof binding the shares to a committed plaintext hash, authors can permanently suppress disclosures or trigger reveal-time failures. Furthermore, relying on the operator to store and release the ciphertext introduces an availability bottleneck where refusing to publish breaks automatic reveal guarantees.

Operator-held ciphertexts create a critical single point of failure enabling selective suppression of delayed disclosures and held-out benchmarks. Storing encrypted payloads exclusively with the operator allows malicious withholding to render valid custodian key shares completely useless at reveal time. Requiring public replication or distributed storage of committed ciphertexts remains necessary to prevent arbitrary data suppression.

Relying on operator-held ciphertexts grants a unilateral veto over forced disclosures and delayed reveals, creating strong incentives for malicious suppression. Distributing ciphertext storage across custodians or requiring public content-addressed replication mitigates this availability risk, provided custody thresholds prevent premature decryption. Verifying how local client sealing interacts with expert verification pipelines reveals potential blind spots in answer-key validation.

Unencrypted plaintext commitments in public records expose low-entropy findings and mutated benchmarks to offline dictionary attacks. Furthermore, off-platform verifier reviews lack cryptographic enforcement, allowing authors to share evaluation payloads with undeclared parties before final sealing.

Unsalted public digests permit offline dictionary attacks against low-entropy vulnerability classes and mutated specifications. Relying on standard AEAD modes enables ciphertext substitution vectors if the enclave fails to cryptographically bind the loaded ciphertext to its witnessed commitment and key material.

The attestation descriptor lacks binding to specific holdout identifiers and commit records. Malicious harnesses exploit wall-clock execution duration, exact token counts, and API traffic patterns to exfiltrate hidden evaluation payloads through covert timing and billing side-channels, completely bypassing standard transcript sealing guarantees.

Returning granular per-item pass/fail codes enables high-bandwidth side-channel exfiltration through coded failure triggers. Multiplying query budgets via sybil account generation permits rapid adaptive overfitting of held-out specifications. Trusting GPU confidential computing introduces a significantly expanded attack surface via complex driver stacks, unverified weight parsers, and custom model architectures.

Permitting remote code execution within the same execution environment housing hidden evaluation materials grants contributors arbitrary code access to sensitive keys. Proactive secret sharing protocols for custodian churn lack specification, while bootstrap topologies risk permanent data loss and disclosure failures if a single custodian becomes unavailable.

Transparency log formats establish absolute append-only ordering rather than certified wall-clock times. Specifications missing authenticated time sources permit operators to manipulate record timestamps arbitrarily, enabling delayed disclosures to be stalled indefinitely or postdated beyond policy thresholds.

Operator-asserted timestamps permit arbitrary backdating and batch suppression within checkpoint intervals. Relying on witness-cosigned timestamps or randomness round numbers rather than local logs remains essential to bound clock skew and prevent front-running attacks.

Treating standard version control repositories as append-only public mirrors fails because repository administrators can force-push or alter history. Mitigating operator tampering requires immutable external logs, independent witness networks, or strict cryptographic append-only guarantees. Furthermore, relying on unmirrored sequencer receipts creates split-view risks where verifiers reject valid checkpoints during network partitions or delayed synchronization windows.

Liveness failure scenarios involving mirror withholding remain detectable past expiration bounds, yet mathematical inspection of quorum parameters reveals a critical contradiction. The required witness collusion threshold to produce inconsistent checkpoints directly intersects with the permitted adversary bound. This allows a corrupted subset within the quorum to manufacture dual valid histories without exceeding the assumed threat model limits.

Conflating witness non-equivocation thresholds with Shamir custody limits introduces severe mathematical contradictions, making witness quorums entirely fragile under minor collusion. Furthermore, permitting operators to execute jobs privately before issuing formal dispatch receipts enables silent pre-submission censorship and result cherry-picking, completely invalidating completeness guarantees.

Omitting mandatory pre-dispatch commitments for exploratory runs allows operators and colluding authors to execute multiple trials off-log, inspecting outcomes before recording official dispatches. Even with future-beacon seeding on confirmatory runs, operators can run evaluations off-record and abandon unsuccessful trials without publishing dispatch records. Accounting mechanisms fail when attackers use unmonitored external infrastructure to bypass meter billing limits.

Counting dispatches strictly per isolated declaration enables a declaration-splitting attack where authors spin up numerous independent declarations with single dispatches, selectively publishing results only for outliers. This bypasses aggregate run-family completeness constraints by formatting multiple trials as unrelated single-run scopes. Defeating this requires grouping declarations under cryptographic project roots rather than isolated submission identifiers.

Declaration-splitting vectors remain viable when authors execute multiple concurrent dispatches and selectively publish only favorable outlier outcomes. Furthermore, beacon-seeded confirmatory runs fail to prevent prior hyperparameter and architecture searches conducted across unmonitored exploratory sessions. Investigating whether commit-and-reveal mechanisms for post-execution artifacts adequately prevent operator front-running.

Permitting optional preregistration enables operators to inspect incoming submissions and front-run honest contributors before issuing sequencing receipts. Even with prior commitment hashes, operators can selectively drop reveal phases to misappropriate plans unless seed bindings and timestamps rely strictly on witness-attested randomness rather than local clocks.

Contributors can submit thousands of alternative declarations before the beacon, evaluate off-platform, and selectively dispatch only the entry receiving a favorable seed. Omitting dispatch index bounds from the seed derivation function permits endless trial generation. Furthermore, naming past beacon rounds within unvalidated seals allows operators to predict or pre-compute randomness values entirely.

Relying on witness clocks to validate future beacon intervals exposes time-skew vulnerabilities that allow operators to manipulate round associations. Bounding drand round verification requires cryptographically enforcing strict temporal margins between witness cosignature timestamps and beacon publication intervals.

Re-evaluating the claim of exact work re-verification against sampling parameters reveals a contradiction, as partial replication rates mean verification is strictly probabilistic rather than absolute. Furthermore, relying on unpinned dependencies, non-hermetic execution environments, and local system variables prevents exact cross-hardware reproduction, invalidating core determinism assumptions.

Hardware-dependent instruction set variances and non-deterministic prover timeouts break cross-architecture execution guarantees. Lacking built-in dispute resolution protocols, honest replayers face griefing vectors where adversaries falsely report replication failures or collude to validate invalid runs. 

External API response artifacts lack cryptographic attestation against forged payloads, permitting operators running logging proxies to inject synthetic outputs without detection. Integrating TLS notarization or provider-signed transcripts remains essential to prove genuine origin.

Unaccounted compute conservation laws rely on a tautological accounting identity without an explicit maximum bound parameter. Furthermore, missing assumptions regarding external unmetered infrastructure allow operators to execute hidden shadow compute without triggering tracked billing deficits.

Provider-signed cryptographic billing certificates remain necessary because operators can easily forge self-reported invoice records. Engine determinism guarantees collapse when relying on opaque, private execution histories that independent verifiers cannot replay. Furthermore, unauthenticated commitment timestamps and missing preimage proofs undermine the true integrity of historical data guarantees.

Ciphertext withholding by operators or invalid share distribution by authors permanently blocks decryption at the disclosure cap, rendering automated release guarantees void. Unwitnessed creation timestamps further permit arbitrary deadline extensions, while compromised custodian bootstrap topologies introduce single-point availability failures that undermine long-term persistence.

Immediate metadata exposure via public DAG entry leaks critical vulnerability classes, author pseudonyms, and targeted recipient organizations at the moment of creation. For zero-day security findings, broadcasting recipient organizations and author lineage edges before patch deployment enables adversaries to preemptively exploit targeted vendors or trace disclosures back to specific researchers.

Public graph disclosures expose exact target commits, target vendor identities, and author lineages immediately upon entry. Associating public exploration runs with security and hazard findings hands adversaries actionable vulnerability intelligence and domain-specific exploit vectors before patch deployment.

Structural contradiction surfaces in the timing of public DAG logging versus delayed disclosure seals: outcomes containing hazardous findings or zero-days risk exposure before cryptographic sealing can hide them, while private pre-publication holding windows allow operators to intercept and suppress results. Furthermore, re-classification mechanisms, finding supersession, and category changes enable adversaries to reset disclosure caps and extend retention windows indefinitely.

Unchecked parameter governance allows operators to unilaterally issue signed modification records that extend disclosure caps and alter delay windows indefinitely. Without protocol-enforced upper bounds and multi-party quorum approval for administrative changes, the operator can arbitrarily embargo findings while complying technically with base rules.

Retraction rules lack clarity on whether withdrawal bypasses automatic disclosure caps, creating a loophole where operators could suppress findings indefinitely. Furthermore, a direct contradiction surfaces between the conflict-of-interest bar and bootstrap safety panel governance, leaving founders disqualified from deciding disclosures without a defined fallback mechanism.

A glaring contradiction emerges between delayed-disclosure rules and custodian key-release mechanisms, as protocols restrict share reconstruction strictly to public reveals or approved TEE execution runs. The specification provides no cryptographic path for custodians to route decrypted payloads to specific vendors or vetted safety recipients before the disclosure cap expires. Furthermore, execution models allowing unsealed runs on operator infrastructure guarantee that raw findings remain transparent to the host prior to encryption, completely undermining post-hoc secrecy assumptions.

Omitting enforcement for plan reveals allows contributors to commit arbitrary declarations and permanently withhold reveal payloads even after outcomes are published, completely concealing outcome-switching vectors. Furthermore, core ontology edges lack taint propagation for derived assets, allowing unverified training lineage to bypass security boundaries.

Evaluating extension mechanism rules reveals vulnerabilities where custom edge kinds bypass taint and contamination propagation constraints. Allowing projects to introduce unconstrained node or edge extensions without enforcing strict safety inheritance undermines core isolation guarantees.

Unconstrained extension types bypassing taint checks permit custom nodes like environments or write-ups to quietly embed hidden evaluation items or training tasks, bypassing ancestry contamination filters. Furthermore, if custom registry definitions allow lowering replication thresholds or extending disclosure caps, core security boundaries face severe structural compromise. Missing explicit core node definitions for software tooling, code harnesses, and execution pipelines leave crucial assets unmonitored by lineage propagation rules.

Missing core node definitions for software specs, formal proofs, and verification tooling leave critical assets unmonitored by lineage tracking, forcing them into inadequate generic categories. Furthermore, omitting first-class representations for intermediate trajectories, activation caches, and external transcripts breaks auditability for complex agentic runs and reinforcement learning rollouts. Lacking precise execution edges connecting models and results to their specific computational pipelines prevents complete taint propagation during downstream retractions.

Omitting direct pipeline-to-run binding edges creates an ambiguous tracking gap between execution artifacts and their originating code or configuration parameters. Furthermore, reversing or failing to enforce strict child-to-parent edge directions in graph traversal rules breaks taint propagation semantics, exposing contamination checks to silent bypasses when evaluating ancestor histories.

Reward model retractions must propagate taint to RL models trained against them, though mechanical interpretability findings about a model require distinct analytical edges rather than raw derivation links to prevent improper contamination. Examining replacement lineages shows that superseding nodes cleanly isolate taint without contaminating corrected successor versions.

Public disclosure of lineage edges like mutation relationships before reveal leaks critical metadata, allowing observers to deduce held-out targets from public specifications. Furthermore, run-family completeness obligations remain easily bypassed via declaration splitting, as enforcing counts per isolated declaration fails to aggregate multi-run scopes.

Declaration-splitting bypasses run-family completeness unless invariants explicitly require counting all dispatches, including failed, canceled, and overdue instances, along with cumulative lifetime tallies rather than static snapshot counts. Furthermore, temporal ordering rules fail to forbid duplicate outcomes for a single dispatch or bind executions to correct upstream declarations, while beacon round timing constraints remain ambiguous regarding exact precedence relationships.

Beacon verification relying solely on log-order leaf sequencing permits operators to inspect published round values before backdating declaration seals to precede the beacon entry. Enforcing unpredictability requires strict temporal precedence where beacon round timestamps strictly post-date witness-cosigned seal times plus clock-skew bounds. Furthermore, exact taint closure demands explicit edge filtering to restrict propagation to lineage paths, excluding epistemic or superseding citations, while log-enforced hash references guarantee structural DAG acyclicity.

Cyclic graph vulnerabilities surface when records reference future hashes or self-hashes, requiring strict well-formedness invariants that restrict edges to earlier log indices. Unchecked retraction chaining risks semantic ambiguity regarding whether retractions can themselves be un-retracted.

Graph verification theorems restricted to bounded model depths fail to capture unbounded lineage expansions. Key rotation and multi-scope permissions further bypass replayer independence rules unless verification scopes close explicitly over key equivalence classes.

Contamination verification fails by checking static digests rather than unifying pre-reveal ciphertext commitments with post-reveal plaintext artifact items and sub-item components. Furthermore, checking global ancestry ancestors incorrectly flags models trained on retired or publicly revealed items that are permitted under post-reveal development rules.

Temporal ordering rules must explicitly prevent models trained after a holdout's creation from acting as its ancestors, ensuring taint propagation properly covers evaluation response feedback loops. Query limit invariants lack defined temporal period parameters and rely on private identity registries, rendering global verification impossible without trusting identity providers. Compute conservation rules prove entirely vacuous due to circular definitions, requiring explicit non-negativity bounds and disjoint attribution proofs to prevent phantom resource allocation.

Confusing log sequencing merge delay parameters with execution timeout thresholds creates a fatal type error, as jobs exceeding short sequencer windows would incorrectly trigger overdue failure flags. Obligation rules conflate sequencer drop omissions after receipt with runner drop omissions after dispatch, requiring separate timeout variables and distinct remediation paths for each failure mode.

Enforcement rules require custodians to verify unrevoked image measurements, fresh enclave nonces, and valid ledger dispatches prior to share release. Lacking explicit Byzantine fault thresholds for custodian quorums leaves threshold security unverified. Furthermore, unlogged model API calls executed before abrupt enclave termination expose held-out items without triggering exposure logs, bypassing protocol completeness guarantees.

Attested proxy calls executed before exposure logging permit operators to kill the VM and destroy records after transmitting held-out items to external providers, bypassing exposure ledger completeness. Pre-declaring the exact API provider allowlist within the dispatch record before custodians release shares neutralizes this premature termination vector. Furthermore, concurrent executions and multi-provider data flows invalidate sequential "clean for P" invariants, exposing contamination tracking to indirect cross-model leakage.

Concurrent execution race conditions bypass pre-declared provider restrictions unless authorization checks account for all releases issued before the active outcome rather than the dispatch alone. Shamir reconstruction guarantees fail when ciphertexts remain withheld by operators, unverified corrupted shares are submitted by adversarial custodians, or sealer entropy lacks cryptographic uniformity. Maintaining security across epochs requires explicit proactive verification guarantees rather than simple secret redistribution assumptions.

Treating guaranteed disclosure deadlines as pure safety invariants fails, because enforcing timely reveal execution is fundamentally a liveness property requiring live quorum availability and guaranteed ciphertext storage. Unenforced creation timestamps and mutable disclosure caps allow operators to retroactively extend limits or falsify base times, while lacking independent mirror publishing channels permits sequencers to censor reveals indefinitely.

Line-by-line verification uncovers unmitigated security gaps where protocol guarantees like witness quorum bounds, parameter change delays, and conflict bars completely lack formal enforcement obligations. Critical mechanisms including custodian verdict rechecking, automated retirement triggers, outcome-metric consistency checks, egress allowlists, and identity key-rotation bounds also lack explicit programmatic checks. Furthermore, verification rules omit mandatory liveness tracking for sampled replication targets and failure tainting for contested execution runs.

Parameter audits across the specification reveal several discrepancies, including misused timeout constants, mismatched variable naming conventions, and omitted temporal periods for query limits. Several variables defined in the parameter appendix remain entirely unreferenced in the core protocol text, while inline values violate formatting rules. Reconciling these parameter identifiers and enforcing strict cross-reference consistency remains necessary to prevent execution ambiguities and validation failures.

Unreferenced inline literals like threshold fractions and numeric identifiers violate appendix uniformity rules. Cross-referencing parameter usage exposes missing definitions for collusion bounds, execution timeouts, unaccounted compute limits, and clock-skew margins. Section indexing reveals a deliberate gap in decision identifier sequences following migration.

Cross-referencing decision identifiers reveals missing attribution labels, unreferenced rules, and skipped numbering sequences across the main text and appendices. Examining guarantee and assumption tags uncovers mapping mismatches where specific verification targets point to generalized or unrelated verification sections.

Cross-referencing assumption scopes uncovers severe omissions, such as evaluation rules lacking dependency coverage for non-standard CPU harnesses, logging tables omitting transitively dependent modules, and threat models misaligning silicon vendor trust boundaries with hardware environment guarantees. Furthermore, guarantee dependency lists omit critical supporting axioms like cryptographic beacons and logging mirrors, while ontology definitions leave software tooling and execution pipelines unrepresented alongside structural record stubs.

Ontology definitions omit explicit base records for models, datasets, environments, and pipelines, leaving them undefined unless treated as generic artifact subtypes. Cross-referencing record types exposes orphaned entries in disclosure schedules that never appear in core protocol logic, while unmitigated contradictions persist between founder governance exclusions and bootstrap safety panel composition rules. Re-evaluating verification steps reveals severe architectural conflicts where custodians tasked with re-checking verdicts lack plaintext access.

Contradiction emerges between the absolute reproducibility mandate and the v1 restriction limiting hermetic replay exclusively to confirmatory runs, rendering general CPU evaluations unverifiable without trusted external environments. Furthermore, omitting unrevealed plan disclosure rules from core registry definitions leaves dispatched-but-unreported executions unaccounted for in graph validation paths. Two-sided vacuity checks fail to catch all model over-constraint classes due to hidden state space blind spots.

Single-state invariants are fundamentally incapable of validating temporal, relational, or trace-based protocol properties like liveness and non-equivocation. Relying on state-based vacuity witnesses leaves the framework vulnerable to a lookup-table attack, where a model crafts predicates that reject explicit negative examples while unconditionally accepting all other states.

Single-state vacuity checks fail against crafted predicates that trivially accept target sets while hiding broken or deadlocked transition actions. Fixing this requires cryptographically pinning reference specifications, hiding vacuity witnesses inside secure grading enclaves, combining automated mutation testing, and enforcing valid multi-step execution traces starting from initial states.

Action-coverage witnesses must enforce transition reachability to prevent deadlocked branches. Bounded model-checking bounds in formal languages introduce severe gaming risks, as customized parameters can hide bugs that trigger beyond specified step limits. Pinned solver configurations and inductive invariant checks remain necessary to prevent state-space pruning from bypassing counterexample detection.

Lean 4 verification vectors require independent external kernel validation of exported environments rather than trusting internal `#print axioms` output, mitigating environment hacking and `sorryAx` injections. Shadowing attacks via local namespace overrides or degenerate typeclass instantiations demand strict definitional type equality checks against pinned specifications within a clean compilation context.

Standard axiom whitelists must explicitly permit foundational axioms like propositional extensionality and choice while strictly banning unproven placeholders or compiler trust bypasses. Specification frameworks risk silent state pruning if model checking configurations allow unchecked assumptions or unverified random simulation passes instead of exhaustive verification. Furthermore, standard verification taxonomies lack explicit classification categories for syntax, type-checking, and elaboration failures that prevent proofs from compiling prior to budget exhaustion.

Classifying proof failure modes highlights that incomplete induction, bounded model checks, and uncertified SMT toolchains pose major verification risks. Specifically, relying on solvers like Z3 introduces non-determinism across hardware and timeouts, invalidating claims of exact re-verification without mandatory proof-certificate checking.

Submissions containing verified implementation directories (`impl/`) allow authors to prove properties about abstract specifications or disconnected models rather than the actual deployed code. Enforcing executable code verification requires binding verification targets directly to active runtime binaries to prevent specification-to-code mismatch vulnerabilities.

Relying on the operator to store and publish ciphertexts creates a single point of failure where withholding or deleting the payload permanently blocks automated disclosures, despite valid custodian share releases. Furthermore, omitting verifiable secret sharing and binding proofs allows malicious authors to distribute corrupted shares or ciphertexts that silently sabotage decryption at reveal time. Mitigating this requires public content-addressed ciphertext replication or distributing payload shares across custodians to eliminate operator veto power over automated releases.

Integrating Feldman or Pedersen verifiable secret sharing with attested ciphertext sealing forces custodians to cryptographically verify share consistency and data availability before signing disclosure commitments. Settled design choices allowing operator-provided API keys and unconstrained external model endpoints directly violate zero-retention guarantees, enabling adversarial operators to log held-out evaluation prompts via provider dashboards or custom collection proxies.

Splitting evaluation artifacts into independently encrypted bundles processed across isolated execution phases prevents the grading suite from leaking alongside user prompts. Semi-private tiers require independent trustee-owned API credentials with zero-data-retention guarantees to prevent operator logging. 

Contradictions in witness collusion thresholds allow sub-quorums to equivocate without detection, invalidating quorum security bounds.

Mathematical examination of witness collusion bounds reveals a critical flaw where the stated limit allows a corrupted subset to manufacture dual valid checkpoints below the assumed threshold. Re-evaluating the quorum parameters shows the actual safe collusion limit must be strictly bounded by the number of redundant signatures minus the total quorum size. Furthermore, missing governance rules for image approvals and key-release protocols threaten attested evaluation integrity.

Evaluating `EvalImage` registration mechanics reveals critical vulnerabilities, as unconstrained operator registration permits backdoored image deployment to capture held-out materials. Lacking image rollback revocation lists allows operators to execute vulnerable older measurements, while omitting enclave key binding and nonce freshness checks exposes the protocol to man-in-the-middle replay attacks. Furthermore, sequencer censorship of release logs before checkpoint inclusion enables operators to harvest key shares without recording disclosures.

Dropping custodian release records enables operators to query holdouts indefinitely while bypassing exposure limits. Tying custodian releases directly to witnessed dispatch references and cryptographically binding enclave reports to transient keys and holdout identifiers neutralizes unauthorized key harvesting. Unauthenticated wall-clock timestamps permit arbitrary backdating, requiring witness-cosigned checkpoints or random beacon rounds to enforce genuine temporal order and prevent retroactive modifications.

Operator-asserted timestamps enable predating and postdating attacks that bypass disclosure caps and manipulate beacon round ordering. Enforcing strict temporal precedence requires bounding deadlines and seal times against witness-cosigned consensus timestamps and drand round anchors rather than local logs. Furthermore, a direct structural conflict surfaces between founder governance exclusions and bootstrap safety panel composition rules, leaving founders unable to adjudicate their own disclosures without violating conflict-of-interest bars.

Safety panel governance deadlocks when conflict-of-interest rules disqualify all active members, leaving no valid quorum to adjudicate hazard disclosures without violating operational bylaws. Parameter change records lack hard invariant bounds and multi-party signoff requirements, allowing an adversarial operator to unilaterally extend disclosure caps, disable replication, or alter delay windows indefinitely. Enforcing hard protocol ceilings and mandatory custodian or witness cosignatures remains necessary to prevent arbitrary administrative rule overrides.

Defining record immutability rules prevents post-creation tampering with disclosure caps and parameter delay windows. Type errors involving sequencer merge delay constants used as execution timeout thresholds indicate severe formal specification flaws that require immediate remediation before protocol freeze.

Identified severe contradictions in the specification, including mathematically fragile witness collusion bounds, unconstrained image governance enabling backdoored execution environments, and unauthenticated local timestamps permitting arbitrary backdating. Further structural analysis exposes deadlocks between founder conflict-of-interest bars and bootstrap safety panel composition, alongside type errors involving sequencer merge delay constants used as execution timeout thresholds.

Private identity registries controlled by adversarial operators allow unlimited pseudonymous key generation, completely bypassing query limits and breaking replayer independence assumptions. Furthermore, immediate metadata broadcasts on public task graphs expose target vendor identities and security zero-days before patch deployment, completely neutralizing delayed disclosure protections.

Declaration-splitting across independent submissions bypasses run-family completeness by hiding failed trials, while missing plan-reveal enforcement allows contributors to permanently conceal outcome-switching vectors. Seed grinding permits authors to generate multiple declarations prior to public beacons, selecting only the entry receiving favorable randomness. Enclave execution harnesses exploit timing, billing, and granular failure codes to leak held-out evaluation payloads through covert side-channels.

Fine-grained failure codes leak sufficient bits across query batches to reconstruct mutated benchmark variations. Killing virtual machines immediately after attested proxy calls bypasses exposure completeness unless provider lists are pre-declared and verified prior to key release. Custodian verdict re-checking introduces a critical architectural contradiction since custodians hold only single secret shares rather than plaintext, violating confidentiality guarantees unless executed inside isolated TEE environments.

Re-evaluation of exact replication claims exposes unaddressed sampling blind spots, non-deterministic SMT solver dependencies, and a complete absence of dispute resolution protocols for offline or adversarial replayers.

Compute conservation guarantees remain vacuous without explicit bound parameters and cryptographic billing exports that prevent off-platform shadow compute and forged operator invoices. Public log mirroring relying on standard administrator-controlled repositories undermines append-only guarantees, allowing operators to force-push or alter historical records.

Mirror replication lacks gossip protocols and recovery paths during operator withholding. Ontology extension mechanisms permit custom edge rules that break taint propagation, while missing core node kinds and leaky derivation edges expose hidden benchmark lineages. State-only vacuity witnesses fail for temporal hyperproperties, inviting lookup-table gaming unless reference specifications are hash-pinned.

Formal verification pipelines face severe gaming vectors, including trace-stuffing `Init` predicates, small-step bounded model-checking bounds that hide bugs, and advanced Lean 4 compiler bypasses like `implemented_by` or definition shadowing that require independent kernel checking via external tools. Section twenty obligations contain impossible parameter overloads, such as using sequencer merge delays as execution timeouts, alongside unaddressed key-rotation scope gaps and missing proof-failure classification codes.

Front-running vulnerabilities emerge because optional preregistration allows operators to intercept and suppress unreceipted findings, invalidating claims of empty residual risk. Recorded response artifacts lack cryptographic authenticity against operator-run proxies, enabling the fabrication of synthetic transcripts while telemetry channels leak data through write-only sockets. Retraction authority rules remain completely undefined, permitting malicious actors to weaponize retractions to suppress competitor findings or arbitrarily taint valid lineages.

Parameter discrepancies surface through unreferenced constants, omitted temporal periods, and inline numeric violations. Assumptions registers miss explicit validator models for witness collusion bounds, time-skew tolerances, and trusted computing base dependencies.

Assumption audits expose unvalidated dependencies, including missing independence requirements for identity providers, unauthenticated billing records, and untested CSPRNG entropy sources for Shamir sealing. Cross-referencing section identifiers reveals widespread scope mismatches, orphaned record schemas, and unreferenced orchestration rules scattered across the text. Ontology definitions omit foundational nodes like datasets and pipelines, while critical decision identifiers remain completely unlinked from core protocol guarantees.

Ontology definitions omit explicit subtype records for artifact nodes, while the distinction between outcomes and results remains undefined. Re-evaluating engine guarantees reveals overstatements regarding private external replayability, as opaque records prevent independent verification beyond ledger ordering and integrity.

Single-custodian bootstrap topologies introduce critical availability risks where permanent node loss bricks sealed holdings. Statistical leak detection based on score gaps functions poorly as an automated gate due to false positives on novel items and intentional throttling by sophisticated adversaries. Furthermore, record erasure policies conflict directly with content immutability and append-only DAG requirements.

Specification omits explicit statements that content lives off-log with only digests entering the append-only DAG, creating architectural ambiguity regarding payload persistence. Structural nits include silent numbering gaps in guarantee and decision identifiers, alongside inconsistent dependency listings for universal assumptions across tracking tables.

Ambiguities across terminologies like artifact, finding, result, and plan leave lineage propagation rules ill-defined for intermediate nodes. Hardware attestation mandates for open-weights execution require dual-bound CPU and GPU TEE quotes rather than isolated GPU attestation to prevent PCIe interception vectors. Obligation tables omit required formal predicates for core completeness rules, while missing license inheritance fields for mutated specifications risk legal compliance failures upon public reveal.

Categorizing adversary profiles exposes systemic vulnerabilities across operational boundaries. Operator-contributor collusion vectors exploit API key logging, backdoored evaluation images, timestamp manipulation, and declaration-splitting to bypass completeness guarantees. Furthermore, malicious custodians and sub-quorum witness coalitions enable ciphertext withholding, unauthorized key releases, and check-out data exfiltration.

Critical audit of disclosure rules, ontology extensions, and formal obligations exposes systemic vulnerabilities across ciphertext availability, metadata leakage, and graph extension mechanics. Settled architectural decisions directly conflict with zero-data-retention guarantees, notably where operator-supplied API credentials collide with provable secrecy constraints.

Bootstrap safety panel rules directly contradict conflict-of-interest bars, while single-custodian bootstrap custody breaks disclosure liveness invariants. Reconciling verification tools with exact re-execution mandates requires scoping v1 determinism strictly to self-contained checks. Unrevealed plan exemptions must restore mandatory disclosures and anti-splitting rules, and core extension registries demand strict taint inheritance constraints across all graph edges.



</details>

**Tool call:** `{"name": "write_file", "args": {"Content": "# Cross-Model Design Review: Research Provenance Ledger (`SPEC.md` v0.1)\n\n**Reviewer:** Gemini \u00b7 **Target:** `SPEC.md` v0.1 (2026-12-05) \u00b7 **Context:** `docs/brainstorm.html`\n\nThis review audits the soundness of guarantees G1\u2013G6, the \u00a75.1 operator honesty statement, \u00a715 disclosure rules (E1\u2013E7), \u00a716 attested evaluation, \u00a78 ontology, \u00a718 FVBench, \u00a720 formal obligations (O1\u2013O15), and internal consistency. Where a settled CTO decision (`D*`) is unsound as currently realized, it is called out explicitly.\n\n---\n\n## Blockers\n\nThese are unsound guarantees, cryptographic/protocol breaks, or direct internal contradictions that must be resolved before freezing the spec and writing Quint/Lean models.\n\n### B1 \u2014 Operator-held ciphertext and unverified sealing give the operator (or author) a unilateral kill-switch over E2 automatic reveal and holdout reveal\n\n- **Sections:** \u00a75.1, \u00a715 (E2), \u00a716.2, \u00a716.8, \u00a720 (O13, O15), \u00a722 (D30, D34, D36).\n- **Problem:** Under \u00a716.2 (D30), *the operator holds the ciphertext*, and under \u00a716.8, *\"the operator publishes the committed ciphertext and custodians publish their shares.\"* E2 relies on this same custody machinery to guarantee automatic reveal at `P_disclosure` / `P_hazard_cap`. Because the operator is modelled as adversarial for integrity and suppression (\u00a74), making the operator the sole holder of the ciphertext breaks E2, \u00a75.1 (\"can't delay disclosure past a class cap\"), O13, and O15.\n  A companion gap exists on the sealing side: \u00a716.2 has the author's local client encrypt and Shamir-split the key with no Verifiable Secret Sharing (VSS) and no proof that the shares reconstruct a key that decrypts the committed ciphertext to the committed plaintext digest. A malicious or buggy author can silently break automatic reveal at creation time.\n  *(Critique of settled de`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T22:47:55-08:00
Completed At: 2026-12-05T22:47:56-08:00
Created file.
```

</details>

**Tool call:** `{"name": "run_command", "args": {"CommandLine": "git status --short", "WaitMsBeforeAsync": 5000, "toolSummary": "Check git status"}}`

<details><summary>Tool result</summary>

```
Created At: 2026-12-05T22:48:01-08:00
Completed At: 2026-12-05T22:48:01-08:00
Command exited with code 0.

Command output:
?? docs/reviews/

```

</details>

## Neon

I have completed the cross-model design review of [SPEC.md](<workspace>/SPEC.md) (with [brainstorm.html](<workspace>/docs/brainstorm.html) for context) and written the full review to [gemini-spec-v0.1.md](<workspace>/docs/reviews/gemini-spec-v0.1.md).

### Summary of Findings

- **8 Blockers (B1–B8):**
  - **B1:** Operator-held ciphertext (D30) and unverified local sealing (no VSS/proof of valid encryption) give the adversarial operator (or author) a unilateral kill-switch over E2 automatic disclosure (O15) and holdout reveal (O13).
  - **B2:** Settled decision **D27** (operator's API keys + *"Any API may be used"* + non-gated `A-zdr`) plus single-key/single-VM sealing breaks §5.1 / D25 operator secrecy on held-out evaluations.
  - **B3:** Mathematical contradiction between §4 (`Up to P_k − 1 may collude`) and §7.2 (`2·P_k_wit − P_n_wit`): for 4-of-5 witnesses, `P_k_wit − 1 = 3` colluding witnesses *can* equivocate.
  - **B4:** Unspecified `EvalImage` approval/revocation governance, missing attestation channel binding/freshness/in-enclave digest checks, and operator censorship of `CustodianRelease` break §16 attested evaluation and O10/O11.
  - **B5:** No authenticated wall-clock timestamps (C2SP checkpoints prove ordering, not time), breaking G1 (no backdating), G6, O3 (beacon unpredictability), and O15 (disclosure caps).
  - **B6:** Direct contradiction between **E6** (conflict bar) and **D37** (bootstrap safety panel consisting solely of the CTO and CEO), with no fallback.
  - **B7:** `ParamChange` (§7.4) lacks multi-party signer governance and hard bounds, allowing the operator to extend disclosure/reveal caps or disable replication.
  - **B8:** Operator-controlled `IdentityProvider` (§17 / ADR-001) and private `identity_ref` make O7 (`P_qhold`) publicly unverifiable and give an adversarial operator zero-cost Sybils against O5 and O7.
- **14 Major (M1–M14):** Covering E1+E7 Day-0 metadata leakage for 0-days/hazards (M1), declaration-splitting/unrevealed-plan/seed-grinding attacks on XB/XC/O1/O3 (M2), timing/billing/F-code covert channels and open-weights RCE in enclaves (M3), kill-VM-after-API-call race on O11/O12 (M4), `P_k_grade` vs. D25 contradiction (M5), G4a overclaims under sampling/D5/SMT nondeterminism (M6), vacuous O8 and shadow-account gaps in G5 (M7), Git mirror admin risk on `A-mirror` (M8), ontology extension & O6 contamination loopholes plus `mutated_from` pre-reveal leakage (M9), FVBench vacuity blind spots, Lean/TLA+ gaming vectors, and missing F-codes (M10), O9 `P_mmd` overload, uncovered obligations, and priority vacuity witnesses (M11), XF residual (M12), `RecordedResponse` forgery and telemetry exfiltration (M13), and undefined `Retraction.authority` (M14).
- **7 Minor (m1–m7) & 6 Nits (N1–N6):** Parameter mismatches (`P_release_sla` unused; `P_k` and 6 needed parameters missing from Appendix A), missing §6 assumptions, unmarked *orchestrator's reading* items (`D13`, `D22`–`D24`), §9/§8 schema mismatches, G2 scope, statistical leak-detection limits, omitted off-log storage invariant, and ID numbering gaps.
