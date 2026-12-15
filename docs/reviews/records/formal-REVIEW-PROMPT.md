# Review: O28 and O29, the formal model and proofs for the first record kind

You are Neon, a cross-model reviewer of formal models. Review `git diff base...HEAD` restricted to
`spec/quint/`, `lean/` and `.github/workflows/` (the Rust is reviewed separately, but read
`crates/rpl-tlog/src/record.rs` and `crates/rpl-log-worker/src/frontend.rs` as the code the models
must match). The design is `review/RECORDS-FORMAT.md`; the code later refined `classify`: an
`rpl-record/` entry is an unknown version only if its first line is exactly `rpl-record/v<N>\n`
with `N` in `[1-9][0-9]{0,8}` and `N ≠ 1`; any other first line is malformed.

The obligations (to be added to SPEC §20):
- **O28, record append paths** (`spec/quint/records.qnt` → `lean/ProvenanceLedger/Records.lean`):
  in RPL mode every seal-record entry was appended by the seal request, every seal nudge by the
  nudge request, leaf 0 is the genesis and only `/init` appends it; every `rpl-record/` entry was
  appended by `/add-record`, is well formed, has a known kind, names the writer whose token
  authenticated it, and is within that writer's allowlists, even with leaked writer tokens; with
  `SUBMIT_TOKEN` unset `/add-entry` appends nothing; readers yield a record only for an entry
  `/add-record` appended; the seal scan counts only seal-request entries.
- **O29, record encoding** (`lean/ProvenanceLedger/RecordFormat.lean`): canonicity and round trip
  over bytes, prefix disjointness, encoded records never log-level entries, `classify` disjoint,
  and the bridge from bytes to O28's abstraction.

Tools: Quint 0.35 on its default Rust backend (never `--backend=typescript`); Lean core and Std
only. You may run `quint typecheck/test/run` and `cd lean && lake build --wfail`,
`lake env lean AxiomCheck.lean`, and the `lake exe` vector checks. Keep `quint run` sample counts
modest (≤ 100000) and lower `--max-steps` if Node's stack overflows.

Review it as an adversary would:
1. **Model fidelity:** does `records.qnt` model every append path and guard as the Rust has them
   (including external-genesis mode being out of scope, and the adversary's powers: any bytes to
   any route, no token, `SUBMIT_TOKEN` when set, leaked writer tokens)? Is any guard modelled more
   strongly than the code enforces? Is the abstraction of entries ("heads") able to express every
   byte-level class, so the invariants aren't true by construction?
2. **Invariants:** are they the right statements of O28? Too weak anywhere (vacuous, or implied by
   the encoding alone)? Do the `wit_*` witnesses and the seeded faults actually show each guard is
   needed?
3. **Lean proofs:** are the theorems the intended ones (read the statements carefully; check for
   hypotheses that make them vacuous, `sorry`, `axiom`, `native_decide`, `decide` over huge
   types)? Do the `wit`/`drop_` witnesses show each hypothesis is needed? Does the
   byte-to-abstraction bridge really cover the Rust `classify`, including the stricter
   unknown-version rule? Does the vector cross-check really tie Lean's `encode` to the Rust vector
   file?
4. **O29:** canonicity and round trip stated over all byte strings, not just ASCII? Grammar
   faithful to `record.rs` (lengths, character classes, order)?
5. **Docs and CI:** the READMEs' claims match what is proved; CI steps run what they claim.

**Write `review/REVIEW.md`:** a verdict (Approve, or Request changes) and findings ranked Blocker,
Major, Minor, Nit, each with file:line and a concrete fix. Don't edit other files. Commit only
that file. Don't push.
