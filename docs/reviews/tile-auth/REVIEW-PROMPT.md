# Review: a tampered tile must not look like a fork (branch `rust/tile-auth`)

You are Neon, a cross-model reviewer. Review `git diff origin/main...HEAD`, which bumps `rpl-tlog` to 0.4.3 and `rpl-publisher` to 0.1.1.

**The bug.**
- `TileSet::consistency_proof` reported a tile that fails authentication against `new.root` with the same error (`TileError::InconsistentRoot`) as authenticated tiles that prove a fork.
- `impl ConsistencyProofs for TileSet` mapped that error to `Ok(None)`, so `ClientState` raised `Alarm::Rollback`.
- The publisher's `prove_extends` mapped it to `PublishError::Inconsistent`, a fork, exit 4.

So any party on the tile path (a CDN, a mirror, storage) could fake rollback or fork evidence against an honest log. The consensus-engine team found it.

**The fix.**
- A new `TileSet::prove_consistency` returns `Ok(None)` only for authenticated non-extension, and `Err(InconsistentRoot)` for an authentication failure.
- The trait impl and the publisher use it.
- In the publisher, tile authentication failures and malformed bundles become Transient (exit 2) on every path. The builder's report is in `docs/` only if added. Otherwise, read the commit messages and the CHANGELOGs.

**Constraints.**
- The consensus engine pins rpl-tlog. `TileSet`, `ClientState`, `WitnessPolicy` and the `rpl_sig` re-export must not break.
- `TileError` (not `#[non_exhaustive]`) gets no new variant.
- `consistency_proof` keeps its signature and results.

**Note:** in the fix round, the orchestrator plans to replace the publisher's reclassification of `Tiles(InconsistentRoot | MalformedBundle)` with a new `PublishError::TileRead(TileError)` variant, classed Transient, and to keep `Tiles(_)` as Safety. Comment on whether that is right.

**Check:**
1. **Soundness.** Can `prove_consistency` ever return `Ok(None)` without authenticated evidence of a fork? Read Azul's `TileHashReader` in the vendored or registry `tlog_tiles` / `tlog_core` source (look under `the cargo registry` or the git checkouts). Confirm the builder's claim that every tile read during `consistency_proof(new.size, old.size, &reader)` is authenticated against `new.root` before any hash is returned. Check the edge cases too:
   - empty `old`;
   - equal sizes;
   - a wrong-length hash tile;
   - a partial tile;
   - a tile at level ≥ 1;
   - entry bundles.
2. **Completeness.** Is there any other path in the workspace where unauthenticated tile bytes can become an alarm, an `Inconsistent`, a seal alarm, or a 422? Cover `client.rs`, `seal.rs`, `rpl-publisher` and `rpl-log-worker`.
3. **Liveness and safety trade-off.** Is classing these failures as Transient safe for the publisher? Make sure nothing gets mirrored after such an error. Is there any case where a persistent bad tile should still be a safety stop?
4. **API compatibility** for downstream users of the default-features-off API.
5. **Tests.** Do they pin the fix? Do they fail with the old mapping? Are any important cases missing?

**Write `review/REVIEW.md`:**
- a verdict: Approve, or Request changes;
- findings ranked blocker, major, minor, nit, each with file:line and a concrete fix.

Don't edit other files. Don't push.
