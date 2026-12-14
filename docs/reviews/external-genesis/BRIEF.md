# Brief: `rpl-log-worker` external-genesis mode

A tenant other than RPL needs a C2SP `tlog-tiles` log with this sequencer's properties (composite
post-quantum checkpoints, receipts, tiles), but with its **own** leaf 0, origin, keys and signing
binding. `rpl-tlog` already supports this (`LogBinding::new`, `LogSigner::with_binding`,
`WitnessPolicy::from_parts`; `composite.rs` documents the tenant pattern, naming the binding
`stationhouse/engine-tlog/1/` / `stationhouse/key/1`). The Worker today runs only with RPL's own
genesis.

Requirements:

0. A deploy-time mode chosen by configuration (`config.<env>.json`, validated in `build.rs`).
   RPL's own mode must be **unchanged**: all existing tests, staging and production deployments
   untouched, no behaviour change when the new config fields are absent.
1. **Leaf 0 is opaque bytes** supplied at build time (as `genesis.bin` is now). The Worker never
   parses it. Its `tlog-tiles` leaf hash is the pin, computed at build time and checked against a
   pin given in the config; a mismatch refuses the build and the startup.
2. **The origin comes from the config** (a valid signed-note key name, the same rules as an RPL
   genesis's origin). The startup check compares it with the config only.
3. **The checkpoint binding comes from the config:** a context prefix and a key-ID domain, built
   with `LogBinding::new(prefix, key_id_domain, origin, pin)`. Generic: any prefix/domain pair,
   validated.
4. **The checkpoint (log) keys come from the config**: one or more `rpl_sig` code-1 public keys,
   with the Worker's secret key checked to be one of them at startup. Policy: Unattested, no
   witnesses (`k = 0`), no timestamp authorities.
5. **Every component that builds a binding or verifiers uses the configured one** (signer, cleaner
   DO, sequencer, anything that called `LogBinding::rpl` or read the genesis's log keys).
6. **Entries are opaque** (no RPL entry parsing in this mode), at most 65 535 bytes, accepted only on
   `/add-entry` behind `SUBMIT_TOKEN` (the tenant validates entries itself). Dedup as now. `/init`
   stays; `/seal` and `/seal/nudge` stay off (404 outside the timestamp-authority phase).
7. Tiles, checkpoints, consistency and the publish path unchanged.
8. The tenant's configuration and leaf 0 must not have to live in this (public) repository.

Tests: unit tests per config check (bad pin, origin mismatch, key not in config, bad
prefix/domain); an e2e in the existing harness with a throwaway opaque genesis and throwaway
keys, verifying checkpoints with an independently built `LogBinding::new` +
`WitnessPolicy::from_parts` (a reader's shape); RPL mode's full suite unchanged. `rpl-tlog` must
not change.
