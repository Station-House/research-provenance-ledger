# Changelog

Earlier versions are recorded in the repository's history.

## 0.2.1 (2026-12-14)

Built on `rpl-tlog` 0.7.0 (records, `rpl-record/v1`). No change to this crate's code, commands or
outputs: the genesis format and `resign-checkpoint` are unchanged.

## 0.2.0 (2026-12-10)

**Breaking** (hence 0.2.0): the genesis description's timestamp-authority field.

### Changed

- `genesis` and `dev-setup` write **genesis format 3** (`rpl-tlog` 0.6.0): each timestamp
  authority is pinned by the CAs that issue its signing certificates. The JSON field is now
  `ca_pins` (one to four SHA-256 hashes of issuing CA certificates, 64 hex digits each); the old
  `pins` (signing certificates, format 2) is refused as an unknown field, so an old description
  can't be read as CA pins by mistake. `genesis` prints the format. (The orchestrator's choice,
  2026-12-10: keep `ca_pins` and refuse `pins`; leaf hashes and CA hashes look the same, so a
  silent reading of one as the other is what this prevents.)
- **TEST-ONLY** `dev-setup --test-only-tsa-dir <dir>` pins the issuing CAs `<dir>/ca/*.cer` of
  the fixture authorities (`crates/rpl-tlog/tests/fixtures/tsa/ca`), grouped and named as
  before (`test-only-tsa-a` … `test-only-tsa-d`, `d` with two pins).

## 0.1.2 (2026-12-10)

### Added

- `resign-checkpoint --genesis <genesis.bin> --checkpoint <note file> --key <key file> --out
  <file> [--force]`, the tool of the sequencer's failover runbook (`crates/rpl-log-worker`'s
  README): it opens the checkpoint note under the genesis policy (so the text must already carry
  a valid kind-1 signature of a genesis log key), signs that exact checkpoint text with the
  given code-1 genesis log key (kind 1, the genesis binding), and writes a note carrying only
  the new key's signature line. It refuses a note that doesn't open, a key outside the genesis
  or not of code 1, and any change to the text, and writes nothing then. Re-signing a tree head
  that is already published adds no tree state, so it can't equivocate. It never uploads
  anything.

### Changed

- `genesis` (and `dev-setup`) refuse a log key of any algorithm but code 1: the sequencer
  Worker signs with code-1 keys only, so a key of code 2 or 3 pinned in a genesis (a standby
  key, say) could never sign for the log. The genesis format itself still allows codes 1 to 3.

- **TEST-ONLY** `dev-setup --test-only-standby-key`: the dev genesis pins a second, standby log
  key after the active one (as SPEC D61's genesis does), and `<dir>/.dev/test-only-standby.vars`
  (mode 0600) is a complete `.dev.vars` with the standby key as `LOG_SIGNING_KEY` and the same
  tokens, for the sequencer's failover end-to-end test. A later `dev-setup --force` without the
  flag removes the stale file.
