# Changelog

Earlier versions are recorded in the repository's history.

## 0.1.2 (2026-12-10)

### Added

- **TEST-ONLY** `dev-setup --test-only-standby-key`: the dev genesis pins a second, standby log
  key after the active one (as SPEC D61's genesis does), and `<dir>/.dev/test-only-standby.vars`
  (mode 0600) is a complete `.dev.vars` with the standby key as `LOG_SIGNING_KEY` and the same
  tokens, for the sequencer's failover end-to-end test. A later `dev-setup --force` without the
  flag removes the stale file.
