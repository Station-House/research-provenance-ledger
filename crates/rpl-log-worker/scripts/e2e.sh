#!/usr/bin/env bash
# End-to-end test of the sequencer Worker under `wrangler dev` (local only; nothing deploys).
#
# 1. `rpl-ops dev-setup --force`: a fresh dev key, dev genesis and .dev.vars (gitignored); the
#    dev genesis pins the TEST-ONLY fixture authorities of rpl-tlog's tests
#    (--test-only-tsa-dir), so the test can mint its own TEST-ONLY tokens for `POST /seal`;
# 2. `wrangler -e dev dev` with local state in a new temporary directory, built against the
#    dev genesis (RPL_GENESIS_FILE=.dev/genesis.bin) and `.dev/config.json`, a copy of
#    config.dev.json that asks for the TEST-ONLY hooks (RPL_CONFIG_FILE, for wrangler only; the
#    dev environment's build has the `test-only-hooks` feature, and build.rs refuses that config
#    without it);
# 3. waits until it answers, runs `cargo test -p rpl-log-worker --test e2e -- --ignored`, then
#    the seal publisher's end-to-end test against the same Worker
#    (`cargo test -p rpl-publisher --features native --test e2e -- --ignored`: the
#    `rpl-publisher` CLI seals the log with TEST-ONLY authorities served by the test itself on
#    loopback, mirrors to a temporary directory, and checks that a second run is a no-op; then,
#    with `seal-once --state`, that a saved seal scan state is resumed (reading only the new
#    entries), that another log's state means a full scan, and that a tampered saved root is a
#    safety stop, exit 4);
# 4. then the seal publisher Worker's end-to-end test against the same Worker
#    (`../rpl-publisher-worker/scripts/e2e.sh`: a second `wrangler dev` on PORT + 1 runs the
#    publisher, its fake GitHub and TEST-ONLY authorities on PORT + 2, the cron fired through
#    `/__scheduled`);
# 5. stops wrangler and removes the temporary state, whatever the outcome.
#
# Environment: PORT (default 8787; the publisher uses PORT + 1 and PORT + 2). Needs Rust (with the wasm32-unknown-unknown target), Node
# and npm; installs the crate's pinned wrangler (npm ci) and worker-build if missing. Wrangler's
# telemetry is off (WRANGLER_SEND_METRICS=false).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"
port="${PORT:-8787}"
base="http://localhost:${port}"

if [ ! -x node_modules/.bin/wrangler ]; then
    npm ci --no-fund --no-audit
fi

# TEST-ONLY authorities: their private keys are committed for tests; never for a real log.
cargo run --quiet -p rpl-ops -- dev-setup --dir "$here" --force \
    --test-only-tsa-dir "$here/../rpl-tlog/tests/fixtures/tsa"

state="$(mktemp -d "${TMPDIR:-/tmp}/rpl-e2e.XXXXXX")"
log="$state/wrangler.log"
wrangler_pid=""
cleanup() {
    status=$?
    if [ -n "$wrangler_pid" ]; then
        # wrangler runs in its own process group (set -m below); stop all of it.
        kill -TERM -- "-$wrangler_pid" 2>/dev/null || true
        wait "$wrangler_pid" 2>/dev/null || true
    fi
    if [ "$status" -ne 0 ] && [ -f "$log" ]; then
        echo "--- wrangler log (last 60 lines) ---"
        tail -n 60 "$log"
    fi
    rm -rf "$state"
    exit "$status"
}
trap cleanup EXIT INT TERM

export RPL_GENESIS_FILE=.dev/genesis.bin
# TEST-ONLY: the dev config with the hooks on (the committed config.dev.json leaves them off),
# for wrangler's build only (RPL_CONFIG_FILE below): the native `cargo test` builds below have no
# `test-only-hooks` feature, and build.rs would rightly refuse this config for them.
sed 's/"test_only_hooks": false/"test_only_hooks": true/' config.dev.json >.dev/config.json
grep -q '"test_only_hooks": true' .dev/config.json || {
    echo "could not turn the TEST-ONLY hooks on in .dev/config.json"
    exit 1
}
export WRANGLER_SEND_METRICS=false
set -m
RPL_CONFIG_FILE=.dev/config.json npx wrangler -e dev dev --port "$port" \
    --persist-to "$state/state" --no-live-reload >"$log" 2>&1 &
wrangler_pid=$!
set +m

echo "waiting for wrangler dev on $base (the first build takes a few minutes)..."
for _ in $(seq 1 300); do
    if ! kill -0 "$wrangler_pid" 2>/dev/null; then
        echo "wrangler dev exited"
        exit 1
    fi
    code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' "$base/checkpoint" || true)"
    if [ "$code" = "200" ] || [ "$code" = "404" ]; then
        echo "wrangler dev is ready"
        break
    fi
    sleep 2
done
if [ "${code:-}" != "200" ] && [ "${code:-}" != "404" ]; then
    echo "wrangler dev did not become ready"
    exit 1
fi

token="$(sed -n 's/^SUBMIT_TOKEN=//p' .dev.vars)"
seal_token="$(sed -n 's/^SEAL_TOKEN=//p' .dev.vars)"
BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" \
    cargo test -p rpl-log-worker --test e2e -- --ignored --nocapture
BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" \
    RPL_PUBLISHER_GENESIS="$here/.dev/genesis.bin" \
    cargo test -p rpl-publisher --features native --test e2e -- --ignored --nocapture
BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" \
    RPL_PUBLISHER_GENESIS="$here/.dev/genesis.bin" PUB_PORT="$((port + 1))" \
    FAKE_PORT="$((port + 2))" "$here/../rpl-publisher-worker/scripts/e2e.sh"
