#!/usr/bin/env bash
# End-to-end test of the sequencer Worker under `wrangler dev` (local only; nothing deploys).
#
# 1. `rpl-ops dev-setup --force`: a fresh dev key, dev genesis and .dev.vars (gitignored); the
#    dev genesis pins the TEST-ONLY fixture authorities of rpl-tlog's tests
#    (--test-only-tsa-dir), so the test can mint its own TEST-ONLY tokens for `POST /seal`, and
#    two log keys (--test-only-standby-key, as SPEC D61's genesis does): the active key A, in
#    .dev.vars, and a standby key B, in .dev/test-only-standby.vars;
# 2. `wrangler -e dev dev` with local state in a new temporary directory, built against the
#    dev genesis (RPL_GENESIS_FILE=.dev/genesis.bin) and `.dev/config.json`, a copy of
#    config.dev.json that asks for the TEST-ONLY hooks (RPL_CONFIG_FILE, for wrangler only; the
#    dev environment's build has the `test-only-hooks` feature, and build.rs refuses that config
#    without it);
# 3. waits until it answers, runs `cargo test -p rpl-log-worker --test e2e -- --ignored`, then
#    the seal publisher's end-to-end test against the same Worker
#    (`cargo test -p rpl-publisher --features native --test e2e -- --ignored --exact
#    publisher_end_to_end`: the `rpl-publisher` CLI seals the log with TEST-ONLY authorities
#    served by the test itself on loopback, mirrors to a temporary directory, and checks that a
#    second run is a no-op; then, with `seal-once --state`, that a saved seal scan state is
#    resumed (reading only the new entries), that another log's state means a full scan, and
#    that a tampered saved root is a safety stop, exit 4), then the failover's first phase
#    (`failover_1_before_the_switch`: entries, receipts, a checkpoint and a mirrored seal under
#    key A);
# 4. **failover**: stops wrangler, makes the standby key B the Worker's `LOG_SIGNING_KEY`
#    (.dev.vars), restarts wrangler on the same local state, and runs the second phase
#    (`failover_2_after_the_switch`: the log carries on under B; checkpoints and receipts of
#    both keys verify, the publisher's scan from genesis counts both eras' seals with no alarm,
#    and the mirror extends);
# 5. **the runbook** (README, "Runbook: recovering from that stall"): simulates a crash in the
#    first round under B. With wrangler stopped, it puts A's older checkpoint (saved by phase 1)
#    back as the local bucket's `checkpoint` (`wrangler r2 object put --local`), so the Durable
#    Object's copy is B's and the bucket's A's; restarts, and runs `failover_3_stalled` (every
#    `add-entry` is refused while the sequencer refuses to load) and checks the Sequencer's
#    error in wrangler's log. Then the recovery, by the runbook's steps 2 to 5: with wrangler
#    stopped, it fetches the bucket's checkpoint, re-signs it with B
#    (`rpl-ops resign-checkpoint`), puts it back, restarts, and runs
#    `failover_4_after_the_recovery` (the log carries on under B and a seal is mirrored);
# 6. then the seal publisher Worker's end-to-end test against the same Worker
#    (`../rpl-publisher-worker/scripts/e2e.sh`: a second `wrangler dev` on PORT + 1 runs the
#    publisher, its fake GitHub and TEST-ONLY authorities on PORT + 2, the cron fired through
#    `/__scheduled`);
# 7. stops wrangler, puts key A back in .dev.vars, and removes the temporary state, whatever
#    the outcome.
#
# Environment: PORT (default 8787; the publisher Worker's test also uses PORT + 1 and PORT + 2).
# Needs Rust (with the wasm32-unknown-unknown target), Node and npm; installs the crate's pinned
# wrangler (npm ci) and worker-build if missing. Wrangler's telemetry is off
# (WRANGLER_SEND_METRICS=false).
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
    --test-only-tsa-dir "$here/../rpl-tlog/tests/fixtures/tsa" --test-only-standby-key

state="$(mktemp -d "${TMPDIR:-/tmp}/rpl-e2e.XXXXXX")"
log="$state/wrangler.log"
wrangler_pid=""

# Stops wrangler (it runs in its own process group, set -m below: stop all of it) and waits
# until the port is free.
stop_wrangler() {
    if [ -n "$wrangler_pid" ]; then
        kill -TERM -- "-$wrangler_pid" 2>/dev/null || true
        wait "$wrangler_pid" 2>/dev/null || true
        wrangler_pid=""
    fi
    for _ in $(seq 1 30); do
        if ! curl -s --max-time 1 -o /dev/null "$base/checkpoint"; then
            return 0
        fi
        sleep 1
    done
    echo "port $port still answers after stopping wrangler"
    return 1
}

cleanup() {
    status=$?
    stop_wrangler || true
    if [ "$status" -ne 0 ] && [ -f "$log" ]; then
        echo "--- wrangler log (last 60 lines) ---"
        tail -n 60 "$log"
    fi
    # Key A back in .dev.vars (the failover put the standby key there).
    if [ -f "$state/active.vars" ]; then
        cp -p "$state/active.vars" .dev.vars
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

# Starts wrangler on the persistent local state "$state/state" and waits until it answers.
start_wrangler() {
    set -m
    RPL_CONFIG_FILE=.dev/config.json npx wrangler -e dev dev --port "$port" \
        --persist-to "$state/state" --no-live-reload >>"$log" 2>&1 &
    wrangler_pid=$!
    set +m

    echo "waiting for wrangler dev on $base (the first build takes a few minutes)..."
    code=""
    for _ in $(seq 1 300); do
        if ! kill -0 "$wrangler_pid" 2>/dev/null; then
            echo "wrangler dev exited"
            exit 1
        fi
        code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' "$base/checkpoint" || true)"
        if [ "$code" = "200" ] || [ "$code" = "404" ]; then
            echo "wrangler dev is ready"
            return 0
        fi
        sleep 2
    done
    echo "wrangler dev did not become ready"
    exit 1
}

start_wrangler

token="$(sed -n 's/^SUBMIT_TOKEN=//p' .dev.vars)"
seal_token="$(sed -n 's/^SEAL_TOKEN=//p' .dev.vars)"
BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" \
    cargo test -p rpl-log-worker --test e2e -- --ignored --nocapture
publisher_test() {
    BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" \
        RPL_PUBLISHER_GENESIS="$here/.dev/genesis.bin" RPL_FAILOVER_DIR="$state/failover" \
        cargo test -p rpl-publisher --features native --test e2e -- --ignored --nocapture \
        --exact "$1"
}
publisher_test publisher_end_to_end
publisher_test failover_1_before_the_switch

# The failover: the active key A is lost; the operator makes the standby key B the secret and
# the Worker restarts on the same state (the same genesis, both keys pinned).
echo "failover: restarting wrangler dev with the standby key as LOG_SIGNING_KEY"
stop_wrangler
cp -p .dev.vars "$state/active.vars"
cp .dev/test-only-standby.vars .dev.vars
start_wrangler
publisher_test failover_2_after_the_switch

# The runbook (the Worker's README): a crash in the first round under B, simulated by putting
# A's older checkpoint back into the local bucket while the Durable Object's copy is B's. Local
# storage only (--local, on wrangler dev's --persist-to state), and only while wrangler is
# stopped.
bucket="rpl-dev-local-public"
r2_local() {
    npx wrangler r2 object "$@" -e dev --local --persist-to "$state/state" >>"$log" 2>&1
}
put_checkpoint() {
    r2_local put "$bucket/checkpoint" --file "$1" \
        --content-type 'text/plain; charset=utf-8' --cache-control no-store
}
echo "failover: simulating a crash in the first round under the standby key"
stop_wrangler
put_checkpoint "$state/failover/checkpoint-a"
start_wrangler
publisher_test failover_3_stalled
grep -q "copy 0 by genesis log key 1, copy 1 by genesis log key 0" "$log" || {
    echo "the Sequencer's log doesn't name the two copies' keys"
    exit 1
}
echo "failover: the runbook's recovery (re-sign the bucket's checkpoint with the standby key)"
stop_wrangler
r2_local get "$bucket/checkpoint" --file "$state/checkpoint.stalled"
cmp -s "$state/checkpoint.stalled" "$state/failover/checkpoint-a" || {
    echo "the stalled bucket's checkpoint isn't the one put there"
    exit 1
}
(umask 077 && sed -n 's/^LOG_SIGNING_KEY=//p' .dev/test-only-standby.vars >"$state/standby.key")
resigned=0
cargo run --quiet -p rpl-ops -- resign-checkpoint --genesis .dev/genesis.bin \
    --checkpoint "$state/checkpoint.stalled" --key "$state/standby.key" \
    --out "$state/checkpoint.resigned" && resigned=1
rm -f "$state/standby.key"
[ "$resigned" = 1 ] || exit 1
put_checkpoint "$state/checkpoint.resigned"
start_wrangler
publisher_test failover_4_after_the_recovery
BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" \
    RPL_PUBLISHER_GENESIS="$here/.dev/genesis.bin" PUB_PORT="$((port + 1))" \
    FAKE_PORT="$((port + 2))" "$here/../rpl-publisher-worker/scripts/e2e.sh"
echo "end-to-end test passed (including the failover, the stall, the recovery and the publisher Worker)"
