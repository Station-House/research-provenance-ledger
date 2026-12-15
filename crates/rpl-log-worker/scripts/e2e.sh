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
# 3. **the first start** (a first production deployment: `SUBMIT_TOKEN` unset, so `add-entry`
#    fails closed and nothing else starts the log): wrangler with `SUBMIT_TOKEN` removed from
#    .dev.vars, on its own fresh state; `first_start_with_init` checks that nothing starts the
#    log until `POST /init` (SEAL_TOKEN), that /init is idempotent, and that the first round
#    sequences exactly the genesis as entry 0 (checkpoint size 1); then the seal publisher
#    Worker's `publisher_worker_first_start` seals size 1 (a seal record covering the genesis)
#    into an empty fake mirror, one commit, and `rpl-publisher check-mirror` verifies that mirror
#    against the log; then wrangler stops and .dev.vars gets SUBMIT_TOKEN back;
# 4. on new state, waits until it answers, runs
#    `cargo test -p rpl-log-worker --test e2e -- --ignored --skip first_start` (the dev writer's
#    records through `POST /add-record` among them, before and between the seals, with a
#    token for `config.dev.json`'s writer added to .dev.vars), then
#    the seal publisher's end-to-end test against the same Worker
#    (`cargo test -p rpl-publisher --features native --test e2e -- --ignored --exact
#    publisher_end_to_end`: the `rpl-publisher` CLI seals the log with TEST-ONLY authorities
#    served by the test itself on loopback, mirrors to a temporary directory, and checks that a
#    second run is a no-op; then, with `seal-once --state`, that a saved seal scan state is
#    resumed (reading only the new entries), that another log's state means a full scan, and
#    that a tampered saved root is a safety stop, exit 4), then the failover's first phase
#    (`failover_1_before_the_switch`: entries, receipts, a checkpoint and a mirrored seal under
#    key A);
# 5. **failover**: stops wrangler, makes the standby key B the Worker's `LOG_SIGNING_KEY`
#    (.dev.vars), restarts wrangler on the same local state, and runs the second phase
#    (`failover_2_after_the_switch`: the log carries on under B; checkpoints and receipts of
#    both keys verify, the publisher's scan from genesis counts both eras' seals with no alarm,
#    and the mirror extends);
# 6. **the runbook** (README, "Runbook: recovering from that stall"): simulates a crash in the
#    first round under B. With wrangler stopped, it puts A's older checkpoint (saved by phase 1)
#    back as the local bucket's `checkpoint` (`wrangler r2 object put --local`), so the Durable
#    Object's copy is B's and the bucket's A's; restarts, and runs `failover_3_stalled` (every
#    `add-entry` is refused while the sequencer refuses to load) and checks the Sequencer's
#    error in wrangler's log. Then the recovery, by the runbook's steps 2 to 5: with wrangler
#    stopped, it fetches the bucket's checkpoint, re-signs it with B
#    (`rpl-ops resign-checkpoint`), puts it back, restarts, and runs
#    `failover_4_after_the_recovery` (the log carries on under B and a seal is mirrored);
# 7. then the seal publisher Worker's end-to-end test against the same Worker
#    (`../rpl-publisher-worker/scripts/e2e.sh`: a second `wrangler dev` on PORT + 1 runs the
#    publisher, its fake GitHub and TEST-ONLY authorities on PORT + 2, the cron fired through
#    `/__scheduled`);
# 8. stops wrangler, puts key A back in .dev.vars, and removes the temporary state, whatever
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

# The dev writer's token (config.dev.json's writer `platform`, whose secret is
# WRITER_TOKEN_PLATFORM), for POST /add-record: in .dev.vars and in the standby key's vars, so
# it survives the failover's switch of .dev.vars. Fresh every run, as dev-setup's tokens are.
writer_token="$(openssl rand -hex 32)"
for vars in .dev.vars .dev/test-only-standby.vars; do
    (umask 077 && printf 'WRITER_TOKEN_PLATFORM=%s\n' "$writer_token" >>"$vars")
done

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

# Set only by the script's last line. An exit before it is a failure even when `$?` is 0: bash
# runs the EXIT trap with `$?` = 0 after a syntax error (and an interrupted run never gets
# there), so the trap can't rely on `$?` alone.
completed=0

cleanup() {
    status=$?
    if [ "$status" -eq 0 ] && [ "$completed" != 1 ]; then
        echo "the script stopped before its end (a syntax error or an interruption): failing"
        status=1
    fi
    stop_wrangler || true
    if [ "$status" -ne 0 ] && [ -f "$log" ]; then
        echo "--- wrangler log (last 60 lines) ---"
        tail -n 60 "$log"
    fi
    # Key A and SUBMIT_TOKEN back in .dev.vars (the first start removed the token; the failover
    # put the standby key there).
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

# Starts wrangler on the persistent local state "$persist" and waits until it answers.
persist="$state/state"
start_wrangler() {
    set -m
    RPL_CONFIG_FILE=.dev/config.json npx wrangler -e dev dev --port "$port" \
        --persist-to "$persist" --no-live-reload >>"$log" 2>&1 &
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

token="$(sed -n 's/^SUBMIT_TOKEN=//p' .dev.vars)"
seal_token="$(sed -n 's/^SEAL_TOKEN=//p' .dev.vars)"
[ -n "$token" ] && [ -n "$seal_token" ] || {
    echo ".dev.vars lacks SUBMIT_TOKEN or SEAL_TOKEN"
    exit 1
}

# The first start: a first production deployment has no SUBMIT_TOKEN (add-entry fails closed),
# so only POST /init starts the log. Fresh state of its own; .dev.vars without the token (the
# test still knows it, to show it is refused).
echo "first start: wrangler dev with SUBMIT_TOKEN unset, on fresh state"
cp -p .dev.vars "$state/active.vars"
(umask 077 && grep -v '^SUBMIT_TOKEN=' "$state/active.vars" >.dev.vars)
if grep -q '^SUBMIT_TOKEN=' .dev.vars; then
    echo "could not remove SUBMIT_TOKEN from .dev.vars"
    exit 1
fi
persist="$state/first-start"
start_wrangler
BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" WRITER_TOKEN="$writer_token" \
    cargo test -p rpl-log-worker --test e2e -- --ignored --nocapture --exact first_start_with_init
mkdir "$state/first-start-mirror"
BASE_URL="$base" SEAL_TOKEN="$seal_token" \
    RPL_PUBLISHER_GENESIS="$here/.dev/genesis.bin" PUB_PORT="$((port + 1))" \
    FAKE_PORT="$((port + 2))" E2E_TEST=publisher_worker_first_start \
    MIRROR_EXPORT="$state/first-start-mirror" "$here/../rpl-publisher-worker/scripts/e2e.sh"
# rpl-publisher check-mirror over the mirror's tip, against the log (the authorities aren't
# asked: nothing listens on their port).
cat >"$state/first-start-check.toml" <<TOML
log_url = "$base"
origin = "$(sed -n 's/.*"origin": "\(.*\)".*/\1/p' config.dev.json)"
genesis_file = "$here/.dev/genesis.bin"
mirror_dir = "$state/first-start-mirror"
TOML
for c in a b c d; do
    printf '\n[[authority]]\nname = "test-only-tsa-%s"\nurl = "http://127.0.0.1:%s/test-only-tsa-%s"\n' \
        "$c" "$((port + 2))" "$c" >>"$state/first-start-check.toml"
done
check="$(cd "$here/../.." && SEAL_TOKEN="$seal_token" cargo run --quiet -p rpl-publisher \
    --features native -- check-mirror --config "$state/first-start-check.toml" 2>&1)" || {
    echo "$check"
    echo "rpl-publisher check-mirror failed on the first start's mirror"
    exit 1
}
echo "$check"
echo "$check" | grep -q "mirror ok: .* head size 2, log size 2, 1 counted seal(s)" || {
    echo "check-mirror didn't report the first start's one seal"
    exit 1
}
stop_wrangler
cp -p "$state/active.vars" .dev.vars
echo "first start passed: /init, the genesis at size 1, sealed and mirrored, check-mirror clean"

persist="$state/state"
start_wrangler
BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" WRITER_TOKEN="$writer_token" \
    cargo test -p rpl-log-worker --test e2e -- --ignored --nocapture --skip first_start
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
echo "end-to-end test passed (including the first start, the failover, the stall, the recovery and the publisher Worker)"
completed=1
