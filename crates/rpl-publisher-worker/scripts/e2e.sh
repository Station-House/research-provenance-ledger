#!/usr/bin/env bash
# End-to-end test of the seal publisher Worker under `wrangler dev` (local only; nothing deploys,
# nothing contacts a real GitHub or a real timestamp authority).
#
# Run by crates/rpl-log-worker/scripts/e2e.sh once its own tests have passed, with the sequencer
# still running under `wrangler dev`, so the publisher seals a real local log:
#
# 1. writes `.dev/config.json` (gitignored): the publisher's config.dev.json pointed at the local
#    log ($BASE_URL), at a fake GitHub and at the TEST-ONLY authorities, both served on
#    127.0.0.1:$FAKE_PORT by the test itself, with `test_only_fake_github` on (the dev
#    environment's build has the TEST-ONLY `test-only-fake-github` feature; build.rs refuses that
#    config without it), and `.dev.vars` (gitignored) with SEAL_TOKEN, a TEST-ONLY GITHUB_TOKEN,
#    a TEST-ONLY STATE_HMAC_KEY and HEALTHCHECK_PING_URL (the fake's `/hc/` endpoint);
# 2. builds the test, then starts `wrangler -e dev dev --test-scheduled` for the publisher on
#    $PUB_PORT with local state in a new temporary directory, built against the log's dev
#    genesis ($RPL_PUBLISHER_GENESIS) and that config;
# 3. runs `cargo test -p rpl-publisher-worker --test e2e -- --ignored --exact "$E2E_TEST"`, which
#    serves the fakes and fires the cron through `/__scheduled` (see tests/e2e.rs);
# 4. stops wrangler and removes the temporary state and `.dev.vars`, whatever the outcome.
#
# Environment: BASE_URL, SUBMIT_TOKEN (not for `publisher_worker_first_start`, whose log has
# none), SEAL_TOKEN and RPL_PUBLISHER_GENESIS (from the sequencer's script); PUB_PORT (default 8788) and FAKE_PORT (default PUB_PORT + 1); E2E_TEST, the test to
# run (default `publisher_worker_end_to_end`; the sequencer's first-start phase runs
# `publisher_worker_first_start`, with MIRROR_EXPORT, an existing empty directory the mirror's
# tip is written to). Uses the sequencer crate's pinned wrangler (its `npm ci`).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"
: "${BASE_URL:?}" "${SEAL_TOKEN:?}" "${RPL_PUBLISHER_GENESIS:?}"
pub_port="${PUB_PORT:-8788}"
e2e_test="${E2E_TEST:-publisher_worker_end_to_end}"
if [ "$e2e_test" != publisher_worker_first_start ]; then
    : "${SUBMIT_TOKEN:?}"
fi
fake_port="${FAKE_PORT:-$((pub_port + 1))}"
pub_url="http://localhost:${pub_port}"
wrangler="$here/../rpl-log-worker/node_modules/.bin/wrangler"
if [ ! -x "$wrangler" ]; then
    (cd "$here/../rpl-log-worker" && npm ci --no-fund --no-audit)
fi
for p in "$pub_port" "$fake_port"; do
    if curl -s --max-time 2 -o /dev/null "http://127.0.0.1:$p/"; then
        echo "port $p is already in use"
        exit 1
    fi
done

state="$(mktemp -d "${TMPDIR:-/tmp}/rpl-publisher-e2e.XXXXXX")"
log="$state/wrangler.log"
wrangler_pid=""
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
    if [ -n "$wrangler_pid" ]; then
        # wrangler runs in its own process group (set -m below); stop all of it.
        kill -TERM -- "-$wrangler_pid" 2>/dev/null || true
        wait "$wrangler_pid" 2>/dev/null || true
    fi
    if [ "$status" -ne 0 ] && [ -f "$log" ]; then
        echo "--- publisher wrangler log (last 80 lines) ---"
        tail -n 80 "$log"
    fi
    rm -rf "$state"
    rm -f .dev.vars
    exit "$status"
}
trap cleanup EXIT INT TERM

mkdir -p .dev
# TEST-ONLY: the fake GitHub and the TEST-ONLY authorities on loopback; the owner and repository
# are the fake's (tests/common/fake_github.rs).
cat >.dev/config.json <<JSON
{
    "log_url": "${BASE_URL}",
    "origin": "rpl-dev.example/log",
    "mirror": {
        "api_base": "http://127.0.0.1:${fake_port}",
        "owner": "example-owner",
        "repo": "example-mirror",
        "branch": "main"
    },
    "authorities": [
        { "name": "test-only-tsa-a", "url": "http://127.0.0.1:${fake_port}/tsa/test-only-tsa-a" },
        { "name": "test-only-tsa-b", "url": "http://127.0.0.1:${fake_port}/tsa/test-only-tsa-b" },
        { "name": "test-only-tsa-c", "url": "http://127.0.0.1:${fake_port}/tsa/test-only-tsa-c" },
        { "name": "test-only-tsa-d", "url": "http://127.0.0.1:${fake_port}/tsa/test-only-tsa-d" }
    ],
    "options": { "poll_interval_ms": 500, "poll_attempts": 120 },
    "state_prefix": "rpl-publisher/",
    "audit": {
        "max_entries": 4096,
        "max_seal_records": 64,
        "max_tile_fetches": 128,
        "alert_after_hours": 24,
        "stall_alert_hours": 6
    },
    "alert_after_failures": 3,
    "test_only_fake_github": true
}
JSON
github_token="TEST-ONLY-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
state_key="TEST-ONLY-$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
umask 077
# TEST-ONLY: the outside heartbeat's check, the fake's /hc/ endpoint (loopback http is allowed
# only in this TEST-ONLY build).
heartbeat_url="http://127.0.0.1:${fake_port}/hc/TEST-ONLY-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
printf 'SEAL_TOKEN=%s\nGITHUB_TOKEN=%s\nSTATE_HMAC_KEY=%s\nHEALTHCHECK_PING_URL=%s\n' \
    "$SEAL_TOKEN" "$github_token" "$state_key" "$heartbeat_url" >.dev.vars
umask 022

# The sequencer's script exports RPL_GENESIS_FILE relative to its own crate: the native builds
# here use this crate's defaults, and wrangler's build gets the genesis by absolute path.
unset RPL_GENESIS_FILE RPL_CONFIG_FILE RPL_PUBLISHER_CONFIG_FILE
cargo test -p rpl-publisher-worker --test e2e --no-run

export WRANGLER_SEND_METRICS=false
set -m
RPL_PUBLISHER_CONFIG_FILE=.dev/config.json RPL_GENESIS_FILE="$RPL_PUBLISHER_GENESIS" \
    "$wrangler" -c wrangler.jsonc -e dev dev --port "$pub_port" --test-scheduled \
    --persist-to "$state/state" --no-live-reload >"$log" 2>&1 &
wrangler_pid=$!
set +m

echo "waiting for the publisher's wrangler dev on $pub_url (the first build takes a few minutes)..."
code="000"
for _ in $(seq 1 300); do
    if ! kill -0 "$wrangler_pid" 2>/dev/null; then
        echo "wrangler dev exited"
        exit 1
    fi
    # The Worker has no fetch handler: any HTTP answer means wrangler is serving.
    code="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' "$pub_url/" || true)"
    if [ "$code" != "000" ]; then
        echo "the publisher's wrangler dev is ready"
        break
    fi
    sleep 2
done
if [ "$code" = "000" ]; then
    echo "the publisher's wrangler dev did not become ready"
    exit 1
fi

BASE_URL="$BASE_URL" SUBMIT_TOKEN="${SUBMIT_TOKEN:-}" PUB_URL="$pub_url" FAKE_PORT="$fake_port" \
    GITHUB_TOKEN="$github_token" STATE_HMAC_KEY="$state_key" WRANGLER_LOG="$log" \
    WRANGLER="$wrangler" \
    PERSIST="$state/state" MIRROR_EXPORT="${MIRROR_EXPORT:-}" \
    cargo test -p rpl-publisher-worker --test e2e -- --ignored --nocapture --exact "$e2e_test"
completed=1
