#!/usr/bin/env bash
# End-to-end test of the alert Tail Worker under `wrangler dev` (local only: nothing deploys,
# nothing contacts Slack or Cloudflare).
#
# 1. writes `.dev.vars` (gitignored) with a TEST-ONLY SLACK_WEBHOOK_URL: the fake webhook the
#    test serves on 127.0.0.1:$FAKE_PORT, under a random secret path;
# 2. builds the test, then starts one `wrangler dev` with two Workers: the TEST-ONLY producer
#    (`tests/e2e-producer`, primary, on $PORT, with `--test-scheduled`) whose tail consumer is
#    the alert Worker's `dev` environment (built with the TEST-ONLY `test-only-hooks`), with
#    local state in a new temporary directory;
# 3. runs `cargo test -p rpl-alert-worker --test e2e -- --ignored` (see tests/e2e.rs);
# 4. stops wrangler and removes the temporary state and `.dev.vars`, whatever the outcome.
#
# Environment: PORT (default 8866) and FAKE_PORT (default PORT + 1). Uses the sequencer crate's
# pinned wrangler (its `npm ci`).
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"
port="${PORT:-8866}"
fake_port="${FAKE_PORT:-$((port + 1))}"
wrangler="$here/../rpl-log-worker/node_modules/.bin/wrangler"
if [ ! -x "$wrangler" ]; then
    (cd "$here/../rpl-log-worker" && npm ci --no-fund --no-audit)
fi
for p in "$port" "$fake_port"; do
    if curl -s --max-time 2 -o /dev/null "http://127.0.0.1:$p/"; then
        echo "port $p is already in use"
        exit 1
    fi
done

state="$(mktemp -d "${TMPDIR:-/tmp}/rpl-alert-e2e.XXXXXX")"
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
        echo "--- alert wrangler log (last 80 lines) ---"
        tail -n 80 "$log"
    fi
    rm -rf "$state"
    rm -f .dev.vars
    exit "$status"
}
trap cleanup EXIT INT TERM

# TEST-ONLY: the fake webhook's URL; the random path stands in for the real URL's secret part.
token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
webhook_path="/services/TEST-ONLY/e2e/$token"
umask 077
printf 'SLACK_WEBHOOK_URL=http://127.0.0.1:%s%s\n' "$fake_port" "$webhook_path" >.dev.vars
umask 022

cargo test -p rpl-alert-worker --test e2e --no-run

set -m
"$wrangler" dev -c tests/e2e-producer/wrangler.jsonc -c wrangler.jsonc -e dev \
    --ip 127.0.0.1 --port "$port" --test-scheduled --persist-to "$state/state" \
    >"$log" 2>&1 &
wrangler_pid=$!
set +m

ready=""
for _ in $(seq 1 180); do
    if curl -s --max-time 2 -o /dev/null "http://127.0.0.1:$port/"; then
        ready=1
        break
    fi
    if ! kill -0 "$wrangler_pid" 2>/dev/null; then
        echo "wrangler exited"
        exit 1
    fi
    sleep 1
done
[ -n "$ready" ] || { echo "wrangler didn't start"; exit 1; }

PRODUCER_URL="http://127.0.0.1:$port" FAKE_PORT="$fake_port" WEBHOOK_PATH="$webhook_path" \
    WRANGLER_LOG="$log" \
    cargo test -p rpl-alert-worker --test e2e -- --ignored --nocapture
echo "alert Worker end-to-end: OK"
completed=1
