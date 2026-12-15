#!/usr/bin/env bash
# End-to-end test of the sequencer Worker in **external-genesis mode** under `wrangler dev`
# (local only; nothing deploys). RPL's own mode has its own test, scripts/e2e.sh.
#
# 1. In a new temporary directory: a throwaway opaque leaf 0 (random bytes, never parsed),
#    three throwaway code-1 keys (`rpl-ops keygen`: A and B listed in the config, C not), and an
#    external-genesis config: config.dev.json with another origin, without its writers, and
#    an `external_genesis` block (leaf 0's pin, a tenant's context prefix and key-ID domain,
#    keys A and B);
# 2. `wrangler -e dev dev` built from them (RPL_CONFIG_FILE, RPL_GENESIS_FILE: the dev
#    overrides) on fresh local state, with key A as LOG_SIGNING_KEY (.dev.vars, saved and
#    restored), runs `external_1_under_key_a` (tests/e2e_external.rs);
# 3. restarts on the same state under key B: `external_2_under_key_b`;
# 4. restarts under key C, which the config doesn't list: `external_3_key_outside_the_config`,
#    and checks the Sequencer's refusal in wrangler's log;
# 5. stops wrangler, restores .dev.vars and removes the temporary directory, whatever the
#    outcome; any exit before the script's last line (a syntax error included, which bash
#    reports to the EXIT trap as status 0) is a failure, exit 1.
#
# Environment: PORT (default 8790). Needs what scripts/e2e.sh needs.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"
port="${PORT:-8790}"
base="http://localhost:${port}"
export WRANGLER_SEND_METRICS=false

if [ ! -x node_modules/.bin/wrangler ]; then
    npm ci --no-fund --no-audit
fi

ext="$(mktemp -d "${TMPDIR:-/tmp}/rpl-e2e-external.XXXXXX")"
log="$ext/wrangler.log"
wrangler_pid=""
had_vars=0
if [ -f .dev.vars ]; then
    cp -p .dev.vars "$ext/saved.vars"
    had_vars=1
fi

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
    if [ "$had_vars" = 1 ]; then
        cp -p "$ext/saved.vars" .dev.vars
    else
        rm -f .dev.vars
    fi
    rm -rf "$ext"
    exit "$status"
}
trap cleanup EXIT INT TERM

origin="tenant.example/e2e-external"
prefix="example/tenant-tlog/1/"
domain="example/key/1"

# Leaf 0: opaque bytes, and its tlog-tiles leaf hash SHA-256(0x00 ‖ leaf 0).
head -c 300 /dev/urandom >"$ext/leaf0.bin"
pin="$({ printf '\000'; cat "$ext/leaf0.bin"; } | shasum -a 256 | cut -c1-64)"

pubkey() {
    cargo run --quiet -p rpl-ops -- keygen --origin "$origin" --out "$ext/key-$1" |
        sed -n 's/^public_key: //p'
}
pub_a="$(pubkey a)"
pub_b="$(pubkey b)"
pubkey c >/dev/null
[ -n "$pub_a" ] && [ -n "$pub_b" ] || {
    echo "rpl-ops keygen printed no public key"
    exit 1
}

ORIGIN="$origin" PREFIX="$prefix" DOMAIN="$domain" PIN="$pin" PUB_A="$pub_a" PUB_B="$pub_b" \
    node -e '
const fs = require("fs");
const c = JSON.parse(fs.readFileSync("config.dev.json", "utf8"));
c.origin = process.env.ORIGIN;
c.test_only_hooks = false;
// Records are RPL-mode only: an external-genesis config has no writers (build.rs refuses them).
delete c.writers;
c.external_genesis = {
  pin: process.env.PIN,
  context_prefix: process.env.PREFIX,
  key_id_domain: process.env.DOMAIN,
  log_keys: [
    { alg: 1, public_key: process.env.PUB_A },
    { alg: 1, public_key: process.env.PUB_B },
  ],
};
fs.writeFileSync(process.argv[1], JSON.stringify(c, null, 4) + "\n");
' "$ext/config.json"

token="$(openssl rand -hex 32)"
seal_token="$(openssl rand -hex 32)"
# .dev.vars with key $1 as LOG_SIGNING_KEY.
use_key() {
    (umask 077 && {
        printf 'LOG_SIGNING_KEY=%s\n' "$(cat "$ext/key-$1")"
        printf 'SUBMIT_TOKEN=%s\nSEAL_TOKEN=%s\n' "$token" "$seal_token"
    } >.dev.vars)
}

start_wrangler() {
    set -m
    RPL_CONFIG_FILE="$ext/config.json" RPL_GENESIS_FILE="$ext/leaf0.bin" \
        npx wrangler -e dev dev --port "$port" --persist-to "$ext/state" --no-live-reload \
        >>"$log" 2>&1 &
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
            return 0
        fi
        sleep 2
    done
    echo "wrangler dev did not become ready"
    exit 1
}

phase() {
    BASE_URL="$base" SUBMIT_TOKEN="$token" SEAL_TOKEN="$seal_token" EXT_DIR="$ext" \
        cargo test -p rpl-log-worker --test e2e_external -- --ignored --nocapture --exact "$1"
}

use_key a
start_wrangler
phase external_1_under_key_a

echo "restarting under key B"
stop_wrangler
use_key b
start_wrangler
phase external_2_under_key_b

echo "restarting under key C (not in the config)"
stop_wrangler
use_key c
start_wrangler
phase external_3_key_outside_the_config
grep -q "is not one of the configured log keys" "$log" || {
    echo "the Sequencer's log doesn't show the refusal of key C"
    exit 1
}
echo "external-genesis end-to-end test passed (key A, failover to B, key C refused)"
completed=1
