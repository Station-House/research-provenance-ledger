#!/usr/bin/env python3
"""The RPL log's independent freshness check (README.md in this directory).

Run outside Cloudflare (a scheduled GitHub Actions workflow, .github/workflows/rpl-freshness.yml)
so an outage of the Workers, of the seal publisher's Cron Trigger or of the alerting Tail Worker
still pages. Python 3.9+ standard library only.

One run:

1. reads the checkpoint mirror's head copy (`checkpoint` on the mirror's branch, through the
   GitHub contents API), then the log's served checkpoint (`GET <log>/checkpoint`), in that order,
   so an honest log's size is never below the mirror's;
2. if the log has entries the mirror doesn't cover (log size L > mirror size M), reads the receipt
   of entry M, the oldest uncovered entry (`GET <log>/receipt/<M>`): its signed batch note carries
   `merge_deadline` = `sequenced_at + P_mmd`, and every later entry's deadline is no earlier;
3. raises these alarms:
   - `unsealed-past-mmd`: L > M and now > merge_deadline(M) - early (default early = 0): a
     receipted entry has stayed unsealed past P_mmd. Re-read the mirror first, to confirm;
   - `log-behind-mirror`: L < M (a rollback, or a stale or foreign log);
   - `fork`: L == M with different roots, or different origins;
   - `log-unreachable`: the log's checkpoint or receipt couldn't be read (after retries) on
     `consecutive` runs in a row (default 2);
   - `mirror-unreadable`: likewise for the mirror;
   so an idle log (L == M, nothing appended for days) never alarms;
4. de-duplicates through a small state file (kept between runs in the Actions cache): a new
   alarm posts FIRING, a persisting one STILL FIRING at most every `repeat` hours, one that is
   evaluated and gone CLEARED; an alarm that couldn't be evaluated (its endpoint unreachable)
   keeps its state;
5. posts one Slack message, if any, to the webhook in $RPL_SLACK_WEBHOOK_URL. If the variable is
   absent nothing is posted and the run fails (exit 3). Exit 1 while any alarm is active, else 0.

Nothing here verifies a signature: this is an operator's liveness signal, not a trust decision
(verifiers check notes against the genesis). Never prints the webhook's URL.
"""

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# Defaults; every one is a command-line option (README.md).
P_MMD_MINUTES = 60
CONSECUTIVE_FAILURES = 2
REPEAT_HOURS = 6
EARLY_MINUTES = 0
ATTEMPTS = 3
BACKOFF_SECONDS = (10, 30)
TIMEOUT_SECONDS = 20
MAX_BODY = 1 << 20

STATE_VERSION = 1
LOG_KINDS = ("unsealed-past-mmd", "log-behind-mirror", "fork")
EXIT_OK, EXIT_ALARM, EXIT_ERROR, EXIT_NO_WEBHOOK = 0, 1, 2, 3


class ProbeError(Exception):
    """An endpoint couldn't be read or answered something unusable."""


class Http:
    """GET through urllib: no redirects followed, bounded bodies."""

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    def __init__(self, timeout=TIMEOUT_SECONDS):
        self.timeout = timeout
        self.opener = urllib.request.build_opener(Http._NoRedirect)

    def get(self, url, headers):
        """(status, body); raises OSError on a transport failure."""
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.read(MAX_BODY + 1)
        except urllib.error.HTTPError as e:
            return e.code, e.read(4096)

    def post_json(self, url, payload):
        """Posts JSON; returns (status, body). Raises OSError on a transport failure."""
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            url, data=data, method="POST", headers={"content-type": "application/json"}
        )
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                return resp.status, resp.read(4096)
        except urllib.error.HTTPError as e:
            return e.code, e.read(4096)


def fetch(http, url, headers, attempts, sleep, backoff=BACKOFF_SECONDS, allow_404=False):
    """The body at `url` (None for a 404 if allowed), with retries; raises ProbeError."""
    last = "no attempt"
    for i in range(attempts):
        if i:
            sleep(backoff[min(i - 1, len(backoff) - 1)])
        try:
            status, body = http.get(url, headers)
        except OSError as e:
            last = f"transport: {type(e).__name__}"
            continue
        if status == 200:
            if len(body) > MAX_BODY:
                raise ProbeError("body too large")
            return body
        if status == 404 and allow_404:
            return None
        last = f"HTTP {status}"
        if 400 <= status < 500 and status not in (408, 429):
            break
    raise ProbeError(last)


def parse_checkpoint(body):
    """(origin, size, root) from a C2SP checkpoint note's first three lines."""
    try:
        lines = body.decode("utf-8").split("\n")
        origin, size, root = lines[0], lines[1], lines[2]
        if not origin or not size.isdigit() or (size != "0" and size.startswith("0")):
            raise ValueError
        if len(base64.b64decode(root, validate=True)) != 32:
            raise ValueError
        return origin, int(size), root
    except (UnicodeDecodeError, IndexError, ValueError) as e:
        raise ProbeError("not a checkpoint") from e


def parse_receipt(body):
    """The fields of an `rpl-entry-receipt/v1` (crates/rpl-tlog/src/receipt.rs) this check uses."""
    try:
        text = body.decode("utf-8")
        header, note = text.split("\n\n", 1)
        h = header.split("\n")
        n = note.split("\n")
        if h[0] != "rpl-entry-receipt/v1" or n[0] != "rpl-receipt-batch/v1":
            raise ValueError
        nums = [h[1], n[2], n[3], n[5], n[6]]
        if not all(x.isdigit() for x in nums):
            raise ValueError
        leaf, first, count, seq, deadline = (int(x) for x in nums)
        if not first <= leaf < first + count:
            raise ValueError
        return {
            "leaf_index": leaf,
            "origin": n[1],
            "first_index": first,
            "count": count,
            "sequenced_at": seq,
            "merge_deadline": deadline,
        }
    except (UnicodeDecodeError, IndexError, ValueError) as e:
        raise ProbeError("not a receipt") from e


class Config:
    """One environment's endpoints and thresholds."""

    def __init__(self, args, environ):
        self.env = args.env
        self.log_url = args.log_url.rstrip("/")
        self.mirror_repo = args.mirror_repo
        self.branch = args.branch
        self.github_api = args.github_api.rstrip("/")
        self.early_ms = args.early_minutes * 60_000
        self.consecutive = args.consecutive
        self.repeat_ms = args.repeat_hours * 3_600_000
        self.attempts = args.attempts
        self.github_token = environ.get("GITHUB_TOKEN", "")


def read_mirror(http, cfg, sleep):
    """(origin, size, root), or None for a mirror without a head copy yet."""
    url = (
        f"{cfg.github_api}/repos/{cfg.mirror_repo}/contents/checkpoint"
        f"?ref={urllib.parse.quote(cfg.branch)}"
    )
    headers = {
        "accept": "application/vnd.github.raw",
        "user-agent": "rpl-freshness",
        "x-github-api-version": "2022-11-28",
    }
    if cfg.github_token:
        headers["authorization"] = f"Bearer {cfg.github_token}"
    body = fetch(http, url, headers, cfg.attempts, sleep, allow_404=True)
    return None if body is None else parse_checkpoint(body)


def observe(http, cfg, now_ms, sleep=time.sleep):
    """One run's findings: {"alarms": {kind: detail}, "evaluated": [kinds], "log_ok",
    "mirror_ok", "notes": [lines]}."""
    out = {"alarms": {}, "evaluated": [], "log_ok": True, "mirror_ok": True, "notes": []}
    ua = {"user-agent": "rpl-freshness"}
    try:
        mirror = read_mirror(http, cfg, sleep)
    except ProbeError as e:
        out["mirror_ok"] = False
        out["notes"].append(f"the mirror's checkpoint can't be read: {e}")
        mirror = None
    try:
        log = parse_checkpoint(fetch(http, f"{cfg.log_url}/checkpoint", ua, cfg.attempts, sleep))
    except ProbeError as e:
        out["log_ok"] = False
        out["notes"].append(f"the log's checkpoint can't be read: {e}")
        return out
    if not out["mirror_ok"]:
        return out
    m_size = mirror[1] if mirror else 0
    origin, l_size, l_root = log
    out["notes"].append(f"log size {l_size}, mirror size {m_size}")
    out["evaluated"] = list(LOG_KINDS)
    if mirror and mirror[0] != origin:
        out["alarms"]["fork"] = (
            f"the log's origin {origin!r} isn't the mirror's {mirror[0]!r}"
        )
        return out
    if l_size < m_size:
        out["alarms"]["log-behind-mirror"] = (
            f"the log serves size {l_size}, below the mirror's {m_size}: a rollback, or a "
            "stale or foreign log"
        )
        return out
    if l_size == m_size:
        if mirror and l_root != mirror[2]:
            out["alarms"]["fork"] = (
                f"the log and the mirror differ at size {l_size}: roots {l_root} and {mirror[2]}"
            )
        return out
    try:
        r = parse_receipt(
            fetch(http, f"{cfg.log_url}/receipt/{m_size}", ua, cfg.attempts, sleep)
        )
        if r["leaf_index"] != m_size or r["origin"] != origin:
            raise ProbeError("the receipt is for another entry or log")
    except ProbeError as e:
        out["log_ok"] = False
        out["evaluated"] = []
        out["notes"].append(f"the receipt of entry {m_size} can't be read: {e}")
        return out
    deadline = r["merge_deadline"]
    out["notes"].append(
        f"entries {m_size}..{l_size - 1} unsealed; entry {m_size} sequenced at "
        f"{iso(r['sequenced_at'])}, merge deadline {iso(deadline)}"
    )
    if now_ms > deadline - cfg.early_ms:
        # Confirm against a fresh read: a seal mirrored meanwhile isn't an alarm.
        try:
            again = read_mirror(http, cfg, sleep)
        except ProbeError:
            again = mirror
        if again and again[1] > m_size:
            out["notes"].append(f"the mirror moved to size {again[1]} meanwhile; no alarm")
            out["evaluated"] = []
            return out
        late = (now_ms - deadline) // 60_000
        when = f"{late} min past" if now_ms > deadline else f"{-late} min before"
        out["alarms"]["unsealed-past-mmd"] = (
            f"{l_size - m_size} entr{'y' if l_size - m_size == 1 else 'ies'} from index {m_size} "
            f"unsealed (log size {l_size}, mirror size {m_size}); entry {m_size} sequenced at "
            f"{iso(r['sequenced_at'])}, {when} its merge deadline {iso(deadline)}"
        )
    return out


def decide(state, obs, now_ms, cfg):
    """Updates `state` with one run's findings; returns the notices [(what, kind, detail)]."""
    state.setdefault("version", STATE_VERSION)
    alarms = state.setdefault("alarms", {})
    fails = state.setdefault("failures", {"log": 0, "mirror": 0})
    current = dict(obs["alarms"])
    evaluated = set(obs["evaluated"])
    for probe, kind in (("log", "log-unreachable"), ("mirror", "mirror-unreadable")):
        ok = obs[f"{probe}_ok"]
        fails[probe] = 0 if ok else fails.get(probe, 0) + 1
        evaluated.add(kind)
        if fails[probe] >= cfg.consecutive:
            current[kind] = f"{fails[probe]} runs in a row: " + "; ".join(obs["notes"])
    notices = []
    for kind, detail in current.items():
        a = alarms.get(kind)
        if a is None:
            alarms[kind] = {"since_ms": now_ms, "last_posted_ms": now_ms, "detail": detail}
            notices.append(("FIRING", kind, detail))
        else:
            a["detail"] = detail
            if a["last_posted_ms"] is None:
                a["last_posted_ms"] = now_ms
                notices.append(("FIRING", kind, detail))
            elif now_ms - a["last_posted_ms"] >= cfg.repeat_ms:
                a["last_posted_ms"] = now_ms
                notices.append(("STILL FIRING", kind, f"since {iso(a['since_ms'])}: {detail}"))
    for kind in [k for k in alarms if k not in current and k in evaluated]:
        a = alarms.pop(kind)
        if a["last_posted_ms"] is not None:
            notices.append(("CLEARED", kind, f"active since {iso(a['since_ms'])}"))
    return notices


def unposted(state, notices):
    """Marks FIRING and STILL FIRING notices unposted, so the next run posts them again."""
    for what, kind, _ in notices:
        if what != "CLEARED" and kind in state.get("alarms", {}):
            state["alarms"][kind]["last_posted_ms"] = None


def command_data(s, prop=False):
    """`s` escaped for a GitHub workflow command (a message, or a property if `prop`), so
    nothing read from an endpoint can start a command of its own."""
    s = s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return s.replace(":", "%3A").replace(",", "%2C") if prop else s


def escape(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def message(cfg, notices):
    lines = [f"[RPL {escape(cfg.env)}] freshness check ({escape(cfg.log_url)})"]
    for what, kind, detail in notices:
        lines.append(f"*{what}* `{kind}`: {escape(detail)}")
    return "\n".join(lines)[:3500]


def iso(ms):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ms // 1000))


def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            s = json.load(f)
        return s if isinstance(s, dict) and s.get("version") == STATE_VERSION else {}
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    tmp = f"{path}.tmp"
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, sort_keys=True)
    os.replace(tmp, path)


def redact(text, url):
    return text.replace(url, "<redacted>") if url else text


def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--env", required=True, help="the environment's name in messages")
    p.add_argument("--log-url", required=True, help="the log's base URL (serves /checkpoint)")
    p.add_argument("--mirror-repo", required=True, help="owner/repo of the checkpoint mirror")
    p.add_argument("--branch", default="main")
    p.add_argument("--github-api", default="https://api.github.com")
    p.add_argument("--state", required=True, help="the state file (read, then written)")
    p.add_argument("--now-ms", type=int, help="the time, for tests (default: the clock)")
    p.add_argument("--p-mmd-minutes", type=int, default=P_MMD_MINUTES,
                   help="P_mmd; only bounds --early-minutes (the deadline is the receipt's)")
    p.add_argument("--early-minutes", type=int, default=EARLY_MINUTES,
                   help="alarm this long before an uncovered entry's merge deadline")
    p.add_argument("--consecutive", type=int, default=CONSECUTIVE_FAILURES)
    p.add_argument("--repeat-hours", type=int, default=REPEAT_HOURS)
    p.add_argument("--attempts", type=int, default=ATTEMPTS)
    p.add_argument("--dry-run", action="store_true",
                   help="print the message instead of posting; the state file isn't written")
    args = p.parse_args(argv)
    if not 0 <= args.early_minutes < args.p_mmd_minutes or args.consecutive < 1:
        p.error("need 0 <= --early-minutes < --p-mmd-minutes and --consecutive >= 1")
    return args


def main(argv=None, http=None, sleep=time.sleep, environ=None):
    environ = os.environ if environ is None else environ
    args = parse_args(sys.argv[1:] if argv is None else argv)
    cfg = Config(args, environ)
    http = http or Http()
    now_ms = args.now_ms if args.now_ms is not None else int(time.time() * 1000)
    state = load_state(args.state)
    obs = observe(http, cfg, now_ms, sleep)
    for note in obs["notes"]:
        print(command_data(note))
    notices = decide(state, obs, now_ms, cfg)
    webhook = environ.get("RPL_SLACK_WEBHOOK_URL", "")
    status = EXIT_ALARM if state["alarms"] else EXIT_OK
    for kind, a in sorted(state["alarms"].items()):
        title = command_data(f"RPL {cfg.env}: {kind}", prop=True)
        print(f"::error title={title}::{command_data(a['detail'])}")
    if notices:
        text = message(cfg, notices)
        if args.dry_run:
            print("would post:\n" + text)
        elif not webhook:
            unposted(state, notices)
        else:
            try:
                code, body = http.post_json(webhook, {"text": text})
                if not 200 <= code < 300:
                    raise ProbeError(f"Slack answered {code}: {body[:200].decode('utf-8', 'replace')}")
                print(f"posted {len(notices)} notice(s)")
            except (OSError, ProbeError) as e:
                unposted(state, notices)
                why = command_data(redact(str(e), webhook))
                print(f"::error::the Slack post failed: {why}")
                status = max(status, EXIT_ERROR)
    if not args.dry_run:
        # A dry run posts nothing, so it leaves the state as it found it.
        save_state(args.state, state)
    if not webhook and not args.dry_run:
        print("::error::RPL_SLACK_WEBHOOK_URL is not set: nothing can be posted")
        return EXIT_NO_WEBHOOK
    return status


if __name__ == "__main__":
    sys.exit(main())
