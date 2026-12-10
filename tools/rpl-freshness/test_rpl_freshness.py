#!/usr/bin/env python3
"""Tests of rpl_freshness.py against a fake log, a fake GitHub contents API and a fake webhook
(no network). Run: python3 -I tools/rpl-freshness/test_rpl_freshness.py"""

import base64
import calendar
import contextlib
import http.client
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rpl_freshness as f  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
VECTOR = os.path.join(ROOT, "crates", "rpl-tlog", "tests", "vectors", "entry-receipt-v1.txt")

LOG = "https://rpl.example"
ORIGIN = "rpl.example/log"
API = "https://api.example"
MIRROR = f"{API}/repos/owner/mirror/contents/checkpoint?ref=main"
WEBHOOK = "https://hooks.slack.com/services/T000/B000/not-a-real-secret-0123456789"
MIN = 60_000
HOUR = 60 * MIN
T0 = 1_796_943_600_000  # 2026-12-10T23:00:00Z


def root(i):
    return base64.b64encode(bytes([i]) * 32).decode()


def checkpoint(size, r=1, origin=ORIGIN):
    return f"{origin}\n{size}\n{root(r)}\n\n— {origin} AAAA\n".encode()


def receipt(leaf, first, count, seq, origin=ORIGIN, p_mmd=HOUR):
    return (
        f"rpl-entry-receipt/v1\n{leaf}\n{root(9)}\n0\n\n"
        f"rpl-receipt-batch/v1\n{origin}\n{first}\n{count}\n{root(8)}\n{seq}\n{seq + p_mmd}\n"
        f"\n— {origin} AAAA\n"
    ).encode()


class FakeHttp:
    """Routes: url -> list of responses ((status, body) or an exception), the last repeated."""

    def __init__(self, routes):
        self.routes = {k: list(v) for k, v in routes.items()}
        self.gets = []
        self.posts = []
        self.post_status = 200

    def get(self, url, headers):
        self.gets.append((url, headers))
        seq = self.routes.get(url)
        if not seq:
            return 404, b"not found\n"
        r = seq.pop(0) if len(seq) > 1 else seq[0]
        if isinstance(r, Exception):
            raise r
        return r

    def post_json(self, url, payload):
        self.posts.append((url, payload))
        if isinstance(self.post_status, Exception):
            raise self.post_status
        return self.post_status, b"ok" if self.post_status == 200 else b"no_service"


def world(log_size, mirror_size, seq=T0, mirror=None, log_root=1, mirror_root=1):
    routes = {
        f"{LOG}/checkpoint": [(200, checkpoint(log_size, log_root))],
        MIRROR: mirror or [(200, checkpoint(mirror_size, mirror_root))],
    }
    if log_size > mirror_size:
        routes[f"{LOG}/receipt/{mirror_size}"] = [
            (200, receipt(mirror_size, mirror_size, log_size - mirror_size, seq))
        ]
    return FakeHttp(routes)


class Runner:
    def __init__(self, test):
        self.dir = tempfile.TemporaryDirectory()
        test.addCleanup(self.dir.cleanup)
        self.state = os.path.join(self.dir.name, "state.json")
        self.sleeps = []
        self.out = ""

    def run(self, http, now, webhook=WEBHOOK, extra=()):
        env = {"RPL_SLACK_WEBHOOK_URL": webhook} if webhook else {}
        argv = [
            "--env", "production", "--log-url", LOG, "--mirror-repo", "owner/mirror",
            "--github-api", API, "--state", self.state, "--now-ms", str(now), *extra,
        ]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            status = f.main(argv, http=http, sleep=self.sleeps.append, environ=env)
        self.out = buf.getvalue()
        return status

    def saved(self):
        with open(self.state, encoding="utf-8") as fh:
            return json.load(fh)


def texts(http):
    return [p["text"] for _, p in http.posts]


class Parsing(unittest.TestCase):
    def test_the_rpl_tlog_receipt_vector(self):
        with open(VECTOR, encoding="utf-8") as fh:
            line = next(l for l in fh if l.startswith("wire_receipt_base64:"))
        r = f.parse_receipt(base64.b64decode(line.split(":", 1)[1].strip()))
        self.assertEqual(r["leaf_index"], 6)
        self.assertEqual((r["first_index"], r["count"]), (5, 3))
        self.assertEqual(r["origin"], "example.org/rpl-vector-log")
        self.assertGreater(r["merge_deadline"], r["sequenced_at"])

    def test_checkpoints(self):
        self.assertEqual(f.parse_checkpoint(checkpoint(12, 3)), (ORIGIN, 12, root(3)))
        for bad in (b"", b"o\nx\n" + root(1).encode(), b"o\n012\n" + root(1).encode(),
                    b"o\n1\nAAAA\n", b"\xff\n1\n"):
            with self.assertRaises(f.ProbeError):
                f.parse_checkpoint(bad)

    def test_bad_receipts(self):
        good = receipt(5, 5, 1, T0)
        f.parse_receipt(good)
        for bad in (b"", good.replace(b"rpl-entry", b"rpl-other"),
                    receipt(7, 5, 2, T0), good.replace(b"\n\n", b"\n", 1)):
            with self.assertRaises(f.ProbeError):
                f.parse_receipt(bad)

    def test_workflow_command_data(self):
        self.assertEqual(f.command_data("a\n::add-mask::x%"), "a%0A::add-mask::x%25")
        self.assertEqual(f.command_data("RPL x: y, z", prop=True), "RPL x%3A y%2C z")

    def test_escape(self):
        self.assertEqual(f.escape("<!channel> & <x|y>"), "&lt;!channel&gt; &amp; &lt;x|y&gt;")


class Rules(unittest.TestCase):
    def test_an_idle_log_never_alarms(self):
        r = Runner(self)
        for i in range(0, 48):
            http = world(13, 13)
            self.assertEqual(r.run(http, T0 + i * 15 * MIN), f.EXIT_OK)
            self.assertEqual(http.posts, [])
        self.assertEqual(r.saved()["alarms"], {})

    def test_unsealed_entries_alarm_only_past_their_deadline(self):
        r = Runner(self)
        late = ["--early-page-minutes", "60"]
        # Entries 13..14 sequenced at T0: within P_mmd, nothing.
        for t in (T0 + 15 * MIN, T0 + 59 * MIN, T0 + HOUR):
            http = world(15, 13, seq=T0)
            self.assertEqual(r.run(http, t, extra=late), f.EXIT_OK)
            self.assertEqual(http.posts, [])
        http = world(15, 13, seq=T0)
        self.assertEqual(r.run(http, T0 + HOUR + 1, extra=late), f.EXIT_ALARM)
        [t] = texts(http)
        self.assertIn("*FIRING* `unsealed-too-long`", t)
        self.assertIn("2 entries from index 13 unsealed", t)
        self.assertIn("0 min past its merge deadline 2026-12-11T00:00:00Z", t)
        # Repeats: quiet, then STILL FIRING after the repeat window.
        http = world(15, 13, seq=T0)
        self.assertEqual(r.run(http, T0 + HOUR + 15 * MIN), f.EXIT_ALARM)
        self.assertEqual(http.posts, [])
        http = world(15, 13, seq=T0)
        r.run(http, T0 + 7 * HOUR + 1)
        self.assertIn("*STILL FIRING* `unsealed-too-long`: since 2026-12-11T00:00:00Z", texts(http)[0])
        # The mirror catches up: CLEARED.
        http = world(16, 16)
        self.assertEqual(r.run(http, T0 + 8 * HOUR), f.EXIT_OK)
        self.assertIn("*CLEARED* `unsealed-too-long`", texts(http)[0])
        self.assertEqual(r.saved()["alarms"], {})

    def test_early_paging_at_30_minutes_unsealed_by_default(self):
        """The orchestrator's decision: page once the oldest uncovered entry has been unsealed
        for EARLY_PAGE_MINUTES (30, 3 x P_seal), not only past P_mmd."""
        self.assertEqual(f.EARLY_PAGE_MINUTES, 30)
        r = Runner(self)
        http = world(15, 13, seq=T0)
        self.assertEqual(r.run(http, T0 + 30 * MIN), f.EXIT_OK)
        self.assertEqual(http.posts, [])
        http = world(15, 13, seq=T0)
        self.assertEqual(r.run(http, T0 + 31 * MIN), f.EXIT_ALARM)
        self.assertIn("*FIRING* `unsealed-too-long`", texts(http)[0])
        self.assertIn("unsealed for 31 min, 29 min before its merge deadline", texts(http)[0])
        # A merge deadline earlier than that (a short P_mmd in the receipt) still pages at it.
        r = Runner(self)
        http = FakeHttp({f"{LOG}/checkpoint": [(200, checkpoint(14))],
                         MIRROR: [(200, checkpoint(13))],
                         f"{LOG}/receipt/13": [(200, receipt(13, 13, 1, T0, p_mmd=20 * MIN))]})
        self.assertEqual(r.run(http, T0 + 21 * MIN), f.EXIT_ALARM)
        self.assertIn("1 min past its merge deadline", texts(http)[0])
        # The bounds.
        for bad in (["--early-page-minutes", "0"], ["--early-page-minutes", "61"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                f.parse_args(["--env", "x", "--log-url", LOG, "--mirror-repo", "o/m",
                              "--state", "s", *bad])

    def test_a_seal_mirrored_during_the_run_is_no_alarm(self):
        r = Runner(self)
        http = world(15, 13, seq=T0, mirror=[(200, checkpoint(13)), (200, checkpoint(16))])
        self.assertEqual(r.run(http, T0 + 2 * HOUR), f.EXIT_OK)
        self.assertEqual(http.posts, [])
        # The mirror was read first: the log is never read before it.
        self.assertEqual(http.gets[0][0], MIRROR)
        self.assertEqual(http.gets[1][0], f"{LOG}/checkpoint")

    def test_an_unreachable_log_alarms_on_the_second_run_and_clears(self):
        r = Runner(self)
        down = lambda: FakeHttp({f"{LOG}/checkpoint": [(503, b"")],  # noqa: E731
                                 MIRROR: [(200, checkpoint(13))]})
        http = down()
        self.assertEqual(r.run(http, T0), f.EXIT_OK)
        self.assertEqual(http.posts, [])
        self.assertEqual(len(r.sleeps), f.ATTEMPTS - 1)  # retried within the run
        http = down()
        self.assertEqual(r.run(http, T0 + 15 * MIN), f.EXIT_ALARM)
        self.assertIn("*FIRING* `log-unreachable`: 2 runs in a row", texts(http)[0])
        self.assertIn("HTTP 503", texts(http)[0])
        http = world(13, 13)
        self.assertEqual(r.run(http, T0 + 30 * MIN), f.EXIT_OK)
        self.assertIn("*CLEARED* `log-unreachable`", texts(http)[0])

    def test_an_unreachable_log_keeps_an_unsealed_alarm(self):
        r = Runner(self)
        r.run(world(15, 13, seq=T0), T0 + 2 * HOUR)
        http = FakeHttp({f"{LOG}/checkpoint": [OSError("down")], MIRROR: [(200, checkpoint(13))]})
        r.run(http, T0 + 2 * HOUR + 15 * MIN)
        self.assertEqual(http.posts, [])
        self.assertIn("unsealed-too-long", r.saved()["alarms"])

    def test_a_receipt_that_cant_be_read_counts_as_the_log_failing(self):
        r = Runner(self)
        bad = lambda: FakeHttp({f"{LOG}/checkpoint": [(200, checkpoint(15))],  # noqa: E731
                                MIRROR: [(200, checkpoint(13))],
                                f"{LOG}/receipt/13": [(503, b"")]})
        self.assertEqual(r.run(bad(), T0 + 2 * HOUR), f.EXIT_OK)
        http = bad()
        self.assertEqual(r.run(http, T0 + 2 * HOUR + 15 * MIN), f.EXIT_ALARM)
        self.assertIn("`log-unreachable`", texts(http)[0])
        self.assertIn("the receipt of entry 13 can't be read: HTTP 503", texts(http)[0])

    def test_http_protocol_errors_are_retried_and_counted(self):
        """Review M2: http.client.HTTPException isn't an OSError; a truncated or malformed
        answer is a failed attempt, not a crash."""
        for exc in (http.client.IncompleteRead(b"x", 10), http.client.BadStatusLine("junk")):
            r = Runner(self)
            for i in range(2):
                http_ = FakeHttp({f"{LOG}/checkpoint": [exc], MIRROR: [(200, checkpoint(13))]})
                status = r.run(http_, T0 + i * 15 * MIN)
            self.assertEqual(status, f.EXIT_ALARM)
            self.assertIn("`log-unreachable`", texts(http_)[0])
            self.assertIn(f"transport: {type(exc).__name__}", texts(http_)[0])
            self.assertEqual(len(r.sleeps), 2 * (f.ATTEMPTS - 1))
            # The mirror too.
            r = Runner(self)
            for i in range(2):
                http_ = FakeHttp({f"{LOG}/checkpoint": [(200, checkpoint(13))], MIRROR: [exc]})
                status = r.run(http_, T0 + i * 15 * MIN)
            self.assertIn("`mirror-unreadable`", texts(http_)[0])

    def test_unicode_digits_are_not_numbers(self):
        """Review nit 4: str.isdigit accepts non-ASCII digits; the parsers don't."""
        with self.assertRaises(f.ProbeError):
            f.parse_checkpoint(f"{ORIGIN}\n\u0661\u0662\n{root(1)}\n".encode())
        good = receipt(5, 5, 1, T0)
        with self.assertRaises(f.ProbeError):
            f.parse_receipt(good.replace(b"\n5\n", "\n\u0665\n".encode(), 1))

    def test_the_branch_is_quoted(self):
        """Review nit 4: a branch with `/` is one query value."""
        r = Runner(self)
        http_ = FakeHttp({f"{LOG}/checkpoint": [(200, checkpoint(13))],
                          f"{API}/repos/owner/mirror/contents/checkpoint?ref=a%2Fb%26c":
                          [(200, checkpoint(13))]})
        self.assertEqual(r.run(http_, T0, extra=["--branch", "a/b&c"]), f.EXIT_OK)
        self.assertEqual(r.saved()["failures"], {"log": 0, "mirror": 0})

    def test_http_errors_are_closed(self):
        """Review nit 4: an HTTPError's response is closed after its body is read."""
        bodies, raised = [], []

        class Opener:
            def open(self, req, timeout):
                fp = io.BytesIO(b"oops")
                bodies.append(fp)
                # Kept alive here, so only an explicit close (not garbage collection) closes it.
                raised.append(urllib.error.HTTPError(req.full_url, 500, "x", {}, fp))
                raise raised[-1]

        h = f.Http()
        h.opener = Opener()
        self.assertEqual(h.get("https://x/", {}), (500, b"oops"))
        self.assertEqual(h.post_json("https://x/", {}), (500, b"oops"))
        self.assertTrue(all(b.closed for b in bodies))

    def test_client_errors_are_not_retried(self):
        r = Runner(self)
        r.run(FakeHttp({f"{LOG}/checkpoint": [(403, b"")], MIRROR: [(200, checkpoint(1))]}), T0)
        self.assertEqual(r.sleeps, [])

    def test_a_transient_error_is_retried(self):
        r = Runner(self)
        http = world(13, 13)
        http.routes[f"{LOG}/checkpoint"] = [(502, b""), (200, checkpoint(13))]
        self.assertEqual(r.run(http, T0), f.EXIT_OK)
        self.assertEqual(r.sleeps, [f.BACKOFF_SECONDS[0]])
        self.assertEqual(r.saved()["failures"]["log"], 0)

    def test_an_unreadable_mirror(self):
        r = Runner(self)
        for i in range(2):
            http = FakeHttp({f"{LOG}/checkpoint": [(200, checkpoint(13))],
                             MIRROR: [(500, b"")]})
            status = r.run(http, T0 + i * 15 * MIN)
        self.assertEqual(status, f.EXIT_ALARM)
        self.assertIn("`mirror-unreadable`", texts(http)[0])

    def test_rollback_and_forks(self):
        for http, kind in (
            (world(12, 13), "log-behind-mirror"),
            (world(13, 13, log_root=2), "fork"),
            (FakeHttp({f"{LOG}/checkpoint": [(200, checkpoint(13, origin="other/log"))],
                       MIRROR: [(200, checkpoint(13))]}), "fork"),
        ):
            r = Runner(self)
            self.assertEqual(r.run(http, T0), f.EXIT_ALARM)
            self.assertIn(f"*FIRING* `{kind}`", texts(http)[0])

    def test_an_empty_mirror_uses_the_genesis_receipt(self):
        r = Runner(self)
        routes = {f"{LOG}/checkpoint": [(200, checkpoint(1))],
                  f"{LOG}/receipt/0": [(200, receipt(0, 0, 1, T0))]}
        self.assertEqual(r.run(FakeHttp(routes), T0 + 10 * MIN), f.EXIT_OK)
        http = FakeHttp(routes)
        self.assertEqual(r.run(http, T0 + HOUR + MIN), f.EXIT_ALARM)
        self.assertIn("1 entry from index 0 unsealed", texts(http)[0])

    def test_the_github_token_is_sent_to_the_api_only(self):
        r = Runner(self)
        http = world(13, 13)
        argv = ["--env", "production", "--log-url", LOG, "--mirror-repo", "owner/mirror",
                "--github-api", API, "--state", r.state, "--now-ms", str(T0)]
        with contextlib.redirect_stdout(io.StringIO()):
            f.main(argv, http=http, sleep=r.sleeps.append,
                   environ={"RPL_SLACK_WEBHOOK_URL": WEBHOOK, "GITHUB_TOKEN": "ghs_test"})
        for url, headers in http.gets:
            self.assertEqual("authorization" in headers, url.startswith(API), url)


class Webhook(unittest.TestCase):
    def test_no_webhook_posts_nothing_and_fails_and_posts_later(self):
        r = Runner(self)
        http = world(15, 13, seq=T0)
        self.assertEqual(r.run(http, T0 + 2 * HOUR, webhook=""), f.EXIT_NO_WEBHOOK)
        self.assertEqual(http.posts, [])
        # Even with nothing to say, a missing webhook fails the run.
        r2 = Runner(self)
        self.assertEqual(r2.run(world(13, 13), T0, webhook=""), f.EXIT_NO_WEBHOOK)
        self.assertIn("::error::RPL_SLACK_WEBHOOK_URL is not set", r2.out)
        # Once set, the pending alarm posts.
        http = world(15, 13, seq=T0)
        self.assertEqual(r.run(http, T0 + 2 * HOUR + 15 * MIN), f.EXIT_ALARM)
        self.assertIn("*FIRING* `unsealed-too-long`", texts(http)[0])

    def test_a_failed_post_is_retried_next_run_and_never_shows_the_url(self):
        r = Runner(self)
        http = world(15, 13, seq=T0)
        http.post_status = OSError(f"connection to {WEBHOOK} refused")
        self.assertEqual(r.run(http, T0 + 2 * HOUR), f.EXIT_ERROR)
        self.assertEqual(len(http.posts), 1)
        self.assertIn("the Slack post failed: connection to <redacted> refused", r.out)
        self.assertNotIn("not-a-real-secret", r.out)
        http = world(15, 13, seq=T0)
        self.assertEqual(r.run(http, T0 + 2 * HOUR + 15 * MIN), f.EXIT_ALARM)
        self.assertIn("*FIRING*", texts(http)[0])

    def test_a_failed_still_firing_keeps_the_delivered_firing(self):
        """Review M1: a STILL FIRING that fails to post keeps the delivered FIRING's time: the
        next run (a) posts STILL FIRING again if the alarm persists, (b) CLEARED if it's gone."""
        for persists in (True, False):
            r = Runner(self)
            http_ = world(15, 13, seq=T0)
            r.run(http_, T0 + 2 * HOUR)
            self.assertIn("*FIRING*", texts(http_)[0])
            http_ = world(15, 13, seq=T0)
            http_.post_status = 500
            self.assertEqual(r.run(http_, T0 + 8 * HOUR), f.EXIT_ERROR)
            self.assertIn("*STILL FIRING*", texts(http_)[0])
            self.assertEqual(r.saved()["alarms"]["unsealed-too-long"]["last_posted_ms"],
                             T0 + 2 * HOUR)
            http_ = world(15, 13, seq=T0) if persists else world(16, 16)
            r.run(http_, T0 + 8 * HOUR + 15 * MIN)
            want = "*STILL FIRING* `unsealed-too-long`" if persists else "*CLEARED*"
            self.assertIn(want, texts(http_)[0])

    def test_a_crashing_post_is_counted_not_raised(self):
        """Review M2: http.client errors and a malformed URL from the post fail the run cleanly:
        the state is saved and the alarm stays unposted."""
        for exc in (http.client.BadStatusLine("x"), http.client.IncompleteRead(b""),
                    http.client.InvalidURL("bad"), ValueError("unknown url type")):
            r = Runner(self)
            http_ = world(15, 13, seq=T0)
            http_.post_status = exc
            self.assertEqual(r.run(http_, T0 + 2 * HOUR), f.EXIT_ERROR)
            self.assertIn("::error::the Slack post failed", r.out)
            self.assertIsNone(r.saved()["alarms"]["unsealed-too-long"]["last_posted_ms"])

    def test_a_webhook_outside_the_prefix_is_never_called(self):
        """Review M2: the webhook must start with --webhook-prefix (after trimming)."""
        r = Runner(self)
        http_ = world(15, 13, seq=T0)
        self.assertEqual(r.run(http_, T0 + 2 * HOUR, webhook="https://evil.example/services/x"),
                         f.EXIT_ERROR)
        self.assertEqual(http_.posts, [])
        self.assertIn("doesn't start with --webhook-prefix", r.out)
        self.assertNotIn("evil.example", r.out)
        self.assertIsNone(r.saved()["alarms"]["unsealed-too-long"]["last_posted_ms"])
        # Whitespace around a pasted secret is trimmed.
        http_ = world(15, 13, seq=T0)
        self.assertEqual(r.run(http_, T0 + 2 * HOUR + 15 * MIN, webhook=f" {WEBHOOK}\n"),
                         f.EXIT_ALARM)
        self.assertEqual(http_.posts[0][0], WEBHOOK)

    def test_slack_error_bodies_are_redacted_before_they_are_cut(self):
        """Review m1: the URL (or its path) straddling the 200-character cut leaves nothing."""
        path = WEBHOOK[len("https://hooks.slack.com"):]
        for body in [("e" * pad + WEBHOOK).encode() for pad in range(150, 200)] + \
                    [("e" * pad + " " + path).encode() for pad in range(150, 200)]:
            r = Runner(self)
            http_ = world(15, 13, seq=T0)

            def post(url, payload, body=body):
                return 400, body
            http_.post_json = post
            self.assertEqual(r.run(http_, T0 + 2 * HOUR), f.EXIT_ERROR)
            self.assertNotIn("T000", r.out)
            self.assertNotIn("/services/", r.out)

    def test_the_path_is_redacted(self):
        """Review m1: GitHub masks the exact secret, not its path."""
        self.assertEqual(f.redact("POST /services/T000/B000/not-a-real-secret-0123456789: 404",
                                  WEBHOOK), "POST <redacted>: 404")
        self.assertEqual(f.redact("a / b", "https://h/"), "a / b")
        self.assertEqual(f.redact("x", ""), "x")

    def test_slack_errors(self):
        r = Runner(self)
        http = world(15, 13, seq=T0)
        http.post_status = 500
        self.assertEqual(r.run(http, T0 + 2 * HOUR), f.EXIT_ERROR)
        self.assertIn("::error title=RPL production%3A unsealed-too-long::", r.out)
        self.assertIsNone(r.saved()["alarms"]["unsealed-too-long"]["last_posted_ms"])

    def test_a_detail_stays_on_its_line(self):
        """Review m3: line breaks in a detail can't start a line of their own."""
        cfg = type("C", (), {"env": "prod", "log_url": LOG})()
        text = f.message(cfg, [("FIRING", "fork", "a\nb\r\nc\rd", None)])
        self.assertEqual(text.split("\n")[1], "*FIRING* `fork`: a b c d")

    def test_the_message_is_escaped_and_bounded(self):
        cfg = type("C", (), {"env": "<prod>", "log_url": LOG})()
        text = f.message(cfg, [("FIRING", "fork", "<!channel> " + "x" * 5000, None)])
        self.assertTrue(text.startswith("[RPL &lt;prod&gt;] freshness check"))
        self.assertNotIn("<!channel>", text)
        self.assertLessEqual(len(text), 3500)

    def test_dry_run(self):
        r = Runner(self)
        http = world(15, 13, seq=T0)
        self.assertEqual(r.run(http, T0 + 2 * HOUR, webhook="", extra=["--dry-run"]), f.EXIT_ALARM)
        self.assertEqual(http.posts, [])
        self.assertIn("would post:", r.out)
        self.assertFalse(os.path.exists(r.state))

    def test_a_bad_state_file_starts_over(self):
        r = Runner(self)
        with open(r.state, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        self.assertEqual(r.run(world(13, 13), T0), f.EXIT_OK)
        self.assertEqual(r.saved()["version"], f.STATE_VERSION)


MON_0900 = calendar.timegm((2026, 12, 14, 9, 0, 0)) * 1000  # a Monday, the slot


class Heartbeat(unittest.TestCase):
    """The orchestrator's decision: a weekly "freshness check alive" post by the scheduled
    runs (--heartbeat), so a stopped schedule shows up as a missing Monday post."""

    def test_the_slot(self):
        self.assertEqual(time_tuple(f.heartbeat_slot(T0)), (2026, 12, 7, 9, 0, 0))
        self.assertEqual(f.heartbeat_slot(MON_0900), MON_0900)
        self.assertEqual(f.heartbeat_slot(MON_0900 - 1), MON_0900 - 7 * 24 * HOUR)
        self.assertEqual(f.heartbeat_slot(MON_0900 + 7 * 24 * HOUR - 1), MON_0900)
        self.assertEqual(f.HEARTBEAT_WEEKDAY, 0)
        self.assertEqual(f.HEARTBEAT_HOUR_UTC, 9)

    def test_weekly_from_the_scheduled_runs_only(self):
        r = Runner(self)
        hb = ["--heartbeat"]
        # The first scheduled run (no state yet) posts one, then nothing until the next slot.
        http_ = world(13, 13)
        self.assertEqual(r.run(http_, MON_0900 - HOUR, extra=hb), f.EXIT_OK)
        [t] = texts(http_)
        self.assertIn("freshness check alive (weekly heartbeat, Mondays 09:00 UTC): 0 alarms "
                      "active; log size 13, mirror size 13", t)
        http_ = world(13, 13)
        r.run(http_, MON_0900 - 15 * MIN, extra=hb)
        self.assertEqual(http_.posts, [])
        # A manual run at the slot doesn't post it (it would hide a stopped schedule).
        http_ = world(13, 13)
        r.run(http_, MON_0900 + 7 * MIN)
        self.assertEqual(http_.posts, [])
        # The first scheduled run at or after the slot does, once.
        http_ = world(13, 13)
        r.run(http_, MON_0900 + 22 * MIN, extra=hb)
        self.assertEqual(len(texts(http_)), 1)
        for i in range(1, 10):
            http_ = world(13, 13)
            r.run(http_, MON_0900 + 22 * MIN + i * 15 * MIN, extra=hb)
            self.assertEqual(http_.posts, [])

    def test_with_notices_and_retried_after_a_failure(self):
        r = Runner(self)
        hb = ["--heartbeat"]
        r.run(world(13, 13), MON_0900 - HOUR, extra=hb)
        http_ = world(15, 13, seq=MON_0900 - HOUR)
        http_.post_status = 500
        self.assertEqual(r.run(http_, MON_0900 + 7 * MIN, extra=hb), f.EXIT_ERROR)
        t = texts(http_)[0]
        self.assertIn("*FIRING* `unsealed-too-long`", t)
        self.assertIn("freshness check alive", t)
        self.assertIn("1 alarm active", t)
        http_ = world(15, 13, seq=MON_0900 - HOUR)
        r.run(http_, MON_0900 + 22 * MIN, extra=hb)
        t = texts(http_)[0]
        self.assertIn("*FIRING* `unsealed-too-long`", t)
        self.assertIn("freshness check alive", t)
        http_ = world(15, 13, seq=MON_0900 - HOUR)
        r.run(http_, MON_0900 + 37 * MIN, extra=hb)
        self.assertEqual(http_.posts, [])

    def test_never_without_a_webhook_or_in_a_dry_run(self):
        r = Runner(self)
        http_ = world(13, 13)
        self.assertEqual(r.run(http_, MON_0900, webhook="", extra=["--heartbeat"]),
                         f.EXIT_NO_WEBHOOK)
        self.assertNotIn("heartbeat_ms", r.saved())
        http_ = world(13, 13)
        r.run(http_, MON_0900, extra=["--heartbeat", "--dry-run"])
        self.assertEqual(http_.posts, [])
        self.assertIn("would post:", r.out)


def time_tuple(ms):
    return tuple(time.gmtime(ms // 1000))[:6]


if __name__ == "__main__":
    unittest.main()
