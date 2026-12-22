//! The Slack incoming-webhook payload: `{"text": ...}`, plain `mrkdwn` text.
//!
//! Everything taken from a log line is escaped as Slack requires (`&`, `<`, `>`), so a line can
//! never mention a channel or a user (`<!channel>`, `<@U…>`) or plant a link; a quoted line
//! keeps every one of its lines inside the quote, and a kind can't close its code span; and a
//! message is at most [`MAX_NOTICES`] notices and [`MAX_MESSAGE_CHARS`] characters (Slack
//! truncates longer texts), always listing at least the first notice (its quoted line clipped
//! to fit, never inside an escape).

use core::fmt::Write as _;

use serde_json::json;

use crate::dedup::{ALERT_REPEAT_HOURS, Message, Notice, NoticeKind};

/// The most notices one message lists; the rest are counted.
pub const MAX_NOTICES: usize = 10;

/// The most characters of a message's text.
pub const MAX_MESSAGE_CHARS: usize = 3_500;

/// Slack's `mrkdwn` escaping of untrusted text.
#[must_use]
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Untrusted text for the body of a `> ` quote: escaped, every line break (`\r\n`, `\r`, `\n`)
/// continuing the quote, and at most `max` characters, cut with `…` between two escapes (never
/// inside one).
fn quote(s: &str, max: usize) -> String {
    let s = s.replace("\r\n", "\n").replace('\r', "\n");
    let piece = |c: char| match c {
        '&' => "&amp;".to_owned(),
        '<' => "&lt;".to_owned(),
        '>' => "&gt;".to_owned(),
        '\n' => "\n> ".to_owned(),
        c => c.to_string(),
    };
    let total: usize = s.chars().map(|c| piece(c).chars().count()).sum();
    let mut out = String::new();
    if total <= max {
        s.chars().for_each(|c| out.push_str(&piece(c)));
        return out;
    }
    let Some(budget) = max.checked_sub(1) else {
        return out;
    };
    let mut len = 0;
    for c in s.chars() {
        let p = piece(c);
        let n = p.chars().count();
        if len + n > budget {
            break;
        }
        out.push_str(&p);
        len += n;
    }
    out.push('…');
    out
}

/// The message's text for the environment `env` (`staging`, `production`).
#[must_use]
pub fn text(env: &str, message: &Message) -> String {
    let mut out = format!("[RPL {}]", escape(env));
    let firing = message
        .notices
        .iter()
        .filter(|n| n.what != NoticeKind::Cleared)
        .count();
    let cleared = message.notices.len() - firing;
    if firing > 0 {
        let _ = write!(out, " {firing} alert{}", plural(firing));
    }
    if cleared > 0 {
        let _ = write!(
            out,
            "{} {cleared} cleared",
            if firing > 0 { "," } else { "" }
        );
    }
    let mut footer = String::new();
    if message.suppressed > 0 {
        let _ = write!(
            footer,
            "\n\n({} notice{} suppressed by the rate cap since the last message)",
            message.suppressed,
            plural_u64(message.suppressed)
        );
    }
    if firing > 0 {
        let _ = write!(
            footer,
            "\n\n_Repeats post at most every {ALERT_REPEAT_HOURS} h._"
        );
    }
    // The longest "...and N more" line, reserved so it always fits.
    let reserve = 40;
    let mut listed = 0;
    for n in message.notices.iter().take(MAX_NOTICES) {
        let room = MAX_MESSAGE_CHARS
            .saturating_sub(out.chars().count() + footer.chars().count() + reserve);
        let mut b = block(n, usize::MAX);
        if b.chars().count() > room {
            if listed > 0 {
                break;
            }
            // The first notice always shows: its quoted line clipped to what is left. Its other
            // parts are bounded (script, context and kind) well below the room.
            let rest = block(n, 0).chars().count();
            b = block(n, room.saturating_sub(rest));
            if b.chars().count() > room {
                break;
            }
        }
        out.push_str(&b);
        listed += 1;
    }
    if listed < message.notices.len() {
        let _ = write!(
            out,
            "\n\n...and {} more notice{}",
            message.notices.len() - listed,
            plural(message.notices.len() - listed)
        );
    }
    out.push_str(&footer);
    out
}

/// One notice's lines, its quoted line at most `max_quote` characters.
fn block(n: &Notice, max_quote: usize) -> String {
    let r = &n.record;
    let what = match n.what {
        NoticeKind::Firing => "FIRING",
        NoticeKind::StillFiring => "STILL FIRING",
        NoticeKind::Cleared => "CLEARED",
    };
    let mut out = format!(
        "\n\n*{what}* {} ({}): `{}`",
        escape(&r.script),
        escape(&r.context),
        escape(&r.kind.replace('`', "'"))
    );
    match n.what {
        NoticeKind::Firing => {
            let _ = write!(out, "\nat {}", when(n.at_ms));
            if n.count > 1 {
                let _ = write!(out, ", {} times", n.count);
                // Some came in an earlier batch: a burst, or a notice that wasn't delivered.
                if r.first_ms < r.last_seen_ms {
                    let _ = write!(out, " since {}", when(Some(r.first_ms)));
                }
            }
            let _ = write!(out, "\n> {}", quote(&r.text, max_quote));
        }
        NoticeKind::StillFiring => {
            let _ = write!(
                out,
                "\n{} more time{} since the last notice; first seen {}; latest at {}\n> {}",
                n.count,
                plural_u64(n.count),
                when(Some(r.first_ms)),
                when(n.at_ms),
                quote(&r.text, max_quote)
            );
        }
        NoticeKind::Cleared => {
            let _ = write!(
                out,
                "\na clean run; first seen {}, {} occurrence{}",
                when(Some(r.first_ms)),
                n.count,
                plural_u64(n.count)
            );
        }
    }
    out
}

/// The webhook's JSON body.
#[must_use]
pub fn payload(env: &str, message: &Message) -> String {
    json!({ "text": text(env, message) }).to_string()
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn plural_u64(n: u64) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn when(ms: Option<u64>) -> String {
    ms.map_or_else(|| "an unknown time".to_owned(), iso8601)
}

/// `ms` since the epoch as `YYYY-MM-DDTHH:MM:SSZ` (UTC).
#[must_use]
pub fn iso8601(ms: u64) -> String {
    let secs = ms / 1_000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// Howard Hinnant's `civil_from_days`, for days since 1970-01-01 (non-negative).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dedup::Record;

    fn record(kind: &str, text: &str) -> Record {
        Record {
            script: "rpl-publisher".into(),
            kind: kind.into(),
            context: "scheduled".into(),
            text: text.into(),
            first_ms: 1_765_324_800_000,
            last_seen_ms: 1_765_324_800_000,
            last_posted_ms: Some(1_765_324_800_000),
            since_post: 0,
            total: 3,
            critical: false,
            recent_ms: Vec::new(),
        }
    }

    #[test]
    fn a_burst_says_since_when() {
        let mut r = record("k", "line");
        r.last_seen_ms += 106_000;
        let m = Message {
            notices: vec![Notice {
                what: NoticeKind::Firing,
                at_ms: Some(r.last_seen_ms),
                record: r,
                count: 3,
                prev_posted_ms: None,
            }],
            suppressed: 0,
        };
        assert!(
            text("production", &m)
                .contains("\nat 2025-12-10T00:01:46Z, 3 times since 2025-12-10T00:00:00Z\n> line")
        );
    }

    #[test]
    fn times() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(951_782_400_000), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601(1_765_324_800_000), "2025-12-10T00:00:00Z");
        assert_eq!(iso8601(1_796_947_199_999), "2026-12-10T23:59:59Z");
    }

    #[test]
    fn untrusted_text_is_escaped() {
        let m = Message {
            notices: vec![Notice {
                what: NoticeKind::Firing,
                record: record("ALERT: <!channel>", "ALERT: <!channel> & <https://x|y>"),
                count: 1,
                at_ms: Some(1_765_324_800_000),
                prev_posted_ms: None,
            }],
            suppressed: 0,
        };
        let t = text("production", &m);
        assert!(!t.contains("<!channel>"));
        assert!(!t.contains("<https"));
        assert!(t.contains("&lt;!channel&gt; &amp; &lt;https://x|y&gt;"));
        let p: serde_json::Value = serde_json::from_str(&payload("production", &m)).unwrap();
        assert_eq!(p["text"].as_str().unwrap(), t);
    }

    #[test]
    fn a_message_with_each_notice() {
        let m = Message {
            notices: vec![
                Notice {
                    what: NoticeKind::Firing,
                    record: record("STOPPED", "rpl-publisher-worker: STOPPED: the latch"),
                    count: 2,
                    at_ms: Some(1_765_324_801_000),
                    prev_posted_ms: None,
                },
                Notice {
                    what: NoticeKind::StillFiring,
                    record: record("ALERT: x", "rpl-publisher-worker: ALERT: x"),
                    count: 36,
                    at_ms: None,
                    prev_posted_ms: None,
                },
                Notice {
                    what: NoticeKind::Cleared,
                    record: record("ALERT: y", "rpl-publisher-worker: ALERT: y"),
                    count: 3,
                    at_ms: None,
                    prev_posted_ms: None,
                },
            ],
            suppressed: 4,
        };
        assert_eq!(
            text("staging", &m),
            "[RPL staging] 2 alerts, 1 cleared\n\n\
             *FIRING* rpl-publisher (scheduled): `STOPPED`\n\
             at 2025-12-10T00:00:01Z, 2 times\n\
             > rpl-publisher-worker: STOPPED: the latch\n\n\
             *STILL FIRING* rpl-publisher (scheduled): `ALERT: x`\n\
             36 more times since the last notice; first seen 2025-12-10T00:00:00Z; latest at an \
             unknown time\n\
             > rpl-publisher-worker: ALERT: x\n\n\
             *CLEARED* rpl-publisher (scheduled): `ALERT: y`\n\
             a clean run; first seen 2025-12-10T00:00:00Z, 3 occurrences\n\n\
             (4 notices suppressed by the rate cap since the last message)\n\n\
             _Repeats post at most every 6 h._"
        );
    }

    #[test]
    fn long_messages_are_bounded() {
        let n = Notice {
            what: NoticeKind::Firing,
            record: record("k", &"x".repeat(600)),
            count: 1,
            at_ms: None,
            prev_posted_ms: None,
        };
        let m = Message {
            notices: vec![n; 25],
            suppressed: 0,
        };
        let t = text("production", &m);
        assert!(t.chars().count() <= MAX_MESSAGE_CHARS);
        assert!(t.starts_with("[RPL production] 25 alerts"));
        assert!(t.contains("more notices"));
        assert!(t.ends_with("_Repeats post at most every 6 h._"));
        let short = Message {
            notices: m.notices[..2].to_vec(),
            suppressed: 0,
        };
        assert!(!text("production", &short).contains("more notices"));
    }

    fn firing(r: Record) -> Message {
        Message {
            notices: vec![Notice {
                what: NoticeKind::Firing,
                record: r,
                count: 1,
                at_ms: None,
                prev_posted_ms: None,
            }],
            suppressed: 0,
        }
    }

    /// Review M3: one notice whose escaped parts exceed the message's size (600 `&` in its line,
    /// 96 in its kind) still shows, its line clipped between escapes, even with every other
    /// part at its longest.
    #[test]
    fn one_overlong_notice_still_shows() {
        let m = firing(record(&"&".repeat(96), &"&".repeat(600)));
        let t = text("production", &m);
        assert!(
            t.chars().count() <= MAX_MESSAGE_CHARS,
            "{}",
            t.chars().count()
        );
        assert!(!t.contains("more notice"), "{t}");
        assert!(t.contains("*FIRING* rpl-publisher (scheduled): `&amp;&amp;"));
        let quoted = t
            .split("\n> ")
            .nth(1)
            .unwrap()
            .split("\n\n")
            .next()
            .unwrap();
        assert!(quoted.ends_with("&amp;…"), "{quoted}");
        assert!(quoted.len() > 2_000);
        // Every other part at its longest (classify's bounds), all escapes.
        let mut r = record(&"<".repeat(96), &">".repeat(617));
        r.script = "&".repeat(64);
        r.context = format!(
            "{} {} ({})",
            "&".repeat(16),
            "&".repeat(128),
            "&".repeat(64)
        );
        for what in [NoticeKind::Firing, NoticeKind::StillFiring] {
            let mut m = firing(r.clone());
            m.notices[0].what = what;
            m.suppressed = u64::MAX;
            let t = text("production", &m);
            assert!(t.chars().count() <= MAX_MESSAGE_CHARS);
            assert!(!t.contains("more notice"), "{t}");
            assert!(t.contains("&gt;…"));
        }
    }

    /// Review m3: a multi-line line stays inside its quote; a backtick can't end the kind's code
    /// span.
    #[test]
    fn quotes_and_code_spans_hold() {
        let m = firing(record("ALERT: a`b", "line 1\nline 2\r\nline 3\r*line 4*"));
        let t = text("production", &m);
        assert!(t.contains("`ALERT: a'b`"));
        assert!(t.contains("\n> line 1\n> line 2\n> line 3\n> *line 4*\n\n"));
        assert_eq!(quote("a&b", 3), "a…");
        assert_eq!(quote("a&b", 7), "a&amp;b");
        assert_eq!(quote("a&b", 6), "a…");
        assert_eq!(quote("a&&", 7), "a&amp;…");
        assert_eq!(quote("a&b", 0), "");
    }
}
