//! The Slack incoming-webhook payload: `{"text": ...}`, plain `mrkdwn` text.
//!
//! Everything taken from a log line is escaped as Slack requires (`&`, `<`, `>`), so a line can
//! never mention a channel or a user (`<!channel>`, `<@U…>`) or plant a link; and a message is
//! at most [`MAX_NOTICES`] notices and [`MAX_MESSAGE_CHARS`] characters (Slack truncates longer
//! texts).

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
    for b in message.notices.iter().take(MAX_NOTICES).map(block) {
        let len = out.chars().count() + b.chars().count() + footer.chars().count() + reserve;
        if len > MAX_MESSAGE_CHARS {
            break;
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

/// One notice's lines.
fn block(n: &Notice) -> String {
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
        escape(&r.kind)
    );
    match n.what {
        NoticeKind::Firing => {
            let _ = write!(out, "\nat {}", when(n.at_ms));
            if n.count > 1 {
                let _ = write!(out, ", {} times", n.count);
            }
            let _ = write!(out, "\n> {}", escape(&r.text));
        }
        NoticeKind::StillFiring => {
            let _ = write!(
                out,
                "\n{} more time{} since the last notice; first seen {}; latest at {}\n> {}",
                n.count,
                plural_u64(n.count),
                when(Some(r.first_ms)),
                when(n.at_ms),
                escape(&r.text)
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
        }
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
                },
                Notice {
                    what: NoticeKind::StillFiring,
                    record: record("ALERT: x", "rpl-publisher-worker: ALERT: x"),
                    count: 36,
                    at_ms: None,
                },
                Notice {
                    what: NoticeKind::Cleared,
                    record: record("ALERT: y", "rpl-publisher-worker: ALERT: y"),
                    count: 3,
                    at_ms: None,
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
}
