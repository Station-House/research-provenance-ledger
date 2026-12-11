//! The subset of a Cloudflare tail event (`TraceItem`, one per producer invocation) this Worker
//! reads, parsed from its JSON form (`JSON.stringify` of the `tail` handler's `events`, or a
//! recorded fixture). Every field is optional and unknown fields are ignored, so a runtime that
//! adds or drops a field never makes a batch unreadable.

use serde::Deserialize;
use serde_json::Value;

/// One producer invocation's trace.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TraceItem {
    /// The producer Worker's script name (`rpl-log`, `rpl-publisher-staging`, ...).
    pub script_name: Option<String>,
    /// The entrypoint: a Durable Object class (`Sequencer`, ...) or absent for the default one.
    pub entrypoint: Option<String>,
    /// What triggered the invocation (`cron`, `request`, `scheduledTime`, ...), as sent.
    pub event: Option<Value>,
    /// When the invocation started, in ms since the epoch.
    pub event_timestamp: Option<f64>,
    /// The invocation's `console.*` lines.
    pub logs: Vec<TraceLog>,
    /// Its uncaught exceptions.
    pub exceptions: Vec<TraceException>,
    /// How it ended: `ok`, `exception`, `exceededCpu`, `exceededMemory`, `canceled`, ...
    pub outcome: Option<String>,
    /// Whether the runtime dropped some of its logs (too many or too large).
    pub truncated: bool,
}

/// One `console.*` line.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct TraceLog {
    /// When it was logged, in ms since the epoch.
    pub timestamp: Option<f64>,
    /// `log`, `info`, `debug`, `warn` or `error`.
    pub level: String,
    /// The `console.*` arguments: an array, usually of one string.
    pub message: Value,
}

/// One uncaught exception.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct TraceException {
    /// When it was thrown, in ms since the epoch.
    pub timestamp: Option<f64>,
    /// Its class (`Error`, `RuntimeError`, ...).
    pub name: String,
    /// Its message.
    pub message: String,
}

/// What triggered an invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventKind {
    /// A Cron Trigger (the event has a `cron`).
    Scheduled,
    /// A request: its method and its URL's path (never the query string or a header).
    Fetch {
        /// The request method.
        method: String,
        /// The URL's path.
        path: String,
    },
    /// A Durable Object alarm (a `scheduledTime` without a `cron`).
    Alarm,
    /// Anything else, or no event.
    Other,
}

impl TraceItem {
    /// Parses a JSON array of trace items.
    ///
    /// # Errors
    ///
    /// The bytes aren't a JSON array of objects.
    pub fn parse_batch(json: &[u8]) -> Result<Vec<TraceItem>, serde_json::Error> {
        serde_json::from_slice(json)
    }

    /// What triggered this invocation.
    #[must_use]
    pub fn kind(&self) -> EventKind {
        let Some(Value::Object(ev)) = &self.event else {
            return EventKind::Other;
        };
        if ev.contains_key("cron") {
            return EventKind::Scheduled;
        }
        if let Some(Value::Object(req)) = ev.get("request") {
            let method = req
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .chars()
                .take(16)
                .collect();
            let url = req.get("url").and_then(Value::as_str).unwrap_or("");
            return EventKind::Fetch {
                method,
                path: url_path(url),
            };
        }
        if ev.contains_key("scheduledTime") {
            return EventKind::Alarm;
        }
        EventKind::Other
    }

    /// The invocation's start time in ms, if the runtime sent one that is a valid time.
    #[must_use]
    pub fn started_ms(&self) -> Option<u64> {
        self.event_timestamp.and_then(ms)
    }
}

impl TraceLog {
    /// The line's text: its string arguments as they are, any other argument as JSON, joined by
    /// spaces.
    #[must_use]
    pub fn text(&self) -> String {
        match &self.message {
            Value::Array(parts) => parts.iter().map(part).collect::<Vec<_>>().join(" "),
            other => part(other),
        }
    }
}

fn part(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// A JS timestamp (ms, possibly fractional) as whole ms, if it is a finite, non-negative time
/// before the year 10000.
#[must_use]
pub fn ms(t: f64) -> Option<u64> {
    // 253402300800000 ms is 10000-01-01T00:00:00Z: exact in f64.
    if t.is_finite() && (0.0..253_402_300_800_000.0).contains(&t) {
        // In range and non-negative, so the cast is exact up to the dropped fraction.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(t as u64)
    } else {
        None
    }
}

/// A URL's path: what follows the authority, up to a `?` or `#`, at most 128 characters.
fn url_path(url: &str) -> String {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = after_scheme.find('/').map_or("/", |i| &after_scheme[i..]);
    let end = path.find(['?', '#']).unwrap_or(path.len());
    path[..end].chars().take(128).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_batch_and_ignores_unknown_fields() {
        let json = br#"[{"scriptName":"rpl-publisher","event":{"cron":"*/10 * * * *","scheduledTime":1},
            "eventTimestamp":1765400000000,"outcome":"ok","truncated":false,"cpuTime":3,"wallTime":9,
            "logs":[{"timestamp":1765400000001,"level":"error","message":["a", 2, {"b":1}]}],
            "exceptions":[],"diagnosticsChannelEvents":[],"executionModel":"stateless"}]"#;
        let items = TraceItem::parse_batch(json).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].kind(), EventKind::Scheduled);
        assert_eq!(items[0].logs[0].text(), "a 2 {\"b\":1}");
        assert_eq!(items[0].started_ms(), Some(1_765_400_000_000));
    }

    #[test]
    fn an_empty_object_parses() {
        let items = TraceItem::parse_batch(b"[{}]").unwrap();
        assert_eq!(items[0].kind(), EventKind::Other);
        assert!(items[0].outcome.is_none());
    }

    #[test]
    fn event_kinds() {
        let fetch = TraceItem {
            event: Some(serde_json::json!({"request": {"method": "POST",
                "url": "https://rpl.example/seal?x=1#y", "headers": {"authorization": "REDACTED"}}})),
            ..TraceItem::default()
        };
        assert_eq!(
            fetch.kind(),
            EventKind::Fetch {
                method: "POST".into(),
                path: "/seal".into()
            }
        );
        let alarm = TraceItem {
            event: Some(serde_json::json!({"scheduledTime": "2026-12-10T00:00:00.000Z"})),
            ..TraceItem::default()
        };
        assert_eq!(alarm.kind(), EventKind::Alarm);
    }

    #[test]
    fn url_paths() {
        assert_eq!(url_path("https://h/a/b?q"), "/a/b");
        assert_eq!(url_path("https://h"), "/");
        assert_eq!(url_path("/rel#f"), "/rel");
        assert_eq!(url_path(""), "/");
    }

    #[test]
    fn times() {
        assert_eq!(ms(1.9), Some(1));
        assert_eq!(ms(-1.0), None);
        assert_eq!(ms(f64::NAN), None);
        assert_eq!(ms(1e20), None);
    }
}
