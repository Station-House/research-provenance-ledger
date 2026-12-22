//! Which lines and outcomes of the producers' tail events page, and under which **kind** (the
//! de-duplication key, [`crate::dedup`]).
//!
//! # What pages
//!
//! - **Every error-level line** (`console.error`). The seal publisher logs at error level exactly
//!   its operator alerts (`crates/rpl-publisher-worker/src/run.rs`: `SAFETY STOP`, `STOPPED`,
//!   `ALERT: N consecutive failed runs`, `ALERT: the state bucket ...`, `ALERT: the rolling
//!   audit ...`; `src/lib.rs`: `ALERT: the state bucket binding ... is missing`), each prefixed
//!   with `rpl-publisher-worker: `. The sequencer logs at error level (the `log` crate's
//!   `error!` through Azul's logger, which calls `console.error`) a refusal to start, an unset
//!   token, a failed sequencer request, an internal error and a failed receipt batch
//!   (`crates/rpl-log-worker/src/*.rs`), and Azul's own errors.
//! - **A line at any level starting with one of [`ALERT_TAGS`]** (after an optional
//!   `<name>: ` prefix), so a tag logged at a lower level by mistake still pages.
//! - **Every uncaught exception** (a Rust panic is a `RuntimeError: unreachable`).
//! - Except lines of a kind the deployment ignores ([`Producers::ignored`]).
//! - **Every abnormal outcome**: anything but `ok`, except `canceled` and
//!   `responseStreamDisconnected` on a request (a client that went away). So `exception`,
//!   `exceededCpu`, `exceededMemory`, `scriptNotFound`, `unknown` and any outcome added later
//!   page. A trace with an event but no outcome counts as `unknown`; only an explicit `ok` can
//!   be a clean run.
//!
//! The items of a batch are taken in the order they started (`eventTimestamp`; an item without
//! one counts as the latest), so a clean publisher run clears only the alerts before it: a
//! later item of the same script that alerts cancels it.
//!
//! # Kinds
//!
//! A kind names what went wrong, without the parts that change from one occurrence to the next
//! (counts, sizes, hours, error details), so a condition repeating every trigger keeps one kind:
//! the line without its `<name>: ` prefix, every run of digits replaced by `#`, every token of
//! [`LONG_TOKEN`] or more base64 or hex characters replaced by `…`, cut at the first `(`, `[`,
//! `;`, or `:` after the tag, at most [`MAX_KIND_CHARS`] characters. `SAFETY STOP` and `STOPPED`
//! are kinds on their own (one latch at a time). For example `rpl-publisher-worker: ALERT: 5
//! consecutive failed runs (alert at 3): ...` is the kind `ALERT: # consecutive failed runs`.

use serde::{Deserialize, Serialize};

use crate::trace::{EventKind, TraceItem, ms};

/// The tags that page at any log level.
pub const ALERT_TAGS: [&str; 3] = ["ALERT", "SAFETY STOP", "STOPPED"];

/// The seal publisher's kinds that are **critical**: never rate-capped ([`crate::dedup`]). Its
/// safety latch, set (`SAFETY STOP`) or found set (`STOPPED`), stops all sealing.
pub const CRITICAL_KINDS: [&str; 2] = ["SAFETY STOP", "STOPPED"];

/// Kinds that page only as a **burst** ([`crate::dedup::BURST_COUNT`] occurrences within
/// [`crate::dedup::BURST_WINDOW_MINUTES`]), because one alone needs no action.
///
/// The one kind: the sequencer couldn't write its signed checkpoint to R2. Azul calls it fatal,
/// but only its in-memory state is lost: the checkpoint is already in the Durable Object, and the
/// next alarm (`P_batch` = 5 s) reloads and writes a new one. R2 fails a write now and then, and
/// an idle log writes about 17,280 checkpoints a day. While R2 stays down every round fails, so a
/// real outage still pages within a few rounds. Every other sequencing error pages at once, such
/// as a failed tile upload (that round held an entry) or a failed write to the Durable Object. So
/// does this one if Azul rewords it: its kind is then no longer listed here.
pub const BURST_KINDS: [&str; 1] =
    ["Fatal sequencing error couldn't upload checkpoint to object storage"];

/// The most characters of a line (or an exception's message) an alert carries.
pub const MAX_LINE_CHARS: usize = 600;

/// The most characters of a kind.
pub const MAX_KIND_CHARS: usize = 96;

/// The most characters of a script name an alert carries.
pub const MAX_SCRIPT_CHARS: usize = 64;

/// Appended to an alert's line when the runtime dropped some of the invocation's logs.
const TRUNCATED: &str = " [logs truncated]";

/// A token of this many or more base64 or hex characters (a hash, a key, a root) is elided from
/// a kind.
pub const LONG_TOKEN: usize = 16;

/// Outcomes that never page on a request: the client went away.
const BENIGN_FETCH_OUTCOMES: [&str; 2] = ["canceled", "responseStreamDisconnected"];

/// The producers' script names, from the Tail Worker's own environment.
#[derive(Clone, Debug, Default)]
pub struct Producers {
    /// The seal publisher's script name (`rpl-publisher`, `rpl-publisher-staging`).
    pub publisher: String,
    /// Kinds of log lines that never page in this deployment (the `IGNORED_KINDS` variable,
    /// `|`-separated). Production sets `SUBMIT_TOKEN is unset`: the sequencer logs it at error
    /// level on every `POST /add-entry`, and production leaves `SUBMIT_TOKEN` unset on purpose
    /// (SPEC §7.9, D69), so anyone could otherwise page the operator. And `writer token is
    /// unset`, logged on every `POST /add-record` once a writer's token is deleted (records
    /// stopped on purpose; the writer alerts on its `401`s). The line still counts as a warning
    /// (the run isn't clean).
    pub ignored: Vec<String>,
}

impl Producers {
    /// From the `PUBLISHER_SCRIPT` and `IGNORED_KINDS` variables' values.
    #[must_use]
    pub fn new(publisher: &str, ignored: &str) -> Self {
        Self {
            publisher: publisher.trim().to_owned(),
            ignored: ignored
                .split('|')
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .map(str::to_owned)
                .collect(),
        }
    }
}

/// One alert from one or more occurrences in a batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// The producer's script name.
    pub script: String,
    /// What it was doing: `scheduled`, `POST /seal`, `alarm (Sequencer)`, ...
    pub context: String,
    /// The de-duplication kind.
    pub kind: String,
    /// The first occurrence's line, at most [`MAX_LINE_CHARS`] characters.
    pub text: String,
    /// When the first occurrence was logged, in ms since the epoch, if the event says.
    pub at_ms: Option<u64>,
    /// How many times this (script, kind) occurred in the batch.
    pub count: u64,
    /// Whether it is critical, so never rate-capped: one of [`CRITICAL_KINDS`] from the seal
    /// publisher (the one script whose latch they name).
    #[serde(default)]
    pub critical: bool,
    /// Whether it pages only as a burst: one of [`BURST_KINDS`].
    #[serde(default)]
    pub burst_only: bool,
}

/// What a batch of tail events shows.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// The alerts, one per (script, kind), in first-occurrence order.
    pub alerts: Vec<Alert>,
    /// The scripts with a **clean** publisher run in the batch: a Cron Trigger invocation with
    /// outcome `ok`, no exception, no warning or error line and no truncated logs, and no later
    /// item of the same script in the batch that alerts. A clean run clears the publisher's
    /// active alerts ([`crate::dedup`]): every publisher alert condition is checked again by
    /// every run that gets that far, and a run that doesn't get that far logs a warning or an
    /// error.
    pub clean_runs: Vec<String>,
}

impl Observation {
    /// Whether there is nothing to tell the de-duplication state.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.alerts.is_empty() && self.clean_runs.is_empty()
    }

    fn push(&mut self, alert: Alert) {
        if let Some(a) = self
            .alerts
            .iter_mut()
            .find(|a| a.script == alert.script && a.kind == alert.kind)
        {
            a.count = a.count.saturating_add(alert.count);
        } else {
            self.alerts.push(alert);
        }
    }
}

/// Classifies a batch of tail events.
#[must_use]
pub fn observe(items: &[TraceItem], producers: &Producers) -> Observation {
    let mut obs = Observation::default();
    // In the order the invocations started; without a start time, last (fail loud: its alerts
    // then cancel an earlier clean run rather than the other way round).
    let mut order: Vec<&TraceItem> = items.iter().collect();
    order.sort_by(|a, b| {
        let t = |i: &TraceItem| i.event_timestamp.unwrap_or(f64::INFINITY);
        t(a).total_cmp(&t(b))
    });
    for item in order {
        let script = clip(
            item.script_name.as_deref().unwrap_or("(unknown script)"),
            MAX_SCRIPT_CHARS,
        );
        let kind = item.kind();
        let context = context(&kind, item.entrypoint.as_deref());
        let truncated = if item.truncated { TRUNCATED } else { "" };
        let line_chars = MAX_LINE_CHARS - truncated.chars().count();
        let alert = |kind: String, text: &str, at_ms: Option<u64>| Alert {
            critical: !producers.publisher.is_empty()
                && script == producers.publisher
                && CRITICAL_KINDS.contains(&kind.as_str()),
            burst_only: BURST_KINDS.contains(&kind.as_str()),
            script: script.clone(),
            context: context.clone(),
            kind,
            text: format!("{}{truncated}", clip(text, line_chars)),
            at_ms: at_ms.or_else(|| item.started_ms()),
            count: 1,
        };
        let before = obs.alerts.iter().map(|a| a.count).sum::<u64>();
        // Whether the invocation logged a warning or an error, alerted, or lost logs.
        let mut noisy = item.truncated;
        for line in &item.logs {
            let text = line.text();
            let level = line.level.as_str();
            if level == "error" || level == "warn" {
                noisy = true;
            }
            if level == "error" || tag(&text).is_some() {
                noisy = true;
                let k = kind_of(&text);
                if !producers.ignored.contains(&k) {
                    obs.push(alert(k, &text, line.timestamp.and_then(ms)));
                }
            }
        }
        for e in &item.exceptions {
            let text = format!("uncaught exception {}: {}", e.name, e.message);
            let k = format!(
                "uncaught exception {}: {}",
                clip(&e.name, 32),
                head(&e.message)
            );
            obs.push(alert(
                clip(&k, MAX_KIND_CHARS),
                &text,
                e.timestamp.and_then(ms),
            ));
        }
        // No outcome on a real invocation's trace is not a success.
        let outcome = item.outcome.as_deref().unwrap_or(if item.event.is_some() {
            "unknown"
        } else {
            "ok"
        });
        if abnormal(outcome, &kind) {
            let o = clip(outcome, 32);
            obs.push(alert(
                format!("outcome {o}"),
                &format!("the invocation ended with outcome {o}"),
                None,
            ));
        }
        // A later alert of the script cancels an earlier clean run in the same batch.
        if obs.alerts.iter().map(|a| a.count).sum::<u64>() > before {
            obs.clean_runs.retain(|s| s != &script);
        }
        let clean = !noisy && item.exceptions.is_empty() && item.outcome.as_deref() == Some("ok");
        if clean
            && kind == EventKind::Scheduled
            && !producers.publisher.is_empty()
            && script == producers.publisher
            && !obs.clean_runs.contains(&script)
        {
            obs.clean_runs.push(script.clone());
        }
    }
    obs
}

fn context(kind: &EventKind, entrypoint: Option<&str>) -> String {
    let base = match kind {
        EventKind::Scheduled => "scheduled".to_owned(),
        EventKind::Fetch { method, path } => format!("{method} {path}"),
        EventKind::Alarm => "alarm".to_owned(),
        EventKind::Other => "invocation".to_owned(),
    };
    match entrypoint {
        Some(e) if !e.is_empty() => format!("{base} ({})", clip(e, 64)),
        _ => base,
    }
}

fn abnormal(outcome: &str, kind: &EventKind) -> bool {
    if outcome == "ok" {
        return false;
    }
    !(matches!(kind, EventKind::Fetch { .. }) && BENIGN_FETCH_OUTCOMES.contains(&outcome))
}

/// The line without one leading `<name>: ` prefix (a name without spaces: the publisher's
/// `rpl-publisher-worker`, the sequencer's log name).
fn unprefixed(text: &str) -> &str {
    let t = text.trim_start();
    if let Some((name, rest)) = t.split_once(": ")
        && !name.is_empty()
        && name.len() <= 64
        && !name.contains(char::is_whitespace)
        && !ALERT_TAGS.contains(&name)
    {
        return rest;
    }
    t
}

/// The tag the line starts with (after its prefix), if any.
fn tag(text: &str) -> Option<&'static str> {
    let t = unprefixed(text);
    ALERT_TAGS.into_iter().find(|tag| {
        t.strip_prefix(tag)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'))
    })
}

/// The line's de-duplication kind (see the module documentation).
#[must_use]
pub fn kind_of(text: &str) -> String {
    match tag(text) {
        Some("SAFETY STOP") => "SAFETY STOP".to_owned(),
        Some("STOPPED") => "STOPPED".to_owned(),
        Some(t) => {
            let rest = head(unprefixed(text)[t.len()..].trim_start_matches(':'));
            if rest.is_empty() {
                t.to_owned()
            } else {
                clip(&format!("{t}: {rest}"), MAX_KIND_CHARS)
            }
        }
        None => {
            let h = head(unprefixed(text));
            if h.is_empty() {
                "error".to_owned()
            } else {
                clip(&h, MAX_KIND_CHARS)
            }
        }
    }
}

/// The stable head of a message: digits as `#`, long tokens as `…`, cut at the first `(`, `[`,
/// `;`, `:` or line break, trimmed.
fn head(s: &str) -> String {
    let end = s.find(['(', '[', ';', ':', '\n']).unwrap_or(s.len());
    let mut out = String::new();
    for word in s[..end].split(' ') {
        if !out.is_empty() {
            out.push(' ');
        }
        if word.chars().count() >= LONG_TOKEN
            && word
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c))
            && word.chars().any(|c| c.is_ascii_digit())
        {
            out.push('…');
            continue;
        }
        let mut digits = false;
        for c in word.chars() {
            if c.is_ascii_digit() {
                if !digits {
                    out.push('#');
                }
                digits = true;
            } else {
                out.push(c);
                digits = false;
            }
        }
    }
    out.trim().to_owned()
}

/// At most `max` characters of `s`, with `…` if it was cut.
#[must_use]
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::{TraceException, TraceLog};

    fn producers() -> Producers {
        Producers::new("rpl-publisher", "")
    }

    fn line(level: &str, text: &str) -> TraceLog {
        TraceLog {
            timestamp: Some(1_000.0),
            level: level.into(),
            message: serde_json::json!([text]),
        }
    }

    fn run(script: &str, outcome: &str, logs: Vec<TraceLog>) -> TraceItem {
        TraceItem {
            script_name: Some(script.into()),
            event: Some(serde_json::json!({"cron": "*/10 * * * *", "scheduledTime": 1})),
            event_timestamp: Some(900.0),
            logs,
            outcome: Some(outcome.into()),
            ..TraceItem::default()
        }
    }

    /// Every operator alert the publisher logs (`crates/rpl-publisher-worker/src/run.rs` and
    /// `src/lib.rs`), as its `Console` prints it, with its kind.
    #[test]
    fn the_publishers_alert_lines() {
        let p = "rpl-publisher-worker: ";
        let cases = [
            (
                "ALERT: heartbeat: the secret HEALTHCHECK_PING_URL is not an acceptable URL (no \
                 path: the check's ping URL has one): no ping was sent, so the outside check \
                 will page",
                "ALERT: heartbeat",
            ),
            (
                "ALERT: 5 consecutive failed runs (alert at 3): receipted entries stay unsealed \
                 and can pass P_mmd. Last: transient: fetching the log's checkpoint: timeout",
                "ALERT: # consecutive failed runs",
            ),
            (
                "ALERT: the state bucket can't be read (R2 error 10001): not running, since the \
                 safety latch publisher/stopped can't be checked",
                "ALERT: the state bucket can't be read",
            ),
            (
                "ALERT: the state bucket binding publisher_state is missing (Binding \
                 `publisher_state` is undefined.)",
                "ALERT: the state bucket binding publisher_state is missing",
            ),
            (
                "ALERT: the rolling audit's state is authenticated but doesn't decode (bad \
                 version): starting a new cycle",
                "ALERT: the rolling audit's state is authenticated but doesn't decode",
            ),
            (
                "ALERT: the rolling audit's state can't be read (R2 error): no audit step this \
                 run",
                "ALERT: the rolling audit's state can't be read",
            ),
            (
                "ALERT: the rolling audit has made no progress for 25 hours \
                 (audit.stall_alert_hours 24): the cycle to size 120 is at size 64",
                "ALERT: the rolling audit has made no progress for # hours",
            ),
            (
                "ALERT: the rolling audit's cycle to size 4000 started 49 hours ago and hasn't \
                 completed (at size 1000): its budget is 48 hours",
                "ALERT: the rolling audit's cycle to size # started # hours ago and hasn't \
                 completed",
            ),
            (
                "SAFETY STOP: Safety: the mirror's history: a commit deletes checkpoints/12. The \
                 safety latch publisher/stopped is set: every later run does nothing until an \
                 operator has resolved the cause and deleted it",
                "SAFETY STOP",
            ),
            (
                "STOPPED: the safety latch publisher/stopped is set; nothing runs until an \
                 operator has resolved the cause and deleted it. It says: rpl-publisher-worker \
                 safety latch; set_at_ms: 1",
                "STOPPED",
            ),
        ];
        for (text, kind) in cases {
            let full = format!("{p}{text}");
            assert_eq!(kind_of(&full), kind, "{text}");
            let obs = observe(
                &[run("rpl-publisher", "ok", vec![line("error", &full)])],
                &producers(),
            );
            assert_eq!(obs.alerts.len(), 1);
            assert_eq!(obs.alerts[0].kind, kind);
            assert_eq!(obs.alerts[0].context, "scheduled");
            assert_eq!(obs.alerts[0].at_ms, Some(1_000));
            assert_eq!(obs.clean_runs, Vec::<String>::new());
        }
    }

    /// The same condition at another count, size or detail keeps its kind.
    #[test]
    fn kinds_are_stable_across_repeats() {
        let a =
            kind_of("rpl-publisher-worker: ALERT: 3 consecutive failed runs (alert at 3): Last: x");
        let b = kind_of(
            "rpl-publisher-worker: ALERT: 117 consecutive failed runs (alert at 3): Last: y",
        );
        assert_eq!(a, b);
        assert_eq!(
            kind_of("production: receipt batch [10, 12) failed; the log stalls until it succeeds"),
            kind_of("production: receipt batch [99, 100) failed; the log stalls until it succeeds")
        );
        assert_eq!(
            kind_of("production: receipt batch [10, 12) failed; x"),
            "receipt batch"
        );
        assert_eq!(
            kind_of("root abcdefABCDEF0123456789+/= differs"),
            kind_of("root 0123456789abcdefABCDEF+/== differs")
        );
        assert_eq!(
            kind_of("root abcdefABCDEF0123456789+/= differs"),
            "root … differs"
        );
    }

    /// The sequencer's error lines (`crates/rpl-log-worker/src`) page under their stable heads.
    #[test]
    fn the_sequencers_error_lines() {
        let cases = [
            (
                "production: sequencer refusing to start: genesis: bad",
                "sequencer refusing to start",
            ),
            (
                "production: cleaner refusing to start: x",
                "cleaner refusing to start",
            ),
            (
                "production: internal error: R2 put failed",
                "internal error",
            ),
            (
                "production: SUBMIT_TOKEN is unset: refusing every request it gates",
                "SUBMIT_TOKEN is unset",
            ),
            (
                "production: writer token is unset (WRITER_TOKEN_PLATFORM, writer platform): \
                 refusing that writer's records",
                "writer token is unset",
            ),
            (
                "production: writer token is unset (WRITER_TOKEN_OTHER, writer other): refusing \
                 that writer's records",
                "writer token is unset",
            ),
            (
                "production: sequencer request failed: Network connection lost.",
                "sequencer request failed",
            ),
            ("misconfigured log", "misconfigured log"),
            ("", "error"),
        ];
        for (text, kind) in cases {
            assert_eq!(kind_of(text), kind, "{text}");
        }
        let item = TraceItem {
            script_name: Some("rpl-log".into()),
            entrypoint: Some("Sequencer".into()),
            event: Some(serde_json::json!({"scheduledTime": "2026-12-10T00:00:00Z"})),
            logs: vec![
                line("info", "production: round closed"),
                line(
                    "error",
                    "production: receipt batch [1, 2) failed; the log stalls",
                ),
                line(
                    "error",
                    "production: receipt batch [1, 3) failed; the log stalls",
                ),
            ],
            outcome: Some("ok".into()),
            ..TraceItem::default()
        };
        let obs = observe(&[item], &producers());
        assert_eq!(obs.alerts.len(), 1);
        assert_eq!(obs.alerts[0].count, 2);
        assert_eq!(obs.alerts[0].context, "alarm (Sequencer)");
    }

    #[test]
    fn tags_page_at_any_level_and_only_at_the_start() {
        let obs = observe(
            &[run(
                "rpl-publisher",
                "ok",
                vec![
                    line("warn", "rpl-publisher-worker: ALERT: something"),
                    line("info", "rpl-publisher-worker: run ok; no ALERT: here"),
                    line("log", "ALERTING is not a tag"),
                ],
            )],
            &producers(),
        );
        assert_eq!(obs.alerts.len(), 1);
        assert_eq!(obs.alerts[0].kind, "ALERT: something");
    }

    #[test]
    fn ignored_kinds() {
        let p = Producers::new(
            " rpl-publisher ",
            "SUBMIT_TOKEN is unset| |writer token is unset|other",
        );
        assert_eq!(p.publisher, "rpl-publisher");
        assert_eq!(
            p.ignored,
            ["SUBMIT_TOKEN is unset", "writer token is unset", "other"]
        );
        let item = TraceItem {
            script_name: Some("rpl-log".into()),
            event: Some(
                serde_json::json!({"request": {"method": "POST", "url": "https://x/add-entry"}}),
            ),
            logs: vec![
                line(
                    "error",
                    "production: SUBMIT_TOKEN is unset: refusing every request it gates",
                ),
                line(
                    "error",
                    "production: SEAL_TOKEN is unset: refusing every request it gates",
                ),
                line(
                    "error",
                    "production: writer token is unset (WRITER_TOKEN_PLATFORM, writer platform): \
                     refusing that writer's records",
                ),
            ],
            outcome: Some("ok".into()),
            ..TraceItem::default()
        };
        let obs = observe(&[item], &p);
        let kinds: Vec<_> = obs.alerts.iter().map(|a| a.kind.as_str()).collect();
        assert_eq!(kinds, ["SEAL_TOKEN is unset"]);
        assert_eq!(Producers::new("", "").ignored, Vec::<String>::new());
    }

    #[test]
    fn warnings_and_infos_alone_never_page() {
        let obs = observe(
            &[run(
                "rpl-publisher",
                "ok",
                vec![line(
                    "warn",
                    "rpl-publisher-worker: run failed (1 in a row; alert at 3): x",
                )],
            )],
            &producers(),
        );
        assert_eq!(obs.alerts, Vec::<Alert>::new());
        // ...but the run isn't clean either.
        assert_eq!(obs.clean_runs, Vec::<String>::new());
    }

    #[test]
    fn clean_publisher_runs() {
        let clean = run(
            "rpl-publisher",
            "ok",
            vec![line("info", "rpl-publisher-worker: idle")],
        );
        let obs = observe(&[clean.clone(), clean.clone()], &producers());
        assert_eq!(obs.alerts, Vec::<Alert>::new());
        assert_eq!(obs.clean_runs, vec!["rpl-publisher".to_owned()]);
        // Another script's clean cron run, a request or a truncated run isn't a clean publisher run.
        let other = run("rpl-log", "ok", vec![]);
        let mut request = clean.clone();
        request.event =
            Some(serde_json::json!({"request": {"method": "GET", "url": "https://x/"}}));
        let mut truncated = clean.clone();
        truncated.truncated = true;
        for item in [other, request, truncated] {
            assert!(observe(&[item], &producers()).is_empty());
        }
        // No publisher configured: nothing is clean.
        assert!(observe(&[clean], &Producers::default()).is_empty());
    }

    #[test]
    fn exceptions_and_outcomes() {
        let mut item = run("rpl-publisher", "exception", vec![]);
        item.exceptions.push(TraceException {
            timestamp: Some(2_000.0),
            name: "RuntimeError".into(),
            message: "unreachable".into(),
        });
        item.truncated = true;
        let obs = observe(&[item], &producers());
        let kinds: Vec<_> = obs.alerts.iter().map(|a| a.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "uncaught exception RuntimeError: unreachable",
                "outcome exception"
            ]
        );
        assert_eq!(obs.alerts[0].at_ms, Some(2_000));
        assert_eq!(obs.alerts[1].at_ms, Some(900));
        assert!(obs.alerts[0].text.ends_with("[logs truncated]"));
        assert_eq!(obs.clean_runs, Vec::<String>::new());
        for (outcome, pages) in [
            ("exceededCpu", true),
            ("exceededMemory", true),
            ("scriptNotFound", true),
            ("unknown", true),
            ("somethingNew", true),
            ("canceled", true),
            ("ok", false),
        ] {
            let obs = observe(&[run("rpl-publisher", outcome, vec![])], &producers());
            assert_eq!(!obs.alerts.is_empty(), pages, "{outcome}");
        }
        // A client that went away isn't abnormal on a request.
        let mut req = run("rpl-log", "canceled", vec![]);
        req.event =
            Some(serde_json::json!({"request": {"method": "GET", "url": "https://x/checkpoint"}}));
        assert_eq!(
            observe(&[req.clone()], &producers()).alerts,
            Vec::<Alert>::new()
        );
        req.outcome = Some("exceededCpu".into());
        let obs = observe(&[req], &producers());
        assert_eq!(obs.alerts[0].context, "GET /checkpoint");
    }

    /// Review m2: a trace without an outcome is never a clean run, and pages as `unknown` when
    /// it has an event; an empty item (no event) stays benign.
    #[test]
    fn a_missing_outcome_never_clears() {
        let mut item = run("rpl-publisher", "ok", vec![]);
        item.outcome = None;
        let obs = observe(&[item], &producers());
        assert_eq!(obs.clean_runs, Vec::<String>::new());
        let kinds: Vec<_> = obs.alerts.iter().map(|a| a.kind.as_str()).collect();
        assert_eq!(kinds, ["outcome unknown"]);
        assert!(observe(&[TraceItem::default()], &producers()).is_empty());
    }

    /// Review m5: in a coalesced batch, a failing run after a clean one cancels the clean run
    /// (whatever the batch order); a clean run after a failing one still clears it.
    #[test]
    fn a_later_failing_run_cancels_an_earlier_clean_run() {
        let at = |mut i: TraceItem, t: f64| {
            i.event_timestamp = Some(t);
            i
        };
        let clean = run("rpl-publisher", "ok", vec![]);
        let failing = run(
            "rpl-publisher",
            "ok",
            vec![line(
                "error",
                "rpl-publisher-worker: ALERT: 3 consecutive failed runs",
            )],
        );
        for batch in [
            vec![at(clean.clone(), 1.0), at(failing.clone(), 2.0)],
            vec![at(failing.clone(), 2.0), at(clean.clone(), 1.0)],
        ] {
            let obs = observe(&batch, &producers());
            assert_eq!(obs.alerts.len(), 1);
            assert_eq!(obs.clean_runs, Vec::<String>::new());
        }
        let obs = observe(
            &[at(failing.clone(), 1.0), at(clean.clone(), 2.0)],
            &producers(),
        );
        assert_eq!(obs.alerts.len(), 1);
        assert_eq!(obs.clean_runs, ["rpl-publisher"]);
        // A later alert of another script doesn't cancel it.
        let mut other = at(failing, 3.0);
        other.script_name = Some("rpl-log".into());
        let obs = observe(&[at(clean, 2.0), other], &producers());
        assert_eq!(obs.clean_runs, ["rpl-publisher"]);
    }

    /// Only a failed checkpoint write to R2 waits for a burst, whatever R2's error; the other
    /// sequencing errors page at once.
    #[test]
    fn burst_only_alerts() {
        let burst_only = |text: &str| {
            let obs = observe(
                &[run("rpl-log", "ok", vec![line("error", text)])],
                &Producers::default(),
            );
            assert_eq!(obs.alerts.len(), 1, "{text}");
            obs.alerts[0].burst_only
        };
        for e in [
            "Please look at https://www.cloudflarestatus.com for issues or contact customer \
             support. (10043)",
            "We encountered an internal error. Please try again. (10001)",
            "Reduce your concurrent request rate for the same object. (10058)",
        ] {
            assert!(burst_only(&format!(
                "production: Fatal sequencing error couldn't upload checkpoint to object \
                 storage: Error: put: {e}"
            )));
        }
        for text in [
            "production: Fatal sequencing error couldn't upload a tile: Error: put: x (10043)",
            "production: Fatal sequencing error couldn't upload checkpoint to database: x",
            "production: Non-fatal sequencing error couldn't upload staged tiles: x",
            "production: receipt batch [12, 13) failed; the log stalls until it succeeds: x",
        ] {
            assert!(!burst_only(text), "{text}");
        }
    }

    /// Only the seal publisher's latch kinds are critical.
    #[test]
    fn critical_alerts() {
        let p = "rpl-publisher-worker: ";
        let crit = |script: &str, text: &str| {
            observe(
                &[run(script, "ok", vec![line("error", text)])],
                &producers(),
            )
            .alerts[0]
                .critical
        };
        assert!(crit("rpl-publisher", &format!("{p}SAFETY STOP: x")));
        assert!(crit("rpl-publisher", &format!("{p}STOPPED: x")));
        assert!(!crit("rpl-publisher", &format!("{p}ALERT: x")));
        assert!(!crit("rpl-log", "production: SAFETY STOP: x"));
        assert!(
            !observe(
                &[run(
                    "rpl-publisher",
                    "ok",
                    vec![line("error", "STOPPED: x")]
                )],
                &Producers::default()
            )
            .alerts[0]
                .critical
        );
    }

    /// Review nit 3: a bare tag is its own kind, with no trailing `: `.
    #[test]
    fn a_bare_tag() {
        assert_eq!(kind_of("ALERT"), "ALERT");
        assert_eq!(kind_of("rpl-publisher-worker: ALERT:  "), "ALERT");
        assert_eq!(kind_of("ALERT: (x)"), "ALERT");
    }

    #[test]
    fn lines_are_clipped() {
        let long = format!("ALERT: {}", "x".repeat(5_000));
        let obs = observe(
            &[run("rpl-publisher", "ok", vec![line("error", &long)])],
            &producers(),
        );
        assert_eq!(obs.alerts[0].text.chars().count(), MAX_LINE_CHARS);
        assert!(obs.alerts[0].kind.chars().count() <= MAX_KIND_CHARS);
        // Review nit 2: with the truncation mark, still at most MAX_LINE_CHARS.
        let mut item = run("rpl-publisher", "ok", vec![line("error", &long)]);
        item.truncated = true;
        let obs = observe(&[item], &producers());
        assert_eq!(obs.alerts[0].text.chars().count(), MAX_LINE_CHARS);
        assert!(obs.alerts[0].text.ends_with("… [logs truncated]"));
        // Review M3: the script name is bounded too.
        let obs = observe(
            &[run(&"s".repeat(500), "ok", vec![line("error", "ALERT: x")])],
            &producers(),
        );
        assert_eq!(obs.alerts[0].script.chars().count(), MAX_SCRIPT_CHARS);
        assert_eq!(clip("héllo", 3), "hé…");
        assert_eq!(clip("abc", 3), "abc");
    }
}
