//! Replays the tail event fixtures (`tests/fixtures`, see its README) through the Worker's
//! pure core, in order, as one deployment's state object would see them: parse, classify,
//! de-duplicate, and build the Slack payload. No network, no Worker runtime; the same path
//! runs under `wrangler dev` in `tests/e2e.rs`.

#![cfg(not(target_arch = "wasm32"))]

use rpl_alert_worker::{
    classify::{Producers, observe},
    dedup::{self, Message, NoticeKind},
    slack,
    trace::TraceItem,
};

const MIN: u64 = 60_000;
/// 2026-12-10T23:00:00Z, the constructed fixtures' first trigger.
const T0: u64 = 1_796_943_600_000;

fn fixture(name: &str) -> Vec<TraceItem> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    TraceItem::parse_batch(&bytes).unwrap_or_else(|e| panic!("{path}: {e}"))
}

struct Deployment {
    state: dedup::State,
    producers: Producers,
}

impl Deployment {
    fn feed(&mut self, name: &str, now: u64) -> Option<Message> {
        let obs = observe(&fixture(name), &self.producers);
        dedup::apply(&mut self.state, &obs, now)
    }
}

fn whats(m: &Message) -> Vec<(NoticeKind, &str, &str, &str)> {
    m.notices
        .iter()
        .map(|n| {
            (
                n.what,
                n.record.script.as_str(),
                n.record.context.as_str(),
                n.record.kind.as_str(),
            )
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)] // one scenario, step by step
fn the_fixtures_in_order() {
    let mut d = Deployment {
        state: dedup::State::default(),
        producers: Producers::new(
            "rpl-publisher",
            "SUBMIT_TOKEN is unset|writer token is unset",
        ),
    };

    // Ordinary traffic and an idle alarm: nothing, not even a state request.
    assert!(observe(&fixture("idle-traffic.json"), &d.producers).is_empty());
    assert!(observe(&fixture("miniflare-info.json"), &d.producers).is_empty());

    // The publisher's third failure in a row: one FIRING notice, and its exact payload.
    let m = d.feed("publisher-failing-run.json", T0).unwrap();
    assert_eq!(
        whats(&m),
        [(
            NoticeKind::Firing,
            "rpl-publisher",
            "scheduled",
            "ALERT: # consecutive failed runs"
        )]
    );
    let payload: serde_json::Value =
        serde_json::from_str(&slack::payload("production", &m)).unwrap();
    assert_eq!(
        payload,
        serde_json::json!({
            "text": "[RPL production] 1 alert\n\n\
                     *FIRING* rpl-publisher (scheduled): `ALERT: # consecutive failed runs`\n\
                     at 2026-12-10T23:00:00Z\n\
                     > rpl-publisher-worker: ALERT: 3 consecutive failed runs (alert at 3): \
                     receipted entries stay unsealed and can pass P_mmd. Last: transient: \
                     fetching the log's checkpoint: timeout\n\n\
                     _Repeats post at most every 6 h._"
        })
    );

    // The fourth, ten minutes later: counted, not posted.
    assert!(
        d.feed("publisher-failing-run-again.json", T0 + 10 * MIN)
            .is_none()
    );

    // A run that only warns neither posts nor clears.
    assert!(
        d.feed("publisher-warning-run.json", T0 + 15 * MIN)
            .is_none()
    );
    assert_eq!(d.state.records.len(), 1);

    // A clean run clears it.
    let m = d.feed("publisher-clean-run.json", T0 + 20 * MIN).unwrap();
    assert_eq!(
        whats(&m),
        [(
            NoticeKind::Cleared,
            "rpl-publisher",
            "scheduled",
            "ALERT: # consecutive failed runs"
        )]
    );
    assert!(slack::text("production", &m).contains("2 occurrences"));
    assert!(d.state.records.is_empty());

    // The latch.
    let m = d.feed("publisher-stopped-run.json", T0 + 30 * MIN).unwrap();
    assert_eq!(
        whats(&m),
        [(NoticeKind::Firing, "rpl-publisher", "scheduled", "STOPPED")]
    );

    // The sequencer: a failed receipt batch in its alarm, then a seal request over its CPU limit.
    let m = d.feed("sequencer-alarm-error.json", T0 + 31 * MIN).unwrap();
    assert_eq!(
        whats(&m),
        [(
            NoticeKind::Firing,
            "rpl-log",
            "alarm (Sequencer)",
            "receipt batch"
        )]
    );
    let m = d
        .feed("sequencer-seal-exceeded-cpu.json", T0 + 32 * MIN)
        .unwrap();
    assert_eq!(
        whats(&m),
        [(
            NoticeKind::Firing,
            "rpl-log",
            "POST /seal (Sequencer)",
            "outcome exceededCpu"
        )]
    );

    // A clean publisher run clears the publisher's latch notice, not the sequencer's.
    let m = d.feed("publisher-clean-run.json", T0 + 40 * MIN).unwrap();
    assert_eq!(
        whats(&m),
        [(NoticeKind::Cleared, "rpl-publisher", "scheduled", "STOPPED")]
    );
    assert_eq!(d.state.records.len(), 2);

    // Recorded under wrangler dev: no script name, the trigger seen as a request.
    let m = d.feed("miniflare-alert.json", T0 + 41 * MIN).unwrap();
    assert_eq!(
        whats(&m),
        [(
            NoticeKind::Firing,
            "(unknown script)",
            "GET /__scheduled",
            "ALERT: # consecutive failed runs"
        )]
    );
    let m = d.feed("miniflare-exception.json", T0 + 42 * MIN).unwrap();
    assert_eq!(
        whats(&m),
        [
            (
                NoticeKind::Firing,
                "(unknown script)",
                "GET /__scheduled",
                "uncaught exception Error: boom"
            ),
            (
                NoticeKind::Firing,
                "(unknown script)",
                "GET /__scheduled",
                "outcome exception"
            ),
        ]
    );
}
