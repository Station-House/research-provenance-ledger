//! The outside heartbeat: after every run that completes ([`Verdict::Done`]: sealed, caught up
//! or idle), the Worker pings its own check on an outside dead-man's switch (Healthchecks.io),
//! whose URL is the Worker secret `HEALTHCHECK_PING_URL`. The service pages when the pings stop,
//! from outside Cloudflare: a Worker that no longer runs, a latched or failing publisher, or a
//! broken Slack path all show up as a missing ping, which the Tail Worker's alerts can't catch
//! when Cloudflare itself is the problem. A safety stop ([`Verdict::Latched`]) reports itself at
//! once to the check's `/fail` endpoint (Healthchecks.io's signal for an explicit failure), so
//! the outside page doesn't wait for the grace time; the latched runs after it (`Stopped`)
//! send nothing, as they send nothing anywhere.
//!
//! The ping never changes the run's outcome. Its own outcome is logged at info level (except a
//! misconfigured secret, an `ALERT`): a warning would mark the run as not clean for the alert
//! Tail Worker, which then couldn't post `CLEARED`, and a missing ping is the outside service's
//! to page on. The URL (a secret: anyone holding it can ping the check) never appears in a log
//! line: errors are reported by kind only, never by the runtime's text.

use rpl_publisher::{Http, HttpError};

use crate::{
    config::check_ping_url,
    run::{Level, Logger, Verdict},
};

/// The Worker secret holding the check's ping URL. Optional: unset, the Worker doesn't ping
/// (and says so, at info level, after each completed run).
pub const PING_URL_SECRET: &str = "HEALTHCHECK_PING_URL";

/// The ping's own timeout (as the alert Worker's Slack posts), independent of the log's and the
/// mirror's.
pub const TIMEOUT_MS: u64 = 10_000;

/// The most of the ping's response that is read (the service answers `OK`).
const MAX_RESPONSE: usize = 1024;

/// What [`after_run`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Ping {
    /// The run neither completed nor latched: no ping.
    NotDue,
    /// No URL configured (the secret is absent).
    Unconfigured,
    /// The secret is set but isn't an acceptable URL (blank; not `https://` with a path, or
    /// loopback `http://` in a TEST-ONLY build): an `ALERT` line, no ping.
    BadUrl,
    /// A completed run's ping got a `2xx`.
    Sent,
    /// A safety stop was reported to `<url>/fail` and got a `2xx`.
    FailSent,
    /// The request didn't get a `2xx` (the next run that is due pings again).
    Failed,
}

/// The kind of `e`, without the runtime's text (which may quote the URL in any form).
fn kind(e: &HttpError) -> String {
    match e {
        HttpError::Timeout => "timed out".into(),
        HttpError::TooLarge { max } => format!("answer longer than {max} bytes"),
        HttpError::Transport(_) => "transport error".into(),
        // `HttpError` is non-exhaustive: a kind added later is named generically.
        _ => "request error".into(),
    }
}

/// After a run: pings `url` with `http` if `verdict` is [`Verdict::Done`], or `<url>/fail` if
/// it is [`Verdict::Latched`]; nothing otherwise. `allow_loopback_http` for the TEST-ONLY build
/// only. Logs what happened, never the URL.
pub async fn after_run<H: Http, L: Logger>(
    http: &H,
    url: Option<&str>,
    allow_loopback_http: bool,
    verdict: &Verdict,
    log: &L,
) -> Ping {
    let fail = match verdict {
        Verdict::Done => false,
        Verdict::Latched { .. } => true,
        Verdict::Stopped | Verdict::NoState | Verdict::Failed { .. } => return Ping::NotDue,
    };
    let Some(raw) = url else {
        log.log(
            Level::Info,
            &format!("heartbeat: the secret {PING_URL_SECRET} is not set: no outside heartbeat"),
        );
        return Ping::Unconfigured;
    };
    // A trailing line ending (as a file piped to `wrangler secret put` may carry) is tolerated;
    // a secret that is set but blank is a misconfiguration, never "not set".
    let url = raw.trim();
    let problem = if url.is_empty() {
        Err("it is empty")
    } else {
        check_ping_url(url, allow_loopback_http)
    };
    if let Err(why) = problem {
        log.log(
            Level::Error,
            &format!(
                "ALERT: heartbeat: the secret {PING_URL_SECRET} is not an acceptable URL ({why}): \
                 no ping was sent, so the outside check will page"
            ),
        );
        return Ping::BadUrl;
    }
    let (target, what) = if fail {
        (format!("{url}/fail"), "the safety stop's report")
    } else {
        (url.to_owned(), "the ping")
    };
    match http
        .post(&target, "text/plain; charset=utf-8", &[], b"", MAX_RESPONSE)
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            if fail {
                log.log(
                    Level::Info,
                    "heartbeat: the safety stop was reported to the outside check",
                );
                Ping::FailSent
            } else {
                log.log(Level::Info, "heartbeat: pinged");
                Ping::Sent
            }
        }
        Ok(resp) => {
            log.log(
                Level::Info,
                &format!(
                    "heartbeat: {what} got status {} (the next run that is due tries again)",
                    resp.status
                ),
            );
            Ping::Failed
        }
        Err(e) => {
            log.log(
                Level::Info,
                &format!(
                    "heartbeat: {what} failed ({}; the next run that is due tries again)",
                    kind(&e)
                ),
            );
            Ping::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use futures_util::FutureExt as _;
    use rpl_publisher::HttpResponse;

    use super::*;

    const URL: &str = "https://hc-ping.example/0b9f4c6e-secret-uuid";
    const SLUG_URL: &str = "https://hc-ping.example/secret-ping-key/rpl-publisher";

    /// What the recorder answers.
    #[derive(Clone, Copy)]
    enum Reply {
        Status(u16),
        Timeout,
        TooLarge,
        /// A transport error whose text quotes the URL in some form (`{url}`, `{path}`,
        /// `{HOST}` are substituted).
        Transport(&'static str),
    }

    /// A recorded POST: the URL, the body and the extra headers' names.
    type Post = (String, Vec<u8>, Vec<String>);

    /// Records the POSTs; answers with `reply`.
    struct Recorder {
        posts: RefCell<Vec<Post>>,
        reply: Reply,
    }

    impl Recorder {
        fn new(reply: Reply) -> Self {
            Self {
                posts: RefCell::default(),
                reply,
            }
        }

        fn urls(&self) -> Vec<String> {
            self.posts.borrow().iter().map(|p| p.0.clone()).collect()
        }
    }

    impl Http for Recorder {
        fn get(&self, _: &str, _: usize) -> impl Future<Output = Result<HttpResponse, HttpError>> {
            panic!("the heartbeat never GETs");
            #[allow(unreachable_code)]
            std::future::ready(Err(HttpError::Timeout))
        }

        fn post(
            &self,
            url: &str,
            _: &str,
            headers: &[(&str, &str)],
            body: &[u8],
            max_len: usize,
        ) -> impl Future<Output = Result<HttpResponse, HttpError>> {
            assert_eq!(max_len, MAX_RESPONSE);
            self.posts.borrow_mut().push((
                url.to_owned(),
                body.to_vec(),
                headers.iter().map(|(k, _)| (*k).to_owned()).collect(),
            ));
            let path = url
                .split_once("://")
                .map_or("", |(_, r)| &r[r.find('/').unwrap_or(0)..]);
            std::future::ready(match self.reply {
                Reply::Status(status) => Ok(HttpResponse {
                    status,
                    headers: vec![],
                    body: b"OK".to_vec(),
                }),
                Reply::Timeout => Err(HttpError::Timeout),
                Reply::TooLarge => Err(HttpError::TooLarge { max: MAX_RESPONSE }),
                Reply::Transport(t) => Err(HttpError::Transport(
                    t.replace("{url}", url)
                        .replace("{path}", path)
                        .replace("{HOST}", &url.to_uppercase()),
                )),
            })
        }
    }

    #[derive(Default)]
    struct Lines(RefCell<Vec<(Level, String)>>);

    impl Logger for Lines {
        fn log(&self, level: Level, message: &str) {
            self.0.borrow_mut().push((level, message.to_owned()));
        }
    }

    /// Runs `after_run`; checks that no log line carries any part of the secret.
    fn run(
        http: &Recorder,
        url: Option<&str>,
        loopback: bool,
        verdict: &Verdict,
    ) -> (Ping, Vec<(Level, String)>) {
        let lines = Lines::default();
        let ping = after_run(http, url, loopback, verdict, &lines)
            .now_or_never()
            .unwrap();
        let lines = lines.0.take();
        for (_, l) in &lines {
            let lower = l.to_lowercase();
            for secret in ["secret-uuid", "secret-ping-key", "hc-ping", "/0b9f4c6e"] {
                assert!(!lower.contains(secret), "the URL leaked: {l}");
            }
        }
        (ping, lines)
    }

    /// A completed run pings the URL, once, with an empty body and no header; a safety stop
    /// reports to `<url>/fail`; nothing else sends anything.
    #[test]
    fn only_completed_runs_ping_and_safety_stops_report() {
        for verdict in [
            Verdict::Stopped,
            Verdict::NoState,
            Verdict::Failed { consecutive: 1 },
        ] {
            let http = Recorder::new(Reply::Status(200));
            let (ping, lines) = run(&http, Some(URL), false, &verdict);
            assert_eq!(ping, Ping::NotDue, "{verdict:?}");
            assert!(http.urls().is_empty() && lines.is_empty(), "{verdict:?}");
        }
        for url in [URL, SLUG_URL] {
            let http = Recorder::new(Reply::Status(200));
            let (ping, lines) = run(&http, Some(url), false, &Verdict::Done);
            assert_eq!(ping, Ping::Sent);
            assert_eq!(*http.posts.borrow(), vec![(url.to_owned(), vec![], vec![])]);
            assert_eq!(lines, vec![(Level::Info, "heartbeat: pinged".to_owned())]);
            for written in [true, false] {
                let http = Recorder::new(Reply::Status(200));
                let (ping, lines) = run(&http, Some(url), false, &Verdict::Latched { written });
                assert_eq!(ping, Ping::FailSent);
                assert_eq!(http.urls(), vec![format!("{url}/fail")]);
                assert_eq!(lines.len(), 1);
                assert_eq!(lines[0].0, Level::Info);
            }
        }
        // A trailing line ending (a file piped to `wrangler secret put`) is trimmed.
        let http = Recorder::new(Reply::Status(200));
        let with_newline = format!("{URL}\r\n");
        assert_eq!(
            run(&http, Some(&with_newline), false, &Verdict::Done).0,
            Ping::Sent
        );
        assert_eq!(http.urls(), vec![URL.to_owned()]);
    }

    /// Absent: info, no request. Set but blank or not acceptable: an `ALERT`, no request.
    #[test]
    fn an_absent_secret_is_info_a_bad_one_an_alert() {
        let http = Recorder::new(Reply::Status(200));
        for verdict in [Verdict::Done, Verdict::Latched { written: true }] {
            let (ping, lines) = run(&http, None, false, &verdict);
            assert_eq!(ping, Ping::Unconfigured);
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].0, Level::Info, "never a warning: runs stay clean");
            assert!(lines[0].1.contains("HEALTHCHECK_PING_URL is not set"));
        }
        // Plain http to a non-loopback host, refused before anything is sent (derived from the
        // https URL rather than written out).
        let plain_http = URL.replacen("https://", "http://", 1);
        for bad in [
            "",
            " \n",
            plain_http.as_str(),
            "https://hc-ping.example/0b9f4c6e-secret-uuid?x=1",
            "https://user@hc-ping.example/0b9f4c6e-secret-uuid",
            "https://hc-ping.example/0b9f4c6e-secret-uuid/",
            "https://hc-ping.example",
            "https://hc-ping.example:443",
            "ftp://hc-ping.example/0b9f4c6e-secret-uuid",
            "http://127.0.0.1:9/0b9f4c6e-secret-uuid",
        ] {
            let (ping, lines) = run(&http, Some(bad), false, &Verdict::Done);
            assert_eq!(ping, Ping::BadUrl, "{bad:?}");
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].0, Level::Error);
            assert!(
                lines[0].1.starts_with("ALERT: heartbeat:"),
                "{}",
                lines[0].1
            );
            assert!(
                !lines[0].1.contains("test_only_fake_github"),
                "{}",
                lines[0].1
            );
        }
        assert_eq!(http.urls(), Vec::<String>::new());
        // Loopback http only when allowed (the TEST-ONLY build).
        let local = "http://127.0.0.1:9/0b9f4c6e-secret-uuid";
        assert_eq!(run(&http, Some(local), true, &Verdict::Done).0, Ping::Sent);
    }

    /// A non-2xx answer (a redirect included: the Worker never follows one), a timeout, an
    /// oversize answer and transport errors quoting the URL in any form: info lines naming
    /// only the kind.
    #[test]
    fn failures_are_info_and_name_only_the_kind() {
        let cases = [
            (Reply::Status(404), "status 404"),
            (Reply::Status(302), "status 302"),
            (Reply::Status(500), "status 500"),
            (Reply::Timeout, "timed out"),
            (Reply::TooLarge, "answer longer than 1024 bytes"),
            (
                Reply::Transport("connect to {url} refused"),
                "transport error",
            ),
            (Reply::Transport("GET {path}: reset"), "transport error"),
            (Reply::Transport("bad URL {HOST}"), "transport error"),
        ];
        for (reply, expect) in cases {
            for verdict in [Verdict::Done, Verdict::Latched { written: true }] {
                let http = Recorder::new(reply);
                let (ping, lines) = run(&http, Some(URL), false, &verdict);
                assert_eq!(ping, Ping::Failed, "{expect}");
                assert_eq!(lines.len(), 1);
                assert_eq!(lines[0].0, Level::Info, "{expect}");
                assert!(lines[0].1.contains(expect), "{}", lines[0].1);
            }
        }
    }
}
