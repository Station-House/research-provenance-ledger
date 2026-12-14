//! The outside heartbeat: after every run that completes ([`Verdict::Done`]: sealed, caught up
//! or idle), the Worker pings its own check on an outside dead-man's switch (Healthchecks.io),
//! whose URL is the Worker secret `HEALTHCHECK_PING_URL`. The service pages when the pings stop,
//! from outside Cloudflare: a Worker that no longer runs, a latched or failing publisher, or a
//! broken Slack path all show up as a missing ping, which the Tail Worker's alerts can't catch
//! when Cloudflare itself is the problem.
//!
//! The ping never changes the run's outcome, and the URL (a secret: anyone holding it can ping
//! the check) never appears in a log line.

use rpl_publisher::Http;

use crate::{
    config::check_ping_url,
    run::{Level, Logger, Verdict},
};

/// The Worker secret holding the check's ping URL. Optional: unset, the Worker doesn't ping
/// (and says so, at warning level, after each completed run).
pub const PING_URL_SECRET: &str = "HEALTHCHECK_PING_URL";

/// The most of the ping's response that is read (the service answers `OK`).
const MAX_RESPONSE: usize = 1024;

/// What [`after_run`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Ping {
    /// The run didn't complete: no ping, so the check pages once its grace time is over.
    NotDue,
    /// No URL configured.
    Unconfigured,
    /// The URL isn't acceptable (`https://`, or loopback `http://` in a TEST-ONLY build).
    BadUrl,
    /// The service answered `2xx`.
    Sent,
    /// The ping didn't get a `2xx` (the next completed run pings again).
    Failed,
}

/// Pings `url` with `http` if `verdict` is [`Verdict::Done`]; `allow_loopback_http` for the
/// TEST-ONLY build only. Logs what happened, never the URL.
pub async fn after_run<H: Http, L: Logger>(
    http: &H,
    url: Option<&str>,
    allow_loopback_http: bool,
    verdict: &Verdict,
    log: &L,
) -> Ping {
    if !matches!(verdict, Verdict::Done) {
        return Ping::NotDue;
    }
    let Some(url) = url.map(str::trim).filter(|u| !u.is_empty()) else {
        log.log(
            Level::Warn,
            &format!("heartbeat: the secret {PING_URL_SECRET} is not set: no outside heartbeat"),
        );
        return Ping::Unconfigured;
    };
    if let Err(why) = check_ping_url(url, allow_loopback_http) {
        log.log(
            Level::Error,
            &format!(
                "ALERT: heartbeat: the secret {PING_URL_SECRET} is not an acceptable URL ({why}): \
                 no ping was sent, so the outside check will page"
            ),
        );
        return Ping::BadUrl;
    }
    match http
        .post(url, "text/plain; charset=utf-8", &[], b"", MAX_RESPONSE)
        .await
    {
        Ok(resp) if (200..300).contains(&resp.status) => {
            log.log(Level::Info, "heartbeat: pinged");
            Ping::Sent
        }
        Ok(resp) => {
            log.log(
                Level::Warn,
                &format!(
                    "heartbeat: the ping got status {} (the next completed run pings again)",
                    resp.status
                ),
            );
            Ping::Failed
        }
        Err(e) => {
            let why = e.to_string().replace(url, "<the ping URL>");
            log.log(
                Level::Warn,
                &format!("heartbeat: the ping failed ({why}; the next completed run pings again)"),
            );
            Ping::Failed
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use futures_util::FutureExt as _;
    use rpl_publisher::{HttpError, HttpResponse};

    use super::*;

    const URL: &str = "https://hc-ping.example/0b9f4c6e-secret-uuid";

    /// Records the POSTs; answers with `reply`.
    struct Recorder {
        posts: RefCell<Vec<(String, Vec<u8>)>>,
        reply: Result<u16, &'static str>,
    }

    impl Recorder {
        fn new(reply: Result<u16, &'static str>) -> Self {
            Self {
                posts: RefCell::default(),
                reply,
            }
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
            _: &[(&str, &str)],
            body: &[u8],
            max_len: usize,
        ) -> impl Future<Output = Result<HttpResponse, HttpError>> {
            assert_eq!(max_len, MAX_RESPONSE);
            self.posts
                .borrow_mut()
                .push((url.to_owned(), body.to_vec()));
            std::future::ready(match self.reply {
                Ok(status) => Ok(HttpResponse {
                    status,
                    headers: vec![],
                    body: b"OK".to_vec(),
                }),
                Err(msg) => Err(HttpError::Transport(format!("{msg} {url}"))),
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
            assert!(!l.contains("secret-uuid"), "the URL leaked: {l}");
        }
        (ping, lines)
    }

    /// Only a completed run pings, once, with an empty POST.
    #[test]
    fn only_a_completed_run_pings() {
        for verdict in [
            Verdict::Stopped,
            Verdict::NoState,
            Verdict::Failed { consecutive: 1 },
            Verdict::Latched { written: true },
            Verdict::Latched { written: false },
        ] {
            let http = Recorder::new(Ok(200));
            let (ping, lines) = run(&http, Some(URL), false, &verdict);
            assert_eq!(ping, Ping::NotDue, "{verdict:?}");
            assert!(
                http.posts.borrow().is_empty() && lines.is_empty(),
                "{verdict:?}"
            );
        }
        let http = Recorder::new(Ok(200));
        let (ping, lines) = run(&http, Some(URL), false, &Verdict::Done);
        assert_eq!(ping, Ping::Sent);
        assert_eq!(*http.posts.borrow(), vec![(URL.to_owned(), vec![])]);
        assert_eq!(lines, vec![(Level::Info, "heartbeat: pinged".to_owned())]);
        // A trailing line ending (as `wrangler secret put` may keep) is trimmed.
        let http = Recorder::new(Ok(200));
        let with_newline = format!("{URL}\n");
        assert_eq!(
            run(&http, Some(&with_newline), false, &Verdict::Done).0,
            Ping::Sent
        );
        assert_eq!(http.posts.borrow()[0].0, URL);
    }

    /// Unset, a bad URL, a non-2xx answer and a transport error: logged without the URL, and
    /// none changes anything else.
    #[test]
    fn misconfiguration_and_failures_are_logged_without_the_url() {
        let http = Recorder::new(Ok(200));
        for unset in [None, Some(""), Some(" \n")] {
            let (ping, lines) = run(&http, unset, false, &Verdict::Done);
            assert_eq!(ping, Ping::Unconfigured);
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].0, Level::Warn);
            assert!(lines[0].1.contains("HEALTHCHECK_PING_URL is not set"));
        }
        for bad in [
            "http://hc-ping.example/0b9f4c6e-secret-uuid",
            "https://hc-ping.example/0b9f4c6e-secret-uuid?x=1",
            "https://user@hc-ping.example/0b9f4c6e-secret-uuid",
            "ftp://hc-ping.example/0b9f4c6e-secret-uuid",
            "http://127.0.0.1:9/0b9f4c6e-secret-uuid",
        ] {
            let (ping, lines) = run(&http, Some(bad), false, &Verdict::Done);
            assert_eq!(ping, Ping::BadUrl, "{bad}");
            assert_eq!(lines[0].0, Level::Error);
            assert!(
                lines[0].1.starts_with("ALERT: heartbeat:"),
                "{}",
                lines[0].1
            );
        }
        assert!(http.posts.borrow().is_empty());
        // Loopback http only when allowed (the TEST-ONLY build).
        let local = "http://127.0.0.1:9/0b9f4c6e-secret-uuid";
        assert_eq!(run(&http, Some(local), true, &Verdict::Done).0, Ping::Sent);

        let http = Recorder::new(Ok(404));
        let (ping, lines) = run(&http, Some(URL), false, &Verdict::Done);
        assert_eq!(ping, Ping::Failed);
        assert_eq!(lines[0].0, Level::Warn);
        assert!(lines[0].1.contains("status 404"), "{}", lines[0].1);

        let http = Recorder::new(Err("connection refused to"));
        let (ping, lines) = run(&http, Some(URL), false, &Verdict::Done);
        assert_eq!(ping, Ping::Failed);
        assert!(
            lines[0].1.contains("connection refused to <the ping URL>"),
            "{}",
            lines[0].1
        );
    }
}
