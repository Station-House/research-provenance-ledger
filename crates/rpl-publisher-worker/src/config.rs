//! The Worker's per-environment configuration, `config.<DEPLOY_ENV>.json`.
//!
//! `build.rs` reads, validates and embeds it (this file is compiled into both), and checks it
//! against the embedded genesis with the publisher's own checks ([`Config::publisher`]). The
//! values in `config.dev.json` are **build-only placeholders**: no such repository, log or
//! authority endpoint exists.
//!
//! Secrets are never here: `SEAL_TOKEN` (the sequencer's `POST /seal` and `POST /seal/nudge`) and
//! `GITHUB_TOKEN` (the mirror's push token) are Worker secrets (`wrangler secret put`).

use rpl_publisher::{
    AuditBounds, AuthorityEndpoint, ConfigError, LogConfig, Options, PublisherConfig, SecretToken,
};
use serde::Deserialize;

/// The only GitHub API base a deployed (non-`dev`) build accepts: the mirror is a public
/// GitHub repository (SPEC D61).
pub const GITHUB_API: &str = "https://api.github.com";

/// The environment variables with which `build.rs` embeds another config or genesis than the
/// environment's committed `config.<DEPLOY_ENV>.json` and the sequencer's
/// `genesis.<DEPLOY_ENV>.bin`: for local development only ([`check_overrides`]).
#[allow(dead_code, reason = "only build.rs and the tests call it")]
pub const OVERRIDE_VARS: [&str; 2] = ["RPL_PUBLISHER_CONFIG_FILE", "RPL_GENESIS_FILE"];

/// `build.rs`'s first check, before it reads anything: outside `DEPLOY_ENV=dev`, none of
/// [`OVERRIDE_VARS`] may be set to a non-empty value (`is_set` answers that for a variable's
/// name; `build.rs` counts a value that isn't UTF-8 as set). A deployed environment embeds
/// exactly its committed config and genesis, so a stale override left in the operator's shell
/// (local development sets both) refuses the build instead of shipping, say, staging's config
/// and genesis as production's.
///
/// # Errors
///
/// A message naming every override that is set.
#[allow(dead_code, reason = "only build.rs and the tests call it")]
pub fn check_overrides(deploy_env: &str, is_set: impl Fn(&str) -> bool) -> Result<(), String> {
    if deploy_env == "dev" {
        return Ok(());
    }
    let set: Vec<&str> = OVERRIDE_VARS
        .into_iter()
        .filter(|&name| is_set(name))
        .collect();
    if set.is_empty() {
        return Ok(());
    }
    let (verb, them) = if set.len() == 1 {
        ("is", "it")
    } else {
        ("are", "them")
    };
    Err(format!(
        "{} {verb} allowed only with DEPLOY_ENV=dev, not {deploy_env}: a deployed environment \
         embeds its committed config.{deploy_env}.json and \
         ../rpl-log-worker/genesis.{deploy_env}.bin; unset {them} and build again",
        set.join(" and ")
    ))
}

/// The Worker's configuration for one deployment (one log, one mirror).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The log's base URL: `https://`, or `http://` to a loopback host for local development
    /// (`rpl_publisher::LogConfig::new`'s rule: `SEAL_TOKEN` travels to it).
    pub log_url: String,
    /// The log's origin; must be the embedded genesis's.
    pub origin: String,
    /// The checkpoint mirror: a branch of a GitHub repository.
    pub mirror: MirrorConfig,
    /// The timestamp authorities to ask, by their names in the genesis's `P_tsa_list`; at least
    /// `P_k_tsa`.
    pub authorities: Vec<AuthorityConfig>,
    /// The publisher's timeouts and bounds; every field optional (`rpl_publisher::Options`'s
    /// defaults).
    #[serde(default)]
    pub options: OptionsConfig,
    /// The prefix of every key the Worker writes in its state bucket (the `publisher_state` R2
    /// binding): lowercase ASCII letters, digits, `-`, `_` and `/`, at most 64 characters; empty
    /// for none.
    pub state_prefix: String,
    /// The rolling audit of the saved scan state (`crate::run`): one bounded step per
    /// successful trigger.
    pub audit: AuditConfig,
    /// Page the operator after this many consecutive failed runs (not counting safety stops,
    /// which latch and page at once). With `P_seal` = 10 min and `P_mmd` = 60 min, 3 leaves about
    /// half of `P_mmd` to act.
    pub alert_after_failures: u32,
    /// **TEST-ONLY**: the mirror's API base may be plain `http://` to a loopback host (the local
    /// end-to-end test's fake GitHub). Refused unless the build has the `test-only-fake-github`
    /// feature ([`Config::check_test_only`]).
    #[serde(default)]
    pub test_only_fake_github: bool,
}

/// The rolling audit's bounds per step, and its two alerts (`crate::run`): a stall timer and a
/// size-scaled cycle budget.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// The most entries read per step: a positive multiple of 256 (`AuditBounds::max_entries`).
    pub max_entries: u64,
    /// The most seal records verified per step, at least 1 (`AuditBounds::max_seal_records`).
    pub max_seal_records: u32,
    /// The tile fetches after which a step stops, at least 1, checked at each bundle boundary
    /// (`AuditBounds::max_tile_fetches`).
    pub max_tile_fetches: u32,
    /// The cycle budget's floor, at least 1: page the operator (an `ALERT` line) on every
    /// trigger once a cycle has run longer than `max(alert_after_hours, CYCLE_BUDGET_FACTOR ×
    /// the hours its size needs)` without completing (`crate::run::cycle_budget_hours`).
    pub alert_after_hours: u32,
    /// The stall timer, at least 1: page on every trigger once no audit step has made progress
    /// for this many hours (every successful run makes one, whatever the log's size).
    pub stall_alert_hours: u32,
}

impl AuditConfig {
    /// The core's bounds.
    #[must_use]
    pub fn bounds(&self) -> AuditBounds {
        AuditBounds {
            max_entries: self.max_entries,
            max_seal_records: self.max_seal_records,
            max_tile_fetches: self.max_tile_fetches,
        }
    }
}

/// The checkpoint mirror's repository and branch.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MirrorConfig {
    /// The REST API base, without a trailing `/`: `https://api.github.com`, the only one a
    /// build for any environment but `dev` accepts ([`Config::check_deploy_env`]).
    pub api_base: String,
    /// The repository's owner (a user or an organisation).
    pub owner: String,
    /// The repository's name.
    pub repo: String,
    /// The mirror branch. It must exist (with at least one commit) before the first run: the
    /// Worker never creates or deletes a branch.
    pub branch: String,
}

/// One timestamp authority.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthorityConfig {
    /// Its name in the genesis's `P_tsa_list`.
    pub name: String,
    /// Its RFC 3161 endpoint (`http://` or `https://`).
    pub url: String,
}

/// `rpl_publisher::Options`, every field optional.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OptionsConfig {
    /// Per authority request, in ms.
    pub tsa_timeout_ms: Option<u64>,
    /// Per request to the log (and the backstop for every fetch), in ms.
    pub http_timeout_ms: Option<u64>,
    /// Between polls for the checkpoint covering the record, in ms.
    pub poll_interval_ms: Option<u64>,
    /// The bound on those polls.
    pub poll_attempts: Option<u32>,
    /// The sequencer's `max_entry_size`.
    pub max_entry_size: Option<usize>,
    /// Tile requests in flight.
    pub tile_concurrency: Option<usize>,
}

impl OptionsConfig {
    /// The options, with the defaults filled in.
    #[must_use]
    pub fn resolve(&self) -> Options {
        let d = Options::default();
        Options {
            tsa_timeout_ms: self.tsa_timeout_ms.unwrap_or(d.tsa_timeout_ms),
            http_timeout_ms: self.http_timeout_ms.unwrap_or(d.http_timeout_ms),
            poll_interval_ms: self.poll_interval_ms.unwrap_or(d.poll_interval_ms),
            poll_attempts: self.poll_attempts.unwrap_or(d.poll_attempts),
            max_entry_size: self.max_entry_size.unwrap_or(d.max_entry_size),
            tile_concurrency: self.tile_concurrency.unwrap_or(d.tile_concurrency),
        }
    }
}

/// Whether `host` (a URL authority without its port) is a loopback name.
fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// A GitHub owner or repository name: 1 to 100 ASCII letters, digits, `-`, `_` and `.`, not `.`
/// or `..`.
fn is_repo_name(s: &str) -> bool {
    (1..=100).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && s != "."
        && s != ".."
}

/// A branch name, stricter than Git's: 1 to 200 ASCII letters, digits, `-`, `_`, `.` and `/`;
/// no empty, `.`-led or `..` component, and not ending in `.lock`.
fn is_branch(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
        && s.split('/').all(|c| !c.is_empty() && !c.starts_with('.'))
        && !s.contains("..")
        && !s.to_ascii_lowercase().ends_with(".lock")
}

/// Checks an API base: `https://<host>[:port][/path]` (or, with `allow_loopback_http`,
/// `http://` to a loopback host), with no user info, query, fragment, whitespace or trailing
/// `/`, and a host of ASCII letters, digits, `-` and `.` (or a bracketed `[::1]`).
fn check_api_base(base: &str, allow_loopback_http: bool) -> Result<(), String> {
    check_url(base, allow_loopback_http).map_err(|why| {
        // The mirror's message keeps naming the TEST-ONLY switch that allows loopback http.
        let hint = if why.starts_with("plain http") {
            " (test_only_fake_github with the test-only-fake-github feature)"
        } else {
            ""
        };
        format!("mirror.api_base {base:?}: {why}{hint}")
    })
}

/// Checks the heartbeat's ping URL (the `HEALTHCHECK_PING_URL` secret) by [`check_api_base`]'s
/// rules, plus a path (the check's: `/<uuid>` or `/<ping-key>/<slug>`). The error never contains
/// the URL, which is a secret.
///
/// # Errors
///
/// Why the URL isn't acceptable.
pub fn check_ping_url(url: &str, allow_loopback_http: bool) -> Result<(), &'static str> {
    check_url(url, allow_loopback_http)?;
    // `check_url` refuses a trailing '/' and empty segments, so a '/' after the authority means
    // at least one non-empty path segment.
    let rest = url.split_once("://").map_or("", |(_, rest)| rest);
    if rest.contains('/') {
        Ok(())
    } else {
        Err("no path: the check's ping URL has one")
    }
}

/// [`check_api_base`]'s rules, with the reason alone as the error.
fn check_url(base: &str, allow_loopback_http: bool) -> Result<(), &'static str> {
    let bad = Err;
    if !base.is_ascii() || base.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return bad("whitespace, control or non-ASCII characters");
    }
    if base.contains(['?', '#', '@', '\\']) {
        return bad("a query, fragment, user info or backslash");
    }
    if base.ends_with('/') {
        return bad("a trailing '/'");
    }
    let (https, rest) = if let Some(rest) = base.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = base.strip_prefix("http://") {
        (false, rest)
    } else {
        return bad("not https://");
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => &authority[..=end],
            None => return bad("a malformed host"),
        }
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let port = &authority[host.len()..];
    if host.is_empty()
        || !(host == "[::1]"
            || host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
    {
        return bad("a malformed host");
    }
    if !port.is_empty()
        && !port
            .strip_prefix(':')
            .is_some_and(|p| (1..=5).contains(&p.len()) && p.parse::<u16>().is_ok_and(|n| n > 0))
    {
        return bad("a malformed port");
    }
    if rest[authority.len()..]
        .split('/')
        .skip(1)
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return bad("an empty, '.' or '..' path component");
    }
    let loopback_http = allow_loopback_http && is_loopback(host);
    if !(https || loopback_http) {
        return bad("plain http is allowed only to a loopback host, and only in a TEST-ONLY build");
    }
    Ok(())
}

impl Config {
    /// `build.rs`'s check that a configuration asking for the **TEST-ONLY** fake GitHub
    /// (`test_only_fake_github`) is built with the `test-only-fake-github` feature.
    ///
    /// # Errors
    ///
    /// A message if it asks for it in a build without it.
    pub fn check_test_only(&self, fake_github_compiled: bool) -> Result<(), String> {
        if self.test_only_fake_github && !fake_github_compiled {
            Err(
                "it asks for the TEST-ONLY fake GitHub (test_only_fake_github), but this build \
                 doesn't have the test-only-fake-github feature: refusing to build (only the dev \
                 environment's build enables it)"
                    .into(),
            )
        } else {
            Ok(())
        }
    }

    /// `build.rs`'s check for a deployed environment (any `DEPLOY_ENV` but `dev`): the mirror's
    /// API base must be exactly [`GITHUB_API`] (no other host gets the push token) and the log's
    /// URL `https://` (no loopback `http`, which `LogConfig` allows for local development).
    ///
    /// # Errors
    ///
    /// A message naming the field.
    pub fn check_deploy_env(&self, deploy_env: &str) -> Result<(), String> {
        if deploy_env == "dev" {
            return Ok(());
        }
        if self.mirror.api_base != GITHUB_API {
            return Err(format!(
                "mirror.api_base must be {GITHUB_API} outside DEPLOY_ENV=dev, not {:?}",
                self.mirror.api_base
            ));
        }
        if !self.log_url.starts_with("https://") {
            return Err(format!(
                "log_url must be https:// outside DEPLOY_ENV=dev, not {:?}",
                self.log_url
            ));
        }
        if self.test_only_fake_github {
            return Err("test_only_fake_github is allowed only with DEPLOY_ENV=dev".into());
        }
        Ok(())
    }

    /// Checks the fields that aren't the publisher's: the mirror, the state prefix, the audit
    /// and the alert threshold. [`Config::publisher`] checks the rest against the genesis.
    ///
    /// # Errors
    ///
    /// A message naming the first field out of range.
    pub fn validate(&self) -> Result<(), String> {
        check_api_base(&self.mirror.api_base, self.test_only_fake_github)?;
        if !is_repo_name(&self.mirror.owner) {
            return Err("mirror.owner: 1 to 100 ASCII letters, digits, '-', '_' and '.'".into());
        }
        if !is_repo_name(&self.mirror.repo) {
            return Err("mirror.repo: 1 to 100 ASCII letters, digits, '-', '_' and '.'".into());
        }
        if !is_branch(&self.mirror.branch) {
            return Err(
                "mirror.branch: ASCII letters, digits, '-', '_', '.' and '/', no empty, \
                 '.'-led or '..' component, not ending in .lock"
                    .into(),
            );
        }
        if self.state_prefix.len() > 64
            || !self.state_prefix.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'/')
            })
        {
            return Err(
                "state_prefix: at most 64 lowercase ASCII letters, digits, '-', '_' and '/'".into(),
            );
        }
        self.audit.bounds().check()?;
        if self.audit.alert_after_hours == 0 {
            return Err("audit.alert_after_hours must be positive".into());
        }
        if self.audit.stall_alert_hours == 0 {
            return Err("audit.stall_alert_hours must be positive".into());
        }
        if self.alert_after_failures == 0 {
            return Err("alert_after_failures must be positive".into());
        }
        Ok(())
    }

    /// The publisher's configuration: the log (URL, origin, `genesis`), the authorities and the
    /// options, checked by `rpl-publisher` itself (authorities in the genesis's `P_tsa_list`, at
    /// least `P_k_tsa`, URLs well formed, options in range), with `seal_token`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`].
    pub fn publisher(
        &self,
        genesis: &[u8],
        seal_token: SecretToken,
    ) -> Result<PublisherConfig, ConfigError> {
        let log = LogConfig::new(&self.log_url, &self.origin, genesis)?;
        let authorities: Vec<AuthorityEndpoint> = self
            .authorities
            .iter()
            .map(|a| AuthorityEndpoint {
                name: a.name.clone(),
                url: a.url.clone(),
            })
            .collect();
        PublisherConfig::new(log, &authorities, seal_token, self.options.resolve())
    }

    /// The backstop timeout for every fetch, in ms: the longest of the core's own timeouts (it
    /// applies those itself; this only bounds a fetch the runtime never completes).
    #[must_use]
    pub fn fetch_backstop_ms(&self) -> u64 {
        let o = self.options.resolve();
        o.http_timeout_ms.max(o.tsa_timeout_ms)
    }

    /// The key of `name` in the state bucket.
    #[must_use]
    pub fn state_key(&self, name: &str) -> String {
        format!("{}{name}", self.state_prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev() -> Config {
        serde_json::from_str(include_str!("../config.dev.json")).unwrap()
    }

    /// `build.rs`'s override check: any override is refused outside `dev` (staging, production,
    /// and a `DEPLOY_ENV` that differs from `dev` only in case), whichever is set; `dev` takes
    /// them; with none set, every environment passes.
    #[test]
    fn overrides_are_refused_outside_dev() {
        let none = |_: &str| false;
        let all = |_: &str| true;
        for env in ["dev", "staging", "production"] {
            check_overrides(env, none).unwrap();
        }
        check_overrides("dev", all).unwrap();
        for env in ["staging", "production", "Dev", "DEV"] {
            for var in OVERRIDE_VARS {
                let e = check_overrides(env, |name| name == var).unwrap_err();
                assert!(e.starts_with(&format!("{var} is allowed only")), "{e}");
                assert!(e.contains(&format!("not {env}:")), "{e}");
                assert!(e.ends_with("unset it and build again"), "{e}");
            }
            let e = check_overrides(env, all).unwrap_err();
            assert!(
                e.starts_with("RPL_PUBLISHER_CONFIG_FILE and RPL_GENESIS_FILE are allowed only"),
                "{e}"
            );
            assert!(e.ends_with("unset them and build again"), "{e}");
        }
    }

    /// The deployed environments' committed configurations: valid for their `DEPLOY_ENV`,
    /// accepted by the publisher's own checks against their geneses, with the six D61
    /// authorities in genesis order, and their mirror on GitHub (`build.rs` checks the same for
    /// the environment it builds; this checks both, every run).
    #[test]
    fn the_deployed_configs_validate_against_their_geneses() {
        for (env, text, genesis, log_url, repo) in [
            (
                "staging",
                include_str!("../config.staging.json"),
                &include_bytes!("../../rpl-log-worker/genesis.staging.bin")[..],
                "https://rpl-staging.stationhouse.ai",
                "rpl-checkpoints-staging",
            ),
            (
                "production",
                include_str!("../config.production.json"),
                &include_bytes!("../../rpl-log-worker/genesis.production.bin")[..],
                "https://rpl.stationhouse.ai",
                "rpl-checkpoints",
            ),
        ] {
            let c: Config = serde_json::from_str(text).unwrap();
            c.check_test_only(false).unwrap();
            c.check_deploy_env(env).unwrap();
            c.validate().unwrap();
            assert!(!c.test_only_fake_github, "{env}");
            assert_eq!(c.log_url, log_url);
            assert_eq!(c.mirror.repo, repo);
            assert_eq!(c.mirror.api_base, GITHUB_API);
            let token = SecretToken::new("test".into()).unwrap();
            let p = c.publisher(genesis, token).unwrap();
            let g = rpl_tlog::Genesis::from_bytes(genesis).unwrap();
            assert_eq!(p.log().policy().origin(), g.origin());
            let names: Vec<&str> = c.authorities.iter().map(|a| a.name.as_str()).collect();
            let pinned: Vec<&str> = g
                .timestamp_authorities()
                .iter()
                .map(|t| t.name.as_str())
                .collect();
            assert_eq!(names, pinned, "{env}: every authority, in genesis order");
            assert_eq!(
                c.options.resolve().max_entry_size,
                65_535,
                "{env}: the sequencer's max_entry_size"
            );
        }
    }

    #[test]
    fn the_dev_config_validates_and_stays_off_test_only() {
        let c = dev();
        c.validate().unwrap();
        assert!(!c.test_only_fake_github);
        c.check_test_only(false).unwrap();
        assert_eq!(c.mirror.api_base, "https://api.github.com");
    }

    /// M2: outside `dev`, only GitHub's API and an `https` log.
    #[test]
    fn a_deployed_build_takes_only_githubs_api_and_an_https_log() {
        let mut c = dev();
        c.check_deploy_env("dev").unwrap();
        // The committed dev config logs to a loopback http URL: refused for production.
        assert!(c.check_deploy_env("production").is_err());
        c.log_url = "https://log.example".into();
        c.check_deploy_env("production").unwrap();
        for base in [
            "https://ghe.example/api/v3",
            "https://api.github.com.example",
            "http://127.0.0.1:8814",
        ] {
            c.mirror.api_base = base.into();
            assert!(c.check_deploy_env("production").is_err(), "{base}");
            c.check_deploy_env("dev").unwrap();
        }
        c.mirror.api_base = GITHUB_API.into();
        c.test_only_fake_github = true;
        assert!(c.check_deploy_env("staging").is_err());
    }

    #[test]
    fn api_bases_are_strict() {
        for good in [
            "https://api.github.com",
            "https://ghe.example/api/v3",
            "https://ghe.example:8443/api/v3",
        ] {
            check_api_base(good, false).unwrap();
        }
        check_api_base("http://127.0.0.1:8814", true).unwrap();
        check_api_base("http://[::1]:8814", true).unwrap();
        check_api_base("http://localhost:8814", true).unwrap();
        for bad in [
            "http://127.0.0.1:8814",
            "http://api.github.com",
            "ftp://api.github.com",
            "https://api.github.com/",
            "https://user@api.github.com",
            "https://api.github.com?x",
            "https://api.github.com#x",
            "https://api.github.com/a//b",
            "https://api.github.com/a/../b",
            "https://api github.com",
            "https://api.github.com:0",
            "https://api.github.com:65536",
            "https://api.github.com:x",
            "https://",
            "https://[::2]",
            "https://api.gith\\ub.com",
        ] {
            assert!(check_api_base(bad, false).is_err(), "{bad}");
        }
        assert!(check_api_base("http://10.0.0.1:8814", true).is_err());
    }

    #[test]
    fn names_are_strict() {
        assert!(is_repo_name("Station-House") && is_repo_name("a.b_c"));
        for bad in ["", ".", "..", "a/b", "a b", &"x".repeat(101)] {
            assert!(!is_repo_name(bad), "{bad}");
        }
        assert!(is_branch("main") && is_branch("mirror/v1"));
        for bad in [
            "", "/main", "main/", "a//b", "a/../b", ".hidden", "a/.b", "x.lock", "a b",
        ] {
            assert!(!is_branch(bad), "{bad}");
        }
    }

    #[test]
    fn fields_are_checked() {
        for bad in [
            AuditConfig {
                max_entries: 0,
                ..dev().audit
            },
            AuditConfig {
                max_entries: 1000,
                ..dev().audit
            },
            AuditConfig {
                max_seal_records: 0,
                ..dev().audit
            },
            AuditConfig {
                max_tile_fetches: 0,
                ..dev().audit
            },
            AuditConfig {
                alert_after_hours: 0,
                ..dev().audit
            },
            AuditConfig {
                stall_alert_hours: 0,
                ..dev().audit
            },
        ] {
            let mut c = dev();
            c.audit = bad;
            assert!(c.validate().is_err(), "{:?}", c.audit);
        }
        let mut c = dev();
        c.alert_after_failures = 0;
        assert!(c.validate().is_err());
        let mut c = dev();
        c.state_prefix = "Upper/".into();
        assert!(c.validate().is_err());
        let mut c = dev();
        c.mirror.branch = "a..b".into();
        assert!(c.validate().is_err());
        let mut c = dev();
        c.test_only_fake_github = true;
        assert!(c.check_test_only(false).is_err());
        c.check_test_only(true).unwrap();
        c.mirror.api_base = "http://127.0.0.1:8814".into();
        c.validate().unwrap();
        assert_eq!(c.state_key("stopped"), "rpl-publisher/stopped");
    }
}
