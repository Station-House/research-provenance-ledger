//! The publisher's configuration, validated once: the log, its genesis, the authorities to ask
//! and the operator's credential. Nothing here reads a file or the environment; the CLI does.

use core::fmt;

use rpl_tlog::{BootstrapPhase, Genesis, WitnessPolicy, api::MAX_ENTRY_LEN, rpl_sig::Algorithm};
use thiserror::Error;
use zeroize::Zeroizing;

/// Why a configuration was refused.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The genesis doesn't decode.
    #[error("genesis: {0}")]
    Genesis(#[from] rpl_tlog::GenesisError),
    /// The genesis's policy can't be built.
    #[error("policy: {0}")]
    Policy(#[from] rpl_tlog::WitnessError),
    /// The configured origin isn't the genesis's.
    #[error("origin {configured:?} is not the genesis's {genesis:?}")]
    OriginMismatch {
        /// The configured origin.
        configured: String,
        /// The genesis's origin.
        genesis: String,
    },
    /// The genesis isn't in the timestamp-authority phase: there are no seal records to publish.
    #[error("the genesis is not in the timestamp-authority phase")]
    NotTimestampAuthorityPhase,
    /// A URL is refused (see [`LogConfig::new`] and [`AuthorityEndpoint`]).
    #[error("url {url:?}: {reason}")]
    Url {
        /// The URL.
        url: String,
        /// Why.
        reason: &'static str,
    },
    /// A configured authority isn't in the genesis's `P_tsa_list`.
    #[error("authority {0:?} is not in the genesis")]
    UnknownAuthority(String),
    /// An authority is configured twice.
    #[error("authority {0:?} is configured twice")]
    DuplicateAuthority(String),
    /// Fewer authorities are configured than `P_k_tsa`: no seal could ever be taken.
    #[error("{have} authorities configured, P_k_tsa is {need}")]
    TooFewAuthorities {
        /// Configured.
        have: usize,
        /// `P_k_tsa`.
        need: usize,
    },
    /// The seal token is empty or can't be sent in a header.
    #[error("the seal token is empty or not a valid header value")]
    SealToken,
    /// A numeric option is out of range.
    #[error("option {0} is out of range")]
    Option(&'static str),
}

/// The log being sealed: its URL and its genesis (from which the verifier policy is built).
pub struct LogConfig {
    url: String,
    genesis: Genesis,
    policy: WitnessPolicy,
}

impl fmt::Debug for LogConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogConfig")
            .field("url", &self.url)
            .field("origin", &self.genesis.origin())
            .finish_non_exhaustive()
    }
}

/// Whether `host` (as it appears in a URL authority, without the port) is a loopback name.
fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Whether `port` is a TCP port: 1 to 5 decimal digits, at most 65 535.
fn is_port(port: &str) -> bool {
    (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok()
}

/// Splits a URL authority into its host and checks it: a bracketed IPv6 literal (`[` hex digits,
/// `:` and `.` `]`) or a name (ASCII letters, digits, `-` and `.`), optionally followed by
/// `:<port>`. Anything else is refused, so a malformed authority is a configuration error rather
/// than a transport error later.
fn authority_host(authority: &str) -> Option<&str> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let inner = &authority[1..end];
        if inner.is_empty()
            || !inner
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let rest = &authority[end + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            Some(rest.strip_prefix(':')?)
        };
        (&authority[..=end], port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return None;
        }
        (host, port)
    };
    if port.is_some_and(|p| !is_port(p)) {
        return None;
    }
    Some(host)
}

/// Checks a URL's shape: `http://` or `https://`, a well-formed host with an optional port, no
/// user info, query, fragment, whitespace or control characters. Returns the scheme, the host
/// (without port), and the URL without a trailing `/`.
fn check_url(url: &str) -> Result<(&'static str, &str, String), ConfigError> {
    let bad = |reason| ConfigError::Url {
        url: url.to_owned(),
        reason,
    };
    if url.bytes().any(|b| b <= b' ' || b == 0x7f) || !url.is_ascii() {
        return Err(bad("whitespace, control or non-ASCII characters"));
    }
    if url.contains(['?', '#', '@']) {
        return Err(bad("a query, fragment or user info"));
    }
    let (scheme, rest) = if let Some(rest) = url.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        ("http", rest)
    } else {
        return Err(bad("not http:// or https://"));
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() {
        return Err(bad("no host"));
    }
    let host = authority_host(authority).ok_or_else(|| bad("a malformed host or port"))?;
    Ok((scheme, host, url.trim_end_matches('/').to_owned()))
}

impl LogConfig {
    /// The log at `url` whose genesis (entry 0) is `genesis_bytes`, named `origin`.
    ///
    /// The URL must be `https://`, or `http://` to a loopback host (`localhost`, `127.0.0.1`,
    /// `[::1]`) for local development: the operator's `SEAL_TOKEN` travels to it. The genesis
    /// must be in the timestamp-authority phase and name `origin`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`].
    pub fn new(url: &str, origin: &str, genesis_bytes: &[u8]) -> Result<Self, ConfigError> {
        let (scheme, host, url) = check_url(url)?;
        if scheme == "http" && !is_loopback(host) {
            return Err(ConfigError::Url {
                url,
                reason: "plain http is allowed only to a loopback host",
            });
        }
        let genesis = Genesis::from_bytes(genesis_bytes)?;
        if genesis.origin() != origin {
            return Err(ConfigError::OriginMismatch {
                configured: origin.to_owned(),
                genesis: genesis.origin().to_owned(),
            });
        }
        if genesis.bootstrap() != BootstrapPhase::TimestampAuthority {
            return Err(ConfigError::NotTimestampAuthorityPhase);
        }
        let policy = WitnessPolicy::from_genesis(&genesis)?;
        Ok(Self {
            url,
            genesis,
            policy,
        })
    }

    /// The log's base URL, without a trailing `/`.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The genesis.
    #[must_use]
    pub fn genesis(&self) -> &Genesis {
        &self.genesis
    }

    /// The verifier policy the genesis pins.
    #[must_use]
    pub fn policy(&self) -> &WitnessPolicy {
        &self.policy
    }

    /// The log-key algorithm with the longest signature among the genesis's keys: the seal
    /// record's size is budgeted for it, since the sequencer may sign with any of them.
    #[must_use]
    pub fn longest_key_algorithm(&self) -> Algorithm {
        self.genesis
            .log_keys()
            .iter()
            .map(rpl_tlog::rpl_sig::PublicKey::algorithm)
            .max_by_key(|a| a.signature_len())
            .unwrap_or(Algorithm::MlDsa87SlhDsaSha2_128s)
    }
}

/// One timestamp authority to ask: its name as the genesis lists it, and its RFC 3161 URL
/// (`http://` or `https://`; tokens are signed, so plain HTTP is standard for RFC 3161).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityEndpoint {
    /// The authority's name in the genesis's `P_tsa_list`.
    pub name: String,
    /// Its RFC 3161 endpoint.
    pub url: String,
}

/// The operator's bearer credential for `POST /seal` (and `POST /seal/nudge`). Its `Debug` output
/// is redacted, it has no `Display`, and its buffer is wiped when it is dropped.
#[derive(PartialEq, Eq)]
pub struct SecretToken(Zeroizing<String>);

impl Clone for SecretToken {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.as_str().to_owned()))
    }
}

impl SecretToken {
    /// Wraps a token: non-empty visible ASCII (it's sent as a header value).
    ///
    /// # Errors
    ///
    /// [`ConfigError::SealToken`].
    pub fn new(token: String) -> Result<Self, ConfigError> {
        let token = Zeroizing::new(token);
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ConfigError::SealToken);
        }
        Ok(Self(token))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretToken(<redacted>)")
    }
}

/// Timeouts and bounds. Every wait is bounded; nothing retries in a loop beyond these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// Per timestamp-authority request, in ms (all authorities are asked concurrently).
    pub tsa_timeout_ms: u64,
    /// Per request to the log, in ms.
    pub http_timeout_ms: u64,
    /// Between polls of `GET /checkpoint` (and of `GET /receipt/<i>` after a `503`), in ms.
    pub poll_interval_ms: u64,
    /// The most polls before giving up (the seal record stays in the log; the next run mirrors
    /// it, [`crate::seal_once`]).
    pub poll_attempts: u32,
    /// The sequencer's `max_entry_size` (its configuration; at most 65 535): the seal record's
    /// size budget.
    pub max_entry_size: usize,
    /// The most tile requests in flight at once.
    pub tile_concurrency: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            tsa_timeout_ms: 10_000,
            http_timeout_ms: 30_000,
            poll_interval_ms: 1_000,
            poll_attempts: 60,
            max_entry_size: MAX_ENTRY_LEN,
            tile_concurrency: 16,
        }
    }
}

impl Options {
    /// Checks every bound: positive timeouts and polls, `max_entry_size` 1 to 65 535,
    /// `tile_concurrency` 1 to 256. [`PublisherConfig::new`] and [`crate::check_mirror`] call it,
    /// so no run starts with an option out of range.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Option`], naming the first option out of range.
    pub fn check(&self) -> Result<(), ConfigError> {
        if self.tsa_timeout_ms == 0 {
            return Err(ConfigError::Option("tsa_timeout_ms"));
        }
        if self.http_timeout_ms == 0 {
            return Err(ConfigError::Option("http_timeout_ms"));
        }
        if self.poll_attempts == 0 {
            return Err(ConfigError::Option("poll_attempts"));
        }
        if !(1..=MAX_ENTRY_LEN).contains(&self.max_entry_size) {
            return Err(ConfigError::Option("max_entry_size"));
        }
        if !(1..=256).contains(&self.tile_concurrency) {
            return Err(ConfigError::Option("tile_concurrency"));
        }
        Ok(())
    }
}

/// Everything [`crate::seal_once`] needs.
#[derive(Debug)]
pub struct PublisherConfig {
    log: LogConfig,
    authorities: Vec<AuthorityEndpoint>,
    seal_token: SecretToken,
    options: Options,
}

impl PublisherConfig {
    /// Validates the authorities against the genesis and the options.
    ///
    /// Every configured name must be in the genesis's `P_tsa_list`, at most once, and at least
    /// `P_k_tsa` must be configured. The authorities are kept **in the genesis's order**, which
    /// is the order their tokens are logged in.
    ///
    /// # Errors
    ///
    /// [`ConfigError`].
    pub fn new(
        log: LogConfig,
        authorities: &[AuthorityEndpoint],
        seal_token: SecretToken,
        options: Options,
    ) -> Result<Self, ConfigError> {
        options.check()?;
        let listed = log.genesis.timestamp_authorities();
        for (i, a) in authorities.iter().enumerate() {
            if !listed.iter().any(|t| t.name == a.name) {
                return Err(ConfigError::UnknownAuthority(a.name.clone()));
            }
            if authorities[..i].iter().any(|b| b.name == a.name) {
                return Err(ConfigError::DuplicateAuthority(a.name.clone()));
            }
            check_url(&a.url)?;
        }
        let need = usize::from(log.genesis.k_tsa());
        if authorities.len() < need {
            return Err(ConfigError::TooFewAuthorities {
                have: authorities.len(),
                need,
            });
        }
        // The URLs are kept verbatim (a trailing `/` may matter to an authority's server).
        let ordered = listed
            .iter()
            .filter_map(|t| authorities.iter().find(|a| a.name == t.name).cloned())
            .collect();
        Ok(Self {
            log,
            authorities: ordered,
            seal_token,
            options,
        })
    }

    /// The log.
    #[must_use]
    pub fn log(&self) -> &LogConfig {
        &self.log
    }

    /// The authorities, in the genesis's order.
    #[must_use]
    pub fn authorities(&self) -> &[AuthorityEndpoint] {
        &self.authorities
    }

    /// The options.
    #[must_use]
    pub fn options(&self) -> &Options {
        &self.options
    }

    pub(crate) fn seal_token(&self) -> &SecretToken {
        &self.seal_token
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_strict() {
        assert!(check_url("https://log.example/prefix/").is_ok());
        assert_eq!(
            check_url("https://log.example/prefix/").unwrap().2,
            "https://log.example/prefix"
        );
        assert_eq!(check_url("http://[::1]:8803").unwrap().1, "[::1]");
        assert_eq!(check_url("http://localhost:8803/").unwrap().1, "localhost");
        assert_eq!(check_url("http://[::1]").unwrap().1, "[::1]");
        assert_eq!(
            check_url("https://log.example:443/x").unwrap().1,
            "log.example"
        );
        assert_eq!(check_url("http://127.0.0.1:65535").unwrap().1, "127.0.0.1");
        for bad in [
            "ftp://x",
            "https://",
            "https:///path",
            "https://a b",
            "https://u@host",
            "https://host/?q",
            "https://host/#f",
            "https://hö.st",
            "log.example",
            // Malformed authority tails (n2).
            "http://[::1]garbage",
            "http://[::1]:",
            "http://[::1]:notaport",
            "http://[::1",
            "http://[]:80",
            "http://[::1%25lo0]",
            "http://localhost:notaport",
            "http://localhost:",
            "http://localhost:65536",
            "http://localhost:123456",
            "http://localhost:80:80",
            "http://:80",
            "http://local_host",
            "http://localhost\\x",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
        assert!(is_loopback("127.0.0.1") && is_loopback("[::1]") && !is_loopback("10.0.0.1"));
    }

    #[test]
    fn secret_tokens_are_redacted_and_header_safe() {
        let t = SecretToken::new("s3cr3t".into()).unwrap();
        assert_eq!(format!("{t:?}"), "SecretToken(<redacted>)");
        assert!(SecretToken::new(String::new()).is_err());
        assert!(SecretToken::new("a b".into()).is_err());
        assert!(SecretToken::new("a\nb".into()).is_err());
        assert_eq!(t.clone(), t);
        assert_eq!(t.expose(), "s3cr3t");
    }

    #[test]
    fn options_are_bounded() {
        assert!(Options::default().check().is_ok());
        for o in [
            Options {
                poll_attempts: 0,
                ..Options::default()
            },
            Options {
                max_entry_size: MAX_ENTRY_LEN + 1,
                ..Options::default()
            },
            Options {
                tsa_timeout_ms: 0,
                ..Options::default()
            },
            Options {
                tile_concurrency: 0,
                ..Options::default()
            },
        ] {
            assert!(o.check().is_err());
        }
    }
}
