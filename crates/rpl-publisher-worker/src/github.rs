//! [`GitHubMirror`]: the checkpoint mirror (`rpl_publisher::Mirror`) as a branch of a GitHub
//! repository, written through the REST API's Git Data endpoints.
//!
//! # Layout
//!
//! The branch's tree holds the mirror format of `rpl-publisher`'s `DirMirror`, version 1:
//!
//! ```text
//! checkpoints/<size>   one signed checkpoint note per mirrored checkpoint, immutable
//! checkpoint           the head copy: byte-identical to the largest entry
//! ```
//!
//! `<size>` is the tree size zero-padded to 20 decimal digits, and each file is the note exactly
//! as the log served it. The branch must exist before the first run, with at least one commit
//! (a `README`, say). From the Worker's first run on, no commit may touch anything but those
//! paths (below).
//!
//! # Atomic publish, and the ref as the compare-and-swap
//!
//! Every write is **one commit**: a blob with the note, a tree made with `base_tree` (the tree
//! of the commit read) that adds `checkpoints/<size>` (when new) and points `checkpoint` at the
//! same blob, a commit whose only parent is the commit read, and then `PATCH
//! /git/refs/heads/<branch>` with `force: false`. The entry and the head copy therefore change
//! together or not at all, and nothing else in the tree changes: nothing is ever deleted or
//! rewritten.
//!
//! The ref update is the compare-and-swap. Every check ([`check_update`], the head copy, an
//! existing entry at the new size) is made against the head as of the exact commit the new
//! commit is built on. `force: false` accepts the update only if the branch's current commit is
//! an ancestor of the new one, whose only ancestors are the commit read and its ancestors. So
//! if the branch moved forward since it was read, the update fails (`409` or `422`) and the
//! publish is refused with [`MirrorRefusal::HeadMoved`]; it never lands on a head it wasn't
//! checked against. (The one case `force: false` can't tell apart, the branch moved **back** to
//! an ancestor of the commit read, needs a force-push, which the branch protection forbids; and
//! even then the update only restores the commits it was built on, never a fork.) A failed or
//! unanswered ref update whose outcome is unknown is a retryable [`GitHubError`]: the next run
//! reads the branch again.
//!
//! # The head: a verified commit, and the history proven from it
//!
//! The contract's head is the **largest entry**, as in `DirMirror`. Listing `checkpoints/` to
//! find it costs one entry per mirrored checkpoint (and GitHub truncates a large listing), so a
//! run never lists. Instead the Worker keeps the mirror's **verified commit**
//! (`rpl_publisher::worker_state::MirrorTip`, authenticated in its state bucket): a commit at
//! which the head copy is known to be the largest entry, and that entry's size. Each run starts
//! with [`GitHubMirror::verify_tip`], which proves the branch's history from that commit to the
//! tip, at a cost bounded by the number of new commits, not by the mirror's size:
//!
//! - a **linear first-parent walk** back from the tip to the verified commit, at most
//!   [`MAX_CATCHUP_COMMITS`] commits; a merge commit, a root reached without meeting the verified
//!   commit, or a longer chain is a [`GitHubError::History`] (the Worker's safety latch);
//! - each commit on the way is read with `GET /commits/{sha}` and its changed files checked
//!   against a **strict allowlist**: at most one `checkpoints/<20-digit size>`, `added` (no
//!   rename), of a size above every entry so far (the verified head's size, then each added
//!   one); and `checkpoint`, `added` or `modified`. Anything else (a deletion, a modified entry, a
//!   rename, any other path, or no change at all) is a `History` error, as is a file list that
//!   may be partial (a `Link` with relation `next`, [`MAX_COMMIT_FILES`] files or more, or none)
//!   or a commit too large to be one the publisher wrote. `/compare` is never used (it truncates
//!   its file list silently and shows only the net diff);
//! - **every entry a walked commit adds** is then read where it was added and must be a regular
//!   file holding a note that opens under the genesis policy (a log signature) as a checkpoint of
//!   the size its path names: junk, an unsigned or foreign-signed note, a note of another size,
//!   an oversize file or a symlink at any size, intermediate or largest, is a
//!   [`GitHubError::Corrupt`]. Each costs one request, except the largest, whose bytes the tip's
//!   check reuses (no later commit can have touched it), so a one-commit catch-up costs nothing
//!   extra. What a writer without the log's key can still plant is a genuine log-signed
//!   checkpoint that was never sealed (from `GET /checkpoint`); `rpl-publisher check-mirror`
//!   reports that (`MirroredWithoutSeal`), SPEC §7.3's residual;
//! - at the tip, with `max` the largest entry so tracked, `checkpoint` and `checkpoints/<max>`
//!   must both be regular files and byte-identical, and the entry must open under the genesis
//!   policy as a checkpoint of `max` (with no entries, `checkpoint` must be absent): a copy that
//!   isn't the largest entry is refused ([`MirrorRefusal::ForeignHeadCopy`]), and a missing
//!   largest entry or copy is a `History` error.
//!
//! Then the tip is the verified commit: every later read in the run checks that the branch is
//! still there ([`GitHubError::TipMoved`] otherwise: the next run verifies the new tip), and a
//! commit this mirror makes from it is verified by construction. Because every commit since the
//! verified one only adds entries above the largest and repoints the copy, nothing mirrored has
//! been deleted or rewritten, no entry above the head is hidden, and the head copy is the
//! largest entry: the contract's head, literally.
//!
//! With **no verified commit** (the first run), the mirror must be empty: the tip's root tree
//! (one listing of a few items, never `checkpoints/`) has neither `checkpoint` nor
//! `checkpoints`, and that commit becomes the verified one, so commits pushed before the first
//! seal are checked too. A mirror that isn't empty, with no verified commit, is
//! [`GitHubError::NotBootstrapped`]: the operator runs `rpl-publisher bootstrap-worker-state` on a
//! clone (the whole `check-mirror`) and uploads its objects.
//!
//! **Operator recovery.** A forbidden commit stays between the verified commit and every later
//! tip, so reverting it doesn't clear the latch: after deleting `stopped`, the next run latches
//! again. The operator checks the mirror on a clone (`rpl-publisher check-mirror`), then runs
//! `bootstrap-worker-state` to move the verified commit past it.
//!
//! [`Mirror::history`] (audits only) lists `checkpoints/` with the trees API and fails closed on
//! a truncated listing; audit a large mirror from a clone.
//!
//! A file read through the contents API whose answer isn't JSON (a truncated body, a proxy's
//! page sent with `200`) is [`GitHubError::Malformed`], a fault to retry; only a well-formed
//! answer that isn't a regular file at that path (a directory's array, a symlink, a submodule)
//! is evidence.
//!
//! # The head copy
//!
//! After [`GitHubMirror::verify_tip`] the copy is the largest entry, and a commit of this mirror
//! keeps it so: [`Mirror::repair_head`] has nothing to do. A copy that is byte-identical to no
//! entry, or present with no entries, is never overwritten: every write refuses it
//! ([`MirrorRefusal::ForeignHeadCopy`], a safety alarm). An oversize copy (above a note's length)
//! is one too, judged from its size in the tree without reading it.
//!
//! # The token
//!
//! The token is sent only as `Authorization: Bearer`, only to the configured API base (every URL
//! is the base and a fixed path), never in a URL, and it is wiped from memory on drop. Every
//! string from outside (a transport error, GitHub's `message`) has the token replaced by
//! `<redacted>` before it is kept in an error; no error carries a header.

use core::{cell::RefCell, fmt};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use rpl_publisher::{
    HeadUpdate, HttpError, HttpResponse, MAX_CHECKPOINT_NOTE_LEN, Mirror, MirrorRefusal,
    mirror::{check_update, note_checkpoint},
    worker_state::{MirrorTip, is_object_name},
};
use rpl_tlog::WitnessPolicy;
use serde::Deserialize;
use serde_json::json;
use thiserror::Error;
use zeroize::Zeroizing;

/// The head copy's path.
pub const HEAD_FILE: &str = "checkpoint";

/// The entries' directory.
pub const ENTRIES_DIR: &str = "checkpoints";

/// The most commits [`GitHubMirror::verify_tip`] walks back from the tip to the verified commit
/// (each costs one request). The Worker makes at most one commit per run and saves the new
/// verified commit after it, so a healthy run walks 0 or 1; 32 covers about five hours of runs
/// whose saves failed (each such run counts as a failure, and pages after
/// `alert_after_failures`). A longer chain is a safety stop; bootstrap moves the verified commit.
pub const MAX_CATCHUP_COMMITS: usize = 32;

/// GitHub's page size for a commit's files: a list this long may be partial (fail closed).
pub const MAX_COMMIT_FILES: usize = 300;

/// The largest JSON answer to a request about one object (a ref, a commit, a created object).
const MAX_SMALL_RESPONSE: usize = 64 << 10;

/// The largest JSON answer carrying one note (base64, with GitHub's line breaks, and metadata).
const MAX_NOTE_RESPONSE: usize = MAX_CHECKPOINT_NOTE_LEN / 3 * 4 + (64 << 10);

/// The largest `GET /commits/{sha}` answer: a publisher's commit changes two files of at most a
/// note each and the answer quotes their diff (the old and the new copy, the new entry), so a
/// larger answer isn't a commit the publisher wrote.
const MAX_COMMIT_RESPONSE: usize = 8 << 20;

/// The largest tree listing read: GitHub truncates a listing at 7 MB.
const MAX_TREE_RESPONSE: usize = 8 << 20;

/// The path of the entry for `size`.
#[must_use]
pub fn entry_path(size: u64) -> String {
    format!("{ENTRIES_DIR}/{size:020}")
}

/// The size an entry's path names, if it is in `checkpoints/` and exactly 20 decimal digits.
fn entry_size(path: &str) -> Option<u64> {
    path.strip_prefix(ENTRIES_DIR)?
        .strip_prefix('/')
        .filter(|n| n.len() == 20 && n.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()
}

/// An HTTP method the mirror uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PATCH`.
    Patch,
}

impl Method {
    /// The method's name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Patch => "PATCH",
        }
    }
}

/// HTTP as the mirror uses it, with the same obligations as `rpl_publisher::Http`: never read
/// more than `max_len` body bytes, never follow a redirect (a `3xx` is returned as is, so the
/// token never travels to another origin), send the headers verbatim and never log them, and
/// time out (a backstop). The response's headers must be returned (the mirror reads `Link`).
#[allow(async_fn_in_trait)]
pub trait GitHubHttp {
    /// Sends `method url` with `headers` and, if any, `body`.
    ///
    /// # Errors
    ///
    /// [`HttpError`].
    async fn send(
        &self,
        method: Method,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        max_len: usize,
    ) -> Result<HttpResponse, HttpError>;
}

/// The mirror's push token: a fine-grained token with `contents: write` on the mirror repository
/// only. Its `Debug` output is redacted, it has no `Display`, and its buffer is wiped on drop.
pub struct GitHubToken(Zeroizing<String>);

impl GitHubToken {
    /// Wraps a token: non-empty visible ASCII (it's sent in a header).
    ///
    /// # Errors
    ///
    /// A message (never containing the token) if it is empty or not visible ASCII.
    pub fn new(token: String) -> Result<Self, String> {
        let token = Zeroizing::new(token);
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("the GitHub token is empty or not a valid header value".into());
        }
        Ok(Self(token))
    }
}

impl fmt::Debug for GitHubToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GitHubToken(<redacted>)")
    }
}

/// The mirror's repository and branch (validated by the Worker's config).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repo {
    /// The REST API base, without a trailing `/`.
    pub api_base: String,
    /// The repository's owner.
    pub owner: String,
    /// The repository's name.
    pub repo: String,
    /// The mirror branch.
    pub branch: String,
}

/// Why a [`GitHubMirror`] operation failed. No variant carries the token or a header.
/// [`GitHubError::is_safety`] says which are evidence (the Worker's safety latch).
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum GitHubError {
    /// A request failed before a complete response arrived.
    #[error("{what}: {error}")]
    Http {
        /// The request.
        what: String,
        /// Why (redacted).
        error: HttpError,
    },
    /// GitHub answered with an unexpected status.
    #[error("{what}: http status {status}{}", if .message.is_empty() { String::new() } else { format!(": {}", .message) })]
    Status {
        /// The request.
        what: String,
        /// The status.
        status: u16,
        /// GitHub's message (its first line, at most 200 characters, redacted).
        message: String,
    },
    /// GitHub's answer doesn't parse, or isn't what was asked for.
    #[error("{what}: malformed response: {reason}")]
    Malformed {
        /// The request.
        what: String,
        /// What is wrong.
        reason: String,
    },
    /// A tree listing was truncated by GitHub: the mirror can't be listed through the API (fail
    /// closed; audit from a clone with `rpl-publisher check-mirror` instead).
    #[error("{what}: the listing is truncated: refusing to read a partial mirror")]
    Truncated {
        /// The listing.
        what: String,
    },
    /// The branch's tree isn't a well-formed mirror (a safety stop).
    #[error("corrupt mirror: {0}")]
    Corrupt(String),
    /// The branch's history since the verified commit isn't one the publisher could have
    /// written: a deletion, a modified or renamed entry, an entry not above the head, another
    /// path, a merge, a chain too long, a missing ancestor, a file list that may be partial, or
    /// a missing entry or copy at the tip (a safety stop; see the [module
    /// documentation](self)).
    #[error("the mirror's history since the verified commit {verified}: {why}")]
    History {
        /// The verified commit.
        verified: String,
        /// What is wrong.
        why: String,
    },
    /// No verified commit, and the mirror isn't empty: the operator bootstraps the Worker's
    /// state (a safety stop).
    #[error(
        "the mirror isn't empty and no verified commit is saved: check the mirror on a clone and \
         run `rpl-publisher bootstrap-worker-state`"
    )]
    NotBootstrapped,
    /// The branch moved during the run, after [`GitHubMirror::verify_tip`]: the next run
    /// verifies the new tip.
    #[error("the branch moved during the run (verified {verified}, now {now})")]
    TipMoved {
        /// The verified tip.
        verified: String,
        /// The branch's commit now.
        now: String,
    },
    /// The mirror was read before [`GitHubMirror::verify_tip`] (a bug in the caller).
    #[error("the mirror's tip wasn't verified before use")]
    NotVerified,
    /// The update was refused.
    #[error("refused: {0}")]
    Refused(#[from] MirrorRefusal),
    /// The ref update's outcome is unknown (no answer, or an answer naming another commit): the
    /// next run reads the branch again.
    #[error("updating the branch: outcome unknown: {0}")]
    RefUpdateUnknown(String),
}

impl GitHubError {
    /// Whether this is evidence against the mirror, not a fault: a corrupt tree, a history the
    /// publisher couldn't have written, a non-empty mirror with no verified commit, or a head
    /// copy no publish wrote. The Worker latches on these.
    #[must_use]
    pub fn is_safety(&self) -> bool {
        matches!(
            self,
            Self::Corrupt(_)
                | Self::History { .. }
                | Self::NotBootstrapped
                | Self::Refused(MirrorRefusal::ForeignHeadCopy { .. })
        )
    }
}

/// The head copy, classified against the largest entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Copy {
    /// No `checkpoint` file.
    Missing,
    /// Byte-identical to the entry of this size.
    Entry(u64),
    /// Not the largest entry (or present with no entries, or oversize): its length.
    Foreign(usize),
}

/// The mirror at one commit.
#[derive(Clone, Debug)]
struct Snapshot {
    /// The commit.
    commit: String,
    /// The largest entry's size and note (`None`: no entries).
    head: Option<(u64, Vec<u8>)>,
    /// The head copy.
    copy: Copy,
}

#[derive(Deserialize)]
struct ObjectRef {
    sha: String,
}

#[derive(Deserialize)]
struct RefResponse {
    object: ObjectRef,
}

#[derive(Deserialize)]
struct CommitResponse {
    tree: ObjectRef,
}

#[derive(Deserialize)]
struct TreeItem {
    path: String,
    mode: String,
    #[serde(rename = "type")]
    kind: String,
    sha: String,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Deserialize)]
struct TreeResponse {
    tree: Vec<TreeItem>,
    truncated: bool,
}

#[derive(Deserialize)]
struct ContentResponse {
    #[serde(rename = "type")]
    kind: String,
    path: String,
    size: u64,
    #[serde(default)]
    encoding: Option<String>,
    #[serde(default)]
    content: Option<String>,
}

#[derive(Deserialize)]
struct BlobResponse {
    size: u64,
    encoding: String,
    content: String,
}

#[derive(Deserialize)]
struct Created {
    sha: String,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct CommitFile {
    filename: String,
    status: String,
    #[serde(default)]
    previous_filename: Option<String>,
}

/// `GET /commits/{sha}` (the REST commits API: the parents and the changed files).
#[derive(Deserialize)]
struct RestCommit {
    sha: String,
    parents: Vec<ObjectRef>,
    #[serde(default)]
    files: Option<Vec<CommitFile>>,
}

/// Whether a `Link` header (RFC 8288) has a link with relation type `next`: the `rel`
/// parameter's name and value compared case-insensitively, the value quoted or not, and one of
/// its space-separated types.
fn has_next_link(header: &str) -> bool {
    header.split(',').any(|link| {
        link.split(';').skip(1).any(|param| {
            let Some((name, value)) = param.split_once('=') else {
                return false;
            };
            name.trim().eq_ignore_ascii_case("rel")
                && value
                    .trim()
                    .trim_matches('"')
                    .split_ascii_whitespace()
                    .any(|t| t.eq_ignore_ascii_case("next"))
        })
    })
}

/// Base64 with GitHub's line breaks.
fn decode_base64(content: &str) -> Option<Vec<u8>> {
    let compact: String = content
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    BASE64_STANDARD.decode(compact).ok()
}

/// A file read from the mirror.
enum File {
    /// Absent.
    Missing,
    /// Its bytes (at most a note's length).
    Bytes(Vec<u8>),
    /// Longer than any note (its length, or a lower bound).
    Oversize(u64),
}

/// The length of an oversize file, as a `usize` (saturating).
fn len_of(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// One commit of the walk: its name and changed files.
type Walked = (String, Vec<CommitFile>);

/// Checks one commit's changed files against the allowlist, with `max` the largest entry
/// before it; returns the largest entry after it.
fn check_files(
    commit: &str,
    files: &[CommitFile],
    mut max: Option<u64>,
    verified: &str,
) -> Result<Option<u64>, GitHubError> {
    let history = |why: String| GitHubError::History {
        verified: verified.to_owned(),
        why: format!("commit {commit}: {why}"),
    };
    // The publisher never writes a commit that changes nothing.
    if files.is_empty() {
        return Err(history("it changes nothing".into()));
    }
    let mut added = false;
    for f in files {
        let name: String = f.filename.chars().take(80).collect();
        if f.previous_filename.is_some() {
            return Err(history(format!("{name:?} was renamed")));
        }
        if f.filename == HEAD_FILE {
            if f.status != "added" && f.status != "modified" {
                return Err(history(format!("{HEAD_FILE} is {}", f.status)));
            }
            continue;
        }
        let Some(size) = entry_size(&f.filename) else {
            return Err(history(format!(
                "{name:?} ({}) is not a mirror path",
                f.status
            )));
        };
        if f.status != "added" {
            return Err(history(format!("the entry {name} is {}", f.status)));
        }
        if added {
            return Err(history("more than one entry added".into()));
        }
        if let Some(m) = max.filter(|m| size <= *m) {
            return Err(history(format!(
                "the entry {name} isn't above the largest one ({m})"
            )));
        }
        added = true;
        max = Some(size);
    }
    Ok(max)
}

/// A checkpoint mirror on a GitHub branch. See the [module documentation](self).
pub struct GitHubMirror<T> {
    http: T,
    repo: Repo,
    token: GitHubToken,
    /// `Bearer <token>`, built once.
    authorization: Zeroizing<String>,
    /// The verified tip ([`GitHubMirror::verify_tip`]), moved on by this mirror's own commits.
    verified: RefCell<Option<Snapshot>>,
    /// The first safety-class error any operation returned (the Worker latches on it, even when
    /// the core reports it as a mirror fault).
    safety: RefCell<Option<String>>,
}

impl<T> fmt::Debug for GitHubMirror<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubMirror")
            .field("repo", &self.repo)
            .field("token", &self.token)
            .field(
                "verified",
                &self.verified.borrow().as_ref().map(|s| s.commit.clone()),
            )
            .finish_non_exhaustive()
    }
}

impl<T: GitHubHttp> GitHubMirror<T> {
    /// The mirror on `repo`'s branch, through `http`, pushing with `token`. Call
    /// [`GitHubMirror::verify_tip`] before anything else.
    #[must_use]
    pub fn new(http: T, repo: Repo, token: GitHubToken) -> Self {
        let authorization = Zeroizing::new(format!("Bearer {}", token.0.as_str()));
        Self {
            http,
            repo,
            token,
            authorization,
            verified: RefCell::new(None),
            safety: RefCell::new(None),
        }
    }

    /// The repository.
    #[must_use]
    pub fn repo(&self) -> &Repo {
        &self.repo
    }

    /// The verified commit to save for the next run: the tip [`GitHubMirror::verify_tip`]
    /// verified, or the last commit this mirror made on it.
    #[must_use]
    pub fn verified_tip(&self) -> Option<MirrorTip> {
        self.verified.borrow().as_ref().map(|s| MirrorTip {
            commit: s.commit.clone(),
            head_size: s.head.as_ref().map(|(n, _)| *n),
        })
    }

    /// The first safety-class error ([`GitHubError::is_safety`]) any operation of this mirror
    /// returned, if any.
    #[must_use]
    pub fn safety_fault(&self) -> Option<String> {
        self.safety.borrow().clone()
    }

    /// Records `e` if it is safety-class, and passes it on.
    fn note(&self, e: GitHubError) -> GitHubError {
        if e.is_safety() && self.safety.borrow().is_none() {
            *self.safety.borrow_mut() = Some(e.to_string());
        }
        e
    }

    /// `s` with the token replaced.
    fn redact(&self, s: &str) -> String {
        s.replace(self.token.0.as_str(), "<redacted>")
    }

    fn redact_http(&self, e: HttpError) -> HttpError {
        match e {
            HttpError::Transport(s) => HttpError::Transport(self.redact(&s)),
            other => other,
        }
    }

    /// `method /repos/<owner>/<repo>/<path>`, with the API headers and the token.
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        max_len: usize,
    ) -> Result<HttpResponse, GitHubError> {
        let url = format!(
            "{}/repos/{}/{}/{path}",
            self.repo.api_base, self.repo.owner, self.repo.repo
        );
        let what = format!("{} {path}", method.as_str());
        let body = body.map(serde_json::Value::to_string);
        let mut headers = vec![
            ("accept", "application/vnd.github+json"),
            ("authorization", self.authorization.as_str()),
            (
                "user-agent",
                concat!("rpl-publisher-worker/", env!("CARGO_PKG_VERSION")),
            ),
            ("x-github-api-version", "2022-11-28"),
        ];
        if body.is_some() {
            headers.push(("content-type", "application/json"));
        }
        self.http
            .send(
                method,
                &url,
                &headers,
                body.as_deref().map(str::as_bytes),
                max_len,
            )
            .await
            .map_err(|e| GitHubError::Http {
                what,
                error: self.redact_http(e),
            })
    }

    /// The error for an unexpected status, with GitHub's message (its first line, 200
    /// characters, redacted).
    fn status_error(&self, what: String, resp: &HttpResponse) -> GitHubError {
        let message = serde_json::from_slice::<ErrorBody>(&resp.body)
            .ok()
            .and_then(|b| b.message)
            .unwrap_or_default();
        let first: String = message
            .lines()
            .next()
            .unwrap_or_default()
            .chars()
            .take(200)
            .collect();
        GitHubError::Status {
            what,
            status: resp.status,
            message: self.redact(&first),
        }
    }

    fn parse<R: for<'de> Deserialize<'de>>(
        &self,
        what: &str,
        resp: &HttpResponse,
    ) -> Result<R, GitHubError> {
        serde_json::from_slice(&resp.body).map_err(|e| GitHubError::Malformed {
            what: what.to_owned(),
            reason: self.redact(&e.to_string()),
        })
    }

    /// `method path`, expecting `ok`, parsed as `R`.
    async fn json<R: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
        ok: u16,
        max_len: usize,
    ) -> Result<R, GitHubError> {
        let resp = self.call(method, path, body, max_len).await?;
        let what = format!("{} {path}", method.as_str());
        if resp.status != ok {
            return Err(self.status_error(what, &resp));
        }
        self.parse(&what, &resp)
    }

    fn malformed(what: &str, reason: &str) -> GitHubError {
        GitHubError::Malformed {
            what: what.to_owned(),
            reason: reason.to_owned(),
        }
    }

    /// An object name from a response, checked.
    fn object_name(what: &str, sha: String) -> Result<String, GitHubError> {
        if is_object_name(&sha) {
            Ok(sha)
        } else {
            Err(Self::malformed(what, "not a Git object name"))
        }
    }

    /// The branch's current commit.
    async fn read_ref(&self) -> Result<String, GitHubError> {
        let path = format!("git/ref/heads/{}", self.repo.branch);
        let r: RefResponse = self
            .json(Method::Get, &path, None, 200, MAX_SMALL_RESPONSE)
            .await?;
        Self::object_name(&path, r.object.sha)
    }

    /// The tree of `commit`.
    async fn commit_tree(&self, commit: &str) -> Result<String, GitHubError> {
        let path = format!("git/commits/{commit}");
        let c: CommitResponse = self
            .json(Method::Get, &path, None, 200, MAX_SMALL_RESPONSE)
            .await?;
        Self::object_name(&path, c.tree.sha)
    }

    /// The items of tree `sha` (not recursive), failing closed on a truncated listing.
    async fn list_tree(&self, sha: &str) -> Result<Vec<TreeItem>, GitHubError> {
        let path = format!("git/trees/{sha}");
        let t: TreeResponse = self
            .json(Method::Get, &path, None, 200, MAX_TREE_RESPONSE)
            .await?;
        if t.truncated {
            return Err(GitHubError::Truncated { what: path });
        }
        for item in &t.tree {
            if !is_object_name(&item.sha) {
                return Err(Self::malformed(&path, "not a Git object name"));
            }
        }
        Ok(t.tree)
    }

    /// Blob `sha`'s bytes, if at most a note's length.
    async fn read_blob(&self, sha: &str) -> Result<File, GitHubError> {
        let path = format!("git/blobs/{sha}");
        let b: BlobResponse = match self
            .json(Method::Get, &path, None, 200, MAX_NOTE_RESPONSE)
            .await
        {
            Ok(b) => b,
            // An answer over the cap is a blob longer than any note.
            Err(GitHubError::Http {
                error: HttpError::TooLarge { .. },
                ..
            }) => return Ok(File::Oversize(MAX_CHECKPOINT_NOTE_LEN as u64 + 1)),
            Err(e) => return Err(e),
        };
        if b.size > MAX_CHECKPOINT_NOTE_LEN as u64 {
            return Ok(File::Oversize(b.size));
        }
        if b.encoding != "base64" {
            return Err(Self::malformed(&path, "not base64"));
        }
        match decode_base64(&b.content) {
            Some(bytes) if bytes.len() as u64 == b.size => Ok(File::Bytes(bytes)),
            _ => Err(Self::malformed(&path, "content doesn't decode to its size")),
        }
    }

    /// The regular file at `file` in `commit`, through the contents API: [`File::Missing`] if
    /// absent, [`File::Oversize`] if longer than a note (GitHub answers `403` `too_large` past
    /// 1 MB). Anything but a regular file at exactly that path (a directory, a submodule, or a
    /// symlink, whose target the API serves under the target's path) is corruption.
    async fn read_path(&self, commit: &str, file: &str) -> Result<File, GitHubError> {
        let path = format!("contents/{file}?ref={commit}");
        let resp = match self.call(Method::Get, &path, None, MAX_NOTE_RESPONSE).await {
            Ok(r) => r,
            Err(GitHubError::Http {
                error: HttpError::TooLarge { .. },
                ..
            }) => return Ok(File::Oversize(MAX_CHECKPOINT_NOTE_LEN as u64 + 1)),
            Err(e) => return Err(e),
        };
        let what = format!("GET {path}");
        match resp.status {
            404 => return Ok(File::Missing),
            200 => {}
            403 if String::from_utf8_lossy(&resp.body).contains("too_large") => {
                return Ok(File::Oversize(MAX_CHECKPOINT_NOTE_LEN as u64 + 1));
            }
            _ => return Err(self.status_error(what, &resp)),
        }
        let not_a_file = || GitHubError::Corrupt(format!("{file} is not a regular file"));
        // A body that isn't JSON (truncated, or a proxy's error page sent with `200`) is a fault
        // to retry; only a well-formed answer that isn't a file is evidence. A directory is a
        // JSON array.
        let value: serde_json::Value = serde_json::from_slice(&resp.body)
            .map_err(|e| Self::malformed(&what, &self.redact(&format!("invalid JSON ({e})"))))?;
        if value.is_array() {
            return Err(not_a_file());
        }
        let c: ContentResponse = serde_json::from_value(value)
            .map_err(|e| Self::malformed(&what, &self.redact(&e.to_string())))?;
        if c.kind != "file" || c.path != file {
            return Err(not_a_file());
        }
        if c.size > MAX_CHECKPOINT_NOTE_LEN as u64 {
            return Ok(File::Oversize(c.size));
        }
        if c.encoding.as_deref() != Some("base64") {
            return Err(Self::malformed(&what, "not base64"));
        }
        match c.content.as_deref().and_then(decode_base64) {
            Some(bytes) if bytes.len() as u64 == c.size => Ok(File::Bytes(bytes)),
            _ => Err(Self::malformed(&what, "content doesn't decode to its size")),
        }
    }

    /// The parents and the changed files of `commit` (`GET /commits/{sha}`), failing closed on a
    /// list that may be partial.
    async fn commit_files(
        &self,
        commit: &str,
        verified: &str,
    ) -> Result<(Vec<String>, Vec<CommitFile>), GitHubError> {
        let history = |why: String| GitHubError::History {
            verified: verified.to_owned(),
            why,
        };
        let path = format!("commits/{commit}");
        let what = format!("GET {path}");
        let resp = match self
            .call(Method::Get, &path, None, MAX_COMMIT_RESPONSE)
            .await
        {
            Ok(r) => r,
            Err(GitHubError::Http {
                error: HttpError::TooLarge { .. },
                ..
            }) => {
                return Err(history(format!(
                    "commit {commit} is larger than any the publisher writes"
                )));
            }
            Err(e) => return Err(e),
        };
        if resp.status != 200 {
            return Err(self.status_error(what, &resp));
        }
        if resp.header("link").is_some_and(has_next_link) {
            return Err(history(format!("commit {commit}'s file list is paginated")));
        }
        let c: RestCommit = self.parse(&what, &resp)?;
        if c.sha != commit {
            return Err(Self::malformed(&what, "another commit"));
        }
        let parents = c
            .parents
            .into_iter()
            .map(|p| Self::object_name(&what, p.sha))
            .collect::<Result<Vec<_>, _>>()?;
        let Some(files) = c.files else {
            return Err(history(format!("commit {commit} has no file list")));
        };
        if files.len() >= MAX_COMMIT_FILES {
            return Err(history(format!(
                "commit {commit} changes {MAX_COMMIT_FILES} files or more (a list that may be \
                 partial)"
            )));
        }
        Ok((parents, files))
    }

    /// Proves the branch's history from `saved` (the verified commit of an earlier run, from
    /// the Worker's authenticated state; `None` on the first run) to its tip, and checks the
    /// head copy there (see the [module documentation](self)). Every entry a walked commit adds,
    /// and the largest entry at the tip, must open under `policy` (the genesis's: a log
    /// signature) as a checkpoint of the size its path names. On success the tip is the
    /// verified commit the rest of the run reads from, and the result is what to save.
    ///
    /// # Errors
    ///
    /// [`GitHubError::History`], [`GitHubError::NotBootstrapped`], [`GitHubError::Corrupt`] or
    /// [`MirrorRefusal::ForeignHeadCopy`] ([`GitHubError::is_safety`]: the Worker latches), or
    /// a request's error (retry).
    pub async fn verify_tip(
        &self,
        saved: Option<&MirrorTip>,
        policy: &WitnessPolicy,
    ) -> Result<MirrorTip, GitHubError> {
        self.verify_now(saved, policy)
            .await
            .map_err(|e| self.note(e))
    }

    async fn verify_now(
        &self,
        saved: Option<&MirrorTip>,
        policy: &WitnessPolicy,
    ) -> Result<MirrorTip, GitHubError> {
        let tip = self.read_ref().await?;
        let snap = match saved {
            None => {
                // Empty, from the root tree alone (never a listing of checkpoints/).
                let root = self.list_tree(&self.commit_tree(&tip).await?).await?;
                if root
                    .iter()
                    .any(|i| i.path == HEAD_FILE || i.path == ENTRIES_DIR)
                {
                    return Err(GitHubError::NotBootstrapped);
                }
                Snapshot {
                    commit: tip.clone(),
                    head: None,
                    copy: Copy::Missing,
                }
            }
            Some(saved) => {
                let chain = self.walk(&tip, saved).await?;
                // The allowlist first (no request), then every added entry opened, oldest first.
                let mut max = saved.head_size;
                let mut added = Vec::new();
                for (commit, files) in chain.iter().rev() {
                    let before = max;
                    max = check_files(commit, files, max, &saved.commit)?;
                    if let Some(size) = max.filter(|_| max != before) {
                        added.push((commit.as_str(), size));
                    }
                }
                let mut largest = None;
                for (commit, size) in added {
                    largest = Some((size, self.open_entry(commit, size, policy).await?));
                }
                // The walk proves no later commit touched the largest entry, so the bytes read
                // where it was added are the tip's: reused, not read again.
                self.snapshot_at(&tip, max, largest, policy).await?
            }
        };
        let max = snap.head.as_ref().map(|(n, _)| *n);
        if let Copy::Foreign(len) = snap.copy {
            return Err(MirrorRefusal::ForeignHeadCopy { len }.into());
        }
        let verified = MirrorTip {
            commit: tip,
            head_size: max,
        };
        *self.verified.borrow_mut() = Some(snap);
        Ok(verified)
    }

    /// The first-parent walk from `tip` back to `saved`: the commits on the way, newest first.
    async fn walk(&self, tip: &str, saved: &MirrorTip) -> Result<Vec<Walked>, GitHubError> {
        let verified = saved.commit.as_str();
        let history = |why: String| GitHubError::History {
            verified: verified.to_owned(),
            why,
        };
        let mut chain = Vec::new();
        let mut at = tip.to_owned();
        while at != verified {
            if chain.len() == MAX_CATCHUP_COMMITS {
                return Err(history(format!(
                    "more than {MAX_CATCHUP_COMMITS} commits since it (or it isn't an ancestor \
                     of the tip)"
                )));
            }
            let (parents, files) = self.commit_files(&at, verified).await?;
            let next = match parents.as_slice() {
                [parent] => parent.clone(),
                [] => {
                    return Err(history(format!(
                        "the root commit {at} was reached: it isn't an ancestor of the tip"
                    )));
                }
                _ => return Err(history(format!("commit {at} is a merge"))),
            };
            chain.push((at, files));
            at = next;
        }
        Ok(chain)
    }

    /// The entry `checkpoints/<size>` at `commit`, where the walk saw it added: a regular file
    /// holding a note that opens under `policy` (the genesis's) as a checkpoint of `size`.
    /// Anything else (absent, oversize, a symlink or anything but a regular file, junk, a note
    /// without the log's signature, another size) is corruption.
    async fn open_entry(
        &self,
        commit: &str,
        size: u64,
        policy: &WitnessPolicy,
    ) -> Result<Vec<u8>, GitHubError> {
        let path = entry_path(size);
        let corrupt = |why: &str| {
            GitHubError::Corrupt(format!(
                "{path} (added in {commit}) doesn't hold a checkpoint of size {size}: {why}"
            ))
        };
        let bytes = match self.read_path(commit, &path).await? {
            File::Bytes(b) => b,
            File::Missing => return Err(corrupt("absent")),
            File::Oversize(_) => return Err(corrupt("longer than any note")),
        };
        match policy.open(&bytes) {
            Ok(cp) if cp.checkpoint().size == size => Ok(bytes),
            Ok(cp) => Err(corrupt(&format!("its size is {}", cp.checkpoint().size))),
            Err(e) => Err(corrupt(&format!(
                "it doesn't open under the genesis policy ({e})"
            ))),
        }
    }

    /// The mirror at `commit`, whose largest entry is `max` (proven by the walk): the head copy
    /// from the root tree (an oversize one judged by its size, unread), compared byte for byte
    /// with `checkpoints/<max>`, which must open under `policy` as a checkpoint of `max`. If the
    /// walk added and opened that entry, `largest` holds it and it isn't read again.
    async fn snapshot_at(
        &self,
        commit: &str,
        max: Option<u64>,
        largest: Option<(u64, Vec<u8>)>,
        policy: &WitnessPolicy,
    ) -> Result<Snapshot, GitHubError> {
        let root = self.list_tree(&self.commit_tree(commit).await?).await?;
        let copy_file = match root.iter().find(|i| i.path == HEAD_FILE) {
            None => File::Missing,
            Some(item) if item.kind != "blob" || item.mode != "100644" => {
                return Err(GitHubError::Corrupt(format!(
                    "{HEAD_FILE} is not a regular file"
                )));
            }
            Some(item) => match item.size {
                Some(n) if n > MAX_CHECKPOINT_NOTE_LEN as u64 => File::Oversize(n),
                _ => self.read_blob(&item.sha).await?,
            },
        };
        let Some(size) = max else {
            let copy = match copy_file {
                File::Missing => Copy::Missing,
                File::Bytes(b) => Copy::Foreign(b.len()),
                File::Oversize(n) => Copy::Foreign(len_of(n)),
            };
            return Ok(Snapshot {
                commit: commit.to_owned(),
                head: None,
                copy,
            });
        };
        let read = match largest {
            Some((n, b)) if n == size => File::Bytes(b),
            _ => self.read_path(commit, &entry_path(size)).await?,
        };
        let entry = match read {
            File::Bytes(b) if policy.open(&b).is_ok_and(|c| c.checkpoint().size == size) => b,
            File::Missing => {
                return Err(GitHubError::History {
                    verified: commit.to_owned(),
                    why: format!(
                        "the largest entry {} is missing at the tip",
                        entry_path(size)
                    ),
                });
            }
            _ => {
                return Err(GitHubError::Corrupt(format!(
                    "{} doesn't hold a checkpoint of size {size}",
                    entry_path(size)
                )));
            }
        };
        let copy = match copy_file {
            File::Missing => {
                return Err(GitHubError::History {
                    verified: commit.to_owned(),
                    why: format!("{HEAD_FILE} is missing at the tip"),
                });
            }
            File::Bytes(b) if b == entry => Copy::Entry(size),
            File::Bytes(b) => Copy::Foreign(b.len()),
            File::Oversize(n) => Copy::Foreign(len_of(n)),
        };
        Ok(Snapshot {
            commit: commit.to_owned(),
            head: Some((size, entry)),
            copy,
        })
    }

    /// The verified snapshot, if the branch is still at it.
    async fn snapshot(&self) -> Result<Snapshot, GitHubError> {
        let Some(snap) = self.verified.borrow().clone() else {
            return Err(GitHubError::NotVerified);
        };
        let tip = self.read_ref().await?;
        if tip != snap.commit {
            return Err(GitHubError::TipMoved {
                verified: snap.commit,
                now: tip,
            });
        }
        Ok(snap)
    }

    /// One commit on `snap.commit` that points every path in `paths` at a blob of `bytes`, then
    /// the ref moved to it with `force: false`. Returns the new commit.
    async fn commit(
        &self,
        snap: &Snapshot,
        paths: &[String],
        bytes: &[u8],
        message: &str,
        expected: Option<u64>,
    ) -> Result<String, GitHubError> {
        let base_tree = self.commit_tree(&snap.commit).await?;
        let blob: Created = self
            .json(
                Method::Post,
                "git/blobs",
                Some(&json!({ "content": BASE64_STANDARD.encode(bytes), "encoding": "base64" })),
                201,
                MAX_SMALL_RESPONSE,
            )
            .await?;
        let blob = Self::object_name("POST git/blobs", blob.sha)?;
        let items: Vec<serde_json::Value> = paths
            .iter()
            .map(|p| json!({ "path": p, "mode": "100644", "type": "blob", "sha": blob }))
            .collect();
        let tree: Created = self
            .json(
                Method::Post,
                "git/trees",
                Some(&json!({ "base_tree": base_tree, "tree": items })),
                201,
                MAX_TREE_RESPONSE,
            )
            .await?;
        let tree = Self::object_name("POST git/trees", tree.sha)?;
        let commit: Created = self
            .json(
                Method::Post,
                "git/commits",
                Some(&json!({ "message": message, "tree": tree, "parents": [snap.commit] })),
                201,
                MAX_SMALL_RESPONSE,
            )
            .await?;
        let commit = Self::object_name("POST git/commits", commit.sha)?;
        let path = format!("git/refs/heads/{}", self.repo.branch);
        let what = format!("PATCH {path}");
        let resp = match self
            .call(
                Method::Patch,
                &path,
                Some(&json!({ "sha": commit, "force": false })),
                MAX_SMALL_RESPONSE,
            )
            .await
        {
            Ok(r) => r,
            // No answer: the ref may or may not have moved.
            Err(e) => return Err(GitHubError::RefUpdateUnknown(e.to_string())),
        };
        match resp.status {
            200 => {
                let moved = serde_json::from_slice::<RefResponse>(&resp.body)
                    .is_ok_and(|r| r.object.sha == commit);
                if !moved {
                    return Err(GitHubError::RefUpdateUnknown(format!(
                        "{what}: the answer doesn't name the new commit"
                    )));
                }
                Ok(commit)
            }
            // Not a fast forward, a concurrent update, or another validation failure: if the
            // branch moved, the compare-and-swap lost (GitHub documents both statuses).
            409 | 422 => {
                let now = self.read_ref().await?;
                if now == snap.commit {
                    return Err(self.status_error(what, &resp));
                }
                let found = match self.read_path(&now, HEAD_FILE).await {
                    Ok(File::Bytes(copy)) => note_checkpoint(&copy).map(|c| c.size),
                    _ => None,
                };
                Err(MirrorRefusal::HeadMoved { expected, found }.into())
            }
            _ => Err(self.status_error(what, &resp)),
        }
    }

    /// The head's checkpoint at `snap`.
    fn head_checkpoint(snap: &Snapshot) -> Result<Option<rpl_tlog::Checkpoint>, GitHubError> {
        match &snap.head {
            None => Ok(None),
            Some((_, note)) => note_checkpoint(note)
                .map(Some)
                .ok_or_else(|| GitHubError::Corrupt("the head isn't a checkpoint note".into())),
        }
    }

    async fn publish_now(&self, update: &HeadUpdate<'_>) -> Result<(), GitHubError> {
        let snap = self.snapshot().await?;
        // A head copy no publish left is evidence: refuse rather than overwrite it.
        if let Copy::Foreign(len) = snap.copy {
            return Err(MirrorRefusal::ForeignHeadCopy { len }.into());
        }
        // The compare-and-swap's check, against the head as of the commit built on.
        let current = Self::head_checkpoint(&snap)?;
        check_update(current.as_ref(), update)?;
        let size = update.checkpoint.size;
        let existing = match &snap.head {
            Some((s, note)) if *s == size => Some(note.clone()),
            // Never assumed free: read (an oversize file is a different checkpoint).
            _ => match self.read_path(&snap.commit, &entry_path(size)).await? {
                File::Missing => None,
                File::Bytes(note) => Some(note),
                File::Oversize(_) => return Err(MirrorRefusal::SizeTaken(size).into()),
            },
        };
        let (note, new_entry) = match existing {
            // The entry is immutable: keep it, even if this note's signature lines differ.
            Some(e) if note_checkpoint(&e).as_ref() == Some(update.checkpoint) => (e, false),
            Some(_) => return Err(MirrorRefusal::SizeTaken(size).into()),
            None => (update.note.to_vec(), true),
        };
        if !new_entry && snap.copy == Copy::Entry(size) {
            return Ok(());
        }
        let mut paths = Vec::with_capacity(2);
        if new_entry {
            paths.push(entry_path(size));
        }
        paths.push(HEAD_FILE.to_owned());
        let message = format!("rpl-publisher: checkpoint {size}");
        let commit = self
            .commit(
                &snap,
                &paths,
                &note,
                &message,
                update.previous.map(|c| c.size),
            )
            .await?;
        // Made from the verified commit by adding the largest entry (or keeping it) and pointing
        // the copy at it: verified by construction.
        *self.verified.borrow_mut() = Some(Snapshot {
            commit,
            head: Some((size, note)),
            copy: Copy::Entry(size),
        });
        Ok(())
    }

    async fn repair_now(&self, verified: &[u8]) -> Result<bool, GitHubError> {
        let snap = self.snapshot().await?;
        let verified_size = note_checkpoint(verified).map(|c| c.size);
        if snap.head.as_ref().map(|(_, n)| n.as_slice()) != Some(verified) {
            return Err(MirrorRefusal::HeadMoved {
                expected: verified_size,
                found: snap.head.as_ref().map(|(s, _)| *s),
            }
            .into());
        }
        match snap.copy {
            Copy::Foreign(len) => Err(MirrorRefusal::ForeignHeadCopy { len }.into()),
            // `verify_tip` refuses a tip whose copy isn't the largest entry, and every commit of
            // this mirror keeps it so: nothing to repair.
            Copy::Entry(_) | Copy::Missing => Ok(false),
        }
    }

    /// The entries (size to blob) at `commit`, listed (audits only), each a regular file.
    async fn list_entries(&self, commit: &str) -> Result<Vec<(u64, String)>, GitHubError> {
        let tree = self.commit_tree(commit).await?;
        let root = self.list_tree(&tree).await?;
        let mut sizes = Vec::new();
        if let Some(dir) = root.iter().find(|i| i.path == ENTRIES_DIR) {
            if dir.kind != "tree" {
                return Err(GitHubError::Corrupt(format!(
                    "{ENTRIES_DIR} is not a directory"
                )));
            }
            for item in self.list_tree(&dir.sha).await? {
                let size = Some(item.path.as_str())
                    .filter(|n| n.len() == 20 && n.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|n| n.parse::<u64>().ok())
                    .filter(|_| item.kind == "blob" && item.mode == "100644")
                    .ok_or_else(|| {
                        GitHubError::Corrupt(format!(
                            "unexpected {} {:?} (mode {}) in {ENTRIES_DIR}/",
                            item.kind,
                            item.path.chars().take(64).collect::<String>(),
                            item.mode.chars().take(8).collect::<String>()
                        ))
                    })?;
                sizes.push((size, item.sha));
            }
        }
        sizes.sort_unstable();
        Ok(sizes)
    }

    async fn history_now(&self) -> Result<Vec<Vec<u8>>, GitHubError> {
        let tip = self.snapshot().await?.commit;
        let sizes = self.list_entries(&tip).await?;
        let mut notes = Vec::with_capacity(sizes.len());
        for (size, sha) in &sizes {
            match self.read_blob(sha).await? {
                File::Bytes(note) if note_checkpoint(&note).is_some_and(|c| c.size == *size) => {
                    notes.push(note);
                }
                _ => {
                    return Err(GitHubError::Corrupt(format!(
                        "{} doesn't hold a checkpoint of size {size}",
                        entry_path(*size)
                    )));
                }
            }
        }
        Ok(notes)
    }

    async fn published_now(&self) -> Result<Option<Vec<u8>>, GitHubError> {
        let snap = self.snapshot().await?;
        Ok(match (snap.copy, snap.head) {
            (Copy::Missing, _) => None,
            (Copy::Entry(_), Some((_, note))) => Some(note),
            // Not what any publish wrote: bytes of the copy's length (capped just above a
            // note's) that match no entry, so the core reports a foreign copy, a safety stop
            // (`DirMirror::head_copy` reads a foreign copy the same way, capped).
            (Copy::Foreign(len), _) => Some(vec![0; len.clamp(1, MAX_CHECKPOINT_NOTE_LEN + 1)]),
            (Copy::Entry(_), None) => Some(vec![0]),
        })
    }
}

impl<T: GitHubHttp> Mirror for GitHubMirror<T> {
    type Error = GitHubError;

    async fn head(&self) -> Result<Option<Vec<u8>>, GitHubError> {
        match self.snapshot().await {
            Ok(s) => Ok(s.head.map(|(_, note)| note)),
            Err(e) => Err(self.note(e)),
        }
    }

    async fn history(&self) -> Result<Vec<Vec<u8>>, GitHubError> {
        self.history_now().await.map_err(|e| self.note(e))
    }

    async fn publish(&self, update: &HeadUpdate<'_>) -> Result<(), GitHubError> {
        self.publish_now(update).await.map_err(|e| self.note(e))
    }

    fn refusal(error: &GitHubError) -> Option<&MirrorRefusal> {
        match error {
            GitHubError::Refused(r) => Some(r),
            _ => None,
        }
    }

    async fn published_head(&self) -> Result<Option<Vec<u8>>, GitHubError> {
        self.published_now().await.map_err(|e| self.note(e))
    }

    async fn repair_head(&self, verified: &[u8]) -> Result<bool, GitHubError> {
        self.repair_now(verified).await.map_err(|e| self.note(e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(filename: &str, status: &str, previous: Option<&str>) -> CommitFile {
        CommitFile {
            filename: filename.into(),
            status: status.into(),
            previous_filename: previous.map(Into::into),
        }
    }

    /// The allowlist on statuses the fake GitHub doesn't produce (renames, copies, mode
    /// changes), and the paths it accepts.
    #[test]
    fn the_allowlist_takes_only_new_entries_above_the_head_and_the_copy() {
        let ok = [
            file(&entry_path(12), "added", None),
            file(HEAD_FILE, "modified", None),
        ];
        assert_eq!(check_files("c", &ok, Some(10), "v").unwrap(), Some(12));
        assert_eq!(
            check_files("c", &[file(HEAD_FILE, "added", None)], None, "v").unwrap(),
            None
        );
        // A commit that changes nothing: the publisher never writes one.
        assert!(matches!(
            check_files("c", &[], Some(3), "v"),
            Err(GitHubError::History { why, .. }) if why.contains("changes nothing")
        ));
        for (files, max) in [
            (vec![file(&entry_path(12), "renamed", Some("x"))], Some(10)),
            (vec![file(&entry_path(12), "copied", None)], Some(10)),
            (vec![file(&entry_path(12), "changed", None)], Some(10)),
            (vec![file(HEAD_FILE, "changed", None)], Some(10)),
            (vec![file(HEAD_FILE, "renamed", Some("y"))], Some(10)),
            (vec![file(&entry_path(10), "added", None)], Some(10)),
            (vec![file("checkpoints/12", "added", None)], Some(10)),
            (
                vec![file("checkpoints/0000000000000000001x", "added", None)],
                None,
            ),
            (
                vec![file("checkpoints/sub/00000000000000000012", "added", None)],
                None,
            ),
            (vec![file("Checkpoint", "added", None)], None),
        ] {
            assert!(
                check_files("c", &files, max, "v").is_err(),
                "{:?}",
                files.iter().map(|f| &f.filename).collect::<Vec<_>>()
            );
        }
        assert_eq!(entry_size(&entry_path(7)), Some(7));
        assert_eq!(entry_size("checkpoints/7"), None);
    }

    /// N3: `rel=next` quoted or not, in any case, among other types or links.
    #[test]
    fn a_next_link_is_found_however_it_is_written() {
        for yes in [
            "<https://x/?page=2>; rel=\"next\"",
            "<https://x/?page=2>; rel=next",
            "<https://x/?page=2>; REL=NEXT",
            "<https://x/?page=2> ; rel = \"Next\"",
            "<https://x/?page=1>; rel=\"prev\", <https://x/?page=3>; rel=\"next\"",
            "<https://x/?page=2>; title=\"t\"; rel=\"next last\"",
        ] {
            assert!(has_next_link(yes), "{yes}");
        }
        for no in [
            "",
            "<https://x/?page=1>; rel=\"prev\"",
            "<https://x/?page=1>; rel=\"last\", <https://x/?page=1>; rel=\"first\"",
            "<https://x/next>; rel=\"prev\"",
        ] {
            assert!(!has_next_link(no), "{no}");
        }
    }

    /// Answers every request with `200` and a fixed body.
    struct Canned(&'static [u8]);

    #[allow(clippy::unused_async_trait_impl)] // answers at once
    impl GitHubHttp for Canned {
        async fn send(
            &self,
            _method: Method,
            _url: &str,
            _headers: &[(&str, &str)],
            _body: Option<&[u8]>,
            _max_len: usize,
        ) -> Result<HttpResponse, HttpError> {
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: self.0.to_vec(),
            })
        }
    }

    fn canned(body: &'static [u8]) -> GitHubMirror<Canned> {
        GitHubMirror::new(
            Canned(body),
            Repo {
                api_base: "https://api.github.example".into(),
                owner: "o".into(),
                repo: "r".into(),
                branch: "main".into(),
            },
            GitHubToken::new("TEST-ONLY-token".into()).unwrap(),
        )
    }

    /// F1: a `200` whose body isn't JSON (truncated, or a proxy's page) is a fault to retry, not
    /// evidence; a directory (a JSON array) or a well-formed answer that isn't a regular file at
    /// that path is.
    #[tokio::test]
    async fn read_path_latches_only_on_a_well_formed_answer_that_isnt_a_file() {
        let commit = "ab".repeat(20);
        let file = "checkpoints/00000000000000000004";
        for body in [
            &b"{\"type\": \"file\", \"path\": \"checkp"[..],
            b"<html><body>502 Bad Gateway</body></html>",
            b"",
            // JSON, but not the contents API's answer (no `type`): malformed too.
            b"{\"message\": \"x\"}",
        ] {
            let Err(err) = canned(body).read_path(&commit, file).await else {
                panic!("{}: read", String::from_utf8_lossy(body));
            };
            assert!(
                matches!(err, GitHubError::Malformed { .. }) && !err.is_safety(),
                "{}: {err}",
                String::from_utf8_lossy(body)
            );
        }
        for body in [
            &b"[{\"type\": \"file\", \"path\": \"checkpoints/00000000000000000004/x\"}]"[..],
            b"[]",
            b"{\"type\": \"symlink\", \"path\": \"checkpoints/00000000000000000004\", \
              \"size\": 8, \"target\": \"elsewhere\"}",
            b"{\"type\": \"file\", \"path\": \"checkpoints/00000000000000000005\", \
              \"size\": 0, \"encoding\": \"base64\", \"content\": \"\"}",
        ] {
            let Err(err) = canned(body).read_path(&commit, file).await else {
                panic!("{}: read", String::from_utf8_lossy(body));
            };
            assert!(
                matches!(&err, GitHubError::Corrupt(m) if m.contains("not a regular file"))
                    && err.is_safety(),
                "{}: {err}",
                String::from_utf8_lossy(body)
            );
        }
    }
}
