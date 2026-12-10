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
//! as the log served it. Nothing else may be in `checkpoints/`; other files at the root (a
//! `README`) are left alone. The branch must exist before the first run.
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
//! if the branch moved forward since it was read, the update fails (`422`) and the publish is
//! refused with [`MirrorRefusal::HeadMoved`]; it never lands on a head it wasn't checked
//! against. (The one case `force: false` can't tell apart, the branch moved **back** to an
//! ancestor of the commit read, needs a force-push, which the branch protection forbids; and even
//! then the update only restores the commits it was built on, never a fork.) A failed or
//! unanswered ref update whose outcome is unknown is a retryable [`GitHubError`]: the next run
//! reads the branch again.
//!
//! # The head, and the cost per run
//!
//! The contract's head is the **largest entry**, as in `DirMirror`. Listing `checkpoints/` to
//! find it costs one entry per mirrored checkpoint, so it isn't done on every run. Instead the
//! mirror keeps a **trusted commit** ([`GitHubMirror::trust_tip`], persisted by the Worker in
//! its state bucket): a commit at which the head copy is known to be byte-identical to the
//! largest entry (or both are absent), either because this mirror listed `checkpoints/` at it,
//! or because this mirror made it from a trusted commit (it adds one entry larger than every
//! existing one and points the copy at it, or only rewrites the copy to the largest entry).
//! Commits are content-addressed, so a trusted commit's tree can't change.
//!
//! - **The branch's tip is the trusted commit** (the steady state: the last run's own commit):
//!   the head is the head copy, read and cross-checked byte for byte against
//!   `checkpoints/<its size>`. By the trust argument above, that is exactly the largest entry.
//!   Three requests, whatever the mirror's size.
//! - **Anything else** (the first run, a commit someone else pushed, the daily forced rescan, a
//!   missing copy, or a copy that doesn't match its entry): `checkpoints/` is listed (failing
//!   closed on a truncated listing) and the head is the largest entry, as in `DirMirror`. If the
//!   copy is byte-identical to it (or both are absent), the tip becomes trusted. An empty mirror
//!   is only ever concluded from a listing.
//!
//! So the contract holds literally, and only the first run after something other than this
//! mirror wrote to the branch (and the daily forced rescan) pays for a listing. A publish at an
//! existing size is refused ([`MirrorRefusal::SizeTaken`]) by reading that path, never assumed
//! free.
//!
//! **The trust boundary.** The trusted commit is kept in the Worker's state bucket, which is
//! trusted like the configuration (as the saved scan state is). Whoever can rewrite the bucket
//! can name any commit as trusted, but that only matters if it is the branch's tip, and a tip a
//! listing would judge differently (a copy that is an earlier entry, or a larger entry with no
//! copy) takes a commit on the branch: write access to GitHub as well. At such a forged trusted
//! tip the head is still the copy checked against its own entry, so a run can at most take an
//! earlier entry as the head, or miss the hidden one, and publishes only a checkpoint proven to
//! extend the head it read. Mirroring a fork that way would also need the log to fork, that is
//! the log key: an attacker with the bucket, the branch and the log key holds everything a
//! Cloudflare account compromise gives (the push token is a Cloudflare secret), and can already
//! push a forged fast-forward commit directly (SPEC §7.3, §21). The daily forced rescan lists
//! again, and [`rpl_publisher::check_mirror`] (`history`) audits every entry.
//!
//! # The head copy
//!
//! A copy that is missing, or byte-identical to an earlier entry, is what an interrupted publish
//! leaves in `DirMirror`; atomic commits never leave one, but a commit pushed by someone else can.
//! [`Mirror::repair_head`] rewrites it (one commit). A copy that is byte-identical to no entry,
//! or present with no entries, is never overwritten: every write refuses it
//! ([`MirrorRefusal::ForeignHeadCopy`], a safety alarm).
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
};
use serde::Deserialize;
use serde_json::json;
use thiserror::Error;
use zeroize::Zeroizing;

/// The head copy's path.
pub const HEAD_FILE: &str = "checkpoint";

/// The entries' directory.
pub const ENTRIES_DIR: &str = "checkpoints";

/// The largest JSON answer to a request about one object (a ref, a commit, a created object).
const MAX_SMALL_RESPONSE: usize = 64 << 10;

/// The largest JSON answer carrying one note (base64, with GitHub's line breaks, and metadata).
const MAX_NOTE_RESPONSE: usize = MAX_CHECKPOINT_NOTE_LEN / 3 * 4 + (64 << 10);

/// The largest tree listing read: GitHub truncates a listing at 7 MB.
const MAX_TREE_RESPONSE: usize = 8 << 20;

/// The path of the entry for `size`.
#[must_use]
pub fn entry_path(size: u64) -> String {
    format!("{ENTRIES_DIR}/{size:020}")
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
/// time out (a backstop).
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
    /// The branch's tree isn't a well-formed mirror.
    #[error("corrupt mirror: {0}")]
    Corrupt(String),
    /// The update was refused.
    #[error("refused: {0}")]
    Refused(#[from] MirrorRefusal),
    /// The ref update's outcome is unknown (no answer, or an answer naming another commit): the
    /// next run reads the branch again.
    #[error("updating the branch: outcome unknown: {0}")]
    RefUpdateUnknown(String),
}

/// The head copy, classified against the entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Copy {
    /// No `checkpoint` file.
    Missing,
    /// Byte-identical to the entry of this size.
    Entry(u64),
    /// Byte-identical to no entry (or present with no entries): its length.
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
    /// The head copy's bytes, if present and at most a note's length.
    copy_bytes: Option<Vec<u8>>,
}

impl Snapshot {
    /// Whether the copy is the largest entry (or both are absent): the trusted-commit invariant.
    fn consistent(&self) -> bool {
        match (&self.head, self.copy) {
            (None, Copy::Missing) => true,
            (Some((size, _)), Copy::Entry(s)) => *size == s,
            _ => false,
        }
    }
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
    #[serde(rename = "type")]
    kind: String,
    sha: String,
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

/// Whether `s` is a Git object name as GitHub writes it: 40 (SHA-1) or 64 (SHA-256) lowercase
/// hex digits. Every name read from a response is checked before it goes into a URL or a body.
fn is_object_name(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Base64 with GitHub's line breaks.
fn decode_base64(content: &str) -> Option<Vec<u8>> {
    let compact: String = content
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    BASE64_STANDARD.decode(compact).ok()
}

/// A checkpoint mirror on a GitHub branch. See the [module documentation](self).
pub struct GitHubMirror<T> {
    http: T,
    repo: Repo,
    token: GitHubToken,
    /// `Bearer <token>`, built once.
    authorization: Zeroizing<String>,
    trusted: RefCell<Option<String>>,
    /// The last snapshot read (commits are immutable, so it stays valid for its commit).
    cache: RefCell<Option<Snapshot>>,
}

impl<T> fmt::Debug for GitHubMirror<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubMirror")
            .field("repo", &self.repo)
            .field("token", &self.token)
            .field("trusted", &self.trusted.borrow())
            .finish_non_exhaustive()
    }
}

impl<T: GitHubHttp> GitHubMirror<T> {
    /// The mirror on `repo`'s branch, through `http`, pushing with `token`.
    #[must_use]
    pub fn new(http: T, repo: Repo, token: GitHubToken) -> Self {
        let authorization = Zeroizing::new(format!("Bearer {}", token.0.as_str()));
        Self {
            http,
            repo,
            token,
            authorization,
            trusted: RefCell::new(None),
            cache: RefCell::new(None),
        }
    }

    /// Trusts `commit` (a commit this mirror made or listed in an earlier run, from the Worker's
    /// state bucket): if it is the branch's tip, the head is read from the head copy, checked
    /// against its entry, without listing `checkpoints/`. A malformed name is ignored.
    pub fn trust_tip(&self, commit: &str) {
        if is_object_name(commit) {
            *self.trusted.borrow_mut() = Some(commit.to_owned());
        }
    }

    /// The trusted commit, for the Worker to keep for the next run: the last commit this mirror
    /// made, or the last one it listed with a head copy byte-identical to the largest entry.
    #[must_use]
    pub fn trusted_tip(&self) -> Option<String> {
        self.trusted.borrow().clone()
    }

    /// The repository.
    #[must_use]
    pub fn repo(&self) -> &Repo {
        &self.repo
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

    /// The error for an unexpected status, with GitHub's message (first line, 200 characters,
    /// redacted).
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
        serde_json::from_slice(&resp.body).map_err(|e| GitHubError::Malformed {
            what,
            reason: self.redact(&e.to_string()),
        })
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

    /// Blob `sha`'s bytes, if at most a note's length; `Err(len)` with its length if longer.
    async fn read_blob(&self, sha: &str) -> Result<Result<Vec<u8>, u64>, GitHubError> {
        let path = format!("git/blobs/{sha}");
        let b: BlobResponse = self
            .json(Method::Get, &path, None, 200, MAX_NOTE_RESPONSE)
            .await?;
        if b.size > MAX_CHECKPOINT_NOTE_LEN as u64 {
            return Ok(Err(b.size));
        }
        if b.encoding != "base64" {
            return Err(Self::malformed(&path, "not base64"));
        }
        match decode_base64(&b.content) {
            Some(bytes) if bytes.len() as u64 == b.size => Ok(Ok(bytes)),
            _ => Err(Self::malformed(&path, "content doesn't decode to its size")),
        }
    }

    /// The file at `file` in `commit`: `None` if absent; `Some(Err(len))` if longer than a note.
    async fn read_path(
        &self,
        commit: &str,
        file: &str,
    ) -> Result<Option<Result<Vec<u8>, u64>>, GitHubError> {
        let path = format!("contents/{file}?ref={commit}");
        let resp = self
            .call(Method::Get, &path, None, MAX_NOTE_RESPONSE)
            .await?;
        let what = format!("GET {path}");
        match resp.status {
            404 => return Ok(None),
            200 => {}
            _ => return Err(self.status_error(what, &resp)),
        }
        let c: ContentResponse =
            serde_json::from_slice(&resp.body).map_err(|_| Self::malformed(&what, "not a file"))?;
        if c.kind != "file" {
            return Err(Self::malformed(&what, "not a file"));
        }
        if c.size > MAX_CHECKPOINT_NOTE_LEN as u64 {
            return Ok(Some(Err(c.size)));
        }
        if c.encoding.as_deref() != Some("base64") {
            return Err(Self::malformed(&what, "not base64"));
        }
        match c.content.as_deref().and_then(decode_base64) {
            Some(bytes) if bytes.len() as u64 == c.size => Ok(Some(Ok(bytes))),
            _ => Err(Self::malformed(&what, "content doesn't decode to its size")),
        }
    }

    /// The mirror at the branch's tip: from the cache if the tip hasn't moved, else read.
    async fn snapshot(&self) -> Result<Snapshot, GitHubError> {
        let tip = self.read_ref().await?;
        if let Some(s) = self.cache.borrow().as_ref().filter(|s| s.commit == tip) {
            return Ok(s.clone());
        }
        let snap = match self.fast_snapshot(&tip).await? {
            Some(s) => s,
            None => self.listed_snapshot(&tip).await?,
        };
        let mut trusted = self.trusted.borrow_mut();
        if snap.consistent() {
            *trusted = Some(tip);
        } else if trusted.as_deref() == Some(tip.as_str()) {
            // A commit named as trusted whose copy isn't its largest entry: never trusted.
            *trusted = None;
        }
        drop(trusted);
        *self.cache.borrow_mut() = Some(snap.clone());
        Ok(snap)
    }

    /// At a trusted commit: the head copy, checked byte for byte against `checkpoints/<its
    /// size>`. `None` if `commit` isn't trusted, or the copy is missing or isn't its entry (then
    /// the caller lists).
    async fn fast_snapshot(&self, commit: &str) -> Result<Option<Snapshot>, GitHubError> {
        if self.trusted.borrow().as_deref() != Some(commit) {
            return Ok(None);
        }
        // No copy, or one longer than a note: list. (An empty mirror is never concluded from a
        // missing copy alone, even at a trusted commit.)
        let Some(Ok(copy)) = self.read_path(commit, HEAD_FILE).await? else {
            return Ok(None);
        };
        let Some(size) = note_checkpoint(&copy).map(|c| c.size) else {
            return Ok(None);
        };
        match self.read_path(commit, &entry_path(size)).await? {
            Some(Ok(entry)) if entry == copy => Ok(Some(Snapshot {
                commit: commit.to_owned(),
                head: Some((size, entry)),
                copy: Copy::Entry(size),
                copy_bytes: Some(copy),
            })),
            _ => Ok(None),
        }
    }

    /// The root's items and the entries (size to blob) at `commit`, listed.
    async fn list_entries(
        &self,
        commit: &str,
    ) -> Result<(Vec<TreeItem>, Vec<(u64, String)>), GitHubError> {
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
                    .filter(|_| item.kind == "blob")
                    .ok_or_else(|| {
                        GitHubError::Corrupt(format!(
                            "unexpected {} {:?} in {ENTRIES_DIR}/",
                            item.kind,
                            item.path.chars().take(64).collect::<String>()
                        ))
                    })?;
                sizes.push((size, item.sha));
            }
        }
        sizes.sort_unstable();
        Ok((root, sizes))
    }

    /// The entry note in blob `sha`, checked to state a checkpoint of `size`.
    async fn entry_note(&self, size: u64, sha: &str) -> Result<Vec<u8>, GitHubError> {
        match self.read_blob(sha).await? {
            Ok(note) if note_checkpoint(&note).is_some_and(|c| c.size == size) => Ok(note),
            _ => Err(GitHubError::Corrupt(format!(
                "{} doesn't hold a checkpoint of size {size}",
                entry_path(size)
            ))),
        }
    }

    /// The mirror at `commit`, listing `checkpoints/`: the head is the largest entry.
    async fn listed_snapshot(&self, commit: &str) -> Result<Snapshot, GitHubError> {
        let (root, sizes) = self.list_entries(commit).await?;
        let head = match sizes.last() {
            Some((size, sha)) => Some((*size, self.entry_note(*size, sha).await?)),
            None => None,
        };
        let (copy, copy_bytes) = match root.iter().find(|i| i.path == HEAD_FILE) {
            None => (Copy::Missing, None),
            Some(item) if item.kind != "blob" => {
                return Err(GitHubError::Corrupt(format!("{HEAD_FILE} is not a file")));
            }
            Some(item) => match self.read_blob(&item.sha).await? {
                Err(len) => (
                    Copy::Foreign(usize::try_from(len).unwrap_or(usize::MAX)),
                    None,
                ),
                Ok(bytes) => {
                    let named = note_checkpoint(&bytes).map(|c| c.size);
                    let entry = match (named, &head) {
                        (Some(s), Some((h, note))) if s == *h => Some(note.clone()),
                        (Some(s), _) => match sizes.iter().find(|(n, _)| *n == s) {
                            Some((_, sha)) => Some(self.entry_note(s, sha).await?),
                            None => None,
                        },
                        (None, _) => None,
                    };
                    let copy = match (named, entry) {
                        (Some(s), Some(e)) if e == bytes => Copy::Entry(s),
                        _ => Copy::Foreign(bytes.len()),
                    };
                    (copy, Some(bytes))
                }
            },
        };
        Ok(Snapshot {
            commit: commit.to_owned(),
            head,
            copy,
            copy_bytes,
        })
    }

    /// One commit on `snap.commit` that points every path in `paths` at a blob of `bytes`, then
    /// the ref moved to it with `force: false`. On success the new commit is trusted.
    async fn commit(
        &self,
        snap: &Snapshot,
        paths: &[String],
        bytes: &[u8],
        message: &str,
        expected: Option<u64>,
    ) -> Result<(), GitHubError> {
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
                *self.trusted.borrow_mut() = Some(commit);
                *self.cache.borrow_mut() = None;
                Ok(())
            }
            // Not a fast forward (or another validation failure): if the branch moved, the
            // compare-and-swap lost.
            422 => {
                let now = self.read_ref().await?;
                if now == snap.commit {
                    return Err(self.status_error(what, &resp));
                }
                let found = match self.read_path(&now, HEAD_FILE).await {
                    Ok(Some(Ok(copy))) => note_checkpoint(&copy).map(|c| c.size),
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
            _ => match self.read_path(&snap.commit, &entry_path(size)).await? {
                None => None,
                Some(Ok(note)) => Some(note),
                Some(Err(_)) => return Err(MirrorRefusal::SizeTaken(size).into()),
            },
        };
        let (note, new_entry) = match existing {
            // The entry is immutable: keep it, even if this note's signature lines differ.
            Some(e) if note_checkpoint(&e).as_ref() == Some(update.checkpoint) => (e, false),
            Some(_) => return Err(MirrorRefusal::SizeTaken(size).into()),
            None => (update.note.to_vec(), true),
        };
        if !new_entry && snap.copy_bytes.as_deref() == Some(note.as_slice()) {
            return Ok(());
        }
        let mut paths = Vec::with_capacity(2);
        if new_entry {
            paths.push(entry_path(size));
        }
        paths.push(HEAD_FILE.to_owned());
        let message = format!("rpl-publisher: checkpoint {size}");
        self.commit(
            &snap,
            &paths,
            &note,
            &message,
            update.previous.map(|c| c.size),
        )
        .await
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
            Copy::Entry(s) if Some(s) == verified_size => Ok(false),
            // Missing, or an earlier entry.
            _ => {
                let size = verified_size.unwrap_or_default();
                self.commit(
                    &snap,
                    &[HEAD_FILE.to_owned()],
                    verified,
                    &format!("rpl-publisher: repair the head copy (checkpoint {size})"),
                    verified_size,
                )
                .await
                .map(|()| true)
            }
        }
    }

    async fn history_now(&self) -> Result<Vec<Vec<u8>>, GitHubError> {
        let tip = self.read_ref().await?;
        let (_, sizes) = self.list_entries(&tip).await?;
        let mut notes = Vec::with_capacity(sizes.len());
        for (size, sha) in &sizes {
            notes.push(self.entry_note(*size, sha).await?);
        }
        Ok(notes)
    }

    async fn published_now(&self) -> Result<Option<Vec<u8>>, GitHubError> {
        let snap = self.snapshot().await?;
        match (snap.copy, snap.copy_bytes) {
            (Copy::Foreign(len), None) => Err(MirrorRefusal::ForeignHeadCopy { len }.into()),
            (_, bytes) => Ok(bytes),
        }
    }
}

impl<T: GitHubHttp> Mirror for GitHubMirror<T> {
    type Error = GitHubError;

    async fn head(&self) -> Result<Option<Vec<u8>>, GitHubError> {
        Ok(self.snapshot().await?.head.map(|(_, note)| note))
    }

    async fn history(&self) -> Result<Vec<Vec<u8>>, GitHubError> {
        self.history_now().await
    }

    async fn publish(&self, update: &HeadUpdate<'_>) -> Result<(), GitHubError> {
        self.publish_now(update).await
    }

    fn refusal(error: &GitHubError) -> Option<&MirrorRefusal> {
        match error {
            GitHubError::Refused(r) => Some(r),
            _ => None,
        }
    }

    async fn published_head(&self) -> Result<Option<Vec<u8>>, GitHubError> {
        self.published_now().await
    }

    async fn repair_head(&self, verified: &[u8]) -> Result<bool, GitHubError> {
        self.repair_now(verified).await
    }
}
