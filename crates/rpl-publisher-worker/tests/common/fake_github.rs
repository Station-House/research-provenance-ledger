//! A fake GitHub for tests: a small HTTP/1.1 server on loopback implementing only the REST
//! endpoints `GitHubMirror` uses, with Git's semantics where they matter:
//!
//! - objects (blobs, trees, commits) are content-addressed (SHA-256 of a canonical encoding,
//!   truncated to 40 hex digits: the fake's own object names, not Git's) and immutable;
//! - `POST git/trees` with `base_tree` applies path updates (nested paths included) to that tree;
//! - `PATCH git/refs/heads/<branch>` with `force: false` moves the branch only if its current
//!   commit is an ancestor of the new one (a fast forward), else `422` "Update is not a fast
//!   forward" (or the status a test sets, `409`): the real compare-and-swap;
//! - `GET commits/<sha>` (the REST commits API) answers the parents and the changed files
//!   against the first parent (`added`, `modified`, `removed`), paginated at 300 files with a
//!   `Link: rel="next"` header, as GitHub does;
//! - `GET contents/<path>?ref=<commit>` refuses a file over 1 000 000 bytes with `403`
//!   `too_large`, as GitHub does;
//! - every request must carry `Authorization: Bearer <token>`, else `401`.
//!
//! Tests reach into the state directly (`Repo::foreign_commit` plays someone else pushing to the
//! branch, `Repo::foreign_merge` a merge) and can inject faults: truncated tree listings, a
//! commit pushed just before the next `PATCH` (a lost compare-and-swap), a failed or dropped
//! `PATCH`, a paginated commit, a redirect. Optionally it also serves TEST-ONLY RFC 3161
//! authorities at `POST /tsa/<name>` and the outside heartbeat at `POST /hc/<check>` (the
//! end-to-end test).
//!
//! Nothing here talks to a real GitHub.

#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex},
};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// A tree: name to (kind, object), kind `blob`, `tree` or `symlink` (a blob holding the target,
/// listed with mode `120000`).
type Tree = BTreeMap<String, (String, String)>;

/// One request as the fake saw it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
}

/// A commit someone else pushes just before the next `PATCH`.
pub enum Race {
    /// A foreign commit setting these files (path, bytes).
    Files(Vec<(String, Vec<u8>)>),
    /// A commit with the same tree and parents as the one the `PATCH` names: an overlapping
    /// run's identical publish.
    SameTree,
}

/// A TEST-ONLY authority's answer to an `rpl-tsa` request body, or `None` to refuse it.
pub type TsaHandler = Arc<dyn Fn(&str, &[u8]) -> Option<Vec<u8>> + Send + Sync>;

#[derive(Default)]
pub struct Repo {
    pub blobs: BTreeMap<String, Vec<u8>>,
    pub trees: BTreeMap<String, Tree>,
    /// Commit to (tree, parents, message).
    pub commits: BTreeMap<String, (String, Vec<String>, String)>,
    pub branches: BTreeMap<String, String>,
    pub seen: Vec<Seen>,
    /// `POST /hc/<check>` requests: the outside heartbeat's pings (no credential; never
    /// recorded in `seen`, which is GitHub's traffic).
    pub heartbeat_pings: usize,
    /// `POST /hc/<check>/fail` requests: safety stops reported to the outside check.
    pub heartbeat_fails: usize,
    /// Heartbeat requests that carried a body or an `Authorization` header (there must be
    /// none).
    pub heartbeat_unexpected: usize,
    /// Answer every tree listing with `truncated: true`.
    pub truncate_trees: bool,
    /// Answer tree listings of more than this many items with `truncated: true`.
    pub truncate_trees_over: Option<usize>,
    /// The status of a `PATCH` that isn't a fast forward (default `422`).
    pub not_fast_forward_status: Option<u16>,
    /// Answer every `GET commits/<sha>` with a `Link: rel="next"` header.
    pub paginate_commits: bool,
    /// Answer the next GitHub request with a `302` to this URL.
    pub redirect_next: Option<String>,
    /// Set by `route` for `serve`: a `Link` header to send.
    link: Option<String>,
    /// Before the next `PATCH`, push this commit to the branch, so the `PATCH` loses the
    /// compare-and-swap.
    pub race_next_patch: Option<Race>,
    /// Answer the next `PATCH` with this status and message, without moving the ref.
    pub fail_next_patch: Option<(u16, String)>,
    /// Close the connection of the next `PATCH` without answering, after applying it.
    pub drop_next_patch: bool,
    /// TEST-ONLY authority requests answered.
    pub tsa_requests: u32,
}

fn name_of(kind: &str, bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    h.update([0]);
    h.update(bytes);
    h.finalize()[..20].iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

impl Repo {
    pub fn put_blob(&mut self, bytes: &[u8]) -> String {
        let sha = name_of("blob", bytes);
        self.blobs.insert(sha.clone(), bytes.to_vec());
        sha
    }

    fn put_tree(&mut self, tree: Tree) -> String {
        let enc = serde_json::to_vec(&tree).unwrap();
        let sha = name_of("tree", &enc);
        self.trees.insert(sha.clone(), tree);
        sha
    }

    fn put_commit(&mut self, tree: &str, parents: Vec<String>, message: &str) -> String {
        let enc = serde_json::to_vec(&(tree, &parents, message)).unwrap();
        let sha = name_of("commit", &enc);
        self.commits
            .insert(sha.clone(), (tree.to_owned(), parents, message.to_owned()));
        sha
    }

    /// `base` with `path` (a `/`-separated path) set to `(kind, sha)`, or removed if `None`.
    fn set_path(&mut self, base: Option<&str>, path: &str, value: Option<(&str, &str)>) -> String {
        let mut tree = base.map(|b| self.trees[b].clone()).unwrap_or_default();
        match path.split_once('/') {
            None => match value {
                Some((kind, sha)) => {
                    tree.insert(path.to_owned(), (kind.to_owned(), sha.to_owned()));
                }
                None => {
                    tree.remove(path);
                }
            },
            Some((dir, rest)) => {
                let sub = tree
                    .get(dir)
                    .filter(|(k, _)| k == "tree")
                    .map(|(_, s)| s.clone());
                let new_sub = self.set_path(sub.as_deref(), rest, value);
                if self.trees[&new_sub].is_empty() {
                    tree.remove(dir);
                } else {
                    tree.insert(dir.to_owned(), ("tree".to_owned(), new_sub));
                }
            }
        }
        self.put_tree(tree)
    }

    /// The tree item (kind, object) at `path` in `commit`.
    fn item_at(&self, commit: &str, path: &str) -> Option<(String, String)> {
        let mut tree = &self.trees[&self.commits[commit].0];
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            let (kind, sha) = tree.get(part)?;
            if parts.peek().is_none() {
                return Some((kind.clone(), sha.clone()));
            }
            if kind != "tree" {
                return None;
            }
            tree = &self.trees[sha];
        }
        None
    }

    /// The file at `path` in `commit` (a regular file: not a symlink's target).
    pub fn file_at(&self, commit: &str, path: &str) -> Option<Vec<u8>> {
        let mut tree = &self.trees[&self.commits[commit].0];
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            let (kind, sha) = tree.get(part)?;
            if parts.peek().is_none() {
                return (kind == "blob").then(|| self.blobs[sha].clone());
            }
            if kind != "tree" {
                return None;
            }
            tree = &self.trees[sha];
        }
        None
    }

    /// The branch's tip.
    pub fn tip(&self, branch: &str) -> String {
        self.branches[branch].clone()
    }

    /// Every file path in `commit`'s tree.
    pub fn paths(&self, commit: &str) -> Vec<String> {
        fn walk(repo: &Repo, tree: &str, prefix: &str, out: &mut Vec<String>) {
            for (name, (kind, sha)) in &repo.trees[tree] {
                let path = format!("{prefix}{name}");
                if kind == "tree" {
                    walk(repo, sha, &format!("{path}/"), out);
                } else {
                    out.push(path);
                }
            }
        }
        let mut out = Vec::new();
        walk(self, &self.commits[commit].0, "", &mut out);
        out
    }

    /// Every file path in `commit`'s tree, with its blob.
    pub fn files(&self, commit: &str) -> BTreeMap<String, String> {
        fn walk(repo: &Repo, tree: &str, prefix: &str, out: &mut BTreeMap<String, String>) {
            for (name, (kind, sha)) in &repo.trees[tree] {
                let path = format!("{prefix}{name}");
                if kind == "tree" {
                    walk(repo, sha, &format!("{path}/"), out);
                } else {
                    out.insert(path, sha.clone());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(self, &self.commits[commit].0, "", &mut out);
        out
    }

    /// Someone else merges a side branch into `branch`: a commit with two parents (the tip and
    /// a new side commit off it setting `files`), whose tree is the side commit's.
    pub fn foreign_merge(&mut self, branch: &str, files: &[(&str, Option<&[u8]>)]) -> String {
        let tip = self.tip(branch);
        let side = self.foreign_commit(branch, files);
        self.branches.insert(branch.to_owned(), tip.clone());
        let tree = self.commits[&side].0.clone();
        let merge = self.put_commit(&tree, vec![tip, side], "a foreign merge");
        self.branches.insert(branch.to_owned(), merge.clone());
        merge
    }

    /// Someone else pushes `n` commits to `branch`, each changing nothing (no files).
    pub fn empty_commits(&mut self, branch: &str, n: usize) {
        for i in 0..n {
            let parent = self.tip(branch);
            let tree = self.commits[&parent].0.clone();
            let c = self.put_commit(&tree, vec![parent], &format!("an empty commit {i}"));
            self.branches.insert(branch.to_owned(), c);
        }
    }

    /// The branch's commits, newest first, following first parents.
    pub fn log(&self, branch: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut at = Some(self.tip(branch));
        while let Some(c) = at {
            at = self.commits[&c].1.first().cloned();
            out.push(c);
        }
        out
    }

    /// Someone else pushes a commit to `branch` adding a symlink at `path` to `target` (relative
    /// to the link's directory, as Git stores it).
    pub fn foreign_symlink(&mut self, branch: &str, path: &str, target: &str) -> String {
        let parent = self.tip(branch);
        let tree = self.commits[&parent].0.clone();
        let blob = self.put_blob(target.as_bytes());
        let tree = self.set_path(Some(&tree), path, Some(("symlink", &blob)));
        let commit = self.put_commit(&tree, vec![parent], "a foreign symlink");
        self.branches.insert(branch.to_owned(), commit.clone());
        commit
    }

    /// Someone else pushes a commit to `branch` setting (or, with `None`, deleting) files.
    pub fn foreign_commit(&mut self, branch: &str, files: &[(&str, Option<&[u8]>)]) -> String {
        let parent = self.tip(branch);
        let mut tree = self.commits[&parent].0.clone();
        for (path, bytes) in files {
            let blob = bytes.map(|b| self.put_blob(b));
            tree = self.set_path(Some(&tree), path, blob.as_deref().map(|s| ("blob", s)));
        }
        let commit = self.put_commit(&tree, vec![parent], "a foreign commit");
        self.branches.insert(branch.to_owned(), commit.clone());
        commit
    }

    fn is_ancestor(&self, ancestor: &str, of: &str) -> bool {
        let mut stack = vec![of.to_owned()];
        while let Some(c) = stack.pop() {
            if c == ancestor {
                return true;
            }
            if let Some((_, parents, _)) = self.commits.get(&c) {
                stack.extend(parents.iter().cloned());
            }
        }
        false
    }

    /// How many requests matched `method` and a path containing `part`.
    pub fn count(&self, method: &str, part: &str) -> usize {
        self.seen
            .iter()
            .filter(|s| s.method == method && s.path.contains(part))
            .count()
    }
}

/// A fake GitHub on a loopback port, serving `/repos/<owner>/<repo>/...`.
#[derive(Clone)]
pub struct FakeGitHub {
    pub repo: Arc<Mutex<Repo>>,
    pub owner: String,
    pub name: String,
    pub token: String,
    pub port: u16,
    pub tsa: Option<TsaHandler>,
}

impl FakeGitHub {
    /// Binds `127.0.0.1:port` (0 for any) with one branch holding an initial commit with a
    /// `README`, and serves until the runtime stops.
    pub async fn start(port: u16, branch: &str, token: &str, tsa: Option<TsaHandler>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut repo = Repo::default();
        let readme = repo.put_blob(b"A checkpoint mirror (TEST-ONLY fake).\n");
        let tree = repo.set_path(None, "README", Some(("blob", &readme)));
        let commit = repo.put_commit(&tree, vec![], "initial commit");
        repo.branches.insert(branch.to_owned(), commit);
        let fake = Self {
            repo: Arc::new(Mutex::new(repo)),
            owner: "example-owner".into(),
            name: "example-mirror".into(),
            token: token.to_owned(),
            port,
            tsa,
        };
        let server = fake.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let s = server.clone();
                tokio::spawn(async move { s.serve(stream).await });
            }
        });
        fake
    }

    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, Repo> {
        self.repo.lock().unwrap()
    }

    async fn serve(&self, mut stream: TcpStream) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            if buf.len() > 1 << 20 {
                return;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut words = head.split_whitespace();
        let method = words.next().unwrap_or_default().to_owned();
        let target = words.next().unwrap_or_default().to_owned();
        let header = |name: &str| {
            head.lines().skip(1).find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| v.trim().to_owned())
            })
        };
        let len: usize = header("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while buf.len() < header_end + len {
            let n = stream.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = buf[header_end..header_end + len].to_vec();
        let mut extra = String::new();
        let redirect = if target.starts_with("/tsa/") || target.starts_with("/hc/") {
            None
        } else {
            self.lock().redirect_next.take()
        };
        let (status, reply, content_type) = if let Some(name) = target.strip_prefix("/tsa/") {
            self.tsa_reply(name, &body)
        } else if target.starts_with("/hc/") && method == "POST" {
            self.heartbeat_reply(&target, &body, header("authorization").is_some())
        } else if let Some(to) = redirect {
            let authorization = header("authorization");
            self.lock().seen.push(Seen {
                method: method.clone(),
                path: target.clone(),
                authorization,
            });
            extra = format!("Location: {to}\r\n");
            (302, Vec::new(), "text/plain")
        } else {
            let authorization = header("authorization");
            {
                let mut repo = self.lock();
                repo.seen.push(Seen {
                    method: method.clone(),
                    path: target.clone(),
                    authorization: authorization.clone(),
                });
            }
            let expected = format!("Bearer {}", self.token);
            let (status, json) = if authorization.as_deref() == Some(expected.as_str()) {
                self.route(&method, &target, &body)
            } else {
                (401, json!({ "message": "Bad credentials" }))
            };
            if method == "PATCH" && std::mem::take(&mut self.lock().drop_next_patch) {
                return;
            }
            if let Some(link) = self.lock().link.take() {
                extra = format!("Link: {link}\r\n");
            }
            (status, json.to_string().into_bytes(), "application/json")
        };
        let mut out = format!(
            "HTTP/1.1 {status} X\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
             {extra}Connection: close\r\n\r\n",
            reply.len()
        )
        .into_bytes();
        out.extend(reply);
        let _ = stream.write_all(&out).await;
        let _ = stream.shutdown().await;
    }

    /// The fake outside heartbeat check: counts pings and `/fail` reports, and any request
    /// that carries a body or a credential.
    fn heartbeat_reply(
        &self,
        target: &str,
        body: &[u8],
        authorized: bool,
    ) -> (u16, Vec<u8>, &'static str) {
        let mut repo = self.lock();
        if !body.is_empty() || authorized {
            repo.heartbeat_unexpected += 1;
        }
        if target.ends_with("/fail") {
            repo.heartbeat_fails += 1;
        } else {
            repo.heartbeat_pings += 1;
        }
        (200, b"OK".to_vec(), "text/plain")
    }

    fn tsa_reply(&self, name: &str, body: &[u8]) -> (u16, Vec<u8>, &'static str) {
        let answer = self.tsa.as_ref().and_then(|h| h(name, body));
        match answer {
            Some(resp) => {
                self.lock().tsa_requests += 1;
                (200, resp, "application/timestamp-reply")
            }
            None => (400, Vec::new(), "text/plain"),
        }
    }

    #[allow(clippy::too_many_lines)] // one arm per endpoint
    fn route(&self, method: &str, target: &str, body: &[u8]) -> (u16, Value) {
        let not_found = (404, json!({ "message": "Not Found" }));
        let prefix = format!("/repos/{}/{}/", self.owner, self.name);
        let Some(rest) = target.strip_prefix(&prefix) else {
            return not_found;
        };
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let mut repo = self.lock();
        let b64 = |bytes: &[u8]| {
            // GitHub breaks base64 content into 60-character lines.
            let s = BASE64_STANDARD.encode(bytes);
            let mut out = String::new();
            for (i, c) in s.chars().enumerate() {
                if i > 0 && i % 60 == 0 {
                    out.push('\n');
                }
                out.push(c);
            }
            out.push('\n');
            out
        };
        match (method, path) {
            ("GET", p) if p.starts_with("git/ref/heads/") => {
                let branch = &p["git/ref/heads/".len()..];
                match repo.branches.get(branch) {
                    Some(sha) => (
                        200,
                        json!({ "ref": format!("refs/heads/{branch}"), "object": { "sha": sha, "type": "commit" } }),
                    ),
                    None => not_found,
                }
            }
            ("GET", p) if p.starts_with("git/commits/") => {
                match repo.commits.get(&p["git/commits/".len()..]) {
                    Some((tree, parents, message)) => (
                        200,
                        json!({
                            "sha": &p["git/commits/".len()..],
                            "tree": { "sha": tree },
                            "parents": parents.iter().map(|s| json!({ "sha": s })).collect::<Vec<_>>(),
                            "message": message,
                        }),
                    ),
                    None => not_found,
                }
            }
            ("GET", p) if p.starts_with("git/trees/") => {
                let sha = &p["git/trees/".len()..];
                match repo.trees.get(sha) {
                    Some(tree) => {
                        let items: Vec<Value> = tree
                            .iter()
                            .map(|(name, (kind, sha))| {
                                let (mode, kind) = match kind.as_str() {
                                    "tree" => ("040000", "tree"),
                                    "symlink" => ("120000", "blob"),
                                    _ => ("100644", "blob"),
                                };
                                let mut item =
                                    json!({ "path": name, "mode": mode, "type": kind, "sha": sha });
                                if kind == "blob" {
                                    item["size"] = json!(repo.blobs[sha].len());
                                }
                                item
                            })
                            .collect();
                        let truncated = repo.truncate_trees
                            || repo.truncate_trees_over.is_some_and(|n| items.len() > n);
                        (
                            200,
                            json!({ "sha": sha, "tree": items, "truncated": truncated }),
                        )
                    }
                    None => not_found,
                }
            }
            ("GET", p) if p.starts_with("git/blobs/") => {
                match repo.blobs.get(&p["git/blobs/".len()..]) {
                    Some(bytes) => (
                        200,
                        json!({ "sha": &p["git/blobs/".len()..], "size": bytes.len(), "encoding": "base64", "content": b64(bytes) }),
                    ),
                    None => not_found,
                }
            }
            ("GET", p) if p.starts_with("contents/") => {
                let file = &p["contents/".len()..];
                let Some(commit) = query.strip_prefix("ref=") else {
                    return (400, json!({ "message": "the fake needs ?ref=<commit>" }));
                };
                if !repo.commits.contains_key(commit) {
                    return not_found;
                }
                // A symlink: GitHub serves its target's content under the target's path if that
                // is a regular file, else the link itself.
                let mut file = file.to_owned();
                if let Some((kind, sha)) = repo.item_at(commit, &file)
                    && kind == "symlink"
                {
                    let target = String::from_utf8_lossy(&repo.blobs[&sha]).into_owned();
                    let resolved = match file.rsplit_once('/') {
                        Some((dir, _)) => format!("{dir}/{target}"),
                        None => target.clone(),
                    };
                    if repo.file_at(commit, &resolved).is_none() {
                        return (
                            200,
                            json!({ "type": "symlink", "path": file, "target": target, "size": target.len() }),
                        );
                    }
                    file = resolved;
                }
                let file = file.as_str();
                match repo.file_at(commit, file) {
                    Some(bytes) if bytes.len() > 1_000_000 => (
                        403,
                        json!({
                            "message": "This API returns blobs up to 1 MB in size. The requested blob is too large to fetch via the API, but you can use the Git Data API to request blobs up to 100 MB in size.",
                            "errors": [{ "resource": "Blob", "field": "data", "code": "too_large" }],
                        }),
                    ),
                    Some(bytes) => (
                        200,
                        json!({ "type": "file", "path": file, "size": bytes.len(), "encoding": "base64", "content": b64(&bytes) }),
                    ),
                    None => not_found,
                }
            }
            ("GET", p) if p.starts_with("commits/") => {
                let sha = &p["commits/".len()..];
                let Some((_, parents, message)) = repo.commits.get(sha).cloned() else {
                    return not_found;
                };
                let new = repo.files(sha);
                let old = parents.first().map(|p| repo.files(p)).unwrap_or_default();
                let mut files = Vec::new();
                for (path, blob) in &new {
                    let status = match old.get(path) {
                        None => "added",
                        Some(o) if o != blob => "modified",
                        Some(_) => continue,
                    };
                    // The diff quotes the new content (GitHub's `patch`).
                    let diff = format!("+{}", b64(&repo.blobs[blob]));
                    files.push(
                        json!({ "filename": path, "status": status, "sha": blob, "patch": diff }),
                    );
                }
                for path in old.keys().filter(|p| !new.contains_key(*p)) {
                    files.push(json!({ "filename": path, "status": "removed" }));
                }
                if repo.paginate_commits || files.len() > 300 {
                    files.truncate(300);
                    repo.link = Some(format!(
                        "<https://api.github.example/repositories/1/commits/{sha}?page=2>; rel=\"next\""
                    ));
                }
                (
                    200,
                    json!({
                        "sha": sha,
                        "commit": { "message": message },
                        "parents": parents.iter().map(|s| json!({ "sha": s })).collect::<Vec<_>>(),
                        "files": files,
                    }),
                )
            }
            ("POST", "git/blobs") => {
                let Some(bytes) = body["content"]
                    .as_str()
                    .filter(|_| body["encoding"] == "base64")
                    .and_then(|c| BASE64_STANDARD.decode(c).ok())
                else {
                    return (422, json!({ "message": "bad blob" }));
                };
                let sha = repo.put_blob(&bytes);
                (201, json!({ "sha": sha }))
            }
            ("POST", "git/trees") => {
                let base = body["base_tree"].as_str().map(str::to_owned);
                if base.as_ref().is_some_and(|b| !repo.trees.contains_key(b)) {
                    return (422, json!({ "message": "base_tree not found" }));
                }
                let mut tree = match &base {
                    Some(b) => b.clone(),
                    None => repo.put_tree(Tree::new()),
                };
                for item in body["tree"].as_array().cloned().unwrap_or_default() {
                    let (Some(path), Some(sha)) = (item["path"].as_str(), item["sha"].as_str())
                    else {
                        return (422, json!({ "message": "bad tree item" }));
                    };
                    if item["type"] != "blob"
                        || item["mode"] != "100644"
                        || !repo.blobs.contains_key(sha)
                    {
                        return (422, json!({ "message": "bad tree item" }));
                    }
                    tree = repo.set_path(Some(&tree), path, Some(("blob", sha)));
                }
                (201, json!({ "sha": tree, "tree": [] }))
            }
            ("POST", "git/commits") => {
                let (Some(tree), Some(parents)) =
                    (body["tree"].as_str(), body["parents"].as_array())
                else {
                    return (422, json!({ "message": "bad commit" }));
                };
                let parents: Vec<String> = parents
                    .iter()
                    .filter_map(|p| p.as_str().map(str::to_owned))
                    .collect();
                if !repo.trees.contains_key(tree)
                    || parents.iter().any(|p| !repo.commits.contains_key(p))
                {
                    return (422, json!({ "message": "bad commit" }));
                }
                let message = body["message"].as_str().unwrap_or_default().to_owned();
                let sha = repo.put_commit(tree, parents, &message);
                (201, json!({ "sha": sha }))
            }
            ("PATCH", p) if p.starts_with("git/refs/heads/") => {
                let branch = p["git/refs/heads/".len()..].to_owned();
                match repo.race_next_patch.take() {
                    Some(Race::Files(files)) => {
                        let files: Vec<(&str, Option<&[u8]>)> = files
                            .iter()
                            .map(|(p, b)| (p.as_str(), Some(b.as_slice())))
                            .collect();
                        repo.foreign_commit(&branch, &files);
                    }
                    Some(Race::SameTree) => {
                        if let Some((tree, parents, _)) = body["sha"]
                            .as_str()
                            .and_then(|c| repo.commits.get(c))
                            .cloned()
                        {
                            let c = repo.put_commit(&tree, parents, "an overlapping run's commit");
                            repo.branches.insert(branch.clone(), c);
                        }
                    }
                    None => {}
                }
                if let Some((status, message)) = repo.fail_next_patch.take() {
                    return (status, json!({ "message": message }));
                }
                let (Some(sha), Some(current)) =
                    (body["sha"].as_str(), repo.branches.get(&branch).cloned())
                else {
                    return (422, json!({ "message": "Reference does not exist" }));
                };
                if !repo.commits.contains_key(sha) {
                    return (422, json!({ "message": "Object does not exist" }));
                }
                let force = body["force"].as_bool().unwrap_or(false);
                if !force && !repo.is_ancestor(&current, sha) {
                    let status = repo.not_fast_forward_status.unwrap_or(422);
                    return (status, json!({ "message": "Update is not a fast forward" }));
                }
                repo.branches.insert(branch.clone(), sha.to_owned());
                (
                    200,
                    json!({ "ref": format!("refs/heads/{branch}"), "object": { "sha": sha, "type": "commit" } }),
                )
            }
            _ => not_found,
        }
    }
}
