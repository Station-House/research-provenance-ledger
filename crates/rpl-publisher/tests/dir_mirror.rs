//! `DirMirror`: the layout, atomic publishing, and every refusal.

#![cfg(feature = "native")]

mod common;

use std::path::PathBuf;

use common::World;
use rpl_publisher::{
    DirMirror, DirMirrorError, HeadUpdate, Mirror, MirrorRefusal,
    dir_mirror::{ENTRIES_DIR, HEAD_FILE, entry_name},
    mirror::note_checkpoint,
};
use rpl_tlog::{Checkpoint, ConsistencyProofs, Hash};

/// A fresh directory under the system's temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rpl-publisher-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn listing(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    for sub in [dir.to_owned(), dir.join(ENTRIES_DIR)] {
        for e in std::fs::read_dir(&sub).unwrap() {
            let e = e.unwrap();
            let bytes = if e.path().is_file() {
                std::fs::read(e.path()).unwrap().len()
            } else {
                0
            };
            out.push(format!("{}:{bytes}", e.path().display()));
        }
    }
    out.sort();
    out
}

fn proof(world: &World, old: &Checkpoint, new: &Checkpoint) -> Vec<Hash> {
    if old.size == new.size {
        return Vec::new();
    }
    world
        .state
        .borrow()
        .log
        .consistency_proof(old, new)
        .unwrap()
        .unwrap()
}

async fn put(
    mirror: &DirMirror,
    previous: Option<&Checkpoint>,
    cp: &Checkpoint,
    note: &[u8],
    consistency: &[Hash],
) -> Result<(), DirMirrorError> {
    mirror
        .publish(&HeadUpdate {
            previous,
            checkpoint: cp,
            note,
            consistency,
        })
        .await
}

#[tokio::test]
async fn layout_and_extension() {
    let tmp = TempDir::new("layout");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    assert_eq!(mirror.head().await.unwrap(), None);
    assert_eq!(mirror.history().await.unwrap(), Vec::<Vec<u8>>::new());

    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    let entry = tmp.0.join(ENTRIES_DIR).join(entry_name(a.size));
    assert_eq!(entry.file_name().unwrap(), "00000000000000000004");
    assert_eq!(std::fs::read(&entry).unwrap(), note_a);
    assert_eq!(std::fs::read(tmp.0.join(HEAD_FILE)).unwrap(), note_a);
    assert_eq!(mirror.head().await.unwrap(), Some(note_a.clone()));

    world.add_entries(300);
    let b = world.checkpoint();
    let note_b = world.sign(&b);
    put(&mirror, Some(&a), &b, &note_b, &proof(&world, &a, &b))
        .await
        .unwrap();
    assert_eq!(mirror.history().await.unwrap(), [note_a, note_b.clone()]);
    assert_eq!(mirror.head().await.unwrap(), Some(note_b.clone()));
    assert_eq!(mirror.head_copy().unwrap(), Some(note_b));
    // No temporary file is left behind.
    assert!(
        listing(&tmp.0)
            .iter()
            .all(|l| !l.contains(".rpl-publisher-tmp")),
        "{:?}",
        listing(&tmp.0)
    );
}

#[tokio::test]
async fn refusals_change_nothing() {
    let tmp = TempDir::new("refusals");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    world.add_entries(2);
    let b = world.checkpoint();
    let note_b = world.sign(&b);
    let good = proof(&world, &a, &b);
    let before = listing(&tmp.0);

    // A stale or missing `previous`: the head moved.
    let refused = |r: Result<(), DirMirrorError>| match r {
        Err(DirMirrorError::Refused(why)) => why,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        refused(put(&mirror, None, &b, &note_b, &good).await),
        MirrorRefusal::HeadMoved {
            expected: None,
            found: Some(a.size)
        }
    );
    let older = world.state.borrow().log.checkpoint_at(2);
    assert!(matches!(
        refused(put(&mirror, Some(&older), &b, &note_b, &good).await),
        MirrorRefusal::HeadMoved { .. }
    ));
    // A proof that doesn't prove it.
    assert_eq!(
        refused(put(&mirror, Some(&a), &b, &note_b, &[Hash([9; 32])]).await),
        MirrorRefusal::NotAnExtension
    );
    // A fork at a larger size.
    let forked = Checkpoint {
        root: Hash([7; 32]),
        ..b.clone()
    };
    assert_eq!(
        refused(put(&mirror, Some(&a), &forked, &world.sign(&forked), &good).await),
        MirrorRefusal::NotAnExtension
    );
    // A different checkpoint at the head's size.
    let same_size = Checkpoint {
        root: Hash([7; 32]),
        ..a.clone()
    };
    assert_eq!(
        refused(put(&mirror, Some(&a), &same_size, &world.sign(&same_size), &[]).await),
        MirrorRefusal::NotAnExtension
    );
    // A note that isn't the update's checkpoint.
    assert_eq!(
        refused(put(&mirror, Some(&a), &b, &note_a, &good).await),
        MirrorRefusal::NoteMismatch
    );
    assert_eq!(listing(&tmp.0), before, "nothing changed");
    assert_eq!(mirror.head().await.unwrap(), Some(note_a));
}

#[tokio::test]
async fn an_entry_is_never_overwritten() {
    let tmp = TempDir::new("immutable");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    // The same checkpoint again, with other signature bytes (hedged signing): accepted, and the
    // entry keeps its first note.
    let again = world.sign(&a);
    assert_ne!(again, note_a);
    put(&mirror, Some(&a), &a, &again, &[]).await.unwrap();
    assert_eq!(
        std::fs::read(tmp.0.join(ENTRIES_DIR).join(entry_name(a.size))).unwrap(),
        note_a
    );
    assert_eq!(mirror.head_copy().unwrap(), Some(note_a));
}

#[tokio::test]
async fn an_interrupted_publish_leaves_a_readable_head() {
    let tmp = TempDir::new("interrupted");
    let world = World::new();
    world.add_entries(3);
    let a = world.checkpoint();
    let note_a = world.sign(&a);
    let mirror = DirMirror::open(&tmp.0).unwrap();
    put(&mirror, None, &a, &note_a, &[]).await.unwrap();
    // A crash after the entry was linked but before the head copy was replaced.
    world.add_entries(2);
    let b = world.checkpoint();
    let note_b = world.sign(&b);
    std::fs::write(tmp.0.join(ENTRIES_DIR).join(entry_name(b.size)), &note_b).unwrap();
    assert_eq!(
        mirror.head_copy().unwrap(),
        Some(note_a),
        "the copy is stale"
    );
    assert_eq!(
        mirror.head().await.unwrap(),
        Some(note_b.clone()),
        "the largest entry is the head"
    );
    // The next publish extends the real head and repairs the copy.
    world.add_entries(1);
    let c = world.checkpoint();
    let note_c = world.sign(&c);
    put(&mirror, Some(&b), &c, &note_c, &proof(&world, &b, &c))
        .await
        .unwrap();
    assert_eq!(mirror.head_copy().unwrap(), Some(note_c));
    assert_eq!(mirror.history().await.unwrap().len(), 3);
}

#[tokio::test]
async fn a_malformed_directory_is_refused() {
    let world = World::new();
    world.add_entries(1);
    let a = world.checkpoint();
    let note_a = world.sign(&a);

    // A stray file among the entries.
    let tmp = TempDir::new("stray");
    let mirror = DirMirror::open(&tmp.0).unwrap();
    std::fs::write(tmp.0.join(ENTRIES_DIR).join("notes.txt"), b"x").unwrap();
    assert!(matches!(
        mirror.head().await,
        Err(DirMirrorError::Corrupt(_))
    ));
    assert!(matches!(
        put(&mirror, None, &a, &note_a, &[]).await,
        Err(DirMirrorError::Corrupt(_))
    ));

    // A head copy without entries.
    let tmp = TempDir::new("headonly");
    let mirror = DirMirror::open(&tmp.0).unwrap();
    std::fs::write(tmp.0.join(HEAD_FILE), &note_a).unwrap();
    assert!(matches!(
        mirror.head().await,
        Err(DirMirrorError::Corrupt(_))
    ));

    // An entry whose note is for another size.
    let tmp = TempDir::new("wrongsize");
    let mirror = DirMirror::open(&tmp.0).unwrap();
    std::fs::write(
        tmp.0.join(ENTRIES_DIR).join(entry_name(a.size + 1)),
        &note_a,
    )
    .unwrap();
    assert!(matches!(
        mirror.history().await,
        Err(DirMirrorError::Corrupt(_))
    ));
    assert_eq!(note_checkpoint(&note_a), Some(a));
}
