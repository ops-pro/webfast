//! `dcz` deltas of the site files (RFC 9842, compression dictionaries; src/static_files.rs sends
//! them). A client that holds an earlier version of a file as a dictionary takes the new one as a
//! delta to it: the file compressed by Zstandard with the dictionary as its prefix. That costs
//! about a second of a processor for a megabyte, so it is never done for a request: the requests
//! that could take a delta are answered as before and ask for it here, and a thread of its own, at
//! a lower priority, makes the deltas one at a time. Whatever is asked, and by however many, the
//! deltas take one thread and the working memory of one compression.
//!
//! A delta is made once per file and dictionary — both known by content, so a pair is the same on
//! every site — and kept: at most `KEPT` bytes of them, the ones not asked for since the eviction
//! last passed going first (CLOCK, src/background.rs `Budget`). A pair that gains nothing — a delta
//! no smaller than the file, or too large to keep — is remembered as such and not worked out again.

use crate::background::{Budget, Seen, Worker};
use crate::files::{FileEntry, FileStore};
use bytes::Bytes;
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

/// What the deltas kept may take, over all sites.
pub const KEPT: usize = 32 << 20;
/// A larger delta is not kept: its pair is remembered as not worth one.
const MAX_DELTA: usize = KEPT / 8;
/// A larger file gets no delta, and a larger one is no dictionary (files in memory are at most
/// WEB_MAX_FILE_IN_MEMORY, 16 MiB unless set): the thread is not held by one pair for a minute.
const MAX_SIZE: usize = 32 << 20;
/// Pairs waiting for the thread; more are not taken (a later request asks again).
const QUEUE: usize = 64;
/// Pairs found not worth a delta are remembered up to this many; then the memory starts over.
const USELESS_REMEMBERED: usize = 10_000;
/// A summary is logged this often, when something was worked out.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// A file and a dictionary, each by 128 bits of the SHA-256 of its content.
type Key = (u128, u128);

fn half(hash: &[u8; 32]) -> u128 {
    let mut first = [0; 16];
    first.copy_from_slice(&hash[..16]);
    u128::from_le_bytes(first)
}

enum Kept {
    Have {
        delta: Bytes,
        /// Asked for since the eviction last passed.
        asked: bool,
    },
    /// Worked out, and not worth keeping.
    Useless,
}

/// What a request is told of its pair.
#[derive(Debug, PartialEq, Eq)]
enum Asked {
    Have(Bytes),
    /// No delta: not worth one, or already asked for.
    No,
    /// Not known yet, and now marked as asked for: the caller queues it.
    Queue,
}

#[derive(Default)]
struct Deltas {
    by: FxHashMap<Key, Kept>,
    budget: Budget<Key>,
    useless: usize,
    /// Asked for and not made yet: in the queue, or being worked out.
    pending: FxHashSet<Key>,
}

impl Deltas {
    fn ask(&mut self, key: Key) -> Asked {
        match self.by.get_mut(&key) {
            Some(Kept::Have { delta, asked }) => {
                *asked = true;
                Asked::Have(delta.clone())
            }
            Some(Kept::Useless) => Asked::No,
            None if self.pending.insert(key) => Asked::Queue,
            None => Asked::No,
        }
    }

    /// The pair's delta as worked out (`None`: not worth one), with at most `max` bytes kept.
    fn put(&mut self, key: Key, delta: Option<Bytes>, max: usize) {
        self.pending.remove(&key);
        let Some(delta) = delta else {
            if self.useless >= USELESS_REMEMBERED {
                self.by.retain(|_, kept| !matches!(kept, Kept::Useless));
                self.useless = 0;
            }
            match self.by.insert(key, Kept::Useless) {
                Some(Kept::Useless) => {}
                Some(Kept::Have { delta, .. }) => {
                    self.budget.release(delta.len());
                    self.useless += 1;
                }
                None => self.useless += 1,
            }
            return;
        };
        let size = delta.len();
        // Asked for, or it would not have been made: it stays for the first pass of the eviction.
        match self.by.insert(key, Kept::Have { delta, asked: true }) {
            // A pair is worked out once at a time, so nothing is replaced; if it were, the sums
            // stay right (the order then has the key twice: the second is found gone).
            Some(Kept::Have { delta, .. }) => self.budget.release(delta.len()),
            Some(Kept::Useless) => self.useless -= 1,
            None => {}
        }
        self.budget.add(key, size);
        let Deltas { by, budget, .. } = self;
        budget.evict(max, |key| {
            let Some(Kept::Have { delta, asked }) = by.get_mut(key) else {
                return Seen::Gone;
            };
            if std::mem::take(asked) {
                return Seen::Marked;
            }
            let size = delta.len();
            by.remove(key);
            Seen::Evicted(size)
        });
    }
}

static DELTAS: LazyLock<Mutex<Deltas>> = LazyLock::new(Default::default);

fn deltas() -> MutexGuard<'static, Deltas> {
    DELTAS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Counted for the log.
static MADE: AtomicU64 = AtomicU64::new(0);
static USELESS: AtomicU64 = AtomicU64::new(0);

/// One pair to work out. Neither the file nor its store is held by the queue.
struct Job {
    key: Key,
    file: Weak<FileEntry>,
    store: Weak<FileStore>,
    dictionary: [u8; 32],
}

/// The worker (src/background.rs): makes the deltas asked for, one at a time and at a lower
/// priority; once a minute it logs what it made.
static WORKER: LazyLock<Worker<Job>> = LazyLock::new(|| {
    let mut logged = (0, 0);
    Worker::start(
        "webfast-delta",
        QUEUE,
        10,
        LOG_EVERY,
        |job| async move { make(job) },
        move |dropped| {
            let now = (MADE.load(Ordering::Relaxed), USELESS.load(Ordering::Relaxed));
            if now != logged || dropped > 0 {
                let (deltas, used) = stored();
                tracing::info!(
                    deltas,
                    memory_kib = used / 1024,
                    made = now.0 - logged.0,
                    not_worth_one = now.1 - logged.1,
                    not_queued = dropped,
                    "dcz deltas of the site files"
                );
            }
            logged = now;
        },
    )
});

/// `file` as a `dcz` delta to the dictionary whose SHA-256 is `dictionary` — a file of `store`,
/// which the caller has checked — when the delta is kept. Otherwise `None`, and the delta is asked
/// for: made in the background, once, for the requests after it.
pub fn lookup(file: &Arc<FileEntry>, store: &Arc<FileStore>, dictionary: &[u8; 32]) -> Option<Bytes> {
    let of = file.sha256.as_ref()?;
    if file.len() > MAX_SIZE {
        return None;
    }
    let key = (half(of), half(dictionary));
    match deltas().ask(key) {
        Asked::Have(delta) => return Some(delta),
        Asked::No => return None,
        Asked::Queue => {}
    }
    let job = Job {
        key,
        file: Arc::downgrade(file),
        store: Arc::downgrade(store),
        dictionary: *dictionary,
    };
    if WORKER.submit(job).is_err() {
        deltas().pending.remove(&key);
    }
    None
}

fn make(job: Job) {
    // The file or the dictionary went while the pair waited: nothing to remember of it.
    let Some(delta) = worked_out(&job) else {
        deltas().pending.remove(&job.key);
        return;
    };
    match &delta {
        Some(_) => MADE.fetch_add(1, Ordering::Relaxed),
        None => USELESS.fetch_add(1, Ordering::Relaxed),
    };
    deltas().put(job.key, delta, KEPT);
}

/// The delta of a pair; `Some(None)` when it is not worth one; `None` when the file, its store or
/// the dictionary is gone.
fn worked_out(job: &Job) -> Option<Option<Bytes>> {
    let file = job.file.upgrade()?;
    let dictionary = job.store.upgrade()?.dictionary(&job.dictionary)?.bytes;
    if dictionary.len() > MAX_SIZE {
        return Some(None);
    }
    let content = file.body();
    let delta = dcz(&content, &dictionary, &job.dictionary);
    Some(delta.filter(|delta| delta.len() < content.len() && delta.len() <= MAX_DELTA))
}

/// The `dcz` encoding (RFC 9842 §5): a Zstandard skippable frame holding the dictionary's SHA-256,
/// then a Zstandard frame that uses the dictionary as a raw prefix, its window no larger than a
/// client must decode: the greater of 8 MB and 1.25 times the dictionary, at most 128 MB.
fn dcz(content: &[u8], dictionary: &[u8], hash: &[u8; 32]) -> Option<Bytes> {
    use zstd::zstd_safe::{CCtx, CParameter};
    let limit = (8u64 << 20).max(dictionary.len() as u64 * 5 / 4).min(128 << 20);
    let window_log = 63 - limit.leading_zeros();
    // Worked out once and kept: the strongest level for what a page loads, a little less beyond.
    let level = if content.len() <= 1 << 20 { 19 } else { 15 };
    let mut cctx = CCtx::create();
    cctx.set_parameter(CParameter::CompressionLevel(level)).ok()?;
    cctx.set_parameter(CParameter::WindowLog(window_log)).ok()?;
    cctx.ref_prefix(dictionary).ok()?;
    let mut frame = Vec::with_capacity(zstd::zstd_safe::compress_bound(content.len()));
    cctx.compress2(&mut frame, content).ok()?;
    let mut out = Vec::with_capacity(40 + frame.len());
    out.extend_from_slice(&[0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00]);
    out.extend_from_slice(hash);
    out.extend_from_slice(&frame);
    Some(Bytes::from(out))
}

/// The deltas kept and what they take (for the log, tests and diagnostics).
pub fn stored() -> (usize, usize) {
    let deltas = deltas();
    (deltas.budget.len(), deltas.budget.used())
}

/// What is known of a file and a dictionary, each named by its SHA-256 (tests, diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Never asked for (or forgotten since).
    Unknown,
    /// Asked for: waiting for the thread, or being worked out.
    Pending,
    /// A delta of this many bytes.
    Kept(usize),
    /// Worked out, and not worth a delta.
    Useless,
}

pub fn state(file: &[u8; 32], dictionary: &[u8; 32]) -> State {
    let key = (half(file), half(dictionary));
    let deltas = deltas();
    match deltas.by.get(&key) {
        Some(Kept::Have { delta, .. }) => State::Kept(delta.len()),
        Some(Kept::Useless) => State::Useless,
        None if deltas.pending.contains(&key) => State::Pending,
        None => State::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(file: u128) -> Key {
        (file, 7)
    }

    #[test]
    fn a_pair_is_queued_once_and_answered_when_it_is_made() {
        let mut deltas = Deltas::default();
        assert_eq!(deltas.ask(key(1)), Asked::Queue);
        // Everyone else asking meanwhile: no delta, and nothing more to work out.
        for _ in 0..100 {
            assert_eq!(deltas.ask(key(1)), Asked::No);
        }
        assert_eq!(deltas.ask(key(2)), Asked::Queue, "another pair is its own");
        deltas.put(key(1), Some(Bytes::from_static(b"delta")), KEPT);
        assert_eq!(deltas.ask(key(1)), Asked::Have(Bytes::from_static(b"delta")));
        assert!(!deltas.pending.contains(&key(1)) && deltas.pending.contains(&key(2)));
        assert_eq!((deltas.budget.len(), deltas.budget.used()), (1, 5));
    }

    #[test]
    fn a_pair_not_worth_a_delta_is_not_worked_out_again() {
        let mut deltas = Deltas::default();
        assert_eq!(deltas.ask(key(1)), Asked::Queue);
        deltas.put(key(1), None, KEPT);
        for _ in 0..100 {
            assert_eq!(deltas.ask(key(1)), Asked::No);
        }
        assert!(deltas.pending.is_empty());
        assert_eq!((deltas.useless, deltas.budget.used()), (1, 0));
        // The memory of such pairs is bounded: past it, it starts over (and they may be asked again).
        for file in 2..2 + USELESS_REMEMBERED as u128 + 5 {
            deltas.put(key(file), None, KEPT);
        }
        assert!(deltas.by.len() <= USELESS_REMEMBERED, "{} remembered", deltas.by.len());
        assert_eq!(deltas.useless, deltas.by.len());
        assert_eq!(deltas.ask(key(1)), Asked::Queue, "forgotten with the others");
    }

    #[test]
    fn the_deltas_not_asked_for_go_first() {
        let mut deltas = Deltas::default();
        let delta = Bytes::from(vec![0u8; 100]);
        for file in 0..4 {
            deltas.put(key(file), Some(delta.clone()), 400);
        }
        assert_eq!(deltas.budget.used(), 400);
        // A fifth: each was asked for when it was made, so each gets a round, and the oldest goes.
        deltas.put(key(4), Some(delta.clone()), 400);
        assert_eq!(deltas.budget.used(), 400);
        assert!(!deltas.by.contains_key(&key(0)), "the oldest");
        assert!(deltas.by.contains_key(&key(4)), "the one just made stays");
        // Two are asked for; a sixth comes: the first not asked for goes.
        assert!(matches!(deltas.ask(key(1)), Asked::Have(_)));
        assert!(matches!(deltas.ask(key(3)), Asked::Have(_)));
        deltas.put(key(5), Some(delta.clone()), 400);
        assert_eq!((deltas.budget.len(), deltas.budget.used()), (4, 400));
        assert!(!deltas.by.contains_key(&key(2)), "the first not asked for");
        for file in [1, 3, 4, 5] {
            assert!(deltas.by.contains_key(&key(file)), "{file}");
        }
        // What went is unknown again: asked for, it is worked out again.
        assert_eq!(deltas.ask(key(2)), Asked::Queue);
        // A pair found not worth a delta after all gives its bytes back.
        deltas.put(key(5), None, 400);
        assert_eq!(deltas.budget.used(), 300);
        assert_eq!(deltas.ask(key(5)), Asked::No);
    }

    #[test]
    fn a_delta_is_the_file_compressed_against_its_dictionary() {
        let old: Vec<u8> = (0..4000u32)
            .flat_map(|i| format!("line {i} of the old one\n").into_bytes())
            .collect();
        let mut new = old.clone();
        new.extend_from_slice(b"and one line more\n");
        let hash = [9u8; 32];
        let delta = dcz(&new, &old, &hash).unwrap();
        assert_eq!(&delta[..8], &[0x5e, 0x2a, 0x4d, 0x18, 0x20, 0, 0, 0]);
        assert_eq!(&delta[8..40], &hash);
        assert!(delta.len() < 200, "{} bytes", delta.len());
        let mut dctx = zstd::zstd_safe::DCtx::create();
        dctx.ref_prefix(&old).unwrap();
        let mut out = Vec::with_capacity(new.len());
        dctx.decompress(&mut out, &delta[40..]).unwrap();
        assert_eq!(out, new);
    }
}
