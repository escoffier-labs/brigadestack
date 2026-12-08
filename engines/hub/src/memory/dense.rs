//! Immutable dense snapshots. The writer appends small deltas after commit.
//! A background compactor captures a watermark and the writer replays its tail.
use super::{embedder::normalize_vector, index::Snapshot, writer};
use rusqlite::Connection;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// `memory_vector_log` rows the sweep keeps. A matrix whose watermark is
/// older than the oldest kept row reloads its embedder's vectors in full.
pub const LOG_KEEP: i64 = 4096;
/// How long a failed tail replay holds off the next compaction.
const REBUILD_RETRY: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub struct Segment {
    pub hashes: Vec<String>,
    pub matrix: Vec<f32>,
}
impl Segment {
    fn into_sorted(self, dimensions: usize) -> Self {
        if self.hashes.is_sorted() {
            return self;
        }
        let Self { hashes, matrix } = self;
        let mut rows: Vec<_> = hashes
            .into_iter()
            .enumerate()
            .map(|(index, hash)| {
                let start = index * dimensions;
                (hash, &matrix[start..start + dimensions])
            })
            .collect();
        rows.sort_by(|(left, _), (right, _)| left.cmp(right));

        let mut sorted = Self {
            hashes: Vec::with_capacity(rows.len()),
            matrix: Vec::with_capacity(matrix.len()),
        };
        for (hash, row) in rows {
            sorted.hashes.push(hash);
            sorted.matrix.extend_from_slice(row);
        }
        sorted
    }
}
#[derive(Clone, Default, Debug)]
pub struct Matrix {
    pub dimensions: usize,
    pub segments: Vec<Arc<Segment>>,
    pub rows: usize,
    pub indexed_seq: i64,
    /// The last `memory_vector_log` row this matrix reflects.
    pub log_seq: i64,
    /// Some (even if empty) records that a deletion took effect since compaction.
    pub(super) dead: Option<Arc<HashSet<String>>>,
    /// Materialized rows beyond the first row for each distinct hash.
    pub(super) duplicate_rows: usize,
}
impl Matrix {
    fn contains_row(&self, hash: &str) -> bool {
        // Full loads, deltas, and compactions all store hashes in sorted order.
        let compare = |known: &String| {
            #[cfg(test)]
            tests::record_hash_touches(1);
            known.as_str().cmp(hash)
        };
        self.segments.iter().any(|segment| {
            let hashes = &segment.hashes;
            hashes.last().is_some_and(|last| !compare(last).is_lt())
                && hashes.binary_search_by(compare).is_ok()
        })
    }

    /// Whether a stored row for `hash` may score. Only meaningful for hashes
    /// that have a row in some segment; scoring, listing and compaction walk
    /// stored rows, so they use this.
    fn has_row(&self, hash: &str) -> bool {
        self.dead.as_ref().is_none_or(|dead| {
            #[cfg(test)]
            tests::record_hash_touches(1);
            !dead.contains(hash)
        })
    }

    /// The old live-set answer: with no tombstones it is true for any hash,
    /// stored or not; with tombstones it is true only for a stored hash that
    /// is not tombstoned. Outside tests only the refresh path uses it, after
    /// checking for tombstones, to decide whether a removed hash was live.
    fn has(&self, hash: &str) -> bool {
        self.has_row(hash) && (self.dead.is_none() || self.contains_row(hash))
    }

    fn dead_mut(&mut self) -> &mut HashSet<String> {
        let dead = self.dead.get_or_insert_with(Arc::default);
        #[cfg(test)]
        if Arc::strong_count(dead) > 1 {
            tests::record_hash_touches(dead.len());
        }
        Arc::make_mut(dead)
    }
    /// Whether any row can still score. A matrix with no rows, or whose rows
    /// were all collected, ranks nothing until a rebuild compacts it.
    pub fn has_live_rows(&self) -> bool {
        self.rows > 0
            && self
                .dead
                .as_ref()
                .is_none_or(|dead| self.rows > self.duplicate_rows + dead.len())
    }
    pub fn hashes(&self) -> HashSet<&str> {
        self.segments
            .iter()
            .flat_map(|s| s.hashes.iter().map(String::as_str))
            .filter(|h| self.has_row(h))
            .collect()
    }
    pub fn score(&self, snapshot: &Snapshot, allowed: &[bool], query: &[f32]) -> Vec<(u32, f64)> {
        self.score_rows(snapshot, allowed, query, || {})
    }

    /// `on_score` runs once per dot product, so a hash with rows in two
    /// segments counts twice while giving one hit.
    fn score_rows(
        &self,
        snapshot: &Snapshot,
        allowed: &[bool],
        query: &[f32],
        mut on_score: impl FnMut(),
    ) -> Vec<(u32, f64)> {
        if query.len() != self.dimensions {
            return Vec::new();
        }
        let visible = snapshot.live(allowed);
        // The keys limit scoring to hashes used by visible documents.
        let mut scores: HashMap<&str, Option<f64>> = visible
            .iter()
            .map(|&n| (snapshot.doc(n).content_hash.as_ref(), None))
            .collect();
        for segment in &self.segments {
            for (hash, row) in segment
                .hashes
                .iter()
                .zip(segment.matrix.chunks_exact(self.dimensions))
            {
                if !self.has_row(hash) {
                    continue;
                }
                let Some(score) = scores.get_mut(hash.as_str()) else {
                    continue;
                };
                on_score();
                // A later segment can replace an earlier row for this hash.
                *score = Some(
                    row.iter()
                        .zip(query)
                        .map(|(a, b)| *a as f64 * *b as f64)
                        .sum::<f64>(),
                );
            }
        }
        visible
            .into_iter()
            .filter_map(|n| {
                scores
                    .get(&*snapshot.doc(n).content_hash)
                    .copied()
                    .flatten()
                    .map(|score| (n, score))
            })
            .collect()
    }
    pub fn compact(&self) -> Self {
        // Latest append wins when a collected hash was embedded again.
        let mut latest = HashMap::new();
        for old in &self.segments {
            for (hash, row) in old
                .hashes
                .iter()
                .zip(old.matrix.chunks_exact(self.dimensions))
            {
                if self.has_row(hash) {
                    latest.insert(hash.clone(), row);
                }
            }
        }
        let mut hashes: Vec<_> = latest.keys().cloned().collect();
        hashes.sort();
        let mut matrix = Vec::with_capacity(hashes.len() * self.dimensions);
        for hash in &hashes {
            matrix.extend_from_slice(latest[hash]);
        }
        let rows = hashes.len();
        Self {
            dimensions: self.dimensions,
            segments: vec![Arc::new(
                Segment { hashes, matrix }.into_sorted(self.dimensions),
            )],
            rows,
            indexed_seq: self.indexed_seq,
            log_seq: self.log_seq,
            dead: None,
            duplicate_rows: 0,
        }
    }
    fn needs_rebuild(&self) -> bool {
        let main = self.segments.first().map_or(0, |s| s.hashes.len());
        self.segments.len() > 1 && (self.rows - main) * 10 > main
            || self
                .dead
                .as_ref()
                .is_some_and(|dead| (self.duplicate_rows + dead.len()) * 10 > self.rows)
    }
}
pub struct Rebuilt {
    id: String,
    matrix: Matrix,
    epoch: u64,
}
#[derive(Default)]
pub struct Index {
    publication: Mutex<()>,
    matrices: RwLock<HashMap<String, Arc<Matrix>>>,
    active: RwLock<Option<(String, usize)>>,
    /// Whether the active endpoint may receive text that scans private
    /// (S18). Set with `configure`, read by the writer when it queues jobs.
    private_ok: AtomicBool,
    sender: Mutex<Option<tokio::sync::mpsc::WeakSender<writer::Job>>>,
    epoch: AtomicU64,
    rebuilding: AtomicBool,
    /// Set when a tail replay failed, so the tick does not compact every second.
    rebuild_failed: Mutex<Option<Instant>>,
    stopping: AtomicBool,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    completed: tokio::sync::Notify,
    #[cfg(test)]
    gate: Mutex<Option<Arc<Gate>>>,
    /// Test only: the next first load sleeps this long before it scans.
    #[cfg(test)]
    load_delay: Mutex<Option<Duration>>,
}
#[cfg(test)]
pub struct Gate {
    pub started: std::sync::Barrier,
    pub release: std::sync::Barrier,
}
impl Index {
    pub fn current(&self, id: &str) -> Option<Arc<Matrix>> {
        self.matrices.read().unwrap().get(id).cloned()
    }
    /// The active embedder id, which `put` and `retire` queue jobs for.
    pub fn active_id(&self) -> Option<String> {
        self.active
            .read()
            .unwrap()
            .as_ref()
            .map(|(id, _)| id.clone())
    }
    /// Private text is queued for the active embedder only when its endpoint is loopback.
    pub fn private_ok(&self) -> bool {
        self.private_ok.load(Ordering::SeqCst)
    }
    pub fn set_private_ok(&self, allowed: bool) {
        self.private_ok.store(allowed, Ordering::SeqCst);
    }
    pub fn attach(&self, sender: tokio::sync::mpsc::WeakSender<writer::Job>) {
        *self.sender.lock().unwrap() = Some(sender);
    }
    pub fn configure(&self, active: Option<(String, usize)>) {
        let _publication = self.publication.lock().unwrap();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        if active.is_none() {
            self.matrices.write().unwrap().clear();
        }
        *self.active.write().unwrap() = active;
    }
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.lock().unwrap().take() {
            let _ = thread.join();
        }
    }
    pub fn drop_id(&self, id: &str) {
        let _publication = self.publication.lock().unwrap();
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.matrices.write().unwrap().remove(id);
    }
    fn heads(db: &Connection) -> rusqlite::Result<(i64, i64)> {
        db.query_row("SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='memory_vector_log'),0),COALESCE((SELECT max(seq) FROM memory_events),0)", [], |r| Ok((r.get(0)?, r.get(1)?)))
    }
    fn decode(bytes: Vec<u8>, dimensions: usize) -> rusqlite::Result<Vec<f32>> {
        if bytes.len() != dimensions * 4 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let floats = bytes
            .chunks_exact(4)
            .map(|b| f32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        normalize_vector(floats, dimensions).map_err(|_| rusqlite::Error::InvalidQuery)
    }
    /// Every vector of one embedder, through `memory_vectors_embedder`.
    fn load(
        db: &Connection,
        id: &str,
        dimensions: usize,
        heads: (i64, i64),
    ) -> rusqlite::Result<Matrix> {
        let mut segment = Segment {
            hashes: Vec::new(),
            matrix: Vec::new(),
        };
        let mut stmt = db.prepare("SELECT content_hash,vector FROM memory_vectors WHERE embedder_id=?1 AND normalizer_version=1 ORDER BY content_hash")?;
        let mut rows = stmt.query([id])?;
        while let Some(row) = rows.next()? {
            segment.hashes.push(row.get(0)?);
            segment
                .matrix
                .extend(Self::decode(row.get(1)?, dimensions)?);
        }
        let rows = segment.hashes.len();
        let segment = segment.into_sorted(dimensions);
        Ok(Matrix {
            dimensions,
            segments: if rows == 0 {
                Vec::new()
            } else {
                vec![Arc::new(segment)]
            },
            rows,
            indexed_seq: heads.1,
            log_seq: heads.0,
            dead: None,
            duplicate_rows: 0,
        })
    }
    /// Replay the vector log after the base's watermark. A commit that did
    /// not touch vectors costs two primary-key reads and no vector scan.
    fn delta(db: &Connection, id: &str, base: &Matrix) -> rusqlite::Result<Matrix> {
        let heads = Self::heads(db)?;
        if heads.0 == base.log_seq {
            return Ok(Matrix {
                indexed_seq: heads.1,
                ..base.clone()
            });
        }
        let oldest: Option<i64> =
            db.query_row("SELECT min(seq) FROM memory_vector_log", [], |r| r.get(0))?;
        let fresh = base.log_seq == 0 && base.rows == 0;
        if fresh || heads.0 < base.log_seq || oldest.is_none_or(|o| o > base.log_seq + 1) {
            return Self::load(db, id, base.dimensions, heads);
        }
        // Only each hash's last operation in the tail decides its state.
        let mut last = BTreeMap::new();
        let mut log_seq = heads.0;
        {
            let mut stmt = db.prepare("SELECT seq,content_hash,present FROM memory_vector_log WHERE seq>?1 AND embedder_id=?2 ORDER BY seq")?;
            let mut rows = stmt.query(rusqlite::params![base.log_seq, id])?;
            while let Some(row) = rows.next()? {
                log_seq = log_seq.max(row.get(0)?);
                last.insert(row.get::<_, String>(1)?, row.get::<_, i64>(2)? != 0);
            }
        }
        let mut segment = Segment {
            hashes: Vec::new(),
            matrix: Vec::new(),
        };
        let mut removed = Vec::new();
        let mut stmt = db.prepare("SELECT vector FROM memory_vectors WHERE embedder_id=?1 AND normalizer_version=1 AND content_hash=?2")?;
        for (hash, present) in last {
            let vector: Option<Vec<u8>> = if present {
                stmt.query_row(rusqlite::params![id, &hash], |r| r.get(0))
                    .map(Some)
                    .or_else(|e| match e {
                        rusqlite::Error::QueryReturnedNoRows => Ok(None),
                        e => Err(e),
                    })?
            } else {
                None
            };
            match vector {
                Some(bytes) => {
                    segment.matrix.extend(Self::decode(bytes, base.dimensions)?);
                    segment.hashes.push(hash);
                }
                None => removed.push(hash),
            }
        }
        let mut next = Matrix {
            indexed_seq: heads.1,
            log_seq,
            ..base.clone()
        };
        for hash in removed {
            let was_live = if base.dead.is_some() {
                base.has(&hash)
            } else {
                base.contains_row(&hash)
            };
            if was_live {
                #[cfg(test)]
                tests::record_hash_touches(1);
                next.dead_mut().insert(hash);
            }
        }
        let segment = segment.into_sorted(base.dimensions);
        // `base` is the row set before this delta; the new segment is not in it yet.
        for hash in &segment.hashes {
            next.duplicate_rows += usize::from(base.contains_row(hash));
            if !next.has_row(hash) {
                #[cfg(test)]
                tests::record_hash_touches(1);
                next.dead_mut().remove(hash);
            }
        }
        next.rows += segment.hashes.len();
        if !segment.hashes.is_empty() {
            next.segments.push(Arc::new(segment));
        }
        Ok(next)
    }
    /// The first load of one embedder. It scans every vector row, so it runs
    /// without `publication`: the writer's commit path takes that lock, and a
    /// retry must not park every write and reply for the length of the scan.
    /// Only the install holds it, after the epoch check and the tail replay.
    /// When the caller holds one read snapshot, as `Store::load_dense` does,
    /// that replay sees no newer rows. The caller refreshes once more on a
    /// fresh reader after the install.
    fn load_first(
        self: &Arc<Self>,
        db: &Connection,
        id: &str,
        dimensions: usize,
    ) -> rusqlite::Result<Arc<Matrix>> {
        let epoch = self.epoch.load(Ordering::SeqCst);
        let heads = Self::heads(db)?;
        #[cfg(test)]
        if let Some(delay) = self.load_delay.lock().unwrap().take() {
            std::thread::sleep(delay);
        }
        let base = Self::load(db, id, dimensions, heads)?;
        let _publication = self.publication.lock().unwrap();
        if let Some(installed) = self.current(id) {
            return Ok(installed);
        }
        if self.epoch.load(Ordering::SeqCst) != epoch {
            // A mode switch or drop ran during the scan. Fail so the caller
            // retries against the current configuration.
            return Err(rusqlite::Error::InvalidQuery);
        }
        let next = Arc::new(Self::delta(db, id, &base)?);
        self.matrices
            .write()
            .unwrap()
            .insert(id.into(), next.clone());
        if next.needs_rebuild() {
            self.rebuild(id, next.clone());
        }
        Ok(next)
    }
    pub fn refresh(
        self: &Arc<Self>,
        db: &Connection,
        id: &str,
        dimensions: usize,
    ) -> rusqlite::Result<Arc<Matrix>> {
        // The first load installs a matrix even when it holds no row, so
        // "no matrix" always means "no load has succeeded yet".
        if self.current(id).is_none() {
            return self.load_first(db, id, dimensions);
        }
        let _publication = self.publication.lock().unwrap();
        let Some(old) = self.current(id) else {
            // Dropped between the check and the lock. The next load installs.
            return Err(rusqlite::Error::InvalidQuery);
        };
        let next = Self::delta(db, id, &old)?;
        if next.log_seq == old.log_seq && next.indexed_seq == old.indexed_seq {
            if old.needs_rebuild() {
                self.rebuild(id, old.clone());
            }
            return Ok(old);
        }
        let next = Arc::new(next);
        self.matrices
            .write()
            .unwrap()
            .insert(id.into(), next.clone());
        if next.needs_rebuild() {
            self.rebuild(id, next.clone());
        }
        Ok(next)
    }
    /// Called by the memory writer only after releasing both write locks.
    /// With no matrix installed it does nothing: the first load belongs to
    /// `start_retrieval` and the scheduler's retry, never to the writer thread.
    pub fn after_commit(self: &Arc<Self>, db: &Connection) {
        let active = self.active.read().unwrap().clone();
        if let Some((id, dimensions)) = active {
            if self.current(&id).is_some() {
                let _ = self.refresh(db, &id, dimensions);
            }
        }
    }
    fn rebuild(self: &Arc<Self>, id: &str, captured: Arc<Matrix>) {
        if self.stopping.load(Ordering::SeqCst)
            || self.rebuilding.load(Ordering::SeqCst)
            || self
                .rebuild_failed
                .lock()
                .unwrap()
                .is_some_and(|at| at.elapsed() < REBUILD_RETRY)
        {
            return;
        }
        let sender = self.sender.lock().unwrap().clone();
        let Some(sender) = sender else {
            return;
        };
        if self.rebuilding.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(thread) = self.thread.lock().unwrap().take() {
            let _ = thread.join();
        }
        let weak = Arc::downgrade(self);
        let id = id.to_string();
        let epoch = self.epoch.load(Ordering::SeqCst);
        #[cfg(test)]
        let gate = self.gate.lock().unwrap().take();
        let thread = std::thread::Builder::new()
            .name("memory-dense-rebuild".into())
            .spawn(move || {
                #[cfg(test)]
                if let Some(gate) = gate {
                    gate.started.wait();
                    gate.release.wait();
                }
                let rebuilt = Rebuilt {
                    id,
                    matrix: captured.compact(),
                    epoch,
                };
                if let Some(index) = weak.upgrade() {
                    let sent = !index.stopping.load(Ordering::SeqCst)
                        && sender.upgrade().is_some_and(|sender| {
                            sender
                                .try_send(writer::Job::DenseRebuilt(Box::new(rebuilt)))
                                .is_ok()
                        });
                    if !sent {
                        index.rebuilding.store(false, Ordering::SeqCst);
                        index.completed.notify_waiters();
                    }
                }
            });
        match thread {
            Ok(thread) => *self.thread.lock().unwrap() = Some(thread),
            Err(_) => {
                self.rebuilding.store(false, Ordering::SeqCst);
                self.completed.notify_waiters();
            }
        }
    }
    /// The writer replays the committed tail and atomically publishes. A
    /// rebuild captured before a mode switch or drop cannot resurrect rows.
    pub fn installed(&self, rebuilt: Rebuilt, db: &Connection) {
        let _publication = self.publication.lock().unwrap();
        if !self.stopping.load(Ordering::SeqCst)
            && self.epoch.load(Ordering::SeqCst) == rebuilt.epoch
        {
            match Self::delta(db, &rebuilt.id, &rebuilt.matrix) {
                Ok(next) => {
                    *self.rebuild_failed.lock().unwrap() = None;
                    self.matrices
                        .write()
                        .unwrap()
                        .insert(rebuilt.id, Arc::new(next));
                }
                Err(_) => *self.rebuild_failed.lock().unwrap() = Some(Instant::now()),
            }
        }
        self.rebuilding.store(false, Ordering::SeqCst);
        self.completed.notify_waiters();
    }
    #[cfg(test)]
    pub fn delay_next_load(&self, delay: Duration) {
        *self.load_delay.lock().unwrap() = Some(delay);
    }
    #[cfg(test)]
    pub fn rebuild_held(&self) -> bool {
        self.rebuild_failed.lock().unwrap().is_some()
    }
    #[cfg(test)]
    pub fn pause_next(&self) -> Arc<Gate> {
        let gate = Arc::new(Gate {
            started: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
        });
        *self.gate.lock().unwrap() = Some(gate.clone());
        gate
    }
    #[cfg(test)]
    pub async fn wait_rebuild(&self) {
        loop {
            let wait = self.completed.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();
            if !self.rebuilding.load(Ordering::SeqCst) {
                return;
            }
            wait.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::index::{Builder, Card};
    use std::hint::black_box;

    fn score_reference(
        matrix: &Matrix,
        snapshot: &Snapshot,
        allowed: &[bool],
        query: &[f32],
    ) -> Vec<(u32, f64)> {
        if query.len() != matrix.dimensions {
            return Vec::new();
        }
        let mut scores = HashMap::new();
        for segment in &matrix.segments {
            for (hash, row) in segment
                .hashes
                .iter()
                .zip(segment.matrix.chunks_exact(matrix.dimensions))
            {
                if matrix.has_row(hash) {
                    scores.insert(
                        hash.as_str(),
                        row.iter()
                            .zip(query)
                            .map(|(a, b)| *a as f64 * *b as f64)
                            .sum::<f64>(),
                    );
                }
            }
        }
        snapshot
            .live(allowed)
            .into_iter()
            .filter_map(|n| scores.get(&*snapshot.doc(n).content_hash).map(|s| (n, *s)))
            .collect()
    }

    fn card(scope: usize, id: usize, hash: &str) -> Card {
        Card {
            scope: format!("scope-{scope}"),
            card_id: format!("card-{id}"),
            revision: 1,
            content_hash: hash.into(),
            trust: "human".into(),
            text: "Synthetic card".into(),
            automated: false,
        }
    }

    fn samples(seed: u32) -> impl Iterator<Item = f32> {
        let mut state = seed;
        std::iter::from_fn(move || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            Some((state >> 8) as f32 / 16_777_216.0 - 0.5)
        })
    }

    fn segment(hashes: &[&str], matrix: Vec<f32>) -> Arc<Segment> {
        assert!(hashes.is_sorted(), "dense segment hashes must be sorted");
        Arc::new(Segment {
            hashes: hashes.iter().map(|hash| (*hash).into()).collect(),
            matrix,
        })
    }

    #[test]
    fn dense_segment_sort_preserves_rows() {
        let segment = Segment {
            hashes: ["third", "first", "second"].map(String::from).to_vec(),
            matrix: vec![5.0, 6.0, 1.0, -0.0, 3.0, 4.0],
        }
        .into_sorted(2);

        assert_eq!(segment.hashes, ["first", "second", "third"]);
        let expected: [f32; 6] = [1.0, -0.0, 3.0, 4.0, 5.0, 6.0];
        assert!(
            segment
                .matrix
                .iter()
                .map(|value| value.to_bits())
                .eq(expected.map(f32::to_bits))
        );
    }

    fn mixed_scopes() -> (Matrix, Arc<Snapshot>, Vec<f32>) {
        let query = vec![1.0; 7];
        // Rows of one sample block, reordered so the hashes are sorted while
        // each hash keeps its own row.
        let block: Vec<f32> = samples(101).take(28).collect();
        let main = segment(
            &["deleted", "other", "overlap", "retired"],
            [2, 3, 0, 1]
                .iter()
                .flat_map(|&row| block[row * 7..row * 7 + 7].iter().copied())
                .collect(),
        );
        let delta = segment(&["overlap", "visible"], samples(103).take(14).collect());
        let hidden = segment(&["best"], query.clone());
        let matrix = Matrix {
            dimensions: query.len(),
            segments: vec![main, delta, hidden],
            rows: 7,
            dead: Some(Arc::new(HashSet::from([String::from("deleted")]))),
            duplicate_rows: 1,
            ..Matrix::default()
        };
        let snapshot = Builder::from_cards(
            [
                card(0, 0, "overlap"),
                card(1, 1, "best"),
                card(0, 2, "retired"),
                card(0, 2, "visible"), // Supersedes document 2.
                card(2, 4, "other"),
                card(0, 5, "overlap"),
                card(0, 6, "deleted"),
                card(1, 7, "overlap"),
            ],
            1,
        )
        .snapshot();
        (matrix, snapshot, query)
    }

    fn score_bits(scores: Vec<(u32, f64)>) -> Vec<(u32, u64)> {
        scores
            .into_iter()
            .map(|(n, score)| (n, score.to_bits()))
            .collect()
    }

    #[test]
    fn dense_scoped_score_matches_full_scan_bits_and_order() {
        let (matrix, snapshot, query) = mixed_scopes();
        for (allowed, query) in [
            ([true; 3], query.as_slice()),
            ([true, false, false], query.as_slice()),
            ([false; 3], query.as_slice()),
            ([true; 3], &query[..query.len() - 1]),
        ] {
            assert_eq!(
                score_bits(matrix.score(&snapshot, &allowed, query)),
                score_bits(score_reference(&matrix, &snapshot, &allowed, query)),
                "mask {allowed:?}, query length {}",
                query.len(),
            );
        }
    }

    #[test]
    fn dense_scoped_score_excludes_the_highest_scoring_disallowed_document() {
        let (matrix, snapshot, query) = mixed_scopes();
        let allowed = [true, false, false];
        let scores = matrix.score(&snapshot, &allowed, &query);
        let visible = snapshot.live(&allowed);
        assert_eq!(visible, [0, 3, 5, 6]);
        assert!(scores.iter().all(|(n, _)| visible.contains(n)));
        let all_scores = score_reference(&matrix, &snapshot, &[true; 3], &query);
        let best = snapshot.top(all_scores, 1)[0];
        assert_eq!(best, (1, 7.0));
        assert!(scores.iter().all(|&(_, score)| score < best.1));
        let ranked = snapshot.top(scores, visible.len());
        let mut ranked_docs: Vec<_> = ranked.into_iter().map(|(n, _)| n).collect();
        ranked_docs.sort_unstable();
        // Document 6 is visible but its only row was deleted, so it has no score.
        assert_eq!(ranked_docs, [0, 3, 5]);
        assert!(ranked_docs.iter().all(|n| visible.contains(n)));
    }

    fn even_scopes(rows: usize, dimensions: usize) -> (Matrix, Arc<Snapshot>) {
        let hashes: Vec<_> = (0..rows).map(|n| format!("{n:064x}")).collect();
        let cards = hashes
            .iter()
            .enumerate()
            .map(|(n, hash)| card(n % 10, n, hash));
        let snapshot = Builder::from_cards(cards, 1).snapshot();
        let matrix = Matrix {
            dimensions,
            segments: vec![Arc::new(Segment {
                hashes,
                matrix: samples(107).take(rows * dimensions).collect(),
            })],
            rows,
            ..Matrix::default()
        };
        (matrix, snapshot)
    }

    #[test]
    fn dense_scoped_score_counts_only_wanted_rows() {
        let (matrix, snapshot) = even_scopes(100, 2);
        let mut allowed = [false; 10];
        allowed[0] = true;
        for (allowed, expected) in [(allowed, 10), ([true; 10], 100)] {
            let mut scored = 0;
            let hits = matrix.score_rows(&snapshot, &allowed, &[0.5, -0.5], || scored += 1);
            assert_eq!(hits.len(), expected);
            assert_eq!(scored, expected);
        }
    }

    const TEST_EMBEDDER: &str = "dense-test";

    #[derive(Clone, Copy)]
    enum VectorOp {
        Add(u32),
        Delete,
        Missing,
    }

    fn vector_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE memory_events(seq INTEGER PRIMARY KEY);
             CREATE TABLE memory_vectors(
                 embedder_id TEXT, normalizer_version INTEGER, content_hash TEXT, vector BLOB,
                 PRIMARY KEY(embedder_id, normalizer_version, content_hash)
             );
             CREATE TABLE memory_vector_log(
                 seq INTEGER PRIMARY KEY AUTOINCREMENT, embedder_id TEXT, content_hash TEXT,
                 present INTEGER
             );",
        )
        .unwrap();
        db
    }

    fn vector_commit(db: &mut Connection, dimensions: usize, ops: &[(&str, VectorOp)]) {
        let tx = db.transaction().unwrap();
        for &(hash, op) in ops {
            match op {
                VectorOp::Add(seed) => {
                    let bytes: Vec<_> = samples(seed)
                        .take(dimensions)
                        .flat_map(f32::to_le_bytes)
                        .collect();
                    tx.execute(
                        "INSERT OR REPLACE INTO memory_vectors VALUES(?1, 1, ?2, ?3)",
                        rusqlite::params![TEST_EMBEDDER, hash, bytes],
                    )
                    .unwrap();
                }
                VectorOp::Delete | VectorOp::Missing => {
                    tx.execute(
                        "DELETE FROM memory_vectors WHERE embedder_id=?1 AND content_hash=?2",
                        rusqlite::params![TEST_EMBEDDER, hash],
                    )
                    .unwrap();
                }
            }
            tx.execute(
                "INSERT INTO memory_vector_log(embedder_id, content_hash, present) VALUES(?1, ?2, ?3)",
                rusqlite::params![TEST_EMBEDDER, hash, !matches!(op, VectorOp::Delete)],
            )
            .unwrap();
        }
        tx.execute("INSERT INTO memory_events DEFAULT VALUES", [])
            .unwrap();
        tx.commit().unwrap();
    }

    fn seed_vectors(db: &mut Connection, dimensions: usize, rows: u32) -> Vec<String> {
        let hashes: Vec<_> = (0..rows).map(|n| format!("{n:064x}")).collect();
        let ops: Vec<_> = hashes
            .iter()
            .zip(1..)
            .map(|(hash, seed)| (hash.as_str(), VectorOp::Add(seed)))
            .collect();
        vector_commit(db, dimensions, &ops);
        hashes
    }

    struct LiveModel {
        segments: Vec<Arc<Segment>>,
        live: Option<HashSet<String>>,
        dimensions: usize,
    }

    impl LiveModel {
        fn has(&self, hash: &str) -> bool {
            self.live.as_ref().is_none_or(|live| live.contains(hash))
        }

        fn hashes(&self) -> HashSet<&str> {
            self.segments
                .iter()
                .flat_map(|s| s.hashes.iter().map(String::as_str))
                .filter(|hash| self.has(hash))
                .collect()
        }

        fn rows(&self) -> usize {
            self.segments.iter().map(|s| s.hashes.len()).sum()
        }

        fn needs_rebuild(&self) -> bool {
            let rows = self.rows();
            let main = self.segments.first().map_or(0, |s| s.hashes.len());
            self.segments.len() > 1 && (rows - main) * 10 > main
                || self
                    .live
                    .as_ref()
                    .is_some_and(|live| (rows - live.len()) * 10 > rows)
        }

        fn delta(&mut self, ops: &[(&str, VectorOp)]) {
            let last: BTreeMap<_, _> = ops.iter().copied().collect();
            let mut appended = Segment {
                hashes: Vec::new(),
                matrix: Vec::new(),
            };
            let mut removed = Vec::new();
            for (hash, op) in last {
                if let VectorOp::Add(seed) = op {
                    let sample: Vec<_> = samples(seed).take(self.dimensions).collect();
                    appended
                        .matrix
                        .extend(normalize_vector(sample, self.dimensions).unwrap());
                    appended.hashes.push(hash.to_owned());
                } else {
                    removed.push(hash);
                }
            }
            let known = (!removed.is_empty() || self.live.is_some()).then(|| self.hashes());
            let removes = known
                .as_ref()
                .is_some_and(|known| removed.iter().any(|hash| known.contains(hash)));
            if removes || self.live.is_some() {
                let mut live = self.live.clone().unwrap_or_else(|| {
                    known
                        .unwrap_or_default()
                        .into_iter()
                        .map(String::from)
                        .collect()
                });
                for hash in removed {
                    live.remove(hash);
                }
                live.extend(appended.hashes.iter().cloned());
                self.live = Some(live);
            }
            if !appended.hashes.is_empty() {
                self.segments.push(Arc::new(appended));
            }
        }

        fn latest(&self) -> BTreeMap<&str, &[f32]> {
            self.segments
                .iter()
                .flat_map(|s| {
                    s.hashes
                        .iter()
                        .map(String::as_str)
                        .zip(s.matrix.chunks_exact(self.dimensions))
                })
                .filter(|(hash, _)| self.has(hash))
                .collect()
        }

        fn score(&self, snapshot: &Snapshot, allowed: &[bool], query: &[f32]) -> Vec<(u32, f64)> {
            let latest = self.latest();
            snapshot
                .live(allowed)
                .into_iter()
                .filter_map(|n| {
                    latest.get(&*snapshot.doc(n).content_hash).map(|row| {
                        let score = row
                            .iter()
                            .zip(query)
                            .map(|(&a, &b)| f64::from(a) * f64::from(b))
                            .sum();
                        (n, score)
                    })
                })
                .collect()
        }
    }

    #[test]
    fn dense_delta_matches_live_set_model() {
        let dimensions = 3;
        let mut db = vector_db();
        let hashes = seed_vectors(&mut db, dimensions, 40);
        let extra: Vec<_> = (40..48).map(|n| format!("{n:064x}")).collect();
        let all: Vec<_> = hashes.iter().chain(&extra).map(String::as_str).collect();
        let snapshot = Builder::from_cards(
            all.iter().enumerate().map(|(n, hash)| card(n % 2, n, hash)),
            1,
        )
        .snapshot();
        let mut current =
            Index::load(&db, TEST_EMBEDDER, dimensions, Index::heads(&db).unwrap()).unwrap();
        let mut reference = LiveModel {
            segments: current.segments.clone(),
            live: None,
            dimensions,
        };
        let mut seen: HashSet<_> = all[..40].iter().copied().collect();
        let mut seed = 137_u32;
        for step in 0..120 {
            let ops = match step {
                0 => vec![(all[0], VectorOp::Delete), (all[40], VectorOp::Delete)],
                1 => vec![(all[41], VectorOp::Missing)],
                2 => vec![(all[0], VectorOp::Add(51))],
                3 => vec![(all[1], VectorOp::Delete), (all[1], VectorOp::Add(53))],
                4 => vec![(all[2], VectorOp::Missing)],
                5 => vec![(all[2], VectorOp::Delete)],
                6 => all[3..6]
                    .iter()
                    .map(|hash| (*hash, VectorOp::Delete))
                    .collect(),
                7 => all[..40]
                    .iter()
                    .map(|hash| (*hash, VectorOp::Delete))
                    .collect(),
                _ => (0..(step % 4 + 1))
                    .map(|_| {
                        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        let hash = all[(seed >> 16) as usize % all.len()];
                        let op = match (seed >> 24) % 4 {
                            0 => VectorOp::Delete,
                            1 => VectorOp::Missing,
                            _ => VectorOp::Add(seed),
                        };
                        (hash, op)
                    })
                    .collect(),
            };
            seen.extend(ops.iter().map(|(hash, _)| *hash));
            vector_commit(&mut db, dimensions, &ops);
            current = Index::delta(&db, TEST_EMBEDDER, &current).unwrap();
            reference.delta(&ops);
            for hash in &seen {
                assert_eq!(
                    current.has(hash),
                    reference.has(hash),
                    "step {step}, hash {hash}"
                );
            }
            assert_eq!(current.hashes(), reference.hashes(), "step {step}");
            assert_eq!(
                current.has_live_rows(),
                reference.rows() > 0 && reference.live.as_ref().is_none_or(|live| !live.is_empty()),
                "step {step}"
            );
            assert_eq!(
                current.needs_rebuild(),
                reference.needs_rebuild(),
                "step {step}"
            );
            assert_eq!(current.rows, reference.rows(), "step {step}");
            for allowed in [[true, true], [true, false]] {
                let query = [0.25, -0.5, 0.75];
                assert_eq!(
                    score_bits(current.score(&snapshot, &allowed, &query)),
                    score_bits(reference.score(&snapshot, &allowed, &query)),
                    "step {step}, mask {allowed:?}"
                );
            }
            let compacted = current.compact();
            let latest = reference.latest();
            assert_eq!(
                compacted.segments[0]
                    .hashes
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                latest.keys().copied().collect::<Vec<_>>(),
                "step {step}"
            );
            assert_eq!(
                compacted.segments[0]
                    .matrix
                    .iter()
                    .flat_map(|v| v.to_le_bytes())
                    .collect::<Vec<_>>(),
                latest
                    .values()
                    .flat_map(|row| row.iter().flat_map(|v| v.to_le_bytes()))
                    .collect::<Vec<_>>(),
                "step {step}"
            );
            if step % 10 == 9 {
                let segment = Segment {
                    hashes: latest.keys().map(|hash| (*hash).to_owned()).collect(),
                    matrix: latest
                        .values()
                        .flat_map(|row| row.iter().copied())
                        .collect(),
                };
                reference.segments = vec![Arc::new(segment)];
                reference.live = None;
                current = compacted;
            }
        }
    }

    #[test]
    fn dense_scores_follow_vector_membership() {
        let mut db = vector_db();
        let hashes = seed_vectors(&mut db, 2, 2);
        let snapshot = Builder::from_cards(
            [
                card(0, 0, &hashes[0]),
                card(0, 1, &hashes[1]),
                card(1, 2, &hashes[0]),
            ],
            1,
        )
        .snapshot();
        let index = Arc::new(Index::default());
        let docs = |matrix: &Matrix| {
            matrix
                .score(&snapshot, &[true, true], &[0.5, -0.5])
                .into_iter()
                .map(|(n, _)| n)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            docs(&index.refresh(&db, TEST_EMBEDDER, 2).unwrap()),
            [0, 1, 2]
        );
        vector_commit(&mut db, 2, &[(&hashes[0], VectorOp::Delete)]);
        let after_delete = index.refresh(&db, TEST_EMBEDDER, 2).unwrap();
        assert_eq!(docs(&after_delete), [1]);
        for allowed in [[true, true], [false, true]] {
            assert!(
                after_delete
                    .score(&snapshot, &allowed, &[0.5, -0.5])
                    .into_iter()
                    .all(|(n, _)| snapshot.doc(n).content_hash.as_ref() != hashes[0].as_str())
            );
        }
        vector_commit(&mut db, 2, &[(&hashes[0], VectorOp::Add(77))]);
        assert_eq!(
            docs(&index.refresh(&db, TEST_EMBEDDER, 2).unwrap()),
            [0, 1, 2]
        );
    }

    thread_local! {
        static HASH_TOUCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn record_hash_touches(hashes: usize) {
        HASH_TOUCHES.with(|count| count.set(count.get() + hashes));
    }

    #[test]
    fn dense_refresh_hash_work_follows_the_delta() {
        let mut db = vector_db();
        let hashes = seed_vectors(&mut db, 2, 10_000);
        let index = Arc::new(Index::default());
        index.refresh(&db, TEST_EMBEDDER, 2).unwrap();
        vector_commit(&mut db, 2, &[(&hashes[0], VectorOp::Delete)]);
        index.refresh(&db, TEST_EMBEDDER, 2).unwrap();

        vector_commit(&mut db, 2, &[(&hashes[9_999], VectorOp::Delete)]);
        HASH_TOUCHES.set(0);
        index.refresh(&db, TEST_EMBEDDER, 2).unwrap();
        let touched = HASH_TOUCHES.get();
        assert!((1..=32).contains(&touched), "hashes touched: {touched}");
    }

    #[test]
    #[ignore = "explicit release-mode timing on a synthetic fixture"]
    fn bench_dense_refresh_commits() {
        let dimensions = 384;
        for delete in [false, true] {
            let mut medians = Vec::new();
            for _ in 0..3 {
                let mut db = vector_db();
                let hashes = seed_vectors(&mut db, dimensions, 20_000);
                let index = Arc::new(Index::default());
                index.refresh(&db, TEST_EMBEDDER, dimensions).unwrap();
                if delete {
                    vector_commit(&mut db, dimensions, &[(&hashes[0], VectorOp::Delete)]);
                    index.refresh(&db, TEST_EMBEDDER, dimensions).unwrap();
                }
                let mut times = Vec::new();
                for n in 20_000..20_050_u32 {
                    let hash = format!("{n:064x}");
                    vector_commit(&mut db, dimensions, &[(&hash, VectorOp::Add(n))]);
                    let start = Instant::now();
                    black_box(index.refresh(&db, TEST_EMBEDDER, dimensions).unwrap());
                    times.push(start.elapsed());
                }
                times.sort_unstable();
                medians.push((times[24].as_secs_f64() + times[25].as_secs_f64()) * 500.0);
            }
            medians.sort_by(f64::total_cmp);
            eprintln!(
                "delete={delete}: {:.6} ms per refresh (run medians: {medians:?})",
                medians[1]
            );
        }
    }

    #[test]
    #[ignore = "explicit release-mode timing on a synthetic fixture"]
    fn bench_dense_score_scoped() {
        type Scorer = fn(&Matrix, &Snapshot, &[bool], &[f32]) -> Vec<(u32, f64)>;

        let (matrix, snapshot) = even_scopes(20_000, 384);
        let queries: Vec<Vec<_>> = (201..251)
            .map(|seed| samples(seed).take(matrix.dimensions).collect())
            .collect();
        let mut one = [false; 10];
        one[0] = true;
        for (case, allowed) in [("one scope", one), ("all scopes", [true; 10])] {
            let mut base = Vec::new();
            let mut head = Vec::new();
            for (n, query) in queries.iter().enumerate() {
                let time = |score: Scorer| {
                    let start = Instant::now();
                    black_box(score(&matrix, &snapshot, &allowed, black_box(query)));
                    start.elapsed()
                };
                if n % 2 == 0 {
                    base.push(time(score_reference));
                    head.push(time(Matrix::score));
                } else {
                    head.push(time(Matrix::score));
                    base.push(time(score_reference));
                }
            }
            let median_ms = |mut times: Vec<Duration>| {
                times.sort_unstable();
                (times[24].as_secs_f64() + times[25].as_secs_f64()) * 500.0
            };
            eprintln!(
                "{case}: base={:.3} ms head={:.3} ms",
                median_ms(base),
                median_ms(head)
            );
        }
    }
}
