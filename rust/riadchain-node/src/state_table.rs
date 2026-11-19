//! Ordered state tables with portable memory storage and isolated native snapshots.
//!
//! Native tables share a pinned SQLite read transaction. Changes stay in a small
//! table-local overlay until the durable facade publishes all tables together.

#[cfg(not(target_arch = "wasm32"))]
use crate::error::NodeError;
use crate::error::Result;
use crate::state::UtxoKey;
use crate::types::{Address, TransactionId};
use serde::de::DeserializeOwned;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::Arc;

const SCAN_BATCH: usize = 128;

/// Maximum encoded state key/value pair, shared with streamed checkpoint frames.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) const MAX_STATE_RECORD_BYTES: usize = 4 * 1024 * 1024;

/// State-table keys whose binary ordering agrees with their Rust ordering.
pub trait TableKey: Clone + Ord + Serialize + DeserializeOwned {
    /// Return an unambiguous SQLite BLOB sort key.
    fn sort_key(&self) -> Vec<u8>;
}

macro_rules! integer_keys {
    ($($kind:ty),* $(,)?) => {$(
        impl TableKey for $kind {
            fn sort_key(&self) -> Vec<u8> { self.to_be_bytes().to_vec() }
        }
    )*};
}

integer_keys!(u8, u32, u64, u128);

impl TableKey for usize {
    fn sort_key(&self) -> Vec<u8> {
        (*self as u128).to_be_bytes().to_vec()
    }
}

impl TableKey for String {
    fn sort_key(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

impl TableKey for Address {
    fn sort_key(&self) -> Vec<u8> {
        self.as_str().as_bytes().to_vec()
    }
}

impl TableKey for TransactionId {
    fn sort_key(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

impl TableKey for UtxoKey {
    fn sort_key(&self) -> Vec<u8> {
        let mut bytes = self.tx_id.as_bytes().to_vec();
        bytes.extend_from_slice(&self.output_index.to_be_bytes());
        bytes
    }
}

// Escaping zero before appending a two-zero terminator preserves lexicographic
// component order, including an empty component and embedded zero bytes.
fn append_component(bytes: &[u8], output: &mut Vec<u8>) {
    for byte in bytes {
        output.push(*byte);
        if *byte == 0 {
            output.push(255);
        }
    }
    output.extend_from_slice(&[0, 0]);
}

impl<A: TableKey, B: TableKey> TableKey for (A, B) {
    fn sort_key(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        append_component(&self.0.sort_key(), &mut bytes);
        append_component(&self.1.sort_key(), &mut bytes);
        bytes
    }
}

impl<A: TableKey, B: TableKey, C: TableKey> TableKey for (A, B, C) {
    fn sort_key(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        append_component(&self.0.sort_key(), &mut bytes);
        append_component(&self.1.sort_key(), &mut bytes);
        append_component(&self.2.sort_key(), &mut bytes);
        bytes
    }
}

#[derive(Clone, Debug)]
enum TableBase<K, V> {
    Memory(Arc<BTreeMap<K, V>>),
    #[cfg(not(target_arch = "wasm32"))]
    Native(Arc<StateSnapshot>),
}

/// An ordered consensus-state table with owned, fallible reads.
///
/// Cloning a native table retains its immutable base snapshot and copies only
/// uncommitted changes. The browser implementation uses a copy-on-write map.
#[derive(Clone, Debug)]
pub struct StateTable<K, V> {
    base: TableBase<K, V>,
    overlay: BTreeMap<K, Option<V>>,
    #[cfg(not(target_arch = "wasm32"))]
    namespace: u8,
}

impl<K, V> Default for StateTable<K, V> {
    fn default() -> Self {
        Self {
            base: TableBase::Memory(Arc::new(BTreeMap::new())),
            overlay: BTreeMap::new(),
            #[cfg(not(target_arch = "wasm32"))]
            namespace: 0,
        }
    }
}

impl<K, V> From<BTreeMap<K, V>> for StateTable<K, V> {
    fn from(records: BTreeMap<K, V>) -> Self {
        Self {
            base: TableBase::Memory(Arc::new(records)),
            ..Self::default()
        }
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for StateTable<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(iter: T) -> Self {
        Self::from(iter.into_iter().collect::<BTreeMap<_, _>>())
    }
}

impl<K, V> StateTable<K, V>
where
    K: TableKey,
    V: Clone + Serialize + DeserializeOwned,
{
    /// Create an empty portable table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Read one owned value. Storage failure is distinct from absence.
    pub fn get<Q>(&self, key: &Q) -> Result<Option<V>>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(value) = self.overlay.get(key) {
            if let TableBase::Native(snapshot) = &self.base {
                snapshot.ensure_active()?;
            }
            return Ok(value.clone());
        }
        match &self.base {
            TableBase::Memory(records) => Ok(records.get(key).cloned()),
            #[cfg(not(target_arch = "wasm32"))]
            TableBase::Native(snapshot) => snapshot.get(self.namespace, &key.to_owned()),
        }
    }

    /// Set or remove one record in this isolated table.
    pub fn set(&mut self, key: K, value: Option<V>) -> Result<()> {
        match &mut self.base {
            TableBase::Memory(records) => match value {
                Some(value) => {
                    Arc::make_mut(records).insert(key, value);
                }
                None => {
                    Arc::make_mut(records).remove(&key);
                }
            },
            #[cfg(not(target_arch = "wasm32"))]
            TableBase::Native(_) => {
                self.overlay.insert(key, value);
            }
        }
        Ok(())
    }

    /// Insert a record, returning its previous value.
    pub fn insert(&mut self, key: K, value: V) -> Result<Option<V>> {
        let previous = self.get(&key)?;
        self.set(key, Some(value))?;
        Ok(previous)
    }

    /// Remove a record, returning its previous value.
    pub fn remove<Q>(&mut self, key: &Q) -> Result<Option<V>>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        let previous = self.get(key)?;
        self.set(key.to_owned(), None)?;
        Ok(previous)
    }

    /// Whether one key is present.
    pub fn contains_key<Q>(&self, key: &Q) -> Result<bool>
    where
        K: Borrow<Q>,
        Q: Ord + ToOwned<Owned = K> + ?Sized,
    {
        Ok(self.get(key)?.is_some())
    }

    /// Return the number of visible records without materializing the table.
    pub fn len(&self) -> Result<usize> {
        match &self.base {
            TableBase::Memory(records) => Ok(records.len()),
            #[cfg(not(target_arch = "wasm32"))]
            TableBase::Native(snapshot) => {
                let mut length = snapshot.len(self.namespace)?;
                for (key, replacement) in &self.overlay {
                    let present = snapshot.contains(self.namespace, key)?;
                    match (present, replacement.is_some()) {
                        (false, true) => {
                            length = length.checked_add(1).ok_or_else(|| {
                                NodeError::Storage("state table count overflow".to_owned())
                            })?;
                        }
                        (true, false) => {
                            length = length.checked_sub(1).ok_or_else(|| {
                                NodeError::Storage("state table count underflow".to_owned())
                            })?;
                        }
                        _ => {}
                    }
                }
                Ok(length)
            }
        }
    }

    /// Whether no visible record remains.
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.page(None, 1)?.is_empty())
    }

    /// Read an ordered page strictly after the supplied key.
    pub fn page(&self, after: Option<&K>, limit: usize) -> Result<Vec<(K, V)>> {
        self.page_bounds(None, after, limit)
    }

    /// Read an ordered page at or above `start`, strictly after any cursor.
    ///
    /// This seeks to an address, height or slot-prefix boundary without scanning
    /// unrelated records. The caller may stop when its prefix changes.
    pub fn page_from(&self, start: &K, after: Option<&K>, limit: usize) -> Result<Vec<(K, V)>> {
        self.page_bounds(Some(start), after, limit)
    }

    /// Read records in descending key order, strictly before any cursor.
    pub fn reverse_page(&self, before: Option<&K>, limit: usize) -> Result<Vec<(K, V)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let upper = before.map_or(Unbounded, Excluded);
        match &self.base {
            TableBase::Memory(records) => Ok(records
                .range((Unbounded, upper))
                .rev()
                .take(limit)
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()),
            #[cfg(not(target_arch = "wasm32"))]
            TableBase::Native(snapshot) => merge_page(
                |cursor, size| snapshot.reverse_page(self.namespace, cursor, size),
                self.overlay.range((Unbounded, upper)).rev(),
                before,
                limit,
                true,
            ),
        }
    }

    fn page_bounds(
        &self,
        start: Option<&K>,
        after: Option<&K>,
        limit: usize,
    ) -> Result<Vec<(K, V)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let lower = match (start, after) {
            (Some(start), Some(after)) if after >= start => Excluded(after),
            (Some(start), _) => std::ops::Bound::Included(start),
            (None, Some(after)) => Excluded(after),
            (None, None) => Unbounded,
        };
        match &self.base {
            TableBase::Memory(records) => Ok(records
                .range((lower, Unbounded))
                .take(limit)
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect()),
            #[cfg(not(target_arch = "wasm32"))]
            TableBase::Native(snapshot) => merge_page(
                |cursor, size| snapshot.page(self.namespace, start, cursor, size),
                self.overlay.range((lower, Unbounded)),
                after,
                limit,
                false,
            ),
        }
    }

    /// Visit records in bounded pages, releasing database locks before callbacks.
    pub fn visit(&self, mut visit: impl FnMut(K, V) -> Result<()>) -> Result<()> {
        for entry in self.iter() {
            let (key, value) = entry?;
            visit(key, value)?;
        }
        Ok(())
    }

    /// Iterate owned ordered records using bounded page buffers.
    pub fn iter(&self) -> impl Iterator<Item = Result<(K, V)>> + '_ {
        TableIter {
            table: self,
            after: None,
            batch: Vec::new().into_iter(),
            finished: false,
            reverse: false,
        }
    }

    /// Iterate owned records in descending order using bounded page buffers.
    pub fn rev_iter(&self) -> impl Iterator<Item = Result<(K, V)>> + '_ {
        TableIter {
            table: self,
            after: None,
            batch: Vec::new().into_iter(),
            finished: false,
            reverse: true,
        }
    }

    /// Iterate owned values in key order using bounded page buffers.
    pub fn values(&self) -> impl Iterator<Item = Result<V>> + '_ {
        self.iter().map(|entry| entry.map(|(_, value)| value))
    }

    /// Iterate owned keys in order using bounded page buffers.
    pub fn keys(&self) -> impl Iterator<Item = Result<K>> + '_ {
        self.iter().map(|entry| entry.map(|(key, _)| key))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn from_snapshot(snapshot: Arc<StateSnapshot>, namespace: u8) -> Self {
        Self {
            base: TableBase::Native(snapshot),
            overlay: BTreeMap::new(),
            namespace,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn rebase(&mut self, snapshot: Arc<StateSnapshot>, namespace: u8) {
        self.base = TableBase::Native(snapshot);
        self.namespace = namespace;
        self.overlay.clear();
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn database(&self) -> Option<Arc<StateDatabase>> {
        match &self.base {
            TableBase::Memory(_) => None,
            TableBase::Native(snapshot) => Some(snapshot.database()),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[cfg(test)]
    pub(crate) fn import(&self, namespace: u8) -> TableImport<'_, K, V> {
        TableImport {
            table: self,
            namespace,
        }
    }

    /// Number of changed records retained separately from the native base.
    pub fn resident_overlay_len(&self) -> usize {
        self.overlay.len()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn debug_fail_snapshot_reads(&self) -> Result<()> {
        let TableBase::Native(snapshot) = &self.base else {
            return Err(NodeError::Storage(
                "test requires a native snapshot".to_owned(),
            ));
        };
        snapshot.debug_fail_reads()
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn debug_corrupt_snapshot_value(&self, key: &K) -> Result<()> {
        let TableBase::Native(snapshot) = &self.base else {
            return Err(NodeError::Storage("test requires native state".to_owned()));
        };
        snapshot.debug_corrupt_value(self.namespace, key)
    }
}

struct TableIter<'a, K, V> {
    table: &'a StateTable<K, V>,
    after: Option<K>,
    batch: std::vec::IntoIter<(K, V)>,
    finished: bool,
    reverse: bool,
}

impl<K: TableKey, V: Clone + Serialize + DeserializeOwned> Iterator for TableIter<'_, K, V> {
    type Item = Result<(K, V)>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(entry) = self.batch.next() {
            return Some(Ok(entry));
        }
        if self.finished {
            return None;
        }
        let batch = if self.reverse {
            self.table.reverse_page(self.after.as_ref(), SCAN_BATCH)
        } else {
            self.table.page(self.after.as_ref(), SCAN_BATCH)
        };
        match batch {
            Ok(batch) => {
                self.finished = batch.len() < SCAN_BATCH;
                self.after = batch.last().map(|(key, _)| key.clone());
                self.batch = batch.into_iter();
                self.batch.next().map(Ok)
            }
            Err(error) => {
                self.finished = true;
                Some(Err(error))
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn merge_page<'a, K: Clone + Ord + 'a, V: Clone + 'a>(
    mut read_base: impl FnMut(Option<&K>, usize) -> Result<Vec<(K, V)>>,
    changed: impl Iterator<Item = (&'a K, &'a Option<V>)>,
    cursor: Option<&K>,
    limit: usize,
    reverse: bool,
) -> Result<Vec<(K, V)>> {
    let mut changed = changed.peekable();
    let batch_size = limit.min(SCAN_BATCH);
    let mut base_after = cursor.cloned();
    let mut base = Vec::new().into_iter().peekable();
    let mut base_finished = false;
    let mut output = Vec::new();
    while output.len() < limit {
        if base.peek().is_none() && !base_finished {
            let batch = read_base(base_after.as_ref(), batch_size)?;
            base_finished = batch.len() < batch_size;
            base_after = batch.last().map(|(key, _)| key.clone());
            base = batch.into_iter().peekable();
        }
        let entry = match (base.peek(), changed.peek()) {
            (Some((base_key, _)), Some((change_key, _)))
                if if reverse {
                    base_key > *change_key
                } else {
                    base_key < *change_key
                } =>
            {
                base.next()
            }
            (Some((base_key, _)), Some((change_key, _))) => {
                if base_key == *change_key {
                    base.next();
                }
                changed
                    .next()
                    .and_then(|(key, value)| value.clone().map(|value| (key.clone(), value)))
            }
            (Some(_), None) => base.next(),
            (None, Some(_)) => changed
                .next()
                .and_then(|(key, value)| value.clone().map(|value| (key.clone(), value))),
            (None, None) => break,
        };
        if let Some(entry) = entry {
            output.push(entry);
        }
    }
    Ok(output)
}

impl<K, V> PartialEq for StateTable<K, V>
where
    K: TableKey,
    V: Clone + Serialize + DeserializeOwned + PartialEq,
{
    fn eq(&self, other: &Self) -> bool {
        if self.len().ok() != other.len().ok() {
            return false;
        }
        let mut right = other.iter();
        for left in self.iter() {
            match (left, right.next()) {
                (Ok(left), Some(Ok(right))) if left == right => {}
                _ => return false,
            }
        }
        right.next().is_none()
    }
}

impl<K, V> Eq for StateTable<K, V>
where
    K: TableKey,
    V: Clone + Serialize + DeserializeOwned + Eq,
{
}

impl<K, V> Serialize for StateTable<K, V>
where
    K: TableKey,
    V: Clone + Serialize + DeserializeOwned,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let length = self.len().map_err(serde::ser::Error::custom)?;
        let mut map = serializer.serialize_map(Some(length))?;
        for entry in self.iter() {
            let (key, value) = entry.map_err(serde::ser::Error::custom)?;
            map.serialize_entry(&key, &value)?;
        }
        map.end()
    }
}

impl<'de, K, V> Deserialize<'de> for StateTable<K, V>
where
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        BTreeMap::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
use native::TableImport;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::{StateDatabase, StateImport, StateSnapshot, TableChanges};

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
    use std::fs::{self, File, OpenOptions};
    use std::path::Path;
    use std::sync::{Mutex, MutexGuard, OnceLock};
    use tempfile::TempDir;

    const PAGE_CACHE_KIB: usize = 4096;
    const DIRECTORY_PREFIX: &str = ".riadchain-state-";
    const OWNER_LOCK: &str = "owner.lock";
    // A pair may use at most 4 MiB; escaped composite sort keys need up to twice
    // that, plus a small fixed allowance for components and SQLite row headers.
    const MAX_SORT_KEY_BYTES: usize = MAX_STATE_RECORD_BYTES * 2 + 64;
    const MAX_SQLITE_ROW_BYTES: usize = MAX_STATE_RECORD_BYTES * 3 + 1024;

    /// A disposable database rebuilt only from verified canonical state.
    #[derive(Debug)]
    pub(crate) struct StateDatabase {
        // Close the writer before removing the database directory.
        writer: Mutex<Connection>,
        // Private reconstruction uses a rollback journal. Publish WAL mode only
        // once, under the writer lock, before exposing the first read snapshot.
        wal_enabled: OnceLock<()>,
        fault: OnceLock<String>,
        directory: TempDir,
        // Retain ownership until every snapshot closes and the directory is removed.
        _owner_lock: File,
    }

    /// One pinned read transaction shared by all tables of a state clone.
    #[derive(Debug)]
    pub(crate) struct StateSnapshot {
        // Close the reader before allowing its database directory to disappear.
        reader: Mutex<Connection>,
        database: Arc<StateDatabase>,
        generation: i64,
    }

    /// Streamed writes from one table into an atomic state publication.
    pub(crate) trait TableChanges {
        fn namespace(&self) -> u8;
        fn source_snapshot(&self) -> Option<&Arc<StateSnapshot>>;
        fn write_changes(&self, transaction: &Transaction<'_>) -> Result<()>;
    }

    /// Complete table import, used for genesis and streaming checkpoint copies.
    #[cfg(test)]
    pub(crate) struct TableImport<'a, K, V> {
        pub(super) table: &'a StateTable<K, V>,
        pub(super) namespace: u8,
    }

    /// A bounded streaming importer holding a single database write transaction.
    pub(crate) struct StateImport<'a> {
        database: &'a Arc<StateDatabase>,
        writer: Option<MutexGuard<'a, Connection>>,
        finished: bool,
    }

    /// Readers released under publish's exclusive-owner contract. An early
    /// error or unwind restores their original view after SQLite rolls back.
    struct ReleasedReaders<'a> {
        snapshots: Vec<&'a StateSnapshot>,
        committed: bool,
    }

    impl ReleasedReaders<'_> {
        fn commit_succeeded(&mut self) {
            self.committed = true;
        }
    }

    impl Drop for ReleasedReaders<'_> {
        fn drop(&mut self) {
            if self.committed {
                return;
            }
            for snapshot in &self.snapshots {
                if let Err(error) = snapshot.restore_read_transaction() {
                    // Preserve the original operation error. Reject all future
                    // access if its old view cannot be restored safely.
                    snapshot.database.fault.get_or_init(|| {
                        format!("failed to restore released state snapshot: {error}")
                    });
                }
            }
        }
    }

    impl StateDatabase {
        pub(crate) fn scratch_parent(&self) -> &Path {
            self.directory
                .path()
                .parent()
                .expect("state scratch has a parent")
        }

        pub(crate) fn new(parent: Option<&Path>) -> Result<Arc<Self>> {
            if let Some(parent) = parent {
                Self::cleanup_stale(parent)?;
            }
            let mut builder = tempfile::Builder::new();
            builder.prefix(DIRECTORY_PREFIX);
            let directory = match parent {
                Some(parent) => builder.tempdir_in(parent),
                None => builder.tempdir(),
            }?;
            let owner_lock = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(directory.path().join(OWNER_LOCK))?;
            owner_lock.try_lock().map_err(|error| {
                NodeError::Storage(format!("cannot lock state database scratch: {error}"))
            })?;
            let writer = Connection::open(directory.path().join("state.sqlite"))?;
            configure(&writer)?;
            // Reconstruct privately into the main file, avoiding a full-state WAL
            // and its retained index allocation on large checkpoint imports.
            // Canonical history is synced separately; this cache is replayable.
            writer.execute_batch(
                "PRAGMA journal_mode=DELETE;
                 PRAGMA synchronous=NORMAL;
                 PRAGMA journal_size_limit=4194304;
                 CREATE TABLE state_entries (
                    namespace INTEGER NOT NULL,
                    sort_key BLOB NOT NULL,
                    key BLOB NOT NULL,
                    value BLOB NOT NULL,
                    PRIMARY KEY (namespace, sort_key)
                 ) WITHOUT ROWID;
                 CREATE TABLE state_counts (
                    namespace INTEGER PRIMARY KEY,
                    count INTEGER NOT NULL CHECK (count >= 0)
                 );
                 CREATE TRIGGER state_insert_count AFTER INSERT ON state_entries BEGIN
                    INSERT INTO state_counts(namespace,count) VALUES(new.namespace,1)
                    ON CONFLICT(namespace) DO UPDATE SET count=count+1;
                 END;
                 CREATE TRIGGER state_delete_count AFTER DELETE ON state_entries BEGIN
                    UPDATE state_counts SET count=count-1 WHERE namespace=old.namespace;
                 END;
                 CREATE TABLE state_head (generation INTEGER NOT NULL);
                 INSERT INTO state_head VALUES (0);",
            )?;
            Ok(Arc::new(Self {
                writer: Mutex::new(writer),
                wal_enabled: OnceLock::new(),
                fault: OnceLock::new(),
                directory,
                _owner_lock: owner_lock,
            }))
        }

        pub(crate) fn cleanup_stale(parent: &Path) -> Result<()> {
            for entry in fs::read_dir(parent)? {
                let entry = entry?;
                if !entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(DIRECTORY_PREFIX)
                    || !entry.file_type()?.is_dir()
                {
                    continue;
                }
                let lock_path = entry.path().join(OWNER_LOCK);
                match fs::symlink_metadata(&lock_path) {
                    Ok(metadata) if metadata.is_file() => {}
                    Ok(_) => continue,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                }
                let lock = match OpenOptions::new().read(true).write(true).open(lock_path) {
                    Ok(lock) => lock,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error.into()),
                };
                if lock.try_lock().is_err() {
                    continue;
                }
                match fs::remove_dir_all(entry.path()) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        }

        #[cfg(test)]
        pub(crate) fn snapshot(self: &Arc<Self>) -> Result<Arc<StateSnapshot>> {
            let writer = self.lock_writer()?;
            self.snapshot_with_writer(&writer)
        }

        // The caller already holds the writer mutex. Keeping the mode transition
        // and first SELECT under it also pins the exact committed generation.
        fn snapshot_with_writer(
            self: &Arc<Self>,
            writer: &Connection,
        ) -> Result<Arc<StateSnapshot>> {
            self.check_healthy()?;
            if self.wal_enabled.get().is_none() {
                let mode: String =
                    writer.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
                if !mode.eq_ignore_ascii_case("wal") {
                    return Err(NodeError::Storage(
                        "cannot enable state database WAL mode".to_owned(),
                    ));
                }
                writer.execute_batch("PRAGMA wal_autocheckpoint=1000;")?;
                self.wal_enabled.get_or_init(|| ());
            }
            let reader = Connection::open_with_flags(
                self.directory.path().join("state.sqlite"),
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            configure(&reader)?;
            reader.execute_batch("PRAGMA query_only=ON; BEGIN DEFERRED;")?;
            // The first SELECT establishes a real SQLite snapshot immediately.
            let generation =
                reader.query_row("SELECT generation FROM state_head", [], |row| row.get(0))?;
            Ok(Arc::new(StateSnapshot {
                reader: Mutex::new(reader),
                database: Arc::clone(self),
                generation,
            }))
        }

        #[cfg(test)]
        pub(crate) fn commit(
            self: &Arc<Self>,
            tables: &[&dyn TableChanges],
        ) -> Result<Arc<StateSnapshot>> {
            self.commit_tables(tables, false)
        }

        /// Publish tables exclusively owned by the caller, retiring old readers
        /// before writing when no clone, checkpoint or other table needs them.
        ///
        /// The caller must exclusively own every supplied table and immediately
        /// rebase all of them to the returned snapshot. Released old snapshots
        /// reject reads after success; `commit` retains ordinary snapshot
        /// semantics for imports and callers that keep old table views.
        pub(crate) fn publish(
            self: &Arc<Self>,
            tables: &[&dyn TableChanges],
        ) -> Result<Arc<StateSnapshot>> {
            self.commit_tables(tables, true)
        }

        fn commit_tables(
            self: &Arc<Self>,
            tables: &[&dyn TableChanges],
            release_unshared: bool,
        ) -> Result<Arc<StateSnapshot>> {
            let mut writer = self.lock_writer()?;
            let generation: i64 =
                writer.query_row("SELECT generation FROM state_head", [], |row| row.get(0))?;
            let mut namespaces = std::collections::BTreeSet::new();
            let mut sources = BTreeMap::<usize, (&Arc<StateSnapshot>, usize)>::new();
            for table in tables {
                if !namespaces.insert(table.namespace()) {
                    return Err(NodeError::Storage(
                        "duplicate state table namespace in publication".to_owned(),
                    ));
                }
                if let Some(snapshot) = table.source_snapshot() {
                    if !Arc::ptr_eq(self, &snapshot.database) || snapshot.generation != generation {
                        return Err(NodeError::Storage(
                            "cannot publish changes from a stale or foreign state snapshot"
                                .to_owned(),
                        ));
                    }
                    snapshot.ensure_active()?;
                    sources
                        .entry(Arc::as_ptr(snapshot) as usize)
                        .and_modify(|(_, count)| *count += 1)
                        .or_insert((snapshot, 1));
                }
            }
            let mut released = ReleasedReaders {
                snapshots: Vec::new(),
                committed: false,
            };
            if release_unshared {
                for (snapshot, handles) in sources.values() {
                    // Store borrowed references only: taking another Arc would
                    // change the count used to establish exclusive ownership.
                    if Arc::strong_count(snapshot) == *handles {
                        released.snapshots.push(snapshot);
                        snapshot.release_read_transaction()?;
                    }
                }
            }
            // The transaction is declared after the restoration guard, so an
            // early error/unwind rolls it back before the old readers re-pin.
            let transaction = writer.transaction()?;
            for table in tables {
                table.write_changes(&transaction)?;
            }
            advance_generation(&transaction, generation)?;
            transaction.commit()?;
            released.commit_succeeded();
            // Pin the published generation before another writer can advance.
            let snapshot = self.snapshot_with_writer(&writer)?;
            drop(writer);
            Ok(snapshot)
        }

        pub(crate) fn begin_import(self: &Arc<Self>) -> Result<StateImport<'_>> {
            let writer = self.lock_writer()?;
            writer.execute_batch("BEGIN IMMEDIATE;")?;
            Ok(StateImport {
                database: self,
                writer: Some(writer),
                finished: false,
            })
        }

        #[cfg(test)]
        pub(crate) fn import_table<K, V>(
            self: &Arc<Self>,
            namespace: u8,
            table: &StateTable<K, V>,
        ) -> Result<Arc<StateSnapshot>>
        where
            K: TableKey,
            V: Clone + Serialize + DeserializeOwned,
        {
            self.commit(&[&table.import(namespace)])
        }

        fn lock_writer(&self) -> Result<MutexGuard<'_, Connection>> {
            self.check_healthy()?;
            self.writer
                .lock()
                .map_err(|_| NodeError::Storage("state database writer lock poisoned".to_owned()))
        }

        fn check_healthy(&self) -> Result<()> {
            if let Some(reason) = self.fault.get() {
                return Err(NodeError::Storage(format!(
                    "state database halted: {reason}"
                )));
            }
            Ok(())
        }

        fn observe_read<T>(&self, result: Result<T>) -> Result<T> {
            if let Err(error) = &result
                && !matches!(error, NodeError::ResourceExhausted(_))
            {
                self.fault
                    .get_or_init(|| format!("state table read failed: {error}"));
            }
            result
        }

        #[cfg(test)]
        pub(super) fn wal_bytes(&self) -> Result<u64> {
            Ok(fs::metadata(self.directory.path().join("state.sqlite-wal"))?.len())
        }
    }

    impl StateSnapshot {
        #[cfg(test)]
        pub(super) fn debug_corrupt_value<K: TableKey>(
            &self,
            namespace: u8,
            key: &K,
        ) -> Result<()> {
            let _restore = ReleasedReaders {
                snapshots: vec![self],
                committed: false,
            };
            self.release_read_transaction()?;
            let rows = self.database.lock_writer()?.execute(
                "UPDATE state_entries SET value=?1 WHERE namespace=?2 AND sort_key=?3",
                params![vec![255u8], namespace, key.sort_key()],
            )?;
            if rows != 1 {
                return Err(NodeError::Storage(
                    "test corruption requires one existing row".to_owned(),
                ));
            }
            Ok(())
        }

        #[cfg(test)]
        pub(super) fn debug_fail_reads(&self) -> Result<()> {
            // An empty private connection produces actual SQLite query failures.
            // The writer and its data remain intact for isolation assertions.
            let broken = Connection::open_in_memory()?;
            broken.execute_batch("BEGIN DEFERRED;")?;
            *self.lock_reader()? = broken;
            Ok(())
        }

        pub(super) fn database(&self) -> Arc<StateDatabase> {
            Arc::clone(&self.database)
        }

        pub(crate) fn table<K, V>(self: &Arc<Self>, namespace: u8) -> StateTable<K, V>
        where
            K: TableKey,
            V: Clone + Serialize + DeserializeOwned,
        {
            StateTable::from_snapshot(Arc::clone(self), namespace)
        }

        fn lock_reader(&self) -> Result<MutexGuard<'_, Connection>> {
            self.database.check_healthy()?;
            let reader = self.reader.lock().map_err(|_| {
                NodeError::Storage("state snapshot reader lock poisoned".to_owned())
            })?;
            if reader.is_autocommit() {
                return Err(NodeError::Storage(
                    "state snapshot was retired; rebase required".to_owned(),
                ));
            }
            Ok(reader)
        }

        pub(super) fn ensure_active(&self) -> Result<()> {
            drop(self.lock_reader()?);
            Ok(())
        }

        fn with_reader<T>(&self, operation: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
            let reader = self.lock_reader()?;
            self.database.observe_read(operation(&reader))
        }

        fn release_read_transaction(&self) -> Result<()> {
            self.lock_reader()?.execute_batch("ROLLBACK;")?;
            Ok(())
        }

        fn restore_read_transaction(&self) -> Result<()> {
            let reader = self.reader.lock().map_err(|_| {
                NodeError::Storage("state snapshot reader lock poisoned".to_owned())
            })?;
            if reader.is_autocommit() {
                reader.execute_batch("BEGIN DEFERRED;")?;
            }
            let generation: i64 =
                reader.query_row("SELECT generation FROM state_head", [], |row| row.get(0))?;
            if generation != self.generation {
                reader.execute_batch("ROLLBACK;")?;
                return Err(NodeError::Storage(
                    "released state snapshot generation changed".to_owned(),
                ));
            }
            Ok(())
        }

        pub(super) fn get<K: TableKey, V: DeserializeOwned>(
            &self,
            namespace: u8,
            key: &K,
        ) -> Result<Option<V>> {
            self.with_reader(|reader| {
                let mut statement = reader.prepare_cached(
                    "SELECT key, value FROM state_entries WHERE namespace=?1 AND sort_key=?2",
                )?;
                let mut rows = statement.query(params![namespace, key.sort_key()])?;
                let Some(row) = rows.next()? else {
                    return Ok(None);
                };
                let (stored_key, value): (K, V) = read_pair(row, 0, 1)?;
                if &stored_key != key {
                    return Err(NodeError::Storage("state table key mismatch".to_owned()));
                }
                Ok(Some(value))
            })
        }

        pub(super) fn contains<K: TableKey>(&self, namespace: u8, key: &K) -> Result<bool> {
            self.with_reader(|reader| {
                Ok(reader
                    .query_row(
                        "SELECT 1 FROM state_entries WHERE namespace=?1 AND sort_key=?2",
                        params![namespace, key.sort_key()],
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some())
            })
        }

        pub(super) fn len(&self, namespace: u8) -> Result<usize> {
            self.with_reader(|reader| {
                let count: i64 = reader.query_row(
                    "SELECT coalesce((SELECT count FROM state_counts WHERE namespace=?1),0)",
                    [namespace],
                    |row| row.get(0),
                )?;
                usize::try_from(count)
                    .map_err(|_| NodeError::Storage("invalid state table row count".to_owned()))
            })
        }

        pub(super) fn page<K: TableKey, V: DeserializeOwned>(
            &self,
            namespace: u8,
            start: Option<&K>,
            after: Option<&K>,
            limit: usize,
        ) -> Result<Vec<(K, V)>> {
            self.with_reader(|reader| {
                let (lower, exclusive) = match (start, after) {
                    (Some(start), Some(after)) if after >= start => (after.sort_key(), true),
                    (Some(start), _) => (start.sort_key(), false),
                    (None, Some(after)) => (after.sort_key(), true),
                    (None, None) => (Vec::new(), false),
                };
                // Separate statements retain a direct composite-primary-key seek;
                // optional-bound OR predicates can otherwise scan the namespace.
                let query = if exclusive {
                    "SELECT sort_key, key, value FROM state_entries
                 WHERE namespace=?1 AND sort_key>?2 ORDER BY sort_key LIMIT ?3"
                } else {
                    "SELECT sort_key, key, value FROM state_entries
                 WHERE namespace=?1 AND sort_key>=?2 ORDER BY sort_key LIMIT ?3"
                };
                let mut statement = reader.prepare_cached(query)?;
                let limit = i64::try_from(limit).map_err(|_| {
                    NodeError::Storage("state table page limit overflow".to_owned())
                })?;
                let mut rows = statement.query(params![namespace, lower, limit])?;
                let mut output = Vec::new();
                while let Some(row) = rows.next()? {
                    let sort_key = read_blob(row, 0)?;
                    let (key, value): (K, V) = read_pair(row, 1, 2)?;
                    if sort_key.len() > MAX_SORT_KEY_BYTES || key.sort_key().as_slice() != sort_key
                    {
                        return Err(NodeError::Storage(
                            "state table sort key mismatch".to_owned(),
                        ));
                    }
                    output.push((key, value));
                }
                Ok(output)
            })
        }

        pub(super) fn reverse_page<K: TableKey, V: DeserializeOwned>(
            &self,
            namespace: u8,
            before: Option<&K>,
            limit: usize,
        ) -> Result<Vec<(K, V)>> {
            self.with_reader(|reader| {
                let query = if before.is_some() {
                    "SELECT sort_key,key,value FROM state_entries
                 WHERE namespace=?1 AND sort_key<?2 ORDER BY sort_key DESC LIMIT ?3"
                } else {
                    "SELECT sort_key,key,value FROM state_entries
                 WHERE namespace=?1 ORDER BY sort_key DESC LIMIT ?3"
                };
                let mut statement = reader.prepare_cached(query)?;
                let limit = i64::try_from(limit).map_err(|_| {
                    NodeError::Storage("state table page limit overflow".to_owned())
                })?;
                let mut rows =
                    statement.query(params![namespace, before.map(TableKey::sort_key), limit])?;
                let mut output = Vec::new();
                while let Some(row) = rows.next()? {
                    let sort_key = read_blob(row, 0)?;
                    let (key, value): (K, V) = read_pair(row, 1, 2)?;
                    if sort_key.len() > MAX_SORT_KEY_BYTES || key.sort_key().as_slice() != sort_key
                    {
                        return Err(NodeError::Storage(
                            "state table sort key mismatch".to_owned(),
                        ));
                    }
                    output.push((key, value));
                }
                Ok(output)
            })
        }
    }

    impl<K, V> TableChanges for StateTable<K, V>
    where
        K: TableKey,
        V: Clone + Serialize + DeserializeOwned,
    {
        fn namespace(&self) -> u8 {
            self.namespace
        }

        fn source_snapshot(&self) -> Option<&Arc<StateSnapshot>> {
            match &self.base {
                TableBase::Memory(_) => None,
                TableBase::Native(snapshot) => Some(snapshot),
            }
        }

        fn write_changes(&self, transaction: &Transaction<'_>) -> Result<()> {
            let TableBase::Native(_) = &self.base else {
                return Err(NodeError::Storage(
                    "memory state publication requires an explicit namespace import".to_owned(),
                ));
            };
            for (key, value) in &self.overlay {
                match value {
                    Some(value) => write_record(transaction, self.namespace, key, value)?,
                    None => {
                        transaction.execute(
                            "DELETE FROM state_entries WHERE namespace=?1 AND sort_key=?2",
                            params![self.namespace, key.sort_key()],
                        )?;
                    }
                }
            }
            Ok(())
        }
    }

    #[cfg(test)]
    impl<K, V> TableChanges for TableImport<'_, K, V>
    where
        K: TableKey,
        V: Clone + Serialize + DeserializeOwned,
    {
        fn namespace(&self) -> u8 {
            self.namespace
        }

        fn source_snapshot(&self) -> Option<&Arc<StateSnapshot>> {
            None
        }

        fn write_changes(&self, transaction: &Transaction<'_>) -> Result<()> {
            transaction.execute(
                "DELETE FROM state_entries WHERE namespace=?1",
                [self.namespace],
            )?;
            self.table
                .visit(|key, value| write_record(transaction, self.namespace, &key, &value))
        }
    }

    impl StateImport<'_> {
        pub(crate) fn get<K: TableKey, V: DeserializeOwned>(
            &self,
            namespace: u8,
            key: &K,
        ) -> Result<Option<V>> {
            let writer = self.writer.as_ref().ok_or_else(|| {
                NodeError::Storage("state import transaction has finished".to_owned())
            })?;
            self.database.observe_read((|| {
                let mut statement = writer.prepare_cached(
                    "SELECT key,value FROM state_entries WHERE namespace=?1 AND sort_key=?2",
                )?;
                let mut rows = statement.query(params![namespace, key.sort_key()])?;
                let Some(row) = rows.next()? else {
                    return Ok(None);
                };
                let (stored_key, value): (K, V) = read_pair(row, 0, 1)?;
                if &stored_key != key {
                    return Err(NodeError::Storage("state import key mismatch".to_owned()));
                }
                Ok(Some(value))
            })())
        }

        pub(crate) fn clear(&mut self, namespace: u8) -> Result<()> {
            let writer = self.writer.as_ref().ok_or_else(|| {
                NodeError::Storage("state import transaction has finished".to_owned())
            })?;
            writer.execute("DELETE FROM state_entries WHERE namespace=?1", [namespace])?;
            Ok(())
        }

        pub(crate) fn insert<K: TableKey, V: Serialize>(
            &mut self,
            namespace: u8,
            key: &K,
            value: &V,
        ) -> Result<()> {
            let writer = self.writer.as_ref().ok_or_else(|| {
                NodeError::Storage("state import transaction has finished".to_owned())
            })?;
            write_record(writer, namespace, key, value)
        }

        pub(crate) fn finish(mut self) -> Result<Arc<StateSnapshot>> {
            let writer = self.writer.as_ref().ok_or_else(|| {
                NodeError::Storage("state import transaction has finished".to_owned())
            })?;
            let generation =
                writer.query_row("SELECT generation FROM state_head", [], |row| row.get(0))?;
            advance_generation(writer, generation)?;
            writer.execute_batch("COMMIT;")?;
            self.finished = true;
            let snapshot = self.database.snapshot_with_writer(writer)?;
            self.writer.take();
            Ok(snapshot)
        }
    }

    impl Drop for StateImport<'_> {
        fn drop(&mut self) {
            if !self.finished
                && let Some(writer) = &self.writer
            {
                // An uncommitted import never becomes an authoritative state.
                let _ = writer.execute_batch("ROLLBACK;");
            }
        }
    }

    fn configure(connection: &Connection) -> Result<()> {
        let row_limit = i32::try_from(MAX_SQLITE_ROW_BYTES)
            .map_err(|_| NodeError::Storage("state row limit exceeds SQLite range".to_owned()))?;
        connection.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, row_limit)?;
        connection.set_prepared_statement_cache_capacity(16);
        connection.execute_batch(&format!(
            "PRAGMA cache_size=-{PAGE_CACHE_KIB}; PRAGMA mmap_size=0; PRAGMA temp_store=FILE;"
        ))?;
        Ok(())
    }

    fn advance_generation(connection: &Connection, previous: i64) -> Result<()> {
        let next = previous
            .checked_add(1)
            .ok_or_else(|| NodeError::Storage("state database generation overflow".to_owned()))?;
        connection.execute("UPDATE state_head SET generation=?1", [next])?;
        Ok(())
    }

    fn write_record<K: TableKey, V: Serialize>(
        connection: &Connection,
        namespace: u8,
        key: &K,
        value: &V,
    ) -> Result<()> {
        let key_bytes = encode(key)?;
        let value_bytes = encode(value)?;
        validate_pair_size(key_bytes.len(), value_bytes.len())?;
        let sort_key = key.sort_key();
        if sort_key.len() > MAX_SORT_KEY_BYTES {
            return Err(NodeError::Storage(
                "state sort key exceeds size bound".to_owned(),
            ));
        }
        connection.execute(
            "INSERT INTO state_entries(namespace,sort_key,key,value) VALUES(?1,?2,?3,?4)
             ON CONFLICT(namespace,sort_key) DO UPDATE SET key=excluded.key,value=excluded.value",
            params![namespace, sort_key, key_bytes, value_bytes],
        )?;
        Ok(())
    }

    fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
        let mut writer = RecordBuffer {
            bytes: Vec::new(),
            limit_exceeded: false,
            allocation_failed: false,
        };
        if let Err(error) = ciborium::into_writer(value, &mut writer) {
            return Err(if writer.limit_exceeded {
                NodeError::Storage("state table record exceeds size bound".to_owned())
            } else if writer.allocation_failed {
                NodeError::ResourceExhausted("state table record allocation failed".to_owned())
            } else {
                NodeError::Encoding(error.to_string())
            });
        }
        Ok(writer.bytes)
    }

    struct RecordBuffer {
        bytes: Vec<u8>,
        limit_exceeded: bool,
        allocation_failed: bool,
    }

    impl std::io::Write for RecordBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_STATE_RECORD_BYTES - self.bytes.len() {
                self.limit_exceeded = true;
                return Err(std::io::Error::other(
                    "state table record exceeds size bound",
                ));
            }
            let length = self.bytes.len() + bytes.len();
            if length > self.bytes.capacity() {
                let capacity = length.next_power_of_two();
                self.bytes
                    .try_reserve_exact(capacity - self.bytes.len())
                    .map_err(|error| {
                        self.allocation_failed = true;
                        std::io::Error::other(error)
                    })?;
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn validate_pair_size(key: usize, value: usize) -> Result<()> {
        // A two-element CBOR tuple has a one-byte array header.
        if key
            .checked_add(value)
            .and_then(|size| size.checked_add(1))
            .is_none_or(|size| size > MAX_STATE_RECORD_BYTES)
        {
            return Err(NodeError::Storage(
                "state table key/value pair exceeds size bound".to_owned(),
            ));
        }
        Ok(())
    }

    fn read_blob<'a>(row: &'a rusqlite::Row<'_>, index: usize) -> Result<&'a [u8]> {
        match row.get_ref(index)? {
            rusqlite::types::ValueRef::Blob(bytes) => Ok(bytes),
            _ => Err(NodeError::Storage(
                "state table record is not a BLOB".to_owned(),
            )),
        }
    }

    fn read_pair<K: DeserializeOwned, V: DeserializeOwned>(
        row: &rusqlite::Row<'_>,
        key_index: usize,
        value_index: usize,
    ) -> Result<(K, V)> {
        let key = read_blob(row, key_index)?;
        let value = read_blob(row, value_index)?;
        validate_pair_size(key.len(), value.len())?;
        Ok((decode(key)?, decode(value)?))
    }

    fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
        if bytes.len() > MAX_STATE_RECORD_BYTES {
            return Err(NodeError::Storage(
                "state table record exceeds size bound".to_owned(),
            ));
        }
        let mut reader = std::io::Cursor::new(bytes);
        let value = ciborium::de::from_reader_with_recursion_limit(
            &mut reader,
            riadchain_core::contract_value::MAX_CONTRACT_VALUE_DEPTH * 4 + 32,
        )
        .map_err(|error| NodeError::Storage(format!("invalid state table record: {error}")))?;
        if reader.position() != bytes.len() as u64 {
            return Err(NodeError::Storage(
                "trailing bytes in state table record".to_owned(),
            ));
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory_table() -> StateTable<String, String> {
        StateTable::from(BTreeMap::from([
            ("a".to_owned(), "first".to_owned()),
            ("c".to_owned(), "third".to_owned()),
            ("e".to_owned(), "fifth".to_owned()),
        ]))
    }

    #[test]
    fn portable_clones_and_borrowed_reads_are_isolated() {
        let original = memory_table();
        let mut changed = original.clone();
        changed.remove("a").unwrap();
        changed.insert("b".into(), "second".into()).unwrap();
        assert_eq!(original.get("a").unwrap().as_deref(), Some("first"));
        assert!(changed.get("a").unwrap().is_none());
        assert_eq!(changed.len().unwrap(), 3);
        assert_eq!(changed.page(Some(&"b".to_owned()), 1).unwrap()[0].0, "c");
        assert_eq!(changed.page(None, 0).unwrap(), []);
    }

    #[test]
    fn sortable_keys_preserve_component_and_numeric_order() {
        let mut keys = [
            ("a\0".to_owned(), 1u128),
            ("a".to_owned(), u128::MAX),
            ("".to_owned(), 0),
            ("a".to_owned(), 255),
            ("a".to_owned(), 256),
            ("é".to_owned(), 0),
        ];
        keys.sort();
        let mut encoded = keys.iter().map(TableKey::sort_key).collect::<Vec<_>>();
        let before = encoded.clone();
        encoded.sort();
        assert_eq!(encoded, before);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn native_snapshots_overlays_and_atomic_multi_table_publication() {
        let database = StateDatabase::new(None).unwrap();
        let snapshot = database.import_table(1, &memory_table()).unwrap();
        let old: StateTable<String, String> = snapshot.table(1);
        let mut changed = old.clone();
        changed.remove("a").unwrap();
        changed.insert("b".into(), "second".into()).unwrap();
        changed.insert("c".into(), "updated".into()).unwrap();
        changed.set("not-present".into(), None).unwrap();
        let mut other: StateTable<u128, u64> = snapshot.table(2);
        other.insert(256, 7).unwrap();
        assert_eq!(old.get("c").unwrap().as_deref(), Some("third"));
        assert_eq!(changed.len().unwrap(), 3);
        assert_eq!(changed.resident_overlay_len(), 4);
        assert_eq!(
            changed.page(None, 10).unwrap(),
            vec![
                ("b".to_owned(), "second".to_owned()),
                ("c".to_owned(), "updated".to_owned()),
                ("e".to_owned(), "fifth".to_owned())
            ]
        );
        let published = database.commit(&[&changed, &other]).unwrap();
        changed.rebase(Arc::clone(&published), 1);
        let published_other: StateTable<u128, u64> = published.table(2);
        assert_eq!(changed.resident_overlay_len(), 0);
        assert_eq!(published_other.get(&256).unwrap(), Some(7));
        assert_eq!(old.get("a").unwrap().as_deref(), Some("first"));
        assert!(changed.get("a").unwrap().is_none());
        assert!(database.commit(&[&old]).is_err(), "stale base rejected");
        assert_eq!(published_other.len().unwrap(), 1);
        // A callback can read another table from the very same snapshot.
        changed
            .visit(|_, _| {
                assert_eq!(published_other.get(&256)?, Some(7));
                Ok(())
            })
            .unwrap();
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn streamed_import_rolls_back_and_pages_merge_deleted_batches() {
        let database = StateDatabase::new(None).unwrap();
        {
            let mut abandoned = database.begin_import().unwrap();
            abandoned.insert(3, &1u64, &99u64).unwrap();
        }
        assert!(
            database
                .snapshot()
                .unwrap()
                .table::<u64, u64>(3)
                .is_empty()
                .unwrap()
        );
        let mut importer = database.begin_import().unwrap();
        for key in 0u64..600 {
            importer.insert(3, &key, &(key + 10)).unwrap();
        }
        let snapshot = importer.finish().unwrap();
        let mut table: StateTable<u64, u64> = snapshot.table(3);
        for key in 0..400 {
            table.remove(&key).unwrap();
        }
        table.insert(700, 710).unwrap();
        assert_eq!(table.len().unwrap(), 201);
        assert_eq!(table.page(None, 2).unwrap(), vec![(400, 410), (401, 411)]);
        assert_eq!(table.iter().collect::<Result<Vec<_>>>().unwrap().len(), 201);
        assert_eq!(table.page(Some(&599), 5).unwrap(), vec![(700, 710)]);
        let mut bytes = Vec::new();
        ciborium::into_writer(&table, &mut bytes).unwrap();
        let portable: StateTable<u64, u64> = ciborium::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(portable, table);
        assert_eq!(
            table.reverse_page(None, 2).unwrap(),
            vec![(700, 710), (599, 609)]
        );
        assert_eq!(
            table.reverse_page(Some(&599), 2).unwrap(),
            vec![(598, 608), (597, 607)]
        );
        let forward = table.iter().collect::<Result<Vec<_>>>().unwrap();
        let reverse = table.rev_iter().collect::<Result<Vec<_>>>().unwrap();
        assert_eq!(reverse, forward.into_iter().rev().collect::<Vec<_>>());
        assert_eq!(
            table.page_from(&450, Some(&300), 2).unwrap(),
            vec![(450, 460), (451, 461)]
        );
        assert_eq!(
            table.page_from(&450, Some(&450), 1).unwrap(),
            vec![(451, 461)]
        );

        // Rebuilding one derived namespace preserves unrelated base records and
        // permits bounded checked aggregation through the import writer itself.
        let mut derived = database.begin_import().unwrap();
        derived.insert(4, &"sum".to_owned(), &3u128).unwrap();
        let current: u128 = derived.get(4, &"sum".to_owned()).unwrap().unwrap();
        derived
            .insert(4, &"sum".to_owned(), &(current + 4))
            .unwrap();
        derived.clear(3).unwrap();
        let rebuilt = derived.finish().unwrap();
        assert!(rebuilt.table::<u64, u64>(3).is_empty().unwrap());
        assert_eq!(
            rebuilt.table::<String, u128>(4).get("sum").unwrap(),
            Some(7)
        );
        assert_eq!(table.len().unwrap(), 201, "older reader remains pinned");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn private_bulk_import_uses_main_file_before_enabling_bounded_wal() {
        let parent = tempfile::tempdir().unwrap();
        let database = StateDatabase::new(Some(parent.path())).unwrap();
        let directory = std::fs::read_dir(parent.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let main = directory.join("state.sqlite");
        let wal = directory.join("state.sqlite-wal");
        let shm = directory.join("state.sqlite-shm");
        let journal_mode = || {
            let connection = rusqlite::Connection::open_with_flags(
                &main,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            connection
                .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .unwrap()
        };
        assert_eq!(journal_mode(), "delete");
        let value = "x".repeat(64 * 1024);
        {
            let mut abandoned = database.begin_import().unwrap();
            for key in 0u64..128 {
                abandoned.insert(1, &key, &value).unwrap();
            }
            assert!(!wal.exists());
            assert!(!shm.exists());
        }
        // A private bulk import retains rollback semantics, even after spilling
        // more data than the configured page cache into the main database.
        assert_eq!(journal_mode(), "delete");
        let mut importer = database.begin_import().unwrap();
        assert!(importer.get::<u64, String>(1, &0).unwrap().is_none());
        for key in 0u64..192 {
            importer.insert(1, &key, &value).unwrap();
            assert!(!wal.exists(), "initial import must not build a WAL");
            assert!(!shm.exists(), "initial import must not build a WAL index");
        }
        assert!(std::fs::metadata(&main).unwrap().len() > 4 * 1024 * 1024);
        let snapshot = importer.finish().unwrap();
        assert_eq!(journal_mode(), "wal");
        let mut table: StateTable<u64, String> = snapshot.table(1);
        drop(snapshot);
        assert_eq!(table.len().unwrap(), 192);
        assert_eq!(table.get(&191).unwrap(), Some(value));
        assert!(std::fs::metadata(&shm).unwrap().len() <= 32 * 1024);

        table.set(0, Some("live publication".to_owned())).unwrap();
        let published = database.publish(&[&table]).unwrap();
        table.rebase(published, 1);
        assert_eq!(table.get(&0).unwrap().as_deref(), Some("live publication"));
        assert_eq!(table.len().unwrap(), 192);
        assert!(database.wal_bytes().unwrap() < 5 * 1024 * 1024);
        assert!(std::fs::metadata(&shm).unwrap().len() <= 32 * 1024);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn failed_publication_rolls_back_every_table_and_errors_are_not_absence() {
        struct FailingTable(Arc<StateSnapshot>);
        impl TableChanges for FailingTable {
            fn namespace(&self) -> u8 {
                9
            }
            fn source_snapshot(&self) -> Option<&Arc<StateSnapshot>> {
                Some(&self.0)
            }
            fn write_changes(&self, transaction: &rusqlite::Transaction<'_>) -> Result<()> {
                transaction.execute_batch(
                    "CREATE TEMP TRIGGER reject_test_publication
                     BEFORE INSERT ON state_entries WHEN new.namespace=9 BEGIN
                        SELECT RAISE(ABORT,'injected state write failure');
                     END;
                     INSERT INTO state_entries(namespace,sort_key,key,value)
                     VALUES(9,x'00',x'00',x'00');",
                )?;
                Ok(())
            }
        }
        let database = StateDatabase::new(None).unwrap();
        let snapshot = database.import_table(1, &memory_table()).unwrap();
        let mut changed: StateTable<String, String> = snapshot.table(1);
        changed.insert("new".into(), "value".into()).unwrap();
        assert!(
            database
                .commit(&[&changed, &FailingTable(Arc::clone(&snapshot))])
                .is_err()
        );
        let unchanged: StateTable<String, String> = database.snapshot().unwrap().table(1);
        assert_eq!(unchanged.len().unwrap(), 3);
        assert!(unchanged.get("new").unwrap().is_none());
        let successful = database.commit(&[&changed]).unwrap();
        assert_eq!(successful.table::<String, String>(1).len().unwrap(), 4);

        struct MalformedTable(Arc<StateSnapshot>);
        impl TableChanges for MalformedTable {
            fn namespace(&self) -> u8 {
                7
            }
            fn source_snapshot(&self) -> Option<&Arc<StateSnapshot>> {
                Some(&self.0)
            }
            fn write_changes(&self, transaction: &rusqlite::Transaction<'_>) -> Result<()> {
                let mut key = Vec::new();
                ciborium::into_writer(&1u64, &mut key).unwrap();
                transaction.execute(
                    "INSERT INTO state_entries(namespace,sort_key,key,value) VALUES(7,?1,?2,?3)",
                    rusqlite::params![1u64.sort_key(), key, vec![255u8]],
                )?;
                Ok(())
            }
        }
        let malformed = database.commit(&[&MalformedTable(successful)]).unwrap();
        let broken: StateTable<u64, u64> = malformed.table(7);
        assert!(broken.get(&1).is_err());
        assert!(broken.page(None, 1).is_err());
        let mut entries = broken.iter();
        assert!(entries.next().unwrap().is_err());
        assert!(entries.next().is_none());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn tuple_prefix_seek_skips_unrelated_records_and_merges_overlay() {
        let records: StateTable<(String, u64), u64> = (0..300)
            .map(|n| (("before".to_owned(), n), n))
            .chain((0..5).map(|n| (("target".to_owned(), n), n)))
            .chain((0..300).map(|n| (("z-after".to_owned(), n), n)))
            .collect();
        let database = StateDatabase::new(None).unwrap();
        let snapshot = database.import_table(1, &records).unwrap();
        let mut table: StateTable<(String, u64), u64> = snapshot.table(1);
        table.remove(&("target".into(), 0)).unwrap();
        table.insert(("target".into(), 2), 20).unwrap();
        let start = ("target".to_owned(), 0);
        let previous_namespace = ("before".to_owned(), 299);
        assert_eq!(
            table
                .page_from(&start, Some(&previous_namespace), 2)
                .unwrap(),
            vec![(("target".into(), 1), 1), (("target".into(), 2), 20)]
        );
        assert_eq!(
            table
                .page_from(&start, Some(&("target".into(), 2)), 2)
                .unwrap(),
            vec![(("target".into(), 3), 3), (("target".into(), 4), 4)]
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn scratch_cleanup_preserves_live_snapshots_and_unknown_directories() {
        let parent = tempfile::tempdir().unwrap();
        let live = StateDatabase::new(Some(parent.path())).unwrap();
        let pinned = live.snapshot().unwrap();
        let live_path = std::fs::read_dir(parent.path())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let stale = parent.path().join(".riadchain-state-abandoned");
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join("owner.lock"), []).unwrap();
        std::fs::write(stale.join("state.sqlite"), b"old derived data").unwrap();
        let unknown = parent.path().join(".riadchain-state-unknown");
        std::fs::create_dir(&unknown).unwrap();
        std::fs::write(unknown.join("keep"), b"unknown").unwrap();
        drop(live);
        let replacement = StateDatabase::new(Some(parent.path())).unwrap();
        assert!(!stale.exists());
        assert!(unknown.join("keep").exists());
        assert!(live_path.exists(), "snapshot still owns the old database");
        drop(pinned);
        assert!(!live_path.exists());
        drop(replacement);
        assert!(unknown.join("keep").exists());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn exclusive_publication_reuses_wal_and_preserves_shared_old_snapshots() {
        let database = StateDatabase::new(None).unwrap();
        let initial = StateTable::from(BTreeMap::from([(1u64, "original".to_owned())]));
        let snapshot = database
            .commit(&[&initial.import(1), &initial.import(2)])
            .unwrap();
        let mut first: StateTable<u64, String> = snapshot.table(1);
        let mut second: StateTable<u64, String> = snapshot.table(2);
        drop(snapshot);
        let update = |first: &mut StateTable<u64, String>,
                      second: &mut StateTable<u64, String>,
                      number: u64| {
            first.set(1, Some(format!("value:{number:08}"))).unwrap();
            second.set(1, Some(format!("other:{number:08}"))).unwrap();
            let next = database.publish(&[first, second]).unwrap();
            if number == 0 {
                assert!(
                    first.get(&1).is_err(),
                    "retired reader cannot reopen at a newer tip"
                );
            }
            first.rebase(Arc::clone(&next), 1);
            second.rebase(next, 2);
        };
        let mut maximum_wal = 0;
        for number in 0..2048 {
            update(&mut first, &mut second, number);
            maximum_wal = maximum_wal.max(database.wal_bytes().unwrap());
        }
        assert!(
            maximum_wal < 5 * 1024 * 1024,
            "fixed-size state WAL grew to {maximum_wal} bytes"
        );
        assert_eq!(first.len().unwrap(), 1);
        assert_eq!(second.len().unwrap(), 1);
        let old_first = first.clone();
        let old_second = second.clone();
        let previous_first = old_first.get(&1).unwrap();
        let previous_second = old_second.get(&1).unwrap();
        for number in 2048..3072 {
            update(&mut first, &mut second, number);
        }
        assert_eq!(old_first.get(&1).unwrap(), previous_first);
        assert_eq!(old_second.get(&1).unwrap(), previous_second);
        assert_ne!(first.get(&1).unwrap(), previous_first);
        drop(old_first);
        drop(old_second);
        for number in 3072..4096 {
            update(&mut first, &mut second, number);
        }
        let final_wal = database.wal_bytes().unwrap();
        assert!(
            final_wal < 5 * 1024 * 1024,
            "released checkpoint left a {final_wal}-byte WAL allocation"
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn failed_exclusive_publication_restores_unshared_reader_before_retry() {
        struct RejectInsert;
        impl TableChanges for RejectInsert {
            fn namespace(&self) -> u8 {
                9
            }
            fn source_snapshot(&self) -> Option<&Arc<StateSnapshot>> {
                None
            }
            fn write_changes(&self, transaction: &rusqlite::Transaction<'_>) -> Result<()> {
                transaction.execute_batch(
                    "CREATE TEMP TRIGGER reject_exclusive_publication
                     BEFORE INSERT ON state_entries WHEN new.namespace=9 BEGIN
                        SELECT RAISE(ABORT,'exclusive publication failure');
                     END;
                     INSERT INTO state_entries(namespace,sort_key,key,value)
                     VALUES(9,x'00',x'00',x'00');",
                )?;
                Ok(())
            }
        }
        let database = StateDatabase::new(None).unwrap();
        let initial = memory_table();
        let snapshot = database.import_table(1, &initial).unwrap();
        let mut changed: StateTable<String, String> = StateTable::from_snapshot(snapshot, 1);
        changed.set("new".into(), Some("candidate".into())).unwrap();
        let failure = database.publish(&[&changed, &RejectInsert]).unwrap_err();
        assert!(
            failure
                .to_string()
                .contains("exclusive publication failure")
        );
        assert_eq!(changed.get("a").unwrap().as_deref(), Some("first"));
        assert_eq!(changed.get("new").unwrap().as_deref(), Some("candidate"));
        let unchanged: StateTable<String, String> = database.snapshot().unwrap().table(1);
        assert!(unchanged.get("new").unwrap().is_none());
        assert_eq!(unchanged.len().unwrap(), 3);
        drop(unchanged);
        let next = database.publish(&[&changed]).unwrap();
        changed.rebase(next, 1);
        assert_eq!(changed.get("new").unwrap().as_deref(), Some("candidate"));
        assert_eq!(changed.len().unwrap(), 4);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn state_pair_bound_matches_checkpoint_frames_before_sqlite_publication() {
        let database = StateDatabase::new(None).unwrap();
        // CBOR: tuple header(1), key "key"(4), large text header(5).
        let exact = "x".repeat(MAX_STATE_RECORD_BYTES - 10);
        let records = StateTable::from(BTreeMap::from([("key".to_owned(), exact.clone())]));
        let snapshot = database.import_table(1, &records).unwrap();
        let table: StateTable<String, String> = snapshot.table(1);
        assert_eq!(table.get("key").unwrap(), Some(exact));
        let too_large = StateTable::from(BTreeMap::from([(
            "key".to_owned(),
            "x".repeat(MAX_STATE_RECORD_BYTES - 9),
        )]));
        assert!(
            database
                .import_table(2, &too_large)
                .unwrap_err()
                .to_string()
                .contains("key/value pair exceeds size bound")
        );
        let too_large_value = StateTable::from(BTreeMap::from([(
            "key".to_owned(),
            "x".repeat(MAX_STATE_RECORD_BYTES),
        )]));
        assert!(
            database
                .import_table(2, &too_large_value)
                .unwrap_err()
                .to_string()
                .contains("record exceeds size bound")
        );
        assert_eq!(
            database
                .snapshot()
                .unwrap()
                .table::<String, String>(2)
                .len()
                .unwrap(),
            0
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn sqlite_rejects_oversized_zeroblob_and_read_corruption_latches_the_database() {
        struct OversizedSql;
        impl TableChanges for OversizedSql {
            fn namespace(&self) -> u8 {
                7
            }
            fn source_snapshot(&self) -> Option<&Arc<StateSnapshot>> {
                None
            }
            fn write_changes(&self, transaction: &rusqlite::Transaction<'_>) -> Result<()> {
                use rusqlite::limits::Limit;
                assert_eq!(
                    transaction.limit(Limit::SQLITE_LIMIT_LENGTH).unwrap() as usize,
                    MAX_STATE_RECORD_BYTES * 3 + 1024
                );
                let original = transaction.set_limit(Limit::SQLITE_LIMIT_LENGTH, 4096)?;
                let failure=transaction.execute(
                    "INSERT INTO state_entries(namespace,sort_key,key,value) VALUES(7,x'00',x'00',zeroblob(4097))",[],
                );
                transaction.set_limit(Limit::SQLITE_LIMIT_LENGTH, original)?;
                failure?;
                Ok(())
            }
        }
        let database = StateDatabase::new(None).unwrap();
        assert!(
            database
                .commit(&[&OversizedSql])
                .unwrap_err()
                .to_string()
                .contains("too big")
        );
        assert!(
            database
                .snapshot()
                .unwrap()
                .table::<u64, u64>(7)
                .is_empty()
                .unwrap()
        );

        let snapshot = database.import_table(1, &memory_table()).unwrap();
        let table: StateTable<String, String> = snapshot.table(1);
        table.debug_corrupt_snapshot_value(&"a".to_owned()).unwrap();
        let failure = table.get("a").unwrap_err();
        assert!(failure.to_string().contains("invalid state table record"));
        assert!(
            table
                .get("c")
                .unwrap_err()
                .to_string()
                .contains("state database halted")
        );
        assert!(
            database
                .commit(&[&table])
                .unwrap_err()
                .to_string()
                .contains("state database halted")
        );
    }
}
