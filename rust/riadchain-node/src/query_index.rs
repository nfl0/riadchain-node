//! Disposable disk-backed query indexes rebuilt from validated log records.
//!
//! These databases never establish history. Their bounded page caches replace
//! historical Rust collections. Each record finishes its fallible index work
//! before the corresponding authoritative log append can become durable.

use crate::error::{NodeError, Result};
use rusqlite::Connection;
use std::fs::{self, File, OpenOptions};
use std::path::Path;
use tempfile::TempDir;

const DIRECTORY_PREFIX: &str = ".riadchain-query-index-";
const OWNER_LOCK: &str = "owner.lock";
const DATABASE_NAME: &str = "index.sqlite";
const RECORDS_PER_BATCH: usize = 128;

#[cfg(test)]
const PAGE_CACHE_KIB: u64 = 4096;
#[cfg(test)]
pub(crate) const PAGE_CACHE_BYTES: u64 = PAGE_CACHE_KIB * 1024;

#[cfg(test)]
/// Logical database storage and the configured SQLite page-cache capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QueryIndexStats {
    /// Database pages, including dirty pages not yet written to the scratch file.
    pub(crate) bytes: u64,
    /// Configured cache target, rather than measured heap or RSS usage.
    pub(crate) page_cache_bytes: u64,
}

/// One private SQLite database with bounded caching and automatic cleanup.
#[derive(Debug)]
pub(crate) struct QueryIndex {
    // Close SQLite before removing its database and journal.
    connection: Connection,
    _scratch: QueryScratch,
    pending_records: usize,
    invalidated: bool,
    #[cfg(debug_assertions)]
    batch_commit_count: usize,
}

#[derive(Debug)]
pub(crate) struct QueryScratch {
    // Retain the ownership lock until temporary directory removal completes.
    directory: TempDir,
    _owner_lock: File,
}

impl QueryScratch {
    pub(crate) fn new(dir: Option<&Path>) -> Result<Self> {
        let mut builder = tempfile::Builder::new();
        builder.prefix(DIRECTORY_PREFIX);
        let directory = match dir {
            Some(dir) => builder.tempdir_in(dir),
            None => builder.tempdir(),
        }
        .map_err(index_io)?;
        let owner_lock = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(directory.path().join(OWNER_LOCK))
            .map_err(index_io)?;
        owner_lock.try_lock().map_err(|error| {
            NodeError::QueryIndex(format!("cannot lock query-index scratch: {error}"))
        })?;
        Ok(Self {
            directory,
            _owner_lock: owner_lock,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        self.directory.path()
    }
}

impl QueryIndex {
    /// Keep daemon scratch on its data filesystem; read-only tools pass `None`
    /// to avoid writing anything into the supplied canonical snapshot.
    pub(crate) fn new(dir: Option<&Path>) -> Result<Self> {
        let scratch = QueryScratch::new(dir)?;
        let connection = Connection::open(scratch.path().join(DATABASE_NAME))?;
        connection.set_prepared_statement_cache_capacity(16);
        connection.execute_batch(
            "PRAGMA cache_size=-4096;
             PRAGMA mmap_size=0;
             PRAGMA temp_store=FILE;
             PRAGMA journal_mode=PERSIST;
             PRAGMA synchronous=OFF;
             PRAGMA journal_size_limit=0;
             BEGIN IMMEDIATE;",
        )?;
        Ok(Self {
            connection,
            _scratch: scratch,
            pending_records: 0,
            invalidated: false,
            #[cfg(debug_assertions)]
            batch_commit_count: 0,
        })
    }

    /// Remove only stale scratch directories whose retained owner lock can be
    /// acquired. The daemon calls this while holding its data-directory lock.
    /// Missing owner locks may be directories still being initialized.
    pub(crate) fn cleanup_stale(dir: &Path) -> Result<()> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(index_io(error)),
        };
        for entry in entries {
            let entry = entry.map_err(index_io)?;
            if !entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(DIRECTORY_PREFIX))
                || !entry.file_type().map_err(index_io)?.is_dir()
            {
                continue;
            }
            let lock_path = entry.path().join(OWNER_LOCK);
            let metadata = match fs::symlink_metadata(&lock_path) {
                Ok(metadata) if metadata.is_file() => metadata,
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(index_io(error)),
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            let lock = match OpenOptions::new().read(true).write(true).open(lock_path) {
                Ok(lock) => lock,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(index_io(error)),
            };
            if lock.try_lock().is_err() {
                continue;
            }
            fs::remove_dir_all(entry.path()).map_err(index_io)?;
        }
        Ok(())
    }

    pub(crate) fn db(&self) -> Result<&Connection> {
        if self.invalidated {
            return Err(NodeError::QueryIndex(
                "query index is unavailable; reopen the log to rebuild it".to_owned(),
            ));
        }
        Ok(&self.connection)
    }

    /// Stage one complete record. Failed record work rolls back its savepoint,
    /// preserving earlier records; failed transaction control poisons the cache.
    /// Callers perform this before appending their corresponding log record.
    pub(crate) fn apply<T>(&mut self, work: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.db()?;
        if let Err(error) = self.connection.execute_batch("SAVEPOINT query_record") {
            self.invalidate();
            return Err(error.into());
        }
        let value = match work(&self.connection) {
            Ok(value) => value,
            Err(error) => {
                if let Err(rollback_error) = self
                    .connection
                    .execute_batch("ROLLBACK TO query_record; RELEASE query_record")
                {
                    self.invalidate();
                    return Err(NodeError::QueryIndex(format!(
                        "cannot restore query index after record failure ({error}): {rollback_error}"
                    )));
                }
                return Err(error);
            }
        };
        if let Err(error) = self.connection.execute_batch("RELEASE query_record") {
            self.invalidate();
            return Err(error.into());
        }
        self.pending_records += 1;
        if self.pending_records == RECORDS_PER_BATCH {
            self.commit_batch()?;
        }
        Ok(value)
    }

    /// Flush the last startup batch and leave a fresh transaction for appends.
    pub(crate) fn finish_rebuild(&mut self) -> Result<()> {
        self.commit_batch()
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> Result<QueryIndexStats> {
        let db = self.db()?;
        let page_count: u64 = db.pragma_query_value(None, "page_count", |row| row.get(0))?;
        let page_size: u64 = db.pragma_query_value(None, "page_size", |row| row.get(0))?;
        let bytes = page_count
            .checked_mul(page_size)
            .ok_or_else(|| NodeError::QueryIndex("query-index page size overflow".to_owned()))?;
        Ok(QueryIndexStats {
            bytes,
            page_cache_bytes: PAGE_CACHE_BYTES,
        })
    }

    /// A log write failure may leave pre-staged index rows ahead of history.
    /// Keep them inaccessible until reopening reconstructs the entire cache.
    pub(crate) fn invalidate(&mut self) {
        self.invalidated = true;
    }

    #[cfg(all(test, debug_assertions))]
    pub(crate) fn debug_batch_commit_count(&self) -> usize {
        self.batch_commit_count
    }

    fn commit_batch(&mut self) -> Result<()> {
        self.db()?;
        if let Err(error) = self.connection.execute_batch("COMMIT; BEGIN IMMEDIATE") {
            self.invalidate();
            return Err(error.into());
        }
        #[cfg(debug_assertions)]
        if self.pending_records > 0 {
            self.batch_commit_count += 1;
        }
        self.pending_records = 0;
        Ok(())
    }
}

fn index_io(error: std::io::Error) -> NodeError {
    NodeError::QueryIndex(format!("query-index scratch I/O: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indexed() -> QueryIndex {
        let index = QueryIndex::new(None).unwrap();
        index
            .db()
            .unwrap()
            .execute_batch("CREATE TABLE entries(id INTEGER PRIMARY KEY, data BLOB)")
            .unwrap();
        index
    }

    fn count(index: &QueryIndex) -> u64 {
        index
            .db()
            .unwrap()
            .query_row("SELECT count(*) FROM entries", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn failed_record_rolls_back_its_writes_and_preserves_previous_records() {
        let mut index = indexed();
        index
            .apply(|db| {
                db.execute("INSERT INTO entries VALUES(1, x'01')", [])?;
                Ok(())
            })
            .unwrap();
        let error = index
            .apply(|db| {
                db.execute("INSERT INTO entries VALUES(2, x'02')", [])?;
                db.execute("INSERT INTO entries VALUES(1, x'03')", [])?;
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(error, NodeError::QueryIndex(_)));
        assert_eq!(count(&index), 1);
        index
            .apply(|db| {
                db.execute("INSERT INTO entries VALUES(2, x'04')", [])?;
                Ok(())
            })
            .unwrap();
        assert_eq!(count(&index), 2);
        assert_eq!(index.pending_records, 2);
    }

    #[test]
    fn broken_rollback_poisons_all_index_access() {
        let mut index = indexed();
        let error = index
            .apply::<()>(|db| {
                // Simulate a failure that also ended the transaction: the
                // record savepoint no longer exists and cannot be restored.
                db.execute_batch("ROLLBACK")?;
                Err(NodeError::QueryIndex("injected index failure".to_owned()))
            })
            .unwrap_err();
        assert!(error.to_string().contains("injected index failure"));
        assert!(index.db().is_err());
        assert!(index.stats().is_err());
        assert!(index.finish_rebuild().is_err());
        assert!(index.apply(|_| Ok(())).is_err());
    }

    #[test]
    fn broken_rollback_classifies_a_storage_record_error_as_index_failure() {
        let mut index = indexed();
        let error = index
            .apply::<()>(|db| {
                db.execute_batch("ROLLBACK")?;
                Err(NodeError::Storage(
                    "injected receipt record failure".to_owned(),
                ))
            })
            .unwrap_err();
        // ReceiptStore must preserve its log when query-index infrastructure
        // failed, even if the record's original error belongs to another class.
        assert!(matches!(error, NodeError::QueryIndex(_)));
        assert!(
            error
                .to_string()
                .contains("injected receipt record failure")
        );
        assert!(error.to_string().contains("no such savepoint"));
        assert!(index.db().is_err());
    }

    #[test]
    fn failed_batch_commit_poisons_index_before_the_next_log_append() {
        let mut index = indexed();
        index
            .db()
            .unwrap()
            .execute_batch(
                "COMMIT;
                 PRAGMA foreign_keys=ON;
                 BEGIN IMMEDIATE;
                 CREATE TABLE parent(id INTEGER PRIMARY KEY);
                 CREATE TABLE child(id INTEGER REFERENCES parent(id)
                     DEFERRABLE INITIALLY DEFERRED);",
            )
            .unwrap();
        index
            .apply(|db| {
                db.execute("INSERT INTO child VALUES(1)", [])?;
                Ok(())
            })
            .unwrap();
        for _ in 1..RECORDS_PER_BATCH - 1 {
            index.apply(|_| Ok(())).unwrap();
        }
        let error = index.apply(|_| Ok(())).unwrap_err();
        assert!(error.to_string().contains("FOREIGN KEY"));
        assert!(index.db().is_err());
        assert!(index.stats().is_err());
    }

    #[test]
    fn invalidation_hides_rows_staged_before_a_failed_log_append() {
        let mut index = indexed();
        index
            .apply(|db| {
                db.execute("INSERT INTO entries VALUES(1, NULL)", [])?;
                Ok(())
            })
            .unwrap();
        index.invalidate();
        assert!(index.db().is_err());
        assert!(index.apply(|_| Ok(())).is_err());
    }

    #[test]
    #[cfg(debug_assertions)]
    fn batches_commit_every_128_records_and_finish_commits_the_tail() {
        let mut index = indexed();
        for id in 0..RECORDS_PER_BATCH {
            index
                .apply(|db| {
                    db.execute("INSERT INTO entries VALUES(?1, NULL)", [id])?;
                    Ok(())
                })
                .unwrap();
            if id + 1 < RECORDS_PER_BATCH {
                assert_eq!(index.debug_batch_commit_count(), 0);
            }
        }
        assert_eq!(index.debug_batch_commit_count(), 1);
        assert_eq!(index.pending_records, 0);
        assert_eq!(count(&index), RECORDS_PER_BATCH as u64);
        let observer = Connection::open(index._scratch.path().join(DATABASE_NAME)).unwrap();
        let persisted: u64 = observer
            .query_row("SELECT count(*) FROM entries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(persisted, RECORDS_PER_BATCH as u64);
        index
            .apply(|db| {
                db.execute("INSERT INTO entries VALUES(128, NULL)", [])?;
                Ok(())
            })
            .unwrap();
        let persisted: u64 = observer
            .query_row("SELECT count(*) FROM entries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(persisted, RECORDS_PER_BATCH as u64);
        index.finish_rebuild().unwrap();
        assert_eq!(index.debug_batch_commit_count(), 2);
        let persisted: u64 = observer
            .query_row("SELECT count(*) FROM entries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(persisted, RECORDS_PER_BATCH as u64 + 1);
        assert_eq!(index.pending_records, 0);
    }

    #[test]
    fn page_stats_include_unflushed_pages_and_cache_configuration_is_bounded() {
        let mut index = indexed();
        index.finish_rebuild().unwrap();
        index
            .apply(|db| {
                db.execute("INSERT INTO entries VALUES(1, zeroblob(131072))", [])?;
                Ok(())
            })
            .unwrap();
        let stats = index.stats().unwrap();
        let flushed_bytes = fs::metadata(index._scratch.path().join(DATABASE_NAME))
            .unwrap()
            .len();
        assert!(stats.bytes > flushed_bytes);
        assert_eq!(stats.page_cache_bytes, 4 * 1024 * 1024);
        for (name, expected) in [
            ("cache_size", -4096i64),
            ("mmap_size", 0),
            ("temp_store", 1),
            ("synchronous", 0),
            ("journal_size_limit", 0),
        ] {
            let configured: i64 = index
                .db()
                .unwrap()
                .pragma_query_value(None, name, |row| row.get(0))
                .unwrap();
            assert_eq!(configured, expected, "pragma {name}");
        }
        let journal: String = index
            .db()
            .unwrap()
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!(journal, "persist");
    }

    #[test]
    fn dropping_index_removes_database_journal_and_owner_lock() {
        let parent = tempfile::tempdir().unwrap();
        let mut index = QueryIndex::new(Some(parent.path())).unwrap();
        index
            .apply(|db| {
                db.execute_batch("CREATE TABLE entries(id INTEGER PRIMARY KEY)")?;
                db.execute("INSERT INTO entries VALUES(1)", [])?;
                Ok(())
            })
            .unwrap();
        index.finish_rebuild().unwrap();
        let path = index._scratch.path().to_path_buf();
        assert!(path.join(DATABASE_NAME).exists());
        assert!(path.join(format!("{DATABASE_NAME}-journal")).exists());
        drop(index);
        assert!(!path.exists());
        assert_eq!(fs::read_dir(parent.path()).unwrap().count(), 0);
    }

    #[test]
    fn stale_cleanup_preserves_live_missing_lock_and_unrelated_directories() {
        let parent = tempfile::tempdir().unwrap();
        let active = QueryIndex::new(Some(parent.path())).unwrap();
        let stale = parent.path().join(format!("{DIRECTORY_PREFIX}stale"));
        let initializing = parent
            .path()
            .join(format!("{DIRECTORY_PREFIX}initializing"));
        let unrelated = parent.path().join("unrelated-index");
        for dir in [&stale, &initializing, &unrelated] {
            fs::create_dir(dir).unwrap();
            fs::write(dir.join("keep.sqlite"), b"fixture").unwrap();
        }
        fs::write(stale.join(OWNER_LOCK), []).unwrap();
        fs::write(unrelated.join(OWNER_LOCK), []).unwrap();
        QueryIndex::cleanup_stale(parent.path()).unwrap();
        assert!(!stale.exists());
        assert!(active._scratch.path().exists());
        assert!(initializing.exists());
        assert!(unrelated.exists());
        assert_eq!(fs::read(unrelated.join("keep.sqlite")).unwrap(), b"fixture");
    }
}
