//! Shared native filesystem durability and bounded regular-file reads.

use crate::error::{NodeError, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

const MAX_SECRET_FILE_BYTES: u64 = 4096;

/// Read a protected UTF-8 credential from a bounded regular file.
pub(crate) fn read_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    // Reject pipes/devices before opening them so an accidental FIFO cannot
    // block an offline recovery command. Check the opened descriptor again.
    if !fs::metadata(path)?.is_file() {
        return Err(NodeError::invalid(
            "secret_file",
            "must be a bounded regular file",
        ));
    }
    let mut file = fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_SECRET_FILE_BYTES {
        return Err(NodeError::invalid(
            "secret_file",
            "must be a bounded regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(NodeError::invalid(
                "secret_file",
                "restrict access with chmod 600 before use",
            ));
        }
    }
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut file)
        .take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(NodeError::invalid("secret_file", "exceeds size limit"));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| NodeError::invalid("secret_file", "must contain UTF-8 text"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn require_directory(path: &Path) -> Result<()> {
    let metadata = path.symlink_metadata().map_err(|error| {
        NodeError::Storage(format!(
            "cannot inspect directory {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(NodeError::Storage(format!(
            "expected a real directory at {}",
            path.display()
        )));
    }
    Ok(())
}

fn require_regular_file(path: &Path) -> Result<()> {
    let metadata = path.symlink_metadata().map_err(|error| {
        NodeError::Storage(format!("cannot inspect file {}: {error}", path.display()))
    })?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(NodeError::Storage(format!(
            "expected a regular non-symlink file at {}",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) struct DataDirLock {
    _file: File,
}

impl DataDirLock {
    pub(crate) fn acquire(data_dir: &Path) -> Result<Self> {
        require_directory(data_dir)?;
        let path = data_dir.join(".node.lock");
        // An exclusive lock does not require a writable descriptor on Linux.
        // Preserve the same inode lock when verifying a read-only source.
        let file = if path_entry_exists(&path)? {
            require_regular_file(&path)?;
            File::open(&path)?
        } else {
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)?
        };
        file.try_lock().map_err(|error| {
            NodeError::Storage(format!(
                "node data directory is active; stop the node before backup or replay verification: {error}"
            ))
        })?;
        Ok(Self { _file: file })
    }
}

/// Room for durable fork evidence's bounded fields in pretty JSON.
#[cfg(test)]
pub(crate) const MAX_FORK_EVIDENCE_BYTES: u64 = 4096;

/// Check whether a directory entry exists, including a dangling symbolic link.
pub(crate) fn path_entry_exists(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(NodeError::Storage(format!(
            "cannot inspect path {}: {error}",
            path.display()
        ))),
    }
}

/// Reject links and non-regular files, then read within the supplied byte limit.
pub(crate) fn read_regular_file_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    let metadata = path.symlink_metadata().map_err(|error| {
        NodeError::Storage(format!("cannot inspect file {}: {error}", path.display()))
    })?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(NodeError::Storage(format!(
            "expected a regular non-symlink file at {}",
            path.display()
        )));
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err(NodeError::Storage(format!(
            "file exceeds byte limit of {maximum} bytes: {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(NodeError::Storage(format!(
            "file exceeds byte limit of {maximum} bytes: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Create storage directories and persist each newly created directory name.
///
/// Sync the absolute ancestor chain from the deepest directory outward. Existing
/// names may have been created by an interrupted earlier attempt, so their
/// presence does not prove durability. This helper is for storage initialization;
/// ordinary block/object writes sync only their file and required parent.
pub(crate) fn create_dir_all_durable(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    let directory = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    fs::create_dir_all(directory)?;
    let directory = fs::canonicalize(directory)?;
    for ancestor in directory.ancestors() {
        File::open(ancestor)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_pretty_fork_evidence_fits_the_shared_byte_limit() {
        let hash = crate::types::BlockHash::parse("ab".repeat(33)).unwrap();
        let evidence = crate::node::EquivocationEvidence {
            height: u64::MAX,
            parent_hash: hash.clone(),
            validator_address: crate::types::Address::parse(format!("0x{}", "ab".repeat(20)))
                .unwrap(),
            canonical_hash: hash.clone(),
            conflicting_hash: crate::types::BlockHash::parse("cd".repeat(33)).unwrap(),
        };
        let bytes = serde_json::to_vec_pretty(&evidence).unwrap();
        assert!(bytes.len() as u64 <= MAX_FORK_EVIDENCE_BYTES);
    }

    #[test]
    fn bounded_regular_reads_accept_the_exact_limit_and_preserve_rejected_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("record");
        let bytes = b"bounded record";
        fs::write(&path, bytes).unwrap();
        assert_eq!(
            read_regular_file_bounded(&path, bytes.len() as u64).unwrap(),
            bytes
        );
        let error = read_regular_file_bounded(&path, bytes.len() as u64 - 1).unwrap_err();
        assert!(error.to_string().contains("byte limit"));
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(read_regular_file_bounded(directory.path(), u64::MAX).is_err());
        assert!(!path_entry_exists(&directory.path().join("absent")).unwrap());
    }

    #[test]
    fn nested_creation_preserves_existing_storage() {
        let root = tempfile::tempdir().unwrap();
        let retained = root.path().join("retained-history");
        fs::write(&retained, b"existing canonical bytes").unwrap();
        let directory = root.path().join("new-node/data/canonical");

        create_dir_all_durable(&directory).unwrap();
        assert!(directory.is_dir());
        create_dir_all_durable(&directory).unwrap();
        assert_eq!(fs::read(retained).unwrap(), b"existing canonical bytes");
    }

    #[test]
    fn rejects_existing_files_without_replacing_them() {
        let root = tempfile::tempdir().unwrap();
        let retained = root.path().join("data");
        fs::write(&retained, b"existing canonical bytes").unwrap();

        assert!(create_dir_all_durable(retained.join("canonical")).is_err());
        assert_eq!(fs::read(retained).unwrap(), b"existing canonical bytes");
    }
}
