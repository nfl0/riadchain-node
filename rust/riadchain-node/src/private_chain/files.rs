//! FILE lifecycle state and a separate local archive for private Riadchain networks.

use crate::protocol::HARD_MAX_FILE_BYTES;
use crate::storage_io::create_dir_all_durable;
use crate::unixfs::{UnixFsDescription, UnixFsWriter, describe_reader, validate_cid};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, Metadata};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::ops::Bound::{Excluded, Unbounded};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

type Result<T> = std::result::Result<T, String>;

const WALLET_INCOMING: &str = ".wallet-incoming";
const WALLET_PENDING: &str = ".wallet-pending";
const WALLET_UPLOAD_PREFIX: &str = "upload-";
const WALLET_UPLOAD_RANDOM_LEN: usize = 12;

#[derive(Clone, Debug, Default)]
pub(super) struct FileLedger {
    uploads: BTreeMap<[u8; 32], UploadReference>,
    // Derived from the successful upload references. A zero count records a CID
    // that was retired, separately from a CID that has never been confirmed.
    retention: BTreeMap<String, Retention>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct UploadReference {
    pub(super) owner: [u8; 32],
    pub(super) cid: String,
    pub(super) size: u64,
    pub(super) retired: bool,
}

#[derive(Clone, Copy, Debug)]
struct Retention {
    size: u64,
    active: u64,
}

impl FileLedger {
    /// Rebuild the derived CID retention counts from committed upload records.
    pub(super) fn restore_reference(
        &mut self,
        id: [u8; 32],
        reference: UploadReference,
    ) -> Result<()> {
        validate_object(&reference.cid, reference.size)?;
        let retention = self
            .retention
            .entry(reference.cid.clone())
            .or_insert(Retention {
                active: 0,
                size: reference.size,
            });
        if !reference.retired {
            if retention.active > 0 && retention.size != reference.size {
                return Err("FILE size conflicts with an active upload".into());
            }
            retention.size = reference.size;
            retention.active = retention
                .active
                .checked_add(1)
                .ok_or("FILE reference count overflow")?;
        }
        if self.uploads.insert(id, reference).is_some() {
            return Err("repeated FILE upload reference in checkpoint".into());
        }
        Ok(())
    }

    pub(super) fn upload(
        &mut self,
        id: &[u8; 32],
        owner: &[u8; 32],
        cid: &str,
        size: u64,
    ) -> Result<()> {
        validate_object(cid, size)?;
        if self.uploads.contains_key(id) {
            return Err("FILE upload reference already exists".into());
        }
        let active = match self.retention.get(cid) {
            Some(retention) if retention.active > 0 => {
                if retention.size != size {
                    return Err("FILE size conflicts with an active upload".into());
                }
                retention
                    .active
                    .checked_add(1)
                    .ok_or("FILE reference count overflow")?
            }
            _ => 1,
        };

        self.uploads.insert(
            *id,
            UploadReference {
                owner: *owner,
                cid: cid.to_owned(),
                size,
                retired: false,
            },
        );
        self.retention
            .insert(cid.to_owned(), Retention { size, active });
        Ok(())
    }

    pub(super) fn retire(&mut self, id: &[u8; 32], owner: &[u8; 32]) -> Result<()> {
        self.check_retirement(id, owner)?;
        let reference = self.uploads.get_mut(id).ok_or("unknown FILE upload")?;
        let retention = self
            .retention
            .get_mut(&reference.cid)
            .ok_or("missing FILE retention entry")?;
        retention.active = retention
            .active
            .checked_sub(1)
            .ok_or("inconsistent FILE reference count")?;
        reference.retired = true;
        Ok(())
    }

    pub(super) fn check_retirement(&self, id: &[u8; 32], owner: &[u8; 32]) -> Result<()> {
        let reference = self.uploads.get(id).ok_or("unknown FILE upload")?;
        if &reference.owner != owner {
            return Err("only the FILE upload owner can retire it".into());
        }
        if reference.retired {
            return Err("FILE upload is already retired".into());
        }
        Ok(())
    }

    pub(super) fn active_size(&self, cid: &str) -> Option<u64> {
        self.retention
            .get(cid)
            .filter(|retention| retention.active > 0)
            .map(|retention| retention.size)
    }

    pub(super) fn active_cids(&self) -> impl Iterator<Item = (&str, u64)> + '_ {
        self.retention
            .iter()
            .filter(|(_, retention)| retention.active > 0)
            .map(|(cid, retention)| (cid.as_str(), retention.size))
    }

    pub(super) fn uploads_after(
        &self,
        after: Option<[u8; 32]>,
    ) -> impl Iterator<Item = (&[u8; 32], &UploadReference)> {
        self.uploads
            .range((after.map_or(Unbounded, Excluded), Unbounded))
    }

    pub(super) fn retired_cids(&self) -> impl Iterator<Item = &str> {
        self.retention
            .iter()
            .filter(|(_, entry)| entry.active == 0)
            .map(|(cid, _)| cid.as_str())
    }

    pub(super) fn records(&self) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> + '_ {
        self.uploads.iter().map(|(id, reference)| {
            let mut key = b"file/upload/".to_vec();
            key.extend_from_slice(id);
            let mut value = Vec::new();
            value.push(u8::from(reference.retired));
            value.extend_from_slice(&reference.size.to_be_bytes());
            value.extend_from_slice(&reference.owner);
            value.extend_from_slice(reference.cid.as_bytes());
            (key, value)
        })
    }
}

pub(super) struct FileArchive {
    directory: PathBuf,
    verified: Mutex<VerifiedObjects>,
}

#[derive(Default)]
struct VerifiedObjects {
    active: BTreeMap<String, FileStamp>,
    recent: VecDeque<(String, FileStamp)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    device: u64,
    inode: u64,
    length: u64,
    changed: (i64, i64),
    modified: (i64, i64),
}

impl From<Metadata> for FileStamp {
    fn from(metadata: Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
        }
    }
}

impl FileArchive {
    pub(super) fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            verified: Mutex::new(VerifiedObjects::default()),
        }
    }

    #[cfg(test)]
    pub(super) fn stage(&self, cid: &str, bytes: &[u8]) -> Result<()> {
        self.stage_reader(cid, bytes.len() as u64, bytes)
    }

    /// Stage only complete streams matching the committed object identity.
    pub(super) fn stage_reader(&self, cid: &str, size: u64, reader: impl Read) -> Result<()> {
        validate_object(cid, size)?;
        self.stage_stream(reader, size, Some((cid, size)))?;
        Ok(())
    }

    pub(super) fn stage_path(&self, path: &Path, limit: u64) -> Result<UnixFsDescription> {
        let file = open_regular(path)?;
        let size = file.metadata().map_err(io_error)?.len();
        if size == 0 || size > limit {
            return Err("FILE size is outside the configured upload limit".into());
        }
        let staged = self.stage_stream(file, limit, None)?;
        Ok(staged)
    }

    fn stage_stream(
        &self,
        reader: impl Read,
        limit: u64,
        expected: Option<(&str, u64)>,
    ) -> Result<UnixFsDescription> {
        create_dir_all_durable(&self.directory).map_err(|error| error.to_string())?;
        let staged = tempfile::NamedTempFile::new_in(&self.directory).map_err(io_error)?;
        let mut writer = UnixFsWriter::new(staged);
        io::copy(&mut reader.take(limit + 1), &mut writer).map_err(io_error)?;
        let (staged, observed) = writer.finish().map_err(|error| error.to_string())?;
        if observed.size == 0
            || observed.size > limit
            || expected.is_some_and(|(cid, size)| observed.cid != cid || observed.size != size)
        {
            return Err("FILE content does not match its CID or length".into());
        }
        let object = self.directory.join(&observed.cid);
        match object.symlink_metadata() {
            Ok(_) => {
                self.verify(&observed.cid, observed.size)?;
                return Ok(observed);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
        staged.as_file().sync_all().map_err(io_error)?;
        match staged.persist_noclobber(object) {
            Ok(_) => {}
            Err(error) if error.error.kind() == ErrorKind::AlreadyExists => {
                self.verify(&observed.cid, observed.size)?
            }
            Err(error) => return Err(error.error.to_string()),
        }
        sync_directory(&self.directory)?;
        Ok(observed)
    }

    /// Validate local availability before proposing an upload, independently of replay.
    pub(super) fn verify(&self, cid: &str, size: u64) -> Result<()> {
        self.open_verified(cid, size)?;
        Ok(())
    }

    /// Finish publication before reusing a verified archive entry as a peer ACK.
    pub(super) fn verify_durable(&self, cid: &str, size: u64) -> Result<()> {
        let file = self.open_verified(cid, size)?;
        file.sync_all().map_err(io_error)?;
        sync_directory(&self.directory)
    }

    #[cfg(test)]
    pub(super) fn read(&self, ledger: &FileLedger, cid: &str) -> Result<Vec<u8>> {
        let size = ledger
            .active_size(cid)
            .ok_or("FILE has no active reference")?;
        let mut file = self.open_verified(cid, size)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).map_err(io_error)?;
        Ok(bytes)
    }

    pub(super) fn open_verified(&self, cid: &str, size: u64) -> Result<File> {
        self.verified_object(cid, size).map(|(file, _)| file)
    }

    pub(super) fn verify_active(&self, ledger: &FileLedger) -> Result<()> {
        let mut verified = self
            .verified
            .lock()
            .map_err(|_| "FILE verification cache unavailable")?;
        verified
            .active
            .retain(|cid, _| ledger.active_size(cid).is_some());
        for (cid, size) in ledger.active_cids() {
            let mut file = self.open_object(cid, size)?;
            verified.check(&mut file, cid, size, true)?;
        }
        Ok(())
    }

    fn verified_object(&self, cid: &str, size: u64) -> Result<(File, FileStamp)> {
        let file = self.open_object(cid, size)?;
        self.check_open_object(file, cid, size)
    }

    fn check_open_object(&self, mut file: File, cid: &str, size: u64) -> Result<(File, FileStamp)> {
        let mut verified = self
            .verified
            .lock()
            .map_err(|_| "FILE verification cache unavailable")?;
        let stamp = verified.check(&mut file, cid, size, false)?;
        Ok((file, stamp))
    }

    /// Verify a regular immutable archive object once per inode/version for
    /// chunked RPC. Replacing, resizing or editing it invalidates the entry.
    pub(super) fn read_chunk(
        &self,
        cid: &str,
        size: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<()> {
        let (mut file, stamp) = self.verified_object(cid, size)?;
        file.seek(SeekFrom::Start(offset)).map_err(io_error)?;
        file.read_exact(out).map_err(io_error)?;
        if FileStamp::from(file.metadata().map_err(io_error)?) != stamp {
            return Err("FILE archive object changed during read".into());
        }
        Ok(())
    }

    pub(super) fn open_wallet_upload(&self) -> Result<tempfile::NamedTempFile> {
        let directory = self.create_wallet_directory(WALLET_INCOMING)?;
        tempfile::Builder::new()
            .prefix(WALLET_UPLOAD_PREFIX)
            .rand_bytes(WALLET_UPLOAD_RANDOM_LEN)
            .tempfile_in(directory)
            .map_err(io_error)
    }

    /// Persist the bytes for one admitted wallet original outside the archive.
    /// The caller serializes this with pending inbox and canonical state changes.
    pub(super) fn retain_wallet_upload(
        &self,
        cid: &str,
        size: u64,
        mut upload: tempfile::NamedTempFile,
    ) -> Result<()> {
        validate_object(cid, size)?;
        let incoming = self.directory.join(WALLET_INCOMING);
        if !wallet_directory_exists(&incoming)?
            || upload.path().parent() != Some(incoming.canonicalize().map_err(io_error)?.as_path())
        {
            return Err("FILE upload is outside wallet staging".into());
        }
        if let Some(existing) = self.pending_wallet_cid()? {
            if existing != cid {
                return Err("another wallet FILE is already pending".into());
            }
            return self.open_candidate_file(cid, size).map(|_| ());
        }
        let pending = self.create_wallet_directory(WALLET_PENDING)?;
        let file = upload.as_file_mut();
        file.rewind().map_err(io_error)?;
        verify_file(file, cid, size)?;
        file.sync_all().map_err(io_error)?;
        upload
            .persist_noclobber(pending.join(cid))
            .map_err(|error| io_error(error.error))?;
        sync_directory(&pending)?;
        sync_directory(&incoming)
    }

    /// Only a validated candidate or peer transfer may use pending bytes.
    /// Regular download and backup reads use the committed archive.
    pub(super) fn open_candidate_file(&self, cid: &str, size: u64) -> Result<File> {
        validate_object(cid, size)?;
        match self.directory.join(cid).symlink_metadata() {
            Ok(_) => self.open_verified(cid, size),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                let pending = self.directory.join(WALLET_PENDING);
                if !wallet_directory_exists(&pending)? {
                    return Err(io_error(error));
                }
                let file = open_sized_object(&pending.join(cid), size)?;
                self.check_open_object(file, cid, size)
                    .map(|(file, _)| file)
            }
            Err(error) => Err(io_error(error)),
        }
    }

    /// Publish an upload after its CID becomes active in canonical history.
    /// Peer sync can publish bytes without changing the local pending inbox.
    pub(super) fn publish_confirmed_wallet_uploads(&self, files: &FileLedger) -> Result<()> {
        self.finish_wallet_upload(files, |_| true)
    }

    pub(super) fn reconcile_wallet_uploads(
        &self,
        files: &FileLedger,
        pending_cid: Option<&str>,
    ) -> Result<()> {
        self.finish_wallet_upload(files, |cid| pending_cid == Some(cid))
    }

    /// Retire abandoned upload tempfiles before any wallet clients can run.
    pub(super) fn discard_incomplete_wallet_uploads(&self) -> Result<()> {
        let incoming = self.directory.join(WALLET_INCOMING);
        if !wallet_directory_exists(&incoming)? {
            return Ok(());
        }
        let mut changed = false;
        for entry in fs::read_dir(&incoming).map_err(io_error)? {
            let entry = entry.map_err(io_error)?;
            if entry.file_name().to_str().is_some_and(|name| {
                name.strip_prefix(WALLET_UPLOAD_PREFIX)
                    .is_some_and(|suffix| {
                        suffix.len() == WALLET_UPLOAD_RANDOM_LEN
                            && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
                    })
            }) && entry.file_type().map_err(io_error)?.is_file()
            {
                fs::remove_file(entry.path()).map_err(io_error)?;
                changed = true;
            }
        }
        if changed {
            sync_directory(&incoming)?;
        }
        Ok(())
    }

    fn pending_wallet_cid(&self) -> Result<Option<String>> {
        let pending = self.directory.join(WALLET_PENDING);
        if !wallet_directory_exists(&pending)? {
            return Ok(None);
        }
        let mut entries = fs::read_dir(&pending).map_err(io_error)?;
        let Some(entry) = entries.next().transpose().map_err(io_error)? else {
            return Ok(None);
        };
        if entries.next().is_some() || !entry.file_type().map_err(io_error)?.is_file() {
            return Err("expected one regular pending wallet FILE".into());
        }
        let cid = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid pending wallet FILE name")?;
        validate_cid(&cid).map_err(|error| error.to_string())?;
        Ok(Some(cid))
    }

    fn finish_wallet_upload(
        &self,
        files: &FileLedger,
        retain_unconfirmed: impl FnOnce(&str) -> bool,
    ) -> Result<()> {
        let Some(cid) = self.pending_wallet_cid()? else {
            return Ok(());
        };
        let pending = self.directory.join(WALLET_PENDING);
        let staged = pending.join(&cid);
        if let Some(size) = files.active_size(&cid) {
            let file = self.open_candidate_file(&cid, size)?;
            file.sync_all().map_err(io_error)?;
            match fs::hard_link(&staged, self.directory.join(&cid)) {
                Ok(()) => sync_directory(&self.directory)?,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    self.verify_durable(&cid, size)?;
                }
                Err(error) => return Err(io_error(error)),
            }
        } else if retain_unconfirmed(&cid) {
            return Ok(());
        }
        fs::remove_file(&staged).map_err(io_error)?;
        sync_directory(&pending)
    }

    fn create_wallet_directory(&self, name: &str) -> Result<PathBuf> {
        let directory = self.directory.join(name);
        if !wallet_directory_exists(&directory)? {
            create_dir_all_durable(&self.directory).map_err(|error| error.to_string())?;
            match fs::DirBuilder::new().mode(0o700).create(&directory) {
                Ok(()) => sync_directory(&self.directory)?,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    if !wallet_directory_exists(&directory)? {
                        return Err(io_error(error));
                    }
                }
                Err(error) => return Err(io_error(error)),
            }
        }
        directory.canonicalize().map_err(io_error)
    }

    pub(super) fn has_object(&self, cid: &str, size: u64) -> bool {
        self.open_object(cid, size).is_ok()
    }

    fn open_object(&self, cid: &str, size: u64) -> Result<File> {
        validate_object(cid, size)?;
        open_sized_object(&self.directory.join(cid), size)
    }

    /// Reclaim only after durable state publication, while serialized with FILE
    /// staging and commits. A caller holding pending upload pins must honor them.
    /// A cleanup failure leaves the confirmed retirement valid and is retryable.
    pub(super) fn prune_after_commit(&self, ledger: &FileLedger, cid: &str) -> Result<bool> {
        validate_cid(cid).map_err(|error| error.to_string())?;
        if !ledger
            .retention
            .get(cid)
            .is_some_and(|entry| entry.active == 0)
        {
            return Ok(false);
        }
        match fs::remove_file(self.directory.join(cid)) {
            Ok(()) => {
                sync_directory(&self.directory)?;
                Ok(true)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if self.directory.is_dir() {
                    sync_directory(&self.directory)?;
                }
                Ok(false)
            }
            Err(error) => Err(error.to_string()),
        }
    }
}

impl VerifiedObjects {
    fn check(&mut self, file: &mut File, cid: &str, size: u64, active: bool) -> Result<FileStamp> {
        let stamp = FileStamp::from(file.metadata().map_err(io_error)?);
        let active_stamp = self.active.get(cid).copied();
        let recent = self.recent.iter().position(|(key, _)| key == cid);
        if active_stamp != Some(stamp) && recent.is_none_or(|index| self.recent[index].1 != stamp) {
            verify_file(file, cid, size)?;
            if FileStamp::from(file.metadata().map_err(io_error)?) != stamp {
                return Err("FILE archive object changed during verification".into());
            }
        }
        if let Some(index) = recent {
            self.recent.remove(index);
        }
        // The active scope follows the canonical ledger. Staging and unconfirmed
        // bytes use a small LRU so a large archive never thrashes the same cache.
        if active || active_stamp.is_some() {
            if active_stamp != Some(stamp) {
                self.active.insert(cid.to_owned(), stamp);
            }
        } else {
            const RECENT_LIMIT: usize = 8;
            if self.recent.len() >= RECENT_LIMIT {
                self.recent.pop_front();
            }
            self.recent.push_back((cid.to_owned(), stamp));
        }
        Ok(stamp)
    }
}

fn wallet_directory_exists(path: &Path) -> Result<bool> {
    let archive = path.parent().ok_or("missing FILE archive directory")?;
    match archive.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Err("expected a real FILE archive directory".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(io_error(error)),
    }
    match path.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() && metadata.mode() & 0o077 == 0 => Ok(true),
        Ok(_) => Err("expected a private wallet FILE staging directory".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(error)),
    }
}

fn open_regular(path: &Path) -> Result<File> {
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| error.to_string())?,
    );
    if !file.metadata().map_err(io_error)?.is_file() {
        return Err("expected a regular FILE object".into());
    }
    Ok(file)
}

fn open_sized_object(path: &Path, size: u64) -> Result<File> {
    let file = open_regular(path)?;
    if file.metadata().map_err(io_error)?.len() != size {
        return Err("FILE object size does not match its upload".into());
    }
    Ok(file)
}

fn verify_file(file: &mut File, cid: &str, size: u64) -> Result<()> {
    let observed =
        describe_reader((&mut *file).take(size + 1)).map_err(|error| error.to_string())?;
    if observed.cid != cid || observed.size != size {
        return Err("FILE archive bytes do not match the committed CID and size".into());
    }
    file.rewind().map_err(io_error)
}

fn validate_object(cid: &str, size: u64) -> Result<()> {
    validate_cid(cid).map_err(|error| error.to_string())?;
    if size > HARD_MAX_FILE_BYTES {
        return Err("FILE exceeds its hard byte limit".into());
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(io_error)
}

fn io_error(error: std::io::Error) -> String {
    error.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unixfs::describe_bytes;
    use std::io::Write;

    const FIRST: [u8; 32] = [1; 32];
    const SECOND: [u8; 32] = [2; 32];
    const THIRD: [u8; 32] = [3; 32];
    const ALICE: [u8; 32] = [4; 32];
    const BOB: [u8; 32] = [5; 32];

    #[test]
    fn pending_wallet_bytes_survive_reopen_and_follow_the_canonical_ledger() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("archive");
        let archive = FileArchive::new(directory.clone());
        let bytes = b"Accepted wallet upload";
        let object = describe_bytes(bytes).unwrap();
        let (cid, size) = (object.cid.as_str(), object.size);

        let mut upload = archive.open_wallet_upload().unwrap();
        upload.write_all(bytes).unwrap();
        archive.retain_wallet_upload(cid, size, upload).unwrap();
        assert!(archive.verify(cid, size).is_err());
        assert!(archive.open_candidate_file(cid, size).is_ok());
        assert!(archive.open_candidate_file(cid, size + 1).is_err());

        let archive = FileArchive::new(directory);
        let mut ledger = FileLedger::default();
        archive
            .reconcile_wallet_uploads(&ledger, Some(cid))
            .unwrap();
        assert!(archive.open_candidate_file(cid, size).is_ok());
        assert!(!archive.has_object(cid, size));

        ledger.upload(&FIRST, &ALICE, cid, size).unwrap();
        archive.publish_confirmed_wallet_uploads(&ledger).unwrap();
        assert_eq!(archive.read(&ledger, cid).unwrap(), bytes);
        assert_eq!(archive.pending_wallet_cid().unwrap(), None);

        let other = b"Abandoned wallet upload";
        let abandoned = describe_bytes(other).unwrap();
        let mut upload = archive.open_wallet_upload().unwrap();
        upload.write_all(other).unwrap();
        archive
            .retain_wallet_upload(&abandoned.cid, abandoned.size, upload)
            .unwrap();
        archive.reconcile_wallet_uploads(&ledger, None).unwrap();
        assert_eq!(archive.pending_wallet_cid().unwrap(), None);
        assert!(!archive.has_object(&abandoned.cid, abandoned.size));
        assert_eq!(archive.read(&ledger, cid).unwrap(), bytes);
    }

    #[test]
    fn wallet_startup_discards_only_abandoned_upload_tempfiles() {
        let temp = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(temp.path().join("archive"));
        let (mut upload, path) = archive.open_wallet_upload().unwrap().keep().unwrap();
        upload.write_all(b"Interrupted transfer").unwrap();
        drop(upload);
        let other = path.with_file_name("keep");
        fs::write(&other, b"Separate file").unwrap();

        archive.discard_incomplete_wallet_uploads().unwrap();
        assert!(!path.exists());
        assert_eq!(fs::read(&other).unwrap(), b"Separate file");
    }

    #[test]
    fn retiring_a_file_requires_its_owner_and_preserves_shared_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(temp.path().join("archive"));
        let bytes = b"One CID, two successful uploads";
        let object = describe_bytes(bytes).unwrap();
        let cid = &object.cid;
        let size = object.size;
        let mut ledger = FileLedger::default();
        archive.stage(cid, bytes).unwrap();
        assert!(archive.read(&ledger, cid).is_err());
        assert!(!archive.prune_after_commit(&ledger, cid).unwrap());
        ledger.upload(&FIRST, &ALICE, cid, size).unwrap();
        ledger.upload(&SECOND, &BOB, cid, size).unwrap();
        let initial = ledger.records().collect::<Vec<_>>();
        assert!(ledger.retire(&FIRST, &BOB).is_err());
        assert!(ledger.upload(&THIRD, &ALICE, cid, size + 1).is_err());
        assert_eq!(initial, ledger.records().collect::<Vec<_>>());

        ledger.retire(&FIRST, &ALICE).unwrap();
        assert!(ledger.retire(&FIRST, &ALICE).is_err());
        assert!(!archive.prune_after_commit(&ledger, cid).unwrap());
        assert_eq!(archive.read(&ledger, cid).unwrap(), bytes);
        assert_eq!(
            ledger.active_cids().collect::<Vec<_>>(),
            vec![(cid.as_str(), size)]
        );

        ledger.retire(&SECOND, &BOB).unwrap();
        assert!(archive.read(&ledger, cid).is_err());
        assert!(archive.verify(cid, size).is_ok());
        assert_eq!(ledger.active_cids().count(), 0);
        assert!(archive.prune_after_commit(&ledger, cid).unwrap());
        assert!(!archive.prune_after_commit(&ledger, cid).unwrap());
        assert!(archive.verify(cid, size).is_err());

        archive.stage(cid, bytes).unwrap();
        ledger.upload(&THIRD, &ALICE, cid, size).unwrap();
        assert_eq!(archive.read(&ledger, cid).unwrap(), bytes);
        assert!(ledger.upload(&FIRST, &ALICE, cid, size).is_err());
        assert_eq!(ledger.records().count(), 3);
    }

    #[test]
    fn active_file_requires_matching_local_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(temp.path().join("archive"));
        let object = describe_bytes(b"data").unwrap();
        let mut ledger = FileLedger::default();
        ledger
            .upload(&FIRST, &ALICE, &object.cid, object.size)
            .unwrap();
        assert!(archive.stage(&object.cid, b"fake").is_err());
        assert!(archive.read(&ledger, &object.cid).is_err());
        archive.stage(&object.cid, b"data").unwrap();
        let mut chunk = [0; 2];
        archive
            .read_chunk(&object.cid, object.size, 2, &mut chunk)
            .unwrap();
        assert_eq!(&chunk, b"ta");
        fs::write(archive.directory.join(&object.cid), b"fake").unwrap();
        assert!(
            archive
                .read_chunk(&object.cid, object.size, 2, &mut chunk)
                .is_err()
        );
        assert!(archive.verify(&object.cid, object.size).is_err());
        assert!(archive.read(&ledger, &object.cid).is_err());
    }

    #[test]
    fn active_archive_verification_outlives_the_staging_cache() {
        let temp = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(temp.path().join("archive"));
        let mut ledger = FileLedger::default();
        for number in 0..12 {
            let bytes = [number; 32];
            let object = describe_bytes(&bytes).unwrap();
            archive.stage(&object.cid, &bytes).unwrap();
            ledger
                .upload(&bytes, &ALICE, &object.cid, object.size)
                .unwrap();
        }
        archive.verify_active(&ledger).unwrap();
        assert_eq!(archive.verified.lock().unwrap().active.len(), 12);
        assert!(archive.verified.lock().unwrap().recent.is_empty());

        let changed = describe_bytes(&[0; 32]).unwrap();
        fs::write(archive.directory.join(&changed.cid), [255; 32]).unwrap();
        assert!(archive.verify_active(&ledger).is_err());

        ledger.retire(&[0; 32], &ALICE).unwrap();
        archive.verify_active(&ledger).unwrap();
        assert_eq!(archive.verified.lock().unwrap().active.len(), 11);
        assert!(archive.directory.join(&changed.cid).is_file());
    }
}
