//! Bounded, recoverable receiver storage for a FILE that is not yet confirmed.

use super::file_archive::FileStamp;
use super::files::FileLedger;
use super::{FileArchive, NodeError, Result, SignedTx, TransactionId};
use crate::protocol::HARD_MAX_FILE_BYTES;
use crate::state::UtxoKey;
use crate::transaction::TransactionPayload;
use crate::unixfs::{UnixFsWriter, describe_reader, validate_cid};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

pub(super) const CHUNK_BYTES: usize = 256 * 1024;
const COMPLETE: &str = "pending-peer-file";
const INCOMING: &str = ".incoming-peer-file";
const HEADER_LIMIT: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileOffer {
    pub(super) id: TransactionId,
    pub(super) cid: String,
    pub(super) size: u64,
    expiry_height: u64,
    input: Option<UtxoKey>,
}

impl FileOffer {
    pub(super) fn from_original(item: &SignedTx) -> Result<Self> {
        let TransactionPayload::File(file) = &item.tx.payload else {
            return Err(NodeError::invalid("file", "expected a FILE upload"));
        };
        if item.retire.is_some() {
            return Err(NodeError::invalid(
                "file",
                "expected an original FILE upload",
            ));
        }
        let offer = Self {
            id: item.original_id(),
            cid: file.cid.clone(),
            size: file.size,
            expiry_height: item
                .tx
                .expiry_height
                .filter(|height| *height > 0)
                .ok_or_else(|| NodeError::invalid("file", "expected a bounded FILE expiry"))?,
            input: item.tx.inputs.first().map(|input| UtxoKey {
                tx_id: input.tx_id.clone(),
                output_index: input.output_index,
            }),
        };
        offer.validate()?;
        Ok(offer)
    }

    fn validate(&self) -> Result<()> {
        validate_cid(&self.cid)?;
        if self.size == 0 || self.size > HARD_MAX_FILE_BYTES || self.expiry_height == 0 {
            return Err(NodeError::invalid(
                "file",
                "invalid peer FILE size or expiry",
            ));
        }
        Ok(())
    }
}

struct Incoming {
    offer: FileOffer,
    received: u64,
    stream: UnixFsWriter<File>,
}

#[derive(Default)]
struct StageState {
    incoming: Option<Incoming>,
    verified: Option<(FileOffer, FileStamp)>,
}

/// One receiver slot per node. The temporary prefix is disposable, while a
/// complete record and its bytes share one atomically published file.
pub(super) struct ReceiverStage {
    directory: PathBuf,
    state: Mutex<StageState>,
}

fn storage(error: impl std::fmt::Display) -> NodeError {
    NodeError::Storage(format!("peer FILE stage: {error}"))
}

impl ReceiverStage {
    /// Called with the native data-directory lock held, before opening listeners.
    pub(super) fn open(directory: &Path) -> Result<Self> {
        let stage = Self {
            directory: directory.to_owned(),
            state: Mutex::new(StageState::default()),
        };
        stage.remove(INCOMING)?;
        // A partial file can be discarded. A completed record must stay available
        // for replay even when the transmitting peer cannot reconnect.
        if let Some((offer, reader)) = stage.open_complete()? {
            stage.verify_complete(&mut *stage.lock()?, &offer, reader)?;
        }
        Ok(stage)
    }

    fn lock(&self) -> Result<MutexGuard<'_, StageState>> {
        self.state
            .lock()
            .map_err(|_| storage("receiver slot unavailable"))
    }

    fn remove(&self, name: &str) -> Result<()> {
        match fs::remove_file(self.directory.join(name)) {
            Ok(()) => self.sync_directory().map_err(storage),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(storage(error)),
        }
    }

    fn sync_directory(&self) -> io::Result<()> {
        File::open(&self.directory).and_then(|file| file.sync_all())
    }

    fn verify_complete(
        &self,
        state: &mut StageState,
        offer: &FileOffer,
        mut file: BufReader<File>,
    ) -> Result<()> {
        let stamp = FileStamp::from(file.get_ref().metadata().map_err(storage)?);
        if state
            .verified
            .as_ref()
            .is_some_and(|known| known.0 == *offer && known.1 == stamp)
        {
            return Ok(());
        }
        let recovered = describe_reader(&mut file).map_err(storage)?;
        if recovered.cid != offer.cid
            || recovered.size != offer.size
            || stamp != FileStamp::from(file.get_ref().metadata().map_err(storage)?)
        {
            return Err(storage("saved acknowledged FILE fails verification"));
        }
        // A same-boot restart can see a rename whose directory sync never ran.
        // Before trusting that entry again, finish the durable publication.
        file.get_ref().sync_all().map_err(storage)?;
        self.sync_directory().map_err(storage)?;
        state.verified = Some((offer.clone(), stamp));
        Ok(())
    }

    fn open_complete(&self) -> Result<Option<(FileOffer, BufReader<File>)>> {
        let file = match open(
            self.directory.join(COMPLETE),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(file) => File::from(file),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(storage(error)),
        };
        let info = file.metadata().map_err(storage)?;
        if !info.is_file() || info.len() > HARD_MAX_FILE_BYTES + HEADER_LIMIT as u64 {
            return Err(storage("invalid completed slot size or type"));
        }
        let mut reader = BufReader::new(file);
        let mut header = Vec::new();
        (&mut reader)
            .take(HEADER_LIMIT as u64)
            .read_until(b'\n', &mut header)
            .map_err(storage)?;
        let body_offset = header.len() as u64;
        if header.pop() != Some(b'\n') {
            return Err(storage("invalid completed slot header"));
        }
        let offer: FileOffer = serde_json::from_slice(&header).map_err(storage)?;
        offer.validate().map_err(storage)?;
        if info.len() != body_offset + offer.size {
            return Err(storage("completed peer FILE size changed"));
        }
        Ok(Some((offer, reader)))
    }

    /// The saved complete record is reusable only for the exact original. A
    /// different original waits for canonical promotion or confirmed expiry.
    pub(super) fn position(&self, offer: &FileOffer, ordinary_height: u64) -> Result<Option<u64>> {
        let mut state = self.lock()?;
        if let Some((completed, reader)) = self.open_complete()? {
            if completed != *offer {
                return Ok(None);
            }
            self.verify_complete(&mut state, offer, reader)?;
            return Ok(Some(offer.size));
        }
        if state
            .incoming
            .as_ref()
            .is_some_and(|current| current.offer.expiry_height <= ordinary_height)
        {
            state.incoming = None;
            self.remove(INCOMING)?;
        }
        if let Some(current) = state.incoming.as_ref() {
            return Ok((current.offer == *offer).then_some(current.received));
        }
        let mut header = serde_json::to_vec(offer).map_err(storage)?;
        header.push(b'\n');
        if header.len() > HEADER_LIMIT {
            return Err(storage("peer FILE stage header exceeds limit"));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.directory.join(INCOMING))?;
        if let Err(error) = file.write_all(&header) {
            self.remove(INCOMING)?;
            return Err(error.into());
        }
        state.incoming = Some(Incoming {
            offer: offer.clone(),
            received: 0,
            stream: UnixFsWriter::new(file),
        });
        Ok(Some(0))
    }

    /// Accept only the subsequent bounded chunk for the same stage. The final
    /// acknowledgement becomes eligible once hash/size verification and fsync
    /// finish, followed by atomic publication and directory fsync.
    pub(super) fn append(
        &self,
        offer: &FileOffer,
        offset: u64,
        bytes: &[u8],
    ) -> Result<Option<u64>> {
        let mut state = self.lock()?;
        let Some(current) = state
            .incoming
            .as_mut()
            .filter(|current| current.offer == *offer && current.received == offset)
        else {
            return Ok(None);
        };
        let end = offset
            .checked_add(bytes.len() as u64)
            .filter(|end| *end <= offer.size);
        let Some(end) = end.filter(|_| !bytes.is_empty() && bytes.len() <= CHUNK_BYTES) else {
            return Ok(None);
        };
        if let Err(error) = current.stream.write_all(bytes) {
            state.incoming = None;
            self.remove(INCOMING)?;
            return Err(error.into());
        }
        current.received = end;
        if end == offer.size {
            let current = state.incoming.take().expect("receiver slot is locked");
            let finalized = self.finalize(&mut state, current);
            if !matches!(finalized, Ok(true)) {
                self.remove(INCOMING)?;
            }
            return Ok(finalized?.then_some(end));
        }
        Ok(Some(end))
    }

    fn finalize(&self, state: &mut StageState, incoming: Incoming) -> Result<bool> {
        let (completed, observed) = incoming.stream.finish()?;
        if observed.cid != incoming.offer.cid || observed.size != incoming.offer.size {
            return Ok(false);
        }
        completed.sync_all()?;
        if self.open_complete()?.is_some() {
            return Err(storage("a different completed FILE is already retained"));
        }
        fs::rename(self.directory.join(INCOMING), self.directory.join(COMPLETE))?;
        self.sync_directory().map_err(storage)?;
        state.verified = Some((
            incoming.offer,
            FileStamp::from(completed.metadata().map_err(storage)?),
        ));
        Ok(true)
    }

    /// Canonical replay is the authority to adopt a pending receiver copy.
    /// Preserve the recoverable record if archive publication is interrupted.
    pub(super) fn recover_confirmed(
        &self,
        archive: &FileArchive,
        files: &FileLedger,
    ) -> Result<()> {
        self.reconcile(archive, files, None, None)
    }

    /// The authenticated original was executable before its bytes arrived.
    /// A signed ordinary spend of this input can now permanently retire it.
    pub(super) fn original_input(&self) -> Result<Option<(TransactionId, UtxoKey)>> {
        let state = self.lock()?;
        let offer = state
            .verified
            .as_ref()
            .map(|(offer, _)| offer)
            .or_else(|| state.incoming.as_ref().map(|incoming| &incoming.offer));
        Ok(offer.and_then(|offer| Some((offer.id.clone(), offer.input.clone()?))))
    }

    /// A preferred fork may need available bytes before it can become canonical.
    /// Keep the staged copy until adoption succeeds.
    pub(super) fn copy_confirmed(&self, archive: &FileArchive, files: &FileLedger) -> Result<()> {
        let _state = self.lock()?;
        if let Some((offer, reader)) = self.open_complete()? {
            Self::publish_if_active(archive, files, &offer, reader)?;
        }
        Ok(())
    }

    pub(super) fn reconcile(
        &self,
        archive: &FileArchive,
        files: &FileLedger,
        ordinary_height: Option<u64>,
        spent_original: Option<&TransactionId>,
    ) -> Result<()> {
        let mut state = self.lock()?;
        let obsolete = |offer: &FileOffer| {
            Some(&offer.id) == spent_original
                || ordinary_height.is_some_and(|height| offer.expiry_height <= height)
        };
        if state
            .incoming
            .as_ref()
            .is_some_and(|current| obsolete(&current.offer))
        {
            state.incoming = None;
            self.remove(INCOMING)?;
        }
        if let Some((offer, reader)) = self.open_complete()?
            && (Self::publish_if_active(archive, files, &offer, reader)? || obsolete(&offer))
        {
            self.remove(COMPLETE)?;
            state.verified = None;
        }
        Ok(())
    }

    fn publish_if_active(
        archive: &FileArchive,
        files: &FileLedger,
        offer: &FileOffer,
        reader: BufReader<File>,
    ) -> Result<bool> {
        if files.active_size(&offer.cid) != Some(offer.size) {
            return Ok(false);
        }
        if archive.verify_durable(&offer.cid, offer.size).is_err() {
            archive
                .stage_reader(&offer.cid, offer.size, reader)
                .map_err(storage)?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unixfs::describe_bytes;

    fn offer(id: u8, bytes: &[u8], expiry_height: u64) -> FileOffer {
        let description = describe_bytes(bytes).unwrap();
        FileOffer {
            id: TransactionId::from_bytes([id; 32]),
            cid: description.cid,
            size: description.size,
            expiry_height,
            input: Some(UtxoKey {
                tx_id: TransactionId::from_bytes([id + 10; 32]),
                output_index: 0,
            }),
        }
    }

    #[test]
    fn complete_file_restarts_and_promotes_without_the_sending_peer() {
        let root = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(root.path().join("archive"));
        let contents = vec![77; CHUNK_BYTES + 17];
        let original = offer(1, &contents, 20);
        let competing = offer(2, &contents, 21);
        let stage = ReceiverStage::open(root.path()).unwrap();
        assert_eq!(stage.position(&original, 1).unwrap(), Some(0));
        assert_eq!(
            stage
                .append(&original, 0, &contents[..CHUNK_BYTES])
                .unwrap(),
            Some(CHUNK_BYTES as u64)
        );
        assert_eq!(stage.append(&original, 0, b"duplicate").unwrap(), None);
        assert_eq!(stage.position(&competing, 1).unwrap(), None);
        assert!(!root.path().join(COMPLETE).exists());
        assert_eq!(
            stage
                .append(&original, CHUNK_BYTES as u64, &contents[CHUNK_BYTES..])
                .unwrap(),
            Some(original.size)
        );
        drop(stage);

        let stage = ReceiverStage::open(root.path()).unwrap();
        assert_eq!(stage.position(&original, 2).unwrap(), Some(original.size));
        assert_eq!(stage.position(&competing, 2).unwrap(), None);
        assert!(archive.verify(&original.cid, original.size).is_err());
        let mut files = FileLedger::default();
        files
            .upload(
                original.id.as_bytes(),
                &[3; 32],
                &original.cid,
                original.size,
            )
            .unwrap();
        stage.copy_confirmed(&archive, &files).unwrap();
        assert!(root.path().join(COMPLETE).exists());
        stage.recover_confirmed(&archive, &files).unwrap();
        assert!(!root.path().join(COMPLETE).exists());
        assert_eq!(archive.read(&files, &original.cid).unwrap(), contents);
    }

    #[test]
    fn incomplete_corrupt_and_obsolete_files_do_not_hold_the_slot() {
        let root = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(root.path().join("archive"));
        let files = FileLedger::default();
        let original = offer(1, b"first", 20);
        let competing = offer(2, b"second", 25);
        let stage = ReceiverStage::open(root.path()).unwrap();
        stage.position(&original, 1).unwrap();
        assert_eq!(stage.append(&original, 0, b"fi").unwrap(), Some(2));
        drop(stage);

        let stage = ReceiverStage::open(root.path()).unwrap();
        assert_eq!(stage.position(&original, 2).unwrap(), Some(0));
        assert_eq!(stage.append(&original, 0, b"wrong").unwrap(), None);
        assert!(!root.path().join(COMPLETE).exists());
        stage.position(&original, 2).unwrap();
        assert_eq!(stage.append(&original, 0, b"first").unwrap(), Some(5));
        assert_eq!(
            stage.original_input().unwrap(),
            Some((original.id.clone(), original.input.unwrap()))
        );
        stage
            .reconcile(&archive, &files, Some(5), Some(&competing.id))
            .unwrap();
        assert_eq!(stage.position(&competing, 5).unwrap(), None);
        stage
            .reconcile(&archive, &files, Some(5), Some(&original.id))
            .unwrap();
        assert_eq!(stage.position(&competing, 5).unwrap(), Some(0));
        assert_eq!(stage.append(&competing, 0, b"second").unwrap(), Some(6));
        stage.reconcile(&archive, &files, Some(25), None).unwrap();
        assert!(!root.path().join(COMPLETE).exists());
    }
}
