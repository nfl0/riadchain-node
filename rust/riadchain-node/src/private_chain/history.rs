//! Durable signed genesis and block history for the private ML-DSA test network.

use super::account_history::{AccountHistory, AccountPosition};
use super::recent_events::RecentEvents;
use super::recent_receipts::{ReceiptCacheLimits, RecentReceipts};
use super::{Chain, FileArchive, Genesis, Hash, SignedBlock, Suite, checkpoint, digest};
use crate::executor::ExecutionReceipt;
use crate::memory::check_buffer_headroom;
use crate::protocol::HARD_MAX_BLOCK_BYTES;
use crate::query_index::QueryIndex;
use crate::storage_io::DataDirLock;
use crate::storage_io::{create_dir_all_durable, path_entry_exists};
use crate::transaction::{ContractPayload, TransactionPayload};
use crate::{Address, Amount, NodeError, Result, TransactionId};
use serde::{Serialize, de::DeserializeOwned};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

pub(super) const LOG_NAME: &str = "history.log";
const CONFLICT_LOG_NAME: &str = "history-conflict.log";
const GENESIS_MAGIC: &[u8; 8] = b"RCPQGEN1";
const BLOCK_MAGIC: &[u8; 8] = b"RCPQBLK1";
const HEADER_BYTES: usize = 8 + 4 + 48;
const MAX_GENESIS_RECORD_BYTES: usize = 512 * 1024;
const MAX_DEPTH: usize = 128;
pub(super) const MAX_BLOCK_RECORD_BYTES: usize = HARD_MAX_BLOCK_BYTES as usize;

#[derive(Clone, Eq, PartialEq)]
struct Frame {
    offset: u64,
    end: u64,
    checksum: Hash,
}

#[derive(Clone, Copy)]
pub(super) struct TransactionOutcome {
    pub(super) height: u64,
    pub(super) success: bool,
    pub(super) gas_used: u64,
    pub(super) fee_charged: Amount,
    pub(super) gas_refund: Amount,
    pub(super) event_count: u32,
}

/// The in-memory chain is derived solely from the locked, authenticated log.
type SignedTransactionOutcome = (TransactionOutcome, Hash, Option<Address>, Option<u32>);

pub(super) struct History {
    _lock: DataDirLock,
    directory: PathBuf,
    file: File,
    genesis_frame: Frame,
    end: u64,
    frames: Vec<Frame>,
    chain: Chain,
    tip_receipts: Arc<[ExecutionReceipt]>,
    outcomes: HashMap<TransactionId, TransactionOutcome>,
    recent_events: RecentEvents,
    recent_receipts: Option<RecentReceipts>,
    account_history: AccountHistory,
    checkpoint_worker: Option<JoinHandle<()>>,
    conflicted: bool,
    failed: bool,
}

pub(super) struct HistoricalReplay {
    file: File,
    pin: Hash,
    end: u64,
    checkpoints: Vec<(u64, PathBuf, Frame)>,
}

/// Stable read-only descriptor for one indexed signed frame.
pub(super) struct SignedBlockRead {
    file: File,
    height: u64,
    frame: Frame,
    genesis: Genesis,
    pin: Hash,
}

impl SignedBlockRead {
    pub(super) fn read(&mut self) -> Result<(SignedBlock, Hash)> {
        let block = decode_block(&read_indexed_block(&mut self.file, &self.frame)?)?;
        if block.height != self.height {
            return Err(storage_error("signed block index points to another height"));
        }
        let hash = block.id(&self.genesis, &self.pin)?;
        Ok((block, hash))
    }
}

impl HistoricalReplay {
    pub(super) fn scan_receipts(
        &mut self,
        from_height: u64,
        cancelled: impl Fn() -> bool,
        mut visit: impl FnMut(u64, &Hash, &[ExecutionReceipt]) -> Result<ControlFlow<()>>,
    ) -> Result<()> {
        let check_resources = || {
            if cancelled() {
                return Err(NodeError::ResourceExhausted(
                    "historical replay cancelled".into(),
                ));
            }
            crate::memory::check_headroom()
        };
        check_resources()?;
        let (genesis_frame, mut chain) = read_log_genesis(&mut self.file, self.end, self.pin)?;
        let mut offset = genesis_frame.end;
        for (height, path, checkpoint_frame) in &self.checkpoints {
            if *height >= from_height {
                continue;
            }
            check_resources()?;
            let block = decode_block(&read_indexed_block(&mut self.file, checkpoint_frame)?)?;
            if block.height != *height {
                return Err(storage_error(
                    "historical checkpoint points to a different block",
                ));
            }
            // A missing or invalid cache falls back to an older snapshot or
            // verified genesis. The checked signed history remains authoritative.
            match checkpoint::restore(path, &chain.genesis, self.pin, &block, &cancelled) {
                Ok(restored) => {
                    chain = restored;
                    offset = checkpoint_frame.end;
                    break;
                }
                Err(error @ NodeError::ResourceExhausted(_)) => return Err(error),
                Err(_) => check_resources()?,
            }
        }
        while offset < self.end {
            check_resources()?;
            let (frame, payload) = read_frame(
                &mut self.file,
                offset,
                self.end,
                BLOCK_MAGIC,
                MAX_BLOCK_RECORD_BYTES,
            )?;
            let block = decode_block(&payload)?;
            let receipts = chain.apply(&block)?;
            if block.height >= from_height && visit(block.height, &chain.tip, &receipts)?.is_break()
            {
                return Ok(());
            }
            offset = frame.end;
        }
        Ok(())
    }
}

pub(super) struct OfflineHistory {
    _lock: DataDirLock,
    file: File,
    frames: Vec<Frame>,
    chain: Chain,
}

impl OfflineHistory {
    pub(super) fn chain(&self) -> &Chain {
        &self.chain
    }

    pub(super) fn confirmed_hash(&mut self, height: u64) -> Result<Option<Hash>> {
        if height == 0 {
            return Ok(Some(self.chain.pin));
        }
        let Some(frame) = indexed_frame(&self.frames, height) else {
            return Ok(None);
        };
        let bytes = read_indexed_block(&mut self.file, frame).map_err(history_io_error)?;
        let block = decode_block(&bytes)?;
        if block.provisional {
            return Ok(None);
        }
        Ok(Some(block.id(&self.chain.genesis, &self.chain.pin)?))
    }
}

impl History {
    /// Verify just the signed genesis frame without locking or changing node data.
    pub(super) fn signed_genesis(directory: &Path, expected_pin: Hash) -> Result<Chain> {
        let mut file = open_log(directory, false)?;
        let size = file.metadata()?.len();
        Ok(read_log_genesis(&mut file, size, expected_pin)?.1)
    }

    pub(super) fn create(directory: &Path, genesis: Genesis, pin: Hash) -> Result<Self> {
        let payload = encode_record(&genesis, MAX_GENESIS_RECORD_BYTES)?;
        let chain = open_chain(decode_record(&payload, MAX_GENESIS_RECORD_BYTES)?, pin)?;
        create_dir_all_durable(directory)?;
        let lock = DataDirLock::acquire(directory)?;
        reject_conflict(directory)?;
        let mut staging = tempfile::NamedTempFile::new_in(directory)?;
        let frame = write_frame(staging.as_file_mut(), 0, GENESIS_MAGIC, &payload)?;
        staging.as_file().sync_all()?;
        let file = staging
            .persist_noclobber(directory.join(LOG_NAME))
            .map_err(|error| error.error)?;
        File::open(directory)?.sync_all()?;
        Ok(Self {
            _lock: lock,
            directory: directory.to_path_buf(),
            file,
            end: frame.end,
            genesis_frame: frame,
            frames: Vec::new(),
            chain,
            tip_receipts: Arc::from([]),
            outcomes: HashMap::new(),
            recent_events: RecentEvents::default(),
            recent_receipts: None,
            account_history: AccountHistory::default(),
            checkpoint_worker: None,
            conflicted: false,
            failed: false,
        })
    }

    pub(super) fn open(directory: &Path, expected_pin: Hash) -> Result<Self> {
        Self::open_for_service(directory, expected_pin, None)
    }

    pub(super) fn open_for_service(
        directory: &Path,
        expected_pin: Hash,
        receipt_cache_limits: Option<ReceiptCacheLimits>,
    ) -> Result<Self> {
        let lock = DataDirLock::acquire(directory)?;
        let conflicted = path_entry_exists(&directory.join(CONFLICT_LOG_NAME))?;
        let mut file = open_log(directory, true)?;
        if receipt_cache_limits.is_some() {
            if QueryIndex::cleanup_stale(directory).is_err() {
                eprintln!("could not reclaim previous query scratch");
            }
            if let Err(error) = checkpoint::cleanup(directory) {
                eprintln!("could not reclaim historical checkpoint scratch: {error}");
            }
        }
        let rpc = receipt_cache_limits.map(|limits| (directory, limits));
        let replay = replay_log(&mut file, expected_pin, rpc)?;
        // A complete final frame can survive an interrupted fsync. Establish its
        // durability before publishing the replayed tip or accepting another block.
        file.sync_all()?;
        File::open(directory)?.sync_all()?;
        Ok(Self {
            _lock: lock,
            directory: directory.to_path_buf(),
            file,
            genesis_frame: replay.genesis_frame,
            end: replay.end,
            frames: replay.frames,
            chain: replay.chain,
            tip_receipts: replay.tip_receipts,
            outcomes: replay.outcomes,
            recent_events: replay.recent_events,
            recent_receipts: replay.recent_receipts,
            account_history: replay.account_history,
            checkpoint_worker: None,
            conflicted,
            failed: false,
        })
    }

    /// Verify an offline snapshot while retaining its data-directory lock.
    pub(super) fn open_read_only(directory: &Path, expected_pin: Hash) -> Result<OfflineHistory> {
        let lock = DataDirLock::acquire(directory)?;
        let mut file = open_log(directory, false)?;
        let replay = replay_log(&mut file, expected_pin, None)?;
        Ok(OfflineHistory {
            _lock: lock,
            file,
            frames: replay.frames,
            chain: replay.chain,
        })
    }

    pub(super) fn chain(&self) -> &Chain {
        &self.chain
    }

    pub(super) fn tip_receipts(&self) -> &[ExecutionReceipt] {
        &self.tip_receipts
    }

    pub(super) fn recent_receipts(&self, height: u64) -> Option<Arc<[ExecutionReceipt]>> {
        if height == self.chain.shell.index {
            return Some(self.tip_receipts.clone());
        }
        self.recent_receipts.as_ref()?.get(height)
    }

    pub(super) fn recent_events(&self) -> &RecentEvents {
        &self.recent_events
    }

    pub(super) fn account_positions(
        &self,
        address: &Address,
        anchor_height: u64,
        before: Option<(u64, u32)>,
        limit: usize,
    ) -> Result<Vec<AccountPosition>> {
        self.ensure_healthy()?;
        self.account_history
            .positions(address, anchor_height, before, limit)
    }

    /// Open a separate descriptor for the canonical prefix accepted by the
    /// caller. Appends cannot extend the query and replacing the tip preserves
    /// the opened inode. The RPC rechecks its anchor before replying.
    pub(super) fn replay_reader(&mut self, anchor_height: u64) -> Result<HistoricalReplay> {
        self.ensure_healthy()?;
        let end = if anchor_height == 0 {
            self.genesis_frame.end
        } else {
            indexed_frame(&self.frames, anchor_height)
                .ok_or_else(missing_indexed_block)?
                .end
        };
        let file = open_log(&self.directory, false)?;
        let checkpoints = checkpoint::candidates(&self.directory, anchor_height)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(height, path)| {
                indexed_frame(&self.frames, height).map(|frame| (height, path, frame.clone()))
            })
            .collect();
        Ok(HistoricalReplay {
            file,
            pin: self.chain.pin,
            end,
            checkpoints,
        })
    }

    pub(super) fn confirmed_height(&self, id: &TransactionId) -> Option<u64> {
        self.outcomes
            .get(id)
            .filter(|outcome| outcome.success)
            .map(|outcome| outcome.height)
    }

    pub(super) fn indexed_block_bytes(&self, height: u64) -> Option<u64> {
        let frame = indexed_frame(&self.frames, height)?;
        Some(frame.end - frame.offset)
    }

    pub(super) fn block_reader(&self, height: u64) -> Result<Option<SignedBlockRead>> {
        self.ensure_healthy()?;
        let Some(frame) = indexed_frame(&self.frames, height) else {
            return Ok(None);
        };
        let file = open_log(&self.directory, false).map_err(history_io_error)?;
        Ok(Some(SignedBlockRead {
            file,
            height,
            frame: frame.clone(),
            genesis: self.chain.genesis.clone(),
            pin: self.chain.pin,
        }))
    }

    pub(super) fn finish_block_read(
        &mut self,
        reader: &SignedBlockRead,
        result: Result<(SignedBlock, Hash)>,
    ) -> Result<Option<(SignedBlock, Hash)>> {
        if !self.is_block_read_current(reader)? {
            return Ok(None);
        }
        // Resource refusal is temporary, unlike corruption of the current frame.
        if result
            .as_ref()
            .is_err_and(|error| !matches!(error, NodeError::ResourceExhausted(_)))
        {
            self.failed = true;
        }
        result.map(Some).map_err(history_io_error)
    }

    pub(super) fn is_block_read_current(&self, reader: &SignedBlockRead) -> Result<bool> {
        self.ensure_healthy()?;
        Ok(indexed_frame(&self.frames, reader.height) == Some(&reader.frame))
    }

    /// Read a compact outcome for a transaction in an already verified block frame.
    pub(super) fn block_outcome(
        &self,
        id: &TransactionId,
        height: u64,
    ) -> Result<TransactionOutcome> {
        self.outcomes
            .get(id)
            .filter(|outcome| outcome.height == height)
            .copied()
            .ok_or_else(|| storage_error("missing signed transaction outcome at its block"))
    }

    /// Look up the compact in-memory outcome and its signed block.
    pub(super) fn outcome(
        &mut self,
        id: &TransactionId,
    ) -> Result<Option<SignedTransactionOutcome>> {
        self.ensure_healthy()?;
        let Some(result) = self.outcomes.get(id).copied() else {
            return Ok(None);
        };
        let block = self
            .block(result.height)?
            .ok_or_else(missing_indexed_block)?;
        let (address, index) = match block
            .transactions
            .iter()
            .enumerate()
            .find(|(_, item)| &item.original_id() == id)
        {
            Some((index, item)) => (result.contract_address(item)?, Some(index as u32)),
            None => (None, None),
        };
        let hash = block.id(&self.chain.genesis, &self.chain.pin)?;
        Ok(Some((result, hash, address, index)))
    }

    pub(super) fn prefix(&mut self, height: u64) -> Result<Chain> {
        if height > self.chain.shell.index {
            return Err(NodeError::consensus(
                "recovery prefix exceeds local history",
            ));
        }
        let genesis = self.read_genesis()?;
        let mut chain = open_chain(
            decode_record(&genesis, MAX_GENESIS_RECORD_BYTES)?,
            self.chain.pin,
        )?;
        for index in 1..=height {
            let block = self.block(index)?.ok_or_else(missing_indexed_block)?;
            chain.apply(&block)?;
        }
        Ok(chain)
    }

    /// Publish a verified replacement log while preserving the exact old history.
    /// The caller establishes which verified branch wins before calling this method.
    pub(super) fn replace_tail(
        &mut self,
        common_height: u64,
        expected_tip: Hash,
        blocks: &[SignedBlock],
        archive: &FileArchive,
    ) -> Result<PathBuf> {
        self.ensure_mutation_allowed()?;
        if self.chain.tip != expected_tip
            || common_height >= self.chain.shell.index
            || blocks.is_empty()
        {
            return Err(NodeError::consensus("stale or empty history recovery"));
        }
        let result = self.stage_replacement(common_height, blocks, archive);
        let (staging, preserved, replay) = result.map_err(history_io_error)?;
        let directory =
            File::open(&self.directory).map_err(|error| history_io_error(error.into()))?;
        let archived_path = archived_path(&self.directory, &expected_tip);
        if let Err(error) = preserve_log(preserved, &archived_path).and_then(|()| {
            directory.sync_all()?;
            Ok(())
        }) {
            return Err(history_io_error(error));
        }
        let file = match staging.persist(self.directory.join(LOG_NAME)) {
            Ok(file) => file,
            Err(error) => {
                self.failed = true;
                return Err(history_io_error(error.error.into()));
            }
        };
        if let Err(error) = directory.sync_all() {
            self.failed = true;
            return Err(history_io_error(error.into()));
        }
        self.file = file;
        self.genesis_frame = replay.genesis_frame;
        self.end = replay.end;
        self.frames = replay.frames;
        self.chain = replay.chain;
        self.tip_receipts = replay.tip_receipts;
        self.outcomes = replay.outcomes;
        self.recent_events = replay.recent_events;
        self.recent_receipts = replay.recent_receipts;
        self.account_history = replay.account_history;
        Ok(archived_path)
    }

    /// Retain the fully verified competing branch without changing the local tip.
    /// The separately persisted log keeps mutation disabled across restart.
    pub(super) fn record_conflict(
        &mut self,
        common_height: u64,
        expected_tip: Hash,
        blocks: &[SignedBlock],
    ) -> Result<()> {
        self.ensure_mutation_allowed()?;
        if self.chain.tip != expected_tip
            || common_height >= self.chain.shell.index
            || blocks.is_empty()
        {
            return Err(NodeError::consensus("stale or empty history conflict"));
        }
        self.conflicted = true;
        let result = (|| {
            let mut branch = tempfile::NamedTempFile::new_in(&self.directory)?;
            let genesis = self.read_genesis()?;
            let mut end = write_frame(branch.as_file_mut(), 0, GENESIS_MAGIC, &genesis)?.end;
            for height in 1..=common_height {
                let bytes = self
                    .encoded_block(height)?
                    .ok_or_else(missing_indexed_block)?;
                end = write_frame(branch.as_file_mut(), end, BLOCK_MAGIC, &bytes)?.end;
            }
            for block in blocks {
                let bytes = encode_block(block)?;
                end = write_frame(branch.as_file_mut(), end, BLOCK_MAGIC, &bytes)?.end;
            }
            branch.as_file().sync_all()?;
            preserve_log(branch, &self.directory.join(CONFLICT_LOG_NAME))?;
            File::open(&self.directory)?.sync_all()?;
            Ok(())
        })();
        result.map_err(history_io_error)
    }

    /// Verify the complete preserved branch before reading one of its original blocks.
    pub(super) fn archived_block(
        directory: &Path,
        expected_pin: Hash,
        old_tip: Hash,
        height: u64,
    ) -> Result<Option<SignedBlock>> {
        let path = archived_path(directory, &old_tip);
        if !path.symlink_metadata()?.is_file() {
            return Err(storage_error("expected a regular archived history log"));
        }
        let mut file = File::open(path)?;
        let replay = replay_log(&mut file, expected_pin, None)?;
        if replay.chain.tip != old_tip {
            return Err(storage_error(
                "archived history tip does not match its name",
            ));
        }
        let Some(frame) = indexed_frame(&replay.frames, height) else {
            return Ok(None);
        };
        Ok(Some(decode_block(&read_indexed_block(&mut file, frame)?)?))
    }

    fn read_genesis(&mut self) -> Result<Vec<u8>> {
        self.ensure_healthy()?;
        let result = (|| {
            let (observed, payload) = read_frame(
                &mut self.file,
                0,
                self.genesis_frame.end,
                GENESIS_MAGIC,
                MAX_GENESIS_RECORD_BYTES,
            )?;
            if observed != self.genesis_frame {
                return Err(storage_error("genesis history frame changed after replay"));
            }
            Ok(payload)
        })();
        if result.is_err() {
            self.failed = true;
        }
        result.map_err(history_io_error)
    }

    fn stage_replacement(
        &mut self,
        common_height: u64,
        blocks: &[SignedBlock],
        archive: &FileArchive,
    ) -> Result<(
        tempfile::NamedTempFile,
        tempfile::NamedTempFile,
        ReplayedHistory,
    )> {
        if self.file.metadata()?.len() != self.end {
            self.failed = true;
            return Err(storage_error("signed history length changed after replay"));
        }
        let mut replacement = tempfile::NamedTempFile::new_in(&self.directory)?;
        let mut preserved = tempfile::NamedTempFile::new_in(&self.directory)?;
        let genesis = self.read_genesis()?;
        let mut replay = ReplayedHistory::new(
            replacement.as_file_mut(),
            &genesis,
            self.chain.pin,
            self.recent_receipts
                .as_ref()
                .map(|cache| (self.directory.as_path(), cache.limits())),
        )?;
        let mut preserved_end =
            write_frame(preserved.as_file_mut(), 0, GENESIS_MAGIC, &genesis)?.end;
        for height in 1..=self.chain.shell.index {
            let payload = self
                .encoded_block(height)?
                .ok_or_else(missing_indexed_block)?;
            preserved_end = write_frame(
                preserved.as_file_mut(),
                preserved_end,
                BLOCK_MAGIC,
                &payload,
            )?
            .end;
            if height <= common_height {
                replay.append(replacement.as_file_mut(), &payload)?;
            }
        }
        if preserved_end != self.end || self.file.metadata()?.len() != self.end {
            self.failed = true;
            return Err(storage_error("signed history changed during recovery"));
        }
        for block in blocks {
            replay.append(replacement.as_file_mut(), &encode_block(block)?)?;
        }
        if replay.chain.tip == self.chain.tip {
            return Err(NodeError::consensus("recovery did not change history"));
        }
        replay.chain.verify_live_files(archive)?;
        replay.account_history.finish_rebuild();
        replacement.as_file().sync_all()?;
        preserved.as_file().sync_all()?;
        Ok((replacement, preserved, replay))
    }

    pub(super) fn block(&mut self, height: u64) -> Result<Option<SignedBlock>> {
        self.encoded_block(height)?
            .as_deref()
            .map(decode_block)
            .transpose()
    }

    pub(super) fn encoded_block(&mut self, height: u64) -> Result<Option<Vec<u8>>> {
        self.ensure_healthy()?;
        let Some(expected) = indexed_frame(&self.frames, height) else {
            return Ok(None);
        };
        let result = read_indexed_block(&mut self.file, expected);
        if result.is_err() {
            self.failed = true;
        }
        result.map(Some).map_err(history_io_error)
    }

    pub(super) fn commit(&mut self, block: &SignedBlock) -> Result<Arc<[ExecutionReceipt]>> {
        self.ensure_mutation_allowed()?;
        let payload = encode_block(block)?;
        // Execute the decoded record used on restart. A writer must respect
        // the same encoding and recursion limits as the history reader.
        let (candidate, receipts) = self.chain.validate(&decode_block(&payload)?)?;
        reserve_frame(&mut self.frames)?;
        reserve_outcomes(&mut self.outcomes, receipts.len())?;
        // A write or sync failure leaves the tail uncertain. Require the next
        // open to replay the exact disk contents before allowing any more I/O.
        let appended = (|| {
            if self.file.metadata()?.len() != self.end {
                return Err(storage_error("signed history length changed after replay"));
            }
            let frame = write_frame(&mut self.file, self.end, BLOCK_MAGIC, &payload)?;
            self.file.sync_all()?;
            Ok(frame)
        })();
        let frame = match appended {
            Ok(frame) => frame,
            Err(error) => {
                self.failed = true;
                return Err(history_io_error(error));
            }
        };
        self.end = frame.end;
        self.frames.push(frame);
        self.chain = candidate;
        let receipts: Arc<[ExecutionReceipt]> = receipts.into();
        self.tip_receipts = receipts.clone();
        record_outcomes(&mut self.outcomes, block, &receipts);
        if let Some(cache) = &mut self.recent_receipts {
            self.recent_events.record(block.height, &receipts);
            cache.record(block.height, receipts.clone());
            self.account_history.record(block);
        }
        self.maybe_checkpoint();
        Ok(receipts)
    }

    fn maybe_checkpoint(&mut self) {
        if self.recent_receipts.is_none()
            || self.chain.is_provisional()
            || !checkpoint::is_due(self.chain.shell.index)
            || self
                .checkpoint_worker
                .as_ref()
                .is_some_and(|job| !job.is_finished())
        {
            return;
        }
        self.join_checkpoint();
        let directory = self.directory.clone();
        let chain = self.chain.clone();
        match thread::Builder::new()
            .name("riadchain-history-checkpoint".into())
            .spawn(move || {
                if let Err(error) = checkpoint::save(&directory, &chain) {
                    eprintln!(
                        "historical checkpoint at block {} unavailable: {error}",
                        chain.shell.index
                    );
                }
            }) {
            Ok(worker) => self.checkpoint_worker = Some(worker),
            Err(error) => eprintln!("could not start historical checkpoint: {error}"),
        }
    }

    fn join_checkpoint(&mut self) {
        if let Some(worker) = self.checkpoint_worker.take()
            && worker.join().is_err()
        {
            eprintln!("historical checkpoint worker stopped unexpectedly");
        }
    }

    pub(super) fn ensure_healthy(&self) -> Result<()> {
        if self.failed {
            Err(storage_error(
                "signed history is unavailable until verified reopen",
            ))
        } else {
            Ok(())
        }
    }

    pub(super) fn has_conflict(&self) -> bool {
        self.conflicted
    }

    pub(super) fn ensure_mutation_allowed(&self) -> Result<()> {
        if self.conflicted {
            return Err(conflict_error());
        }
        self.ensure_healthy()
    }
}

impl TransactionOutcome {
    pub(super) fn contract_address(&self, item: &super::SignedTx) -> Result<Option<Address>> {
        let address = match &item.tx.payload {
            TransactionPayload::Contract(ContractPayload::Deploy {
                code,
                salt,
                upgrade_authority,
            }) if self.success => {
                let owner = item
                    .tx
                    .single_signer()
                    .ok_or_else(|| storage_error("missing deployment owner"))?;
                Some(crate::executor::derive_contract_deployment_address(
                    owner,
                    code,
                    salt,
                    upgrade_authority.is_some(),
                )?)
            }
            TransactionPayload::Contract(
                ContractPayload::Call {
                    contract_address, ..
                }
                | ContractPayload::Upgrade {
                    contract_address, ..
                }
                | ContractPayload::GrantCapability {
                    contract_address, ..
                }
                | ContractPayload::ScheduleCall {
                    contract_address, ..
                },
            ) => Some(contract_address.clone()),
            _ => None,
        };
        Ok(address)
    }
}

pub(super) fn reject_conflict(directory: &Path) -> Result<()> {
    if path_entry_exists(&directory.join(CONFLICT_LOG_NAME))? {
        return Err(conflict_error());
    }
    Ok(())
}

fn conflict_error() -> NodeError {
    storage_error("signed history mutation halted; inspect history.log and history-conflict.log")
}

fn open_log(directory: &Path, writable: bool) -> Result<File> {
    let path = directory.join(LOG_NAME);
    if !path.symlink_metadata()?.is_file() {
        return Err(storage_error("expected a regular signed history log"));
    }
    Ok(OpenOptions::new().read(true).write(writable).open(path)?)
}

struct ReplayedHistory {
    genesis_frame: Frame,
    end: u64,
    frames: Vec<Frame>,
    chain: Chain,
    tip_receipts: Arc<[ExecutionReceipt]>,
    outcomes: HashMap<TransactionId, TransactionOutcome>,
    recent_events: RecentEvents,
    recent_receipts: Option<RecentReceipts>,
    account_history: AccountHistory,
}

impl ReplayedHistory {
    fn new(
        file: &mut File,
        genesis: &[u8],
        expected_pin: Hash,
        rpc: Option<(&Path, ReceiptCacheLimits)>,
    ) -> Result<Self> {
        let chain = open_chain(
            decode_record(genesis, MAX_GENESIS_RECORD_BYTES)?,
            expected_pin,
        )?;
        let genesis_frame = write_frame(file, 0, GENESIS_MAGIC, genesis)?;
        Ok(Self::with_genesis(genesis_frame, chain, rpc))
    }

    fn with_genesis(
        genesis_frame: Frame,
        chain: Chain,
        rpc: Option<(&Path, ReceiptCacheLimits)>,
    ) -> Self {
        Self {
            end: genesis_frame.end,
            genesis_frame,
            frames: Vec::new(),
            chain,
            tip_receipts: Arc::from([]),
            outcomes: HashMap::new(),
            recent_events: RecentEvents::default(),
            recent_receipts: rpc.map(|(_, limits)| RecentReceipts::new(limits)),
            account_history: AccountHistory::open(rpc.map(|(directory, _)| directory)),
        }
    }

    fn append(&mut self, file: &mut File, payload: &[u8]) -> Result<()> {
        let block = decode_block(payload)?;
        self.apply_block(&block)?;
        reserve_frame(&mut self.frames)?;
        let frame = write_frame(file, self.end, BLOCK_MAGIC, payload)?;
        self.end = frame.end;
        self.frames.push(frame);
        Ok(())
    }

    fn apply_block(&mut self, block: &SignedBlock) -> Result<()> {
        self.tip_receipts = self.chain.apply(block)?.into();
        reserve_outcomes(&mut self.outcomes, self.tip_receipts.len())?;
        record_outcomes(&mut self.outcomes, block, &self.tip_receipts);
        if let Some(cache) = &mut self.recent_receipts {
            self.recent_events.record(block.height, &self.tip_receipts);
            cache.record(block.height, self.tip_receipts.clone());
            self.account_history.record(block);
        }
        Ok(())
    }
}

fn reserve_outcomes(
    outcomes: &mut HashMap<TransactionId, TransactionOutcome>,
    count: usize,
) -> Result<()> {
    outcomes.try_reserve(count).map_err(|_| {
        NodeError::ResourceExhausted("cannot reserve signed transaction receipt index".into())
    })
}

fn record_outcomes(
    outcomes: &mut HashMap<TransactionId, TransactionOutcome>,
    block: &SignedBlock,
    receipts: &[ExecutionReceipt],
) {
    let retirements: HashMap<_, _> = block
        .transactions
        .iter()
        .filter(|item| item.retire.is_some())
        .map(|item| (&item.tx.id, item.original_id()))
        .collect();
    outcomes.extend(receipts.iter().map(|receipt| {
        (
            retirements
                .get(&receipt.tx_id)
                .unwrap_or(&receipt.tx_id)
                .clone(),
            TransactionOutcome {
                height: block.height,
                success: receipt.success,
                gas_used: receipt.gas_used,
                fee_charged: receipt.fee_charged,
                gas_refund: receipt.gas_refund,
                event_count: receipt.events.len() as u32,
            },
        )
    }));
}

fn replay_log(
    file: &mut File,
    expected_pin: Hash,
    rpc: Option<(&Path, ReceiptCacheLimits)>,
) -> Result<ReplayedHistory> {
    let size = file.metadata()?.len();
    let (genesis_frame, chain) = read_log_genesis(file, size, expected_pin)?;
    let mut replay = ReplayedHistory::with_genesis(genesis_frame, chain, rpc);
    while replay.end < size {
        let (frame, payload) =
            read_frame(file, replay.end, size, BLOCK_MAGIC, MAX_BLOCK_RECORD_BYTES)?;
        let block = decode_block(&payload)?;
        replay.apply_block(&block)?;
        reserve_frame(&mut replay.frames)?;
        replay.end = frame.end;
        replay.frames.push(frame);
    }
    replay.account_history.finish_rebuild();
    Ok(replay)
}

fn read_log_genesis(file: &mut File, size: u64, expected_pin: Hash) -> Result<(Frame, Chain)> {
    let (frame, payload) = read_frame(file, 0, size, GENESIS_MAGIC, MAX_GENESIS_RECORD_BYTES)?;
    let chain = open_chain(
        decode_record(&payload, MAX_GENESIS_RECORD_BYTES)?,
        expected_pin,
    )?;
    Ok((frame, chain))
}

fn read_indexed_block(file: &mut File, expected: &Frame) -> Result<Vec<u8>> {
    let (observed, payload) = read_frame(
        file,
        expected.offset,
        expected.end,
        BLOCK_MAGIC,
        MAX_BLOCK_RECORD_BYTES,
    )?;
    if observed != *expected {
        return Err(storage_error("signed history frame changed after replay"));
    }
    Ok(payload)
}

fn indexed_frame(frames: &[Frame], height: u64) -> Option<&Frame> {
    let index = usize::try_from(height.checked_sub(1)?).ok()?;
    frames.get(index)
}

fn missing_indexed_block() -> NodeError {
    storage_error("replayed history is missing an indexed block")
}

fn archived_path(directory: &Path, tip: &Hash) -> PathBuf {
    directory.join(format!("history-orphan-{}.log", hex::encode(tip)))
}

fn preserve_log(preserved: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    match preserved.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {
            // An interrupted prior attempt may already have archived this branch.
            if !path.symlink_metadata()?.is_file() {
                return Err(storage_error(
                    "existing archived history is not a regular file",
                ));
            }
            let mut existing = File::open(path)?;
            let mut requested = error.file.reopen()?;
            let original_length = requested.metadata()?.len();
            if existing.metadata()?.len() != original_length {
                return Err(storage_error(
                    "existing archived history has different bytes",
                ));
            }
            let mut compared = 0;
            let mut left = [0; 8192];
            let mut right = [0; 8192];
            while compared < original_length {
                let count = (original_length - compared).min(left.len() as u64) as usize;
                existing.read_exact(&mut left[..count])?;
                requested.read_exact(&mut right[..count])?;
                if left[..count] != right[..count] {
                    return Err(storage_error(
                        "existing archived history has different bytes",
                    ));
                }
                compared += count as u64;
            }
            existing.sync_all()?;
            Ok(())
        }
        Err(error) => Err(error.error.into()),
    }
}

fn open_chain(genesis: Genesis, pin: Hash) -> Result<Chain> {
    if genesis.suite != Suite::MlDsa65 {
        return Err(NodeError::consensus("durable history requires ML-DSA-65"));
    }
    Chain::open(genesis, pin)
}

fn reserve_frame(frames: &mut Vec<Frame>) -> Result<()> {
    frames.try_reserve(1).map_err(|_| {
        NodeError::ResourceExhausted("unable to reserve signed history frame index".into())
    })
}

pub(super) fn encode_block(block: &SignedBlock) -> Result<Vec<u8>> {
    encode_record(block, MAX_BLOCK_RECORD_BYTES)
}

pub(super) fn decode_block(payload: &[u8]) -> Result<SignedBlock> {
    decode_record(payload, MAX_BLOCK_RECORD_BYTES)
}

pub(super) fn encode_record(value: &impl Serialize, limit: usize) -> Result<Vec<u8>> {
    let mut writer = BoundedBuffer {
        bytes: Vec::new(),
        limit,
    };
    ciborium::into_writer(value, &mut writer).map_err(|error| match error {
        ciborium::ser::Error::Io(error) if error.kind() == io::ErrorKind::OutOfMemory => {
            NodeError::ResourceExhausted(error.to_string())
        }
        error => NodeError::Encoding(error.to_string()),
    })?;
    Ok(writer.bytes)
}

pub(super) fn decode_record<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    limit: usize,
) -> Result<T> {
    if bytes.is_empty() || bytes.len() > limit {
        return Err(NodeError::Encoding(
            "signed record is outside its byte limit".into(),
        ));
    }
    check_buffer_headroom(bytes.len())?;
    let mut input = bytes;
    let record = ciborium::de::from_reader_with_recursion_limit(&mut input, MAX_DEPTH)
        .map_err(|error| NodeError::Encoding(error.to_string()))?;
    if !input.is_empty() || encode_record(&record, limit)? != bytes {
        return Err(NodeError::Encoding(
            "noncanonical signed record encoding".into(),
        ));
    }
    Ok(record)
}

struct BoundedBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedBuffer {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > self.limit - self.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "signed record exceeds byte limit",
            ));
        }
        let required = self.bytes.len() + input.len();
        if required > self.bytes.capacity() {
            let capacity = required
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.limit);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "unable to reserve signed record buffer",
                    )
                })?;
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_frame(file: &mut File, offset: u64, magic: &[u8; 8], payload: &[u8]) -> Result<Frame> {
    let length = u32::try_from(payload.len())
        .map_err(|_| storage_error("signed history frame exceeds format limit"))?;
    let end = frame_end(offset, length)?;
    let length_bytes = length.to_be_bytes();
    let checksum = digest(
        b"riad-pq/history-frame/v1",
        &[magic, &length_bytes, payload],
    );
    let mut header = [0; HEADER_BYTES];
    header[..8].copy_from_slice(magic);
    header[8..12].copy_from_slice(&length_bytes);
    header[12..].copy_from_slice(&checksum);
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&header)?;
    file.write_all(payload)?;
    Ok(Frame {
        offset,
        end,
        checksum,
    })
}

fn read_frame(
    file: &mut File,
    offset: u64,
    log_size: u64,
    magic: &[u8; 8],
    limit: usize,
) -> Result<(Frame, Vec<u8>)> {
    if log_size.saturating_sub(offset) < HEADER_BYTES as u64 {
        return Err(storage_error(
            "signed history ends in an incomplete frame header",
        ));
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut header = [0; HEADER_BYTES];
    file.read_exact(&mut header)?;
    if &header[..8] != magic {
        return Err(storage_error(
            "unexpected signed history record type or version",
        ));
    }
    let length_bytes: [u8; 4] = header[8..12].try_into().expect("fixed header layout");
    let length = u32::from_be_bytes(length_bytes);
    if length == 0 || length as usize > limit {
        return Err(storage_error("signed history frame exceeds its byte limit"));
    }
    let end = frame_end(offset, length)?;
    if end > log_size {
        return Err(storage_error(
            "signed history ends in an incomplete frame payload",
        ));
    }
    let length = length as usize;
    check_buffer_headroom(length)?;
    let mut payload = Vec::new();
    payload.try_reserve_exact(length).map_err(|_| {
        NodeError::ResourceExhausted("unable to reserve signed history frame buffer".into())
    })?;
    payload.resize(length, 0);
    file.read_exact(&mut payload)?;
    let checksum = digest(
        b"riad-pq/history-frame/v1",
        &[magic, &length_bytes, &payload],
    );
    if checksum != header[12..] {
        return Err(storage_error("signed history frame checksum mismatch"));
    }
    Ok((
        Frame {
            offset,
            end,
            checksum,
        },
        payload,
    ))
}

fn frame_end(offset: u64, length: u32) -> Result<u64> {
    offset
        .checked_add(HEADER_BYTES as u64 + u64::from(length))
        .ok_or_else(|| storage_error("signed history frame offset overflow"))
}

fn storage_error(message: &str) -> NodeError {
    NodeError::Storage(message.into())
}

impl Drop for History {
    fn drop(&mut self) {
        self.join_checkpoint();
        self.account_history = AccountHistory::default();
    }
}

fn history_io_error(error: NodeError) -> NodeError {
    match error {
        NodeError::Io(error) => NodeError::Storage(format!("signed history I/O: {error}")),
        error => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_chain::files::FileArchive;
    use crate::private_chain::signatures::SigningKey;
    use crate::private_chain::{Participant, network, signed_error};
    use crate::protocol::ProtocolParams;
    use crate::types::{Amount, ChainId};
    use std::collections::BTreeMap;
    use std::fs;

    fn fixture(suite: Suite) -> (Genesis, SigningKey, Hash) {
        let signing_key = SigningKey::generate(suite).unwrap();
        let producer = network::wallet_address(signing_key.public_key()).unwrap();
        let mut genesis = Genesis {
            suite,
            chain_id: ChainId::parse("durable-pq-fixture").unwrap(),
            timestamp: 1_000_000,
            params: ProtocolParams {
                file_min_peer_acks_for_mining: 0,
                ..ProtocolParams::default()
            },
            participants: BTreeMap::from([(
                producer.clone(),
                Participant {
                    key: signing_key.public_key().to_vec(),
                    allocation: Amount::from_satoshis(10_000_000_000),
                    initial_producer: true,
                },
            )]),
            producer,
            machine: None,
            signature: Vec::new(),
        };
        let pin = genesis.id().unwrap();
        genesis.signature = signing_key.sign(&pin).map_err(signed_error).unwrap();
        (genesis, signing_key, pin)
    }

    fn next_block(history: &History, signing_key: &SigningKey, directory: &Path) -> SignedBlock {
        let chain = history.chain();
        chain
            .propose(
                chain.shell.timestamp_ms + 10_000,
                chain.genesis.producer.clone(),
                Vec::new(),
                &FileArchive::new(directory.join("archive")),
                signing_key,
            )
            .unwrap()
    }

    #[test]
    fn account_history_rebuilds_and_tracks_only_the_canonical_branch() {
        use crate::private_chain::{SignedTx, inbox::Operation};

        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let archive = FileArchive::new(dir.join("archive"));
        let (genesis, signer, pin) = fixture(Suite::MlDsa65);
        let owner = genesis.producer.clone();
        let mut history = History::create(dir, genesis, pin).unwrap();
        let recipient = Address::from_pq_account([17; 32]);
        let orphan_recipient = Address::from_pq_account([18; 32]);
        let replacement_recipient = Address::from_pq_account([19; 32]);
        let transfer_block = |chain: &Chain, recipient: &Address| {
            let (tx, _) = network::unsigned_operation(
                chain,
                &owner,
                &Operation::Transfer {
                    recipient: recipient.clone(),
                    amount: Amount::from_satoshis(12_345),
                },
            )
            .unwrap();
            let signed = SignedTx {
                tx,
                retire: None,
                witnesses: BTreeMap::new(),
            }
            .sign_owner(chain, &owner, &signer)
            .unwrap();
            chain
                .propose(
                    chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms,
                    owner.clone(),
                    vec![signed],
                    &archive,
                    &signer,
                )
                .unwrap()
        };
        history
            .commit(&transfer_block(history.chain(), &recipient))
            .unwrap();
        drop(history);
        let limits = ReceiptCacheLimits {
            blocks: std::num::NonZeroU64::new(1).unwrap(),
            ..ReceiptCacheLimits::default()
        };
        let mut history = History::open_for_service(dir, pin, Some(limits)).unwrap();
        assert_eq!(
            history.account_positions(&recipient, 1, None, 8).unwrap(),
            [AccountPosition {
                height: 1,
                index: 0,
                input_owner: false,
                output_recipient: true,
                signer: false,
            }]
        );
        let prefix = history.prefix(1).unwrap();
        assert!(
            history
                .account_positions(&owner, 0, None, 8)
                .unwrap()
                .is_empty()
        );
        history
            .commit(&transfer_block(history.chain(), &orphan_recipient))
            .unwrap();
        let original_tip = history.chain().tip;
        let recent = history.account_positions(&owner, 2, None, 1).unwrap();
        assert_eq!(
            recent,
            [AccountPosition {
                height: 2,
                index: 0,
                input_owner: true,
                output_recipient: true,
                signer: true,
            }]
        );
        let older = history
            .account_positions(&owner, 2, Some((2, 0)), 4)
            .unwrap();
        assert_eq!(older[0].height, 1);
        assert_eq!(
            older,
            history.account_positions(&owner, 1, None, 4).unwrap()
        );
        let replacement = transfer_block(&prefix, &replacement_recipient);
        history
            .replace_tail(1, original_tip, &[replacement], &archive)
            .unwrap();
        assert!(history.recent_receipts(1).is_none());
        assert!(
            history
                .account_positions(&orphan_recipient, 2, None, 8)
                .unwrap()
                .is_empty()
        );
        let replacement = history
            .account_positions(&replacement_recipient, 2, None, 8)
            .unwrap();
        assert_eq!(replacement[0].height, 2);
    }

    #[test]
    fn verifies_before_append_and_replays_after_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let (genesis, signer, pin) = fixture(Suite::MlDsa65);
        let mut history = History::create(dir, genesis.clone(), pin).unwrap();
        assert!(History::open(dir, pin).is_err());
        let original = fs::read(dir.join(LOG_NAME)).unwrap();
        let block = next_block(&history, &signer, dir);
        let mut bad = block.clone();
        bad.signature[0] ^= 1;
        assert!(history.commit(&bad).is_err());
        assert_eq!(fs::read(dir.join(LOG_NAME)).unwrap(), original);
        assert_eq!(history.chain().tip, pin);
        history.commit(&block).unwrap();
        let tip = history.chain().tip;
        drop(history);

        let committed = fs::read(dir.join(LOG_NAME)).unwrap();
        assert!(History::open(dir, [0; 48]).is_err());
        assert!(History::create(dir, genesis, pin).is_err());
        assert_eq!(fs::read(dir.join(LOG_NAME)).unwrap(), committed);
        let mut recovered = History::open(dir, pin).unwrap();
        assert_eq!(recovered.chain().tip, tip);
        assert_eq!(recovered.chain().rebuilt_root().unwrap(), block.state_root);
        assert_eq!(
            recovered.encoded_block(1).unwrap().unwrap(),
            encode_block(&block).unwrap(),
        );
        assert_eq!(
            recovered.block(1).unwrap().unwrap().state_root,
            block.state_root
        );
        assert!(recovered.block(0).unwrap().is_none());
        assert!(recovered.block(2).unwrap().is_none());
        let next = next_block(&recovered, &signer, dir);
        recovered.commit(&next).unwrap();
        assert_eq!(recovered.chain().shell.index, 2);
    }

    #[test]
    fn verified_tail_replacement_preserves_exact_old_history_and_reopens() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let (genesis, signer, pin) = fixture(Suite::MlDsa65);
        let mut history = History::create(dir, genesis, pin).unwrap();
        let common = next_block(&history, &signer, dir);
        history.commit(&common).unwrap();
        let common_tip = history.chain().tip;
        let left = next_block(&history, &signer, dir);
        history.commit(&left).unwrap();
        let old_tip = history.chain().tip;
        let original = fs::read(dir.join(LOG_NAME)).unwrap();

        let prefix = history.prefix(1).unwrap();
        assert_eq!(prefix.tip, common_tip);
        assert_eq!(prefix.rebuilt_root().unwrap(), common.state_root);
        let archive = FileArchive::new(dir.join("archive"));
        let right = prefix
            .propose(
                left.timestamp + 1,
                prefix.genesis.producer.clone(),
                Vec::new(),
                &archive,
                &signer,
            )
            .unwrap();
        let new_tip = right.id(&prefix.genesis, &prefix.pin).unwrap();
        let orphan = archived_path(dir, &old_tip);
        let mut invalid = right.clone();
        invalid.signature[0] ^= 1;
        assert!(
            history
                .replace_tail(1, old_tip, &[invalid], &archive)
                .is_err()
        );
        assert_eq!(history.chain().tip, old_tip);
        assert!(!orphan.exists());
        assert_eq!(fs::read(dir.join(LOG_NAME)).unwrap(), original);

        // A matching archive can survive an attempt interrupted before the
        // canonical rename. A mismatching file at that path blocks replacement.
        let mut mismatched = original.clone();
        mismatched[0] ^= 1;
        fs::write(&orphan, mismatched).unwrap();
        assert!(
            history
                .replace_tail(1, old_tip, std::slice::from_ref(&right), &archive)
                .is_err()
        );
        assert_eq!(fs::read(dir.join(LOG_NAME)).unwrap(), original);
        fs::write(&orphan, &original).unwrap();

        assert_eq!(
            history
                .replace_tail(1, old_tip, std::slice::from_ref(&right), &archive)
                .unwrap(),
            orphan
        );
        assert_eq!(history.chain().tip, new_tip);
        assert_eq!(fs::read(&orphan).unwrap(), original);
        let archived = History::archived_block(dir, pin, old_tip, 2)
            .unwrap()
            .unwrap();
        assert_eq!(
            encode_block(&archived).unwrap(),
            encode_block(&left).unwrap()
        );
        assert!(History::archived_block(dir, [0; 48], old_tip, 2).is_err());
        drop(history);

        let mut reopened = History::open(dir, pin).unwrap();
        assert_eq!(reopened.chain().tip, new_tip);
        assert_eq!(reopened.chain().rebuilt_root().unwrap(), right.state_root);
        assert_eq!(
            reopened.encoded_block(1).unwrap().unwrap(),
            encode_block(&common).unwrap()
        );
        assert_eq!(
            reopened.encoded_block(2).unwrap().unwrap(),
            encode_block(&right).unwrap()
        );
        let next = next_block(&reopened, &signer, dir);
        reopened.commit(&next).unwrap();
        assert_eq!(reopened.chain().shell.index, 3);
        assert_eq!(fs::read(orphan).unwrap(), original);
    }

    #[test]
    fn authenticated_conflict_archives_peer_history_and_keeps_mutation_halted_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let (genesis, signer, pin) = fixture(Suite::MlDsa65);
        let mut history = History::create(dir, genesis, pin).unwrap();
        let common = next_block(&history, &signer, dir);
        history.commit(&common).unwrap();
        let local = next_block(&history, &signer, dir);
        let archive = FileArchive::new(dir.join("archive"));
        let prefix = history.chain();
        let remote = prefix
            .propose(
                local.timestamp + 1,
                prefix.genesis.producer.clone(),
                Vec::new(),
                &archive,
                &signer,
            )
            .unwrap();
        let (verified_remote, _) = prefix.validate(&remote).unwrap();
        history.commit(&local).unwrap();
        let tip = history.chain().tip;
        let original = fs::read(dir.join(LOG_NAME)).unwrap();

        history.record_conflict(1, tip, &[remote]).unwrap();
        assert!(history.has_conflict());
        assert!(reject_conflict(dir).is_err());
        let mut conflict = File::open(dir.join(CONFLICT_LOG_NAME)).unwrap();
        assert_eq!(
            replay_log(&mut conflict, pin, None).unwrap().chain.tip,
            verified_remote.tip
        );
        assert_eq!(fs::read(dir.join(LOG_NAME)).unwrap(), original);
        drop(history);

        let mut restarted = History::open(dir, pin).unwrap();
        assert!(restarted.has_conflict());
        assert_eq!(restarted.chain().tip, tip);
        assert_eq!(
            restarted.encoded_block(2).unwrap().unwrap(),
            encode_block(&local).unwrap()
        );
        assert!(
            restarted
                .commit(&next_block(&restarted, &signer, dir))
                .is_err()
        );
        assert_eq!(fs::read(dir.join(LOG_NAME)).unwrap(), original);
    }

    #[test]
    fn accepts_complete_crash_tail_and_preserves_damaged_or_unauthenticated_tails() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let (genesis, signer, pin) = fixture(Suite::MlDsa65);
        let history = History::create(dir, genesis, pin).unwrap();
        let block = next_block(&history, &signer, dir);
        let mut raw = history.file.try_clone().unwrap();
        let offset = history.end;
        let frame = write_frame(
            &mut raw,
            offset,
            BLOCK_MAGIC,
            &encode_block(&block).unwrap(),
        )
        .unwrap();
        drop(history);
        let reopened = History::open(dir, pin).unwrap();
        assert_eq!(reopened.chain().shell.index, 1);
        let mut invalid = next_block(&reopened, &signer, dir);
        invalid.signature[0] ^= 1;
        drop(reopened);
        let path = dir.join(LOG_NAME);
        let complete = fs::read(&path).unwrap();

        raw.set_len(frame.end - 1).unwrap();
        let torn = fs::read(&path).unwrap();
        assert!(History::open(dir, pin).is_err());
        assert_eq!(fs::read(&path).unwrap(), torn);

        let mut corrupt = complete.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        fs::write(&path, &corrupt).unwrap();
        assert!(History::open(dir, pin).is_err());
        assert_eq!(fs::read(&path).unwrap(), corrupt);

        fs::write(&path, &complete).unwrap();
        write_frame(
            &mut raw,
            frame.end,
            BLOCK_MAGIC,
            &encode_block(&invalid).unwrap(),
        )
        .unwrap();
        assert!(History::open(dir, pin).is_err());
    }

    #[test]
    fn rejects_ml_dsa_44_and_noncanonical_block_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let (mut genesis, _, pin) = fixture(Suite::MlDsa65);
        genesis.suite = Suite::MlDsa44;
        assert!(genesis.id().is_err());
        assert!(History::create(dir, genesis, pin).is_err());
        assert!(!dir.join(LOG_NAME).exists());

        let (genesis, signer, pin) = fixture(Suite::MlDsa65);
        let history = History::create(dir, genesis, pin).unwrap();
        let block = next_block(&history, &signer, dir);
        let mut encoded = encode_block(&block).unwrap();
        assert!(decode_block(&encoded).is_ok());
        encoded.push(0);
        assert!(decode_block(&encoded).is_err());
    }
}
