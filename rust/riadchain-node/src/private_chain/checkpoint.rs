//! Bounded local snapshots for cold receipt replay, derived from signed history.

use super::authority::{AUTHORITY_NAMESPACE, AccountAuthority, OPERATIONAL_KEY_NAMESPACE};
use super::files::{FileLedger, UploadReference};
use super::state_tree::StateTree;
use super::{Chain, FILE_NAMESPACE, Genesis, Hash, RULES, SignedBlock, coinbase, consensus_error};
use crate::state::{ChainState, read_checkpoint_record, write_checkpoint_record};
use crate::storage_io::create_dir_all_durable;
use crate::{Address, NodeError, Result};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) const INTERVAL: u64 = 10_000;
const MILESTONE_INTERVAL: u64 = 5 * INTERVAL;
const RETAINED: usize = 2;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
const WINDOW_LOG: u32 = 23;
const MAGIC: &[u8; 8] = b"RCPQCPT1";
const SUFFIX: &str = ".cbor.zst";
const TEMP_PREFIX: &str = "pending-snapshot-";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    height: u64,
    #[serde(with = "super::hash_serde")]
    genesis: Hash,
    #[serde(with = "super::hash_serde")]
    block: Hash,
}

pub(super) fn is_due(height: u64) -> bool {
    height != 0 && height.is_multiple_of(INTERVAL)
}

pub(super) fn candidates(directory: &Path, before: u64) -> Result<Vec<(u64, PathBuf)>> {
    let mut paths = paths_before(directory, before)?;
    paths.truncate(RETAINED);
    Ok(paths)
}

fn paths_before(directory: &Path, before: u64) -> Result<Vec<(u64, PathBuf)>> {
    let store = directory.join("history-checkpoints");
    let entries = match fs::symlink_metadata(&store) {
        Ok(metadata) if metadata.is_dir() => fs::read_dir(&store)?,
        Ok(_) => return Err(invalid("checkpoint directory is not a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(height) = name
            .to_str()
            .and_then(|name| name.strip_prefix("state-"))
            .and_then(|name| name.strip_suffix(SUFFIX))
            .and_then(|height| height.parse::<u64>().ok())
        else {
            continue;
        };
        if height > 0 && height < before && entry.file_type()?.is_file() {
            paths.push((height, entry.path()));
        }
    }
    paths.sort_unstable_by_key(|path| std::cmp::Reverse(path.0));
    Ok(paths)
}

pub(super) fn save(directory: &Path, chain: &Chain) -> Result<()> {
    if chain.provisional || !is_due(chain.shell.index) {
        return Ok(());
    }
    write(directory, chain)
}

/// Called only while the node holds the data lock and no other snapshot writer exists.
pub(super) fn cleanup(directory: &Path) -> Result<()> {
    let store = directory.join("history-checkpoints");
    let entries = match fs::symlink_metadata(&store) {
        Ok(metadata) if metadata.is_dir() => fs::read_dir(&store)?,
        Ok(_) => return Err(invalid("checkpoint directory is not a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX)
            && entry.file_type()?.is_file()
        {
            fs::remove_file(entry.path())?;
        }
    }
    prune(directory)?;
    File::open(store)?.sync_all()?;
    Ok(())
}

fn prune(directory: &Path) -> Result<()> {
    let paths = paths_before(directory, u64::MAX)?;
    // Retain the latest checkpoint and a useful older replay entry point.
    let older = paths
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(index, (height, _))| height.is_multiple_of(MILESTONE_INTERVAL).then_some(index))
        .unwrap_or_else(|| paths.len().saturating_sub(1));
    for (index, (_, path)) in paths.into_iter().enumerate().skip(1) {
        if index != older {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

fn write(directory: &Path, chain: &Chain) -> Result<()> {
    let store = directory.join("history-checkpoints");
    create_dir_all_durable(&store)?;
    if !fs::symlink_metadata(&store)?.is_dir() {
        return Err(invalid("checkpoint directory is not a directory"));
    }
    cleanup(directory)?;
    let mut temp = tempfile::Builder::new()
        .prefix(TEMP_PREFIX)
        .tempfile_in(&store)?;
    temp.write_all(MAGIC)?;
    let compressed = BudgetWriter::new(&mut temp, MAX_FILE_BYTES - MAGIC.len() as u64);
    let mut encoder = zstd::stream::write::Encoder::new(compressed, 1)?;
    encoder.window_log(WINDOW_LOG)?;
    encoder.include_checksum(true)?;
    let mut writer = BudgetWriter::new(encoder, MAX_PAYLOAD_BYTES);
    write_checkpoint_record(
        &mut writer,
        &Metadata {
            height: chain.shell.index,
            genesis: chain.pin,
            block: chain.tip,
        },
    )?;
    chain.state.write_pq_checkpoint_state(&mut writer)?;
    for (address, authority) in chain.authorities.iter() {
        write_checkpoint_record(
            &mut writer,
            &(address, &authority.public_key, authority.key_epoch),
        )?;
    }
    writer.write_all(&0u32.to_be_bytes())?;
    for entry in chain.operational_keys.iter() {
        write_checkpoint_record(&mut writer, &entry)?;
    }
    writer.write_all(&0u32.to_be_bytes())?;
    for entry in chain.files.uploads_after(None) {
        write_checkpoint_record(&mut writer, &entry)?;
    }
    writer.write_all(&0u32.to_be_bytes())?;
    writer.inner.finish()?;
    temp.as_file().sync_all()?;

    let path = store.join(format!("state-{}{SUFFIX}", chain.shell.index));
    temp.persist(path).map_err(|error| error.error)?;
    prune(directory)?;
    File::open(store)?.sync_all()?;
    Ok(())
}

/// Restore a snapshot against a full block previously validated in the retained
/// signed history. This cache is used only for historical execution.
pub(super) fn restore(
    path: &Path,
    genesis: &Genesis,
    pin: Hash,
    block: &SignedBlock,
    cancelled: &impl Fn() -> bool,
) -> Result<Chain> {
    let check = || {
        if cancelled() {
            return Err(NodeError::ResourceExhausted(
                "historical checkpoint replay cancelled".into(),
            ));
        }
        Ok(())
    };
    check()?;
    if block.height == 0 || block.provisional {
        return Err(invalid("checkpoint requires an ordinary committed block"));
    }
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(io::Error::from)?,
    );
    let info = file.metadata()?;
    if !info.is_file() || info.len() > MAX_FILE_BYTES {
        return Err(invalid("invalid checkpoint file"));
    }
    let mut file = file;
    let mut magic = [0; MAGIC.len()];
    file.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(invalid("invalid checkpoint format"));
    }
    let mut decoder = zstd::stream::read::Decoder::new(file)?.single_frame();
    decoder.window_log_max(WINDOW_LOG)?;
    let mut reader = CancellableReader {
        inner: decoder.take(MAX_PAYLOAD_BYTES + 1),
        cancelled,
    };
    let block_id = block.id(genesis, &pin)?;
    let identity: Metadata = read_checkpoint_record(&mut reader)?
        .ok_or_else(|| invalid("checkpoint identity is missing"))?;
    if identity.height != block.height || identity.genesis != pin || identity.block != block_id {
        return Err(invalid("checkpoint does not match signed history"));
    }

    let parent = path
        .parent()
        .ok_or_else(|| invalid("missing checkpoint parent"))?;
    let mut state = ChainState::read_pq_checkpoint_state(&mut reader, parent, &check)?;
    if state.height() != block.height
        || state.active_protocol_version() != RULES.version()
        || state.protocol_params() != &genesis.params
    {
        return Err(invalid(
            "checkpoint execution context does not match signed block",
        ));
    }

    let mut authorities = BTreeMap::new();
    while let Some((address, public_key, key_epoch)) =
        read_checkpoint_record::<_, (Address, Vec<u8>, u64)>(&mut reader)?
    {
        if public_key.len() != genesis.suite.public_key_len()
            || !address.is_pq()
            || address.is_contract()
            || authorities
                .insert(
                    address,
                    AccountAuthority {
                        public_key,
                        key_epoch,
                    },
                )
                .is_some()
        {
            return Err(invalid("invalid checkpoint authority"));
        }
    }
    let mut operational_keys = BTreeMap::new();
    while let Some((address, key)) = read_checkpoint_record::<_, (Address, Vec<u8>)>(&mut reader)? {
        if key.len() != genesis.suite.public_key_len()
            || !authorities.contains_key(&address)
            || operational_keys.insert(address, key).is_some()
        {
            return Err(invalid("invalid checkpoint operational key"));
        }
    }
    let mut files = FileLedger::default();
    while let Some((id, reference)) =
        read_checkpoint_record::<_, ([u8; 32], UploadReference)>(&mut reader)?
    {
        files.restore_reference(id, reference).map_err(invalid)?;
    }
    let mut extra = [0; 1];
    if reader.inner.limit() == 0
        || reader.read(&mut extra)? != 0
        || reader.inner.into_inner().finish().read(&mut extra)? != 0
    {
        return Err(invalid("checkpoint contains trailing data"));
    }

    let mut tree = StateTree::new();
    let mut additions = 0u64;
    let mut add = |namespace: &[u8], key: &[u8], value: &[u8]| {
        check()?;
        if additions.is_multiple_of(1024) {
            crate::memory::check_headroom()?;
        }
        additions += 1;
        tree.update(namespace, key, Some(value))
            .map_err(consensus_error)
    };
    state.visit_pq_rows(|(namespace, key), value| add(&namespace, &key, &value))?;
    add(b"pq-genesis-v1", &[], &pin)?;
    for (address, authority) in &authorities {
        add(
            AUTHORITY_NAMESPACE,
            address.as_str().as_bytes(),
            &authority.encoded(),
        )?;
    }
    for (address, key) in &operational_keys {
        add(OPERATIONAL_KEY_NAMESPACE, address.as_str().as_bytes(), key)?;
    }
    for (key, value) in files.records() {
        add(FILE_NAMESPACE, &key, &value)?;
    }
    if tree.root() != block.state_root {
        return Err(invalid(
            "checkpoint state commitment does not match signed block",
        ));
    }

    check()?;
    state.rebuild_derived_views_with(&check)?;
    let shell = Chain::shell(
        genesis,
        block.height,
        block.timestamp,
        &block_id,
        &block.parent,
        block.producer.clone(),
        block.succession.clone(),
        std::iter::once(coinbase(genesis, block.timestamp, Vec::new())?)
            .chain(
                block
                    .transactions
                    .iter()
                    .map(|transaction| transaction.tx.clone()),
            )
            .collect(),
    )?;
    Ok(Chain {
        genesis: genesis.clone(),
        pin,
        tip: block_id,
        shell,
        state,
        tree,
        files,
        authorities: Arc::new(authorities),
        operational_keys: Arc::new(operational_keys),
        provisional: false,
    })
}

fn invalid(message: impl Into<String>) -> NodeError {
    NodeError::Storage(message.into())
}

struct CancellableReader<'a, R, F> {
    inner: R,
    cancelled: &'a F,
}

impl<R: Read, F: Fn() -> bool> Read for CancellableReader<'_, R, F> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if (self.cancelled)() {
            return Err(io::Error::other("historical checkpoint replay cancelled"));
        }
        self.inner.read(bytes)
    }
}

struct BudgetWriter<W> {
    inner: W,
    remaining: u64,
}

impl<W> BudgetWriter<W> {
    fn new(inner: W, remaining: u64) -> Self {
        Self { inner, remaining }
    }
}

impl<W: Write> Write for BudgetWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other("checkpoint exceeds its local disk budget"));
        }
        let written = self.inner.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_chain::{FileArchive, SignedTx, Suite, demo, engine_tx};
    use crate::transaction::{Transaction, TransactionPayload, TransactionType, TxInput, TxOutput};
    use crate::{Amount, TransactionId};
    use std::cell::Cell;

    #[test]
    fn checkpoint_round_trip_preserves_confirmation_and_suffix_execution() {
        let directory = tempfile::tempdir().unwrap();
        let (mut genesis, signer, _, owner, recipient) = demo::fixture(Suite::MlDsa65).unwrap();
        let participant = genesis.participants.get_mut(&owner).unwrap();
        participant.allocation = participant
            .allocation
            .checked_add(Amount::from_satoshis(20_000_000))
            .unwrap();
        let pin = genesis.id().unwrap();
        genesis.signature = signer.sign(&pin).unwrap();
        let mut chain = Chain::open(genesis.clone(), pin).unwrap();
        let archive = FileArchive::new(directory.path().join("objects"));
        let utxo = chain.state.utxos_for_address(&owner).unwrap().remove(0);
        let transfer = engine_tx(Transaction {
            id: TransactionId::from_bytes([0; 32]),
            chain_id: genesis.chain_id.clone(),
            tx_type: TransactionType::Transfer,
            inputs: vec![TxInput {
                tx_id: utxo.key.tx_id,
                output_index: utxo.key.output_index,
                address: owner.clone(),
                signature: String::new(),
            }],
            outputs: vec![
                TxOutput {
                    address: recipient,
                    amount_satoshis: Amount::from_satoshis(1_000_000),
                },
                TxOutput {
                    address: owner.clone(),
                    amount_satoshis: utxo
                        .amount
                        .checked_sub(Amount::from_satoshis(11_000_000))
                        .unwrap(),
                },
            ],
            payload: TransactionPayload::Transfer,
            timestamp_ms: genesis.timestamp,
            expiry_height: Some(1),
            gas_limit: None,
        })
        .unwrap();
        let id = transfer.id.clone();
        let signed = SignedTx {
            tx: transfer,
            retire: None,
            witnesses: BTreeMap::new(),
        }
        .sign_owner(&chain, &owner, &signer)
        .unwrap();
        let first = chain
            .propose(
                genesis.timestamp + 10_000,
                owner.clone(),
                vec![signed],
                &archive,
                &signer,
            )
            .unwrap();
        assert!(chain.apply(&first).unwrap()[0].success);
        write(directory.path(), &chain).unwrap();
        assert!(
            candidates(directory.path(), first.height)
                .unwrap()
                .is_empty()
        );
        let [(height, path)] = candidates(directory.path(), first.height + 1)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(height, first.height);
        let mut restored = restore(&path, &genesis, pin, &first, &|| false).unwrap();
        assert_eq!(restored.tip, chain.tip);
        assert_eq!(restored.rebuilt_root().unwrap(), first.state_root);
        assert!(restored.state.is_transaction_confirmed(&id).unwrap());
        let second = chain
            .propose(
                genesis.timestamp + 20_000,
                owner.clone(),
                Vec::new(),
                &archive,
                &signer,
            )
            .unwrap();
        let receipts = chain.apply(&second).unwrap();
        assert_eq!(restored.apply(&second).unwrap(), receipts);
        assert_eq!(restored.tree.root(), chain.tree.root());

        let checks = Cell::new(0);
        assert!(
            restore(&path, &genesis, pin, &first, &|| {
                checks.set(checks.get() + 1);
                checks.get() > 10
            })
            .is_err()
        );
        assert!(checks.get() > 10);

        Arc::make_mut(&mut restored.authorities)
            .get_mut(&owner)
            .unwrap()
            .key_epoch += 1;
        write(directory.path(), &restored).unwrap();
        let newer = candidates(directory.path(), 3).unwrap().remove(0).1;
        let error = restore(&newer, &genesis, pin, &second, &|| false)
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("checkpoint state commitment does not match")
        );
        assert!(restore(&path, &genesis, pin, &first, &|| false).is_ok());
    }

    #[test]
    fn cleanup_reclaims_abandoned_writes_and_excess_snapshots() {
        let directory = tempfile::tempdir().unwrap();
        let store = directory.path().join("history-checkpoints");
        fs::create_dir(&store).unwrap();
        for name in [
            "state-10000.cbor.zst",
            "state-50000.cbor.zst",
            "state-60000.cbor.zst",
            "state-70000.cbor.zst",
            "pending-snapshot-test",
            "operator-note",
        ] {
            fs::write(store.join(name), b"test").unwrap();
        }
        cleanup(directory.path()).unwrap();
        assert!(!store.join("pending-snapshot-test").exists());
        assert!(!store.join("state-10000.cbor.zst").exists());
        assert!(!store.join("state-60000.cbor.zst").exists());
        assert!(is_due(10_000));
        assert!(!is_due(9_999));
        assert!(store.join("operator-note").exists());
        assert_eq!(
            candidates(directory.path(), u64::MAX)
                .unwrap()
                .into_iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            vec![70_000, 50_000]
        );
    }
}
