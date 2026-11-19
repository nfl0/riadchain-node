//! Local transaction intake for the local network.

use super::{
    FileArchive, Hash, SignedTx, TransactionPayload, TransactionType, hash_serde,
    history::reject_conflict,
};
use crate::storage_io::{path_entry_exists, read_regular_file_bounded};
use crate::types::{Address, Amount, TransactionId};
use crate::{NodeError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::Path;

const SLOT: &str = "transaction-inbox.cbor";
const LAST_REJECTED: &str = "last-rejected-wallet-transaction";
const FILE_SLOT: &str = "file-waiting-inbox.cbor";
const LAST_REJECTED_FILE: &str = "last-rejected-file-transaction.cbor";
const MAX_RECORD_BYTES: u64 = 128 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Pending {
    Request(Request),
    Prepared(Prepared),
    Wallet(SignedTx),
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) request_id: String,
    pub(super) operation: Operation,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "type")]
pub(super) enum Operation {
    Transfer { recipient: Address, amount: Amount },
    RotateKey { new_public_key: Vec<u8> },
    Upload { cid: String, size: u64 },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    pub(super) request_id: String,
    pub(super) transaction: SignedTx,
    #[serde(with = "hash_serde")]
    pub(super) parent: Hash,
}

pub(super) struct Inbox<'a> {
    directory: &'a Path,
    file_only: bool,
}

impl<'a> Inbox<'a> {
    pub(super) fn new(directory: &'a Path) -> Self {
        Self {
            directory,
            file_only: false,
        }
    }

    /// One signed FILE original waiting independently of ordinary production.
    pub(super) fn file_waiting(directory: &'a Path) -> Self {
        Self {
            directory,
            file_only: true,
        }
    }

    fn slot(&self) -> &str {
        if self.file_only { FILE_SLOT } else { SLOT }
    }

    /// RPC reconciles under the history lock. The concurrent CLI can publish an
    /// ordinary request only when that slot is empty.
    pub(super) fn pending(&self) -> Result<Option<Pending>> {
        self.read(self.slot())
    }

    fn read(&self, name: &str) -> Result<Option<Pending>> {
        let slot = self.directory.join(name);
        if !path_entry_exists(&slot)? {
            return Ok(None);
        }
        let bytes = read_regular_file_bounded(&slot, MAX_RECORD_BYTES)?;
        let mut input = bytes.as_slice();
        let record: Pending = ciborium::de::from_reader_with_recursion_limit(&mut input, 24)
            .map_err(|error| NodeError::Storage(format!("invalid inbox record: {error}")))?;
        if !input.is_empty() || encode(&record)? != bytes {
            return Err(NodeError::Storage("noncanonical inbox record".into()));
        }
        self.check_kind(&record)?;
        Ok(Some(record))
    }

    fn check_kind(&self, record: &Pending) -> Result<()> {
        if self.file_only
            && !matches!(record, Pending::Wallet(item)
                if item.retire.is_none() && item.tx.tx_type == TransactionType::File
                    && matches!(item.tx.payload, TransactionPayload::File(_)))
        {
            return Err(NodeError::Storage(
                "FILE inbox requires an original signed upload".into(),
            ));
        }
        Ok(())
    }

    /// Persist the exact signed transaction before committing any block that
    /// contains it. A restart can reconcile the original ID against replay.
    pub(super) fn prepare(&self, request: &Request, tx: &SignedTx, parent: Hash) -> Result<()> {
        if !matches!(self.pending()?, Some(Pending::Request(current)) if &current == request) {
            return Err(NodeError::Storage(
                "inbox request changed before signing".into(),
            ));
        }
        let record = Pending::Prepared(Prepared {
            request_id: request.request_id.clone(),
            transaction: tx.clone(),
            parent,
        });
        self.write(&record, true)
    }

    /// Admit an exact, externally signed transaction with no mutable node-side review.
    pub(super) fn admit_wallet(&self, transaction: SignedTx) -> Result<()> {
        self.write(&Pending::Wallet(transaction), false)
    }

    pub(super) fn was_rejected(&self, id: &TransactionId) -> Result<bool> {
        if self.file_only {
            return Ok(matches!(self.read(LAST_REJECTED_FILE)?,
                Some(Pending::Wallet(item)) if &item.original_id() == id));
        }
        let path = self.directory.join(LAST_REJECTED);
        if !path_entry_exists(&path)? {
            return Ok(false);
        }
        Ok(read_regular_file_bounded(&path, 64)? == id.to_string().as_bytes())
    }

    /// The terminal FILE record wins if a crash interrupted slot removal.
    pub(super) fn retained_file(&self, id: &TransactionId) -> Result<Option<(SignedTx, bool)>> {
        for (name, rejected) in [(LAST_REJECTED_FILE, true), (FILE_SLOT, false)] {
            if let Some(Pending::Wallet(item)) = self.read(name)?
                && &item.original_id() == id
            {
                return Ok(Some((item, rejected)));
            }
        }
        Ok(None)
    }

    /// Record the exact rejected original before releasing the slot.
    pub(super) fn reject_wallet(&self, id: &TransactionId) -> Result<()> {
        if self.file_only {
            let original = self.pending()?.ok_or_else(|| {
                NodeError::Storage("missing original FILE before rejection".into())
            })?;
            if !matches!(&original, Pending::Wallet(item) if &item.original_id() == id) {
                return Err(NodeError::Storage(
                    "original FILE differs before rejection".into(),
                ));
            }
            self.write_record(LAST_REJECTED_FILE, &original, true)?;
            return self.clear();
        }
        let mut record = tempfile::NamedTempFile::new_in(self.directory)?;
        record.write_all(id.to_string().as_bytes())?;
        record.as_file().sync_all()?;
        record
            .persist(self.directory.join(LAST_REJECTED))
            .map_err(|error| error.error)?;
        File::open(self.directory)?.sync_all()?;
        self.clear()
    }

    /// Require confirmation in signed history or a durable rejection record
    /// before clearing an original on restart or failover.
    pub(super) fn clear(&self) -> Result<()> {
        fs::remove_file(self.directory.join(self.slot()))?;
        File::open(self.directory)?.sync_all()?;
        Ok(())
    }

    fn write(&self, record: &Pending, replace: bool) -> Result<()> {
        self.check_kind(record)?;
        self.write_record(self.slot(), record, replace)
    }

    fn write_record(&self, name: &str, record: &Pending, replace: bool) -> Result<()> {
        let bytes = encode(record)?;
        let mut staging = tempfile::NamedTempFile::new_in(self.directory)?;
        staging.write_all(&bytes)?;
        staging.as_file().sync_all()?;
        let slot = self.directory.join(name);
        if replace {
            staging.persist(slot).map_err(|error| error.error)?;
        } else {
            staging.persist_noclobber(slot).map_err(|error| {
                if error.error.kind() == ErrorKind::AlreadyExists {
                    inbox_busy()
                } else {
                    NodeError::Io(error.error)
                }
            })?;
        }
        File::open(self.directory)?.sync_all()?;
        Ok(())
    }
}

fn encode(record: &Pending) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(record, &mut bytes)
        .map_err(|error| NodeError::Storage(format!("cannot encode inbox record: {error}")))?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(NodeError::Storage(
            "inbox record exceeds its byte limit".into(),
        ));
    }
    Ok(bytes)
}

fn inbox_busy() -> NodeError {
    NodeError::invalid("inbox", "an earlier transaction request is still pending")
}

pub(super) fn queue(
    directory: &Path,
    arguments: &[&str],
    archive: &FileArchive,
    max_file_bytes: u64,
) -> Result<Value> {
    reject_conflict(directory)?;
    if path_entry_exists(&directory.join(SLOT))? {
        return Err(inbox_busy());
    }
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|error| {
        NodeError::Storage(format!("cannot generate inbox request ID: {error}"))
    })?;
    let request_id = hex::encode(id);
    let operation = match arguments {
        ["transfer", recipient, amount] => {
            let recipient = Address::parse(recipient)?;
            if recipient.is_contract() {
                return Err(NodeError::invalid(
                    "recipient",
                    "expected a participant account",
                ));
            }
            let amount: Amount = amount.parse()?;
            if amount.is_zero() {
                return Err(NodeError::invalid(
                    "amount",
                    "expected a positive transfer amount",
                ));
            }
            Operation::Transfer { recipient, amount }
        }
        ["upload", path] => {
            let file = archive
                .stage_path(Path::new(path), max_file_bytes)
                .map_err(NodeError::Storage)?;
            Operation::Upload {
                cid: file.cid,
                size: file.size,
            }
        }
        _ => {
            return Err(NodeError::invalid(
                "inbox",
                "expected transfer RECIPIENT BASE_UNITS or upload PATH",
            ));
        }
    };
    let output = match &operation {
        Operation::Transfer { .. } | Operation::RotateKey { .. } => {
            json!({ "queued": true, "requestId": request_id, "type": "transfer" })
        }
        Operation::Upload { cid, size } => {
            json!({ "queued": true, "requestId": request_id, "type": "file", "cid": cid, "size": size })
        }
    };
    Inbox::new(directory).write(
        &Pending::Request(Request {
            request_id,
            operation,
        }),
        false,
    )?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_chain::engine_tx;
    use crate::transaction::{FilePayload, Transaction, TransactionPayload, TransactionType};
    use crate::types::{ChainId, TransactionId};
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn staged_upload_and_original_signed_identity_survive_inbox_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let archive = FileArchive::new(path.join("objects"));
        let input = path.join("input.txt");
        fs::write(&input, b"native FILE upload").unwrap();
        let arguments = ["upload", input.to_str().unwrap()];
        let queued = queue(path, &arguments, &archive, 1024).unwrap();
        fs::remove_file(&input).unwrap();
        assert_eq!(
            fs::metadata(path.join(SLOT)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let inbox = Inbox::new(path);
        let Some(Pending::Request(request)) = inbox.pending().unwrap() else {
            panic!("expected an unsigned request");
        };
        let Operation::Upload { cid, size } = &request.operation else {
            panic!("expected an upload request");
        };
        archive.verify(cid, *size).unwrap();
        assert_eq!(
            queued["requestId"].as_str(),
            Some(request.request_id.as_str())
        );
        assert_eq!(queued["cid"].as_str(), Some(cid.as_str()));
        assert!(
            queue(path, &arguments, &archive, 1024)
                .unwrap_err()
                .to_string()
                .contains("still pending")
        );

        let owner = Address::from_pq_account([1; 32]);
        let tx = SignedTx {
            tx: engine_tx(Transaction {
                id: TransactionId::from_bytes([0; 32]),
                chain_id: ChainId::parse("inbox-test").unwrap(),
                tx_type: TransactionType::File,
                inputs: Vec::new(),
                outputs: Vec::new(),
                payload: TransactionPayload::File(FilePayload {
                    cid: cid.clone(),
                    size: *size,
                    storage: "helia".into(),
                    filename: None,
                    mime_type: None,
                    authorization: None,
                }),
                timestamp_ms: 1,
                expiry_height: Some(2),
                gas_limit: None,
            })
            .unwrap(),
            retire: None,
            witnesses: BTreeMap::from([(
                owner,
                super::super::TxWitness {
                    public_key: vec![7; 1952],
                    key_epoch: 0,
                    signature: vec![42; 3309],
                },
            )]),
        };
        let parent = [7; 48];
        inbox.prepare(&request, &tx, parent).unwrap();
        let Some(Pending::Prepared(reopened)) = Inbox::new(path).pending().unwrap() else {
            panic!("expected the original prepared transaction");
        };
        assert_eq!(reopened.request_id, request.request_id);
        assert_eq!(reopened.parent, parent);
        assert_eq!(reopened.transaction.tx, tx.tx);
        assert_eq!(reopened.transaction.witnesses, tx.witnesses);
    }
}
