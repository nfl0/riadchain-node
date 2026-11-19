use super::*;
use crate::executor::derive_contract_deployment_address;
use crate::transaction::{ContractPayload, FilePayload};
use crate::unixfs::describe_bytes;
use serde::Serialize;

const FIXTURE_BYTES: &[u8] = b"Riadchain private prototype: shared FILE object.";
const CONTRACT: &str = r#"
: probe
    chain-id@ "chain" store-storage
    genesis-hash@ "genesis" store-storage
    "pq-probe" "hello" typed-hash "typed" store-storage
    "c3a9" hex-to-utf8 utf8-to-hex "bytes" store-storage
    "c3a9" bytes-sha256 "byte-hash" store-storage
    "" null 8 storage-scan@ "scan" store-storage
    "scan" storage@ "entries" value-delete "trimmed" store-storage
;
: fail 1 "uncommitted" store-storage "intentional probe error" contract-throw ;
: main "method" msg@ "probe" = if probe else fail then ;
"#;

/// Results of the disposable end-to-end private genesis scenario.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DemoReport {
    /// Parameter set used throughout the entire chain.
    pub suite: u8,
    /// Execution rules already active at block zero.
    pub genesis_rules: u32,
    /// Full trusted genesis commitment as lowercase hex.
    pub genesis: String,
    /// Last authenticated block height.
    pub height: u64,
    /// Incremental state commitment independently rebuilt during the scenario.
    pub state_root: String,
    /// Archive references retained as history.
    pub file_history_records: usize,
    /// The shared CID still present at the final tip.
    pub active_files: usize,
}

fn require(test: bool, failure: &str) -> Result<()> {
    if !test {
        return Err(consensus_error(failure));
    }
    Ok(())
}

pub(super) fn fixture(suite: Suite) -> Result<(Genesis, SigningKey, SigningKey, Address, Address)> {
    let first = SigningKey::generate(suite).map_err(signed_error)?;
    let second = SigningKey::generate(suite).map_err(signed_error)?;
    let alice = network::wallet_address(first.public_key())?;
    let bob = network::wallet_address(second.public_key())?;
    let allocation = Amount::from_satoshis(100 * 100_000_000);
    let mut genesis = Genesis {
        suite,
        chain_id: ChainId::parse("riadchain-pq-private-prototype")?,
        timestamp: 1_000_000,
        params: ProtocolParams {
            file_min_peer_acks_for_mining: 0,
            ..ProtocolParams::default()
        },
        participants: BTreeMap::from([
            (
                alice.clone(),
                Participant {
                    key: first.public_key().to_vec(),
                    allocation,
                    initial_producer: true,
                },
            ),
            (
                bob.clone(),
                Participant {
                    key: second.public_key().to_vec(),
                    allocation,
                    initial_producer: true,
                },
            ),
        ]),
        producer: alice.clone(),
        machine: None,
        signature: Vec::new(),
    };
    genesis.signature = first.sign(&genesis.id()?).map_err(signed_error)?;
    Ok((genesis, first, second, alice, bob))
}

fn spend(
    chain: &Chain,
    owner: &Address,
    key: &SigningKey,
    payload: TransactionPayload,
    retire: Option<TransactionId>,
) -> Result<SignedTx> {
    let tx_type = match &payload {
        TransactionPayload::Contract(_) => TransactionType::Contract,
        TransactionPayload::File(_) => TransactionType::File,
        _ => TransactionType::Transfer,
    };
    let utxo = chain
        .state
        .utxos_for_address(owner)?
        .into_iter()
        .max_by_key(|entry| entry.amount)
        .ok_or_else(|| consensus_error("fixture has no spendable UTXO"))?;
    // Use a fixed fee cushion for fixture funding; the native executor still
    // validates its exact fee and applies gas refunds.
    let transaction = SignedTx {
        tx: engine_tx(Transaction {
            id: TransactionId::from_bytes([0; 32]),
            chain_id: chain.genesis.chain_id.clone(),
            tx_type,
            inputs: vec![TxInput {
                tx_id: utxo.key.tx_id,
                output_index: utxo.key.output_index,
                address: owner.clone(),
                signature: String::new(),
            }],
            outputs: vec![TxOutput {
                address: owner.clone(),
                amount_satoshis: utxo.amount.checked_sub(Amount::from_satoshis(10_000_000))?,
            }],
            payload,
            timestamp_ms: chain.shell.timestamp_ms,
            expiry_height: Some(chain.shell.index + 1),
            gas_limit: (tx_type == TransactionType::Contract).then_some(100_000),
        })?,
        retire,
        witnesses: BTreeMap::new(),
    };
    transaction.sign_owner(chain, owner, key)
}

fn push(
    chain: &mut Chain,
    history: &mut Vec<SignedBlock>,
    archive: &FileArchive,
    producer: &Address,
    signer: &SigningKey,
    txs: Vec<SignedTx>,
) -> Result<Vec<ExecutionReceipt>> {
    let interval = if *producer == chain.shell.validator_address {
        chain.genesis.params.network_mode.block_interval_ms()
    } else {
        chain.genesis.params.succession_timeout_ms
    };
    let block = chain.propose(
        chain.shell.timestamp_ms + interval,
        producer.clone(),
        txs,
        archive,
        signer,
    )?;
    let receipts = chain.apply(&block)?;
    require(
        chain.rebuilt_root()? == block.state_root,
        "independent state rebuild diverged",
    )?;
    history.push(block);
    Ok(receipts)
}

fn replay(genesis: &Genesis, pin: &Hash, history: &[SignedBlock]) -> Result<Chain> {
    let mut replay = Chain::open(genesis.clone(), *pin)?;
    for block in history {
        replay.apply(block)?;
        require(
            replay.rebuilt_root()? == block.state_root,
            "replay state rebuild diverged",
        )?;
    }
    Ok(replay)
}

/// Run a fresh private genesis, Charlie and FILE lifecycle scenario entirely
/// in process. Keys are ephemeral and the object archive is a new temp directory.
pub fn demo(suite: Suite) -> Result<DemoReport> {
    let (genesis, first, second, alice, bob) = fixture(suite)?;
    let pin = genesis.id()?;
    let mut chain = Chain::open(genesis.clone(), pin)?;
    let genesis_rules = chain.state.active_protocol_version();
    require(
        genesis_rules == RULES.version(),
        "Charlie rules were not active at genesis",
    )?;
    require(
        chain.tree.root() == chain.rebuilt_root()?,
        "genesis state rebuild diverged",
    )?;
    let dir = tempfile::tempdir().map_err(consensus_error)?;
    let archive = FileArchive::new(dir.path().join("objects"));
    let object = describe_bytes(FIXTURE_BYTES)?;
    let upload = TransactionPayload::File(FilePayload {
        cid: object.cid.clone(),
        size: object.size,
        storage: "helia".into(),
        filename: Some("shared.txt".into()),
        mime_type: Some("text/plain".into()),
        authorization: None,
    });
    let deploy = spend(
        &chain,
        &alice,
        &first,
        TransactionPayload::Contract(ContractPayload::Deploy {
            code: CONTRACT.into(),
            salt: "genesis-probe".into(),
            upgrade_authority: None,
        }),
        None,
    )?;
    let bob_upload = spend(&chain, &bob, &second, upload.clone(), None)?;
    let bob_reference = bob_upload.tx.id.clone();
    let mut history = Vec::new();
    require(
        chain
            .propose(
                chain.shell.timestamp_ms + 10_000,
                alice.clone(),
                vec![bob_upload.clone()],
                &archive,
                &first,
            )
            .is_err(),
        "proposer accepted missing FILE bytes",
    )?;
    archive
        .stage_reader(&object.cid, object.size, FIXTURE_BYTES)
        .map_err(consensus_error)?;
    push(
        &mut chain,
        &mut history,
        &archive,
        &alice,
        &first,
        vec![deploy, bob_upload],
    )?;

    let address = derive_contract_deployment_address(&alice, CONTRACT, "genesis-probe", false)?;
    let call = |method: &str| {
        TransactionPayload::Contract(ContractPayload::Call {
            contract_address: address.clone(),
            method: method.into(),
            data: serde_json::Value::Null,
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        })
    };
    let probe = spend(&chain, &alice, &first, call("probe"), None)?;
    let failure = spend(&chain, &bob, &second, call("fail"), None)?;
    let receipts = push(
        &mut chain,
        &mut history,
        &archive,
        &alice,
        &first,
        vec![probe, failure],
    )?;
    require(
        receipts[0].success,
        receipts[0]
            .error
            .as_deref()
            .unwrap_or("Charlie probe failed"),
    )?;
    require(
        !receipts[1].success
            && receipts[1].gas_used >= 1000
            && receipts[1]
                .error
                .as_deref()
                .is_some_and(|error| error.contains("intentional probe error")),
        "failed Charlie call lost consumed gas",
    )?;
    let storage = chain.state.contract_storage();
    let stored = |slot: &str| -> Result<serde_json::Value> {
        storage
            .get(&address, slot)?
            .ok_or_else(|| consensus_error(format!("missing Charlie probe result {slot}")))?
            .to_json()
            .map_err(consensus_error)
    };
    require(
        stored("chain")? == genesis.chain_id.as_str(),
        "wrong authenticated Charlie chain ID",
    )?;
    require(
        stored("genesis")? == engine_hash(&pin)?.as_str(),
        "wrong authenticated Charlie genesis",
    )?;
    require(stored("bytes")? == "c3a9", "Charlie byte codec lost data")?;
    require(
        stored("byte-hash")? == hex::encode(sha2::Sha256::digest("é".as_bytes())),
        "Charlie byte hash did not commit the decoded bytes",
    )?;
    require(
        stored("typed")?
            .as_str()
            .is_some_and(|value| value.len() == 64),
        "Charlie typed digest missing",
    )?;
    require(
        stored("scan")?.is_object() && stored("trimmed")?.get("entries").is_none(),
        "Charlie bounded storage scan or record deletion failed",
    )?;
    require(
        storage.get(&address, "uncommitted")?.is_none(),
        "failed Charlie call published storage",
    )?;

    let alice_upload = spend(&chain, &alice, &first, upload.clone(), None)?;
    let alice_reference = alice_upload.tx.id.clone();
    push(
        &mut chain,
        &mut history,
        &archive,
        &alice,
        &first,
        vec![alice_upload],
    )?;
    let wrong_owner = spend(
        &chain,
        &bob,
        &second,
        TransactionPayload::Transfer,
        Some(alice_reference.clone()),
    )?;
    require(
        chain
            .propose(
                chain.shell.timestamp_ms + 10_000,
                alice.clone(),
                vec![wrong_owner],
                &archive,
                &first,
            )
            .is_err(),
        "foreign owner retired an upload",
    )?;

    let retire_bob = spend(
        &chain,
        &bob,
        &second,
        TransactionPayload::Transfer,
        Some(bob_reference),
    )?;
    push(
        &mut chain,
        &mut history,
        &archive,
        &alice,
        &first,
        vec![retire_bob],
    )?;
    let mut observed = [0; FIXTURE_BYTES.len()];
    archive
        .read_chunk(&object.cid, object.size, 0, &mut observed)
        .map_err(consensus_error)?;
    require(
        chain.files.active_size(&object.cid) == Some(object.size) && observed == FIXTURE_BYTES,
        "retiring one reference removed a shared FILE",
    )?;
    let retire_alice = spend(
        &chain,
        &alice,
        &first,
        TransactionPayload::Transfer,
        Some(alice_reference),
    )?;
    push(
        &mut chain,
        &mut history,
        &archive,
        &alice,
        &first,
        vec![retire_alice],
    )?;
    require(
        chain.files.active_size(&object.cid).is_none(),
        "fully retired FILE was still served",
    )?;
    // Keep the live demo non-durable: a second archive with no object shows
    // that retired content is unnecessary for history replay.
    let empty_archive = FileArchive::new(dir.path().join("empty-replay-archive"));
    let retired_replay = replay(&genesis, &pin, &history)?;
    retired_replay.verify_live_files(&empty_archive)?;
    require(
        retired_replay.tree.root() == chain.tree.root(),
        "retirement replay diverged",
    )?;

    push(&mut chain, &mut history, &archive, &bob, &second, vec![])?;
    let reupload = spend(&chain, &alice, &first, upload, None)?;
    push(
        &mut chain,
        &mut history,
        &archive,
        &bob,
        &second,
        vec![reupload],
    )?;
    archive
        .read_chunk(&object.cid, object.size, 0, &mut observed)
        .map_err(consensus_error)?;
    require(
        chain.files.active_size(&object.cid) == Some(object.size) && observed == FIXTURE_BYTES,
        "new reference did not restore FILE availability",
    )?;
    let replay = replay(&genesis, &pin, &history)?;
    require(
        replay.tree.root() == chain.tree.root() && replay.tip == chain.tip,
        "signed replay diverged",
    )?;
    require(
        replay.verify_live_files(&empty_archive).is_err(),
        "recovery ignored missing active bytes",
    )?;
    replay.verify_live_files(&archive)?;

    Ok(DemoReport {
        suite: suite.id(),
        genesis_rules,
        genesis: hex::encode(pin),
        height: chain.shell.index,
        state_root: hex::encode(chain.tree.root()),
        file_history_records: chain.files.records().count(),
        active_files: chain.files.active_cids().count(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_genesis_replay_and_file_retirement() {
        let report = demo(Suite::MlDsa65).unwrap();
        assert_eq!(report.height, 7);
        assert_eq!(report.genesis_rules, 3);
        assert_eq!(report.file_history_records, 3);
        assert_eq!(report.active_files, 1);
    }

    #[test]
    fn rejects_wrong_genesis_and_forged_signed_history_without_advancing() {
        let (genesis, first, second, alice, _) = fixture(Suite::MlDsa65).unwrap();
        let pin = genesis.id().unwrap();
        assert!(Chain::open(genesis.clone(), [0; 48]).is_err());
        let mut altered_genesis = genesis.clone();
        altered_genesis.signature[0] ^= 1;
        assert!(Chain::open(altered_genesis, pin).is_err());
        let mut chain = Chain::open(genesis.clone(), pin).unwrap();
        let original = chain.tree.root();
        let dir = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(dir.path().to_path_buf());
        let tx = spend(&chain, &alice, &first, TransactionPayload::Transfer, None).unwrap();
        let block = chain
            .propose(
                genesis.timestamp + 10_000,
                alice.clone(),
                vec![tx],
                &archive,
                &first,
            )
            .unwrap();

        let mut invalid = block.clone();
        invalid.signature = second.sign(&invalid.id(&genesis, &pin).unwrap()).unwrap();
        assert!(chain.apply(&invalid).is_err());
        let mut invalid = block.clone();
        invalid.state_root[0] ^= 1;
        invalid.signature = first.sign(&invalid.id(&genesis, &pin).unwrap()).unwrap();
        assert!(
            chain
                .apply(&invalid)
                .unwrap_err()
                .to_string()
                .contains("state root mismatch")
        );
        let mut invalid = block.clone();
        invalid.transactions[0]
            .witnesses
            .get_mut(&alice)
            .unwrap()
            .signature[0] ^= 1;
        invalid.signature = first.sign(&invalid.id(&genesis, &pin).unwrap()).unwrap();
        assert!(chain.apply(&invalid).is_err());
        assert_eq!(chain.tree.root(), original);
        assert_eq!(chain.tip, pin);
        assert!(chain.apply(&block).is_ok());
        assert!(chain.apply(&block).is_err());
    }
}
