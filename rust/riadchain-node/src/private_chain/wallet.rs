//! Transaction creation and validation shared by native RPC and browser simulation.

use super::*;
use crate::pb;
use crate::rpc_types::RpcError;
use crate::transaction::FilePayload;
use crate::unixfs::validate_cid;
use crate::wire_conversions::{transaction_from_proto, transaction_to_proto};

type Call<T> = std::result::Result<T, RpcError>;

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case", tag = "type")]
pub(super) enum Operation {
    Transfer { recipient: Address, amount: Amount },
    RotateKey { new_public_key: Vec<u8> },
    Upload { cid: String, size: u64 },
}

pub(super) const RPC_EXPIRY_BLOCKS: u64 = 12;
const RPC_FILE_EXPIRY_BLOCKS: u64 = 120;

pub(super) fn wallet_validity(payload: &TransactionPayload) -> u64 {
    if matches!(payload, TransactionPayload::File(_)) {
        RPC_FILE_EXPIRY_BLOCKS
    } else {
        RPC_EXPIRY_BLOCKS
    }
}

pub(super) fn unsigned_operation(
    chain: &Chain,
    account: &Address,
    operation: &Operation,
) -> Result<(Transaction, Amount)> {
    require_pq_account(account)?;
    match operation {
        Operation::Transfer { recipient, amount } => {
            if recipient == account || !recipient.is_pq_account() || amount.is_zero() {
                return Err(NodeError::invalid(
                    "recipient",
                    "expected a different post-quantum account and a positive amount",
                ));
            }
            spend_body(
                chain,
                account,
                TransactionPayload::Transfer,
                Some((recipient, *amount)),
                None,
                RPC_EXPIRY_BLOCKS,
            )
        }
        Operation::RotateKey { new_public_key } => {
            unsigned_key_rotation(chain, account, new_public_key)
        }
        Operation::Upload { cid, size } => {
            validate_cid(cid)?;
            if *size == 0 || *size > chain.genesis.params.max_file_bytes {
                return Err(NodeError::invalid(
                    "file",
                    "size exceeds the signed network limit",
                ));
            }
            spend_body(
                chain,
                account,
                TransactionPayload::File(FilePayload {
                    cid: cid.clone(),
                    size: *size,
                    storage: "helia".into(),
                    filename: None,
                    mime_type: None,
                    authorization: None,
                }),
                None,
                None,
                RPC_FILE_EXPIRY_BLOCKS,
            )
        }
    }
}

fn require_pq_account(owner: &Address) -> Result<()> {
    if !owner.is_pq_account() {
        return Err(signed_error(
            "expected a fresh post-quantum account address",
        ));
    }
    Ok(())
}

pub(super) fn unsigned_key_rotation(
    chain: &Chain,
    owner: &Address,
    new_public_key: &[u8],
) -> Result<(Transaction, Amount)> {
    require_pq_account(owner)?;
    wallet_address(new_public_key)?;
    let epoch = match chain.account_authority(owner) {
        Some(auth) if auth.key_epoch == u64::MAX || auth.public_key == new_public_key => {
            return Err(signed_error(
                "replacement key must differ and its epoch must be available",
            ));
        }
        Some(auth) => auth.key_epoch,
        None => 0,
    };
    unsigned_contract(
        chain,
        owner,
        crate::transaction::ContractPayload::Call {
            contract_address: Address::parse(
                crate::types::PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS,
            )?,
            method: "rotate".into(),
            data: serde_json::json!({"expected_epoch": epoch.to_string(), "new_public_key": hex::encode(new_public_key)}),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
        10_000,
    )
}

pub(super) fn unsigned_contract(
    chain: &Chain,
    owner: &Address,
    contract: crate::transaction::ContractPayload,
    gas: u64,
) -> Result<(Transaction, Amount)> {
    require_pq_account(owner)?;
    spend_body(
        chain,
        owner,
        TransactionPayload::Contract(contract),
        None,
        Some(gas),
        RPC_EXPIRY_BLOCKS,
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn unsigned_retirement(
    chain: &Chain,
    owner: &Address,
    upload: &TransactionId,
) -> Result<(Transaction, Amount)> {
    require_pq_account(owner)?;
    let account = super::stable_account_id(owner)?;
    chain
        .files
        .check_retirement(upload.as_bytes(), &account)
        .map_err(|reason| NodeError::invalid("upload_id", reason))?;
    spend_body(
        chain,
        owner,
        TransactionPayload::Transfer,
        None,
        None,
        RPC_EXPIRY_BLOCKS,
    )
}

pub(super) fn capability_escrow(payload: &TransactionPayload) -> Amount {
    match payload {
        TransactionPayload::Contract(ContractPayload::GrantCapability {
            fee_budget_satoshis,
            ..
        }) => *fee_budget_satoshis,
        TransactionPayload::Contract(ContractPayload::TopUpCapability {
            amount_satoshis, ..
        }) => *amount_satoshis,
        _ => Amount::ZERO,
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn unsigned_delegated(
    chain: &Chain,
    payload: TransactionPayload,
    gas_limit: Option<u64>,
    expires_at: u64,
) -> Result<Transaction> {
    let tx_type = if matches!(payload, TransactionPayload::File(_)) {
        TransactionType::File
    } else {
        TransactionType::Contract
    };
    let expiry = chain
        .shell
        .index
        .saturating_add(wallet_validity(&payload))
        .min(expires_at);
    engine_tx(Transaction {
        id: TransactionId::from_bytes([0; 32]),
        chain_id: chain.genesis.chain_id.clone(),
        tx_type,
        inputs: Vec::new(),
        outputs: Vec::new(),
        payload,
        timestamp_ms: chain.shell.timestamp_ms,
        expiry_height: Some(expiry),
        gas_limit,
    })
}

pub(super) fn spend_body(
    chain: &Chain,
    owner: &Address,
    payload: TransactionPayload,
    payment: Option<(&Address, Amount)>,
    gas_limit: Option<u64>,
    validity: u64,
) -> Result<(Transaction, Amount)> {
    let mut utxos = chain.state.utxos_for_address(owner)?;
    // Preserve the deterministic succession proof output on a takeover block.
    if validity == 1 && owner != &chain.shell.validator_address {
        let witness = chain.state.execution_representative_utxo(owner)?;
        utxos.retain(|item| witness.as_ref().is_none_or(|proof| proof.key != item.key));
    }
    let input = utxos
        .into_iter()
        .max_by_key(|item| item.amount)
        .ok_or_else(|| consensus_error("no spendable UTXO for transaction"))?;
    let tx_type = match &payload {
        TransactionPayload::File(_) => TransactionType::File,
        TransactionPayload::Contract(_) => TransactionType::Contract,
        _ => TransactionType::Transfer,
    };
    let mut tx = Transaction {
        id: TransactionId::from_bytes([0; 32]),
        chain_id: chain.genesis.chain_id.clone(),
        tx_type,
        inputs: vec![TxInput {
            tx_id: input.key.tx_id,
            output_index: input.key.output_index,
            address: owner.clone(),
            signature: String::new(),
        }],
        outputs: vec![TxOutput {
            address: owner.clone(),
            amount_satoshis: input.amount,
        }],
        payload,
        timestamp_ms: chain.shell.timestamp_ms,
        expiry_height: chain.shell.index.checked_add(validity),
        gas_limit,
    };
    // Encoding the largest possible change gives an upper bound on the native fee.
    if let Some((recipient, amount)) = payment {
        tx.outputs.push(TxOutput {
            address: recipient.clone(),
            amount_satoshis: amount,
        });
    }
    let fee = consensus::calculate_required_fee(&tx, &chain.genesis.params)?;
    let amount = payment.map_or(Amount::ZERO, |(_, amount)| amount);
    tx.outputs[0].amount_satoshis = input
        .amount
        .checked_sub(amount)?
        .checked_sub(capability_escrow(&tx.payload))?
        .checked_sub(fee)?;
    if tx.outputs[0].amount_satoshis.is_zero() {
        return Err(NodeError::invalid(
            "amount",
            "transaction requires positive change",
        ));
    }
    Ok((engine_tx(tx)?, input.amount))
}

pub(super) fn read_anchor(chain: &Chain) -> pb::ReadAnchor {
    pb::ReadAnchor {
        chain_id: chain.genesis.chain_id.to_string(),
        genesis_hash: hex::encode(chain.pin),
        block_index: chain.shell.index,
        block_hash: hex::encode(chain.tip),
        state_hash: hex::encode(chain.tree.root()),
        protocol_version: chain.shell.protocol_version,
        timestamp_ms: chain.shell.timestamp_ms,
    }
}

pub(super) fn make_draft(chain: &Chain, tx: Transaction, input: Amount) -> Call<pb::NetworkDraft> {
    let available = input.checked_sub(capability_escrow(&tx.payload))?;
    let fee = tx.outputs.iter().try_fold(available, |remaining, out| {
        remaining.checked_sub(out.amount_satoshis)
    })?;
    wallet_draft(chain, tx, input, fee, None, None)
}

pub(super) fn wallet_draft(
    chain: &Chain,
    tx: Transaction,
    input: Amount,
    fee: Amount,
    sponsorship: Option<pb::DeviceCapability>,
    retirement: Option<TransactionId>,
) -> Call<pb::NetworkDraft> {
    let signer = match &sponsorship {
        Some(capability) => Address::parse_pq_account(&capability.delegate)?,
        None => tx
            .single_signer()
            .cloned()
            .ok_or_else(|| RpcError::bad_request("wallet input owner required"))?,
    };
    let key_epoch = chain
        .account_authority(&signer)
        .map(|value| value.key_epoch)
        .unwrap_or(0);
    let tx = SignedTx {
        tx,
        retire: retirement,
        witnesses: BTreeMap::new(),
    };
    Ok(pb::NetworkDraft {
        genesis_hash: hex::encode(chain.pin),
        signing_digest: tx.witness_message(&chain.pin, &signer, key_epoch)?.to_vec(),
        transaction: Some(transaction_to_proto(&tx.tx)),
        input_amount: input.to_string(),
        fee: fee.to_string(),
        sponsorship,
        retired_upload_id: tx.retire.as_ref().map(ToString::to_string),
        key_epoch,
    })
}

pub(super) fn contract_call_args(bytes: &[u8]) -> Call<serde_json::Value> {
    if bytes.len() > MAX_CONTRACT_ARGS {
        return Err(RpcError::bad_request("contract arguments exceed 32 KiB"));
    }
    if bytes.is_empty() {
        return Ok(serde_json::json!({}));
    }
    crate::wire_admission::check_payload_json(bytes)?;
    serde_json::from_slice(bytes)
        .map_err(|_| RpcError::bad_request("invalid contract argument JSON"))
}

pub(super) fn check_method(method: &str) -> Call<()> {
    if method.is_empty() || method.len() > 128 || method.chars().any(char::is_control) {
        return Err(RpcError::bad_request(
            "expected a contract method of 1 to 128 bytes",
        ));
    }
    Ok(())
}

pub(super) fn check_contract(
    payload: &ContractPayload,
    gas: Option<u64>,
    delegated: bool,
) -> Call<()> {
    if !gas.is_some_and(|value| value > 0 && value <= i64::MAX as u64) {
        return Err(RpcError::bad_request(
            "a positive contract gas limit is required",
        ));
    }
    match payload {
        ContractPayload::Deploy {
            code,
            salt,
            upgrade_authority,
        } if !delegated
            && !code.is_empty()
            && code.len() <= MAX_CONTRACT_CODE
            && !salt.is_empty()
            && salt.len() <= 128
            && !salt.chars().any(char::is_control)
            && upgrade_authority
                .as_ref()
                .is_none_or(|address| !address.is_contract()) =>
        {
            Ok(())
        }
        ContractPayload::Call {
            contract_address,
            method,
            data,
            value_satoshis,
            token_spend,
            authorization,
        } if contract_address.is_contract()
            && data.is_object()
            && value_satoshis.is_zero()
            && token_spend.is_none()
            && authorization.is_some() == delegated =>
        {
            check_method(method)?;
            if serde_json::to_vec(data).map_err(NodeError::from)?.len() > MAX_CONTRACT_ARGS {
                return Err(RpcError::bad_request("contract arguments exceed 32 KiB"));
            }
            Ok(())
        }
        ContractPayload::GrantCapability {
            delegate,
            contract_address,
            methods,
            expires_at_height,
            max_gas_per_call,
            max_calls_per_block,
            fee_budget_satoshis,
            ..
        } if !delegated
            && !delegate.is_contract()
            && contract_address.is_contract()
            && !methods.is_empty()
            && methods.len() <= 32
            && methods.windows(2).all(|pair| pair[0] < pair[1])
            && *expires_at_height > 0
            && *max_gas_per_call > 0
            && (1..=1024).contains(max_calls_per_block)
            && !fee_budget_satoshis.is_zero() =>
        {
            for method in methods {
                check_method(method)?;
            }
            Ok(())
        }
        ContractPayload::TopUpCapability {
            amount_satoshis, ..
        } if !delegated && !amount_satoshis.is_zero() => Ok(()),
        ContractPayload::RevokeCapability { .. } if !delegated => Ok(()),
        _ => Err(RpcError::bad_request(
            "expected a bounded deployment, zero-value call, or capability lifecycle action",
        )),
    }
}

pub(super) fn check_pin(chain: &Chain, pin: &str) -> Result<()> {
    if pin != hex::encode(chain.pin) {
        return Err(NodeError::invalid(
            "genesis",
            "signed genesis does not match RPC chain pin",
        ));
    }
    Ok(())
}

pub(super) fn decode_wallet_submission(
    chain: &Chain,
    request: pb::NetworkSubmitRequest,
) -> Call<SignedTx> {
    check_pin(chain, &request.genesis_hash)?;
    let raw = request
        .transaction
        .ok_or_else(|| RpcError::bad_request("transaction required"))?;
    if raw.inputs.len() > 1
        || raw.outputs.len() > 2
        || raw.payload_json.len() > MESSAGE_OVERHEAD
        || request.signature.len() != chain.genesis.suite.signature_len()
        || request.signer_public_key.len() != chain.genesis.suite.public_key_len()
    {
        return Err(RpcError::bad_request(
            "expected a bounded one-input ML-DSA-65 transaction",
        ));
    }
    let tx = transaction_from_proto(&raw)
        .map_err(|_| RpcError::bad_request("invalid wallet transaction encoding"))?;
    if tx.chain_id != chain.genesis.chain_id || tx.expiry_height.is_none() {
        return Err(RpcError::bad_request(
            "unexpected wallet transaction domain or expiry",
        ));
    }
    let delegated = tx.capability_authorization().is_some();
    let retire = request
        .retired_upload_id
        .map(TransactionId::parse)
        .transpose()?;
    let signer = if let Some(authorization) = tx.capability_authorization() {
        if !tx.inputs.is_empty() || !tx.outputs.is_empty() || !authorization.signature.is_empty() {
            return Err(RpcError::bad_request(
                "unexpected delegated signature or UTXOs",
            ));
        }
        Address::parse_pq_account(
            request
                .delegated_signer
                .ok_or_else(|| RpcError::bad_request("delegated signer required"))?,
        )?
    } else {
        let owner = tx
            .single_signer()
            .ok_or_else(|| RpcError::bad_request("wallet input owner required"))?;
        if request.delegated_signer.is_some()
            || tx.inputs.len() != 1
            || tx.outputs.first().map(|out| &out.address) != Some(owner)
            || tx.outputs.iter().any(|out| out.amount_satoshis.is_zero())
        {
            return Err(RpcError::bad_request("unexpected wallet input or outputs"));
        }
        owner.clone()
    };
    if retire.is_some() {
        if delegated
            || tx.tx_type != TransactionType::Transfer
            || tx.payload != TransactionPayload::Transfer
            || tx.gas_limit.is_some()
            || tx.outputs.len() != 1
        {
            return Err(RpcError::bad_request(
                "invalid owner FILE retirement envelope",
            ));
        }
    } else {
        check_wallet_payload(chain, &tx, delegated)?;
    }
    let item = SignedTx {
        tx,
        retire,
        witnesses: BTreeMap::from([(
            signer,
            TxWitness {
                public_key: request.signer_public_key,
                key_epoch: request.key_epoch,
                signature: request.signature,
            },
        )]),
    };
    item.commitment(&chain.genesis, &chain.pin)?;
    Ok(item)
}

pub(super) fn check_wallet_payload(chain: &Chain, tx: &Transaction, delegated: bool) -> Call<()> {
    let outputs = if delegated { 0 } else { 1 };
    match &tx.payload {
        TransactionPayload::Transfer
            if !delegated
                && tx.tx_type == TransactionType::Transfer
                && tx.gas_limit.is_none()
                && tx.outputs.len() == 2
                && tx.outputs[1].address != tx.outputs[0].address
                && tx.outputs[1].address.is_pq_account() => {}
        TransactionPayload::File(file)
            if tx.tx_type == TransactionType::File
                && tx.gas_limit.is_none()
                && tx.outputs.len() == outputs
                && file.authorization.is_some() == delegated
                && file.storage == "helia"
                && file.filename.is_none()
                && file.mime_type.is_none()
                && file.size > 0
                && file.size <= chain.genesis.params.max_file_bytes =>
        {
            validate_cid(&file.cid)?;
        }
        TransactionPayload::Contract(payload)
            if tx.tx_type == TransactionType::Contract && tx.outputs.len() == outputs =>
        {
            check_contract(payload, tx.gas_limit, delegated)?;
        }
        _ => {
            return Err(RpcError::bad_request(
                "unsupported wallet transaction payload",
            ));
        }
    }
    Ok(())
}

pub(super) fn check_expiry(chain: &Chain, item: &SignedTx) -> Result<()> {
    if !item.tx.expiry_height.is_some_and(|height| {
        height > chain.shell.index
            && height
                <= chain
                    .shell
                    .index
                    .saturating_add(wallet_validity(&item.tx.payload))
    }) {
        return Err(NodeError::invalid(
            "expiry_height",
            "original wallet transaction is outside its admissible height window",
        ));
    }
    Ok(())
}

const MAX_CONTRACT_CODE: usize = 64 * 1024;
pub(super) const MAX_CONTRACT_ARGS: usize = 32 * 1024;
pub(super) const MESSAGE_OVERHEAD: usize = 128 * 1024;
pub(super) fn simulate_candidate_at(
    chain: &Chain,
    item: &SignedTx,
    wall_time: u64,
) -> Result<ExecutionReceipt> {
    check_expiry(chain, item)?;
    let height = chain
        .shell
        .index
        .checked_add(1)
        .ok_or_else(|| NodeError::consensus("height overflow"))?;
    let timestamp = wall_time.max(
        chain
            .shell
            .timestamp_ms
            .saturating_add(chain.genesis.params.block_interval_ms),
    );
    let draft = SignedBlock {
        height,
        timestamp,
        parent: chain.tip,
        producer: chain.shell.validator_address.clone(),
        succession: None,
        provisional: false,
        transactions: vec![item.clone()],
        state_root: [0; 48],
        signature: Vec::new(),
    };
    draft.id(&chain.genesis, &chain.pin)?;
    let (_, receipts) = chain.evaluate(&draft, &[0; 48])?;
    receipts
        .into_iter()
        .find(|receipt| receipt.tx_id == item.tx.id)
        .ok_or_else(|| NodeError::consensus("missing original candidate receipt"))
}
