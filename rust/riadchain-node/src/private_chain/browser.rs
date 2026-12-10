//! In-process ML-DSA-65 chain for disposable browser networks.

use super::record_encoding::{decode_record, encode_record};
use super::wallet::{
    MAX_CONTRACT_ARGS, MESSAGE_OVERHEAD, Operation, check_contract, check_method, check_pin,
    contract_call_args, decode_wallet_submission, make_draft, read_anchor, simulate_candidate_at,
    unsigned_contract, unsigned_operation,
};
use super::*;
use crate::contract_read::ContractReadSnapshot;
use crate::executor::derive_contract_deployment_address;
use crate::pb;
use crate::rpc_types::RpcError;
use crate::state::ContractValue;
use crate::wire_conversions::transaction_to_proto;
use prost::Message;
use serde_json::{Value, json};
use std::collections::VecDeque;

type Call<T> = std::result::Result<T, RpcError>;
const DEFAULT_MAX_IN_MEMORY_BLOCKS: usize = 256;
const DEFAULT_MAX_IN_MEMORY_HISTORY_BYTES: usize = 256 * 1024 * 1024;
const MAX_PENDING: usize = 64;
const MAX_BROWSER_FILE: usize = 25 * 1024 * 1024;
const MAX_GENESIS_BYTES: usize = 512 * 1024;
const MAX_BLOCK_JSON_BYTES: usize = 2 * 1024 * 1024;
const BLOCK_PROJECTION_RESERVE: usize = 128 * 1024;
const MAX_VIEW_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BrowserGenesis {
    chain_id: String,
    timestamp: u64,
    mode: NetworkMode,
    allocations: Vec<Allocation>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Allocation {
    public_key: String,
    amount: Amount,
}

struct Included {
    transaction: Value,
    response: pb::NetworkTransaction,
    receipt: ExecutionReceipt,
}

/// Native signed chain with bounded in-memory query data and a disposable producer.
pub struct BrowserChain {
    chain: Chain,
    signer: Option<SigningKey>,
    pending: Vec<SignedTx>,
    included: BTreeMap<TransactionId, Included>,
    recent_blocks: VecDeque<(usize, Vec<TransactionId>)>,
    history_bytes: usize,
}

impl BrowserChain {
    /// Create an ordinary native signed genesis with the supplied producer and accounts.
    pub fn create_genesis(spec: &str, producer_seed: &[u8]) -> Result<String> {
        if spec.len() > MAX_GENESIS_BYTES {
            return Err(consensus_error("browser genesis input exceeds its limit"));
        }
        let spec: BrowserGenesis = serde_json::from_str(spec)?;
        if spec.allocations.is_empty() || spec.allocations.len() > MAX_ACCOUNTS {
            return Err(consensus_error("invalid browser genesis allocation count"));
        }
        let signer = browser_signer(producer_seed)?;
        let producer = wallet_address(signer.public_key())?;
        let mut participants = BTreeMap::new();
        for allocation in spec.allocations {
            let key = hex::decode(allocation.public_key).map_err(signed_error)?;
            let address = wallet_address(&key)?;
            let initial_producer = producer == address;
            let entry = Participant {
                key,
                allocation: allocation.amount,
                initial_producer,
            };
            if participants.insert(address, entry).is_some() {
                return Err(consensus_error("duplicate browser genesis participant"));
            }
        }
        let defaults = match spec.mode {
            NetworkMode::Private => ProtocolParams::default(),
            NetworkMode::Regtest => ProtocolParams::regtest(),
        };
        let params = ProtocolParams {
            max_file_bytes: MAX_BROWSER_FILE as u64,
            file_min_peer_acks_for_mining: 0,
            ..defaults
        };
        let mut genesis = Genesis {
            suite: Suite::MlDsa65,
            chain_id: ChainId::parse(spec.chain_id)?,
            timestamp: spec.timestamp,
            params,
            participants,
            producer,
            machine: None,
            signature: Vec::new(),
        };
        genesis.signature = signer.sign(&genesis.id()?).map_err(signed_error)?;
        serde_json::to_string(&genesis).map_err(NodeError::from)
    }

    /// Open a verified signed genesis as a producer or read-only follower.
    pub fn open(genesis: &str, producer_seed: Option<&[u8]>) -> Result<Self> {
        if genesis.len() > MAX_GENESIS_BYTES {
            return Err(consensus_error("browser genesis exceeds its limit"));
        }
        let genesis: Genesis = serde_json::from_str(genesis)?;
        if genesis.params.file_min_peer_acks_for_mining != 0 || genesis.machine.is_some() {
            return Err(consensus_error(
                "browser nodes require a standalone genesis",
            ));
        }
        let pin = genesis.id()?;
        let chain = Chain::open(genesis, pin)?;
        let signer = producer_seed.map(browser_signer).transpose()?;
        if let Some(signer) = &signer
            && !chain.signer_authorized(&chain.genesis.producer, signer.public_key())?
        {
            return Err(signed_error(
                "browser producer does not match signed genesis",
            ));
        }
        Ok(Self {
            chain,
            signer,
            pending: Vec::new(),
            included: BTreeMap::new(),
            recent_blocks: VecDeque::new(),
            history_bytes: 0,
        })
    }

    /// Return the verified current commitment and demo status.
    pub fn snapshot(&self) -> Value {
        let chain = &self.chain;
        json!({
            "chainId": chain.genesis.chain_id,
            "height": chain.shell.index,
            "tipHash": hex::encode(chain.tip),
            "blockHash": hex::encode(chain.tip),
            "stateHash": hex::encode(chain.tree.root()),
            "timestampMs": chain.shell.timestamp_ms,
            "genesisHash": hex::encode(chain.pin),
            "validatorAddress": chain.shell.validator_address,
            "pendingTransactionCount": self.pending.len(),
            "pendingCount": self.pending.len(),
            "blockIntervalMs": chain.genesis.params.block_interval_ms,
            "networkMode": chain.genesis.params.network_mode,
            "protocolVersion": chain.shell.protocol_version,
            "mode": if self.signer.is_some() { "validator" } else { "replica" },
            "role": if self.signer.is_some() { "validator" } else { "replica" },
        })
    }

    /// Read the limits and cadence authenticated by the browser genesis.
    pub fn protocol_params(&self) -> &ProtocolParams {
        &self.chain.genesis.params
    }

    /// Read a known signed transaction projection and its exact original.
    pub fn transaction(&self, id: &str) -> Result<Value> {
        let id = TransactionId::parse(id)?;
        if let Some(entry) = self.included.get(&id) {
            return Ok(json!({
                "status": "confirmed", "block_index": entry.response.height,
                "block_hash": entry.response.block_hash, "transaction": entry.transaction,
            }));
        }
        if let Some(item) = self.pending.iter().find(|item| item.original_id() == id) {
            return Ok(
                json!({"status": "pending", "transaction": transaction_json(&self.chain, item)?}),
            );
        }
        Ok(Value::Null)
    }

    /// Read the native transaction execution receipt.
    pub fn receipt(&self, id: &str) -> Result<Value> {
        let id = TransactionId::parse(id)?;
        self.included.get(&id).map_or(Ok(Value::Null), |entry| {
            serde_json::to_value(&entry.receipt).map_err(NodeError::from)
        })
    }

    /// Bounded list of verified pending originals.
    pub fn pending(&self, offset: usize, limit: usize) -> Result<Value> {
        let items: Result<Vec<_>> = self
            .pending
            .iter()
            .skip(offset)
            .take(limit.min(MAX_PENDING))
            .map(|item| transaction_json(&self.chain, item))
            .collect();
        Ok(json!({"items": items?, "total": self.pending.len()}))
    }

    /// Hash bounded browser archive bytes with the native UnixFS codec.
    pub fn describe_file(bytes: &[u8]) -> Result<Value> {
        if bytes.len() > MAX_BROWSER_FILE {
            return Err(consensus_error("browser FILE exceeds its limit"));
        }
        let file = crate::unixfs::describe_bytes(bytes)?;
        Ok(json!({"cid": file.cid, "size": file.size}))
    }

    /// Produce a normal native block over originals with locally available FILEs.
    pub fn produce(&mut self, timestamp: u64, available_files: &str) -> Result<Value> {
        if available_files.len() > MAX_PENDING * 70 + 2 {
            return Err(consensus_error("FILE availability list exceeds its limit"));
        }
        let signer = self
            .signer
            .as_ref()
            .ok_or_else(|| signed_error("read-only browser node"))?;
        let available: BTreeSet<TransactionId> = serde_json::from_str(available_files)?;
        let transactions = self
            .pending
            .iter()
            .filter(|item| {
                item.tx
                    .expiry_height
                    .is_some_and(|height| height > self.chain.shell.index)
                    && (!matches!(item.tx.payload, TransactionPayload::File(_))
                        || available.contains(&item.original_id()))
            })
            .cloned()
            .collect();
        let block = self.chain.propose_block(
            timestamp,
            self.chain.shell.validator_address.clone(),
            transactions,
            signer,
            false,
            |_| Ok(()), // The browser archive has checked the supplied FILE IDs.
        )?;
        let projected = project_block(&self.chain, &block)?;
        let receipt = self.commit(block, &projected)?;
        Ok(json!({"block": projected, "receipt": receipt}))
    }

    /// Replay and authenticate the block together with its explorer projection.
    pub fn accept(&mut self, projected: &str) -> Result<Value> {
        if projected.len() > MAX_BLOCK_JSON_BYTES {
            return Err(consensus_error("browser block exceeds its limit"));
        }
        let projected: Value = serde_json::from_str(projected)?;
        let encoded = projected
            .pointer("/signedBlock/bytes")
            .and_then(Value::as_str)
            .ok_or_else(|| consensus_error("signed browser block required"))?;
        let bytes = hex::decode(encoded).map_err(consensus_error)?;
        let block: SignedBlock = decode_record(&bytes, MAX_BLOCK_JSON_BYTES / 2)?;
        if project_block(&self.chain, &block)? != projected {
            return Err(consensus_error(
                "browser block projection disagrees with its signed original",
            ));
        }
        self.commit(block, &projected)
    }

    fn commit(&mut self, block: SignedBlock, projected: &Value) -> Result<Value> {
        let (candidate, receipts) = self.chain.validate(&block)?;
        let receipt = json!({"block_index": block.height, "block_hash": hex::encode(candidate.tip), "receipts": receipts});
        let projected_bytes = serde_json::to_vec(projected)?.len();
        let bytes = projected_bytes.saturating_add(serde_json::to_vec(&receipt)?.len());
        if projected_bytes > MAX_BLOCK_JSON_BYTES || bytes > DEFAULT_MAX_IN_MEMORY_HISTORY_BYTES {
            return Err(consensus_error("browser block exceeds its memory limit"));
        }
        let originals = receipts.len() - block.transactions.len();
        let additions: Result<Vec<_>> = block
            .transactions
            .iter()
            .zip(&receipts[originals..])
            .enumerate()
            .map(|(index, (item, receipt))| {
                let id = item.original_id();
                let mut response = observation(&candidate, &id, "confirmed");
                response.height = Some(block.height);
                response.block_hash = Some(hex::encode(candidate.tip));
                response.success = Some(receipt.success);
                response.contract_address = if receipt.success {
                    contract_address(item)?
                } else {
                    None
                };
                response.gas_used = Some(receipt.gas_used);
                response.fee_charged = Some(receipt.fee_charged.to_string());
                response.gas_refund = Some(receipt.gas_refund.to_string());
                response.event_count = Some(receipt.events.len() as u32);
                response.block_transaction_index = Some(index as u32);
                let entry = Included {
                    transaction: transaction_json(&self.chain, item)?,
                    response,
                    receipt: receipt.clone(),
                };
                Ok((id, entry))
            })
            .collect();
        let additions = additions?;
        while self.recent_blocks.len() >= DEFAULT_MAX_IN_MEMORY_BLOCKS
            || self.history_bytes.saturating_add(bytes) > DEFAULT_MAX_IN_MEMORY_HISTORY_BYTES
        {
            let Some((stored_bytes, ids)) = self.recent_blocks.pop_front() else {
                return Err(consensus_error("browser receipt cache is inconsistent"));
            };
            self.history_bytes -= stored_bytes;
            for id in ids {
                self.included.remove(&id);
            }
        }
        let ids = additions.iter().map(|(id, _)| id.clone()).collect();
        self.recent_blocks.push_back((bytes, ids));
        self.included.extend(additions);
        self.pending.retain(|item| {
            item.tx
                .expiry_height
                .is_some_and(|height| height > block.height)
                && !self.included.contains_key(&item.original_id())
                && !block
                    .transactions
                    .iter()
                    .any(|included| overlaps_inputs(included, item))
        });
        self.chain = candidate;
        self.history_bytes += bytes;
        Ok(receipt)
    }

    /// Serve the native protobuf wallet methods needed by local applications.
    pub fn rpc(&mut self, method: &str, bytes: &[u8]) -> Call<Vec<u8>> {
        if bytes.len() > MESSAGE_OVERHEAD {
            return Err(RpcError::bad_request("browser RPC input exceeds its limit"));
        }
        macro_rules! call {
            ($name:ident) => {{ self.$name(parse(bytes)?)?.encode_to_vec() }};
        }
        Ok(match method {
            "GetStatus" => call!(status),
            "GetAccount" => call!(account),
            "PrepareTransfer" => call!(prepare_transfer),
            "PrepareFile" => call!(prepare_file),
            "PrepareContractDeploy" => call!(prepare_deploy),
            "PrepareContractCall" => call!(prepare_call),
            "Submit" => call!(submit),
            "GetTransaction" => call!(get_transaction),
            "SimulateTransaction" => call!(simulate),
            "CallContractView" => call!(contract_view),
            _ => return Err(RpcError::not_found("browser RPC method unavailable")),
        })
    }

    fn status(&self, _: pb::EmptyRequest) -> Call<pb::NetworkStatus> {
        let chain = &self.chain;
        Ok(pb::NetworkStatus {
            chain_id: chain.genesis.chain_id.to_string(),
            genesis_hash: hex::encode(chain.pin),
            height: chain.shell.index,
            tip_hash: hex::encode(chain.tip),
            state_root: hex::encode(chain.tree.root()),
            producer: chain.shell.validator_address.to_string(),
            provisional: chain.provisional,
            // Archive verification belongs to the browser's IndexedDB adapter.
            archive_verified: false,
            ready: self.signer.is_some(),
            daemon_version: env!("CARGO_PKG_VERSION").to_string(),
            minimum_stake: Some(chain.genesis.params.min_stake_satoshis.to_string()),
        })
    }

    fn account(&self, request: pb::NetworkAccountRequest) -> Call<pb::NetworkAccount> {
        let chain = &self.chain;
        let address = Address::parse_pq_account(request.address)?;
        let auth = chain.account_authority(&address);
        Ok(pb::NetworkAccount {
            address: address.to_string(),
            public_key: auth.map(|auth| auth.public_key.clone()).unwrap_or_default(),
            balance: chain.state.balance_of(&address)?.to_string(),
            genesis_hash: hex::encode(chain.pin),
            key_epoch: auth.map_or(0, |auth| auth.key_epoch),
            reward_balance: Some(chain.state.validator_reward_balance(&address)?.to_string()),
        })
    }

    fn producer(&self) -> Call<()> {
        if self.signer.is_some() {
            Ok(())
        } else {
            Err(RpcError::unavailable("read-only browser node"))
        }
    }

    fn prepare_operation(
        &self,
        pin: &str,
        sender: &str,
        operation: Operation,
    ) -> Call<pb::NetworkDraft> {
        self.producer()?;
        check_pin(&self.chain, pin)?;
        let (tx, input) =
            unsigned_operation(&self.chain, &Address::parse_pq_account(sender)?, &operation)?;
        make_draft(&self.chain, tx, input)
    }

    fn prepare_transfer(&self, request: pb::NetworkTransferRequest) -> Call<pb::NetworkDraft> {
        self.prepare_operation(
            &request.genesis_hash,
            &request.sender,
            Operation::Transfer {
                recipient: Address::parse_pq_account(request.recipient)?,
                amount: request.amount.parse()?,
            },
        )
    }

    fn prepare_file(&self, request: pb::NetworkFileRequest) -> Call<pb::NetworkDraft> {
        self.prepare_operation(
            &request.genesis_hash,
            &request.sender,
            Operation::Upload {
                cid: request.cid,
                size: request.size,
            },
        )
    }

    fn prepare_contract(
        &self,
        pin: &str,
        sender: &str,
        payload: ContractPayload,
        gas: u64,
    ) -> Call<pb::NetworkDraft> {
        self.producer()?;
        check_pin(&self.chain, pin)?;
        check_contract(&payload, Some(gas), false)?;
        let (tx, input) = unsigned_contract(
            &self.chain,
            &Address::parse_pq_account(sender)?,
            payload,
            gas,
        )?;
        make_draft(&self.chain, tx, input)
    }

    fn prepare_deploy(&self, request: pb::NetworkDeployContractRequest) -> Call<pb::NetworkDraft> {
        self.prepare_contract(
            &request.genesis_hash,
            &request.sender,
            ContractPayload::Deploy {
                code: request.code,
                salt: request.salt,
                upgrade_authority: request
                    .upgrade_authority
                    .map(Address::parse_pq_account)
                    .transpose()?,
            },
            request.gas_limit,
        )
    }

    fn prepare_call(&self, request: pb::NetworkCallContractRequest) -> Call<pb::NetworkDraft> {
        self.prepare_contract(
            &request.genesis_hash,
            &request.sender,
            ContractPayload::Call {
                contract_address: Address::parse_pq_contract(request.contract_address)?,
                method: request.method,
                data: contract_call_args(&request.args_json)?,
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: None,
            },
            request.gas_limit,
        )
    }

    fn get_transaction(&self, request: pb::GetTxByIdRequest) -> Call<pb::NetworkTransaction> {
        let id = TransactionId::parse(request.tx_id)?;
        Ok(self.observe(&id))
    }

    fn observe(&self, id: &TransactionId) -> pb::NetworkTransaction {
        self.included.get(id).map_or_else(
            || {
                observation(
                    &self.chain,
                    id,
                    if self.pending.iter().any(|item| item.original_id() == *id) {
                        "queued"
                    } else {
                        "unknown"
                    },
                )
            },
            |entry| entry.response.clone(),
        )
    }

    fn simulate(&self, request: pb::NetworkSimulationRequest) -> Call<pb::NetworkSimulation> {
        self.producer()?;
        let chain = &self.chain;
        if request
            .expected_block_hash
            .is_some_and(|hash| hash != hex::encode(chain.tip))
        {
            return Err(RpcError::bad_request("signed simulation tip changed"));
        }
        let item = decode_wallet_submission(
            chain,
            request
                .original
                .ok_or_else(|| RpcError::bad_request("signed original required"))?,
        )?;
        let receipt = simulate_candidate_at(chain, &item, chain.shell.timestamp_ms)?;
        Ok(pb::NetworkSimulation {
            id: item.original_id().to_string(),
            success: receipt.success,
            gas_used: receipt.gas_used,
            fee_charged: receipt.fee_charged.to_string(),
            gas_refund: receipt.gas_refund.to_string(),
            event_count: receipt.events.len() as u32,
            read_anchor: Some(read_anchor(chain)),
            max_fee: receipt
                .fee_charged
                .checked_add(receipt.gas_refund)?
                .to_string(),
        })
    }

    fn submit(&mut self, request: pb::NetworkSubmitRequest) -> Call<pb::NetworkTransaction> {
        let chain = &self.chain;
        let item = decode_wallet_submission(chain, request)?;
        let id = item.original_id();
        let existing = self.observe(&id);
        if existing.status != "unknown" {
            let stored = self.transaction(id.to_string().as_str())?;
            let candidate = transaction_json(chain, &item)?;
            if stored.get("transaction") == Some(&candidate) {
                return Ok(existing);
            }
            return Err(RpcError::bad_request(
                "different original for the same transaction id",
            ));
        }
        if self.pending.len() >= MAX_PENDING
            || self
                .pending
                .iter()
                .any(|other| overlaps_inputs(other, &item))
        {
            return Err(RpcError::bad_request(
                "browser inbox full or input already reserved",
            ));
        }
        let (bytes, gas) = self.pending.iter().chain(std::iter::once(&item)).try_fold(
            (0_usize, 0_u64),
            |(bytes, gas), item| -> Result<_> {
                let binary = encode_record(item, MAX_BLOCK_JSON_BYTES / 2)?.len();
                let projected = serde_json::to_vec(&transaction_json(chain, item)?)?.len();
                Ok((
                    bytes.saturating_add(binary * 2 + projected),
                    gas.saturating_add(item.tx.gas_limit.unwrap_or(0)),
                ))
            },
        )?;
        if bytes > MAX_BLOCK_JSON_BYTES - BLOCK_PROJECTION_RESERVE
            || gas > chain.genesis.params.gas_schedule.block_gas_limit
        {
            return Err(RpcError {
                status: 429,
                message: "browser inbox reached its block budget".into(),
            });
        }
        simulate_candidate_at(chain, &item, chain.shell.timestamp_ms)?;
        self.pending.push(item);
        Ok(self.observe(&id))
    }

    fn contract_view(
        &self,
        request: pb::NetworkCallViewRequest,
    ) -> Call<pb::NetworkCallViewResponse> {
        let chain = &self.chain;
        check_pin(chain, &request.genesis_hash)?;
        let address = Address::parse_pq_contract(request.contract_address)?;
        check_method(&request.method)?;
        if request.read_session_id.is_some() || request.args_json.len() > MAX_CONTRACT_ARGS {
            return Err(RpcError::bad_request(
                "unsupported browser view arguments or session",
            ));
        }
        let args = if request.args_json.is_empty() {
            ContractValue::Record(Default::default())
        } else {
            crate::wire::decode_contract_rpc_json(&request.args_json)?
        };
        if !matches!(args, ContractValue::Record(_)) {
            return Err(RpcError::bad_request(
                "contract view arguments must be a record",
            ));
        }
        let mut executor = TransactionExecutor::new(Witnesses::default());
        executor.bind_chain_context(chain.genesis.chain_id.clone(), engine_hash(&chain.pin)?);
        let vm = executor.vm(chain.genesis.params.vm_limits.clone(), RULES);
        let context = executor
            .chain_context()
            .cloned()
            .ok_or_else(|| RpcError::internal("missing view chain context"))?;
        let anchor = read_anchor(chain);
        let snapshot = ContractReadSnapshot::with_anchor(
            chain.state.contract_read_snapshot()?,
            vm,
            context,
            anchor.clone(),
        );
        let result = snapshot.execute_view(&address, &request.method, &args)?;
        let bytes = result
            .return_value
            .as_ref()
            .map(crate::wire::encode_contract_rpc_json)
            .transpose()?
            .unwrap_or_else(|| b"null".to_vec());
        if bytes.len() > MAX_VIEW_BYTES {
            return Err(RpcError::bad_request(
                "contract view response exceeds 256 KiB",
            ));
        }
        Ok(pb::NetworkCallViewResponse {
            return_value_json: bytes,
            read_anchor: Some(anchor),
        })
    }
}

fn browser_signer(seed: &[u8]) -> Result<SigningKey> {
    let seed = seed
        .try_into()
        .map_err(|_| signed_error("expected a 32-byte producer seed"))?;
    SigningKey::from_seed(Suite::MlDsa65, seed).map_err(signed_error)
}

fn parse<T: Message + Default>(bytes: &[u8]) -> Call<T> {
    T::decode(bytes).map_err(|_| RpcError::bad_request("invalid browser protobuf request"))
}

fn overlaps_inputs(left: &SignedTx, right: &SignedTx) -> bool {
    left.tx.inputs.iter().any(|first| {
        right
            .tx
            .inputs
            .iter()
            .any(|second| first.tx_id == second.tx_id && first.output_index == second.output_index)
    })
}

fn observation(chain: &Chain, id: &TransactionId, status: &str) -> pb::NetworkTransaction {
    pb::NetworkTransaction {
        id: id.to_string(),
        status: status.to_string(),
        genesis_hash: hex::encode(chain.pin),
        ..Default::default()
    }
}

fn contract_address(item: &SignedTx) -> Result<Option<String>> {
    match &item.tx.payload {
        TransactionPayload::Contract(ContractPayload::Deploy {
            code,
            salt,
            upgrade_authority,
        }) => {
            let owner = item
                .tx
                .single_signer()
                .ok_or_else(|| consensus_error("missing deployment owner"))?;
            Ok(Some(
                derive_contract_deployment_address(owner, code, salt, upgrade_authority.is_some())?
                    .to_string(),
            ))
        }
        TransactionPayload::Contract(ContractPayload::Call {
            contract_address, ..
        }) => Ok(Some(contract_address.to_string())),
        _ => Ok(None),
    }
}

fn transaction_json(chain: &Chain, item: &SignedTx) -> Result<Value> {
    let mut projection = serde_json::to_value(&item.tx)?;
    projection["id"] = json!(item.original_id());
    if let Some((signer, witness)) = item.witnesses.iter().next()
        && item.witnesses.len() == 1
    {
        let artifact = pb::NetworkSubmitRequest {
            genesis_hash: hex::encode(chain.pin),
            transaction: Some(transaction_to_proto(&item.tx)),
            signer_public_key: witness.public_key.clone(),
            signature: witness.signature.clone(),
            key_epoch: witness.key_epoch,
            delegated_signer: item
                .tx
                .capability_authorization()
                .map(|_| signer.to_string()),
            retired_upload_id: item.retire.as_ref().map(ToString::to_string),
        };
        projection["signed_artifact"] = json!(hex::encode(artifact.encode_to_vec()));
    }
    Ok(projection)
}

fn project_block(chain: &Chain, block: &SignedBlock) -> Result<Value> {
    let hash = block.id(&chain.genesis, &chain.pin)?;
    let mut transactions = Vec::with_capacity(block.transactions.len());
    for item in &block.transactions {
        transactions.push(transaction_json(chain, item)?);
    }
    Ok(json!({
        "index": block.height, "hash": hex::encode(hash), "previous_hash": hex::encode(block.parent),
        "timestamp_ms": block.timestamp, "state_hash": hex::encode(block.state_root),
        "chain_id": chain.genesis.chain_id, "protocol_version": RULES.version(),
        "validator_address": block.producer, "transactions": transactions,
        "signedBlock": { "bytes": hex::encode(encode_record(block, MAX_BLOCK_JSON_BYTES / 2)?), "signature": block.signature },
    }))
}
