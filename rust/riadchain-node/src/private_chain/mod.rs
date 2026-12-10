//! Private succession with ML-DSA-65 signatures and durable signed history.

#[cfg(not(target_arch = "wasm32"))]
mod account_history;
mod authority;
#[cfg(not(target_arch = "wasm32"))]
mod backup;
#[cfg(target_arch = "wasm32")]
pub mod browser;
#[cfg(not(target_arch = "wasm32"))]
mod checkpoint;
#[cfg(not(target_arch = "wasm32"))]
mod daemon;
#[cfg(not(target_arch = "wasm32"))]
mod file_archive;
#[cfg(not(target_arch = "wasm32"))]
mod file_peer;
mod files;
#[cfg(not(target_arch = "wasm32"))]
mod history;
#[cfg(not(target_arch = "wasm32"))]
mod inbox;
#[cfg(not(target_arch = "wasm32"))]
mod network;
#[cfg(not(target_arch = "wasm32"))]
mod peer;
/// Wallet-signed genesis and restricted credentials for single-node setup.
#[cfg(not(target_arch = "wasm32"))]
pub mod phone_setup;
#[cfg(not(target_arch = "wasm32"))]
mod recent_events;
#[cfg(not(target_arch = "wasm32"))]
mod recent_receipts;
mod record_encoding;
#[cfg(not(target_arch = "wasm32"))]
mod rpc;
#[cfg(not(target_arch = "wasm32"))]
mod service;
/// ML-DSA provider and focused signature benchmark.
pub mod signatures;
mod state_tree;
mod wallet;

use self::authority::{
    AUTHORITY_NAMESPACE, AccountAuthority, OPERATIONAL_KEY_NAMESPACE, TxWitness,
    operational_signer_change, rotation, stable_account_id,
};
#[cfg(not(target_arch = "wasm32"))]
use self::file_archive::FileArchive;
use self::files::FileLedger;
use self::signatures::{SigningKey, Suite};
use self::state_tree::StateTree;
#[cfg(not(target_arch = "wasm32"))]
use self::state_tree::rebuild_root;
use crate::block::{Block, SuccessionProof};
use crate::canonical::{calculate_transaction_id, encode_transaction_for_id};
use crate::consensus;
use crate::executor::{ExecutionReceipt, SignatureVerifier, TransactionExecutor};
use crate::protocol::{NetworkMode, ProtocolParams};
use crate::protocol_version::ProtocolRules;
use crate::state::ChainState;
use crate::state::pq_rows::{pq_protocol_params_bytes, pq_row_updates};
use crate::transaction::{
    ContractAuthorityUpdate, ContractPayload, Transaction, TransactionPayload, TransactionType,
    TxInput, TxOutput,
};
use crate::transition::{StateEffect, StateTransition};
use crate::types::{Address, Amount, BlockHash, ChainId, TransactionId};
use crate::{NodeError, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

type Hash = [u8; 48];
type AccountId = [u8; 32];
type Rows = BTreeMap<(Vec<u8>, Vec<u8>), Vec<u8>>;
const RULES: ProtocolRules = ProtocolRules::V3;
const FILE_NAMESPACE: &[u8] = b"pq-file-reference-v1";
const MAX_ACCOUNTS: usize = 64;
const MAX_WITNESSES: usize = 32;
const HOSTED_FILE_PEER_ACKS: u64 = 1;

mod hash_serde {
    use super::{Deserialize, Hash};
    use serde::{Deserializer, Serializer, de::Error};

    pub(super) fn serialize<S: Serializer>(hash: &Hash, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(hash))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Hash, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        let mut hash = [0; 48];
        hex::decode_to_slice(&encoded, &mut hash).map_err(D::Error::custom)?;
        Ok(hash)
    }
}

fn consensus_error(error: impl std::fmt::Display) -> NodeError {
    NodeError::consensus(error.to_string())
}

fn signed_error(error: impl std::fmt::Display) -> NodeError {
    NodeError::Signature(error.to_string())
}

// Length prefix each part, including the role-specific domain.
fn digest(domain: &[u8], parts: &[&[u8]]) -> Hash {
    let mut hash = Sha384::new();
    for part in std::iter::once(domain).chain(parts.iter().copied()) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

fn account_id(suite: Suite, key: &[u8]) -> AccountId {
    digest(b"riad-pq/account/v1", &[&[suite.id()], key])[..32]
        .try_into()
        .expect("fixed digest slice")
}

pub(in crate::private_chain) fn wallet_address(key: &[u8]) -> Result<Address> {
    if key.len() != Suite::MlDsa65.public_key_len() {
        return Err(signed_error("expected a raw ML-DSA-65 public key"));
    }
    crate::types::pq_account_address(key)
}

fn engine_hash(hash: &Hash) -> Result<BlockHash> {
    BlockHash::parse(hex::encode(&hash[..32]))
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Participant {
    key: Vec<u8>,
    allocation: Amount,
    initial_producer: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Genesis {
    suite: Suite,
    chain_id: ChainId,
    timestamp: u64,
    params: ProtocolParams,
    participants: BTreeMap<Address, Participant>,
    producer: Address,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    machine: Option<GenesisMachine>,
    signature: Vec<u8>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GenesisMachine {
    operational_public_key: Vec<u8>,
    peer_public_key: Vec<u8>,
    backup_peer_public_key: Vec<u8>,
}

impl Genesis {
    fn id(&self) -> Result<Hash> {
        self.params.validate()?;
        if self.suite != Suite::MlDsa65
            || (self.params.network_mode == NetworkMode::Regtest
                && self.params.file_min_peer_acks_for_mining != 0)
            || self.participants.is_empty()
            || self.participants.len() > MAX_ACCOUNTS
            || !self.participants.contains_key(&self.producer)
        {
            return Err(consensus_error("invalid private network genesis"));
        }
        let minimum_acks = self.params.file_min_peer_acks_for_mining;
        if minimum_acks != 0
            && (minimum_acks != HOSTED_FILE_PEER_ACKS
                || self.machine.is_some()
                || self
                    .participants
                    .values()
                    .filter(|entry| entry.initial_producer)
                    .count()
                    != 2)
        {
            return Err(consensus_error(
                "FILE peer acknowledgements require a two-machine hosted genesis and minimum one",
            ));
        }
        let mut identities = BTreeSet::new();
        let mut registry = Vec::new();
        for (alias, entry) in &self.participants {
            if alias.is_contract()
                || entry.key.len() != self.suite.public_key_len()
                || wallet_address(&entry.key)? != *alias
                || !identities.insert(account_id(self.suite, &entry.key))
            {
                return Err(consensus_error("invalid or duplicate genesis participant"));
            }
            registry.extend_from_slice(alias.as_str().as_bytes());
            registry.extend_from_slice(&entry.allocation.as_u128().to_be_bytes());
            registry.push(u8::from(entry.initial_producer));
            registry.extend_from_slice(&entry.key);
        }
        let producer = &self.participants[&self.producer];
        if !producer.initial_producer || producer.allocation < self.params.min_stake_satoshis {
            return Err(consensus_error(
                "genesis producer is not authorized and funded",
            ));
        }
        let suite = [self.suite.id()];
        let protocol = RULES.version().to_be_bytes();
        let timestamp = self.timestamp.to_be_bytes();
        let params = pq_protocol_params_bytes(&self.params)?;
        let mut parts = vec![
            suite.as_slice(),
            &protocol,
            self.chain_id.as_str().as_bytes(),
            &timestamp,
            &params,
            self.producer.as_str().as_bytes(),
            &registry,
        ];
        let Some(machine) = &self.machine else {
            return Ok(digest(b"riad-pq/genesis/v2", &parts));
        };
        for key in [
            &machine.operational_public_key,
            &machine.peer_public_key,
            &machine.backup_peer_public_key,
        ] {
            if key.len() != self.suite.public_key_len()
                || !identities.insert(account_id(self.suite, key))
                || self.participants.contains_key(&wallet_address(key)?)
            {
                return Err(consensus_error("invalid or duplicate genesis machine key"));
            }
            parts.push(key);
        }
        Ok(digest(b"riad-pq/genesis/v3", &parts))
    }

    fn key(&self, alias: &Address) -> Result<&[u8]> {
        self.participants
            .get(alias)
            .map(|entry| entry.key.as_slice())
            .ok_or_else(|| signed_error("signer not registered in genesis"))
    }

    fn verify(&self, pinned: &Hash) -> Result<()> {
        if &self.id()? != pinned {
            return Err(signed_error("genesis does not match the trusted pin"));
        }
        self.suite
            .verify(self.key(&self.producer)?, pinned, &self.signature)
            .map_err(signed_error)
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedTx {
    tx: Transaction,
    // Retirement is a separate, signed FILE action that settles a native fee.
    retire: Option<TransactionId>,
    witnesses: BTreeMap<Address, TxWitness>,
}

impl SignedTx {
    fn original_id(&self) -> TransactionId {
        let Some(upload) = &self.retire else {
            return self.tx.id.clone();
        };
        let hash = digest(
            b"riad-pq/file-retirement-id/v1",
            &[self.tx.id.as_bytes(), upload.as_bytes()],
        );
        TransactionId::from_bytes(hash[..32].try_into().expect("fixed digest prefix"))
    }

    fn message(&self, genesis: &Hash) -> Result<Hash> {
        let retirement = self
            .retire
            .as_ref()
            .map(|id| id.as_bytes().as_slice())
            .unwrap_or_default();
        Ok(digest(
            b"riad-pq/transaction/v1",
            &[genesis, &encode_transaction_for_id(&self.tx)?, retirement],
        ))
    }

    fn witness_message(&self, genesis: &Hash, signer: &Address, key_epoch: u64) -> Result<Hash> {
        let original = self.message(genesis)?;
        Ok(digest(
            b"riad-pq/witness-authority/v1",
            &[
                &original,
                signer.as_str().as_bytes(),
                &key_epoch.to_be_bytes(),
            ],
        ))
    }

    fn verified_witnesses(&self, chain: &Chain) -> Result<BTreeSet<Address>> {
        self.commitment(&chain.genesis, &chain.pin)?;
        let payload_addresses_valid = match &self.tx.payload {
            TransactionPayload::Contract(ContractPayload::Deploy {
                upgrade_authority, ..
            }) => upgrade_authority
                .as_ref()
                .is_none_or(Address::is_pq_account),
            TransactionPayload::Contract(ContractPayload::Upgrade {
                contract_address,
                new_authority,
                ..
            }) => {
                contract_address.is_pq_contract()
                    && match new_authority {
                        ContractAuthorityUpdate::Set(authority) => authority.is_pq_account(),
                        _ => true,
                    }
            }
            TransactionPayload::Contract(
                ContractPayload::Call {
                    contract_address, ..
                }
                | ContractPayload::ScheduleCall {
                    contract_address, ..
                },
            ) => contract_address.is_pq_contract(),
            TransactionPayload::Contract(ContractPayload::GrantCapability {
                delegate,
                contract_address,
                ..
            }) => delegate.is_pq_account() && contract_address.is_pq_contract(),
            _ => true,
        };
        if !payload_addresses_valid
            || self
                .tx
                .inputs
                .iter()
                .any(|input| !input.address.is_pq_account())
            || self.tx.outputs.iter().any(|output| !output.address.is_pq())
        {
            return Err(signed_error(
                "post-quantum transaction contains an address from a different protocol family",
            ));
        }
        let required = if let Some(auth) = self.tx.capability_authorization() {
            let grant = chain
                .state
                .device_capabilities()
                .get(&auth.capability_id)?
                .ok_or_else(|| signed_error("unknown post-quantum device capability"))?;
            BTreeSet::from([grant.delegate])
        } else {
            self.tx
                .inputs
                .iter()
                .map(|input| input.address.clone())
                .collect()
        };
        if self.witnesses.keys().ne(required.iter()) {
            return Err(signed_error(
                "post-quantum witnesses do not match the required signers",
            ));
        }
        for (signer, witness) in &self.witnesses {
            chain.verify_account_witness(signer, witness)?;
            let message = self.witness_message(&chain.pin, signer, witness.key_epoch)?;
            chain
                .genesis
                .suite
                .verify(&witness.public_key, &message, &witness.signature)
                .map_err(signed_error)?;
        }
        if let Some((owner, epoch, new_key)) = rotation(&self.tx)? {
            let witness = &self.witnesses[owner];
            if epoch != witness.key_epoch || epoch == u64::MAX || new_key == witness.public_key {
                return Err(signed_error(
                    "invalid account rotation at the current authority epoch",
                ));
            }
        }
        operational_signer_change(chain, &self.tx)?;
        Ok(required)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn sign_owner(mut self, chain: &Chain, owner: &Address, signer: &SigningKey) -> Result<Self> {
        let key_epoch = chain
            .account_authority(owner)
            .map_or(0, |auth| auth.key_epoch);
        let signature = signer
            .sign(&self.witness_message(&chain.pin, owner, key_epoch)?)
            .map_err(signed_error)?;
        self.witnesses.insert(
            owner.clone(),
            TxWitness {
                key_epoch,
                public_key: signer.public_key().to_vec(),
                signature,
            },
        );
        Ok(self)
    }

    fn commitment(&self, genesis: &Genesis, pin: &Hash) -> Result<(Hash, usize)> {
        if self.tx.tx_type == TransactionType::Coinbase
            || self
                .tx
                .inputs
                .iter()
                .any(|input| !input.signature.is_empty())
            || self
                .tx
                .capability_authorization()
                .is_some_and(|auth| !auth.signature.is_empty())
            || self.witnesses.is_empty()
            || self.witnesses.len() > MAX_WITNESSES
            || (self.retire.is_some()
                && (self.tx.payload != TransactionPayload::Transfer
                    || self.tx.single_signer().is_none()))
        {
            return Err(consensus_error("invalid transaction envelope"));
        }
        if self.tx.id.to_string() != calculate_transaction_id(&self.tx)? {
            return Err(consensus_error("transaction ID mismatch"));
        }
        let body_size = encode_transaction_for_id(&self.tx)?.len();
        let bytes = body_size
            + self.witnesses.len()
                * (32 + 8 + genesis.suite.public_key_len() + genesis.suite.signature_len())
            + self.retire.as_ref().map_or(0, |_| 32);
        if bytes as u64 > genesis.params.max_tx_bytes {
            return Err(consensus_error("transaction byte limit exceeded"));
        }
        let message = self.message(pin)?;
        let mut witnesses = Vec::with_capacity(bytes - body_size);
        for (alias, witness) in &self.witnesses {
            if !alias.is_pq_account()
                || witness.public_key.len() != genesis.suite.public_key_len()
                || witness.signature.len() != genesis.suite.signature_len()
            {
                return Err(signed_error("invalid post-quantum witness encoding"));
            }
            witnesses.extend_from_slice(&stable_account_id(alias)?);
            witnesses.extend_from_slice(&witness.key_epoch.to_be_bytes());
            witnesses.extend_from_slice(&witness.public_key);
            witnesses.extend_from_slice(&witness.signature);
        }
        Ok((
            digest(b"riad-pq/witnessed-transaction/v2", &[&message, &witnesses]),
            bytes,
        ))
    }
}

// Verify each key at most once per transaction even when it owns many inputs.
#[derive(Clone, Default)]
struct Witnesses(Arc<BTreeMap<TransactionId, BTreeSet<Address>>>);

impl Witnesses {
    fn require(&self, tx: &Transaction, address: &Address) -> Result<()> {
        if self
            .0
            .get(&tx.id)
            .is_some_and(|signers| signers.contains(address))
        {
            Ok(())
        } else {
            Err(signed_error("missing authorized transaction witness"))
        }
    }
}

impl SignatureVerifier for Witnesses {
    fn verify_transaction_input(&self, tx: &Transaction, index: usize, _: &[u8]) -> Result<()> {
        self.require(tx, &tx.inputs[index].address)
    }

    fn verify_transaction_input_as(
        &self,
        tx: &Transaction,
        _: usize,
        _: &[u8],
        expected: &Address,
    ) -> Result<()> {
        self.require(tx, expected)
    }

    fn verify_capability_signature(
        &self,
        tx: &Transaction,
        _: &[u8],
        expected: &Address,
    ) -> Result<()> {
        self.require(tx, expected)
    }

    fn supports_pq_account_authority(&self) -> bool {
        true
    }

    fn verify_block(&self, _: &Block, _: &[u8]) -> Result<()> {
        Err(signed_error(
            "private network must authenticate its signed block envelope",
        ))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedBlock {
    height: u64,
    timestamp: u64,
    #[serde(with = "hash_serde")]
    parent: Hash,
    producer: Address,
    succession: Option<SuccessionProof>,
    provisional: bool,
    transactions: Vec<SignedTx>,
    #[serde(with = "hash_serde")]
    state_root: Hash,
    signature: Vec<u8>,
}

impl SignedBlock {
    fn id(&self, genesis: &Genesis, pin: &Hash) -> Result<Hash> {
        if self.transactions.len() as u64 >= genesis.params.max_transactions_per_block {
            return Err(consensus_error("block transaction limit exceeded"));
        }
        let mut txs = Vec::new();
        let mut size = 512 + genesis.suite.signature_len();
        for transaction in &self.transactions {
            let (hash, bytes) = transaction.commitment(genesis, pin)?;
            size += bytes;
            if size as u64 > genesis.params.max_block_bytes {
                return Err(consensus_error("block byte limit exceeded"));
            }
            txs.extend_from_slice(&hash);
        }
        let mut proof = Vec::new();
        if let Some(entry) = &self.succession {
            proof.extend_from_slice(entry.tx_id.as_bytes());
            proof.extend_from_slice(&entry.output_index.to_be_bytes());
            proof.extend_from_slice(&entry.amount.as_u128().to_be_bytes());
        }
        Ok(digest(
            b"riad-pq/block/v3",
            &[
                pin,
                &self.height.to_be_bytes(),
                &self.timestamp.to_be_bytes(),
                &self.parent,
                &stable_account_id(&self.producer)?,
                &proof,
                &[u8::from(self.provisional)],
                &txs,
                &self.state_root,
            ],
        ))
    }
}

#[derive(Clone)]
struct Chain {
    genesis: Genesis,
    pin: Hash,
    tip: Hash,
    shell: Block,
    state: ChainState,
    tree: StateTree,
    files: FileLedger,
    authorities: Arc<BTreeMap<Address, AccountAuthority>>,
    operational_keys: Arc<BTreeMap<Address, Vec<u8>>>,
    provisional: bool,
}

fn engine_tx(mut tx: Transaction) -> Result<Transaction> {
    tx.id = TransactionId::parse(calculate_transaction_id(&tx)?)?;
    Ok(tx)
}

fn coinbase(genesis: &Genesis, timestamp: u64, outputs: Vec<TxOutput>) -> Result<Transaction> {
    engine_tx(Transaction {
        id: TransactionId::parse("0".repeat(64))?,
        chain_id: genesis.chain_id.clone(),
        tx_type: TransactionType::Coinbase,
        inputs: Vec::new(),
        outputs,
        payload: TransactionPayload::Coinbase,
        timestamp_ms: timestamp,
        expiry_height: None,
        gas_limit: None,
    })
}

fn initial_rows(
    state: &ChainState,
    authorities: &BTreeMap<Address, AccountAuthority>,
    operational_keys: &BTreeMap<Address, Vec<u8>>,
    pin: &Hash,
) -> Result<Rows> {
    let mut rows = state.pq_rows()?;
    rows.insert((b"pq-genesis-v1".to_vec(), Vec::new()), pin.to_vec());
    for (alias, auth) in authorities {
        rows.insert(
            (
                AUTHORITY_NAMESPACE.to_vec(),
                alias.as_str().as_bytes().to_vec(),
            ),
            auth.encoded(),
        );
    }
    for (owner, key) in operational_keys {
        rows.insert(
            (
                OPERATIONAL_KEY_NAMESPACE.to_vec(),
                owner.as_str().as_bytes().to_vec(),
            ),
            key.clone(),
        );
    }
    Ok(rows)
}

impl Chain {
    fn open(genesis: Genesis, pin: Hash) -> Result<Self> {
        genesis.verify(&pin)?;
        let tx = coinbase(
            &genesis,
            genesis.timestamp,
            genesis
                .participants
                .iter()
                .filter(|(_, entry)| !entry.allocation.is_zero())
                .map(|(alias, entry)| TxOutput {
                    address: alias.clone(),
                    amount_satoshis: entry.allocation,
                })
                .collect(),
        )?;
        let mut state = ChainState::new_private_chain(genesis.params.clone())?;
        state.initialize_genesis(&tx.id, &tx.outputs)?;
        StateTransition::default().apply(
            &mut state,
            StateEffect::ActiveProtocolVersion {
                before: crate::protocol_version::INITIAL_PROTOCOL_VERSION,
                after: RULES.version(),
            },
        )?;
        let mut operational_keys = BTreeMap::new();
        if let Some(machine) = &genesis.machine {
            StateTransition::default().apply(
                &mut state,
                StateEffect::ProductionSigner {
                    owner: genesis.producer.clone(),
                    before: None,
                    after: Some(wallet_address(&machine.operational_public_key)?),
                },
            )?;
            operational_keys.insert(
                genesis.producer.clone(),
                machine.operational_public_key.clone(),
            );
        }
        let authorities: BTreeMap<_, _> = genesis
            .participants
            .iter()
            .map(|(address, participant)| {
                (
                    address.clone(),
                    AccountAuthority {
                        public_key: participant.key.clone(),
                        key_epoch: 0,
                    },
                )
            })
            .collect();
        let mut tree = StateTree::new();
        for ((ns, key), value) in initial_rows(&state, &authorities, &operational_keys, &pin)? {
            tree.update(&ns, &key, Some(&value))
                .map_err(consensus_error)?;
        }
        let shell = Self::shell(
            &genesis,
            0,
            genesis.timestamp,
            &pin,
            &[0; 48],
            genesis.producer.clone(),
            None,
            vec![tx],
        )?;
        Ok(Self {
            genesis,
            pin,
            tip: pin,
            shell,
            state,
            tree,
            files: FileLedger::default(),
            authorities: Arc::new(authorities),
            operational_keys: Arc::new(operational_keys),
            provisional: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn shell(
        genesis: &Genesis,
        height: u64,
        timestamp: u64,
        id: &Hash,
        parent: &Hash,
        producer: Address,
        succession: Option<SuccessionProof>,
        transactions: Vec<Transaction>,
    ) -> Result<Block> {
        Ok(Block {
            index: height,
            protocol_version: RULES.version(),
            chain_id: genesis.chain_id.clone(),
            timestamp_ms: timestamp,
            previous_hash: engine_hash(parent)?,
            hash: engine_hash(id)?,
            // The old shell supplies context for the executor only.
            state_hash: engine_hash(&[0; 48])?,
            validator_address: producer,
            validator_public_key: None,
            validator_signature: String::new(),
            file_availability: Vec::new(),
            is_succession: succession.is_some(),
            succession_proof: succession,
            transactions,
        })
    }

    fn evaluate(&self, block: &SignedBlock, id: &Hash) -> Result<(Self, Vec<ExecutionReceipt>)> {
        if block.parent != self.tip || self.shell.index.checked_add(1) != Some(block.height) {
            return Err(consensus_error("block does not extend the current tip"));
        }
        if block.provisional && !self.provisional && block.succession.is_none() {
            return Err(consensus_error(
                "a provisional branch must start with succession",
            ));
        }
        if self.provisional && !block.provisional && block.succession.is_some() {
            return Err(consensus_error(
                "only an ordinary block may end provisional production",
            ));
        }
        let mut verified = BTreeMap::new();
        let mut rotates = BTreeSet::new();
        for transaction in &block.transactions {
            let signers = transaction.verified_witnesses(self)?;
            if let Some((owner, _, _)) = rotation(&transaction.tx)?
                && !rotates.insert(owner.clone())
            {
                return Err(signed_error("duplicate account rotation in block"));
            }
            if verified
                .insert(transaction.tx.id.clone(), signers)
                .is_some()
            {
                return Err(consensus_error("duplicate transaction"));
            }
        }
        let shell = Self::shell(
            &self.genesis,
            block.height,
            block.timestamp,
            id,
            &block.parent,
            block.producer.clone(),
            block.succession.clone(),
            std::iter::once(coinbase(&self.genesis, block.timestamp, Vec::new())?)
                .chain(block.transactions.iter().map(|item| item.tx.clone()))
                .collect(),
        )?;
        let mut state = self.state.clone();
        let mut executor = TransactionExecutor::new(Witnesses(Arc::new(verified)));
        executor.bind_chain_context(self.genesis.chain_id.clone(), engine_hash(&self.pin)?);
        let (journal, receipts, owners) = executor.pq_execute_block(
            &mut state,
            &self.shell,
            &shell,
            block.provisional,
            &|address| self.production_allowed(address),
        )?;
        let mut tree = self.tree.clone();
        for ((ns, key), value) in pq_row_updates(journal.pq_effects())? {
            tree.update(&ns, &key, value.as_deref())
                .map_err(consensus_error)?;
        }
        // All witnesses authorize against pre-block state. Successful changes
        // take effect together for the following block, after ordinary settlement.
        let mut authorities = Arc::clone(&self.authorities);
        let mut operational_keys = Arc::clone(&self.operational_keys);
        let mut changes = BTreeMap::new();
        let ordinary_receipts = &receipts[receipts.len() - block.transactions.len()..];
        for (item, receipt) in block.transactions.iter().zip(ordinary_receipts) {
            if !receipt.success {
                continue;
            }
            for (account, witness) in &item.witnesses {
                if !self.authorities.contains_key(account) {
                    changes
                        .entry(account.clone())
                        .or_insert_with(|| AccountAuthority {
                            public_key: witness.public_key.clone(),
                            key_epoch: 0,
                        });
                }
            }
            if let Some(change) = operational_signer_change(self, &item.tx)? {
                tree.update(
                    OPERATIONAL_KEY_NAMESPACE,
                    change.owner.as_str().as_bytes(),
                    change.key.as_deref(),
                )
                .map_err(consensus_error)?;
                let keys = Arc::make_mut(&mut operational_keys);
                match change.key {
                    Some(key) => keys.insert(change.owner.clone(), key),
                    None => keys.remove(change.owner),
                };
            }
        }
        for (item, receipt) in block.transactions.iter().zip(ordinary_receipts) {
            if receipt.success
                && let Some((account, epoch, public_key)) = rotation(&item.tx)?
            {
                changes.insert(
                    account.clone(),
                    AccountAuthority {
                        public_key,
                        key_epoch: epoch + 1,
                    },
                );
            }
        }
        for (account, auth) in changes {
            tree.update(
                AUTHORITY_NAMESPACE,
                account.as_str().as_bytes(),
                Some(&auth.encoded()),
            )
            .map_err(consensus_error)?;
            Arc::make_mut(&mut authorities).insert(account, auth);
        }
        let mut files = self.files.clone();
        for (item, owner) in block.transactions.iter().zip(owners) {
            if let (TransactionPayload::File(file), Some(owner)) = (&item.tx.payload, owner) {
                let id = item.tx.id.as_bytes();
                files
                    .upload(id, &stable_account_id(&owner)?, &file.cid, file.size)
                    .map_err(consensus_error)?;
            }
            if let Some(target) = &item.retire {
                let id = target.as_bytes();
                let owner = item
                    .tx
                    .single_signer()
                    .ok_or_else(|| signed_error("missing retirement owner"))?;
                files
                    .retire(id, &stable_account_id(owner)?)
                    .map_err(consensus_error)?;
            }
        }
        // Both domains retain historical upload records, so row changes are upserts.
        let old: BTreeMap<_, _> = self.files.records().collect();
        for (key, value) in files.records() {
            if old.get(&key) != Some(&value) {
                tree.update(FILE_NAMESPACE, &key, Some(&value))
                    .map_err(consensus_error)?;
            }
        }
        Ok((
            Self {
                genesis: self.genesis.clone(),
                pin: self.pin,
                tip: *id,
                shell,
                state,
                tree,
                files,
                authorities,
                operational_keys,
                provisional: block.provisional,
            },
            receipts,
        ))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn propose(
        &self,
        timestamp: u64,
        producer: Address,
        transactions: Vec<SignedTx>,
        archive: &FileArchive,
        signer: &SigningKey,
    ) -> Result<SignedBlock> {
        self.propose_block(timestamp, producer, transactions, signer, false, |file| {
            archive
                .open_candidate_file(&file.cid, file.size)
                .map(|_| ())
                .map_err(NodeError::Storage)
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn is_provisional(&self) -> bool {
        self.provisional
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn propose_provisional(
        &self,
        timestamp: u64,
        producer: Address,
        _archive: &FileArchive,
        signer: &SigningKey,
    ) -> Result<SignedBlock> {
        self.propose_block(timestamp, producer, Vec::new(), signer, true, |_| Ok(()))
    }

    fn propose_block(
        &self,
        timestamp: u64,
        producer: Address,
        transactions: Vec<SignedTx>,
        signer: &SigningKey,
        provisional: bool,
        check_file: impl Fn(&crate::transaction::FilePayload) -> Result<()>,
    ) -> Result<SignedBlock> {
        if !self.signer_authorized(&producer, signer.public_key())? {
            return Err(signed_error(
                "local signer is not authorized for this producer",
            ));
        }
        let succession = if producer != self.shell.validator_address {
            let stake = consensus::selected_successor_with_authority(
                &self.state,
                &self.shell.validator_address,
                self.genesis.params.min_stake_satoshis,
                self.shell.timestamp_ms,
                timestamp,
                self.genesis.params.succession_timeout_ms,
                &|address| self.production_allowed(address),
            )?
            .ok_or_else(|| consensus_error("no eligible successor in this window"))?;
            Some(SuccessionProof {
                tx_id: stake.key.tx_id,
                output_index: stake.key.output_index,
                amount: stake.amount,
            })
        } else {
            None
        };
        for item in &transactions {
            if let TransactionPayload::File(file) = &item.tx.payload {
                check_file(file)?;
            }
        }
        let mut block = SignedBlock {
            height: self
                .shell
                .index
                .checked_add(1)
                .ok_or_else(|| consensus_error("height overflow"))?,
            timestamp,
            parent: self.tip,
            producer,
            succession,
            provisional,
            transactions,
            state_root: [0; 48],
            signature: Vec::new(),
        };
        block.id(&self.genesis, &self.pin)?;
        let (candidate, _) = self.evaluate(&block, &[0; 48])?;
        block.state_root = candidate.tree.root();
        block.signature = signer
            .sign(&block.id(&self.genesis, &self.pin)?)
            .map_err(signed_error)?;
        Ok(block)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn apply(&mut self, block: &SignedBlock) -> Result<Vec<ExecutionReceipt>> {
        let (candidate, receipts) = self.validate(block)?;
        *self = candidate;
        Ok(receipts)
    }

    fn validate(&self, block: &SignedBlock) -> Result<(Self, Vec<ExecutionReceipt>)> {
        let id = block.id(&self.genesis, &self.pin)?;
        let owner = self
            .account_authority(&block.producer)
            .ok_or_else(|| signed_error("unknown block producer"))?;
        let suite = self.genesis.suite;
        if let Err(error) = suite.verify(&owner.public_key, &id, &block.signature) {
            let delegate_verified = self
                .operational_keys
                .get(&block.producer)
                .is_some_and(|key| suite.verify(key, &id, &block.signature).is_ok());
            if !delegate_verified {
                return Err(signed_error(error));
            }
        }
        let (candidate, receipts) = self.evaluate(block, &id)?;
        if candidate.tree.root() != block.state_root {
            return Err(consensus_error("block state root mismatch"));
        }
        Ok((candidate, receipts))
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn rebuilt_root(&self) -> Result<Hash> {
        let mut rows = initial_rows(
            &self.state,
            &self.authorities,
            &self.operational_keys,
            &self.pin,
        )?;
        rows.extend(
            self.files
                .records()
                .map(|(key, value)| ((FILE_NAMESPACE.to_vec(), key), value)),
        );
        rebuild_root(
            rows.iter()
                .map(|((ns, key), value)| (ns.as_slice(), key.as_slice(), value.as_slice())),
        )
        .map_err(consensus_error)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn verify_live_files(&self, archive: &FileArchive) -> Result<()> {
        archive.verify_active(&self.files).map_err(consensus_error)
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod demo;
#[cfg(not(target_arch = "wasm32"))]
pub use demo::{DemoReport, demo};
#[cfg(not(target_arch = "wasm32"))]
pub use network::run_private_network_command;
#[cfg(not(target_arch = "wasm32"))]
pub use service::{DeploymentConfig, HostedLeaseScope, OperatorCommand, protocol_capabilities};
