use crate::transaction::Transaction;
use crate::types::{Address, Amount, BlockHash, ChainId, Height, TransactionId};
use serde::{Deserialize, Serialize};

/// Validator attestation that FILE bytes were available at block production.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileAvailability {
    /// Transaction id.
    #[serde(alias = "txId")]
    pub tx_id: TransactionId,
    /// Content id.
    pub cid: String,
    /// Byte size.
    pub size: u64,
}

/// Validator succession proof.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SuccessionProof {
    /// Stake transaction id.
    #[serde(alias = "txId")]
    pub tx_id: TransactionId,
    /// Stake output index.
    #[serde(alias = "outputIndex")]
    pub output_index: u32,
    /// Stake amount.
    pub amount: Amount,
}

/// Canonical block.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Block {
    /// Height.
    pub index: Height,
    /// Consensus rule set required for this block, covered by its hash and signature.
    #[serde(alias = "protocolVersion")]
    pub protocol_version: crate::protocol_version::ProtocolVersion,
    /// Chain id.
    #[serde(alias = "chainId")]
    pub chain_id: ChainId,
    /// Timestamp in milliseconds.
    #[serde(alias = "timestamp", alias = "timestampMs")]
    pub timestamp_ms: u64,
    /// Transactions. Coinbase must be first for non-genesis blocks.
    pub transactions: Vec<Transaction>,
    /// FILE availability attestations.
    #[serde(default, alias = "fileAvailability")]
    pub file_availability: Vec<FileAvailability>,
    /// Previous block hash, all zeroes for genesis.
    #[serde(alias = "previousHash")]
    pub previous_hash: BlockHash,
    /// State hash after applying this block.
    #[serde(alias = "stateHash")]
    pub state_hash: BlockHash,
    /// Block hash.
    pub hash: BlockHash,
    /// Optional validator public key.
    #[serde(default, alias = "validatorPublicKey")]
    pub validator_public_key: Option<String>,
    /// Validator address.
    #[serde(alias = "validatorAddress")]
    pub validator_address: Address,
    /// Validator signature over the block hash payload.
    #[serde(alias = "validatorSignature")]
    pub validator_signature: String,
    /// Whether this is a succession block.
    #[serde(default, alias = "isSuccession")]
    pub is_succession: bool,
    /// Optional succession proof.
    #[serde(default, alias = "successionProof")]
    pub succession_proof: Option<SuccessionProof>,
}

impl Block {
    /// Return this block's header.
    pub fn header(&self) -> BlockHeader {
        BlockHeader {
            index: self.index,
            protocol_version: self.protocol_version,
            chain_id: self.chain_id.clone(),
            hash: self.hash.clone(),
            previous_hash: self.previous_hash.clone(),
            state_hash: self.state_hash.clone(),
            timestamp_ms: self.timestamp_ms,
            validator_address: self.validator_address.clone(),
            validator_public_key: self.validator_public_key.clone(),
            tx_count: self.transactions.len() as u32,
            is_succession: self.is_succession,
        }
    }
}

/// Lightweight block header for query and peer surfaces.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BlockHeader {
    /// Height.
    pub index: Height,
    /// Consensus rule set required for this block, covered by its hash and signature.
    #[serde(alias = "protocolVersion")]
    pub protocol_version: crate::protocol_version::ProtocolVersion,
    /// Chain id.
    pub chain_id: ChainId,
    /// Block hash.
    pub hash: BlockHash,
    /// Previous hash.
    pub previous_hash: BlockHash,
    /// State hash.
    pub state_hash: BlockHash,
    /// Timestamp.
    pub timestamp_ms: u64,
    /// Validator address.
    pub validator_address: Address,
    /// Optional validator public key.
    pub validator_public_key: Option<String>,
    /// Transaction count.
    pub tx_count: u32,
    /// Whether this is a succession block.
    pub is_succession: bool,
}
