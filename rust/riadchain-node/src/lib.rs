#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! Clean-slate Rust node core for Riadchain.
//!
//! The crate is intentionally layered so the consensus path can be tested
//! without running RPC or peer networking:
//!
//! - [`types`] contains narrow domain newtypes.
//! - [`canonical`] owns deterministic encoding and hashing.
//! - [`state`] owns replayable chain state.
//! - [`executor`] owns transaction and block state transitions.
//! - [`node`] provides a small node facade over state, mempool, and blocks.

/// Human-oriented derived audit history records.
pub mod audit;
/// Canonical block and header types.
pub mod block;
/// Deterministic encoding and hashing.
pub mod canonical;
/// Exact confirmed transaction membership.
pub(crate) mod confirmed_transactions;
/// Consensus rule helpers shared by production and tests.
pub mod consensus;
/// Cryptographic signature verification.
pub mod crypto;
/// Error and result types.
pub mod error;
/// Consensus transaction and block execution.
pub mod executor;
/// Shared JSON size accounting without payload buffers.
pub(crate) mod json_size;
/// Preventive native operating-memory headroom checks.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod memory;
/// Deterministic mempool with input reservation.
pub mod mempool;
/// Node facade over state, mempool, blocks, and execution.
pub mod node;
/// Generated protobuf messages for node RPC.
pub mod pb;
/// Immutable consensus protocol parameters and network modes.
pub mod protocol;
/// Height-activated consensus rule sets independent of software releases.
pub mod protocol_version;

/// Private succession runtime for ML-DSA-65 networks.
#[cfg(not(target_arch = "wasm32"))]
pub mod private_chain;
/// Disposable native query indexes with bounded SQLite page caches.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod query_index;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod read_snapshot;
/// Transport-independent node request dispatcher.
pub mod rpc;
/// Typed RPC method and response variants.
pub mod rpc_types;
/// Replayable consensus state.
pub mod state;
/// Ordered execution tables with bounded native database working sets.
pub mod state_table;
/// Mounted storage identity checks and explicit empty-volume provisioning.
#[cfg(not(target_arch = "wasm32"))]
pub mod storage_guard;
/// Durable creation of native storage directories.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod storage_io;
/// Transaction and payload types.
pub mod transaction;
/// Internal typed state changes and reversible transition journals.
pub(crate) mod transition;
/// Domain newtypes for amounts, addresses, ids, and hashes.
pub mod types;
/// UnixFS CID helpers for FILE payload validation.
pub mod unixfs;
/// Deterministic stack VM used by contracts.
pub mod vm;
/// Protobuf/Connect wire helpers.
pub mod wire;
/// Allocation-free guards for protobuf collection expansion.
pub(crate) mod wire_admission;
/// Explicit protobuf to consensus domain mappings.
pub mod wire_conversions;

pub use block::{Block, BlockHeader, FileAvailability, SuccessionProof};
pub use error::{NodeError, Result};
pub use executor::{BlockReceipt, ExecutionReceipt, SignatureVerifier, TransactionExecutor};
pub use node::{GenesisConfig, RiadNode};
pub use protocol::{NetworkMode, ProtocolParams};
pub use transaction::{Transaction, TransactionPayload, TransactionType, TxInput, TxOutput};
pub use types::{Address, Amount, BlockHash, ChainId, Height, TransactionId};
