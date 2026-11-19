use thiserror::Error;

/// Result alias used throughout the node core.
pub type Result<T> = std::result::Result<T, NodeError>;

/// Domain error type for validation, consensus, storage, and API boundaries.
#[derive(Debug, Error)]
pub enum NodeError {
    /// A domain value failed syntactic or semantic validation.
    #[error("invalid {field}: {reason}")]
    Invalid {
        /// Field name or domain object.
        field: &'static str,
        /// Human-readable failure reason.
        reason: String,
    },

    /// A transaction or block violates a consensus rule.
    #[error("consensus violation: {0}")]
    Consensus(String),

    /// Contract execution failed after consuming deterministic gas.
    #[error("contract execution failed after {gas_used} gas: {reason}")]
    ContractExecution {
        /// Human-readable execution failure.
        reason: String,
        /// Gas consumed before failure.
        gas_used: u64,
    },

    /// A transaction cannot be admitted to the mempool.
    #[error("mempool rejection: {0}")]
    Mempool(String),

    /// Local resources cannot safely accommodate more runtime work.
    #[cfg(not(target_arch = "wasm32"))]
    #[error("resource exhaustion: {0}")]
    ResourceExhausted(String),

    /// Durable storage failed.
    #[error("storage error: {0}")]
    Storage(String),

    /// Disposable native query-index infrastructure failed.
    #[cfg(not(target_arch = "wasm32"))]
    #[error("query index error: {0}")]
    QueryIndex(String),

    /// Serialization or canonicalization failed.
    #[error("encoding error: {0}")]
    Encoding(String),

    /// Signature verification failed or was unavailable.
    #[error("signature verification failed: {0}")]
    Signature(String),

    /// The effective consensus rule set is not implemented by this binary.
    #[error(
        "unsupported protocol version {protocol_version} at height {activation_height}: install a release supporting this rule set"
    )]
    UnsupportedProtocolVersion {
        /// Consensus rule-set identifier required by chain history.
        protocol_version: u32,
        /// First block height requiring the unsupported rule set.
        activation_height: crate::types::Height,
    },

    /// I/O error wrapper.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// JSON error wrapper.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(not(target_arch = "wasm32"))]
impl From<rusqlite::Error> for NodeError {
    fn from(error: rusqlite::Error) -> Self {
        Self::QueryIndex(error.to_string())
    }
}

impl NodeError {
    /// Construct an [`NodeError::Invalid`] value.
    pub fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::Invalid {
            field,
            reason: reason.into(),
        }
    }

    /// Construct an [`NodeError::Consensus`] value.
    pub fn consensus(reason: impl Into<String>) -> Self {
        Self::Consensus(reason.into())
    }

    /// Construct a metered contract execution failure.
    pub fn contract_execution(reason: impl Into<String>, gas_used: u64) -> Self {
        Self::ContractExecution {
            reason: reason.into(),
            gas_used,
        }
    }

    /// Return metered contract gas carried by this error.
    pub fn contract_gas_used(&self) -> Option<u64> {
        match self {
            Self::ContractExecution { gas_used, .. } => Some(*gas_used),
            _ => None,
        }
    }
}
