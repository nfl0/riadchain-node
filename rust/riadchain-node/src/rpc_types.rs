//! Typed RPC requests, responses, and transport-independent errors.

pub use crate::pb::{RpcRequest, RpcResponse};

/// Failure returned by a typed node RPC handler.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RpcError {
    /// HTTP status used by the Connect transport.
    pub status: u16,
    /// Human-readable failure detail.
    pub message: String,
}

impl RpcError {
    /// Reject invalid input.
    pub fn bad_request(message: impl ToString) -> Self {
        Self {
            status: 400,
            message: message.to_string(),
        }
    }
    /// Report an absent canonical object or unsupported method.
    pub fn not_found(message: impl ToString) -> Self {
        Self {
            status: 404,
            message: message.to_string(),
        }
    }
    /// Report an internal storage or execution failure.
    pub fn internal(message: impl ToString) -> Self {
        Self {
            status: 500,
            message: message.to_string(),
        }
    }
    /// Report temporary operational unavailability.
    pub fn unavailable(message: impl ToString) -> Self {
        Self {
            status: 503,
            message: message.to_string(),
        }
    }
}

impl From<crate::NodeError> for RpcError {
    fn from(error: crate::NodeError) -> Self {
        use crate::NodeError;
        match error {
            NodeError::Invalid { .. }
            | NodeError::Consensus(_)
            | NodeError::ContractExecution { .. }
            | NodeError::Mempool(_)
            | NodeError::Signature(_) => Self::bad_request(error),
            NodeError::UnsupportedProtocolVersion { .. } => Self::unavailable(error),
            NodeError::Storage(_)
            | NodeError::Encoding(_)
            | NodeError::Io(_)
            | NodeError::Json(_) => Self::internal(error),
            #[cfg(not(target_arch = "wasm32"))]
            NodeError::QueryIndex(_) => Self::internal(error),
            #[cfg(not(target_arch = "wasm32"))]
            NodeError::ResourceExhausted(_) => Self::unavailable(error),
        }
    }
}

/// Result of a typed node RPC handler.
pub type RpcResult = std::result::Result<RpcResponse, RpcError>;
