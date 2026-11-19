//! Shared immutable contract sources and their compact checkpoint projection.

use crate::canonical::keccak256_hex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

/// Immutable source and its deterministic hash, shared by active instances.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContractCode(Arc<ContractCodeInner>);

#[derive(Debug, Eq, PartialEq)]
struct ContractCodeInner {
    source: String,
    code_hash: String,
}

impl ContractCode {
    /// Construct a source handle. Deployment validates size and Charlie syntax.
    pub fn new(source: impl Into<String>) -> Self {
        let source = source.into();
        let code_hash = keccak256_hex(source.as_bytes());
        Self(Arc::new(ContractCodeInner { source, code_hash }))
    }

    /// Borrow the exact program source.
    pub fn as_str(&self) -> &str {
        &self.0.source
    }

    /// Borrow the exact program source bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.source.as_bytes()
    }

    /// Borrow the lowercase Keccak hash computed when this handle was created.
    pub fn code_hash(&self) -> &str {
        &self.0.code_hash
    }

    /// Handle, shared allocation and payload capacities, excluding allocator overhead.
    pub(crate) fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + std::mem::size_of::<ContractCodeInner>()
            + 2 * std::mem::size_of::<usize>()
            + self.0.source.capacity()
            + self.0.code_hash.capacity()
    }
}

impl From<String> for ContractCode {
    fn from(source: String) -> Self {
        Self::new(source)
    }
}

impl From<&str> for ContractCode {
    fn from(source: &str) -> Self {
        Self::new(source)
    }
}

impl Deref for ContractCode {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for ContractCode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ContractCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Serialize for ContractCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ContractCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}
