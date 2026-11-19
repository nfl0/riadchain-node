use crate::error::{NodeError, Result};
use crate::protocol::NetworkMode;
use crate::protocol::ProtocolParams;
use crate::transaction::{FilePayload, Transaction};
use crate::types::Height;
use riadchain_core::charlie::CharlieRules;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Consensus rule-set identifier, independent of the package release version.
pub type ProtocolVersion = u32;

/// Rule set authenticated by genesis.
pub const INITIAL_PROTOCOL_VERSION: ProtocolVersion = 1;

/// Additive bounded storage iteration and record-field deletion.
pub const STORAGE_PROTOCOL_VERSION: ProtocolVersion = 2;

/// Typed commitments, strict binary codecs and authenticated execution identity.
pub const CHECKPOINT_PROTOCOL_VERSION: ProtocolVersion = 3;

/// Consensus rule sets implemented by this binary.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    INITIAL_PROTOCOL_VERSION,
    STORAGE_PROTOCOL_VERSION,
    CHECKPOINT_PROTOCOL_VERSION,
];

/// Maximum number of locally agreed future protocol activations.
pub const MAX_PROTOCOL_ACTIVATIONS: usize = 64;

/// A protocol activation agreed outside the chain and configured by operators.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolActivation {
    /// Consensus rule set required from the activation height onward.
    #[serde(alias = "targetProtocolVersion")]
    pub target_protocol_version: ProtocolVersion,
    /// First block using the agreed rule set.
    #[serde(alias = "activationHeight")]
    pub activation_height: Height,
}

/// Ordered operator configuration with implicit protocol version one at genesis.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProtocolUpgradeSchedule(Vec<ProtocolActivation>);

impl ProtocolUpgradeSchedule {
    /// Build and validate a bounded schedule from participant-agreed activations.
    pub fn from_activations(activations: Vec<ProtocolActivation>) -> Result<Self> {
        let schedule = Self(activations);
        schedule.validate()?;
        Ok(schedule)
    }

    /// Return the locally configured activations in increasing height order.
    pub fn activations(&self) -> &[ProtocolActivation] {
        &self.0
    }

    /// Validate strict forward movement in height and protocol version.
    pub fn validate(&self) -> Result<()> {
        if self.0.len() > MAX_PROTOCOL_ACTIVATIONS {
            return Err(NodeError::invalid(
                "protocol_upgrade_schedule",
                "cannot contain more than 64 activations",
            ));
        }
        let mut previous_height = 0;
        let mut previous_version = INITIAL_PROTOCOL_VERSION;
        for activation in &self.0 {
            if activation.activation_height <= previous_height {
                return Err(NodeError::invalid(
                    "protocol_upgrade_schedule",
                    "activation heights must be positive and strictly increasing",
                ));
            }
            if activation.target_protocol_version <= previous_version {
                return Err(NodeError::invalid(
                    "protocol_upgrade_schedule",
                    "protocol versions must be strictly increasing after version one",
                ));
            }
            previous_height = activation.activation_height;
            previous_version = activation.target_protocol_version;
        }
        Ok(())
    }

    /// Return the agreed rule-set identifier for a block height.
    pub fn version_at(&self, height: Height) -> ProtocolVersion {
        self.0
            .iter()
            .take_while(|activation| activation.activation_height <= height)
            .last()
            .map_or(INITIAL_PROTOCOL_VERSION, |activation| {
                activation.target_protocol_version
            })
    }

    /// Return the first height of the rule set applicable at `height`.
    pub fn activation_height_at(&self, height: Height) -> Height {
        self.0
            .iter()
            .take_while(|activation| activation.activation_height <= height)
            .last()
            .map_or(0, |activation| activation.activation_height)
    }

    /// Return the next agreed activation strictly after `height`.
    pub fn next_activation_after(&self, height: Height) -> Option<&ProtocolActivation> {
        self.0
            .iter()
            .find(|activation| activation.activation_height > height)
    }

    /// Select implemented rules for this height or stop before executing it.
    pub fn ensure_supported_at(&self, height: Height) -> Result<ProtocolRules> {
        self.validate()?;
        ensure_protocol_version_supported(
            self.version_at(height),
            self.activation_height_at(height),
        )
    }

    /// Reject a header that disagrees with local agreement or requires unknown rules.
    pub fn validate_block_version(
        &self,
        height: Height,
        protocol_version: ProtocolVersion,
    ) -> Result<()> {
        self.validate()?;
        let expected = self.version_at(height);
        if protocol_version != expected {
            return Err(NodeError::consensus(format!(
                "block protocol version mismatch at height {height}: expected {expected}, got {protocol_version}"
            )));
        }
        self.ensure_supported_at(height)?;
        Ok(())
    }
}

/// Implemented consensus rules selected from participant-agreed activation heights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolRules {
    /// Initial rule set with mode-specific, genesis-authenticated block cadence.
    V1,
    /// Adds storage pages and record-field deletion without changing stored values.
    V2,
    /// Adds application-checkpoint commitment primitives without new authority.
    V3,
    /// Exercises rule dispatch without a shipping implementation or support advertisement.
    #[cfg(test)]
    TestNext,
}

impl ProtocolRules {
    /// Consensus identity captured for one immutable execution context.
    pub fn version(self) -> ProtocolVersion {
        match self {
            Self::V1 => INITIAL_PROTOCOL_VERSION,
            Self::V2 => STORAGE_PROTOCOL_VERSION,
            Self::V3 => CHECKPOINT_PROTOCOL_VERSION,
            #[cfg(test)]
            Self::TestNext => TEST_PROTOCOL_VERSION,
        }
    }

    /// Project network rules into the shared Charlie compiler/runtime.
    pub fn charlie_rules(self) -> CharlieRules {
        match self {
            Self::V1 => CharlieRules::V1,
            Self::V2 => CharlieRules::V2,
            Self::V3 => CharlieRules::V3,
            #[cfg(test)]
            Self::TestNext => CharlieRules::V1,
        }
    }

    pub(crate) fn validate_transaction_shape(
        self,
        tx: &Transaction,
        params: &ProtocolParams,
    ) -> Result<()> {
        match self {
            Self::V1 | Self::V2 | Self::V3 => {
                crate::consensus::validate_transaction_shape(tx, params)
            }
            #[cfg(test)]
            Self::TestNext => crate::consensus::validate_transaction_shape(tx, params),
        }
    }

    pub(crate) fn validate_file_payload(
        self,
        file: &FilePayload,
        params: &ProtocolParams,
    ) -> Result<()> {
        match self {
            Self::V1 | Self::V2 | Self::V3 => crate::consensus::validate_file_payload(file, params),
            #[cfg(test)]
            Self::TestNext => crate::consensus::validate_file_payload(file, params),
        }
    }

    pub(crate) fn charlie_gas_costs(self) -> BTreeMap<String, u64> {
        let prices = self.charlie_rules().gas_costs();
        match self {
            Self::V1 | Self::V2 | Self::V3 => prices,
            #[cfg(test)]
            Self::TestNext => {
                let mut prices = prices;
                prices.insert("msg-data@".to_owned(), 19);
                prices
            }
        }
    }

    /// Minimum timestamp progression for an ordinary block under these rules.
    pub fn block_interval_ms(self, network_mode: NetworkMode) -> u64 {
        match self {
            Self::V1 | Self::V2 | Self::V3 => network_mode.block_interval_ms(),
            #[cfg(test)]
            Self::TestNext => network_mode.block_interval_ms(),
        }
    }
}

/// Check a declared support set without referring to software release metadata.
pub fn protocol_version_is_compatible(
    protocol_version: ProtocolVersion,
    supported_versions: &[ProtocolVersion],
) -> bool {
    supported_versions.contains(&protocol_version)
}

/// Whether this binary implements the requested consensus rule set.
pub fn supports_protocol_version(protocol_version: ProtocolVersion) -> bool {
    protocol_version_is_compatible(protocol_version, SUPPORTED_PROTOCOL_VERSIONS)
}

/// Select implemented rules or fail before executing an unsupported block.
pub fn ensure_protocol_version_supported(
    protocol_version: ProtocolVersion,
    activation_height: Height,
) -> Result<ProtocolRules> {
    match protocol_version {
        INITIAL_PROTOCOL_VERSION => Ok(ProtocolRules::V1),
        STORAGE_PROTOCOL_VERSION => Ok(ProtocolRules::V2),
        CHECKPOINT_PROTOCOL_VERSION => Ok(ProtocolRules::V3),
        #[cfg(test)]
        TEST_PROTOCOL_VERSION => Ok(ProtocolRules::TestNext),
        _ => Err(NodeError::UnsupportedProtocolVersion {
            protocol_version,
            activation_height,
        }),
    }
}

#[cfg(test)]
pub(crate) const TEST_PROTOCOL_VERSION: ProtocolVersion = 1_000_000_000;
