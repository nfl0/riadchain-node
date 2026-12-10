//! Immutable execution view of a committed chain snapshot.

#[cfg(test)]
use crate::block::BlockHeader;
use crate::pb;
use crate::rpc_types::RpcError;
use crate::state::{ContractReadState, ContractValue};
use crate::types::{Address, Amount, TransactionId};
use crate::vm::{CharlieVm, VmChainContext, VmContext};

pub(crate) struct ContractReadSnapshot {
    state: ContractReadState,
    vm: CharlieVm,
    chain_context: VmChainContext,
    pub(crate) anchor: pb::ReadAnchor,
}

impl ContractReadSnapshot {
    #[cfg(test)]
    pub(crate) fn new(
        state: ContractReadState,
        vm: CharlieVm,
        chain_context: VmChainContext,
        tip: BlockHeader,
    ) -> Self {
        let anchor = pb::ReadAnchor {
            chain_id: chain_context.chain_id.to_string(),
            genesis_hash: chain_context.genesis_hash.to_string(),
            block_index: tip.index,
            block_hash: tip.hash.to_string(),
            state_hash: tip.state_hash.to_string(),
            protocol_version: tip.protocol_version,
            timestamp_ms: tip.timestamp_ms,
        };
        Self::with_anchor(state, vm, chain_context, anchor)
    }

    pub(crate) fn with_anchor(
        state: ContractReadState,
        vm: CharlieVm,
        chain_context: VmChainContext,
        anchor: pb::ReadAnchor,
    ) -> Self {
        Self {
            state,
            vm,
            chain_context,
            anchor,
        }
    }

    pub(crate) fn execute_view(
        &self,
        address: &Address,
        method: &str,
        data: &ContractValue,
    ) -> std::result::Result<crate::vm::VmExecution, RpcError> {
        let contract = self
            .state
            .contracts()
            .get(address)
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("contract not found"))?;
        let tx_id = TransactionId::parse("0".repeat(64)).map_err(RpcError::internal)?;
        let context = VmContext {
            chain_context: Some(&self.chain_context),
            contract_address: address,
            sender: address,
            tx_id: &tx_id,
            method,
            data: &serde_json::Value::Null,
            value: Amount::ZERO,
            storage: self.state.contract_storage(),
            token_state: self.state.tokens(),
            native_balances: self
                .state
                .execution_native_balances()
                .map_err(RpcError::internal)?,
            contracts: self.state.contracts(),
            token_spend: None,
            block_index: self.anchor.block_index,
            timestamp_ms: self.anchor.timestamp_ms,
        };
        // Even a method which stages effects cannot publish them through this path.
        self.vm
            .execute_contract_value(&contract.code, &context, data)
            .map_err(RpcError::from)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn contract_code_identity(
        &self,
        address: &Address,
    ) -> std::result::Result<([u8; 32], u32, Option<Address>), RpcError> {
        use sha2::{Digest, Sha256};
        let contract = self
            .state
            .contracts()
            .get(address)
            .map_err(RpcError::internal)?
            .ok_or_else(|| RpcError::not_found("contract not found"))?;
        let size = u32::try_from(contract.code.len()).map_err(RpcError::internal)?;
        Ok((
            Sha256::digest(contract.code.as_bytes()).into(),
            size,
            contract.upgrade_authority,
        ))
    }
}
