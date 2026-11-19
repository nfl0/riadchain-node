//! Bounded native read leases. These observations never authorize state mutation.

#[cfg(test)]
use crate::block::BlockHeader;
#[cfg(test)]
use crate::error::Result;
use crate::pb;
use crate::rpc_types::RpcError;
use crate::state::{ContractReadState, ContractValue};
use crate::types::{Address, Amount, TransactionId};
use crate::vm::{CharlieVm, VmChainContext, VmContext};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_SESSIONS: usize = 8;
const MAX_ACTIVE_READS: usize = 2;
const SESSION_LIFETIME: Duration = Duration::from_secs(30);
const MAX_BLOCK_LAG: u64 = 128;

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

struct Lease {
    snapshot: Arc<ContractReadSnapshot>,
    expires: Instant,
    active: bool,
}

#[derive(Default)]
struct Sessions {
    leases: BTreeMap<String, Lease>,
    active_reads: usize,
    height: u64,
}

#[derive(Default)]
pub(crate) struct ReadSessions(Mutex<Sessions>);

fn expired() -> RpcError {
    RpcError {
        status: 410,
        message: "read session expired, closed or unavailable; acquire a new session explicitly"
            .into(),
    }
}

fn capacity(message: &str) -> RpcError {
    RpcError {
        status: 429,
        message: message.to_owned(),
    }
}

fn valid_id(id: &str) -> std::result::Result<(), RpcError> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RpcError::bad_request("invalid read session ID"));
    }
    Ok(())
}

impl ReadSessions {
    fn lock(&self) -> std::result::Result<std::sync::MutexGuard<'_, Sessions>, RpcError> {
        self.0
            .lock()
            .map_err(|_| RpcError::internal("read session lock poisoned"))
    }

    fn reap_locked(sessions: &mut Sessions, now: Instant) {
        let height = sessions.height;
        sessions.leases.retain(|_, lease| {
            now < lease.expires
                && height.saturating_sub(lease.snapshot.anchor.block_index) <= MAX_BLOCK_LAG
        });
    }

    pub(crate) fn reap(&self) {
        if let Ok(mut sessions) = self.0.lock() {
            Self::reap_locked(&mut sessions, Instant::now());
        }
    }

    // Called before publishing the next execution-table generation, including fast sync.
    pub(crate) fn observe_height(&self, height: u64) {
        if let Ok(mut sessions) = self.0.lock() {
            sessions.height = height;
            Self::reap_locked(&mut sessions, Instant::now());
        }
    }

    #[cfg(test)]
    pub(crate) fn open(
        &self,
        expected_block_hash: Option<&str>,
        capture: impl FnOnce() -> Result<ContractReadSnapshot>,
    ) -> std::result::Result<pb::OpenReadSessionResponse, RpcError> {
        if let Some(hash) = expected_block_hash {
            crate::types::BlockHash::parse(hash).map_err(RpcError::bad_request)?;
        }
        self.open_validated(expected_block_hash, || capture().map_err(RpcError::from))
    }

    pub(crate) fn open_validated(
        &self,
        expected_block_hash: Option<&str>,
        capture: impl FnOnce() -> std::result::Result<ContractReadSnapshot, RpcError>,
    ) -> std::result::Result<pb::OpenReadSessionResponse, RpcError> {
        let mut sessions = self.lock()?;
        Self::reap_locked(&mut sessions, Instant::now());
        if sessions.leases.len() >= MAX_SESSIONS {
            return Err(capacity("read session capacity exhausted"));
        }
        let snapshot = Arc::new(capture()?);
        if expected_block_hash.is_some_and(|hash| hash != snapshot.anchor.block_hash) {
            return Err(RpcError {
                status: 409,
                message: "read session expected block hash does not match current canonical tip"
                    .into(),
            });
        }
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(RpcError::internal)?;
        let id = hex::encode(bytes);
        if sessions.leases.contains_key(&id) {
            return Err(RpcError::internal("read session identity collision"));
        }
        let anchor = snapshot.anchor.clone();
        sessions.height = sessions.height.max(anchor.block_index);
        sessions.leases.insert(
            id.clone(),
            Lease {
                snapshot,
                expires: Instant::now() + SESSION_LIFETIME,
                active: false,
            },
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        Ok(pb::OpenReadSessionResponse {
            id,
            anchor: Some(anchor),
            expires_at_unix_ms: (now + SESSION_LIFETIME.as_millis()).min(u64::MAX as u128) as u64,
        })
    }

    pub(crate) fn close(
        &self,
        id: &str,
    ) -> std::result::Result<pb::CloseReadSessionResponse, RpcError> {
        valid_id(id)?;
        let closed = self.lock()?.leases.remove(id).is_some();
        Ok(pb::CloseReadSessionResponse { closed })
    }

    pub(crate) fn acquire(self: &Arc<Self>, id: &str) -> std::result::Result<ReadPermit, RpcError> {
        valid_id(id)?;
        let mut sessions = self.lock()?;
        Self::reap_locked(&mut sessions, Instant::now());
        if !sessions.leases.contains_key(id) {
            return Err(expired());
        }
        if sessions.active_reads >= MAX_ACTIVE_READS {
            return Err(capacity("snapshot read concurrency exhausted"));
        }
        let lease = sessions.leases.get_mut(id).expect("checked lease");
        if lease.active {
            return Err(capacity("a read is already active for this session"));
        }
        lease.active = true;
        let snapshot = Arc::clone(&lease.snapshot);
        sessions.active_reads += 1;
        Ok(ReadPermit {
            sessions: Arc::clone(self),
            id: id.to_owned(),
            snapshot,
        })
    }
}

pub(crate) struct ReadPermit {
    sessions: Arc<ReadSessions>,
    id: String,
    snapshot: Arc<ContractReadSnapshot>,
}

impl ReadPermit {
    pub(crate) fn snapshot(&self) -> &ContractReadSnapshot {
        &self.snapshot
    }
}

impl Drop for ReadPermit {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.sessions.0.lock() {
            sessions.active_reads -= 1;
            if let Some(lease) = sessions.leases.get_mut(&self.id) {
                lease.active = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{NodeIdentity, RuntimeSignatureVerifier};
    use crate::node::{GenesisConfig, RiadNode};
    use crate::protocol::ProtocolParams;
    use crate::transaction::TxOutput;
    use crate::types::ChainId;

    fn fixture() -> RiadNode<RuntimeSignatureVerifier> {
        let identity = NodeIdentity::from_private_key_hex(&"11".repeat(32)).unwrap();
        RiadNode::from_genesis(
            GenesisConfig {
                chain_id: ChainId::parse("read-session-unit").unwrap(),
                initial_validator: identity.address().clone(),
                protocol_params: ProtocolParams::regtest(),
                allocations: vec![TxOutput {
                    address: identity.address().clone(),
                    amount_satoshis: Amount::from_satoshis(1_000_000_000),
                }],
                production_signers: Default::default(),
                timestamp_ms: 0,
            },
            RuntimeSignatureVerifier::DevnetTransactions,
        )
        .unwrap()
    }

    #[test]
    fn leases_bound_capacity_concurrency_expiry_and_block_lag() {
        let node = fixture();
        let sessions = Arc::new(ReadSessions::default());
        let mut opened = Vec::new();
        for _ in 0..MAX_SESSIONS {
            opened.push(
                sessions
                    .open(None, || node.capture_contract_read_snapshot())
                    .unwrap(),
            );
        }
        assert_eq!(
            sessions
                .open(None, || node.capture_contract_read_snapshot())
                .unwrap_err()
                .status,
            429
        );
        let first = sessions.acquire(&opened[0].id).unwrap();
        assert_eq!(sessions.acquire(&opened[0].id).err().unwrap().status, 429);
        let second = sessions.acquire(&opened[1].id).unwrap();
        assert_eq!(sessions.acquire(&opened[2].id).err().unwrap().status, 429);
        drop(first);
        drop(second);
        sessions
            .0
            .lock()
            .unwrap()
            .leases
            .get_mut(&opened[0].id)
            .unwrap()
            .expires = Instant::now();
        sessions.reap();
        assert_eq!(sessions.acquire(&opened[0].id).err().unwrap().status, 410);
        let last = sessions
            .open(None, || node.capture_contract_read_snapshot())
            .unwrap();
        assert!(sessions.close(&last.id).unwrap().closed);
        assert!(!sessions.close(&last.id).unwrap().closed);
        sessions.observe_height(MAX_BLOCK_LAG + 1);
        assert!(sessions.0.lock().unwrap().leases.is_empty());
        assert_eq!(sessions.acquire(&opened[1].id).err().unwrap().status, 410);
    }

    #[test]
    fn release_drops_idle_readers_and_retains_only_bounded_active_work() {
        let node = fixture();
        let sessions = Arc::new(ReadSessions::default());
        let opened = sessions
            .open(None, || node.capture_contract_read_snapshot())
            .unwrap();
        let weak = Arc::downgrade(&sessions.0.lock().unwrap().leases[&opened.id].snapshot);
        let active = sessions.acquire(&opened.id).unwrap();
        sessions.close(&opened.id).unwrap();
        assert!(weak.upgrade().is_some());
        drop(active);
        assert!(weak.upgrade().is_none());
        assert_eq!(sessions.0.lock().unwrap().active_reads, 0);
        assert_eq!(
            sessions
                .open(Some(&"f".repeat(64)), || node
                    .capture_contract_read_snapshot())
                .unwrap_err()
                .status,
            409
        );
        assert!(sessions.0.lock().unwrap().leases.is_empty());
        assert_eq!(sessions.acquire("").err().unwrap().status, 400);
    }
}
