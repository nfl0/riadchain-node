//! Signed integration tests for native execution and independent replay.

use super::test_support::{key, produce, sign, signed_genesis};
use super::*;
use crate::contract_read::ContractReadSnapshot;
use crate::executor::derive_contract_deployment_address;
use crate::state::ContractValue;
use crate::transaction::ContractPayload;
use serde_json::Value;

mod authority_protocol;
mod checkpoint_foundation;
mod contracts;
mod engine;
mod operational_failure;
mod token_memory;

struct ReplayFixture {
    directory: tempfile::TempDir,
    archive: FileArchive,
    keys: Vec<SigningKey>,
    chain: Chain,
    replay: Chain,
}

impl ReplayFixture {
    fn new(chain_id: &str, funded_accounts: u8) -> Self {
        let keys: Vec<_> = (1..=funded_accounts).map(key).collect();
        let allocations: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(index, key)| (key, Amount::from_satoshis(10_000_000_000), index == 0))
            .collect();
        let params = ProtocolParams {
            min_stake_satoshis: Amount::from_satoshis(1),
            ..ProtocolParams::regtest()
        };
        let genesis = signed_genesis(chain_id, params, &allocations, &keys[0], 0);
        let pin = genesis.id().unwrap();
        let directory = tempfile::tempdir().unwrap();
        Self {
            archive: FileArchive::new(directory.path().join("archive")),
            directory,
            keys,
            chain: Chain::open(genesis.clone(), pin).unwrap(),
            replay: Chain::open(genesis, pin).unwrap(),
        }
    }

    fn address(&self, key_index: usize) -> Address {
        wallet_address(self.keys[key_index].public_key()).unwrap()
    }

    fn contract(&self, key_index: usize, payload: ContractPayload, gas_limit: u64) -> SignedTx {
        let value = match &payload {
            ContractPayload::Call { value_satoshis, .. } => *value_satoshis,
            _ => Amount::ZERO,
        };
        let (mut tx, _) =
            wallet::unsigned_contract(&self.chain, &self.address(key_index), payload, gas_limit)
                .unwrap();
        if !value.is_zero() {
            tx.outputs[0].amount_satoshis =
                tx.outputs[0].amount_satoshis.checked_sub(value).unwrap();
            tx = engine_tx(tx).unwrap();
        }
        sign(&self.chain, tx, &self.keys[key_index])
    }

    fn commit(&mut self, transactions: Vec<SignedTx>) -> (SignedBlock, Vec<ExecutionReceipt>) {
        let (block, receipts) =
            produce(&mut self.chain, &self.keys[0], transactions, &self.archive);
        let replayed = self.replay.apply(&block).unwrap();
        assert_eq!(replayed, receipts);
        assert_eq!(self.replay.tip, self.chain.tip);
        assert_eq!(self.replay.tree.root(), self.chain.tree.root());
        assert_eq!(self.replay.state, self.chain.state);
        self.chain.state.validate_materialization().unwrap();
        (block, receipts)
    }

    fn submit(&mut self, tx: SignedTx) -> ExecutionReceipt {
        let id = tx.tx.id.clone();
        self.commit(vec![tx])
            .1
            .into_iter()
            .find(|receipt| receipt.tx_id == id)
            .expect("original transaction has a receipt")
    }

    fn invoke(&mut self, key_index: usize, payload: ContractPayload) -> ExecutionReceipt {
        self.submit(self.contract(key_index, payload, 200_000))
    }

    fn deploy(&mut self, key_index: usize, code: &str, salt: &str) -> Address {
        let address =
            derive_contract_deployment_address(&self.address(key_index), code, salt, false)
                .unwrap();
        let receipt = self.invoke(
            key_index,
            ContractPayload::Deploy {
                code: code.to_owned(),
                salt: salt.to_owned(),
                upgrade_authority: None,
            },
        );
        assert!(receipt.success, "{:?}", receipt.error);
        address
    }
}

fn call(address: &Address, method: &str, data: Value) -> ContractPayload {
    ContractPayload::Call {
        contract_address: address.clone(),
        method: method.to_owned(),
        data,
        value_satoshis: Amount::ZERO,
        token_spend: None,
        authorization: None,
    }
}

fn capture(chain: &Chain) -> ContractReadSnapshot {
    let mut executor = TransactionExecutor::new(Witnesses::default());
    executor.bind_chain_context(
        chain.genesis.chain_id.clone(),
        engine_hash(&chain.pin).unwrap(),
    );
    ContractReadSnapshot::with_anchor(
        chain.state.contract_read_snapshot().unwrap(),
        executor.vm(chain.genesis.params.vm_limits.clone(), RULES),
        executor.chain_context().cloned().unwrap(),
        wallet::read_anchor(chain),
    )
}

pub(crate) fn signed_read_snapshot() -> ContractReadSnapshot {
    let mut fixture = ReplayFixture::new("read-session-unit", 1);
    fixture.commit(Vec::new());
    capture(&fixture.chain)
}
