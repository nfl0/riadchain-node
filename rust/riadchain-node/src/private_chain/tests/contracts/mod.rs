mod household_approval;
mod household_escrow;
mod household_identity;
mod household_names;
mod household_recurring_payment;
mod household_treasury;
mod native_contract_gas;
mod state_condition_automation;

use crate::consensus::calculate_required_fee;
use crate::executor::{ExecutionReceipt, derive_contract_deployment_address};
use crate::private_chain::test_support::{key, produce, sign, signed_genesis};
use crate::private_chain::wallet::capability_escrow;
use crate::private_chain::{Chain, FileArchive, Hash, SigningKey, engine_tx, wallet_address};
use crate::protocol::ProtocolParams;
use crate::state::ChainState;
use crate::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use crate::types::{Address, Amount, TransactionId};
use std::collections::BTreeMap;

const APPLICATION_GAS_LIMIT: u64 = 3_000_000;

fn address(number: u8) -> Address {
    wallet_address(key(number).public_key()).unwrap()
}

struct Fixture {
    producer: Chain,
    follower: Chain,
    producer_address: Address,
    keys: BTreeMap<Address, SigningKey>,
    receipts: BTreeMap<TransactionId, ExecutionReceipt>,
    archive: FileArchive,
    _directory: tempfile::TempDir,
}

impl Fixture {
    fn new(name: &str, balances: &[(u8, u128)]) -> Self {
        let params = ProtocolParams::regtest();
        let stake = params.min_stake_satoshis.as_u128();
        let allocations = std::iter::once((1, stake))
            .chain(balances.iter().copied())
            .collect::<Vec<_>>();
        Self::with_params(name, params, &allocations)
    }

    fn with_params(name: &str, params: ProtocolParams, balances: &[(u8, u128)]) -> Self {
        let wallets: Vec<_> = balances
            .iter()
            .map(|(number, value)| (*number, key(*number), Amount::from_satoshis(*value)))
            .collect();
        let allocations: Vec<_> = wallets
            .iter()
            .map(|(number, key, amount)| (key, *amount, *number == 1))
            .collect();
        let (_, producer_key, _) = wallets.iter().find(|(number, _, _)| *number == 1).unwrap();
        let genesis = signed_genesis(name, params, &allocations, producer_key, 0);
        let pin = genesis.id().unwrap();
        let producer_address = wallet_address(producer_key.public_key()).unwrap();
        let keys = wallets
            .into_iter()
            .map(|(_, key, _)| (wallet_address(key.public_key()).unwrap(), key))
            .collect();
        let directory = tempfile::tempdir().unwrap();
        Self {
            producer: Chain::open(genesis.clone(), pin).unwrap(),
            follower: Chain::open(genesis, pin).unwrap(),
            producer_address,
            keys,
            receipts: BTreeMap::new(),
            archive: FileArchive::new(directory.path().to_owned()),
            _directory: directory,
        }
    }

    fn state(&self) -> &ChainState {
        &self.producer.state
    }

    fn balance(&self, owner: &Address) -> crate::Result<Amount> {
        self.state().balance_of(owner)
    }

    fn state_root(&self) -> Hash {
        self.producer.tree.root()
    }

    fn receipt(&self, id: &TransactionId) -> Option<&ExecutionReceipt> {
        self.receipts.get(id)
    }

    fn transaction(
        &self,
        owner: &Address,
        payload: ContractPayload,
        timestamp_ms: u64,
        gas_limit: u64,
    ) -> Transaction {
        let input = self
            .state()
            .utxos_for_address(owner)
            .unwrap()
            .into_iter()
            .max_by_key(|utxo| utxo.amount)
            .unwrap();
        let value = match &payload {
            ContractPayload::Call { value_satoshis, .. } => *value_satoshis,
            _ => Amount::ZERO,
        };
        let mut tx = Transaction {
            id: TransactionId::from_bytes([0; 32]),
            chain_id: self.producer.genesis.chain_id.clone(),
            tx_type: TransactionType::Contract,
            inputs: vec![TxInput {
                tx_id: input.key.tx_id,
                output_index: input.key.output_index,
                address: owner.clone(),
                signature: String::new(),
            }],
            outputs: vec![TxOutput {
                address: owner.clone(),
                amount_satoshis: input.amount,
            }],
            payload: TransactionPayload::Contract(payload),
            timestamp_ms,
            expiry_height: None,
            gas_limit: Some(gas_limit),
        };
        // The highest possible change amount gives an upper bound on the fee.
        let fee = calculate_required_fee(&tx, self.state().protocol_params()).unwrap();
        tx.outputs[0].amount_satoshis = input
            .amount
            .checked_sub(fee)
            .unwrap()
            .checked_sub(value)
            .unwrap()
            .checked_sub(capability_escrow(&tx.payload))
            .unwrap();
        engine_tx(tx).unwrap()
    }

    fn deploy(&mut self, owner: &Address, code: &str, salt: &str, timestamp_ms: u64) -> Address {
        let contract = derive_contract_deployment_address(owner, code, salt, false).unwrap();
        let tx = self.transaction(
            owner,
            ContractPayload::Deploy {
                code: code.to_owned(),
                salt: salt.to_owned(),
                upgrade_authority: None,
            },
            timestamp_ms,
            APPLICATION_GAS_LIMIT,
        );
        let receipt = self.execute(tx, timestamp_ms + 80);
        assert!(receipt.success, "{:?}", receipt.error);
        contract
    }

    fn call(
        &mut self,
        owner: &Address,
        contract: &Address,
        method: &str,
        data: serde_json::Value,
        value_satoshis: Amount,
        timestamp_ms: u64,
    ) -> TransactionId {
        let tx = self.transaction(
            owner,
            ContractPayload::Call {
                contract_address: contract.clone(),
                method: method.to_owned(),
                data,
                value_satoshis,
                token_spend: None,
                authorization: None,
            },
            timestamp_ms,
            APPLICATION_GAS_LIMIT,
        );
        self.execute(tx, timestamp_ms + 80).tx_id.clone()
    }

    fn execute(&mut self, tx: Transaction, block_timestamp: u64) -> &ExecutionReceipt {
        let id = tx.id.clone();
        self.advance(Some(tx), block_timestamp);
        self.receipt(&id).unwrap()
    }

    fn empty_block(&mut self, timestamp: u64) {
        self.advance(None, timestamp);
    }

    fn advance(&mut self, tx: Option<Transaction>, timestamp: u64) {
        let transactions = tx
            .into_iter()
            .map(|tx| {
                let owner = tx.single_signer().unwrap();
                let signer = &self.keys[owner];
                sign(&self.producer, tx, signer)
            })
            .collect();
        let signer = &self.keys[&self.producer_address];
        let (block, receipts) = produce(&mut self.producer, signer, transactions, &self.archive);
        assert_eq!(block.timestamp, timestamp);
        let replayed = self.follower.apply(&block).unwrap();
        assert_eq!(receipts, replayed);
        assert_eq!(self.producer.tree.root(), self.follower.tree.root());
        for receipt in receipts {
            assert!(
                self.receipts
                    .insert(receipt.tx_id.clone(), receipt)
                    .is_none()
            );
        }
    }

    fn assert_replay(&self) {
        self.producer.state.validate_materialization().unwrap();
        self.follower.state.validate_materialization().unwrap();
        assert_eq!(self.producer.state, self.follower.state);
        assert_eq!(self.state_root(), self.follower.rebuilt_root().unwrap());
    }
}
