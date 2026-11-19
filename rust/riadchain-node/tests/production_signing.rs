use std::collections::BTreeMap;

use riadchain_node::canonical::{calculate_block_hash, calculate_transaction_id};
use riadchain_node::consensus::{calculate_required_fee, production_eligible};
use riadchain_node::crypto::{BlockSigner, NodeIdentity, Secp256k1SignatureVerifier};
use riadchain_node::executor::{
    PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS, REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::transaction::{
    ContractPayload, Transaction, TransactionPayload, TransactionType, TxInput, TxOutput,
};
use riadchain_node::{
    Address, Amount, Block, BlockHash, ChainId, GenesisConfig, RiadNode, TransactionId,
};

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::from_private_key_hex(&format!("{n:064x}")).unwrap()
}

fn genesis(owner: &NodeIdentity, operational: &NodeIdentity) -> GenesisConfig {
    GenesisConfig {
        chain_id: ChainId::parse("production-signing-test").unwrap(),
        initial_validator: owner.address().clone(),
        protocol_params: ProtocolParams::regtest(),
        allocations: vec![TxOutput {
            address: owner.address().clone(),
            amount_satoshis: Amount::from_satoshis(10_000_000_000),
        }],
        production_signers: BTreeMap::from([(
            owner.address().clone(),
            operational.address().clone(),
        )]),
        timestamp_ms: 1_000,
    }
}

fn node(config: &GenesisConfig) -> RiadNode<Secp256k1SignatureVerifier> {
    RiadNode::from_genesis(config.clone(), Secp256k1SignatureVerifier).unwrap()
}

fn operational(key: &NodeIdentity, owner: &NodeIdentity) -> NodeIdentity {
    key.clone()
        .with_production_owner(owner.address().clone())
        .unwrap()
}

fn native_call(
    node: &RiadNode<Secp256k1SignatureVerifier>,
    owner: &NodeIdentity,
    contract: &str,
    method: &str,
    data: serde_json::Value,
) -> Transaction {
    let utxo = node
        .utxos(owner.address())
        .unwrap()
        .into_iter()
        .max_by_key(|utxo| utxo.amount)
        .unwrap();
    let mut tx = Transaction {
        id: TransactionId::parse("0".repeat(64)).unwrap(),
        chain_id: node.chain_id().clone(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: utxo.key.tx_id,
            output_index: utxo.key.output_index,
            address: owner.address().clone(),
            signature: "0".repeat(130),
        }],
        outputs: vec![TxOutput {
            address: owner.address().clone(),
            amount_satoshis: utxo.amount,
        }],
        payload: TransactionPayload::Contract(ContractPayload::Call {
            contract_address: Address::parse(contract).unwrap(),
            method: method.to_owned(),
            data,
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        }),
        timestamp_ms: node.tip().timestamp_ms + 1,
        expiry_height: None,
        gas_limit: Some(1_000),
    };
    for _ in 0..4 {
        let fee = calculate_required_fee(&tx, node.state().protocol_params()).unwrap();
        tx.outputs[0].amount_satoshis = utxo.amount.checked_sub(fee).unwrap();
    }
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx.inputs[0].signature = owner.sign_bytes(tx.id.to_string().as_bytes());
    tx
}

fn produce(
    node: &mut RiadNode<Secp256k1SignatureVerifier>,
    signer: &NodeIdentity,
    transactions: Vec<Transaction>,
) -> Block {
    node.produce_signed_block_from_transactions(
        node.tip().timestamp_ms + 100,
        signer,
        false,
        None,
        transactions,
    )
    .unwrap();
    node.tip().clone()
}

fn resign(block: &mut Block, key: &NodeIdentity) {
    block.validator_public_key = Some(key.public_key_hex().to_owned());
    block.hash = BlockHash::parse(calculate_block_hash(block).unwrap()).unwrap();
    block.validator_signature = key.sign_block(block).unwrap();
}

#[test]
fn operational_signer_produces_for_owner_but_cannot_spend_or_claim_owner_rewards() {
    let owner = identity(1);
    let key = identity(2);
    let config = genesis(&owner, &key);
    let mut producer = node(&config);
    let block = produce(&mut producer, &operational(&key, &owner), vec![]);
    assert_eq!(block.validator_address, *owner.address());
    assert!(
        production_eligible(
            producer.state(),
            owner.address(),
            producer.state().protocol_params().min_stake_satoshis
        )
        .unwrap()
    );
    assert!(
        !production_eligible(
            producer.state(),
            key.address(),
            producer.state().protocol_params().min_stake_satoshis
        )
        .unwrap()
    );
    assert!(
        producer
            .state()
            .validator_rewards()
            .get(owner.address())
            .unwrap()
            .unwrap()
            > Amount::ZERO
    );
    assert!(
        !producer
            .state()
            .validator_rewards()
            .contains_key(key.address())
            .unwrap()
    );

    let mut forged = native_call(
        &producer,
        &owner,
        REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
        "claim",
        serde_json::json!({"amount":"100"}),
    );
    forged.inputs[0].signature = key.sign_bytes(forged.id.to_string().as_bytes());
    assert!(producer.submit_transaction(forged).is_err());

    let mut transfer = native_call(
        &producer,
        &owner,
        PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
        "revokeSigner",
        serde_json::json!({}),
    );
    transfer.tx_type = TransactionType::Transfer;
    transfer.payload = TransactionPayload::Transfer;
    transfer.gas_limit = None;
    transfer.id = TransactionId::parse(calculate_transaction_id(&transfer).unwrap()).unwrap();
    transfer.inputs[0].signature = key.sign_bytes(transfer.id.to_string().as_bytes());
    assert!(producer.submit_transaction(transfer).is_err());
}

#[test]
fn rotation_uses_pre_block_signer_and_owner_always_retains_recovery_authority() {
    let owner = identity(1);
    let old = identity(2);
    let new = identity(3);
    let config = genesis(&owner, &old);
    let mut producer = node(&config);
    let rotation = native_call(
        &producer,
        &owner,
        PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
        "setSigner",
        serde_json::json!({"signer":new.address()}),
    );
    let block = produce(&mut producer, &operational(&old, &owner), vec![rotation]);
    assert_eq!(
        producer.state().production_signer(owner.address()).unwrap(),
        Some(new.address().clone())
    );

    let mut too_early = block.clone();
    resign(&mut too_early, &new);
    assert!(node(&config).accept_block(too_early).is_err());
    let mut follower = node(&config);
    follower.accept_block(block).unwrap();
    assert_eq!(follower.state(), producer.state());
    assert!(
        producer
            .produce_signed_block(
                producer.tip().timestamp_ms + 100,
                &operational(&old, &owner),
                false,
                None
            )
            .is_err()
    );
    let block = produce(&mut producer, &operational(&new, &owner), vec![]);
    follower.accept_block(block).unwrap();

    let revoke = native_call(
        &producer,
        &owner,
        PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
        "revokeSigner",
        serde_json::json!({}),
    );
    let block = produce(&mut producer, &owner, vec![revoke]);
    follower.accept_block(block).unwrap();
    assert_eq!(
        producer.state().production_signer(owner.address()).unwrap(),
        None
    );
    assert_eq!(producer.state(), follower.state());
    assert!(
        producer
            .produce_signed_block(
                producer.tip().timestamp_ms + 100,
                &operational(&new, &owner),
                false,
                None
            )
            .is_err()
    );
    produce(&mut producer, &owner, vec![]);
}

#[test]
fn signer_change_failure_rolls_back_and_self_binding_revokes() {
    let owner = identity(1);
    let key = identity(2);
    let config = genesis(&owner, &key);
    let mut producer = node(&config);
    let invalid = native_call(
        &producer,
        &owner,
        PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
        "setSigner",
        serde_json::json!({"signer":identity(3).address(),"owner":key.address()}),
    );
    let invalid_id = invalid.id.clone();
    producer
        .produce_signed_block_from_transactions(
            1_100,
            &operational(&key, &owner),
            false,
            None,
            vec![invalid],
        )
        .unwrap();
    assert_eq!(
        producer.state().production_signer(owner.address()).unwrap(),
        Some(key.address().clone())
    );
    assert!(!producer.receipt(&invalid_id).unwrap().success);
    let self_binding = native_call(
        &producer,
        &owner,
        PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
        "setSigner",
        serde_json::json!({"signer":owner.address()}),
    );
    produce(
        &mut producer,
        &operational(&key, &owner),
        vec![self_binding],
    );
    assert_eq!(
        producer.state().production_signer(owner.address()).unwrap(),
        None
    );
}
