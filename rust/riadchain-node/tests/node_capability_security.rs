use std::collections::BTreeMap;

use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::consensus::calculate_required_fee;
use riadchain_node::crypto::{NodeIdentity, RuntimeSignatureVerifier, Secp256k1SignatureVerifier};
use riadchain_node::executor::{NonEmptySignatureVerifier, RejectAllSignatureVerifier};
use riadchain_node::transaction::{CapabilityAuthorization, ContractPayload};
use riadchain_node::{
    Address, Amount, ChainId, GenesisConfig, ProtocolParams, RiadNode, SignatureVerifier,
    Transaction, TransactionId, TransactionPayload, TransactionType, TxInput, TxOutput,
};

// Public disposable scalars, never identities from an installed network.
fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::from_private_key_hex(&format!("{n:064x}")).unwrap()
}

fn update_id(tx: &mut Transaction) {
    tx.id = TransactionId::parse(calculate_transaction_id(tx).unwrap()).unwrap();
}

fn authorization_mut(tx: &mut Transaction) -> &mut CapabilityAuthorization {
    let TransactionPayload::Contract(ContractPayload::Call {
        authorization: Some(authorization),
        ..
    }) = &mut tx.payload
    else {
        panic!("expected capability call")
    };
    authorization
}

fn capability_call(capability_id: TransactionId, contract: Address) -> Transaction {
    let mut tx = Transaction {
        id: TransactionId::parse("0".repeat(64)).unwrap(),
        chain_id: ChainId::parse("isolated-capability-security").unwrap(),
        tx_type: TransactionType::Contract,
        inputs: Vec::new(),
        outputs: Vec::new(),
        payload: TransactionPayload::Contract(ContractPayload::Call {
            contract_address: contract,
            method: "record".to_owned(),
            data: serde_json::json!({ "marker": "original" }),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: Some(CapabilityAuthorization {
                capability_id,
                sequence: 0,
                signature: "0".repeat(130),
            }),
        }),
        timestamp_ms: 1_201,
        expiry_height: Some(20),
        gas_limit: Some(100_000),
    };
    update_id(&mut tx);
    tx
}

#[test]
fn production_wrapper_verifies_capability_signature_and_exact_signing_payload() {
    let delegate = identity(2);
    let contract = Address::parse(format!("0xc0{}", "1".repeat(38))).unwrap();
    let mut valid = capability_call(TransactionId::parse("1".repeat(64)).unwrap(), contract);
    authorization_mut(&mut valid).signature = delegate.sign_bytes(valid.id.to_string().as_bytes());
    let verifier = RuntimeSignatureVerifier::Secp256k1;
    let verify = |tx: &Transaction| {
        verifier.verify_capability_signature(tx, tx.id.to_string().as_bytes(), delegate.address())
    };
    assert!(verify(&valid).is_ok());

    let mut empty = valid.clone();
    authorization_mut(&mut empty).signature.clear();
    let mut invalid = valid.clone();
    authorization_mut(&mut invalid).signature = "0".repeat(130);
    let mut wrong_delegate = valid.clone();
    authorization_mut(&mut wrong_delegate).signature =
        identity(3).sign_bytes(wrong_delegate.id.to_string().as_bytes());
    let mut changed = valid.clone();
    if let TransactionPayload::Contract(ContractPayload::Call { data, .. }) = &mut changed.payload {
        *data = serde_json::json!({ "marker": "changed" });
    }
    update_id(&mut changed);
    for tx in [empty, invalid, wrong_delegate, changed] {
        assert!(verify(&tx).is_err());
        assert!(
            Secp256k1SignatureVerifier
                .verify_capability_signature(&tx, tx.id.to_string().as_bytes(), delegate.address())
                .is_err()
        );
    }
}

#[test]
fn unsupported_verifiers_reject_capabilities_and_test_verifiers_are_explicit() {
    let delegate = identity(2);
    let mut tx = capability_call(
        TransactionId::parse("1".repeat(64)).unwrap(),
        Address::parse(format!("0xc0{}", "1".repeat(38))).unwrap(),
    );
    authorization_mut(&mut tx).signature = delegate.sign_bytes(tx.id.to_string().as_bytes());
    assert!(
        RejectAllSignatureVerifier
            .verify_capability_signature(&tx, tx.id.to_string().as_bytes(), delegate.address())
            .is_err()
    );
    authorization_mut(&mut tx).signature = "explicit-fixture-signature".to_owned();
    assert!(
        NonEmptySignatureVerifier
            .verify_capability_signature(&tx, tx.id.to_string().as_bytes(), delegate.address())
            .is_ok()
    );
    assert!(
        RuntimeSignatureVerifier::DevnetTransactions
            .verify_capability_signature(&tx, tx.id.to_string().as_bytes(), delegate.address())
            .is_ok()
    );
    authorization_mut(&mut tx).signature.clear();
    assert!(
        RuntimeSignatureVerifier::DevnetTransactions
            .verify_capability_signature(&tx, tx.id.to_string().as_bytes(), delegate.address())
            .is_err()
    );
}

fn funded_transaction(
    node: &RiadNode<RuntimeSignatureVerifier>,
    owner: &NodeIdentity,
    payload: ContractPayload,
    attached: Amount,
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
        payload: TransactionPayload::Contract(payload),
        timestamp_ms: node.tip().timestamp_ms + 1,
        expiry_height: Some(20),
        gas_limit: Some(100_000),
    };
    for _ in 0..4 {
        let fee = calculate_required_fee(&tx, node.state().protocol_params()).unwrap();
        tx.outputs[0].amount_satoshis = utxo
            .amount
            .checked_sub(fee)
            .unwrap()
            .checked_sub(attached)
            .unwrap();
    }
    update_id(&mut tx);
    tx.inputs[0].signature = owner.sign_bytes(tx.id.to_string().as_bytes());
    tx
}

#[test]
fn native_runtime_rejects_forged_capabilities_at_admission_and_block_execution() {
    let owner = identity(1);
    let delegate = identity(2);
    let mut node = RiadNode::from_genesis(
        GenesisConfig {
            chain_id: ChainId::parse("isolated-capability-security").unwrap(),
            initial_validator: owner.address().clone(),
            protocol_params: ProtocolParams::regtest(),
            allocations: vec![TxOutput {
                address: owner.address().clone(),
                amount_satoshis: Amount::from_satoshis(10_000_000_000),
            }],
            production_signers: BTreeMap::new(),
            timestamp_ms: 1_000,
        },
        RuntimeSignatureVerifier::Secp256k1,
    )
    .unwrap();
    let deploy = funded_transaction(
        &node,
        &owner,
        ContractPayload::Deploy {
            code: ": main msg-sender@ \"actor\" store-storage ;".to_owned(),
            salt: "capability-security".to_owned(),
            upgrade_authority: None,
        },
        Amount::ZERO,
    );
    node.submit_transaction(deploy).unwrap();
    node.produce_signed_block(1_100, &owner, false, None)
        .unwrap();
    let contract = node.state().contracts().keys().next().unwrap().unwrap();
    let budget = Amount::from_satoshis(10_000_000);
    let grant = funded_transaction(
        &node,
        &owner,
        ContractPayload::GrantCapability {
            delegate: delegate.address().clone(),
            contract_address: contract.clone(),
            methods: vec!["record".to_owned()],
            expires_at_height: 20,
            max_gas_per_call: 100_000,
            max_calls_per_block: 1,
            delegate_as_actor: true,
            fee_budget_satoshis: budget,
            storage_budget_bytes: 0,
        },
        budget,
    );
    let capability_id = grant.id.clone();
    node.submit_transaction(grant).unwrap();
    node.produce_signed_block(1_200, &owner, false, None)
        .unwrap();
    let mut valid = capability_call(capability_id.clone(), contract.clone());
    authorization_mut(&mut valid).signature = delegate.sign_bytes(valid.id.to_string().as_bytes());

    let mut forged = valid.clone();
    authorization_mut(&mut forged).signature = "0".repeat(130);
    let before = node.state().state_hash().unwrap();
    assert!(node.submit_transaction(forged.clone()).is_err());
    assert!(node.pending_ids().is_empty());
    assert!(
        node.produce_signed_block_from_transactions(1_300, &owner, false, None, vec![forged])
            .is_err()
    );
    assert_eq!(node.tip().index, 2);
    assert_eq!(node.state().state_hash().unwrap(), before);
    assert_eq!(
        node.state()
            .device_capabilities()
            .get(&capability_id)
            .unwrap()
            .unwrap()
            .next_sequence,
        0
    );

    node.submit_transaction(valid.clone()).unwrap();
    node.produce_signed_block(1_300, &owner, false, None)
        .unwrap();
    assert!(node.receipt(&valid.id).unwrap().success);
    assert_eq!(
        node.state()
            .device_capabilities()
            .get(&capability_id)
            .unwrap()
            .unwrap()
            .next_sequence,
        1
    );
    assert_eq!(
        node.state()
            .contract_storage()
            .get(&contract, "actor")
            .unwrap()
            .unwrap()
            .to_json()
            .unwrap(),
        serde_json::json!(delegate.address().as_str())
    );
}
