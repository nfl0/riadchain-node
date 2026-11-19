use prost::Message;
use riadchain_core::canonical::{
    CanonicalTransaction as CoreCanonicalTransaction, TxInput as CoreTxInput,
    TxOutput as CoreTxOutput,
};
use riadchain_node::SuccessionProof;
use riadchain_node::canonical::{
    calculate_block_hash, calculate_transaction_id, encode_signed_transaction,
    encode_transaction_for_id, transaction_payload_to_ts_json,
};
use riadchain_node::consensus::calculate_gas_refund;
use riadchain_node::crypto::{BlockSigner, NodeIdentity, RuntimeSignatureVerifier};
use riadchain_node::executor::{
    NonEmptySignatureVerifier, REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
    derive_contract_deployment_address,
};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::rpc::dispatch_node_request;
use riadchain_node::transaction::{
    CapabilityAuthorization, ContractAuthorityUpdate, ContractPayload, FilePayload, Transaction,
    TransactionPayload, TransactionType, TxInput, TxOutput, transaction_payload_from_wire_value,
};
use riadchain_node::unixfs::describe_bytes;
use riadchain_node::wire::{decode_blocks_after_response, decode_transaction, encode_transaction};
use riadchain_node::{
    Address, Amount, Block, BlockHash, ChainId, GenesisConfig, RiadNode, TransactionId,
};
use riadchain_node::{
    pb,
    rpc_types::{RpcRequest, RpcResponse},
};

fn addr(n: u8) -> Address {
    Address::parse(format!("0x{n:040x}")).unwrap()
}

fn chain_id() -> ChainId {
    ChainId::parse("test-chain").unwrap()
}

fn tx_id_placeholder() -> TransactionId {
    TransactionId::parse("0".repeat(64)).unwrap()
}

fn resign_block(block: &mut Block, identity: &NodeIdentity) {
    block.validator_address = identity.address().clone();
    block.validator_public_key = Some(identity.public_key_hex().to_owned());
    block.validator_signature.clear();
    block.hash = BlockHash::parse(calculate_block_hash(block).unwrap()).unwrap();
    block.validator_signature = identity.sign_block(block).unwrap();
}

fn core_canonical_transaction(tx: &Transaction) -> CoreCanonicalTransaction {
    CoreCanonicalTransaction {
        id: Some(tx.id.to_string()),
        chain_id: tx.chain_id.as_str().to_owned(),
        tx_type: format!("{:?}", tx.tx_type).to_uppercase(),
        inputs: tx
            .inputs
            .iter()
            .map(|input| CoreTxInput {
                tx_id: input.tx_id.to_string(),
                output_index: serde_json::Value::from(input.output_index),
                address: input.address.as_str().to_owned(),
                signature: Some(input.signature.clone()),
            })
            .collect(),
        outputs: tx
            .outputs
            .iter()
            .map(|output| CoreTxOutput {
                address: output.address.as_str().to_owned(),
                amount: serde_json::Value::String(output.amount_satoshis.to_string()),
            })
            .collect(),
        payload: transaction_payload_to_ts_json(&tx.payload).unwrap(),
        timestamp: serde_json::Value::from(tx.timestamp_ms),
        expiry_height: tx.expiry_height.map(serde_json::Value::from),
        gas_limit: tx.gas_limit.map(serde_json::Value::from),
        payload_is_transport: false,
    }
}

fn assert_core_node_canonical_parity(tx: &Transaction) {
    let core = core_canonical_transaction(tx);
    assert_eq!(
        encode_transaction_for_id(tx).unwrap(),
        riadchain_core::canonical::encode_transaction_for_hash(&core).unwrap()
    );
    assert_eq!(
        encode_signed_transaction(tx).unwrap(),
        riadchain_core::canonical::encode_signed_transaction(&core).unwrap()
    );
}

fn signable_transfer(
    chain_id: &ChainId,
    input_tx: TransactionId,
    input_index: u32,
    owner: Address,
    recipient: Address,
    amount: Amount,
) -> Transaction {
    let mut tx = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id.clone(),
        tx_type: TransactionType::Transfer,
        inputs: vec![TxInput {
            tx_id: input_tx,
            output_index: input_index,
            address: owner,
            signature: "sig".to_owned(),
        }],
        outputs: vec![TxOutput {
            address: recipient,
            amount_satoshis: amount,
        }],
        payload: TransactionPayload::Transfer,
        timestamp_ms: 1,
        expiry_height: None,
        gas_limit: None,
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

fn funded_test_genesis(mut config: GenesisConfig) -> GenesisConfig {
    let balance = config
        .allocations
        .iter()
        .filter(|output| output.address == config.initial_validator)
        .fold(Amount::ZERO, |sum, output| {
            sum.checked_add(output.amount_satoshis).unwrap()
        });
    if balance.is_zero() {
        config.protocol_params.min_stake_satoshis = Amount::from_satoshis(1);
        config.allocations.push(TxOutput {
            address: config.initial_validator.clone(),
            amount_satoshis: Amount::from_satoshis(1),
        });
    } else if balance < config.protocol_params.min_stake_satoshis {
        config.protocol_params.min_stake_satoshis = Amount::from_satoshis(1);
    }
    config
}

fn first_successor(
    state: &riadchain_node::state::ChainState,
    previous: &Address,
    minimum: Amount,
) -> Option<riadchain_node::state::Utxo> {
    let timeout = state.protocol_params().succession_timeout_ms;
    riadchain_node::consensus::selected_successor_at(state, previous, minimum, 0, timeout, timeout)
        .unwrap()
}

fn node_with_alloc(amount: Amount) -> RiadNode<NonEmptySignatureVerifier> {
    RiadNode::from_genesis(genesis_config_with_alloc(amount), NonEmptySignatureVerifier).unwrap()
}

fn genesis_config_with_alloc(amount: Amount) -> GenesisConfig {
    funded_test_genesis(GenesisConfig {
        production_signers: Default::default(),
        chain_id: chain_id(),
        initial_validator: addr(1),
        protocol_params: ProtocolParams::default(),
        allocations: vec![TxOutput {
            address: addr(2),
            amount_satoshis: amount,
        }],
        timestamp_ms: 0,
    })
}

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::from_private_key_hex(format!("{n:064x}").as_str()).unwrap()
}

#[test]
fn transaction_id_excludes_signatures() {
    let chain = chain_id();
    let input_tx = TransactionId::parse("a".repeat(64)).unwrap();
    let mut left = signable_transfer(
        &chain,
        input_tx.clone(),
        0,
        addr(2),
        addr(3),
        Amount::from_satoshis(100),
    );
    let mut right = left.clone();
    left.inputs[0].signature = "left".to_owned();
    right.inputs[0].signature = "right".to_owned();

    assert_core_node_canonical_parity(&left);
    assert_core_node_canonical_parity(&right);

    assert_eq!(
        calculate_transaction_id(&left).unwrap(),
        calculate_transaction_id(&right).unwrap()
    );

    let capability_id = TransactionId::parse("c".repeat(64)).unwrap();
    let mut delegated = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain,
        tx_type: TransactionType::Contract,
        inputs: Vec::new(),
        outputs: Vec::new(),
        payload: TransactionPayload::Contract(ContractPayload::Call {
            contract_address: addr(4),
            method: "set".to_owned(),
            data: serde_json::json!({ "value": 1 }),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: Some(CapabilityAuthorization {
                capability_id,
                sequence: 7,
                signature: "delegate-left".to_owned(),
            }),
        }),
        timestamp_ms: 1,
        expiry_height: None,
        gas_limit: Some(50_000),
    };
    assert_core_node_canonical_parity(&delegated);
    let delegated_hash = calculate_transaction_id(&delegated).unwrap();
    let original_signed_bytes = encode_signed_transaction(&delegated).unwrap();
    if let TransactionPayload::Contract(ContractPayload::Call {
        authorization: Some(authorization),
        ..
    }) = &mut delegated.payload
    {
        authorization.signature = "delegate-right".to_owned();
    } else {
        unreachable!();
    }
    assert_core_node_canonical_parity(&delegated);
    assert_eq!(
        calculate_transaction_id(&delegated).unwrap(),
        delegated_hash
    );
    assert_ne!(
        encode_signed_transaction(&delegated).unwrap(),
        original_signed_bytes
    );
    if let TransactionPayload::Contract(ContractPayload::Call {
        authorization: Some(authorization),
        ..
    }) = &mut delegated.payload
    {
        authorization.sequence += 1;
    } else {
        unreachable!();
    }
    assert_ne!(
        calculate_transaction_id(&delegated).unwrap(),
        delegated_hash
    );
}

#[test]
fn node_canonical_encoder_preserves_historical_wide_u64_layout_semantics() {
    let tx = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id(),
        tx_type: TransactionType::Transfer,
        inputs: Vec::new(),
        outputs: Vec::new(),
        payload: TransactionPayload::Transfer,
        timestamp_ms: u64::MAX,
        expiry_height: None,
        gas_limit: None,
    };
    let bytes = encode_transaction_for_id(&tx).unwrap();
    assert!(bytes.ends_with(&[0xfb, 0x43, 0xf0, 0, 0, 0, 0, 0, 0, 0xf6, 0xf6]));
    assert!(
        riadchain_core::canonical::encode_transaction_for_hash(&core_canonical_transaction(&tx))
            .unwrap_err()
            .contains("safe integer")
    );
}

#[test]
fn validator_rewards_accrue_without_utxo_growth_and_can_be_claimed() {
    let validator = addr(1);
    let subsidy = ProtocolParams::default().block_subsidy_satoshis;
    let mut node = RiadNode::from_genesis(
        funded_test_genesis(GenesisConfig {
            production_signers: Default::default(),
            chain_id: chain_id(),
            initial_validator: validator.clone(),
            protocol_params: ProtocolParams::default(),
            allocations: vec![TxOutput {
                address: validator.clone(),
                amount_satoshis: Amount::from_satoshis(10_000_000),
            }],
            timestamp_ms: 0,
        }),
        NonEmptySignatureVerifier,
    )
    .unwrap();

    node.produce_block(10_000).unwrap();
    node.produce_block(20_000).unwrap();
    assert_eq!(node.utxos(&validator).unwrap().len(), 1);
    assert_eq!(
        node.validator_reward_balance(&validator).unwrap(),
        subsidy.checked_mul_u128(2).unwrap()
    );
    assert!(node.tip().transactions[0].outputs.is_empty());

    let funding = node.utxos(&validator).unwrap().remove(0);
    let claimed = Amount::from_satoshis(100_000_000);
    let mut claim = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: funding.key.tx_id,
            output_index: funding.key.output_index,
            address: validator.clone(),
            signature: "signed".to_owned(),
        }],
        outputs: Vec::new(),
        payload: TransactionPayload::Contract(ContractPayload::Call {
            contract_address: Address::parse(REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS).unwrap(),
            method: "claim".to_owned(),
            data: serde_json::json!({ "amount": claimed.to_string() }),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        }),
        timestamp_ms: 11_000,
        expiry_height: None,
        gas_limit: Some(1_000),
    };
    claim.id = TransactionId::parse(calculate_transaction_id(&claim).unwrap()).unwrap();
    node.submit_transaction(claim.clone()).unwrap();
    let receipt = node.produce_block(30_000).unwrap();

    assert!(receipt.receipts[1].success);
    assert_eq!(node.balance(&validator).unwrap(), claimed);
    assert_eq!(node.utxos(&validator).unwrap().len(), 1);
    assert_eq!(node.utxos(&validator).unwrap()[0].key.tx_id, claim.id);
    assert_eq!(
        node.validator_reward_balance(&validator).unwrap(),
        subsidy
            .checked_mul_u128(3)
            .unwrap()
            .checked_add(Amount::from_satoshis(10_000_000))
            .unwrap()
            .checked_sub(claimed)
            .unwrap()
    );
}

#[test]
fn transaction_hash_matches_typescript_cbor_golden() {
    let tx = signable_transfer(
        &chain_id(),
        TransactionId::parse("a".repeat(64)).unwrap(),
        0,
        addr(2),
        addr(3),
        Amount::from_satoshis(100),
    );

    assert_eq!(
        calculate_transaction_id(&tx).unwrap(),
        "4a583fc3ac36a22f6203a3fb475367d041848dd99425a05b72ad81ec889d1624"
    );
}

#[test]
fn typed_contract_upgrade_hashes_match_public_sdk_goldens() {
    let make = |payload: TransactionPayload, gas_limit| Transaction {
        id: tx_id_placeholder(),
        chain_id: ChainId::parse("riadchain-devnet").unwrap(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: TransactionId::parse("1".repeat(64)).unwrap(),
            output_index: 0,
            address: addr(0xaa),
            signature: String::new(),
        }],
        outputs: vec![TxOutput {
            address: addr(0xaa),
            amount_satoshis: Amount::from_satoshis(999_000),
        }],
        payload,
        timestamp_ms: 1_000,
        expiry_height: None,
        gas_limit,
    };
    let target = addr(0xbb);
    let upgrade = make(
        TransactionPayload::Contract(ContractPayload::Upgrade {
            contract_address: target.clone(),
            new_code: ": main 2 ;".to_owned(),
            new_authority: ContractAuthorityUpdate::Unchanged,
        }),
        Some(5_000_000),
    );
    assert_eq!(
        calculate_transaction_id(&upgrade).unwrap(),
        "81fd3daf03a1a19e3ffec8ecd04df73ca992ef88e3529171d2248545d79c32e2"
    );
    let renounce_payload = transaction_payload_from_wire_value(
        TransactionType::Contract,
        serde_json::json!({
            "action": "upgrade",
            "contractAddress": target,
            "newCode": ": main 3 ;",
            "newAuthority": null,
        }),
    )
    .unwrap();
    let renounce = make(renounce_payload, Some(5_000_000));
    assert_eq!(
        calculate_transaction_id(&renounce).unwrap(),
        "995af238cae753d8b41391dca82ffec61e8d8ee5a06acf2f6768c1bd566eabac"
    );
    let public_wire = hex::decode("0a4064323534343530383266663333616235626164643432366665343632656535623036316163653465343632626661353634623137326131373663653532663766121072696164636861696e2d6465766e6574180122710a40303266646362323864383730386362383863623962663963633538323730316434323431393830396462343834646266323538623437383637346339363535331a2a3078376535663435353230393161363931323564356466636237623863323635393032393339356264662201782a390a2a307837653566343535323039316136393132356435646663623762386332363539303239333935626466120b3939393939333438343030327e7b22616374696f6e223a2275706772616465222c22636f6e747261637441646472657373223a22307862373638626235623839336662373235326132646561326661373235393239376230326166633363222c226e6577417574686f72697479223a6e756c6c2c226e6577436f6465223a223a206d61696e2033203b227d38969aef3a48c096b102").unwrap();
    let decoded_wire = decode_transaction(&public_wire).unwrap();
    assert_eq!(
        calculate_transaction_id(&decoded_wire).unwrap(),
        "d25445082ff33ab5badd426fe462ee5b061ace4e462bfa564b172a176ce52f7f"
    );
}

#[test]
fn transfer_spends_utxo_once_and_rejects_mempool_double_spend() {
    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    let utxo = node.utxos(&addr(2)).unwrap().remove(0);
    let tx = signable_transfer(
        &chain_id(),
        utxo.key.tx_id.clone(),
        utxo.key.output_index,
        addr(2),
        addr(3),
        Amount::from_satoshis(100_000),
    );
    node.submit_transaction(tx.clone()).unwrap();
    let duplicate = node.submit_transaction(tx);
    assert!(duplicate.is_err());

    node.produce_block(10_000).unwrap();
    assert!(node.balance(&addr(3)).unwrap() >= Amount::from_satoshis(100_000));
}

#[test]
fn mempool_rejects_transaction_id_mismatch() {
    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    let utxo = node.utxos(&addr(2)).unwrap().remove(0);
    let mut tx = signable_transfer(
        &chain_id(),
        utxo.key.tx_id,
        utxo.key.output_index,
        addr(2),
        addr(3),
        Amount::from_satoshis(100_000),
    );
    tx.id = TransactionId::parse("b".repeat(64)).unwrap();

    assert!(node.submit_transaction(tx).is_err());
}

#[test]
fn mempool_rejects_poison_transactions_before_reserving_inputs() {
    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    let utxo = node.utxos(&addr(2)).unwrap().remove(0);
    let mut invalid_signature = signable_transfer(
        &chain_id(),
        utxo.key.tx_id.clone(),
        utxo.key.output_index,
        addr(2),
        addr(3),
        Amount::from_satoshis(100_000),
    );
    invalid_signature.inputs[0].signature.clear();
    assert!(node.submit_transaction(invalid_signature).is_err());
    assert!(node.pending_ids().is_empty());

    let missing = signable_transfer(
        &chain_id(),
        TransactionId::parse("f".repeat(64)).unwrap(),
        0,
        addr(2),
        addr(3),
        Amount::from_satoshis(100_000),
    );
    assert!(node.submit_transaction(missing).is_err());
    assert!(node.pending_ids().is_empty());

    let valid = signable_transfer(
        &chain_id(),
        utxo.key.tx_id,
        utxo.key.output_index,
        addr(2),
        addr(3),
        Amount::from_satoshis(100_000),
    );
    node.submit_transaction(valid).unwrap();
    node.produce_block(10_000).unwrap();
    assert!(node.pending_ids().is_empty());
}

#[test]
fn failed_contract_execution_is_confirmed_without_stalling_mining() {
    let mut node = node_with_alloc(Amount::from_satoshis(10_000_000));
    let utxo = node.utxos(&addr(2)).unwrap().remove(0);
    let mut tx = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: utxo.key.tx_id,
            output_index: utxo.key.output_index,
            address: addr(2),
            signature: "sig".to_owned(),
        }],
        outputs: vec![TxOutput {
            address: addr(2),
            amount_satoshis: Amount::from_satoshis(8_000_000),
        }],
        payload: TransactionPayload::Contract(ContractPayload::Deploy {
            code: ": broken".to_owned(),
            salt: "invalid-contract".to_owned(),
            upgrade_authority: None,
        }),
        timestamp_ms: 1,
        expiry_height: None,
        gas_limit: Some(100_000),
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    let tx_id = tx.id.clone();

    node.submit_transaction(tx).unwrap();
    node.produce_block(10_000).unwrap();

    let receipt = node.receipt(&tx_id).expect("failed receipt is indexed");
    assert!(!receipt.success);
    assert!(
        receipt
            .error
            .as_deref()
            .is_some_and(|error| !error.is_empty())
    );
    assert!(node.pending_ids().is_empty());
    assert!(node.balance(&addr(2)).unwrap() >= Amount::from_satoshis(8_000_000));
}

#[test]
fn out_of_gas_contract_failure_consumes_the_declared_budget() {
    let mut node = node_with_alloc(Amount::from_satoshis(50_000_000));
    let owner = addr(2);
    let deploy = contract_transaction(
        node.utxos(&owner).unwrap().remove(0),
        owner.clone(),
        ContractPayload::Deploy {
            code: ": main begin again ;".to_owned(),
            salt: "metered-loop".to_owned(),
            upgrade_authority: None,
        },
        Amount::from_satoshis(45_000_000),
        1,
    );
    node.submit_transaction(deploy).unwrap();
    node.produce_block(10_000).unwrap();
    let contract = node
        .state()
        .contracts()
        .keys()
        .next()
        .unwrap()
        .unwrap()
        .clone();

    let mut call = contract_transaction(
        node.utxos(&owner).unwrap().remove(0),
        owner,
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "loop".to_owned(),
            data: serde_json::json!({}),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
        Amount::from_satoshis(40_000_000),
        2,
    );
    call.gas_limit = Some(100);
    call.id = TransactionId::parse(calculate_transaction_id(&call).unwrap()).unwrap();
    let call_id = call.id.clone();
    node.submit_transaction(call).unwrap();
    node.produce_block(20_000).unwrap();

    let receipt = node.receipt(&call_id).unwrap();
    assert!(!receipt.success);
    assert_eq!(receipt.gas_used, 100);
    assert_eq!(receipt.error.as_deref(), Some("Out of gas"));
    assert_eq!(receipt.call_tree.len(), 1);
    assert!(!receipt.call_tree[0].succeeded);
    assert_eq!(receipt.call_tree[0].callee, contract);
}

#[test]
fn contract_call_value_and_native_transfer_settle_as_utxos() {
    let mut node = node_with_alloc(Amount::from_satoshis(100_000_000));
    let owner = addr(2);
    let recipient = addr(3);
    let code = r#"
: method@ msg-data@ "method" value@ ;
: main
  method@ case/
    "hold" of true endof
    "payout" of
      msg-data@ "amount" value@ msg-data@ "recipient" value@ transfer!
      true
    endof
    drop "unknown method" contract-throw
  /case ;
"#;
    let salt = "native-value-test";
    let deploy_input = node
        .utxos(&owner)
        .unwrap()
        .into_iter()
        .max_by_key(|utxo| utxo.amount)
        .unwrap();
    let deploy = contract_transaction(
        deploy_input,
        owner.clone(),
        ContractPayload::Deploy {
            code: code.to_owned(),
            salt: salt.to_owned(),
            upgrade_authority: None,
        },
        Amount::from_satoshis(90_000_000),
        1,
    );
    let deploy_id = deploy.id.clone();
    node.submit_transaction(deploy).unwrap();
    node.produce_block(10_000).unwrap();
    assert_eq!(node.receipt(&deploy_id).unwrap().error, None);

    let contract = node
        .state()
        .contracts()
        .keys()
        .next()
        .unwrap()
        .unwrap()
        .clone();
    let call_input = node
        .utxos(&owner)
        .unwrap()
        .into_iter()
        .max_by_key(|utxo| utxo.amount)
        .unwrap();
    let hold = contract_transaction(
        call_input,
        owner.clone(),
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "hold".to_owned(),
            data: serde_json::json!({ "method": "hold" }),
            value_satoshis: Amount::from_satoshis(10_000_000),
            token_spend: None,
            authorization: None,
        },
        Amount::from_satoshis(75_000_000),
        2,
    );
    let hold_id = hold.id.clone();
    node.submit_transaction(hold).unwrap();
    node.produce_block(20_000).unwrap();
    assert_eq!(node.receipt(&hold_id).unwrap().error, None);
    assert_eq!(
        node.balance(&contract).unwrap(),
        Amount::from_satoshis(10_000_000)
    );

    let payout_input = node
        .utxos(&owner)
        .unwrap()
        .into_iter()
        .max_by_key(|utxo| utxo.amount)
        .unwrap();
    let payout = contract_transaction(
        payout_input,
        owner,
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "payout".to_owned(),
            data: serde_json::json!({
                "method": "payout",
                "recipient": recipient,
                "amount": 4_000_000,
            }),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
        Amount::from_satoshis(70_000_000),
        3,
    );
    node.submit_transaction(payout).unwrap();
    node.produce_block(30_000).unwrap();

    assert_eq!(
        node.balance(&contract).unwrap(),
        Amount::from_satoshis(6_000_000)
    );
    assert_eq!(
        node.balance(&addr(3)).unwrap(),
        Amount::from_satoshis(4_000_000)
    );

    let owner_balance_before_failure = node.balance(&addr(2)).unwrap();
    let failing_input = node
        .utxos(&addr(2))
        .unwrap()
        .into_iter()
        .max_by_key(|utxo| utxo.amount)
        .unwrap();
    let failing_input_amount = failing_input.amount;
    let attached_value = Amount::from_satoshis(1_000_000);
    let change = Amount::from_satoshis(65_000_000);
    let failing = contract_transaction(
        failing_input,
        addr(2),
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "payout".to_owned(),
            data: serde_json::json!({
                "method": "payout",
                "recipient": addr(3),
                "amount": 20_000_000,
            }),
            value_satoshis: attached_value,
            token_spend: None,
            authorization: None,
        },
        change,
        4,
    );
    let failing_id = failing.id.clone();
    node.submit_transaction(failing).unwrap();
    node.produce_block(40_000).unwrap();
    let receipt = node.receipt(&failing_id).unwrap();
    assert!(!receipt.success);
    assert_eq!(
        receipt.error.as_deref(),
        Some("contract native balance is insufficient")
    );
    let expected_gas_refund =
        calculate_gas_refund(1_000_000, receipt.gas_used, node.state().protocol_params()).unwrap();
    assert_eq!(receipt.gas_refund, expected_gas_refund);
    assert!(!receipt.gas_refund.is_zero());
    let reserved_fee = failing_input_amount
        .checked_sub(change)
        .unwrap()
        .checked_sub(attached_value)
        .unwrap();
    assert_eq!(
        receipt.fee_charged,
        reserved_fee.checked_sub(expected_gas_refund).unwrap()
    );
    assert_eq!(
        node.balance(&addr(2)).unwrap(),
        owner_balance_before_failure
            .checked_sub(receipt.fee_charged)
            .unwrap()
    );
    assert!(node.pending_ids().is_empty());
    assert_eq!(
        node.balance(&contract).unwrap(),
        Amount::from_satoshis(6_000_000)
    );
    assert_eq!(
        node.balance(&addr(3)).unwrap(),
        Amount::from_satoshis(4_000_000)
    );
}

#[test]
fn nested_contract_can_forward_value_received_earlier_in_the_call_tree() {
    let mut node = node_with_alloc(Amount::from_satoshis(200_000_000));
    let owner = addr(2);
    let recipient = addr(4);
    let callee_code = r#"
: main
  msg-data@ "amount" value@ msg-data@ "recipient" value@ transfer!
  true ;
"#;
    let deploy_callee = contract_transaction(
        node.utxos(&owner)
            .unwrap()
            .into_iter()
            .max_by_key(|utxo| utxo.amount)
            .unwrap(),
        owner.clone(),
        ContractPayload::Deploy {
            code: callee_code.to_owned(),
            salt: "nested-value-callee".to_owned(),
            upgrade_authority: None,
        },
        Amount::from_satoshis(190_000_000),
        1,
    );
    node.submit_transaction(deploy_callee).unwrap();
    node.produce_block(10_000).unwrap();
    let callee = node
        .state()
        .contracts()
        .keys()
        .next()
        .unwrap()
        .unwrap()
        .clone();

    let caller_code = format!(
        r#": main msg-data@ "nested" value@ "forward" "{callee}"
         msg-data@ "value" value@ contract-call-value! ;"#
    );
    let deploy_caller = contract_transaction(
        node.utxos(&owner)
            .unwrap()
            .into_iter()
            .max_by_key(|utxo| utxo.amount)
            .unwrap(),
        owner.clone(),
        ContractPayload::Deploy {
            code: caller_code,
            salt: "nested-value-caller".to_owned(),
            upgrade_authority: None,
        },
        Amount::from_satoshis(180_000_000),
        2,
    );
    node.submit_transaction(deploy_caller).unwrap();
    node.produce_block(20_000).unwrap();
    let caller = node
        .state()
        .contracts()
        .keys()
        .map(|address| address.unwrap())
        .find(|address| address != &callee)
        .unwrap()
        .clone();

    let call = contract_transaction(
        node.utxos(&owner)
            .unwrap()
            .into_iter()
            .max_by_key(|utxo| utxo.amount)
            .unwrap(),
        owner,
        ContractPayload::Call {
            contract_address: caller.clone(),
            method: "route".to_owned(),
            data: serde_json::json!({
                "nested": { "recipient": recipient, "amount": 5_000_000 },
                "value": 7_000_000,
            }),
            value_satoshis: Amount::from_satoshis(10_000_000),
            token_spend: None,
            authorization: None,
        },
        Amount::from_satoshis(160_000_000),
        3,
    );
    let call_id = call.id.clone();
    node.submit_transaction(call).unwrap();
    node.produce_block(30_000).unwrap();

    let receipt = node.receipt(&call_id).unwrap();
    assert_eq!(receipt.error, None);
    assert_eq!(receipt.call_tree.len(), 2);
    assert_eq!(receipt.call_tree[0].callee, caller);
    assert_eq!(receipt.call_tree[0].parent_call_index, -1);
    assert_eq!(receipt.call_tree[1].callee, callee);
    assert_eq!(receipt.call_tree[1].parent_call_index, 0);
    assert!(receipt.call_tree.iter().all(|call| call.succeeded));
    assert_eq!(
        node.balance(&caller).unwrap(),
        Amount::from_satoshis(3_000_000)
    );
    assert_eq!(
        node.balance(&callee).unwrap(),
        Amount::from_satoshis(2_000_000)
    );
    assert_eq!(
        node.balance(&addr(4)).unwrap(),
        Amount::from_satoshis(5_000_000)
    );
}

fn contract_transaction(
    input: riadchain_node::state::Utxo,
    owner: Address,
    payload: ContractPayload,
    change: Amount,
    timestamp_ms: u64,
) -> Transaction {
    let mut tx = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: input.key.tx_id,
            output_index: input.key.output_index,
            address: owner.clone(),
            signature: "sig".to_owned(),
        }],
        outputs: vec![TxOutput {
            address: owner,
            amount_satoshis: change,
        }],
        payload: TransactionPayload::Contract(payload),
        timestamp_ms,
        expiry_height: None,
        gas_limit: Some(1_000_000),
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

fn delegated_contract_call(
    capability_id: TransactionId,
    contract_address: Address,
    sequence: u64,
    timestamp_ms: u64,
    marker: &str,
) -> Transaction {
    let mut tx = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id(),
        tx_type: TransactionType::Contract,
        inputs: Vec::new(),
        outputs: Vec::new(),
        payload: TransactionPayload::Contract(ContractPayload::Call {
            contract_address,
            method: "ping".to_owned(),
            data: serde_json::json!({ "marker": marker }),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: Some(CapabilityAuthorization {
                capability_id,
                sequence,
                signature: "delegate-signature".to_owned(),
            }),
        }),
        timestamp_ms,
        expiry_height: None,
        gas_limit: Some(100_000),
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

#[test]
fn peer_block_acceptance_replays_to_same_state() {
    let config = genesis_config_with_alloc(Amount::from_satoshis(2_000_000));
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let utxo = producer.utxos(&addr(2)).unwrap().remove(0);
    let tx = signable_transfer(
        &chain_id(),
        utxo.key.tx_id,
        utxo.key.output_index,
        addr(2),
        addr(3),
        Amount::from_satoshis(100_000),
    );
    producer.submit_transaction(tx).unwrap();
    producer.produce_block(10_000).unwrap();
    let block = producer.block_by_height(1).unwrap().clone();
    follower.accept_block(block).unwrap();

    assert_eq!(producer.state(), follower.state());
    assert_eq!(
        producer.state().state_hash().unwrap(),
        follower.state().state_hash().unwrap()
    );
    assert_eq!(
        producer.balance(&addr(3)).unwrap(),
        follower.balance(&addr(3)).unwrap()
    );
    producer.state().validate_materialization().unwrap();
    follower.state().validate_materialization().unwrap();
    assert_eq!(producer.block_receipts(1), follower.block_receipts(1));
}

#[test]
fn peer_block_evicts_pending_transactions_with_conflicting_inputs() {
    let config = genesis_config_with_alloc(Amount::from_satoshis(2_000_000));
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let utxo = producer.utxos(&addr(2)).unwrap().remove(0);
    let producer_tx = signable_transfer(
        &chain_id(),
        utxo.key.tx_id.clone(),
        utxo.key.output_index,
        addr(2),
        addr(3),
        Amount::from_satoshis(100_000),
    );
    let follower_tx = signable_transfer(
        &chain_id(),
        utxo.key.tx_id,
        utxo.key.output_index,
        addr(2),
        addr(4),
        Amount::from_satoshis(90_000),
    );
    follower.submit_transaction(follower_tx).unwrap();
    producer.submit_transaction(producer_tx).unwrap();
    producer.produce_block(10_000).unwrap();

    follower
        .accept_block(producer.block_by_height(1).unwrap().clone())
        .unwrap();
    assert!(follower.pending_ids().is_empty());
    follower.produce_block(20_000).unwrap();
}

#[test]
fn delegated_sequence_conflicts_are_rejected_and_peer_commits_preserve_progress() {
    let owner = addr(2);
    let delegate = addr(3);
    let config = genesis_config_with_alloc(Amount::from_satoshis(100_000_000));
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();

    let deploy = contract_transaction(
        producer.utxos(&owner).unwrap().remove(0),
        owner.clone(),
        ContractPayload::Deploy {
            code: ": main true ;".to_owned(),
            salt: "capability-sequence-conflict".to_owned(),
            upgrade_authority: None,
        },
        Amount::from_satoshis(90_000_000),
        1_000,
    );
    producer.submit_transaction(deploy).unwrap();
    producer.produce_block(10_000).unwrap();
    follower
        .accept_block(producer.block_by_height(1).unwrap().clone())
        .unwrap();
    let contract = producer
        .state()
        .contracts()
        .keys()
        .next()
        .unwrap()
        .unwrap()
        .clone();

    let grant = contract_transaction(
        producer.utxos(&owner).unwrap().remove(0),
        owner.clone(),
        ContractPayload::GrantCapability {
            delegate,
            contract_address: contract.clone(),
            methods: vec!["ping".to_owned()],
            expires_at_height: 100,
            max_gas_per_call: 100_000,
            max_calls_per_block: 1,
            delegate_as_actor: true,
            fee_budget_satoshis: Amount::from_satoshis(10_000_000),
            storage_budget_bytes: 0,
        },
        Amount::from_satoshis(70_000_000),
        6_000,
    );
    let capability_id = grant.id.clone();
    producer.submit_transaction(grant).unwrap();
    producer.produce_block(20_000).unwrap();
    follower
        .accept_block(producer.block_by_height(2).unwrap().clone())
        .unwrap();

    let follower_tx = delegated_contract_call(
        capability_id.clone(),
        contract.clone(),
        0,
        11_000,
        "follower",
    );
    let producer_tx = delegated_contract_call(
        capability_id.clone(),
        contract.clone(),
        0,
        12_000,
        "producer",
    );
    follower.submit_transaction(follower_tx.clone()).unwrap();
    let conflict = follower
        .submit_transaction(producer_tx.clone())
        .unwrap_err();
    assert_eq!(
        conflict.to_string(),
        "mempool rejection: capability sequence already reserved"
    );
    assert_eq!(follower.pending_ids(), vec![follower_tx.id]);

    producer.submit_transaction(producer_tx.clone()).unwrap();
    producer.produce_block(30_000).unwrap();
    follower
        .accept_block(producer.block_by_height(3).unwrap().clone())
        .unwrap();
    assert!(follower.pending_ids().is_empty());
    assert_eq!(
        follower
            .state()
            .device_capabilities()
            .get(&capability_id)
            .unwrap()
            .unwrap()
            .next_sequence,
        1
    );

    let next = delegated_contract_call(capability_id.clone(), contract, 1, 16_000, "next");
    let next_id = next.id.clone();
    follower.submit_transaction(next).unwrap();
    follower.produce_block(40_000).unwrap();
    assert!(follower.receipt(&next_id).unwrap().success);
    assert!(follower.pending_ids().is_empty());
    assert_eq!(
        follower
            .state()
            .device_capabilities()
            .get(&capability_id)
            .unwrap()
            .unwrap()
            .next_sequence,
        2
    );
}

#[test]
fn peer_block_rejects_tampered_state_hash() {
    let config = genesis_config_with_alloc(Amount::from_satoshis(2_000_000));
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    producer.produce_block(10_000).unwrap();
    let mut block = producer.block_by_height(1).unwrap().clone();
    block.state_hash = BlockHash::parse("f".repeat(64)).unwrap();
    block.hash = BlockHash::parse(calculate_block_hash(&block).unwrap()).unwrap();

    assert!(follower.accept_block(block).is_err());
}

#[test]
fn file_transaction_requires_matching_availability_attestation() {
    let config = genesis_config_with_alloc(Amount::from_satoshis(10_000_000));
    let mut producer = RiadNode::from_genesis(config.clone(), NonEmptySignatureVerifier).unwrap();
    let mut follower = RiadNode::from_genesis(config, NonEmptySignatureVerifier).unwrap();
    let utxo = producer.utxos(&addr(2)).unwrap().remove(0);
    let mut tx = Transaction {
        id: tx_id_placeholder(),
        chain_id: chain_id(),
        tx_type: TransactionType::File,
        inputs: vec![TxInput {
            tx_id: utxo.key.tx_id,
            output_index: utxo.key.output_index,
            address: addr(2),
            signature: "sig".to_owned(),
        }],
        outputs: vec![TxOutput {
            address: addr(2),
            amount_satoshis: Amount::from_satoshis(8_000_000),
        }],
        payload: TransactionPayload::File(FilePayload {
            cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".to_owned(),
            size: 128,
            storage: "helia".to_owned(),
            filename: Some("file.txt".to_owned()),
            mime_type: Some("text/plain".to_owned()),
            authorization: None,
        }),
        timestamp_ms: 1,
        expiry_height: None,
        gas_limit: None,
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    producer.submit_transaction(tx).unwrap();
    producer.produce_block(10_000).unwrap();
    let mut block = producer.block_by_height(1).unwrap().clone();
    let mut valid_follower = follower.clone();
    valid_follower.accept_block(block.clone()).unwrap();
    assert_eq!(producer.state(), valid_follower.state());
    valid_follower.state().validate_materialization().unwrap();
    assert_eq!(producer.block_receipts(1), valid_follower.block_receipts(1));
    block.file_availability.clear();
    block.hash = BlockHash::parse(calculate_block_hash(&block).unwrap()).unwrap();

    assert!(follower.accept_block(block).is_err());
}

#[test]
fn rpc_handler_exposes_status_and_balance_paths() {
    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    let RpcResponse::NodeServiceGetStatus(status) = dispatch_node_request(
        &mut node,
        &RpcRequest::NodeServiceGetStatus(pb::EmptyRequest {}),
    )
    .unwrap() else {
        panic!("wrong status response");
    };
    assert_eq!(status.latest_block_index, 0);
    let RpcResponse::ChainServiceGetBalance(balance) = dispatch_node_request(
        &mut node,
        &RpcRequest::ChainServiceGetBalance(pb::GetBalanceRequest {
            address: addr(2).to_string(),
        }),
    )
    .unwrap() else {
        panic!("wrong balance response");
    };
    assert_eq!(balance.balance, "1000000");
    assert_eq!(balance.reward_balance, "0");
    let error = dispatch_node_request(
        &mut node,
        &RpcRequest::ChainServiceGetUtxos(pb::GetUtxosRequest {
            address: addr(2).to_string(),
            page_token: "0".into(),
            page_size: 0,
        }),
    )
    .unwrap_err();
    assert_eq!(error.status, 400, "numeric legacy offsets are not cursors");
}

#[test]
fn typed_view_rpc_roundtrips_records_integers_and_deep_values_without_mutation() {
    let mut node = node_with_alloc(Amount::from_satoshis(50_000_000));
    let owner = addr(2);
    let deploy = contract_transaction(
        node.utxos(&owner).unwrap().remove(0),
        owner,
        ContractPayload::Deploy {
            code: r#": main "method" msg@ "init" = if true else
                "payload" msg@ dup "temporary" store-storage then ;"#
                .into(),
            salt: "typed-view-echo".into(),
            upgrade_authority: None,
        },
        Amount::from_satoshis(45_000_000),
        1,
    );
    node.submit_transaction(deploy).unwrap();
    assert!(node.produce_block(10_000).unwrap().receipts[0].success);
    let contract = node
        .state()
        .contracts()
        .keys()
        .next()
        .unwrap()
        .unwrap()
        .to_string();
    let root = node.state().state_hash().unwrap();
    let mut deep = serde_json::json!({ "__riadchainCanonicalBigInt": "7" });
    for _ in 0..192 {
        deep = serde_json::Value::Array(vec![deep]);
    }
    for value in [
        serde_json::json!({ "__riadchainCanonicalBigInt": "7" }),
        serde_json::json!({ "$riadchain.type": "bigint", "$riadchain.value": "18446744073709551616" }),
        deep,
    ] {
        let request = pb::CallViewRequest {
            contract_address: contract.clone(),
            method: "echo".into(),
            args_json: serde_json::to_vec(&serde_json::json!({ "payload": value })).unwrap(),
            read_session_id: None,
        };
        // Exercise the same protobuf request and response types as the SDK.
        let request = pb::CallViewRequest::decode(request.encode_to_vec().as_slice()).unwrap();
        let RpcResponse::ContractServiceCallView(response) =
            dispatch_node_request(&mut node, &RpcRequest::ContractServiceCallView(request))
                .unwrap()
        else {
            panic!("expected typed view response");
        };
        let response = pb::CallViewResponse::decode(response.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            response.return_value_json,
            serde_json::to_vec(&value).unwrap()
        );
        assert_eq!(node.state().state_hash().unwrap(), root);
        assert!(
            node.state().contract_storage().is_empty().unwrap(),
            "view writes must be discarded"
        );
    }
}

#[test]
fn native_system_contract_metadata_is_queryable() {
    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    for (address, code) in [
        (
            "0x0000000000000000000000000000000000001000",
            "native token system contract",
        ),
        (
            REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
            "native validator reward vault",
        ),
    ] {
        let RpcResponse::ContractServiceGetState(state) = dispatch_node_request(
            &mut node,
            &RpcRequest::ContractServiceGetState(pb::GetContractStateRequest {
                address: address.to_owned(),
                ..Default::default()
            }),
        )
        .unwrap() else {
            panic!("wrong contract state response");
        };
        let contract = state.contract.unwrap();
        assert_eq!(contract.address, address);
        assert_eq!(contract.code, code);
        assert_eq!(contract.deployed_tx_id, None);
        assert_eq!(contract.upgrade_authority, None);
        assert!(state.storage.is_empty());
    }
}

#[test]
fn sdk_facing_address_file_and_preview_rpcs_are_implemented() {
    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    let code = ": main 1 ;";
    let RpcResponse::ContractServicePreviewDeploy(preview) = dispatch_node_request(
        &mut node,
        &RpcRequest::ContractServicePreviewDeploy(pb::PreviewDeployRequest {
            code: code.into(),
            deployer_address: addr(2).to_string(),
            salt: "sdk-preview".into(),
        }),
    )
    .unwrap() else {
        panic!("wrong preview response");
    };
    assert_eq!(
        preview.contract_address,
        derive_contract_deployment_address(&addr(2), code, "sdk-preview", false)
            .unwrap()
            .to_string()
    );
    let RpcResponse::ChainServiceGetTransactionsByAddress(history) = dispatch_node_request(
        &mut node,
        &RpcRequest::ChainServiceGetTransactionsByAddress(pb::GetTransactionsByAddressRequest {
            address: addr(2).to_string(),
            limit: 10,
            offset: 0,
        }),
    )
    .unwrap() else {
        panic!("wrong history response");
    };
    assert_eq!(history.total, 1);
    assert_eq!(history.transactions[0].status, "confirmed");
    let description = describe_bytes(b"prepared FILE payload").unwrap();
    let RpcResponse::FileServicePrepareFileIntent(prepared) = dispatch_node_request(
        &mut node,
        &RpcRequest::FileServicePrepareFileIntent(pb::PrepareFileIntentRequest {
            sender_address: addr(2).to_string(),
            file: Some(pb::FilePayload {
                cid: description.cid.clone(),
                size: description.size,
                storage: "helia".into(),
                filename: "prepared.txt".into(),
                mime_type: "text/plain".into(),
            }),
            expiry_height: None,
        }),
    )
    .unwrap() else {
        panic!("wrong FILE preparation response");
    };
    let Some(pb::prepare_file_intent_response::Result::Tx(tx)) = prepared.result else {
        panic!("FILE intent missing transaction");
    };
    let prepared_tx = riadchain_node::wire::transaction_from_proto(&tx).unwrap();
    assert_eq!(prepared_tx.tx_type, TransactionType::File);
    let TransactionPayload::File(prepared_file) = prepared_tx.payload else {
        panic!("prepared transaction is not FILE");
    };
    assert_eq!(prepared_file.cid, description.cid);
}

#[test]
fn get_blocks_after_past_tip_returns_empty_batch() {
    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    let RpcResponse::ChainServiceGetBlocksAfter(payload) = dispatch_node_request(
        &mut node,
        &RpcRequest::ChainServiceGetBlocksAfter(pb::GetBlocksAfterRequest {
            height: 0,
            limit: 128,
        }),
    )
    .unwrap() else {
        panic!("wrong blocks response");
    };
    assert!(payload.blocks.is_empty());
}

#[test]
fn local_tip_clock_and_freshness_boundaries_are_readiness_only() {
    let node = RiadNode::from_genesis(
        funded_test_genesis(GenesisConfig {
            production_signers: Default::default(),
            chain_id: chain_id(),
            initial_validator: addr(1),
            protocol_params: ProtocolParams::default(),
            allocations: Vec::new(),
            timestamp_ms: 10_000,
        }),
        NonEmptySignatureVerifier,
    )
    .unwrap();
    let before = node.state().clone();

    let exact_clock_boundary = node.local_tip_health_at(8_000);
    assert!(exact_clock_boundary.clock_sane);
    assert!(!node.local_tip_health_at(7_999).clock_sane);

    let observed_at = exact_clock_boundary.tip_observed_at_ms;
    let window = exact_clock_boundary.freshness_window_ms;
    assert!(node.local_tip_health_at(observed_at + window).tip_fresh);
    assert!(!node.local_tip_health_at(observed_at + window + 1).tip_fresh);
    assert_eq!(node.state(), &before);
}

#[test]
fn succession_accepts_only_the_deterministic_staked_validator() {
    let validator = identity(1);
    let candidate_a = identity(2);
    let candidate_b = identity(3);
    let params = ProtocolParams {
        block_interval_ms: 10_000,
        succession_timeout_ms: 40_000,
        ..ProtocolParams::default()
    };
    let mut node = RiadNode::from_genesis(
        funded_test_genesis(GenesisConfig {
            production_signers: Default::default(),
            chain_id: chain_id(),
            initial_validator: validator.address().clone(),
            protocol_params: params.clone(),
            allocations: vec![
                TxOutput {
                    address: candidate_a.address().clone(),
                    amount_satoshis: params.min_stake_satoshis,
                },
                TxOutput {
                    address: candidate_b.address().clone(),
                    amount_satoshis: params.min_stake_satoshis,
                },
            ],
            timestamp_ms: 0,
        }),
        RuntimeSignatureVerifier::DevnetTransactions,
    )
    .unwrap();
    node.produce_signed_block(10_000, &validator, false, None)
        .unwrap();

    let selected =
        first_successor(node.state(), validator.address(), params.min_stake_satoshis).unwrap();
    let (selected_identity, rejected_identity) = if selected.address == *candidate_a.address() {
        (&candidate_a, &candidate_b)
    } else {
        (&candidate_b, &candidate_a)
    };
    let rejected_stake = node.utxos(rejected_identity.address()).unwrap().remove(0);
    let rejected = node.produce_signed_block(
        50_000,
        rejected_identity,
        true,
        Some(SuccessionProof {
            tx_id: rejected_stake.key.tx_id,
            output_index: rejected_stake.key.output_index,
            amount: rejected_stake.amount,
        }),
    );
    assert!(rejected.is_err());

    node.produce_signed_block(
        50_000,
        selected_identity,
        true,
        Some(SuccessionProof {
            tx_id: selected.key.tx_id,
            output_index: selected.key.output_index,
            amount: selected.amount,
        }),
    )
    .unwrap();
    assert_eq!(node.tip().validator_address, *selected_identity.address());
}

#[test]
fn succession_timeout_boundary_preserves_current_and_successor_rules() {
    let validator = identity(1);
    let successor = identity(2);
    let params = ProtocolParams {
        block_interval_ms: 10_000,
        succession_timeout_ms: 40_000,
        ..ProtocolParams::default()
    };
    let config = funded_test_genesis(GenesisConfig {
        production_signers: Default::default(),
        chain_id: chain_id(),
        initial_validator: validator.address().clone(),
        protocol_params: params.clone(),
        allocations: vec![TxOutput {
            address: successor.address().clone(),
            amount_satoshis: params.min_stake_satoshis,
        }],
        timestamp_ms: 0,
    });
    let mut base =
        RiadNode::from_genesis(config, RuntimeSignatureVerifier::DevnetTransactions).unwrap();
    base.produce_signed_block(10_000, &validator, false, None)
        .unwrap();
    let stake = base.utxos(successor.address()).unwrap().remove(0);
    let proof = SuccessionProof {
        tx_id: stake.key.tx_id,
        output_index: stake.key.output_index,
        amount: stake.amount,
    };

    assert!(
        base.clone()
            .produce_signed_block(19_999, &validator, false, None)
            .unwrap_err()
            .to_string()
            .contains("too early")
    );
    base.clone()
        .produce_signed_block(20_000, &validator, false, None)
        .unwrap();
    assert!(
        base.clone()
            .produce_signed_block(49_999, &successor, true, Some(proof.clone()))
            .unwrap_err()
            .to_string()
            .contains("too early")
    );
    assert!(
        base.clone()
            .produce_signed_block(20_000, &successor, false, None)
            .unwrap_err()
            .to_string()
            .contains("only current validator")
    );
    assert!(
        base.clone()
            .produce_signed_block(20_000, &validator, false, Some(proof.clone()))
            .unwrap_err()
            .to_string()
            .contains("forbidden before timeout")
    );

    base.clone()
        .produce_signed_block(50_000, &validator, false, None)
        .unwrap();
    let mut succeeded = base.clone();
    succeeded
        .produce_signed_block(50_000, &successor, true, Some(proof.clone()))
        .unwrap();
    assert_eq!(succeeded.tip().validator_address, *successor.address());
    assert!(succeeded.tip().is_succession);
    assert!(
        base.clone()
            .produce_signed_block(50_000, &validator, true, Some(proof.clone()))
            .unwrap_err()
            .to_string()
            .contains("current validator must not mark")
    );

    base.clone()
        .produce_signed_block(60_000, &validator, false, None)
        .unwrap();
    base.clone()
        .produce_signed_block(60_001, &validator, false, None)
        .unwrap();
    base.clone()
        .produce_signed_block(90_000, &successor, true, Some(proof.clone()))
        .unwrap();
    base.clone()
        .produce_signed_block(90_001, &successor, true, Some(proof))
        .unwrap();
}

#[test]
fn succession_proof_selection_and_independent_followers_are_deterministic() {
    let validator = identity(1);
    let candidate_a = identity(2);
    let candidate_b = identity(3);
    let unfunded = identity(4);
    let params = ProtocolParams {
        block_interval_ms: 10_000,
        succession_timeout_ms: 40_000,
        ..ProtocolParams::default()
    };
    let below = Amount::from_satoshis(params.min_stake_satoshis.as_u128() - 1);
    let above = Amount::from_satoshis(params.min_stake_satoshis.as_u128() + 1);
    let config = funded_test_genesis(GenesisConfig {
        production_signers: Default::default(),
        chain_id: chain_id(),
        initial_validator: validator.address().clone(),
        protocol_params: params.clone(),
        allocations: vec![
            TxOutput {
                address: validator.address().clone(),
                amount_satoshis: above,
            },
            TxOutput {
                address: candidate_a.address().clone(),
                amount_satoshis: below,
            },
            TxOutput {
                address: candidate_a.address().clone(),
                amount_satoshis: params.min_stake_satoshis,
            },
            TxOutput {
                address: candidate_a.address().clone(),
                amount_satoshis: above,
            },
            TxOutput {
                address: candidate_b.address().clone(),
                amount_satoshis: below,
            },
            TxOutput {
                address: candidate_b.address().clone(),
                amount_satoshis: params.min_stake_satoshis,
            },
            TxOutput {
                address: candidate_b.address().clone(),
                amount_satoshis: above,
            },
            TxOutput {
                address: unfunded.address().clone(),
                amount_satoshis: below,
            },
        ],
        timestamp_ms: 0,
    });
    let mut base =
        RiadNode::from_genesis(config.clone(), RuntimeSignatureVerifier::DevnetTransactions)
            .unwrap();
    base.produce_signed_block(10_000, &validator, false, None)
        .unwrap();

    let selected =
        first_successor(base.state(), validator.address(), params.min_stake_satoshis).unwrap();
    assert_ne!(selected.address, *validator.address());
    let (selected_identity, wrong_trusted) = if selected.address == *candidate_a.address() {
        (&candidate_a, &candidate_b)
    } else {
        (&candidate_b, &candidate_a)
    };
    let selected_utxos = base.utxos(selected_identity.address()).unwrap();
    let selected_qualifying = selected_utxos
        .iter()
        .min_by_key(|utxo| utxo.key.clone())
        .unwrap();
    assert_eq!(&selected, selected_qualifying);
    let alternate = selected_utxos
        .iter()
        .find(|utxo| utxo.amount >= params.min_stake_satoshis && utxo.key != selected.key)
        .unwrap();
    let proof = SuccessionProof {
        tx_id: selected.key.tx_id.clone(),
        output_index: selected.key.output_index,
        amount: selected.amount,
    };

    let mut producer = base.clone();
    producer
        .produce_signed_block(50_000, selected_identity, true, Some(proof.clone()))
        .unwrap();
    let valid = producer.tip().clone();
    let mut follower_a = base.clone();
    let mut follower_b =
        RiadNode::from_genesis(config, RuntimeSignatureVerifier::DevnetTransactions).unwrap();
    follower_b.accept_block(base.tip().clone()).unwrap();
    follower_a.accept_block(valid.clone()).unwrap();
    follower_b.accept_block(valid.clone()).unwrap();
    assert_eq!(follower_a.tip(), follower_b.tip());
    assert_eq!(follower_a.state(), follower_b.state());
    assert_eq!(
        follower_a.state().state_hash().unwrap(),
        follower_b.state().state_hash().unwrap()
    );
    follower_a.state().validate_materialization().unwrap();
    follower_b.state().validate_materialization().unwrap();

    let mut missing_marker = valid.clone();
    missing_marker.is_succession = false;
    resign_block(&mut missing_marker, selected_identity);
    let mut invalid_follower_a = base.clone();
    let mut invalid_follower_b = base.clone();
    for follower in [&mut invalid_follower_a, &mut invalid_follower_b] {
        assert!(
            follower
                .accept_block(missing_marker.clone())
                .unwrap_err()
                .to_string()
                .contains("must mark succession")
        );
    }

    let mut missing_proof = valid.clone();
    missing_proof.succession_proof = None;
    resign_block(&mut missing_proof, selected_identity);
    assert!(
        base.clone()
            .accept_block(missing_proof)
            .unwrap_err()
            .to_string()
            .contains("missing stake proof")
    );

    let mut non_selected_proof = valid.clone();
    non_selected_proof.succession_proof = Some(SuccessionProof {
        tx_id: alternate.key.tx_id.clone(),
        output_index: alternate.key.output_index,
        amount: alternate.amount,
    });
    resign_block(&mut non_selected_proof, selected_identity);
    assert!(
        base.clone()
            .accept_block(non_selected_proof)
            .unwrap_err()
            .to_string()
            .contains("deterministic stake output")
    );

    let mut mismatched_amount = valid.clone();
    mismatched_amount.succession_proof.as_mut().unwrap().amount = above;
    resign_block(&mut mismatched_amount, selected_identity);
    assert!(
        base.clone()
            .accept_block(mismatched_amount)
            .unwrap_err()
            .to_string()
            .contains("amount does not match")
    );

    let wrong_stake = base.utxos(wrong_trusted.address()).unwrap().remove(0);
    let mut wrong_validator = valid.clone();
    wrong_validator.succession_proof = Some(SuccessionProof {
        tx_id: wrong_stake.key.tx_id,
        output_index: wrong_stake.key.output_index,
        amount: wrong_stake.amount,
    });
    resign_block(&mut wrong_validator, wrong_trusted);
    assert!(
        base.clone()
            .accept_block(wrong_validator)
            .unwrap_err()
            .to_string()
            .contains("deterministic successor")
    );

    let unfunded_stake = base.utxos(unfunded.address()).unwrap().remove(0);
    let mut unfunded_block = valid;
    unfunded_block.succession_proof = Some(SuccessionProof {
        tx_id: unfunded_stake.key.tx_id,
        output_index: unfunded_stake.key.output_index,
        amount: unfunded_stake.amount,
    });
    resign_block(&mut unfunded_block, &unfunded);
    let before_hash = base.state().state_hash().unwrap();
    assert!(
        base.clone()
            .accept_block(unfunded_block)
            .unwrap_err()
            .to_string()
            .contains("minimum confirmed")
    );
    assert_eq!(base.state().state_hash().unwrap(), before_hash);

    let mut spending = base.clone();
    spending
        .submit_transaction(signable_transfer(
            &chain_id(),
            selected.key.tx_id,
            selected.key.output_index,
            selected.address,
            addr(9),
            Amount::from_satoshis(1),
        ))
        .unwrap();
    assert!(
        spending
            .produce_signed_block(50_000, selected_identity, true, Some(proof))
            .unwrap_err()
            .to_string()
            .contains("cannot be spent")
    );
}

#[test]
fn successor_selection_ignores_allocation_configuration_order() {
    let current = addr(5);
    let low = addr(1);
    let high = addr(9);
    let minimum = ProtocolParams::default().min_stake_satoshis;
    let allocations = [
        TxOutput {
            address: current.clone(),
            amount_satoshis: minimum,
        },
        TxOutput {
            address: low.clone(),
            amount_satoshis: minimum,
        },
        TxOutput {
            address: high.clone(),
            amount_satoshis: minimum,
        },
    ];
    let orders = [
        vec![
            allocations[0].clone(),
            allocations[1].clone(),
            allocations[2].clone(),
        ],
        vec![
            allocations[0].clone(),
            allocations[2].clone(),
            allocations[1].clone(),
        ],
        vec![
            allocations[1].clone(),
            allocations[0].clone(),
            allocations[2].clone(),
        ],
        vec![
            allocations[1].clone(),
            allocations[2].clone(),
            allocations[0].clone(),
        ],
        vec![
            allocations[2].clone(),
            allocations[0].clone(),
            allocations[1].clone(),
        ],
        vec![
            allocations[2].clone(),
            allocations[1].clone(),
            allocations[0].clone(),
        ],
    ];

    let selected = orders
        .into_iter()
        .map(|allocations| {
            let node = RiadNode::from_genesis(
                funded_test_genesis(GenesisConfig {
                    production_signers: Default::default(),
                    chain_id: chain_id(),
                    initial_validator: current.clone(),
                    protocol_params: ProtocolParams::default(),
                    allocations,
                    timestamp_ms: 0,
                }),
                NonEmptySignatureVerifier,
            )
            .unwrap();
            first_successor(node.state(), &current, minimum).unwrap()
        })
        .collect::<Vec<_>>();

    assert!(
        selected
            .iter()
            .all(|utxo| utxo.address == high && utxo.amount == minimum)
    );
}

#[test]
fn unixfs_cid_matches_typescript_golden_boundaries() {
    let empty = Vec::<u8>::new();
    assert_eq!(
        describe_bytes(&empty).unwrap().cid,
        "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
    );

    let one_chunk = vec![0u8; 1024 * 1024];
    assert_eq!(
        describe_bytes(&one_chunk).unwrap().cid,
        "bafkreibq4fevl27rgurgnxbp7adh42aqiyd6ouflxhj3gzmcxcxzbh6lla"
    );

    let two_chunks = vec![0u8; 1024 * 1024 + 1];
    assert_eq!(
        describe_bytes(&two_chunks).unwrap().cid,
        "bafybeihd4yzq7n5umhjngdum4r6k2to7egxfkf2jz6thvwzf6djus22cmq"
    );

    let mut inc = vec![0u8; 1024 * 1024 + 1];
    for (index, byte) in inc.iter_mut().enumerate() {
        *byte = (index & 0xff) as u8;
    }
    assert_eq!(
        describe_bytes(&inc).unwrap().cid,
        "bafybeidilpoket5zygjfcrvh76gvmez7iwgzmf55stwnofqxvprkyjlf7y"
    );
}

#[test]
fn protobuf_transaction_and_block_response_round_trip() {
    let chain = chain_id();
    let tx = signable_transfer(
        &chain,
        TransactionId::parse("a".repeat(64)).unwrap(),
        0,
        addr(2),
        addr(3),
        Amount::from_satoshis(100_000),
    );
    let encoded = encode_transaction(&tx).unwrap();
    assert_eq!(decode_transaction(&encoded).unwrap(), tx);

    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    node.produce_block(10_000).unwrap();
    let block = node.block_by_height(1).unwrap().clone();
    let encoded = pb::GetBlocksAfterResponse {
        blocks: vec![pb::Block::from(&block)],
    }
    .encode_to_vec();
    assert_eq!(decode_blocks_after_response(&encoded).unwrap(), vec![block]);
}

#[test]
fn connect_stream_decoder_handles_end_and_rejects_compression_flags() {
    let message = b"payload";
    let mut stream = riadchain_node::wire::encode_connect_envelope(message).unwrap();
    stream.extend_from_slice(&[0x02, 0, 0, 0, 2, b'{', b'}']);
    assert_eq!(
        riadchain_node::wire::decode_request_body(
            riadchain_node::wire::RequestEncoding::ProtoStream,
            &stream,
        )
        .unwrap(),
        vec![message.to_vec()]
    );

    let compressed = [0x01, 0, 0, 0, 0];
    assert!(
        riadchain_node::wire::decode_request_body(
            riadchain_node::wire::RequestEncoding::ProtoStream,
            &compressed,
        )
        .is_err()
    );
}

#[test]
fn default_block_header_page_is_transport_independent() {
    let mut node = node_with_alloc(Amount::from_satoshis(1_000_000));
    let request = RpcRequest::ChainServiceGetBlockHeaders(pb::GetBlockHeadersRequest::default());
    let response = dispatch_node_request(&mut node, &request).unwrap();
    let proto_request =
        RpcRequest::decode("/riadchain.v1.ChainService/GetBlockHeaders", &[]).unwrap();
    let proto_response = dispatch_node_request(&mut node, &proto_request).unwrap();
    let RpcResponse::ChainServiceGetBlockHeaders(headers) = &response else {
        panic!("wrong header response");
    };
    assert_eq!(headers.headers.len(), 1);
    assert_eq!(proto_response, response);
    let zero_response = dispatch_node_request(
        &mut node,
        &RpcRequest::ChainServiceGetBlockHeaders(pb::GetBlockHeadersRequest {
            limit: 0,
            ..Default::default()
        }),
    )
    .unwrap();
    assert_eq!(zero_response, response);
}

#[test]
fn default_contract_event_page_is_transport_independent() {
    let mut node = node_with_alloc(Amount::from_satoshis(100_000_000));
    let owner = addr(2);
    let deploy = contract_transaction(
        node.utxos(&owner).unwrap().remove(0),
        owner.clone(),
        ContractPayload::Deploy {
            code: ": main \"ok\" \"observed\" emit-event ;".to_owned(),
            salt: "event-page-defaults".to_owned(),
            upgrade_authority: None,
        },
        Amount::from_satoshis(90_000_000),
        1,
    );
    node.submit_transaction(deploy).unwrap();
    node.produce_block(10_000).unwrap();
    let contract = node
        .state()
        .contracts()
        .keys()
        .next()
        .unwrap()
        .unwrap()
        .clone();
    let call = contract_transaction(
        node.utxos(&owner).unwrap().remove(0),
        owner,
        ContractPayload::Call {
            contract_address: contract,
            method: "main".to_owned(),
            data: serde_json::json!({}),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
        Amount::from_satoshis(80_000_000),
        2,
    );
    node.submit_transaction(call).unwrap();
    node.produce_block(20_000).unwrap();
    let request = RpcRequest::ContractServiceGetEvents(pb::GetContractEventsRequest::default());
    let response = dispatch_node_request(&mut node, &request).unwrap();
    let RpcResponse::ContractServiceGetEvents(default_page) = &response else {
        panic!("wrong events response");
    };
    assert_eq!(default_page.limit, 100);
    assert!(!default_page.events.is_empty());
    for request in [
        RpcRequest::ContractServiceGetEvents(pb::GetContractEventsRequest {
            limit: 0,
            ..Default::default()
        }),
        RpcRequest::decode("/riadchain.v1.ContractService/GetEvents", &[]).unwrap(),
    ] {
        assert_eq!(
            dispatch_node_request(&mut node, &request).unwrap(),
            response
        );
    }
    let RpcResponse::ContractServiceGetEvents(one_event) = dispatch_node_request(
        &mut node,
        &RpcRequest::ContractServiceGetEvents(pb::GetContractEventsRequest {
            limit: 1,
            ..Default::default()
        }),
    )
    .unwrap() else {
        panic!("wrong events response");
    };
    assert_eq!(one_event.limit, 1);
    assert_eq!(one_event.events.len(), 1);
    let RpcResponse::ContractServiceGetEvents(next_page) = dispatch_node_request(
        &mut node,
        &RpcRequest::ContractServiceGetEvents(pb::GetContractEventsRequest {
            limit: 1,
            offset: 1,
            ..Default::default()
        }),
    )
    .unwrap() else {
        panic!("wrong events response");
    };
    assert!(next_page.events.is_empty());
    assert!(!next_page.has_more);
}
