use riadchain_node::canonical::calculate_transaction_id;
use riadchain_node::consensus::{
    next_succession_timestamp, production_eligible, selected_successor_at,
    validate_live_block_clock, validate_validator_succession,
};
use riadchain_node::crypto::{NodeIdentity, RuntimeSignatureVerifier};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::state::Utxo;
use riadchain_node::{
    Address, Amount, ChainId, GenesisConfig, RiadNode, SuccessionProof, Transaction, TransactionId,
    TransactionPayload, TransactionType, TxInput, TxOutput,
};

fn identity(index: u8) -> NodeIdentity {
    NodeIdentity::from_private_key_hex(&format!("{index:064x}")).unwrap()
}

const FUNDING_UNIT: u128 = 1_000_000;

fn coins(units: u128) -> Amount {
    Amount::from_satoshis(units * FUNDING_UNIT)
}

fn output(address: &Address, amount: u128) -> TxOutput {
    TxOutput {
        address: address.clone(),
        amount_satoshis: coins(amount),
    }
}

fn config(allocations: Vec<TxOutput>) -> GenesisConfig {
    let mut params = ProtocolParams {
        succession_timeout_ms: 30_000,
        min_stake_satoshis: coins(100),
        ..ProtocolParams::default()
    };
    params.fee_schedule.base_fee_satoshis = coins(1);
    params.fee_schedule.byte_rate_satoshis = Amount::ZERO;
    GenesisConfig {
        production_signers: Default::default(),
        chain_id: ChainId::parse("funded-succession-test").unwrap(),
        initial_validator: identity(1).address().clone(),
        protocol_params: params,
        allocations,
        timestamp_ms: 0,
    }
}

fn node(allocations: Vec<TxOutput>) -> RiadNode<RuntimeSignatureVerifier> {
    RiadNode::from_genesis(
        config(allocations),
        RuntimeSignatureVerifier::DevnetTransactions,
    )
    .unwrap()
}

fn proof(utxo: Utxo) -> SuccessionProof {
    SuccessionProof {
        tx_id: utxo.key.tx_id,
        output_index: utxo.key.output_index,
        amount: utxo.amount,
    }
}

#[test]
fn aggregate_fragmented_funding_can_succeed_and_replay_without_enrollment() {
    let primary = identity(1);
    let rescue = identity(2);
    let allocations = vec![
        output(primary.address(), 100),
        output(rescue.address(), 40),
        output(rescue.address(), 60),
    ];
    let mut producer = node(allocations.clone());
    let mut replica = node(allocations);
    let selected = selected_successor_at(
        producer.state(),
        primary.address(),
        coins(100),
        0,
        30_000,
        30_000,
    )
    .unwrap()
    .unwrap();
    assert_eq!(selected.address, *rescue.address());
    assert_eq!(selected.amount, coins(40));
    assert_eq!(selected.key.output_index, 1);
    let receipt = producer
        .produce_signed_block(30_000, &rescue, true, Some(proof(selected)))
        .unwrap();
    replica.accept_block(producer.tip().clone()).unwrap();
    assert_eq!(replica.tip().hash, receipt.block_hash);
    assert_eq!(replica.state(), producer.state());
}

#[test]
fn missing_candidate_yields_to_next_window_and_rotation_wraps() {
    let primary = identity(1);
    let a = identity(2);
    let b = identity(3);
    let mut network = node(vec![
        output(primary.address(), 100),
        output(a.address(), 100),
        output(b.address(), 100),
    ]);
    let at = |timestamp| {
        selected_successor_at(
            network.state(),
            primary.address(),
            coins(100),
            0,
            timestamp,
            30_000,
        )
        .unwrap()
    };
    assert!(at(29_999).is_none());
    let first = at(30_000).unwrap();
    assert_eq!(at(59_999).unwrap(), first);
    let second = at(60_000).unwrap();
    assert_ne!(first.address, second.address);
    assert_eq!(at(89_999).unwrap(), second);
    assert_eq!(at(90_000).unwrap(), first);
    assert_eq!(
        next_succession_timestamp(
            network.state(),
            primary.address(),
            &second.address,
            coins(100),
            0,
            30_000,
            30_000,
        )
        .unwrap(),
        Some(60_000)
    );
    let second_identity = if second.address == *a.address() {
        &a
    } else {
        &b
    };
    assert!(
        network
            .clone()
            .produce_signed_block(30_000, second_identity, true, Some(proof(second.clone())))
            .is_err()
    );
    network
        .produce_signed_block(60_000, second_identity, true, Some(proof(second)))
        .unwrap();
    assert_eq!(network.tip().validator_address, *second_identity.address());
}

#[test]
fn empty_wallets_and_contract_namespaces_cannot_produce() {
    let primary = identity(1);
    let empty = identity(2);
    let contracts = [
        Address::parse("0xc000000000000000000000000000000000000001").unwrap(),
        Address::parse("0xc100000000000000000000000000000000000001").unwrap(),
        Address::parse("0x0000000000000000000000000000000000001000").unwrap(),
    ];
    let mut allocations = vec![output(primary.address(), 100)];
    allocations.extend(contracts.iter().map(|address| output(address, 1_000)));
    let mut network = node(allocations);
    for address in contracts.iter().chain(std::iter::once(empty.address())) {
        assert!(!production_eligible(network.state(), address, coins(100)).unwrap());
        assert_eq!(
            next_succession_timestamp(
                network.state(),
                primary.address(),
                address,
                coins(100),
                0,
                300_000,
                30_000,
            )
            .unwrap(),
            None
        );
    }
    assert!(
        selected_successor_at(
            network.state(),
            primary.address(),
            coins(100),
            0,
            300_000,
            30_000,
        )
        .unwrap()
        .is_none()
    );
    assert!(
        network
            .produce_signed_block(300_000, &empty, true, None)
            .unwrap_err()
            .to_string()
            .contains("minimum confirmed")
    );
}

#[test]
fn current_producer_recovers_after_long_downtime_but_rewards_do_not_replace_funding() {
    let primary = identity(1);
    let recipient = identity(2);
    let mut network = node(vec![output(primary.address(), 100)]);
    network
        .produce_signed_block(10_000_000, &primary, false, None)
        .unwrap();
    let spend = network.utxos(primary.address()).unwrap().remove(0);
    let mut transfer = Transaction {
        id: TransactionId::parse("00".repeat(32)).unwrap(),
        chain_id: network.tip().chain_id.clone(),
        tx_type: TransactionType::Transfer,
        inputs: vec![TxInput {
            tx_id: spend.key.tx_id,
            output_index: spend.key.output_index,
            address: primary.address().clone(),
            signature: "fixture-signature".to_owned(),
        }],
        outputs: vec![output(recipient.address(), 99)],
        payload: TransactionPayload::Transfer,
        timestamp_ms: 10_010_000,
        expiry_height: None,
        gas_limit: None,
    };
    transfer.id = TransactionId::parse(calculate_transaction_id(&transfer).unwrap()).unwrap();
    network.submit_transaction(transfer).unwrap();
    network
        .produce_signed_block(10_010_000, &primary, false, None)
        .unwrap();
    assert_eq!(network.balance(primary.address()).unwrap(), Amount::ZERO);
    assert!(
        !network
            .validator_reward_balance(primary.address())
            .unwrap()
            .is_zero()
    );
    assert!(
        network
            .produce_signed_block(10_020_000, &primary, false, None)
            .unwrap_err()
            .to_string()
            .contains("minimum confirmed")
    );
    let previous_tip = network.tip().clone();
    let previous_state = network.state().clone();
    assert!(
        network
            .produce_block(10_020_000)
            .unwrap_err()
            .to_string()
            .contains("minimum confirmed")
    );
    assert_eq!(network.tip(), &previous_tip);
    assert_eq!(network.state(), &previous_state);
    assert!(validate_live_block_clock(10_000_000, 1).is_err());
}

#[test]
fn simulation_uses_the_current_producer_after_succession_without_mutating_the_node() {
    let primary = identity(1);
    let rescue = identity(2);
    let recipient = identity(3);
    let mut network = node(vec![
        output(primary.address(), 100),
        output(rescue.address(), 200),
    ]);
    let selected = selected_successor_at(
        network.state(),
        primary.address(),
        coins(100),
        0,
        30_000,
        30_000,
    )
    .unwrap()
    .unwrap();
    network
        .produce_signed_block(30_000, &rescue, true, Some(proof(selected)))
        .unwrap();
    let spend = network.utxos(rescue.address()).unwrap().remove(0);
    let mut transfer = Transaction {
        id: TransactionId::parse("00".repeat(32)).unwrap(),
        chain_id: network.tip().chain_id.clone(),
        tx_type: TransactionType::Transfer,
        inputs: vec![TxInput {
            tx_id: spend.key.tx_id,
            output_index: spend.key.output_index,
            address: rescue.address().clone(),
            signature: "fixture-signature".to_owned(),
        }],
        outputs: vec![
            output(rescue.address(), 100),
            output(recipient.address(), 99),
        ],
        payload: TransactionPayload::Transfer,
        timestamp_ms: 40_000,
        expiry_height: None,
        gas_limit: None,
    };
    transfer.id = TransactionId::parse(calculate_transaction_id(&transfer).unwrap()).unwrap();
    let previous_tip = network.tip().clone();
    let previous_state = network.state().clone();
    let receipt = network.simulate_transaction(transfer).unwrap();
    assert!(receipt.success, "simulation failed: {receipt:?}");
    assert_eq!(network.tip(), &previous_tip);
    assert_eq!(network.state(), &previous_state);
    assert_eq!(network.balance(recipient.address()).unwrap(), Amount::ZERO);
}

#[test]
fn succession_preserves_exact_representative_and_same_block_spend_protection() {
    let primary = identity(1);
    let rescue = identity(2);
    let network = node(vec![
        output(primary.address(), 100),
        output(rescue.address(), 40),
        output(rescue.address(), 60),
    ]);
    let selected = selected_successor_at(
        network.state(),
        primary.address(),
        coins(100),
        0,
        30_000,
        30_000,
    )
    .unwrap()
    .unwrap();
    let previous = network.tip().clone();
    let mut block = previous.clone();
    block.index += 1;
    block.timestamp_ms = 30_000;
    block.validator_address = rescue.address().clone();
    block.is_succession = true;
    block.succession_proof = Some(proof(selected.clone()));
    block.transactions.clear();
    validate_validator_succession(
        network.state(),
        &previous,
        &block,
        network.state().protocol_params(),
    )
    .unwrap();
    block.succession_proof.as_mut().unwrap().amount = coins(100);
    assert!(
        validate_validator_succession(
            network.state(),
            &previous,
            &block,
            network.state().protocol_params()
        )
        .unwrap_err()
        .to_string()
        .contains("amount does not match")
    );
    block.succession_proof = Some(proof(selected.clone()));
    let mut consuming = previous.transactions[0].clone();
    consuming.inputs.push(TxInput {
        tx_id: selected.key.tx_id,
        output_index: selected.key.output_index,
        address: rescue.address().clone(),
        signature: "fixture-signature".to_owned(),
    });
    block.transactions.push(consuming);
    assert!(
        validate_validator_succession(
            network.state(),
            &previous,
            &block,
            network.state().protocol_params()
        )
        .unwrap_err()
        .to_string()
        .contains("cannot be spent")
    );
}

#[test]
fn successor_schedule_checks_overflow_and_backwards_timestamps() {
    let primary = identity(1);
    let rescue = identity(2);
    let network = node(vec![
        output(primary.address(), 100),
        output(rescue.address(), 100),
    ]);
    assert!(
        selected_successor_at(
            network.state(),
            primary.address(),
            coins(100),
            10,
            9,
            30_000
        )
        .is_err()
    );
    assert!(
        selected_successor_at(network.state(), primary.address(), coins(100), 0, 30_000, 0)
            .is_err()
    );
    assert!(
        next_succession_timestamp(
            network.state(),
            primary.address(),
            rescue.address(),
            coins(100),
            u64::MAX - 29_999,
            u64::MAX,
            30_000
        )
        .is_err()
    );
    assert_eq!(
        next_succession_timestamp(
            network.state(),
            primary.address(),
            rescue.address(),
            coins(100),
            0,
            10_000_123,
            30_000
        )
        .unwrap(),
        Some(10_000_123)
    );
}
