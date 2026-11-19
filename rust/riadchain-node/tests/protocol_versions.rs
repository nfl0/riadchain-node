use riadchain_node::canonical::calculate_block_hash;
use riadchain_node::crypto::{BlockSigner, NodeIdentity, RuntimeSignatureVerifier};
use riadchain_node::protocol::ProtocolParams;
use riadchain_node::protocol_version::{
    INITIAL_PROTOCOL_VERSION, MAX_PROTOCOL_ACTIVATIONS, ProtocolActivation,
    ProtocolUpgradeSchedule, SUPPORTED_PROTOCOL_VERSIONS, ensure_protocol_version_supported,
    protocol_version_is_compatible, supports_protocol_version,
};
use riadchain_node::{Amount, BlockHash, ChainId, GenesisConfig, NodeError, RiadNode, TxOutput};

fn identity() -> NodeIdentity {
    NodeIdentity::from_private_key_hex(&format!("{:064x}", 1)).unwrap()
}

fn schedule(activations: &[(u32, u64)]) -> ProtocolUpgradeSchedule {
    ProtocolUpgradeSchedule::from_activations(
        activations
            .iter()
            .map(
                |&(target_protocol_version, activation_height)| ProtocolActivation {
                    target_protocol_version,
                    activation_height,
                },
            )
            .collect(),
    )
    .unwrap()
}

fn node(schedule: ProtocolUpgradeSchedule) -> RiadNode<RuntimeSignatureVerifier> {
    RiadNode::from_genesis_with_protocol_schedule(
        GenesisConfig {
            production_signers: Default::default(),
            chain_id: ChainId::parse("protocol-version-test").unwrap(),
            initial_validator: identity().address().clone(),
            protocol_params: ProtocolParams::regtest(),
            allocations: vec![TxOutput {
                address: identity().address().clone(),
                amount_satoshis: Amount::from_satoshis(100_000_000_000),
            }],
            timestamp_ms: 0,
        },
        RuntimeSignatureVerifier::DevnetTransactions,
        schedule,
    )
    .unwrap()
}

fn produce(node: &mut RiadNode<RuntimeSignatureVerifier>) {
    node.produce_signed_block(
        (node.tip().index + 1) * node.state().protocol_params().block_interval_ms,
        &identity(),
        false,
        None,
    )
    .unwrap();
}

#[test]
fn local_schedule_is_bounded_forward_only_and_independent_of_release_metadata() {
    assert_eq!(INITIAL_PROTOCOL_VERSION, 1);
    assert_eq!(SUPPORTED_PROTOCOL_VERSIONS, &[1, 2, 3]);
    assert!(supports_protocol_version(1));
    assert!(supports_protocol_version(2));
    assert!(supports_protocol_version(3));
    assert!(!supports_protocol_version(4));
    assert_eq!(
        ensure_protocol_version_supported(1, 0)
            .unwrap()
            .block_interval_ms(riadchain_node::NetworkMode::Private),
        10_000
    );
    // Compatibility reports declared support, independently of release metadata.
    assert!(protocol_version_is_compatible(2, &[1, 2]));
    assert!(!protocol_version_is_compatible(2, &[1]));

    let empty = ProtocolUpgradeSchedule::default();
    assert_eq!(empty.version_at(u64::MAX), 1);
    assert_eq!(empty.activation_height_at(u64::MAX), 0);
    assert!(empty.next_activation_after(0).is_none());
    let future = schedule(&[(2, 5), (4, 20)]);
    assert_eq!(future.version_at(0), 1);
    assert_eq!(future.version_at(4), 1);
    assert_eq!(future.version_at(5), 2);
    assert_eq!(future.version_at(19), 2);
    assert_eq!(future.version_at(20), 4);
    assert_eq!(future.activation_height_at(19), 5);
    assert_eq!(future.next_activation_after(5), future.activations().get(1));
    assert!(future.ensure_supported_at(4).is_ok());
    assert!(future.ensure_supported_at(19).is_ok());
    assert!(future.validate_block_version(5, 2).is_ok());
    assert!(future.validate_block_version(4, 1).is_ok());
    assert!(matches!(
        future.validate_block_version(5, 1),
        Err(NodeError::Consensus(_))
    ));
    assert!(matches!(
        future.validate_block_version(20, 4),
        Err(NodeError::UnsupportedProtocolVersion {
            protocol_version: 4,
            activation_height: 20,
        })
    ));
    assert!(matches!(
        future.ensure_supported_at(20),
        Err(NodeError::UnsupportedProtocolVersion {
            protocol_version: 4,
            activation_height: 20,
        })
    ));

    for invalid in [
        vec![(0, 5)],
        vec![(1, 5)],
        vec![(2, 0)],
        vec![(2, 5), (3, 5)],
        vec![(2, 5), (3, 4)],
        vec![(3, 5), (2, 10)],
        vec![(2, 5), (2, 10)],
    ] {
        let activations = invalid
            .into_iter()
            .map(
                |(target_protocol_version, activation_height)| ProtocolActivation {
                    target_protocol_version,
                    activation_height,
                },
            )
            .collect();
        assert!(ProtocolUpgradeSchedule::from_activations(activations).is_err());
    }
    let oversized = (0..=MAX_PROTOCOL_ACTIVATIONS)
        .map(|offset| ProtocolActivation {
            target_protocol_version: u32::try_from(offset).unwrap() + 2,
            activation_height: u64::try_from(offset).unwrap() + 1,
        })
        .collect();
    assert!(ProtocolUpgradeSchedule::from_activations(oversized).is_err());
    let parsed = serde_json::from_value::<ProtocolUpgradeSchedule>(serde_json::json!([
        { "targetProtocolVersion": 2, "activationHeight": 5 }
    ]))
    .unwrap();
    assert_eq!(parsed, schedule(&[(2, 5)]));
    assert!(
        serde_json::from_value::<ProtocolUpgradeSchedule>(serde_json::json!([
            { "targetProtocolVersion": 2, "activationHeight": 5, "binaryVersion": "2.0.0" }
        ]))
        .is_err()
    );
}

#[test]
fn replicas_replay_the_agreed_schedule_and_reject_disagreement_before_mutation() {
    let agreed = schedule(&[(2, 5)]);
    let mut producer = node(agreed.clone());
    let mut replica = node(agreed);
    let mut disagreeing = node(schedule(&[(2, 3)]));
    assert_eq!(producer.tip().protocol_version, 1);
    assert_eq!(producer.state(), disagreeing.state());
    for height in 1..=6 {
        produce(&mut producer);
        replica.accept_block(producer.tip().clone()).unwrap();
        assert_eq!(replica.state(), producer.state());
        assert_eq!(replica.tip(), producer.tip());
        let expected_version = if height < 5 { 1 } else { 2 };
        assert_eq!(producer.tip().protocol_version, expected_version);
        assert_eq!(producer.state().active_protocol_version(), expected_version);
        assert_eq!(
            producer.state().state_hash().unwrap(),
            producer.tip().state_hash
        );
        if height < 3 {
            disagreeing.accept_block(producer.tip().clone()).unwrap();
        } else if height == 3 {
            let before_state = disagreeing.state().clone();
            let before_tip = disagreeing.tip().clone();
            assert!(matches!(
                disagreeing.accept_block(producer.tip().clone()),
                Err(NodeError::Consensus(reason)) if reason.contains("block protocol version mismatch")
            ));
            assert_eq!(disagreeing.state(), &before_state);
            assert_eq!(disagreeing.tip(), &before_tip);
        }
    }
}

#[test]
fn unsupported_activation_stops_production_and_replay_without_state_changes() {
    let agreed = schedule(&[(4, 5)]);
    let mut producer = node(agreed.clone());
    let mut replica = node(agreed);
    for _ in 0..4 {
        produce(&mut producer);
        replica.accept_block(producer.tip().clone()).unwrap();
    }
    let before_state = producer.state().clone();
    let before_tip = producer.tip().clone();
    let error = producer
        .produce_signed_block(
            5 * producer.state().protocol_params().block_interval_ms,
            &identity(),
            false,
            None,
        )
        .unwrap_err();
    assert!(matches!(
        error,
        NodeError::UnsupportedProtocolVersion {
            protocol_version: 4,
            activation_height: 5,
        }
    ));
    assert_eq!(producer.state(), &before_state);
    assert_eq!(producer.tip(), &before_tip);

    // A signed unsupported header fixture proves fail-stop admission, not future-rule execution.
    let mut unsupported = before_tip.clone();
    unsupported.index = 5;
    unsupported.protocol_version = 4;
    unsupported.previous_hash = before_tip.hash;
    unsupported.timestamp_ms = 5 * producer.state().protocol_params().block_interval_ms;
    unsupported.hash = BlockHash::parse(calculate_block_hash(&unsupported).unwrap()).unwrap();
    unsupported.validator_signature = identity().sign_block(&unsupported).unwrap();
    let replica_state = replica.state().clone();
    let replica_tip = replica.tip().clone();
    assert!(matches!(
        replica.accept_block(unsupported),
        Err(NodeError::UnsupportedProtocolVersion {
            protocol_version: 4,
            activation_height: 5,
        })
    ));
    assert_eq!(replica.state(), &replica_state);
    assert_eq!(replica.tip(), &replica_tip);
}
