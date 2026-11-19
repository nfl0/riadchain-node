use super::*;
use crate::protocol_version::ProtocolActivation;
use crate::transaction::CapabilityAuthorization;

fn address(number: u64) -> Address {
    Address::parse(format!("0x{number:040x}")).unwrap()
}

fn fixture(
    rules: ProtocolRules,
) -> (
    TransactionExecutor<NonEmptySignatureVerifier>,
    ChainState,
    Block,
    Address,
    Address,
    Address,
) {
    let schedule = if matches!(rules, ProtocolRules::V2 | ProtocolRules::V3) {
        ProtocolUpgradeSchedule::from_activations(vec![ProtocolActivation {
            target_protocol_version: rules.version(),
            activation_height: 1,
        }])
        .unwrap()
    } else {
        ProtocolUpgradeSchedule::default()
    };
    let executor =
        TransactionExecutor::with_protocol_schedule(NonEmptySignatureVerifier, schedule).unwrap();
    let owner = address(1);
    let validator = address(2);
    let contract = Address::parse("0xc022222222222222222222222222222222222222").unwrap();
    let mut state = ChainState::new(ProtocolParams::regtest()).unwrap();
    // The first outpoint belongs to the contract, so corrupting its embedded key
    // leaves the ordinary sender's funding and input checks untouched.
    let genesis = executor
        .apply_genesis_allocations(
            &mut state,
            &ChainId::parse("operational-failure-test").unwrap(),
            vec![
                TxOutput {
                    address: contract.clone(),
                    amount_satoshis: Amount::from_satoshis(10_000),
                },
                TxOutput {
                    address: owner.clone(),
                    amount_satoshis: Amount::from_satoshis(1_000_000_000),
                },
                TxOutput {
                    address: validator.clone(),
                    amount_satoshis: Amount::from_satoshis(1_000_000_000),
                },
            ],
            0,
            &validator,
            &BTreeMap::new(),
        )
        .unwrap();
    StateTransition::default()
        .apply(
            &mut state,
            StateEffect::Contract {
                address: contract.clone(),
                before: None,
                after: Some(ContractRecord {
                    address: contract.clone(),
                    code: ": main 7 \"touched\" store-storage 1 \"recipient\" msg@ transfer! ;"
                        .into(),
                    deployed_tx_id: TransactionId::parse("a".repeat(64)).unwrap(),
                    upgrade_authority: Some(owner.clone()),
                }),
            },
        )
        .unwrap();
    (executor, state, genesis, owner, validator, contract)
}

fn call(genesis: &Block, owner: &Address, contract: &Address) -> Transaction {
    let mut tx = Transaction {
        id: TransactionId::parse("0".repeat(64)).unwrap(),
        chain_id: genesis.chain_id.clone(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: genesis.transactions[0].id.clone(),
            output_index: 1,
            address: owner.clone(),
            signature: "signed".to_owned(),
        }],
        outputs: Vec::new(),
        payload: TransactionPayload::Contract(ContractPayload::Call {
            contract_address: contract.clone(),
            method: "run".to_owned(),
            data: serde_json::json!({ "recipient": address(3) }),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        }),
        timestamp_ms: 100,
        expiry_height: None,
        gas_limit: Some(50_000),
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

fn scheduled(state: &ChainState, owner: &Address, contract: &Address) -> ScheduledCall {
    ScheduledCall {
        schedule_id: TransactionId::parse("b".repeat(64)).unwrap(),
        caller: owner.clone(),
        creator_contract: None,
        contract_address: contract.clone(),
        method: "run".to_owned(),
        data: serde_json::json!({ "recipient": address(3) }),
        execute_at_height: 1,
        scheduled_at_height: 0,
        gas_limit: 50_000,
        code_hash: Some(
            state
                .contracts()
                .get(contract)
                .unwrap()
                .unwrap()
                .code
                .code_hash()
                .to_owned(),
        ),
    }
}

#[test]
fn local_settlement_failure_rejects_production_and_acceptance_without_effects() {
    for rules in [ProtocolRules::V1, ProtocolRules::V2, ProtocolRules::V3] {
        let (executor, mut state, genesis, owner, validator, contract) = fixture(rules);
        let tx = call(&genesis, &owner, &contract);
        let (healthy_block, _, healthy_receipt) = executor
            .build_block(
                &state,
                &genesis,
                &genesis.chain_id,
                &validator,
                100,
                vec![tx.clone()],
            )
            .unwrap();
        assert!(healthy_receipt.receipts[1].success);
        state.test_corrupt_first_utxo_embedded_key();
        let base = state.clone();
        let root = state.state_hash().unwrap();

        let error = executor
            .build_block_transition_with_options(
                &mut state,
                &genesis,
                &genesis.chain_id,
                &validator,
                100,
                vec![tx.clone()],
                BlockBuildOptions::default(),
            )
            .unwrap_err();
        assert!(matches!(error, NodeError::Storage(_)), "{error}");
        assert!(error.to_string().contains("does not match its record"));
        assert_eq!(state, base);
        assert_eq!(state.state_hash().unwrap(), root);
        assert!(!state.is_transaction_confirmed(&tx.id).unwrap());
        assert!(
            state
                .contract_storage()
                .get(&contract, "touched")
                .unwrap()
                .is_none()
        );

        let error = executor
            .validate_block_transition(&mut state, &genesis, &healthy_block)
            .unwrap_err();
        assert!(matches!(error, NodeError::Storage(_)), "{error}");
        assert_eq!(state, base);
        assert_eq!(state.state_hash().unwrap(), root);
    }
}

#[test]
fn local_scheduled_settlement_failure_restores_the_due_call_and_payload() {
    for rules in [ProtocolRules::V1, ProtocolRules::V2, ProtocolRules::V3] {
        let (executor, mut state, genesis, owner, validator, contract) = fixture(rules);
        let scheduled = scheduled(&state, &owner, &contract);
        StateTransition::default()
            .apply(
                &mut state,
                StateEffect::ScheduledCall {
                    id: scheduled.schedule_id.clone(),
                    before: None,
                    after: Some(scheduled),
                },
            )
            .unwrap();
        state.test_corrupt_first_utxo_embedded_key();
        let base = state.clone();
        let root = state.state_hash().unwrap();
        let error = executor
            .build_block_transition_with_options(
                &mut state,
                &genesis,
                &genesis.chain_id,
                &validator,
                100,
                Vec::new(),
                BlockBuildOptions::default(),
            )
            .unwrap_err();
        assert!(matches!(error, NodeError::Storage(_)), "{error}");
        assert_eq!(state, base);
        assert_eq!(state.state_hash().unwrap(), root);
        assert_eq!(state.scheduled_calls().len().unwrap(), 1);
        assert!(
            state
                .contract_storage()
                .get(&contract, "touched")
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn local_payload_failure_restores_capability_sequence_and_fee_vault() {
    for rules in [ProtocolRules::V1, ProtocolRules::V2, ProtocolRules::V3] {
        let (executor, mut state, genesis, owner, _, contract) = fixture(rules);
        let capability_id = TransactionId::parse("c".repeat(64)).unwrap();
        state
            .test_device_capabilities_mut()
            .insert(
                capability_id.clone(),
                DeviceCapability {
                    capability_id: capability_id.clone(),
                    owner: owner.clone(),
                    delegate: address(4),
                    contract_address: contract.clone(),
                    methods: vec!["run".to_owned()],
                    expires_at_height: 50,
                    max_gas_per_call: 100_000,
                    max_calls_per_block: 1,
                    delegate_as_actor: false,
                    fee_balance_satoshis: Amount::from_satoshis(1_000_000),
                    storage_remaining_bytes: 0,
                    next_sequence: 0,
                    last_used_height: None,
                    calls_at_last_height: 0,
                    revoked: false,
                },
            )
            .unwrap();
        let mut tx = call(&genesis, &owner, &contract);
        tx.inputs.clear();
        if let TransactionPayload::Contract(ContractPayload::Call { authorization, .. }) =
            &mut tx.payload
        {
            *authorization = Some(CapabilityAuthorization {
                capability_id,
                sequence: 0,
                signature: "delegate-signature".to_owned(),
            });
        }
        tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
        state.clear_derived_views();
        let base = state.clone();
        let error = StateTransition::default()
            .execute_atomically_with_rollback(&mut state, |state, transition| {
                executor.apply_non_coinbase(state, transition, &tx, 1, &genesis.chain_id, rules)
            })
            .unwrap_err();
        assert!(matches!(error, NodeError::Storage(_)), "{error}");
        assert_eq!(state, base);
        assert!(!state.is_transaction_confirmed(&tx.id).unwrap());
    }
}

#[test]
fn local_scheduled_payload_failure_is_an_error_instead_of_a_failed_receipt() {
    for rules in [ProtocolRules::V1, ProtocolRules::V2, ProtocolRules::V3] {
        let (executor, mut state, _, owner, _, contract) = fixture(rules);
        let scheduled = scheduled(&state, &owner, &contract);
        state.clear_derived_views();
        let base = state.clone();
        let error = executor
            .execute_scheduled_call(
                &mut state,
                &mut StateTransition::default(),
                &scheduled,
                1,
                100,
                rules,
            )
            .unwrap_err();
        assert!(matches!(error, NodeError::Storage(_)), "{error}");
        assert_eq!(state, base);
    }
}
