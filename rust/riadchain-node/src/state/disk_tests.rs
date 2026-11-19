use super::*;
use crate::transition::StateTransition;
use std::fs::File;
use std::io::{BufReader, BufWriter, Write};

fn account(number: u64) -> Address {
    Address::parse(format!("0x{number:040x}")).unwrap()
}

fn contract() -> Address {
    Address::parse(format!("0xc0{:038x}", 1)).unwrap()
}

fn id(number: u64) -> TransactionId {
    TransactionId::parse(format!("{number:064x}")).unwrap()
}

fn populated_state() -> ChainState {
    let owner = account(1);
    let contract = contract();
    let mut state = ChainState::new(ProtocolParams::regtest()).unwrap();
    state
        .create_outputs(
            &id(1),
            &[
                TxOutput {
                    address: owner.clone(),
                    amount_satoshis: Amount::from_satoshis(500),
                },
                TxOutput {
                    address: owner.clone(),
                    amount_satoshis: Amount::from_satoshis(700),
                },
            ],
            0,
        )
        .unwrap();
    state.mark_confirmed(id(1)).unwrap();
    let code = ContractCode::new(": main ;");
    let file_cid = crate::unixfs::describe_bytes(b"disk-state-fixture")
        .unwrap()
        .cid;
    let mut journal = StateTransition::default();
    for effect in [
        StateEffect::Contract {
            address: contract.clone(),
            before: None,
            after: Some(ContractRecord {
                address: contract.clone(),
                code: code.clone(),
                deployed_tx_id: id(2),
                upgrade_authority: Some(owner.clone()),
            }),
        },
        StateEffect::ValidatorReward {
            address: owner.clone(),
            before: None,
            after: Some(Amount::from_satoshis(11)),
        },
        StateEffect::ProductionSigner {
            owner: owner.clone(),
            before: None,
            after: Some(account(2)),
        },
        StateEffect::ScheduledCall {
            id: id(3),
            before: None,
            after: Some(ScheduledCall {
                schedule_id: id(3),
                caller: owner.clone(),
                creator_contract: Some(contract.clone()),
                contract_address: contract.clone(),
                method: "run".into(),
                data: serde_json::json!({"value":1}),
                execute_at_height: 10,
                scheduled_at_height: 1,
                gas_limit: 100,
                code_hash: Some(code.code_hash().to_owned()),
            }),
        },
        StateEffect::DeviceCapability {
            id: id(4),
            before: None,
            after: Some(DeviceCapability {
                capability_id: id(4),
                owner: owner.clone(),
                delegate: account(3),
                contract_address: contract.clone(),
                methods: vec!["write".into()],
                expires_at_height: 100,
                max_gas_per_call: 100,
                max_calls_per_block: 1,
                delegate_as_actor: false,
                fee_balance_satoshis: Amount::ZERO,
                storage_remaining_bytes: 0,
                next_sequence: 0,
                last_used_height: None,
                calls_at_last_height: 0,
                revoked: false,
            }),
        },
        StateEffect::TokenNextId {
            before: 1,
            after: 2,
        },
        StateEffect::TokenRecord {
            id: 1,
            before: None,
            after: Some(TokenRecord {
                name: "Fixture".into(),
                symbol: "FIX".into(),
                token_type: 0,
                creator: contract.clone(),
                supply: 5,
                max_supply: 100,
                uri: None,
            }),
        },
        StateEffect::TokenBalance {
            token_id: 1,
            owner: owner.clone(),
            before: None,
            after: Some(5),
        },
        StateEffect::File {
            cid: file_cid.clone(),
            before: None,
            after: Some(FileRecord {
                tx_id: id(5),
                cid: file_cid,
                size: 18,
                storage: "local".into(),
                filename: None,
                mime_type: None,
                owner: owner.clone(),
                block_index: 1,
            }),
        },
        StateEffect::ActiveProtocolVersion {
            before: INITIAL_PROTOCOL_VERSION,
            after: 2,
        },
        StateEffect::Height {
            before: 0,
            after: 1,
        },
    ] {
        journal.apply(&mut state, effect).unwrap();
    }
    // Cross the table visitor's batch boundary without a large stress fixture.
    for number in 0..140 {
        journal
            .apply(
                &mut state,
                StateEffect::ContractStorage {
                    address: contract.clone(),
                    slot: format!("record:{number:04}"),
                    before: None,
                    after: Some(
                        ContractValue::from_json(
                            &serde_json::json!({"number":number,"text":"encrypted fixture bytes"}),
                        )
                        .unwrap(),
                    ),
                },
            )
            .unwrap();
    }
    state.validate_authoritative_internal_consistency().unwrap();
    state.validate_materialization().unwrap();
    state
}

#[test]
fn native_and_memory_transitions_match_and_keep_old_snapshots_immutable() {
    let directory = tempfile::tempdir().unwrap();
    let mut memory = populated_state();
    let mut native = memory.clone();
    native.enable_disk_state(Some(directory.path())).unwrap();
    assert_eq!(native, memory);
    let pinned = native.clone();
    let before = memory.state_hash().unwrap();
    let contract = contract();
    let original = memory
        .contract_storage
        .get(&contract, "record:0000")
        .unwrap();
    let changes = [
        StateEffect::ContractStorage {
            address: contract.clone(),
            slot: "record:0000".into(),
            before: original.clone(),
            after: None,
        },
        StateEffect::ContractStorage {
            address: contract.clone(),
            slot: "record:new".into(),
            before: None,
            after: Some(ContractValue::Null),
        },
        StateEffect::TokenBalance {
            token_id: 1,
            owner: account(1),
            before: Some(5),
            after: Some(3),
        },
    ];
    let expected = ChainState::state_hash_after_effects(&before, &changes).unwrap();
    for state in [&mut memory, &mut native] {
        let mut transition = StateTransition::default();
        for effect in &changes {
            transition.apply(state, effect.clone()).unwrap();
        }
        assert_eq!(state.state_hash().unwrap(), expected);
        state.validate_materialization().unwrap();
    }
    assert_eq!(memory, native);
    assert_eq!(native.contract_storage.entries.resident_overlay_len(), 2);
    native.flush_disk_state().unwrap();
    assert_eq!(native.contract_storage.entries.resident_overlay_len(), 0);
    assert_eq!(native, memory);
    assert_eq!(
        pinned
            .contract_storage
            .get(&contract, "record:0000")
            .unwrap(),
        original
    );
    assert!(
        pinned
            .contract_storage
            .get(&contract, "record:new")
            .unwrap()
            .is_none()
    );
    assert_eq!(pinned.tokens.balance_of(1, &account(1)).unwrap(), 5);
    assert_eq!(pinned.state_hash().unwrap(), before);

    let committed = native.clone();
    let mut child = StateTransition::default();
    assert!(
        child
            .execute_atomically_with_rollback(&mut native, |state, journal| {
                journal.spend_utxo(
                    state,
                    &UtxoKey {
                        tx_id: id(1),
                        output_index: 0,
                    },
                )?;
                journal.apply(
                    state,
                    StateEffect::ContractStorage {
                        address: contract.clone(),
                        slot: "record:new".into(),
                        before: Some(ContractValue::Null),
                        after: None,
                    },
                )?;
                Err::<(), _>(NodeError::consensus("child execution rejected"))
            })
            .is_err()
    );
    assert_eq!(native, committed);
    assert_eq!(native.state_hash().unwrap(), expected);
    native.validate_materialization().unwrap();
}

#[test]
fn streaming_checkpoint_roundtrip_restores_every_authoritative_table_and_views() {
    let directory = tempfile::tempdir().unwrap();
    let mut original = populated_state();
    original.enable_disk_state(Some(directory.path())).unwrap();
    let expected = original.state_hash().unwrap();
    let snapshot = original.checkpoint_snapshot();
    let path = directory.path().join("state.records");
    {
        let mut writer = BufWriter::new(File::create(&path).unwrap());
        snapshot.write_checkpoint_state(&mut writer).unwrap();
        writer.flush().unwrap();
    }
    let mut reader = BufReader::new(File::open(&path).unwrap());
    let mut restored =
        ChainState::read_checkpoint_state(&mut reader, Some(directory.path())).unwrap();
    assert!(restored.utxos.database().is_some());
    assert!(!restored.derived_views.complete);
    restored
        .hydrate_confirmed_transactions(|visit| visit(id(1)))
        .unwrap();
    restored
        .validate_authoritative_internal_consistency()
        .unwrap();
    assert_eq!(restored.state_hash().unwrap(), expected);
    restored.rebuild_derived_views().unwrap();
    restored.validate_materialization().unwrap();
    assert_eq!(restored, original);
    assert_eq!(
        restored.scheduled_count_for_creator(&contract()).unwrap(),
        1
    );
    assert_eq!(
        restored
            .files_ordered()
            .collect::<Result<Vec<_>>>()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(restored.utxos_for_address(&account(1)).unwrap().len(), 2);
    assert_eq!(restored.contract_storage.len().unwrap(), 140);
}
