use super::*;

fn account(number: u64) -> Address {
    Address::parse(format!("0x{number:040x}")).unwrap()
}

fn contract(number: u64) -> Address {
    Address::parse(format!("0xc0{number:038x}")).unwrap()
}

fn id(number: u64) -> TransactionId {
    TransactionId::parse(format!("{number:064x}")).unwrap()
}

#[test]
fn fragmented_native_settlement_keeps_full_ordered_journal_and_reversible_outputs() {
    let directory = tempfile::tempdir().unwrap();
    let first = contract(1);
    let second = contract(2);
    let recipient = account(3);
    let transfer = |from: &Address, to: &Address, amount| NativeTransfer {
        from: from.clone(),
        to: to.clone(),
        amount: Amount::from_satoshis(amount),
    };
    let transfers = [
        transfer(&first, &second, 100),
        transfer(&second, &first, 20),
        transfer(&first, &recipient, 13),
    ];
    let expected_outputs = vec![
        TxOutput {
            address: recipient.clone(),
            amount_satoshis: Amount::from_satoshis(13),
        },
        TxOutput {
            address: first.clone(),
            amount_satoshis: Amount::from_satoshis(431),
        },
        TxOutput {
            address: second.clone(),
            amount_satoshis: Amount::from_satoshis(130),
        },
    ];
    let mut states = Vec::new();
    for native in [false, true] {
        let mut state = ChainState::new(ProtocolParams::regtest()).unwrap();
        state
            .create_outputs(
                &id(1),
                &(0..257)
                    .map(|_| TxOutput {
                        address: first.clone(),
                        amount_satoshis: Amount::from_satoshis(2),
                    })
                    .chain((0..5).map(|_| TxOutput {
                        address: second.clone(),
                        amount_satoshis: Amount::from_satoshis(10),
                    }))
                    .chain([TxOutput {
                        address: recipient.clone(),
                        amount_satoshis: Amount::from_satoshis(10),
                    }])
                    .collect::<Vec<_>>(),
                0,
            )
            .unwrap();
        if native {
            state.enable_disk_state(Some(directory.path())).unwrap();
        }
        // Additional outputs are still unpublished native overlay entries.
        state
            .create_outputs(
                &id(2),
                &[
                    TxOutput {
                        address: first.clone(),
                        amount_satoshis: Amount::from_satoshis(2),
                    },
                    TxOutput {
                        address: first.clone(),
                        amount_satoshis: Amount::from_satoshis(2),
                    },
                ],
                0,
            )
            .unwrap();
        let original = state.clone();
        let mut expected = state.clone();
        let mut expected_journal = StateTransition::default();
        for source in [&first, &second] {
            for utxo in original.utxos_for_address(source).unwrap() {
                expected_journal
                    .spend_utxo(&mut expected, &utxo.key)
                    .unwrap();
            }
        }

        let mut journal = StateTransition::default();
        let outputs = journal
            .preview(&mut state, |state, journal| {
                let outputs = settle_native_value(
                    state,
                    journal,
                    &first,
                    Amount::from_satoshis(6),
                    &transfers,
                )?;
                assert_eq!(outputs, expected_outputs);
                assert_eq!(*journal, expected_journal);
                assert_eq!(*state, expected);
                state.validate_materialization()?;
                journal.create_outputs(state, &id(3), &outputs, 1)?;
                assert_eq!(state.execution_balance_of(&first)?.as_u128(), 431);
                assert_eq!(state.execution_balance_of(&second)?.as_u128(), 130);
                assert_eq!(state.execution_balance_of(&recipient)?.as_u128(), 23);
                state.validate_materialization()?;
                states.push(state.state_hash()?);
                Ok(outputs)
            })
            .unwrap();
        assert_eq!(outputs, expected_outputs);
        assert_eq!(state, original);
        state.validate_materialization().unwrap();
    }
    assert_eq!(states[0], states[1]);
}

#[test]
fn native_settlement_rejects_missing_source_materialization_before_effects() {
    let directory = tempfile::tempdir().unwrap();
    let source = contract(1);
    let mut state = ChainState::new(ProtocolParams::regtest()).unwrap();
    state
        .create_outputs(
            &id(1),
            &[TxOutput {
                address: source.clone(),
                amount_satoshis: Amount::from_satoshis(50),
            }],
            0,
        )
        .unwrap();
    state.enable_disk_state(Some(directory.path())).unwrap();
    state.clear_derived_views();
    let mut journal = StateTransition::default();
    let error = settle_native_value(
        &mut state,
        &mut journal,
        &source,
        Amount::ZERO,
        &[NativeTransfer {
            from: source.clone(),
            to: account(2),
            amount: Amount::from_satoshis(1),
        }],
    )
    .unwrap_err();
    assert!(matches!(error, NodeError::Storage(_)));
    assert_eq!(journal.effect_count(), 0);
}
