use super::*;
use crate::transition::StateTransition;

fn address(digit: char) -> Address {
    Address::parse(format!("0x{}", digit.to_string().repeat(40))).unwrap()
}

fn transaction_id(index: u32) -> TransactionId {
    TransactionId::parse(format!("{index:064x}")).unwrap()
}

fn funded_state(outputs: &[(Address, u128)]) -> ChainState {
    let mut state = ChainState::new(ProtocolParams::default()).unwrap();
    state
        .create_outputs(
            &transaction_id(1),
            &outputs
                .iter()
                .map(|(address, amount)| TxOutput {
                    address: address.clone(),
                    amount_satoshis: Amount::from_satoshis(*amount),
                })
                .collect::<Vec<_>>(),
            1,
        )
        .unwrap();
    state
}

fn assert_failure_is_atomic(mut state: ChainState, effect: StateEffect) {
    let base = state.clone();
    let mut transition = StateTransition::default();
    assert!(transition.apply(&mut state, effect).is_err());
    assert_eq!(state, base);
    assert_eq!(transition.effect_count(), 0);
}

#[test]
fn fragmented_owner_spends_and_new_output_roll_back_exactly() {
    let owner = address('1');
    let mut state = funded_state(&vec![(owner.clone(), 3); 512]);
    let base = state.clone();
    let base_hash = state.state_hash().unwrap();
    let mut transition = StateTransition::default();
    let candidate = transition
        .preview(&mut state, |state, transition| {
            for index in (0..512).step_by(2) {
                transition.spend_utxo(
                    state,
                    &UtxoKey {
                        tx_id: transaction_id(1),
                        output_index: index,
                    },
                )?;
            }
            transition.create_outputs(
                state,
                &transaction_id(2),
                &[TxOutput {
                    address: owner.clone(),
                    amount_satoshis: Amount::from_satoshis(768),
                }],
                2,
            )?;
            assert_eq!(state.active_utxo_count()?, 257);
            assert_eq!(
                state.execution_balance_of(&owner)?,
                Amount::from_satoshis(1536)
            );
            state.validate_materialization()?;
            assert_eq!(
                transition.state_hash_after(&base_hash)?,
                state.state_hash()?
            );
            Ok(state.clone())
        })
        .unwrap();
    assert_eq!(state, base);
    assert_eq!(state.state_hash().unwrap(), base_hash);
    assert_ne!(candidate, base);
}

#[test]
fn same_owner_replacement_and_noop_keep_exact_index_and_root() {
    let owner = address('1');
    let mut state = funded_state(&[(owner.clone(), u128::MAX)]);
    let base = state.clone();
    let base_hash = state.state_hash().unwrap();
    let original = state.utxos.values().next().unwrap().unwrap();
    let mut replacement = original.clone();
    replacement.created_at_height = 2;
    let mut transition = StateTransition::default();
    transition
        .preview(&mut state, |state, transition| {
            transition.apply(
                state,
                StateEffect::Utxo {
                    key: original.key.clone(),
                    before: Some(original.clone()),
                    after: Some(original.clone()),
                },
            )?;
            assert_eq!(state, &base);
            transition.apply(
                state,
                StateEffect::Utxo {
                    key: UtxoKey {
                        tx_id: transaction_id(9),
                        output_index: 0,
                    },
                    before: None,
                    after: None,
                },
            )?;
            assert_eq!(state, &base);
            transition.apply(
                state,
                StateEffect::Utxo {
                    key: original.key.clone(),
                    before: Some(original.clone()),
                    after: Some(replacement.clone()),
                },
            )?;
            assert_eq!(state.derived_views, base.derived_views);
            assert_eq!(
                state.execution_representative_utxo(&owner)?,
                Some(replacement.clone())
            );
            state.validate_materialization()?;
            assert_eq!(
                transition.state_hash_after(&base_hash)?,
                state.state_hash()?
            );
            assert_ne!(state.state_hash()?, base_hash);
            Ok(())
        })
        .unwrap();
    assert_eq!(state, base);
}

#[test]
fn owner_replacement_and_last_spend_clean_empty_index_rows_and_reverse() {
    let owner = address('1');
    let other = address('2');
    let mut state = funded_state(&[(owner.clone(), 7), (other.clone(), 11)]);
    let base = state.clone();
    let base_hash = state.state_hash().unwrap();
    let original = state.utxos.values().next().unwrap().unwrap();
    let mut replacement = original.clone();
    replacement.address = other.clone();
    replacement.amount = Amount::from_satoshis(9);
    let mut transition = StateTransition::default();
    transition
        .preview(&mut state, |state, transition| {
            transition.apply(
                state,
                StateEffect::Utxo {
                    key: original.key.clone(),
                    before: Some(original.clone()),
                    after: Some(replacement.clone()),
                },
            )?;
            assert!(state.utxos_for_address(&owner)?.is_empty());
            assert!(
                !state
                    .derived_views
                    .balances_by_address
                    .contains_key(&owner)?
            );
            assert_eq!(
                state.execution_balance_of(&other)?,
                Amount::from_satoshis(20)
            );
            state.validate_materialization()?;
            transition.spend_utxo(state, &replacement.key)?;
            transition.spend_utxo(
                state,
                &UtxoKey {
                    tx_id: transaction_id(1),
                    output_index: 1,
                },
            )?;
            assert_eq!(state.active_utxo_count()?, 0);
            assert!(state.derived_views.utxos_by_address.is_empty()?);
            assert!(state.derived_views.balances_by_address.is_empty()?);
            state.validate_materialization()?;
            assert_eq!(
                transition.state_hash_after(&base_hash)?,
                state.state_hash()?
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(state, base);
}

#[test]
fn utxo_preparation_failures_leave_all_fields_and_journal_unchanged() {
    let owner = address('1');
    let other = address('2');
    let canonical = funded_state(&[(owner.clone(), 7), (other.clone(), u128::MAX)]);
    let original = canonical.utxos.values().next().unwrap().unwrap();
    let deletion = StateEffect::Utxo {
        key: original.key.clone(),
        before: Some(original.clone()),
        after: None,
    };
    let new_key = UtxoKey {
        tx_id: transaction_id(2),
        output_index: 0,
    };
    let creation = StateEffect::Utxo {
        key: new_key.clone(),
        before: None,
        after: Some(Utxo {
            key: new_key.clone(),
            address: owner.clone(),
            amount: Amount::from_satoshis(1),
            created_at_height: 2,
        }),
    };

    let mut incomplete = canonical.clone();
    incomplete.derived_views.complete = false;
    assert_failure_is_atomic(incomplete, deletion.clone());

    let mut missing_key = canonical.clone();
    missing_key
        .derived_views
        .utxos_by_address
        .remove(&(owner.clone(), original.key.clone()))
        .unwrap();
    missing_key.utxo_accumulator = None;
    assert_failure_is_atomic(missing_key.clone(), deletion.clone());
    assert_failure_is_atomic(
        missing_key,
        StateEffect::Utxo {
            key: original.key.clone(),
            before: Some(original.clone()),
            after: Some(original.clone()),
        },
    );

    let mut duplicate_key = canonical.clone();
    duplicate_key
        .derived_views
        .utxos_by_address
        .insert((owner.clone(), new_key), true)
        .unwrap();
    assert_failure_is_atomic(duplicate_key, creation);

    let mut insufficient_balance = canonical.clone();
    insufficient_balance
        .derived_views
        .balances_by_address
        .insert(owner.clone(), Amount::from_satoshis(6))
        .unwrap();
    assert_failure_is_atomic(insufficient_balance, deletion.clone());

    let mut malformed_commitment = canonical.clone();
    malformed_commitment.utxo_accumulator = Some("invalid".to_owned());
    assert_failure_is_atomic(malformed_commitment, deletion.clone());

    let mut replacement = original.clone();
    replacement.address = other.clone();
    assert_failure_is_atomic(
        canonical.clone(),
        StateEffect::Utxo {
            key: original.key.clone(),
            before: Some(original.clone()),
            after: Some(replacement),
        },
    );

    let same_owner = funded_state(&[(owner.clone(), 7), (owner.clone(), 9)]);
    let mut replacement = original.clone();
    replacement.amount = Amount::from_satoshis(u128::MAX);
    assert_failure_is_atomic(
        same_owner,
        StateEffect::Utxo {
            key: original.key.clone(),
            before: Some(original.clone()),
            after: Some(replacement),
        },
    );

    let mut duplicate_other_owner = canonical.clone();
    duplicate_other_owner
        .derived_views
        .utxos_by_address
        .insert((other.clone(), original.key.clone()), true)
        .unwrap();
    let mut replacement = original.clone();
    replacement.address = other;
    replacement.amount = Amount::from_satoshis(1);
    assert_failure_is_atomic(
        duplicate_other_owner,
        StateEffect::Utxo {
            key: original.key.clone(),
            before: Some(original.clone()),
            after: Some(replacement),
        },
    );

    let mut mismatched = original.clone();
    mismatched.key.output_index = 9;
    assert_failure_is_atomic(
        canonical.clone(),
        StateEffect::Utxo {
            key: original.key.clone(),
            before: Some(original.clone()),
            after: Some(mismatched),
        },
    );
    assert_failure_is_atomic(
        canonical,
        StateEffect::Utxo {
            key: original.key,
            before: None,
            after: None,
        },
    );
}

#[test]
fn representative_reads_lowest_key_and_rejects_broken_materialization() {
    let owner = address('1');
    let other = address('2');
    let canonical = funded_state(&[(owner.clone(), 3), (owner.clone(), 5), (other, 7)]);
    let lowest = canonical.utxos.values().next().unwrap().unwrap();
    assert_eq!(
        canonical.execution_representative_utxo(&owner).unwrap(),
        Some(lowest.clone())
    );
    assert_eq!(
        canonical
            .execution_representative_utxo(&address('3'))
            .unwrap(),
        None
    );

    let mut broken = canonical.clone();
    broken.derived_views.complete = false;
    assert!(matches!(
        broken.execution_representative_utxo(&owner),
        Err(NodeError::Storage(_))
    ));
    let mut broken = canonical.clone();
    for output_index in 0..2 {
        broken
            .derived_views
            .utxos_by_address
            .remove(&(
                owner.clone(),
                UtxoKey {
                    tx_id: transaction_id(1),
                    output_index,
                },
            ))
            .unwrap();
    }
    assert!(matches!(
        broken.execution_representative_utxo(&owner),
        Err(NodeError::Storage(_))
    ));
    let mut broken = canonical.clone();
    broken.utxos.remove(&lowest.key).unwrap();
    assert!(matches!(
        broken.execution_representative_utxo(&owner),
        Err(NodeError::Storage(_))
    ));
    let mut broken = canonical.clone();
    let mut changed = lowest.clone();
    changed.address = address('3');
    broken.utxos.set(lowest.key.clone(), Some(changed)).unwrap();
    assert!(matches!(
        broken.execution_representative_utxo(&owner),
        Err(NodeError::Storage(_))
    ));
    let mut broken = canonical;
    let mut changed = lowest.clone();
    changed.key.output_index = 8;
    broken.utxos.set(lowest.key.clone(), Some(changed)).unwrap();
    assert!(matches!(
        broken.execution_representative_utxo(&owner),
        Err(NodeError::Storage(_))
    ));
}

#[test]
fn zero_token_effect_is_rejected_and_absent_balance_rollback_is_exact() {
    let owner = address('1');
    let state = ChainState::new(ProtocolParams::default()).unwrap();
    assert_failure_is_atomic(
        state.clone(),
        StateEffect::TokenBalance {
            token_id: 1,
            owner: owner.clone(),
            before: None,
            after: Some(0),
        },
    );
    let mut state = state;
    state.tokens.balances.insert((1, owner.clone()), 5).unwrap();
    state.rebuild_derived_views().unwrap();
    assert_eq!(
        state.account_token_page(&owner, 0, 20).unwrap(),
        vec![(1, 5)]
    );
    assert!(state.account_token_page(&owner, 1, 20).unwrap().is_empty());
    let base = state.clone();
    assert_failure_is_atomic(
        state.clone(),
        StateEffect::TokenBalance {
            token_id: 1,
            owner: owner.clone(),
            before: Some(5),
            after: Some(0),
        },
    );
    let base_hash = state.state_hash().unwrap();
    let mut transition = StateTransition::default();
    transition
        .preview(&mut state, |state, transition| {
            transition.apply(
                state,
                StateEffect::TokenBalance {
                    token_id: 1,
                    owner: owner.clone(),
                    before: Some(5),
                    after: None,
                },
            )?;
            assert!(state.tokens.balances.is_empty()?);
            assert!(state.account_token_page(&owner, 0, 20)?.is_empty());
            state.validate_materialization()?;
            assert_eq!(
                transition.state_hash_after(&base_hash)?,
                state.state_hash()?
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(state, base);
}

#[test]
fn zero_token_row_is_rejected_by_materialization_and_checkpoint_validation() {
    let mut state = ChainState::new(ProtocolParams::default()).unwrap();
    state.tokens.balances.insert((1, address('1')), 0).unwrap();
    assert!(matches!(
        state.validate_consensus_commitments(),
        Err(NodeError::Storage(_))
    ));
    assert!(state.validate_materialization().is_err());
    #[cfg(not(target_arch = "wasm32"))]
    assert!(matches!(
        state.validate_authoritative_internal_consistency(),
        Err(NodeError::Storage(_))
    ));
}
