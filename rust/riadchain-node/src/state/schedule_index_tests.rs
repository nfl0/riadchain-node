use super::*;
use crate::transition::StateTransition;

fn address(number: u64) -> Address {
    Address::parse(format!("0xc1{number:038x}")).unwrap()
}

fn call(number: u64, height: Height, creator: Option<Address>) -> ScheduledCall {
    ScheduledCall {
        schedule_id: TransactionId::parse(format!("{number:064x}")).unwrap(),
        caller: address(999),
        creator_contract: creator,
        contract_address: address(1000),
        method: "tick".to_owned(),
        data: serde_json::json!({ "number": number }),
        execute_at_height: height,
        scheduled_at_height: 1,
        gas_limit: 25_000,
        code_hash: None,
    }
}

fn insert(state: &mut ChainState, call: ScheduledCall) {
    StateTransition::default()
        .apply(
            state,
            StateEffect::ScheduledCall {
                id: call.schedule_id.clone(),
                before: None,
                after: Some(call),
            },
        )
        .unwrap();
}

#[test]
fn due_index_reads_height_then_id_prefix_and_skips_future_records() {
    let mut state = ChainState::new(ProtocolParams::default()).unwrap();
    let creator = address(100);
    for scheduled in [
        call(9, 10, Some(creator.clone())),
        call(3, 5, None),
        call(1, 10, Some(creator.clone())),
    ] {
        insert(&mut state, scheduled);
    }
    for number in 10..=1010 {
        insert(&mut state, call(number, 1000, None));
    }
    state.validate_derived_views().unwrap();
    assert_eq!(state.scheduled_count_for_creator(&creator).unwrap(), 2);
    assert_eq!(state.scheduled_count_for_creator(&address(101)).unwrap(), 0);
    let due = state
        .due_scheduled_calls(10)
        .unwrap()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert_eq!(
        due.iter()
            .map(|call| call.schedule_id.clone())
            .collect::<Vec<_>>(),
        [3, 1, 9]
            .iter()
            .map(|number| call(*number, 0, None).schedule_id)
            .collect::<Vec<_>>()
    );
    for scheduled in due {
        assert_eq!(
            Some(scheduled.clone()),
            state.scheduled_calls.get(&scheduled.schedule_id).unwrap()
        );
    }
    assert_eq!(
        state.due_scheduled_calls(Height::MAX).unwrap().count(),
        1004
    );

    // The future key is not resolved while reading an earlier due prefix.
    let future_id = call(1010, 1000, None).schedule_id;
    state.scheduled_calls.remove(&future_id).unwrap();
    assert_eq!(
        state
            .due_scheduled_calls(10)
            .unwrap()
            .collect::<Result<Vec<_>>>()
            .unwrap()
            .len(),
        3
    );
    assert!(
        state
            .due_scheduled_calls(1000)
            .unwrap()
            .collect::<Result<Vec<_>>>()
            .unwrap_err()
            .to_string()
            .contains("missing its record")
    );
}

#[test]
fn typed_replacement_and_failure_restore_height_keys_and_creator_counts() {
    let mut state = ChainState::new(ProtocolParams::default()).unwrap();
    let first = call(1, 10, Some(address(100)));
    let second = call(2, 20, Some(address(100)));
    insert(&mut state, first.clone());
    insert(&mut state, second.clone());
    let base = state.clone();
    let mut replacement = first.clone();
    replacement.execute_at_height = 30;
    replacement.creator_contract = Some(address(101));
    StateTransition::default()
        .execute_atomically_with_rollback(&mut state, |state, transition| {
            transition.apply(
                state,
                StateEffect::ScheduledCall {
                    id: first.schedule_id.clone(),
                    before: Some(first.clone()),
                    after: Some(replacement.clone()),
                },
            )?;
            assert_eq!(state.scheduled_count_for_creator(&address(100))?, 1);
            assert_eq!(state.scheduled_count_for_creator(&address(101))?, 1);
            assert_eq!(
                state
                    .due_scheduled_calls(20)?
                    .collect::<Result<Vec<_>>>()?
                    .len(),
                1
            );
            transition.apply(
                state,
                StateEffect::ScheduledCall {
                    id: second.schedule_id.clone(),
                    before: Some(second.clone()),
                    after: None,
                },
            )?;
            assert!(
                !state
                    .derived_views
                    .scheduled_calls
                    .by_creator
                    .contains_key(&address(100))?
            );
            state.validate_derived_views()?;
            Err::<(), _>(NodeError::consensus("later effect failed"))
        })
        .unwrap_err();
    assert_eq!(state, base);
    state.validate_derived_views().unwrap();
    for scheduled in [first, second] {
        StateTransition::default()
            .apply(
                &mut state,
                StateEffect::ScheduledCall {
                    id: scheduled.schedule_id.clone(),
                    before: Some(scheduled),
                    after: None,
                },
            )
            .unwrap();
    }
    assert!(
        state
            .derived_views
            .scheduled_calls
            .by_height
            .is_empty()
            .unwrap()
    );
    assert!(
        state
            .derived_views
            .scheduled_calls
            .by_creator
            .is_empty()
            .unwrap()
    );
    state.validate_derived_views().unwrap();
}

#[test]
fn checkpoint_decode_requires_rebuild_and_reproduces_schedule_views() {
    let mut state = ChainState::new(ProtocolParams::default()).unwrap();
    insert(&mut state, call(1, 10, Some(address(100))));
    insert(&mut state, call(2, 20, Some(address(100))));
    let hash = state.state_hash().unwrap();
    let mut encoded = Vec::new();
    ciborium::ser::into_writer(&state, &mut encoded).unwrap();
    let mut decoded: ChainState = ciborium::de::from_reader(encoded.as_slice()).unwrap();
    assert!(!decoded.derived_views.complete);
    assert!(decoded.due_scheduled_calls(10).is_err());
    assert!(decoded.scheduled_count_for_creator(&address(100)).is_err());
    assert_eq!(decoded.state_hash().unwrap(), hash);
    decoded.rebuild_derived_views().unwrap();
    assert_eq!(decoded, state);
    assert_eq!(
        decoded.scheduled_count_for_creator(&address(100)).unwrap(),
        2
    );
    decoded.validate_derived_views().unwrap();

    decoded.derived_views.scheduled_calls.by_creator = StateTable::new();
    assert!(
        decoded
            .validate_derived_views()
            .unwrap_err()
            .to_string()
            .contains("scheduled-call indexes")
    );
    decoded.rebuild_derived_views().unwrap();
    let (key, mut scheduled) = decoded.scheduled_calls.iter().next().unwrap().unwrap();
    scheduled.schedule_id = call(3, 10, None).schedule_id;
    decoded.scheduled_calls.set(key, Some(scheduled)).unwrap();
    let before = decoded.derived_views.clone();
    assert!(
        decoded
            .rebuild_derived_views()
            .unwrap_err()
            .to_string()
            .contains("map key")
    );
    assert_eq!(decoded.derived_views, before);
}

#[test]
fn inconsistent_height_or_creator_views_fail_before_typed_mutation() {
    let mut state = ChainState::new(ProtocolParams::default()).unwrap();
    let scheduled = call(1, 10, Some(address(100)));
    insert(&mut state, scheduled.clone());
    let deletion = StateEffect::ScheduledCall {
        id: scheduled.schedule_id.clone(),
        before: Some(scheduled.clone()),
        after: None,
    };
    state.derived_views.scheduled_calls.by_creator = StateTable::new();
    let before = state.clone();
    assert!(
        StateTransition::default()
            .apply(&mut state, deletion.clone())
            .unwrap_err()
            .to_string()
            .contains("creator index")
    );
    assert_eq!(state, before);
    state.rebuild_derived_views().unwrap();
    state.derived_views.scheduled_calls.by_height = StateTable::new();
    let before = state.clone();
    assert!(
        StateTransition::default()
            .apply(&mut state, deletion)
            .unwrap_err()
            .to_string()
            .contains("height index")
    );
    assert_eq!(state, before);
    state.rebuild_derived_views().unwrap();
    let mut changed = scheduled.clone();
    changed.execute_at_height = 11;
    state
        .scheduled_calls
        .set(scheduled.schedule_id.clone(), Some(changed))
        .unwrap();
    assert!(
        state
            .due_scheduled_calls(10)
            .unwrap()
            .next()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("does not match")
    );
}

#[test]
fn creator_counts_validate_exact_values_and_reject_missing_or_extra_rows() {
    for disk in [false, true] {
        #[cfg(target_arch = "wasm32")]
        if disk {
            continue;
        }
        let mut canonical = ChainState::new(ProtocolParams::default()).unwrap();
        insert(&mut canonical, call(1, 10, Some(address(100))));
        insert(&mut canonical, call(2, 20, Some(address(100))));
        insert(&mut canonical, call(3, 30, Some(address(101))));
        #[cfg(not(target_arch = "wasm32"))]
        let directory = tempfile::tempdir().unwrap();
        #[cfg(not(target_arch = "wasm32"))]
        if disk {
            canonical.enable_disk_state(Some(directory.path())).unwrap();
        }
        canonical.validate_derived_views().unwrap();
        for incorrect in [0, 1, 3] {
            let mut changed = canonical.clone();
            changed
                .derived_views
                .scheduled_calls
                .by_creator
                .set(address(100), Some(incorrect))
                .unwrap();
            assert!(
                changed.validate_derived_views().is_err(),
                "disk={disk},count={incorrect}"
            );
        }
        let mut missing = canonical.clone();
        missing
            .derived_views
            .scheduled_calls
            .by_creator
            .remove(&address(101))
            .unwrap();
        assert!(missing.validate_derived_views().is_err());
        let mut extra = canonical.clone();
        extra
            .derived_views
            .scheduled_calls
            .by_creator
            .set(address(102), Some(1))
            .unwrap();
        assert!(extra.validate_derived_views().is_err());
        assert_eq!(
            canonical
                .scheduled_count_for_creator(&address(100))
                .unwrap(),
            2
        );
    }
}
