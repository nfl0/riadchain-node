use super::*;
use crate::protocol::ProtocolParams;
use riadchain_core::storage_scan::{MAX_STORAGE_SCAN_BYTES, STORAGE_SCAN_SLOT_GAS};

fn address(suffix: &str) -> Address {
    Address::parse(format!("0x{suffix:0>40}")).unwrap()
}

fn with_context<T>(
    storage: &ContractStorage,
    contracts: &StateTable<Address, ContractRecord>,
    run: impl FnOnce(&VmContext<'_>) -> T,
) -> T {
    let contract = address("c1");
    let sender = address("a1");
    let tx_id = TransactionId::parse("01".repeat(32)).unwrap();
    let tokens = TokenState::default();
    let balances = StateTable::new();
    let data = Value::Null;
    run(&VmContext {
        chain_context: None,
        contract_address: &contract,
        sender: &sender,
        tx_id: &tx_id,
        method: "read",
        data: &data,
        value: Amount::ZERO,
        storage,
        token_state: &tokens,
        native_balances: &balances,
        contracts,
        token_spend: None,
        block_index: 3,
        timestamp_ms: 42,
    })
}

fn entries(page: &ContractValue) -> Vec<(&str, &ContractValue)> {
    page.get("entries")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry.get("key").unwrap().as_str().unwrap(),
                entry.get("value").unwrap(),
            )
        })
        .collect()
}

#[test]
fn storage_scan_merges_latest_writes_and_tombstones_in_byte_order() {
    let own = address("c1");
    let other = address("c2");
    let mut storage = ContractStorage::default();
    for (key, value) in [
        ("p/a", serde_json::json!(1)),
        ("p/b", Value::Null),
        ("p/d", serde_json::json!(4)),
        ("p/é", serde_json::json!(5)),
        ("q/first", serde_json::json!(6)),
    ] {
        storage.insert(&own, key, value);
    }
    storage.insert(&other, "p/aa", serde_json::json!(7));
    let before = storage.clone();
    let mut world = ExecutionWorld::default();
    world.stage_storage_write(&own, "p/a".into(), Some(ContractValue::int(8).unwrap()));
    world.stage_storage_write(&own, "p/a".into(), Some(ContractValue::int(9).unwrap()));
    world.stage_storage_write(&own, "p/c".into(), Some(ContractValue::bool(true)));
    world.stage_storage_write(&own, "p/d".into(), None);
    world.stage_storage_write(&own, "p/z".into(), Some(ContractValue::Null));
    world.stage_storage_write(&other, "p/ab".into(), Some(ContractValue::int(10).unwrap()));
    with_context(&storage, &StateTable::new(), |context| {
        let first = scan_storage(context, &world, &own, "p/", None, 2, 256, 100_000).unwrap();
        assert_eq!(
            entries(&first.value)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            ["p/a", "p/b"]
        );
        assert_eq!(entries(&first.value)[0].1.as_u64(), Some(9));
        assert!(entries(&first.value)[1].1.is_null());
        assert_eq!(first.value.get("next").unwrap().as_str(), Some("p/b"));
        let second =
            scan_storage(context, &world, &own, "p/", Some("p/b"), 3, 256, 100_000).unwrap();
        assert_eq!(
            entries(&second.value)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            ["p/c", "p/z", "p/é"]
        );
        assert!(second.value.get("next").unwrap().is_null());
        // The deleted p/d is inspected and charged, but never returned.
        assert_eq!(
            second.gas_used,
            4 * STORAGE_SCAN_SLOT_GAS + second.value.encoded_len().unwrap().div_ceil(32) as u64
        );
        assert_eq!(world.writes.len(), 5);
    });
    assert_eq!(storage, before);
}

#[test]
fn storage_scan_seeks_directly_to_prefix_and_exclusive_cursor() {
    let own = address("c1");
    let mut storage = ContractStorage::default();
    for index in 0..10_000 {
        storage.insert(&own, &format!("p/{index:05}"), Value::Null);
        storage.insert(&own, &format!("a/{index:05}"), Value::Null);
    }
    with_context(&storage, &StateTable::new(), |context| {
        let page = scan_storage(
            context,
            &ExecutionWorld::default(),
            &own,
            "p/",
            Some("p/09996"),
            2,
            256,
            400,
        )
        .unwrap();
        assert_eq!(
            entries(&page.value)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            ["p/09997", "p/09998"]
        );
        assert_eq!(page.value.get("next").unwrap().as_str(), Some("p/09998"));
        assert!(page.gas_used < 400);
        let final_page = scan_storage(
            context,
            &ExecutionWorld::default(),
            &own,
            "p/",
            Some("p/09998"),
            2,
            256,
            400,
        )
        .unwrap();
        assert_eq!(
            entries(&final_page.value)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            ["p/09999"]
        );
        assert!(final_page.value.get("next").unwrap().is_null());
        let missing = scan_storage(
            context,
            &ExecutionWorld::default(),
            &own,
            "r/",
            None,
            2,
            256,
            1,
        )
        .unwrap();
        assert!(entries(&missing.value).is_empty());
        assert_eq!(missing.gas_used, 1);
    });
}

#[test]
fn storage_scan_actual_host_reads_its_shared_nested_writes() {
    let own = address("c1");
    let child = address("c2");
    let mut storage = ContractStorage::default();
    storage.insert(&own, "p/old", serde_json::json!("delete me"));
    storage.insert(&child, "p/child", serde_json::json!("old"));
    let child_source = r#": main "method" msg@ "write" = if
        "first" "p/child" store-storage "latest" "p/child" store-storage
        else "p/" null 2 storage-scan@ then ;"#;
    let contracts = StateTable::from(BTreeMap::from([(
        child.clone(),
        ContractRecord {
            address: child.clone(),
            code: child_source.into(),
            deployed_tx_id: TransactionId::parse("02".repeat(32)).unwrap(),
            upgrade_authority: None,
        },
    )]));
    let source = format!(
        r#": main "p/old" delete-storage
        null "p/null" store-storage "local" "p/a" store-storage
        value-record "write" "{child}" contract-call! drop
        value-record "read" "{child}" contract-call! "entries" value@ 0 value-index@
        "value" value@ "latest" = if else "missing staged child value" contract-throw then
        "p/" null 256 storage-scan@ ;"#
    );
    let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V2);
    with_context(&storage, &contracts, |context| {
        let result = vm
            .execute_method_with_gas(&source, context, 100_000)
            .unwrap();
        let page = result.return_value.as_ref().unwrap();
        assert_eq!(
            entries(page)
                .iter()
                .map(|entry| entry.0)
                .collect::<Vec<_>>(),
            ["p/a", "p/null"]
        );
        assert_eq!(entries(page)[0].1.as_str(), Some("local"));
        assert!(entries(page)[1].1.is_null());
        assert_eq!(result.call_trace.len(), 3);
        assert!(result.call_trace.iter().all(|trace| trace.succeeded));
        assert!(result.effects.iter().any(|effect| matches!(effect, VmEffect::Storage(write)
            if write.account == child && write.value.as_ref().and_then(ContractValue::as_str) == Some("latest"))));
    });
    assert_eq!(
        storage.get(&child, "p/child").unwrap().unwrap().as_str(),
        Some("old")
    );
    assert_eq!(
        storage.get(&own, "p/old").unwrap().unwrap().as_str(),
        Some("delete me")
    );
}

#[test]
fn storage_scan_actual_host_shortens_large_pages_and_rejects_unpageable_entry() {
    let own = address("c1");
    let mut storage = ContractStorage::default();
    storage.insert(&own, "p/a", serde_json::json!("a".repeat(33_000)));
    storage.insert(&own, "p/b", serde_json::json!("b".repeat(33_000)));
    let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V2);
    with_context(&storage, &StateTable::new(), |context| {
        let source = r#": main "p/" null 256 storage-scan@ ;"#;
        let result = vm
            .execute_method_with_gas(source, context, 100_000)
            .unwrap();
        let page = result.return_value.as_ref().unwrap();
        assert_eq!(entries(page).len(), 1);
        assert_eq!(page.get("next").unwrap().as_str(), Some("p/a"));
        assert!(page.encoded_len().unwrap() <= MAX_STORAGE_SCAN_BYTES);
        let result = vm
            .execute_method_with_gas(r#": main "p/" "p/a" 256 storage-scan@ ;"#, context, 100_000)
            .unwrap();
        let page = result.return_value.as_ref().unwrap();
        assert_eq!(entries(page)[0].0, "p/b");
        assert!(page.get("next").unwrap().is_null());
    });
    // This value meets the storage-value cap, but the page envelope cannot fit.
    storage.insert(
        &own,
        "p/a",
        serde_json::json!("x".repeat(MAX_STORAGE_SCAN_BYTES - 6)),
    );
    with_context(&storage, &StateTable::new(), |context| {
        let error = vm
            .execute_method_with_gas(r#": main "p/" null 1 storage-scan@ ;"#, context, 100_000)
            .unwrap_err();
        assert!(error.to_string().contains("use a point read"));
        assert!(error.contract_gas_used().unwrap() > 100);
    });
}

#[test]
fn storage_scan_low_gas_fails_before_value_work_and_meters_failure() {
    let own = address("c1");
    let mut storage = ContractStorage::default();
    storage.insert(&own, "p/a", serde_json::json!("x".repeat(50_000)));
    let before = storage.clone();
    let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V2);
    with_context(&storage, &StateTable::new(), |context| {
        let gas_limit = 1_200;
        let prelude = vm
            .execute_method_with_gas(
                r#": main "staged" "p/b" store-storage "p/" null 256 ;"#,
                context,
                gas_limit,
            )
            .unwrap();
        assert_eq!(prelude.effects.len(), 1);
        // Pay for the preceding write, argument pushes, word tick and native
        // surcharge, then exhaust the budget in the actual scan host.
        assert!(prelude.gas_used + 101 < gas_limit);
        let source = r#": main "staged" "p/b" store-storage "p/" null 256 storage-scan@ ;"#;
        let error = vm
            .execute_method_with_gas(source, context, gas_limit)
            .unwrap_err();
        assert!(error.to_string().contains("Out of gas"));
        assert_eq!(error.contract_gas_used(), Some(gas_limit));
        let bad_cursor = vm
            .execute_method_with_gas(r#": main "p/" "q/a" 1 storage-scan@ ;"#, context, 500)
            .unwrap_err();
        assert!(bad_cursor.to_string().contains("cursor must start"));
        assert!(bad_cursor.contract_gas_used().unwrap() > 100);
    });
    assert_eq!(storage, before);
    // An invalid borrowed value would fail semantic validation if inspected;
    // insufficient gas must win before that work starts.
    let invalid = ContractValue::String(Arc::from("x".repeat(1_000_001)));
    let error = riadchain_core::storage_scan::storage_scan_page(
        [("p/a", Some(&invalid))].into_iter(),
        "p/",
        None,
        1,
        256,
        100,
    )
    .err()
    .unwrap();
    assert_eq!(error.reason, "Out of gas");
    assert_eq!(error.gas_used, 100);
}

#[test]
fn protocol_two_host_failures_meter_nested_and_parent_work() {
    let child = address("c2");
    let contracts = StateTable::from(BTreeMap::from([(
        child.clone(),
        ContractRecord {
            address: child.clone(),
            code: ": main 1 2 + drop \"stop\" contract-throw ;".into(),
            deployed_tx_id: TransactionId::parse("02".repeat(32)).unwrap(),
            upgrade_authority: None,
        },
    )]));
    let source = format!(r#": main 3 4 + drop value-record "read" "{child}" contract-call! ;"#);
    with_context(&ContractStorage::default(), &contracts, |context| {
        let current = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V2)
            .execute_method_with_gas(&source, context, 100_000)
            .unwrap_err();
        assert!(current.to_string().contains("stop"));
        let nested_gas = current.contract_gas_used().unwrap();
        assert!(nested_gas > 0);
        let direct = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V2)
            .execute_method_with_gas(
                ": main 1 2 + drop \"stop\" contract-throw ;",
                context,
                100_000,
            )
            .unwrap_err();
        assert!(nested_gas > direct.contract_gas_used().unwrap());
        let historical = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1)
            .execute_method_with_gas(&source, context, 100_000)
            .unwrap_err();
        assert!(historical.contract_gas_used().is_none());
    });
}

#[test]
fn protocol_two_oversized_nested_returns_meter_child_and_parent_work() {
    let child = address("c2");
    let child_source = format!(
        r#": main "staged" "attempt" store-storage
        value-record dup "{}" swap "a" value!
        dup "{}" swap "b" value! ;"#,
        "a".repeat(40_000),
        "b".repeat(40_000),
    );
    let contracts = StateTable::from(BTreeMap::from([(
        child.clone(),
        ContractRecord {
            address: child.clone(),
            code: child_source.as_str().into(),
            deployed_tx_id: TransactionId::parse("02".repeat(32)).unwrap(),
            upgrade_authority: None,
        },
    )]));
    let parent_source = format!(
        r#": main "staged" "parent-attempt" store-storage
        value-record "read" "{child}" contract-call! ;"#
    );
    let storage = ContractStorage::default();
    let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V2);
    with_context(&storage, &contracts, |context| {
        let direct = vm
            .execute_method_with_gas(&child_source, context, 100_000)
            .unwrap_err();
        assert!(
            direct
                .to_string()
                .contains("Contract return value exceeds maximum size")
        );
        assert!(direct.contract_gas_used().unwrap() > 1_000);
        let nested = vm
            .execute_method_with_gas(&parent_source, context, 100_000)
            .unwrap_err();
        assert!(
            nested
                .to_string()
                .contains("Contract return value exceeds maximum size")
        );
        assert!(nested.contract_gas_used().unwrap() > direct.contract_gas_used().unwrap());
        let historical = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V1)
            .execute_method_with_gas(&child_source, context, 100_000)
            .unwrap_err();
        assert!(historical.contract_gas_used().is_none());
    });
    assert!(storage.is_empty().unwrap());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn disk_read_failure_remains_infrastructure_error_through_charlie_host() {
    let vm = CharlieVm::new(ProtocolParams::default().vm_limits, ProtocolRules::V2);
    for source in [
        r#": main "p/a" storage@ ;"#,
        r#": main "p/" null 1 storage-scan@ ;"#,
    ] {
        // Each path must observe the original SQL failure, before it latches
        // this database unavailable for every subsequent read.
        let directory = tempfile::tempdir().unwrap();
        let mut state = crate::state::ChainState::new(ProtocolParams::default()).unwrap();
        state
            .test_contract_storage_mut()
            .insert(&address("c1"), "p/a", Value::Bool(true));
        state.enable_disk_state(Some(directory.path())).unwrap();
        state
            .test_contract_storage_mut()
            .debug_fail_reads()
            .unwrap();
        with_context(state.contract_storage(), &StateTable::new(), |context| {
            let error = vm
                .execute_method_with_gas(source, context, 100_000)
                .unwrap_err();
            assert!(matches!(error, NodeError::QueryIndex(_)), "{error:?}");
            assert_eq!(error.contract_gas_used(), None);
        });
    }
}
