use super::{Fixture, address};
use crate::types::Amount;

const NAME_REGISTRY_CODE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../dapps/RiadNames/contracts/name-registry.charlie"
));
const FILE_CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

fn file_registration(name: &str, cid: &str) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "label": "Archive root",
        "entityKind": "service",
        "destination": { "kind": "file", "target": cid, "transport": "" },
        "metadata": "Private network archive root"
    })
}

#[test]
fn household_names_enforce_typed_ownership_and_replay_to_the_same_state() {
    let mut producer = Fixture::new(
        "household-names-test",
        &[(2, 100_000_000), (3, 100_000_000)],
    );
    let alice = address(2);
    let bob = address(3);
    let salt = "household-names";
    let contract = producer.deploy(&alice, NAME_REGISTRY_CODE, salt, 20);

    let root_before = producer.state_root();
    let register_id = producer.call(
        &alice,
        &contract,
        "register",
        file_registration("home.files", FILE_CID),
        Amount::ZERO,
        120,
    );
    let register_receipt = producer.receipt(&register_id).unwrap();
    assert!(register_receipt.success, "{:?}", register_receipt.error);
    assert_eq!(register_receipt.events[0].event_name, "NameRegistered");
    assert_ne!(root_before, producer.state_root());

    let slot = (contract.clone(), "name:home.files".to_owned());
    let registered = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        registered.get("label").and_then(|v| v.as_str()),
        Some("Archive root")
    );
    assert_eq!(
        registered.get("entityKind").and_then(|v| v.as_str()),
        Some("service")
    );
    assert_eq!(
        registered.get("owner").and_then(|v| v.as_str()),
        Some(alice.as_str())
    );
    assert_eq!(registered.get("revision").and_then(|v| v.as_u64()), Some(1));

    let invalid_id = producer.call(
        &bob,
        &contract,
        "register",
        file_registration("home.invalid", "not-a-cid"),
        Amount::ZERO,
        220,
    );
    let invalid_receipt = producer.receipt(&invalid_id).unwrap();
    assert!(!invalid_receipt.success);
    assert!(
        invalid_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("Invalid FILE")
    );
    assert!(
        !producer
            .state()
            .contract_storage()
            .get(&contract, "name:home.invalid")
            .unwrap()
            .is_some()
    );

    let duplicate_id = producer.call(
        &bob,
        &contract,
        "register",
        file_registration("home.files", FILE_CID),
        Amount::ZERO,
        320,
    );
    let duplicate_receipt = producer.receipt(&duplicate_id).unwrap();
    assert!(!duplicate_receipt.success);
    assert!(
        duplicate_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("already registered")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered.clone())
    );

    let unauthorized_id = producer.call(
        &bob,
        &contract,
        "update",
        serde_json::json!({
            "name": "home.files",
            "label": "Attacker service",
            "entityKind": "service",
            "destination": {
                "kind": "service",
                "target": "mqtt://attacker.lan/files",
                "transport": "mqtt"
            },
            "metadata": "",
            "expectedRevision": 1
        }),
        Amount::ZERO,
        420,
    );
    let unauthorized_receipt = producer.receipt(&unauthorized_id).unwrap();
    assert!(!unauthorized_receipt.success);
    assert!(
        unauthorized_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("Only the owner")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered.clone())
    );

    let update_id = producer.call(
        &alice,
        &contract,
        "update",
        serde_json::json!({
            "name": "home.files",
            "label": "Primary archive service",
            "entityKind": "node",
            "destination": {
                "kind": "service",
                "target": "connect://backup-node.lan:9480",
                "transport": "connect"
            },
            "metadata": "Primary archive service",
            "expectedRevision": 1
        }),
        Amount::ZERO,
        520,
    );
    assert!(producer.receipt(&update_id).unwrap().success);
    let updated = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        updated.get("label").and_then(|v| v.as_str()),
        Some("Primary archive service")
    );
    assert_eq!(
        updated.get("entityKind").and_then(|v| v.as_str()),
        Some("node")
    );
    assert_eq!(updated.get("revision").and_then(|v| v.as_u64()), Some(2));

    let stale_id = producer.call(
        &alice,
        &contract,
        "revoke",
        serde_json::json!({ "name": "home.files", "expectedRevision": 1 }),
        Amount::ZERO,
        620,
    );
    let stale_receipt = producer.receipt(&stale_id).unwrap();
    assert!(!stale_receipt.success);
    assert!(
        stale_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("changed since review")
    );
    assert!(stale_receipt.events.is_empty());
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(updated.clone())
    );

    let transfer_id = producer.call(
        &alice,
        &contract,
        "transferOwnership",
        serde_json::json!({ "name": "home.files", "owner": bob.as_str(), "expectedRevision": 2 }),
        Amount::ZERO,
        720,
    );
    assert!(producer.receipt(&transfer_id).unwrap().success);

    let revoke_id = producer.call(
        &bob,
        &contract,
        "revoke",
        serde_json::json!({ "name": "home.files", "expectedRevision": 3 }),
        Amount::ZERO,
        820,
    );
    let revoke_receipt = producer.receipt(&revoke_id).unwrap();
    assert!(revoke_receipt.success);
    assert_eq!(revoke_receipt.events[0].event_name, "NameRevoked");
    let revoked = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        revoked.get("status").and_then(|v| v.as_str()),
        Some("revoked")
    );
    assert_eq!(
        revoked.get("owner").and_then(|v| v.as_str()),
        Some(address(3).as_str())
    );
    assert_eq!(
        revoked.get("label").and_then(|v| v.as_str()),
        Some("Primary archive service")
    );
    assert_eq!(
        revoked.get("entityKind").and_then(|v| v.as_str()),
        Some("node")
    );
    assert_eq!(revoked.get("revision").and_then(|v| v.as_u64()), Some(4));

    producer.assert_replay();
}
