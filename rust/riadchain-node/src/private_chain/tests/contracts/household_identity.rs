use super::{Fixture, address};
use crate::types::{Address, Amount};

const IDENTITY_CODE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/household/contracts/identity-registry.charlie"
));

fn profile(signing_address: &Address, label: &str) -> serde_json::Value {
    serde_json::json!({
        "label": label,
        "kind": "device",
        "signingAddress": signing_address.as_str(),
        "roles": ["display", "home-control"],
        "tags": ["kitchen", "tablet"],
        "metadata": "Wall-mounted household controller",
        "capabilityRefs": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
    })
}

fn method_data(name: &str, profile: serde_json::Value) -> serde_json::Value {
    let mut data = profile.as_object().unwrap().clone();
    data.insert(
        "name".to_owned(),
        serde_json::Value::String(name.to_owned()),
    );
    serde_json::Value::Object(data)
}

#[test]
fn identity_registry_authorization_revocation_and_replay_are_deterministic() {
    let mut producer = Fixture::new(
        "household-identity-test",
        &[(2, 100_000_000), (3, 100_000_000)],
    );
    let alice = address(2);
    let bob = address(3);
    let salt = "household-identity";
    let contract = producer.deploy(&alice, IDENTITY_CODE, salt, 20);

    let root_before_registration = producer.state_root();
    let register_id = producer.call(
        &alice,
        &contract,
        "register",
        method_data("kitchen-tablet", profile(&alice, "Kitchen tablet")),
        Amount::ZERO,
        120,
    );
    let register_receipt = producer.receipt(&register_id).unwrap();
    assert!(register_receipt.success, "{:?}", register_receipt.error);
    assert_eq!(register_receipt.events[0].event_name, "IdentityRegistered");
    assert_ne!(root_before_registration, producer.state_root());

    let slot = (contract.clone(), "identity:kitchen-tablet".to_owned());
    let registered_storage = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();

    let duplicate_id = producer.call(
        &bob,
        &contract,
        "register",
        method_data("kitchen-tablet", profile(&bob, "Duplicate tablet")),
        Amount::ZERO,
        220,
    );
    let duplicate_receipt = producer.receipt(&duplicate_id).unwrap();
    assert!(!duplicate_receipt.success);
    assert!(
        duplicate_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("already exists")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered_storage.clone())
    );

    let malformed_id = producer.call(
        &bob,
        &contract,
        "register",
        method_data("Kitchen Tablet", profile(&bob, "Malformed tablet")),
        Amount::ZERO,
        320,
    );
    let malformed_receipt = producer.receipt(&malformed_id).unwrap();
    assert!(!malformed_receipt.success);
    assert!(
        malformed_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("Invalid identity name")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered_storage.clone())
    );

    let unauthorized_id = producer.call(
        &bob,
        &contract,
        "update",
        method_data("kitchen-tablet", profile(&address(3), "Hijacked tablet")),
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
            .contains("Only the controller")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(registered_storage.clone())
    );

    let update_id = producer.call(
        &alice,
        &contract,
        "update",
        method_data("kitchen-tablet", profile(&alice, "Kitchen wall tablet")),
        Amount::ZERO,
        520,
    );
    assert!(producer.receipt(&update_id).unwrap().success);

    let revoke_id = producer.call(
        &alice,
        &contract,
        "revoke",
        serde_json::json!({ "name": "kitchen-tablet" }),
        Amount::ZERO,
        620,
    );
    let revoke_receipt = producer.receipt(&revoke_id).unwrap();
    assert!(revoke_receipt.success);
    assert_eq!(revoke_receipt.events[0].event_name, "IdentityRevoked");
    let revoked_storage = producer
        .state()
        .contract_storage()
        .get(&slot.0, &slot.1)
        .unwrap()
        .unwrap();
    assert_ne!(registered_storage, revoked_storage);

    let after_revoke_id = producer.call(
        &alice,
        &contract,
        "update",
        method_data("kitchen-tablet", profile(&address(2), "Cannot revive")),
        Amount::ZERO,
        720,
    );
    let after_revoke_receipt = producer.receipt(&after_revoke_id).unwrap();
    assert!(!after_revoke_receipt.success);
    assert!(
        after_revoke_receipt
            .error
            .as_deref()
            .unwrap()
            .contains("revoked")
    );
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&slot.0, &slot.1)
            .unwrap(),
        Some(revoked_storage.clone())
    );

    producer.assert_replay();
}
