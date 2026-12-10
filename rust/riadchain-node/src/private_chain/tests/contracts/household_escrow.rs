use super::{Fixture, address};
use crate::types::Amount;

const ESCROW_CODE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/household/contracts/escrow.charlie"
));

#[test]
fn escrow_authorization_exactly_once_settlement_and_replay_are_deterministic() {
    let mut producer = Fixture::new(
        "household-escrow-test",
        &[(2, 200_000_000), (3, 200_000_000), (4, 200_000_000)],
    );
    let alice = address(2);
    let beneficiary = address(3);
    let approver = address(4);
    let salt = "household-escrow";
    let escrow = producer.deploy(&alice, ESCROW_CODE, salt, 20);

    let root_before = producer.state_root();
    let create_id = producer.call(
        &alice,
        &escrow,
        "create",
        serde_json::json!({
            "beneficiary": beneficiary.as_str(),
            "approver": approver.as_str(),
            "timeoutHeight": 100,
            "label": "Household repair escrow"
        }),
        Amount::from_satoshis(50_000_000),
        120,
    );
    let create_receipt = producer.receipt(&create_id).unwrap();
    assert!(create_receipt.success, "{:?}", create_receipt.error);
    assert_eq!(create_receipt.events[0].event_name, "EscrowCreated");
    assert_ne!(root_before, producer.state_root());
    assert_eq!(
        producer.balance(&escrow).unwrap(),
        Amount::from_satoshis(50_000_000)
    );

    let unauthorized_id = producer.call(
        &alice,
        &escrow,
        "release",
        serde_json::json!({ "escrowId": create_id.to_string() }),
        Amount::ZERO,
        220,
    );
    assert!(
        producer
            .receipt(&unauthorized_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("Only the approver")
    );
    assert_eq!(
        producer.balance(&escrow).unwrap(),
        Amount::from_satoshis(50_000_000)
    );

    let beneficiary_before = producer.balance(&beneficiary).unwrap();
    let release_id = producer.call(
        &approver,
        &escrow,
        "release",
        serde_json::json!({ "escrowId": create_id.to_string() }),
        Amount::ZERO,
        320,
    );
    let release_receipt = producer.receipt(&release_id).unwrap();
    assert!(release_receipt.success, "{:?}", release_receipt.error);
    assert_eq!(release_receipt.events[0].event_name, "EscrowReleased");
    assert_eq!(producer.balance(&escrow).unwrap(), Amount::ZERO);
    assert_eq!(
        producer.balance(&beneficiary).unwrap(),
        beneficiary_before
            .checked_add(Amount::from_satoshis(50_000_000))
            .unwrap()
    );

    let duplicate_id = producer.call(
        &approver,
        &escrow,
        "release",
        serde_json::json!({ "escrowId": create_id.to_string() }),
        Amount::ZERO,
        420,
    );
    assert!(
        producer
            .receipt(&duplicate_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("already settled")
    );
    let stored = producer
        .state()
        .contract_storage()
        .get(&escrow, &format!("escrow:{create_id}"))
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.get("status").and_then(|value| value.as_str()),
        Some("released")
    );

    producer.assert_replay();
}
