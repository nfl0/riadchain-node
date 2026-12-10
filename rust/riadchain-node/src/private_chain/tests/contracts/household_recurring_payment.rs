use super::{Fixture, address};
use crate::types::Amount;

const RECURRING_CODE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/household/contracts/recurring-payment.charlie"
));

#[test]
fn recurring_payment_schedules_skips_insufficient_attempts_and_replays_deterministically() {
    let mut producer = Fixture::new(
        "household-recurring-payment-test",
        &[(2, 500_000_000), (3, 100_000_000)],
    );
    let alice = address(2);
    let recipient = address(3);
    let salt = "household-recurring-payment";
    let recurring = producer.deploy(&alice, RECURRING_CODE, salt, 20);

    let deposit_id = producer.call(
        &alice,
        &recurring,
        "deposit",
        serde_json::json!({}),
        Amount::from_satoshis(15_000_000),
        120,
    );
    assert!(producer.receipt(&deposit_id).unwrap().success);

    let create_id = producer.call(
        &alice,
        &recurring,
        "create",
        serde_json::json!({
            "name": "service-monthly",
            "recipient": recipient.as_str(),
            "amount": 10_000_000,
            "intervalBlocks": 3,
            "firstDelayBlocks": 2,
            "executionCount": 3,
            "label": "Household service subscription"
        }),
        Amount::ZERO,
        220,
    );
    let create_receipt = producer.receipt(&create_id).unwrap();
    assert!(create_receipt.success, "{:?}", create_receipt.error);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 3);

    producer.empty_block(400);
    producer.empty_block(500);
    assert_eq!(
        producer.balance(&recipient).unwrap(),
        Amount::from_satoshis(110_000_000)
    );
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 2);

    producer.empty_block(600);
    producer.empty_block(700);
    producer.empty_block(800);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 1);
    let payment_slot = (
        recurring.clone(),
        format!("recurring-state:{}:service-monthly", alice.as_str()),
    );
    let after_skip = producer
        .state()
        .contract_storage()
        .get(&payment_slot.0, &payment_slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_skip.get("status").and_then(|v| v.as_str()),
        Some("active")
    );
    assert_eq!(after_skip.get("attempts").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(after_skip.get("payments").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(
        producer.balance(&recipient).unwrap(),
        Amount::from_satoshis(110_000_000)
    );

    let top_up_id = producer.call(
        &alice,
        &recurring,
        "deposit",
        serde_json::json!({}),
        Amount::from_satoshis(10_000_000),
        820,
    );
    assert!(producer.receipt(&top_up_id).unwrap().success);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 1);

    producer.empty_block(1000);
    producer.empty_block(1100);
    assert!(producer.state().scheduled_calls().is_empty().unwrap());
    let completed = producer
        .state()
        .contract_storage()
        .get(&payment_slot.0, &payment_slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        completed.get("status").and_then(|v| v.as_str()),
        Some("completed")
    );
    assert_eq!(completed.get("attempts").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(completed.get("payments").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(
        producer.balance(&recipient).unwrap(),
        Amount::from_satoshis(120_000_000)
    );
    assert_eq!(
        producer.balance(&recurring).unwrap(),
        Amount::from_satoshis(5_000_000)
    );

    let cancellable_id = producer.call(
        &alice,
        &recurring,
        "create",
        serde_json::json!({
            "name": "archive-service",
            "recipient": recipient.as_str(),
            "amount": 1_000_000,
            "intervalBlocks": 3,
            "firstDelayBlocks": 2,
            "executionCount": 16,
            "label": "Cancellable archive subscription"
        }),
        Amount::ZERO,
        1120,
    );
    assert!(producer.receipt(&cancellable_id).unwrap().success);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 16);
    let cancel_id = producer.call(
        &alice,
        &recurring,
        "cancel",
        serde_json::json!({ "name": "archive-service" }),
        Amount::ZERO,
        1220,
    );
    assert!(producer.receipt(&cancel_id).unwrap().success);
    assert!(producer.state().scheduled_calls().is_empty().unwrap());
    let cancelled = producer
        .state()
        .contract_storage()
        .get(
            &recurring,
            &format!("recurring-state:{}:archive-service", alice.as_str()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        cancelled.get("status").and_then(|v| v.as_str()),
        Some("cancelled")
    );

    producer.assert_replay();
}
