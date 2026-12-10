use super::{Fixture, address};
use crate::types::Amount;

const AUTOMATION_CODE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/household/contracts/state-condition-automation.charlie"
));
const SOURCE_CODE: &str = r#": set-signal msg-data@ "value" value@ "signal" store-storage true ;
: main msg-data@ "method" value@ "setSignal" = if set-signal exit then "Method not found" contract-throw ;
"#;
const ACTION_CODE: &str = r#": mark "count" storage@ dup null? if drop 0 then 1 + dup "count" store-storage ;
: main msg-data@ "method" value@ "mark" = if mark exit then "Method not found" contract-throw ;
"#;

#[test]
fn point_condition_checks_trigger_one_action_and_replay() {
    let mut producer = Fixture::new("state-condition-automation-test", &[(2, 500_000_000)]);
    let owner = address(2);
    let source = producer.deploy(&owner, SOURCE_CODE, "source", 20);
    let action = producer.deploy(&owner, ACTION_CODE, "action", 120);
    let automation = producer.deploy(&owner, AUTOMATION_CODE, "automation", 220);

    let create_id = producer.call(
        &owner,
        &automation,
        "create",
        serde_json::json!({
            "name": "garage-ready",
            "sourceContract": source.as_str(),
            "sourceSlot": "signal",
            "comparator": "gte",
            "expected": 7,
            "actionContract": action.as_str(),
            "actionMethod": "mark",
            "actionData": {},
            "pollIntervalBlocks": 2,
            "maxChecks": 4,
            "label": "Open the garage workflow when ready"
        }),
        Amount::ZERO,
        320,
    );
    assert!(
        producer.receipt(&create_id).unwrap().success,
        "{:?}",
        producer.receipt(&create_id).unwrap().error
    );
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 4);

    let unauthorized_id = producer.call(
        &owner,
        &automation,
        "check",
        serde_json::json!({
            "owner": owner.as_str(),
            "name": "garage-ready",
            "sequence": 1
        }),
        Amount::ZERO,
        420,
    );
    assert!(!producer.receipt(&unauthorized_id).unwrap().success);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 4);
    producer.empty_block(600);
    let automation_state_slot = (
        automation.clone(),
        format!("automation-state:{}:garage-ready", owner.as_str()),
    );
    let after_first_check = producer
        .state()
        .contract_storage()
        .get(&automation_state_slot.0, &automation_state_slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        after_first_check
            .get("status")
            .and_then(|value| value.as_str()),
        Some("active")
    );
    assert_eq!(
        after_first_check
            .get("checks")
            .and_then(|value| value.as_u64()),
        Some(1)
    );
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 3);

    let set_id = producer.call(
        &owner,
        &source,
        "setSignal",
        serde_json::json!({ "value": 7 }),
        Amount::ZERO,
        620,
    );
    assert!(producer.receipt(&set_id).unwrap().success);
    producer.empty_block(800);
    let triggered = producer
        .state()
        .contract_storage()
        .get(&automation_state_slot.0, &automation_state_slot.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        triggered.get("status").and_then(|value| value.as_str()),
        Some("triggered")
    );
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 1);

    producer.empty_block(900);
    producer.empty_block(1000);
    assert!(producer.state().scheduled_calls().is_empty().unwrap());
    assert_eq!(
        producer
            .state()
            .contract_storage()
            .get(&action, "count")
            .unwrap()
            .and_then(|value| value.as_u64()),
        Some(1)
    );

    let cancellable_id = producer.call(
        &owner,
        &automation,
        "create",
        serde_json::json!({
            "name": "temporary-condition",
            "sourceContract": source.as_str(),
            "sourceSlot": "signal",
            "comparator": "equals",
            "expected": 99,
            "actionContract": source.as_str(),
            "actionMethod": "setSignal",
            "actionData": { "value": 100 },
            "pollIntervalBlocks": 2,
            "maxChecks": 2,
            "label": "Cancellable condition"
        }),
        Amount::ZERO,
        1020,
    );
    assert!(producer.receipt(&cancellable_id).unwrap().success);
    assert_eq!(producer.state().scheduled_calls().len().unwrap(), 2);
    let cancel_id = producer.call(
        &owner,
        &automation,
        "cancel",
        serde_json::json!({ "name": "temporary-condition" }),
        Amount::ZERO,
        1120,
    );
    assert!(producer.receipt(&cancel_id).unwrap().success);
    assert!(producer.state().scheduled_calls().is_empty().unwrap());

    producer.assert_replay();
}
