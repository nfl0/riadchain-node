use super::{Fixture, address};
use crate::types::Amount;

const APPROVAL_CODE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/household/contracts/approval.charlie"
));

#[test]
fn approval_threshold_transfer_and_replay_are_deterministic() {
    let mut producer = Fixture::new(
        "household-approval-test",
        &[(2, 300_000_000), (3, 100_000_000)],
    );
    let alice = address(2);
    let bob = address(3);
    let recipient = address(4);
    let salt = "household-approval";
    let contract = producer.deploy(&alice, APPROVAL_CODE, salt, 20);

    let deposit_id = producer.call(
        &alice,
        &contract,
        "deposit",
        serde_json::json!({}),
        Amount::from_satoshis(50_000_000),
        120,
    );
    assert!(producer.receipt(&deposit_id).unwrap().success);
    assert_eq!(
        producer.balance(&contract).unwrap(),
        Amount::from_satoshis(50_000_000)
    );

    let root_before = producer.state_root();
    let proposal_id = producer.call(
        &alice,
        &contract,
        "proposeTransfer",
        serde_json::json!({
            "recipient": recipient.as_str(),
            "amount": 20_000_000,
            "signers": [alice.as_str(), bob.as_str()],
            "threshold": 2,
            "expiresAtHeight": 100,
            "label": "Pay household maintenance"
        }),
        Amount::ZERO,
        220,
    );
    let proposal_receipt = producer.receipt(&proposal_id).unwrap();
    assert!(proposal_receipt.success, "{:?}", proposal_receipt.error);
    assert_eq!(proposal_receipt.events[0].event_name, "ApprovalProposed");
    assert_ne!(root_before, producer.state_root());

    let premature_id = producer.call(
        &alice,
        &contract,
        "execute",
        serde_json::json!({ "proposalHash": proposal_id.to_string() }),
        Amount::ZERO,
        320,
    );
    assert!(
        producer
            .receipt(&premature_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("threshold not reached")
    );

    let approve_id = producer.call(
        &bob,
        &contract,
        "approve",
        serde_json::json!({ "proposalHash": proposal_id.to_string() }),
        Amount::ZERO,
        420,
    );
    assert!(producer.receipt(&approve_id).unwrap().success);

    let execute_id = producer.call(
        &bob,
        &contract,
        "execute",
        serde_json::json!({ "proposalHash": proposal_id.to_string() }),
        Amount::ZERO,
        520,
    );
    let execute_receipt = producer.receipt(&execute_id).unwrap();
    assert!(execute_receipt.success, "{:?}", execute_receipt.error);
    assert_eq!(execute_receipt.events[0].event_name, "ApprovalExecuted");
    assert_eq!(
        producer.balance(&contract).unwrap(),
        Amount::from_satoshis(30_000_000)
    );
    assert_eq!(
        producer.balance(&recipient).unwrap(),
        Amount::from_satoshis(20_000_000)
    );
    let stored = producer
        .state()
        .contract_storage()
        .get(&contract, &format!("approval:{proposal_id}"))
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.get("status").and_then(|v| v.as_str()),
        Some("executed")
    );
    assert_eq!(stored.get("approvals").and_then(|v| v.as_u64()), Some(2));

    producer.assert_replay();
}
