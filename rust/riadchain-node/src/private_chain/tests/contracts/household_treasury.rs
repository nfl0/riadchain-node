use super::{Fixture, address};
use crate::executor::derive_contract_deployment_address;
use crate::types::Amount;

const TREASURY_CODE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/household/contracts/treasury.charlie"
));

#[test]
fn treasury_allowance_limits_revocation_and_replay_are_deterministic() {
    let mut producer = Fixture::new(
        "household-treasury-test",
        &[(2, 400_000_000), (3, 100_000_000)],
    );
    let alice = address(2);
    let bob = address(3);
    let salt = "household-treasury";
    let treasury = producer.deploy(&alice, TREASURY_CODE, salt, 20);

    let root_before = producer.state_root();
    let deposit_id = producer.call(
        &alice,
        &treasury,
        "deposit",
        serde_json::json!({}),
        Amount::from_satoshis(80_000_000),
        120,
    );
    assert!(producer.receipt(&deposit_id).unwrap().success);
    assert_ne!(root_before, producer.state_root());
    assert_eq!(
        producer.balance(&treasury).unwrap(),
        Amount::from_satoshis(80_000_000)
    );

    let approval_contract =
        derive_contract_deployment_address(&alice, ": main true ;", "approval-target", false)
            .unwrap();
    let configure_id = producer.call(
        &alice,
        &treasury,
        "configureApproval",
        serde_json::json!({
            "approvalContractValue": approval_contract.as_str(),
            "approvalAbove": 20_000_000
        }),
        Amount::ZERO,
        220,
    );
    assert!(producer.receipt(&configure_id).unwrap().success);

    let high_direct_id = producer.call(
        &alice,
        &treasury,
        "withdraw",
        serde_json::json!({
            "owner": alice.as_str(),
            "recipient": bob.as_str(),
            "amount": 20_000_001
        }),
        Amount::ZERO,
        320,
    );
    assert!(
        producer
            .receipt(&high_direct_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("requires household approval")
    );

    let allowance_id = producer.call(
        &alice,
        &treasury,
        "createAllowance",
        serde_json::json!({
            "owner": alice.as_str(),
            "name": "child-weekly",
            "recipient": bob.as_str(),
            "totalLimit": 20_000_000,
            "perClaimLimit": 5_000_000,
            "expiresAtHeight": 100,
            "label": "Weekly household allowance"
        }),
        Amount::ZERO,
        420,
    );
    assert!(producer.receipt(&allowance_id).unwrap().success);

    let claim_id = producer.call(
        &bob,
        &treasury,
        "claimAllowance",
        serde_json::json!({
            "owner": alice.as_str(),
            "name": "child-weekly",
            "amount": 5_000_000
        }),
        Amount::ZERO,
        520,
    );
    let claim_receipt = producer.receipt(&claim_id).unwrap();
    assert!(claim_receipt.success, "{:?}", claim_receipt.error);
    assert_eq!(claim_receipt.events[0].event_name, "AllowanceClaimed");
    assert_eq!(
        producer.balance(&treasury).unwrap(),
        Amount::from_satoshis(75_000_000)
    );

    let revoke_id = producer.call(
        &alice,
        &treasury,
        "revokeAllowance",
        serde_json::json!({ "owner": alice.as_str(), "name": "child-weekly" }),
        Amount::ZERO,
        620,
    );
    assert!(producer.receipt(&revoke_id).unwrap().success);

    let revoked_claim_id = producer.call(
        &bob,
        &treasury,
        "claimAllowance",
        serde_json::json!({
            "owner": alice.as_str(),
            "name": "child-weekly",
            "amount": 1
        }),
        Amount::ZERO,
        720,
    );
    assert!(
        producer
            .receipt(&revoked_claim_id)
            .unwrap()
            .error
            .as_deref()
            .unwrap()
            .contains("not active")
    );
    let allowance = producer
        .state()
        .contract_storage()
        .get(
            &treasury,
            &format!("treasury-allowance:{}:child-weekly", alice.as_str()),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        allowance.get("status").and_then(|value| value.as_str()),
        Some("revoked")
    );

    producer.assert_replay();
}
