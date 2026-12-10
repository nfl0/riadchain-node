use super::{Fixture, address};
use crate::consensus::{calculate_gas_refund, calculate_required_fee};
use crate::protocol::ProtocolParams;
use crate::transaction::ContractPayload;
use crate::types::{
    Address, Amount, PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
    PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS, TransactionId,
};

fn fixture() -> Fixture {
    let mut params = ProtocolParams::regtest();
    // Exact gas accounting is easier to check with byte fees disabled.
    params.fee_schedule.byte_rate_satoshis = Amount::ZERO;
    Fixture::with_params("native-contract-gas", params, &[(1, 1_000_000_000), (2, 0)])
}

fn deploy_and_grant(fixture: &mut Fixture, owner: &Address) -> (Address, TransactionId) {
    let contract = fixture.deploy(owner, ": main true ;", "native-gas-target", 20);
    let grant = fixture.transaction(owner, grant_payload(&contract), 120, 1_000);
    let receipt = fixture.execute(grant, 200);
    assert!(receipt.success, "{:?}", receipt.error);
    (contract, receipt.tx_id.clone())
}

fn grant_payload(contract: &Address) -> ContractPayload {
    ContractPayload::GrantCapability {
        delegate: address(4),
        contract_address: contract.clone(),
        methods: vec!["run".to_owned()],
        expires_at_height: 100,
        max_gas_per_call: 10_000,
        max_calls_per_block: 1,
        delegate_as_actor: false,
        fee_budget_satoshis: Amount::from_satoshis(10_000),
        storage_budget_bytes: 0,
    }
}

#[test]
fn native_contract_gas_is_bounded_and_replayed() {
    let owner = address(1);
    for gas_limit in [1, 999, 1_000, 50_000] {
        for operation in ["reward", "signer", "grant", "revoke", "topup"] {
            let mut producer = fixture();
            let (contract, capability_id) = deploy_and_grant(&mut producer, &owner);
            let before_capabilities = producer.state().device_capabilities().clone();
            let before_rewards = producer.state().validator_rewards().clone();
            let before_signers = producer.state().production_signers().clone();
            let payload = match operation {
                "reward" => ContractPayload::Call {
                    contract_address: Address::parse(PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS)
                        .unwrap(),
                    method: "claim".to_owned(),
                    data: serde_json::json!({ "amount": "1" }),
                    value_satoshis: Amount::ZERO,
                    token_spend: None,
                    authorization: None,
                },
                "signer" => ContractPayload::Call {
                    contract_address: Address::parse(PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS)
                        .unwrap(),
                    method: "setSigner".to_owned(),
                    data: serde_json::json!({ "signer": address(2) }),
                    value_satoshis: Amount::ZERO,
                    token_spend: None,
                    authorization: None,
                },
                "grant" => grant_payload(&contract),
                "revoke" => ContractPayload::RevokeCapability { capability_id },
                "topup" => ContractPayload::TopUpCapability {
                    capability_id,
                    amount_satoshis: Amount::from_satoshis(1_000),
                },
                _ => unreachable!(),
            };
            let tx = producer.transaction(&owner, payload, 220, gas_limit);
            let reserved_fee =
                calculate_required_fee(&tx, producer.state().protocol_params()).unwrap();
            let receipt = producer.execute(tx, 300).clone();
            assert_eq!(
                receipt.success,
                gas_limit >= 1_000,
                "{operation}/{gas_limit}: {receipt:?}"
            );
            assert_eq!(receipt.gas_used, gas_limit.min(1_000));
            assert_eq!(
                receipt.gas_refund,
                calculate_gas_refund(
                    gas_limit,
                    receipt.gas_used,
                    producer.state().protocol_params()
                )
                .unwrap()
            );
            assert_eq!(
                receipt.fee_charged,
                reserved_fee.checked_sub(receipt.gas_refund).unwrap()
            );
            if gas_limit < 1_000 {
                assert_eq!(receipt.error.as_deref(), Some("Out of gas"));
                assert!(receipt.events.is_empty());
                assert_eq!(producer.state().device_capabilities(), &before_capabilities);
                assert_eq!(producer.state().production_signers(), &before_signers);
                // Block rewards still accrue; a failed claim cannot remove
                // its requested amount from the pre-block reward balance.
                let expected_reward = before_rewards
                    .get(&owner)
                    .unwrap()
                    .unwrap()
                    .checked_add(producer.state().protocol_params().block_subsidy_satoshis)
                    .unwrap()
                    .checked_add(receipt.fee_charged)
                    .unwrap();
                assert_eq!(
                    producer
                        .state()
                        .validator_rewards()
                        .get(&owner)
                        .unwrap()
                        .unwrap(),
                    expected_reward
                );
            }
            producer.assert_replay();
        }
    }
}

#[test]
fn deferred_schedule_failure_charges_gas_and_replays_without_partial_effects() {
    let mut producer = fixture();
    let owner = address(1);
    let source = format!(
        r#": main 7 "touched" store-storage "{}" cancel-schedule! drop ;"#,
        "f".repeat(64)
    );
    let contract = producer.deploy(&owner, &source, "deferred-schedule-failure", 20);
    let gas_limit = 50_000;
    let tx = producer.transaction(
        &owner,
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "run".to_owned(),
            data: serde_json::json!({}),
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
        120,
        gas_limit,
    );
    let reserved_fee = calculate_required_fee(&tx, producer.state().protocol_params()).unwrap();
    let receipt = producer.execute(tx, 200).clone();
    assert!(!receipt.success);
    assert_eq!(receipt.error.as_deref(), Some("unknown scheduled call"));
    assert!(receipt.gas_used > 0 && receipt.gas_used < gas_limit);
    let refund = calculate_gas_refund(
        gas_limit,
        receipt.gas_used,
        producer.state().protocol_params(),
    )
    .unwrap();
    assert_eq!(receipt.gas_refund, refund);
    assert_eq!(
        receipt.fee_charged,
        reserved_fee.checked_sub(refund).unwrap()
    );
    assert!(receipt.events.is_empty());
    assert!(producer.state().scheduled_calls().is_empty().unwrap());
    assert!(
        producer
            .state()
            .contract_storage()
            .get(&contract, "touched")
            .unwrap()
            .is_none()
    );
    producer.assert_replay();
}
