use super::*;
use crate::types::PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS;
use serde_json::json;
use sha2::Sha256;

fn view(fixture: &ReplayFixture, target: &Address, method: &str, data: Value) -> ContractValue {
    capture(&fixture.chain)
        .execute_view(target, method, &ContractValue::from_json(&data).unwrap())
        .unwrap()
        .return_value
        .unwrap()
}

#[test]
fn signed_identity_survives_nested_scheduled_simulated_and_replayed_execution() {
    let mut fixture = ReplayFixture::new("checkpoint-foundation", 1);
    let genesis = engine_hash(&fixture.chain.pin).unwrap();
    let contract = fixture.deploy(
        0,
        ": main chain-id@ \"chain\" store-storage genesis-hash@ \"genesis\" store-storage \
         block-index@ \"height\" store-storage \"00ff80\" bytes-sha256 \"digest\" store-storage chain-id@ ;",
        "identity",
    );
    let simulation = fixture.contract(
        0,
        call(
            &contract,
            "record",
            json!({"chainId":"attacker","genesisHash":"attacker"}),
        ),
        200_000,
    );
    let before = fixture.chain.state.clone();
    let timestamp =
        fixture.chain.shell.timestamp_ms + fixture.chain.genesis.params.block_interval_ms;
    let simulated = wallet::simulate_candidate_at(&fixture.chain, &simulation, timestamp).unwrap();
    assert!(simulated.success);
    assert_eq!(fixture.chain.state, before);
    assert_eq!(fixture.submit(simulation), simulated);

    let nested = fixture.deploy(
        0,
        &format!(": main null \"record\" \"{contract}\" contract-call! ;"),
        "nested",
    );
    assert!(
        fixture
            .invoke(0, call(&nested, "record", json!({})))
            .success
    );

    let due = fixture.chain.shell.index + 3;
    let scheduled = fixture.invoke(
        0,
        ContractPayload::ScheduleCall {
            contract_address: contract.clone(),
            method: "record".into(),
            data: json!({"chainId":"wrong"}),
            execute_at_height: due,
        },
    );
    assert!(scheduled.success);
    while fixture.chain.shell.index < due {
        fixture.commit(Vec::new());
    }
    let state = &fixture.chain.state;
    assert!(
        state
            .scheduled_calls()
            .get(&scheduled.tx_id)
            .unwrap()
            .is_none()
    );
    let stored = |key| {
        state
            .contract_storage()
            .get(&contract, key)
            .unwrap()
            .unwrap()
    };
    assert_eq!(stored("height").as_u64(), Some(due));
    assert_eq!(stored("chain").as_str(), Some("checkpoint-foundation"));
    assert_eq!(stored("genesis").as_str(), Some(genesis.as_str()));
    assert_eq!(
        stored("digest").as_str(),
        Some(hex::encode(Sha256::digest([0, 0xff, 0x80])).as_str()),
    );
    assert_eq!(
        view(&fixture, &contract, "record", json!({})).as_str(),
        Some("checkpoint-foundation"),
    );
}

#[test]
fn accepted_checkpoint_is_independent_of_outbox_failures_and_messages_execute_once() {
    let mut fixture = ReplayFixture::new("checkpoint-outbox", 1);
    let owner = fixture.address(0);
    let render = |code: &str| {
        code.replace("0x1111111111111111111111111111111111111111", owner.as_str())
            .replace("0x2222222222222222222222222222222222222222", owner.as_str())
            .replace(
                "0x0000000000000000000000000000000000001000",
                PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS,
            )
    };
    let receiver = fixture.deploy(
        0,
        &render(include_str!(
            "../../../../../dapps/Checkpoint/contracts/receiver.charlie"
        )),
        "receiver",
    );
    let checkpoint = fixture.deploy(
        0,
        &render(include_str!(
            "../../../../../dapps/Checkpoint/contracts/checkpoint.charlie"
        )),
        "checkpoint",
    );
    let initialized = fixture.invoke(
        0,
        call(&receiver, "initialize", json!({"checkpoint":checkpoint})),
    );
    assert!(initialized.success, "{:?}", initialized.error);
    let initialize = call(
        &checkpoint,
        "initialize",
        json!({"publisher":owner,"receiver":receiver,"initialRoot":"00".repeat(32)}),
    );
    let initialized = fixture.invoke(0, initialize.clone());
    assert!(initialized.success, "{:?}", initialized.error);
    assert!(!fixture.invoke(0, initialize).success);
    assert!(
        fixture
            .invoke(0, call(&receiver, "setPaused", json!({"paused":true})))
            .success
    );

    let anchor = fixture.chain.shell.clone();
    let accepted = fixture.invoke(
        0,
        call(
            &checkpoint,
            "accept",
            json!({
                "sequence":1,"publisherEpoch":1,"previousRoot":"00".repeat(32),"nextRoot":"11".repeat(32),
                "snapshotHeight":anchor.index,"snapshotHash":anchor.hash,"payloadHex":"5b2237225d",
                "messages":[{"value":7}]
            }),
        ),
    );
    assert!(accepted.success, "{:?}", accepted.error);
    let head = view(&fixture, &checkpoint, "getHead", json!({}));
    assert_eq!(head.get("sequence").unwrap().as_u64(), Some(1));

    let message = call(
        &checkpoint,
        "executeMessage",
        json!({"sequence":1,"index":0,"message":{"value":7}}),
    );
    assert!(!fixture.invoke(0, message.clone()).success);
    let pending = |fixture: &ReplayFixture, sequence| {
        view(
            fixture,
            &checkpoint,
            "getPending",
            json!({"sequence":sequence,"index":0}),
        )
    };
    assert_eq!(view(&fixture, &checkpoint, "getHead", json!({})), head);
    assert!(pending(&fixture, 1).as_str().is_some());
    assert!(
        !fixture
            .invoke(
                0,
                call(
                    &checkpoint,
                    "executeMessage",
                    json!({"sequence":1,"index":0,"message":{"value":8}})
                ),
            )
            .success
    );
    assert!(
        fixture
            .invoke(0, call(&receiver, "setPaused", json!({"paused":false})))
            .success
    );
    assert!(fixture.invoke(0, message.clone()).success);
    assert!(!fixture.invoke(0, message).success);
    assert!(pending(&fixture, 1).is_null());
    assert_eq!(
        view(&fixture, &receiver, "getLatest", json!({}))
            .get("count")
            .unwrap()
            .as_u64(),
        Some(1),
    );
    assert_eq!(view(&fixture, &checkpoint, "getHead", json!({})), head);

    let invalid = fixture.invoke(
        0,
        call(
            &checkpoint,
            "accept",
            json!({
                "sequence":2,"publisherEpoch":1,"previousRoot":"11".repeat(32),"nextRoot":"22".repeat(32),
                "snapshotHeight":anchor.index,"snapshotHash":anchor.hash,"payloadHex":"FF","messages":[{"value":7}]
            }),
        ),
    );
    assert!(!invalid.success);
    assert_eq!(view(&fixture, &checkpoint, "getHead", json!({})), head);
    assert!(pending(&fixture, 2).is_null());
}
