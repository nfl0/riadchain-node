use super::*;
use serde_json::json;

const STORE_AND_PAY: &str = r#"
    : main
        "method" msg@ "fund" = if true
        else
            7 "touched" store-storage
            1 "recipient" msg@ transfer!
        then
    ;
"#;

fn funded_contract(fixture: &mut ReplayFixture) -> Address {
    let contract = fixture.deploy(0, STORE_AND_PAY, "local-failure");
    let receipt = fixture.invoke(
        0,
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "fund".into(),
            data: Value::Null,
            value_satoshis: Amount::from_satoshis(10_000),
            token_spend: None,
            authorization: None,
        },
    );
    assert!(receipt.success, "{:?}", receipt.error);
    contract
}

fn corrupt_contract_output(chain: &mut Chain, contract: &Address) {
    let utxo = chain
        .state
        .execution_representative_utxo(contract)
        .unwrap()
        .expect("funded contract");
    chain.state.test_corrupt_utxo_embedded_key(&utxo.key);
}

fn assert_local_error(fixture: &mut ReplayFixture, contract: &Address, candidate: SignedBlock) {
    let before = fixture.replay.state.clone();
    let root = fixture.replay.tree.root();
    let tip = fixture.replay.tip;
    let signing_key = &fixture.keys[0];
    let error = fixture
        .replay
        .propose(
            candidate.timestamp,
            candidate.producer.clone(),
            candidate.transactions.clone(),
            &fixture.archive,
            signing_key,
        )
        .err()
        .expect("production must fail on local corruption");
    assert!(matches!(error, NodeError::Storage(_)), "{error}");
    let error = fixture.replay.apply(&candidate).unwrap_err();
    assert!(matches!(error, NodeError::Storage(_)), "{error}");
    assert_eq!(fixture.replay.state, before);
    assert_eq!(fixture.replay.tree.root(), root);
    assert_eq!(fixture.replay.tip, tip);
    assert!(
        fixture
            .replay
            .state
            .contract_storage()
            .get(contract, "touched")
            .unwrap()
            .is_none()
    );
}

#[test]
fn local_settlement_failure_rejects_signed_production_and_acceptance() {
    let mut fixture = ReplayFixture::new("signed-settlement-failure", 2);
    let contract = funded_contract(&mut fixture);
    let tx = fixture.contract(
        0,
        call(&contract, "run", json!({"recipient": fixture.address(1)})),
        50_000,
    );
    let id = tx.tx.id.clone();
    corrupt_contract_output(&mut fixture.replay, &contract);
    let (candidate, receipts) = produce(
        &mut fixture.chain,
        &fixture.keys[0],
        vec![tx],
        &fixture.archive,
    );
    assert!(
        receipts.iter().any(|r| r.tx_id == id && r.success),
        "{receipts:?}"
    );
    assert_local_error(&mut fixture, &contract, candidate);
    assert!(!fixture.replay.state.is_transaction_confirmed(&id).unwrap());
}

#[test]
fn local_scheduled_settlement_failure_preserves_the_pending_call() {
    let mut fixture = ReplayFixture::new("signed-schedule-failure", 2);
    let contract = funded_contract(&mut fixture);
    let recipient = fixture.address(1);
    let due_height = fixture.chain.shell.index + 2;
    let tx = fixture.contract(
        0,
        ContractPayload::ScheduleCall {
            contract_address: contract.clone(),
            method: "run".into(),
            data: json!({"recipient": recipient}),
            execute_at_height: due_height,
        },
        50_000,
    );
    let receipt = fixture.submit(tx);
    assert!(receipt.success, "{:?}", receipt.error);
    assert_eq!(fixture.replay.state.scheduled_calls().len().unwrap(), 1);
    corrupt_contract_output(&mut fixture.replay, &contract);
    let (candidate, receipts) = produce(
        &mut fixture.chain,
        &fixture.keys[0],
        vec![],
        &fixture.archive,
    );
    assert_eq!(candidate.height, due_height);
    assert!(receipts.iter().any(|r| r.success), "{receipts:?}");
    assert_local_error(&mut fixture, &contract, candidate);
    assert_eq!(fixture.replay.state.scheduled_calls().len().unwrap(), 1);
}
