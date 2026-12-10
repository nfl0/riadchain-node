use super::*;
use crate::types::PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS;
use prost::Message;
use serde_json::json;

fn transfer(fixture: &ReplayFixture, amount: u128) -> SignedTx {
    let recipient = fixture.address(2);
    let (tx, _) = wallet::unsigned_operation(
        &fixture.chain,
        &fixture.address(1),
        &wallet::Operation::Transfer {
            recipient,
            amount: Amount::from_satoshis(amount),
        },
    )
    .unwrap();
    sign(&fixture.chain, tx, &fixture.keys[1])
}

#[test]
fn signed_admission_leaves_invalid_originals_out_and_conflicting_inputs_spend_once() {
    use super::super::inbox::{Inbox, Pending};
    let mut fixture = ReplayFixture::new("signed-admission", 3);
    let valid = transfer(&fixture, 100_000);
    let conflicting = transfer(&fixture, 120_000);

    let mut wrong_id = valid.clone();
    wrong_id.tx.id = TransactionId::from_bytes([0xa5; 32]);
    let mut invalid_witness = valid.clone();
    invalid_witness
        .witnesses
        .values_mut()
        .next()
        .unwrap()
        .signature[0] ^= 1;
    let mut unknown_input = valid.tx.clone();
    unknown_input.inputs[0].tx_id = TransactionId::from_bytes([0xb6; 32]);
    let unknown_input = sign(&fixture.chain, unknown_input, &fixture.keys[1]);

    for (invalid, reason) in [
        (&wrong_id, "transaction ID mismatch"),
        (&invalid_witness, "signature"),
        (&unknown_input, "UTXO"),
    ] {
        let result = rpc::check_candidate(&fixture.chain, invalid).unwrap_err();
        assert!(
            result
                .to_string()
                .to_lowercase()
                .contains(&reason.to_lowercase()),
            "{result}"
        );
    }

    let inbox_dir = fixture.directory.path().to_path_buf();
    let inbox = Inbox::new(&inbox_dir);
    assert!(inbox.pending().unwrap().is_none());
    rpc::check_candidate(&fixture.chain, &valid).unwrap();
    rpc::check_candidate(&fixture.chain, &conflicting).unwrap();
    inbox.admit_wallet(valid.clone()).unwrap();
    assert!(inbox.admit_wallet(conflicting.clone()).is_err());
    assert!(matches!(inbox.pending().unwrap(), Some(Pending::Wallet(item)) if item.tx == valid.tx));
    let previous_balance = fixture.chain.state.balance_of(&fixture.address(2)).unwrap();
    assert!(fixture.submit(valid.clone()).success);
    assert_eq!(
        fixture.chain.state.balance_of(&fixture.address(2)).unwrap(),
        previous_balance
            .checked_add(Amount::from_satoshis(100_000))
            .unwrap(),
    );
    assert!(rpc::check_candidate(&fixture.chain, &valid).is_err());
    assert!(rpc::check_candidate(&fixture.chain, &conflicting).is_err());
    assert!(rpc::check_candidate(&fixture.replay, &conflicting).is_err());
}

#[test]
fn validator_rewards_accrue_without_utxo_growth_and_can_be_claimed() {
    let mut fixture = ReplayFixture::new("reward-settlement", 1);
    let validator = fixture.address(0);
    let subsidy = fixture.chain.genesis.params.block_subsidy_satoshis;
    let initial_balance = fixture.chain.state.balance_of(&validator).unwrap();
    for count in 1..=2 {
        fixture.commit(Vec::new());
        let state = &fixture.chain.state;
        assert_eq!(state.utxos_for_address(&validator).unwrap().len(), 1);
        assert_eq!(state.balance_of(&validator).unwrap(), initial_balance);
        assert_eq!(
            state.validator_reward_balance(&validator).unwrap(),
            subsidy.checked_mul_u128(count).unwrap()
        );
        assert!(fixture.chain.shell.transactions[0].outputs.is_empty());
    }
    let claimed = Amount::from_satoshis(100_000_000);
    let reward_vault = Address::parse(PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS).unwrap();
    let receipt = fixture.invoke(
        0,
        call(
            &reward_vault,
            "claim",
            json!({"amount":claimed.to_string()}),
        ),
    );
    assert!(receipt.success, "{:?}", receipt.error);
    let state = &fixture.chain.state;
    assert_eq!(
        state.balance_of(&validator).unwrap(),
        initial_balance
            .checked_sub(receipt.fee_charged)
            .unwrap()
            .checked_add(claimed)
            .unwrap(),
    );
    assert!(
        state
            .utxos_for_address(&validator)
            .unwrap()
            .iter()
            .all(|coin| coin.key.tx_id == receipt.tx_id)
    );
    assert_eq!(
        state.validator_reward_balance(&validator).unwrap(),
        subsidy
            .checked_mul_u128(3)
            .unwrap()
            .checked_add(receipt.fee_charged)
            .unwrap()
            .checked_sub(claimed)
            .unwrap(),
    );
}

#[test]
fn failed_signed_contracts_confirm_and_the_meter_exhausts_the_declared_budget() {
    let mut fixture = ReplayFixture::new("failed-contract-receipts", 2);
    let invalid = fixture.invoke(
        1,
        ContractPayload::Deploy {
            code: ": broken".to_owned(),
            salt: "broken".to_owned(),
            upgrade_authority: None,
        },
    );
    assert!(!invalid.success);
    assert!(
        invalid
            .error
            .as_deref()
            .is_some_and(|error| !error.is_empty())
    );
    assert!(
        fixture
            .chain
            .state
            .is_transaction_confirmed(&invalid.tx_id)
            .unwrap()
    );

    let contract = fixture.deploy(1, ": main begin again ;", "metered-loop");
    let exhausted = fixture.contract(1, call(&contract, "loop", json!({})), 100);
    let receipt = fixture.submit(exhausted);
    assert!(!receipt.success);
    assert_eq!(receipt.error.as_deref(), Some("Out of gas"));
    assert_eq!(receipt.gas_used, 100);
    assert_eq!(receipt.call_tree.len(), 1);
    assert!(!receipt.call_tree[0].succeeded);
    assert_eq!(receipt.call_tree[0].callee, contract);
}

#[test]
fn fragmented_and_forwarded_native_value_settles_once_and_replays() {
    let mut fixture = ReplayFixture::new("contract-native-value", 3);
    let recipient = fixture.address(2);
    let recipient_before = fixture.chain.state.balance_of(&recipient).unwrap();
    let callee = fixture.deploy(
        1,
        r#": main msg-data@ "amount" value@ msg-data@ "recipient" value@ transfer! true ;"#,
        "callee",
    );
    let caller = fixture.deploy(
        1,
        &format!(
            r#": main "hold" msg@ if true else
                msg-data@ "nested" value@ "forward" "{callee}"
                msg-data@ "value" value@ contract-call-value! then ;"#
        ),
        "caller",
    );
    let handle = |method: &str, data: Value, value| ContractPayload::Call {
        contract_address: caller.clone(),
        method: method.to_owned(),
        data,
        value_satoshis: Amount::from_satoshis(value),
        token_spend: None,
        authorization: None,
    };
    for amount in [1_010_000, 2_030_000, 3_070_000] {
        let receipt = fixture.invoke(1, handle("hold", json!({"hold":true}), amount));
        assert!(receipt.success, "{:?}", receipt.error);
    }
    let original = fixture.chain.state.utxos_for_address(&caller).unwrap();
    assert_eq!(original.len(), 3);

    let route = |forward, transfer, attached| {
        handle(
            "route",
            json!({"nested":{"recipient":recipient,"amount":transfer},"value":forward}),
            attached,
        )
    };
    let failing = fixture.invoke(1, route(6_110_001, 5_000_000, 0));
    assert!(!failing.success);
    assert_eq!(
        fixture.chain.state.utxos_for_address(&caller).unwrap(),
        original
    );
    assert_eq!(
        fixture.chain.state.balance_of(&recipient).unwrap(),
        recipient_before
    );

    let receipt = fixture.invoke(1, route(7_000_000, 5_000_000, 2_000_000));
    assert!(receipt.success, "{:?}", receipt.error);
    assert_eq!(receipt.call_tree.len(), 2);
    assert_eq!(receipt.call_tree[0].callee, caller);
    assert_eq!(receipt.call_tree[0].parent_call_index, -1);
    assert_eq!(receipt.call_tree[1].callee, callee);
    assert_eq!(receipt.call_tree[1].parent_call_index, 0);
    assert!(receipt.call_tree.iter().all(|call| call.succeeded));
    let post = &fixture.chain.state;
    assert_eq!(
        post.balance_of(&caller).unwrap(),
        Amount::from_satoshis(1_110_000)
    );
    assert_eq!(post.utxos_for_address(&caller).unwrap().len(), 1);
    assert_eq!(
        post.balance_of(&callee).unwrap(),
        Amount::from_satoshis(2_000_000)
    );
    assert_eq!(
        post.balance_of(&recipient).unwrap(),
        recipient_before
            .checked_add(Amount::from_satoshis(5_000_000))
            .unwrap()
    );
    assert!(
        original
            .iter()
            .all(|output| post.utxo(&output.key).unwrap().is_none())
    );
}

#[test]
fn signed_file_requires_verified_bytes_for_production_and_replica_recovery() {
    let mut fixture = ReplayFixture::new("signed-file-availability", 2);
    let bytes = b"FILE bytes required by the producer";
    let file = crate::unixfs::describe_bytes(bytes).unwrap();
    let (tx, _) = wallet::unsigned_operation(
        &fixture.chain,
        &fixture.address(1),
        &wallet::Operation::Upload {
            cid: file.cid.clone(),
            size: file.size,
        },
    )
    .unwrap();
    let tx = sign(&fixture.chain, tx, &fixture.keys[1]);
    let timestamp =
        fixture.chain.shell.timestamp_ms + fixture.chain.genesis.params.block_interval_ms;
    let parent = fixture.chain.tip;
    assert!(
        fixture
            .chain
            .propose(
                timestamp,
                fixture.address(0),
                vec![tx.clone()],
                &fixture.archive,
                &fixture.keys[0],
            )
            .is_err()
    );
    assert_eq!(fixture.chain.tip, parent);
    assert!(
        fixture
            .archive
            .stage(&file.cid, &vec![0u8; bytes.len()])
            .is_err()
    );
    fixture.archive.stage(&file.cid, bytes).unwrap();

    assert!(fixture.submit(tx).success);
    let missing = FileArchive::new(fixture.directory.path().join("missing"));
    assert!(fixture.replay.verify_live_files(&missing).is_err());
    fixture.replay.verify_live_files(&fixture.archive).unwrap();
}

#[test]
fn typed_view_roundtrips_protobuf_arguments_without_publishing_changes() {
    use crate::pb::NetworkCallViewRequest;
    use crate::wire::{decode_contract_rpc_json, encode_contract_rpc_json};
    let mut fixture = ReplayFixture::new("typed-view-roundtrip", 2);
    let target = fixture.deploy(
        1,
        r#": main "method" msg@ "init" = if true else
            "payload" msg@ dup "temporary" store-storage then ;"#,
        "typed-view-echo",
    );
    let root = fixture.chain.tree.root();
    let snapshot = capture(&fixture.chain);
    let mut deep = json!({"__riadchainCanonicalBigInt":"7"});
    for _ in 0..192 {
        deep = Value::Array(vec![deep]);
    }
    for value in [
        json!({"__riadchainCanonicalBigInt":"7"}),
        json!({"$riadchain.type":"bigint","$riadchain.value":"18446744073709551616"}),
        deep,
    ] {
        let request = NetworkCallViewRequest {
            genesis_hash: hex::encode(fixture.chain.pin),
            contract_address: target.to_string(),
            method: "echo".into(),
            args_json: serde_json::to_vec(&json!({"payload": value})).unwrap(),
            read_session_id: None,
        };
        let wire = NetworkCallViewRequest::decode(request.encode_to_vec().as_slice()).unwrap();
        let args = decode_contract_rpc_json(&wire.args_json).unwrap();
        let answer = snapshot.execute_view(&target, &wire.method, &args).unwrap();
        let value_bytes = encode_contract_rpc_json(&answer.return_value.unwrap()).unwrap();
        assert_eq!(value_bytes, serde_json::to_vec(&value).unwrap());
        assert_eq!(fixture.chain.tree.root(), root);
        assert!(fixture.chain.state.contract_storage().is_empty().unwrap());
    }
}
