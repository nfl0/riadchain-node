use super::*;
use crate::node::{GenesisConfig, RiadNode};
use serde_json::{Value, json};

const TOKEN_ADDRESS: &str = "0x0000000000000000000000000000000000001000";

fn account(index: u8) -> Address {
    Address::parse(format!("0x{index:040x}")).unwrap()
}

fn fixture() -> (
    RiadNode<NonEmptySignatureVerifier>,
    RiadNode<NonEmptySignatureVerifier>,
) {
    let mut protocol_params = ProtocolParams::regtest();
    protocol_params.min_stake_satoshis = Amount::from_satoshis(1);
    let genesis = GenesisConfig {
        chain_id: ChainId::parse("token-memory-regtest").unwrap(),
        initial_validator: account(1),
        protocol_params,
        allocations: (1..=18)
            .map(|index| TxOutput {
                address: account(index),
                amount_satoshis: Amount::from_satoshis(10_000_000_000),
            })
            .collect(),
        production_signers: BTreeMap::new(),
        timestamp_ms: 0,
    };
    (
        RiadNode::from_genesis(genesis.clone(), NonEmptySignatureVerifier).unwrap(),
        RiadNode::from_genesis(genesis, NonEmptySignatureVerifier).unwrap(),
    )
}

fn transaction(
    node: &RiadNode<NonEmptySignatureVerifier>,
    owner: &Address,
    payload: ContractPayload,
) -> Transaction {
    let input = node
        .utxos(owner)
        .unwrap()
        .into_iter()
        .max_by_key(|utxo| utxo.amount)
        .unwrap();
    let mut tx = Transaction {
        id: TransactionId::parse("0".repeat(64)).unwrap(),
        chain_id: node.chain_id().clone(),
        tx_type: TransactionType::Contract,
        inputs: vec![TxInput {
            tx_id: input.key.tx_id,
            output_index: input.key.output_index,
            address: owner.clone(),
            signature: "regtest-signature".to_owned(),
        }],
        outputs: vec![TxOutput {
            address: owner.clone(),
            amount_satoshis: input
                .amount
                .checked_sub(Amount::from_satoshis(2_000_000))
                .unwrap(),
        }],
        payload: TransactionPayload::Contract(payload),
        timestamp_ms: node.tip().timestamp_ms + 100,
        expiry_height: None,
        gas_limit: Some(100_000),
    };
    tx.id = TransactionId::parse(calculate_transaction_id(&tx).unwrap()).unwrap();
    tx
}

fn call_payload(address: &Address, method: &str, data: Value) -> ContractPayload {
    ContractPayload::Call {
        contract_address: address.clone(),
        method: method.to_owned(),
        data,
        value_satoshis: Amount::ZERO,
        token_spend: None,
        authorization: None,
    }
}

fn commit_and_replay(
    node: &mut RiadNode<NonEmptySignatureVerifier>,
    replay: &mut RiadNode<NonEmptySignatureVerifier>,
    tx: Transaction,
) -> ExecutionReceipt {
    // Block preview executes the actual VM and reverses the physical ledger
    // before the validated journal is applied. Compare its incremental root
    // with a complete materialization check as well as independent replay.
    let base = node.state().clone();
    let mut preview = base.clone();
    let (preview_block, transition, _) = TransactionExecutor::new(NonEmptySignatureVerifier)
        .build_block_transition_with_options(
            &mut preview,
            node.tip(),
            node.chain_id(),
            &account(1),
            node.tip().timestamp_ms + 100,
            vec![tx.clone()],
            BlockBuildOptions::default(),
        )
        .unwrap();
    assert_eq!(preview, base);
    transition.apply(&mut preview);
    preview.validate_materialization().unwrap();
    assert_eq!(preview.state_hash().unwrap(), preview_block.state_hash);

    let id = tx.id.clone();
    node.submit_transaction(tx).unwrap();
    node.produce_block(node.tip().timestamp_ms + 100).unwrap();
    replay.accept_block(node.tip().clone()).unwrap();
    assert_eq!(node.state(), replay.state());
    assert_eq!(node.state(), &preview);
    node.state().validate_materialization().unwrap();
    assert_eq!(node.state().state_hash().unwrap(), node.tip().state_hash);
    assert!(
        node.state()
            .tokens()
            .balances()
            .values()
            .all(|value| value.unwrap() > 0)
    );
    node.receipt(&id).unwrap().clone()
}

fn token_call(
    node: &mut RiadNode<NonEmptySignatureVerifier>,
    replay: &mut RiadNode<NonEmptySignatureVerifier>,
    owner: &Address,
    method: &str,
    data: Value,
) -> ExecutionReceipt {
    let tx = transaction(
        node,
        owner,
        call_payload(&Address::parse(TOKEN_ADDRESS).unwrap(), method, data),
    );
    commit_and_replay(node, replay, tx)
}

fn assert_zero_balance_rpc(node: &mut RiadNode<NonEmptySignatureVerifier>, owner: &Address) {
    let response = crate::rpc::dispatch_node_request(
        node,
        &crate::rpc_types::RpcRequest::TokenServiceGetBalance(crate::pb::GetTokenBalanceRequest {
            token_id: "1".to_owned(),
            owner: owner.to_string(),
        }),
    )
    .unwrap();
    let crate::rpc_types::RpcResponse::TokenServiceGetBalance(balance) = response else {
        panic!("unexpected token balance response");
    };
    assert_eq!(balance.balance, "0");
}

#[test]
fn token_memory_nft_hops_retain_only_current_holder_and_burn_removes_last_balance() {
    let (mut node, mut replay) = fixture();
    let creator = account(2);
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &creator,
            "create",
            json!({"name": "House deed", "symbol": "DEED", "type": 1, "maxSupply": 1,
            "uri": "riadchain:file:deed"}),
        )
        .success
    );
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &creator,
            "mint",
            json!({"tokenId": 1, "to": creator.to_string(), "amount": 1}),
        )
        .success
    );

    let metadata = node
        .state()
        .tokens()
        .records()
        .get(&1)
        .unwrap()
        .unwrap()
        .clone();
    for owner_index in 2..18 {
        let from = account(owner_index);
        let to = account(owner_index + 1);
        assert!(
            token_call(
                &mut node,
                &mut replay,
                &from,
                "transfer",
                json!({"tokenId": 1, "from": from.to_string(), "to": to.to_string(), "amount": 1}),
            )
            .success
        );
        let tokens = node.state().tokens();
        assert_eq!(tokens.balances().len().unwrap(), 1);
        assert!(!tokens.balances().contains_key(&(1, from.clone())).unwrap());
        assert_eq!(tokens.balance_of(1, &from).unwrap(), 0);
        assert_eq!(tokens.balance_of(1, &to).unwrap(), 1);
        assert_eq!(tokens.records().get(&1).unwrap().unwrap(), metadata);
        assert_zero_balance_rpc(&mut node, &from);
    }

    let holder = account(18);
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &holder,
            "burn",
            json!({"tokenId": 1, "from": holder.to_string(), "amount": 1}),
        )
        .success
    );
    let tokens = node.state().tokens();
    assert!(tokens.balances().is_empty().unwrap());
    assert_eq!(tokens.balance_of(1, &holder).unwrap(), 0);
    let record = &tokens.records().get(&1).unwrap().unwrap();
    assert_eq!(record.supply, 0);
    assert_eq!(record.uri, metadata.uri);
    assert_eq!(record.creator, metadata.creator);
    assert_eq!(record.max_supply, 1);
    assert_zero_balance_rpc(&mut node, &holder);
}

#[test]
fn token_memory_fungible_partial_full_and_failed_transfers_preserve_supply_and_rows() {
    let (mut node, mut replay) = fixture();
    let owner = account(2);
    let recipient = account(3);
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &owner,
            "create",
            json!({"name": "Points", "symbol": "PTS", "type": 0, "maxSupply": 100}),
        )
        .success
    );
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &owner,
            "mint",
            json!({"tokenId": 1, "to": owner.to_string(), "amount": 100}),
        )
        .success
    );
    assert!(token_call(
        &mut node, &mut replay, &owner, "transfer",
        json!({"tokenId": 1, "from": owner.to_string(), "to": recipient.to_string(), "amount": 40}),
    ).success);
    assert_eq!(node.state().tokens().balances().len().unwrap(), 2);
    assert_eq!(node.state().tokens().balance_of(1, &owner).unwrap(), 60);
    assert_eq!(node.state().tokens().balance_of(1, &recipient).unwrap(), 40);

    for data in [
        json!({"tokenId": 1, "from": owner.to_string(), "to": recipient.to_string(), "amount": 61}),
        json!({"tokenId": 1, "from": owner.to_string(), "to": owner.to_string(), "amount": 60}),
    ] {
        let before = node.state().tokens().clone();
        let receipt = token_call(&mut node, &mut replay, &owner, "transfer", data);
        assert!(!receipt.success);
        assert_eq!(node.state().tokens(), &before);
        assert!(receipt.fee_charged > Amount::ZERO);
        assert!(
            node.state()
                .is_transaction_confirmed(&receipt.tx_id)
                .unwrap()
        );
    }

    assert!(token_call(
        &mut node, &mut replay, &owner, "transfer",
        json!({"tokenId": 1, "from": owner.to_string(), "to": recipient.to_string(), "amount": 60}),
    ).success);
    assert_eq!(node.state().tokens().balances().len().unwrap(), 1);
    assert_eq!(
        node.state().tokens().balance_of(1, &recipient).unwrap(),
        100
    );
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &recipient,
            "burn",
            json!({"tokenId": 1, "from": recipient.to_string(), "amount": 30}),
        )
        .success
    );
    assert_eq!(node.state().tokens().balance_of(1, &recipient).unwrap(), 70);
    assert_eq!(
        node.state()
            .tokens()
            .records()
            .get(&1)
            .unwrap()
            .unwrap()
            .supply,
        70
    );
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &recipient,
            "burn",
            json!({"tokenId": 1, "from": recipient.to_string(), "amount": 70}),
        )
        .success
    );
    assert!(node.state().tokens().balances().is_empty().unwrap());
    assert_eq!(
        node.state()
            .tokens()
            .records()
            .get(&1)
            .unwrap()
            .unwrap()
            .supply,
        0
    );
}

#[test]
fn token_memory_failed_effect_after_nested_transfer_restores_removed_sender_row() {
    let (mut node, mut replay) = fixture();
    let owner = account(2);
    let recipient = account(3);
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &owner,
            "create",
            json!({"name": "Points", "symbol": "PTS", "type": 0, "maxSupply": 7}),
        )
        .success
    );
    assert!(
        token_call(
            &mut node,
            &mut replay,
            &owner,
            "mint",
            json!({"tokenId": 1, "to": owner.to_string(), "amount": 7}),
        )
        .success
    );

    // VM stages both effects. The executor applies the token transfer first,
    // then fails the cancellation of an unknown schedule. Payload rollback
    // must restore the deleted balance row, while native fees still settle.
    let code = format!(
        ": main msg-data@ \"transfer\" \"{TOKEN_ADDRESS}\" contract-call! drop \
         \"{}\" cancel-schedule! ;",
        "f".repeat(64),
    );
    let contract = derive_contract_deployment_address(&owner, &code, "rollback", false).unwrap();
    let deploy = transaction(
        &node,
        &owner,
        ContractPayload::Deploy {
            code,
            salt: "rollback".to_owned(),
            upgrade_authority: None,
        },
    );
    assert!(commit_and_replay(&mut node, &mut replay, deploy).success);
    let before = node.state().tokens().clone();
    let balance_before = node.balance(&owner).unwrap();
    let tx = transaction(
        &node,
        &owner,
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "move".to_owned(),
            data: json!({"tokenId": 1, "from": owner.to_string(), "to": recipient.to_string(), "amount": 7}),
            value_satoshis: Amount::ZERO,
            token_spend: Some(json!([{
                "operation": "transfer", "tokenId": 1, "maxAmount": 7,
                "allowedContract": contract.to_string(), "allowedMethod": "move", "to": recipient.to_string(),
            }])),
            authorization: None,
        },
    );
    let receipt = commit_and_replay(&mut node, &mut replay, tx);
    assert!(!receipt.success);
    assert!(
        receipt
            .error
            .as_deref()
            .unwrap()
            .contains("unknown scheduled call")
    );
    assert!(receipt.events.is_empty());
    assert_eq!(node.state().tokens(), &before);
    assert!(
        !node
            .state()
            .tokens()
            .balances()
            .contains_key(&(1, recipient))
            .unwrap()
    );
    assert_eq!(node.state().tokens().balance_of(1, &owner).unwrap(), 7);
    assert!(node.state().scheduled_calls().is_empty().unwrap());
    assert_eq!(
        node.balance(&owner).unwrap(),
        balance_before.checked_sub(receipt.fee_charged).unwrap()
    );
    assert!(
        node.state()
            .is_transaction_confirmed(&receipt.tx_id)
            .unwrap()
    );
}

#[test]
fn native_value_memory_fragmented_contract_settlement_consolidates_and_replays() {
    let (mut node, mut replay) = fixture();
    let owner = account(2);
    let recipient = account(3);
    let code = r#"
: main
  msg-data@ "method" value@ case/
    "hold" of true endof
    "payout" of
      msg-data@ "amount" value@ msg-data@ "recipient" value@ transfer!
      true
    endof
    drop "unknown method" contract-throw
  /case ;
"#;
    let contract = derive_contract_deployment_address(&owner, code, "fragmented", false).unwrap();
    let deploy = transaction(
        &node,
        &owner,
        ContractPayload::Deploy {
            code: code.to_owned(),
            salt: "fragmented".to_owned(),
            upgrade_authority: None,
        },
    );
    assert!(commit_and_replay(&mut node, &mut replay, deploy).success);

    for amount in [10_100, 20_300, 30_700] {
        let tx = transaction(
            &node,
            &owner,
            ContractPayload::Call {
                contract_address: contract.clone(),
                method: "hold".to_owned(),
                data: json!({"method": "hold"}),
                value_satoshis: Amount::from_satoshis(amount),
                token_spend: None,
                authorization: None,
            },
        );
        assert!(commit_and_replay(&mut node, &mut replay, tx).success);
    }
    let original_outputs = node.utxos(&contract).unwrap();
    assert_eq!(original_outputs.len(), 3);
    assert_eq!(
        node.balance(&contract).unwrap(),
        Amount::from_satoshis(61_100)
    );
    let recipient_before = node.balance(&recipient).unwrap();

    let failing = transaction(
        &node,
        &owner,
        call_payload(
            &contract,
            "payout",
            json!({"method": "payout", "recipient": recipient.to_string(), "amount": 61_101}),
        ),
    );
    assert!(!commit_and_replay(&mut node, &mut replay, failing).success);
    assert_eq!(node.utxos(&contract).unwrap(), original_outputs);
    assert_eq!(node.balance(&recipient).unwrap(), recipient_before);

    for (amount, remainder) in [(50_000, 11_100), (11_100, 0)] {
        let payout = transaction(
            &node,
            &owner,
            call_payload(
                &contract,
                "payout",
                json!({"method": "payout", "recipient": recipient.to_string(), "amount": amount}),
            ),
        );
        assert!(commit_and_replay(&mut node, &mut replay, payout).success);
        assert_eq!(
            node.balance(&contract).unwrap(),
            Amount::from_satoshis(remainder)
        );
        assert_eq!(
            node.utxos(&contract).unwrap().len(),
            usize::from(remainder > 0)
        );
        assert!(
            original_outputs
                .iter()
                .all(|utxo| node.state().utxo(&utxo.key).unwrap().is_none())
        );
    }
    assert_eq!(
        node.balance(&recipient).unwrap(),
        recipient_before
            .checked_add(Amount::from_satoshis(61_100))
            .unwrap(),
    );
}
