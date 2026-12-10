use super::*;
use crate::types::PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS;
use serde_json::json;

fn token_call(
    fixture: &mut ReplayFixture,
    owner_key: usize,
    method: &str,
    data: Value,
) -> ExecutionReceipt {
    let token = Address::parse(PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS).unwrap();
    let receipt = fixture.invoke(owner_key, call(&token, method, data));
    assert!(
        fixture
            .chain
            .state
            .tokens()
            .balances()
            .values()
            .all(|value| value.unwrap() > 0),
        "zero balances must never occupy token rows",
    );
    receipt
}

fn mint(fixture: &mut ReplayFixture, supply: u64, nft: bool) {
    let creator = fixture.address(1);
    let create = token_call(
        fixture,
        1,
        "create",
        json!({"name":"Test deed or points","symbol":"TEST","type":u8::from(nft),"maxSupply":supply,"uri":"riadchain:file:deed"}),
    );
    assert!(create.success, "{:?}", create.error);
    let mint = token_call(
        fixture,
        1,
        "mint",
        json!({"tokenId":1,"to":creator,"amount":supply}),
    );
    assert!(mint.success, "{:?}", mint.error);
}

#[test]
fn token_memory_nft_hops_retain_only_current_holder_and_burn_removes_last_balance() {
    let mut fixture = ReplayFixture::new("nft-balance-rows", 6);
    mint(&mut fixture, 1, true);
    let metadata = fixture
        .chain
        .state
        .tokens()
        .records()
        .get(&1)
        .unwrap()
        .unwrap();
    for from_index in 1..5 {
        let from = fixture.address(from_index);
        let to = fixture.address(from_index + 1);
        let receipt = token_call(
            &mut fixture,
            from_index,
            "transfer",
            json!({"tokenId":1,"from":from,"to":to,"amount":1}),
        );
        assert!(receipt.success, "{:?}", receipt.error);
        let tokens = fixture.chain.state.tokens();
        assert_eq!(tokens.balances().len().unwrap(), 1);
        assert!(!tokens.balances().contains_key(&(1, from.clone())).unwrap());
        assert_eq!(tokens.balance_of(1, &from).unwrap(), 0);
        assert_eq!(tokens.balance_of(1, &to).unwrap(), 1);
        assert_eq!(tokens.records().get(&1).unwrap().unwrap(), metadata);
    }
    let holder = fixture.address(5);
    let burn = token_call(
        &mut fixture,
        5,
        "burn",
        json!({"tokenId":1,"from":holder,"amount":1}),
    );
    assert!(burn.success, "{:?}", burn.error);
    let tokens = fixture.chain.state.tokens();
    assert!(tokens.balances().is_empty().unwrap());
    assert_eq!(tokens.balance_of(1, &holder).unwrap(), 0);
    let record = tokens.records().get(&1).unwrap().unwrap();
    assert_eq!(record.supply, 0);
    assert_eq!(record.uri, metadata.uri);
    assert_eq!(record.creator, metadata.creator);
    assert_eq!(record.max_supply, 1);
}

#[test]
fn token_memory_fungible_partial_full_and_failed_transfers_preserve_supply_and_rows() {
    let mut fixture = ReplayFixture::new("fungible-balance-rows", 3);
    mint(&mut fixture, 100, false);
    let owner = fixture.address(1);
    let recipient = fixture.address(2);
    let transfer = |fixture: &mut ReplayFixture, to: &Address, amount| {
        token_call(
            fixture,
            1,
            "transfer",
            json!({"tokenId":1,"from":owner,"to":to,"amount":amount}),
        )
    };
    assert!(transfer(&mut fixture, &recipient, 40).success);
    let tokens = fixture.chain.state.tokens();
    assert_eq!(tokens.balances().len().unwrap(), 2);
    assert_eq!(tokens.balance_of(1, &owner).unwrap(), 60);
    assert_eq!(tokens.balance_of(1, &recipient).unwrap(), 40);
    let before = tokens.clone();
    for (to, amount) in [(&recipient, 61), (&owner, 60)] {
        let receipt = transfer(&mut fixture, to, amount);
        assert!(!receipt.success);
        assert_eq!(fixture.chain.state.tokens(), &before);
        assert!(receipt.fee_charged > Amount::ZERO);
        assert!(
            fixture
                .chain
                .state
                .is_transaction_confirmed(&receipt.tx_id)
                .unwrap()
        );
    }

    assert!(transfer(&mut fixture, &recipient, 60).success);
    let tokens = fixture.chain.state.tokens();
    assert_eq!(tokens.balances().len().unwrap(), 1);
    assert_eq!(tokens.balance_of(1, &recipient).unwrap(), 100);
    for (amount, remaining) in [(30, 70), (70, 0)] {
        let receipt = token_call(
            &mut fixture,
            2,
            "burn",
            json!({"tokenId":1,"from":recipient,"amount":amount}),
        );
        assert!(receipt.success, "{:?}", receipt.error);
        let tokens = fixture.chain.state.tokens();
        assert_eq!(tokens.balance_of(1, &recipient).unwrap(), remaining);
        assert_eq!(tokens.records().get(&1).unwrap().unwrap().supply, remaining);
        assert_eq!(tokens.balances().len().unwrap(), usize::from(remaining > 0));
    }
}

#[test]
fn token_memory_failed_effect_after_nested_transfer_restores_removed_sender_row() {
    let mut fixture = ReplayFixture::new("token-rollback", 3);
    mint(&mut fixture, 7, false);
    let owner = fixture.address(1);
    let recipient = fixture.address(2);
    let code = format!(
        ": main msg-data@ \"transfer\" \"{PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS}\" contract-call! drop \
         \"{}\" cancel-schedule! ;",
        "f".repeat(64),
    );
    let contract = fixture.deploy(1, &code, "rollback");
    let before = fixture.chain.state.tokens().clone();
    let balance_before = fixture.chain.state.balance_of(&owner).unwrap();
    let receipt = fixture.invoke(
        1,
        ContractPayload::Call {
            contract_address: contract.clone(),
            method: "move".to_owned(),
            data: json!({"tokenId":1,"from":owner,"to":recipient,"amount":7}),
            value_satoshis: Amount::ZERO,
            token_spend: Some(json!([{
                "operation":"transfer","tokenId":1,"maxAmount":7,
                "allowedContract":contract,"allowedMethod":"move","to":recipient,
            }])),
            authorization: None,
        },
    );
    assert!(!receipt.success);
    assert!(
        receipt
            .error
            .as_deref()
            .unwrap()
            .contains("unknown scheduled call"),
        "{:?}",
        receipt.error,
    );
    assert!(receipt.events.is_empty());
    let state = &fixture.chain.state;
    assert_eq!(state.tokens(), &before);
    assert!(
        !state
            .tokens()
            .balances()
            .contains_key(&(1, recipient))
            .unwrap()
    );
    assert_eq!(state.tokens().balance_of(1, &owner).unwrap(), 7);
    assert!(state.scheduled_calls().is_empty().unwrap());
    assert_eq!(
        state.balance_of(&owner).unwrap(),
        balance_before.checked_sub(receipt.fee_charged).unwrap()
    );
    assert!(state.is_transaction_confirmed(&receipt.tx_id).unwrap());
}
