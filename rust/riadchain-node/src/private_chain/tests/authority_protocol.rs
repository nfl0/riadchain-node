use super::super::test_support::{key, produce, sign, signed_genesis};
use super::super::*;
use crate::protocol::{
    BLOCK_ENVELOPE_RESERVE_BYTES, BLOCK_INTERVAL_MS, MIN_MAX_TX_BYTES, REGTEST_BLOCK_INTERVAL_MS,
};
use crate::transaction::CapabilityAuthorization;
use crate::types::{
    PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS, PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
};
use serde_json::{Value, json};

fn coins(rdc: u128) -> Amount {
    Amount::from_satoshis(rdc * 100_000_000)
}

fn address(key: &SigningKey) -> Address {
    wallet_address(key.public_key()).unwrap()
}

fn transfer(chain: &Chain, key: &SigningKey, recipient: &Address, amount: Amount) -> SignedTx {
    let (tx, _) = wallet::unsigned_operation(
        chain,
        &address(key),
        &inbox::Operation::Transfer {
            recipient: recipient.clone(),
            amount,
        },
    )
    .unwrap();
    sign(chain, tx, key)
}

fn contract(chain: &Chain, key: &SigningKey, payload: ContractPayload) -> Transaction {
    wallet::unsigned_contract(chain, &address(key), payload, 10_000)
        .unwrap()
        .0
}

fn system_call(
    chain: &Chain,
    key: &SigningKey,
    contract_address: &str,
    method: &str,
    data: Value,
) -> Transaction {
    contract(
        chain,
        key,
        ContractPayload::Call {
            contract_address: Address::parse_pq_contract(contract_address).unwrap(),
            method: method.into(),
            data,
            value_satoshis: Amount::ZERO,
            token_spend: None,
            authorization: None,
        },
    )
}

fn resign(chain: &Chain, block: &mut SignedBlock, signer: &SigningKey) {
    block.signature = signer
        .sign(&block.id(&chain.genesis, &chain.pin).unwrap())
        .unwrap();
}

#[test]
fn signed_genesis_binds_cadence_and_current_execution_rules() {
    let primary = key(1);
    let backup = key(2);
    let allocations = [(&primary, coins(10), true)];
    let dir = tempfile::tempdir().unwrap();
    let archive = FileArchive::new(dir.path().to_path_buf());
    let mut private = ProtocolParams {
        file_min_peer_acks_for_mining: 0,
        max_tx_bytes: MIN_MAX_TX_BYTES,
        max_block_bytes: MIN_MAX_TX_BYTES + BLOCK_ENVELOPE_RESERVE_BYTES,
        max_transactions_per_block: 2,
        max_outputs_per_transaction: 2,
        ..ProtocolParams::default()
    };
    let regtest = ProtocolParams {
        network_mode: NetworkMode::Regtest,
        block_interval_ms: REGTEST_BLOCK_INTERVAL_MS,
        succession_timeout_ms: ProtocolParams::regtest().succession_timeout_ms,
        ..private.clone()
    };
    let fast_genesis = signed_genesis("cadence", regtest.clone(), &allocations, &primary, 0);
    let slow_genesis = signed_genesis("cadence", private.clone(), &allocations, &primary, 0);
    assert!(Chain::open(fast_genesis.clone(), slow_genesis.id().unwrap()).is_err());
    assert!(Chain::open(slow_genesis.clone(), fast_genesis.id().unwrap()).is_err());

    for (genesis, other_genesis, interval) in [
        (&slow_genesis, &fast_genesis, BLOCK_INTERVAL_MS),
        (&fast_genesis, &slow_genesis, REGTEST_BLOCK_INTERVAL_MS),
    ] {
        let pin = genesis.id().unwrap();
        let mut chain = Chain::open(genesis.clone(), pin).unwrap();
        assert_eq!(chain.shell.protocol_version, 3);
        assert_eq!(chain.state.active_protocol_version(), 3);
        let item = transfer(&chain, &primary, &address(&backup), coins(1));
        let id = item.original_id();
        assert!(
            chain
                .propose(
                    interval - 1,
                    address(&primary),
                    vec![item.clone()],
                    &archive,
                    &primary
                )
                .is_err()
        );
        assert_eq!(chain.shell.index, 0);
        let (block, receipts) = produce(&mut chain, &primary, vec![item], &archive);
        assert_eq!(block.timestamp, interval);
        assert!(
            receipts
                .iter()
                .any(|receipt| receipt.tx_id == id && receipt.success)
        );
        let encoded = history::encode_block(&block).unwrap();
        assert!(encoded.len() as u64 <= genesis.params.max_block_bytes);
        let stored = history::decode_block(&encoded).unwrap();
        let mut wrong_network =
            Chain::open(other_genesis.clone(), other_genesis.id().unwrap()).unwrap();
        let before = (wrong_network.tip, wrong_network.tree.root());
        assert!(wrong_network.apply(&stored).is_err());
        assert_eq!((wrong_network.tip, wrong_network.tree.root()), before);
        let mut replay = Chain::open(genesis.clone(), pin).unwrap();
        replay.apply(&stored).unwrap();
        assert_eq!(replay.tip, chain.tip);
        assert_eq!(replay.tree.root(), chain.tree.root());
        assert_eq!(replay.shell.protocol_version, 3);
        assert_eq!(
            replay.state.balance_of(&address(&backup)).unwrap(),
            coins(1)
        );
        assert!(
            chain
                .propose(
                    2 * interval - 1,
                    address(&primary),
                    vec![],
                    &archive,
                    &primary
                )
                .is_err()
        );
        let (second, _) = produce(&mut chain, &primary, vec![], &archive);
        assert_eq!(second.timestamp, 2 * interval);
    }

    for interval in [0, 100, 5_000, BLOCK_INTERVAL_MS - 1, BLOCK_INTERVAL_MS + 1] {
        private.block_interval_ms = interval;
        let mut bad_genesis = slow_genesis.clone();
        bad_genesis.params = private.clone();
        assert!(
            bad_genesis
                .id()
                .unwrap_err()
                .to_string()
                .contains("block_interval_ms")
        );
    }
    for field in ["governance", "genesis_premine_outputs"] {
        let mut params = serde_json::to_value(regtest.clone()).unwrap();
        params[field] = json!(64);
        assert!(serde_json::from_value::<ProtocolParams>(params).is_err());
    }
}

#[test]
fn signed_transaction_size_includes_the_ml_dsa_witness() {
    let primary = key(1);
    let params = ProtocolParams {
        max_tx_bytes: MIN_MAX_TX_BYTES,
        max_block_bytes: MIN_MAX_TX_BYTES + BLOCK_ENVELOPE_RESERVE_BYTES,
        ..ProtocolParams::regtest()
    };
    let genesis = signed_genesis(
        "transaction-size",
        params,
        &[(&primary, coins(10), true)],
        &primary,
        0,
    );
    let chain = Chain::open(genesis.clone(), genesis.id().unwrap()).unwrap();
    let unsigned = contract(
        &chain,
        &primary,
        ContractPayload::Deploy {
            code: " ".repeat(MIN_MAX_TX_BYTES as usize - 1024),
            salt: "size".into(),
            upgrade_authority: None,
        },
    );
    let unsigned_size = encode_transaction_for_id(&unsigned).unwrap().len() as u64;
    assert!(unsigned_size < MIN_MAX_TX_BYTES);
    let item = sign(&chain, unsigned, &primary);
    let err = item.commitment(&chain.genesis, &chain.pin).unwrap_err();
    assert!(err.to_string().contains("transaction byte limit"));
}

#[test]
fn succession_rotates_signed_candidates_and_rejects_spending_the_proof() {
    let primary = key(1);
    let a = key(2);
    let b = key(3);
    let spending_only = key(4);
    let zero = key(5);
    let params = ProtocolParams::regtest();
    let timeout = params.succession_timeout_ms;
    let minimum = params.min_stake_satoshis;
    let genesis = signed_genesis(
        "succession",
        params,
        &[
            (&primary, coins(10), true),
            (&a, Amount::from_satoshis(60_000_000), true),
            (&b, coins(1), true),
            (&spending_only, coins(10), false),
            (&zero, Amount::ZERO, true),
        ],
        &primary,
        0,
    );
    let pin = genesis.id().unwrap();
    let mut chain = Chain::open(genesis.clone(), pin).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let archive = FileArchive::new(dir.path().to_path_buf());
    let funding = transfer(
        &chain,
        &primary,
        &address(&a),
        Amount::from_satoshis(40_000_000),
    );
    let (funding_block, _) = produce(&mut chain, &primary, vec![funding], &archive);
    let tip_time = funding_block.timestamp;
    let primary_address = address(&primary);
    let at = |elapsed| {
        consensus::selected_successor_with_authority(
            &chain.state,
            &primary_address,
            minimum,
            tip_time,
            tip_time + elapsed,
            timeout,
            &|candidate| chain.production_allowed(candidate),
        )
        .unwrap()
    };
    assert!(at(timeout - 1).is_none());
    let first = at(timeout).unwrap();
    let second = at(2 * timeout).unwrap();
    assert_eq!(at(2 * timeout - 1).unwrap(), first);
    assert_eq!(at(3 * timeout - 1).unwrap(), second);
    assert_eq!(at(3 * timeout).unwrap(), first);
    assert_eq!(
        BTreeSet::from([first.address.clone(), second.address.clone()]),
        BTreeSet::from([address(&a), address(&b)])
    );
    let authority = |candidate: &Address| chain.production_allowed(candidate);
    assert_eq!(
        consensus::next_succession_with_authority(
            &chain.state,
            &primary_address,
            &second.address,
            minimum,
            tip_time,
            tip_time + timeout,
            timeout,
            &authority
        )
        .unwrap(),
        Some(tip_time + 2 * timeout)
    );
    assert!(
        consensus::next_succession_with_authority(
            &chain.state,
            &primary_address,
            &second.address,
            minimum,
            u64::MAX - timeout + 1,
            u64::MAX,
            timeout,
            &authority
        )
        .is_err()
    );
    assert!(
        consensus::selected_successor_with_authority(
            &chain.state,
            &primary_address,
            minimum,
            tip_time,
            tip_time - 1,
            timeout,
            &authority
        )
        .is_err()
    );

    let (a_position, a_utxo) = if first.address == address(&a) {
        (1, &first)
    } else {
        (2, &second)
    };
    assert!(a_utxo.amount < minimum);
    assert_eq!(chain.state.balance_of(&address(&a)).unwrap(), minimum);
    let takeover_time = tip_time + a_position * timeout;
    let takeover = chain
        .propose(takeover_time, address(&a), vec![], &archive, &a)
        .unwrap();
    let proof = takeover.succession.as_ref().unwrap();
    assert_eq!(proof.tx_id, a_utxo.key.tx_id);
    assert_eq!(proof.output_index, a_utxo.key.output_index);
    assert_eq!(proof.amount, a_utxo.amount);
    let mut wrong_amount = takeover.clone();
    wrong_amount.succession.as_mut().unwrap().amount = minimum;
    resign(&chain, &mut wrong_amount, &a);
    assert!(
        chain
            .apply(&wrong_amount)
            .unwrap_err()
            .to_string()
            .contains("amount does not match")
    );
    let spending = transfer(&chain, &a, &primary_address, Amount::from_satoshis(1));
    let mut spends_proof = spending.tx;
    spends_proof.inputs[0].tx_id = proof.tx_id.clone();
    spends_proof.inputs[0].output_index = proof.output_index;
    let spends_proof = sign(&chain, engine_tx(spends_proof).unwrap(), &a);
    let mut invalid = takeover.clone();
    invalid.transactions.push(spends_proof);
    resign(&chain, &mut invalid, &a);
    assert!(
        chain
            .apply(&invalid)
            .unwrap_err()
            .to_string()
            .contains("cannot be spent")
    );
    assert!(
        chain
            .propose(tip_time + timeout - 1, address(&a), vec![], &archive, &a)
            .is_err()
    );
    assert!(
        chain
            .propose(
                tip_time + timeout,
                address(&spending_only),
                vec![],
                &archive,
                &spending_only
            )
            .is_err()
    );
    assert!(
        chain
            .propose(tip_time + timeout, address(&zero), vec![], &archive, &zero)
            .is_err()
    );
    assert!(
        chain
            .propose(
                tip_time + timeout,
                Address::from_pq_contract([4; 32]),
                vec![],
                &archive,
                &spending_only
            )
            .is_err()
    );

    let second_key = if second.address == address(&a) {
        &a
    } else {
        &b
    };
    assert!(
        chain
            .propose(
                tip_time + timeout,
                second.address.clone(),
                vec![],
                &archive,
                second_key
            )
            .is_err()
    );
    let fallback = chain
        .propose(
            tip_time + 2 * timeout,
            second.address.clone(),
            vec![],
            &archive,
            second_key,
        )
        .unwrap();
    chain.apply(&fallback).unwrap();
    assert_eq!(chain.shell.validator_address, second.address);
    let mut replay = Chain::open(genesis, pin).unwrap();
    replay.apply(&funding_block).unwrap();
    replay.apply(&fallback).unwrap();
    assert_eq!(replay.tip, chain.tip);
    assert_eq!(replay.tree.root(), chain.tree.root());

    let before = chain.tree.root();
    let payment = transfer(
        &chain,
        second_key,
        &address(&zero),
        Amount::from_satoshis(1),
    );
    assert!(
        wallet::simulate_candidate_at(&chain, &payment, fallback.timestamp)
            .unwrap()
            .success
    );
    assert_eq!(chain.tip, replay.tip);
    assert_eq!(chain.tree.root(), before);
    assert_eq!(
        chain.state.balance_of(&address(&zero)).unwrap(),
        Amount::ZERO
    );
}

#[test]
fn overdue_owner_can_produce_but_unclaimed_rewards_do_not_qualify_as_stake() {
    let primary = key(1);
    let recipient = key(2);
    let genesis = signed_genesis(
        "overdue-owner",
        ProtocolParams::regtest(),
        &[(&primary, coins(1), true), (&recipient, coins(1), true)],
        &primary,
        0,
    );
    let pin = genesis.id().unwrap();
    let mut chain = Chain::open(genesis, pin).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let archive = FileArchive::new(dir.path().to_path_buf());
    let timestamp = 10_000_000;
    let block = chain
        .propose(timestamp, address(&primary), vec![], &archive, &primary)
        .unwrap();
    chain.apply(&block).unwrap();
    let primary_address = address(&primary);
    let payment = transfer(
        &chain,
        &primary,
        &address(&recipient),
        Amount::from_satoshis(1),
    );
    produce(&mut chain, &primary, vec![payment], &archive);
    assert!(chain.state.balance_of(&primary_address).unwrap() < coins(1));
    assert!(
        chain
            .state
            .validator_reward_balance(&primary_address)
            .unwrap()
            > coins(1)
    );
    let before = (chain.tip, chain.tree.root());
    let error = chain
        .propose(
            chain.shell.timestamp_ms + REGTEST_BLOCK_INTERVAL_MS,
            primary_address,
            vec![],
            &archive,
            &primary,
        )
        .err()
        .unwrap();
    assert!(error.to_string().contains("minimum confirmed"));
    assert_eq!((chain.tip, chain.tree.root()), before);
    assert!(consensus::validate_live_block_clock(timestamp, 1).is_err());
}

#[test]
fn operational_signer_rotation_takes_effect_after_the_block_and_keeps_owner_authority() {
    let owner = key(1);
    let old = key(2);
    let new = key(3);
    let first_peer = key(4);
    let backup_peer = key(5);
    let owner_address = address(&owner);
    let mut genesis = signed_genesis(
        "operational-authority",
        ProtocolParams::regtest(),
        &[(&owner, coins(10), true), (&new, coins(1), false)],
        &owner,
        0,
    );
    genesis.machine = Some(GenesisMachine {
        operational_public_key: old.public_key().to_vec(),
        peer_public_key: first_peer.public_key().to_vec(),
        backup_peer_public_key: backup_peer.public_key().to_vec(),
    });
    let pin = genesis.id().unwrap();
    genesis.signature = owner.sign(&pin).unwrap();
    let mut chain = Chain::open(genesis.clone(), pin).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let archive = FileArchive::new(dir.path().to_path_buf());
    let (first, _) = produce(&mut chain, &old, vec![], &archive);
    assert_eq!(first.producer, owner_address);
    assert!(
        chain
            .state
            .validator_reward_balance(&owner_address)
            .unwrap()
            > Amount::ZERO
    );
    assert_eq!(
        chain
            .state
            .validator_reward_balance(&address(&old))
            .unwrap(),
        Amount::ZERO
    );
    assert!(!chain.production_allowed(&address(&old)).unwrap());

    let claim = system_call(
        &chain,
        &owner,
        PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
        "claim",
        json!({"amount":"100"}),
    );
    let fake_claim = SignedTx {
        tx: claim.clone(),
        retire: None,
        witnesses: BTreeMap::new(),
    }
    .sign_owner(&chain, &owner_address, &old)
    .unwrap();
    assert!(rpc::check_candidate(&chain, &fake_claim).is_err());
    let mut fake_spend = transfer(&chain, &owner, &address(&new), Amount::from_satoshis(1));
    fake_spend.witnesses.clear();
    fake_spend = fake_spend.sign_owner(&chain, &owner_address, &old).unwrap();
    assert!(rpc::check_candidate(&chain, &fake_spend).is_err());

    let bad = system_call(
        &chain,
        &owner,
        PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
        "setSigner",
        json!({"signer": address(&new), "owner": address(&old)}),
    );
    let malformed = sign(&chain, bad, &owner);
    let (failed, receipts) = produce(&mut chain, &old, vec![malformed], &archive);
    assert!(!receipts.last().unwrap().success);
    assert_eq!(
        chain.state.production_signer(&owner_address).unwrap(),
        Some(address(&old))
    );

    let rotate = system_call(
        &chain,
        &owner,
        PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
        "setSigner",
        json!({"signer": address(&new)}),
    );
    let rotate = sign(&chain, rotate, &owner);
    let (rotated, receipts) = produce(&mut chain, &old, vec![rotate], &archive);
    assert!(receipts.last().unwrap().success);
    assert_eq!(
        chain.state.production_signer(&owner_address).unwrap(),
        Some(address(&new))
    );
    let mut replay = Chain::open(genesis, pin).unwrap();
    replay.apply(&first).unwrap();
    replay.apply(&failed).unwrap();
    let before = (replay.tip, replay.tree.root());
    let mut early_rotation = rotated.clone();
    resign(&replay, &mut early_rotation, &new);
    assert!(replay.apply(&early_rotation).is_err());
    assert_eq!((replay.tip, replay.tree.root()), before);
    replay.apply(&rotated).unwrap();
    assert!(
        chain
            .propose(
                chain.shell.timestamp_ms + REGTEST_BLOCK_INTERVAL_MS,
                owner_address.clone(),
                vec![],
                &archive,
                &old
            )
            .is_err()
    );
    let (new_signed, _) = produce(&mut chain, &new, vec![], &archive);
    replay.apply(&new_signed).unwrap();

    let revoke = system_call(
        &chain,
        &owner,
        PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
        "setSigner",
        json!({"signer": owner_address}),
    );
    let revoke = sign(&chain, revoke, &owner);
    let (revoked, receipts) = produce(&mut chain, &owner, vec![revoke], &archive);
    assert!(receipts.last().unwrap().success);
    assert_eq!(chain.state.production_signer(&owner_address).unwrap(), None);
    assert!(
        !chain
            .signer_authorized(&owner_address, new.public_key())
            .unwrap()
    );
    assert!(
        chain
            .signer_authorized(&owner_address, owner.public_key())
            .unwrap()
    );
    replay.apply(&revoked).unwrap();
    assert_eq!(replay.tip, chain.tip);
    assert_eq!(replay.tree.root(), chain.tree.root());
}

#[test]
fn capability_witness_binds_the_exact_call_at_admission_and_signed_replay() {
    let primary = key(1);
    let device = key(2);
    let impersonator = key(3);
    let device_address = address(&device);
    let genesis = signed_genesis(
        "capability-witness",
        ProtocolParams::regtest(),
        &[(&primary, coins(10), true)],
        &primary,
        0,
    );
    let pin = genesis.id().unwrap();
    let mut chain = Chain::open(genesis, pin).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let archive = FileArchive::new(dir.path().to_path_buf());
    let code = ": main 1 \"recorded\" store-storage ;";
    let salt = "capability-witness";
    let address =
        crate::executor::derive_contract_deployment_address(&address(&primary), code, salt, false)
            .unwrap();
    let deploy = contract(
        &chain,
        &primary,
        ContractPayload::Deploy {
            code: code.into(),
            salt: salt.into(),
            upgrade_authority: None,
        },
    );
    let deploy = sign(&chain, deploy, &primary);
    let (_, receipts) = produce(&mut chain, &primary, vec![deploy], &archive);
    assert!(receipts.last().unwrap().success);

    let grant = contract(
        &chain,
        &primary,
        ContractPayload::GrantCapability {
            delegate: device_address.clone(),
            contract_address: address.clone(),
            methods: vec!["record".into()],
            expires_at_height: 20,
            max_gas_per_call: 10_000,
            max_calls_per_block: 1,
            delegate_as_actor: true,
            storage_budget_bytes: 0,
            fee_budget_satoshis: coins(1),
        },
    );
    let grant_id = grant.id.clone();
    let grant = sign(&chain, grant, &primary);
    let (_, receipts) = produce(&mut chain, &primary, vec![grant], &archive);
    assert!(receipts.last().unwrap().success);

    let call = |marker: &str| {
        wallet::unsigned_delegated(
            &chain,
            TransactionPayload::Contract(ContractPayload::Call {
                contract_address: address.clone(),
                method: "record".into(),
                data: json!({"marker": marker}),
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: Some(CapabilityAuthorization {
                    capability_id: grant_id.clone(),
                    sequence: 0,
                    signature: String::new(),
                }),
            }),
            Some(10_000),
            20,
        )
        .unwrap()
    };
    let valid = sign(&chain, call("original"), &device);
    assert!(rpc::check_candidate(&chain, &valid).is_ok());
    let mut missing = valid.clone();
    missing.witnesses.clear();
    let mut forged = valid.clone();
    forged.witnesses.get_mut(&device_address).unwrap().signature[0] ^= 1;
    let wrong_key = valid
        .clone()
        .sign_owner(&chain, &device_address, &impersonator)
        .unwrap();
    let changed = SignedTx {
        tx: call("changed"),
        ..valid.clone()
    };
    let before = (chain.tip, chain.tree.root());
    let mut follower = chain.clone();
    let (confirmed, receipts) = produce(&mut chain, &primary, vec![valid], &archive);
    assert!(receipts.last().unwrap().success);
    assert!(rpc::check_candidate(&follower, &missing).is_err());
    let mut missing_block = confirmed.clone();
    missing_block.transactions = vec![missing];
    assert!(follower.apply(&missing_block).is_err());
    assert_eq!((follower.tip, follower.tree.root()), before);
    for invalid in [forged, wrong_key, changed] {
        assert!(rpc::check_candidate(&follower, &invalid).is_err());
        let mut block = confirmed.clone();
        block.transactions = vec![invalid];
        resign(&follower, &mut block, &primary);
        assert!(follower.apply(&block).is_err());
        assert_eq!((follower.tip, follower.tree.root()), before);
        assert_eq!(
            follower
                .state
                .device_capabilities()
                .get(&grant_id)
                .unwrap()
                .unwrap()
                .next_sequence,
            0
        );
    }
    follower.apply(&confirmed).unwrap();
    assert_eq!(follower.tree.root(), chain.tree.root());
    assert_eq!(
        follower
            .state
            .device_capabilities()
            .get(&grant_id)
            .unwrap()
            .unwrap()
            .next_sequence,
        1
    );
}
