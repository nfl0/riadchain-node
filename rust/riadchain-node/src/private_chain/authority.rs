//! Stable, replay-derived account authority for the private ML-DSA chain.
use super::{AccountId, Chain, Result, consensus_error, signed_error, wallet_address};
use crate::transaction::{ContractPayload, Transaction, TransactionPayload};
use crate::types::{
    Address, PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS, PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
};
use riadchain_core::address::{PqAddressKind, decode_pq_address};
use serde::{Deserialize, Serialize};

pub(super) const AUTHORITY_NAMESPACE: &[u8] = b"pq-key-v2";
pub(super) const OPERATIONAL_KEY_NAMESPACE: &[u8] = b"pq-operational-key-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AccountAuthority {
    pub(super) public_key: Vec<u8>,
    pub(super) key_epoch: u64,
}

impl AccountAuthority {
    pub(super) fn encoded(&self) -> Vec<u8> {
        let mut encoded = self.key_epoch.to_be_bytes().to_vec();
        encoded.extend_from_slice(&self.public_key);
        encoded
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TxWitness {
    pub(super) public_key: Vec<u8>,
    pub(super) key_epoch: u64,
    pub(super) signature: Vec<u8>,
}

pub(super) fn stable_account_id(address: &Address) -> Result<AccountId> {
    match decode_pq_address(address.as_str()) {
        Some((PqAddressKind::Account, payload)) => Ok(payload),
        _ => Err(signed_error(
            "expected a stable post-quantum account address",
        )),
    }
}

impl Chain {
    pub(super) fn account_authority(&self, address: &Address) -> Option<&AccountAuthority> {
        self.authorities.get(address)
    }

    pub(super) fn verify_account_witness(
        &self,
        address: &Address,
        witness: &TxWitness,
    ) -> Result<()> {
        let authorized = if let Some(auth) = self.account_authority(address) {
            auth.key_epoch == witness.key_epoch && auth.public_key == witness.public_key
        } else {
            witness.key_epoch == 0 && wallet_address(&witness.public_key)? == *address
        };
        if !authorized {
            return Err(signed_error(
                "post-quantum key or epoch does not authorize this account",
            ));
        }
        Ok(())
    }

    pub(super) fn production_allowed(&self, address: &Address) -> Result<bool> {
        if self.account_authority(address).is_none() {
            return Ok(false);
        }
        // Genesis explicitly enrolls producers. Other accounts require
        // their own committed operational signing key.
        Ok(self
            .genesis
            .participants
            .get(address)
            .is_some_and(|entry| entry.initial_producer)
            || self.operational_keys.contains_key(address))
    }

    pub(super) fn signer_authorized(&self, owner: &Address, key: &[u8]) -> Result<bool> {
        if !self.production_allowed(owner)? {
            return Ok(false);
        }
        Ok(self
            .account_authority(owner)
            .is_some_and(|auth| auth.public_key == key)
            || self.operational_keys.get(owner).map(Vec::as_slice) == Some(key))
    }
}

pub(super) fn rotation(tx: &Transaction) -> Result<Option<(&Address, u64, Vec<u8>)>> {
    let TransactionPayload::Contract(ContractPayload::Call {
        contract_address,
        method,
        data,
        value_satoshis,
        token_spend,
        authorization,
    }) = &tx.payload
    else {
        return Ok(None);
    };
    if contract_address.as_str() != PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS {
        return Ok(None);
    }
    if method != "rotate"
        || !value_satoshis.is_zero()
        || token_spend.is_some()
        || authorization.is_some()
    {
        return Err(consensus_error(
            "account rotation requires a direct zero-value owner call",
        ));
    }
    let owner = tx
        .single_signer()
        .ok_or_else(|| signed_error("rotation requires one account owner"))?;
    let fields = data
        .as_object()
        .filter(|fields| fields.len() == 2)
        .ok_or_else(|| consensus_error("rotation requires expected_epoch and new_public_key"))?;
    let raw_epoch = fields
        .get("expected_epoch")
        .and_then(|value| value.as_str())
        .ok_or_else(|| consensus_error("missing rotation authority epoch"))?;
    let epoch = raw_epoch
        .parse::<u64>()
        .ok()
        .filter(|epoch| epoch.to_string() == raw_epoch)
        .ok_or_else(|| consensus_error("invalid rotation authority epoch"))?;
    let raw_key = fields
        .get("new_public_key")
        .and_then(|value| value.as_str())
        .ok_or_else(|| consensus_error("missing replacement account public key"))?;
    Ok(Some((owner, epoch, parse_public_key(raw_key)?)))
}

fn parse_public_key(raw_key: &str) -> Result<Vec<u8>> {
    let public_key = super::signatures::Suite::MlDsa65.public_key_len();
    if raw_key.len() != public_key * 2
        || !raw_key
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(consensus_error(
            "expected a canonical lowercase ML-DSA-65 public key",
        ));
    }
    hex::decode(raw_key).map_err(consensus_error)
}

pub(super) struct OperationalSignerChange<'a> {
    pub(super) owner: &'a Address,
    pub(super) key: Option<Vec<u8>>,
}

pub(super) fn operational_signer_change<'a>(
    chain: &Chain,
    tx: &'a Transaction,
) -> Result<Option<OperationalSignerChange<'a>>> {
    let TransactionPayload::Contract(ContractPayload::Call {
        contract_address,
        method,
        data,
        ..
    }) = &tx.payload
    else {
        return Ok(None);
    };
    if contract_address.as_str() != PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS {
        return Ok(None);
    }
    let owner = tx
        .single_signer()
        .ok_or_else(|| signed_error("production signer change requires one account owner"))?;
    if method == "revokeSigner" {
        return Ok(Some(OperationalSignerChange { owner, key: None }));
    }
    if method != "setSigner" {
        return Ok(None);
    }
    let signer = data["signer"]
        .as_str()
        .ok_or_else(|| consensus_error("missing post-quantum production signer"))?;
    let signer = Address::parse_pq_account(signer)?;
    let known_authority = chain.account_authority(&signer);
    let supplied_key = if let Some(raw_key) = data.get("public_key") {
        let key = parse_public_key(raw_key.as_str().ok_or_else(|| {
            consensus_error("operational public key must be lowercase hexadecimal")
        })?)?;
        let valid = if let Some(auth) = known_authority {
            auth.public_key == key
        } else {
            wallet_address(&key)? == signer
        };
        if !valid {
            return Err(consensus_error(
                "operational public key does not match the signer's current authority",
            ));
        }
        Some(key)
    } else {
        None
    };
    if signer == *owner {
        return Ok(Some(OperationalSignerChange { owner, key: None }));
    }
    let key = if let Some(key) = supplied_key {
        key
    } else if let Some(auth) = known_authority {
        auth.public_key.clone()
    } else if chain.state.production_signer(owner)?.as_ref() == Some(&signer) {
        chain.operational_keys.get(owner).cloned().ok_or_else(|| {
            consensus_error("existing operational signer is missing its authorized key")
        })?
    } else {
        return Err(consensus_error(
            "an unopened operational signer requires its public key",
        ));
    };
    Ok(Some(OperationalSignerChange {
        owner,
        key: Some(key),
    }))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::private_chain::network;
    use crate::private_chain::{
        FileArchive, SignedBlock, SignedTx, SigningKey, demo::fixture, engine_tx, inbox::Operation,
        signatures::Suite,
    };
    use crate::transaction::CapabilityAuthorization;
    use crate::types::Amount;
    use std::collections::BTreeMap;

    const COIN: u128 = 100_000_000;

    fn signed(chain: &Chain, tx: Transaction, owner: &Address, key: &SigningKey) -> SignedTx {
        SignedTx {
            tx,
            retire: None,
            witnesses: BTreeMap::new(),
        }
        .sign_owner(chain, owner, key)
        .unwrap()
    }

    fn transfer(chain: &Chain, owner: &Address, recipient: &Address, coins: u128) -> Transaction {
        network::unsigned_operation(
            chain,
            owner,
            &Operation::Transfer {
                recipient: recipient.clone(),
                amount: Amount::from_satoshis(coins * COIN),
            },
        )
        .unwrap()
        .0
    }

    fn append(
        chain: &mut Chain,
        archive: &FileArchive,
        producer: &Address,
        signer: &SigningKey,
        tx: SignedTx,
    ) -> SignedBlock {
        let block = chain
            .propose(
                chain.shell.timestamp_ms + 10_000,
                producer.clone(),
                vec![tx],
                archive,
                signer,
            )
            .unwrap();
        let receipts = chain.apply(&block).unwrap();
        assert!(receipts.last().unwrap().success, "{receipts:?}");
        assert_eq!(chain.rebuilt_root().unwrap(), block.state_root);
        block
    }

    #[test]
    fn a_new_account_receives_before_first_spend_and_rotates_without_losing_its_file() {
        let (genesis, first, _, alice, bob) = fixture(Suite::MlDsa65).unwrap();
        let pin = genesis.id().unwrap();
        let mut chain = Chain::open(genesis.clone(), pin).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(dir.path().to_path_buf());
        let original = SigningKey::generate(Suite::MlDsa65).unwrap();
        let replacement = SigningKey::generate(Suite::MlDsa65).unwrap();
        let account = wallet_address(original.public_key()).unwrap();
        let payment = signed(
            &chain,
            transfer(&chain, &alice, &account, 20),
            &alice,
            &first,
        );
        let mut blocks = vec![append(&mut chain, &archive, &alice, &first, payment)];
        assert_eq!(
            chain.state.balance_of(&account).unwrap(),
            Amount::from_satoshis(20 * COIN)
        );
        assert!(chain.account_authority(&account).is_none());
        assert!(!chain.production_allowed(&account).unwrap());

        let attempted_spend = signed(
            &chain,
            transfer(&chain, &account, &bob, 1),
            &account,
            &replacement,
        );
        assert!(attempted_spend.verified_witnesses(&chain).is_err());
        let bad_key = chain.propose(
            chain.shell.timestamp_ms + 10_000,
            alice.clone(),
            vec![attempted_spend],
            &archive,
            &first,
        );
        assert!(bad_key.is_err());
        assert!(chain.account_authority(&account).is_none());

        let bytes = b"a file retained by the same account after a key change";
        let object = crate::unixfs::describe_bytes(bytes).unwrap();
        archive
            .stage_reader(&object.cid, object.size, bytes.as_slice())
            .unwrap();
        let upload = network::unsigned_operation(
            &chain,
            &account,
            &Operation::Upload {
                cid: object.cid,
                size: object.size,
            },
        )
        .unwrap()
        .0;
        let upload_id = upload.id.clone();
        let first_spend = signed(&chain, upload, &account, &original);
        blocks.push(append(&mut chain, &archive, &alice, &first, first_spend));
        assert_eq!(chain.account_authority(&account).unwrap().key_epoch, 0);
        assert!(!chain.production_allowed(&account).unwrap());
        let successor = crate::consensus::selected_successor_with_authority(
            &chain.state,
            &alice,
            chain.genesis.params.min_stake_satoshis,
            chain.shell.timestamp_ms,
            chain.shell.timestamp_ms + chain.genesis.params.succession_timeout_ms,
            chain.genesis.params.succession_timeout_ms,
            &|address| chain.production_allowed(address),
        )
        .unwrap()
        .unwrap();
        assert_eq!(successor.address, bob);

        let rotate = network::unsigned_key_rotation(&chain, &account, replacement.public_key())
            .unwrap()
            .0;
        // A controlled execution failure cannot rotate the account.
        let mut capped = rotate.clone();
        capped.gas_limit = Some(999);
        let failed = signed(&chain, engine_tx(capped).unwrap(), &account, &original);
        let (candidate, receipts) = chain
            .evaluate(
                &SignedBlock {
                    height: chain.shell.index + 1,
                    timestamp: chain.shell.timestamp_ms + 10_000,
                    parent: chain.tip,
                    producer: alice.clone(),
                    succession: None,
                    provisional: false,
                    transactions: vec![failed],
                    state_root: [0; 48],
                    signature: vec![],
                },
                &[0; 48],
            )
            .unwrap();
        assert!(!receipts.last().unwrap().success);
        assert_eq!(
            candidate.account_authority(&account),
            chain.account_authority(&account)
        );

        let old_draft = signed(
            &chain,
            transfer(&chain, &account, &bob, 1),
            &account,
            &original,
        );
        let authorized = signed(&chain, rotate, &account, &original);
        blocks.push(append(&mut chain, &archive, &alice, &first, authorized));
        let auth = chain.account_authority(&account).unwrap();
        assert_eq!(auth.key_epoch, 1);
        assert_eq!(auth.public_key, replacement.public_key());
        assert!(old_draft.verified_witnesses(&chain).is_err());
        let aliased = signed(
            &chain,
            transfer(&chain, &account, &bob, 1),
            &account,
            &original,
        );
        assert!(aliased.verified_witnesses(&chain).is_err());
        assert_eq!(
            Address::from_pq_account(stable_account_id(&account).unwrap()),
            account
        );
        let retire = network::unsigned_retirement(&chain, &account, &upload_id)
            .unwrap()
            .0;
        let retire = SignedTx {
            tx: retire,
            retire: Some(upload_id),
            witnesses: BTreeMap::new(),
        }
        .sign_owner(&chain, &account, &replacement)
        .unwrap();
        blocks.push(append(&mut chain, &archive, &alice, &first, retire));
        assert_eq!(chain.files.active_cids().count(), 0);
        let mut replay = Chain::open(genesis, pin).unwrap();
        for block in &blocks {
            replay.apply(block).unwrap();
        }
        assert_eq!(replay.tip, chain.tip);
        assert_eq!(replay.tree.root(), chain.tree.root());
        assert_eq!(
            replay.account_authority(&account),
            chain.account_authority(&account)
        );
    }

    #[test]
    fn an_unfunded_delegate_opens_its_key_only_for_the_scoped_capability() {
        let (genesis, owner, _, alice, other) = fixture(Suite::MlDsa65).unwrap();
        let pin = genesis.id().unwrap();
        let mut chain = Chain::open(genesis, pin).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(dir.path().to_path_buf());
        let device = SigningKey::generate(Suite::MlDsa65).unwrap();
        let delegate = wallet_address(device.public_key()).unwrap();
        let code = ": main 42 \"device\" store-storage ;";
        let contract =
            crate::executor::derive_contract_deployment_address(&alice, code, "device", false)
                .unwrap();
        let deploy = network::unsigned_contract(
            &chain,
            &alice,
            ContractPayload::Deploy {
                code: code.into(),
                salt: "device".into(),
                upgrade_authority: None,
            },
            10_000,
        )
        .unwrap()
        .0;
        let deploy = signed(&chain, deploy, &alice, &owner);
        append(&mut chain, &archive, &alice, &owner, deploy);
        let grant = network::unsigned_contract(
            &chain,
            &alice,
            ContractPayload::GrantCapability {
                delegate: delegate.clone(),
                contract_address: contract.clone(),
                methods: vec!["allowed".into()],
                expires_at_height: 40,
                max_gas_per_call: 10_000,
                max_calls_per_block: 1,
                delegate_as_actor: true,
                storage_budget_bytes: 0,
                fee_budget_satoshis: Amount::from_satoshis(COIN),
            },
            10_000,
        )
        .unwrap()
        .0;
        let grant_id = grant.id.clone();
        let grant = signed(&chain, grant, &alice, &owner);
        append(&mut chain, &archive, &alice, &owner, grant);
        assert!(chain.account_authority(&delegate).is_none());
        assert_eq!(chain.state.balance_of(&delegate).unwrap(), Amount::ZERO);
        assert!(
            network::unsigned_operation(
                &chain,
                &delegate,
                &Operation::Transfer {
                    recipient: other,
                    amount: Amount::from_satoshis(1)
                }
            )
            .is_err()
        );

        let call = |method: &str| {
            TransactionPayload::Contract(ContractPayload::Call {
                contract_address: contract.clone(),
                method: method.into(),
                data: serde_json::json!({}),
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: Some(CapabilityAuthorization {
                    capability_id: grant_id.clone(),
                    sequence: 0,
                    signature: String::new(),
                }),
            })
        };
        let forbidden =
            network::unsigned_delegated(&chain, call("denied"), Some(10_000), 40).unwrap();
        let forbidden = signed(&chain, forbidden, &delegate, &device);
        assert!(
            chain
                .propose(
                    chain.shell.timestamp_ms + 10_000,
                    alice.clone(),
                    vec![forbidden],
                    &archive,
                    &owner
                )
                .is_err()
        );
        assert!(chain.account_authority(&delegate).is_none());
        let allowed =
            network::unsigned_delegated(&chain, call("allowed"), Some(10_000), 40).unwrap();
        let original = signed(&chain, allowed, &delegate, &device);
        append(&mut chain, &archive, &alice, &owner, original.clone());
        assert_eq!(
            chain.account_authority(&delegate).unwrap().public_key,
            device.public_key()
        );
        assert_eq!(chain.state.balance_of(&delegate).unwrap(), Amount::ZERO);
        assert_eq!(
            chain
                .state
                .device_capabilities()
                .get(&grant_id)
                .unwrap()
                .unwrap()
                .next_sequence,
            1
        );
        assert!(
            chain
                .propose(
                    chain.shell.timestamp_ms + 10_000,
                    alice,
                    vec![original],
                    &archive,
                    &owner
                )
                .is_err()
        );
    }

    #[test]
    fn funded_spending_only_genesis_account_needs_explicit_production_authority() {
        let (mut genesis, producer_key, _, producer, _) = fixture(Suite::MlDsa65).unwrap();
        let owner_key = SigningKey::generate(Suite::MlDsa65).unwrap();
        let owner = wallet_address(owner_key.public_key()).unwrap();
        genesis.participants.insert(
            owner.clone(),
            super::super::Participant {
                key: owner_key.public_key().to_vec(),
                allocation: genesis
                    .params
                    .min_stake_satoshis
                    .checked_add(Amount::from_satoshis(3 * COIN))
                    .unwrap(),
                initial_producer: false,
            },
        );
        let pin = genesis.id().unwrap();
        genesis.signature = producer_key.sign(&pin).unwrap();
        let mut chain = Chain::open(genesis, pin).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let archive = FileArchive::new(dir.path().to_path_buf());
        let operational_key = SigningKey::generate(Suite::MlDsa65).unwrap();
        let operational = wallet_address(operational_key.public_key()).unwrap();
        assert!(!chain.production_allowed(&owner).unwrap());
        assert!(
            !chain
                .signer_authorized(&owner, owner_key.public_key())
                .unwrap()
        );

        let set_signer = |chain: &Chain, public_key: &[u8]| {
            network::unsigned_contract(
                chain,
                &owner,
                ContractPayload::Call {
                    contract_address: Address::parse_pq_contract(PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS).unwrap(),
                    method: "setSigner".into(),
                    data: serde_json::json!({"signer": operational, "public_key": hex::encode(public_key)}),
                    value_satoshis: Amount::ZERO,
                    token_spend: None,
                    authorization: None,
                },
                10_000,
            )
            .unwrap()
            .0
        };
        let mismatched = signed(
            &chain,
            set_signer(&chain, producer_key.public_key()),
            &owner,
            &owner_key,
        );
        assert!(mismatched.verified_witnesses(&chain).is_err());
        let forged = signed(
            &chain,
            set_signer(&chain, operational_key.public_key()),
            &owner,
            &operational_key,
        );
        assert!(forged.verified_witnesses(&chain).is_err());
        let appoint = signed(
            &chain,
            set_signer(&chain, operational_key.public_key()),
            &owner,
            &owner_key,
        );
        append(&mut chain, &archive, &producer, &producer_key, appoint);
        assert!(chain.production_allowed(&owner).unwrap());
        assert!(
            chain
                .signer_authorized(&owner, operational_key.public_key())
                .unwrap()
        );
        assert_eq!(chain.state.balance_of(&operational).unwrap(), Amount::ZERO);
        assert!(chain.account_authority(&operational).is_none());
        assert!(!chain.production_allowed(&operational).unwrap());

        let timestamp = crate::consensus::next_succession_with_authority(
            &chain.state,
            &producer,
            &owner,
            chain.genesis.params.min_stake_satoshis,
            chain.shell.timestamp_ms,
            chain.shell.timestamp_ms,
            chain.genesis.params.succession_timeout_ms,
            &|address| chain.production_allowed(address),
        )
        .unwrap()
        .unwrap();
        let block = chain
            .propose(timestamp, owner.clone(), vec![], &archive, &operational_key)
            .unwrap();
        chain.apply(&block).unwrap();
        assert_eq!(chain.shell.validator_address, owner);

        let fake_spend = signed(
            &chain,
            transfer(&chain, &owner, &producer, 1),
            &owner,
            &operational_key,
        );
        assert!(fake_spend.verified_witnesses(&chain).is_err());

        let fund_operator = signed(
            &chain,
            transfer(&chain, &owner, &operational, 1),
            &owner,
            &owner_key,
        );
        append(
            &mut chain,
            &archive,
            &owner,
            &operational_key,
            fund_operator,
        );
        let replacement = SigningKey::generate(Suite::MlDsa65).unwrap();
        let rotation =
            network::unsigned_key_rotation(&chain, &operational, replacement.public_key())
                .unwrap()
                .0;
        let rotation = signed(&chain, rotation, &operational, &operational_key);
        append(&mut chain, &archive, &owner, &operational_key, rotation);
        assert_eq!(
            chain.account_authority(&operational).unwrap().public_key,
            replacement.public_key()
        );
        assert!(
            !chain
                .signer_authorized(&owner, replacement.public_key())
                .unwrap()
        );
        assert!(
            chain
                .signer_authorized(&owner, operational_key.public_key())
                .unwrap()
        );
        let old_appointment = signed(
            &chain,
            set_signer(&chain, operational_key.public_key()),
            &owner,
            &owner_key,
        );
        assert!(old_appointment.verified_witnesses(&chain).is_err());
        let updated = signed(
            &chain,
            set_signer(&chain, replacement.public_key()),
            &owner,
            &owner_key,
        );
        append(&mut chain, &archive, &owner, &operational_key, updated);
        assert!(
            !chain
                .signer_authorized(&owner, operational_key.public_key())
                .unwrap()
        );
        assert!(
            chain
                .signer_authorized(&owner, replacement.public_key())
                .unwrap()
        );
    }
}
