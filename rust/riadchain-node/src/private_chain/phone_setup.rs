//! Single-node setup using a phone-signed genesis and scoped machine keys.

use super::network::{
    DEFAULT_MIN_STAKE, SUITE, materialize_phone_node, private_params, standalone_permission_digest,
    wallet_address,
};
use super::peer::Identity;
use super::{
    Genesis, GenesisMachine, Hash, Participant, Result, SigningKey, consensus_error, signed_error,
};
use crate::protocol::{MAX_SUCCESSION_TIMEOUT_MS, ProtocolParams};
use crate::{Address, Amount, ChainId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const SPENDING_ALLOCATION: Amount = Amount::from_satoshis(100 * 100_000_000);

/// Immutable public setup inputs. The machine receives no funded signing seed.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhoneGenesisConfig {
    /// Unique private chain identity.
    pub chain_id: String,
    /// Requested genesis timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Initial funded production owner and genesis signer.
    pub owner_public_key: String,
    /// Second funded owner available for future succession.
    pub backup_public_key: String,
    /// Funded owner for day-to-day spending.
    pub spending_primary_public_key: String,
    /// Second funded owner for day-to-day spending.
    pub spending_backup_public_key: String,
    /// ML-DSA-65 public key delegated to produce on the first machine.
    pub operational_public_key: String,
    /// ML-DSA-65 transport identity of the first machine.
    pub peer_public_key: String,
    /// Reserved transport identity for its future peer.
    pub backup_peer_public_key: String,
}

/// Public review metadata and digests to be independently checked on the phone.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedPhoneGenesis {
    /// The original reviewed public configuration.
    pub config: PhoneGenesisConfig,
    /// Full SHA-384 genesis pin.
    pub genesis_hash: String,
    /// Digest signed by the wallet owner to authorize genesis.
    pub genesis_signing_digest: String,
    /// Digest signed by the wallet owner to permit initial standalone startup.
    pub standalone_signing_digest: String,
    /// Funded address credited with production and rewards.
    pub production_owner: Address,
    /// Address with authority limited to block production.
    pub operational_address: Address,
    /// Funded address held in reserve by the operator.
    pub backup_owner: Address,
    /// Funded accounts for regular transactions.
    pub spending_owners: [Address; 2],
}

/// Immutable public phone setup approval. Signatures carry no spend credentials.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PhoneGenesis {
    /// Public plan and its original reviewed metadata.
    pub prepared: PreparedPhoneGenesis,
    /// ML-DSA-65 signature over the exact genesis pin.
    pub genesis_signature: String,
    /// ML-DSA-65 signature over the standalone startup permit.
    pub standalone_signature: String,
}

/// Fixed defaults used by the phone flow before operands are signed.
pub fn protocol_params() -> ProtocolParams {
    private_params(MAX_SUCCESSION_TIMEOUT_MS, DEFAULT_MIN_STAKE)
}

fn decode_hex(encoded: &str, bytes: usize) -> Result<Vec<u8>> {
    if encoded.len() != bytes * 2
        || !encoded
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(signed_error("invalid canonical phone setup hex"));
    }
    hex::decode(encoded).map_err(signed_error)
}

impl PhoneGenesisConfig {
    /// Derive the unsigned public review using the native genesis codec.
    pub fn prepare(&self) -> Result<PreparedPhoneGenesis> {
        let (prepared, _, _) = self.prepare_genesis()?;
        Ok(prepared)
    }

    fn prepare_genesis(&self) -> Result<(PreparedPhoneGenesis, Genesis, Hash)> {
        let suffix = self.chain_id.strip_prefix("riadchain-").unwrap_or_default();
        if !(1..=96).contains(&suffix.len())
            || !suffix
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || !(1..=(1u64 << 53) - 1).contains(&self.timestamp_ms)
        {
            return Err(consensus_error("invalid phone setup chain ID or timestamp"));
        }
        let key_bytes = SUITE.public_key_len();
        let owner_key = decode_hex(&self.owner_public_key, key_bytes)?;
        let backup_key = decode_hex(&self.backup_public_key, key_bytes)?;
        let operational_key = decode_hex(&self.operational_public_key, key_bytes)?;
        let production_owner = wallet_address(&owner_key)?;
        let backup_owner = wallet_address(&backup_key)?;
        let operational_address = wallet_address(&operational_key)?;
        let spending_key = decode_hex(&self.spending_primary_public_key, key_bytes)?;
        let second_spending_key = decode_hex(&self.spending_backup_public_key, key_bytes)?;
        let spending_owners = [
            wallet_address(&spending_key)?,
            wallet_address(&second_spending_key)?,
        ];
        let participants = [
            (production_owner.clone(), owner_key, DEFAULT_MIN_STAKE, true),
            (backup_owner.clone(), backup_key, DEFAULT_MIN_STAKE, true),
            (
                spending_owners[0].clone(),
                spending_key,
                SPENDING_ALLOCATION,
                false,
            ),
            (
                spending_owners[1].clone(),
                second_spending_key,
                SPENDING_ALLOCATION,
                false,
            ),
        ]
        .into_iter()
        .map(|(address, key, allocation, initial_producer)| {
            (
                address,
                Participant {
                    key,
                    allocation,
                    initial_producer,
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
        if participants.len() != 4 {
            return Err(consensus_error(
                "setup requires four distinct funded accounts",
            ));
        }
        let genesis = Genesis {
            suite: SUITE,
            chain_id: ChainId::parse(&self.chain_id)?,
            timestamp: self.timestamp_ms,
            params: protocol_params(),
            participants,
            producer: production_owner.clone(),
            machine: Some(GenesisMachine {
                operational_public_key: operational_key,
                peer_public_key: decode_hex(&self.peer_public_key, key_bytes)?,
                backup_peer_public_key: decode_hex(&self.backup_peer_public_key, key_bytes)?,
            }),
            signature: Vec::new(),
        };
        let pin = genesis.id()?;
        let genesis_hash = hex::encode(pin);
        let prepared = PreparedPhoneGenesis {
            config: self.clone(),
            genesis_signing_digest: genesis_hash.clone(),
            genesis_hash,
            standalone_signing_digest: hex::encode(standalone_permission_digest(&pin)),
            production_owner,
            operational_address,
            backup_owner,
            spending_owners,
        };
        Ok((prepared, genesis, pin))
    }
}

impl PhoneGenesis {
    /// Verify the full plan, both signatures and the resulting immutable pin.
    pub fn verify(&self) -> Result<PreparedPhoneGenesis> {
        let (prepared, _, _) = self.verify_signed()?;
        Ok(prepared)
    }

    fn verify_signed(&self) -> Result<(PreparedPhoneGenesis, Genesis, Vec<u8>)> {
        let (prepared, mut genesis, pin) = self.prepared.config.prepare_genesis()?;
        if prepared != self.prepared {
            return Err(signed_error("phone setup review differs from its genesis"));
        }
        genesis.signature = decode_hex(&self.genesis_signature, SUITE.signature_len())?;
        genesis.verify(&pin)?;
        let permit = decode_hex(&self.standalone_signature, SUITE.signature_len())?;
        SUITE
            .verify(
                genesis.key(&genesis.producer)?,
                &standalone_permission_digest(&pin),
                &permit,
            )
            .map_err(signed_error)?;
        Ok((prepared, genesis, permit))
    }

    fn verify_keys(
        &self,
        operational_seed: &[u8; 32],
        peer_seed: &[u8; 32],
    ) -> Result<(PreparedPhoneGenesis, Genesis, Vec<u8>)> {
        let (prepared, genesis, permit) = self.verify_signed()?;
        let machine = genesis.machine.as_ref().expect("phone genesis machine");
        let signer = SigningKey::from_seed(SUITE, operational_seed).map_err(signed_error)?;
        let peer = Identity::from_seed(peer_seed)?;
        if signer.public_key() != machine.operational_public_key
            || peer.public_key() != machine.peer_public_key
        {
            return Err(signed_error(
                "machine credentials differ from the signed plan",
            ));
        }
        Ok((prepared, genesis, permit))
    }

    /// Preflight verifies both restricted seeds against their signed public keys.
    pub fn verify_machine(
        &self,
        operational_seed: &[u8; 32],
        peer_seed: &[u8; 32],
    ) -> Result<PreparedPhoneGenesis> {
        let (prepared, _, _) = self.verify_keys(operational_seed, peer_seed)?;
        Ok(prepared)
    }

    /// Create the node state in a new directory without replacing existing data.
    pub fn materialize(
        &self,
        directory: &Path,
        operational_seed: &[u8; 32],
        peer_seed: &[u8; 32],
    ) -> Result<PreparedPhoneGenesis> {
        let (prepared, genesis, permit) = self.verify_keys(operational_seed, peer_seed)?;
        materialize_phone_node(
            directory,
            &genesis,
            operational_seed,
            peer_seed,
            &prepared.backup_owner,
            &prepared.config.backup_peer_public_key,
            &permit,
        )?;
        Ok(prepared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::production_eligible;
    use crate::private_chain::daemon::check_configured_routes;
    use crate::private_chain::inbox::Operation;
    use crate::private_chain::network::{NodeConfig, unsigned_contract, unsigned_operation};
    use crate::private_chain::{Chain, SignedTx};
    use crate::transaction::{ContractPayload, Transaction};
    use crate::types::PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS;

    const OPERATIONAL_SEED: [u8; 32] = [3; 32];
    const PEER_SEED: [u8; 32] = [4; 32];

    fn fixture() -> (PhoneGenesis, SigningKey) {
        let owner = SigningKey::from_seed(SUITE, &[1; 32]).unwrap();
        let backup = SigningKey::from_seed(SUITE, &[2; 32]).unwrap();
        let public = |seed| hex::encode(SigningKey::from_seed(SUITE, seed).unwrap().public_key());
        let config = PhoneGenesisConfig {
            chain_id: "riadchain-phone-setup".to_owned(),
            timestamp_ms: 1_789_000_000_000,
            owner_public_key: hex::encode(owner.public_key()),
            backup_public_key: hex::encode(backup.public_key()),
            spending_primary_public_key: public(&[6; 32]),
            spending_backup_public_key: public(&[7; 32]),
            operational_public_key: public(&OPERATIONAL_SEED),
            peer_public_key: public(&PEER_SEED),
            backup_peer_public_key: public(&[5; 32]),
        };
        let prepared = config.prepare().unwrap();
        let sign = |digest| hex::encode(owner.sign(&hex::decode(digest).unwrap()).unwrap());
        let genesis_signature = sign(&prepared.genesis_signing_digest);
        let standalone_signature = sign(&prepared.standalone_signing_digest);
        (
            PhoneGenesis {
                prepared,
                genesis_signature,
                standalone_signature,
            },
            owner,
        )
    }

    fn sign_transaction(
        tx: Transaction,
        chain: &Chain,
        signer: &Address,
        key: &SigningKey,
    ) -> SignedTx {
        let mut item = SignedTx {
            tx,
            retire: None,
            witnesses: BTreeMap::new(),
        };
        let message = item.witness_message(&chain.pin, signer, 0).unwrap();
        item.witnesses.insert(
            signer.clone(),
            super::super::TxWitness {
                key_epoch: 0,
                public_key: key.public_key().to_vec(),
                signature: key.sign(&message).unwrap(),
            },
        );
        item
    }

    #[test]
    fn phone_setup_matches_wallet_genesis_digests() {
        let (signed, _) = fixture();
        let prepared = signed.verify().unwrap();
        assert_eq!(
            prepared.production_owner.as_str(),
            "riad1ks20ua5epmqngyj3h0tajlmfz2far5vnkqjlqd0ka89h8q0haxxsxut8vy"
        );
        assert_eq!(
            prepared.genesis_hash,
            "32e08b7fee23dbff954bfcefecf99433cd32a13e71689150479a5341f274ce1798741d3d494502d0b800a35f3115aa3e"
        );
        assert_eq!(
            prepared.standalone_signing_digest,
            "8c7da6b8d065255f8dccbe29671643ad3dcd00c7efcdbc62d10e06e763ab4cd23547b13ab6ee23723f91b007940e5fe0"
        );
    }

    #[test]
    fn phone_setup_rejects_changes_and_existing_history() {
        let (signed, _) = fixture();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("node");
        let mut swapped = signed.clone();
        swapped
            .prepared
            .config
            .backup_peer_public_key
            .clone_from(&signed.prepared.config.peer_public_key);
        assert!(swapped.verify().is_err());
        swapped = signed.clone();
        swapped.standalone_signature = swapped.genesis_signature.clone();
        assert!(swapped.verify().is_err());
        assert!(
            signed
                .materialize(&path, &PEER_SEED, &OPERATIONAL_SEED)
                .is_err()
        );
        assert!(!path.exists());
        signed
            .materialize(&path, &OPERATIONAL_SEED, &PEER_SEED)
            .unwrap();
        let original = std::fs::read(path.join("history.log")).unwrap();
        assert!(
            signed
                .materialize(&path, &OPERATIONAL_SEED, &PEER_SEED)
                .is_err()
        );
        assert_eq!(std::fs::read(path.join("history.log")).unwrap(), original);
    }

    #[test]
    fn phone_setup_starts_and_commits_owner_transactions_with_restricted_machine_key() {
        let (signed, owner_key) = fixture();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("node");
        let prepared = signed
            .materialize(&path, &OPERATIONAL_SEED, &PEER_SEED)
            .unwrap();
        check_configured_routes(&path, &[]).unwrap();
        let (machine, mut history, archive) = NodeConfig::open(&path).unwrap();
        let chain = history.chain();
        assert_eq!(chain.genesis.params, protocol_params());
        for owner in [&prepared.production_owner, &prepared.backup_owner] {
            assert_eq!(chain.state.balance_of(owner).unwrap(), DEFAULT_MIN_STAKE);
        }
        assert_eq!(
            chain
                .state
                .balance_of(&prepared.operational_address)
                .unwrap(),
            Amount::ZERO
        );
        assert!(chain.genesis.key(&prepared.operational_address).is_err());
        for owner in &prepared.spending_owners {
            assert_eq!(chain.state.balance_of(owner).unwrap(), SPENDING_ALLOCATION);
            assert!(!production_eligible(&chain.state, owner, DEFAULT_MIN_STAKE).unwrap());
            assert!(!chain.production_allowed(owner).unwrap());
        }
        let operational_key = machine.signer(&path, chain).unwrap();
        let owner = &prepared.production_owner;
        let transfer = |chain: &Chain| {
            unsigned_operation(
                chain,
                owner,
                &Operation::Transfer {
                    recipient: prepared.backup_owner.clone(),
                    amount: Amount::from_satoshis(100_000_000),
                },
            )
            .unwrap()
            .0
        };
        let propose = |chain: &Chain, items| {
            chain.propose(
                chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms,
                owner.clone(),
                items,
                &archive,
                &operational_key,
            )
        };
        let forged = sign_transaction(transfer(chain), chain, owner, &operational_key);
        assert!(propose(chain, vec![forged]).is_err());
        let direct = sign_transaction(transfer(chain), chain, owner, &owner_key);
        let candidate = propose(chain, vec![direct]).unwrap();
        let (state, _) = chain.validate(&candidate).unwrap();
        assert!(!production_eligible(&state.state, owner, DEFAULT_MIN_STAKE).unwrap());

        history
            .commit(&propose(chain, Vec::new()).unwrap())
            .unwrap();
        let chain = history.chain();
        let reward = chain.state.validator_reward_balance(owner).unwrap();
        assert_eq!(reward, Amount::from_satoshis(1_000 * 100_000_000));
        assert_eq!(chain.state.balance_of(owner).unwrap(), DEFAULT_MIN_STAKE);
        let (claim_tx, _) = unsigned_contract(
            chain,
            owner,
            ContractPayload::Call {
                contract_address: Address::parse_pq_contract(
                    PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
                )
                .unwrap(),
                method: "claim".to_owned(),
                data: serde_json::json!({ "amount": reward.to_string() }),
                value_satoshis: Amount::ZERO,
                token_spend: None,
                authorization: None,
            },
            10_000,
        )
        .unwrap();
        let claim = sign_transaction(claim_tx, chain, owner, &owner_key);
        let block = propose(chain, vec![claim]).unwrap();
        history.commit(&block).unwrap();

        let chain = history.chain();
        assert!(chain.state.balance_of(owner).unwrap() > DEFAULT_MIN_STAKE);
        let spend = sign_transaction(transfer(chain), chain, owner, &owner_key);
        let block = propose(chain, vec![spend]).unwrap();
        history.commit(&block).unwrap();
        assert!(production_eligible(&history.chain().state, owner, DEFAULT_MIN_STAKE).unwrap());
        let root = history.chain().tree.root();
        drop(history);
        let (_, history, _) = NodeConfig::open(&path).unwrap();
        assert_eq!(history.chain().shell.index, 3);
        assert_eq!(history.chain().tree.root(), root);
        assert_eq!(history.chain().rebuilt_root().unwrap(), root);
    }
}
