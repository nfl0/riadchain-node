use crate::block::Block;
use crate::canonical::keccak256_hex;
use crate::error::{NodeError, Result};
use crate::executor::{NonEmptySignatureVerifier, SignatureVerifier};
use crate::transaction::Transaction;
use crate::types::Address;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};

/// Signs validator blocks.
pub trait BlockSigner: Clone + Send + Sync + 'static {
    /// Validator address controlled by this signer.
    fn validator_address(&self) -> &Address;

    /// Optional public key hex exposed in produced block headers.
    fn public_key_hex(&self) -> Option<&str>;

    /// Sign the canonical block hash payload.
    fn sign_block(&self, block: &Block) -> Result<String>;
}

/// Secp256k1 node identity used by the persistent runtime.
#[derive(Clone, Debug)]
pub struct NodeIdentity {
    address: Address,
    production_owner: Address,
    public_key_hex: String,
    private_key: SigningKey,
}

impl NodeIdentity {
    /// Build an identity from a 32-byte private key hex string.
    pub fn from_private_key_hex(raw: &str) -> Result<Self> {
        let normalized = normalize_hex(raw)?;
        if normalized.len() != 64 {
            return Err(NodeError::Signature(
                "private key must be 32 bytes".to_owned(),
            ));
        }
        let bytes = hex::decode(normalized)
            .map_err(|_| NodeError::Signature("invalid private key hex".to_owned()))?;
        let key_bytes: [u8; 32] = bytes
            .try_into()
            .map_err(|_| NodeError::Signature("private key must be 32 bytes".to_owned()))?;
        let private_key = SigningKey::from_bytes((&key_bytes).into())
            .map_err(|_| NodeError::Signature("invalid secp256k1 private key".to_owned()))?;
        let public_key = private_key.verifying_key().to_sec1_point(false);
        let public_key_hex = hex::encode(public_key.as_bytes());
        let address = address_from_uncompressed_public_key(&public_key_hex)?;
        Ok(Self {
            production_owner: address.clone(),
            address,
            public_key_hex,
            private_key,
        })
    }

    /// Return the controlled address.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// Select the funded account represented by this machine's block signatures.
    /// This is only local intent; replayed account authorization decides whether
    /// the key may produce. Peer authentication still uses `address()`.
    pub fn with_production_owner(mut self, owner: Address) -> Result<Self> {
        if owner.is_pq() || !crate::state::is_canonical_production_account(&owner) {
            return Err(NodeError::invalid(
                "production_owner",
                "must be a canonical classical account address",
            ));
        }
        self.production_owner = owner;
        Ok(self)
    }

    /// Funded owner whose eligibility, succession and rewards this node uses.
    pub fn production_owner(&self) -> &Address {
        &self.production_owner
    }

    /// Return the uncompressed public key hex.
    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    /// Sign arbitrary canonical bytes with Keccak-256 prehashing.
    pub fn sign_bytes(&self, message: &[u8]) -> String {
        sign_message_with_key(message, &self.private_key)
    }
}

impl BlockSigner for NodeIdentity {
    fn validator_address(&self) -> &Address {
        self.production_owner()
    }

    fn public_key_hex(&self) -> Option<&str> {
        Some(self.public_key_hex())
    }

    fn sign_block(&self, block: &Block) -> Result<String> {
        Ok(self.sign_bytes(block.hash.as_str().as_bytes()))
    }
}

/// Ethereum-style secp256k1 recoverable-signature verifier.
#[derive(Clone, Debug, Default)]
pub struct Secp256k1SignatureVerifier;

impl SignatureVerifier for Secp256k1SignatureVerifier {
    fn verify_transaction_input(
        &self,
        tx: &Transaction,
        input_index: usize,
        signing_payload: &[u8],
    ) -> Result<()> {
        let input = tx
            .inputs
            .get(input_index)
            .ok_or_else(|| NodeError::Signature("missing transaction input".to_owned()))?;
        let recovered = recover_address(signing_payload, &input.signature)?;
        if recovered != input.address {
            return Err(NodeError::Signature(
                "transaction signature does not match input address".to_owned(),
            ));
        }
        Ok(())
    }

    fn verify_block(&self, block: &Block, signing_payload: &[u8]) -> Result<()> {
        self.verify_block_as(block, signing_payload, &block.validator_address)
    }

    fn verify_block_as(
        &self,
        block: &Block,
        signing_payload: &[u8],
        expected_signer: &Address,
    ) -> Result<()> {
        let recovered = recover_address(signing_payload, &block.validator_signature)?;
        if &recovered != expected_signer {
            return Err(NodeError::Signature(
                "block signature does not match authorized production signer".to_owned(),
            ));
        }
        if let Some(public_key) = block.validator_public_key.as_deref()
            && address_from_uncompressed_public_key(public_key)? != recovered
        {
            return Err(NodeError::Signature(
                "block public key does not match its signer".to_owned(),
            ));
        }
        Ok(())
    }

    fn verify_transaction_input_as(
        &self,
        tx: &Transaction,
        input_index: usize,
        signing_payload: &[u8],
        expected_signer: &Address,
    ) -> Result<()> {
        let input = tx
            .inputs
            .get(input_index)
            .ok_or_else(|| NodeError::Signature("missing transaction input".to_owned()))?;
        let recovered = recover_address(signing_payload, &input.signature)?;
        if &recovered != expected_signer {
            return Err(NodeError::Signature(
                "transaction signature does not match authorized delegate".to_owned(),
            ));
        }
        Ok(())
    }

    fn verify_capability_signature(
        &self,
        tx: &Transaction,
        signing_payload: &[u8],
        expected_signer: &Address,
    ) -> Result<()> {
        let signature = match &tx.payload {
            crate::transaction::TransactionPayload::Contract(
                crate::transaction::ContractPayload::Call { authorization, .. },
            ) => authorization.as_ref(),
            crate::transaction::TransactionPayload::File(file) => file.authorization.as_ref(),
            _ => None,
        }
        .map(|authorization| authorization.signature.as_str())
        .unwrap_or_default();
        let recovered = recover_address(signing_payload, signature)?;
        if &recovered != expected_signer {
            return Err(NodeError::Signature(
                "capability signature does not match authorized delegate".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Runtime verifier used by the binary.
#[derive(Clone, Debug)]
pub enum RuntimeSignatureVerifier {
    /// Fully verify both transaction and block signatures.
    Secp256k1,
    /// Verify block signatures but accept non-empty transaction signatures for
    /// local SDK/devnet ergonomics.
    DevnetTransactions,
}

impl SignatureVerifier for RuntimeSignatureVerifier {
    fn verify_transaction_input(
        &self,
        tx: &Transaction,
        input_index: usize,
        signing_payload: &[u8],
    ) -> Result<()> {
        match self {
            Self::Secp256k1 => Secp256k1SignatureVerifier.verify_transaction_input(
                tx,
                input_index,
                signing_payload,
            ),
            Self::DevnetTransactions => {
                NonEmptySignatureVerifier.verify_transaction_input(tx, input_index, signing_payload)
            }
        }
    }

    fn verify_block(&self, block: &Block, signing_payload: &[u8]) -> Result<()> {
        Secp256k1SignatureVerifier.verify_block(block, signing_payload)
    }

    fn verify_block_as(
        &self,
        block: &Block,
        signing_payload: &[u8],
        expected_signer: &Address,
    ) -> Result<()> {
        Secp256k1SignatureVerifier.verify_block_as(block, signing_payload, expected_signer)
    }

    fn verify_transaction_input_as(
        &self,
        tx: &Transaction,
        input_index: usize,
        signing_payload: &[u8],
        expected_signer: &Address,
    ) -> Result<()> {
        match self {
            Self::Secp256k1 => Secp256k1SignatureVerifier.verify_transaction_input_as(
                tx,
                input_index,
                signing_payload,
                expected_signer,
            ),
            Self::DevnetTransactions => NonEmptySignatureVerifier.verify_transaction_input_as(
                tx,
                input_index,
                signing_payload,
                expected_signer,
            ),
        }
    }

    fn verify_capability_signature(
        &self,
        tx: &Transaction,
        signing_payload: &[u8],
        expected_signer: &Address,
    ) -> Result<()> {
        match self {
            Self::Secp256k1 => Secp256k1SignatureVerifier.verify_capability_signature(
                tx,
                signing_payload,
                expected_signer,
            ),
            Self::DevnetTransactions => NonEmptySignatureVerifier.verify_capability_signature(
                tx,
                signing_payload,
                expected_signer,
            ),
        }
    }
}

/// Recover the signer address from bytes and a 65-byte compact signature.
pub fn recover_address(message: &[u8], signature_hex: &str) -> Result<Address> {
    let signature = normalize_hex(signature_hex)?;
    if signature.len() != 130 {
        return Err(NodeError::Signature(
            "signature must be 65 bytes r||s||recovery".to_owned(),
        ));
    }
    let signature_bytes = hex::decode(&signature[..128])
        .map_err(|_| NodeError::Signature("invalid signature hex".to_owned()))?;
    let recovery = u8::from_str_radix(&signature[128..130], 16)
        .map_err(|_| NodeError::Signature("invalid recovery id".to_owned()))?;
    let recovery = match recovery {
        0 | 1 => recovery,
        27 | 28 => recovery - 27,
        _ => return Err(NodeError::Signature("unsupported recovery id".to_owned())),
    };
    let recovery_id = RecoveryId::try_from(recovery)
        .map_err(|_| NodeError::Signature("invalid recovery id".to_owned()))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| NodeError::Signature("invalid recoverable signature".to_owned()))?;
    if signature.normalize_s() != signature {
        return Err(NodeError::Signature(
            "non-canonical high-S signature".to_owned(),
        ));
    }
    let digest = Keccak256::digest(message);
    let public_key = VerifyingKey::recover_from_prehash(&digest, &signature, recovery_id)
        .map_err(|_| NodeError::Signature("signature recovery failed".to_owned()))?;
    let serialized = public_key.to_sec1_point(false);
    let serialized = serialized.as_bytes();
    let address_hash = keccak256_hex(&serialized[1..]);
    Address::parse(format!("0x{}", &address_hash[24..64]))
}

/// Derive an address from an uncompressed public key hex string.
pub fn address_from_uncompressed_public_key(public_key_hex: &str) -> Result<Address> {
    let normalized = normalize_hex(public_key_hex)?;
    if normalized.len() != 130 || !normalized.starts_with("04") {
        return Err(NodeError::Signature(
            "public key must be 65-byte uncompressed secp256k1 hex".to_owned(),
        ));
    }
    let bytes = hex::decode(&normalized[2..])
        .map_err(|_| NodeError::Signature("invalid public key hex".to_owned()))?;
    let hash = keccak256_hex(&bytes);
    Address::parse(format!("0x{}", &hash[24..64]))
}

/// Sign bytes with a private key as r||s||recovery hex.
pub fn sign_message_with_key(message: &[u8], private_key: &SigningKey) -> String {
    let digest = Keccak256::digest(message);
    let (signature, recovery) = private_key.sign_prehash_recoverable(&digest);
    format!(
        "{}{:02x}",
        hex::encode(signature.to_bytes()),
        u8::from(recovery)
    )
}

fn normalize_hex(raw: &str) -> Result<String> {
    let normalized = raw.trim().trim_start_matches("0x").to_ascii_lowercase();
    if !normalized.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(NodeError::Signature("invalid hex signature".to_owned()));
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = b"riadchain-consensus-compatibility-vector-v1";
    const PRIVATE_KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const ADDRESS: &str = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
    const SIGNATURE: &str = "65e33db8a2ac525f1db1eda9720110293139e416241f56828c213c16388c519f30c4cdc57929c0b8d5f17dd437fbe5a85eac83aa798370732e32bc448f77577900";
    const HIGH_S_SIGNATURE: &str = "65e33db8a2ac525f1db1eda9720110293139e416241f56828c213c16388c519fcf3b323a86d63f472a0e822bc8041a565c02593c35c52fc8919fa24840bee9c801";

    #[test]
    fn deterministic_signature_and_recovery_match_fixed_vector() {
        let identity = NodeIdentity::from_private_key_hex(PRIVATE_KEY).unwrap();

        assert_eq!(identity.address().as_str(), ADDRESS);
        assert_eq!(identity.sign_bytes(MESSAGE), SIGNATURE);
        assert_eq!(
            recover_address(MESSAGE, SIGNATURE).unwrap().as_str(),
            ADDRESS
        );
    }

    #[test]
    fn recovery_accepts_ethereum_v_and_rejects_high_s_malleability() {
        let ethereum_v = format!("{}1b", &SIGNATURE[..128]);
        assert_eq!(
            recover_address(MESSAGE, &ethereum_v).unwrap().as_str(),
            ADDRESS
        );

        let error = recover_address(MESSAGE, HIGH_S_SIGNATURE).unwrap_err();
        assert!(error.to_string().contains("non-canonical high-S"));
    }
}
