use crate::error::{NodeError, Result};
use riadchain_core::address::{
    PqAddressKind, decode_pq_address, encode_pq_address, pq_address_digest,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::{Display, Formatter};
use std::str::FromStr;

pub use riadchain_core::address::{
    PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS, PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
    PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS, PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS,
};

/// Riadchain currency amount in integer base units (satoshis).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Amount(u128);

impl Amount {
    /// Zero amount.
    pub const ZERO: Self = Self(0);

    /// Construct from raw base units.
    pub const fn from_satoshis(value: u128) -> Self {
        Self(value)
    }

    /// Return raw base units.
    pub const fn as_u128(self) -> u128 {
        self.0
    }

    /// Checked addition.
    pub fn checked_add(self, rhs: Self) -> Result<Self> {
        self.0
            .checked_add(rhs.0)
            .map(Self)
            .ok_or_else(|| NodeError::consensus("amount addition overflow"))
    }

    /// Checked subtraction.
    pub fn checked_sub(self, rhs: Self) -> Result<Self> {
        self.0
            .checked_sub(rhs.0)
            .map(Self)
            .ok_or_else(|| NodeError::consensus("amount subtraction underflow"))
    }

    /// Checked multiplication by an unsigned integer.
    pub fn checked_mul_u128(self, rhs: u128) -> Result<Self> {
        self.0
            .checked_mul(rhs)
            .map(Self)
            .ok_or_else(|| NodeError::consensus("amount multiplication overflow"))
    }

    /// Whether this amount is zero.
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl Display for Amount {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for Amount {
    type Err = NodeError;

    fn from_str(s: &str) -> Result<Self> {
        let parsed = s
            .parse::<u128>()
            .map_err(|_| NodeError::invalid("amount", "expected an unsigned decimal integer"))?;
        Ok(Self(parsed))
    }
}

impl Serialize for Amount {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        raw.parse::<Amount>().map_err(serde::de::Error::custom)
    }
}

/// Canonical Riadchain address in its native chain namespace.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct Address(String);

/// Protocol-level address classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressKind {
    /// A signing or other non-contract account.
    Account,
    /// Contract deployed directly by an account (`0xc0...`).
    Contract,
    /// Contract deployed from another contract (`0xc1...`).
    InternalContract,
    /// Protocol-native system contract at a reserved fixed address.
    SystemContract,
}

impl Address {
    /// Parse a typed address or normalize a classic 20-byte hex address.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self> {
        let raw = raw.as_ref();
        if decode_pq_address(raw).is_some() {
            return Ok(Self(raw.to_owned()));
        }
        Self::parse_classic(raw)
    }

    /// Parse and lowercase an address for the classic chain family.
    pub fn parse_classic(raw: impl AsRef<str>) -> Result<Self> {
        let raw = raw.as_ref();
        if !raw.starts_with("0x") || raw.len() != 42 {
            return Err(NodeError::invalid(
                "address",
                "expected 0x-prefixed 20-byte hex address",
            ));
        }
        if !raw[2..].chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(NodeError::invalid("address", "contains non-hex characters"));
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    /// Parse a canonical post-quantum account or contract address.
    pub fn parse_pq(raw: impl AsRef<str>) -> Result<Self> {
        let raw = raw.as_ref();
        decode_pq_address(raw).ok_or_else(|| {
            NodeError::invalid("address", "expected canonical post-quantum address")
        })?;
        Ok(Self(raw.to_owned()))
    }

    /// Parse a canonical post-quantum account address.
    pub fn parse_pq_account(raw: impl AsRef<str>) -> Result<Self> {
        let address = Self::parse_pq(raw)?;
        if !address.is_pq_account() {
            return Err(NodeError::invalid(
                "address",
                "expected post-quantum account",
            ));
        }
        Ok(address)
    }

    /// Parse a canonical post-quantum contract address.
    pub fn parse_pq_contract(raw: impl AsRef<str>) -> Result<Self> {
        let address = Self::parse_pq(raw)?;
        if !address.is_pq_contract() {
            return Err(NodeError::invalid(
                "address",
                "expected post-quantum contract",
            ));
        }
        Ok(address)
    }

    /// Encode a 32-byte post-quantum account payload.
    pub fn from_pq_account(payload: [u8; 32]) -> Self {
        Self(encode_pq_address(PqAddressKind::Account, &payload))
    }

    /// Encode a 32-byte post-quantum contract payload.
    pub fn from_pq_contract(payload: [u8; 32]) -> Self {
        Self(encode_pq_address(PqAddressKind::Contract, &payload))
    }

    /// Whether this address uses the post-quantum account namespace.
    pub fn is_pq_account(&self) -> bool {
        self.0.starts_with("riad1")
    }

    /// Whether this address uses the post-quantum contract namespace.
    pub fn is_pq_contract(&self) -> bool {
        self.0.starts_with("rct1")
    }

    /// Whether this is a canonical post-quantum address.
    pub fn is_pq(&self) -> bool {
        self.is_pq_account() || self.is_pq_contract()
    }

    /// Parse an address used by the same chain family as this address.
    pub(crate) fn parse_same_namespace(&self, raw: impl AsRef<str>) -> Result<Self> {
        if self.is_pq() {
            Self::parse_pq(raw)
        } else {
            Self::parse_classic(raw)
        }
    }

    /// Compact address key for state accumulators and native derived indexes.
    pub(crate) fn canonical_key_bytes(&self) -> Result<Vec<u8>> {
        if let Some((kind, payload)) = decode_pq_address(self.as_str()) {
            let tag = match kind {
                PqAddressKind::Account => 1,
                PqAddressKind::Contract => 2,
            };
            return Ok([&[tag], payload.as_slice()].concat());
        }
        let hex = self
            .as_str()
            .strip_prefix("0x")
            .ok_or_else(|| NodeError::consensus("invalid address key"))?;
        hex::decode(hex).map_err(|_| NodeError::consensus("invalid address hex"))
    }

    /// Borrow the normalized address string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Return the address kind encoded by the native namespace.
    pub fn kind(&self) -> AddressKind {
        if matches!(
            self.0.as_str(),
            "0x0000000000000000000000000000000000001000"
                | "0x0000000000000000000000000000000000001001"
                | "0x0000000000000000000000000000000000001002"
                | PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS
                | PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS
                | PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS
                | PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS
        ) {
            AddressKind::SystemContract
        } else if self.is_pq_contract() || self.0.starts_with("0xc0") {
            AddressKind::Contract
        } else if self.0.starts_with("0xc1") {
            AddressKind::InternalContract
        } else {
            AddressKind::Account
        }
    }

    /// Whether this address belongs to either native contract namespace.
    pub fn is_contract(&self) -> bool {
        matches!(
            self.kind(),
            AddressKind::Contract | AddressKind::InternalContract | AddressKind::SystemContract
        )
    }
}

/// The stable account address derived from its initial raw ML-DSA-65 public key.
pub fn pq_account_address(public_key: &[u8]) -> Result<Address> {
    if public_key.len() != 1952 {
        return Err(NodeError::invalid(
            "public_key",
            "expected raw ML-DSA-65 public key",
        ));
    }
    Ok(Address::from_pq_account(pq_address_digest(
        b"riad-pq/wallet-address/v1",
        &[public_key],
    )))
}

pub(crate) fn pq_contract_address(
    deployer: &Address,
    code: &str,
    salt: &str,
    upgradeable: bool,
) -> Result<Address> {
    if !deployer.is_pq_account() || salt.is_empty() {
        return Err(NodeError::consensus(
            "invalid post-quantum contract deployment",
        ));
    }
    let origin = deployer.as_str().as_bytes();
    let salt = salt.as_bytes();
    let payload = if upgradeable {
        pq_address_digest(b"riad-pq/upgradeable-contract-address/v1", &[origin, salt])
    } else {
        pq_address_digest(
            b"riad-pq/contract-address/v1",
            &[origin, salt, code.as_bytes()],
        )
    };
    Ok(Address::from_pq_contract(payload))
}

pub(crate) fn pq_internal_contract_address(
    parent: &Address,
    code: &str,
    salt: &str,
) -> Result<Address> {
    if !parent.is_pq_contract() || salt.is_empty() {
        return Err(NodeError::consensus(
            "invalid post-quantum internal contract deployment",
        ));
    }
    Ok(Address::from_pq_contract(pq_address_digest(
        b"riad-pq/internal-contract-address/v1",
        &[parent.as_str().as_bytes(), salt.as_bytes(), code.as_bytes()],
    )))
}

impl Display for Address {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Address {
    type Err = NodeError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Chain identifier.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct ChainId(String);

impl ChainId {
    /// Parse a non-empty chain id.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self> {
        let raw = raw.as_ref().trim();
        if raw.is_empty() {
            return Err(NodeError::invalid("chain_id", "cannot be empty"));
        }
        if raw.len() > 128 {
            return Err(NodeError::invalid("chain_id", "cannot exceed 128 bytes"));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the chain id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for ChainId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ChainId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Block height.
pub type Height = u64;

/// A 32-byte transaction identifier, rendered as canonical lowercase hex.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TransactionId([u8; 32]);

impl TransactionId {
    /// Construct an exact identifier from private ordered state/index bytes.
    pub(crate) const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parse a 32-byte hex identifier.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self> {
        let mut bytes = [0; 32];
        hex::decode_to_slice(raw.as_ref(), &mut bytes)
            .map_err(|_| NodeError::invalid("transaction_id", "expected 64 hex characters"))?;
        Ok(Self(bytes))
    }

    /// Borrow the identifier's binary representation.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Display for TransactionId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut encoded = [0; 64];
        hex::encode_to_slice(self.0, &mut encoded).expect("fixed-size hex buffer");
        f.write_str(std::str::from_utf8(&encoded).expect("hex is ASCII"))
    }
}

impl std::fmt::Debug for TransactionId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "TransactionId(\"{self}\")")
    }
}

impl FromStr for TransactionId {
    type Err = NodeError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl Serialize for TransactionId {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for TransactionId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical block or state hash.
///
/// Block hashes are 32-byte Keccak hex strings. TypeScript MVCC state hashes
/// are compressed secp256k1 points (`02/03` + 32-byte x) or `00` for empty.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct BlockHash(String);

impl BlockHash {
    /// Parse a lowercase-normalized block/state hash.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self> {
        let raw = raw.as_ref();
        let valid_len = matches!(raw.len(), 2 | 64 | 66);
        if !valid_len || !raw.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(NodeError::invalid(
                "block_hash",
                "expected 00, 64 hex characters, or compressed point hex",
            ));
        }
        Ok(Self(raw.to_ascii_lowercase()))
    }

    /// Borrow the normalized hex value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for BlockHash {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BlockHash {
    type Err = NodeError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for BlockHash {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod serde_validation_tests;

#[cfg(test)]
mod tests {
    use super::{
        Address, AddressKind, TransactionId, pq_account_address, pq_contract_address,
        pq_internal_contract_address,
    };

    #[test]
    fn transaction_ids_use_fixed_size_binary_storage() {
        assert_eq!(std::mem::size_of::<TransactionId>(), 32);
        let id = TransactionId::parse("aB".repeat(32)).unwrap();
        assert_eq!(id.as_bytes(), &[0xab; 32]);
        assert_eq!(id.to_string(), "ab".repeat(32));
    }

    #[test]
    fn transaction_ids_preserve_canonical_hex_serialization() {
        let hex = "0123456789abcdef".repeat(4);
        let id = TransactionId::parse(&hex).unwrap();
        assert_eq!(serde_json::to_string(&id).unwrap(), format!("\"{hex}\""));
        assert_eq!(
            serde_json::from_str::<TransactionId>(&format!("\"{}\"", hex.to_uppercase())).unwrap(),
            id,
        );
        let mut encoded = Vec::new();
        ciborium::into_writer(&id, &mut encoded).unwrap();
        let mut expected = Vec::new();
        ciborium::into_writer(&hex, &mut expected).unwrap();
        assert_eq!(encoded, expected);
        assert_eq!(
            ciborium::from_reader::<TransactionId, _>(encoded.as_slice()).unwrap(),
            id,
        );
    }

    #[test]
    fn transaction_id_deserialization_rejects_invalid_hex() {
        for invalid in [
            "".to_owned(),
            "0".repeat(63),
            "0".repeat(65),
            "g".repeat(64),
        ] {
            assert!(TransactionId::parse(&invalid).is_err());
            assert!(serde_json::from_str::<TransactionId>(&format!("\"{invalid}\"")).is_err(),);
        }
    }

    #[test]
    fn transaction_id_binary_order_matches_canonical_hex_order() {
        let ids: Vec<_> = ["ff", "10", "80", "0f", "00", "01"]
            .map(|prefix| format!("{prefix}{}", "0".repeat(62)))
            .into_iter()
            .collect();
        let mut expected = ids.clone();
        expected.sort();
        let mut actual: Vec<_> = ids
            .iter()
            .map(|id| TransactionId::parse(id).unwrap())
            .collect();
        actual.sort();
        assert_eq!(
            actual.iter().map(ToString::to_string).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn typed_account_and_contract_derivation_matches_the_browser_codec() {
        let account = pq_account_address(&[0x28; 1952]).unwrap();
        let contract = pq_contract_address(&account, ": main true ;", "unit:雪", false).unwrap();
        let child = pq_internal_contract_address(&contract, ": init true ;", "nested").unwrap();
        let upgradeable = pq_contract_address(&account, "", "unit:雪", true).unwrap();
        assert_eq!(
            account.as_str(),
            "riad10lswk62a82x8uce7tqmwttrfgmhrldqvjq4kwwklernurplmswlshv8rp8"
        );
        assert_eq!(
            contract.as_str(),
            "rct1yacgqyu8v8cllr0a8jer6g6x4967zaw7nq0cc8nhdgs8v229ekssht8k0x"
        );
        assert_eq!(
            child.as_str(),
            "rct1z0vv3avgut7zlt0uvr4vpyq06nxexstjlc993k7hsg0azqzmqf8sm8xd95"
        );
        assert_eq!(
            upgradeable.as_str(),
            "rct13kfw32fcy4wkwuqqcxeq7cklkwzzvmh586pc8n7u8jgpr20c6rlq4hapzt"
        );
        assert_eq!(
            Address::parse_pq_account(account.as_str()).unwrap(),
            account
        );
        assert!(Address::parse_pq_contract(account.as_str()).is_err());
        assert!(Address::parse_pq_account(contract.as_str()).is_err());
    }

    #[test]
    fn reserved_prefixes_classify_contract_addresses() {
        let account = Address::parse("0x7e5f4552091a69125d5dfcb7b8c2659029395bdf").unwrap();
        let contract = Address::parse("0xc000000000000000000000000000000000000001").unwrap();
        let internal = Address::parse("0xc100000000000000000000000000000000000001").unwrap();
        let token_system = Address::parse("0x0000000000000000000000000000000000001000").unwrap();
        let reward_system = Address::parse("0x0000000000000000000000000000000000001001").unwrap();
        let production_system =
            Address::parse("0x0000000000000000000000000000000000001002").unwrap();

        assert_eq!(account.kind(), AddressKind::Account);
        assert!(!account.is_contract());
        assert_eq!(contract.kind(), AddressKind::Contract);
        assert!(contract.is_contract());
        assert_eq!(internal.kind(), AddressKind::InternalContract);
        assert!(internal.is_contract());
        assert_eq!(token_system.kind(), AddressKind::SystemContract);
        assert!(token_system.is_contract());
        assert_eq!(reward_system.kind(), AddressKind::SystemContract);
        assert!(reward_system.is_contract());
        assert_eq!(production_system.kind(), AddressKind::SystemContract);
        assert!(production_system.is_contract());
    }
}
