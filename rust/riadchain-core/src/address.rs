//! Canonical post-quantum addresses shared by consensus and Charlie.

use bech32::{primitives::decode::CheckedHrpstring, Bech32m, Hrp};
use sha2::{Digest, Sha384};

const ACCOUNT_HRP: Hrp = Hrp::parse_unchecked("riad");
const CONTRACT_HRP: Hrp = Hrp::parse_unchecked("rct");
pub const PQ_ADDRESS_PAYLOAD_BYTES: usize = 32;
pub const PQ_ACCOUNT_ADDRESS_LEN: usize = 63;
pub const PQ_CONTRACT_ADDRESS_LEN: usize = 62;

pub const PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS: &str =
    "rct1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqqq7ac04p";
pub const PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS: &str =
    "rct1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqqstushqj";
pub const PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS: &str =
    "rct1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqpq3qh478";
pub const PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS: &str =
    "rct1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzqpsypldt5";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PqAddressKind {
    Account,
    Contract,
}

impl PqAddressKind {
    fn hrp(self) -> Hrp {
        match self {
            Self::Account => ACCOUNT_HRP,
            Self::Contract => CONTRACT_HRP,
        }
    }
}

pub fn encode_pq_address(kind: PqAddressKind, payload: &[u8; PQ_ADDRESS_PAYLOAD_BYTES]) -> String {
    bech32::encode_lower::<Bech32m>(kind.hrp(), payload).expect("fixed address encoding length")
}

pub fn decode_pq_address(value: &str) -> Option<(PqAddressKind, [u8; PQ_ADDRESS_PAYLOAD_BYTES])> {
    let kind = if value.len() == PQ_ACCOUNT_ADDRESS_LEN && value.starts_with("riad1") {
        PqAddressKind::Account
    } else if value.len() == PQ_CONTRACT_ADDRESS_LEN && value.starts_with("rct1") {
        PqAddressKind::Contract
    } else {
        return None;
    };
    let checked = CheckedHrpstring::new::<Bech32m>(value).ok()?;
    let payload = checked.byte_iter().collect::<Vec<_>>().try_into().ok()?;
    // Round-trip enforces lowercase and zero conversion padding.
    (encode_pq_address(kind, &payload) == value).then_some((kind, payload))
}

pub fn pq_address_digest(domain: &[u8], parts: &[&[u8]]) -> [u8; PQ_ADDRESS_PAYLOAD_BYTES] {
    let mut hash = Sha384::new();
    for part in std::iter::once(domain).chain(parts.iter().copied()) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    hash.finalize()[..PQ_ADDRESS_PAYLOAD_BYTES]
        .try_into()
        .expect("fixed address digest length")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_payload_roundtrips_and_rejects_wrong_checksum_and_case() {
        let payload = [0_u8; PQ_ADDRESS_PAYLOAD_BYTES];
        let account = encode_pq_address(PqAddressKind::Account, &payload);
        assert_eq!(
            account,
            "riad1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqcgmvm5"
        );
        assert_eq!(
            decode_pq_address(&account),
            Some((PqAddressKind::Account, payload))
        );
        assert!(decode_pq_address(&account.to_uppercase()).is_none());
        assert!(decode_pq_address(&format!("{}q", &account[..account.len() - 1])).is_none());
        let legacy_checksum = bech32::encode::<bech32::Bech32>(ACCOUNT_HRP, &payload).unwrap();
        assert!(decode_pq_address(&legacy_checksum).is_none());
        for (index, address) in [
            PQ_TOKEN_SYSTEM_CONTRACT_ADDRESS,
            PQ_REWARD_VAULT_SYSTEM_CONTRACT_ADDRESS,
            PQ_PRODUCTION_SIGNER_SYSTEM_CONTRACT_ADDRESS,
            PQ_ACCOUNT_AUTH_SYSTEM_CONTRACT_ADDRESS,
        ]
        .into_iter()
        .enumerate()
        {
            let mut expected = payload;
            expected[30] = 0x10;
            expected[31] = index as u8;
            assert_eq!(
                decode_pq_address(address),
                Some((PqAddressKind::Contract, expected))
            );
        }
    }
}
