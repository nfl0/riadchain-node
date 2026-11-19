use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyAndRecoverRequest {
    pub data: String,
    pub signature: String,
    pub claimed_address: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveredSigner {
    pub public_key: String,
    pub address: String,
}

pub fn verify_and_recover(request: &VerifyAndRecoverRequest) -> Option<RecoveredSigner> {
    let recovered = recover_signer(&request.data, &request.signature)?;
    if !recovered
        .address
        .eq_ignore_ascii_case(&request.claimed_address)
    {
        return None;
    }
    Some(recovered)
}

pub fn recover_address(data: &str, signature: &str) -> Option<String> {
    recover_signer(data, signature).map(|recovered| recovered.address)
}

fn recover_signer(data: &str, signature_value: &str) -> Option<RecoveredSigner> {
    let signature_hex = normalize_hex(signature_value)?;
    if signature_hex.len() != 130 {
        return None;
    }
    let signature_bytes = decode_hex(&signature_hex[..128])?;
    let signature = Signature::from_slice(&signature_bytes).ok()?;
    if signature.normalize_s() != signature {
        return None;
    }
    let recovery_byte = u8::from_str_radix(&signature_hex[128..], 16).ok()?;
    let recovery_id = RecoveryId::try_from(recovery_byte).ok()?;
    let message_hash = keccak256(data.as_bytes());
    let verifying_key =
        VerifyingKey::recover_from_prehash(&message_hash, &signature, recovery_id).ok()?;
    let public_key = verifying_key.to_sec1_point(false);
    let public_key_bytes = public_key.as_bytes();
    if public_key_bytes.len() != 65 || public_key_bytes[0] != 0x04 {
        return None;
    }
    let address_hash = keccak256(&public_key_bytes[1..]);
    let address = format!("0x{}", encode_hex(&address_hash[12..]));
    Some(RecoveredSigner {
        public_key: encode_hex(public_key_bytes),
        address,
    })
}

fn normalize_hex(value: &str) -> Option<String> {
    let value = value
        .strip_prefix("0x")
        .unwrap_or(value)
        .to_ascii_lowercase();
    value
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit())
        .then_some(value)
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return None;
    }
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).ok())
        .collect()
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut output);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &str = "riadchain-consensus-compatibility-vector-v1";
    const ADDRESS: &str = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a";
    const SIGNATURE: &str = "65e33db8a2ac525f1db1eda9720110293139e416241f56828c213c16388c519f30c4cdc57929c0b8d5f17dd437fbe5a85eac83aa798370732e32bc448f77577900";
    const HIGH_S_SIGNATURE: &str = "65e33db8a2ac525f1db1eda9720110293139e416241f56828c213c16388c519fcf3b323a86d63f472a0e822bc8041a565c02593c35c52fc8919fa24840bee9c801";

    #[test]
    fn recovery_preserves_the_public_signature_vector_and_rejects_high_s() {
        assert_eq!(
            recover_address(MESSAGE, SIGNATURE).as_deref(),
            Some(ADDRESS)
        );
        assert!(recover_address(MESSAGE, HIGH_S_SIGNATURE).is_none());
        assert!(recover_address(MESSAGE, "invalid").is_none());
        assert!(recover_address(MESSAGE, &"0".repeat(130)).is_none());
    }

    #[test]
    fn verification_binds_the_message_and_claimed_address() {
        let request = |data: &str, claimed_address: &str| VerifyAndRecoverRequest {
            data: data.into(),
            signature: SIGNATURE.into(),
            claimed_address: claimed_address.into(),
        };
        assert!(verify_and_recover(&request(MESSAGE, ADDRESS)).is_some());
        assert!(verify_and_recover(&request("changed message", ADDRESS)).is_none());
        assert!(verify_and_recover(&request(MESSAGE, &format!("0x{}", "0".repeat(40)))).is_none());
    }
}
