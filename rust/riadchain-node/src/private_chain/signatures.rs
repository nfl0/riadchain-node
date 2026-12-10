//! Raw FIPS 204 signing and verification for signed chain data.

#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant};

#[cfg(not(target_arch = "wasm32"))]
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_44, ML_DSA_44_SIGNING, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair,
    PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm, UnparsedPublicKey,
};
use thiserror::Error;

use crate::protocol::HARD_MAX_BLOCK_BYTES;

/// The two ML-DSA parameter sets under comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub enum Suite {
    /// FIPS 204 security category 2.
    MlDsa44,
    /// FIPS 204 security category 3.
    MlDsa65,
}

impl Suite {
    /// Stable suite identifier for commitments and wire encoding.
    pub const fn id(self) -> u8 {
        match self {
            Self::MlDsa44 => 44,
            Self::MlDsa65 => 65,
        }
    }

    /// Exact FIPS 204 raw public-key length in bytes.
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
        }
    }

    /// Exact FIPS 204 raw signature length in bytes.
    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
        }
    }

    /// Verify a caller-supplied, domain-separated message with pure ML-DSA.
    pub fn verify(
        self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureError> {
        if public_key.len() != self.public_key_len() {
            return Err(SignatureError::PublicKeyLength);
        }
        if signature.len() != self.signature_len() {
            return Err(SignatureError::SignatureLength);
        }
        check_message_length(message)?;
        #[cfg(not(target_arch = "wasm32"))]
        return UnparsedPublicKey::new(self.verification_algorithm(), public_key)
            .verify(message, signature)
            .map_err(|_| SignatureError::InvalidSignature);
        #[cfg(target_arch = "wasm32")]
        return verify_browser(self, public_key, message, signature);
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn signing_algorithm(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa44 => &ML_DSA_44_SIGNING,
            Self::MlDsa65 => &ML_DSA_65_SIGNING,
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn verification_algorithm(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::MlDsa44 => &ML_DSA_44,
            Self::MlDsa65 => &ML_DSA_65,
        }
    }
}

/// An in-memory signing key.
#[cfg(not(target_arch = "wasm32"))]
pub struct SigningKey {
    suite: Suite,
    key: PqdsaKeyPair,
}

#[cfg(not(target_arch = "wasm32"))]
impl SigningKey {
    /// Generate a fresh key with the provider's secure random generator.
    pub fn generate(suite: Suite) -> Result<Self, SignatureError> {
        let key = PqdsaKeyPair::generate(suite.signing_algorithm())
            .map_err(|_| SignatureError::KeyGeneration)?;
        Ok(Self { suite, key })
    }

    /// Derive a key from a 32-byte FIPS 204 seed supplied by its owner.
    pub fn from_seed(suite: Suite, seed: &[u8; 32]) -> Result<Self, SignatureError> {
        let key = PqdsaKeyPair::from_seed(suite.signing_algorithm(), seed)
            .map_err(|_| SignatureError::KeyGeneration)?;
        Ok(Self { suite, key })
    }

    /// Borrow the FIPS 204 raw public key.
    pub fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    /// Sign a caller-supplied, domain-separated message with pure ML-DSA.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError> {
        check_message_length(message)?;
        let mut signature = vec![0; self.suite.signature_len()];
        let written = self
            .key
            .sign(message, &mut signature)
            .map_err(|_| SignatureError::Signing)?;
        if written != signature.len() {
            return Err(SignatureError::SignatureLength);
        }
        Ok(signature)
    }
}

#[cfg(target_arch = "wasm32")]
fn verify_browser(
    suite: Suite,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
    if suite != Suite::MlDsa65 {
        return Err(SignatureError::InvalidSignature);
    }
    let raw_key = EncodedVerifyingKey::<MlDsa65>::try_from(public_key)
        .map_err(|_| SignatureError::PublicKeyLength)?;
    let signature =
        Signature::<MlDsa65>::try_from(signature).map_err(|_| SignatureError::InvalidSignature)?;
    VerifyingKey::<MlDsa65>::decode(&raw_key)
        .verify(message, &signature)
        .map_err(|_| SignatureError::InvalidSignature)
}

/// Disposable browser block signer derived from an explicit FIPS 204 seed.
#[cfg(target_arch = "wasm32")]
pub struct SigningKey {
    key: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    public_key: ml_dsa::EncodedVerifyingKey<ml_dsa::MlDsa65>,
}

#[cfg(target_arch = "wasm32")]
impl SigningKey {
    /// Construct the browser producer from its 32-byte ML-DSA-65 seed.
    pub fn from_seed(suite: Suite, seed: &[u8; 32]) -> Result<Self, SignatureError> {
        use ml_dsa::Keypair;
        if suite != Suite::MlDsa65 {
            return Err(SignatureError::KeyGeneration);
        }
        let key = ml_dsa::SigningKey::from_seed(&(*seed).into());
        let public_key = key.verifying_key().encode();
        Ok(Self { key, public_key })
    }

    /// Borrow the raw FIPS 204 public key.
    pub fn public_key(&self) -> &[u8] {
        self.public_key.as_slice()
    }

    /// Use FIPS 204 deterministic signing with empty context for demo blocks.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, SignatureError> {
        use ml_dsa::Signer;
        check_message_length(message)?;
        let signature = self
            .key
            .try_sign(message)
            .map_err(|_| SignatureError::Signing)?;
        Ok(signature.encode().to_vec())
    }
}

fn check_message_length(message: &[u8]) -> Result<(), SignatureError> {
    if message.len() as u64 > HARD_MAX_BLOCK_BYTES {
        return Err(SignatureError::MessageLength);
    }
    Ok(())
}

/// A signing, verification, or measurement error.
#[derive(Debug, Eq, Error, PartialEq)]
pub enum SignatureError {
    /// The raw public key length does not match the selected suite.
    #[error("unexpected ML-DSA public key length")]
    PublicKeyLength,
    /// The raw signature length does not match the selected suite.
    #[error("unexpected ML-DSA signature length")]
    SignatureLength,
    /// The input exceeds the node's hard block size limit.
    #[error("ML-DSA message exceeds the hard block size limit")]
    MessageLength,
    /// The provider could not generate or derive a signing key.
    #[error("ML-DSA key generation failed")]
    KeyGeneration,
    /// The provider could not sign the message.
    #[error("ML-DSA signing failed")]
    Signing,
    /// The public key or signature did not verify against the message.
    #[error("ML-DSA signature verification failed")]
    InvalidSignature,
    /// The sample count exceeds the benchmark's range.
    #[error("ML-DSA benchmark requires 1 to 10000 samples")]
    SampleCount,
    /// A deliberately modified signature verified successfully.
    #[error("ML-DSA benchmark accepted a corrupted signature")]
    AcceptedCorruption,
}

/// Elapsed totals across the reported sample count for one suite.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct Benchmark {
    /// Number of samples for each operation.
    pub samples: u32,
    /// Fresh key generation, including public-key extraction.
    pub key_generation: Duration,
    /// Pure ML-DSA signing including witness allocation.
    pub signing: Duration,
    /// Raw public-key parsing and successful signature verification.
    pub verification: Duration,
    /// Raw public-key parsing and rejection of a same-length modified signature.
    pub rejection: Duration,
}

/// Measure both normal verification and rejection on one thread.
#[cfg(not(target_arch = "wasm32"))]
pub fn benchmark(suite: Suite, samples: u32) -> Result<Benchmark, SignatureError> {
    if !(1..=10_000).contains(&samples) {
        return Err(SignatureError::SampleCount);
    }

    let mut result = Benchmark {
        samples,
        key_generation: Duration::ZERO,
        signing: Duration::ZERO,
        verification: Duration::ZERO,
        rejection: Duration::ZERO,
    };
    let message = b"riadchain:pq-prototype:signature-benchmark:v1";
    let warmup = SigningKey::generate(suite)?;
    suite.verify(warmup.public_key(), message, &warmup.sign(message)?)?;

    for _ in 0..samples {
        let start = Instant::now();
        let key = SigningKey::generate(suite)?;
        result.key_generation += start.elapsed();

        let start = Instant::now();
        let mut signature = key.sign(message)?;
        result.signing += start.elapsed();

        let start = Instant::now();
        suite.verify(key.public_key(), message, &signature)?;
        result.verification += start.elapsed();

        signature[0] ^= 1;
        let start = Instant::now();
        let rejected = suite.verify(key.public_key(), message, &signature);
        result.rejection += start.elapsed();
        match rejected {
            Err(SignatureError::InvalidSignature) => {}
            Err(error) => return Err(error),
            Ok(()) => return Err(SignatureError::AcceptedCorruption),
        }
    }
    Ok(result)
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha384};

    #[test]
    fn ml_dsa_key_derivation_matches_nist_acvp() {
        // NIST ACVP-Server gen-val/json-files/ML-DSA-keyGen-FIPS204/
        // internalProjection.json, test cases 1 (ML-DSA-44) and 26 (ML-DSA-65).
        // Commit the expected raw public key by its SHA-384 digest.
        for (suite, seed, expected_public_key_digest) in [
            (
                Suite::MlDsa44,
                "7194B13C95231010AFD2C909992BD2003BA6F437C3886BDBE3F6B867A14BA161",
                "0229891b46199f6c2dc529a662e1d3ee1f634559fe95874e4cff0822ee36a2db64e4968c3b8f0dafcabdee1b1b086dd7",
            ),
            (
                Suite::MlDsa65,
                "A991FD42B071D49C48AE3E75C647459E0DAAD1E1BA356A04801912D3294BCFF8",
                "847838941cd0c0f6c69a98f1feecdd95e0c8105600d6c8063a1a3b346379064f67884da7fc444b9344d35ee10a93d3fd",
            ),
        ] {
            let mut seed_bytes = [0; 32];
            hex::decode_to_slice(seed, &mut seed_bytes).unwrap();
            let key = SigningKey::from_seed(suite, &seed_bytes).unwrap();
            assert_eq!(
                hex::encode(Sha384::digest(key.public_key())),
                expected_public_key_digest,
            );
        }
    }

    #[test]
    fn ml_dsa_both_suites_require_exact_witness_and_original_message() {
        for (suite, public_len, signature_len) in
            [(Suite::MlDsa44, 1312, 2420), (Suite::MlDsa65, 1952, 3309)]
        {
            let key = SigningKey::from_seed(suite, &[7; 32]).unwrap();
            let other_key = SigningKey::from_seed(suite, &[9; 32]).unwrap();
            let message = b"riadchain:pq-prototype:test:v1";
            let mut signature = key.sign(message).unwrap();
            assert_eq!(key.public_key().len(), public_len);
            assert_eq!(signature.len(), signature_len);
            suite.verify(key.public_key(), message, &signature).unwrap();
            assert_eq!(
                suite.verify(other_key.public_key(), message, &signature),
                Err(SignatureError::InvalidSignature),
            );
            assert_eq!(
                suite.verify(key.public_key(), b"another message", &signature),
                Err(SignatureError::InvalidSignature),
            );
            assert_eq!(
                suite.verify(&key.public_key()[1..], message, &signature),
                Err(SignatureError::PublicKeyLength),
            );
            assert_eq!(
                suite.verify(key.public_key(), message, &signature[1..]),
                Err(SignatureError::SignatureLength),
            );
            signature[0] ^= 1;
            assert_eq!(
                suite.verify(key.public_key(), message, &signature),
                Err(SignatureError::InvalidSignature),
            );
        }
    }

    #[test]
    fn ml_dsa_rejects_a_witness_from_another_suite() {
        let key = SigningKey::from_seed(Suite::MlDsa44, &[7; 32]).unwrap();
        let message = b"riadchain:pq-prototype:test:v1";
        let signature = key.sign(message).unwrap();
        assert_eq!(
            Suite::MlDsa65.verify(key.public_key(), message, &signature),
            Err(SignatureError::PublicKeyLength),
        );
    }
}
