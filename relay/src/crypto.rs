//! Pluggable signature providers for ACP.
//!
//! Identity and protocol code depend on this interface, not a particular
//! signature algorithm. Private keys remain with the agent; the relay only
//! receives public keys and signatures.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};
use rand::rngs::OsRng;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct GeneratedKeypair {
    pub algorithm: &'static str,
    pub public_key: Vec<u8>,
    /// Export this only to the agent's secure local key store.
    pub secret_key: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Serialize)]
pub struct AlgorithmInfo {
    pub id: &'static str,
    pub kind: &'static str,
    pub post_quantum: bool,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
}

pub trait SignatureProvider: Send + Sync {
    fn info(&self) -> AlgorithmInfo;
    fn generate(&self) -> Result<GeneratedKeypair, String>;
    fn validate_public_key(&self, public_key: &[u8]) -> Result<(), String>;
    fn sign(&self, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, String>;
    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String>;
}

pub struct Ed25519Provider;
pub struct MlDsa65Provider;

impl SignatureProvider for Ed25519Provider {
    fn info(&self) -> AlgorithmInfo {
        AlgorithmInfo { id: "ed25519", kind: "signature", post_quantum: false,
            public_key_bytes: 32, signature_bytes: 64 }
    }

    fn generate(&self) -> Result<GeneratedKeypair, String> {
        let key = SigningKey::generate(&mut OsRng);
        Ok(GeneratedKeypair {
            algorithm: "ed25519",
            public_key: key.verifying_key().to_bytes().to_vec(),
            secret_key: Zeroizing::new(key.to_bytes().to_vec()),
        })
    }

    fn validate_public_key(&self, public_key: &[u8]) -> Result<(), String> {
        let bytes: [u8; 32] = public_key.try_into().map_err(|_| "Ed25519 public key must be 32 bytes")?;
        VerifyingKey::from_bytes(&bytes).map(|_| ()).map_err(|e| e.to_string())
    }

    fn sign(&self, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
        let bytes: [u8; 32] = secret_key.try_into().map_err(|_| "Ed25519 secret key must be 32 bytes")?;
        Ok(SigningKey::from_bytes(&bytes).sign(message).to_bytes().to_vec())
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
        let pk_bytes: [u8; 32] = public_key.try_into().map_err(|_| "Ed25519 public key must be 32 bytes")?;
        let sig_bytes: [u8; 64] = signature.try_into().map_err(|_| "Ed25519 signature must be 64 bytes")?;
        let key = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| e.to_string())?;
        key.verify(message, &Signature::from_bytes(&sig_bytes)).map_err(|e| e.to_string())
    }
}

impl SignatureProvider for MlDsa65Provider {
    fn info(&self) -> AlgorithmInfo {
        AlgorithmInfo { id: "ml-dsa-65", kind: "signature", post_quantum: true,
            public_key_bytes: mldsa65::public_key_bytes(),
            signature_bytes: mldsa65::signature_bytes() }
    }

    fn generate(&self) -> Result<GeneratedKeypair, String> {
        let (pk, sk) = mldsa65::keypair();
        Ok(GeneratedKeypair {
            algorithm: "ml-dsa-65",
            public_key: pk.as_bytes().to_vec(),
            secret_key: Zeroizing::new(sk.as_bytes().to_vec()),
        })
    }

    fn validate_public_key(&self, public_key: &[u8]) -> Result<(), String> {
        mldsa65::PublicKey::from_bytes(public_key).map(|_| ()).map_err(|e| e.to_string())
    }

    fn sign(&self, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
        let sk = mldsa65::SecretKey::from_bytes(secret_key).map_err(|e| e.to_string())?;
        Ok(mldsa65::detached_sign(message, &sk).as_bytes().to_vec())
    }

    fn verify(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), String> {
        let pk = mldsa65::PublicKey::from_bytes(public_key).map_err(|e| e.to_string())?;
        let sig = mldsa65::DetachedSignature::from_bytes(signature).map_err(|e| e.to_string())?;
        mldsa65::verify_detached_signature(&sig, message, &pk).map_err(|e| e.to_string())
    }
}

/// Stable, algorithm-separated identifier derived from the public key.
pub fn agent_id(algorithm: &str, public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"ACP-AGENT-ID\0");
    h.update(algorithm.as_bytes());
    h.update([0]);
    h.update(public_key);
    format!("acp:{}:{}", algorithm, hex::encode(h.finalize()))
}

pub fn providers() -> Vec<Box<dyn SignatureProvider>> {
    vec![Box::new(Ed25519Provider), Box::new(MlDsa65Provider)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(provider: &dyn SignatureProvider) {
        let kp = provider.generate().expect("key generation");
        let msg = b"ACP signature provider interoperability test";
        let sig = provider.sign(&kp.secret_key, msg).expect("sign");
        provider.verify(&kp.public_key, msg, &sig).expect("verify");
        assert!(provider.verify(&kp.public_key, b"tampered", &sig).is_err());
        assert!(agent_id(kp.algorithm, &kp.public_key).starts_with("acp:"));
    }

    #[test]
    fn ed25519_sign_verify() { round_trip(&Ed25519Provider); }

    #[test]
    fn ml_dsa_65_sign_verify() { round_trip(&MlDsa65Provider); }
}
