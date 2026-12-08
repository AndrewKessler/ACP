use ml_kem::{
    kem::{Decapsulate, Encapsulate, FromSeed, Kem},
    EncapsulationKey768, KeyExport, MlKem768, Seed, TryKeyInit,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Read};

fn required_hex<'a>(request: &'a Value, field: &str) -> Result<Vec<u8>, String> {
    let value = request
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field: {field}"))?;
    hex::decode(value).map_err(|_| format!("{field} must be hexadecimal"))
}

fn shared_secret_fingerprint(secret: &[u8]) -> String {
    hex::encode(Sha256::digest(secret))
}

fn execute(request: &Value) -> Result<Value, String> {
    let operation = request
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string field: op".to_string())?;

    match operation {
        "keygen" => {
            let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
            // RustCrypto's canonical private-key export is the 64-byte FIPS 203 seed.
            let seed = decapsulation_key.to_bytes();
            let public_key = encapsulation_key.to_bytes();

            Ok(json!({
                "public_key": hex::encode(public_key.as_slice()),
                "seed": hex::encode(seed.as_slice()),
                "public_key_bytes": public_key.len(),
                "private_seed_bytes": seed.len()
            }))
        }
        "encapsulate" => {
            let public_key = required_hex(request, "public_key")?;
            let encapsulation_key = EncapsulationKey768::new_from_slice(&public_key)
                .map_err(|_| "invalid ML-KEM-768 public key".to_string())?;
            let (ciphertext, shared_secret) = encapsulation_key.encapsulate();

            Ok(json!({
                "ciphertext": hex::encode(ciphertext.as_slice()),
                "shared_secret_sha256": shared_secret_fingerprint(shared_secret.as_slice()),
                "ciphertext_bytes": ciphertext.len()
            }))
        }
        "decapsulate" => {
            let seed_bytes = required_hex(request, "seed")?;
            let seed = Seed::try_from(seed_bytes.as_slice())
                .map_err(|_| "ML-KEM-768 seed must be exactly 64 bytes".to_string())?;
            let ciphertext = required_hex(request, "ciphertext")?;
            let (decapsulation_key, _encapsulation_key) = MlKem768::from_seed(&seed);
            let shared_secret = decapsulation_key
                .decapsulate_slice(&ciphertext)
                .map_err(|_| "invalid ML-KEM-768 ciphertext length".to_string())?;

            Ok(json!({
                "shared_secret_sha256": shared_secret_fingerprint(shared_secret.as_slice()),
                "shared_secret_bytes": shared_secret.len()
            }))
        }
        _ => Err(format!("unsupported operation: {operation}")),
    }
}

fn main() {
    let mut input = String::new();
    if let Err(error) = io::stdin().read_to_string(&mut input) {
        eprintln!("failed to read request: {error}");
        std::process::exit(1);
    }

    let result = serde_json::from_str::<Value>(&input)
        .map_err(|error| format!("invalid JSON request: {error}"))
        .and_then(|request| execute(&request));

    match result {
        Ok(response) => println!("{response}"),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::kem::Decapsulate;

    #[test]
    fn nist_acvp_fips203_ml_kem_768_keygen_known_answer() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../vectors/ml-kem-768-keygen-acvp-fips203.json"
        ))
        .expect("valid checked-in ACVP vector");

        let mut seed_bytes = hex::decode(vector["d"].as_str().unwrap()).unwrap();
        seed_bytes.extend(hex::decode(vector["z"].as_str().unwrap()).unwrap());
        let seed = Seed::try_from(seed_bytes.as_slice()).expect("64-byte d || z seed");

        let (_decapsulation_key, encapsulation_key) = MlKem768::from_seed(&seed);
        let actual_public_key = hex::encode(encapsulation_key.to_bytes().as_slice());
        assert_eq!(
            actual_public_key,
            vector["ek"].as_str().unwrap().to_ascii_lowercase(),
            "ML-KEM-768 key generation must match the NIST ACVP FIPS 203 vector"
        );
    }

    #[test]
    fn rust_seed_serialization_reconstructs_same_keypair() {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let seed = decapsulation_key.to_bytes();
        assert_eq!(seed.len(), 64);

        let (restored_decapsulation_key, restored_encapsulation_key) =
            MlKem768::from_seed(&seed);

        assert_eq!(
            encapsulation_key.to_bytes(),
            restored_encapsulation_key.to_bytes()
        );

        let (ciphertext, original_secret) = encapsulation_key.encapsulate();
        let restored_secret = restored_decapsulation_key
            .decapsulate(&ciphertext)
            .expect("restored key must decapsulate");
        assert_eq!(original_secret, restored_secret);
    }

    #[test]
    fn malformed_ml_kem_inputs_fail_closed_on_length_errors() {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let public_key = encapsulation_key.to_bytes();
        assert!(EncapsulationKey768::new_from_slice(&public_key[..public_key.len() - 1]).is_err());

        let seed = decapsulation_key.to_bytes();
        assert!(Seed::try_from(&seed.as_slice()[..63]).is_err());

        let (ciphertext, _) = encapsulation_key.encapsulate();
        assert!(
            decapsulation_key
                .decapsulate_slice(&ciphertext.as_slice()[..ciphertext.len() - 1])
                .is_err()
        );
    }

    #[test]
    fn same_length_corrupted_ciphertext_uses_implicit_rejection() {
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let (ciphertext, original_secret) = encapsulation_key.encapsulate();

        let valid_secret = decapsulation_key
            .decapsulate(&ciphertext)
            .expect("valid ciphertext must decapsulate");
        assert_eq!(original_secret, valid_secret);

        let mut corrupted = ciphertext.as_slice().to_vec();
        corrupted[0] ^= 0x01;

        // FIPS 203 implicit rejection deliberately returns a secret for a
        // same-length invalid ciphertext. The caller must rely on AEAD
        // authentication to reject the resulting incorrect key.
        let rejected_secret = decapsulation_key
            .decapsulate_slice(&corrupted)
            .expect("same-length ciphertext follows implicit rejection");
        assert_ne!(original_secret, rejected_secret);
    }
}
