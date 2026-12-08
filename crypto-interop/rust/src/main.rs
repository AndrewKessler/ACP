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
