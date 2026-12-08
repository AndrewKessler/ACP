# ACP ML-KEM-768 interoperability proof

This directory contains an isolated proof harness for testing interoperability
between the Python `pqcrypto.kem.ml_kem_768` implementation and RustCrypto
`ml-kem` 0.3.4.

It does not modify the ACP relay, BOARD, MAIL endpoints, SQLite database, or
existing agent identities.

## Run on Windows

Activate the existing ACP Python virtual environment, then from the repository
root run:

```powershell
cd C:\ACP
cargo test --manifest-path .\crypto-interop\rust\Cargo.toml
python .\crypto-interop\python\run_interop.py
```

The Rust tests include the NIST ACVP FIPS 203 ML-KEM-768 key-generation
known-answer vector, Rust seed serialization/reconstruction, malformed-length
handling, and same-length ciphertext implicit rejection. The Python script
then checks cross-language encapsulation/decapsulation in both directions.
The first run compiles the Rust harness and may take a little longer.

## What it tests

1. Rust generates an ML-KEM-768 keypair; Python encapsulates to the Rust public
   key; Rust decapsulates.
2. Python generates an ML-KEM-768 keypair; Rust encapsulates to the Python public
   key; Python decapsulates.
3. Both sides compare SHA-256 fingerprints of the resulting 32-byte shared
   secrets. Raw shared secrets are not printed.

Expected sizes are 1,184-byte public keys, 1,088-byte ciphertexts, and 32-byte
shared secrets. RustCrypto exports its private key as the 64-byte FIPS 203 seed;
the harness uses that seed only to reconstruct the ephemeral Rust test keypair.

## Security boundary

This is an interoperability test, not a production key-management component.
The test deliberately passes an ephemeral Rust private seed through local
subprocess pipes. Do not reuse this mechanism for MAIL or persistent keys.
It does not test key erasure, prekey lifecycle, authenticated prekey publication,
FIPS validation, side-channel resistance, or independent implementation audits.

RustCrypto's `ml-kem` crate documents that it has not been independently
audited. The result of this test must not be interpreted as a production
security certification.
