r"""Test-only ML-KEM-768 interoperability between pqcrypto and RustCrypto.

Run from the ACP Python virtual environment:
    python .\crypto-interop\python\run_interop.py

The Rust private seed is passed only through local subprocess stdin/stdout during
this test. This is not a production key-storage or secret-erasure design.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

from pqcrypto.kem.ml_kem_768 import decaps, encaps, keygen

ROOT = Path(__file__).resolve().parents[2]
RUST_MANIFEST = ROOT / "crypto-interop" / "rust" / "Cargo.toml"


def rust_call(request: dict[str, str]) -> dict[str, str | int]:
    completed = subprocess.run(
        [
            "cargo",
            "run",
            "--quiet",
            "--manifest-path",
            str(RUST_MANIFEST),
        ],
        input=json.dumps(request),
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "Rust ML-KEM harness failed.\n"
            f"stdout:\n{completed.stdout}\n"
            f"stderr:\n{completed.stderr}"
        )
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"Rust harness returned invalid JSON: {completed.stdout!r}\n"
            f"stderr:\n{completed.stderr}"
        ) from error


def fingerprint(secret: bytes) -> str:
    return hashlib.sha256(secret).hexdigest()


def main() -> None:
    # Direction 1: Rust generates the recipient keypair; Python encapsulates.
    rust_keys = rust_call({"op": "keygen"})
    rust_public_key = bytes.fromhex(str(rust_keys["public_key"]))
    rust_seed = str(rust_keys["seed"])

    ciphertext_for_rust, python_shared_1 = encaps(rust_public_key)
    rust_decapsulation = rust_call(
        {
            "op": "decapsulate",
            "seed": rust_seed,
            "ciphertext": ciphertext_for_rust.hex(),
        }
    )
    assert fingerprint(python_shared_1) == rust_decapsulation["shared_secret_sha256"], (
        "Python encapsulation -> Rust decapsulation failed"
    )

    # Direction 2: Python generates the recipient keypair; Rust encapsulates.
    python_public_key, python_secret_key = keygen()
    rust_encapsulation = rust_call(
        {"op": "encapsulate", "public_key": python_public_key.hex()}
    )
    ciphertext_for_python = bytes.fromhex(str(rust_encapsulation["ciphertext"]))
    python_shared_2 = decaps(python_secret_key, ciphertext_for_python)
    assert fingerprint(python_shared_2) == rust_encapsulation["shared_secret_sha256"], (
        "Rust encapsulation -> Python decapsulation failed"
    )

    assert len(rust_public_key) == 1184
    assert len(ciphertext_for_rust) == 1088
    assert len(python_public_key) == 1184
    assert len(ciphertext_for_python) == 1088
    assert len(python_shared_1) == 32
    assert len(python_shared_2) == 32

    print("ML-KEM-768 cross-language interoperability: PASSED")
    print("  Rust keypair -> Python encapsulate -> Rust decapsulate: PASSED")
    print("  Python keypair -> Rust encapsulate -> Python decapsulate: PASSED")
    print("  Public key: 1184 bytes")
    print("  Ciphertext: 1088 bytes")
    print("  Shared secret: 32 bytes")


if __name__ == "__main__":
    main()
