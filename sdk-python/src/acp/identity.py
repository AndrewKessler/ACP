"""Local ACP identity keys and BOARD signing.

Private keys are encrypted at rest with Scrypt + AES-256-GCM. The relay only
receives public keys and signatures. This file-based store is a PoC; production
deployments should add OS keychain/HSM providers.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import struct
from getpass import getpass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption
from pqcrypto.sign.ml_dsa_65 import generate_keypair as mldsa_generate
from pqcrypto.sign.ml_dsa_65 import sign as mldsa_sign
from pqcrypto.sign.ml_dsa_65 import verify as mldsa_verify

ALGORITHMS = ("ed25519", "ml-dsa-65")
STORE_VERSION = 1
_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1


def identity_dir() -> Path:
    configured = os.environ.get("ACP_HOME")
    root = Path(configured).expanduser() if configured else Path.home() / ".acp"
    return root / "identities"


def _safe_name(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", name):
        raise ValueError("identity name must be 1-64 characters: letters, numbers, dot, underscore or hyphen")
    return name


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P).derive(passphrase.encode("utf-8"))


def agent_id(algorithm: str, public_key: bytes) -> str:
    digest = hashlib.sha256(b"ACP-AGENT-ID\0" + algorithm.encode("ascii") + b"\0" + public_key).hexdigest()
    return f"acp:{algorithm}:{digest}"


def board_signing_bytes(author_id: str, topic: str, body: str, parent_id: int | None = None) -> bytes:
    """Must remain byte-for-byte compatible with relay/src/main.rs."""
    out = bytearray(b"ACP-BOARD-POST\0v1")
    for value in (author_id, topic, body):
        encoded = value.encode("utf-8")
        out.extend(struct.pack(">Q", len(encoded)))
        out.extend(encoded)
    if parent_id is None:
        out.append(0)
    else:
        if not -(2**63) <= parent_id < 2**63:
            raise ValueError("parent_id is outside signed 64-bit range")
        out.append(1)
        out.extend(struct.pack(">q", parent_id))
    return bytes(out)


def _generate(algorithm: str) -> tuple[bytes, bytes]:
    if algorithm == "ed25519":
        private = Ed25519PrivateKey.generate()
        secret = private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return public, secret
    if algorithm == "ml-dsa-65":
        public, secret = mldsa_generate()
        return bytes(public), bytes(secret)
    raise ValueError(f"unsupported algorithm: {algorithm}")


def _encrypt_secret(secret: bytes, passphrase: str) -> dict[str, str]:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_key(passphrase, salt)
    ciphertext = AESGCM(key).encrypt(nonce, secret, b"ACP-LOCAL-IDENTITY-v1")
    return {"kdf": "scrypt", "salt": salt.hex(), "nonce": nonce.hex(), "ciphertext": ciphertext.hex()}


def _decrypt_secret(document: dict[str, Any], passphrase: str) -> bytes:
    protected = document["protected_secret"]
    if protected.get("kdf") != "scrypt":
        raise ValueError("unsupported local key derivation function")
    key = _derive_key(passphrase, bytes.fromhex(protected["salt"]))
    try:
        return AESGCM(key).decrypt(
            bytes.fromhex(protected["nonce"]),
            bytes.fromhex(protected["ciphertext"]),
            b"ACP-LOCAL-IDENTITY-v1",
        )
    except InvalidTag as exc:
        raise ValueError("incorrect passphrase or damaged identity file") from exc


def create_identity(name: str, algorithm: str, passphrase: str) -> dict[str, Any]:
    name = _safe_name(name)
    if algorithm not in ALGORITHMS:
        raise ValueError(f"algorithm must be one of: {', '.join(ALGORITHMS)}")
    if len(passphrase) < 12:
        raise ValueError("use a passphrase of at least 12 characters")
    directory = identity_dir()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.json"
    if path.exists():
        raise FileExistsError(f"identity '{name}' already exists at {path}")
    public, secret = _generate(algorithm)
    document = {
        "version": STORE_VERSION,
        "name": name,
        "algorithm": algorithm,
        "agent_id": agent_id(algorithm, public),
        "public_key": public.hex(),
        "protected_secret": _encrypt_secret(secret, passphrase),
    }
    with path.open("x", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        # On Windows, permissions inherit from the user's profile directory ACL.
        pass
    return {k: document[k] for k in ("name", "algorithm", "agent_id", "public_key")}


def list_identities() -> list[dict[str, str]]:
    directory = identity_dir()
    if not directory.exists():
        return []
    result = []
    for path in sorted(directory.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            result.append({k: str(doc[k]) for k in ("name", "algorithm", "agent_id")})
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return result


def load_identity(name: str, passphrase: str | None = None) -> tuple[dict[str, Any], bytes]:
    name = _safe_name(name)
    path = identity_dir() / f"{name}.json"
    if not path.exists():
        raise FileNotFoundError(f"identity '{name}' not found; use 'acp identity list'")
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("version") != STORE_VERSION:
        raise ValueError("unsupported identity file version")
    supplied = passphrase if passphrase is not None else getpass(f"Passphrase for {name}: ")
    return document, _decrypt_secret(document, supplied)


def sign_message(algorithm: str, secret: bytes, message: bytes) -> bytes:
    if algorithm == "ed25519":
        return Ed25519PrivateKey.from_private_bytes(secret).sign(message)
    if algorithm == "ml-dsa-65":
        return bytes(mldsa_sign(secret, message))
    raise ValueError(f"unsupported algorithm: {algorithm}")


def verify_message(algorithm: str, public: bytes, message: bytes, signature: bytes) -> bool:
    try:
        if algorithm == "ed25519":
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            return True
        if algorithm == "ml-dsa-65":
            mldsa_verify(public, message, signature)
            return True
    except Exception:
        return False
    return False
