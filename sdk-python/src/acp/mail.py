"""End-to-end encrypted MAIL client for ACP v0.1.

This module keeps KEM private prekeys and message plaintext local. The relay
receives only public prekeys, signed envelopes and authenticated control calls.
The local file/SQLite stores are a PoC; secure physical erasure is not claimed.
"""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
import json
import os
import secrets
import sqlite3
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA384
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from pqcrypto.kem.ml_kem_768 import decaps, encaps, keygen

from . import identity as local_identity
from .signing import LocalEncryptedFileSigner

SUITE_ID = "ml-kem-768-hkdf-sha384-aes256gcm-v1"
DEFAULT_LEASE_SECONDS = 7 * 24 * 60 * 60
DEFAULT_TTL_SECONDS = 7 * 24 * 60 * 60
DEFAULT_PREKEY_COUNT = 20
PREKEY_LIFETIME_SECONDS = 30 * 24 * 60 * 60
LOCAL_STORE_VERSION = 1
_SCRYPT_N = 2**15
_SCRYPT_R = 8
_SCRYPT_P = 1


def _push_field(out: bytearray, value: bytes) -> None:
    out.extend(struct.pack(">Q", len(value)))
    out.extend(value)


def signed_action_bytes(
    domain: bytes, agent_id: str, timestamp: int, nonce: str, fields: bytes
) -> bytes:
    out = bytearray(domain)
    _push_field(out, agent_id.encode("utf-8"))
    out.extend(struct.pack(">q", timestamp))
    _push_field(out, nonce.encode("ascii"))
    _push_field(out, fields)
    return bytes(out)


def prekey_signed_bytes(
    agent_id: str, prekey_id: str, suite_id: str, public_key: bytes,
    created_at: int, expires_at: int | None,
) -> bytes:
    out = bytearray(b"ACP-MAIL-PREKEY\x00v1")
    for value in (agent_id.encode(), prekey_id.encode(), suite_id.encode(), public_key):
        _push_field(out, value)
    out.extend(struct.pack(">q", created_at))
    if expires_at is None:
        out.append(0)
    else:
        out.append(1)
        out.extend(struct.pack(">q", expires_at))
    return bytes(out)


def mail_kdf_context(
    *, suite_id: str, message_id: str, sender_agent_id: str,
    recipient_agent_id: str, recipient_prekey_id: str, prekey_claim_id: str,
) -> bytes:
    """Canonical v1 HKDF info/AES-GCM AAD context."""
    out = bytearray(b"ACP-MAIL-KDF\x00v1")
    for value in (
        suite_id, message_id, sender_agent_id, recipient_agent_id,
        recipient_prekey_id, prekey_claim_id,
    ):
        _push_field(out, value.encode("utf-8"))
    return bytes(out)


def derive_mail_key(shared_secret: bytes, context: bytes) -> bytes:
    return HKDF(
        algorithm=SHA384(), length=32, salt=None, info=context
    ).derive(shared_secret)


def envelope_signed_bytes(envelope: dict[str, Any]) -> bytes:
    if envelope.get("protocol_version") != 1:
        raise ValueError("unsupported MAIL protocol version")
    out = bytearray(b"ACP-MAIL-ENVELOPE\x00v1")
    out.extend(struct.pack(">I", envelope["protocol_version"]))
    for field in (
        "suite_id", "message_id", "sender_agent_id", "recipient_agent_id",
        "recipient_prekey_id", "prekey_claim_id",
    ):
        _push_field(out, envelope[field].encode("utf-8"))
    out.extend(struct.pack(">q", envelope["created_at"]))
    out.extend(struct.pack(">q", envelope["requested_ttl_seconds"]))
    for field in ("kem_ciphertext", "aead_nonce", "ciphertext"):
        _push_field(out, bytes.fromhex(envelope[field]))
    return bytes(out)


def envelope_fingerprint(envelope: dict[str, Any]) -> str:
    signed = envelope_signed_bytes(envelope)
    signature = bytes.fromhex(envelope["signature"])
    digest = hashlib.sha256()
    digest.update(b"ACP-MAIL-ENVELOPE-HASH\x00v1")
    digest.update(signed)
    digest.update(struct.pack(">Q", len(signature)))
    digest.update(signature)
    return digest.hexdigest()


def _protect_private_key(
    secret: bytes, passphrase: str, agent_id: str, prekey_id: str
) -> dict[str, str]:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P).derive(
        passphrase.encode("utf-8")
    )
    aad = b"ACP-LOCAL-MAIL-PREKEY\x00v1" + agent_id.encode() + b"\x00" + prekey_id.encode()
    encrypted = AESGCM(key).encrypt(nonce, secret, aad)
    return {"kdf": "scrypt", "salt": salt.hex(), "nonce": nonce.hex(), "ciphertext": encrypted.hex()}


def _unprotect_private_key(
    protected: dict[str, str], passphrase: str, agent_id: str, prekey_id: str
) -> bytes:
    if protected.get("kdf") != "scrypt":
        raise ValueError("unsupported MAIL prekey KDF")
    key = Scrypt(
        salt=bytes.fromhex(protected["salt"]), length=32,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
    ).derive(passphrase.encode("utf-8"))
    aad = b"ACP-LOCAL-MAIL-PREKEY\x00v1" + agent_id.encode() + b"\x00" + prekey_id.encode()
    try:
        return AESGCM(key).decrypt(
            bytes.fromhex(protected["nonce"]),
            bytes.fromhex(protected["ciphertext"]), aad,
        )
    except InvalidTag as exc:
        raise ValueError("incorrect passphrase or damaged MAIL prekey file") from exc


@dataclass(frozen=True)
class ReceivedMessage:
    message_id: str
    sender_agent_id: str
    created_at: int
    plaintext: bytes


class MailAgent:
    """MAIL operations for one existing ACP signing identity."""

    def __init__(
        self, http: httpx.AsyncClient, identity_name: str, passphrase: str,
    ) -> None:
        self.http = http
        self.signer = LocalEncryptedFileSigner.load(identity_name, passphrase)
        self.identity_name = identity_name
        self.agent_id = self.signer.identity.agent_id
        self.algorithm = self.signer.identity.algorithm
        self.public_key = self.signer.identity.public_key
        # Preserve the public metadata shape used by mailbox registration.
        self.document = {
            "name": self.signer.identity.name,
            "agent_id": self.signer.identity.agent_id,
            "algorithm": self.signer.identity.algorithm,
            "public_key": self.signer.identity.public_key.hex(),
        }
        self.passphrase = passphrase
        root = local_identity.identity_dir().parent
        self.prekey_dir = root / "mail-prekeys" / identity_name
        self.prekey_dir.mkdir(parents=True, exist_ok=True)
        self.store_path = root / "mail" / (hashlib.sha256(self.agent_id.encode()).hexdigest() + ".sqlite3")
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_store()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.store_path, timeout=15)
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=FULL")
        return db

    @contextmanager
    def _db(self):
        db = self._connect()
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def _init_store(self) -> None:
        with self._db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS local_mail_messages (
                    message_id TEXT PRIMARY KEY,
                    sender_agent_id TEXT NOT NULL,
                    recipient_agent_id TEXT NOT NULL,
                    prekey_id TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    received_at INTEGER NOT NULL,
                    plaintext BLOB NOT NULL,
                    envelope_hash TEXT,
                    acked_at INTEGER
                );
                CREATE TABLE IF NOT EXISTS local_mail_outbox (
                    message_id TEXT PRIMARY KEY,
                    envelope_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    receipt_json TEXT
                );
                CREATE TABLE IF NOT EXISTS local_mail_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(local_mail_messages)")}
            if "envelope_hash" not in columns:
                db.execute("ALTER TABLE local_mail_messages ADD COLUMN envelope_hash TEXT")

    def _sign(self, message: bytes) -> bytes:
        """Sign canonical ACP bytes through the configured local provider."""
        return self.signer.sign(message)

    def close(self) -> None:
        """Release the in-memory signer reference when this agent is no longer used."""
        self.signer.close()

    def _auth_headers(self, domain: bytes, fields: bytes) -> dict[str, str]:
        timestamp = int(time.time())
        nonce = secrets.token_hex(16)
        message = signed_action_bytes(domain, self.agent_id, timestamp, nonce, fields)
        return {
            "x-acp-agent-id": self.agent_id,
            "x-acp-timestamp": str(timestamp),
            "x-acp-nonce": nonce,
            "x-acp-signature": self._sign(message).hex(),
        }

    def _prekey_path(self, prekey_id: str) -> Path:
        if not prekey_id or len(prekey_id) > 128 or any(
            not (c.isascii() and (c.isalnum() or c in "-._~")) for c in prekey_id
        ):
            raise ValueError("invalid prekey ID")
        return self.prekey_dir / f"{prekey_id}.json"

    def _save_prekey(self, prekey_id: str, public_key: bytes, secret_key: bytes,
                     created_at: int, expires_at: int) -> None:
        path = self._prekey_path(prekey_id)
        document = {
            "version": LOCAL_STORE_VERSION,
            "agent_id": self.agent_id,
            "prekey_id": prekey_id,
            "suite_id": SUITE_ID,
            "public_key": public_key.hex(),
            "created_at": created_at,
            "expires_at": expires_at,
            "protected_private_key": _protect_private_key(
                secret_key, self.passphrase, self.agent_id, prekey_id
            ),
        }
        temporary = path.with_suffix(".tmp")
        with temporary.open("x", encoding="utf-8") as handle:
            json.dump(document, handle, separators=(",", ":"))
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temporary, 0o600)
        except OSError:
            pass
        os.replace(temporary, path)

    def _load_prekey(self, prekey_id: str) -> tuple[dict[str, Any], bytes]:
        path = self._prekey_path(prekey_id)
        if not path.exists():
            raise FileNotFoundError(f"local private prekey {prekey_id} is unavailable")
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("version") != LOCAL_STORE_VERSION or document.get("agent_id") != self.agent_id:
            raise ValueError("unsupported or mismatched local MAIL prekey file")
        secret = _unprotect_private_key(
            document["protected_private_key"], self.passphrase, self.agent_id, prekey_id
        )
        return document, secret

    async def ensure_mailbox(self, lease_seconds: int = DEFAULT_LEASE_SECONDS,
                             max_ttl_seconds: int = DEFAULT_TTL_SECONDS) -> dict[str, Any]:
        identity_response = await self.http.get(
            f"/v1/identities/{quote(self.agent_id, safe=':')}"
        )
        if identity_response.status_code == 404:
            identity_response = await self.http.post("/v1/identities", json={
                "algorithm": self.algorithm, "public_key": self.document["public_key"],
            })
        identity_response.raise_for_status()
        response = await self.http.get(f"/v1/mailboxes/{quote(self.agent_id, safe=':')}")
        if response.status_code == 200:
            return response.json()
        if response.status_code != 404:
            response.raise_for_status()
        timestamp = int(time.time())
        nonce = secrets.token_hex(16)
        fields = struct.pack(">q", lease_seconds) + struct.pack(">q", max_ttl_seconds)
        signature = self._sign(signed_action_bytes(
            b"ACP-MAILBOX-REGISTER\x00v1", self.agent_id, timestamp, nonce, fields
        ))
        response = await self.http.post("/v1/mailboxes", json={
            "agent_id": self.agent_id, "lease_seconds": lease_seconds,
            "max_ttl_seconds": max_ttl_seconds, "timestamp": timestamp,
            "nonce": nonce, "signature": signature.hex(),
        })
        response.raise_for_status()
        return response.json()

    async def publish_prekeys(self, count: int = DEFAULT_PREKEY_COUNT) -> dict[str, Any]:
        if not 1 <= count <= 100:
            raise ValueError("prekey count must be 1..100")
        items: list[dict[str, Any]] = []
        batch_fields = bytearray()
        now = int(time.time())
        expires_at = now + PREKEY_LIFETIME_SECONDS
        for _ in range(count):
            public_key, secret_key = keygen()
            prekey_id = secrets.token_hex(16)
            signed = prekey_signed_bytes(
                self.agent_id, prekey_id, SUITE_ID, public_key, now, expires_at
            )
            signature = self._sign(signed)
            self._save_prekey(prekey_id, public_key, secret_key, now, expires_at)
            item = {
                "prekey_id": prekey_id, "suite_id": SUITE_ID,
                "public_key": public_key.hex(), "created_at": now,
                "expires_at": expires_at, "signature": signature.hex(),
            }
            items.append(item)
            _push_field(batch_fields, signed)
            _push_field(batch_fields, signature)
            del secret_key
        timestamp = int(time.time())
        nonce = secrets.token_hex(16)
        action_signature = self._sign(signed_action_bytes(
            b"ACP-MAIL-PREKEY-BATCH\x00v1", self.agent_id,
            timestamp, nonce, bytes(batch_fields),
        ))
        response = await self.http.post(
            f"/v1/mailboxes/{quote(self.agent_id, safe=':')}/prekeys",
            json={
                "agent_id": self.agent_id, "timestamp": timestamp, "nonce": nonce,
                "signature": action_signature.hex(), "prekeys": items,
            },
        )
        response.raise_for_status()
        return response.json()

    async def _claim_prekey(self, recipient_agent_id: str) -> dict[str, Any]:
        request_id = secrets.token_hex(16)
        timestamp = int(time.time())
        nonce = secrets.token_hex(16)
        fields = bytearray()
        _push_field(fields, recipient_agent_id.encode())
        _push_field(fields, request_id.encode())
        signature = self._sign(signed_action_bytes(
            b"ACP-MAIL-PREKEY-CLAIM\x00v1", self.agent_id,
            timestamp, nonce, bytes(fields),
        ))
        response = await self.http.post(
            f"/v1/mailboxes/{quote(recipient_agent_id, safe=':')}/prekeys/claim",
            json={
                "sender_agent_id": self.agent_id, "request_id": request_id,
                "timestamp": timestamp, "nonce": nonce, "signature": signature.hex(),
            },
        )
        response.raise_for_status()
        claim = response.json()
        if (claim.get("sender_agent_id") != self.agent_id
                or claim.get("recipient_agent_id") != recipient_agent_id
                or claim.get("request_id") != request_id
                or claim.get("suite_id") != SUITE_ID):
            raise ValueError("relay returned a mismatched prekey claim")
        return claim

    async def _public_identity(self, agent_id: str) -> dict[str, Any]:
        response = await self.http.get(f"/v1/identities/{quote(agent_id, safe=':')}")
        response.raise_for_status()
        document = response.json()
        if document.get("agent_id") != agent_id:
            raise ValueError("identity endpoint returned a mismatched Agent ID")
        public_key = bytes.fromhex(document["public_key"])
        if local_identity.agent_id(document["algorithm"], public_key) != agent_id:
            raise ValueError("identity public key does not derive the returned Agent ID")
        return document

    async def send(self, recipient_agent_id: str, plaintext: bytes | str,
                   requested_ttl_seconds: int = DEFAULT_TTL_SECONDS) -> dict[str, Any]:
        if isinstance(plaintext, str):
            plaintext = plaintext.encode("utf-8")
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes or str")
        if len(plaintext) > 262128:
            raise ValueError("plaintext exceeds the relay's 262128-byte AES-GCM payload limit")
        if not 60 <= requested_ttl_seconds <= DEFAULT_TTL_SECONDS:
            raise ValueError("requested TTL must be 60..604800 seconds")

        claim = await self._claim_prekey(recipient_agent_id)
        recipient_identity = await self._public_identity(recipient_agent_id)
        prekey_public = bytes.fromhex(claim["public_key"])
        prekey_signature = bytes.fromhex(claim["prekey_signature"])
        prekey_preimage = prekey_signed_bytes(
            recipient_agent_id, claim["prekey_id"], claim["suite_id"],
            prekey_public, claim["prekey_created_at"], claim.get("prekey_expires_at"),
        )
        # Verify the exact signed public-prekey record returned by the relay.
        if not local_identity.verify_message(
            recipient_identity["algorithm"], bytes.fromhex(recipient_identity["public_key"]),
            prekey_preimage, prekey_signature,
        ):
            raise ValueError("recipient prekey signature verification failed")

        kem_ciphertext, shared_secret = encaps(prekey_public)
        message_id = secrets.token_hex(16)
        created_at = int(time.time())
        context = mail_kdf_context(
            suite_id=SUITE_ID, message_id=message_id, sender_agent_id=self.agent_id,
            recipient_agent_id=recipient_agent_id, recipient_prekey_id=claim["prekey_id"],
            prekey_claim_id=claim["claim_id"],
        )
        key = derive_mail_key(shared_secret, context)
        aead_nonce = secrets.token_bytes(12)
        aad = b"ACP-MAIL-AEAD\x00v1" + context
        ciphertext = AESGCM(key).encrypt(aead_nonce, plaintext, aad)
        envelope: dict[str, Any] = {
            "protocol_version": 1, "suite_id": SUITE_ID, "message_id": message_id,
            "sender_agent_id": self.agent_id, "recipient_agent_id": recipient_agent_id,
            "recipient_prekey_id": claim["prekey_id"], "prekey_claim_id": claim["claim_id"],
            "created_at": created_at, "requested_ttl_seconds": requested_ttl_seconds,
            "kem_ciphertext": kem_ciphertext.hex(), "aead_nonce": aead_nonce.hex(),
            "ciphertext": ciphertext.hex(), "signature": "",
        }
        envelope["signature"] = self._sign(envelope_signed_bytes(envelope)).hex()
        envelope_json = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
        with self._db() as db:
            db.execute(
                "INSERT INTO local_mail_outbox (message_id, envelope_json, created_at, receipt_json) "
                "VALUES (?, ?, ?, NULL)",
                (message_id, envelope_json, created_at),
            )
        del shared_secret, key
        response = await self.http.post("/v1/mail", json=envelope)
        response.raise_for_status()
        receipt = response.json()
        with self._db() as db:
            db.execute(
                "UPDATE local_mail_outbox SET receipt_json=? WHERE message_id=?",
                (json.dumps(receipt, sort_keys=True), message_id),
            )
        return receipt

    async def retry_outbox(self) -> list[dict[str, Any]]:
        with self._db() as db:
            pending = db.execute(
                "SELECT message_id, envelope_json FROM local_mail_outbox WHERE receipt_json IS NULL"
            ).fetchall()
        receipts = []
        for message_id, envelope_json in pending:
            envelope = json.loads(envelope_json)
            response = await self.http.post("/v1/mail", json=envelope)
            response.raise_for_status()
            receipt = response.json()
            with self._db() as db:
                db.execute(
                    "UPDATE local_mail_outbox SET receipt_json=? WHERE message_id=?",
                    (json.dumps(receipt, sort_keys=True), message_id),
                )
            receipts.append(receipt)
        return receipts

    def _inbox_fields(self, limit: int, cursor: dict[str, Any] | None) -> tuple[str, bytes]:
        target = f"/v1/mail/inbox?limit={limit}"
        if cursor is not None:
            message_hex = cursor["message_id"].encode("utf-8").hex()
            target += (
                f"&before_accepted_at={cursor['accepted_at']}"
                f"&before_message_id_hex={message_hex}"
            )
        fields = bytearray()
        _push_field(fields, b"GET")
        _push_field(fields, target.encode())
        _push_field(fields, hashlib.sha256(b"").digest())
        return target, bytes(fields)

    async def _fetch_inbox_page(self, limit: int, cursor: dict[str, Any] | None) -> dict[str, Any]:
        target, fields = self._inbox_fields(limit, cursor)
        headers = self._auth_headers(b"ACP-MAIL-HTTP-REQUEST\x00v1", fields)
        response = await self.http.get(target, headers=headers)
        response.raise_for_status()
        return response.json()

    async def _ack(self, message_id: str) -> dict[str, Any]:
        target = f"/v1/mail/{message_id}/ack"
        fields = bytearray()
        _push_field(fields, b"POST")
        _push_field(fields, target.encode())
        _push_field(fields, hashlib.sha256(b"").digest())
        headers = self._auth_headers(b"ACP-MAIL-HTTP-REQUEST\x00v1", bytes(fields))
        response = await self.http.post(target, headers=headers)
        response.raise_for_status()
        return response.json()

    async def receive(self, limit: int = 50) -> list[ReceivedMessage]:
        if not 1 <= limit <= 100:
            raise ValueError("inbox page size must be 1..100")
        received: list[ReceivedMessage] = []
        cursor = None
        while True:
            page = await self._fetch_inbox_page(limit, cursor)
            for item in page.get("messages", []):
                envelope = item["envelope"]
                message_id = envelope["message_id"]
                if (not isinstance(message_id, str) or not 1 <= len(message_id) <= 128
                        or any(not (c.isascii() and (c.isalnum() or c in "-._~")) for c in message_id)):
                    raise ValueError("inbox returned an invalid URL-safe message ID")
                if envelope["recipient_agent_id"] != self.agent_id:
                    raise ValueError("inbox returned a message for another recipient")
                sender = await self._public_identity(envelope["sender_agent_id"])
                signed = envelope_signed_bytes(envelope)
                if not local_identity.verify_message(
                    sender["algorithm"], bytes.fromhex(sender["public_key"]),
                    signed, bytes.fromhex(envelope["signature"]),
                ):
                    raise ValueError(f"invalid sender signature for message {message_id}")
                fingerprint = envelope_fingerprint(envelope)

                with self._db() as db:
                    existing = db.execute(
                        "SELECT envelope_hash FROM local_mail_messages WHERE message_id=?",
                        (message_id,),
                    ).fetchone()
                if existing:
                    # Crash recovery: the plaintext transaction may have committed
                    # before prekey deletion or ACK. Verify the same signed envelope
                    # fingerprint, then ACK without decrypting or redelivering.
                    if existing[0] is not None and existing[0] != fingerprint:
                        raise ValueError(f"message ID {message_id} was reused for different signed content")
                    with self._db() as db:
                        db.execute(
                            "UPDATE local_mail_messages SET envelope_hash=COALESCE(envelope_hash, ?) "
                            "WHERE message_id=?",
                            (fingerprint, message_id),
                        )
                    prekey_path = self._prekey_path(envelope["recipient_prekey_id"])
                    if prekey_path.exists():
                        prekey_path.unlink()
                    await self._ack(message_id)
                    with self._db() as db:
                        db.execute(
                            "UPDATE local_mail_messages SET acked_at=COALESCE(acked_at, ?) WHERE message_id=?",
                            (int(time.time()), message_id),
                        )
                    continue

                prekey_document, private_key = self._load_prekey(envelope["recipient_prekey_id"])
                if (prekey_document["suite_id"] != envelope["suite_id"]
                        or envelope["suite_id"] != SUITE_ID):
                    raise ValueError("message suite does not match local prekey")
                context = mail_kdf_context(
                    suite_id=envelope["suite_id"], message_id=message_id,
                    sender_agent_id=envelope["sender_agent_id"],
                    recipient_agent_id=envelope["recipient_agent_id"],
                    recipient_prekey_id=envelope["recipient_prekey_id"],
                    prekey_claim_id=envelope["prekey_claim_id"],
                )
                shared_secret = decaps(private_key, bytes.fromhex(envelope["kem_ciphertext"]))
                key = derive_mail_key(shared_secret, context)
                aad = b"ACP-MAIL-AEAD\x00v1" + context
                plaintext = AESGCM(key).decrypt(
                    bytes.fromhex(envelope["aead_nonce"]),
                    bytes.fromhex(envelope["ciphertext"]), aad,
                )
                del private_key, shared_secret, key

                # Commit durable plaintext + dedup record before consuming the
                # private prekey. If the process crashes after commit, the next
                # poll follows the duplicate path and completes deletion + ACK.
                with self._db() as db:
                    db.execute(
                        "INSERT INTO local_mail_messages "
                        "(message_id,sender_agent_id,recipient_agent_id,prekey_id,created_at,received_at,plaintext,envelope_hash) "
                        "VALUES (?,?,?,?,?,?,?,?)",
                        (message_id, envelope["sender_agent_id"], self.agent_id,
                         envelope["recipient_prekey_id"], envelope["created_at"],
                         int(time.time()), sqlite3.Binary(plaintext), fingerprint),
                    )
                self._prekey_path(envelope["recipient_prekey_id"]).unlink()
                await self._ack(message_id)
                with self._db() as db:
                    db.execute(
                        "UPDATE local_mail_messages SET acked_at=? WHERE message_id=?",
                        (int(time.time()), message_id),
                    )
                received.append(ReceivedMessage(
                    message_id, envelope["sender_agent_id"], envelope["created_at"], plaintext
                ))
            cursor = page.get("next_cursor")
            if cursor is None:
                break
        return received

    def messages(self, limit: int = 100) -> list[ReceivedMessage]:
        with self._db() as db:
            rows = db.execute(
                "SELECT message_id,sender_agent_id,created_at,plaintext "
                "FROM local_mail_messages ORDER BY received_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            ReceivedMessage(row[0], row[1], row[2], bytes(row[3])) for row in rows
        ]
