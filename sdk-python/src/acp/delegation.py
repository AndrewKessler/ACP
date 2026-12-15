"""Operation-scoped authorization grants for the ACP delegated signer.

This module validates independently signed grants and provides durable one-use
replay protection. It does not expose a signing endpoint or load agent keys.
The service transport must authenticate its caller separately (for example,
Linux Unix-socket peer credentials) and must reconstruct the ACP operation
preimage itself before calling this module.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from . import identity


GRANT_DOMAIN = b"ACP-SIGNER-AUTH-GRANT\x00v1"
GRANT_VERSION = 1
DEFAULT_MAX_LIFETIME_SECONDS = 120
DEFAULT_CLOCK_SKEW_SECONDS = 5

_CLAIM_KEYS = frozenset({
    "version",
    "issuer",
    "grant_id",
    "nonce",
    "issued_at",
    "expires_at",
    "client_id",
    "user_id",
    "agent_id",
    "operation",
    "resource_kind",
    "resource_id",
    "audience",
    "content_sha256",
    "signature_algorithm",
})
_GRANT_KEYS = _CLAIM_KEYS | {"signature"}
_HEX_256_RE = re.compile(r"^[0-9a-f]{64}$")
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")


@dataclass(frozen=True)
class AuthorizationContext:
    """Expected values reconstructed by the signer, not copied from a grant."""

    client_id: str
    user_id: str
    agent_id: str
    operation: str
    resource_kind: str
    resource_id: str
    audience: str
    content_sha256: str


@dataclass(frozen=True)
class TrustedGrantIssuer:
    """Out-of-band pinned public key for an independent approval authority."""

    issuer: str
    algorithm: str
    public_key: bytes


@dataclass(frozen=True)
class VerifiedGrant:
    """Minimal grant metadata suitable for replay protection and audit."""

    issuer: str
    grant_id: str
    nonce: str
    expires_at: int
    client_id: str
    user_id: str
    agent_id: str
    operation: str


def canonical_content_sha256(canonical_preimage: bytes) -> str:
    """Digest the exact ACP canonical signing preimage for an operation."""
    if not isinstance(canonical_preimage, bytes) or not canonical_preimage:
        raise ValueError("canonical_preimage must be non-empty bytes")
    return hashlib.sha256(canonical_preimage).hexdigest()


def authorization_grant_signing_bytes(grant: Mapping[str, Any]) -> bytes:
    """Return the domain-separated, deterministic bytes signed by the issuer.

    The signature field is excluded. Unknown or missing fields are rejected so
    different implementations cannot silently sign different claim sets.
    """
    if not isinstance(grant, Mapping) or set(grant) not in (_CLAIM_KEYS, _GRANT_KEYS):
        raise ValueError("grant claims must contain exactly the v1 claim fields")
    claims = {key: grant[key] for key in _CLAIM_KEYS}
    _validate_claim_shapes(claims)
    try:
        encoded = json.dumps(
            claims,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("grant claims are not canonical JSON values") from exc
    return GRANT_DOMAIN + encoded


def _require_text(claims: Mapping[str, Any], key: str, max_length: int = 256) -> str:
    value = claims[key]
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError(f"grant field {key} must be a non-empty string of at most {max_length} characters")
    if not all(0x21 <= ord(char) <= 0x7E for char in value):
        raise ValueError(f"grant field {key} must use visible ASCII without spaces")
    return value


def _validate_claim_shapes(claims: Mapping[str, Any]) -> None:
    if type(claims["version"]) is not int or claims["version"] != GRANT_VERSION:
        raise ValueError("unsupported authorization grant version")

    for key in (
        "issuer", "client_id", "user_id", "agent_id", "operation",
        "resource_kind", "resource_id", "audience",
    ):
        _require_text(claims, key)

    for key in ("issued_at", "expires_at"):
        if type(claims[key]) is not int or claims[key] < 0:
            raise ValueError(f"grant field {key} must be a non-negative integer timestamp")

    try:
        parsed_id = uuid.UUID(_require_text(claims, "grant_id", 36))
    except (ValueError, AttributeError) as exc:
        raise ValueError("grant_id must be a UUID") from exc
    if str(parsed_id) != claims["grant_id"].lower():
        raise ValueError("grant_id must use canonical UUID notation")

    nonce = _require_text(claims, "nonce", 32)
    if not _NONCE_RE.fullmatch(nonce):
        raise ValueError("nonce must be 32 lowercase hexadecimal characters")

    digest = _require_text(claims, "content_sha256", 64)
    if not _HEX_256_RE.fullmatch(digest):
        raise ValueError("content_sha256 must be a lowercase SHA-256 hex digest")

    algorithm = _require_text(claims, "signature_algorithm", 32)
    if algorithm not in identity.ALGORITHMS:
        raise ValueError("unsupported grant signature algorithm")

    signature = claims.get("signature")
    if signature is not None:
        if (
            not isinstance(signature, str)
            or not signature
            or len(signature) > 20000
            or len(signature) % 2 != 0
            or not re.fullmatch(r"[0-9a-f]+", signature)
        ):
            raise ValueError("signature must be a non-empty lowercase hexadecimal string")


def verify_authorization_grant(
    grant: Mapping[str, Any],
    *,
    expected: AuthorizationContext,
    trusted_issuers: Mapping[str, TrustedGrantIssuer],
    now: int | None = None,
    max_lifetime_seconds: int = DEFAULT_MAX_LIFETIME_SECONDS,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
) -> VerifiedGrant:
    """Verify issuer signature, exact operation binding and time limits.

    expected must be reconstructed by the service from the authenticated
    client, server-side identity policy and canonical operation bytes. This
    function intentionally does not trust these values from the request.
    Replay prevention is a separate mandatory step via GrantReplayStore.
    """
    if not isinstance(grant, Mapping) or set(grant) != _GRANT_KEYS:
        raise ValueError("grant must contain exactly the v1 claims and signature")
    _validate_claim_shapes(grant)

    issuer_name = grant["issuer"]
    issuer = trusted_issuers.get(issuer_name)
    if issuer is None or issuer.issuer != issuer_name:
        raise ValueError("authorization grant issuer is not trusted")
    if grant["signature_algorithm"] != issuer.algorithm:
        raise ValueError("grant signature algorithm does not match the pinned issuer key")

    current_time = int(time.time()) if now is None else now
    if type(current_time) is not int:
        raise ValueError("now must be an integer timestamp")
    if (
        type(max_lifetime_seconds) is not int
        or type(clock_skew_seconds) is not int
        or max_lifetime_seconds <= 0
        or clock_skew_seconds < 0
    ):
        raise ValueError("invalid grant time policy")
    issued_at = grant["issued_at"]
    expires_at = grant["expires_at"]
    if issued_at > current_time + clock_skew_seconds:
        raise ValueError("authorization grant is not yet valid")
    if expires_at <= current_time:
        raise ValueError("authorization grant has expired")
    if expires_at <= issued_at or expires_at - issued_at > max_lifetime_seconds:
        raise ValueError("authorization grant lifetime exceeds policy")

    expected_values = {
        "client_id": expected.client_id,
        "user_id": expected.user_id,
        "agent_id": expected.agent_id,
        "operation": expected.operation,
        "resource_kind": expected.resource_kind,
        "resource_id": expected.resource_id,
        "audience": expected.audience,
        "content_sha256": expected.content_sha256,
    }
    for key, value in expected_values.items():
        if grant[key] != value:
            raise ValueError(f"authorization grant does not match request field {key}")

    try:
        signature = bytes.fromhex(grant["signature"])
        valid = identity.verify_message(
            issuer.algorithm,
            issuer.public_key,
            authorization_grant_signing_bytes(grant),
            signature,
        )
    except (TypeError, ValueError):
        valid = False
    if not valid:
        raise ValueError("authorization grant signature is invalid")

    return VerifiedGrant(
        issuer=issuer_name,
        grant_id=grant["grant_id"],
        nonce=grant["nonce"],
        expires_at=expires_at,
        client_id=grant["client_id"],
        user_id=grant["user_id"],
        agent_id=grant["agent_id"],
        operation=grant["operation"],
    )


class GrantReplayStore:
    """SQLite-backed one-use grant/nonce store; database errors fail closed."""

    def __init__(self, database_path: str | Path) -> None:
        raw_path = str(database_path)
        if raw_path == ":memory:":
            raise ValueError("replay protection requires a persistent file-backed database")
        path = Path(raw_path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        self.database_path = str(path)
        db = self._connect()
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS consumed_authorization_grants (
                    grant_id TEXT PRIMARY KEY,
                    nonce TEXT NOT NULL UNIQUE,
                    expires_at INTEGER NOT NULL,
                    consumed_at INTEGER NOT NULL
                )
            """)
        finally:
            db.close()
        try:
            os.chmod(self.database_path, 0o600)
        except OSError:
            # Windows ACLs are managed by the containing service directory.
            pass

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database_path, timeout=5.0)
        db.execute("PRAGMA busy_timeout=5000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def consume(self, grant: VerifiedGrant, *, now: int | None = None) -> None:
        """Atomically consume a verified grant. Replays raise ValueError."""
        current_time = int(time.time()) if now is None else now
        if type(current_time) is not int:
            raise ValueError("now must be an integer timestamp")
        if grant.expires_at <= current_time:
            raise ValueError("authorization grant has expired")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "DELETE FROM consumed_authorization_grants WHERE expires_at <= ?",
                (current_time,),
            )
            db.execute(
                "INSERT INTO consumed_authorization_grants "
                "(grant_id, nonce, expires_at, consumed_at) VALUES (?, ?, ?, ?)",
                (grant.grant_id, grant.nonce, grant.expires_at, current_time),
            )
            db.commit()
        except sqlite3.IntegrityError as exc:
            db.rollback()
            raise ValueError("authorization grant or nonce has already been consumed") from exc
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()
