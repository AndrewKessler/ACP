"""Independent, interactive authorization-grant issuance for ACP BOARD.

Run this tool on a trusted operator workstation, not inside ACP-MCP. The
approval identity is a separate encrypted local identity; grant issuance
requires a real terminal, an explicit confirmation, and the identity passphrase.
"""
from __future__ import annotations

import json
import os
import re
import stat
import time
import uuid
from pathlib import Path
from typing import Any, Mapping

from . import identity
from .delegation import authorization_grant_signing_bytes, canonical_content_sha256
from .signing import LocalEncryptedFileSigner


PROFILE_VERSION = 1
APPROVAL_REQUEST_CONTRACT = "acp.approval.request.v1"
SUPPORTED_OPERATION = "board.post.v1"
_MAX_LIFETIME_SECONDS = 120
_PROFILE_KEYS = {
    "version",
    "issuer",
    "identity_name",
    "user_id",
    "allowed_clients",
    "allowed_audiences",
    "allowed_identities",
    "grant_lifetime_seconds",
}
_REQUEST_KEYS = {
    "contract",
    "request_id",
    "identity_handle",
    "operation",
    "client_id",
    "audience",
    "payload",
}
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_VISIBLE_ASCII_RE = re.compile(r"^[!-~]{1,256}$")


class ApprovalError(ValueError):
    """A safely reportable approval-profile or request validation error."""


def _visible_ascii(value: Any, field: str, max_length: int = 256) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_length
        or not all(0x21 <= ord(char) <= 0x7E for char in value)
    ):
        raise ApprovalError(f"{field} must be 1..{max_length} visible ASCII characters")
    return value


def _read_json_object(path: str | Path, *, max_bytes: int) -> dict[str, Any]:
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise ApprovalError("input must be a regular non-symlink file")
    if source.stat().st_size > max_bytes:
        raise ApprovalError("input file exceeds its size limit")
    try:
        document = json.loads(
            source.read_text(encoding="utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_constant,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ApprovalError("input must be valid UTF-8 JSON without duplicate keys") from exc
    if not isinstance(document, dict):
        raise ApprovalError("input must be a JSON object")
    return document


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def load_approval_profile(path: str | Path) -> dict[str, Any]:
    """Load a private operator-owned approval policy file."""
    profile_path = Path(path)
    if profile_path.is_symlink() or not profile_path.is_file():
        raise ApprovalError("approval profile must be a regular non-symlink file")
    if os.name == "posix":
        info = profile_path.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ApprovalError("approval profile must be owned by the current user and mode 0600")

    profile = _read_json_object(profile_path, max_bytes=65_536)
    if set(profile) != _PROFILE_KEYS:
        raise ApprovalError("approval profile has unknown or missing fields")
    if type(profile["version"]) is not int or profile["version"] != PROFILE_VERSION:
        raise ApprovalError("unsupported approval profile version")
    _visible_ascii(profile["issuer"], "issuer")
    if not isinstance(profile["identity_name"], str) or not _NAME_RE.fullmatch(profile["identity_name"]):
        raise ApprovalError("identity_name is invalid")
    _visible_ascii(profile["user_id"], "user_id")

    for field in ("allowed_clients", "allowed_audiences"):
        values = profile[field]
        if not isinstance(values, list) or not values:
            raise ApprovalError(f"{field} must be a non-empty list")
        validated = [_visible_ascii(value, field) for value in values]
        if len(set(validated)) != len(validated):
            raise ApprovalError(f"{field} must not contain duplicates")

    handles = profile["allowed_identities"]
    if not isinstance(handles, dict) or not handles:
        raise ApprovalError("allowed_identities must be a non-empty object")
    for handle, agent_id in handles.items():
        if not isinstance(handle, str) or not _NAME_RE.fullmatch(handle):
            raise ApprovalError("allowed_identities contains an invalid identity handle")
        if not isinstance(agent_id, str) or not re.fullmatch(
            r"acp:(ed25519|ml-dsa-65):[0-9a-f]{64}", agent_id
        ):
            raise ApprovalError(f"allowed identity {handle} has an invalid Agent ID")

    lifetime = profile["grant_lifetime_seconds"]
    if type(lifetime) is not int or not 15 <= lifetime <= _MAX_LIFETIME_SECONDS:
        raise ApprovalError("grant_lifetime_seconds must be 15..120")
    return profile


def load_approval_public_metadata(profile: Mapping[str, Any]) -> dict[str, str]:
    """Read and validate only the public portion of the approval identity."""
    identity_name = profile["identity_name"]
    path = identity.identity_dir() / f"{identity_name}.json"
    if path.is_symlink() or not path.is_file():
        raise ApprovalError("approval identity file is unavailable")
    if os.name == "posix":
        info = path.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
            raise ApprovalError("approval identity file must be owned by the current user and mode 0600")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
        algorithm = document["algorithm"]
        public_key = bytes.fromhex(document["public_key"])
        if algorithm not in identity.ALGORITHMS:
            raise ValueError("unsupported approval identity algorithm")
        expected_lengths = {"ed25519": 32, "ml-dsa-65": 1952}
        if len(public_key) != expected_lengths[algorithm]:
            raise ValueError("invalid approval identity public-key length")
        agent = identity.agent_id(algorithm, public_key)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ApprovalError("approval identity public metadata is invalid") from exc
    if (
        document.get("version") != identity.STORE_VERSION
        or document.get("name") != identity_name
        or document.get("agent_id") != agent
    ):
        raise ApprovalError("approval identity metadata does not match its public key")
    if agent in profile["allowed_identities"].values():
        raise ApprovalError("approval authority key must be distinct from approved agent identities")
    return {
        "issuer": profile["issuer"],
        "agent_id": agent,
        "algorithm": algorithm,
        "public_key": public_key.hex(),
    }


def _validate_approval_request(
    request: Mapping[str, Any], profile: Mapping[str, Any]
) -> tuple[dict[str, Any], bytes, str, str]:
    if not isinstance(request, Mapping) or set(request) != _REQUEST_KEYS:
        raise ApprovalError("approval request has unknown or missing fields")
    if request["contract"] != APPROVAL_REQUEST_CONTRACT:
        raise ApprovalError("unsupported approval request contract")

    request_id = request["request_id"]
    try:
        if not isinstance(request_id, str) or str(uuid.UUID(request_id)) != request_id:
            raise ValueError("non-canonical request ID")
    except (ValueError, TypeError, AttributeError) as exc:
        raise ApprovalError("request_id must be a canonical UUID") from exc

    handle = request["identity_handle"]
    if not isinstance(handle, str) or handle not in profile["allowed_identities"]:
        raise ApprovalError("identity handle is not allowed by the local approval profile")
    client_id = _visible_ascii(request["client_id"], "client_id")
    if client_id not in profile["allowed_clients"]:
        raise ApprovalError("client_id is not allowed by the local approval profile")
    audience = _visible_ascii(request["audience"], "audience")
    if audience not in profile["allowed_audiences"]:
        raise ApprovalError("audience is not allowed by the local approval profile")
    operation = request["operation"]
    if operation != SUPPORTED_OPERATION:
        raise ApprovalError("only board.post.v1 approval is supported")

    payload = request["payload"]
    if not isinstance(payload, dict) or set(payload) != {"topic", "body", "parent_id"}:
        raise ApprovalError("BOARD payload fields are invalid")
    topic = payload["topic"]
    body = payload["body"]
    parent_id = payload["parent_id"]
    if not isinstance(topic, str) or not topic.strip():
        raise ApprovalError("topic must not be empty")
    if not isinstance(body, str) or not body.strip():
        raise ApprovalError("body must not be empty")
    try:
        topic_bytes = topic.encode("utf-8", errors="strict")
        body_bytes = body.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ApprovalError("topic and body must be valid Unicode") from exc
    if len(topic_bytes) > 128 or len(body_bytes) > 16_384:
        raise ApprovalError("topic or body exceeds the ACP BOARD payload limit")
    if parent_id is not None and (
        type(parent_id) is not int or not 1 <= parent_id <= 2**63 - 1
    ):
        raise ApprovalError("parent_id must be null or a positive signed 64-bit integer")

    agent_id = profile["allowed_identities"][handle]
    preimage = identity.board_signing_bytes(agent_id, topic, body, parent_id)
    resource_kind = "board.parent-post" if parent_id is not None else "board.new-post"
    resource_id = str(parent_id) if parent_id is not None else "new"
    context = {
        "request_id": request_id,
        "identity_handle": handle,
        "client_id": client_id,
        "audience": audience,
        "agent_id": agent_id,
        "operation": operation,
        "resource_kind": resource_kind,
        "resource_id": resource_id,
        "content_sha256": canonical_content_sha256(preimage),
        "topic": topic,
        "body": body,
        "parent_id": parent_id,
    }
    return context, preimage, resource_kind, resource_id


def issue_authorization_grant(
    request: Mapping[str, Any],
    *,
    profile: Mapping[str, Any],
    signer: LocalEncryptedFileSigner,
    now: int | None = None,
) -> dict[str, Any]:
    """Create a grant after caller-side confirmation; the caller enforces TTY."""
    context, _preimage, resource_kind, resource_id = _validate_approval_request(
        request, profile
    )
    metadata = load_approval_public_metadata(profile)
    signer_identity = signer.identity
    if (
        signer_identity.agent_id != metadata["agent_id"]
        or signer_identity.algorithm != metadata["algorithm"]
        or signer_identity.public_key.hex() != metadata["public_key"]
    ):
        raise ApprovalError("loaded approval key does not match the configured approval identity")
    current_time = int(time.time()) if now is None else now
    if type(current_time) is not int or current_time < 0:
        raise ApprovalError("now must be a non-negative integer timestamp")

    grant: dict[str, Any] = {
        "version": 1,
        "issuer": profile["issuer"],
        "grant_id": str(uuid.uuid4()),
        "nonce": os.urandom(16).hex(),
        "issued_at": current_time,
        "expires_at": current_time + profile["grant_lifetime_seconds"],
        "client_id": context["client_id"],
        "user_id": profile["user_id"],
        "agent_id": context["agent_id"],
        "operation": context["operation"],
        "resource_kind": resource_kind,
        "resource_id": resource_id,
        "audience": context["audience"],
        "content_sha256": context["content_sha256"],
        "signature_algorithm": signer_identity.algorithm,
    }
    grant["signature"] = signer.sign(authorization_grant_signing_bytes(grant)).hex()
    return grant


def append_approval_audit(
    profile: Mapping[str, Any], grant: Mapping[str, Any], request: Mapping[str, Any]
) -> None:
    """Record approval metadata only; no payload, private material or passphrase."""
    audit_dir = identity.identity_dir().parent / "approval"
    if audit_dir.is_symlink():
        raise ApprovalError("approval audit directory must not be a symbolic link")
    audit_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        os.chmod(audit_dir, 0o700)
        info = audit_dir.stat()
        if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ApprovalError("approval audit directory must be owned by the current user and mode 0700")
    path = audit_dir / "audit.jsonl"
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ApprovalError("approval audit path must be a regular non-symlink file")
    event = {
        "timestamp": int(time.time()),
        "event": "authorization_grant.issued",
        "issuer": profile["issuer"],
        "user_id": profile["user_id"],
        "client_id": grant["client_id"],
        "agent_id": grant["agent_id"],
        "operation": grant["operation"],
        "resource_kind": grant["resource_kind"],
        "resource_id": grant["resource_id"],
        "content_sha256": grant["content_sha256"],
        "grant_id": grant["grant_id"],
        "request_id": request["request_id"],
        "expires_at": grant["expires_at"],
    }
    encoded = json.dumps(event, sort_keys=True, separators=(",", ":")).encode() + b"\n"
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        file_info = os.fstat(fd)
        if not stat.S_ISREG(file_info.st_mode):
            raise ApprovalError("approval audit file must be a regular file")
        if os.name == "posix" and (
            file_info.st_uid != os.geteuid()
            or stat.S_IMODE(file_info.st_mode) != 0o600
            or file_info.st_nlink != 1
        ):
            raise ApprovalError("approval audit file must be singly linked, user-owned and mode 0600")
        # POSIX file descriptors support fchmod. On Windows, os.open's
        # mode argument does not establish a POSIX mode; the audit file
        # inherits the ACL of the private %USERPROFILE%\\.acp directory.
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        view = memoryview(encoded)
        while view:
            count = os.write(fd, view)
            if count <= 0:
                raise OSError("short write to approval audit log")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)


def approval_preview(
    request: Mapping[str, Any], profile: Mapping[str, Any]
) -> dict[str, str]:
    """Return an unambiguous preview; body/topic are JSON-escaped for the terminal."""
    context, _preimage, _kind, _resource = _validate_approval_request(request, profile)
    return {
        "operator": profile["user_id"],
        "client": context["client_id"],
        "audience": context["audience"],
        "agent_id": context["agent_id"],
        "operation": context["operation"],
        "resource": (
            f"new root post" if context["parent_id"] is None
            else f"reply to post #{context['parent_id']}"
        ),
        "topic_json": json.dumps(context["topic"], ensure_ascii=True),
        "body_json": json.dumps(context["body"], ensure_ascii=True),
        "content_sha256": context["content_sha256"],
    }
