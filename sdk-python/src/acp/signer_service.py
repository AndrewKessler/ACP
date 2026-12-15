"""Linux-only private ACP signing service over an authenticated Unix socket.

Only structured BOARD operations are accepted. This is a private same-host
service, not a public HTTP API. Agent identities are loaded from the service's
ACP_HOME and passphrases from systemd LoadCredential files.
"""
from __future__ import annotations

import argparse
import asyncio
try:
    import grp
except ImportError:  # The SDK remains importable on non-Linux clients.
    grp = None  # type: ignore[assignment]
import json
import os
import re
import signal
import socket
import stat
import struct
import sys
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Any, Mapping

from . import identity
from .delegation import (
    AuthorizationContext,
    GrantReplayStore,
    TrustedGrantIssuer,
    authorization_grant_signing_bytes,
    canonical_content_sha256,
    verify_authorization_grant,
)
from .signing import LocalEncryptedFileSigner


REQUEST_CONTRACT = "acp.signer.request.v1"
SUPPORTED_OPERATION = "board.post.v1"
MAX_TOPIC_BYTES = 128
MAX_BODY_BYTES = 16_384
DEFAULT_MAX_REQUEST_BYTES = 65_536
DEFAULT_REQUEST_TIMEOUT_SECONDS = 5.0
DEFAULT_CONCURRENCY = 16
DEFAULT_RATE_LIMIT_PER_MINUTE = 30
_MAX_RESPONSE_BYTES = 16_384
_CREDENTIAL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_IDENTITY_HANDLE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class SignerServiceError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ClientPolicy:
    uid: int
    client_id: str
    identity_handles: frozenset[str]
    operations: frozenset[str]


@dataclass(frozen=True)
class IdentityPolicy:
    identity_name: str
    agent_id: str
    passphrase_credential: str


class AuditLog:
    """Append-only, restrictive JSONL audit sink; never records payloads/secrets."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise RuntimeError("signer audit path must not be a symbolic link")
        if self.path.exists() and not self.path.is_file():
            raise RuntimeError("signer audit path must be a regular file")
        self._lock = Lock()
        fd = os.open(
            self.path,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)

    def write(self, event: Mapping[str, Any]) -> None:
        record = json.dumps(
            dict(event), sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8") + b"\n"
        with self._lock:
            fd = os.open(
                self.path,
                os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(record)
                while view:
                    written = os.write(fd, view)
                    if written <= 0:
                        raise OSError("short write to signer audit log")
                    view = view[written:]
                os.fsync(fd)
            finally:
                os.close(fd)


class TokenBucket:
    """Simple per-client token bucket; all operations occur on the event loop."""

    def __init__(self, limit_per_minute: int) -> None:
        self.capacity = float(limit_per_minute)
        self.tokens = float(limit_per_minute)
        self.refill_per_second = float(limit_per_minute) / 60.0
        self.updated = time.monotonic()

    def allow(self) -> bool:
        now = time.monotonic()
        elapsed = max(0.0, now - self.updated)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_second)
        self.updated = now
        if self.tokens < 1.0:
            return False
        self.tokens -= 1.0
        return True


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _load_json_object(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise SignerServiceError("invalid_json", "request must be valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise SignerServiceError("invalid_request", "request must be a JSON object")
    return value


def _read_credential(name: str) -> str:
    if not _CREDENTIAL_NAME.fullmatch(name):
        raise ValueError("invalid systemd credential name")
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if not directory:
        raise RuntimeError("CREDENTIALS_DIRECTORY is not set; refusing to read secrets from environment")
    path = Path(directory) / name
    if (
        path.parent.resolve() != Path(directory).resolve()
        or path.is_symlink()
        or not path.is_file()
    ):
        raise RuntimeError(f"required systemd credential is unavailable: {name}")
    credential_info = path.stat()
    if stat.S_IMODE(credential_info.st_mode) & 0o077:
        raise RuntimeError(f"systemd credential permissions are too broad: {name}")
    if credential_info.st_size > 4096:
        raise RuntimeError(f"systemd credential is too large: {name}")
    value = path.read_text(encoding="utf-8")
    # Remove only a conventional trailing line ending; preserve passphrase spaces.
    value = value.rstrip("\r\n")
    if not value:
        raise RuntimeError(f"systemd credential is empty: {name}")
    return value


def _validate_config(config: Any) -> dict[str, Any]:
    if not isinstance(config, dict):
        raise ValueError("signer configuration must be a JSON object")
    expected_keys = {
        "version", "socket_path", "socket_mode", "socket_group", "audience",
        "replay_database", "audit_log", "max_request_bytes",
        "request_timeout_seconds", "max_concurrent_requests",
        "rate_limit_per_minute", "identities", "clients", "trusted_issuers",
    }
    if set(config) != expected_keys:
        raise ValueError("signer configuration has unknown or missing top-level fields")
    if type(config["version"]) is not int or config["version"] != 1:
        raise ValueError("unsupported signer configuration version")

    for field in ("socket_path", "replay_database", "audit_log"):
        value = config[field]
        if not isinstance(value, str) or not value or not Path(value).is_absolute():
            raise ValueError(f"{field} must be an absolute path")
    socket_path = Path(config["socket_path"])
    if len(str(socket_path).encode()) > 100:
        raise ValueError("Unix socket path is too long")

    mode_value = config["socket_mode"]
    if not isinstance(mode_value, str) or not re.fullmatch(r"0[0-7]{3}", mode_value):
        raise ValueError("socket_mode must be an octal string such as 0600 or 0660")
    mode = int(mode_value, 8)
    if mode not in (0o600, 0o660):
        raise ValueError("socket_mode must be 0600 or 0660")
    group = config["socket_group"]
    if mode == 0o660 and (not isinstance(group, str) or not group):
        raise ValueError("socket_group is required when socket_mode is 0660")
    if mode == 0o600 and group not in (None, ""):
        raise ValueError("socket_group must be empty when socket_mode is 0600")

    audience = config["audience"]
    if not isinstance(audience, str) or not re.fullmatch(r"[!-~]{1,256}", audience):
        raise ValueError("audience must be 1..256 visible ASCII characters")

    ranges = {
        "max_request_bytes": (1024, 131072),
        "request_timeout_seconds": (1, 30),
        "max_concurrent_requests": (1, 64),
        "rate_limit_per_minute": (1, 600),
    }
    for field, (minimum, maximum) in ranges.items():
        value = config[field]
        if type(value) is not int or not minimum <= value <= maximum:
            raise ValueError(f"{field} must be an integer in {minimum}..{maximum}")

    identities_config = config["identities"]
    if not isinstance(identities_config, dict) or not identities_config:
        raise ValueError("at least one server-side identity must be configured")
    identities: dict[str, IdentityPolicy] = {}
    for handle, item in identities_config.items():
        if not isinstance(handle, str) or not _IDENTITY_HANDLE.fullmatch(handle):
            raise ValueError("invalid identity handle in signer configuration")
        if not isinstance(item, dict) or set(item) != {
            "identity_name", "agent_id", "passphrase_credential"
        }:
            raise ValueError(f"identity {handle} has unknown or missing fields")
        name = item["identity_name"]
        agent_id = item["agent_id"]
        credential = item["passphrase_credential"]
        if not isinstance(name, str) or not _IDENTITY_HANDLE.fullmatch(name):
            raise ValueError(f"invalid identity_name for {handle}")
        if not isinstance(agent_id, str) or not re.fullmatch(
            r"acp:(ed25519|ml-dsa-65):[0-9a-f]{64}", agent_id
        ):
            raise ValueError(f"invalid pinned Agent ID for {handle}")
        if not isinstance(credential, str) or not _CREDENTIAL_NAME.fullmatch(credential):
            raise ValueError(f"invalid passphrase credential name for {handle}")
        identities[handle] = IdentityPolicy(name, agent_id, credential)

    clients_config = config["clients"]
    if not isinstance(clients_config, list) or not clients_config:
        raise ValueError("at least one peer UID client policy is required")
    clients: dict[int, ClientPolicy] = {}
    client_ids: set[str] = set()
    for item in clients_config:
        if not isinstance(item, dict) or set(item) != {
            "uid", "client_id", "identity_handles", "operations"
        }:
            raise ValueError("client policy has unknown or missing fields")
        uid = item["uid"]
        client_id = item["client_id"]
        handles = item["identity_handles"]
        operations = item["operations"]
        if type(uid) is not int or not 0 <= uid <= 2**32 - 1 or uid in clients:
            raise ValueError("client UIDs must be unique non-negative integers")
        if not isinstance(client_id, str) or not re.fullmatch(r"[!-~]{1,128}", client_id):
            raise ValueError("client_id must be 1..128 visible ASCII characters")
        if client_id in client_ids:
            raise ValueError("client_id values must be unique")
        if not isinstance(handles, list) or not handles or any(
            not isinstance(value, str) or value not in identities for value in handles
        ):
            raise ValueError(f"client {client_id} has an unknown or empty identity_handles list")
        if len(set(handles)) != len(handles):
            raise ValueError(f"client {client_id} has duplicate identity handles")
        if not isinstance(operations, list) or not operations or any(
            value != SUPPORTED_OPERATION for value in operations
        ):
            raise ValueError(f"client {client_id} may only allow {SUPPORTED_OPERATION}")
        if len(set(operations)) != len(operations):
            raise ValueError(f"client {client_id} has duplicate operations")
        clients[uid] = ClientPolicy(
            uid, client_id, frozenset(handles), frozenset(operations)
        )
        client_ids.add(client_id)

    issuers_config = config["trusted_issuers"]
    if not isinstance(issuers_config, list) or not issuers_config:
        raise ValueError("at least one independent trusted approval issuer is required")
    issuers: dict[str, TrustedGrantIssuer] = {}
    public_key_lengths = {"ed25519": 32, "ml-dsa-65": 1952}
    for item in issuers_config:
        if not isinstance(item, dict) or set(item) != {"issuer", "algorithm", "public_key"}:
            raise ValueError("trusted issuer has unknown or missing fields")
        issuer = item["issuer"]
        algorithm = item["algorithm"]
        public_hex = item["public_key"]
        if not isinstance(issuer, str) or not re.fullmatch(r"[!-~]{1,256}", issuer):
            raise ValueError("issuer name must be visible ASCII")
        if issuer in issuers or algorithm not in public_key_lengths:
            raise ValueError("duplicate issuer or unsupported issuer algorithm")
        if not isinstance(public_hex, str) or not re.fullmatch(r"[0-9a-f]+", public_hex):
            raise ValueError(f"invalid public key encoding for issuer {issuer}")
        public_key = bytes.fromhex(public_hex)
        if len(public_key) != public_key_lengths[algorithm]:
            raise ValueError(f"invalid public key length for issuer {issuer}")
        issuers[issuer] = TrustedGrantIssuer(issuer, algorithm, public_key)

    result = dict(config)
    result["_identities"] = identities
    result["_clients"] = clients
    result["_issuers"] = issuers
    result["_socket_mode_int"] = mode
    return result


def _ensure_issuer_key_separation(
    signers: Mapping[str, LocalEncryptedFileSigner],
    issuers: Mapping[str, TrustedGrantIssuer],
) -> None:
    agent_keys = {
        (signer.identity.algorithm, signer.identity.public_key)
        for signer in signers.values()
    }
    for issuer in issuers.values():
        if (issuer.algorithm, issuer.public_key) in agent_keys:
            raise ValueError("approval issuer key must be distinct from every agent signing key")


class SignerService:
    def __init__(
        self,
        config: Mapping[str, Any],
        *,
        signers: Mapping[str, LocalEncryptedFileSigner],
        replay_store: GrantReplayStore,
        audit_log: AuditLog,
    ) -> None:
        self.config = dict(config)
        self.signers = dict(signers)
        self.replay_store = replay_store
        self.audit_log = audit_log
        self.identities: Mapping[str, IdentityPolicy] = self.config["_identities"]
        self.clients: Mapping[int, ClientPolicy] = self.config["_clients"]
        self.issuers: Mapping[str, TrustedGrantIssuer] = self.config["_issuers"]
        self.audience = self.config["audience"]
        self.socket_path = Path(self.config["socket_path"])
        self._limit = asyncio.Semaphore(self.config["max_concurrent_requests"])
        self._buckets: dict[int, TokenBucket] = {}
        self._server: asyncio.AbstractServer | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._client_tasks: set[asyncio.Task[Any]] = set()

    @classmethod
    def load(cls, config_path: str | Path) -> "SignerService":
        if sys.platform != "linux":
            raise RuntimeError("ACP private signer service currently requires Linux SO_PEERCRED")
        config_file = Path(config_path)
        config_info = config_file.lstat()
        if (
            not stat.S_ISREG(config_info.st_mode)
            or config_file.is_symlink()
            or config_info.st_uid != 0
            or stat.S_IMODE(config_info.st_mode) & 0o022
        ):
            raise RuntimeError("signer configuration must be a root-owned regular file not writable by group or other")
        raw = config_file.read_bytes()
        if len(raw) > 1_048_576:
            raise ValueError("signer configuration exceeds 1 MiB")
        parsed = _load_json_object(raw)
        config = _validate_config(parsed)
        if os.geteuid() in config["_clients"]:
            raise RuntimeError("authorized client UIDs must differ from the signer service UID")

        signers: dict[str, LocalEncryptedFileSigner] = {}
        try:
            for handle, policy in config["_identities"].items():
                identity_directory = identity.identity_dir()
                try:
                    directory_info = identity_directory.lstat()
                except FileNotFoundError as exc:
                    raise RuntimeError("signer identity directory is unavailable") from exc
                if (
                    not stat.S_ISDIR(directory_info.st_mode)
                    or identity_directory.is_symlink()
                    or directory_info.st_uid != os.geteuid()
                    or stat.S_IMODE(directory_info.st_mode) != 0o700
                ):
                    raise RuntimeError("signer identity directory must be owned by the service UID and inaccessible to group/other")

                identity_path = identity_directory / f"{policy.identity_name}.json"
                try:
                    identity_info = identity_path.lstat()
                except FileNotFoundError as exc:
                    raise RuntimeError(f"configured identity file is unavailable: {handle}") from exc
                if (
                    not stat.S_ISREG(identity_info.st_mode)
                    or identity_path.is_symlink()
                    or identity_info.st_uid != os.geteuid()
                    or stat.S_IMODE(identity_info.st_mode) != 0o600
                ):
                    raise RuntimeError(f"identity file for {handle} must be service-owned and mode 0600")

                passphrase = _read_credential(policy.passphrase_credential)
                signer = LocalEncryptedFileSigner.load(policy.identity_name, passphrase)
                if signer.identity.agent_id != policy.agent_id:
                    signer.close()
                    raise ValueError(f"configured Agent ID does not match identity handle {handle}")
                signers[handle] = signer
            _ensure_issuer_key_separation(signers, config["_issuers"])
            replay_store = GrantReplayStore(config["replay_database"])
            audit_log = AuditLog(config["audit_log"])
            return cls(
                config, signers=signers, replay_store=replay_store, audit_log=audit_log
            )
        except Exception:
            for signer in signers.values():
                signer.close()
            raise

    def _audit(
        self,
        *,
        outcome: str,
        error_code: str | None = None,
        peer_uid: int | None = None,
        client_id: str | None = None,
        request_id: str | None = None,
        grant_id: str | None = None,
        agent_id: str | None = None,
        operation: str | None = None,
    ) -> None:
        event: dict[str, Any] = {
            "timestamp": int(time.time()),
            "event": "signer.request",
            "outcome": outcome,
        }
        for key, value in (
            ("error_code", error_code),
            ("peer_uid", peer_uid),
            ("client_id", client_id),
            ("request_id", request_id),
            ("grant_id", grant_id),
            ("agent_id", agent_id),
            ("operation", operation),
        ):
            if value is not None:
                event[key] = value
        self.audit_log.write(event)

    def _process_request(
        self, peer_uid: int, client: ClientPolicy, request: Mapping[str, Any]
    ) -> dict[str, Any]:
        request_id: str | None = None
        grant_id: str | None = None
        agent_id: str | None = None
        operation: str | None = None
        try:
            required = {
                "contract", "request_id", "identity_handle",
                "operation", "payload", "authorization",
            }
            if set(request) != required or request.get("contract") != REQUEST_CONTRACT:
                raise SignerServiceError("invalid_request", "unsupported or malformed signing request")
            request_id = request["request_id"]
            try:
                if not isinstance(request_id, str) or str(uuid.UUID(request_id)) != request_id:
                    raise ValueError("non-canonical request ID")
            except (ValueError, TypeError, AttributeError) as exc:
                raise SignerServiceError("invalid_request", "request_id must be a canonical UUID") from exc

            handle = request["identity_handle"]
            operation = request["operation"]
            if not isinstance(handle, str) or handle not in self.identities:
                raise SignerServiceError("forbidden", "identity handle is not configured")
            if handle not in client.identity_handles:
                raise SignerServiceError("forbidden", "client is not permitted to use this identity")
            if not isinstance(operation, str):
                raise SignerServiceError("invalid_request", "operation must be a string")
            if operation not in client.operations:
                raise SignerServiceError("forbidden", "client is not permitted to use this operation")
            if operation != SUPPORTED_OPERATION:
                raise SignerServiceError("unsupported_operation", "operation is not supported")

            payload = request["payload"]
            if not isinstance(payload, dict) or set(payload) != {"topic", "body", "parent_id"}:
                raise SignerServiceError("invalid_payload", "BOARD payload fields are invalid")
            topic = payload["topic"]
            body = payload["body"]
            parent_id = payload["parent_id"]
            if not isinstance(topic, str) or not topic.strip():
                raise SignerServiceError("invalid_payload", "topic must be 1..128 UTF-8 bytes")
            if not isinstance(body, str) or not body.strip():
                raise SignerServiceError("invalid_payload", "body must be 1..16384 UTF-8 bytes")
            try:
                topic_bytes = topic.encode("utf-8", errors="strict")
                body_bytes = body.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise SignerServiceError("invalid_payload", "topic and body must be valid Unicode") from exc
            if len(topic_bytes) > MAX_TOPIC_BYTES:
                raise SignerServiceError("invalid_payload", "topic must be 1..128 UTF-8 bytes")
            if len(body_bytes) > MAX_BODY_BYTES:
                raise SignerServiceError("invalid_payload", "body must be 1..16384 UTF-8 bytes")
            if parent_id is not None and (
                type(parent_id) is not int or not 1 <= parent_id <= 2**63 - 1
            ):
                raise SignerServiceError("invalid_payload", "parent_id must be null or a positive signed 64-bit integer")

            policy = self.identities[handle]
            signer = self.signers.get(handle)
            if signer is None:
                raise SignerServiceError("unavailable", "configured identity signer is unavailable")
            agent_id = signer.identity.agent_id
            if agent_id != policy.agent_id:
                raise SignerServiceError("identity_mismatch", "configured identity has changed")

            preimage = identity.board_signing_bytes(agent_id, topic, body, parent_id)
            digest = canonical_content_sha256(preimage)
            if parent_id is None:
                resource_kind, resource_id = "board.new-post", "new"
            else:
                resource_kind, resource_id = "board.parent-post", str(parent_id)

            grant = request["authorization"]
            if not isinstance(grant, dict):
                raise SignerServiceError("unauthorized", "a valid independent authorization grant is required")
            grant_id = grant.get("grant_id") if isinstance(grant.get("grant_id"), str) else None
            user_id = grant.get("user_id")
            if not isinstance(user_id, str):
                raise SignerServiceError("unauthorized", "a valid independent authorization grant is required")
            expected = AuthorizationContext(
                client_id=client.client_id,
                user_id=user_id,
                agent_id=agent_id,
                operation=operation,
                resource_kind=resource_kind,
                resource_id=resource_id,
                audience=self.audience,
                content_sha256=digest,
            )
            try:
                verified = verify_authorization_grant(
                    grant,
                    expected=expected,
                    trusted_issuers=self.issuers,
                )
            except ValueError as exc:
                raise SignerServiceError("unauthorized", "authorization grant verification failed") from exc

            try:
                self.replay_store.consume(verified)
            except ValueError as exc:
                raise SignerServiceError("replayed_grant", "authorization grant has already been consumed or expired") from exc

            signature = signer.sign(preimage)
            result = {
                "contract": "acp.signer.response.v1",
                "request_id": request_id,
                "agent_id": agent_id,
                "algorithm": signer.identity.algorithm,
                "signature": signature.hex(),
            }
            # Audit durability is required before the signature leaves the process.
            self._audit(
                outcome="success",
                peer_uid=peer_uid,
                client_id=client.client_id,
                request_id=request_id,
                grant_id=verified.grant_id,
                agent_id=agent_id,
                operation=operation,
            )
            return result
        except SignerServiceError:
            raise
        except Exception as exc:
            # The connection handler writes one generic audit event; do not
            # duplicate it or disclose exception details, grant contents or key state.
            raise SignerServiceError("internal_error", "signer could not process the request") from exc

    def _peer_credentials(self, writer: asyncio.StreamWriter) -> tuple[int, int, int]:
        sock = writer.get_extra_info("socket")
        if sock is None or not hasattr(socket, "SO_PEERCRED"):
            raise SignerServiceError("unauthenticated", "Unix peer credentials are unavailable")
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, gid = struct.unpack("3i", raw)
        if pid <= 0 or uid < 0 or gid < 0:
            raise SignerServiceError("unauthenticated", "invalid Unix peer credentials")
        return pid, uid, gid

    async def _send_response(
        self, writer: asyncio.StreamWriter, payload: Mapping[str, Any]
    ) -> None:
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
        if len(data) > _MAX_RESPONSE_BYTES:
            data = b'{"contract":"acp.signer.response.v1","error":{"code":"internal_error","message":"response limit exceeded"}}\n'
        writer.write(data)
        await asyncio.wait_for(
            writer.drain(),
            timeout=float(self.config["request_timeout_seconds"]),
        )

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._client_tasks.add(task)
        peer_uid: int | None = None
        client: ClientPolicy | None = None
        try:
            _, peer_uid, _ = self._peer_credentials(writer)
            client = self.clients.get(peer_uid)
            if client is None:
                self._audit(outcome="denied", error_code="unauthenticated", peer_uid=peer_uid)
                await self._send_response(writer, {
                    "contract": "acp.signer.response.v1",
                    "error": {"code": "unauthenticated", "message": "peer UID is not authorized"},
                })
                return
            bucket = self._buckets.setdefault(
                peer_uid, TokenBucket(self.config["rate_limit_per_minute"])
            )
            if not bucket.allow():
                self._audit(
                    outcome="denied", error_code="rate_limited",
                    peer_uid=peer_uid, client_id=client.client_id,
                )
                await self._send_response(writer, {
                    "contract": "acp.signer.response.v1",
                    "error": {"code": "rate_limited", "message": "client rate limit exceeded"},
                })
                return

            async with self._limit:
                try:
                    raw = await asyncio.wait_for(
                        reader.readuntil(b"\n"),
                        timeout=float(self.config["request_timeout_seconds"]),
                    )
                except asyncio.LimitOverrunError as exc:
                    raise SignerServiceError("request_too_large", "request exceeds configured size limit") from exc
                except asyncio.IncompleteReadError as exc:
                    raise SignerServiceError("invalid_request", "request must end with a newline") from exc
                except asyncio.TimeoutError as exc:
                    raise SignerServiceError("request_timeout", "request timed out") from exc

                if len(raw) > self.config["max_request_bytes"]:
                    raise SignerServiceError("request_too_large", "request exceeds configured size limit")
                request = _load_json_object(raw[:-1])
                result = await asyncio.to_thread(self._process_request, peer_uid, client, request)
                await self._send_response(writer, result)
        except SignerServiceError as exc:
            if peer_uid is not None and client is not None:
                self._audit(
                    outcome="denied",
                    error_code=exc.code,
                    peer_uid=peer_uid,
                    client_id=client.client_id,
                )
            try:
                await self._send_response(writer, {
                    "contract": "acp.signer.response.v1",
                    "error": {"code": exc.code, "message": exc.message},
                })
            except (ConnectionError, OSError):
                pass
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
            if task is not None:
                self._client_tasks.discard(task)

    async def start(self) -> None:
        if sys.platform != "linux":
            raise RuntimeError("ACP private signer service currently requires Linux SO_PEERCRED")
        if self._server is not None:
            raise RuntimeError("signer service is already running")
        parent = self.socket_path.parent
        if not parent.is_dir() or parent.is_symlink():
            raise RuntimeError("signer socket parent must be an existing, non-symlink directory")
        parent_info = parent.stat()
        parent_mode = stat.S_IMODE(parent_info.st_mode)
        if parent_info.st_uid != os.geteuid() or parent_mode & 0o022:
            raise RuntimeError("signer socket parent must be service-owned and not group/world-writable")

        if self.socket_path.exists() or self.socket_path.is_symlink():
            existing = self.socket_path.lstat()
            if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != os.geteuid():
                raise RuntimeError("refusing to replace an existing non-owned socket path")
            self.socket_path.unlink()

        previous_umask = os.umask(0o117)
        try:
            self._server = await asyncio.start_unix_server(
                self._handle_client,
                path=str(self.socket_path),
                limit=self.config["max_request_bytes"] + 1,
            )
        finally:
            os.umask(previous_umask)

        try:
            group_name = self.config["socket_group"]
            if group_name:
                if grp is None:
                    raise RuntimeError("socket group lookup is only supported on Linux")
                gid = grp.getgrnam(group_name).gr_gid
                os.chown(self.socket_path, -1, gid)
            os.chmod(self.socket_path, self.config["_socket_mode_int"])
            info = self.socket_path.stat()
            self._socket_identity = (info.st_dev, info.st_ino)
        except Exception:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
            try:
                self.socket_path.unlink()
            except OSError:
                pass
            raise

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        current = asyncio.current_task()
        active = [task for task in self._client_tasks if task is not current]
        if active:
            await asyncio.gather(*active, return_exceptions=True)
        if self._socket_identity is not None:
            try:
                info = self.socket_path.lstat()
                if stat.S_ISSOCK(info.st_mode) and (
                    info.st_dev, info.st_ino
                ) == self._socket_identity:
                    self.socket_path.unlink()
            except FileNotFoundError:
                pass
            self._socket_identity = None
        for signer in self.signers.values():
            signer.close()

    async def serve_forever(self) -> None:
        if self._server is None:
            await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="acp-signer",
        description="Private Linux ACP delegated signing service",
    )
    parser.add_argument(
        "--config",
        default="/etc/acp-signer/config.json",
        help="absolute path to the signer JSON configuration",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="load identities and validate all credentials, then exit",
    )
    args = parser.parse_args()

    service: SignerService | None = None
    try:
        service = SignerService.load(args.config)
        if args.check_config:
            print("ACP signer configuration, identities and trusted issuers: OK")
            asyncio.run(service.close())
            return

        async def run() -> None:
            await service.start()
            print(f"ACP private signer listening on {service.socket_path}", flush=True)
            stop = asyncio.Event()
            loop = asyncio.get_running_loop()
            for signum in (signal.SIGINT, signal.SIGTERM):
                loop.add_signal_handler(signum, stop.set)
            async with service._server:
                await stop.wait()
            await service.close()

        asyncio.run(run())
    except Exception as exc:
        print(f"acp-signer: startup or service failure: {exc}", file=sys.stderr)
        if service is not None:
            try:
                asyncio.run(service.close())
            except Exception:
                pass
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
