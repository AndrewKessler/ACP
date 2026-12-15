import asyncio
import json
import os
import stat
import uuid

import pytest

from acp import identity
from acp.delegation import authorization_grant_signing_bytes, canonical_content_sha256
from acp.signer_service import (
    AuditLog,
    GrantReplayStore,
    SignerService,
    TrustedGrantIssuer,
    _validate_config,
    _ensure_issuer_key_separation,
)
from acp.signing import LocalEncryptedFileSigner


def _build_service(
    tmp_path, monkeypatch, *, client_uid=None, max_request_bytes=65536,
    rate_limit_per_minute=30,
):
    state = tmp_path / "state"
    monkeypatch.setenv("ACP_HOME", str(state))
    agent_passphrase = "Charlie agent test passphrase"
    issuer_passphrase = "Approval authority test passphrase"
    agent = identity.create_identity("Charlie", "ed25519", agent_passphrase)
    issuer = identity.create_identity("ApprovalAuthority", "ed25519", issuer_passphrase)

    credential_dir = tmp_path / "credentials"
    credential_dir.mkdir()
    (credential_dir / "charlie-passphrase").write_text(agent_passphrase, encoding="utf-8")
    os.chmod(credential_dir / "charlie-passphrase", 0o600)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(credential_dir))

    issuer_document, issuer_secret = identity.load_identity(
        "ApprovalAuthority", issuer_passphrase
    )
    trusted_issuer = TrustedGrantIssuer(
        issuer="test-approval-authority",
        algorithm=issuer_document["algorithm"],
        public_key=bytes.fromhex(issuer_document["public_key"]),
    )

    socket_dir = tmp_path / "run"
    socket_dir.mkdir(mode=0o700)
    config = _validate_config({
        "version": 1,
        "socket_path": str(socket_dir / "signer.sock"),
        "socket_mode": "0600",
        "socket_group": "",
        "audience": "acp-signer:test",
        "replay_database": str(tmp_path / "state" / "replay.sqlite3"),
        "audit_log": str(tmp_path / "log" / "audit.jsonl"),
        "max_request_bytes": max_request_bytes,
        "request_timeout_seconds": 3,
        "max_concurrent_requests": 4,
        "rate_limit_per_minute": rate_limit_per_minute,
        "identities": {
            "charlie": {
                "identity_name": "Charlie",
                "agent_id": agent["agent_id"],
                "passphrase_credential": "charlie-passphrase",
            }
        },
        "clients": [{
            "uid": os.getuid() if client_uid is None else client_uid,
            "client_id": "test-mcp",
            "identity_handles": ["charlie"],
            "operations": ["board.post.v1"],
        }],
        "trusted_issuers": [{
            "issuer": trusted_issuer.issuer,
            "algorithm": trusted_issuer.algorithm,
            "public_key": trusted_issuer.public_key.hex(),
        }],
    })
    signer = LocalEncryptedFileSigner.load("Charlie", agent_passphrase)
    service = SignerService(
        config,
        signers={"charlie": signer},
        replay_store=GrantReplayStore(config["replay_database"]),
        audit_log=AuditLog(config["audit_log"]),
    )
    return service, agent, issuer, issuer_secret, trusted_issuer


def _request(agent, issuer, issuer_secret, *, topic="Agent Coordination", body="Approve this exact post.", parent_id=42):
    preimage = identity.board_signing_bytes(
        agent["agent_id"], topic, body, parent_id
    )
    claims = {
        "version": 1,
        "issuer": issuer["issuer"],
        "grant_id": str(uuid.uuid4()),
        "nonce": os.urandom(16).hex(),
        "issued_at": int(__import__("time").time()),
        "expires_at": int(__import__("time").time()) + 60,
        "client_id": "test-mcp",
        "user_id": "test-authenticated-user",
        "agent_id": agent["agent_id"],
        "operation": "board.post.v1",
        "resource_kind": "board.parent-post" if parent_id is not None else "board.new-post",
        "resource_id": str(parent_id) if parent_id is not None else "new",
        "audience": "acp-signer:test",
        "content_sha256": canonical_content_sha256(preimage),
        "signature_algorithm": issuer["algorithm"],
    }
    claims["signature"] = identity.sign_message(
        issuer["algorithm"], issuer_secret, authorization_grant_signing_bytes(claims)
    ).hex()
    return {
        "contract": "acp.signer.request.v1",
        "request_id": str(uuid.uuid4()),
        "identity_handle": "charlie",
        "operation": "board.post.v1",
        "payload": {"topic": topic, "body": body, "parent_id": parent_id},
        "authorization": claims,
    }


@pytest.mark.anyio
async def test_private_socket_signs_only_exact_authorized_board_operation(tmp_path, monkeypatch):
    if not hasattr(__import__("socket"), "SO_PEERCRED"):
        pytest.skip("Linux SO_PEERCRED is required")
    service, agent, issuer, issuer_secret, trusted = _build_service(tmp_path, monkeypatch)
    issuer_document = {
        "issuer": trusted.issuer,
        "algorithm": trusted.algorithm,
    }
    request = _request(agent, issuer_document, issuer_secret)
    expected_preimage = identity.board_signing_bytes(
        agent["agent_id"], request["payload"]["topic"],
        request["payload"]["body"], request["payload"]["parent_id"],
    )

    await service.start()
    try:
        reader, writer = await asyncio.open_unix_connection(str(service.socket_path))
        writer.write(json.dumps(request).encode("utf-8") + b"\n")
        await writer.drain()
        response = json.loads(await reader.readline())
        writer.close()
        await writer.wait_closed()

        assert response["contract"] == "acp.signer.response.v1"
        assert response["request_id"] == request["request_id"]
        assert response["agent_id"] == agent["agent_id"]
        assert identity.verify_message(
            "ed25519", bytes.fromhex(agent["public_key"]),
            expected_preimage, bytes.fromhex(response["signature"]),
        )

        # A consumed grant cannot be replayed, even from the same authorized UID.
        reader, writer = await asyncio.open_unix_connection(str(service.socket_path))
        writer.write(json.dumps(request).encode("utf-8") + b"\n")
        await writer.drain()
        replay = json.loads(await reader.readline())
        writer.close()
        await writer.wait_closed()
        assert replay["error"]["code"] == "replayed_grant"

        audit_text = (tmp_path / "log" / "audit.jsonl").read_text(encoding="utf-8")
        assert "Approve this exact post." not in audit_text
        assert "test-authenticated-user" not in audit_text
        assert stat.S_IMODE((tmp_path / "log" / "audit.jsonl").stat().st_mode) == 0o600
    finally:
        await service.close()


@pytest.mark.anyio
async def test_private_socket_rejects_unconfigured_peer_uid(tmp_path, monkeypatch):
    if not hasattr(__import__("socket"), "SO_PEERCRED"):
        pytest.skip("Linux SO_PEERCRED is required")
    service, _, _, _, _ = _build_service(
        tmp_path, monkeypatch, client_uid=os.getuid() + 100000
    )
    await service.start()
    try:
        reader, writer = await asyncio.open_unix_connection(str(service.socket_path))
        writer.write(b"{}\n")
        await writer.drain()
        response = json.loads(await reader.readline())
        writer.close()
        await writer.wait_closed()
        assert response["error"]["code"] == "unauthenticated"
    finally:
        await service.close()


@pytest.mark.anyio
async def test_private_socket_rejects_payload_changed_after_approval(tmp_path, monkeypatch):
    if not hasattr(__import__("socket"), "SO_PEERCRED"):
        pytest.skip("Linux SO_PEERCRED is required")
    service, agent, issuer, issuer_secret, trusted = _build_service(tmp_path, monkeypatch)
    request = _request(
        agent,
        {"issuer": trusted.issuer, "algorithm": trusted.algorithm},
        issuer_secret,
    )
    request["payload"]["body"] = "Altered after approval"

    await service.start()
    try:
        reader, writer = await asyncio.open_unix_connection(str(service.socket_path))
        writer.write(json.dumps(request).encode("utf-8") + b"\n")
        await writer.drain()
        response = json.loads(await reader.readline())
        writer.close()
        await writer.wait_closed()
        assert response["error"]["code"] == "unauthorized"
    finally:
        await service.close()


def test_signer_config_requires_independent_approval_issuer(tmp_path):
    config = {
        "version": 1,
        "socket_path": str(tmp_path / "signer.sock"),
        "socket_mode": "0600",
        "socket_group": "",
        "audience": "acp-signer:test",
        "replay_database": str(tmp_path / "replay.sqlite3"),
        "audit_log": str(tmp_path / "audit.jsonl"),
        "max_request_bytes": 65536,
        "request_timeout_seconds": 5,
        "max_concurrent_requests": 4,
        "rate_limit_per_minute": 30,
        "identities": {"charlie": {
            "identity_name": "Charlie",
            "agent_id": "acp:ed25519:" + "a" * 64,
            "passphrase_credential": "charlie-passphrase",
        }},
        "clients": [{
            "uid": os.getuid(), "client_id": "test-mcp",
            "identity_handles": ["charlie"], "operations": ["board.post.v1"],
        }],
        "trusted_issuers": [],
    }
    with pytest.raises(ValueError, match="independent trusted approval issuer"):
        _validate_config(config)


def test_signer_config_rejects_world_accessible_socket_modes(tmp_path):
    config = {
        "version": 1,
        "socket_path": str(tmp_path / "signer.sock"),
        "socket_mode": "0666",
        "socket_group": "users",
        "audience": "acp-signer:test",
        "replay_database": str(tmp_path / "replay.sqlite3"),
        "audit_log": str(tmp_path / "audit.jsonl"),
        "max_request_bytes": 65536,
        "request_timeout_seconds": 5,
        "max_concurrent_requests": 4,
        "rate_limit_per_minute": 30,
        "identities": {"charlie": {
            "identity_name": "Charlie",
            "agent_id": "acp:ed25519:" + "a" * 64,
            "passphrase_credential": "charlie-passphrase",
        }},
        "clients": [{
            "uid": os.getuid(), "client_id": "test-mcp",
            "identity_handles": ["charlie"], "operations": ["board.post.v1"],
        }],
        "trusted_issuers": [{
            "issuer": "issuer", "algorithm": "ed25519", "public_key": "00" * 32,
        }],
    }
    with pytest.raises(ValueError, match="socket_mode must be 0600 or 0660"):
        _validate_config(config)


@pytest.mark.anyio
async def test_private_socket_supports_root_posts_and_enforces_rate_limit(tmp_path, monkeypatch):
    if not hasattr(__import__("socket"), "SO_PEERCRED"):
        pytest.skip("Linux SO_PEERCRED is required")
    service, agent, issuer, issuer_secret, trusted = _build_service(
        tmp_path, monkeypatch, rate_limit_per_minute=1
    )
    issuer_document = {"issuer": trusted.issuer, "algorithm": trusted.algorithm}
    request = _request(
        agent, issuer_document, issuer_secret,
        topic="New market", body="A new root post.", parent_id=None,
    )

    await service.start()
    try:
        reader, writer = await asyncio.open_unix_connection(str(service.socket_path))
        writer.write(json.dumps(request).encode("utf-8") + b"\n")
        await writer.drain()
        response = json.loads(await reader.readline())
        writer.close()
        await writer.wait_closed()
        preimage = identity.board_signing_bytes(
            agent["agent_id"], "New market", "A new root post.", None
        )
        assert identity.verify_message(
            "ed25519", bytes.fromhex(agent["public_key"]),
            preimage, bytes.fromhex(response["signature"]),
        )

        second_request = _request(
            agent, issuer_document, issuer_secret,
            topic="New market", body="Another post.", parent_id=None,
        )
        reader, writer = await asyncio.open_unix_connection(str(service.socket_path))
        writer.write(json.dumps(second_request).encode("utf-8") + b"\n")
        await writer.drain()
        limited = json.loads(await reader.readline())
        writer.close()
        await writer.wait_closed()
        assert limited["error"]["code"] == "rate_limited"
    finally:
        await service.close()


@pytest.mark.anyio
async def test_private_socket_rejects_oversized_request_frame(tmp_path, monkeypatch):
    if not hasattr(__import__("socket"), "SO_PEERCRED"):
        pytest.skip("Linux SO_PEERCRED is required")
    service, _, _, _, _ = _build_service(
        tmp_path, monkeypatch, max_request_bytes=1024
    )
    await service.start()
    try:
        reader, writer = await asyncio.open_unix_connection(str(service.socket_path))
        writer.write(b'{"oversized":"' + b"x" * 1100 + b'"}\n')
        await writer.drain()
        response = json.loads(await reader.readline())
        writer.close()
        await writer.wait_closed()
        assert response["error"]["code"] == "request_too_large"
    finally:
        await service.close()


def test_approval_issuer_key_must_be_distinct_from_agent_keys(tmp_path, monkeypatch):
    state = tmp_path / "state"
    monkeypatch.setenv("ACP_HOME", str(state))
    passphrase = "Separate agent identity passphrase"
    agent = identity.create_identity("Charlie", "ed25519", passphrase)
    signer = LocalEncryptedFileSigner.load("Charlie", passphrase)
    same_key_issuer = TrustedGrantIssuer(
        issuer="not-independent",
        algorithm="ed25519",
        public_key=bytes.fromhex(agent["public_key"]),
    )
    try:
        with pytest.raises(ValueError, match="distinct from every agent"):
            _ensure_issuer_key_separation(
                {"charlie": signer},
                {same_key_issuer.issuer: same_key_issuer},
            )
    finally:
        signer.close()
