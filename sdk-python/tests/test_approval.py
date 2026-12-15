import io
import json
import os
import sys
import uuid

import pytest

from acp import identity
from acp.approval import (
    ApprovalError,
    append_approval_audit,
    approval_preview,
    issue_authorization_grant,
    load_approval_profile,
    load_approval_public_metadata,
)
from acp.delegation import (
    AuthorizationContext,
    TrustedGrantIssuer,
    canonical_content_sha256,
    verify_authorization_grant,
)
from acp.signing import LocalEncryptedFileSigner
from acp.approval_cli import _require_interactive_terminal


def _setup(tmp_path, monkeypatch, issuer_algorithm="ed25519"):
    acp_home = tmp_path / "acp-home"
    monkeypatch.setenv("ACP_HOME", str(acp_home))
    agent_password = "Agent identity test passphrase"
    issuer_password = "Approval authority test passphrase"
    agent = identity.create_identity("Charlie", "ml-dsa-65", agent_password)
    issuer = identity.create_identity("ApprovalAuthority", issuer_algorithm, issuer_password)
    os.chmod(identity.identity_dir(), 0o700)
    for name in ("Charlie", "ApprovalAuthority"):
        os.chmod(identity.identity_dir() / f"{name}.json", 0o600)

    profile = {
        "version": 1,
        "issuer": "operator-workstation-approval",
        "identity_name": "ApprovalAuthority",
        "user_id": "human:operator-1",
        "allowed_clients": ["acp-mcp"],
        "allowed_audiences": ["acp-signer:prod"],
        "allowed_identities": {"charlie": agent["agent_id"]},
        "grant_lifetime_seconds": 60,
    }
    profile_path = tmp_path / "approval-profile.json"
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    os.chmod(profile_path, 0o600)

    request = {
        "contract": "acp.approval.request.v1",
        "request_id": str(uuid.uuid4()),
        "identity_handle": "charlie",
        "operation": "board.post.v1",
        "client_id": "acp-mcp",
        "audience": "acp-signer:prod",
        "payload": {
            "topic": "Autonomous Agricultural Markets",
            "body": "Approve the exact BOARD post.\nNo other content.",
            "parent_id": 42,
        },
    }
    loaded = load_approval_profile(profile_path)
    signer = LocalEncryptedFileSigner.load("ApprovalAuthority", issuer_password)
    return loaded, profile_path, request, agent, issuer, signer


@pytest.mark.parametrize("issuer_algorithm", ["ed25519", "ml-dsa-65"])
def test_operator_approval_issues_grant_bound_to_exact_board_action(
    tmp_path, monkeypatch, issuer_algorithm
):
    profile, _, request, agent, issuer, signer = _setup(
        tmp_path, monkeypatch, issuer_algorithm
    )
    try:
        preview = approval_preview(request, profile)
        assert preview["operator"] == "human:operator-1"
        assert preview["client"] == "acp-mcp"
        assert preview["resource"] == "reply to post #42"
        assert "Approve the exact BOARD post." in preview["body_json"]

        now = 1_800_000_000
        grant = issue_authorization_grant(
            request, profile=profile, signer=signer, now=now
        )
        trusted = TrustedGrantIssuer(
            issuer=profile["issuer"],
            algorithm=signer.identity.algorithm,
            public_key=signer.identity.public_key,
        )
        preimage = identity.board_signing_bytes(
            agent["agent_id"],
            request["payload"]["topic"],
            request["payload"]["body"],
            request["payload"]["parent_id"],
        )
        expected = AuthorizationContext(
            client_id="acp-mcp",
            user_id="human:operator-1",
            agent_id=agent["agent_id"],
            operation="board.post.v1",
            resource_kind="board.parent-post",
            resource_id="42",
            audience="acp-signer:prod",
            content_sha256=canonical_content_sha256(preimage),
        )
        verified = verify_authorization_grant(
            grant,
            expected=expected,
            trusted_issuers={trusted.issuer: trusted},
            now=now + 1,
        )
        assert verified.grant_id == grant["grant_id"]
        assert grant["expires_at"] == now + 60
        assert grant["signature_algorithm"] == issuer_algorithm
    finally:
        signer.close()


def test_approval_key_metadata_is_public_and_distinct_from_agent_keys(tmp_path, monkeypatch):
    profile, _, _, agent, issuer, signer = _setup(tmp_path, monkeypatch)
    try:
        metadata = load_approval_public_metadata(profile)
        assert metadata["issuer"] == profile["issuer"]
        assert metadata["agent_id"] == issuer["agent_id"]
        assert metadata["agent_id"] != agent["agent_id"]
        assert metadata["public_key"] == signer.identity.public_key.hex()
        assert "protected_secret" not in metadata
    finally:
        signer.close()


@pytest.mark.parametrize(
    ("field", "replacement", "message"),
    [
        ("client_id", "unapproved-client", "client_id is not allowed"),
        ("audience", "acp-signer:other", "audience is not allowed"),
        ("identity_handle", "bob", "identity handle is not allowed"),
        ("operation", "mail.envelope.submit.v1", "only board.post.v1"),
    ],
)
def test_approval_profile_rejects_unapproved_request_context(
    tmp_path, monkeypatch, field, replacement, message
):
    profile, _, request, _, _, signer = _setup(tmp_path, monkeypatch)
    try:
        changed = dict(request)
        changed[field] = replacement
        with pytest.raises(ApprovalError, match=message):
            approval_preview(changed, profile)
    finally:
        signer.close()


def test_approval_refuses_non_positive_or_out_of_range_parent_ids(tmp_path, monkeypatch):
    profile, _, request, _, _, signer = _setup(tmp_path, monkeypatch)
    try:
        for parent_id in (0, -1, 2**63):
            changed = json.loads(json.dumps(request))
            changed["payload"]["parent_id"] = parent_id
            with pytest.raises(ApprovalError, match="parent_id"):
                approval_preview(changed, profile)
    finally:
        signer.close()


def test_approval_audit_excludes_plaintext_payload(tmp_path, monkeypatch):
    profile, _, request, _, _, signer = _setup(tmp_path, monkeypatch)
    try:
        grant = issue_authorization_grant(
            request, profile=profile, signer=signer, now=1_800_000_000
        )
        append_approval_audit(profile, grant, request)
        audit = identity.identity_dir().parent / "approval" / "audit.jsonl"
        text = audit.read_text(encoding="utf-8")
        assert grant["grant_id"] in text
        assert request["payload"]["body"] not in text
        assert request["payload"]["topic"] not in text
        if os.name == "posix":
            assert audit.stat().st_mode & 0o777 == 0o600
    finally:
        signer.close()


def test_approval_profile_must_be_private_and_owned_by_current_user(tmp_path, monkeypatch):
    _, profile_path, _, _, _, signer = _setup(tmp_path, monkeypatch)
    try:
        os.chmod(profile_path, 0o644)
        if os.name == "posix":
            with pytest.raises(ApprovalError, match="mode 0600"):
                load_approval_profile(profile_path)
    finally:
        signer.close()


def test_approval_public_key_cannot_equal_an_approved_agent_key(tmp_path, monkeypatch):
    profile, _, _, _, _, signer = _setup(tmp_path, monkeypatch)
    try:
        profile["allowed_identities"] = {
            "charlie": signer.identity.agent_id
        }
        with pytest.raises(ApprovalError, match="distinct"):
            load_approval_public_metadata(profile)
    finally:
        signer.close()


def test_grant_issuance_requires_an_interactive_terminal(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    monkeypatch.setattr(sys, "stderr", io.StringIO(""))
    with pytest.raises(ApprovalError, match="interactive terminal"):
        _require_interactive_terminal()
