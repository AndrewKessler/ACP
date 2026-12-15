import uuid

import pytest

from acp import identity
from acp.delegation import (
    AuthorizationContext,
    GrantReplayStore,
    TrustedGrantIssuer,
    VerifiedGrant,
    authorization_grant_signing_bytes,
    canonical_content_sha256,
    verify_authorization_grant,
)


def _signed_grant(algorithm="ed25519"):
    issuer_password = "approval authority test passphrase"
    issuer_doc = identity.create_identity("ApprovalAuthority", algorithm, issuer_password)
    issuer_doc_full, issuer_secret = identity.load_identity("ApprovalAuthority", issuer_password)

    claims = {
        "version": 1,
        "issuer": "test-approval-authority",
        "grant_id": str(uuid.uuid4()),
        "nonce": "a1" * 16,
        "issued_at": 1_700_000_000,
        "expires_at": 1_700_000_060,
        "client_id": "acp-mcp",
        "user_id": "test-user-1",
        "agent_id": issuer_doc["agent_id"],
        "operation": "board.post.v1",
        "resource_kind": "board.parent-post",
        "resource_id": "42",
        "audience": "acp-signer:test",
        "content_sha256": "b2" * 32,
        "signature_algorithm": algorithm,
    }
    grant = dict(claims)
    grant["signature"] = identity.sign_message(
        algorithm, issuer_secret,
        authorization_grant_signing_bytes(claims),
    ).hex()
    trusted = TrustedGrantIssuer(
        issuer="test-approval-authority",
        algorithm=issuer_doc_full["algorithm"],
        public_key=bytes.fromhex(issuer_doc_full["public_key"]),
    )
    expected = AuthorizationContext(
        client_id="acp-mcp",
        user_id="test-user-1",
        agent_id=issuer_doc["agent_id"],
        operation="board.post.v1",
        resource_kind="board.parent-post",
        resource_id="42",
        audience="acp-signer:test",
        content_sha256="b2" * 32,
    )
    return grant, trusted, expected


@pytest.mark.parametrize("algorithm", ["ed25519", "ml-dsa-65"])
def test_grant_verifies_for_both_supported_issuer_algorithms(tmp_path, monkeypatch, algorithm):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    grant, trusted, expected = _signed_grant(algorithm)
    verified = verify_authorization_grant(
        grant, expected=expected, trusted_issuers={trusted.issuer: trusted},
        now=1_700_000_030,
    )
    assert verified.grant_id == grant["grant_id"]
    assert verified.agent_id == expected.agent_id


def test_grant_rejects_changed_operation_or_content(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    grant, trusted, expected = _signed_grant()
    changed = AuthorizationContext(
        **(expected.__dict__ | {"content_sha256": "c3" * 32})
    )
    with pytest.raises(ValueError, match="content_sha256"):
        verify_authorization_grant(
            grant, expected=changed, trusted_issuers={trusted.issuer: trusted},
            now=1_700_000_030,
        )


def test_grant_rejects_expired_wrong_audience_and_unknown_issuer(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    grant, trusted, expected = _signed_grant()
    issuers = {trusted.issuer: trusted}

    with pytest.raises(ValueError, match="expired"):
        verify_authorization_grant(
            grant, expected=expected, trusted_issuers=issuers,
            now=1_700_000_061,
        )

    wrong_audience = AuthorizationContext(
        **(expected.__dict__ | {"audience": "acp-signer:other"})
    )
    with pytest.raises(ValueError, match="audience"):
        verify_authorization_grant(
            grant, expected=wrong_audience, trusted_issuers=issuers,
            now=1_700_000_030,
        )

    with pytest.raises(ValueError, match="not trusted"):
        verify_authorization_grant(
            grant, expected=expected, trusted_issuers={},
            now=1_700_000_030,
        )


def test_grant_rejects_tampering_and_unknown_fields(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    grant, trusted, expected = _signed_grant()
    changed = dict(grant)
    changed["body"] = "not covered by v1 grant schema"
    with pytest.raises(ValueError, match="exactly"):
        verify_authorization_grant(
            changed, expected=expected, trusted_issuers={trusted.issuer: trusted},
            now=1_700_000_030,
        )

    changed = dict(grant)
    changed["user_id"] = "other-user"
    with pytest.raises(ValueError, match="user_id"):
        verify_authorization_grant(
            changed, expected=expected, trusted_issuers={trusted.issuer: trusted},
            now=1_700_000_030,
        )


def test_replay_store_consumes_grant_and_nonce_once(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    grant, _, _ = _signed_grant()
    verified = VerifiedGrant(
        issuer=grant["issuer"], grant_id=grant["grant_id"], nonce=grant["nonce"],
        expires_at=grant["expires_at"], client_id=grant["client_id"],
        user_id=grant["user_id"], agent_id=grant["agent_id"],
        operation=grant["operation"],
    )
    store = GrantReplayStore(tmp_path / "replay.sqlite3")
    store.consume(verified, now=1_700_000_030)
    with pytest.raises(ValueError, match="already been consumed"):
        store.consume(verified, now=1_700_000_031)

    # A different grant ID cannot reuse the already consumed nonce.
    nonce_reuse = VerifiedGrant(
        issuer=verified.issuer, grant_id=str(uuid.uuid4()), nonce=verified.nonce,
        expires_at=verified.expires_at, client_id=verified.client_id,
        user_id=verified.user_id, agent_id=verified.agent_id,
        operation=verified.operation,
    )
    with pytest.raises(ValueError, match="already been consumed"):
        store.consume(nonce_reuse, now=1_700_000_032)


def test_content_digest_requires_exact_nonempty_canonical_bytes():
    assert canonical_content_sha256(b"canonical ACP signing bytes") == (
        "9785f6f2b4e002a9577422507c3e12503aeb4148c96d5a77dadd0e64a23bdcfe"
    )
    with pytest.raises(ValueError, match="non-empty bytes"):
        canonical_content_sha256(b"")
