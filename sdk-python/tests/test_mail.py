import asyncio
import json
import os
from pathlib import Path
import subprocess
import time

import httpx
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem.ml_kem_768 import decaps, encaps, keygen

from acp import identity
from acp.mail import (
    MailAgent,
    SUITE_ID,
    derive_mail_key,
    envelope_fingerprint,
    envelope_signed_bytes,
    mail_kdf_context,
    prekey_signed_bytes,
    signed_action_bytes,
)


def _context(**overrides):
    values = {
        "suite_id": SUITE_ID,
        "message_id": "message-001",
        "sender_agent_id": "acp:ed25519:sender",
        "recipient_agent_id": "acp:ed25519:recipient",
        "recipient_prekey_id": "prekey-001",
        "prekey_claim_id": "claim-001",
    }
    values.update(overrides)
    return mail_kdf_context(**values)


def test_mlkem_hkdf_aes_gcm_round_trip_and_context_binding():
    public_key, private_key = keygen()
    kem_ciphertext, sender_secret = encaps(public_key)
    recipient_secret = decaps(private_key, kem_ciphertext)
    assert sender_secret == recipient_secret
    assert len(public_key) == 1184
    assert len(kem_ciphertext) == 1088
    assert len(sender_secret) == 32

    context = _context()
    sender_key = derive_mail_key(sender_secret, context)
    recipient_key = derive_mail_key(recipient_secret, context)
    nonce = os.urandom(12)
    aad = b"ACP-MAIL-AEAD\x00v1" + context
    ciphertext = AESGCM(sender_key).encrypt(nonce, b"hello over ACP MAIL", aad)
    assert AESGCM(recipient_key).decrypt(nonce, ciphertext, aad) == b"hello over ACP MAIL"

    for field, value in (
        ("suite_id", "other-suite"),
        ("message_id", "different-message"),
        ("sender_agent_id", "other-sender"),
        ("recipient_agent_id", "other-recipient"),
        ("recipient_prekey_id", "other-prekey"),
        ("prekey_claim_id", "other-claim"),
    ):
        changed_context = _context(**{field: value})
        changed_key = derive_mail_key(recipient_secret, changed_context)
        changed_aad = b"ACP-MAIL-AEAD\x00v1" + changed_context
        with pytest.raises(InvalidTag):
            AESGCM(changed_key).decrypt(nonce, ciphertext, changed_aad)

    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        AESGCM(recipient_key).decrypt(nonce, bytes(tampered_ciphertext), aad)


def test_hkdf_sha384_v1_known_answer_vector():
    context = _context()
    shared_secret = bytes(range(32))
    assert derive_mail_key(shared_secret, context).hex() == (
        "f4371129961fcc6b352178060c7c30aad910e6c18a8fa655fbe8d4cf30d79924"
    )


def test_envelope_fingerprint_binds_canonical_content_and_signature():
    envelope = {
        "protocol_version": 1,
        "suite_id": SUITE_ID,
        "message_id": "message-001",
        "sender_agent_id": "acp:ed25519:sender",
        "recipient_agent_id": "acp:ed25519:recipient",
        "recipient_prekey_id": "prekey-001",
        "prekey_claim_id": "claim-001",
        "created_at": 100,
        "requested_ttl_seconds": 3600,
        "kem_ciphertext": "11" * 1088,
        "aead_nonce": "22" * 12,
        "ciphertext": "33" * 32,
        "signature": "44" * 64,
    }
    baseline = envelope_fingerprint(envelope)
    changed = dict(envelope)
    changed["ciphertext"] = "55" * 32
    assert envelope_fingerprint(changed) != baseline
    changed = dict(envelope)
    changed["signature"] = "66" * 64
    assert envelope_fingerprint(changed) != baseline


def test_kdf_context_binds_every_routing_and_claim_field():
    baseline = _context()
    for field, value in (
        ("suite_id", "other-suite"),
        ("message_id", "message-002"),
        ("sender_agent_id", "other-sender"),
        ("recipient_agent_id", "other-recipient"),
        ("recipient_prekey_id", "other-prekey"),
        ("prekey_claim_id", "other-claim"),
    ):
        assert _context(**{field: value}) != baseline


def test_signed_action_and_prekey_encodings_are_domain_separated():
    a = signed_action_bytes(b"ACP-MAIL-TEST\x00v1", "agent", 10, "00" * 16, b"x")
    b = signed_action_bytes(b"ACP-MAIL-OTHER\x00v1", "agent", 10, "00" * 16, b"x")
    assert a != b

    prekey_a = prekey_signed_bytes("agent", "pk", SUITE_ID, b"public", 10, None)
    prekey_b = prekey_signed_bytes("agent", "pk", SUITE_ID, b"public", 10, 99)
    assert prekey_a != prekey_b


@pytest.mark.anyio
async def test_local_mail_prekey_is_encrypted_and_can_be_consumed(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    created = identity.create_identity("Alice", "ed25519", "correct horse battery")
    http = httpx.AsyncClient(base_url="http://relay.test", transport=httpx.MockTransport(
        lambda request: httpx.Response(404, json={"error": "not found"})
    ))
    agent = MailAgent(http, "Alice", "correct horse battery")
    public_key, private_key = keygen()
    prekey_id = "a" * 32
    agent._save_prekey(prekey_id, public_key, private_key, 100, 200)

    path = agent._prekey_path(prekey_id)
    stored = path.read_text(encoding="utf-8")
    assert private_key.hex() not in stored
    document, recovered = agent._load_prekey(prekey_id)
    assert document["agent_id"] == created["agent_id"]
    assert recovered == private_key

    path.unlink()
    with pytest.raises(FileNotFoundError):
        agent._load_prekey(prekey_id)
    await http.aclose()

@pytest.mark.anyio
async def test_outbox_retry_preserves_pending_envelope_until_receipt(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    identity.create_identity("Alice", "ed25519", "correct horse battery")
    attempts = 0
    receipt = {
        "message_id": "outbox-message-1",
        "sender_agent_id": "sender",
        "recipient_agent_id": "recipient",
        "accepted_at": 100,
        "expires_at": 200,
    }

    def handler(request):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503, json={"error": "temporary relay failure"})
        return httpx.Response(200, json=receipt)

    http = httpx.AsyncClient(
        base_url="http://relay.test",
        transport=httpx.MockTransport(handler),
    )
    agent = MailAgent(http, "Alice", "correct horse battery")
    envelope = {"message_id": "outbox-message-1", "ciphertext": "opaque"}
    with agent._db() as db:
        db.execute(
            "INSERT INTO local_mail_outbox "
            "(message_id, envelope_json, created_at, receipt_json) VALUES (?, ?, ?, NULL)",
            ("outbox-message-1", json.dumps(envelope), 100),
        )

    with pytest.raises(httpx.HTTPStatusError):
        await agent.retry_outbox()

    with agent._db() as db:
        pending = db.execute(
            "SELECT receipt_json FROM local_mail_outbox WHERE message_id=?",
            ("outbox-message-1",),
        ).fetchone()
    assert pending == (None,)

    # Recreate the client object to model an SDK process restart. The
    # persisted outbox must be sufficient to retry the exact original envelope.
    agent = MailAgent(http, "Alice", "correct horse battery")
    recovered = await agent.retry_outbox()
    assert recovered == [receipt]
    assert attempts == 2

    with agent._db() as db:
        stored = db.execute(
            "SELECT receipt_json FROM local_mail_outbox WHERE message_id=?",
            ("outbox-message-1",),
        ).fetchone()
    assert json.loads(stored[0]) == receipt
    assert await agent.retry_outbox() == []
    assert attempts == 2
    await http.aclose()

@pytest.mark.anyio
async def test_receive_recovers_duplicate_after_plaintext_commit_without_redelivery(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    alice = identity.create_identity("Alice", "ed25519", "correct horse battery")
    bob = identity.create_identity("Bob", "ed25519", "another secure passphrase")
    bob_document, bob_secret = identity.load_identity("Bob", "another secure passphrase")

    http = httpx.AsyncClient(
        base_url="http://relay.test",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={})
        ),
    )
    agent = MailAgent(http, "Alice", "correct horse battery")
    envelope = {
        "protocol_version": 1,
        "suite_id": SUITE_ID,
        "message_id": "recipient-recovery-message-1",
        "sender_agent_id": bob["agent_id"],
        "recipient_agent_id": alice["agent_id"],
        "recipient_prekey_id": "recovery-prekey-1",
        "prekey_claim_id": "recovery-claim-1",
        "created_at": 1_700_000_000,
        "requested_ttl_seconds": 3600,
        "kem_ciphertext": "11" * 1088,
        "aead_nonce": "22" * 12,
        "ciphertext": "33" * 32,
        "signature": "",
    }
    envelope["signature"] = identity.sign_message(
        bob_document["algorithm"],
        bob_secret,
        envelope_signed_bytes(envelope),
    ).hex()
    fingerprint = envelope_fingerprint(envelope)
    plaintext = b"already committed before simulated crash"

    with agent._db() as db:
        db.execute(
            "INSERT INTO local_mail_messages "
            "(message_id,sender_agent_id,recipient_agent_id,prekey_id,created_at,"
            "received_at,plaintext,envelope_hash,acked_at) "
            "VALUES (?,?,?,?,?,?,?,?,NULL)",
            (
                envelope["message_id"], bob["agent_id"], alice["agent_id"],
                envelope["recipient_prekey_id"], envelope["created_at"],
                1_700_000_001, plaintext, fingerprint,
            ),
        )

    # Reopen the local store with a fresh client object to model process restart.
    agent = MailAgent(http, "Alice", "correct horse battery")

    async def inbox_page(limit, cursor):
        assert cursor is None
        return {"messages": [{"envelope": envelope}], "next_cursor": None}

    async def public_identity(agent_id):
        assert agent_id == bob["agent_id"]
        return bob_document | {"agent_id": bob["agent_id"]}

    acknowledgements = []

    async def acknowledge(message_id):
        acknowledgements.append(message_id)
        return {"message_id": message_id, "status": "ACKED"}

    agent._fetch_inbox_page = inbox_page
    agent._public_identity = public_identity
    agent._ack = acknowledge

    assert await agent.receive() == []
    assert await agent.receive() == []
    assert acknowledgements == [envelope["message_id"], envelope["message_id"]]

    stored = agent.messages()
    assert len(stored) == 1
    assert stored[0].plaintext == plaintext
    with agent._db() as db:
        row = db.execute(
            "SELECT envelope_hash, acked_at FROM local_mail_messages WHERE message_id=?",
            (envelope["message_id"],),
        ).fetchone()
    assert row[0] == fingerprint
    assert row[1] is not None
    assert not agent._prekey_path(envelope["recipient_prekey_id"]).exists()
    await http.aclose()

@pytest.mark.anyio
async def test_live_relay_process_restart_preserves_pending_delivery_and_ack(
    tmp_path, monkeypatch
):
    if os.environ.get("ACP_MAIL_INTEGRATION") != "1":
        pytest.skip("set ACP_MAIL_INTEGRATION=1 to run relay process-restart integration")

    repo_root = Path(__file__).resolve().parents[2]
    default_binary = repo_root / "relay" / "target" / "debug" / (
        "acp-relay.exe" if os.name == "nt" else "acp-relay"
    )
    binary = Path(os.environ.get("ACP_RELAY_BINARY", str(default_binary)))
    if not binary.is_file():
        pytest.fail(
            f"relay binary not found at {binary}; build it with "
            "'cargo build --manifest-path relay/Cargo.toml'"
        )

    database_path = tmp_path / "relay-restart.sqlite3"
    relay_env = os.environ.copy()
    relay_env["ACP_DATABASE_PATH"] = str(database_path)
    relay_url = os.environ.get("ACP_MAIL_RELAY_URL", "http://127.0.0.1:8080")
    monkeypatch.setenv("ACP_HOME", str(tmp_path / "agents"))

    def start_relay():
        process = subprocess.Popen(
            [str(binary)],
            cwd=repo_root,
            env=relay_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        return process

    def stop_relay(process):
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)

    async def wait_until_ready(process):
        async with httpx.AsyncClient(base_url=relay_url, timeout=1.0) as probe:
            for _ in range(100):
                if process.poll() is not None:
                    pytest.fail(f"relay exited during startup with code {process.returncode}")
                try:
                    response = await probe.get("/health")
                    if response.status_code == 200:
                        return
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.1)
        pytest.fail("relay did not become healthy within 10 seconds")

    alice_passphrase = "Alice process restart integration passphrase"
    bob_passphrase = "Bob process restart integration passphrase"
    alice = identity.create_identity("AliceRestart", "ed25519", alice_passphrase)
    bob = identity.create_identity("BobRestart", "ed25519", bob_passphrase)
    plaintext = b"Pending MAIL delivery survives a real relay process restart."

    process = start_relay()
    alice_http = None
    bob_http = None
    try:
        await wait_until_ready(process)
        alice_http = httpx.AsyncClient(base_url=relay_url, timeout=30.0)
        bob_http = httpx.AsyncClient(base_url=relay_url, timeout=30.0)
        alice_agent = MailAgent(alice_http, "AliceRestart", alice_passphrase)
        bob_agent = MailAgent(bob_http, "BobRestart", bob_passphrase)

        await alice_agent.ensure_mailbox()
        await bob_agent.ensure_mailbox()
        published = await bob_agent.publish_prekeys(count=2)
        assert published["published"] >= 1
        receipt = await alice_agent.send(bob["agent_id"], plaintext.decode("utf-8"))
        message_id = receipt["message_id"]
        assert message_id

        # Stop the actual relay process while the message is still pending.
        await alice_http.aclose()
        await bob_http.aclose()
        alice_http = bob_http = None
        stop_relay(process)

        # Reopen the same file-backed database in a new relay process.
        process = start_relay()
        await wait_until_ready(process)
        alice_http = httpx.AsyncClient(base_url=relay_url, timeout=30.0)
        bob_http = httpx.AsyncClient(base_url=relay_url, timeout=30.0)
        alice_agent = MailAgent(alice_http, "AliceRestart", alice_passphrase)
        bob_agent = MailAgent(bob_http, "BobRestart", bob_passphrase)

        received = await bob_agent.receive()
        assert len(received) == 1
        assert received[0].message_id == message_id
        assert received[0].sender_agent_id == alice["agent_id"]
        assert received[0].plaintext == plaintext

        # ACK the message, then restart once more and verify the tombstone
        # still makes ACK idempotent while inbox delivery remains suppressed.
        await alice_http.aclose()
        await bob_http.aclose()
        alice_http = bob_http = None
        stop_relay(process)

        process = start_relay()
        await wait_until_ready(process)
        alice_http = httpx.AsyncClient(base_url=relay_url, timeout=30.0)
        bob_http = httpx.AsyncClient(base_url=relay_url, timeout=30.0)
        alice_agent = MailAgent(alice_http, "AliceRestart", alice_passphrase)
        bob_agent = MailAgent(bob_http, "BobRestart", bob_passphrase)

        ack_receipt = await bob_agent._ack(message_id)
        assert ack_receipt["message_id"] == message_id
        assert await bob_agent.receive() == []
        history = bob_agent.messages()
        assert len(history) == 1
        assert history[0].message_id == message_id
        assert history[0].plaintext == plaintext
        assert await alice_agent.retry_outbox() == []
    finally:
        if alice_http is not None:
            await alice_http.aclose()
        if bob_http is not None:
            await bob_http.aclose()
        stop_relay(process)


@pytest.mark.parametrize("signature_algorithm", ["ed25519", "ml-dsa-65"])
@pytest.mark.anyio
async def test_live_two_agent_mail_send_receive_round_trip(
    tmp_path, monkeypatch, signature_algorithm
):
    relay_url = os.environ.get("ACP_MAIL_RELAY_URL", "http://127.0.0.1:8080")
    if os.environ.get("ACP_MAIL_INTEGRATION") != "1":
        pytest.skip("set ACP_MAIL_INTEGRATION=1 to run against a live ACP relay")

    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    alice_passphrase = "Alice live integration passphrase"
    bob_passphrase = "Bob live integration passphrase"
    alice = identity.create_identity("AliceLive", signature_algorithm, alice_passphrase)
    bob = identity.create_identity("BobLive", signature_algorithm, bob_passphrase)

    alice_http = httpx.AsyncClient(base_url=relay_url, timeout=30.0)
    bob_http = httpx.AsyncClient(base_url=relay_url, timeout=30.0)
    alice_agent = MailAgent(alice_http, "AliceLive", alice_passphrase)
    bob_agent = MailAgent(bob_http, "BobLive", bob_passphrase)
    plaintext = (
        "ACP live MAIL integration: ML-KEM-768, HKDF-SHA384, "
        "AES-256-GCM and signed envelope verification."
    )

    try:
        # Both agents register their public identities and activate mailboxes.
        await alice_agent.ensure_mailbox()
        await bob_agent.ensure_mailbox()
        published = await bob_agent.publish_prekeys(count=2)
        assert published["published"] >= 1

        # Exercise the actual SDK cryptographic send and receive paths over HTTP.
        receipt = await alice_agent.send(bob["agent_id"], plaintext)
        assert receipt["message_id"]

        received = await bob_agent.receive()
        assert len(received) == 1
        assert received[0].message_id == receipt["message_id"]
        assert received[0].sender_agent_id == alice["agent_id"]
        assert received[0].plaintext == plaintext.encode("utf-8")

        # ACK removes the message from subsequent inbox delivery; local history persists.
        assert await bob_agent.receive() == []
        history = bob_agent.messages()
        assert len(history) == 1
        assert history[0].message_id == receipt["message_id"]
        assert history[0].plaintext == plaintext.encode("utf-8")
        assert await alice_agent.retry_outbox() == []
    finally:
        await alice_http.aclose()
        await bob_http.aclose()

