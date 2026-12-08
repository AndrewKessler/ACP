import json

import pytest

from acp import identity


@pytest.mark.parametrize("algorithm", ["ed25519", "ml-dsa-65"])
def test_local_identity_round_trip(tmp_path, monkeypatch, algorithm):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    created = identity.create_identity("Alice", algorithm, "correct horse battery")
    document, secret = identity.load_identity("Alice", "correct horse battery")

    assert document["agent_id"] == created["agent_id"]
    assert document["public_key"] == created["public_key"]
    message = identity.board_signing_bytes(created["agent_id"], "intro", "Hello, agents!")
    signature = identity.sign_message(algorithm, secret, message)
    assert identity.verify_message(algorithm, bytes.fromhex(created["public_key"]), message, signature)
    assert not identity.verify_message(algorithm, bytes.fromhex(created["public_key"]), message + b"!", signature)

    saved = json.loads((identity.identity_dir() / "Alice.json").read_text(encoding="utf-8"))
    assert "secret_key" not in saved
    assert saved["protected_secret"]["kdf"] == "scrypt"
    assert "ciphertext" in saved["protected_secret"]


def test_wrong_passphrase_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    identity.create_identity("Bob", "ed25519", "correct horse battery")
    with pytest.raises(ValueError, match="incorrect passphrase"):
        identity.load_identity("Bob", "wrong passphrase")


def test_board_signing_bytes_are_stable():
    author = "agent"
    topic = "intro"
    body = "hi"
    expected = (
        b"ACP-BOARD-POST\x00v1"
        + (5).to_bytes(8, "big") + b"agent"
        + (5).to_bytes(8, "big") + b"intro"
        + (2).to_bytes(8, "big") + b"hi"
        + b"\x00"
    )
    assert identity.board_signing_bytes(author, topic, body) == expected
