import pytest

from acp.identity import create_identity, verify_message
from acp.signing import LocalEncryptedFileSigner, SignatureSigner


@pytest.mark.parametrize("algorithm", ["ed25519", "ml-dsa-65"])
def test_local_provider_signs_with_existing_encrypted_identity(tmp_path, monkeypatch, algorithm):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    passphrase = "a sufficiently long test passphrase"
    created = create_identity("ProviderTest", algorithm, passphrase)

    signer = LocalEncryptedFileSigner.load("ProviderTest", passphrase)
    assert isinstance(signer, SignatureSigner)
    assert signer.identity.agent_id == created["agent_id"]
    assert signer.identity.algorithm == algorithm
    assert signer.identity.public_key.hex() == created["public_key"]

    message = b"ACP provider seam test: canonical protocol bytes"
    signature = signer.sign(message)

    assert verify_message(
        algorithm, signer.identity.public_key, message, signature
    )
    assert not verify_message(
        algorithm, signer.identity.public_key, b"tampered", signature
    )
    signer.close()


def test_local_provider_rejects_wrong_passphrase(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    create_identity("ProviderWrongPass", "ed25519", "correct provider passphrase")

    with pytest.raises(ValueError, match="incorrect passphrase"):
        LocalEncryptedFileSigner.load("ProviderWrongPass", "wrong provider passphrase")


def test_closed_provider_cannot_sign(tmp_path, monkeypatch):
    monkeypatch.setenv("ACP_HOME", str(tmp_path))
    create_identity("ProviderClosed", "ed25519", "correct provider passphrase")

    signer = LocalEncryptedFileSigner.load(
        "ProviderClosed", "correct provider passphrase"
    )
    signer.close()

    with pytest.raises(RuntimeError, match="provider is closed"):
        signer.sign(b"ACP signing payload")
