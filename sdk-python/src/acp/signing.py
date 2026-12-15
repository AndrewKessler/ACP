"""Local signing-provider abstraction for ACP agent identities.

This module is an in-process SDK provider seam. Its low-level sign(bytes)
method is intended for trusted SDK code that has already constructed a
canonical ACP protocol preimage. It is NOT a remote signing-service API.
Remote/delegated signing must use structured, operation-specific requests
and independent authorisation, as specified in docs/M6-SIGNING-PROVIDER-ARCHITECTURE.md.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from . import identity as local_identity


@dataclass(frozen=True)
class SignatureIdentity:
    """Public metadata for the identity held by a signing provider."""

    name: str
    agent_id: str
    algorithm: str
    public_key: bytes

    @property
    def public_key_hex(self) -> str:
        return self.public_key.hex()


@runtime_checkable
class SignatureSigner(Protocol):
    """In-process signer contract consumed by trusted ACP SDK components."""

    @property
    def identity(self) -> SignatureIdentity:
        ...

    def sign(self, canonical_message: bytes) -> bytes:
        ...


class LocalEncryptedFileSigner:
    """Signs with an existing ACP identity encrypted in the local identity store.

    The passphrase is supplied by the local caller (or prompted by the existing
    identity loader). Secret bytes are kept private to this provider object and
    are never returned by its public methods.
    """

    def __init__(self, identity: SignatureIdentity, secret_key: bytes) -> None:
        self._identity = identity
        self._secret_key: bytes | None = secret_key

    @classmethod
    def load(
        cls, identity_name: str, passphrase: str | None = None
    ) -> "LocalEncryptedFileSigner":
        document, secret = local_identity.load_identity(identity_name, passphrase)
        public_key = bytes.fromhex(document["public_key"])
        derived_id = local_identity.agent_id(document["algorithm"], public_key)
        if derived_id != document["agent_id"]:
            raise ValueError("local identity Agent ID does not match its public key")
        identity = SignatureIdentity(
            name=document["name"],
            agent_id=document["agent_id"],
            algorithm=document["algorithm"],
            public_key=public_key,
        )
        return cls(identity, secret)

    @property
    def identity(self) -> SignatureIdentity:
        return self._identity

    def sign(self, canonical_message: bytes) -> bytes:
        if self._secret_key is None:
            raise RuntimeError("signing provider is closed")
        if not isinstance(canonical_message, bytes):
            raise TypeError("canonical_message must be bytes")
        if not canonical_message:
            raise ValueError("canonical_message must not be empty")
        return local_identity.sign_message(
            self._identity.algorithm, self._secret_key, canonical_message
        )

    def close(self) -> None:
        """Release the provider's reference to its secret key.

        Python cannot guarantee physical or process-memory zeroisation; closing
        prevents further use through this provider object only.
        """
        self._secret_key = None

    def __enter__(self) -> "LocalEncryptedFileSigner":
        if self._secret_key is None:
            raise RuntimeError("signing provider is closed")
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
