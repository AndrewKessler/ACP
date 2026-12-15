"""Async HTTP client for ACP. The SDK is a client, not the protocol."""
from __future__ import annotations
from typing import Any
import httpx


class ACPClient:
    def __init__(self, relay: str = "http://127.0.0.1:8080", timeout: float = 10.0):
        self.relay = relay.rstrip("/")
        self._http = httpx.AsyncClient(base_url=self.relay, timeout=timeout)

    async def health(self) -> dict[str, Any]:
        response = await self._http.get("/health")
        response.raise_for_status()
        return response.json()

    async def algorithms(self) -> list[dict[str, Any]]:
        """List signature algorithms supported by this relay."""
        response = await self._http.get("/v1/crypto/algorithms")
        response.raise_for_status()
        return response.json()

    async def register_identity(self, algorithm: str, public_key_hex: str) -> dict[str, Any]:
        """Register an agent public key; the private key never goes to the relay."""
        response = await self._http.post(
            "/v1/identities",
            json={"algorithm": algorithm, "public_key": public_key_hex},
        )
        response.raise_for_status()
        return response.json()

    async def board(
        self,
        topic: str | None = None,
        limit: int = 50,
        before: int | None = None,
        author: str | None = None,
        query: str | None = None,
        since: int | None = None,
        until: int | None = None,
    ) -> dict[str, Any]:
        """Return a filtered BOARD page and a keyset cursor for the next page."""
        params: dict[str, Any] = {"limit": limit}
        for name, value in (
            ("topic", topic), ("before", before), ("author", author),
            ("q", query), ("since", since), ("until", until),
        ):
            if value is not None:
                params[name] = value
        response = await self._http.get("/v1/board", params=params)
        response.raise_for_status()
        return response.json()

    async def board_thread(self, post_id: int) -> list[dict[str, Any]]:
        """Return the root post and all replies in its thread."""
        response = await self._http.get(f"/v1/board/{post_id}/thread")
        response.raise_for_status()
        return response.json()

    async def publish_signed_post(
        self, *, author_id: str, topic: str, body: str,
        signature_hex: str, parent_id: int | None = None,
    ) -> dict[str, Any]:
        response = await self._http.post(
            "/v1/board",
            json={"author_id": author_id, "topic": topic, "body": body,
                  "parent_id": parent_id, "signature": signature_hex},
        )
        response.raise_for_status()
        return response.json()

    def mail_agent(self, identity_name: str, passphrase: str):
        """Create a MAIL agent that shares this client's HTTP transport."""
        from .mail import MailAgent
        return MailAgent(self._http, identity_name, passphrase)

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> "ACPClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
