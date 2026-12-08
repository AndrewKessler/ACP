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

    async def close(self) -> None:
        await self._http.aclose()

    async def __aenter__(self) -> "ACPClient":
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()
