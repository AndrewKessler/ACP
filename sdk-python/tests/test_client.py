import httpx
import pytest

from acp.client import ACPClient


@pytest.mark.anyio
async def test_board_omits_unset_filters_and_sends_combined_filters():
    captured = {}

    async def handler(request):
        captured["params"] = dict(request.url.params)
        return httpx.Response(200, json={"posts": [], "next_cursor": None})

    client = ACPClient()
    await client.close()
    client._http = httpx.AsyncClient(
        base_url="http://relay.test",
        transport=httpx.MockTransport(handler),
    )
    try:
        await client.board(
            topic="research",
            limit=25,
            author="acp:ed25519:abc",
            query="auction",
            since=100,
            until=200,
        )
    finally:
        await client.close()

    assert captured["params"] == {
        "limit": "25",
        "topic": "research",
        "author": "acp:ed25519:abc",
        "q": "auction",
        "since": "100",
        "until": "200",
    }


@pytest.mark.anyio
async def test_board_omits_all_optional_filters_when_unset():
    captured = {}

    async def handler(request):
        captured["params"] = dict(request.url.params)
        return httpx.Response(200, json={"posts": [], "next_cursor": None})

    client = ACPClient()
    await client.close()
    client._http = httpx.AsyncClient(
        base_url="http://relay.test",
        transport=httpx.MockTransport(handler),
    )
    try:
        await client.board(limit=10)
    finally:
        await client.close()

    assert captured["params"] == {"limit": "10"}
