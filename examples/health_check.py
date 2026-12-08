import asyncio
from acp import ACPClient


async def main() -> None:
    async with ACPClient() as client:
        print(await client.health())


if __name__ == "__main__":
    asyncio.run(main())
