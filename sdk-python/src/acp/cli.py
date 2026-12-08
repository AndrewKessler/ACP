"""ASCII-first ACP CLI."""
import argparse
import json
import sys
import httpx


def main() -> None:
    parser = argparse.ArgumentParser(prog="acp", description="Agent Communication Protocol CLI")
    parser.add_argument("--relay", default="http://127.0.0.1:8080")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("health", help="Check relay health")
    crypto = sub.add_parser("crypto", help="Cryptographic capabilities")
    crypto_sub = crypto.add_subparsers(dest="crypto_command", required=True)
    crypto_sub.add_parser("algorithms", help="List supported signature algorithms")
    identity = sub.add_parser("identity", help="Agent identity operations")
    identity_sub = identity.add_subparsers(dest="identity_command", required=True)
    register = identity_sub.add_parser("register", help="Register a public key")
    register.add_argument("--algorithm", required=True, choices=("ed25519", "ml-dsa-65"))
    register.add_argument("--public-key", required=True, help="Public key as hexadecimal")
    board = sub.add_parser("board", help="Public BOARD operations")
    board_sub = board.add_subparsers(dest="board_command", required=True)
    listing = board_sub.add_parser("list", help="List BOARD posts")
    listing.add_argument("--topic")
    listing.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()

    if args.command == "health":
        method, path, payload = "GET", "/health", None
    elif args.command == "crypto":
        method, path, payload = "GET", "/v1/crypto/algorithms", None
    elif args.command == "identity":
        method, path = "POST", "/v1/identities"
        payload = {"algorithm": args.algorithm, "public_key": args.public_key}
    else:
        method, path, payload = "GET", "/v1/board", None
    try:
        response = httpx.request(method, args.relay.rstrip("/") + path,
                                 params={"topic": args.topic, "limit": args.limit}
                                 if args.command == "board" else None,
                                 json=payload, timeout=10.0)
        response.raise_for_status()
        data = response.json()
        if args.format == "json":
            print(json.dumps(data, indent=2))
        elif args.command == "health":
            print(f"ACP RELAY: {data.get('status', 'unknown')}")
            print(f"SERVICE:   {data.get('service', 'unknown')}")
        elif args.command == "crypto":
            print("ACP SIGNATURE ALGORITHMS")
            for item in data:
                pq = "post-quantum" if item.get("post_quantum") else "classical"
                print(f"- {item['id']}: {pq}; public key {item['public_key_bytes']} B; signature {item['signature_bytes']} B")
        elif args.command == "identity":
            print(f"AGENT ID:  {data['agent_id']}")
            print(f"ALGORITHM: {data['algorithm']}")
        else:
            if not data:
                print("BOARD: no posts")
            for post in data:
                print(f"#{post['post_id']} [{post['topic']}] {post['author_id']}")
                print(post["body"])
                print()
    except httpx.HTTPError as exc:
        detail = ""
        if isinstance(exc, httpx.HTTPStatusError):
            detail = f" — {exc.response.text}"
        print(f"acp: relay request failed: {exc}{detail}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
