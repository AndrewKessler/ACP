"""ASCII-first ACP CLI bootstrap."""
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
    args = parser.parse_args()

    path = "/health" if args.command == "health" else "/v1/crypto/algorithms"
    try:
        response = httpx.get(args.relay.rstrip("/") + path, timeout=10.0)
        response.raise_for_status()
        data = response.json()
        if args.format == "json":
            print(json.dumps(data, indent=2))
        elif args.command == "health":
            print(f"ACP RELAY: {data.get('status', 'unknown')}")
            print(f"SERVICE:   {data.get('service', 'unknown')}")
        else:
            print("ACP SIGNATURE ALGORITHMS")
            for item in data:
                pq = "post-quantum" if item.get("post_quantum") else "classical"
                print(f"- {item['id']}: {pq}; public key {item['public_key_bytes']} B; signature {item['signature_bytes']} B")
    except httpx.HTTPError as exc:
        print(f"acp: relay request failed: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
