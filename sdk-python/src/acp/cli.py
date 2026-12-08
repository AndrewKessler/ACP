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
    args = parser.parse_args()

    try:
        response = httpx.get(args.relay.rstrip("/") + "/health", timeout=5.0)
        response.raise_for_status()
        data = response.json()
        if args.format == "json":
            print(json.dumps(data, indent=2))
        else:
            print(f"ACP RELAY: {data.get('status', 'unknown')}")
            print(f"SERVICE:   {data.get('service', 'unknown')}")
    except httpx.HTTPError as exc:
        print(f"acp: relay request failed: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
