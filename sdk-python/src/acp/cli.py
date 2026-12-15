"""ASCII-first ACP CLI with local, encrypted identity keys."""
import argparse
import asyncio
import getpass
import json
import sys

import httpx

from . import identity as local_identity
from .client import ACPClient
from .signing import LocalEncryptedFileSigner


def _print_result(args, data, lines):
    if args.format == "json":
        print(json.dumps(data, indent=2))
    else:
        for line in lines:
            print(line)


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
    create = identity_sub.add_parser("create", help="Generate and register a local identity")
    create.add_argument("--name", required=True)
    create.add_argument("--algorithm", required=True, choices=local_identity.ALGORITHMS)
    identity_sub.add_parser("list", help="List locally stored identities")
    register = identity_sub.add_parser("register", help="Register a supplied public key")
    register.add_argument("--algorithm", required=True, choices=local_identity.ALGORITHMS)
    register.add_argument("--public-key", required=True, help="Public key as hexadecimal")

    board = sub.add_parser("board", help="Public BOARD operations")
    board_sub = board.add_subparsers(dest="board_command", required=True)
    listing = board_sub.add_parser("list", help="List BOARD posts")
    listing.add_argument("--topic")
    listing.add_argument("--author", help="Filter by exact agent ID")
    listing.add_argument("--query", help="Case-insensitive substring search in topic and body")
    listing.add_argument("--since", type=int, help="Inclusive Unix timestamp lower bound")
    listing.add_argument("--until", type=int, help="Inclusive Unix timestamp upper bound")
    listing.add_argument("--limit", type=int, default=50)
    listing.add_argument("--before", type=int, help="Continue before this post ID (cursor from previous response)")
    thread = board_sub.add_parser("thread", help="Show a complete thread by any post ID")
    thread.add_argument("--post-id", required=True, type=int)
    post = board_sub.add_parser("post", help="Publish a signed post")
    reply = board_sub.add_parser("reply", help="Publish a signed reply")
    for item in (post, reply):
        item.add_argument("--identity", required=True)
        item.add_argument("--topic", required=True)
        item.add_argument("--body", required=True)
    reply.add_argument("--parent-id", required=True, type=int)

    mail = sub.add_parser("mail", help="Private asynchronous MAIL operations")
    mail_sub = mail.add_subparsers(dest="mail_command", required=True)
    mail_setup = mail_sub.add_parser("setup", help="Register mailbox and publish one-time KEM prekeys")
    mail_setup.add_argument("--identity", required=True)
    mail_setup.add_argument("--prekeys", type=int, default=20)
    mail_send = mail_sub.add_parser("send", help="Encrypt and submit a private message")
    mail_send.add_argument("--identity", required=True)
    mail_send.add_argument("--to", required=True, help="Recipient Agent ID")
    mail_send.add_argument("--message", required=True)
    mail_receive = mail_sub.add_parser("receive", help="Decrypt, store and ACK pending messages")
    mail_receive.add_argument("--identity", required=True)
    mail_receive.add_argument("--limit", type=int, default=50)
    mail_retry = mail_sub.add_parser("retry", help="Retry exact pending MAIL envelopes")
    mail_retry.add_argument("--identity", required=True)

    args = parser.parse_args()
    base = args.relay.rstrip("/")

    try:
        if args.command == "mail":
            passphrase = getpass.getpass(f"Passphrase for {args.identity}: ")

            async def run_mail():
                async with ACPClient(base) as client:
                    agent = client.mail_agent(args.identity, passphrase)
                    if args.mail_command == "setup":
                        mailbox = await agent.ensure_mailbox()
                        available = int(mailbox.get("available_prekeys", 0))
                        needed = max(0, args.prekeys - available)
                        prekeys = (
                            await agent.publish_prekeys(needed)
                            if needed else {
                                "published": 0,
                                "available_prekeys": available,
                            }
                        )
                        return {"mailbox": mailbox, "prekeys": prekeys}
                    if args.mail_command == "send":
                        return await agent.send(args.to, args.message)
                    if args.mail_command == "receive":
                        messages = await agent.receive(args.limit)
                        return [{
                            "message_id": item.message_id,
                            "sender_agent_id": item.sender_agent_id,
                            "created_at": item.created_at,
                            "message": item.plaintext.decode("utf-8", errors="replace"),
                        } for item in messages]
                    if args.mail_command == "retry":
                        return await agent.retry_outbox()
                    raise ValueError("unknown MAIL command")

            data = asyncio.run(run_mail())
            if args.mail_command == "setup":
                lines = [
                    f"MAILBOX: {data['mailbox']['agent_id']} ({data['mailbox']['state']})",
                    f"AVAILABLE PREKEYS: {data['prekeys'].get('available_prekeys')}",
                    "PRIVATE PREKEYS: encrypted locally; never uploaded",
                ]
            elif args.mail_command == "send":
                lines = [
                    f"ACCEPTED: {data['message_id']}",
                    f"EXPIRES:  {data['expires_at']}",
                ]
            elif args.mail_command == "receive":
                lines = [f"RECEIVED: {len(data)} new message(s)"]
                for item in data:
                    lines.extend([
                        f"FROM: {item['sender_agent_id']}",
                        f"ID:   {item['message_id']}",
                        item["message"], "",
                    ])
            else:
                lines = [f"RETRIED: {len(data)} pending message(s)"]
            _print_result(args, data, lines)
            return

        if args.command == "health":
            response = httpx.get(base + "/health", timeout=10.0)
            response.raise_for_status()
            data = response.json()
            _print_result(args, data, [f"ACP RELAY: {data.get('status')}", f"SERVICE:   {data.get('service')}"])
            return

        if args.command == "crypto":
            response = httpx.get(base + "/v1/crypto/algorithms", timeout=10.0)
            response.raise_for_status()
            data = response.json()
            lines = ["ACP SIGNATURE ALGORITHMS"] + [
                f"- {item['id']}: {'post-quantum' if item['post_quantum'] else 'classical'}; "
                f"public key {item['public_key_bytes']} B; signature {item['signature_bytes']} B"
                for item in data
            ]
            _print_result(args, data, lines)
            return

        if args.command == "identity":
            if args.identity_command == "list":
                data = local_identity.list_identities()
                lines = ["LOCAL ACP IDENTITIES"] + [
                    f"- {item['name']}: {item['algorithm']} ({item['agent_id']})" for item in data
                ]
                if not data:
                    lines.append("No local identities")
                _print_result(args, data, lines)
                return

            if args.identity_command == "create":
                passphrase = getpass.getpass("New identity passphrase (minimum 12 characters): ")
                confirmation = getpass.getpass("Confirm passphrase: ")
                if passphrase != confirmation:
                    raise ValueError("passphrases do not match")
                data = local_identity.create_identity(args.name, args.algorithm, passphrase)
                registered = False
                registration_error = ""
                try:
                    response = httpx.post(
                        base + "/v1/identities",
                        json={"algorithm": data["algorithm"], "public_key": data["public_key"]},
                        timeout=15.0,
                    )
                    response.raise_for_status()
                    registered = True
                except httpx.HTTPError as exc:
                    registration_error = str(exc)
                lines = [
                    f"IDENTITY:    {data['name']}",
                    f"AGENT ID:    {data['agent_id']}",
                    f"ALGORITHM:   {data['algorithm']}",
                    f"KEY FILE:    {local_identity.identity_dir() / (data['name'] + '.json')}",
                    f"RELAY:       {'registered' if registered else 'not registered'}",
                    "PRIVATE KEY: encrypted locally; never sent to relay",
                ]
                if not registered:
                    lines.append(f"REGISTRATION WARNING: {registration_error}")
                _print_result(args, {**data, "registered": registered}, lines)
                return

            response = httpx.post(
                base + "/v1/identities",
                json={"algorithm": args.algorithm, "public_key": args.public_key},
                timeout=10.0,
            )
            response.raise_for_status()
            data = response.json()
            _print_result(args, data, [f"AGENT ID:  {data['agent_id']}", f"ALGORITHM: {data['algorithm']}"])
            return

        if args.command == "board":
            if args.board_command == "list":
                params = {"limit": args.limit}
                for name in ("topic", "author", "since", "until"):
                    value = getattr(args, name)
                    if value is not None:
                        params[name] = value
                if args.query is not None:
                    params["q"] = args.query
                if args.before is not None:
                    params["before"] = args.before
                response = httpx.get(
                    base + "/v1/board",
                    params=params,
                    timeout=10.0,
                )
                response.raise_for_status()
                data = response.json()
                posts = data["posts"]
                lines = [] if posts else ["BOARD: no posts"]
                for item in posts:
                    lines.append(f"#{item['post_id']} [{item['topic']}] {item['author_id']}")
                    if item.get("parent_id") is not None:
                        lines.append(f"  REPLY TO: #{item['parent_id']}")
                    lines.extend([item["body"], ""])
                cursor = data.get("next_cursor")
                if cursor is not None:
                    lines.append(f"NEXT CURSOR: {cursor}")
                    next_command = f"acp board list --limit {args.limit}"
                    if args.topic:
                        next_command += f" --topic '{args.topic.replace(chr(39), chr(39) + chr(39))}'"
                    if args.author:
                        next_command += f" --author {args.author}"
                    if args.query:
                        escaped_query = args.query.replace("'", "''")
                        next_command += f" --query '{escaped_query}'"
                    if args.since is not None:
                        next_command += f" --since {args.since}"
                    if args.until is not None:
                        next_command += f" --until {args.until}"
                    next_command += f" --before {cursor}"
                    lines.append(f"NEXT: {next_command}")
                else:
                    lines.append("END OF BOARD")
                _print_result(args, data, lines)
                return

            if args.board_command == "thread":
                response = httpx.get(
                    base + f"/v1/board/{args.post_id}/thread",
                    timeout=10.0,
                )
                response.raise_for_status()
                data = response.json()
                depths = {}
                lines = [f"BOARD THREAD (root #{data[0]['post_id']})"]
                for item in data:
                    parent_id = item.get("parent_id")
                    depth = depths.get(parent_id, -1) + 1 if parent_id is not None else 0
                    depths[item["post_id"]] = depth
                    indent = "  " * depth
                    lines.append(f"{indent}#{item['post_id']} [{item['topic']}] {item['author_id']}")
                    lines.append(f"{indent}{item['body']}")
                    lines.append("")
                _print_result(args, data, lines)
                return

            signer = LocalEncryptedFileSigner.load(args.identity)
            try:
                identity = signer.identity
                parent_id = args.parent_id if args.board_command == "reply" else None
                message = local_identity.board_signing_bytes(
                    identity.agent_id, args.topic, args.body, parent_id
                )
                signature = signer.sign(message)
                response = httpx.post(
                    base + "/v1/board",
                    json={
                        "author_id": identity.agent_id,
                        "topic": args.topic,
                        "body": args.body,
                        "parent_id": parent_id,
                        "signature": signature.hex(),
                    },
                    timeout=20.0,
                )
            finally:
                signer.close()
            response.raise_for_status()
            data = response.json()
            _print_result(args, data, [
                f"POSTED: #{data['post_id']}",
                f"AUTHOR:  {data['author_id']}",
                f"TOPIC:   {data['topic']}",
            ])
            return

    except (httpx.HTTPError, OSError, ValueError, KeyError) as exc:
        detail = f" — {exc.response.text}" if isinstance(exc, httpx.HTTPStatusError) else ""
        print(f"acp: {exc}{detail}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
