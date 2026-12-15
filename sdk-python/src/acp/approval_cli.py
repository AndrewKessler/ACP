"""Interactive human approval CLI for ACP delegated signing grants."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from . import identity
from .approval import (
    ApprovalError,
    _read_json_object,
    append_approval_audit,
    approval_preview,
    issue_authorization_grant,
    load_approval_profile,
    load_approval_public_metadata,
)
from .signing import LocalEncryptedFileSigner


def _require_interactive_terminal() -> None:
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ApprovalError(
            "grant issuance requires an interactive terminal; stdin and stderr must both be TTYs"
        )


def _show_preview(preview: dict[str, str]) -> None:
    print("ACP HUMAN APPROVAL — REVIEW THE EXACT ACTION", file=sys.stderr)
    print("=============================================", file=sys.stderr)
    print(f"Operator:    {preview['operator']}", file=sys.stderr)
    print(f"Client:      {preview['client']}", file=sys.stderr)
    print(f"Audience:    {preview['audience']}", file=sys.stderr)
    print(f"Agent:       {preview['agent_id']}", file=sys.stderr)
    print(f"Operation:   {preview['operation']}", file=sys.stderr)
    print(f"Target:      {preview['resource']}", file=sys.stderr)
    print(f"Topic JSON:  {preview['topic_json']}", file=sys.stderr)
    print(f"Body JSON:   {preview['body_json']}", file=sys.stderr)
    print(f"Content SHA: {preview['content_sha256']}", file=sys.stderr)
    print("", file=sys.stderr)
    print(
        "This approval is valid only for the exact action above and expires shortly.",
        file=sys.stderr,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="acp-approve",
        description="Issue a short-lived ACP grant after explicit human approval",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser(
        "create-issuer",
        help="Create a separate encrypted approval identity without registering it on the relay",
    )
    create.add_argument("--name", default="ApprovalAuthority")
    create.add_argument("--algorithm", choices=identity.ALGORITHMS, default="ml-dsa-65")

    issuer = sub.add_parser(
        "show-issuer",
        help="Display public approval issuer metadata for signer configuration",
    )
    issuer.add_argument("--profile", required=True)

    issue = sub.add_parser(
        "issue",
        help="Review a structured BOARD action and issue a one-use grant",
    )
    issue.add_argument("--profile", required=True)
    issue.add_argument("--request", required=True, help="path to acp.approval.request.v1 JSON")
    args = parser.parse_args()

    signer: LocalEncryptedFileSigner | None = None
    try:
        if args.command == "create-issuer":
            if not sys.stdin.isatty() or not sys.stderr.isatty():
                raise ApprovalError("issuer creation requires an interactive terminal")
            if not args.name or len(args.name) > 64:
                raise ApprovalError("issuer name must be 1..64 characters")
            identity_directory = identity.identity_dir()
            if identity_directory.is_symlink():
                raise ApprovalError("identity directory must not be a symbolic link")
            if identity_directory.exists():
                info = identity_directory.stat()
                if os.name == "posix" and info.st_uid != os.geteuid():
                    raise ApprovalError("identity directory must be owned by the current user")
                if not identity_directory.is_dir():
                    raise ApprovalError("identity path is not a directory")
                os.chmod(identity_directory, 0o700)

            first = getpass.getpass("New approval identity passphrase (minimum 12 characters): ")
            second = getpass.getpass("Confirm approval identity passphrase: ")
            if first != second:
                raise ApprovalError("passphrases do not match")
            previous_umask = os.umask(0o077)
            try:
                created = identity.create_identity(args.name, args.algorithm, first)
            finally:
                os.umask(previous_umask)
            os.chmod(identity_directory, 0o700)
            os.chmod(identity_directory / f"{args.name}.json", 0o600)
            print(json.dumps({
                "name": created["name"],
                "agent_id": created["agent_id"],
                "algorithm": created["algorithm"],
                "public_key": created["public_key"],
                "registered_on_relay": False,
            }, indent=2, sort_keys=True))
            return

        profile = load_approval_profile(args.profile)
        if args.command == "show-issuer":
            print(json.dumps(load_approval_public_metadata(profile), indent=2, sort_keys=True))
            return

        _require_interactive_terminal()
        request = _read_json_object(args.request, max_bytes=32_768)
        preview = approval_preview(request, profile)
        _show_preview(preview)
        print(
            "Type APPROVE to sign this exact operation (anything else cancels): ",
            end="",
            file=sys.stderr,
            flush=True,
        )
        confirmation = input()
        if confirmation != "APPROVE":
            raise ApprovalError("approval cancelled; no grant was issued")

        passphrase = getpass.getpass("Approval identity passphrase: ")
        signer = LocalEncryptedFileSigner.load(profile["identity_name"], passphrase)
        grant = issue_authorization_grant(request, profile=profile, signer=signer)
        # Do not release a grant unless the local audit record is durable.
        append_approval_audit(profile, grant, request)
        json.dump(grant, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    except (ApprovalError, OSError, ValueError, KeyError) as exc:
        print(f"acp-approve: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    finally:
        if signer is not None:
            signer.close()


if __name__ == "__main__":
    main()
