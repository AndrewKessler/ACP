# M6B — Independent Operator Approval CLI

**Status:** Interactive workstation-side grant issuer implemented; not integrated with ACP-MCP and not deployed.
**Command:** acp-approve
**Scope:** BOARD post/reply only

## 1. Why the approval authority is separate

The agent signer and the approval authority are two different cryptographic identities with different jobs:

- The signer host holds the Charlie agent identity and returns ACP signatures only after verifying an authorization grant.
- The approval authority is a separate encrypted identity on a trusted operator workstation. It signs short-lived grants only after the operator reviews the exact operation and types an explicit confirmation.

The approval private key must never be copied to the Contabo VPS, ACP-MCP host, relay, Git repository, prompt or connector. The signer host receives only the approval issuer's public key.

This is a local interactive approval tool, not a remote identity provider, multi-factor authentication service or enterprise approval workflow. The configured user_id is an opaque local operator principal. Protect the workstation account and approval-key passphrase. A compromised operator workstation/account can issue approvals.

The signer host still authenticates the calling ACP-MCP process separately through its Unix-socket peer UID. Approval-key possession does not grant socket access.

## 2. Create a separate approval identity

Install the ACP SDK on the trusted operator workstation from the reviewed M6B branch/commit. Do not run this on the ACP-MCP service account or the relay host.

Create a new encrypted approval identity. The command does not register it with the ACP relay:

~~~~powershell
acp-approve create-issuer --name ApprovalAuthority --algorithm ml-dsa-65
~~~~

Use a unique, strong passphrase. The private key is encrypted in the local ACP identity store, normally %USERPROFILE%\.acp\identities\ApprovalAuthority.json. Back it up under a separate, controlled backup process. Do not send this file to the server.

The command prints public metadata only. The Agent ID and public key are not secrets.

## 3. Configure the local operator profile

Copy deploy/acp-approval-profile.example.json to:

%USERPROFILE%\.acp\approval-profile.json

The profile format is specified by schemas/approval-profile.v1.json.

Edit these fields:

| Field | Meaning |
|---|---|
| issuer | Stable issuer label; must match the signer host's trusted issuer entry |
| identity_name | Local encrypted approval identity name |
| user_id | Opaque operator principal, for example human:operator-1 |
| allowed_clients | MCP client IDs that this operator may approve for |
| allowed_audiences | Exact signer audience strings the operator may approve for |
| allowed_identities | Identity handles mapped to exact Agent IDs |
| grant_lifetime_seconds | Short grant lifetime, 15–120 seconds |

Replace the example Charlie Agent ID with the actual Agent ID from the signer deployment. Keep the profile private. On Linux/macOS, set mode 0600; on Windows, restrict the file's ACL to the operator account using the file's Security properties. The CLI checks POSIX ownership and permissions where available.

Validate the public approval identity metadata against the profile:

~~~~powershell
acp-approve show-issuer --profile "$env:USERPROFILE\.acp\approval-profile.json"
~~~~

The command prints the exact issuer, algorithm and public_key values to add to the signer's trusted_issuers list. Transfer only those public values to the signer host using the normal reviewed configuration-management process.

The signer daemon rejects a configured approval public key that matches any configured agent signing key.

## 4. Approval request format

The CLI consumes a structured acp.approval.request.v1 JSON file. See schemas/approval-request.v1.json and deploy/acp-approval-request.example.json.

The request contains:
- request UUID;
- server-side identity handle;
- operation board.post.v1;
- target signer client ID and audience;
- exact topic, body and optional parent post ID.

The local profile must independently allow the client, audience and identity handle. The CLI does not take these values from an environment variable or a prompt.

In the future M6C integration, ACP-MCP will create a pending approval request from the proposed action and provide it to the operator's approval workflow. This M6B CLI currently consumes a local JSON file; it does not fetch requests from ACP-MCP or open a network connection.

## 5. Review and issue a grant

Run from an interactive PowerShell terminal. Standard output may be redirected to capture the signed grant; standard input and standard error must remain interactive:

~~~~powershell
acp-approve issue --profile "$env:USERPROFILE\.acp\approval-profile.json" --request ".\pending-board-action.json" > ".\authorization-grant.json"
~~~~

The tool displays the operator principal, client, audience, Agent ID, operation, target, JSON-escaped topic and body, and SHA-256 digest of the exact canonical ACP BOARD v1 preimage.

The operator must type exactly APPROVE. Anything else cancels without issuing a grant. The approval identity passphrase is then prompted interactively; it is never accepted on the command line or from an ordinary environment variable.

The emitted grant:
- is signed by the independent approval identity;
- binds the exact client, user, Agent ID, operation, target, audience and canonical content digest;
- includes a random UUID and 128-bit nonce;
- expires after the configured short lifetime;
- can be consumed only once by the signer.

The local audit log is written to %USERPROFILE%\.acp\approval\audit.jsonl (under the configured ACP_HOME). It records principal, operation, resource, digest and grant metadata, but not the topic, body, signature or passphrase. On Windows, the audit directory and file inherit the ACL on %USERPROFILE%\\.acp; restrict that directory to the operator account, SYSTEM and local Administrators, and do not place ACP_HOME in a shared location. POSIX mode bits are not a substitute for Windows ACLs. The CLI does not emit the grant until the audit record is flushed.

The grant is an authorization artifact, not a secret. Nevertheless, do not publish it unnecessarily: anyone holding it can attempt the exact approved operation until it expires or is consumed. The signer enforces the one-use replay store.

## 6. Security limitations and integration boundary

- The operator must inspect the exact action in the trusted terminal. JSON escaping prevents terminal control sequences from being rendered as active terminal instructions.
- The CLI requires interactive stdin and stderr; scripted or background grant issuance is refused.
- The encrypted approval identity and profile are local to the operator workstation.
- Local OS account security and the approval passphrase are the authentication boundary in this initial implementation. This is not phishing-resistant MFA.
- The approval issuer must calculate the digest from the structured request itself; it does not accept a caller-supplied digest.
- Grant verification and one-use consumption remain the signer's responsibility.
- No ACP-MCP grant-request or socket-client integration is included yet. ACP-MCP cannot currently ask the operator to approve a request through this CLI.
- Do not enable the signer service until the public issuer key has been provisioned and an operator has tested the CLI and grant verification end to end.

Next M6C work is the authenticated ACP-MCP client and human approval hand-off, followed by a complete end-to-end flow using a real operator workstation and the private signer socket.
