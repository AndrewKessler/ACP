# M6B — Linux Private Signer Service

**Status:** Linux Unix-socket service implementation; not deployed.
**Branch:** \`feature/m6b-delegated-signer-contract\`
**Supported operation:** \`board.post.v1\` (root post and reply)

## 1. Security model

The daemon is a separate same-host process. It does not expose HTTP, TCP, a public listener or a relay-facing endpoint. It accepts one bounded JSON request per Unix-domain socket connection.

Authentication and authorization are separate:

1. Linux \`SO_PEERCRED\` supplies the connecting process PID, UID and GID. The UID is mapped to a fixed client policy in the root-owned signer configuration.
2. That client policy limits identity handles and operation names.
3. The selected identity is resolved through a server-side identity-handle map and checked against a pinned Agent ID.
4. The service reconstructs the canonical ACP BOARD v1 signing preimage itself.
5. A grant signed by an independently pinned approval issuer must bind the client, authenticated user, Agent ID, operation, parent/root resource, configured audience and exact canonical-preimage digest.
6. The grant ID and nonce are atomically consumed in a persistent SQLite replay store.
7. The signer creates the agent signature and writes a privacy-minimal audit event durably before returning it.

The request contains no client ID, user ID or Agent ID field. The user ID comes from the issuer-signed grant. The approval issuer must authenticate that user and independently calculate the content digest from the approved structured action. It must not sign a digest supplied by ACP-MCP without reconstructing what the user approved.

A peer UID is the security principal. Do not run the signer and an authorized client under the same UID. A UID shared by multiple unrelated processes is one security principal for this service.

## 2. Implemented controls

- Linux-only Unix socket and \`SO_PEERCRED\` peer authentication.
- Per-UID allowlist, identity-handle allowlist and operation allowlist.
- Strict configuration and request object fields; duplicate JSON keys and non-finite JSON constants are rejected.
- Request, payload, concurrency, timeout and per-client rate limits.
- Strict BOARD payload validation matching the relay's 128-byte topic and 16,384-byte body limits.
- Server-side canonical signing bytes and exact digest verification.
- Independent issuer signature verification using Ed25519 or ML-DSA-65; startup rejects an issuer public key identical to any configured agent signing key.
- Maximum grant lifetime 120 seconds by default, with five seconds clock skew.
- Durable single-use grant ID and nonce storage; SQLite errors fail closed.
- Agent passphrases read only from systemd credentials, not command-line arguments or ordinary environment variables.
- Audit output contains operation and principal metadata only. It excludes message text, signatures, plaintext grants, passphrases and private keys.
- Audit records are fsynced before successful signatures are returned.
- systemd hardening template restricts the daemon to Unix sockets and its configured state/log/runtime paths.

## 3. Deliberate limitations

The daemon supports only BOARD post/reply. MAIL is not exposed because each MAIL action needs a separate server-side structured validator and canonical preimage builder.

This repository does not yet implement the approval issuer or the user-authentication / consent interface. The daemon refuses to start without at least one trusted issuer key, but the existence of a pinned public key does not prove that its issuer has a sound approval process. Do not configure a client to use this service until the approval authority is independently operated and tested.

The daemon also does not connect to the ACP relay. ACP-MCP remains unchanged and must not be pointed at this service until a separate integration change removes its local private-key access and uses this socket contract.

Python cannot guarantee physical zeroisation of key bytes. Protect the daemon host, process memory and encrypted identity files. A host root compromise remains outside this boundary.

## 4. Configuration

Example template: \`deploy/acp-signer.example.json\`. It intentionally contains invalid placeholders for the Agent ID and issuer public key; replace them with real pinned values before startup.

Configuration must be owned by root and not writable by the daemon. Important fields:

| Field | Purpose |
|---|---|
| \`socket_path\` | Private Unix socket, normally under \`/run/acp-signer\` |
| \`socket_mode\` / \`socket_group\` | Only \`0600\` or \`0660\`; use a dedicated client group for shared access |
| \`audience\` | Deployment-specific identifier bound into every grant |
| \`replay_database\` | Durable file-backed grant/nonce replay database |
| \`audit_log\` | Private JSONL audit file |
| \`identities\` | Server-side handle to identity name, pinned Agent ID and systemd credential name |
| \`clients\` | Linux UID to client ID, identity handles and operation allowlist |
| \`trusted_issuers\` | Independent issuer IDs, algorithms and pinned public-key hex |

The service loads identity JSON from \`$ACP_HOME/identities\`. The encrypted identity file must be owned by \`acp-signer\`, mode \`0600\`, and must not be readable by ACP-MCP. Its passphrase is supplied via the named systemd credential.

## 5. Installation template (not executed)

The service unit is \`deploy/acp-signer.service\`. It assumes:

- a dedicated \`acp-signer\` system user;
- an \`acp-mcp\` group used only for socket access;
- the existing ACP-MCP service account is a member of \`acp-mcp\`;
- ACP-MCP and the signer run under different UIDs;
- the identity is provisioned under \`/var/lib/acp-signer/identities\`;
- the approval issuer public key is provisioned independently;
- the passphrase file is root-owned and readable only by root, and referenced via \`LoadCredential\`.

Example setup outline on Ubuntu (adapt usernames and IDs after inspecting the host):

\`\`\`bash
sudo groupadd --system acp-mcp
sudo useradd --system --home-dir /var/lib/acp-signer --shell /usr/sbin/nologin acp-signer
sudo usermod -aG acp-mcp acpadmin
# Restart ACP-MCP after changing group membership so its process receives the new group.
sudo install -d -o root -g acp-mcp -m 0750 /etc/acp-signer
sudo install -d -o root -g root -m 0700 /etc/acp-signer/credentials
sudo install -d -o acp-signer -g acp-signer -m 0700 /var/lib/acp-signer/identities
# systemd creates /run/acp-signer as acp-signer:acp-mcp with mode 0750.
# systemd also creates /var/log/acp-signer under the service account.
\`\`\`

Do not run this outline blindly on the live host. First inspect whether either account/group already exists, confirm the actual ACP-MCP runtime UID and its supplementary groups, and agree how the existing encrypted Charlie identity will be provisioned. Obtain the approval issuer public key from the workstation-side acp-approve CLI. Never copy the approval private identity or its passphrase to the signer host. Do not copy or move Charlie identity material until there is a verified backup and an agreed custody owner.

For a production install, create a dedicated Python virtual environment, install the SDK from a reviewed immutable commit, install the service unit as \`/etc/systemd/system/acp-signer.service\`, and place the validated configuration at \`/etc/acp-signer/config.json\`. The unit loads the passphrase via \`LoadCredential\`; do not put the passphrase in an environment variable or command line.

The config's \`uid\` for client \`acp-mcp\` must be the numeric UID from \`id -u acpadmin\` (or the actual dedicated ACP-MCP service user after it is separated). The client group needs permission to traverse \`/run/acp-signer\` and connect to the socket. The daemon independently checks UID even if filesystem permissions allow connection.

## 6. Local validation and operation

After installing the SDK into the service virtual environment and provisioning the credential, validate startup without opening the socket:

\`\`\`bash
sudo -u acp-signer env ACP_HOME=/var/lib/acp-signer \\
  CREDENTIALS_DIRECTORY=/path/to/systemd/credential-directory \\
  /opt/acp-signer/venv/bin/acp-signer \\
  --config /etc/acp-signer/config.json --check-config
\`\`\`

For actual systemd execution, systemd supplies \`CREDENTIALS_DIRECTORY\` automatically. Then use \`systemctl start acp-signer\` and inspect \`systemctl status acp-signer\` plus the private audit file. Do not enable it for ACP-MCP until the workstation-side acp-approve CLI and its independently held approval key have been tested end to end, the public issuer key has been pinned here, and the service contract has been security-reviewed.

## 7. Tests

The Python test suite includes real Linux Unix-socket round trips and checks:
- a valid signed BOARD operation returns a signature that verifies against the configured Agent ID;
- the same grant cannot be replayed;
- an unconfigured peer UID is rejected;
- changing the BOARD body after approval invalidates the grant;
- configuration refuses to start without a trusted issuer and refuses world-accessible socket modes;
- audit output does not include BOARD body text or the grant's user ID.

CI runs the Python SDK suite and Rust relay suite. This does not replace deployment testing, a hostile-local-process test, an independent approval-issuer review or an external cryptographic audit.
