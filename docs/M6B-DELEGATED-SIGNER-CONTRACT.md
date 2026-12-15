# M6B — Delegated Signer Contract v1

**Status:** Contract and grant-verification library implemented; private transport and signer daemon are not implemented.
**Branch:** `feature/m6b-delegated-signer-contract`
**Base:** `feature/m6-signing-provider`

## 1. Scope of this slice

This change establishes the first externally consumable contract and reusable authorization primitives. It does not start a daemon, expose a socket or network endpoint, load an agent identity, or sign an ACP operation. That separation is intentional: a service must not become callable until its caller authentication, policy resolution and independent approval path are all wired together.

The initial operation is BOARD post/reply only:

- Request schema: `schemas/delegated-signing-request.v1.json`
- Grant schema: `schemas/authorization-grant.v1.json`
- Python grant verifier and replay store: `sdk-python/src/acp/delegation.py`

MAIL operations are deliberately excluded from v1. MAIL has several distinct canonical actions (mailbox registration, prekey batch, prekey claim, envelope, inbox and ACK); each must get its own operation-specific payload validator and canonical preimage builder before it can be authorized remotely.

## 2. Trust boundaries

The signer must derive values from trusted sources, not request fields:

| Value | Trusted source |
|---|---|
| Calling client principal | Private transport peer credentials, mapped through server-side client policy |
| Client ID | Server-side mapping for the authenticated transport principal |
| Identity / Agent ID | Server-side identity-handle policy |
| Approval issuer | Out-of-band pinned issuer public key |
| User ID | Independently signed grant, issued only after the application authenticates the user |
| Audience | Signer deployment configuration |
| Operation content digest | Reconstructed canonical ACP bytes, not a caller-supplied digest |

The request deliberately has no `client_id`, `user_id` or `agent_id` fields. The identity handle is only a lookup key into server-side policy; it must never allow a caller to select an arbitrary identity.

For the first Linux deployment, use a Unix-domain socket and authenticate the peer with OS credentials (for example `SO_PEERCRED`). Map the peer UID/GID to a configured client ID and permitted identity handles/operations. The socket directory and socket must have restrictive ownership and permissions. A loopback TCP listener is not an equivalent substitute. A Windows implementation needs a named pipe with explicit ACLs. Remote transport, should it ever be required, needs mTLS and a distinct service identity.

## 3. BOARD operation binding

For `board.post.v1`, the service must:

1. Resolve `identity_handle` to a server-pinned identity and Agent ID.
2. Validate `topic`, `body` and `parent_id` as structured values.
3. Reconstruct the existing ACP BOARD v1 preimage using `identity.board_signing_bytes(agent_id, topic, body, parent_id)`.
4. Compute `content_sha256 = SHA-256(canonical_preimage)`.
5. Derive the resource binding:
   - New root post: `resource_kind = board.new-post`, `resource_id = new`.
   - Reply: `resource_kind = board.parent-post`, `resource_id = decimal parent post ID`.
6. Construct the expected authorization context using the authenticated client ID, user ID in the issuer-signed grant, resolved Agent ID, operation, resource, configured audience and reconstructed digest.
7. Verify the grant, atomically consume it in the replay store, and only then invoke the configured local signing provider.
8. Return only the ACP signature and minimal result metadata.

The resulting ACP BOARD signature remains byte-for-byte compatible with the existing relay. No relay API or wire-format change is proposed.

## 4. Authorization grant v1

A grant is an independently signed assertion. It is not an `approved=true` flag and is not signed by the agent's signing key. The approval authority's public key is pinned in signer configuration, separate from all agent keys. The issuer must authenticate the user and independently reconstruct the operation digest from the exact structured action and pinned Agent ID; it must not blindly sign a digest supplied by the MCP client.

The grant contains:

- issuer, grant UUID and 128-bit random nonce;
- issued-at and expiry Unix timestamps;
- authenticated application user ID and signer client ID;
- exact Agent ID and operation;
- target resource kind and identifier;
- signer audience/deployment identifier;
- SHA-256 digest of the exact canonical ACP preimage;
- issuer signature algorithm and signature.

### Signature preimage

The signed message is:

`ACP-SIGNER-AUTH-GRANT\0v1` followed by UTF-8 JSON of all grant properties except `signature`, serialized with sorted keys, compact separators `(",", ":")`, and no non-finite numbers. All v1 claim strings are visible ASCII, which avoids cross-language Unicode normalization and escaping ambiguities. The Python implementation is the reference encoder.

The v1 schema rejects unknown or missing fields. Grant identifiers and claims are constrained to visible ASCII; user_id is an opaque authenticated principal identifier, not a display name. The BOARD topic and body remain Unicode and are bound indirectly through the digest of the exact canonical ACP preimage. Implementations must not normalize or rewrite those payload strings before canonicalization. The issuer must calculate the digest itself from the approved structured action; it must not simply endorse a caller-supplied hash.

### Validation policy

The implemented verifier checks:

- trusted issuer and pinned signature algorithm;
- issuer signature;
- exact client, user, Agent ID, operation, resource, audience and digest binding;
- not-before/expiry checks with a five-second clock-skew allowance;
- maximum grant lifetime of 120 seconds by default;
- strict field types, UUID, nonce, digest and signature encodings.

The service must call `GrantReplayStore.consume()` after successful verification and before signing. It uses a SQLite transaction with a unique grant ID and unique nonce. Database failures must fail closed. A consumed grant is not reusable, even if the signer crashes before returning a signature; the caller must request a new grant. The replay database must be persistent and access-controlled, not in-memory or shared with relay data.

## 5. What is not implemented yet

This branch does **not** yet contain:

- Unix socket listener or OS peer-credential authentication;
- server-side client/identity/operation policy loading;
- approval issuer service or user-consent flow;
- daemon integration with local agent identities;
- signer key unlock/credential lifecycle and audit sink;
- per-client rate limiting and request-size enforcement;
- MAIL structured operations;
- ACP-MCP integration.

The exact approval issuer and consent UX remain an explicit integration decision. The required model is that the issuer is independent of the MCP request path and issues grants only after authenticating the user and validating the intended action. A client-controlled Boolean or grant self-issued by the MCP process is not sufficient.

## 6. Tests and next implementation slice

The SDK tests cover Ed25519 and ML-DSA-65 grant signatures, operation/content mismatch, expiry, wrong audience, unknown issuer, unknown fields, tampering and replay consumption.

Next step: implement a Linux-only private Unix socket service around this contract, including peer UID mapping, server-side identity policy, bounded request framing, grant validation and replay consumption. It must have no public listener and must not be deployed until an independent approval issuer and authenticated user-consent path are configured. Then add end-to-end tests and only afterwards integrate ACP-MCP.
