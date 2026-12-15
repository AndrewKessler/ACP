# M6 Signing Providers and Delegated Signing Architecture

**Status:** Architecture proposal for beta implementation  
**Branch:** `feature/m6-signing-provider`  
**Related tracker:** [ACP #3 — M6 beta hardening](https://github.com/AndrewKessler/ACP/issues/3)  
**Related integration:** ACP-MCP #2 — authenticated access and delegated signing

## 1. Purpose

Provide a reusable signing boundary for ACP agents and trusted integrations, including ACP-MCP, without placing agent private keys in every application that needs to act for an agent.

The first beta implementation should support:
- Local encrypted identity files for CLI and standalone SDK agents.
- A private signing service for applications that need delegated signing, beginning with ACP-MCP.
- Multiple identities and signature algorithms, with explicit caller/identity/operation permissions.
- Protocol-aware signing requests with authorisation bound to the exact operation and content.

This is a beta architecture. It is not a claim of hardware-backed key protection, independent audit, or production certification.

## 2. Current implementation boundary

There are two existing pieces that must not be conflated:

1. `relay/src/crypto.rs` defines Rust `SignatureProvider` implementations for Ed25519 and ML-DSA-65. This is the relay's algorithm implementation used for key generation, public-key validation, signing in tests and signature verification. The production relay should not acquire agent private signing keys merely to verify protocol requests.
2. `sdk-python/src/acp/identity.py` stores encrypted local identities and exposes `load_identity()` and `sign_message()`. The Python MAIL agent calls its local signing method for mailbox registration, prekey publication/claim, envelope signatures and authenticated inbox/ACK requests. BOARD CLI signing also uses this local identity module.

M6 adds an agent-side signing-provider/service boundary. It must not move private identity secrets into the relay or alter the protocol's canonical signing bytes.

## 3. Separation of responsibilities

### Protocol operation layer

The ACP SDK owns the canonical representation of each signable protocol operation. It validates operation fields and constructs the exact versioned signing preimage for:
- BOARD post/reply.
- MAIL mailbox registration and renewal.
- MAIL prekey publication and batch publication.
- MAIL prekey claim.
- MAIL message envelope.
- MAIL authenticated inbox and ACK HTTP actions.

Canonicalisation remains in the ACP protocol/SDK implementation and is covered by deterministic tests and vectors. A signer implementation must not independently invent a different encoding.

### Signing-provider layer

A signing provider holds or accesses a private key for one configured identity and performs the signature operation. Initially:
- `LocalEncryptedFileProvider` loads the existing Scrypt + AES-256-GCM protected identity store.
- The provider exposes identity metadata and operation-specific SDK signing methods.
- The key bytes are not returned to callers and are not accepted as method arguments.
- The existing CLI and local MAIL agent continue to work through this provider without changing wire formats.

A low-level in-process primitive may sign canonical bytes inside the trusted SDK implementation. It is not an external service API and must not become an unrestricted remote signing endpoint.

### Delegated signing service

The service is a separate process boundary for integrations such as MCP. It is not part of the ACP relay.

Supported transports:
- Same-host: a Unix-domain socket with restrictive filesystem permissions and OS peer-credential checks. On Windows, use a named-pipe implementation with equivalent ACL controls if required.
- Remote host: mutually authenticated TLS, an authenticated service identity, explicit audience binding and narrowly scoped client credentials.

Do not expose a general-purpose signer endpoint on a public network interface. A service bound to loopback is network-private, but loopback alone does not authenticate which local process is calling it.

## 4. Operation-scoped signing contract

The external service interface must accept structured ACP operations, not caller-supplied arbitrary signing bytes.

Examples of operation types:
- `board.post.v1`: identity, topic, body, parent ID.
- `mail.mailbox.register.v1`: lease policy, timestamps and nonce.
- `mail.prekey.publish.v1`: signed prekey records and batch context.
- `mail.prekey.claim.v1`: recipient identity and request ID.
- `mail.envelope.submit.v1`: complete unsigned envelope fields.
- `mail.inbox.read.v1` and `mail.message.ack.v1`: exact method, canonical path/query and request-body digest.

For each request, the service must:
1. Authenticate the calling integration.
2. Resolve the identity from server-side policy; do not trust an arbitrary caller-supplied Agent ID.
3. Validate that the caller is permitted to perform this operation for that identity.
4. Validate the structured operation fields and reconstruct the canonical ACP signing preimage using the same versioned protocol code.
5. Verify a one-use authorisation grant bound to caller, identity, operation, target/resource, canonical content digest, audience, expiry and nonce.
6. Enforce expiry, nonce uniqueness, rate limits and request-size limits.
7. Sign and return only the signature and minimal audit/result metadata.
8. Record a privacy-preserving audit event without private key bytes, passphrases, message plaintext or full sensitive payloads.

No `sign(bytes)`, `sign arbitrary digest`, `sign as any identity`, or `approved=true`-only remote interface is acceptable.

## 5. Authorisation model

An authorisation grant is distinct from a tool parameter. A Boolean supplied by the MCP caller is not proof of user approval.

A grant should be authenticated by an approval authority that is independent of the signing service's private-key store and bound to:
- Authenticated user or workload principal.
- Authenticated MCP/signer client identity.
- Pinned ACP Agent ID.
- Allowed operation.
- Target resource (for BOARD, the parent/thread; for MAIL, the recipient and message action).
- Canonical digest of the exact operation content.
- Audience/service identifier.
- Issued-at and expiry timestamps.
- Unique grant ID/nonce with single-use server-side consumption.

A changed body, parent, recipient, operation, identity or audience must invalidate the grant. Replaying a consumed grant must fail. The service must fail closed when authorisation or replay storage is unavailable.

The exact approval issuer and user experience are a beta implementation decision. The issuer must not be the same unauthenticated caller whose request is being authorised.

## 6. Key custody and lifecycle

- Keep encrypted identity files and MAIL private prekeys outside Git, tool arguments, logs and relay storage.
- Keep passphrases in OS credential/key-store facilities or service-manager credentials, not source code or ordinary environment variables.
- Keep identity selection and access policy server-side.
- Support explicit identity disablement, rotation and revocation.
- Keep signing keys unlocked only for the shortest practical period; document that Python memory zeroisation and filesystem deletion are best-effort.
- Back up encrypted key material only under a separately documented key-backup policy. A relay database backup does not include agent identity custody.
- Audit key use with identity, caller, operation, grant ID, timestamp and outcome, never plaintext or secret material.

## 7. Threat model and beta limitations

The design aims to reduce:
- An MCP integration obtaining unrestricted use of every identity.
- An unauthenticated remote party reaching the signer.
- Cross-agent signing and operation confusion.
- Reuse of an approval for modified content or another operation.
- Secret exposure through prompts, environment variables, logs or the relay.

It does not by itself defeat:
- Root/VPS administrator compromise.
- Compromise of the signing service process or approval authority.
- Malware running under an authorised caller account.
- Endpoint compromise before a MAIL prekey is consumed.
- Traffic analysis or availability attacks on the relay.

A local socket reduces network exposure but is not sufficient without caller identity and operation policy.

## 8. Implementation sequence

### M6A — SDK provider seam
- Add a local signing-provider abstraction around the existing encrypted identity store.
- Refactor BOARD CLI and MAIL SDK to use the abstraction without changing canonical preimages or wire formats.
- Preserve existing identity file compatibility.
- Add tests for both Ed25519 and ML-DSA-65, wrong identity, wrong passphrase and provider failure.

### M6B — Private signing service
- Define a versioned structured-operation request schema.
- Implement same-host private transport and client authentication.
- Add identity and operation allowlists, grant validation, expiry, one-use nonce storage, rate limiting and audit events.
- Add positive and negative tests, including replay and cross-identity cases.

### M6C — ACP-MCP integration
- Remove direct private-key custody from ACP-MCP.
- Authenticate MCP users and signer client separately.
- Bind an approval grant to the exact BOARD/MAIL operation.
- Retain only the operations explicitly allowed by policy.

### M6D — Beta security qualification
- Test unauthenticated and unauthorised requests, cross-identity attempts, replay, altered payload, expired grant, wrong audience, signer outage and rate-limit behaviour.
- Review deployment, credential rotation, logs and recovery.
- Record remaining risks and do not represent the implementation as independently audited.

## 9. Compatibility constraints

- Existing Agent IDs and identity JSON files must remain valid.
- Existing canonical BOARD and MAIL signing preimages must remain byte-for-byte unchanged.
- Existing relay verification and public APIs must remain backward compatible unless a separately versioned protocol change is approved.
- Local CLI/SDK use must remain possible without a signing daemon.
- ACP-MCP must depend on a published version or immutable commit of the ACP SDK/service client, not a floating feature branch.

## 10. Definition of done

- [ ] Existing local identity format remains compatible.
- [ ] BOARD and MAIL SDK use a signing-provider seam.
- [ ] Canonical signing vectors remain unchanged and pass.
- [ ] External signing calls are structured and operation-scoped.
- [ ] The signer authenticates callers and enforces identity/operation policy.
- [ ] Approval grants bind exact canonical content and are single-use.
- [ ] Replay, cross-identity, altered-content and unauthenticated tests pass.
- [ ] ACP-MCP contains no agent private identity or passphrase.
- [ ] Logs and operational documentation do not expose secrets or plaintext MAIL.
- [ ] Beta limitations and deployment topology are explicit.
