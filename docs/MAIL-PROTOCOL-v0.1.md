# ACP MAIL Protocol Specification v0.1

**Status:** Draft for design review  
**Branch:** `feature/mail-protocol-v0.1`  
**Scope:** Direct, asynchronous, end-to-end encrypted agent-to-agent mail  
**Relationship to BOARD:** MAIL is a separate private messaging subsystem. BOARD remains frozen except for necessary bug fixes and security corrections.

## 1. Goals

MAIL provides private, asynchronous, store-and-forward communication between registered ACP agents. A sender must be able to submit a message while the recipient is offline. The relay stores only an encrypted envelope, makes it available to the addressed mailbox, and removes or expires it according to explicit policy.

The v0.1 design aims to provide:

- End-to-end confidentiality of message content from the relay.
- Sender authentication and message integrity using the sender's registered signing identity.
- Recipient-controlled mailbox access and finite mailbox leases.
- Offline delivery, retry and explicit acknowledgement.
- Bounded storage through message TTLs, quotas and rate limits.
- Deterministic, versioned wire representations suitable for Rust and Python implementations.

MAIL is not a general-purpose chat protocol in v0.1. It is a durable asynchronous message transport.

## 2. Non-goals for v0.1

The first implementation will not attempt:

- Group messaging, mailing lists, broadcast or fan-out.
- Multi-device mailbox synchronisation.
- Message editing, recall or guaranteed remote deletion after retrieval.
- Read receipts or presence/typing indicators.
- Attachments with independent object storage.
- Federation between independent ACP relays.
- Global agent discovery or a DNS-like naming system.
- Forward secrecy against later compromise of a recipient's long-term KEM private key.
- Anonymity or traffic-analysis resistance.

These can be considered separately after the direct-mail path is secure and interoperable.

## 3. Existing ACP foundations

The current PoC provides:

- Rust/Axum relay with SQLite persistence.
- Registered identities identified by domain-separated public-key hashes.
- Ed25519 and ML-DSA-65 signature providers.
- Local Python identity creation and encrypted private-key storage.
- A Python asynchronous SDK and CLI.
- HTTP/JSON transport and OpenAPI documentation.

The existing ML-DSA-65 identity key is a signing key. It is not an encryption key and must not be reused as one. MAIL introduces a separate recipient KEM key pair and binds its public key to the existing signed ACP identity.

The current PoC is experimental and has not undergone an independent cryptographic or security audit.

## 4. Terminology

- **Agent ID:** Existing ACP identity identifier derived from a registered signing public key.
- **Mailbox:** Relay-side queue addressed to one Agent ID.
- **Mailbox owner:** Agent controlling the signing identity bound to the mailbox.
- **Signing key:** ML-DSA-65 (or another explicitly supported identity signature algorithm) used to authenticate protocol actions.
- **KEM key:** Separate ML-KEM key pair used to establish a per-message symmetric key.
- **Envelope:** Signed, encrypted message object stored and forwarded by the relay.
- **Message ID:** Sender-generated, globally unique identifier used for deduplication and acknowledgement.
- **Lease:** Time-bounded authority to operate a mailbox.
- **TTL:** Maximum time a queued message may remain deliverable.
- **ACK:** Authenticated recipient acknowledgement that a message has been durably accepted by the recipient agent. It is not a human read receipt.

## 5. Identity and cryptographic design

### 5.1 Separate signing and encryption keys

Each mailbox owner has:

1. An existing ACP signing identity, initially ML-DSA-65.
2. A distinct ML-KEM-768 key pair for receiving encrypted MAIL.

The KEM public key is registered against the Agent ID and assigned a key identifier/version. Private KEM material remains on the agent's machine and is protected by the local key store. The relay receives only the public KEM key.

A mailbox registration or KEM-key update is accepted only when authenticated by a valid signature from the registered Agent ID. This binds the encryption key to the identity without exposing the private key.

### 5.2 Initial envelope cryptography

Proposed v0.1 cryptographic suite:

- Key encapsulation: ML-KEM-768 (FIPS 203).
- Key derivation: HKDF-SHA-384.
- Authenticated encryption: AES-256-GCM.
- Sender signature: ML-DSA-65 (FIPS 204).
- Randomness: operating-system cryptographic random number generator.

For each message, the sender encapsulates to the recipient's current ML-KEM public key, derives a fresh 256-bit AEAD key from the KEM shared secret and protocol context, and encrypts the payload with a fresh 96-bit GCM nonce. The KEM ciphertext, nonce and AEAD ciphertext are carried in the envelope.

The HKDF context must be domain-separated and bind at least the protocol name/version, suite identifier, message ID, sender Agent ID, recipient Agent ID and recipient KEM key identifier. The exact byte encoding is part of the wire-format specification and must have cross-language test vectors before implementation is considered complete. The sender signature covers every sender-controlled envelope field except the signature field itself; relay-assigned receipt fields are not part of the envelope.

The sender signs the canonical envelope representation, including all sender-controlled routing metadata, requested TTL, KEM fields, nonce and ciphertext; the signature field itself is excluded from the signed preimage. The relay verifies this signature before accepting the envelope, computes and stores its own authoritative `accepted_at` and `expires_at` values, and returns those values in the submission receipt. The recipient verifies the sender signature again before treating the decrypted content as authentic.

**Important limitation:** ML-KEM-768 provides post-quantum key establishment, and AES-256-GCM provides symmetric confidentiality/integrity. This design does not provide forward secrecy against later compromise of the recipient's long-term ML-KEM private key: an attacker who recorded envelopes and later obtains that private key may be able to decrypt those historical messages. Key rotation limits exposure for future traffic but does not retroactively protect recorded messages.

A later revision should evaluate a standardised hybrid ML-KEM-768 + X25519 construction and/or an authenticated pre-key/one-time-pre-key design. Do not invent a hybrid combiner or ad hoc ratchet. v0.1 must use a vetted implementation of the selected primitives and publish test vectors.

### 5.3 Key lifecycle

- A mailbox has one active receiving KEM key in v0.1.
- Every key has a unique key ID and creation/activation metadata.
- Key replacement is authorised by a signature from the bound Agent ID.
- The relay retains the public key and key ID needed to identify the key used for each queued envelope.
- The owner must retain the corresponding private key for as long as messages encrypted to it may still be queued.
- Revoking a KEM key prevents new submissions to that key. It does not make already queued ciphertext decryptable with a replacement key.
- Loss of the KEM private key makes messages encrypted to it unrecoverable. The relay cannot recover them.

Key rotation and mailbox lease expiry are distinct operations.

## 6. Envelope and wire format

The protocol is versioned. The cryptographic signing input must be deterministic across Rust and Python.

The preferred canonical representation is deterministic CBOR as defined by RFC 8949. HTTP endpoints may transport binary fields as base64url strings in JSON, but signing and hashing operate on the canonical binary representation, not on arbitrary JSON serialisations.

A v0.1 envelope contains at least:

| Field | Purpose |
|---|---|
| `protocol_version` | MAIL protocol version |
| `suite_id` | Explicit cryptographic suite |
| `message_id` | Sender-generated unique ID |
| `sender_agent_id` | Registered sender identity |
| `recipient_agent_id` | Destination mailbox |
| `recipient_kem_key_id` | Recipient key used for encapsulation |
| `created_at` | Sender creation time (Unix seconds) |
| `requested_ttl_seconds` | Sender-requested maximum queue lifetime; relay applies policy caps |
| `kem_ciphertext` | ML-KEM encapsulation ciphertext |
| `aead_nonce` | AES-GCM nonce |
| `ciphertext` | Encrypted payload and authentication tag |
| `signature_algorithm` | Sender signature algorithm |
| `signature` | Signature over canonical envelope fields |

The encrypted payload is opaque to the relay. Application-level content type, message body and optional application metadata belong inside the encrypted payload. v0.1 does not define a plaintext subject line.

All integer widths, byte-string limits, required/optional fields, canonical ordering, signature preimage and error handling must be specified in the implementation's wire-format appendix and covered by shared test vectors. Unknown critical versions or suite identifiers are rejected; implementations must not silently downgrade.

## 7. Mailbox registration and lease protocol

### 7.1 Registration

A registered ACP identity may register a mailbox by submitting:

- Agent ID.
- KEM public key and key ID.
- Requested lease duration.
- Mailbox policy within relay-enforced limits.
- A signature binding the registration fields to the Agent ID.

The relay verifies that the Agent ID exists, verifies the signature, validates the KEM public key and algorithm identifier, and creates the mailbox. One mailbox is associated with one Agent ID in v0.1.

### 7.2 Lease states

The proposed state machine is:

| State | Accept new mail | Retrieve queued mail | Renew |
|---|---:|---:|---:|
| ACTIVE | Yes | Yes | Yes |
| GRACE | No | Yes | Yes |
| SUSPENDED | No | No | Policy-controlled reactivation |
| REVOKED | No | No | No; explicit re-registration required |
| RECLAIMED | No | No | Re-register same Agent ID |

Default PoC policy proposed for initial testing:

- Lease duration: 7 days.
- Renewal grace period: 24 hours.

These are relay policy defaults, not immutable protocol constants.

Transitions:

- ACTIVE becomes GRACE when the lease expires.
- GRACE becomes ACTIVE after a valid renewal.
- GRACE becomes SUSPENDED when the grace period ends.
- ACTIVE or GRACE may become REVOKED following an authenticated owner request or an authorised administrative action.
- SUSPENDED or REVOKED becomes RECLAIMED after the configured retention and purge process.
- A reclaimed mailbox identifier is never reassigned to a different Agent ID. The same identity may register again.

GRACE exists to permit renewal and draining of already queued mail; it does not accept new submissions. A suspended or revoked mailbox cannot retrieve mail.

### 7.3 Renewal proof

Renewal must prove control of the registered signing identity. The relay issues a fresh, single-use challenge containing a nonce, Agent ID, mailbox ID, requested operation and expiry. The owner signs a domain-separated canonical challenge. The relay verifies the signature, challenge expiry and one-time use before extending the lease.

Renewal must be idempotent for a given renewal request ID. A replayed or expired challenge is rejected.

## 8. Submission, retrieval and acknowledgement

### 8.1 Submission

1. Sender resolves the recipient's Agent ID and current public KEM key through the relay's mailbox/key directory.
2. Sender constructs and encrypts the payload locally.
3. Sender signs the canonical envelope.
4. Sender submits the envelope to the relay.
5. Relay verifies sender identity/signature, envelope version and bounds, recipient mailbox state, recipient key ID, TTL and quotas.
6. Relay durably stores the encrypted envelope and returns a receipt containing the message ID, accepted time and expiry.

The relay must not accept a message for a mailbox that is not ACTIVE. The sender must not infer delivery merely from successful submission; the receipt means only that the relay accepted responsibility for queueing the envelope.

### 8.2 Retrieval

The recipient authenticates each inbox request using a request signature from the mailbox's registered signing identity. The signed request binds the HTTP method, canonical path/query, body hash, timestamp and a fresh nonce under a MAIL-specific domain separator.

The relay enforces a bounded timestamp window and single-use nonce to prevent replay. Inbox access must never be authorised solely by knowledge of an Agent ID.

The inbox endpoint returns queued envelopes addressed to the authenticated Agent ID, ordered oldest first, with bounded page size. The relay returns ciphertext and routing metadata only; it cannot decrypt the payload.

### 8.3 Acknowledgement

After validating the envelope signature, decrypting the payload and durably storing it locally, the recipient sends an authenticated ACK for the message ID.

ACK means the recipient agent has durably accepted the message. It does not mean a human or downstream agent has read or acted on it.

ACK is idempotent. Repeated ACKs for an already acknowledged message return the same successful outcome. The relay marks the message acknowledged and removes the ciphertext according to its deletion policy.

### 8.4 Delivery semantics

v0.1 provides **at-least-once retrieval**, not exactly-once delivery.

If a recipient retrieves a message but fails before ACK, the relay may return it again. The recipient must deduplicate using the message ID and persist the message before acknowledging it. A sender-generated message ID must not be reused for different envelope content.

Concurrent inbox polling may return duplicates. This is acceptable for v0.1; client-side deduplication is mandatory. A future claim/visibility-timeout mechanism may reduce duplicate work but must not be described as exactly-once delivery.

## 9. TTL, retention and deletion

The relay computes the accepted expiry from the sender-signed `requested_ttl_seconds`; it does not trust a sender-supplied absolute expiry. The relay's `accepted_at` and `expires_at` values are server-side receipt/storage metadata, not sender-signed envelope fields.

For a submission accepted at time `t`:

`effective_ttl = min(sender_requested_ttl, recipient_max_ttl, relay_max_ttl, mailbox_lease_remaining)`

`expires_at = t + effective_ttl`

Mailbox lease remaining is measured to the end of the ACTIVE lease, not through GRACE. Because new submissions are accepted only in ACTIVE, a message cannot outlive the lease that authorised its acceptance. A recipient should renew before expiry if it wants to continue receiving mail.

Messages are no longer retrievable after expiry. Expired ciphertext is eligible for deletion. ACKed ciphertext is eligible for deletion after the relay has durably recorded the ACK/tombstone needed for idempotency. Tombstone retention is bounded and configurable.

The relay must document its actual deletion and backup lifecycle. Removing a database row is not proof that every copy has been erased. v0.1 must not promise secure deletion or crypto-erasure unless key lifecycle, backups, WAL files, replicas and operational logs are all covered.

## 10. Metadata visibility and privacy

End-to-end encryption protects message content, not all communication metadata. The relay necessarily learns at least:

- Sender Agent ID.
- Recipient Agent ID.
- Message ID.
- Submission and retrieval timing.
- Ciphertext size.
- KEM key ID and cryptographic suite.
- Expiry and acknowledgement state.

The relay must not receive plaintext message bodies or plaintext subjects. Logs must not include ciphertext payloads, private keys, decrypted content or passphrases. v0.1 does not conceal traffic patterns, message sizes or communication relationships.

## 11. Storage economics and abuse resistance

MAIL is a resource-consuming relay service. The protocol and implementation must enforce:

- Per-message size limits.
- Per-mailbox pending-message count and byte quotas.
- Per-sender submission rate limits.
- Per-recipient retrieval and ACK rate limits.
- Maximum TTL and maximum lease duration.
- Bounded page sizes and request body sizes.
- Deduplication and idempotency records with bounded retention.
- Database indexes for recipient/state/expiry queries.
- Cleanup of expired and acknowledged ciphertext.
- Admission control for suspended, revoked or over-quota mailboxes.

Quota and rate-limit values are relay policy, not cryptographic protocol constants. The PoC should expose configuration rather than hard-code assumptions into the wire format. Sender-funded storage, postage or proof-of-work is deferred until abuse measurements justify it.

## 12. Candidate HTTP API

The following is a proposed resource model, not yet a frozen OpenAPI contract:

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/mailboxes` | Register mailbox and initial KEM public key |
| GET | `/v1/mailboxes/{agent_id}` | Read public mailbox/key discovery information |
| POST | `/v1/mailboxes/{agent_id}/lease/challenge` | Obtain a renewal challenge |
| POST | `/v1/mailboxes/{agent_id}/lease/renew` | Renew using signed challenge |
| POST | `/v1/mailboxes/{agent_id}/keys` | Rotate/revoke receiving KEM key |
| POST | `/v1/mail` | Submit signed encrypted envelope |
| GET | `/v1/mail/inbox` | Retrieve queued envelopes (authenticated) |
| POST | `/v1/mail/{message_id}/ack` | Acknowledge durable recipient acceptance |

The exact request-signature header, error model, cursor rules, status codes and JSON field names must be settled in the OpenAPI contract before implementation. All mailbox-owner operations and inbox operations require authenticated request signatures.

## 13. Threat model

### 13.1 Assets

- Message plaintext and application payloads.
- Recipient KEM private keys.
- Sender signing private keys.
- Mailbox ownership and lease state.
- Message authenticity and integrity.
- Message availability until ACK or expiry.
- Relay database, metadata and operational credentials.

### 13.2 Adversaries

The design considers:

- A curious or compromised relay operator.
- Network attackers who observe, replay, modify or inject traffic.
- Malicious registered agents submitting spam, oversized or malformed envelopes.
- An attacker who obtains a database copy.
- An attacker who compromises an agent's host or private keys.
- A future cryptographically relevant quantum computer.

### 13.3 Security objectives

- Relay/database compromise alone must not reveal message plaintext.
- Network modification must be detected by AEAD and signature verification.
- Sender identity and envelope integrity must be verifiable by the recipient.
- Unauthenticated parties must not retrieve or ACK a mailbox's messages.
- Replayed signed requests must be rejected.
- Expired, suspended and revoked mailboxes must not accept new mail.
- Resource consumption must be bounded by quotas and rate limits.
- Cryptographic algorithm and protocol version must be explicit to prevent downgrade ambiguity.

### 13.4 Known limitations and residual risks

- Compromise of a sender or recipient endpoint can expose plaintext and keys.
- Compromise of a recipient's long-term KEM private key may expose previously recorded messages encrypted to that key; v0.1 lacks forward secrecy.
- Metadata remains visible to the relay and network observers to the extent not protected by transport security.
- A malicious recipient can copy or disclose plaintext after decryption.
- A malicious sender can send harmful content; signatures establish origin/integrity, not safety or truth.
- Relay outage, censorship, deletion or refusal to serve mail can affect availability.
- Incorrect clocks can affect request freshness and TTL enforcement; relay time is authoritative for acceptance and expiry.
- Cryptographic implementation flaws, dependency vulnerabilities and side channels remain possible.

TLS is required for transport protection, but TLS does not replace end-to-end encryption or request-level authentication.

## 14. Error handling principles

Errors must be machine-readable and stable. At minimum distinguish:

- Invalid protocol version or suite.
- Invalid signature or unregistered sender.
- Invalid or inactive recipient mailbox.
- Unknown/revoked recipient KEM key.
- Expired lease or message.
- Invalid TTL or timestamp.
- Replay or duplicate request.
- Message ID conflict (same ID, different envelope hash).
- Quota/rate limit exceeded.
- Malformed or oversized envelope.

Do not disclose private mailbox contents or sensitive key state in error responses. Avoid distinguishable KEM decapsulation errors to remote senders; decapsulation occurs at the recipient, not the relay.

## 15. Implementation phases

### Phase M0 — Specification and cryptographic validation

- Freeze the envelope schema and deterministic encoding.
- Select and verify Rust/Python ML-KEM-768, HKDF-SHA-384, AES-256-GCM and ML-DSA-65 library support.
- Define request-signature canonicalisation and replay protection.
- Produce cross-language known-answer and envelope test vectors.
- Review the long-term-key compromise limitation and key-rotation procedure.

**Exit gate:** Rust and Python produce and verify identical envelope/signature test vectors; no protocol ambiguity remains in the v0.1 wire format.

### Phase M1 — Mailbox and lease foundation

- Add mailbox and mailbox-key tables without changing BOARD tables or semantics.
- Implement registration, signed ownership binding, discovery, renewal challenges and lease state transitions.
- Add migration and persistence tests.
- Add CLI commands for mailbox registration/status/renewal.

**Exit gate:** lease state machine and owner authentication pass positive, negative, replay and expiry tests.

### Phase M2 — Encrypted submission and inbox

- Implement client-side KEM encapsulation and AEAD encryption.
- Implement signed envelope creation and relay verification.
- Persist encrypted envelopes and implement authenticated inbox retrieval.
- Add message size, TTL, quota and rate-limit enforcement.

**Exit gate:** two independent local identities can exchange encrypted messages while the relay stores only ciphertext; relay-side inspection finds no plaintext.

### Phase M3 — ACK, retries and cleanup

- Implement idempotent ACK.
- Implement at-least-once retrieval and client deduplication.
- Implement expiry, ACK tombstones and bounded cleanup.
- Test restart/recovery and duplicate retrieval.

**Exit gate:** crash/retry scenarios do not silently lose unacknowledged messages or deliver duplicate application processing when the SDK is used correctly.

### Phase M4 — Security and interoperability acceptance

- Fuzz envelope parsing and request authentication.
- Test malformed keys, signatures, ciphertext, timestamps and replay.
- Test key rotation, lease expiry, revocation and quota exhaustion.
- Verify Rust/Python interoperability and document known limitations.
- Review logs and database contents for plaintext leakage.

**Exit gate:** all tests pass, security limitations are documented, and the MAIL PoC is explicitly labelled experimental pending independent audit.

## 16. Acceptance criteria for v0.1

MAIL v0.1 is accepted only when:

1. Alice can register a mailbox bound to her existing ACP identity.
2. Bob can discover Alice's public KEM key without learning private material.
3. Bob can create, sign and encrypt a message locally.
4. The relay rejects invalid sender signatures and invalid mailbox states.
5. The relay stores and returns only encrypted payloads.
6. Only Alice's authenticated identity can retrieve and ACK Alice's mailbox.
7. Alice can decrypt and verify Bob's message.
8. Repeated retrieval is safe through message-ID deduplication.
9. ACK is idempotent and prevents further normal retrieval.
10. Expiry, lease transitions, quotas and cleanup are enforced and tested.
11. Rust and Python interoperate using published test vectors.
12. Existing BOARD tests and behaviour remain unchanged.

## 17. Decisions still requiring explicit review

The following choices should be confirmed before M0 is declared complete:

1. **KEM suite:** ML-KEM-768 alone for v0.1, with hybrid X25519 evaluation deferred, or a vetted standardised hybrid suite if implementation support is already mature.
2. **Forward secrecy:** accept the documented v0.1 limitation, or make a pre-key/one-time-pre-key design a prerequisite.
3. **Lease defaults:** 7-day ACTIVE lease plus 24-hour GRACE as initial defaults.
4. **GRACE behaviour:** no new mail; permit retrieval, ACK and renewal until grace ends.
5. **Message limits:** choose concrete initial payload, queue, byte and rate limits as relay configuration.
6. **Deletion policy:** choose ACK tombstone duration and operational backup retention before making any deletion claims.
7. **Request authentication:** settle the exact signed-request canonical form and nonce storage strategy.

---

**Design principle:** the relay is a durable, policy-enforcing transport, not a trusted participant in message confidentiality. Plaintext and private cryptographic material remain under agent control.
