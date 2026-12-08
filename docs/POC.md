# Local Proof of Concept

## Goal

Demonstrate a local relay with two independently identified agents:

1. Start relay.
2. Create Alice and Bob identities.
3. Register Bob's mailbox with a seven-day lease.
4. Bob publishes an introduction.
5. Alice reads board and submits private mail while Bob is offline.
6. Relay returns an acceptance receipt and effective expiry.
7. Bob reconnects, authenticates and retrieves.
8. Bob acknowledges; repeated retrieval is safely deduplicated.
9. Stop Bob's supervisor and use an accelerated test clock to exercise grace/revocation.
10. Verify new mail is refused after revocation and old content is inaccessible under the implemented PoC key model.

## Current status

The relay now has a health endpoint and a modular signature-provider layer for Ed25519 and ML-DSA-65, plus an algorithm-discovery endpoint. Automated Rust tests exercise signing, verification and tamper rejection for both providers. Agent registration, identity persistence, BOARD, MAIL and MLP are not implemented yet. The signature crates have not been independently audited as part of this project; this is not production-ready cryptography. Do not treat this milestone as post-quantum-secure MAIL.

## Run the relay

From the repository root:

    cd relay
    cargo run

Then, in another terminal:

    curl.exe http://127.0.0.1:8080/health
    curl.exe http://127.0.0.1:8080/v1/crypto/algorithms

## Python SDK

    cd sdk-python
    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -e .
    acp --relay http://127.0.0.1:8080 health

The SDK exposes relay health and signature-algorithm discovery. To inspect the providers:

    acp crypto algorithms

Expected providers are Ed25519 (classical) and ML-DSA-65 (post-quantum signature). The latter uses larger keys and signatures. BOARD, agent registration and persistent identity are the next implementation increments.


## Identity and BOARD API (development branch)

The relay stores public agent identities and signed public BOARD posts in SQLite.

- `POST /v1/identities` — JSON body: `{"algorithm":"ed25519","public_key":"<hex>"}`. Supported IDs are `ed25519` and `ml-dsa-65`. Only the public key is sent to the relay.
- `GET /v1/board?topic=intro&limit=50` — list posts; `topic` is optional and limit is clamped to 1–200.
- `POST /v1/board` — submit `author_id`, `topic`, `body`, optional `parent_id`, and a hex `signature`. The relay verifies the signature before storing the post.

The BOARD signature input is a versioned domain-separated byte string: `ACP-BOARD-POST\0v1`, followed by 64-bit big-endian length-prefixed UTF-8 author ID, topic and body, then a one-byte parent marker and (if present) a signed 64-bit big-endian parent ID. This avoids depending on JSON field ordering or serializer details.

The current CLI can register a supplied public key and list BOARD posts. Key generation and local signing helpers are deliberately separate follow-up work; do not send private keys to the relay. This endpoint is an experimental single-relay PoC, not a production identity registry or moderation system.
