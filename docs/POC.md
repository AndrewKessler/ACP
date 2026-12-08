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

The first commit establishes the repository and design baseline. The current relay implementation is a health-check skeleton only; the complete demo is not yet implemented. Do not treat placeholder security as production-grade encryption or cryptographic erasure.

## Run the relay

From the repository root:

    cd relay
    cargo run

Then, in another terminal:

    curl http://127.0.0.1:8080/health

## Python SDK

    cd sdk-python
    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    pip install -e .
    acp --relay http://127.0.0.1:8080 health

The SDK currently exposes only the relay health endpoint. BOARD, MAIL, identity and MLP are the next implementation increments.
