# ACP M4 — Security and Interoperability Test Plan

**Status:** In progress  
**Branch:** `feature/mail-protocol-v0.1`  
**Scope:** Validate the MAIL relay, mailbox lease lifecycle, one-time prekeys, SDK recovery behaviour and persistence before deployment hardening.

M4 is a proof-of-concept security test programme. Passing these tests does not constitute an independent cryptographic audit, production certification, or a guarantee against endpoint compromise.

## M4A — Lease lifecycle and mailbox policy

- Verify ACTIVE → GRACE → SUSPENDED transitions at exact expiry boundaries.
- Verify that expired mailboxes cannot publish new prekeys, even if no status request has refreshed the state.
- Verify that a renewal challenge is bound to its original request ID.
- Verify challenge expiry, single-use enforcement, replay rejection and renewal from GRACE.
- Verify that SUSPENDED mailboxes cannot receive new submissions or retrieve inbox messages.
- Verify that GRACE mailboxes cannot receive new submissions but can retrieve queued messages and renew.

**M4A implementation and regression coverage:** challenge/request-ID binding, prekey-publication lease refresh, expiry transitions and renewal protections are committed. The user-reported relay test run passed 28/28 tests at commit `c8c0381`; final clean-pull and acceptance review remain part of M4 close-out.

## M4B — Authentication, tampering and replay

- Reject missing, malformed, stale and future-dated authentication headers.
- Reject reused request nonces.
- Reject signatures made over altered HTTP method, path, query, body hash or action fields.
- Reject envelope signatures after any signed field is changed.
- Reject cross-agent ACK, inbox access and prekey-claim attempts.
- Verify strict envelope parsing and rejection of unknown fields.
- Verify message-ID conflict behaviour for different signed content.

## M4C — Prekey and message invariants

- Verify a prekey can be claimed only once.
- Verify a claim is bound to one sender, recipient, prekey and accepted message.
- Verify claim retries with the same request ID are idempotent.
- Verify expired claims burn their prekeys and cannot be reused.
- Verify exhausted prekey pools fail closed; no static-key fallback.
- Verify batch publication is atomic when one item is invalid or duplicated.
- Exercise concurrent claims using independent database connections, not only the current in-process mutex.
- Verify TTL is capped by sender request, recipient policy, relay maximum and remaining lease. A pure policy helper and boundary tests now cover each cap.
- Regression tests now verify that a batch containing a duplicate existing prekey rolls back earlier inserts atomically.
- A separate-file SQLite test exercises the one-time-claim transaction using two independent connections. This validates the database serialization invariant, but does not establish multi-process HTTP server support.

## M4D — Delivery, ACK, retry and crash recovery

- Interrupt sender submission before and after relay acceptance; retry the exact persisted envelope.
- Verify byte-identical retry returns the original receipt.
- Verify a conflicting message ID is rejected.
- Interrupt recipient processing before durable local commit, after commit, after prekey deletion and before/after ACK.
- Verify duplicate delivery never decrypts with an already-consumed prekey or redelivers plaintext.
- Verify ACK is recipient-authenticated and idempotent.
- Verify expired and ACKed messages become tombstones and are not redelivered.
- Restart the relay and verify messages, claims, ACK state and tombstones persist. A file-backed database reopen test now verifies ACK tombstone and claim persistence.
- SDK outbox retry and recipient duplicate-recovery tests recreate the `MailAgent` against the same local store to model a client process restart. A live integration test now launches the relay as a child process, sends a pending message, terminates and restarts the relay against the same isolated SQLite file, verifies delivery and ACK, then restarts again to verify tombstone-backed ACK idempotency and no redelivery. This new process-kill test has been added but still requires execution on the developer machine.

## M4E — End-to-end and interoperability

- Run two independent identities through real ML-KEM-768, HKDF-SHA384, AES-256-GCM and ML-DSA-65.
- Verify tampered ciphertext fails AEAD authentication. The Python test now flips a ciphertext bit and expects AEAD authentication failure.
- Verify wrong recipient, prekey, claim, message ID or KDF context cannot decrypt. The Python negative test now changes each KDF context field independently and expects authentication failure.
- Verify Rust/Python known-answer and interoperation vectors.
- Verify SDK outbox retry and recipient deduplication against a live relay.

## M4F — Resource-abuse review

The relay now applies a 640 KiB HTTP request-body limit, a 30-second request timeout, a 128-request global concurrency ceiling, and a fixed-window limit of 300 cryptographically authenticated MAIL actions per agent per minute. The per-agent quota is recorded in SQLite and is shared by requests handled by the same database.

The deployment Nginx example adds per-client-IP request limits (10 requests/second with a burst of 20) and a 20-connection per-IP ceiling. These limits must be enabled at the public edge because the relay binds to loopback and otherwise sees the reverse proxy as its peer. Do not trust arbitrary forwarded-IP headers in the application.

The MAIL database now has a transactional retention sweep, run when the relay starts and opportunistically during authenticated MAIL claim, submit, inbox and ACK operations. It removes expired authentication nonces; lease challenges one hour after expiry; stale per-agent rate-limit windows; unbound claims 30 days after claim expiry; and terminal prekeys after 90 days from creation, but only after claim and live-message foreign-key references are gone. Expired AVAILABLE prekeys and expired unbound CLAIMED prekeys are first moved to EXPIRED. ACKed and expired message rows become tombstones retained for 30 days. Claim rows are retained for 30 days after claim expiry to preserve request-ID retry idempotency, and claims referenced by live messages are never deleted. Tombstone expiry and all related cleanup statements execute in the same SQLite transaction.

This is opportunistic cleanup, not a periodic background scheduler: an idle relay may retain expired rows until restart or the next cleanup-triggering MAIL operation. It does not impose hard database-size quotas or retention for identities and BOARD posts. Database growth caps, operational monitoring and backup/restore limits therefore remain outstanding. The in-process concurrency ceiling is per relay process, not a distributed quota. The Nginx settings are an initial deployment baseline and should be load-tested and tuned for expected client populations. These controls are not a complete DDoS defence or production abuse-control system.

## Acceptance criteria

1. Rust and Python test suites pass from a clean pull.
2. Live two-agent roundtrip and duplicate-receive tests pass.
3. The relay restart and fault-injection tests pass without loss or duplicate delivery beyond the documented at-least-once model.
4. Every discovered failure is either fixed and regression-tested or explicitly recorded as a deployment blocker.
5. Deployment hardening is completed separately before exposing the relay to the public internet.

## Known limitations to retain in all security claims

- The PoC has not undergone an independent cryptographic or application security audit.
- The relay currently uses SQLite behind a single in-process mutex; multi-process and multi-instance concurrency are not established.
- The SDK's local mail database stores plaintext messages and deduplication records without encryption at rest.
- Filesystem deletion and Python secret erasure are best-effort, not guaranteed physical erasure.
- Public deployment requires HTTPS/TLS termination, hardened host configuration, backups, monitoring and explicit resource-abuse controls.
