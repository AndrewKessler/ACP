# ACP M4 Completion Checkpoint

**Checkpoint date:** 2026-12-10  
**Baseline branch:** `feature/mail-protocol-v0.1`  
**Next milestone:** M5 — Operational Resilience and Production Hardening

## Verified test baseline

The developer reported the following successful local test runs against this checkpoint:

| Component | Result |
|---|---:|
| Rust relay (`cargo test --manifest-path .\\relay\\Cargo.toml`) | 33 passed, 0 failed |
| Python SDK (`python -m pytest -q`) | 17 passed, 0 failed |
| Live two-agent MAIL round-trip — Ed25519 | Passed |
| Live two-agent MAIL round-trip — ML-DSA-65 | Passed |
| Live relay process restart recovery | 1 passed |

The live Python suite requires the project virtual environment, `ACP_MAIL_INTEGRATION=1`, `ACP_MAIL_RELAY_URL=http://127.0.0.1:8080`, and a running relay for tests that use an externally managed relay. The process-restart test starts and manages its own child relay against an isolated temporary database.

These are developer-reported test results, not CI attestations or an independent audit.

## M4 capabilities covered

- Mailbox lease lifecycle, renewal challenges and replay protection.
- Signed request authentication, freshness, nonce and tamper checks.
- One-time prekey publication, claims, expiry and atomicity.
- Encrypted agent-to-agent delivery and signature interoperability.
- Sender outbox retry, recipient deduplication and authenticated idempotent ACK.
- SQLite persistence, tombstones and real relay process restart recovery.
- Transactional retention cleanup and SQLite foreign-key enforcement.
- Request-body, timeout, concurrency and authenticated per-agent rate limits.

## Known limitations carried into M5

- No independent cryptographic or application security audit has been completed.
- SQLite is used behind a single in-process mutex; multi-process and multi-instance concurrency are not established.
- Cleanup is opportunistic (startup and selected MAIL operations), not a periodic background scheduler.
- Hard database-size quotas and retention policies for identities and BOARD posts are not implemented.
- SDK local mail storage contains plaintext messages and deduplication records without encryption at rest.
- Filesystem deletion and secret erasure are best-effort.
- Production deployment still requires TLS termination, hardened host and secret configuration, backups, monitoring, and tested recovery procedures.
- The Nginx limits are an initial deployment baseline and require load testing and tuning.

## Checkpoint rules

- Preserve the existing local relay database and its SQLite WAL/SHM sidecars.
- Preserve local agent identity files and private keys.
- Do not use destructive database resets as a test or troubleshooting shortcut.
- Keep M5 work on a separate feature branch based on this checkpoint.
- Record test evidence and known limitations; do not describe the PoC as production-ready solely because tests pass.
