# ACP M5 — Operational Resilience and Production Hardening

**Branch:** `feature/m5-operational-resilience`  
**Base:** M4 checkpoint on `feature/mail-protocol-v0.1`  
**Status:** Planning

## Objective

Move the ACP relay from a well-tested single-process proof of concept toward an operationally controlled service. M5 focuses on bounded resource use, recoverability, observability and explicit deployment assumptions. It does not, by itself, certify the system for production.

## Workstreams

### M5A — Database lifecycle and bounded growth

- Define explicit storage budgets and retention classes for MAIL, claims, prekeys, nonces, rate-limit state, identities and BOARD data.
- Add configurable database-size and per-agent storage limits with safe failure behaviour.
- Replace purely opportunistic retention with a bounded, observable cleanup mechanism (scheduled or maintenance-loop based).
- Ensure cleanup remains transactional, indexed and safe for live message/claim references.
- Add tests for sustained growth, quota boundaries, cleanup interruption and restart.

### M5B — Backup, restore and integrity

- Document a consistent SQLite backup procedure that accounts for WAL mode.
- Add backup verification and restore drills using isolated copies.
- Test recovery from interrupted writes and controlled corruption scenarios where practical.
- Define RPO/RTO targets before selecting operational defaults.
- Never run restore tests against the user's active database or identity directory.

### M5C — Observability and health

- Define structured log fields and stable event names for relay lifecycle, mailbox operations, delivery, ACK, cleanup and quota decisions.
- Add metrics for database size, row counts, cleanup work, request latency, error rates, active connections and quota rejections.
- Distinguish liveness from readiness and expose dependency/storage health without leaking private data.
- Ensure logs never include plaintext messages, private keys, passphrases, ciphertext contents or authentication secrets.

### M5D — Concurrency and deployment topology

- Establish and document the supported deployment model: one relay process with SQLite, or a future server database for multi-instance operation.
- Add stress and contention tests for concurrent send, claim, inbox, ACK and cleanup workloads.
- Explicitly test what happens when multiple relay processes point at the same SQLite file; do not claim support unless demonstrated.
- Review graceful shutdown, startup recovery and lock handling.

### M5E — Deployment security baseline

- Define TLS termination, reverse-proxy trust boundaries and safe forwarded-header handling.
- Review secret/key storage, filesystem permissions, service account isolation and backup protection.
- Add deployment configuration validation and a production-readiness checklist.
- Load-test and tune request, connection, body-size and per-agent limits.
- Document incident response and upgrade/rollback procedures.

## Proposed execution order

1. M5A: quantify current database growth paths, then implement quotas and bounded cleanup.
2. M5B: implement and test safe backup/restore.
3. M5C: add structured operational telemetry and health endpoints.
4. M5D: stress-test the single-process topology and make the multi-instance decision evidence-based.
5. M5E: complete deployment hardening and operational documentation.

## Acceptance criteria

- Every persistent data class has a documented owner, size/retention policy and deletion condition.
- Resource limits fail safely and have regression tests at boundary conditions.
- Cleanup is bounded, observable, restart-safe and cannot delete live delivery state.
- Backup and restore are demonstrated on isolated databases, including WAL-aware backup.
- Operational logs and metrics are useful without exposing message content or secrets.
- The supported concurrency and deployment model is explicitly tested and documented.
- Rust and Python suites pass; targeted load, recovery and fault-injection tests are recorded.
- All residual risks and unimplemented controls remain visible in the security documentation.

## Safety constraints

- Do not delete, reset, replace or migrate the developer's existing local ACP database during development.
- Do not overwrite local agent identities or private keys.
- Use temporary test directories and disposable databases for destructive, migration, restore and corruption tests.
- Do not infer production readiness from unit-test success alone.
