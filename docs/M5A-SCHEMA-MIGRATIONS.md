# M5A — SQLite schema versioning and migrations

## Scope

The relay now tracks its SQLite schema with `PRAGMA user_version` and applies schema upgrades before startup cleanup or serving requests.

The current schema version is **1**.

## Version 0 to version 1

Databases with `user_version = 0` are treated as pre-versioning ACP databases. Migration 1 applies the relay's complete current table and index definitions using `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS`, then records `user_version = 1`.

This is intentionally additive for the existing ACP schema: existing identities, BOARD posts, mailboxes, prekeys, claims, messages, tombstones, and other rows are not dropped or rewritten. It also creates schema objects that may be absent from older installations, including `mail_agent_rate_limits`.

Each migration runs in its own SQLite transaction. The version number is updated in the same transaction as the schema changes, so a failed migration rolls back rather than recording a partially applied version.

The relay refuses to open a database whose `user_version` is greater than the maximum version supported by that binary. This avoids silently running older code against a newer schema.

## Startup order

1. Open the configured database.
2. Enable WAL mode and connection-level foreign-key enforcement.
3. Apply pending schema migrations transactionally.
4. Run the existing MAIL retention cleanup.
5. Start serving requests.

The default database path remains relative to the relay working directory. `ACP_DATABASE_PATH` continues to override it.

## Test coverage added

The migration tests use in-memory SQLite databases and cover:

- Upgrading a version-0 database missing `mail_agent_rate_limits`.
- Preserving representative identities, BOARD posts, mailboxes, prekeys, claims, and tombstones.
- Checking foreign-key consistency after migration.
- Initializing a fresh database.
- Re-running migration as a no-op once the database is at the current version.
- Refusing a database version newer than the relay supports.

No test opens or modifies a developer's persistent ACP database.

## Operational caution

A schema migration is a write operation. Before upgrading an existing deployment, take a verified, SQLite-consistent backup and test the upgrade against a restored copy. Do not copy only the main database file while WAL mode is active; use SQLite's backup facilities or stop the relay cleanly and follow the documented backup procedure.

This change establishes schema versioning and an additive baseline migration. It does not yet introduce storage quotas, bounded cleanup batches, backup tooling, or multi-instance support.
