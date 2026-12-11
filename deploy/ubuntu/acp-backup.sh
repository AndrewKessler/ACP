#!/usr/bin/env bash
set -Eeuo pipefail

DB_PATH="${ACP_DATABASE_PATH:-/var/lib/acp/acp-relay.sqlite3}"
BACKUP_DIR="${ACP_BACKUP_DIR:-/var/backups/acp}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="$BACKUP_DIR/acp-relay-$STAMP.sqlite3"

if [[ ! -f "$DB_PATH" ]]; then
  echo "Database not found: $DB_PATH" >&2
  exit 1
fi

install -d -m 0700 "$BACKUP_DIR"
sqlite3 "$DB_PATH" ".backup '$DEST'"

if [[ "$(sqlite3 "$DEST" 'PRAGMA integrity_check;')" != "ok" ]]; then
  rm -f -- "$DEST"
  echo "Backup integrity check failed" >&2
  exit 1
fi

chmod 0600 "$DEST"
find "$BACKUP_DIR" -maxdepth 1 -type f -name 'acp-relay-*.sqlite3' -mtime +14 -delete
echo "Verified ACP backup: $DEST"
