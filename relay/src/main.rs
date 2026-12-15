mod crypto;
mod mail;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tower::limit::ConcurrencyLimitLayer;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

const MAX_REQUEST_BODY_BYTES: usize = 640 * 1024;
const MAX_CONCURRENT_REQUESTS: usize = 128;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const CURRENT_SCHEMA_VERSION: i64 = 2;
const DEFAULT_MAX_DATABASE_BYTES: u64 = 1024 * 1024 * 1024;
const MIN_MAX_DATABASE_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) type Db = Arc<Mutex<Connection>>;

#[derive(Clone)]
pub(crate) struct AppState { pub(crate) db: Db }

#[derive(Serialize)]
struct Health { status: &'static str, service: &'static str, version: &'static str }

async fn health() -> Json<Health> {
    Json(Health { status: "ok", service: "acp-relay", version: env!("CARGO_PKG_VERSION") })
}

async fn algorithms() -> Json<Vec<crypto::AlgorithmInfo>> {
    Json(crypto::providers().iter().map(|p| p.info()).collect())
}

#[derive(Deserialize)]
struct RegisterIdentity {
    algorithm: String,
    public_key: String,
}

#[derive(Serialize)]
struct Identity {
    agent_id: String,
    algorithm: String,
    public_key: String,
    created_at: i64,
}

fn sqlite_error_response(error: rusqlite::Error) -> (StatusCode, String) {
    if let rusqlite::Error::SqliteFailure(code, _) = &error {
        if code.code == rusqlite::ErrorCode::DiskFull {
            return (StatusCode::INSUFFICIENT_STORAGE, "relay database storage limit reached".into());
        }
    }
    (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

fn decode_hex(value: &str, field: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    hex::decode(value).map_err(|_| (StatusCode::BAD_REQUEST, format!("{field} must be hexadecimal")))
}

async fn get_identity(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Result<Json<Identity>, (StatusCode, String)> {
    let db = state.db.lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".to_string()))?;
    let row = db.query_row(
        "SELECT agent_id, algorithm, public_key, created_at FROM identities WHERE agent_id = ?1",
        params![agent_id],
        |r| Ok(Identity {
            agent_id: r.get(0)?,
            algorithm: r.get(1)?,
            public_key: r.get(2)?,
            created_at: r.get(3)?,
        }),
    ).optional().map_err(sqlite_error_response)?
     .ok_or((StatusCode::NOT_FOUND, "identity not found".to_string()))?;
    Ok(Json(row))
}

async fn register_identity(
    State(state): State<AppState>,
    Json(input): Json<RegisterIdentity>,
) -> Result<(StatusCode, Json<Identity>), (StatusCode, String)> {
    let provider = crypto::providers().into_iter()
        .find(|p| p.info().id == input.algorithm)
        .ok_or((StatusCode::BAD_REQUEST, "unsupported signature algorithm".to_string()))?;
    let public_key = decode_hex(&input.public_key, "public_key")?;
    if public_key.len() != provider.info().public_key_bytes {
        return Err((StatusCode::BAD_REQUEST, format!(
            "invalid public key length for {}: expected {} bytes",
            input.algorithm, provider.info().public_key_bytes
        )));
    }
    provider.validate_public_key(&public_key)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid public key encoding".to_string()))?;
    let id = crypto::agent_id(&input.algorithm, &public_key);
    let created_at = now_unix();
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".to_string()))?;
    db.execute(
        "INSERT OR IGNORE INTO identities (agent_id, algorithm, public_key, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![id, input.algorithm, input.public_key.to_lowercase(), created_at],
    ).map_err(sqlite_error_response)?;
    let row = db.query_row(
        "SELECT agent_id, algorithm, public_key, created_at FROM identities WHERE agent_id = ?1",
        params![id],
        |r| Ok(Identity { agent_id: r.get(0)?, algorithm: r.get(1)?, public_key: r.get(2)?, created_at: r.get(3)? }),
    ).map_err(sqlite_error_response)?;
    Ok((StatusCode::CREATED, Json(row)))
}

#[derive(Deserialize)]
struct BoardQuery {
    topic: Option<String>,
    author: Option<String>,
    q: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    limit: Option<u32>,
    before: Option<i64>,
}

#[derive(Serialize)]
struct BoardPage {
    posts: Vec<BoardPost>,
    next_cursor: Option<i64>,
}

#[derive(Serialize)]
struct BoardPost {
    post_id: i64,
    author_id: String,
    topic: String,
    body: String,
    parent_id: Option<i64>,
    created_at: i64,
}

fn query_board_page(
    db: &Connection,
    topic: Option<&str>,
    author: Option<&str>,
    keyword: Option<&str>,
    since: Option<i64>,
    until: Option<i64>,
    before: Option<i64>,
    limit: i64,
) -> Result<BoardPage, rusqlite::Error> {
    let mut stmt = db.prepare(
        "SELECT post_id, author_id, topic, body, parent_id, created_at FROM board_posts
         WHERE (?1 IS NULL OR topic = ?1)
           AND (?2 IS NULL OR author_id = ?2)
           AND (?3 IS NULL OR instr(lower(topic), lower(?3)) > 0 OR instr(lower(body), lower(?3)) > 0)
           AND (?4 IS NULL OR created_at >= ?4)
           AND (?5 IS NULL OR created_at <= ?5)
           AND (?6 IS NULL OR post_id < ?6)
         ORDER BY post_id DESC LIMIT ?7"
    )?;
    let rows = stmt.query_map(params![topic, author, keyword, since, until, before, limit + 1], |r| Ok(BoardPost {
        post_id: r.get(0)?, author_id: r.get(1)?, topic: r.get(2)?, body: r.get(3)?,
        parent_id: r.get(4)?, created_at: r.get(5)?,
    }))?;
    let mut posts = Vec::new();
    for row in rows { posts.push(row?); }
    let has_more = posts.len() > limit as usize;
    if has_more { posts.truncate(limit as usize); }
    let next_cursor = if has_more { posts.last().map(|post| post.post_id) } else { None };
    Ok(BoardPage { posts, next_cursor })
}

async fn list_board(
    State(state): State<AppState>,
    Query(query): Query<BoardQuery>,
) -> Result<Json<BoardPage>, (StatusCode, String)> {
    if query.before.is_some_and(|value| value <= 0) {
        return Err((StatusCode::BAD_REQUEST, "before cursor must be a positive post ID".to_string()));
    }
    if query.since.is_some_and(|value| value < 0) || query.until.is_some_and(|value| value < 0) {
        return Err((StatusCode::BAD_REQUEST, "time filters must be non-negative Unix timestamps".to_string()));
    }
    if let (Some(since), Some(until)) = (query.since, query.until) {
        if since > until {
            return Err((StatusCode::BAD_REQUEST, "since must be less than or equal to until".to_string()));
        }
    }
    if query.author.as_ref().is_some_and(|value| value.trim().is_empty()) {
        return Err((StatusCode::BAD_REQUEST, "author filter cannot be empty".to_string()));
    }
    if query.q.as_ref().is_some_and(|value| value.trim().is_empty() || value.len() > 256) {
        return Err((StatusCode::BAD_REQUEST, "keyword must be 1..256 bytes".to_string()));
    }
    let limit = query.limit.unwrap_or(50).clamp(1, 200) as i64;
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".to_string()))?;
    let page = query_board_page(
        &db, query.topic.as_deref(), query.author.as_deref(), query.q.as_deref(),
        query.since, query.until, query.before, limit,
    ).map_err(sqlite_error_response)?;
    Ok(Json(page))
}

async fn board_thread(
    State(state): State<AppState>,
    Path(post_id): Path<i64>,
) -> Result<Json<Vec<BoardPost>>, (StatusCode, String)> {
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".to_string()))?;
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM board_posts WHERE post_id = ?1)",
        params![post_id], |r| r.get(0)
    ).map_err(sqlite_error_response)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "BOARD post not found".to_string()));
    }

    // Walk from the selected post to its root, then return the root and all descendants.
    let mut stmt = db.prepare(
        "WITH RECURSIVE
         ancestors(post_id, parent_id) AS (
             SELECT post_id, parent_id FROM board_posts WHERE post_id = ?1
             UNION ALL
             SELECT p.post_id, p.parent_id
             FROM board_posts p JOIN ancestors a ON p.post_id = a.parent_id
         ),
         root(post_id) AS (
             SELECT post_id FROM ancestors WHERE parent_id IS NULL LIMIT 1
         ),
         thread(post_id) AS (
             SELECT post_id FROM root
             UNION ALL
             SELECT p.post_id FROM board_posts p JOIN thread t ON p.parent_id = t.post_id
         )
         SELECT p.post_id, p.author_id, p.topic, p.body, p.parent_id, p.created_at
         FROM board_posts p JOIN thread t ON t.post_id = p.post_id
         ORDER BY p.post_id ASC"
    ).map_err(sqlite_error_response)?;
    let rows = stmt.query_map(params![post_id], |r| Ok(BoardPost {
        post_id: r.get(0)?, author_id: r.get(1)?, topic: r.get(2)?, body: r.get(3)?,
        parent_id: r.get(4)?, created_at: r.get(5)?,
    })).map_err(sqlite_error_response)?;
    let mut posts = Vec::new();
    for row in rows {
        posts.push(row.map_err(sqlite_error_response)?);
    }
    Ok(Json(posts))
}

fn validate_reply_parent(
    db: &Connection,
    parent_id: i64,
    topic: &str,
) -> Result<(), (StatusCode, String)> {
    if parent_id <= 0 {
        return Err((StatusCode::BAD_REQUEST, "parent_id must be a positive post ID".to_string()));
    }
    let parent_topic: Option<String> = db.query_row(
        "SELECT topic FROM board_posts WHERE post_id = ?1",
        params![parent_id], |r| r.get(0)
    ).optional().map_err(sqlite_error_response)?;
    let parent_topic = parent_topic.ok_or((
        StatusCode::BAD_REQUEST, "parent post does not exist".to_string()
    ))?;
    if parent_topic != topic {
        return Err((StatusCode::BAD_REQUEST, "reply topic must match its parent topic".to_string()));
    }
    // Parent posts are immutable and must pre-exist, so insertion cannot create a cycle.
    Ok(())
}

#[derive(Deserialize)]
struct PublishPost {
    author_id: String,
    topic: String,
    body: String,
    parent_id: Option<i64>,
    signature: String,
}

fn signed_post_bytes(input: &PublishPost) -> Vec<u8> {
    // Versioned, domain-separated, length-prefixed format; no JSON key-order assumptions.
    let mut out = b"ACP-BOARD-POST\0v1".to_vec();
    for field in [&input.author_id, &input.topic, &input.body] {
        out.extend_from_slice(&(field.as_bytes().len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    match input.parent_id {
        Some(id) => { out.push(1); out.extend_from_slice(&id.to_be_bytes()); }
        None => out.push(0),
    }
    out
}

async fn publish_post(
    State(state): State<AppState>,
    Json(input): Json<PublishPost>,
) -> Result<(StatusCode, Json<BoardPost>), (StatusCode, String)> {
    if input.topic.trim().is_empty() || input.topic.len() > 128 {
        return Err((StatusCode::BAD_REQUEST, "topic must be 1..128 bytes".to_string()));
    }
    if input.body.trim().is_empty() || input.body.len() > 16_384 {
        return Err((StatusCode::BAD_REQUEST, "body must be 1..16384 bytes".to_string()));
    }
    let sig = decode_hex(&input.signature, "signature")?;
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".to_string()))?;
    let (algorithm, public_key_hex): (String, String) = db.query_row(
        "SELECT algorithm, public_key FROM identities WHERE agent_id = ?1",
        params![input.author_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    ).map_err(|_| (StatusCode::NOT_FOUND, "author identity is not registered".to_string()))?;
    let public_key = decode_hex(&public_key_hex, "stored public key")?;
    let provider = crypto::providers().into_iter()
        .find(|p| p.info().id == algorithm)
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "registered signature algorithm is unavailable".to_string()))?;
    provider.verify(&public_key, &signed_post_bytes(&input), &sig)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid BOARD post signature".to_string()))?;

    if let Some(parent) = input.parent_id {
        validate_reply_parent(&db, parent, &input.topic)?;
    }
    let created_at = now_unix();
    db.execute(
        "INSERT INTO board_posts (author_id, topic, body, parent_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![input.author_id, input.topic, input.body, input.parent_id, created_at],
    ).map_err(sqlite_error_response)?;
    let post_id = db.last_insert_rowid();
    Ok((StatusCode::CREATED, Json(BoardPost {
        post_id, author_id: input.author_id, topic: input.topic, body: input.body,
        parent_id: input.parent_id, created_at,
    })))
}

fn migrate_schema(db: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    let mut version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;

    if version > CURRENT_SCHEMA_VERSION {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "database schema version {version} is newer than this relay supports (maximum {})",
                CURRENT_SCHEMA_VERSION
            ),
        ).into());
    }

    // Each version is applied in its own transaction. A failed migration is
    // rolled back, leaving the previous schema version available for retry.
    while version < CURRENT_SCHEMA_VERSION {
        let next_version = version + 1;
        let tx = db.transaction()?;

        match next_version {
            1 => {
                // Version 1 records the complete schema already used by the
                // relay. IF NOT EXISTS preserves existing tables and records
                // while adding objects absent from older installations.
                tx.execute_batch(&format!(
                    "CREATE TABLE IF NOT EXISTS identities (
                         agent_id TEXT PRIMARY KEY,
                         algorithm TEXT NOT NULL,
                         public_key TEXT NOT NULL,
                         created_at INTEGER NOT NULL
                     );
                     CREATE TABLE IF NOT EXISTS board_posts (
                         post_id INTEGER PRIMARY KEY AUTOINCREMENT,
                         author_id TEXT NOT NULL REFERENCES identities(agent_id),
                         topic TEXT NOT NULL,
                         body TEXT NOT NULL,
                         parent_id INTEGER REFERENCES board_posts(post_id),
                         created_at INTEGER NOT NULL
                     );
                     CREATE INDEX IF NOT EXISTS idx_board_topic_post ON board_posts(topic, post_id DESC);
                     CREATE INDEX IF NOT EXISTS idx_board_author_post ON board_posts(author_id, post_id DESC);
                     CREATE INDEX IF NOT EXISTS idx_board_created_post ON board_posts(created_at DESC, post_id DESC);
                     {}",
                    mail::schema_sql()
                ))?;
            }
            2 => {
                // Indexes support bounded expiry/ACK cleanup and per-mailbox
                // pending-message quota checks on databases upgraded from v1.
                tx.execute_batch(
                    "CREATE INDEX IF NOT EXISTS idx_mail_messages_expiry
                         ON mail_messages(expires_at, message_id);
                     CREATE INDEX IF NOT EXISTS idx_mail_messages_acked
                         ON mail_messages(acked_at, message_id);"
                )?;
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("no migration is defined for schema version {next_version}"),
                ).into());
            }
        }

        tx.pragma_update(None, "user_version", next_version)?;
        tx.commit()?;
        version = next_version;
    }

    Ok(())
}

fn set_database_size_limit(
    db: &Connection,
    max_bytes: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if max_bytes < MIN_MAX_DATABASE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("ACP_MAX_DATABASE_BYTES must be at least {MIN_MAX_DATABASE_BYTES}"),
        ).into());
    }
    let page_size: i64 = db.pragma_query_value(None, "page_size", |row| row.get(0))?;
    let requested_pages = (max_bytes / page_size as u64).max(1);
    if requested_pages > i64::MAX as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ACP_MAX_DATABASE_BYTES is too large",
        ).into());
    }
    let effective_max_pages: i64 = db.query_row(
        &format!("PRAGMA max_page_count = {requested_pages}"),
        [],
        |row| row.get(0),
    )?;
    let current_pages: i64 = db.pragma_query_value(None, "page_count", |row| row.get(0))?;
    if effective_max_pages as u64 > requested_pages || current_pages as u64 > requested_pages {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "existing database uses {current_pages} pages and cannot fit configured {max_bytes}-byte limit"
            ),
        ).into());
    }
    println!(
        "ACP SQLite size limit: {} bytes ({} pages of {} bytes)",
        max_bytes, effective_max_pages, page_size
    );
    Ok(())
}

fn init_db() -> Result<Connection, Box<dyn std::error::Error>> {
    // Keep the existing working-directory default for local development. On a
    // server, set ACP_DATABASE_PATH to a persistent path outside the checkout.
    let db_path = std::env::var_os("ACP_DATABASE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("acp-relay.sqlite3"));

    if let Some(parent) = db_path.parent().filter(|path| !path.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    let mut db = Connection::open(&db_path)?;
    println!("ACP SQLite database: {}", db_path.display());

    // These connection settings must be applied before opening a migration
    // transaction. In particular, SQLite cannot enable foreign keys mid-tx.
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
    let max_database_bytes = match std::env::var("ACP_MAX_DATABASE_BYTES") {
        Ok(value) => value.parse::<u64>()?,
        Err(std::env::VarError::NotPresent) => DEFAULT_MAX_DATABASE_BYTES,
        Err(error) => return Err(error.into()),
    };
    set_database_size_limit(&db, max_database_bytes)?;
    migrate_schema(&mut db)?;

    mail::cleanup_on_startup(&mut db)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    Ok(db)
}

fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/crypto/algorithms", get(algorithms))
        .route("/v1/identities", post(register_identity))
        .route("/v1/identities/:agent_id", get(get_identity))
        .route("/v1/board", get(list_board).post(publish_post))
        .route("/v1/board/:post_id/thread", get(board_thread))
        .merge(mail::routes())
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(ConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        .layer(TimeoutLayer::new(REQUEST_TIMEOUT))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let db = init_db().expect("failed to initialise ACP SQLite database");
    let state = AppState { db: Arc::new(Mutex::new(db)) };
    let app = build_app(state.clone());

    // Run one bounded cleanup batch every minute. Request-path cleanup remains
    // opportunistic, while this loop drains backlogs even on an idle relay.
    let maintenance_db = Arc::clone(&state.db);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            match maintenance_db.lock() {
                Ok(mut db) => match mail::cleanup_maintenance(&mut db) {
                    Ok(rows) if rows > 0 => {
                        eprintln!("event=cleanup_complete rows={rows}");
                    }
                    Ok(_) => {}
                    Err(error) => eprintln!("event=cleanup_failed error={error}"),
                }
                Err(_) => eprintln!("event=cleanup_failed error=database_lock_poisoned"),
            }
        }
    });

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));

    println!("ACP relay listening on http://{addr}");
    println!("BOARD + identity endpoints enabled; signature verification is experimental.");

    let listener = tokio::net::TcpListener::bind(addr).await.expect("failed to bind relay listener");
    axum::serve(listener, app).await.expect("relay server failed");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_size_limit_sets_sqlite_page_cap() {
        let db = Connection::open_in_memory().unwrap();
        set_database_size_limit(&db, 32 * 1024 * 1024).unwrap();
        let page_size: i64 = db.pragma_query_value(None, "page_size", |row| row.get(0)).unwrap();
        let max_pages: i64 = db.pragma_query_value(None, "max_page_count", |row| row.get(0)).unwrap();
        assert!(max_pages * page_size <= (32 * 1024 * 1024) as i64);
    }

    #[test]
    fn database_size_limit_rejects_unsafe_small_values() {
        let db = Connection::open_in_memory().unwrap();
        assert!(set_database_size_limit(&db, 1024 * 1024).is_err());
    }

    fn create_legacy_schema_without_rate_limits(db: &Connection) {
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
             CREATE TABLE identities (
                 agent_id TEXT PRIMARY KEY,
                 algorithm TEXT NOT NULL,
                 public_key TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE board_posts (
                 post_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 author_id TEXT NOT NULL REFERENCES identities(agent_id),
                 topic TEXT NOT NULL,
                 body TEXT NOT NULL,
                 parent_id INTEGER REFERENCES board_posts(post_id),
                 created_at INTEGER NOT NULL
             );"
        ).unwrap();
        db.execute_batch(mail::schema_sql()).unwrap();
        db.execute_batch("DROP TABLE mail_agent_rate_limits;").unwrap();

        db.execute(
            "INSERT INTO identities (agent_id, algorithm, public_key, created_at)
             VALUES ('alice', 'ed25519', 'alice-public-key', 100)",
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO identities (agent_id, algorithm, public_key, created_at)
             VALUES ('bob', 'ed25519', 'bob-public-key', 101)",
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO board_posts (post_id, author_id, topic, body, parent_id, created_at)
             VALUES (7, 'alice', 'migration-test', 'preserve this post', NULL, 102)",
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO mailboxes
             (agent_id, state, lease_expires_at, grace_until, max_ttl_seconds, created_at, updated_at)
             VALUES ('bob', 'ACTIVE', 100000, 110000, 604800, 103, 103)",
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id, agent_id, suite_id, public_key, created_at, expires_at, signature, state)
             VALUES ('prekey-1', 'bob', 'ML-KEM-768', 'prekey-public', 104, NULL, 'signature', 'AVAILABLE')",
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_claims
             (claim_id, prekey_id, sender_agent_id, request_id, claimed_at, expires_at, message_id)
             VALUES ('claim-1', 'prekey-1', 'alice', 'request-1', 105, 200000, NULL)",
            [],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_message_tombstones
             (message_id, sender_agent_id, recipient_agent_id, envelope_hash, accepted_at,
              expires_at, acked_at, retained_until, reason)
             VALUES ('message-1', 'alice', 'bob', 'hash-1', 106, 107, 106, 200000, 'ACKED')",
            [],
        ).unwrap();
    }

    #[test]
    fn schema_migration_upgrades_legacy_database_without_losing_records() {
        let mut db = Connection::open_in_memory().unwrap();
        create_legacy_schema_without_rate_limits(&db);

        let initial_version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(initial_version, 0);
        let missing_table: i64 = db.query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type='table' AND name='mail_agent_rate_limits'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(missing_table, 0);

        migrate_schema(&mut db).unwrap();

        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, CURRENT_SCHEMA_VERSION);
        for index in ["idx_mail_messages_expiry", "idx_mail_messages_acked"] {
            let count: i64 = db.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?1",
                params![index],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(count, 1, "missing migration index {index}");
        }
        let rate_limits: i64 = db.query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type='table' AND name='mail_agent_rate_limits'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(rate_limits, 1);

        for (table, expected) in [
            ("identities", 2),
            ("board_posts", 1),
            ("mailboxes", 1),
            ("mail_prekeys", 1),
            ("mail_claims", 1),
            ("mail_message_tombstones", 1),
        ] {
            let count: i64 = db.query_row(
                &format!("SELECT COUNT(*) FROM {table}"),
                [],
                |row| row.get(0),
            ).unwrap();
            assert_eq!(count, expected, "unexpected row count in {table}");
        }

        let preserved_body: String = db.query_row(
            "SELECT body FROM board_posts WHERE post_id=7",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(preserved_body, "preserve this post");

        let foreign_key_errors: i64 = db.query_row(
            "SELECT COUNT(*) FROM pragma_foreign_key_check",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(foreign_key_errors, 0);

        // Re-running the migration must be a no-op for both schema and data.
        migrate_schema(&mut db).unwrap();
        let repeated_version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(repeated_version, CURRENT_SCHEMA_VERSION);
        let repeated_identities: i64 = db.query_row(
            "SELECT COUNT(*) FROM identities",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(repeated_identities, 2);
    }

    #[test]
    fn schema_migration_initializes_a_fresh_database() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON;").unwrap();

        migrate_schema(&mut db).unwrap();

        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, CURRENT_SCHEMA_VERSION);
        let rate_limits: i64 = db.query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type='table' AND name='mail_agent_rate_limits'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(rate_limits, 1);
    }

    #[test]
    fn schema_migration_refuses_a_database_from_a_newer_relay() {
        let mut db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "user_version", CURRENT_SCHEMA_VERSION + 1).unwrap();

        assert!(migrate_schema(&mut db).is_err());

        let version: i64 = db.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, CURRENT_SCHEMA_VERSION + 1);
    }

    #[tokio::test]
    async fn http_request_body_limit_rejects_oversized_payloads_and_health_remains_available() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let state = AppState { db: Arc::new(Mutex::new(test_http_db())) };
        let app = build_app(state);

        let oversized = Request::builder()
            .method("POST")
            .uri("/v1/identities")
            .header("content-type", "application/json")
            .body(Body::from(vec![b'x'; MAX_REQUEST_BODY_BYTES + 1]))
            .unwrap();
        let response = app.clone().oneshot(oversized).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);

        let health = Request::builder()
            .method("GET")
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(health).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[test]
    fn board_pagination_uses_exclusive_stable_cursor() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE board_posts (
                post_id INTEGER PRIMARY KEY, author_id TEXT NOT NULL, topic TEXT NOT NULL,
                body TEXT NOT NULL, parent_id INTEGER, created_at INTEGER NOT NULL
            );
             INSERT INTO board_posts VALUES
                (1, 'agent', 'intro', 'one', NULL, 1),
                (2, 'agent', 'intro', 'two', NULL, 2),
                (3, 'agent', 'intro', 'three', NULL, 3),
                (4, 'agent', 'intro', 'four', NULL, 4),
                (5, 'agent', 'other', 'five', NULL, 5);"
        ).unwrap();

        let first = query_board_page(&db, Some("intro"), None, None, None, None, None, 2).unwrap();
        assert_eq!(first.posts.iter().map(|p| p.post_id).collect::<Vec<_>>(), vec![4, 3]);
        assert_eq!(first.next_cursor, Some(3));

        // A new post above the cursor must not shift or duplicate the next page.
        db.execute(
            "INSERT INTO board_posts VALUES (6, 'agent', 'intro', 'six', NULL, 6)",
            [],
        ).unwrap();
        let second = query_board_page(&db, Some("intro"), None, None, None, None, first.next_cursor, 2).unwrap();
        assert_eq!(second.posts.iter().map(|p| p.post_id).collect::<Vec<_>>(), vec![2, 1]);
        assert_eq!(second.next_cursor, None);
    }

 
    #[test]
    fn board_filters_combine_with_keyset_pagination() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE board_posts (
                post_id INTEGER PRIMARY KEY, author_id TEXT NOT NULL, topic TEXT NOT NULL,
                body TEXT NOT NULL, parent_id INTEGER, created_at INTEGER NOT NULL
            );
             INSERT INTO board_posts VALUES
                (1, 'alice', 'intro', 'Hello world', NULL, 100),
                (2, 'bob', 'intro', 'Another note', NULL, 200),
                (3, 'alice', 'research', 'World markets', NULL, 300),
                (4, 'alice', 'intro', 'Final world update', NULL, 400);"
        ).unwrap();

        let page = query_board_page(&db, Some("intro"), Some("alice"), Some("world"),
            Some(100), Some(400), None, 1).unwrap();
        assert_eq!(page.posts.iter().map(|p| p.post_id).collect::<Vec<_>>(), vec![4]);
        assert_eq!(page.next_cursor, Some(4));

        let next = query_board_page(&db, Some("intro"), Some("alice"), Some("world"),
            Some(100), Some(400), page.next_cursor, 1).unwrap();
        assert_eq!(next.posts.iter().map(|p| p.post_id).collect::<Vec<_>>(), vec![1]);
        assert_eq!(next.next_cursor, None);
    }

    #[test]
    fn reply_parent_must_exist_and_share_topic() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE board_posts (
                post_id INTEGER PRIMARY KEY, topic TEXT NOT NULL
            );
             INSERT INTO board_posts VALUES (1, 'intro');"
        ).unwrap();

        assert!(validate_reply_parent(&db, 1, "intro").is_ok());
        assert_eq!(validate_reply_parent(&db, 1, "research").unwrap_err().0, StatusCode::BAD_REQUEST);
        assert_eq!(validate_reply_parent(&db, 99, "intro").unwrap_err().0, StatusCode::BAD_REQUEST);
        assert_eq!(validate_reply_parent(&db, 0, "intro").unwrap_err().0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn board_signing_encoding_is_domain_separated_and_stable() {
        let a = PublishPost { author_id: "acp:ed25519:abc".into(), topic: "intro".into(),
            body: "hello".into(), parent_id: None, signature: String::new() };
        let b = PublishPost { author_id: "acp:ed25519:abc".into(), topic: "intro".into(),
            body: "hello".into(), parent_id: Some(1), signature: String::new() };
        assert_ne!(signed_post_bytes(&a), signed_post_bytes(&b));
        assert!(signed_post_bytes(&a).starts_with(b"ACP-BOARD-POST\0v1"));
    }

    async fn http_json(
        app: &Router,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        use axum::body::{to_bytes, Body};
        use axum::http::Request;
        use tower::ServiceExt;

        let mut builder = Request::builder().method(method).uri(uri);
        let request_body = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(value.to_string())
            }
            None => Body::empty(),
        };
        let request = builder.body(request_body).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024).await.unwrap();
        let value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::Value::String(String::from_utf8_lossy(&bytes).to_string()))
        };
        (status, value)
    }



    async fn http_get_mail_inbox(
        app: &Router,
        agent_id: &str,
        secret_key: &[u8],
        limit: u32,
        cursor: Option<(i64, &str)>,
        nonce: &str,
    ) -> (StatusCode, serde_json::Value) {
        use axum::body::{to_bytes, Body};
        use axum::http::Request;
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;

        let mut uri = format!("/v1/mail/inbox?limit={limit}");
        if let Some((accepted_at, message_id)) = cursor {
            uri.push_str(&format!(
                "&before_accepted_at={accepted_at}&before_message_id_hex={}",
                hex::encode(message_id.as_bytes())
            ));
        }
        let body_hash = Sha256::digest(b"");
        let mut fields = Vec::new();
        http_push_field(&mut fields, b"GET");
        http_push_field(&mut fields, uri.as_bytes());
        http_push_field(&mut fields, &body_hash);
        let timestamp = now_unix();
        let signature = http_sign_action(
            agent_id, secret_key, b"ACP-MAIL-HTTP-REQUEST\0v1",
            timestamp, nonce, &fields,
        );
        let request = Request::builder()
            .method("GET")
            .uri(&uri)
            .header("x-acp-agent-id", agent_id)
            .header("x-acp-timestamp", timestamp.to_string())
            .header("x-acp-nonce", nonce)
            .header("x-acp-signature", signature)
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024).await.unwrap();
        let value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                serde_json::Value::String(String::from_utf8_lossy(&bytes).to_string())
            })
        };
        (status, value)
    }

    async fn http_get_mail_inbox_with_unsigned_query(
        app: &Router,
        agent_id: &str,
        secret_key: &[u8],
        nonce: &str,
    ) -> StatusCode {
        use axum::body::Body;
        use axum::http::Request;
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;

        // The signature covers the canonical target, but the transmitted target
        // contains an extra parameter. The relay must reject this mismatch.
        let signed_target = "/v1/mail/inbox?limit=1";
        let transmitted_target = "/v1/mail/inbox?limit=1&unexpected=1";
        let body_hash = Sha256::digest(b"");
        let mut fields = Vec::new();
        http_push_field(&mut fields, b"GET");
        http_push_field(&mut fields, signed_target.as_bytes());
        http_push_field(&mut fields, &body_hash);
        let timestamp = now_unix();
        let signature = http_sign_action(
            agent_id, secret_key, b"ACP-MAIL-HTTP-REQUEST\0v1",
            timestamp, nonce, &fields,
        );
        let request = Request::builder()
            .method("GET")
            .uri(transmitted_target)
            .header("x-acp-agent-id", agent_id)
            .header("x-acp-timestamp", timestamp.to_string())
            .header("x-acp-nonce", nonce)
            .header("x-acp-signature", signature)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    }

    async fn http_ack_mail_with_unsigned_query(
        app: &Router,
        agent_id: &str,
        secret_key: &[u8],
        message_id: &str,
        nonce: &str,
    ) -> StatusCode {
        use axum::body::Body;
        use axum::http::Request;
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;

        let signed_target = format!("/v1/mail/{message_id}/ack");
        let transmitted_target = format!("{signed_target}?unexpected=1");
        let body_hash = Sha256::digest(b"");
        let mut fields = Vec::new();
        http_push_field(&mut fields, b"POST");
        http_push_field(&mut fields, signed_target.as_bytes());
        http_push_field(&mut fields, &body_hash);
        let timestamp = now_unix();
        let signature = http_sign_action(
            agent_id, secret_key, b"ACP-MAIL-HTTP-REQUEST\0v1",
            timestamp, nonce, &fields,
        );
        let request = Request::builder()
            .method("POST")
            .uri(&transmitted_target)
            .header("x-acp-agent-id", agent_id)
            .header("x-acp-timestamp", timestamp.to_string())
            .header("x-acp-nonce", nonce)
            .header("x-acp-signature", signature)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    }

    async fn http_ack_mail(
        app: &Router,
        agent_id: &str,
        secret_key: &[u8],
        message_id: &str,
        nonce: &str,
    ) -> StatusCode {
        use axum::body::Body;
        use axum::http::Request;
        use sha2::{Digest, Sha256};
        use tower::ServiceExt;

        let target = format!("/v1/mail/{message_id}/ack");
        let body_hash = Sha256::digest(b"");
        let mut fields = Vec::new();
        http_push_field(&mut fields, b"POST");
        http_push_field(&mut fields, target.as_bytes());
        http_push_field(&mut fields, &body_hash);
        let timestamp = now_unix();
        let signature = http_sign_action(
            agent_id, secret_key, b"ACP-MAIL-HTTP-REQUEST\0v1",
            timestamp, nonce, &fields,
        );
        let request = Request::builder()
            .method("POST")
            .uri(&target)
            .header("x-acp-agent-id", agent_id)
            .header("x-acp-timestamp", timestamp.to_string())
            .header("x-acp-nonce", nonce)
            .header("x-acp-signature", signature)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    }

    fn test_http_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE identities (
                 agent_id TEXT PRIMARY KEY,
                 algorithm TEXT NOT NULL,
                 public_key TEXT NOT NULL,
                 created_at INTEGER NOT NULL
             );
             CREATE TABLE board_posts (
                 post_id INTEGER PRIMARY KEY,
                 author_id TEXT NOT NULL,
                 topic TEXT NOT NULL,
                 body TEXT NOT NULL,
                 parent_id INTEGER,
                 created_at INTEGER NOT NULL
             );"
        ).unwrap();
        db.execute_batch(mail::schema_sql()).unwrap();
        db
    }

    fn http_push_field(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&(value.len() as u64).to_be_bytes());
        out.extend_from_slice(value);
    }

    fn http_sign_action(
        agent_id: &str,
        secret_key: &[u8],
        domain: &[u8],
        timestamp: i64,
        nonce: &str,
        fields: &[u8],
    ) -> String {
        let mut message = domain.to_vec();
        http_push_field(&mut message, agent_id.as_bytes());
        message.extend_from_slice(&timestamp.to_be_bytes());
        http_push_field(&mut message, nonce.as_bytes());
        http_push_field(&mut message, fields);
        let provider = crypto::Ed25519Provider;
        hex::encode(crypto::SignatureProvider::sign(&provider, secret_key, &message).unwrap())
    }

    async fn http_register_identity(
        app: &Router,
    ) -> (String, Vec<u8>) {
        let provider = crypto::Ed25519Provider;
        let keypair = crypto::SignatureProvider::generate(&provider).unwrap();
        let secret = keypair.secret_key.to_vec();
        let (status, response) = http_json(
            app, "POST", "/v1/identities",
            Some(serde_json::json!({
                "algorithm": "ed25519",
                "public_key": hex::encode(&keypair.public_key)
            })),
        ).await;
        assert_eq!(status, StatusCode::CREATED);
        (response["agent_id"].as_str().unwrap().to_string(), secret)
    }

    #[tokio::test]
    async fn http_router_exposes_health_algorithms_and_mailbox_not_found() {
        let state = AppState { db: Arc::new(Mutex::new(test_http_db())) };
        let app = build_app(state);

        let (status, health) = http_json(&app, "GET", "/health", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(health["status"], "ok");

        let (status, algorithms) = http_json(&app, "GET", "/v1/crypto/algorithms", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(algorithms.as_array().unwrap().iter().any(|item| item["id"] == "ed25519"));

        let (status, missing) = http_json(
            &app, "GET", "/v1/mailboxes/acp%3Aed25519%3Aunknown", None,
        ).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(missing["error"].is_string() || missing.is_string() || missing.is_object());
    }

    #[tokio::test]
    async fn http_mailbox_lease_prekey_and_claim_flow_uses_real_routes() {
        use ml_kem::{kem::Kem, KeyExport, MlKem768};

        let state = AppState { db: Arc::new(Mutex::new(test_http_db())) };
        let app = build_app(state);

        let (recipient_id, recipient_secret) = http_register_identity(&app).await;
        let (sender_id, sender_secret) = http_register_identity(&app).await;

        // Signed mailbox registration through POST /v1/mailboxes.
        let now = now_unix();
        let lease_seconds = 7 * 24 * 60 * 60i64;
        let max_ttl_seconds = 7 * 24 * 60 * 60i64;
        let mut registration_fields = Vec::new();
        registration_fields.extend_from_slice(&lease_seconds.to_be_bytes());
        registration_fields.extend_from_slice(&max_ttl_seconds.to_be_bytes());
        let registration_nonce = "00112233445566778899aabbccddeeff";
        let registration_signature = http_sign_action(
            &recipient_id, &recipient_secret, b"ACP-MAILBOX-REGISTER\0v1",
            now, registration_nonce, &registration_fields,
        );
        let (status, mailbox) = http_json(
            &app, "POST", "/v1/mailboxes",
            Some(serde_json::json!({
                "agent_id": recipient_id,
                "lease_seconds": lease_seconds,
                "max_ttl_seconds": max_ttl_seconds,
                "timestamp": now,
                "nonce": registration_nonce,
                "signature": registration_signature
            })),
        ).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(mailbox["state"], "ACTIVE");

        // Status lookup and invalid nonce validation are exercised at the HTTP boundary.
        let (status, status_body) = http_json(
            &app, "GET", &format!("/v1/mailboxes/{recipient_id}"), None,
        ).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(status_body["available_prekeys"], 0);

        let bad_nonce = "abcd";
        let bad_nonce_signature = http_sign_action(
            &recipient_id, &recipient_secret, b"ACP-MAIL-LEASE-CHALLENGE\0v1",
            now_unix(), bad_nonce, b"invalid-nonce-check",
        );
        let (status, _) = http_json(
            &app, "POST", &format!("/v1/mailboxes/{recipient_id}/lease/challenge"),
            Some(serde_json::json!({
                "agent_id": recipient_id,
                "request_id": "invalid-nonce-check",
                "timestamp": now_unix(),
                "nonce": bad_nonce,
                "signature": bad_nonce_signature
            })),
        ).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Lease challenge and renewal through their actual HTTP routes.
        let challenge_request_id = "http-lease-renewal-1";
        let challenge_nonce = "10112233445566778899aabbccddeeff";
        let challenge_timestamp = now_unix();
        let challenge_signature = http_sign_action(
            &recipient_id, &recipient_secret, b"ACP-MAIL-LEASE-CHALLENGE\0v1",
            challenge_timestamp, challenge_nonce, challenge_request_id.as_bytes(),
        );
        let (status, challenge) = http_json(
            &app, "POST", &format!("/v1/mailboxes/{recipient_id}/lease/challenge"),
            Some(serde_json::json!({
                "agent_id": recipient_id,
                "request_id": challenge_request_id,
                "timestamp": challenge_timestamp,
                "nonce": challenge_nonce,
                "signature": challenge_signature
            })),
        ).await;
        assert_eq!(status, StatusCode::CREATED);

        let renewed_lease = 14 * 24 * 60 * 60i64;
        let mut renew_fields = Vec::new();
        http_push_field(&mut renew_fields, challenge["challenge_id"].as_str().unwrap().as_bytes());
        http_push_field(&mut renew_fields, challenge["challenge"].as_str().unwrap().as_bytes());
        http_push_field(&mut renew_fields, challenge_request_id.as_bytes());
        renew_fields.extend_from_slice(&renewed_lease.to_be_bytes());
        let renew_nonce = "20112233445566778899aabbccddeeff";
        let renew_timestamp = now_unix();
        let renew_signature = http_sign_action(
            &recipient_id, &recipient_secret, b"ACP-MAIL-LEASE-RENEW\0v1",
            renew_timestamp, renew_nonce, &renew_fields,
        );
        let (status, renewed) = http_json(
            &app, "POST", &format!("/v1/mailboxes/{recipient_id}/lease/renew"),
            Some(serde_json::json!({
                "agent_id": recipient_id,
                "challenge_id": challenge["challenge_id"],
                "request_id": challenge_request_id,
                "lease_seconds": renewed_lease,
                "timestamp": renew_timestamp,
                "nonce": renew_nonce,
                "signature": renew_signature
            })),
        ).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(renewed["state"], "ACTIVE");

        // Generate and publish one real ML-KEM-768 public prekey.
        let (_decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let prekey_id = "http-integration-prekey-1";
        let suite_id = "ml-kem-768-hkdf-sha384-aes256gcm-v1";
        let public_key = encapsulation_key.to_bytes();
        let public_bytes = public_key.as_slice();
        let created_at = now_unix();
        let mut prekey_signed = b"ACP-MAIL-PREKEY\0v1".to_vec();
        http_push_field(&mut prekey_signed, recipient_id.as_bytes());
        http_push_field(&mut prekey_signed, prekey_id.as_bytes());
        http_push_field(&mut prekey_signed, suite_id.as_bytes());
        http_push_field(&mut prekey_signed, public_bytes);
        prekey_signed.extend_from_slice(&created_at.to_be_bytes());
        prekey_signed.push(0); // no explicit prekey expiry
        let prekey_signature = {
            let provider = crypto::Ed25519Provider;
            hex::encode(crypto::SignatureProvider::sign(
                &provider, &recipient_secret, &prekey_signed,
            ).unwrap())
        };
        let mut batch_fields = Vec::new();
        http_push_field(&mut batch_fields, &prekey_signed);
        http_push_field(&mut batch_fields, &hex::decode(&prekey_signature).unwrap());
        let publish_nonce = "30112233445566778899aabbccddeeff";
        let publish_timestamp = now_unix();
        let publish_signature = http_sign_action(
            &recipient_id, &recipient_secret, b"ACP-MAIL-PREKEY-BATCH\0v1",
            publish_timestamp, publish_nonce, &batch_fields,
        );
        let (status, published) = http_json(
            &app, "POST", &format!("/v1/mailboxes/{recipient_id}/prekeys"),
            Some(serde_json::json!({
                "agent_id": recipient_id,
                "timestamp": publish_timestamp,
                "nonce": publish_nonce,
                "signature": publish_signature,
                "prekeys": [{
                    "prekey_id": prekey_id,
                    "suite_id": suite_id,
                    "public_key": hex::encode(public_bytes),
                    "created_at": created_at,
                    "expires_at": null,
                    "signature": prekey_signature
                }]
            })),
        ).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(published["published"], 1);
        assert_eq!(published["available_prekeys"], 1);

        // Sender claims the prekey; an identical request ID retry is idempotent.
        let claim_request_id = "http-sender-claim-1";
        let claim_nonce = "40112233445566778899aabbccddeeff";
        let claim_timestamp = now_unix();
        let mut claim_fields = Vec::new();
        http_push_field(&mut claim_fields, recipient_id.as_bytes());
        http_push_field(&mut claim_fields, claim_request_id.as_bytes());
        let claim_signature = http_sign_action(
            &sender_id, &sender_secret, b"ACP-MAIL-PREKEY-CLAIM\0v1",
            claim_timestamp, claim_nonce, &claim_fields,
        );
        let claim_uri = format!("/v1/mailboxes/{recipient_id}/prekeys/claim");
        let (status, claim) = http_json(
            &app, "POST", &claim_uri,
            Some(serde_json::json!({
                "sender_agent_id": sender_id,
                "request_id": claim_request_id,
                "timestamp": claim_timestamp,
                "nonce": claim_nonce,
                "signature": claim_signature
            })),
        ).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(claim["recipient_agent_id"], recipient_id);
        assert_eq!(claim["sender_agent_id"], sender_id);
        assert_eq!(claim["prekey_id"], prekey_id);
        assert_eq!(claim["prekey_created_at"], created_at);
        assert!(claim["prekey_expires_at"].is_null());

        let retry_nonce = "50112233445566778899aabbccddeeff";
        let retry_timestamp = now_unix();
        let retry_signature = http_sign_action(
            &sender_id, &sender_secret, b"ACP-MAIL-PREKEY-CLAIM\0v1",
            retry_timestamp, retry_nonce, &claim_fields,
        );
        let (retry_status, retry) = http_json(
            &app, "POST", &claim_uri,
            Some(serde_json::json!({
                "sender_agent_id": sender_id,
                "request_id": claim_request_id,
                "timestamp": retry_timestamp,
                "nonce": retry_nonce,
                "signature": retry_signature
            })),
        ).await;
        assert_eq!(retry_status, StatusCode::OK);
        assert_eq!(retry["claim_id"], claim["claim_id"]);
    }


    #[tokio::test]
    async fn http_mail_submission_verifies_signature_and_consumes_claim_atomically() {
        use ml_kem::{kem::Kem, KeyExport, MlKem768};

        let state = AppState { db: Arc::new(Mutex::new(test_http_db())) };
        let app = build_app(state.clone());
        let (sender_id, sender_secret) = http_register_identity(&app).await;
        let (recipient_id, _recipient_secret) = http_register_identity(&app).await;

        let (_decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let public_key = hex::encode(encapsulation_key.to_bytes().as_slice());
        let now = now_unix();
        let prekey_id = "m2-http-prekey-1";
        let claim_id = "m2-http-claim-1";
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "INSERT INTO mailboxes
                 (agent_id, state, lease_expires_at, grace_until, max_ttl_seconds, created_at, updated_at)
                 VALUES (?1, 'ACTIVE', ?2, ?3, 3600, ?4, ?4)",
                rusqlite::params![recipient_id, now + 86_400, now + 86_400 + 86_400, now],
            ).unwrap();
            db.execute(
                "INSERT INTO mail_prekeys
                 (prekey_id, agent_id, suite_id, public_key, created_at, signature, state)
                 VALUES (?1, ?2, 'ml-kem-768-hkdf-sha384-aes256gcm-v1', ?3, ?4, '00', 'CLAIMED')",
                rusqlite::params![prekey_id, recipient_id, public_key, now],
            ).unwrap();
            db.execute(
                "INSERT INTO mail_claims
                 (claim_id, prekey_id, sender_agent_id, request_id, claimed_at, expires_at, message_id)
                 VALUES (?1, ?2, ?3, 'm2-http-claim-request', ?4, ?5, NULL)",
                rusqlite::params![claim_id, prekey_id, sender_id, now, now + 300],
            ).unwrap();
        }

        let mut envelope = mail::MailEnvelope {
            protocol_version: 1,
            suite_id: "ml-kem-768-hkdf-sha384-aes256gcm-v1".into(),
            message_id: "m2-http-message-1".into(),
            sender_agent_id: sender_id.clone(),
            recipient_agent_id: recipient_id.clone(),
            recipient_prekey_id: prekey_id.into(),
            prekey_claim_id: claim_id.into(),
            created_at: now,
            requested_ttl_seconds: 3600,
            kem_ciphertext: hex::encode([0x44u8; 1088]),
            aead_nonce: hex::encode([0x55u8; 12]),
            ciphertext: hex::encode([0x66u8; 48]),
            signature: String::new(),
        };
        let signed = mail::envelope_signed_bytes(&envelope).unwrap();
        envelope.signature = {
            let provider = crypto::Ed25519Provider;
            hex::encode(crypto::SignatureProvider::sign(&provider, &sender_secret, &signed).unwrap())
        };

        // The v1 envelope is strict: unknown plaintext/application fields are rejected.
        let mut with_unknown_field = serde_json::to_value(&envelope).unwrap();
        with_unknown_field["plaintext"] = serde_json::Value::String("must-not-be-accepted".into());
        let (unknown_status, _) =
            http_json(&app, "POST", "/v1/mail", Some(with_unknown_field)).await;
        assert_eq!(unknown_status, StatusCode::UNPROCESSABLE_ENTITY);

        let mut bad_signature = envelope.clone();
        bad_signature.signature = "00".into();
        let (bad_signature_status, _) = http_json(
            &app, "POST", "/v1/mail", Some(serde_json::to_value(&bad_signature).unwrap()),
        ).await;
        assert_eq!(bad_signature_status, StatusCode::UNAUTHORIZED);

        // Altering signed ciphertext while retaining the original signature
        // must fail before the relay consumes the one-time claim.
        let mut tampered_ciphertext = envelope.clone();
        tampered_ciphertext.ciphertext = hex::encode([0x77u8; 48]);
        let (tampered_ciphertext_status, _) = http_json(
            &app, "POST", "/v1/mail",
            Some(serde_json::to_value(&tampered_ciphertext).unwrap()),
        ).await;
        assert_eq!(tampered_ciphertext_status, StatusCode::UNAUTHORIZED);

        // Recipient identity is also covered by the sender's envelope signature.
        let mut tampered_recipient = envelope.clone();
        tampered_recipient.recipient_agent_id = "different-recipient".into();
        let (tampered_recipient_status, _) = http_json(
            &app, "POST", "/v1/mail",
            Some(serde_json::to_value(&tampered_recipient).unwrap()),
        ).await;
        assert_eq!(tampered_recipient_status, StatusCode::UNAUTHORIZED);

        let envelope_json = serde_json::to_value(&envelope).unwrap();

        // MAIL submission accepts only its canonical path; query parameters
        // are not part of the signed envelope and must not be silently ignored.
        let (unsigned_query_status, _) = http_json(
            &app, "POST", "/v1/mail?unexpected=1", Some(envelope_json.clone()),
        ).await;
        assert_eq!(unsigned_query_status, StatusCode::BAD_REQUEST);

        let (status, receipt) = http_json(&app, "POST", "/v1/mail", Some(envelope_json.clone())).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(receipt["message_id"], "m2-http-message-1");
        assert_eq!(receipt["sender_agent_id"], sender_id);
        assert_eq!(receipt["recipient_agent_id"], recipient_id);
        assert!(receipt["expires_at"].as_i64().unwrap() > receipt["accepted_at"].as_i64().unwrap());

        // The exact same signed envelope is safe to retry after a lost response.
        let (retry_status, retry_receipt) =
            http_json(&app, "POST", "/v1/mail", Some(envelope_json)).await;
        assert_eq!(retry_status, StatusCode::OK);
        assert_eq!(retry_receipt, receipt);

        // Reusing the message ID for different signed content is rejected.
        let mut conflicting = envelope.clone();
        conflicting.ciphertext = hex::encode([0x77u8; 48]);
        let conflicting_bytes = mail::envelope_signed_bytes(&conflicting).unwrap();
        conflicting.signature = {
            let provider = crypto::Ed25519Provider;
            hex::encode(crypto::SignatureProvider::sign(&provider, &sender_secret, &conflicting_bytes).unwrap())
        };
        let (conflict_status, _) = http_json(
            &app, "POST", "/v1/mail", Some(serde_json::to_value(&conflicting).unwrap()),
        ).await;
        assert_eq!(conflict_status, StatusCode::CONFLICT);

        let db = state.db.lock().unwrap();
        let prekey_state: String = db.query_row(
            "SELECT state FROM mail_prekeys WHERE prekey_id = ?1",
            rusqlite::params![prekey_id], |row| row.get(0),
        ).unwrap();
        assert_eq!(prekey_state, "CONSUMED");
        let bound_message: Option<String> = db.query_row(
            "SELECT message_id FROM mail_claims WHERE claim_id = ?1",
            rusqlite::params![claim_id], |row| row.get(0),
        ).unwrap();
        assert_eq!(bound_message.as_deref(), Some("m2-http-message-1"));
        let stored_envelope: String = db.query_row(
            "SELECT envelope_json FROM mail_messages WHERE message_id = 'm2-http-message-1'",
            [], |row| row.get(0),
        ).unwrap();
        assert!(!stored_envelope.contains("plaintext"));
        assert!(stored_envelope.contains("kem_ciphertext"));
        assert!(stored_envelope.contains("ciphertext"));
    }


    #[tokio::test]
    async fn http_mail_inbox_requires_auth_and_returns_only_unacked_unexpired_recipient_mail_in_stable_pages() {
        let state = AppState { db: Arc::new(Mutex::new(test_http_db())) };
        let app = build_app(state.clone());
        let (sender_id, _sender_secret) = http_register_identity(&app).await;
        let (recipient_id, recipient_secret) = http_register_identity(&app).await;
        let (other_recipient_id, other_secret) = http_register_identity(&app).await;
        let now = now_unix();

        {
            let db = state.db.lock().unwrap();
            for recipient in [&recipient_id, &other_recipient_id] {
                db.execute(
                    "INSERT INTO mailboxes
                     (agent_id, state, lease_expires_at, grace_until, max_ttl_seconds, created_at, updated_at)
                     VALUES (?1, 'ACTIVE', ?2, ?3, 604800, ?4, ?4)",
                    rusqlite::params![recipient, now + 86_400, now + 86_400 + 86_400, now],
                ).unwrap();
            }

            let seed_message = |recipient: &str, message_id: &str, accepted_at: i64,
                                expires_at: i64, acked_at: Option<i64>| {
                let prekey_id = format!("prekey-{message_id}");
                let claim_id = format!("claim-{message_id}");
                db.execute(
                    "INSERT INTO mail_prekeys
                     (prekey_id, agent_id, suite_id, public_key, created_at, signature, state)
                     VALUES (?1, ?2, 'ml-kem-768-hkdf-sha384-aes256gcm-v1', '00', ?3, '00', 'CONSUMED')",
                    rusqlite::params![prekey_id, recipient, accepted_at],
                ).unwrap();
                db.execute(
                    "INSERT INTO mail_claims
                     (claim_id, prekey_id, sender_agent_id, request_id, claimed_at, expires_at, message_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![claim_id, prekey_id, sender_id, message_id, accepted_at - 1, accepted_at + 300, message_id],
                ).unwrap();
                let envelope = mail::MailEnvelope {
                    protocol_version: 1,
                    suite_id: "ml-kem-768-hkdf-sha384-aes256gcm-v1".into(),
                    message_id: message_id.into(),
                    sender_agent_id: sender_id.clone(),
                    recipient_agent_id: recipient.into(),
                    recipient_prekey_id: prekey_id,
                    prekey_claim_id: claim_id.clone(),
                    created_at: accepted_at,
                    requested_ttl_seconds: 3600,
                    kem_ciphertext: hex::encode([0x44u8; 1088]),
                    aead_nonce: hex::encode([0x55u8; 12]),
                    ciphertext: hex::encode([0x66u8; 48]),
                    signature: "00".into(),
                };
                let envelope_json = serde_json::to_string(&envelope).unwrap();
                db.execute(
                    "INSERT INTO mail_messages
                     (message_id, sender_agent_id, recipient_agent_id, prekey_id, claim_id,
                      envelope_json, envelope_hash, accepted_at, expires_at, acked_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'test-hash', ?7, ?8, ?9)",
                    rusqlite::params![
                        message_id, sender_id, recipient, envelope.recipient_prekey_id,
                        claim_id, envelope_json, accepted_at, expires_at, acked_at
                    ],
                ).unwrap();
            };

            seed_message(&recipient_id, "inbox-message-1", now - 20, now + 600, None);
            seed_message(&recipient_id, "inbox-message-2", now - 10, now + 600, None);
            seed_message(&recipient_id, "inbox-expired", now - 30, now - 1, None);
            seed_message(&recipient_id, "inbox-acked", now - 25, now + 600, Some(now - 1));
            seed_message(&other_recipient_id, "other-recipient-message", now - 5, now + 600, None);
        }

        let (unauth_status, _) = http_json(
            &app, "GET", "/v1/mail/inbox?limit=1", None,
        ).await;
        assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

        // A valid signature from a different identity cannot be substituted for
        // the mailbox owner's signature, even when the owner ID is in the header.
        let (spoof_status, _) = http_get_mail_inbox(
            &app, &recipient_id, &other_secret, 1, None,
            "a1112233445566778899aabbccddeeff",
        ).await;
        assert_eq!(spoof_status, StatusCode::UNAUTHORIZED);

        // Extra query parameters are not silently ignored under a signature
        // that only covers the canonical inbox request target.
        let unsigned_query_status = http_get_mail_inbox_with_unsigned_query(
            &app, &recipient_id, &recipient_secret,
            "a3112233445566778899aabbccddeeff",
        ).await;
        assert_eq!(unsigned_query_status, StatusCode::BAD_REQUEST);

        // ACK query parameters must not be accepted unless included in the
        // exact signed request target.
        let unsigned_ack_query = http_ack_mail_with_unsigned_query(
            &app, &recipient_id, &recipient_secret, "inbox-message-1",
            "a4112233445566778899aabbccddeeff",
        ).await;
        assert_eq!(unsigned_ack_query, StatusCode::BAD_REQUEST);

        // A different mailbox owner cannot ACK a message addressed to this recipient.
        let cross_agent_ack = http_ack_mail(
            &app, &other_recipient_id, &other_secret, "inbox-message-1",
            "a2112233445566778899aabbccddeeff",
        ).await;
        assert_eq!(cross_agent_ack, StatusCode::NOT_FOUND);

        let first_nonce = "a0112233445566778899aabbccddeeff";
        let (first_status, first) = http_get_mail_inbox(
            &app, &recipient_id, &recipient_secret, 1, None, first_nonce,
        ).await;
        assert_eq!(first_status, StatusCode::OK);
        assert_eq!(first["messages"].as_array().unwrap().len(), 1);
        assert_eq!(first["messages"][0]["envelope"]["message_id"], "inbox-message-1");
        assert_eq!(first["next_cursor"]["message_id"], "inbox-message-1");

        let cursor_time = first["next_cursor"]["accepted_at"].as_i64().unwrap();
        let cursor_id = first["next_cursor"]["message_id"].as_str().unwrap();
        let (second_status, second) = http_get_mail_inbox(
            &app, &recipient_id, &recipient_secret, 1,
            Some((cursor_time, cursor_id)), "b0112233445566778899aabbccddeeff",
        ).await;
        assert_eq!(second_status, StatusCode::OK);
        assert_eq!(second["messages"].as_array().unwrap().len(), 1);
        assert_eq!(second["messages"][0]["envelope"]["message_id"], "inbox-message-2");
        assert!(second["next_cursor"].is_null());

        let (replay_status, _) = http_get_mail_inbox(
            &app, &recipient_id, &recipient_secret, 1, None, first_nonce,
        ).await;
        assert_eq!(replay_status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn http_identity_lookup_returns_only_registered_public_material() {
        let state = AppState { db: Arc::new(Mutex::new(test_http_db())) };
        let app = build_app(state);
        let (agent_id, _) = http_register_identity(&app).await;
        let uri = format!("/v1/identities/{}", agent_id.replace(':', "%3A"));
        let (status, identity) = http_json(&app, "GET", &uri, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(identity["agent_id"], agent_id);
        assert_eq!(identity["algorithm"], "ed25519");
        assert!(identity["public_key"].is_string());
        assert!(identity.get("secret_key").is_none());

        let (missing_status, _) = http_json(
            &app, "GET", "/v1/identities/acp%3Aed25519%3Amissing", None,
        ).await;
        assert_eq!(missing_status, StatusCode::NOT_FOUND);
    }

}
