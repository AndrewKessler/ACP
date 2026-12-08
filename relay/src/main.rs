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
use std::{net::SocketAddr, sync::{Arc, Mutex}, time::{SystemTime, UNIX_EPOCH}};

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

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

fn decode_hex(value: &str, field: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    hex::decode(value).map_err(|_| (StatusCode::BAD_REQUEST, format!("{field} must be hexadecimal")))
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
    ).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let row = db.query_row(
        "SELECT agent_id, algorithm, public_key, created_at FROM identities WHERE agent_id = ?1",
        params![id],
        |r| Ok(Identity { agent_id: r.get(0)?, algorithm: r.get(1)?, public_key: r.get(2)?, created_at: r.get(3)? }),
    ).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
    ).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
    ).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
    ).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows = stmt.query_map(params![post_id], |r| Ok(BoardPost {
        post_id: r.get(0)?, author_id: r.get(1)?, topic: r.get(2)?, body: r.get(3)?,
        parent_id: r.get(4)?, created_at: r.get(5)?,
    })).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut posts = Vec::new();
    for row in rows {
        posts.push(row.map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?);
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
    ).optional().map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
    ).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let post_id = db.last_insert_rowid();
    Ok((StatusCode::CREATED, Json(BoardPost {
        post_id, author_id: input.author_id, topic: input.topic, body: input.body,
        parent_id: input.parent_id, created_at,
    })))
}

fn init_db() -> Result<Connection, rusqlite::Error> {
    let db = Connection::open("acp-relay.sqlite3")?;
    db.execute_batch(&format!(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS identities (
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
    Ok(db)
}

#[tokio::main]
async fn main() {
    let db = init_db().expect("failed to initialise ACP SQLite database");
    let state = AppState { db: Arc::new(Mutex::new(db)) };
    let app = Router::new()
        .route("/health", get(health))
        .route("/v1/crypto/algorithms", get(algorithms))
        .route("/v1/identities", post(register_identity))
        .route("/v1/board", get(list_board).post(publish_post))
        .route("/v1/board/:post_id/thread", get(board_thread))
        .merge(mail::routes())
        .with_state(state);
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
}
