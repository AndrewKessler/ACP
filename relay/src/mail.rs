//! MAIL mailbox, lease and one-time-prekey control plane.
//! This module stores public KEM material only. Private prekey material stays on agents.

use crate::{crypto, AppState};
use axum::{
    extract::{OriginalUri, Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use ml_kem::{EncapsulationKey768, TryKeyInit};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_LEASE_SECONDS: i64 = 7 * 24 * 60 * 60;
const MAX_LEASE_SECONDS: i64 = 30 * 24 * 60 * 60;
const GRACE_SECONDS: i64 = 24 * 60 * 60;
const MAX_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;
const CLAIM_SECONDS: i64 = 5 * 60;
const AUTH_WINDOW_SECONDS: i64 = 5 * 60;
const MAX_PREKEY_BATCH: usize = 100;
const MAX_AVAILABLE_PREKEYS_PER_MAILBOX: i64 = 1_000;
const MAX_PENDING_MAIL_BYTES_PER_MAILBOX: i64 = 50 * 1024 * 1024;
const CLEANUP_BATCH_SIZE: i64 = 500;
const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1184;
const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1088;
const AES_256_GCM_NONCE_BYTES: usize = 12;
const MAX_MAIL_CIPHERTEXT_BYTES: usize = 256 * 1024;
const TOMBSTONE_RETENTION_SECONDS: i64 = 30 * 24 * 60 * 60;
const CLAIM_IDEMPOTENCY_RETENTION_SECONDS: i64 = 30 * 24 * 60 * 60;
const LEASE_CHALLENGE_RETENTION_SECONDS: i64 = 60 * 60;
const PREKEY_RETENTION_SECONDS: i64 = 90 * 24 * 60 * 60;
const AGENT_RATE_WINDOW_SECONDS: i64 = 60;
const MAX_AUTHENTICATED_AGENT_REQUESTS_PER_WINDOW: i64 = 300;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/mailboxes", post(register_mailbox))
        .route("/v1/mailboxes/:agent_id", get(mailbox_status))
        .route("/v1/mailboxes/:agent_id/lease/challenge", post(lease_challenge))
        .route("/v1/mailboxes/:agent_id/lease/renew", post(renew_lease))
        .route("/v1/mailboxes/:agent_id/prekeys", post(publish_prekeys))
        .route("/v1/mailboxes/:agent_id/prekeys/claim", post(claim_prekey))
        .route("/v1/mail", post(submit_mail))
        .route("/v1/mail/inbox", get(mail_inbox))
        .route("/v1/mail/:message_id/ack", post(ack_mail))
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

fn decode_hex(value: &str, field: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    hex::decode(value).map_err(|_| (StatusCode::BAD_REQUEST, format!("{field} must be hexadecimal")))
}

fn push_field(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}

fn signed_action_bytes(domain: &[u8], agent_id: &str, timestamp: i64, nonce: &str, fields: &[u8]) -> Vec<u8> {
    let mut out = domain.to_vec();
    push_field(&mut out, agent_id.as_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    push_field(&mut out, nonce.as_bytes());
    push_field(&mut out, fields);
    out
}

fn enforce_prekey_quota(
    db: &Connection,
    agent_id: &str,
    requested: usize,
) -> Result<(), (StatusCode, String)> {
    let current: i64 = db.query_row(
        "SELECT COUNT(*) FROM mail_prekeys
         WHERE agent_id = ?1 AND state IN ('AVAILABLE','CLAIMED')",
        params![agent_id],
        |row| row.get(0),
    ).map_err(db_error)?;
    if current.saturating_add(requested as i64) > MAX_AVAILABLE_PREKEYS_PER_MAILBOX {
        return Err((
            StatusCode::INSUFFICIENT_STORAGE,
            "mailbox prekey quota reached; consume or expire existing prekeys before publishing more".into(),
        ));
    }
    Ok(())
}

fn enforce_pending_mail_quota(
    db: &Connection,
    recipient_agent_id: &str,
    incoming_bytes: usize,
    now: i64,
) -> Result<(), (StatusCode, String)> {
    let current: i64 = db.query_row(
        "SELECT COALESCE(SUM(length(envelope_json)), 0)
         FROM mail_messages
         WHERE recipient_agent_id = ?1 AND acked_at IS NULL AND expires_at > ?2",
        params![recipient_agent_id, now],
        |row| row.get(0),
    ).map_err(db_error)?;
    if current.saturating_add(incoming_bytes as i64) > MAX_PENDING_MAIL_BYTES_PER_MAILBOX {
        return Err((
            StatusCode::INSUFFICIENT_STORAGE,
            "recipient mailbox storage quota reached".into(),
        ));
    }
    Ok(())
}

fn db_error(error: rusqlite::Error) -> (StatusCode, String) {
    if let rusqlite::Error::SqliteFailure(code, _) = &error {
        if code.code == rusqlite::ErrorCode::DiskFull {
            return (StatusCode::INSUFFICIENT_STORAGE, "relay database storage limit reached".into());
        }
    }
    (StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
}

fn enforce_agent_rate_limit(
    db: &Connection,
    agent_id: &str,
    now: i64,
) -> Result<(), (StatusCode, String)> {
    let window_start = now - now.rem_euclid(AGENT_RATE_WINDOW_SECONDS);
    db.execute(
        "INSERT INTO mail_agent_rate_limits (agent_id, window_start, request_count)
         VALUES (?1, ?2, 1)
         ON CONFLICT(agent_id) DO UPDATE SET
             request_count = CASE
                 WHEN mail_agent_rate_limits.window_start = excluded.window_start
                 THEN mail_agent_rate_limits.request_count + 1
                 ELSE 1
             END,
             window_start = excluded.window_start",
        params![agent_id, window_start],
    ).map_err(db_error)?;

    let count: i64 = db.query_row(
        "SELECT request_count FROM mail_agent_rate_limits WHERE agent_id = ?1",
        params![agent_id],
        |row| row.get(0),
    ).map_err(db_error)?;

    if count > MAX_AUTHENTICATED_AGENT_REQUESTS_PER_WINDOW {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "authenticated agent request rate exceeded; retry after the current minute".into(),
        ));
    }
    Ok(())
}

fn verify_action(
    db: &Connection,
    agent_id: &str,
    timestamp: i64,
    nonce: &str,
    signature_hex: &str,
    domain: &[u8],
    fields: &[u8],
) -> Result<(), (StatusCode, String)> {
    let now = now_unix();
    if timestamp < now - AUTH_WINDOW_SECONDS || timestamp > now + AUTH_WINDOW_SECONDS {
        return Err((StatusCode::UNAUTHORIZED, "request timestamp outside allowed window".into()));
    }
    let nonce_bytes = decode_hex(nonce, "nonce")?;
    if nonce_bytes.len() != 16 {
        return Err((StatusCode::BAD_REQUEST, "nonce must be 16 random bytes encoded as hex".into()));
    }

    let (algorithm, public_hex): (String, String) = db.query_row(
        "SELECT algorithm, public_key FROM identities WHERE agent_id = ?1",
        params![agent_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(db_error)?
      .ok_or((StatusCode::UNAUTHORIZED, "signing identity is not registered".into()))?;

    let public_key = decode_hex(&public_hex, "registered public key")?;
    let signature = decode_hex(signature_hex, "signature")?;
    let provider = crypto::providers().into_iter()
        .find(|provider| provider.info().id == algorithm)
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "registered signature algorithm unavailable".into()))?;
    let message = signed_action_bytes(domain, agent_id, timestamp, nonce, fields);
    provider.verify(&public_key, &message, &signature)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid MAIL action signature".into()))?;

    // Count only cryptographically authenticated requests; unauthenticated
    // callers cannot consume another agent's quota by spoofing its ID.
    enforce_agent_rate_limit(db, agent_id, now)?;

    db.execute(
        "DELETE FROM mail_auth_nonces WHERE expires_at < ?1",
        params![now],
    ).map_err(db_error)?;
    db.execute(
        "INSERT INTO mail_auth_nonces (agent_id, nonce, expires_at) VALUES (?1, ?2, ?3)",
        params![agent_id, nonce.to_lowercase(), now + AUTH_WINDOW_SECONDS * 2],
    ).map_err(|_| (StatusCode::CONFLICT, "request nonce has already been used".into()))?;
    Ok(())
}

#[derive(Deserialize, Clone)]
struct RegisterMailbox {
    agent_id: String,
    lease_seconds: Option<i64>,
    max_ttl_seconds: Option<i64>,
    timestamp: i64,
    nonce: String,
    signature: String,
}

#[derive(Serialize, Debug)]
struct MailboxStatus {
    agent_id: String,
    state: String,
    lease_expires_at: i64,
    grace_until: i64,
    max_ttl_seconds: i64,
    created_at: i64,
    available_prekeys: i64,
}

fn refresh_mailbox_state(db: &Connection, agent_id: &str, now: i64) -> Result<(), (StatusCode, String)> {
    db.execute(
        "UPDATE mailboxes SET state = 'GRACE', updated_at = ?2
         WHERE agent_id = ?1 AND state = 'ACTIVE' AND lease_expires_at <= ?2",
        params![agent_id, now],
    ).map_err(db_error)?;
    db.execute(
        "UPDATE mailboxes SET state = 'SUSPENDED', updated_at = ?2
         WHERE agent_id = ?1 AND state = 'GRACE' AND grace_until <= ?2",
        params![agent_id, now],
    ).map_err(db_error)?;
    Ok(())
}

fn mailbox_status_row(db: &Connection, agent_id: &str) -> Result<MailboxStatus, (StatusCode, String)> {
    let (state, lease_expires_at, grace_until, max_ttl_seconds, created_at): (String, i64, i64, i64, i64) =
        db.query_row(
            "SELECT state, lease_expires_at, grace_until, max_ttl_seconds, created_at
             FROM mailboxes WHERE agent_id = ?1",
            params![agent_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        ).optional().map_err(db_error)?
         .ok_or((StatusCode::NOT_FOUND, "mailbox not found".into()))?;
    let available_prekeys: i64 = db.query_row(
        "SELECT COUNT(*) FROM mail_prekeys WHERE agent_id = ?1 AND state = 'AVAILABLE'",
        params![agent_id], |row| row.get(0),
    ).map_err(db_error)?;
    Ok(MailboxStatus { agent_id: agent_id.into(), state, lease_expires_at, grace_until,
        max_ttl_seconds, created_at, available_prekeys })
}

async fn register_mailbox(
    State(state): State<AppState>,
    Json(input): Json<RegisterMailbox>,
) -> Result<(StatusCode, Json<MailboxStatus>), (StatusCode, String)> {
    let lease = input.lease_seconds.unwrap_or(DEFAULT_LEASE_SECONDS);
    let max_ttl = input.max_ttl_seconds.unwrap_or(MAX_TTL_SECONDS);
    if !(60..=MAX_LEASE_SECONDS).contains(&lease) {
        return Err((StatusCode::BAD_REQUEST, "lease_seconds must be 60..2592000".into()));
    }
    if !(60..=MAX_TTL_SECONDS).contains(&max_ttl) {
        return Err((StatusCode::BAD_REQUEST, "max_ttl_seconds must be 60..604800".into()));
    }
    let mut fields = Vec::new();
    fields.extend_from_slice(&lease.to_be_bytes());
    fields.extend_from_slice(&max_ttl.to_be_bytes());

    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    verify_action(&db, &input.agent_id, input.timestamp, &input.nonce, &input.signature,
        b"ACP-MAILBOX-REGISTER\0v1", &fields)?;
    let now = now_unix();
    db.execute(
        "INSERT INTO mailboxes (agent_id, state, lease_expires_at, grace_until, max_ttl_seconds, created_at, updated_at)
         VALUES (?1, 'ACTIVE', ?2, ?3, ?4, ?5, ?5)",
        params![input.agent_id, now + lease, now + lease + GRACE_SECONDS, max_ttl, now],
    ).map_err(|e| {
        if e.to_string().contains("UNIQUE") {
            (StatusCode::CONFLICT, "mailbox already exists".into())
        } else { (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()) }
    })?;
    Ok((StatusCode::CREATED, Json(mailbox_status_row(&db, &input.agent_id)?)))
}

async fn mailbox_status(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
) -> Result<Json<MailboxStatus>, (StatusCode, String)> {
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    refresh_mailbox_state(&db, &agent_id, now_unix())?;
    Ok(Json(mailbox_status_row(&db, &agent_id)?))
}

#[derive(Deserialize)]
struct LeaseChallengeRequest {
    agent_id: String,
    request_id: String,
    timestamp: i64,
    nonce: String,
    signature: String,
}

#[derive(Serialize)]
struct LeaseChallengeResponse {
    challenge_id: String,
    agent_id: String,
    challenge: String,
    expires_at: i64,
}

async fn lease_challenge(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
    Json(input): Json<LeaseChallengeRequest>,
) -> Result<(StatusCode, Json<LeaseChallengeResponse>), (StatusCode, String)> {
    if input.agent_id != agent_id || input.request_id.trim().is_empty() || input.request_id.len() > 128 {
        return Err((StatusCode::BAD_REQUEST, "agent_id mismatch or invalid request_id".into()));
    }
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    verify_action(&db, &agent_id, input.timestamp, &input.nonce, &input.signature,
        b"ACP-MAIL-LEASE-CHALLENGE\0v1", input.request_id.as_bytes())?;
    refresh_mailbox_state(&db, &agent_id, now_unix())?;
    let status = mailbox_status_row(&db, &agent_id)?;
    if status.state != "ACTIVE" && status.state != "GRACE" {
        return Err((StatusCode::CONFLICT, "mailbox lease cannot be renewed in its current state".into()));
    }
    let mut random = [0u8; 32];
    OsRng.fill_bytes(&mut random);
    let mut id_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut id_bytes);
    let challenge = hex::encode(random);
    let challenge_id = hex::encode(id_bytes);
    let expires_at = now_unix() + AUTH_WINDOW_SECONDS;
    db.execute(
        "INSERT INTO mail_lease_challenges (challenge_id, agent_id, request_id, challenge, expires_at, used)
         VALUES (?1, ?2, ?3, ?4, ?5, 0)",
        params![challenge_id, agent_id, input.request_id, challenge, expires_at],
    ).map_err(|e| (StatusCode::CONFLICT, e.to_string()))?;
    Ok((StatusCode::CREATED, Json(LeaseChallengeResponse { challenge_id, agent_id, challenge, expires_at })))
}

#[derive(Deserialize)]
struct RenewLeaseRequest {
    agent_id: String,
    challenge_id: String,
    request_id: String,
    lease_seconds: Option<i64>,
    timestamp: i64,
    nonce: String,
    signature: String,
}

async fn renew_lease(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
    Json(input): Json<RenewLeaseRequest>,
) -> Result<Json<MailboxStatus>, (StatusCode, String)> {
    if input.agent_id != agent_id || input.request_id.trim().is_empty() || input.request_id.len() > 128 {
        return Err((StatusCode::BAD_REQUEST, "agent_id mismatch or invalid request_id".into()));
    }
    let lease = input.lease_seconds.unwrap_or(DEFAULT_LEASE_SECONDS);
    if !(60..=MAX_LEASE_SECONDS).contains(&lease) {
        return Err((StatusCode::BAD_REQUEST, "lease_seconds must be 60..2592000".into()));
    }
    let db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    let (challenge, stored_request_id, expires_at, used): (String, String, i64, i64) = db.query_row(
        "SELECT challenge, request_id, expires_at, used FROM mail_lease_challenges
         WHERE challenge_id = ?1 AND agent_id = ?2",
        params![input.challenge_id, agent_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).optional().map_err(db_error)?
     .ok_or((StatusCode::UNAUTHORIZED, "unknown lease challenge".into()))?;
    if stored_request_id != input.request_id {
        return Err((StatusCode::UNAUTHORIZED, "lease request ID does not match its challenge".into()));
    }
    if used != 0 || expires_at < now_unix() {
        return Err((StatusCode::UNAUTHORIZED, "lease challenge expired or already used".into()));
    }
    let mut fields = Vec::new();
    push_field(&mut fields, input.challenge_id.as_bytes());
    push_field(&mut fields, challenge.as_bytes());
    push_field(&mut fields, input.request_id.as_bytes());
    fields.extend_from_slice(&lease.to_be_bytes());
    verify_action(&db, &agent_id, input.timestamp, &input.nonce, &input.signature,
        b"ACP-MAIL-LEASE-RENEW\0v1", &fields)?;

    let now = now_unix();
    refresh_mailbox_state(&db, &agent_id, now)?;
    let state_now: String = db.query_row(
        "SELECT state FROM mailboxes WHERE agent_id = ?1", params![agent_id], |row| row.get(0),
    ).optional().map_err(db_error)?
     .ok_or((StatusCode::NOT_FOUND, "mailbox not found".into()))?;
    if state_now != "ACTIVE" && state_now != "GRACE" {
        return Err((StatusCode::CONFLICT, "mailbox lease cannot be renewed in its current state".into()));
    }
    db.execute(
        "UPDATE mail_lease_challenges SET used = 1 WHERE challenge_id = ?1 AND used = 0",
        params![input.challenge_id],
    ).map_err(db_error)?;
    if db.changes() != 1 {
        return Err((StatusCode::CONFLICT, "lease challenge already consumed".into()));
    }
    db.execute(
        "UPDATE mailboxes SET state = 'ACTIVE', lease_expires_at = ?2, grace_until = ?3, updated_at = ?4
         WHERE agent_id = ?1",
        params![agent_id, now + lease, now + lease + GRACE_SECONDS, now],
    ).map_err(db_error)?;
    Ok(Json(mailbox_status_row(&db, &agent_id)?))
}

#[derive(Deserialize, Clone)]
struct PrekeyInput {
    prekey_id: String,
    suite_id: String,
    public_key: String,
    created_at: i64,
    expires_at: Option<i64>,
    signature: String,
}

#[derive(Deserialize)]
struct PublishPrekeysRequest {
    agent_id: String,
    timestamp: i64,
    nonce: String,
    signature: String,
    prekeys: Vec<PrekeyInput>,
}

fn prekey_signed_bytes(agent_id: &str, item: &PrekeyInput) -> Result<Vec<u8>, (StatusCode, String)> {
    let public = decode_hex(&item.public_key, "prekey public_key")?;
    let mut out = b"ACP-MAIL-PREKEY\0v1".to_vec();
    push_field(&mut out, agent_id.as_bytes());
    push_field(&mut out, item.prekey_id.as_bytes());
    push_field(&mut out, item.suite_id.as_bytes());
    push_field(&mut out, &public);
    out.extend_from_slice(&item.created_at.to_be_bytes());
    match item.expires_at {
        Some(value) => { out.push(1); out.extend_from_slice(&value.to_be_bytes()); }
        None => out.push(0),
    }
    Ok(out)
}

async fn publish_prekeys(
    State(state): State<AppState>,
    Path(agent_id): Path<String>,
    Json(input): Json<PublishPrekeysRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, String)> {
    if input.agent_id != agent_id || input.prekeys.is_empty() || input.prekeys.len() > MAX_PREKEY_BATCH {
        return Err((StatusCode::BAD_REQUEST, "agent_id mismatch or prekey batch must contain 1..100 entries".into()));
    }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    let mut batch_bytes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in &input.prekeys {
        if item.prekey_id.is_empty() || item.prekey_id.len() > 128 || !seen.insert(item.prekey_id.clone()) {
            return Err((StatusCode::BAD_REQUEST, "prekey IDs must be unique and 1..128 bytes".into()));
        }
        if item.suite_id != "ml-kem-768-hkdf-sha384-aes256gcm-v1" {
            return Err((StatusCode::BAD_REQUEST, "unsupported MAIL KEM suite".into()));
        }
        let public = decode_hex(&item.public_key, "prekey public_key")?;
        if public.len() != ML_KEM_768_PUBLIC_KEY_BYTES || EncapsulationKey768::new_from_slice(&public).is_err() {
            return Err((StatusCode::BAD_REQUEST, "invalid ML-KEM-768 public key encoding".into()));
        }
        if item.created_at > now_unix() + AUTH_WINDOW_SECONDS
            || item.expires_at.is_some_and(|expiry| expiry <= now_unix() || expiry > now_unix() + 90 * 24 * 60 * 60) {
            return Err((StatusCode::BAD_REQUEST, "invalid prekey creation or expiry time".into()));
        }
        let signed = prekey_signed_bytes(&agent_id, item)?;
        let signature = decode_hex(&item.signature, "prekey signature")?;
        let (algorithm, public_hex): (String, String) = db.query_row(
            "SELECT algorithm, public_key FROM identities WHERE agent_id = ?1",
            params![agent_id], |row| Ok((row.get(0)?, row.get(1)?)),
        ).optional().map_err(db_error)?
         .ok_or((StatusCode::UNAUTHORIZED, "mailbox owner identity not registered".into()))?;
        let identity_public = decode_hex(&public_hex, "registered public key")?;
        let provider = crypto::providers().into_iter()
            .find(|provider| provider.info().id == algorithm)
            .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "signature algorithm unavailable".into()))?;
        provider.verify(&identity_public, &signed, &signature)
            .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid prekey owner signature".into()))?;
        push_field(&mut batch_bytes, &signed);
        push_field(&mut batch_bytes, &signature);
    }
    verify_action(&db, &agent_id, input.timestamp, &input.nonce, &input.signature,
        b"ACP-MAIL-PREKEY-BATCH\0v1", &batch_bytes)?;
    // Refresh time-derived lease state before allowing new prekeys to be published.
    refresh_mailbox_state(&db, &agent_id, now_unix())?;
    let state_now: String = db.query_row(
        "SELECT state FROM mailboxes WHERE agent_id = ?1", params![agent_id], |row| row.get(0),
    ).optional().map_err(db_error)?
     .ok_or((StatusCode::NOT_FOUND, "mailbox not found".into()))?;
    if state_now != "ACTIVE" {
        return Err((StatusCode::CONFLICT, "mailbox must have an ACTIVE lease to publish prekeys".into()));
    }
    enforce_prekey_quota(&db, &agent_id, input.prekeys.len())?;
    let tx = db.transaction().map_err(db_error)?;
    for item in &input.prekeys {
        tx.execute(
            "INSERT INTO mail_prekeys (prekey_id, agent_id, suite_id, public_key, created_at, expires_at, signature, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'AVAILABLE')",
            params![item.prekey_id, agent_id, item.suite_id, item.public_key.to_lowercase(),
                item.created_at, item.expires_at, item.signature.to_lowercase()],
        ).map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                (StatusCode::CONFLICT, "prekey ID already exists".into())
            } else { (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()) }
        })?;
    }
    let available_prekeys: i64 = tx.query_row(
        "SELECT COUNT(*) FROM mail_prekeys WHERE agent_id = ?1 AND state = 'AVAILABLE'",
        params![agent_id], |row| row.get(0)
    ).map_err(db_error)?;
    tx.commit().map_err(db_error)?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({
        "agent_id": agent_id,
        "published": input.prekeys.len(),
        "available_prekeys": available_prekeys
    }))))
}

#[derive(Deserialize)]
struct ClaimPrekeyRequest {
    sender_agent_id: String,
    request_id: String,
    timestamp: i64,
    nonce: String,
    signature: String,
}

#[derive(Serialize, Debug)]
struct PrekeyClaimResponse {
    claim_id: String,
    request_id: String,
    sender_agent_id: String,
    recipient_agent_id: String,
    prekey_id: String,
    suite_id: String,
    public_key: String,
    prekey_signature: String,
    prekey_created_at: i64,
    prekey_expires_at: Option<i64>,
    claimed_at: i64,
    expires_at: i64,
}

fn claim_request_signed_fields(recipient_agent_id: &str, request_id: &str) -> Vec<u8> {
    let mut fields = Vec::new();
    push_field(&mut fields, recipient_agent_id.as_bytes());
    push_field(&mut fields, request_id.as_bytes());
    fields
}

async fn claim_prekey(
    State(state): State<AppState>,
    Path(recipient_agent_id): Path<String>,
    Json(input): Json<ClaimPrekeyRequest>,
) -> Result<(StatusCode, Json<PrekeyClaimResponse>), (StatusCode, String)> {
    if input.request_id.trim().is_empty() || input.request_id.len() > 128 {
        return Err((StatusCode::BAD_REQUEST, "request_id must be 1..128 bytes".into()));
    }
    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    let signed_fields = claim_request_signed_fields(&recipient_agent_id, &input.request_id);
    verify_action(&db, &input.sender_agent_id, input.timestamp, &input.nonce, &input.signature,
        b"ACP-MAIL-PREKEY-CLAIM\0v1", &signed_fields)?;

    if let Some(existing) = db.query_row(
        "SELECT c.claim_id, c.prekey_id, p.suite_id, p.public_key, p.signature, p.created_at, p.expires_at, c.claimed_at, c.expires_at
         FROM mail_claims c JOIN mail_prekeys p ON p.prekey_id = c.prekey_id
         WHERE c.sender_agent_id = ?1 AND c.request_id = ?2 AND p.agent_id = ?3",
        params![input.sender_agent_id, input.request_id, recipient_agent_id],
        |row| Ok(PrekeyClaimResponse {
            claim_id: row.get(0)?, request_id: input.request_id.clone(),
            sender_agent_id: input.sender_agent_id.clone(), recipient_agent_id: recipient_agent_id.clone(),
            prekey_id: row.get(1)?, suite_id: row.get(2)?, public_key: row.get(3)?,
            prekey_signature: row.get(4)?, prekey_created_at: row.get(5)?,
            prekey_expires_at: row.get(6)?, claimed_at: row.get(7)?, expires_at: row.get(8)?,
        }),
    ).optional().map_err(db_error)? {
        return Ok((StatusCode::OK, Json(existing)));
    }

    let now = now_unix();
    cleanup_mail(&mut db, now)?;
    refresh_mailbox_state(&db, &recipient_agent_id, now)?;
    let recipient_state: String = db.query_row(
        "SELECT state FROM mailboxes WHERE agent_id = ?1", params![recipient_agent_id], |row| row.get(0),
    ).optional().map_err(db_error)?
     .ok_or((StatusCode::NOT_FOUND, "recipient mailbox not found".into()))?;
    if recipient_state != "ACTIVE" {
        return Err((StatusCode::CONFLICT, "recipient mailbox is not ACTIVE".into()));
    }

    db.execute(
        "UPDATE mail_prekeys SET state = 'EXPIRED'
         WHERE agent_id = ?1 AND state = 'AVAILABLE' AND expires_at IS NOT NULL AND expires_at <= ?2",
        params![recipient_agent_id, now],
    ).map_err(db_error)?;
    db.execute(
        "UPDATE mail_prekeys SET state = 'EXPIRED'
         WHERE agent_id = ?1 AND state = 'CLAIMED' AND prekey_id IN
           (SELECT prekey_id FROM mail_claims WHERE expires_at <= ?2 AND message_id IS NULL)",
        params![recipient_agent_id, now],
    ).map_err(db_error)?;

    let candidate: Option<(String, String, String, String, i64, Option<i64>)> = db.query_row(
        "SELECT prekey_id, suite_id, public_key, signature, created_at, expires_at FROM mail_prekeys
         WHERE agent_id = ?1 AND state = 'AVAILABLE'
         ORDER BY created_at ASC, prekey_id ASC LIMIT 1",
        params![recipient_agent_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
    ).optional().map_err(db_error)?;
    let (prekey_id, suite_id, public_key, prekey_signature, prekey_created_at, prekey_expires_at) =
        candidate.ok_or((StatusCode::CONFLICT, "NO_PREKEY_AVAILABLE".into()))?;

    let mut random = [0u8; 16];
    OsRng.fill_bytes(&mut random);
    let claim_id = hex::encode(random);
    let expires_at = now + CLAIM_SECONDS;
    let tx = db.transaction().map_err(db_error)?;
    let changed = tx.execute(
        "UPDATE mail_prekeys SET state = 'CLAIMED' WHERE prekey_id = ?1 AND state = 'AVAILABLE'",
        params![prekey_id],
    ).map_err(db_error)?;
    if changed != 1 {
        return Err((StatusCode::CONFLICT, "prekey was claimed concurrently; retry with a new request ID".into()));
    }
    tx.execute(
        "INSERT INTO mail_claims (claim_id, prekey_id, sender_agent_id, request_id, claimed_at, expires_at, message_id)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
        params![claim_id, prekey_id, input.sender_agent_id, input.request_id, now, expires_at],
    ).map_err(db_error)?;
    tx.commit().map_err(db_error)?;

    Ok((StatusCode::CREATED, Json(PrekeyClaimResponse {
        claim_id, request_id: input.request_id, sender_agent_id: input.sender_agent_id,
        recipient_agent_id, prekey_id, suite_id, public_key, prekey_signature,
        prekey_created_at, prekey_expires_at, claimed_at: now, expires_at,
    })))
}


#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct MailEnvelope {
    pub(crate) protocol_version: u32,
    pub(crate) suite_id: String,
    pub(crate) message_id: String,
    pub(crate) sender_agent_id: String,
    pub(crate) recipient_agent_id: String,
    pub(crate) recipient_prekey_id: String,
    pub(crate) prekey_claim_id: String,
    pub(crate) created_at: i64,
    pub(crate) requested_ttl_seconds: i64,
    pub(crate) kem_ciphertext: String,
    pub(crate) aead_nonce: String,
    pub(crate) ciphertext: String,
    pub(crate) signature: String,
}


#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailInboxQuery {
    limit: Option<u32>,
    before_accepted_at: Option<i64>,
    before_message_id_hex: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
struct MailInboxCursor {
    accepted_at: i64,
    message_id: String,
}

#[derive(Serialize, Debug)]
struct MailInboxItem {
    envelope: MailEnvelope,
    accepted_at: i64,
    expires_at: i64,
}

#[derive(Serialize, Debug)]
struct MailInboxPage {
    messages: Vec<MailInboxItem>,
    next_cursor: Option<MailInboxCursor>,
}

fn required_header<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<&'a str, (StatusCode, String)> {
    headers.get(name)
        .ok_or((StatusCode::UNAUTHORIZED, format!("missing {name} header")))?
        .to_str()
        .map_err(|_| (StatusCode::BAD_REQUEST, format!("invalid {name} header")))
}

fn inbox_request_target(
    limit: u32,
    before_accepted_at: Option<i64>,
    before_message_id_hex: Option<&str>,
) -> String {
    let mut target = format!("/v1/mail/inbox?limit={limit}");
    if let (Some(accepted_at), Some(message_id_hex)) =
        (before_accepted_at, before_message_id_hex)
    {
        target.push_str(&format!(
            "&before_accepted_at={accepted_at}&before_message_id_hex={message_id_hex}"
        ));
    }
    target
}

fn inbox_request_fields(
    limit: u32,
    before_accepted_at: Option<i64>,
    before_message_id_hex: Option<&str>,
) -> Vec<u8> {
    let target = inbox_request_target(limit, before_accepted_at, before_message_id_hex);
    let body_hash = Sha256::digest(b"");
    let mut fields = Vec::new();
    push_field(&mut fields, b"GET");
    push_field(&mut fields, target.as_bytes());
    push_field(&mut fields, &body_hash);
    fields
}

async fn mail_inbox(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(query): Query<MailInboxQuery>,
) -> Result<Json<MailInboxPage>, (StatusCode, String)> {
    let agent_id = required_header(&headers, "x-acp-agent-id")?;
    let timestamp = required_header(&headers, "x-acp-timestamp")?
        .parse::<i64>()
        .map_err(|_| (StatusCode::BAD_REQUEST, "x-acp-timestamp must be Unix seconds".into()))?;
    let nonce = required_header(&headers, "x-acp-nonce")?;
    let signature = required_header(&headers, "x-acp-signature")?;

    if agent_id.trim().is_empty() || agent_id.len() > 256 {
        return Err((StatusCode::BAD_REQUEST, "invalid x-acp-agent-id".into()));
    }
    let limit = query.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) {
        return Err((StatusCode::BAD_REQUEST, "limit must be 1..100".into()));
    }
    if query.before_accepted_at.is_some() != query.before_message_id_hex.is_some() {
        return Err((StatusCode::BAD_REQUEST, "both cursor fields must be supplied together".into()));
    }
    let before_message_id = match query.before_message_id_hex.as_deref() {
        Some(value) => {
            let bytes = decode_hex(value, "before_message_id_hex")?;
            let decoded = String::from_utf8(bytes)
                .map_err(|_| (StatusCode::BAD_REQUEST, "cursor message ID must be UTF-8".into()))?;
            if decoded.is_empty() || decoded.len() > 128 {
                return Err((StatusCode::BAD_REQUEST, "cursor message ID must be 1..128 bytes".into()));
            }
            Some(decoded)
        }
        None => None,
    };
    if query.before_accepted_at.is_some_and(|value| value < 0) {
        return Err((StatusCode::BAD_REQUEST, "cursor timestamp must be non-negative".into()));
    }

    // Authenticate the exact request target. Query extractors otherwise discard
    // unknown parameters and normalise ordering, which could make unsigned
    // request-target changes invisible to the signature check.
    let expected_target = inbox_request_target(
        limit,
        query.before_accepted_at,
        query.before_message_id_hex.as_deref(),
    );
    let actual_target = uri.path_and_query().map(|value| value.as_str()).unwrap_or(uri.path());
    if actual_target != expected_target {
        return Err((StatusCode::BAD_REQUEST, "inbox request target is not canonical".into()));
    }

    let fields = inbox_request_fields(
        limit,
        query.before_accepted_at,
        query.before_message_id_hex.as_deref(),
    );
    let mut db = state.db.lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    verify_action(
        &db,
        agent_id,
        timestamp,
        nonce,
        signature,
        b"ACP-MAIL-HTTP-REQUEST\0v1",
        &fields,
    )?;

    let now = now_unix();
    cleanup_mail(&mut db, now)?;
    refresh_mailbox_state(&db, agent_id, now)?;
    let mailbox_state: Option<String> = db.query_row(
        "SELECT state FROM mailboxes WHERE agent_id = ?1",
        params![agent_id],
        |row| row.get(0),
    ).optional().map_err(db_error)?;
    let mailbox_state = mailbox_state
        .ok_or((StatusCode::NOT_FOUND, "recipient mailbox not found".into()))?;
    if mailbox_state != "ACTIVE" && mailbox_state != "GRACE" {
        return Err((StatusCode::CONFLICT, "mailbox is not permitted to retrieve mail".into()));
    }

    let mut statement = db.prepare(
        "SELECT envelope_json, accepted_at, expires_at, message_id
         FROM mail_messages
         WHERE recipient_agent_id = ?1
           AND acked_at IS NULL
           AND expires_at > ?2
           AND (?3 IS NULL OR accepted_at > ?3 OR (accepted_at = ?3 AND message_id > ?4))
         ORDER BY accepted_at ASC, message_id ASC
         LIMIT ?5"
    ).map_err(db_error)?;
    let rows = statement.query_map(
        params![
            agent_id,
            now,
            query.before_accepted_at,
            before_message_id,
            i64::from(limit) + 1
        ],
        |row| Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, String>(3)?,
        )),
    ).map_err(db_error)?;

    let mut messages = Vec::new();
    for row in rows {
        let (envelope_json, accepted_at, expires_at, _message_id) =
            row.map_err(db_error)?;
        let envelope: MailEnvelope = serde_json::from_str(&envelope_json)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("stored MAIL envelope is invalid: {e}")))?;
        messages.push(MailInboxItem { envelope, accepted_at, expires_at });
    }

    let has_more = messages.len() > limit as usize;
    if has_more {
        messages.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        messages.last().map(|item| MailInboxCursor {
            accepted_at: item.accepted_at,
            message_id: item.envelope.message_id.clone(),
        })
    } else {
        None
    };
    Ok(Json(MailInboxPage { messages, next_cursor }))
}

#[derive(Serialize, Debug)]
struct MailReceipt {
    message_id: String,
    sender_agent_id: String,
    recipient_agent_id: String,
    accepted_at: i64,
    expires_at: i64,
}

pub(crate) fn envelope_signed_bytes(
    envelope: &MailEnvelope,
) -> Result<Vec<u8>, (StatusCode, String)> {
    if envelope.protocol_version != 1 {
        return Err((StatusCode::BAD_REQUEST, "unsupported MAIL protocol_version".into()));
    }
    let kem_ciphertext = decode_hex(&envelope.kem_ciphertext, "kem_ciphertext")?;
    let nonce = decode_hex(&envelope.aead_nonce, "aead_nonce")?;
    let ciphertext = decode_hex(&envelope.ciphertext, "ciphertext")?;
    if kem_ciphertext.len() != ML_KEM_768_CIPHERTEXT_BYTES {
        return Err((StatusCode::BAD_REQUEST, "kem_ciphertext must be exactly 1088 bytes".into()));
    }
    if nonce.len() != AES_256_GCM_NONCE_BYTES {
        return Err((StatusCode::BAD_REQUEST, "aead_nonce must be exactly 12 bytes".into()));
    }
    if ciphertext.len() < 16 || ciphertext.len() > MAX_MAIL_CIPHERTEXT_BYTES {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "ciphertext must be 16..262144 bytes".into()));
    }
    let mut out = b"ACP-MAIL-ENVELOPE\0v1".to_vec();
    out.extend_from_slice(&envelope.protocol_version.to_be_bytes());
    push_field(&mut out, envelope.suite_id.as_bytes());
    push_field(&mut out, envelope.message_id.as_bytes());
    push_field(&mut out, envelope.sender_agent_id.as_bytes());
    push_field(&mut out, envelope.recipient_agent_id.as_bytes());
    push_field(&mut out, envelope.recipient_prekey_id.as_bytes());
    push_field(&mut out, envelope.prekey_claim_id.as_bytes());
    out.extend_from_slice(&envelope.created_at.to_be_bytes());
    out.extend_from_slice(&envelope.requested_ttl_seconds.to_be_bytes());
    push_field(&mut out, &kem_ciphertext);
    push_field(&mut out, &nonce);
    push_field(&mut out, &ciphertext);
    Ok(out)
}

fn envelope_hash(signed_bytes: &[u8], signature: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"ACP-MAIL-ENVELOPE-HASH\0v1");
    hash.update(signed_bytes);
    hash.update((signature.len() as u64).to_be_bytes());
    hash.update(signature);
    hex::encode(hash.finalize())
}

fn effective_mail_ttl(
    requested_ttl_seconds: i64,
    recipient_max_ttl_seconds: i64,
    lease_remaining_seconds: i64,
) -> Result<i64, (StatusCode, String)> {
    let effective = requested_ttl_seconds
        .min(recipient_max_ttl_seconds)
        .min(MAX_TTL_SECONDS)
        .min(lease_remaining_seconds);
    if effective <= 0 {
        return Err((StatusCode::CONFLICT, "recipient mailbox has no remaining lease".into()));
    }
    Ok(effective)
}

async fn submit_mail(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    Json(input): Json<MailEnvelope>,
) -> Result<(StatusCode, Json<MailReceipt>), (StatusCode, String)> {
    // MAIL submission has a single canonical request target. Reject query
    // strings and alternate targets rather than silently accepting unsigned
    // request metadata.
    let actual_target = uri.path_and_query().map(|value| value.as_str()).unwrap_or(uri.path());
    if actual_target != "/v1/mail" {
        return Err((StatusCode::BAD_REQUEST, "MAIL submission request target is not canonical".into()));
    }

    const SUITE_ID: &str = "ml-kem-768-hkdf-sha384-aes256gcm-v1";
    if input.protocol_version != 1
        || input.suite_id != SUITE_ID
        || !valid_path_message_id(&input.message_id)
        || input.sender_agent_id.trim().is_empty()
        || input.sender_agent_id.len() > 256
        || input.recipient_agent_id.trim().is_empty()
        || input.recipient_agent_id.len() > 256
        || input.recipient_prekey_id.trim().is_empty()
        || input.recipient_prekey_id.len() > 128
        || input.prekey_claim_id.trim().is_empty()
        || input.prekey_claim_id.len() > 128
    {
        return Err((StatusCode::BAD_REQUEST, "invalid MAIL envelope metadata or suite".into()));
    }
    if !(60..=MAX_TTL_SECONDS).contains(&input.requested_ttl_seconds) {
        return Err((StatusCode::BAD_REQUEST, "requested_ttl_seconds must be 60..604800".into()));
    }
    let signed = envelope_signed_bytes(&input)?;
    let signature = decode_hex(&input.signature, "signature")?;
    let signature_hash = envelope_hash(&signed, &signature);

    let mut db = state.db.lock().map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    cleanup_mail(&mut db, now_unix())?;
    let (algorithm, public_hex): (String, String) = db.query_row(
        "SELECT algorithm, public_key FROM identities WHERE agent_id = ?1",
        params![input.sender_agent_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(db_error)?
      .ok_or((StatusCode::UNAUTHORIZED, "sender identity is not registered".into()))?;
    let public_key = decode_hex(&public_hex, "registered sender public key")?;
    let provider = crypto::providers().into_iter()
        .find(|provider| provider.info().id == algorithm)
        .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "sender signature algorithm unavailable".into()))?;
    provider.verify(&public_key, &signed, &signature)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid MAIL envelope signature".into()))?;

    // Check idempotency before claim expiry: a lost HTTP response must not make an
    // already accepted, byte-identical envelope impossible to retry.
    let existing: Option<(String, String, i64, i64)> = db.query_row(
        "SELECT sender_agent_id, envelope_hash, accepted_at, expires_at
         FROM mail_messages WHERE message_id = ?1",
        params![input.message_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).optional().map_err(db_error)?;
    if let Some((sender_id, existing_hash, accepted_at, expires_at)) = existing {
        if sender_id == input.sender_agent_id && existing_hash == signature_hash {
            return Ok((StatusCode::OK, Json(MailReceipt {
                message_id: input.message_id,
                sender_agent_id: input.sender_agent_id,
                recipient_agent_id: input.recipient_agent_id,
                accepted_at,
                expires_at,
            })));
        }
        return Err((StatusCode::CONFLICT, "MESSAGE_ID_CONFLICT".into()));
    }
    let tombstone: Option<(String, String, i64, i64)> = db.query_row(
        "SELECT sender_agent_id, envelope_hash, accepted_at, expires_at
         FROM mail_message_tombstones WHERE message_id = ?1",
        params![input.message_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    ).optional().map_err(db_error)?;
    if let Some((sender_id, existing_hash, accepted_at, expires_at)) = tombstone {
        if sender_id == input.sender_agent_id && existing_hash == signature_hash {
            return Ok((StatusCode::OK, Json(MailReceipt {
                message_id: input.message_id,
                sender_agent_id: input.sender_agent_id,
                recipient_agent_id: input.recipient_agent_id,
                accepted_at,
                expires_at,
            })));
        }
        return Err((StatusCode::CONFLICT, "MESSAGE_ID_CONFLICT".into()));
    }

    let now = now_unix();
    if input.created_at < now - AUTH_WINDOW_SECONDS || input.created_at > now + AUTH_WINDOW_SECONDS {
        return Err((StatusCode::UNAUTHORIZED, "envelope created_at outside allowed window".into()));
    }
    let (mailbox_state, lease_expires_at, recipient_max_ttl): (String, i64, i64) = db.query_row(
        "SELECT state, lease_expires_at, max_ttl_seconds FROM mailboxes WHERE agent_id = ?1",
        params![input.recipient_agent_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional().map_err(db_error)?
     .ok_or((StatusCode::NOT_FOUND, "recipient mailbox not found".into()))?;
    if mailbox_state != "ACTIVE" {
        return Err((StatusCode::CONFLICT, "recipient mailbox is not ACTIVE".into()));
    }
    let lease_remaining = lease_expires_at - now;
    if lease_remaining <= 0 {
        refresh_mailbox_state(&db, &input.recipient_agent_id, now)?;
        return Err((StatusCode::CONFLICT, "recipient mailbox lease has expired".into()));
    }

    let claim: Option<(String, String, i64, Option<String>, String, String, String)> = db.query_row(
        "SELECT c.sender_agent_id, c.prekey_id, c.expires_at, c.message_id,
                p.agent_id, p.state, p.suite_id
         FROM mail_claims c JOIN mail_prekeys p ON p.prekey_id = c.prekey_id
         WHERE c.claim_id = ?1",
        params![input.prekey_claim_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?)),
    ).optional().map_err(db_error)?;
    let (claim_sender, claim_prekey, claim_expires, claim_message, prekey_owner, prekey_state, prekey_suite) =
        claim.ok_or((StatusCode::CONFLICT, "INVALID_PREKEY_CLAIM".into()))?;
    if claim_sender != input.sender_agent_id
        || claim_prekey != input.recipient_prekey_id
        || prekey_owner != input.recipient_agent_id
        || prekey_suite != input.suite_id
    {
        return Err((StatusCode::UNAUTHORIZED, "PREKEY_CLAIM_BINDING_MISMATCH".into()));
    }
    if claim_message.is_some() || claim_expires <= now || prekey_state != "CLAIMED" {
        return Err((StatusCode::CONFLICT, "PREKEY_CLAIM_UNAVAILABLE".into()));
    }

    let effective_ttl = effective_mail_ttl(
        input.requested_ttl_seconds,
        recipient_max_ttl,
        lease_remaining,
    )?;
    let accepted_at = now;
    let expires_at = accepted_at + effective_ttl;
    let envelope_json = serde_json::to_string(&input)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    enforce_pending_mail_quota(
        &db,
        &input.recipient_agent_id,
        envelope_json.len(),
        now,
    )?;

    let tx = db.transaction().map_err(db_error)?;
    let bound = tx.execute(
        "UPDATE mail_claims SET message_id = ?2
         WHERE claim_id = ?1 AND sender_agent_id = ?3 AND message_id IS NULL AND expires_at > ?4",
        params![input.prekey_claim_id, input.message_id, input.sender_agent_id, now],
    ).map_err(db_error)?;
    if bound != 1 {
        return Err((StatusCode::CONFLICT, "PREKEY_CLAIM_UNAVAILABLE".into()));
    }
    let consumed = tx.execute(
        "UPDATE mail_prekeys SET state = 'CONSUMED'
         WHERE prekey_id = ?1 AND agent_id = ?2 AND state = 'CLAIMED'",
        params![input.recipient_prekey_id, input.recipient_agent_id],
    ).map_err(db_error)?;
    if consumed != 1 {
        return Err((StatusCode::CONFLICT, "PREKEY_CLAIM_UNAVAILABLE".into()));
    }
    tx.execute(
        "INSERT INTO mail_messages
         (message_id, sender_agent_id, recipient_agent_id, prekey_id, claim_id,
          envelope_json, envelope_hash, accepted_at, expires_at, acked_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
        params![input.message_id, input.sender_agent_id, input.recipient_agent_id,
            input.recipient_prekey_id, input.prekey_claim_id, envelope_json,
            signature_hash, accepted_at, expires_at],
    ).map_err(|e| {
        if e.to_string().contains("UNIQUE") {
            (StatusCode::CONFLICT, "MESSAGE_ID_CONFLICT".into())
        } else { (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()) }
    })?;
    tx.commit().map_err(db_error)?;

    Ok((StatusCode::CREATED, Json(MailReceipt {
        message_id: input.message_id,
        sender_agent_id: input.sender_agent_id,
        recipient_agent_id: input.recipient_agent_id,
        accepted_at,
        expires_at,
    })))
}

fn ack_request_fields(message_id: &str) -> Vec<u8> {
    let target = format!("/v1/mail/{message_id}/ack");
    let body_hash = Sha256::digest(b"");
    let mut fields = Vec::new();
    push_field(&mut fields, b"POST");
    push_field(&mut fields, target.as_bytes());
    push_field(&mut fields, &body_hash);
    fields
}

fn valid_path_message_id(message_id: &str) -> bool {
    !message_id.is_empty()
        && message_id.len() <= 128
        && message_id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
        })
}

#[derive(Serialize)]
struct MailAckReceipt {
    message_id: String,
    recipient_agent_id: String,
    acked_at: i64,
}

async fn ack_mail(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    Path(message_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<MailAckReceipt>, (StatusCode, String)> {
    if !valid_path_message_id(&message_id) {
        return Err((StatusCode::BAD_REQUEST, "message_id must use URL-unreserved ASCII characters and be 1..128 bytes".into()));
    }
    let agent_id = required_header(&headers, "x-acp-agent-id")?;
    let timestamp = required_header(&headers, "x-acp-timestamp")?
        .parse::<i64>()
        .map_err(|_| (StatusCode::BAD_REQUEST, "x-acp-timestamp must be Unix seconds".into()))?;
    let nonce = required_header(&headers, "x-acp-nonce")?;
    let signature = required_header(&headers, "x-acp-signature")?;
    if agent_id.trim().is_empty() || agent_id.len() > 256 {
        return Err((StatusCode::BAD_REQUEST, "invalid x-acp-agent-id".into()));
    }

    // The signed ACK target is exact: reject query strings and alternate
    // encodings of the path that Axum might otherwise normalise during routing.
    let expected_target = format!("/v1/mail/{message_id}/ack");
    let actual_target = uri.path_and_query().map(|value| value.as_str()).unwrap_or(uri.path());
    if actual_target != expected_target {
        return Err((StatusCode::BAD_REQUEST, "ACK request target is not canonical".into()));
    }

    let fields = ack_request_fields(&message_id);
    let mut db = state.db.lock()
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "database lock poisoned".into()))?;
    verify_action(
        &db, agent_id, timestamp, nonce, signature,
        b"ACP-MAIL-HTTP-REQUEST\0v1", &fields,
    )?;

    let now = now_unix();
    cleanup_mail(&mut db, now)?;
    let live: Option<(String, Option<i64>)> = db.query_row(
        "SELECT recipient_agent_id, acked_at FROM mail_messages WHERE message_id = ?1",
        params![message_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional().map_err(db_error)?;

    if let Some((recipient_id, existing_ack)) = live {
        if recipient_id != agent_id {
            return Err((StatusCode::NOT_FOUND, "message not found".into()));
        }
        let acked_at = match existing_ack {
            Some(value) => value,
            None => {
                db.execute(
                    "UPDATE mail_messages SET acked_at = ?2
                     WHERE message_id = ?1 AND recipient_agent_id = ?3 AND acked_at IS NULL",
                    params![message_id, now, agent_id],
                ).map_err(db_error)?;
                cleanup_mail(&mut db, now)?;
                now
            }
        };
        return Ok(Json(MailAckReceipt {
            message_id, recipient_agent_id: agent_id.into(), acked_at,
        }));
    }

    let tombstone: Option<(String, Option<i64>, String)> = db.query_row(
        "SELECT recipient_agent_id, acked_at, reason
         FROM mail_message_tombstones WHERE message_id = ?1",
        params![message_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ).optional().map_err(db_error)?;
    let (recipient_id, acked_at, reason) =
        tombstone.ok_or((StatusCode::NOT_FOUND, "message not found".into()))?;
    if recipient_id != agent_id {
        return Err((StatusCode::NOT_FOUND, "message not found".into()));
    }
    if reason != "ACKED" {
        return Err((StatusCode::GONE, "MESSAGE_EXPIRED".into()));
    }
    let acked_at = acked_at.ok_or((
        StatusCode::INTERNAL_SERVER_ERROR, "ACK tombstone is missing acked_at".into(),
    ))?;
    Ok(Json(MailAckReceipt {
        message_id, recipient_agent_id: agent_id.into(), acked_at,
    }))
}

fn cleanup_mail(db: &mut Connection, now: i64) -> Result<usize, (StatusCode, String)> {
    let mut rows_processed = 0usize;
    let tx = db.transaction().map_err(db_error)?;
    let batch = CLEANUP_BATCH_SIZE;

    // Each statement handles at most one batch. Repeated requests and the
    // maintenance loop drain larger backlogs without long write transactions.
    tx.execute(
        "DELETE FROM mail_auth_nonces
         WHERE rowid IN (
             SELECT rowid FROM mail_auth_nonces WHERE expires_at <= ?1 LIMIT ?2
         )",
        params![now, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    tx.execute(
        "DELETE FROM mail_lease_challenges
         WHERE rowid IN (
             SELECT rowid FROM mail_lease_challenges
             WHERE expires_at <= ?1 LIMIT ?2
         )",
        params![now - LEASE_CHALLENGE_RETENTION_SECONDS, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    // Expire claimed prekeys only when their unbound claim has expired.
    tx.execute(
        "UPDATE mail_prekeys SET state = 'EXPIRED'
         WHERE rowid IN (
             SELECT p.rowid FROM mail_prekeys p
             WHERE p.state = 'CLAIMED' AND EXISTS (
                 SELECT 1 FROM mail_claims c
                 WHERE c.prekey_id = p.prekey_id
                   AND c.message_id IS NULL AND c.expires_at <= ?1
             ) LIMIT ?2
         )",
        params![now, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    tx.execute(
        "UPDATE mail_prekeys SET state = 'EXPIRED'
         WHERE rowid IN (
             SELECT rowid FROM mail_prekeys
             WHERE state = 'AVAILABLE' AND expires_at IS NOT NULL AND expires_at <= ?1
             LIMIT ?2
         )",
        params![now, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    // A message protects its claim and prekey until the message is removed.
    tx.execute(
        "DELETE FROM mail_claims
         WHERE rowid IN (
             SELECT c.rowid FROM mail_claims c
             WHERE c.expires_at <= ?1
               AND NOT EXISTS (
                   SELECT 1 FROM mail_messages m WHERE m.claim_id = c.claim_id
               ) LIMIT ?2
         )",
        params![now - CLAIM_IDEMPOTENCY_RETENTION_SECONDS, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    tx.execute(
        "DELETE FROM mail_prekeys
         WHERE rowid IN (
             SELECT p.rowid FROM mail_prekeys p
             WHERE p.state IN ('CONSUMED','EXPIRED','REVOKED')
               AND p.created_at <= ?1
               AND NOT EXISTS (
                   SELECT 1 FROM mail_claims c WHERE c.prekey_id = p.prekey_id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM mail_messages m WHERE m.prekey_id = p.prekey_id
               ) LIMIT ?2
         )",
        params![now - PREKEY_RETENTION_SECONDS, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    tx.execute(
        "DELETE FROM mail_agent_rate_limits
         WHERE rowid IN (
             SELECT rowid FROM mail_agent_rate_limits
             WHERE window_start < ?1 LIMIT ?2
         )",
        params![now - AGENT_RATE_WINDOW_SECONDS, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    // Insert tombstones in bounded batches, then delete only messages for
    // which a tombstone exists. This is restart-safe if cleanup is interrupted.
    tx.execute(
        "INSERT OR IGNORE INTO mail_message_tombstones
         (message_id, sender_agent_id, recipient_agent_id, envelope_hash,
          accepted_at, expires_at, acked_at, retained_until, reason)
         SELECT message_id, sender_agent_id, recipient_agent_id, envelope_hash,
                accepted_at, expires_at, acked_at, ?2,
                CASE WHEN acked_at IS NOT NULL THEN 'ACKED' ELSE 'EXPIRED' END
         FROM mail_messages
         WHERE acked_at IS NOT NULL OR expires_at <= ?1
         LIMIT ?3",
        params![now, now + TOMBSTONE_RETENTION_SECONDS, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    tx.execute(
        "DELETE FROM mail_messages
         WHERE rowid IN (
             SELECT m.rowid FROM mail_messages m
             WHERE (m.acked_at IS NOT NULL OR m.expires_at <= ?1)
               AND EXISTS (
                   SELECT 1 FROM mail_message_tombstones t
                   WHERE t.message_id = m.message_id
               ) LIMIT ?2
         )",
        params![now, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    tx.execute(
        "DELETE FROM mail_message_tombstones
         WHERE rowid IN (
             SELECT rowid FROM mail_message_tombstones
             WHERE retained_until <= ?1 LIMIT ?2
         )",
        params![now, batch],
    ).map_err(db_error)?;
    rows_processed += tx.changes() as usize;

    tx.commit().map_err(db_error)?;
    Ok(rows_processed)
}

/// Run the bounded retention sweep once when the relay opens its database.
pub(crate) fn cleanup_on_startup(db: &mut Connection) -> Result<(), String> {
    cleanup_maintenance(db).map(|_| ())
}

pub(crate) fn cleanup_maintenance(db: &mut Connection) -> Result<usize, String> {
    cleanup_mail(db, now_unix()).map_err(|(status, message)| format!("{status}: {message}"))
}

pub fn schema_sql() -> &'static str {
    "CREATE TABLE IF NOT EXISTS mailboxes (
         agent_id TEXT PRIMARY KEY REFERENCES identities(agent_id),
         state TEXT NOT NULL CHECK(state IN ('ACTIVE','GRACE','SUSPENDED','REVOKED','RECLAIMED')),
         lease_expires_at INTEGER NOT NULL,
         grace_until INTEGER NOT NULL,
         max_ttl_seconds INTEGER NOT NULL,
         created_at INTEGER NOT NULL,
         updated_at INTEGER NOT NULL
     );
     CREATE TABLE IF NOT EXISTS mail_auth_nonces (
         agent_id TEXT NOT NULL REFERENCES identities(agent_id),
         nonce TEXT NOT NULL,
         expires_at INTEGER NOT NULL,
         PRIMARY KEY(agent_id, nonce)
     );
     CREATE TABLE IF NOT EXISTS mail_agent_rate_limits (
         agent_id TEXT PRIMARY KEY REFERENCES identities(agent_id),
         window_start INTEGER NOT NULL,
         request_count INTEGER NOT NULL
     );
     CREATE TABLE IF NOT EXISTS mail_lease_challenges (
         challenge_id TEXT PRIMARY KEY,
         agent_id TEXT NOT NULL REFERENCES mailboxes(agent_id),
         request_id TEXT NOT NULL,
         challenge TEXT NOT NULL,
         expires_at INTEGER NOT NULL,
         used INTEGER NOT NULL DEFAULT 0,
         UNIQUE(agent_id, request_id)
     );
     CREATE TABLE IF NOT EXISTS mail_prekeys (
         prekey_id TEXT PRIMARY KEY,
         agent_id TEXT NOT NULL REFERENCES mailboxes(agent_id),
         suite_id TEXT NOT NULL,
         public_key TEXT NOT NULL,
         created_at INTEGER NOT NULL,
         expires_at INTEGER,
         signature TEXT NOT NULL,
         state TEXT NOT NULL CHECK(state IN ('AVAILABLE','CLAIMED','CONSUMED','EXPIRED','REVOKED'))
     );
     CREATE INDEX IF NOT EXISTS idx_mail_prekeys_available
         ON mail_prekeys(agent_id, state, created_at);
     CREATE TABLE IF NOT EXISTS mail_claims (
         claim_id TEXT PRIMARY KEY,
         prekey_id TEXT NOT NULL UNIQUE REFERENCES mail_prekeys(prekey_id),
         sender_agent_id TEXT NOT NULL REFERENCES identities(agent_id),
         request_id TEXT NOT NULL,
         claimed_at INTEGER NOT NULL,
         expires_at INTEGER NOT NULL,
         message_id TEXT UNIQUE,
         UNIQUE(sender_agent_id, request_id)
     );
     CREATE TABLE IF NOT EXISTS mail_messages (
         message_id TEXT PRIMARY KEY,
         sender_agent_id TEXT NOT NULL REFERENCES identities(agent_id),
         recipient_agent_id TEXT NOT NULL REFERENCES mailboxes(agent_id),
         prekey_id TEXT NOT NULL REFERENCES mail_prekeys(prekey_id),
         claim_id TEXT NOT NULL UNIQUE REFERENCES mail_claims(claim_id),
         envelope_json TEXT NOT NULL,
         envelope_hash TEXT NOT NULL,
         accepted_at INTEGER NOT NULL,
         expires_at INTEGER NOT NULL,
         acked_at INTEGER
     );
     CREATE INDEX IF NOT EXISTS idx_mail_messages_inbox
         ON mail_messages(recipient_agent_id, acked_at, expires_at, accepted_at);
     CREATE INDEX IF NOT EXISTS idx_mail_messages_expiry
         ON mail_messages(expires_at, message_id);
     CREATE INDEX IF NOT EXISTS idx_mail_messages_acked
         ON mail_messages(acked_at, message_id);
     CREATE INDEX IF NOT EXISTS idx_mail_auth_nonces_expiry ON mail_auth_nonces(expires_at);
     CREATE INDEX IF NOT EXISTS idx_mail_lease_challenges_expiry ON mail_lease_challenges(expires_at);
     CREATE INDEX IF NOT EXISTS idx_mail_claims_expiry ON mail_claims(expires_at);
     CREATE INDEX IF NOT EXISTS idx_mail_prekeys_terminal_retention ON mail_prekeys(state, created_at);
     CREATE TABLE IF NOT EXISTS mail_message_tombstones (
         message_id TEXT PRIMARY KEY,
         sender_agent_id TEXT NOT NULL REFERENCES identities(agent_id),
         recipient_agent_id TEXT NOT NULL REFERENCES mailboxes(agent_id),
         envelope_hash TEXT NOT NULL,
         accepted_at INTEGER NOT NULL,
         expires_at INTEGER NOT NULL,
         acked_at INTEGER,
         retained_until INTEGER NOT NULL,
         reason TEXT NOT NULL CHECK(reason IN ('ACKED','EXPIRED'))
     );
     CREATE INDEX IF NOT EXISTS idx_mail_tombstones_retention
         ON mail_message_tombstones(retained_until);"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_register_input(
        agent_id: &str,
        secret_key: &[u8],
        nonce: &str,
        timestamp: i64,
    ) -> RegisterMailbox {
        let lease = DEFAULT_LEASE_SECONDS;
        let max_ttl = MAX_TTL_SECONDS;
        let mut fields = Vec::new();
        fields.extend_from_slice(&lease.to_be_bytes());
        fields.extend_from_slice(&max_ttl.to_be_bytes());
        let message = signed_action_bytes(
            b"ACP-MAILBOX-REGISTER\0v1", agent_id, timestamp, nonce, &fields,
        );
        let provider = crypto::Ed25519Provider;
        let signature = crypto::SignatureProvider::sign(&provider, secret_key, &message).unwrap();
        RegisterMailbox {
            agent_id: agent_id.into(),
            lease_seconds: Some(lease),
            max_ttl_seconds: Some(max_ttl),
            timestamp,
            nonce: nonce.into(),
            signature: hex::encode(signature),
        }
    }

    fn test_registered_identity(db: &Connection) -> (String, Vec<u8>) {
        let provider = crypto::Ed25519Provider;
        let keypair = crypto::SignatureProvider::generate(&provider).unwrap();
        let agent_id = crypto::agent_id("ed25519", &keypair.public_key);
        db.execute(
            "INSERT INTO identities (agent_id, algorithm, public_key, created_at)
             VALUES (?1, 'ed25519', ?2, ?3)",
            params![agent_id, hex::encode(&keypair.public_key), now_unix()],
        ).unwrap();
        (agent_id, keypair.secret_key.to_vec())
    }

    #[tokio::test]
    async fn signed_mailbox_registration_succeeds_and_nonce_replay_is_rejected() {
        let db = test_mail_db();
        let (agent_id, secret_key) = test_registered_identity(&db);
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };
        let timestamp = now_unix();
        let nonce = "00112233445566778899aabbccddeeff";
        let input = signed_register_input(&agent_id, &secret_key, nonce, timestamp);

        let (status, response) = register_mailbox(
            State(state.clone()), Json(input.clone()),
        ).await.unwrap();
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(response.0.agent_id, agent_id);
        assert_eq!(response.0.state, "ACTIVE");
        assert_eq!(response.0.available_prekeys, 0);

        let replay = register_mailbox(State(state), Json(input)).await.unwrap_err();
        assert_eq!(replay.0, StatusCode::CONFLICT);
        assert!(replay.1.contains("nonce"));
    }

    #[tokio::test]
    async fn mailbox_registration_rejects_tampered_signature() {
        let db = test_mail_db();
        let (agent_id, secret_key) = test_registered_identity(&db);
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };
        let mut input = signed_register_input(
            &agent_id, &secret_key, "102132435465768798a9babbdcddedef", now_unix(),
        );
        input.signature = hex::encode([0u8; 64]);

        let result = register_mailbox(State(state), Json(input)).await.unwrap_err();
        assert_eq!(result.0, StatusCode::UNAUTHORIZED);
    }

    fn sign_test_action(
        agent_id: &str,
        secret_key: &[u8],
        domain: &[u8],
        timestamp: i64,
        nonce: &str,
        fields: &[u8],
    ) -> String {
        let message = signed_action_bytes(domain, agent_id, timestamp, nonce, fields);
        let provider = crypto::Ed25519Provider;
        hex::encode(crypto::SignatureProvider::sign(&provider, secret_key, &message).unwrap())
    }

    #[tokio::test]
    async fn signed_lease_challenge_and_renewal_succeed_once() {
        let db = test_mail_db();
        let (agent_id, secret_key) = test_registered_identity(&db);
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };

        let register = signed_register_input(
            &agent_id, &secret_key, "11112222333344445555666677778888", now_unix(),
        );
        let _ = register_mailbox(State(state.clone()), Json(register)).await.unwrap();

        let request_id = "lease-renewal-test";
        let challenge_nonce = "21112222333344445555666677778888";
        let challenge_timestamp = now_unix();
        let challenge_signature = sign_test_action(
            &agent_id, &secret_key, b"ACP-MAIL-LEASE-CHALLENGE\0v1",
            challenge_timestamp, challenge_nonce, request_id.as_bytes(),
        );
        let challenge_result = lease_challenge(
            State(state.clone()),
            Path(agent_id.clone()),
            Json(LeaseChallengeRequest {
                agent_id: agent_id.clone(),
                request_id: request_id.into(),
                timestamp: challenge_timestamp,
                nonce: challenge_nonce.into(),
                signature: challenge_signature,
            }),
        ).await.unwrap();
        assert_eq!(challenge_result.0, StatusCode::CREATED);
        let challenge = challenge_result.1;

        let lease_seconds: i64 = 14 * 24 * 60 * 60;
        let mut fields = Vec::new();
        push_field(&mut fields, challenge.challenge_id.as_bytes());
        push_field(&mut fields, challenge.challenge.as_bytes());
        push_field(&mut fields, request_id.as_bytes());
        fields.extend_from_slice(&lease_seconds.to_be_bytes());
        let renew_nonce = "31112222333344445555666677778888";
        let renew_timestamp = now_unix();
        let renew_signature = sign_test_action(
            &agent_id, &secret_key, b"ACP-MAIL-LEASE-RENEW\0v1",
            renew_timestamp, renew_nonce, &fields,
        );
        let renewed = renew_lease(
            State(state.clone()),
            Path(agent_id.clone()),
            Json(RenewLeaseRequest {
                agent_id: agent_id.clone(),
                challenge_id: challenge.challenge_id.clone(),
                request_id: request_id.into(),
                lease_seconds: Some(lease_seconds),
                timestamp: renew_timestamp,
                nonce: renew_nonce.into(),
                signature: renew_signature,
            }),
        ).await.unwrap();
        assert_eq!(renewed.0.state, "ACTIVE");
        assert!(renewed.0.lease_expires_at >= now_unix() + lease_seconds - 1);

        let replay_nonce = "41112222333344445555666677778888";
        let replay_timestamp = now_unix();
        let replay_signature = sign_test_action(
            &agent_id, &secret_key, b"ACP-MAIL-LEASE-RENEW\0v1",
            replay_timestamp, replay_nonce, &fields,
        );
        let replay = renew_lease(
            State(state),
            Path(agent_id.clone()),
            Json(RenewLeaseRequest {
                agent_id,
                challenge_id: challenge.challenge_id.clone(),
                request_id: request_id.into(),
                lease_seconds: Some(lease_seconds),
                timestamp: replay_timestamp,
                nonce: replay_nonce.into(),
                signature: replay_signature,
            }),
        ).await.unwrap_err();
        assert_eq!(replay.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn lease_renewal_rejects_request_id_not_bound_to_challenge() {
        let db = test_mail_db();
        let (agent_id, secret_key) = test_registered_identity(&db);
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };
        let register = signed_register_input(
            &agent_id, &secret_key, "a1112233445566778899aabbccddeeff", now_unix(),
        );
        let _ = register_mailbox(State(state.clone()), Json(register)).await.unwrap();

        let original_request_id = "original-renewal-request";
        let challenge_nonce = "a2112233445566778899aabbccddeeff";
        let challenge_timestamp = now_unix();
        let challenge_signature = sign_test_action(
            &agent_id, &secret_key, b"ACP-MAIL-LEASE-CHALLENGE\0v1",
            challenge_timestamp, challenge_nonce, original_request_id.as_bytes(),
        );
        let challenge = lease_challenge(
            State(state.clone()), Path(agent_id.clone()),
            Json(LeaseChallengeRequest {
                agent_id: agent_id.clone(), request_id: original_request_id.into(),
                timestamp: challenge_timestamp, nonce: challenge_nonce.into(),
                signature: challenge_signature,
            }),
        ).await.unwrap().1;

        let lease_seconds = DEFAULT_LEASE_SECONDS;
        let mut fields = Vec::new();
        push_field(&mut fields, challenge.challenge_id.as_bytes());
        push_field(&mut fields, challenge.challenge.as_bytes());
        push_field(&mut fields, b"substituted-renewal-request");
        fields.extend_from_slice(&lease_seconds.to_be_bytes());
        let renew_nonce = "a3112233445566778899aabbccddeeff";
        let renew_timestamp = now_unix();
        let renew_signature = sign_test_action(
            &agent_id, &secret_key, b"ACP-MAIL-LEASE-RENEW\0v1",
            renew_timestamp, renew_nonce, &fields,
        );
        let rejected = renew_lease(
            State(state), Path(agent_id),
            Json(RenewLeaseRequest {
                agent_id: challenge.agent_id.clone(),
                challenge_id: challenge.challenge_id.clone(),
                request_id: "substituted-renewal-request".into(),
                lease_seconds: Some(lease_seconds), timestamp: renew_timestamp,
                nonce: renew_nonce.into(), signature: renew_signature,
            }),
        ).await.unwrap_err();
        assert_eq!(rejected.0, StatusCode::UNAUTHORIZED);
        assert!(rejected.1.contains("does not match"));
    }

    #[test]
    fn mailbox_lease_state_transitions_from_active_to_grace_to_suspended() {
        let db = test_mail_db();
        let (agent_id, secret_key) = test_registered_identity(&db);
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };
        let register = signed_register_input(
            &agent_id, &secret_key, "b1112233445566778899aabbccddeeff", now_unix(),
        );
        // Registration starts ACTIVE.
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let created = register_mailbox(State(state.clone()), Json(register)).await.unwrap();
            assert_eq!(created.1.state, "ACTIVE");
            {
                let db = state.db.lock().unwrap();
                let now = now_unix();
                db.execute(
                    "UPDATE mailboxes SET lease_expires_at=?2, grace_until=?3 WHERE agent_id=?1",
                    params![agent_id, now - 1, now + 60],
                ).unwrap();
            }
            let grace = mailbox_status(State(state.clone()), Path(agent_id.clone())).await.unwrap();
            assert_eq!(grace.0.state, "GRACE");
            {
                let db = state.db.lock().unwrap();
                db.execute(
                    "UPDATE mailboxes SET grace_until=?2 WHERE agent_id=?1",
                    params![agent_id, now_unix() - 1],
                ).unwrap();
            }
            let suspended = mailbox_status(State(state.clone()), Path(agent_id.clone())).await.unwrap();
            assert_eq!(suspended.0.state, "SUSPENDED");
        });
    }

    #[tokio::test]
    async fn prekey_publication_is_rejected_after_lease_expiry_without_prior_status_poll() {
        use ml_kem::{kem::Kem, KeyExport, MlKem768};

        let db = test_mail_db();
        let (agent_id, secret_key) = test_registered_identity(&db);
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };
        let register = signed_register_input(
            &agent_id, &secret_key, "c1112233445566778899aabbccddeeff", now_unix(),
        );
        let _ = register_mailbox(State(state.clone()), Json(register)).await.unwrap();

        let now = now_unix();
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "UPDATE mailboxes SET lease_expires_at=?2, grace_until=?3 WHERE agent_id=?1",
                params![agent_id, now - 1, now + 600],
            ).unwrap();
        }

        let (_decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let mut prekey = PrekeyInput {
            prekey_id: "expired-mailbox-prekey".into(),
            suite_id: "ml-kem-768-hkdf-sha384-aes256gcm-v1".into(),
            public_key: hex::encode(encapsulation_key.to_bytes().as_slice()),
            created_at: now,
            expires_at: None,
            signature: String::new(),
        };
        let prekey_bytes = prekey_signed_bytes(&agent_id, &prekey).unwrap();
        prekey.signature = hex::encode(
            crypto::SignatureProvider::sign(
                &crypto::Ed25519Provider, &secret_key, &prekey_bytes,
            ).unwrap(),
        );
        let mut batch_bytes = Vec::new();
        push_field(&mut batch_bytes, &prekey_bytes);
        push_field(&mut batch_bytes, &hex::decode(&prekey.signature).unwrap());
        let nonce = "c2112233445566778899aabbccddeeff";
        let timestamp = now_unix();
        let signature = sign_test_action(
            &agent_id, &secret_key, b"ACP-MAIL-PREKEY-BATCH\0v1",
            timestamp, nonce, &batch_bytes,
        );
        let rejected = publish_prekeys(
            State(state.clone()), Path(agent_id.clone()),
            Json(PublishPrekeysRequest {
                agent_id: agent_id.clone(), timestamp, nonce: nonce.into(),
                signature, prekeys: vec![prekey],
            }),
        ).await.unwrap_err();
        assert_eq!(rejected.0, StatusCode::CONFLICT);
        assert!(rejected.1.contains("ACTIVE"));

        let db = state.db.lock().unwrap();
        let mailbox_state: String = db.query_row(
            "SELECT state FROM mailboxes WHERE agent_id=?1",
            params![agent_id], |row| row.get(0),
        ).unwrap();
        assert_eq!(mailbox_state, "GRACE");
        let count: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_prekeys WHERE agent_id=?1",
            params![agent_id], |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn signed_prekey_publication_and_claim_are_idempotent_and_burn_on_expiry() {
        use ml_kem::{kem::Kem, KeyExport, MlKem768};

        let db = test_mail_db();
        let (recipient_id, recipient_secret) = test_registered_identity(&db);
        let (sender_id, sender_secret) = test_registered_identity(&db);
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };

        let register = signed_register_input(
            &recipient_id, &recipient_secret,
            "51112222333344445555666677778888", now_unix(),
        );
        let (register_status, _) =
            register_mailbox(State(state.clone()), Json(register)).await.unwrap();
        assert_eq!(register_status, StatusCode::CREATED);

        let (_decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let mut prekey = PrekeyInput {
            prekey_id: "prekey-publication-test-1".into(),
            suite_id: "ml-kem-768-hkdf-sha384-aes256gcm-v1".into(),
            public_key: hex::encode(encapsulation_key.to_bytes().as_slice()),
            created_at: now_unix(),
            expires_at: None,
            signature: String::new(),
        };
        let prekey_bytes = prekey_signed_bytes(&recipient_id, &prekey).unwrap();
        prekey.signature = hex::encode(
            crypto::SignatureProvider::sign(
                &crypto::Ed25519Provider, &recipient_secret, &prekey_bytes,
            ).unwrap(),
        );

        let mut batch_bytes = Vec::new();
        push_field(&mut batch_bytes, &prekey_bytes);
        push_field(&mut batch_bytes, &hex::decode(&prekey.signature).unwrap());
        let publish_nonce = "61112222333344445555666677778888";
        let publish_timestamp = now_unix();
        let publish_signature = sign_test_action(
            &recipient_id, &recipient_secret, b"ACP-MAIL-PREKEY-BATCH\0v1",
            publish_timestamp, publish_nonce, &batch_bytes,
        );
        let (publish_status, publish_response) = publish_prekeys(
            State(state.clone()),
            Path(recipient_id.clone()),
            Json(PublishPrekeysRequest {
                agent_id: recipient_id.clone(),
                timestamp: publish_timestamp,
                nonce: publish_nonce.into(),
                signature: publish_signature,
                prekeys: vec![prekey.clone()],
            }),
        ).await.unwrap();
        assert_eq!(publish_status, StatusCode::CREATED);
        assert_eq!(publish_response.0["published"], 1);
        assert_eq!(publish_response.0["available_prekeys"], 1);

        let claim_request_id = "sender-claim-request-1";
        let claim_nonce = "71112222333344445555666677778888";
        let claim_timestamp = now_unix();
        let claim_signature = sign_test_action(
            &sender_id, &sender_secret, b"ACP-MAIL-PREKEY-CLAIM\0v1",
            claim_timestamp, claim_nonce,
            &claim_request_signed_fields(&recipient_id, claim_request_id),
        );
        let tampered_request = claim_prekey(
            State(state.clone()),
            Path(recipient_id.clone()),
            Json(ClaimPrekeyRequest {
                sender_agent_id: sender_id.clone(),
                request_id: "altered-request-id".into(),
                timestamp: claim_timestamp,
                nonce: claim_nonce.into(),
                signature: claim_signature.clone(),
            }),
        ).await.unwrap_err();
        assert_eq!(tampered_request.0, StatusCode::UNAUTHORIZED);

        // The recipient path is part of the signed claim context. A valid
        // sender signature for one mailbox cannot be replayed against another.
        let substituted_recipient = claim_prekey(
            State(state.clone()),
            Path("different-recipient-mailbox".into()),
            Json(ClaimPrekeyRequest {
                sender_agent_id: sender_id.clone(),
                request_id: claim_request_id.into(),
                timestamp: claim_timestamp,
                nonce: claim_nonce.into(),
                signature: claim_signature.clone(),
            }),
        ).await.unwrap_err();
        assert_eq!(substituted_recipient.0, StatusCode::UNAUTHORIZED);

        let (claim_status, claim_response) = claim_prekey(
            State(state.clone()),
            Path(recipient_id.clone()),
            Json(ClaimPrekeyRequest {
                sender_agent_id: sender_id.clone(),
                request_id: claim_request_id.into(),
                timestamp: claim_timestamp,
                nonce: claim_nonce.into(),
                signature: claim_signature,
            }),
        ).await.unwrap();
        assert_eq!(claim_status, StatusCode::CREATED);
        assert_eq!(claim_response.0.prekey_id, prekey.prekey_id);
        let original_claim_id = claim_response.0.claim_id.clone();

        // A retry uses a fresh request-auth nonce but the same claim request ID.
        let retry_nonce = "81112222333344445555666677778888";
        let retry_timestamp = now_unix();
        let retry_signature = sign_test_action(
            &sender_id, &sender_secret, b"ACP-MAIL-PREKEY-CLAIM\0v1",
            retry_timestamp, retry_nonce,
            &claim_request_signed_fields(&recipient_id, claim_request_id),
        );
        let (retry_status, retry_response) = claim_prekey(
            State(state.clone()),
            Path(recipient_id.clone()),
            Json(ClaimPrekeyRequest {
                sender_agent_id: sender_id.clone(),
                request_id: claim_request_id.into(),
                timestamp: retry_timestamp,
                nonce: retry_nonce.into(),
                signature: retry_signature,
            }),
        ).await.unwrap();
        assert_eq!(retry_status, StatusCode::OK);
        assert_eq!(retry_response.0.claim_id, original_claim_id);

        // Expired claims permanently burn their one-time prekey.
        {
            let db = state.db.lock().unwrap();
            db.execute(
                "UPDATE mail_claims SET expires_at = ?1 WHERE claim_id = ?2",
                params![now_unix() - 1, original_claim_id],
            ).unwrap();
        }
        let next_nonce = "91112222333344445555666677778888";
        let next_timestamp = now_unix();
        let next_signature = sign_test_action(
            &sender_id, &sender_secret, b"ACP-MAIL-PREKEY-CLAIM\0v1",
            next_timestamp, next_nonce,
            &claim_request_signed_fields(&recipient_id, "sender-claim-request-2"),
        );
        let no_prekey = claim_prekey(
            State(state.clone()),
            Path(recipient_id.clone()),
            Json(ClaimPrekeyRequest {
                sender_agent_id: sender_id,
                request_id: "sender-claim-request-2".into(),
                timestamp: next_timestamp,
                nonce: next_nonce.into(),
                signature: next_signature,
            }),
        ).await.unwrap_err();
        assert_eq!(no_prekey.0, StatusCode::CONFLICT);
        assert!(no_prekey.1.contains("NO_PREKEY_AVAILABLE"));
        let db = state.db.lock().unwrap();
        let prekey_state: String = db.query_row(
            "SELECT state FROM mail_prekeys WHERE prekey_id = ?1",
            params![prekey.prekey_id],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(prekey_state, "EXPIRED");
    }

    #[tokio::test]
    async fn concurrent_senders_cannot_claim_the_same_prekey() {
        use ml_kem::{kem::Kem, KeyExport, MlKem768};

        let db = test_mail_db();
        let (recipient_id, recipient_secret) = test_registered_identity(&db);
        let (sender_a_id, sender_a_secret) = test_registered_identity(&db);
        let (sender_b_id, sender_b_secret) = test_registered_identity(&db);
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };

        let register = signed_register_input(
            &recipient_id, &recipient_secret,
            "00112233445566778899aabbccddeeff", now_unix(),
        );
        let _ = register_mailbox(State(state.clone()), Json(register)).await.unwrap();

        let (_decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
        let mut prekey = PrekeyInput {
            prekey_id: "concurrent-claim-prekey".into(),
            suite_id: "ml-kem-768-hkdf-sha384-aes256gcm-v1".into(),
            public_key: hex::encode(encapsulation_key.to_bytes().as_slice()),
            created_at: now_unix(),
            expires_at: None,
            signature: String::new(),
        };
        let prekey_bytes = prekey_signed_bytes(&recipient_id, &prekey).unwrap();
        prekey.signature = hex::encode(
            crypto::SignatureProvider::sign(
                &crypto::Ed25519Provider, &recipient_secret, &prekey_bytes,
            ).unwrap(),
        );
        let mut batch_bytes = Vec::new();
        push_field(&mut batch_bytes, &prekey_bytes);
        push_field(&mut batch_bytes, &hex::decode(&prekey.signature).unwrap());
        let publish_nonce = "102132435465768798a9babbdcddedef";
        let publish_timestamp = now_unix();
        let publish_signature = sign_test_action(
            &recipient_id, &recipient_secret, b"ACP-MAIL-PREKEY-BATCH\0v1",
            publish_timestamp, publish_nonce, &batch_bytes,
        );
        let _ = publish_prekeys(
            State(state.clone()),
            Path(recipient_id.clone()),
            Json(PublishPrekeysRequest {
                agent_id: recipient_id.clone(),
                timestamp: publish_timestamp,
                nonce: publish_nonce.into(),
                signature: publish_signature,
                prekeys: vec![prekey],
            }),
        ).await.unwrap();

        let request_a = ClaimPrekeyRequest {
            sender_agent_id: sender_a_id.clone(),
            request_id: "concurrent-sender-a".into(),
            timestamp: now_unix(),
            nonce: "11112222333344445555666677778888".into(),
            signature: String::new(),
        };
        let request_b = ClaimPrekeyRequest {
            sender_agent_id: sender_b_id.clone(),
            request_id: "concurrent-sender-b".into(),
            timestamp: now_unix(),
            nonce: "21112222333344445555666677778888".into(),
            signature: String::new(),
        };
        let mut request_a = request_a;
        request_a.signature = sign_test_action(
            &sender_a_id, &sender_a_secret, b"ACP-MAIL-PREKEY-CLAIM\0v1",
            request_a.timestamp, &request_a.nonce,
            &claim_request_signed_fields(&recipient_id, &request_a.request_id),
        );
        let mut request_b = request_b;
        request_b.signature = sign_test_action(
            &sender_b_id, &sender_b_secret, b"ACP-MAIL-PREKEY-CLAIM\0v1",
            request_b.timestamp, &request_b.nonce,
            &claim_request_signed_fields(&recipient_id, &request_b.request_id),
        );

        let (result_a, result_b) = tokio::join!(
            claim_prekey(
                State(state.clone()), Path(recipient_id.clone()), Json(request_a),
            ),
            claim_prekey(
                State(state.clone()), Path(recipient_id.clone()), Json(request_b),
            ),
        );
        let successes = usize::from(result_a.is_ok()) + usize::from(result_b.is_ok());
        assert_eq!(successes, 1, "exactly one sender must claim the sole prekey");
        let failure = if let Err(error) = result_a { error } else { result_b.unwrap_err() };
        assert_eq!(failure.0, StatusCode::CONFLICT);
        assert!(failure.1.contains("NO_PREKEY_AVAILABLE"));

        let db = state.db.lock().unwrap();
        let claimed_count: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_prekeys WHERE prekey_id = 'concurrent-claim-prekey' AND state = 'CLAIMED'",
            [], |row| row.get(0),
        ).unwrap();
        let claim_count: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_claims WHERE prekey_id = 'concurrent-claim-prekey'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(claimed_count, 1);
        assert_eq!(claim_count, 1);
    }

    #[test]
    fn effective_mail_ttl_obeys_all_policy_caps() {
        assert_eq!(effective_mail_ttl(500, 300, 400).unwrap(), 300);
        assert_eq!(effective_mail_ttl(500, 700, 250).unwrap(), 250);
        assert_eq!(effective_mail_ttl(900_000, 900_000, 900_000).unwrap(), MAX_TTL_SECONDS);
        assert_eq!(effective_mail_ttl(60, 60, 0).unwrap_err().0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn prekey_batch_publication_is_atomic_on_duplicate_existing_id() {
        use ml_kem::{kem::Kem, KeyExport, MlKem768};

        let db = test_mail_db();
        let (recipient_id, recipient_secret) = test_registered_identity(&db);
        let now = now_unix();
        db.execute(
            "INSERT INTO mailboxes
             (agent_id, state, lease_expires_at, grace_until, max_ttl_seconds, created_at, updated_at)
             VALUES (?1, 'ACTIVE', ?2, ?3, 604800, ?4, ?4)",
            params![recipient_id, now + 3600, now + 3600 + GRACE_SECONDS, now],
        ).unwrap();

        let make_prekey = |prekey_id: &str| {
            let (_decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
            let mut item = PrekeyInput {
                prekey_id: prekey_id.into(),
                suite_id: "ml-kem-768-hkdf-sha384-aes256gcm-v1".into(),
                public_key: hex::encode(encapsulation_key.to_bytes().as_slice()),
                created_at: now,
                expires_at: None,
                signature: String::new(),
            };
            let signed = prekey_signed_bytes(&recipient_id, &item).unwrap();
            item.signature = hex::encode(
                crypto::SignatureProvider::sign(
                    &crypto::Ed25519Provider, &recipient_secret, &signed,
                ).unwrap(),
            );
            item
        };

        let first = make_prekey("atomic-new-prekey");
        let duplicate = make_prekey("atomic-existing-prekey");
        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id, agent_id, suite_id, public_key, created_at, expires_at, signature, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'AVAILABLE')",
            params![duplicate.prekey_id, recipient_id, duplicate.suite_id,
                duplicate.public_key, duplicate.created_at, duplicate.expires_at, duplicate.signature],
        ).unwrap();

        let mut batch_bytes = Vec::new();
        for item in [&first, &duplicate] {
            let signed = prekey_signed_bytes(&recipient_id, item).unwrap();
            push_field(&mut batch_bytes, &signed);
            push_field(&mut batch_bytes, &hex::decode(&item.signature).unwrap());
        }
        let nonce = "a1112233445566778899aabbccddeeff";
        let timestamp = now_unix();
        let action_signature = sign_test_action(
            &recipient_id, &recipient_secret, b"ACP-MAIL-PREKEY-BATCH\0v1",
            timestamp, nonce, &batch_bytes,
        );
        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };
        let result = publish_prekeys(
            State(state.clone()),
            Path(recipient_id.clone()),
            Json(PublishPrekeysRequest {
                agent_id: recipient_id.clone(),
                timestamp,
                nonce: nonce.into(),
                signature: action_signature,
                prekeys: vec![first.clone(), duplicate.clone()],
            }),
        ).await.unwrap_err();

        assert_eq!(result.0, StatusCode::CONFLICT);
        let db = state.db.lock().unwrap();
        let new_count: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_prekeys WHERE prekey_id = ?1",
            params![first.prekey_id], |row| row.get(0),
        ).unwrap();
        let existing_count: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_prekeys WHERE prekey_id = ?1",
            params![duplicate.prekey_id], |row| row.get(0),
        ).unwrap();
        assert_eq!(new_count, 0, "the earlier valid item must roll back with the batch");
        assert_eq!(existing_count, 1, "the pre-existing item must remain unchanged");
    }

    #[test]
    fn independent_sqlite_connections_cannot_claim_the_same_prekey() {
        use std::sync::{Arc, Barrier};
        use std::thread;
        use std::time::Duration;

        let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!(
            "acp-independent-claim-{}-{unique}.sqlite3", std::process::id()
        ));
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE identities (
                 agent_id TEXT PRIMARY KEY, algorithm TEXT NOT NULL,
                 public_key TEXT NOT NULL, created_at INTEGER NOT NULL
             );"
        ).unwrap();
        db.execute_batch(schema_sql()).unwrap();
        db.execute(
            "INSERT INTO identities VALUES ('recipient', 'ed25519', '00', 1)", [],
        ).unwrap();
        db.execute(
            "INSERT INTO identities VALUES ('sender-a', 'ed25519', '00', 1)", [],
        ).unwrap();
        db.execute(
            "INSERT INTO identities VALUES ('sender-b', 'ed25519', '00', 1)", [],
        ).unwrap();
        db.execute(
            "INSERT INTO mailboxes
             (agent_id,state,lease_expires_at,grace_until,max_ttl_seconds,created_at,updated_at)
             VALUES ('recipient','ACTIVE',9999999999,9999999999,604800,1,1)", [],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id,agent_id,suite_id,public_key,created_at,signature,state)
             VALUES ('one-prekey','recipient','suite','00',1,'00','AVAILABLE')", [],
        ).unwrap();
        drop(db);

        let barrier = Arc::new(Barrier::new(2));
        let mut workers = Vec::new();
        for (sender, claim_id, request_id) in [
            ("sender-a", "claim-a", "request-a"),
            ("sender-b", "claim-b", "request-b"),
        ] {
            let path = path.clone();
            let barrier = barrier.clone();
            workers.push(thread::spawn(move || {
                let mut connection = Connection::open(path).unwrap();
                connection.busy_timeout(Duration::from_secs(5)).unwrap();
                connection.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
                barrier.wait();
                let tx = connection.transaction_with_behavior(
                    rusqlite::TransactionBehavior::Immediate,
                ).unwrap();
                let changed = tx.execute(
                    "UPDATE mail_prekeys SET state='CLAIMED'
                     WHERE prekey_id='one-prekey' AND state='AVAILABLE'",
                    [],
                ).unwrap();
                if changed == 1 {
                    tx.execute(
                        "INSERT INTO mail_claims
                         (claim_id,prekey_id,sender_agent_id,request_id,claimed_at,expires_at,message_id)
                         VALUES (?1,'one-prekey',?2,?3,10,310,NULL)",
                        params![claim_id, sender, request_id],
                    ).unwrap();
                }
                tx.commit().unwrap();
                changed == 1
            }));
        }
        let successes = workers.into_iter()
            .map(|worker| worker.join().unwrap())
            .filter(|success| *success)
            .count();
        assert_eq!(successes, 1, "separate connections must serialize the one-time claim");
        let db = Connection::open(&path).unwrap();
        let claims: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_claims WHERE prekey_id='one-prekey'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(claims, 1);
        drop(db);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn acknowledged_mail_tombstone_survives_database_reopen() {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!(
            "acp-mail-restart-{}-{unique}.sqlite3", std::process::id()
        ));
        let mut db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE identities (
                 agent_id TEXT PRIMARY KEY, algorithm TEXT NOT NULL,
                 public_key TEXT NOT NULL, created_at INTEGER NOT NULL
             );"
        ).unwrap();
        db.execute_batch(schema_sql()).unwrap();
        db.execute("INSERT INTO identities VALUES ('sender','ed25519','00',1)", []).unwrap();
        db.execute("INSERT INTO identities VALUES ('recipient','ed25519','00',1)", []).unwrap();
        let now = now_unix();
        db.execute(
            "INSERT INTO mailboxes
             (agent_id,state,lease_expires_at,grace_until,max_ttl_seconds,created_at,updated_at)
             VALUES ('recipient','ACTIVE',?1,?2,604800,?3,?3)",
            params![now + 3600, now + 3600 + GRACE_SECONDS, now],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id,agent_id,suite_id,public_key,created_at,signature,state)
             VALUES ('restart-prekey','recipient','suite','00',?1,'00','CONSUMED')",
            params![now],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_claims
             (claim_id,prekey_id,sender_agent_id,request_id,claimed_at,expires_at,message_id)
             VALUES ('restart-claim','restart-prekey','sender','restart-request',?1,?2,'restart-message')",
            params![now, now + CLAIM_SECONDS],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_messages
             (message_id,sender_agent_id,recipient_agent_id,prekey_id,claim_id,
              envelope_json,envelope_hash,accepted_at,expires_at,acked_at)
             VALUES ('restart-message','sender','recipient','restart-prekey','restart-claim',
              '{}','restart-hash',?1,?2,?3)",
            params![now - 10, now + 3600, now],
        ).unwrap();
        cleanup_mail(&mut db, now).unwrap();
        drop(db);

        let reopened = Connection::open(&path).unwrap();
        let live: i64 = reopened.query_row(
            "SELECT COUNT(*) FROM mail_messages WHERE message_id='restart-message'",
            [], |row| row.get(0),
        ).unwrap();
        let tombstone: (String, Option<i64>) = reopened.query_row(
            "SELECT reason,acked_at FROM mail_message_tombstones WHERE message_id='restart-message'",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        let claim_count: i64 = reopened.query_row(
            "SELECT COUNT(*) FROM mail_claims WHERE claim_id='restart-claim'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(live, 0);
        assert_eq!(tombstone.0, "ACKED");
        assert_eq!(tombstone.1, Some(now));
        assert_eq!(claim_count, 1);
        drop(reopened);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn authenticated_agent_rate_limit_rejects_request_301_in_same_minute() {
        let db = test_mail_db();
        let (agent_id, secret_key) = test_registered_identity(&db);
        let domain = b"ACP-MAIL-RATE-LIMIT-TEST\0v1";
        let fields = b"authenticated request";
        let timestamp = now_unix();

        for index in 0..MAX_AUTHENTICATED_AGENT_REQUESTS_PER_WINDOW {
            let nonce = format!("{:032x}", index + 1);
            let signature = sign_test_action(
                &agent_id, &secret_key, domain, timestamp, &nonce, fields,
            );
            verify_action(
                &db, &agent_id, timestamp, &nonce, &signature, domain, fields,
            ).unwrap();
        }

        let nonce = format!("{:032x}", MAX_AUTHENTICATED_AGENT_REQUESTS_PER_WINDOW + 1);
        let signature = sign_test_action(
            &agent_id, &secret_key, domain, timestamp, &nonce, fields,
        );
        let limited = verify_action(
            &db, &agent_id, timestamp, &nonce, &signature, domain, fields,
        ).unwrap_err();
        assert_eq!(limited.0, StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn action_authentication_rejects_tampered_context_and_stale_timestamp() {
        let db = test_mail_db();
        let (agent_id, secret_key) = test_registered_identity(&db);
        let domain = b"ACP-MAIL-SECURITY-TEST\0v1";
        let fields = b"bound-request-fields";
        let timestamp = now_unix();
        let nonce = "d0112233445566778899aabbccddeeff";
        let signature = sign_test_action(
            &agent_id, &secret_key, domain, timestamp, nonce, fields,
        );

        let wrong_domain = verify_action(
            &db, &agent_id, timestamp, nonce, &signature,
            b"ACP-MAIL-OTHER\0v1", fields,
        ).unwrap_err();
        assert_eq!(wrong_domain.0, StatusCode::UNAUTHORIZED);

        let wrong_fields = verify_action(
            &db, &agent_id, timestamp, nonce, &signature, domain, b"altered-fields",
        ).unwrap_err();
        assert_eq!(wrong_fields.0, StatusCode::UNAUTHORIZED);

        let wrong_timestamp = verify_action(
            &db, &agent_id, timestamp + 1, nonce, &signature, domain, fields,
        ).unwrap_err();
        assert_eq!(wrong_timestamp.0, StatusCode::UNAUTHORIZED);

        let stale_timestamp = timestamp - AUTH_WINDOW_SECONDS - 1;
        let stale_nonce = "d1112233445566778899aabbccddeeff";
        let stale_signature = sign_test_action(
            &agent_id, &secret_key, domain, stale_timestamp, stale_nonce, fields,
        );
        let stale = verify_action(
            &db, &agent_id, stale_timestamp, stale_nonce, &stale_signature, domain, fields,
        ).unwrap_err();
        assert_eq!(stale.0, StatusCode::UNAUTHORIZED);

        // Malformed nonce encodings and malformed signature hex are rejected
        // before a nonce can be consumed.
        let malformed_nonce = verify_action(
            &db, &agent_id, timestamp, "abcd", &signature, domain, fields,
        ).unwrap_err();
        assert_eq!(malformed_nonce.0, StatusCode::BAD_REQUEST);

        let malformed_signature = verify_action(
            &db, &agent_id, timestamp, nonce, "not-hex", domain, fields,
        ).unwrap_err();
        assert_eq!(malformed_signature.0, StatusCode::BAD_REQUEST);

        // Failed authentication attempts must not consume a nonce.
        verify_action(
            &db, &agent_id, timestamp, nonce, &signature, domain, fields,
        ).unwrap();
    }

    #[test]
    fn action_signing_encoding_is_domain_separated() {
        let a = signed_action_bytes(b"ACP-MAIL-TEST\0v1", "agent", 1, "00", b"payload");
        let b = signed_action_bytes(b"ACP-MAIL-OTHER\0v1", "agent", 1, "00", b"payload");
        let c = signed_action_bytes(b"ACP-MAIL-TEST\0v1", "agent", 2, "00", b"payload");
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn prekey_signature_encoding_binds_all_fields() {
        let a = PrekeyInput { prekey_id: "p1".into(), suite_id: "suite".into(),
            public_key: "00".into(), created_at: 1, expires_at: None, signature: String::new() };
        let mut b = a.clone();
        b.expires_at = Some(2);
        assert_ne!(prekey_signed_bytes("agent", &a).unwrap(), prekey_signed_bytes("agent", &b).unwrap());
    }

    #[test]
    fn retention_cleanup_prunes_expired_state_without_breaking_live_delivery() {
        let db = test_mail_db();
        db.execute("INSERT INTO identities VALUES ('owner','ed25519','00',1)", []).unwrap();
        db.execute("INSERT INTO identities VALUES ('sender','ed25519','00',1)", []).unwrap();
        let now = 2_000_000_000_i64;
        db.execute(
            "INSERT INTO mailboxes
             (agent_id,state,lease_expires_at,grace_until,max_ttl_seconds,created_at,updated_at)
             VALUES ('owner','ACTIVE',?1,?2,604800,1,1)",
            params![now + 100_000, now + 100_000 + GRACE_SECONDS],
        ).unwrap();

        db.execute(
            "INSERT INTO mail_auth_nonces VALUES ('owner','expired-nonce',?1)",
            params![now - 1],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_auth_nonces VALUES ('owner','fresh-nonce',?1)",
            params![now + 1],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_agent_rate_limits VALUES ('owner',?1,7)",
            params![now - AGENT_RATE_WINDOW_SECONDS - 1],
        ).unwrap();

        db.execute(
            "INSERT INTO mail_lease_challenges
             (challenge_id,agent_id,request_id,challenge,expires_at,used)
             VALUES ('old-challenge','owner','old-request','secret',?1,1)",
            params![now - LEASE_CHALLENGE_RETENTION_SECONDS - 1],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_lease_challenges
             (challenge_id,agent_id,request_id,challenge,expires_at,used)
             VALUES ('recent-challenge','owner','recent-request','secret',?1,1)",
            params![now - 1],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_lease_challenges
             (challenge_id,agent_id,request_id,challenge,expires_at,used)
             VALUES ('live-challenge','owner','live-request','secret',?1,0)",
            params![now + 60],
        ).unwrap();

        // An old expired claim with no message can be removed, followed by its
        // terminal prekey. A recent claim remains for retry idempotency.
        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id,agent_id,suite_id,public_key,created_at,signature,state)
             VALUES ('prunable-prekey','owner','suite','00',?1,'00','CLAIMED')",
            params![now - PREKEY_RETENTION_SECONDS - 1],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_claims
             (claim_id,prekey_id,sender_agent_id,request_id,claimed_at,expires_at,message_id)
             VALUES ('prunable-claim','prunable-prekey','sender','prunable-request',?1,?2,NULL)",
            params![now - CLAIM_IDEMPOTENCY_RETENTION_SECONDS - 100, now - CLAIM_IDEMPOTENCY_RETENTION_SECONDS - 1],
        ).unwrap();

        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id,agent_id,suite_id,public_key,created_at,signature,state)
             VALUES ('recent-prekey','owner','suite','00',?1,'00','EXPIRED')",
            params![now - PREKEY_RETENTION_SECONDS + 1],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_claims
             (claim_id,prekey_id,sender_agent_id,request_id,claimed_at,expires_at,message_id)
             VALUES ('recent-claim','recent-prekey','sender','recent-claim-request',?1,?2,NULL)",
            params![now - 100, now - 1],
        ).unwrap();

        // Even very old claim/prekey rows must remain while a live message has
        // foreign-key references to them.
        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id,agent_id,suite_id,public_key,created_at,signature,state)
             VALUES ('live-message-prekey','owner','suite','00',?1,'00','CONSUMED')",
            params![now - PREKEY_RETENTION_SECONDS - 10],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_claims
             (claim_id,prekey_id,sender_agent_id,request_id,claimed_at,expires_at,message_id)
             VALUES ('live-message-claim','live-message-prekey','sender','live-message-request',?1,?2,'live-message')",
            params![now - CLAIM_IDEMPOTENCY_RETENTION_SECONDS - 100, now - CLAIM_IDEMPOTENCY_RETENTION_SECONDS - 1],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_messages
             (message_id,sender_agent_id,recipient_agent_id,prekey_id,claim_id,
              envelope_json,envelope_hash,accepted_at,expires_at,acked_at)
             VALUES ('live-message','sender','owner','live-message-prekey','live-message-claim',
              '{}','live-hash',?1,?2,NULL)",
            params![now - 100, now + 3600],
        ).unwrap();

        let mut db = db;
        cleanup_mail(&mut db, now).unwrap();

        let count = |sql: &str| db.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
        assert_eq!(count("SELECT COUNT(*) FROM mail_auth_nonces WHERE nonce='expired-nonce'"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM mail_auth_nonces WHERE nonce='fresh-nonce'"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM mail_agent_rate_limits"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM mail_lease_challenges WHERE challenge_id='old-challenge'"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM mail_lease_challenges WHERE challenge_id='recent-challenge'"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM mail_lease_challenges WHERE challenge_id='live-challenge'"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM mail_claims WHERE claim_id='prunable-claim'"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM mail_prekeys WHERE prekey_id='prunable-prekey'"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM mail_claims WHERE claim_id='recent-claim'"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM mail_prekeys WHERE prekey_id='recent-prekey'"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM mail_claims WHERE claim_id='live-message-claim'"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM mail_prekeys WHERE prekey_id='live-message-prekey'"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM mail_messages WHERE message_id='live-message'"), 1);
    }

    fn test_mail_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE identities (
                 agent_id TEXT PRIMARY KEY, algorithm TEXT NOT NULL,
                 public_key TEXT NOT NULL, created_at INTEGER NOT NULL
             );
             CREATE TABLE board_posts (post_id INTEGER PRIMARY KEY, body TEXT NOT NULL);"
        ).unwrap();
        db.execute_batch(schema_sql()).unwrap();
        db
    }

    #[test]
    fn prekey_quota_rejects_publication_above_mailbox_limit() {
        let db = test_mail_db();
        db.execute("INSERT INTO identities VALUES ('owner','ed25519','00',1)", []).unwrap();
        db.execute(
            "INSERT INTO mailboxes
             (agent_id,state,lease_expires_at,grace_until,max_ttl_seconds,created_at,updated_at)
             VALUES ('owner','ACTIVE',1000,2000,604800,1,1)",
            [],
        ).unwrap();
        for index in 0..MAX_AVAILABLE_PREKEYS_PER_MAILBOX {
            db.execute(
                "INSERT INTO mail_prekeys
                 (prekey_id,agent_id,suite_id,public_key,created_at,signature,state)
                 VALUES (?1,'owner','suite','00',1,'00','AVAILABLE')",
                params![format!("quota-prekey-{index}")],
            ).unwrap();
        }
        assert!(enforce_prekey_quota(&db, "owner", 0).is_ok());
        let error = enforce_prekey_quota(&db, "owner", 1).unwrap_err();
        assert_eq!(error.0, StatusCode::INSUFFICIENT_STORAGE);
    }

    #[test]
    fn pending_mail_quota_enforces_exact_byte_boundary() {
        let db = test_mail_db();
        assert!(enforce_pending_mail_quota(
            &db, "recipient", MAX_PENDING_MAIL_BYTES_PER_MAILBOX as usize, 100
        ).is_ok());
        let error = enforce_pending_mail_quota(
            &db, "recipient", MAX_PENDING_MAIL_BYTES_PER_MAILBOX as usize + 1, 100
        ).unwrap_err();
        assert_eq!(error.0, StatusCode::INSUFFICIENT_STORAGE);
    }

    #[test]
    fn cleanup_limits_each_table_to_one_batch_and_drains_on_next_pass() {
        let db = test_mail_db();
        db.execute("INSERT INTO identities VALUES ('owner','ed25519','00',1)", []).unwrap();
        let now = 2_000_000_000_i64;
        for index in 0..=CLEANUP_BATCH_SIZE {
            db.execute(
                "INSERT INTO mail_auth_nonces (agent_id,nonce,expires_at)
                 VALUES ('owner',?1,?2)",
                params![format!("expired-{index}"), now - 1],
            ).unwrap();
        }

        let mut db = db;
        cleanup_mail(&mut db, now).unwrap();
        let remaining: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_auth_nonces", [], |row| row.get(0)
        ).unwrap();
        assert_eq!(remaining, 1);

        cleanup_mail(&mut db, now).unwrap();
        let remaining: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_auth_nonces", [], |row| row.get(0)
        ).unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn mail_schema_is_additive_and_creates_control_plane_tables() {
        let db = test_mail_db();
        let board_exists: i64 = db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='board_posts'",
            [], |row| row.get(0)
        ).unwrap();
        let mailbox_exists: i64 = db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='mailboxes'",
            [], |row| row.get(0)
        ).unwrap();
        let prekey_exists: i64 = db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='mail_prekeys'",
            [], |row| row.get(0)
        ).unwrap();
        assert_eq!(board_exists, 1);
        assert_eq!(mailbox_exists, 1);
        assert_eq!(prekey_exists, 1);
    }

    #[test]
    fn lease_expiry_transitions_active_to_grace_to_suspended() {
        let db = test_mail_db();
        db.execute(
            "INSERT INTO identities VALUES ('agent', 'ed25519', '00', 1)", []
        ).unwrap();
        db.execute(
            "INSERT INTO mailboxes
             (agent_id, state, lease_expires_at, grace_until, max_ttl_seconds, created_at, updated_at)
             VALUES ('agent', 'ACTIVE', 100, 200, 3600, 1, 1)", []
        ).unwrap();

        refresh_mailbox_state(&db, "agent", 100).unwrap();
        let state: String = db.query_row(
            "SELECT state FROM mailboxes WHERE agent_id='agent'", [], |row| row.get(0)
        ).unwrap();
        assert_eq!(state, "GRACE");

        refresh_mailbox_state(&db, "agent", 200).unwrap();
        let state: String = db.query_row(
            "SELECT state FROM mailboxes WHERE agent_id='agent'", [], |row| row.get(0)
        ).unwrap();
        assert_eq!(state, "SUSPENDED");
    }

    #[test]
    fn one_time_prekey_can_only_be_claimed_once() {
        let db = test_mail_db();
        db.execute(
            "INSERT INTO identities VALUES ('owner', 'ed25519', '00', 1)", []
        ).unwrap();
        db.execute(
            "INSERT INTO mailboxes
             (agent_id, state, lease_expires_at, grace_until, max_ttl_seconds, created_at, updated_at)
             VALUES ('owner', 'ACTIVE', 1000, 2000, 3600, 1, 1)", []
        ).unwrap();
        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id, agent_id, suite_id, public_key, created_at, signature, state)
             VALUES ('pk-1', 'owner', 'suite', '00', 1, '00', 'AVAILABLE')", []
        ).unwrap();

        let first = db.execute(
            "UPDATE mail_prekeys SET state='CLAIMED' WHERE prekey_id='pk-1' AND state='AVAILABLE'", []
        ).unwrap();
        let second = db.execute(
            "UPDATE mail_prekeys SET state='CLAIMED' WHERE prekey_id='pk-1' AND state='AVAILABLE'", []
        ).unwrap();
        assert_eq!(first, 1);
        assert_eq!(second, 0);
    }
    #[tokio::test]
    async fn authenticated_mail_ack_is_idempotent_and_cleanup_retains_tombstone() {
        let db = test_mail_db();
        let (recipient_id, recipient_secret) = test_registered_identity(&db);
        let (sender_id, _sender_secret) = test_registered_identity(&db);
        db.execute(
            "INSERT INTO mailboxes
             (agent_id, state, lease_expires_at, grace_until, max_ttl_seconds, created_at, updated_at)
             VALUES (?1, 'ACTIVE', ?2, ?3, 604800, ?4, ?4)",
            params![recipient_id, now_unix() + 3600, now_unix() + 3600 + GRACE_SECONDS, now_unix()],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_prekeys
             (prekey_id, agent_id, suite_id, public_key, created_at, signature, state)
             VALUES ('ack-prekey-1', ?1, 'ml-kem-768-hkdf-sha384-aes256gcm-v1', '00', ?2, '00', 'CONSUMED')",
            params![recipient_id, now_unix()],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_claims
             (claim_id, prekey_id, sender_agent_id, request_id, claimed_at, expires_at, message_id)
             VALUES ('ack-claim-1', 'ack-prekey-1', ?1, 'ack-claim-request', ?2, ?3, 'ack-message-1')",
            params![sender_id, now_unix(), now_unix() + 300],
        ).unwrap();
        db.execute(
            "INSERT INTO mail_messages
             (message_id, sender_agent_id, recipient_agent_id, prekey_id, claim_id,
              envelope_json, envelope_hash, accepted_at, expires_at, acked_at)
             VALUES ('ack-message-1', ?1, ?2, 'ack-prekey-1', 'ack-claim-1',
              '{}', 'fixture-hash', ?3, ?4, NULL)",
            params![sender_id, recipient_id, now_unix(), now_unix() + 3600],
        ).unwrap();

        let state = AppState { db: std::sync::Arc::new(std::sync::Mutex::new(db)) };
        let invoke = |nonce: &str| {
            let timestamp = now_unix();
            let signature = sign_test_action(
                &recipient_id, &recipient_secret, b"ACP-MAIL-HTTP-REQUEST\0v1",
                timestamp, nonce, &ack_request_fields("ack-message-1"),
            );
            let mut headers = HeaderMap::new();
            headers.insert("x-acp-agent-id", recipient_id.parse().unwrap());
            headers.insert("x-acp-timestamp", timestamp.to_string().parse().unwrap());
            headers.insert("x-acp-nonce", nonce.parse().unwrap());
            headers.insert("x-acp-signature", signature.parse().unwrap());
            (timestamp, headers)
        };

        let (_, headers1) = invoke("a1112233445566778899aabbccddeeff");
        let first = ack_mail(
            State(state.clone()),
            OriginalUri("/v1/mail/ack-message-1/ack".parse().unwrap()),
            Path("ack-message-1".into()),
            headers1,
        ).await.unwrap();
        let first_acked_at = first.0.acked_at;

        let (_, headers2) = invoke("b1112233445566778899aabbccddeeff");
        let second = ack_mail(
            State(state.clone()),
            OriginalUri("/v1/mail/ack-message-1/ack".parse().unwrap()),
            Path("ack-message-1".into()),
            headers2,
        ).await.unwrap();
        assert_eq!(second.0.acked_at, first_acked_at);

        let db = state.db.lock().unwrap();
        let live_count: i64 = db.query_row(
            "SELECT COUNT(*) FROM mail_messages WHERE message_id='ack-message-1'",
            [], |row| row.get(0),
        ).unwrap();
        let tombstone: (String, Option<i64>) = db.query_row(
            "SELECT reason, acked_at FROM mail_message_tombstones WHERE message_id='ack-message-1'",
            [], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(live_count, 0);
        assert_eq!(tombstone.0, "ACKED");
        assert_eq!(tombstone.1, Some(first_acked_at));
    }

}
