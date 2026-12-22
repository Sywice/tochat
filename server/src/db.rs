use std::sync::Arc;

use rusqlite::{params, Connection, OptionalExtension};
use tokio::sync::Mutex;

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

fn order(a: i64, b: i64) -> (i64, i64) {
    if a < b {
        (a, b)
    } else {
        (b, a)
    }
}

/// Everything `handle_send` / `handle_edit` / history relay need to know
/// about a (me, peer) pair, fetched under ONE connection lock instead of
/// four separate lock/query round-trips per message.
pub struct SendContext {
    pub exists: bool,
    pub blocked: bool,
    pub relationship: Option<(i64, bool)>,
}

/// A pending end-to-end encrypted text message. The relay database stores
/// only the opaque wire payload; chat keys and plaintext never enter it.
#[derive(Debug, Clone)]
pub struct QueuedMessage {
    pub queue_id: i64,
    pub from: i64,
    pub id: String,
    pub ts: i64,
    pub payload: String,
}

const OFFLINE_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
const MAX_OFFLINE_MESSAGES_PER_USER: i64 = 1000;
const MAX_OFFLINE_BYTES_PER_USER: i64 = 16 * 1024 * 1024;
const MAX_OFFLINE_BYTES_GLOBAL: i64 = 256 * 1024 * 1024;
const MAX_OFFLINE_PAYLOAD_BYTES: usize = 64 * 1024;
const REGISTRATION_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const MAX_PENDING_REGISTRATIONS: i64 = 64;
pub const MAX_REGISTRATION_NOTE_BYTES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationOutcome {
    Created,
    UsernameTaken,
    QueueFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved(String),
    NotFound,
    UsernameTaken,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRegistration {
    pub id: i64,
    pub username: String,
    pub note: String,
    pub created_at: i64,
}

impl Database {
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                last_seen     INTEGER NOT NULL DEFAULT 0,
                display_name  TEXT,
                avatar        TEXT
            );

            CREATE TABLE IF NOT EXISTS relationships (
                user_a      INTEGER NOT NULL,
                user_b      INTEGER NOT NULL,
                initiator   INTEGER NOT NULL,
                established INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (user_a, user_b),
                FOREIGN KEY (user_a) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (user_b) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_rel_user_b ON relationships(user_b);

            CREATE TABLE IF NOT EXISTS blocks (
                blocker INTEGER NOT NULL,
                blocked INTEGER NOT NULL,
                PRIMARY KEY (blocker, blocked),
                FOREIGN KEY (blocker) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (blocked) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS offline_messages (
                queue_id  INTEGER PRIMARY KEY AUTOINCREMENT,
                from_id   INTEGER NOT NULL,
                to_id     INTEGER NOT NULL,
                message_id TEXT NOT NULL,
                ts        INTEGER NOT NULL,
                payload   TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                UNIQUE (from_id, to_id, message_id),
                FOREIGN KEY (from_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (to_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_offline_messages_recipient
                ON offline_messages(to_id, queue_id);

            CREATE TABLE IF NOT EXISTS app_settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS push_devices (
                token      TEXT PRIMARY KEY,
                user_id    INTEGER NOT NULL,
                provider   TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_seen  INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_push_devices_user ON push_devices(user_id);

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id    INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

            CREATE TABLE IF NOT EXISTS registration_requests (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                note          TEXT NOT NULL DEFAULT '',
                created_at    INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_registration_requests_created
                ON registration_requests(created_at);
            "#,
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Insert one opaque encrypted text message for offline delivery. Limits
    /// and expiration are enforced under the same SQLite write transaction.
    pub async fn enqueue_offline_message(
        &self,
        from: i64,
        to: i64,
        message_id: &str,
        ts: i64,
        payload: &str,
        now: i64,
    ) -> rusqlite::Result<Option<i64>> {
        if payload.is_empty() || payload.len() > MAX_OFFLINE_PAYLOAD_BYTES {
            return Ok(None);
        }
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM offline_messages WHERE created_at < ?1",
            [now.saturating_sub(OFFLINE_TTL_MS)],
        )?;
        if let Some(id) = tx
            .query_row(
                "SELECT queue_id FROM offline_messages
                 WHERE from_id = ?1 AND to_id = ?2 AND message_id = ?3",
                params![from, to, message_id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
        {
            tx.commit()?;
            return Ok(Some(id));
        }
        let (recipient_count, recipient_bytes): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(CAST(payload AS BLOB))), 0)
             FROM offline_messages WHERE to_id = ?1",
            [to],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let (sender_count, sender_bytes): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(CAST(payload AS BLOB))), 0)
             FROM offline_messages WHERE from_id = ?1",
            [from],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let global_bytes: i64 = tx.query_row(
            "SELECT COALESCE(SUM(length(CAST(payload AS BLOB))), 0) FROM offline_messages",
            [],
            |row| row.get(0),
        )?;
        if recipient_count >= MAX_OFFLINE_MESSAGES_PER_USER
            || recipient_bytes.saturating_add(payload.len() as i64) > MAX_OFFLINE_BYTES_PER_USER
            || sender_count >= MAX_OFFLINE_MESSAGES_PER_USER
            || sender_bytes.saturating_add(payload.len() as i64) > MAX_OFFLINE_BYTES_PER_USER
            || global_bytes.saturating_add(payload.len() as i64) > MAX_OFFLINE_BYTES_GLOBAL
        {
            tx.commit()?;
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO offline_messages
                (from_id, to_id, message_id, ts, payload, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![from, to, message_id, ts, payload, now],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Some(id))
    }

    /// Return a bounded page in insertion order. Expired messages are removed
    /// before delivery so an offline account cannot grow the database forever.
    pub async fn pending_offline_messages(
        &self,
        to: i64,
        now: i64,
        limit: usize,
    ) -> rusqlite::Result<Vec<QueuedMessage>> {
        let conn = self.conn.lock().await;
        conn.execute(
            "DELETE FROM offline_messages WHERE created_at < ?1",
            [now.saturating_sub(OFFLINE_TTL_MS)],
        )?;
        let mut statement = conn.prepare_cached(
            "SELECT queue_id, from_id, message_id, ts, payload
             FROM offline_messages WHERE to_id = ?1 ORDER BY queue_id LIMIT ?2",
        )?;
        let rows = statement.query_map(params![to, limit as i64], |row| {
            Ok(QueuedMessage {
                queue_id: row.get(0)?,
                from: row.get(1)?,
                id: row.get(2)?,
                ts: row.get(3)?,
                payload: row.get(4)?,
            })
        })?;
        rows.collect()
    }

    /// Whether a queued message is still waiting for the recipient, used to
    /// decide whether a push notification is still needed.
    pub async fn offline_message_pending(&self, recipient: i64, queue_id: i64) -> bool {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT 1 FROM offline_messages WHERE queue_id = ?1 AND to_id = ?2",
            params![queue_id, recipient],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
    }

    pub async fn acknowledge_offline_message(
        &self,
        recipient: i64,
        queue_id: i64,
    ) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().await;
        conn.execute(
            "DELETE FROM offline_messages WHERE queue_id = ?1 AND to_id = ?2",
            params![queue_id, recipient],
        )
        .map(|changed| changed != 0)
    }

    pub async fn discard_offline_message(&self, recipient: i64, queue_id: i64) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "DELETE FROM offline_messages WHERE queue_id = ?1 AND to_id = ?2",
            params![queue_id, recipient],
        );
    }

    pub async fn discard_offline_messages_between(&self, first: i64, second: i64) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "DELETE FROM offline_messages
             WHERE (from_id = ?1 AND to_id = ?2) OR (from_id = ?2 AND to_id = ?1)",
            params![first, second],
        );
    }

    // ---- users ----

    pub async fn get_user(&self, username: &str) -> Option<(i64, String, i64)> {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT id, password_hash, last_seen FROM users WHERE username = ?1",
            [username],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()
    }

    pub async fn get_user_by_id(&self, user_id: i64) -> Option<(String, String, i64)> {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT username, password_hash, last_seen FROM users WHERE id = ?1",
            [user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()
    }

    pub async fn username(&self, user_id: i64) -> Option<String> {
        let conn = self.conn.lock().await;
        conn.query_row("SELECT username FROM users WHERE id = ?1", [user_id], |r| {
            r.get(0)
        })
        .ok()
    }

    /// Batch username resolution: ONE lock + a cached statement for all ids,
    /// instead of N async lock round-trips (handshake / peer lists).
    pub async fn peer_infos(&self, ids: &[i64]) -> Vec<(i64, String)> {
        let conn = self.conn.lock().await;
        let mut stmt = match conn.prepare_cached("SELECT username FROM users WHERE id = ?1") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            if let Ok(name) = stmt.query_row([id], |r| r.get::<_, String>(0)) {
                out.push((id, name));
            }
        }
        out
    }

    pub async fn get_profile(&self, user_id: i64) -> Option<(Option<String>, Option<String>)> {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT display_name, avatar FROM users WHERE id = ?1",
            [user_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
    }

    pub async fn get_user_profile(
        &self,
        user_id: i64,
    ) -> Option<(String, Option<String>, Option<String>)> {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT username, display_name, avatar FROM users WHERE id = ?1",
            [user_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()
    }

    /// Batch profile resolution (handshake ships every contact's profile).
    pub async fn profiles(
        &self,
        ids: &[i64],
    ) -> Vec<(i64, String, Option<String>, Option<String>)> {
        let conn = self.conn.lock().await;
        let mut stmt = match conn
            .prepare_cached("SELECT username, display_name, avatar FROM users WHERE id = ?1")
        {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::with_capacity(ids.len());
        for &id in ids {
            if let Ok(row) = stmt.query_row([id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            }) {
                out.push((id, row.0, row.1, row.2));
            }
        }
        out
    }

    pub async fn set_profile(
        &self,
        user_id: i64,
        display_name: Option<&str>,
        avatar: Option<&str>,
    ) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "UPDATE users SET display_name = ?1, avatar = ?2 WHERE id = ?3",
            params![display_name, avatar, user_id],
        );
    }

    pub async fn user_id(&self, username: &str) -> Option<i64> {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT id FROM users WHERE username = ?1",
            [username],
            |r| r.get(0),
        )
        .ok()
    }

    #[cfg(test)]
    pub async fn create_user(&self, username: &str, password_hash: &str) -> Option<i64> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare_cached(
                "INSERT OR IGNORE INTO users (username, password_hash, last_seen) \
                 VALUES (?1, ?2, 0) RETURNING id",
            )
            .ok()?;
        stmt.query_row(params![username, password_hash], |r| r.get(0))
            .ok()
    }

    // ---- registration approval ----

    /// Queue a registration request. Approved accounts live in `users`;
    /// pending requests are kept separately so they never appear as users.
    pub async fn create_registration(
        &self,
        username: &str,
        password_hash: &str,
        note: &str,
        now: i64,
    ) -> rusqlite::Result<RegistrationOutcome> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM registration_requests WHERE created_at < ?1",
            [now.saturating_sub(REGISTRATION_TTL_MS)],
        )?;
        let user_exists = tx
            .query_row(
                "SELECT 1 FROM users WHERE username = ?1",
                [username],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        let request_exists = tx
            .query_row(
                "SELECT 1 FROM registration_requests WHERE username = ?1",
                [username],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if user_exists || request_exists {
            tx.commit()?;
            return Ok(RegistrationOutcome::UsernameTaken);
        }
        let pending: i64 = tx.query_row("SELECT COUNT(*) FROM registration_requests", [], |r| {
            r.get(0)
        })?;
        if pending >= MAX_PENDING_REGISTRATIONS {
            tx.commit()?;
            return Ok(RegistrationOutcome::QueueFull);
        }
        tx.execute(
            "INSERT INTO registration_requests (username, password_hash, note, created_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![username, password_hash, note, now],
        )?;
        tx.commit()?;
        Ok(RegistrationOutcome::Created)
    }

    pub async fn pending_registration(&self, username: &str) -> bool {
        let conn = self.conn.lock().await;
        let now = crate::util::now_ms();
        let _ = conn.execute(
            "DELETE FROM registration_requests WHERE created_at < ?1",
            [now.saturating_sub(REGISTRATION_TTL_MS)],
        );
        conn.query_row(
            "SELECT 1 FROM registration_requests WHERE username = ?1",
            [username],
            |_| Ok(()),
        )
        .optional()
        .is_ok_and(|row| row.is_some())
    }

    pub async fn list_registrations(&self, now: i64) -> Vec<PendingRegistration> {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "DELETE FROM registration_requests WHERE created_at < ?1",
            [now.saturating_sub(REGISTRATION_TTL_MS)],
        );
        let Ok(mut statement) = conn.prepare_cached(
            "SELECT id, username, note, created_at \
             FROM registration_requests ORDER BY created_at, id",
        ) else {
            return Vec::new();
        };
        let rows = statement.query_map([], |row| {
            Ok(PendingRegistration {
                id: row.get(0)?,
                username: row.get(1)?,
                note: row.get(2)?,
                created_at: row.get(3)?,
            })
        });
        match rows {
            Ok(rows) => rows.filter_map(|row| row.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Move a pending request into `users`. The immediate transaction makes
    /// approval race-free with another admin request or a duplicate username.
    pub async fn approve_registration(&self, id: i64) -> rusqlite::Result<ApprovalOutcome> {
        let mut conn = self.conn.lock().await;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let pending: Option<(String, String)> = tx
            .query_row(
                "SELECT username, password_hash FROM registration_requests WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((username, password_hash)) = pending else {
            tx.commit()?;
            return Ok(ApprovalOutcome::NotFound);
        };
        let user_exists = tx
            .query_row(
                "SELECT 1 FROM users WHERE username = ?1",
                [&username],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if user_exists {
            tx.execute("DELETE FROM registration_requests WHERE id = ?1", [id])?;
            tx.commit()?;
            return Ok(ApprovalOutcome::UsernameTaken);
        }
        tx.execute(
            "INSERT INTO users (username, password_hash, last_seen) VALUES (?1, ?2, 0)",
            params![username, password_hash],
        )?;
        tx.execute("DELETE FROM registration_requests WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(ApprovalOutcome::Approved(username))
    }

    pub async fn reject_registration(&self, id: i64) -> bool {
        let conn = self.conn.lock().await;
        conn.execute("DELETE FROM registration_requests WHERE id = ?1", [id])
            .is_ok_and(|changed| changed != 0)
    }

    pub async fn reject_all_registrations(&self) -> usize {
        let conn = self.conn.lock().await;
        conn.execute("DELETE FROM registration_requests", [])
            .unwrap_or(0)
    }

    // ---- app settings ----

    pub async fn get_setting(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT value FROM app_settings WHERE key = ?1",
            [key],
            |row| row.get(0),
        )
        .ok()
    }

    pub async fn set_setting(&self, key: &str, value: &str) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "INSERT INTO app_settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        );
    }

    // ---- push devices ----

    pub async fn upsert_push_device(&self, user_id: i64, provider: &str, token: &str, now: i64) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "INSERT INTO push_devices (token, user_id, provider, created_at, last_seen) \
             VALUES (?1, ?2, ?3, ?4, ?4) \
             ON CONFLICT(token) DO UPDATE SET \
                user_id = excluded.user_id, provider = excluded.provider, last_seen = excluded.last_seen",
            params![token, user_id, provider, now],
        );
    }

    pub async fn delete_push_device(&self, token: &str) {
        let conn = self.conn.lock().await;
        let _ = conn.execute("DELETE FROM push_devices WHERE token = ?1", [token]);
    }

    pub async fn push_devices_for_user(&self, user_id: i64) -> Vec<(String, String)> {
        let conn = self.conn.lock().await;
        let Ok(mut stmt) =
            conn.prepare_cached("SELECT token, provider FROM push_devices WHERE user_id = ?1")
        else {
            return Vec::new();
        };
        let rows = stmt.query_map([user_id], |row| Ok((row.get(0)?, row.get(1)?)));
        match rows {
            Ok(rows) => rows.filter_map(|row| row.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    // ---- sessions ----

    pub async fn create_session(
        &self,
        user_id: i64,
        token_hash: &str,
        created_at: i64,
        expires_at: i64,
    ) -> rusqlite::Result<()> {
        let conn = self.conn.lock().await;
        conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", [created_at])?;
        conn.execute(
            "INSERT OR REPLACE INTO sessions (token_hash, user_id, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, user_id, created_at, expires_at],
        )?;
        Ok(())
    }

    pub async fn session_user(&self, token_hash: &str, now: i64) -> Option<i64> {
        let conn = self.conn.lock().await;
        let _ = conn.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now]);
        conn.query_row(
            "SELECT user_id FROM sessions WHERE token_hash = ?1 AND expires_at > ?2",
            params![token_hash, now],
            |row| row.get(0),
        )
        .ok()
    }

    pub async fn update_last_seen(&self, user_id: i64, ts: i64) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "UPDATE users SET last_seen = ?1 WHERE id = ?2",
            params![ts, user_id],
        );
    }

    pub async fn delete_user(&self, user_id: i64) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "DELETE FROM relationships WHERE user_a = ?1 OR user_b = ?1",
            [user_id],
        );
        let _ = conn.execute(
            "DELETE FROM blocks WHERE blocker = ?1 OR blocked = ?1",
            [user_id],
        );
        let _ = conn.execute("DELETE FROM users WHERE id = ?1", [user_id]);
    }

    // ---- relationships ----

    pub async fn ensure_relationship_initiated(&self, initiator: i64, other: i64) -> bool {
        let (a, b) = order(initiator, other);
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT OR IGNORE INTO relationships (user_a, user_b, initiator, established) \
             VALUES (?1, ?2, ?3, 0)",
            params![a, b, initiator],
        )
        .is_ok_and(|inserted| inserted > 0)
    }

    pub async fn get_relationship(&self, u1: i64, u2: i64) -> Option<(i64, bool)> {
        let (a, b) = order(u1, u2);
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT initiator, established FROM relationships WHERE user_a = ?1 AND user_b = ?2",
            params![a, b],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? != 0)),
        )
        .ok()
    }

    pub async fn establish_relationship(&self, u1: i64, u2: i64) {
        let (a, b) = order(u1, u2);
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "UPDATE relationships SET established = 1 WHERE user_a = ?1 AND user_b = ?2",
            params![a, b],
        );
    }

    pub async fn delete_relationship(&self, u1: i64, u2: i64) {
        let (a, b) = order(u1, u2);
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "DELETE FROM relationships WHERE user_a = ?1 AND user_b = ?2",
            params![a, b],
        );
    }

    pub async fn list_all_relationships(&self, user_id: i64) -> Vec<i64> {
        let conn = self.conn.lock().await;
        let mut stmt = match conn.prepare_cached(
            "SELECT CASE WHEN user_a = ?1 THEN user_b ELSE user_a END \
             FROM relationships \
             WHERE user_a = ?1 OR user_b = ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([user_id], |r| r.get::<_, i64>(0));
        match rows {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub async fn list_peers(&self, user_id: i64) -> Vec<i64> {
        let conn = self.conn.lock().await;
        let mut stmt = match conn.prepare_cached(
            "SELECT CASE WHEN user_a = ?1 THEN user_b ELSE user_a END \
             FROM relationships \
             WHERE (user_a = ?1 OR user_b = ?1) AND established = 1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([user_id], |r| r.get::<_, i64>(0));
        match rows {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub async fn list_pending_chats(&self, user_id: i64) -> Vec<(i64, String)> {
        let conn = self.conn.lock().await;
        let mut stmt = match conn.prepare_cached(
            "SELECT r.initiator, u.username FROM relationships r \
             JOIN users u ON u.id = r.initiator \
             WHERE r.established = 0 AND r.initiator != ?1 \
             AND (r.user_a = ?1 OR r.user_b = ?1)",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([user_id], |r| Ok((r.get(0)?, r.get(1)?)));
        match rows {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    // ---- blocks ----

    pub async fn add_block(&self, blocker: i64, blocked: i64) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "INSERT OR IGNORE INTO blocks (blocker, blocked) VALUES (?1, ?2)",
            params![blocker, blocked],
        );
    }

    pub async fn remove_block(&self, blocker: i64, blocked: i64) {
        let conn = self.conn.lock().await;
        let _ = conn.execute(
            "DELETE FROM blocks WHERE blocker = ?1 AND blocked = ?2",
            params![blocker, blocked],
        );
    }

    pub async fn is_blocked(&self, blocker: i64, blocked: i64) -> bool {
        let conn = self.conn.lock().await;
        conn.query_row(
            "SELECT 1 FROM blocks WHERE blocker = ?1 AND blocked = ?2",
            params![blocker, blocked],
            |_| Ok(()),
        )
        .is_ok()
    }

    pub async fn list_blocks(&self, user_id: i64) -> Vec<i64> {
        let conn = self.conn.lock().await;
        let mut stmt = match conn.prepare_cached("SELECT blocked FROM blocks WHERE blocker = ?1") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = stmt.query_map([user_id], |r| r.get::<_, i64>(0));
        match rows {
            Ok(rows) => rows.filter_map(|r| r.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    // ---- combined hot-path checks ----

    /// One lock, three cached queries: target existence, a block in EITHER
    /// direction, and the relationship row. Used per message send/edit and
    /// per history part, where latency matters.
    pub async fn send_context(&self, me: i64, to: i64) -> SendContext {
        let (a, b) = order(me, to);
        let conn = self.conn.lock().await;

        let exists = conn
            .query_row("SELECT 1 FROM users WHERE id = ?1", [to], |_| Ok(()))
            .is_ok();

        let blocked = conn
            .query_row(
                "SELECT 1 FROM blocks \
                 WHERE (blocker = ?1 AND blocked = ?2) OR (blocker = ?2 AND blocked = ?1)",
                params![me, to],
                |_| Ok(()),
            )
            .is_ok();

        let relationship = conn
            .query_row(
                "SELECT initiator, established FROM relationships WHERE user_a = ?1 AND user_b = ?2",
                params![a, b],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? != 0)),
            )
            .ok();

        SendContext {
            exists,
            blocked,
            relationship,
        }
    }
}

#[cfg(test)]
mod offline_queue_tests {
    use super::*;

    #[tokio::test]
    async fn offline_queue_is_idempotent_acknowledged_and_recipient_scoped() {
        let db = Database::open(":memory:").unwrap();
        let sender = db.create_user("sender", "hash").await.unwrap();
        let recipient = db.create_user("recipient", "hash").await.unwrap();
        let other = db.create_user("other", "hash").await.unwrap();

        let queued = db
            .enqueue_offline_message(sender, recipient, "message-1", 10, "opaque-ciphertext", 100)
            .await
            .unwrap()
            .unwrap();
        let duplicate = db
            .enqueue_offline_message(sender, recipient, "message-1", 10, "opaque-ciphertext", 101)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(queued, duplicate);
        assert!(db
            .pending_offline_messages(recipient, 102, 100)
            .await
            .unwrap()
            .iter()
            .any(|item| item.queue_id == queued));
        assert!(!db.acknowledge_offline_message(other, queued).await.unwrap());
        assert!(db
            .acknowledge_offline_message(recipient, queued)
            .await
            .unwrap());
        assert!(db
            .pending_offline_messages(recipient, 103, 100)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn queued_messages_report_pending_state_for_push_decisions() {
        let db = Database::open(":memory:").unwrap();
        let sender = db.create_user("sender", "hash").await.unwrap();
        let recipient = db.create_user("recipient", "hash").await.unwrap();
        let other = db.create_user("other", "hash").await.unwrap();

        let queued = db
            .enqueue_offline_message(sender, recipient, "message-1", 10, "opaque", 100)
            .await
            .unwrap()
            .unwrap();
        assert!(db.offline_message_pending(recipient, queued).await);
        assert!(!db.offline_message_pending(other, queued).await);
        db.acknowledge_offline_message(recipient, queued)
            .await
            .unwrap();
        assert!(!db.offline_message_pending(recipient, queued).await);
    }

    #[tokio::test]
    async fn push_devices_are_upserted_per_token_and_scoped_to_the_user() {
        let db = Database::open(":memory:").unwrap();
        let user = db.create_user("user", "hash").await.unwrap();
        let other = db.create_user("other", "hash").await.unwrap();

        db.upsert_push_device(user, "fcm", "token-a", 100).await;
        db.upsert_push_device(user, "fcm", "token-b", 101).await;
        db.upsert_push_device(user, "fcm", "token-a", 102).await;
        assert_eq!(db.push_devices_for_user(user).await.len(), 2);
        assert!(db.push_devices_for_user(other).await.is_empty());

        db.upsert_push_device(other, "fcm", "token-a", 103).await;
        let other_devices = db.push_devices_for_user(other).await;
        assert_eq!(
            other_devices,
            vec![("token-a".to_string(), "fcm".to_string())]
        );
        assert_eq!(db.push_devices_for_user(user).await.len(), 1);

        db.delete_push_device("token-a").await;
        assert!(db.push_devices_for_user(other).await.is_empty());
    }

    #[tokio::test]
    async fn expired_messages_are_removed_and_oversized_payloads_are_rejected() {
        let db = Database::open(":memory:").unwrap();
        let sender = db.create_user("sender", "hash").await.unwrap();
        let recipient = db.create_user("recipient", "hash").await.unwrap();
        let old = 1;
        db.enqueue_offline_message(sender, recipient, "old", 10, "opaque", old)
            .await
            .unwrap();
        assert!(db
            .pending_offline_messages(recipient, OFFLINE_TTL_MS + 2, 100)
            .await
            .unwrap()
            .is_empty());
        let oversized = "x".repeat(MAX_OFFLINE_PAYLOAD_BYTES + 1);
        assert!(db
            .enqueue_offline_message(sender, recipient, "big", 10, &oversized, 100)
            .await
            .unwrap()
            .is_none());
    }
}

#[cfg(test)]
mod registration_tests {
    use super::*;

    #[tokio::test]
    async fn a_registration_is_hidden_until_an_admin_approves_it() {
        let db = Database::open(":memory:").unwrap();
        let now = crate::util::now_ms();
        assert_eq!(
            db.create_registration("alice", "hash", "please let me in", now)
                .await
                .unwrap(),
            RegistrationOutcome::Created
        );
        assert!(db.get_user("alice").await.is_none());
        assert!(db.pending_registration("alice").await);
        let pending = db.list_registrations(now + 1).await;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].username, "alice");
        assert_eq!(pending[0].note, "please let me in");

        assert_eq!(
            db.approve_registration(pending[0].id).await.unwrap(),
            ApprovalOutcome::Approved("alice".into())
        );
        assert!(db.get_user("alice").await.is_some());
        assert!(!db.pending_registration("alice").await);
        assert!(db.list_registrations(now + 1).await.is_empty());
    }

    #[tokio::test]
    async fn duplicate_and_rejected_requests_do_not_create_users() {
        let db = Database::open(":memory:").unwrap();
        let now = crate::util::now_ms();
        assert_eq!(
            db.create_registration("bob", "hash", "", now)
                .await
                .unwrap(),
            RegistrationOutcome::Created
        );
        assert_eq!(
            db.create_registration("bob", "hash", "", now + 1)
                .await
                .unwrap(),
            RegistrationOutcome::UsernameTaken
        );
        let pending = db.list_registrations(now + 1).await;
        assert!(db.reject_registration(pending[0].id).await);
        assert!(db.get_user("bob").await.is_none());
        assert!(!db.pending_registration("bob").await);
    }
}
