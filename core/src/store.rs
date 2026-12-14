//! Encrypted local storage shared by the app and its notification extension.
//!
//! MLS deletes each message key after use, so a message can be decrypted only
//! once. On iPhone, either the app or the Notification Service Extension may
//! receive a given message first, in separate processes. Both therefore go
//! through one SQLite database in the shared App Group container, and every
//! state change happens inside a single `BEGIN IMMEDIATE` transaction that
//! updates the MLS state, saves the plaintext, and advances the conversation
//! cursor together. Whichever process gets there first decrypts; the other
//! sees the message already stored and skips it.
//!
//! The MLS state and message bodies are sealed with a 32-byte storage key that
//! the platform keeps in its keychain. Metadata (conversation IDs, sequence
//! numbers, timestamps) is not sealed.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::account::{AccountKey, DeviceCertificate};
use crate::error::{invalid, storage, ChainError, Result};
use crate::mls::{ChainDevice, CommitBundle, JoinedConversation, ProcessedEvent};
use crate::recovery::{open_with, seal_with};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS conversations (
  id TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL DEFAULT 0,
  joined_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
  rowid INTEGER PRIMARY KEY AUTOINCREMENT,
  conversation_id TEXT NOT NULL,
  local_id TEXT NOT NULL,
  seq INTEGER,
  sender_user_id TEXT NOT NULL,
  sender_device_id TEXT NOT NULL,
  sent_at INTEGER NOT NULL,
  outgoing INTEGER NOT NULL,
  kind TEXT NOT NULL,
  body BLOB NOT NULL,
  UNIQUE (conversation_id, local_id)
);
CREATE INDEX IF NOT EXISTS messages_conv ON messages (conversation_id, rowid);
"#;

/// A stored message with its body decrypted. `body` is the app’s own JSON.
#[derive(Debug, Clone, uniffi::Record)]
pub struct StoredMessage {
    pub conversation_id: String,
    pub local_id: String,
    /// Relay sequence number; `None` until an outgoing message is accepted.
    pub seq: Option<u64>,
    pub sender_user_id: String,
    pub sender_device_id: String,
    pub sent_at: u64,
    pub outgoing: bool,
    /// "message" for app payloads; "system" for membership notices the core
    /// writes itself (JSON with `added`/`removed` device certificates).
    pub kind: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ConversationSummary {
    pub id: String,
    pub last_seq: u64,
    pub updated_at: u64,
    pub last_message: Option<StoredMessage>,
}

#[derive(uniffi::Enum)]
pub enum IngestOutcome {
    /// Already processed (by this process or the other one), or our own.
    Skipped,
    Stored { message: StoredMessage },
    MembershipChanged { message: StoredMessage, added: Vec<DeviceCertificate>, removed: Vec<DeviceCertificate> },
    /// Couldn’t be decrypted or trusted. The cursor still advances so one bad
    /// message can’t block the conversation; a system notice is stored.
    Failed { message: StoredMessage, reason: String },
}

struct Cache {
    version: i64,
    device: Arc<ChainDevice>,
}

#[derive(uniffi::Object)]
pub struct ChainStore {
    conn: Mutex<Connection>,
    key: Zeroizing<[u8; 32]>,
    cache: Mutex<Option<Cache>>,
}

#[uniffi::export]
impl ChainStore {
    /// Opens (creating if needed) the database at `path`. `storage_key` comes
    /// from the platform keychain and must be the same in every process.
    #[uniffi::constructor]
    pub fn open(path: String, storage_key: Vec<u8>) -> Result<Arc<Self>> {
        let key: [u8; 32] = storage_key
            .as_slice()
            .try_into()
            .map_err(|_| invalid("storage key must be 32 bytes"))?;
        let conn = Connection::open(&path).map_err(storage)?;
        conn.busy_timeout(Duration::from_secs(10)).map_err(storage)?;
        conn.pragma_update(None, "journal_mode", "WAL").map_err(storage)?;
        conn.pragma_update(None, "synchronous", "NORMAL").map_err(storage)?;
        conn.execute_batch(SCHEMA).map_err(storage)?;
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            key: Zeroizing::new(key),
            cache: Mutex::new(None),
        }))
    }

    pub fn has_device(&self) -> Result<bool> {
        let conn = self.conn();
        Ok(get_kv(&conn, "device_state")?.is_some())
    }

    /// Creates this device’s MLS identity. Called once per install, at sign-up,
    /// device linking, or recovery.
    pub fn init_device(
        &self,
        account: Arc<AccountKey>,
        user_id: String,
        device_id: String,
        now: u64,
    ) -> Result<DeviceCertificate> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
        if get_kv(&tx, "device_state")?.is_some() {
            return Err(invalid("device already initialized"));
        }
        let device = ChainDevice::create(account, user_id, device_id, now)?;
        let version = self.save_state(&tx, &device)?;
        tx.commit().map_err(storage)?;
        let cert = device.certificate();
        *self.cache_lock() = Some(Cache { version, device });
        Ok(cert)
    }

    pub fn certificate(&self) -> Result<DeviceCertificate> {
        self.with_device(false, |_, d| Ok(d.certificate()))
    }

    pub fn generate_key_packages(&self, count: u32) -> Result<Vec<Vec<u8>>> {
        self.with_device(true, |_, d| d.generate_key_packages(count))
    }

    pub fn create_conversation(&self, conversation_id: String, now: u64) -> Result<()> {
        self.with_device(true, |tx, d| {
            d.create_conversation(conversation_id.clone())?;
            tx.execute(
                "INSERT OR IGNORE INTO conversations (id, last_seq, joined_at, updated_at) VALUES (?1, 0, ?2, ?2)",
                params![conversation_id, now as i64],
            )
            .map_err(storage)?;
            Ok(())
        })
    }

    pub fn add_devices(&self, conversation_id: String, key_packages: Vec<Vec<u8>>) -> Result<CommitBundle> {
        self.with_device(true, |_, d| d.add_devices(conversation_id, key_packages))
    }

    pub fn remove_devices(&self, conversation_id: String, device_ids: Vec<String>) -> Result<CommitBundle> {
        self.with_device(true, |_, d| d.remove_devices(conversation_id, device_ids))
    }

    /// Our commit was accepted as `seq`: apply it and move the cursor past it.
    pub fn confirm_commit(&self, conversation_id: String, seq: u64) -> Result<u64> {
        self.with_device(true, |tx, d| {
            let epoch = d.confirm_commit(conversation_id.clone())?;
            advance_cursor(tx, &conversation_id, seq)?;
            Ok(epoch)
        })
    }

    pub fn discard_commit(&self, conversation_id: String) -> Result<()> {
        self.with_device(true, |_, d| d.discard_commit(conversation_id))
    }

    /// Joins from a welcome. `after_seq` is the relay sequence number of the
    /// commit that added us; earlier messages aren’t for us.
    pub fn join_from_welcome(&self, welcome: Vec<u8>, after_seq: u64, now: u64) -> Result<JoinedConversation> {
        self.with_device(true, |tx, d| {
            let joined = d.join_from_welcome(welcome)?;
            tx.execute(
                "INSERT INTO conversations (id, last_seq, joined_at, updated_at) VALUES (?1, ?2, ?3, ?3)
                 ON CONFLICT(id) DO UPDATE SET last_seq = MAX(last_seq, excluded.last_seq)",
                params![joined.conversation_id, after_seq as i64, now as i64],
            )
            .map_err(storage)?;
            Ok(joined)
        })
    }

    pub fn epoch(&self, conversation_id: String) -> Result<u64> {
        self.with_device(false, |_, d| d.epoch(conversation_id))
    }

    pub fn members(&self, conversation_id: String) -> Result<Vec<DeviceCertificate>> {
        self.with_device(false, |_, d| d.members(conversation_id))
    }

    /// Encrypts an outgoing message and saves it locally (we can’t decrypt our
    /// own MLS messages later). `body` must be JSON with a unique `id`.
    pub fn encrypt_outgoing(&self, conversation_id: String, body: Vec<u8>, now: u64) -> Result<Vec<u8>> {
        let local_id = body_id(&body).ok_or_else(|| invalid("message body needs a string `id`"))?;
        self.with_device(true, |tx, d| {
            let cert = d.certificate();
            let ciphertext = d.encrypt(conversation_id.clone(), body.clone())?;
            self.insert_message(
                tx,
                &StoredMessage {
                    conversation_id: conversation_id.clone(),
                    local_id: local_id.clone(),
                    seq: None,
                    sender_user_id: cert.user_id,
                    sender_device_id: cert.device_id,
                    sent_at: now,
                    outgoing: true,
                    kind: "message".into(),
                    body: body.clone(),
                },
            )?;
            touch(tx, &conversation_id, now)?;
            Ok(ciphertext)
        })
    }

    /// Encrypts without storing, for ephemeral payloads (typing, receipts).
    pub fn encrypt_ephemeral(&self, conversation_id: String, body: Vec<u8>) -> Result<Vec<u8>> {
        self.with_device(true, |_, d| d.encrypt(conversation_id, body))
    }

    /// Records the relay’s sequence number for an outgoing message.
    pub fn mark_sent(&self, conversation_id: String, local_id: String, seq: u64) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE messages SET seq = ?1 WHERE conversation_id = ?2 AND local_id = ?3",
            params![seq as i64, conversation_id, local_id],
        )
        .map_err(storage)?;
        Ok(())
    }

    /// Rewrites a stored message’s body: applies an edit, or wipes a deleted
    /// message so its original text no longer exists on this device (or in
    /// later history backups). Returns false if there’s no such message.
    pub fn replace_body(&self, conversation_id: String, local_id: String, body: Vec<u8>) -> Result<bool> {
        let aad = format!("message:{}:{}", conversation_id, local_id);
        let sealed = seal_with(&self.key, aad.as_bytes(), &body)?;
        let conn = self.conn();
        let n = conn
            .execute(
                "UPDATE messages SET body = ?1 WHERE conversation_id = ?2 AND local_id = ?3",
                params![sealed, conversation_id, local_id],
            )
            .map_err(storage)?;
        Ok(n > 0)
    }

    pub fn last_seq(&self, conversation_id: String) -> Result<u64> {
        let conn = self.conn();
        let v: Option<i64> = conn
            .query_row("SELECT last_seq FROM conversations WHERE id = ?1", [conversation_id], |r| r.get(0))
            .optional()
            .map_err(storage)?;
        Ok(v.unwrap_or(0) as u64)
    }

    /// Processes one relay message in order. Safe to call from the app and the
    /// extension at once, and with duplicates.
    pub fn ingest(
        &self,
        conversation_id: String,
        seq: u64,
        own: bool,
        sent_at: u64,
        data: Vec<u8>,
        ephemeral: bool,
    ) -> Result<IngestOutcome> {
        self.with_device(true, |tx, d| {
            let last: i64 = tx
                .query_row("SELECT last_seq FROM conversations WHERE id = ?1", [&conversation_id], |r| r.get(0))
                .optional()
                .map_err(storage)?
                .ok_or_else(|| ChainError::NotFound(format!("conversation {conversation_id}")))?;
            if (seq as i64) <= last {
                return Ok(IngestOutcome::Skipped);
            }
            advance_cursor(tx, &conversation_id, seq)?;
            if own {
                return Ok(IngestOutcome::Skipped);
            }

            let outcome = match d.process(data) {
                Ok(ProcessedEvent::Application { sender, plaintext, .. }) => {
                    let message = StoredMessage {
                        conversation_id: conversation_id.clone(),
                        local_id: body_id(&plaintext).unwrap_or_else(|| format!("seq-{seq}")),
                        seq: Some(seq),
                        sender_user_id: sender.user_id,
                        sender_device_id: sender.device_id,
                        sent_at,
                        outgoing: false,
                        kind: "message".into(),
                        body: plaintext,
                    };
                    if !ephemeral {
                        self.insert_message(tx, &message)?;
                        touch(tx, &conversation_id, sent_at)?;
                    }
                    IngestOutcome::Stored { message }
                }
                Ok(ProcessedEvent::MembershipChanged { committer, added, removed, .. }) => {
                    let body = serde_json::to_vec(&serde_json::json!({
                        "id": format!("system-{seq}"),
                        "type": "membership",
                        "added": added,
                        "removed": removed,
                    }))
                    .expect("json");
                    let message = system_message(&conversation_id, seq, sent_at, &committer, body);
                    self.insert_message(tx, &message)?;
                    IngestOutcome::MembershipChanged { message, added, removed }
                }
                Ok(ProcessedEvent::Ignored { .. }) => IngestOutcome::Skipped,
                Err(e) => {
                    let reason = e.to_string();
                    let body = serde_json::to_vec(&serde_json::json!({
                        "id": format!("system-{seq}"),
                        "type": "undecryptable",
                        "reason": reason,
                    }))
                    .expect("json");
                    let unknown = DeviceCertificate {
                        user_id: String::new(),
                        device_id: String::new(),
                        device_signature_key: vec![],
                        account_public_key: vec![],
                        issued_at: 0,
                        signature: vec![],
                    };
                    let message = system_message(&conversation_id, seq, sent_at, &unknown, body);
                    self.insert_message(tx, &message)?;
                    // A failed process may have partially changed MLS state in
                    // memory; force a reload from what we commit.
                    IngestOutcome::Failed { message, reason }
                }
            };
            Ok(outcome)
        })
    }

    pub fn conversations(&self) -> Result<Vec<ConversationSummary>> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare("SELECT id, last_seq, updated_at FROM conversations ORDER BY updated_at DESC")
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)))
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        drop(stmt);
        rows.into_iter()
            .map(|(id, last_seq, updated_at)| {
                let last_message = self.query_messages(&conn, &id, None, 1)?.pop();
                Ok(ConversationSummary { id, last_seq: last_seq as u64, updated_at: updated_at as u64, last_message })
            })
            .collect()
    }

    /// Newest-first page of messages. Pass the oldest `local_id` you have as
    /// `before` to page back.
    pub fn messages(&self, conversation_id: String, before: Option<String>, limit: u32) -> Result<Vec<StoredMessage>> {
        let conn = self.conn();
        self.query_messages(&conn, &conversation_id, before, limit)
    }

    pub fn message(&self, conversation_id: String, local_id: String) -> Result<Option<StoredMessage>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT conversation_id, local_id, seq, sender_user_id, sender_device_id, sent_at, outgoing, kind, body
             FROM messages WHERE conversation_id = ?1 AND local_id = ?2",
            params![conversation_id, local_id],
            row_to_raw,
        )
        .optional()
        .map_err(storage)?
        .map(|raw| self.decrypt_raw(raw))
        .transpose()
    }

    /// Every stored message, decrypted, for building a recovery backup. The
    /// app seals the result with its recovery keys before uploading.
    pub fn export_history(&self) -> Result<Vec<u8>> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT conversation_id, local_id, seq, sender_user_id, sender_device_id, sent_at, outgoing, kind, body
                 FROM messages ORDER BY rowid",
            )
            .map_err(storage)?;
        let raws = stmt
            .query_map([], row_to_raw)
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        let msgs = raws
            .into_iter()
            .map(|r| self.decrypt_raw(r))
            .collect::<Result<Vec<_>>>()?;
        let json: Vec<Value> = msgs
            .into_iter()
            .map(|m| {
                serde_json::json!({
                    "conversation_id": m.conversation_id,
                    "local_id": m.local_id,
                    "seq": m.seq,
                    "sender_user_id": m.sender_user_id,
                    "sender_device_id": m.sender_device_id,
                    "sent_at": m.sent_at,
                    "outgoing": m.outgoing,
                    "kind": m.kind,
                    "body": String::from_utf8_lossy(&m.body),
                })
            })
            .collect();
        Ok(serde_json::to_vec(&json).expect("json"))
    }

    /// Restores messages from [`ChainStore::export_history`] output on a
    /// recovered device. Rows that already exist are kept.
    pub fn import_history(&self, history: Vec<u8>, viewer_user_id: String) -> Result<u32> {
        let items: Vec<Value> = serde_json::from_slice(&history).map_err(invalid)?;
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
        let mut n = 0;
        for v in items {
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
            let conv = s("conversation_id");
            let sender = s("sender_user_id");
            let m = StoredMessage {
                conversation_id: conv.clone(),
                local_id: s("local_id"),
                seq: v.get("seq").and_then(Value::as_u64),
                outgoing: sender == viewer_user_id,
                sender_user_id: sender,
                sender_device_id: s("sender_device_id"),
                sent_at: v.get("sent_at").and_then(Value::as_u64).unwrap_or(0),
                kind: s("kind"),
                body: s("body").into_bytes(),
            };
            // Restored conversations are read-only history until a member
            // re-adds this device; the cursor stays at 0 until the welcome.
            tx.execute(
                "INSERT OR IGNORE INTO conversations (id, last_seq, joined_at, updated_at) VALUES (?1, 0, ?2, ?2)",
                params![conv, m.sent_at as i64],
            )
            .map_err(storage)?;
            n += self.insert_message(&tx, &m)? as u32;
            touch(&tx, &conv, m.sent_at)?;
        }
        tx.commit().map_err(storage)?;
        Ok(n)
    }
}

type RawRow = (String, String, Option<i64>, String, String, i64, bool, String, Vec<u8>);

fn row_to_raw(r: &rusqlite::Row) -> rusqlite::Result<RawRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?))
}

impl ChainStore {
    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn cache_lock(&self) -> std::sync::MutexGuard<'_, Option<Cache>> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Runs `f` inside an immediate transaction with an up-to-date device.
    /// When `mutates`, the device state is saved before commit. On any error
    /// the cache is dropped, so the next call reloads the committed state.
    fn with_device<T>(&self, mutates: bool, f: impl FnOnce(&rusqlite::Transaction, &Arc<ChainDevice>) -> Result<T>) -> Result<T> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(storage)?;
        let mut cache = self.cache_lock();
        let version = get_version(&tx)?;
        let fresh = matches!(&*cache, Some(c) if c.version == version);
        if !fresh {
            let sealed = get_kv(&tx, "device_state")?.ok_or_else(|| ChainError::NotFound("device not initialized".into()))?;
            let state = Zeroizing::new(open_with(&self.key, b"device_state", &sealed)?);
            *cache = Some(Cache { version, device: ChainDevice::restore(state.to_vec())? });
        }
        let device = cache.as_ref().expect("cache filled").device.clone();
        let result = f(&tx, &device);
        match result {
            Ok(v) => {
                if mutates {
                    let new_version = self.save_state(&tx, &device)?;
                    tx.commit().map_err(|e| {
                        *cache = None;
                        storage(e)
                    })?;
                    cache.as_mut().expect("cache filled").version = new_version;
                } else {
                    tx.commit().map_err(storage)?;
                }
                Ok(v)
            }
            Err(e) => {
                *cache = None;
                Err(e)
            }
        }
    }

    fn save_state(&self, tx: &rusqlite::Transaction, device: &ChainDevice) -> Result<i64> {
        let state = Zeroizing::new(device.export_state());
        let sealed = seal_with(&self.key, b"device_state", &state)?;
        let version = get_version(tx)? + 1;
        tx.execute(
            "INSERT INTO kv (k, v) VALUES ('device_state', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            [sealed],
        )
        .map_err(storage)?;
        tx.execute(
            "INSERT INTO kv (k, v) VALUES ('state_version', ?1) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            [version],
        )
        .map_err(storage)?;
        Ok(version)
    }

    fn insert_message(&self, conn: &Connection, m: &StoredMessage) -> Result<bool> {
        let aad = format!("message:{}:{}", m.conversation_id, m.local_id);
        let sealed = seal_with(&self.key, aad.as_bytes(), &m.body)?;
        let n = conn
            .execute(
                "INSERT OR IGNORE INTO messages
                 (conversation_id, local_id, seq, sender_user_id, sender_device_id, sent_at, outgoing, kind, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    m.conversation_id,
                    m.local_id,
                    m.seq.map(|s| s as i64),
                    m.sender_user_id,
                    m.sender_device_id,
                    m.sent_at as i64,
                    m.outgoing,
                    m.kind,
                    sealed
                ],
            )
            .map_err(storage)?;
        Ok(n > 0)
    }

    fn decrypt_raw(&self, r: RawRow) -> Result<StoredMessage> {
        let aad = format!("message:{}:{}", r.0, r.1);
        let body = open_with(&self.key, aad.as_bytes(), &r.8)?;
        Ok(StoredMessage {
            conversation_id: r.0,
            local_id: r.1,
            seq: r.2.map(|s| s as u64),
            sender_user_id: r.3,
            sender_device_id: r.4,
            sent_at: r.5 as u64,
            outgoing: r.6,
            kind: r.7,
            body,
        })
    }

    fn query_messages(&self, conn: &Connection, conversation_id: &str, before: Option<String>, limit: u32) -> Result<Vec<StoredMessage>> {
        let before_rowid: i64 = match before {
            Some(local_id) => conn
                .query_row(
                    "SELECT rowid FROM messages WHERE conversation_id = ?1 AND local_id = ?2",
                    params![conversation_id, local_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?
                .unwrap_or(i64::MAX),
            None => i64::MAX,
        };
        let mut stmt = conn
            .prepare(
                "SELECT conversation_id, local_id, seq, sender_user_id, sender_device_id, sent_at, outgoing, kind, body
                 FROM messages WHERE conversation_id = ?1 AND rowid < ?2 ORDER BY rowid DESC LIMIT ?3",
            )
            .map_err(storage)?;
        let raws = stmt
            .query_map(params![conversation_id, before_rowid, limit], row_to_raw)
            .map_err(storage)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(storage)?;
        raws.into_iter().map(|r| self.decrypt_raw(r)).collect()
    }
}

fn get_kv(conn: &Connection, k: &str) -> Result<Option<Vec<u8>>> {
    conn.query_row("SELECT v FROM kv WHERE k = ?1", [k], |r| r.get(0))
        .optional()
        .map_err(storage)
}

fn get_version(conn: &Connection) -> Result<i64> {
    let v: Option<i64> = conn
        .query_row("SELECT v FROM kv WHERE k = 'state_version'", [], |r| r.get(0))
        .optional()
        .map_err(storage)?;
    Ok(v.unwrap_or(0))
}

fn advance_cursor(conn: &Connection, conversation_id: &str, seq: u64) -> Result<()> {
    conn.execute(
        "UPDATE conversations SET last_seq = MAX(last_seq, ?1) WHERE id = ?2",
        params![seq as i64, conversation_id],
    )
    .map_err(storage)?;
    Ok(())
}

fn touch(conn: &Connection, conversation_id: &str, at: u64) -> Result<()> {
    conn.execute(
        "UPDATE conversations SET updated_at = MAX(updated_at, ?1) WHERE id = ?2",
        params![at as i64, conversation_id],
    )
    .map_err(storage)?;
    Ok(())
}

fn body_id(body: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let id = v.get("id")?.as_str()?;
    (!id.is_empty() && id.len() <= 100).then(|| id.to_string())
}

fn system_message(conversation_id: &str, seq: u64, sent_at: u64, by: &DeviceCertificate, body: Vec<u8>) -> StoredMessage {
    StoredMessage {
        conversation_id: conversation_id.to_string(),
        local_id: format!("system-{seq}"),
        seq: Some(seq),
        sender_user_id: by.user_id.clone(),
        sender_device_id: by.device_id.clone(),
        sent_at,
        outgoing: false,
        kind: "system".into(),
        body,
    }
}
