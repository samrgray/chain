-- Everything binary is base64 text. Nothing here is message plaintext.

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  account_public_key TEXT NOT NULL,
  is_admin INTEGER NOT NULL DEFAULT 0,
  recovery_token_hash TEXT NOT NULL,
  sealed_account TEXT NOT NULL,
  recovery_failures INTEGER NOT NULL DEFAULT 0,
  recovery_locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE invites (
  code_hash TEXT PRIMARY KEY,
  created_by TEXT,
  created_at INTEGER NOT NULL,
  used_by TEXT,
  used_at INTEGER
);

CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  cert TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  platform TEXT NOT NULL,
  push_token TEXT,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX devices_user ON devices(user_id);

CREATE TABLE challenges (
  nonce TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE TABLE key_packages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES devices(id),
  data TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX key_packages_device ON key_packages(device_id);

CREATE TABLE conversations (
  id TEXT PRIMARY KEY,
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE conversation_members (
  conversation_id TEXT NOT NULL REFERENCES conversations(id),
  user_id TEXT NOT NULL REFERENCES users(id),
  PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX members_user ON conversation_members(user_id);

CREATE TABLE welcomes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES devices(id),
  conversation_id TEXT NOT NULL,
  -- Sequence number of the commit that added the device; it reads from there.
  seq INTEGER NOT NULL,
  data TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX welcomes_device ON welcomes(device_id);

CREATE TABLE backups (
  user_id TEXT NOT NULL REFERENCES users(id),
  label TEXT NOT NULL,
  data TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, label)
);

-- Encrypted attachments live in R2; this tracks sizes for the storage cap.
CREATE TABLE attachments (
  id TEXT PRIMARY KEY,
  owner TEXT NOT NULL,
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

-- Monthly operation counts (period = 'YYYY-MM', UTC) for the R2 caps.
CREATE TABLE usage_counters (
  period TEXT NOT NULL,
  name TEXT NOT NULL,
  value INTEGER NOT NULL,
  PRIMARY KEY (period, name)
);
