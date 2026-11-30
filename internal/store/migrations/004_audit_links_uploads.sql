-- Audit log. Each row carries an HMAC over the previous row's MAC and its own
-- fields, so a row cannot be changed, inserted or removed in the middle
-- without the server's key and without breaking every MAC after it.
-- actor_id has no foreign key: the record must outlive the account.
CREATE TABLE audit_log (
    id       INTEGER PRIMARY KEY,
    at       INTEGER NOT NULL,
    actor_id INTEGER,
    actor    TEXT NOT NULL,
    ip       TEXT NOT NULL,
    action   TEXT NOT NULL,
    target   TEXT NOT NULL,
    outcome  TEXT NOT NULL,
    detail   TEXT NOT NULL,
    mac      BLOB NOT NULL CHECK (length(mac) = 32)
) STRICT;

-- Public links to a file or folder in a share. Only the SHA-256 of the token
-- is stored. A link works only while its creator may still do what it allows.
CREATE TABLE share_links (
    id            INTEGER PRIMARY KEY,
    token_hash    BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    share_id      INTEGER NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    path          TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('download', 'upload')),
    created_by    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    password_hash TEXT,
    expires_at    INTEGER,
    max_downloads INTEGER CHECK (max_downloads > 0),
    downloads     INTEGER NOT NULL DEFAULT 0,
    -- Upload links only: a quota on what may be dropped through the link.
    max_upload_bytes INTEGER CHECK (max_upload_bytes > 0),
    max_upload_files INTEGER CHECK (max_upload_files > 0),
    uploaded_bytes   INTEGER NOT NULL DEFAULT 0,
    uploaded_files   INTEGER NOT NULL DEFAULT 0,
    revoked       INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    created_at    INTEGER NOT NULL
) STRICT;

CREATE INDEX share_links_by_share ON share_links (share_id);

-- Resumable uploads in progress. tmp is the temporary file in the target's
-- folder; received is how many bytes it holds.
CREATE TABLE uploads (
    id         TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    share_id   INTEGER NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    target     TEXT NOT NULL,
    tmp        TEXT NOT NULL,
    size       INTEGER NOT NULL CHECK (size >= 0),
    received   INTEGER NOT NULL DEFAULT 0 CHECK (received >= 0 AND received <= size),
    overwrite  INTEGER NOT NULL CHECK (overwrite IN (0, 1)),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE INDEX uploads_by_updated ON uploads (updated_at);
CREATE INDEX uploads_by_user ON uploads (user_id);
CREATE INDEX uploads_by_share ON uploads (share_id);
