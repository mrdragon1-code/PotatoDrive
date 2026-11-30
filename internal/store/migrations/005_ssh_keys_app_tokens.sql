-- SSH public keys for SFTP. fingerprint is the SHA256 fingerprint, unique
-- across all users, so a key identifies exactly one account.
CREATE TABLE ssh_keys (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    fingerprint  TEXT NOT NULL UNIQUE,
    public_key   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
) STRICT;

CREATE INDEX ssh_keys_by_user ON ssh_keys (user_id);

-- App tokens: passwords for one program, such as a WebDAV drive, that can be
-- revoked on their own. Only the SHA-256 of the token is stored.
CREATE TABLE app_tokens (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
) STRICT;

CREATE INDEX app_tokens_by_user ON app_tokens (user_id);
