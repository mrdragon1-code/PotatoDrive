-- WebAuthn user handles: one random value per user, sent to authenticators
-- instead of anything that identifies the account.
CREATE TABLE webauthn_users (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    handle  BLOB NOT NULL UNIQUE CHECK (length(handle) BETWEEN 16 AND 64)
) STRICT;

-- Passkeys. credential_id, rp_id and user_id are columns of their own so a
-- login can find the record without decoding it; data is the library's JSON
-- record of the credential (public key, flags, sign count, attestation).
CREATE TABLE passkeys (
    id            INTEGER PRIMARY KEY,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    rp_id         TEXT NOT NULL,
    credential_id BLOB NOT NULL,
    name          TEXT NOT NULL,
    data          BLOB NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER,
    UNIQUE (rp_id, credential_id)
) STRICT;

CREATE INDEX passkeys_by_user ON passkeys (user_id, rp_id);
