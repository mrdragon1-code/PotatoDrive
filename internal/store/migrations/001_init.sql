CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    is_admin      INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    disabled      INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    created_at    INTEGER NOT NULL
) STRICT;

CREATE TABLE groups (
    id   INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE
) STRICT;

CREATE TABLE memberships (
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
) STRICT;

CREATE TABLE shares (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    root       TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

-- One rule per principal per share. Exactly one of user_id and group_id is set.
CREATE TABLE share_acl (
    share_id INTEGER NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    user_id  INTEGER REFERENCES users(id) ON DELETE CASCADE,
    group_id INTEGER REFERENCES groups(id) ON DELETE CASCADE,
    level    INTEGER NOT NULL CHECK (level BETWEEN 1 AND 3),
    deny     INTEGER NOT NULL DEFAULT 0 CHECK (deny IN (0, 1)),
    CHECK ((user_id IS NULL) <> (group_id IS NULL))
) STRICT;

CREATE UNIQUE INDEX share_acl_user  ON share_acl (share_id, user_id)  WHERE user_id  IS NOT NULL;
CREATE UNIQUE INDEX share_acl_group ON share_acl (share_id, group_id) WHERE group_id IS NOT NULL;
CREATE INDEX share_acl_by_user  ON share_acl (user_id)  WHERE user_id  IS NOT NULL;
CREATE INDEX share_acl_by_group ON share_acl (group_id) WHERE group_id IS NOT NULL;
CREATE INDEX memberships_by_group ON memberships (group_id);
