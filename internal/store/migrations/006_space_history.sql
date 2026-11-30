-- Daily size of each share, so the overview can say what changed since last
-- week. day is the unix time of 00:00 UTC.
CREATE TABLE space_history (
    day      INTEGER NOT NULL,
    share_id INTEGER NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    bytes    INTEGER NOT NULL CHECK (bytes >= 0),
    files    INTEGER NOT NULL CHECK (files >= 0),
    PRIMARY KEY (day, share_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX space_history_by_share ON space_history (share_id, day);
