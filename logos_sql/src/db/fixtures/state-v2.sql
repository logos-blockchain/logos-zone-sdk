CREATE TABLE __logos_sql_pending_publish (
    sequence INTEGER PRIMARY KEY,
    tx_id BLOB NOT NULL UNIQUE CHECK (length(tx_id) = 32),
    steps INTEGER NOT NULL CHECK (steps > 0),
    payload BLOB NOT NULL
) STRICT;

CREATE TABLE __logos_sql_applied_writes (
    tx_id BLOB PRIMARY KEY CHECK (length(tx_id) = 32),
    content_digest BLOB NOT NULL CHECK (length(content_digest) = 32)
) STRICT;

CREATE TABLE __logos_sql_rejected_batches (
    this_msg BLOB PRIMARY KEY CHECK (length(this_msg) = 32),
    finalized_at INTEGER
) STRICT;
