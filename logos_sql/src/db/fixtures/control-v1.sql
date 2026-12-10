CREATE TABLE __logos_sql_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    channel_id BLOB NOT NULL CHECK (length(channel_id) = 32),
    checkpoint BLOB,
    rebuild_required INTEGER NOT NULL DEFAULT 0 CHECK (rebuild_required IN (0, 1))
) STRICT;

CREATE TABLE __logos_sql_rejected_writes (
    this_msg BLOB NOT NULL CHECK (length(this_msg) = 32),
    tx_id BLOB CHECK (tx_id IS NULL OR length(tx_id) = 32),
    reason TEXT NOT NULL,
    UNIQUE (this_msg, tx_id)
) STRICT;

CREATE UNIQUE INDEX __logos_sql_rejected_payloads
ON __logos_sql_rejected_writes(this_msg) WHERE tx_id IS NULL;

CREATE TABLE __logos_sql_local_writes (
    this_msg BLOB NOT NULL CHECK (length(this_msg) = 32),
    tx_id BLOB PRIMARY KEY CHECK (length(tx_id) = 32),
    content_digest BLOB NOT NULL CHECK (length(content_digest) = 32)
) STRICT;

CREATE INDEX __logos_sql_local_write_positions
ON __logos_sql_local_writes(this_msg);

CREATE TABLE __logos_sql_write_statuses (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    tx_id BLOB NOT NULL UNIQUE CHECK (length(tx_id) = 32),
    status TEXT NOT NULL CHECK (status IN ('live', 'displaced', 'finalized')),
    displacement_id BLOB,
    displacement_reason TEXT,
    displacement_payload BLOB,
    displacement_handled INTEGER NOT NULL DEFAULT 1 CHECK (displacement_handled IN (0, 1))
) STRICT;

CREATE INDEX __logos_sql_unhandled_displacements
ON __logos_sql_write_statuses(sequence) WHERE displacement_handled = 0;
