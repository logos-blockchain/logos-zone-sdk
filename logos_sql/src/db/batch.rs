//! Apply one inscription atomically in each replica database.

use lb_zone_sdk::node_types::MsgId;
use rusqlite::{Connection, Savepoint, Transaction, params};

use super::{
    ApplicationHooks, FunctionOverrides, INSERT_APPLIED_WRITE, INSERT_REJECTED_WRITE,
    ReplicatedDatabase, apply_statements, is_deterministic_sql_error, is_write_applied,
};
use crate::{
    error::Error,
    protocol::{ChannelWrite, MAX_BATCH_WRITES, TxId},
    replay::MAX_SQL_STEPS,
};

#[cfg(test)]
mod tests;

const TARGET: &str = lb_log_targets::logos_sql::APPLIER;

// Diagnostic history is independent of replay. Keep at most one full
// batch of recent errors, including malformed inscriptions.
const MAX_REJECTIONS: usize = MAX_BATCH_WRITES;
const MAX_REASON_BYTES: usize = 512;

const RECORD_BATCH: &str = "
    INSERT INTO __logos_sql_rejected_batches (this_msg, finalized_at)
    VALUES (?1, ?2) ON CONFLICT DO NOTHING
";

const PRUNE_DIAGNOSTICS: &str = "
    DELETE FROM __logos_sql_rejected_writes
    WHERE rowid <= (
        SELECT rowid FROM __logos_sql_rejected_writes
        ORDER BY rowid DESC LIMIT 1 OFFSET ?1
    )
";

pub(super) struct Rejection {
    tx_id: Option<TxId>,
    reason: Box<str>,
}

impl Rejection {
    pub(super) fn new(tx_id: Option<TxId>, error: &Error) -> Self {
        let mut reason = error.to_string();
        reason.truncate(reason.floor_char_boundary(MAX_REASON_BYTES));

        Self {
            tx_id,
            reason: reason.into_boxed_str(),
        }
    }
}

pub(super) fn record_rejections(
    control: &Connection,
    msg: MsgId,
    rejected: &[Rejection],
) -> Result<(), Error> {
    let Some(first) = rejected.first() else {
        return Ok(());
    };

    let transaction = control.unchecked_transaction()?;
    {
        let mut insert = transaction.prepare(INSERT_REJECTED_WRITE)?;
        for rejection in rejected {
            let id = rejection.tx_id.as_ref().map(AsRef::as_ref);
            insert.execute(params![msg.as_ref(), id, rejection.reason.as_ref()])?;
        }
    }

    transaction.execute(PRUNE_DIAGNOSTICS, [MAX_REJECTIONS])?;
    transaction.commit()?;

    tracing::warn!(
        target: TARGET,
        this_msg = %msg,
        count = rejected.len(),
        first_error = %first.reason,
        "channel SQL rejected"
    );
    Ok(())
}

// Later writes can change whether an earlier write would succeed on retry.
// Remember the decision in each database, even if they commit separately.
pub(super) fn processed_rejection(db: &Connection, msg: MsgId) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM __logos_sql_rejected_batches WHERE this_msg = ?1)",
        [msg.as_ref()],
        |row| row.get(0),
    )?)
}

pub(super) fn replay_batch(
    databases: &mut [&mut ReplicatedDatabase],
    msg: MsgId,
    writes: &[ChannelWrite],
    finalized: Option<u64>,
) -> Result<Vec<Rejection>, Error> {
    let mut batches = Vec::new();
    for db in &mut *databases {
        if processed_rejection(db, msg)? {
            if let Some(slot) = finalized {
                db.execute(
                    "UPDATE __logos_sql_rejected_batches SET finalized_at = ?2 WHERE this_msg = ?1",
                    params![msg.as_ref(), slot],
                )?;
            }
            continue;
        }

        batches.push(Batch::begin(db)?);
    }

    if batches.is_empty() {
        return Ok(Vec::new());
    }

    let rejected = match apply_writes(&mut batches, writes) {
        Ok(rejected) => rejected,
        Err(error) if error.is_rejection() => {
            // Roll back every open transaction before recording the rejection.
            // SQLite may already have rolled back an interrupted write.
            drop(batches);
            for db in databases {
                db.execute(RECORD_BATCH, params![msg.as_ref(), finalized])?;
            }
            return Ok(vec![Rejection::new(None, &error)]);
        }
        Err(error) => return Err(error),
    };

    for batch in batches {
        if !rejected.is_empty() {
            batch
                .transaction
                .execute(RECORD_BATCH, params![msg.as_ref(), finalized])?;
        }
        batch.transaction.commit()?;
    }

    Ok(rejected)
}

fn apply_writes(
    batches: &mut [Batch<'_>],
    writes: &[ChannelWrite],
) -> Result<Vec<Rejection>, Error> {
    let mut rejected = Vec::new();
    for write in writes {
        if let Err(error) = apply_write(batches, write) {
            // The budget belongs to the whole inscription, even when an
            // interrupted read leaves the transaction open.
            if !error.is_rejection()
                || matches!(error, Error::ExecutionBudgetExceeded)
                || batches
                    .iter()
                    .any(|batch| batch.transaction.is_autocommit())
            {
                return Err(error);
            }

            rejected.push(Rejection::new(Some(write.tx_id), &error));
        }
    }

    Ok(rejected)
}

fn apply_write(batches: &mut [Batch<'_>], write: &ChannelWrite) -> Result<(), Error> {
    let digest = write.content_digest();
    // Hold both savepoints until the write succeeds on every target.
    // Dropping either unfinished savepoint rolls back just this write.
    let mut savepoints = Vec::with_capacity(batches.len());
    for batch in batches {
        if let Some(savepoint) = batch.apply(write, &digest)? {
            savepoints.push(savepoint);
        }
    }
    for savepoint in savepoints {
        savepoint.commit()?;
    }
    Ok(())
}

struct Batch<'a> {
    transaction: Transaction<'a>,
    functions: &'a mut FunctionOverrides,
    hooks: &'a ApplicationHooks,
}

impl<'a> Batch<'a> {
    fn begin(db: &'a mut ReplicatedDatabase) -> Result<Self, Error> {
        db.hooks.reset_budget();
        Ok(Self {
            transaction: db.connection.transaction()?,
            functions: &mut db.functions,
            hooks: &db.hooks,
        })
    }

    fn apply(
        &mut self,
        write: &ChannelWrite,
        digest: &[u8; 32],
    ) -> Result<Option<Savepoint<'_>>, Error> {
        if is_write_applied(&self.transaction, write.tx_id, digest)? {
            return Ok(None);
        }

        if self.hooks.steps() >= MAX_SQL_STEPS {
            return Err(Error::ExecutionBudgetExceeded);
        }

        let savepoint = self.transaction.savepoint()?;
        let replay = self.functions.replay(&write.captured_function_calls);
        let result = apply_statements(&savepoint, self.hooks, &write.transaction);

        match result {
            Err(Error::Database(_)) if replay.failed() => {
                return Err(Error::InvalidPayload(
                    "captured SQLite function call does not match replay",
                ));
            }
            Err(Error::Database(error)) if is_deterministic_sql_error(&error) => {
                return Err(Error::RejectedSql(error));
            }
            result => result?,
        }
        replay.finish()?;
        check_deferred_constraints(&savepoint)?;

        savepoint.execute(INSERT_APPLIED_WRITE, params![write.tx_id.as_ref(), digest])?;
        Ok(Some(savepoint))
    }
}

// RELEASE on a nested savepoint allows a deferred violation to escape into
// the next write. Check the same counter SQLite would check at COMMIT.
fn check_deferred_constraints(db: &Connection) -> Result<(), Error> {
    use libsqlite3_sys::{SQLITE_DBSTATUS_DEFERRED_FKS, SQLITE_OK, sqlite3_db_status};

    let mut pending = 0;
    let mut highwater = 0;
    // SAFETY: the handle stays borrowed from this open connection and
    // is used only for the synchronous status query below.
    let handle = unsafe { db.handle() };
    // SAFETY: SQLite does not retain the two distinct writable outputs.
    let status = unsafe {
        sqlite3_db_status(
            handle,
            SQLITE_DBSTATUS_DEFERRED_FKS,
            &raw mut pending,
            &raw mut highwater,
            0,
        )
    };
    if status != SQLITE_OK {
        return Err(Error::InvalidLocalState(
            "cannot read SQLite constraint status",
        ));
    }
    if pending != 0 {
        return Err(Error::InvalidPayload(
            "write violates a deferred foreign key",
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn apply_one(
    databases: &mut [&mut ReplicatedDatabase],
    write: &ChannelWrite,
) -> Result<(), Error> {
    let mut batches = databases
        .iter_mut()
        .map(|db| Batch::begin(db))
        .collect::<Result<Vec<_>, _>>()?;
    apply_write(&mut batches, write)?;
    for batch in batches {
        batch.transaction.commit()?;
    }
    Ok(())
}
