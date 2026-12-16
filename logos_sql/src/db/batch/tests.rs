use lb_zone_sdk::node_types::{MsgId, Slot};
use rusqlite::Connection;
use tempfile::TempDir;

use super::{MAX_REJECTIONS, processed_rejection};
use crate::{
    Error, PublicationConfig,
    db::{
        ApplyTarget,
        tests::{MAX_INSCRIPTION_SIZE, open_databases},
    },
    protocol::{CapturedFunctionCalls, ChannelBatch, ChannelWrite, Statement, Transaction, TxId},
    publication::Publication,
    replay::{MAX_SQL_STEPS, SQL_PROGRESS_INTERVAL},
};

fn write(sql: &str) -> ChannelWrite {
    ChannelWrite {
        tx_id: TxId::generate(),
        transaction: Transaction::new(vec![Statement::new(sql.to_owned(), vec![]).unwrap()])
            .unwrap(),
        captured_function_calls: CapturedFunctionCalls::empty(),
    }
}

fn count(db: &Connection) -> i64 {
    db.query_row("SELECT count(*) FROM items", [], |row| row.get(0))
        .unwrap()
}

fn repeated_statement(sql: &str, times: usize) -> ChannelWrite {
    let mut member = write(sql);
    let statement = member.transaction.statements()[0].clone();
    member.transaction = Transaction::new(vec![statement; times]).unwrap();
    member
}

fn short_statement_capacity() -> usize {
    usize::try_from(MAX_SQL_STEPS / SQL_PROGRESS_INTERVAL as u64).unwrap()
}

#[test]
fn a_publication_exactly_at_the_step_limit_replays_without_rejection() {
    let author_dir = TempDir::new().unwrap();
    let mut author = open_databases(author_dir.path()).unwrap();
    let inserts = short_statement_capacity() - 1;
    for write in [
        write("CREATE TABLE items(value INTEGER)"),
        repeated_statement("INSERT INTO items VALUES (1)", inserts),
        write("INSERT INTO items VALUES (2)"),
    ] {
        author
            .commit_local_write(write.tx_id, &write.transaction, MAX_INSCRIPTION_SIZE)
            .unwrap();
    }

    let publication = Publication::prepare(
        author.pending_writes().unwrap(),
        PublicationConfig::default().max_transactions,
        MAX_INSCRIPTION_SIZE,
    )
    .unwrap()
    .unwrap();
    assert_eq!(publication.writes.len(), 2);
    let steps: u64 = publication.writes.iter().map(|write| write.steps).sum();
    assert_eq!(steps, MAX_SQL_STEPS);

    let replica_dir = TempDir::new().unwrap();
    let mut replica = open_databases(replica_dir.path()).unwrap();
    let writes = ChannelBatch::decode(&publication.payload)
        .unwrap()
        .into_writes();
    let target = ApplyTarget::LibAndLive(Slot::from(5));
    replica
        .apply_batch(MsgId::from([1; 32]), &writes, target)
        .unwrap();

    assert_eq!(replica.rejected_write_count().unwrap(), 0);
    assert_eq!(count(&replica.live), i64::try_from(inserts).unwrap());
    assert_eq!(count(&replica.lib), count(&replica.live));
}

#[test]
fn redelivery_and_rebuild_preserve_individual_rejections() {
    let dir = TempDir::new().unwrap();
    let mut db = open_databases(dir.path()).unwrap();
    let msg = MsgId::from([1; 32]);
    // The first write would succeed if retried after the table was created.
    let writes = [
        write("INSERT INTO items VALUES (1)"),
        write("CREATE TABLE items(value INTEGER)"),
        write("INSERT INTO items VALUES (2)"),
    ];

    db.apply_batch(msg, &writes, ApplyTarget::Live).unwrap();
    assert_eq!(count(&db.live), 1);
    assert_eq!(db.rejected_write_count().unwrap(), 1);
    drop(db);

    let mut db = open_databases(dir.path()).unwrap();
    db.apply_batch(msg, &writes, ApplyTarget::Live).unwrap();
    assert_eq!(count(&db.live), 1);

    let mut rebuild = db.begin_live_rebuild().unwrap();
    db.apply_batch(msg, &writes, ApplyTarget::Rebuild(&mut rebuild))
        .unwrap();
    db.finish_live_rebuild(rebuild).unwrap();
    assert_eq!(count(&db.live), 1);

    db.apply_batch(msg, &writes, ApplyTarget::LibAndLive(Slot::from(5)))
        .unwrap();
    assert_eq!(count(&db.lib), 1);
    assert_eq!(count(&db.live), 1);
    assert_eq!(db.rejected_write_count().unwrap(), 1);

    db.apply_batch(
        MsgId::from([2; 32]),
        &[write("INSERT INTO items VALUES (3)")],
        ApplyTarget::Live,
    )
    .unwrap();
    assert_eq!(count(&db.live), 2);
}

#[test]
fn rejected_work_still_consumes_the_inscription_budget() {
    // The failed statement uses the last interval. The next write puts
    // the entire inscription over budget before it can start.
    assert_budget_rejection(&[
        repeated_statement(
            "INSERT INTO items VALUES (1)",
            short_statement_capacity() - 1,
        ),
        write("INSERT INTO missing VALUES (1)"),
        write("INSERT INTO items VALUES (2)"),
    ]);
}

#[test]
fn budget_interrupts_roll_back_earlier_writes_for_both_reads_and_inserts() {
    for statement in [
        "SELECT x FROM c WHERE x < 0",
        "INSERT INTO items SELECT sum(x) FROM c",
    ] {
        let sql = format!(
            "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x < 1000000)
             {statement}"
        );
        assert_budget_rejection(&[
            write("INSERT INTO items VALUES (1)"),
            write(&sql),
            write("INSERT INTO items VALUES (2)"),
        ]);
    }
}

fn assert_budget_rejection(writes: &[ChannelWrite]) {
    let dir = TempDir::new().unwrap();
    let mut db = open_databases(dir.path()).unwrap();
    for database in [&db.lib, &db.live] {
        database
            .execute("CREATE TABLE items(value INTEGER)", [])
            .unwrap();
    }

    let msg = MsgId::from([1; 32]);
    db.apply_batch(msg, writes, ApplyTarget::LibAndLive(Slot::from(5)))
        .unwrap();

    for database in [&db.lib, &db.live] {
        assert_eq!(count(database), 0);
        assert!(processed_rejection(database, msg).unwrap());
    }
    assert_eq!(db.rejected_write_count().unwrap(), 1);
    let reason: String = db
        .control
        .query_row(
            "SELECT reason FROM __logos_sql_rejected_writes WHERE this_msg = ?1 AND tx_id IS NULL",
            [msg.as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(reason, Error::ExecutionBudgetExceeded.to_string());

    db.apply_batch(
        MsgId::from([2; 32]),
        &[write("INSERT INTO items VALUES (3)")],
        ApplyTarget::LibAndLive(Slot::from(6)),
    )
    .unwrap();
    assert_eq!(count(&db.lib), 1);
    assert_eq!(count(&db.live), 1);
}

#[test]
fn deferred_foreign_keys_cannot_be_satisfied_by_a_later_write() {
    let dir = TempDir::new().unwrap();
    let mut db = open_databases(dir.path()).unwrap();
    let writes = [
        write("CREATE TABLE parent(id INTEGER PRIMARY KEY)"),
        write("CREATE TABLE items(id INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED)"),
        write("INSERT INTO items VALUES (1)"),
        write("INSERT INTO parent VALUES (1)"),
        write("INSERT INTO items VALUES (1)"),
    ];

    db.apply_batch(
        MsgId::from([2; 32]),
        &writes,
        ApplyTarget::LibAndLive(Slot::from(5)),
    )
    .unwrap();

    assert_eq!(count(&db.live), 1);
    assert_eq!(count(&db.lib), 1);
    assert_eq!(db.rejected_write_count().unwrap(), 1);
}

#[test]
fn sqlite_rollback_cannot_leave_a_suffix_running_outside_the_batch() {
    let dir = TempDir::new().unwrap();
    let mut db = open_databases(dir.path()).unwrap();
    db.live
        .execute("CREATE TABLE items(id INTEGER PRIMARY KEY)", [])
        .unwrap();
    let writes = [
        write("INSERT INTO items VALUES (1)"),
        write("INSERT OR ROLLBACK INTO items VALUES (1)"),
        write("INSERT INTO items VALUES (2)"),
    ];

    db.apply_batch(MsgId::from([1; 32]), &writes, ApplyTarget::Live)
        .unwrap();

    assert_eq!(count(&db.live), 0);
    assert_eq!(db.rejected_write_count().unwrap(), 1);
    db.apply_batch(
        MsgId::from([2; 32]),
        &[write("INSERT INTO items VALUES (3)")],
        ApplyTarget::Live,
    )
    .unwrap();
    assert_eq!(count(&db.live), 1);
}

#[test]
fn pruning_diagnostics_keeps_the_decision_until_after_finality() {
    let dir = TempDir::new().unwrap();
    let mut db = open_databases(dir.path()).unwrap();
    let msg = MsgId::from([1; 32]);
    let rejected = write("INSERT INTO items VALUES (1)");
    db.apply_batch(msg, std::slice::from_ref(&rejected), ApplyTarget::Live)
        .unwrap();

    let failures: Vec<_> = std::iter::repeat_with(|| write("INSERT INTO missing VALUES (1)"))
        .take(MAX_REJECTIONS)
        .collect();
    db.apply_batch(MsgId::from([2; 32]), &failures, ApplyTarget::Live)
        .unwrap();

    assert_eq!(db.rejected_write_count().unwrap(), MAX_REJECTIONS as i64);
    let old: i64 = db
        .control
        .query_row(
            "SELECT count(*) FROM __logos_sql_rejected_writes WHERE this_msg = ?1",
            [msg.as_ref()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(old, 0);
    assert!(
        db.live_processed_batch(msg, std::slice::from_ref(&rejected))
            .unwrap()
    );

    db.apply_batch(msg, &[rejected], ApplyTarget::LibAndLive(Slot::from(5)))
        .unwrap();
    db.prune_finalized_rejections(Slot::from(5));
    assert!(processed_rejection(&db.live, msg).unwrap());
    db.prune_finalized_rejections(Slot::from(6));
    assert!(!processed_rejection(&db.live, msg).unwrap());
    assert!(!processed_rejection(&db.lib, msg).unwrap());
    assert!(processed_rejection(&db.live, MsgId::from([2; 32])).unwrap());
}

#[test]
fn a_partial_commit_retries_only_the_unfinished_database() {
    let dir = TempDir::new().unwrap();
    let mut db = open_databases(dir.path()).unwrap();
    let msg = MsgId::from([1; 32]);
    let writes = [
        write("INSERT INTO items VALUES (1)"),
        write("CREATE TABLE items(value INTEGER)"),
    ];
    db.live
        .execute_batch(
            "CREATE TRIGGER stop_live BEFORE INSERT ON __logos_sql_rejected_batches
         BEGIN SELECT RAISE(ABORT, 'fail before the LIVE commit'); END",
        )
        .unwrap();

    let result = db.apply_batch(msg, &writes, ApplyTarget::LibAndLive(Slot::from(5)));
    assert!(matches!(result, Err(Error::Database(_))));
    assert!(processed_rejection(&db.lib, msg).unwrap());
    assert!(!processed_rejection(&db.live, msg).unwrap());
    drop(db);

    let mut db = open_databases(dir.path()).unwrap();
    db.live.execute_batch("DROP TRIGGER stop_live").unwrap();
    db.apply_batch(msg, &writes, ApplyTarget::LibAndLive(Slot::from(5)))
        .unwrap();
    assert_eq!(count(&db.lib), 0);
    assert_eq!(count(&db.live), 0);
}
