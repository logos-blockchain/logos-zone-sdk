//! Crate error type.

use std::path::PathBuf;

// SqlInputError's display includes the entire statement. Keep it out of
// rejection records and logs while preserving the source error for callers.
fn rejection_reason(error: &rusqlite::Error) -> String {
    match error {
        rusqlite::Error::SqlInputError { offset, .. } => {
            format!("SQL input error at byte offset {offset}")
        }
        _ => error.to_string(),
    }
}

/// Errors returned by the `λSQL` library.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// This instance follows channel history but does not publish writes.
    #[error("this Logos SQL instance is read-only")]
    ReadOnly,

    /// Local displacements need an application decision before new writes.
    #[error("handle displaced writes before submitting new writes")]
    UnhandledDisplacements,

    /// The selected displacement was handled, cleared, or replaced.
    #[error("displacement is no longer awaiting handling; refresh the displacement list")]
    StaleDisplacement,

    /// A participant state file or directory could not be accessed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// The local `SQLite` database could not be opened or written.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// The participant-local `ZoneSDK` checkpoint could not be encoded or
    /// decoded.
    #[error("checkpoint error: {0}")]
    Checkpoint(#[from] lb_zone_sdk::sequencer::CheckpointError),

    /// The zone sequencer reported an error.
    #[error("sequencer error: {0}")]
    Sequencer(#[from] lb_zone_sdk::sequencer::Error),

    /// A submitted transaction is outside the currently supported shape.
    #[error("invalid transaction: {0}")]
    InvalidTransaction(&'static str),

    /// A bound parameter is malformed.
    #[error("invalid SQL parameter: {0}")]
    InvalidParameter(&'static str),

    /// A bound parameter uses a `SQLite` representation that cannot be
    /// replayed.
    #[error("SQL parameter representation is not supported by \u{3bb}SQL")]
    UnsupportedParameter,

    /// The linked `SQLite` build cannot replay the supported payload version.
    #[error("SQLite build is incompatible with Logos SQL payload v{payload_version}: {detail}")]
    UnsupportedSqliteBuild {
        payload_version: u16,
        detail: String,
    },

    /// Participant-local bookkeeping is missing or malformed.
    #[error("invalid local state: {0}")]
    InvalidLocalState(&'static str),

    /// The state directory belongs to a different channel.
    #[error("state directory belongs to a different channel. Use a fresh state directory")]
    StateDirectoryChannelMismatch,

    /// An existing database belongs to an unsupported local schema.
    #[error(
        "unsupported local database schema version {found} in {} (supported: {supported}); preserve the old state and use a fresh state directory, or reopen it with a compatible release",
        .path.display()
    )]
    UnsupportedDatabaseVersion {
        path: PathBuf,
        found: i32,
        supported: i32,
    },

    /// The local publication queue is full or its SDK checkpoint needs saving.
    #[error("publication is pending; retry once the local queue can accept writes")]
    PublishPending,

    /// The encoded transaction does not conform to the `λSQL` protocol.
    #[error("invalid \u{3bb}SQL payload: {0}")]
    InvalidPayload(&'static str),

    /// SQL received from the channel was rejected deterministically by
    /// `SQLite`.
    #[error("channel SQL was rejected: {}", rejection_reason(.0))]
    RejectedSql(#[source] rusqlite::Error),

    /// The application transaction exceeded the SQLite execution allowance.
    #[error("SQL transaction exceeded its execution budget")]
    ExecutionBudgetExceeded,

    /// The encoded payload exceeds the inscription limit.
    #[error("transaction is too large for one inscription")]
    InscriptionTooLarge,

    /// No Tokio runtime is active on the calling thread.
    #[error("LogosSql::start must be called from within a Tokio runtime")]
    RuntimeUnavailable,

    /// The sequencer is starting or its latest readiness checkpoint has not
    /// yet been applied.
    #[error("the zone sequencer is not ready to accept writes")]
    SequencerNotReady,

    /// Chain application has halted and new local writes are unsafe.
    #[error("\u{3bb}SQL runtime is halted while applying channel history")]
    RuntimeHalted,

    /// The participant runtime stopped before it could process a command.
    #[error("\u{3bb}SQL runtime is not running")]
    RuntimeStopped,

    /// The runtime task could not be joined.
    #[error("runtime task failed: {0}")]
    RuntimeJoin(#[from] tokio::task::JoinError),
}
