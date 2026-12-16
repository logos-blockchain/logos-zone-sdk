//! `SQLite` execution rules for the supported Logos SQL payload version.

use std::collections::BTreeSet;

use rusqlite::Connection;

use crate::{
    error::Error,
    protocol::{MAX_BODY_BYTES, PAYLOAD_VERSION},
};

const _: () = assert!(
    PAYLOAD_VERSION == 3,
    "select the SQLite build and limits for the new payload version"
);

// SQLite 3.54.1 as bundled by libsqlite3-sys 0.39.1.
const SQLITE_SOURCE_ID: &str =
    "2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6ca76";
const SQLITE_COMPILE_OPTIONS: &str = include_str!("replay/payload-v3-sqlite-options.txt");

// One allowance per inscription, including failed writes. The publisher
// measures each local transaction against the same limit and packs only
// writes that fit. Each statement costs at least one progress interval.
pub const MAX_SQL_STEPS: u64 = 10_000_000;
pub const SQL_PROGRESS_INTERVAL: i32 = 1_000;

// SQL text, generated values and complete rows share the payload byte limit.
pub const MAX_SQL_BYTES: i32 = MAX_BODY_BYTES as i32;

pub fn check_sqlite_build() -> Result<(), Error> {
    let connection = Connection::open_in_memory()?;
    let source_id: String =
        connection.query_row("SELECT sqlite_source_id()", [], |row| row.get(0))?;

    let mut statement = connection.prepare("PRAGMA compile_options")?;
    let options = statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;

    validate_sqlite_build(&source_id, &options)
}

fn validate_sqlite_build(source_id: &str, options: &[String]) -> Result<(), Error> {
    if source_id != SQLITE_SOURCE_ID {
        return Err(Error::UnsupportedSqliteBuild {
            payload_version: PAYLOAD_VERSION,
            detail: format!("expected source ID {SQLITE_SOURCE_ID}, found {source_id}"),
        });
    }

    let expected: BTreeSet<_> = SQLITE_COMPILE_OPTIONS.lines().collect();
    let actual: BTreeSet<_> = options
        .iter()
        .map(String::as_str)
        .filter(|option| replay_option(option))
        .collect();

    if actual == expected {
        return Ok(());
    }

    let missing: Vec<_> = expected.difference(&actual).copied().collect();
    let unexpected: Vec<_> = actual.difference(&expected).copied().collect();

    Err(Error::UnsupportedSqliteBuild {
        payload_version: PAYLOAD_VERSION,
        detail: format!(
            "compile options differ (missing: {missing:?}, unexpected: {unexpected:?})"
        ),
    })
}

fn replay_option(option: &str) -> bool {
    // These options describe the compiler and platform's locking and I/O
    // implementation. The SQL features and execution limits must match.
    let name = option.split_once('=').map_or(option, |(name, _)| name);

    !matches!(
        name,
        "ATOMIC_INTRINSICS" | "COMPILER" | "MAX_MMAP_SIZE" | "MUTEX_PTHREADS" | "MUTEX_W32"
    )
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SQL_BYTES, MAX_SQL_STEPS, PAYLOAD_VERSION, SQL_PROGRESS_INTERVAL,
        SQLITE_COMPILE_OPTIONS, SQLITE_SOURCE_ID, check_sqlite_build, validate_sqlite_build,
    };
    use crate::{Error, protocol::MAX_BATCH_WRITES};

    #[test]
    fn bundled_sqlite_matches_the_supported_payload_version() {
        check_sqlite_build().expect(
            "SQLite changed. Review replay compatibility before updating the protocol profile",
        );
    }

    #[test]
    fn execution_limits_match_payload_v3() {
        assert_eq!(
            (
                PAYLOAD_VERSION,
                MAX_BATCH_WRITES,
                MAX_SQL_STEPS,
                SQL_PROGRESS_INTERVAL,
                MAX_SQL_BYTES
            ),
            (3, 6_000, 10_000_000, 1_000, 64 * 1024 * 1024),
            "Review replay compatibility before changing the execution limits",
        );
    }

    #[test]
    fn a_different_sqlite_source_is_rejected() {
        let result = validate_sqlite_build("different source ID", &[]);

        assert!(
            matches!(result, Err(Error::UnsupportedSqliteBuild { payload_version: 3, detail })
            if detail.contains("different source ID"))
        );
    }

    #[test]
    fn different_sqlite_limits_are_rejected_even_with_the_same_source() {
        let options: Vec<_> = SQLITE_COMPILE_OPTIONS
            .lines()
            .map(|option| {
                if option == "MAX_COLUMN=2000" {
                    "MAX_COLUMN=1999"
                } else {
                    option
                }
            })
            .map(str::to_owned)
            .collect();

        let result = validate_sqlite_build(SQLITE_SOURCE_ID, &options);

        assert!(
            matches!(result, Err(Error::UnsupportedSqliteBuild { payload_version: 3, detail })
            if detail.contains("MAX_COLUMN=1999"))
        );
    }
}
