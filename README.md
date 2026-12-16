# Logos Zone SDK

Zone SDK and SQL libraries for Logos Blockchain.

This workspace contains:

- `zone-sdk`: `logos-blockchain-zone-sdk`, for zone sequencers and readers.
- `logos_sql`: `logos-sql`, SQLite replication built on the SDK.
- `module-backend`: `logos-blockchain-zone-sdk-module-backend`, the SDK's `adapter::Node`
  over `blockchain_module` instead of the node's HTTP API.
- `tests/zone-sdk` and `tests/logos-sql`: their Cucumber suites.

## Development

Use the Rust toolchain in `rust-toolchain.toml`. The shared node, protocol,
HTTP and test-support crates are Git dependencies pinned to one node commit in
`Cargo.toml`. The node's native circuit/prover build prerequisites still
apply; see the node repository's build instructions for platform setup.

Lints, formatting, TOML style, the workspace dependency policy and the
cargo-deny rules are the node repository's. The same checks run in CI
(`.github/workflows/code-check.yml`) and as pre-commit hooks
(`.pre-commit-config.yaml`):

```sh
cargo +nightly-2026-08-15 fmt --all -- --check
taplo lint && taplo fmt --check
scripts/check-workspace-dependency-policies.sh
cargo machete --with-metadata
cargo-deny --locked --config .cargo-deny.toml check
CARGO_BUILD_WARNINGS=deny cargo clippy --locked --workspace --all-targets --all-features
cargo test --locked --workspace --lib
```

See [integration test instructions](tests/README.md) for the Cucumber suites,
which run against node processes.

## Consumption and releases

External consumers pin a release tag or commit of this repository. Use the
toolchain in `rust-toolchain.toml` in the consuming project too; Cargo does not
select a dependency repository's toolchain for its consumers. Package names
stay `logos-blockchain-zone-sdk` and `logos-sql`. Both inherit the workspace
version as they did in the node repository and are not published to crates.io;
independent versioning is a release-process decision still to be taken. SQL
uses the SDK from the same workspace snapshot, so a SQL tag selects the
matching SDK source. Record the compatible node revision with each release.
Maintenance branches can carry fixes for older supported node versions.

### SQL compatibility and state reset

Logos SQL writes payload version 3 and uses local database schema version 2.
Payload version 2 was used for both single writes and batches. The runtime rejects
unsupported payloads individually and continues following the channel.

Payload v3 uses bundled SQLite 3.54.1 and fixed execution limits. SQLite's
query planner and opcode counts affect whether a write is accepted. Startup
checks the linked SQLite source ID and compile options before opening local
state. Exact dependency requirements select the bundled release in downstream
lockfiles. Review replay compatibility and choose a payload version and rollout
policy before changing the engine, its compile options, or execution limits.

To start fresh with v3, point every participant at the same new channel and give
each its own fresh state directory. All participants on that channel must support
v3. The new deployment starts empty. Preserve the old channel and state directories
and use a compatible v2 release to read the old SQL data.

`LIB.db`, `LIVE.db` and `control.db` each store their schema version in
`PRAGMA user_version`. Startup rejects existing databases with unsupported
schemas before initializing tables or cleaning up rebuild files. `control.db`
records the directory's channel ID locally. Startup rejects a directory that
belongs to another channel.

Schema 2 stores the step count for each queued write and records which
inscriptions had rejected writes. A replica with schema 1 needs a fresh
directory to replay compatible v3 history. Bump the local schema version
when changing these tables incompatibly.

### SQL batch limits

One v3 inscription can contain up to 6,000 writes. The publisher still
defaults to 1,024. It measures each write as it commits locally and takes
the longest queued prefix that fits the count and execution limits. The
encoded size limit can shorten that prefix further.

Replicas independently enforce a shared 10,000,000-step budget per inscription
in each database. Every statement costs 1,000 steps plus the work charged by
SQLite's progress callbacks. Failed writes consume budget too. These limits
do not guarantee a maximum replay time, memory use or database size.

Each database applies the inscription in one transaction. A savepoint
isolates each write, including its deferred foreign key checks. A constraint
violation normally rolls back just that write. If replay exceeds the shared
budget or SQLite aborts the outer transaction, the replica rejects the
entire inscription. Replay continues with the next inscription.

The most recent 6,000 rejection records are kept in `control.db`. A separate
marker in each affected database keeps a retry from reapplying rejected
writes after the database has changed. A later finalized checkpoint allows
those markers to be removed.

## Updating the node revision

Every `lb-*` and `logos-blockchain-tests` entry in `[workspace.dependencies]`
pins the same node revision, and the Cucumber lane builds the node binary from
it. Bump them together, refresh `Cargo.lock`, then run the unit tests and both
Cucumber suites before marking the new revision compatible.

## History

The baseline was extracted from the node repository using `git-filter-repo`.
Authors and dates are preserved. The filtered commit hashes differ.

Historical snapshots retain their original manifests and may require the
original node workspace to build. Standalone build configuration is introduced
by the migration changes on top of that history.

The shared historical Cucumber world is retained only while it contained SDK
and SQL state, up to the earlier test-suite extraction boundary.
