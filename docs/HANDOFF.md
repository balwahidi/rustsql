# Hand-over: branch `fix/audit-critical`

State on 2026-12-24. Delete this file when its list is done.

## What the branch holds

Everything that was on `fix/audit-dml`, `fix/audit-clients`, `fix/audit-convert`, `fix/combined` and
the branches of the three open pull requests (block N2, blocks I1/I2, block M1), merged onto the
audit fixes, and the three commits of the cloud branch `main-i8o87i` (lost database file, spill
directories, `mysqldump` import). All of those branches are ancestors of this one, so nothing has to
be fetched from them.

**The merged code compiles, and `cargo fmt --check` and `cargo clippy --all-targets` are clean. The
tests have not run on it.** Before the last five merges the full suite passed (751 tests); the merged
branches passed most of their own tests on their own. The tree now has about 880 tests.

## First steps

1. Run the whole test suite: `cargo test --workspace --locked`. Expect failures where two branches
   meet, and fix them before anything else. Most likely places:
   - triggers together with the new statement forms: `INSERT ... VALUES (1, a + 1)`, `VALUES ... AS
     v(x, y)`, `UPDATE IGNORE`, `DELETE IGNORE`, non-strict `sql_mode`, prepared `EXECUTE`;
   - cross-session `LOCK TABLES` together with `CREATE TABLE ... SELECT`, `CHECK`/`OPTIMIZE TABLE`,
     `SHOW ... WHERE` and `START TRANSACTION READ ONLY`;
   - `ALTER TABLE` with several actions where one adds or changes a generated column;
   - `SHOW CREATE TABLE` and `rustsql dump` of tables that have both index attributes (`DESC`,
     `INVISIBLE`, comments) and prefix, functional or `FULLTEXT` keys;
   - messages and column positions in tests: `EXPLAIN` has 12 columns, and the unsupported-feature
     message now starts with "Stored routines and events".
2. Run the ignored and long tests, then the comparison with MySQL 8.4, then the benchmarks.

## Decisions made while merging

- **Catalog format.** Version 12 with tagged sections, as the pull requests define it. Table
  comments, legacy character sets, index attributes and `DOUBLE(M,D)` are section `0x0020`
  (`src/storage/table_extras.rs`). Databases of released versions (up to 10) open as before. Data
  directories written by unmerged builds of the audit branches (their own versions 11 and 12) are not
  readable; they only ever held test data.
- **Time zones.** `TIMESTAMP` is stored in UTC and converted where rows and index keys are read and
  written (`stored_us` and `session_us` in `src/storage/format.rs`, `src/stmt_env.rs`).
- **Fast read paths.** Compiled scans, ordered reads and join probes skip tables with virtual columns
  and indexes with a prefix or an expression; those use the general path. Joins therefore no longer
  probe prefix indexes: results are the same, speed may not be.
- **`sql_mode`** has one implementation, in `src/session/sysvars.rs`; the dump import uses it too.
- **Fixes of `main-i8o87i`.** This branch already had its own versions of all three, so each was
  merged into one:
  - A missing or empty `rustsql.db` beside other files is refused, unless the log still holds
    everything ever committed; then recovery rebuilds the database (`check_database_file_present`).
  - Left-over spill directories are removed when the server starts (`remove_abandoned_spill_dirs`),
    and spilling still works on a file system without locks.
  - `rustsql import` checks values strictly whatever `sql_mode` the file sets, and gives the session
    its old mode back even when it fails. Dumps switch foreign key checks off once, in their header.
- **Lock order** is unchanged: backup, metadata locks, schema lock, row locks, checkpoint gate, write
  gate, catalog, then MVCC and WAL. Never take the catalog lock twice on one thread.

## Known problems

- An index over an expression or generated column that depends on a `TIMESTAMP` is computed in the
  session's time zone. Sessions with different `time_zone` values can compute different keys for one
  row, so an update or delete may miss the entry. Compute these in UTC, or reject such expressions as
  MySQL does for time-zone dependent ones.
- `RIGHT JOIN` with `(a.x * b.y) IN (SELECT ...)` may return a wrong result (seen once by the random
  query comparison, not yet reduced).
- Generated-column and index expressions are parsed again for every row
  (`compute_generated_columns`, `materialize_virtual_columns_storage`, `eval_index_expr_value`).
- A trigger's `INSERT` path evaluates `VALUES` without the columns set earlier in the row.
- Timing-sensitive tests: `audit_locks`, the 150 ms limit in stage 6, one in `audit_subqueries`, and
  `replica_matches_primary_under_concurrent_writes...` when the machine is busy.

## Still slower than MySQL 8.4

Measured before the last merges; 1.0x is equal, higher is slower.

| Query | Time |
|---|---|
| date parts (`YEAR`, `MONTH`, ...) | 4.4-5.5x |
| `JSON_EXTRACT` | about 4.6x |
| `STR_TO_DATE` | 2.8-3.7x |
| `JSON_TABLE` | 2.2-4.9x |
| update of 1,000 rows | 2.71x |
| `LEFT JOIN` + `GROUP BY` | 2.31x |
| `UPPER` / `CONCAT` | 1.59x |
| top row of each group | 1.56x |
| `INSERT ... SELECT` | 1.38x |
| two-column read of all rows | 1.38x |
| `GROUP BY` on text | 1.34x |
| running sum | 1.32x |
| multi-row `INSERT` | 1.24x |
| `DELETE` | 1.23x |
| `ROW_NUMBER` | 1.22x |

Ideas not tried: the faster hash in `src/hash_join.rs` (it uses the default hasher), function names
and `JSON_TABLE` paths resolved once per statement instead of per row, one compiled regular
expression per statement, link-time optimization, parallel scans.

## Missing against MySQL

`TEMPORARY` tables, invisible columns, comments in some `INFORMATION_SCHEMA` tables, `DECIMAL` beyond
38 digits, index keys up to 3,072 bytes, `ExtractValue`, `UpdateXML`, `STATEMENT_DIGEST`, the GTID
functions, full `SHOW CHARACTER SET`, `UPDATE t SET id = id + 1` in MySQL's row order (`1062`),
multi-table `IGNORE`, `FOR UPDATE OF`, `SQL_CALC_FOUND_ROWS` with `UNION`. `COMPATIBILITY.md` has the
details.

## Not done

- A security review of authentication, privileges, TLS and hostile input.
- Limits on page memory, and the remaining places that hold the catalog lock for long.
- `README.md` and `CHANGELOG.md` for the merged features.
- Runs on Linux and macOS, and power-loss evidence.

## Needs the owner's decision

- How a replica gets its startup account.
- The limits of 1,024 statements in a packet and 1,000,000 rows in a `LOAD DATA`.
- The licence.
