# Hand-over: branch `fix/audit-critical`

State on 2026-12-24. Delete this file when its list is done.

## What the branch holds

Everything that was on `fix/audit-dml`, `fix/audit-clients`, `fix/audit-convert`, `fix/combined` and
the branches of the three open pull requests (block N2, blocks I1/I2, block M1), merged onto the
audit fixes, and the three commits of the cloud branch `main-i8o87i` (lost database file, spill
directories, `mysqldump` import). All of those branches are ancestors of this one, so nothing has to
be fetched from them.

## State of the tests

The full suite passes on Linux: 915 tests in 60 binaries, none ignored, debug build, 2026-12-24.
`review_fresh_ipv6_bootstrap_login` checks nothing on a machine without IPv6, and says so. macOS and
Windows have not been run since the merges, and neither has a release build of the tests.

The scripts for the comparison and the benchmarks are in `tools/compare/` (see its README). The audit
report and notes on how the code works are in `docs/audit/`.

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

- `LAG` and `LEAD` with a default print the digits of the value, not of the common type of both
  (`LAG(int_column, 1, 1.5)` gives `1`, MySQL gives `1.0`).
- `SHOW TRIGGERS` quotes the definer and prints six fraction digits in `Created`, `SHOW CREATE VIEW`
  leaves out `ALGORITHM`, `DEFINER` and `SQL SECURITY`, and `SHOW CREATE TABLE` leaves out
  `DEFAULT NULL` for a `JSON` column.
- A disallowed function in a generated column gives errno 3102; MySQL gives 3763 for functions, 3772
  for variables, 1111 for aggregates and 3593 for window functions.
- A trigger's `INSERT` path evaluates `VALUES` without the columns set earlier in the row.
- `SELECT` on a view is enough for `SHOW CREATE VIEW` and `EXPLAIN`; MySQL refuses with 1142 and 1345.
- A command that starts with a wrong sequence id is accepted (MySQL: 1156).
- `rustsql backup` makes its directory with mode 0755 and its manifest with 0644, and
  `rustsql dump --output` its file with 0644. The data files in a backup are 0600.
- If saving a change of the accounts fails, it stays in memory (found by reading, not reproduced).
- Timing-sensitive tests: `audit_locks`, the 150 ms limit in stage 6, one in `audit_subqueries`, and
  `replica_matches_primary_under_concurrent_writes...` when the machine is busy.

- `LOCATE('é', 'aE')` gives 2; MySQL gives 0, because it compares parts of the same length in bytes.

## Not a problem

- `SELECT id AS b ... FROM v GROUP BY b`, where the view or derived table `v` also has a column `b`:
  RustSQL groups by the column, as for a table and as MySQL documents. MySQL 8.4.10 gives the same
  warning (1052) for both but groups by the alias when `v` is a view.
- Indexes and virtual columns over a `TIMESTAMP`: MySQL 8.4 does accept them (only `UNIX_TIMESTAMP` is
  refused), writes the keys in the session's time zone and ends with a corrupt index. Here the keys are
  computed in UTC with the default settings, and a session for which they would differ does not read
  that index (`src/exec/stored_exprs.rs`). An index that an older build filled from sessions with
  different time zones has to be rebuilt once.
- `RIGHT JOIN` with `(a.x * b.y) IN (SELECT ...)`: the rows were right. MySQL 8.4.2 and 8.4.10 are wrong here
  unless `optimizer_switch='semijoin=off'`; all differences found by the random comparison went away
  with it. `tests/audit_result_types.rs` pins the correct rows. Run the comparison with semi-joins
  off, or it reports these again.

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

- Limits on page memory, and the remaining places that hold the catalog lock for long.
- `README.md` and `CHANGELOG.md` for the merged features.
- Runs on macOS and Windows, and power-loss evidence.

## Needs the owner's decision

- How a replica gets its startup account.
- The limits of 1,024 statements in a packet and 1,000,000 rows in a `LOAD DATA`.
- The licence.
- Whether one row that breaks a foreign key may stop a backup. An account that can write to one table
  can make such a row with `SET foreign_key_checks = 0`, and then `BACKUP DATABASE`, `rustsql backup` and
  a point-in-time restore past that row fail for the whole server. The check is deliberate
  (`docs/BLOCK_R1_PITR_PLAN.md`). Suggestion: report the rows and go on.
- The memory limit of a query. It is 16 GiB, not the 1 GiB that `src/spill.rs` describes, and results
  of functions such as `REPEAT` are not counted, so one query can use up the machine's memory.
- Rights of accounts: `GRANT OPTION` on `*.*` stands for `CREATE USER`, so its holder can change the
  password of any account without `SUPER`; every account may use the configured default database; the
  stored password hashes have no salt; no connection is kept free for an administrator.
- Collations, where a fix changes the keys of existing indexes. `utf8mb4_bin`, the default, is
  `NO PAD` on purpose (`COMPATIBILITY.md`); in MySQL it is `PAD SPACE`, so `WHERE s = 'a '` also finds
  `'a'` there. `utf8mb4_0900_ai_ci`, `utf8mb4_0900_as_cs` and `utf8mb4_unicode_ci` sort punctuation and
  symbols by code point and not by their UCA weights (`'a_b'` comes after `'a%'` here, before it in
  MySQL). `utf8mb4_general_ci` sorts `[ \ ] ^ _` and the backtick before the letters (MySQL: after) and
  takes `ø` as equal to `o`, as does `utf8mb4_unicode_ci`; in MySQL they differ.
