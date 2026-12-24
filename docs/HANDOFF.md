# Hand-over: branch `fix/audit-critical`

State on 2026-12-24. Delete this file when its list is done.

## What the branch holds

Everything that was on `fix/audit-dml`, `fix/audit-clients`, `fix/audit-convert`, `fix/combined` and
the branches of the three open pull requests (block N2, blocks I1/I2, block M1), merged onto the
audit fixes, and the three commits of the cloud branch `main-i8o87i` (lost database file, spill
directories, `mysqldump` import). All of those branches are ancestors of this one, so nothing has to
be fetched from them.

## State of the tests

The full suite passes on Linux: 993 tests in 65 binaries, none ignored, debug build, 2026-12-24.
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
- **Early lock release**: a transaction gives up its locks before its commit is synced. The next holder
  waits for it with `wait_published` before it reads. Never call that with the catalog lock held.
- Statements that write read the latest rows under REPEATABLE READ, triggers included, as in MySQL; only
  a plain `SELECT` reads the snapshot.
- The log is replaced through `rustsql.wal.new` and a rename. A database without its log is refused.
- **Lock order** is unchanged: backup, metadata locks, schema lock, row locks, checkpoint gate, write
  gate, catalog, then MVCC and WAL. Never take the catalog lock twice on one thread.
- **Broken foreign keys in backups:** reported, and the backup or restore goes on (decided by the owner).
  An account that can write to one table could stop all backups of the server before. `rustsql check`
  still fails for them.
- **Views** read their tables with the rights of the administrator, whoever created them, except
  `SQL SECURITY INVOKER` views (`src/session/view_access.rs`). To create a view, an account needs the
  rights on what it reads, also through invoker views. Tag 8 in the catalog's view section marks them;
  older builds refuse it.
- **Computed index keys** (decided by the owner): when a fix gives an expression another result, raise
  `INDEX_KEY_REVISION` in `src/storage/index_rebuild.rs`. The indexes on expressions and `VIRTUAL`
  columns of older databases are then built again once, when the database is first opened for writing or
  a replica is promoted. The revision is catalog section `0x0040`, which exists only in databases with
  such an index; older builds refuse to open these from then on. `STORED` columns keep their old values.

## Known problems

- `SELECT` on a view is enough for `SHOW CREATE VIEW` and `EXPLAIN`; MySQL refuses with 1142 and 1345.
- A command that starts with a wrong sequence id is accepted (MySQL: 1156).
- `rustsql backup` makes its directory with mode 0755 and its manifest with 0644, and
  `rustsql dump --output` its file with 0644. The data files in a backup are 0600.
- If saving a change of the accounts fails, it stays in memory (found by reading, not reproduced).
- Timing-sensitive tests: `audit_locks`, the 150 ms limit in stage 6, one in `audit_subqueries`, and
  `replica_matches_primary_under_concurrent_writes...` when the machine is busy.
- `VARBINARY` columns used as numbers (`MOD(x, 3)`) are read as hexadecimal literals, not as strings.
- `GROUP_CONCAT` damages binary strings that are not valid UTF-8. A computed binary string that is valid
  UTF-8 counts and changes case as characters (`UPPER(CONCAT(x, s))`).
- `AVG` of a wide `DECIMAL(38,10)` gives 1264. `ZEROFILL` columns lose their zeros in string functions.
  `d BETWEEN COALESCE(y, y) AND '2025-01-01'` with a `YEAR` column `y` gives 0, MySQL 1.
- `JSON_TABLE`: 14 unusual conversions to `DATE`, `TIME` and `ENUM` differ, and a `DECIMAL` in the document
  is rounded as a `DOUBLE`.

- `INSERT ... SELECT` takes no locks on the rows it reads under REPEATABLE READ or SERIALIZABLE (MySQL
  does), so a row changed between a copy and a delete can still be lost.
- A write of a unique value that an open transaction is removing gives 1062 at once; MySQL waits.
- A missing `rustsql.auth` starts silently without the accounts that were created. A missing log is
  refused, but not with a WAL archive; nor is a clean log of an earlier generation (needs a format change).
- `UPDATE ... LIMIT` without `ORDER BY` takes the first rows of the index that is read. On a table of a few
  rows MySQL reads the primary key instead, and so takes other rows.
- A panic in the thread that syncs a group commit would hang all commits (found by reading).
- `stage4 group_commit_multi_writer...` and one test in stage 6 expect fewer than 0.5 syncs per commit.
  They depend on the speed of the disk and fail on a quiet machine, before and after the last merges.

- `STR_TO_DATE` with a format that is constant but not a literal (`CONCAT('%Y-%m-%d')`) gives a
  `DATETIME`, MySQL a `DATE`; two equal warnings of one row are given once.
- A time in a user variable or parameter has no type, so a string column gets six digits or none of its
  fraction. Generated string columns and indexes keep that form too, because their keys depend on it.
- The default of a `TIMESTAMP` column is a time in the zone of whoever inserts; MySQL keeps the moment.
- A `TIME` column cannot be changed to `DATETIME` (MySQL adds the current date). `ALTER TABLE` often
  reports 0 affected rows where MySQL counts all.
- `GRANT SHOW VIEW` and `GRANT CREATE VIEW` give 1064. A `CHECK` on an `AUTO_INCREMENT` column (3818),
  a `CHECK` that is not a condition (3812) and renaming a column that a functional index uses (3837) are
  accepted or give other errors.
- `UPDATE IGNORE` with a `BEFORE` trigger that sets a `NOT NULL` column to `NULL` gives an error.
- `DEFAULT (expr)` cannot read other columns, and is `NULL` in `VALUES` with a `BEFORE INSERT` trigger.
- Warnings of statements inside a trigger are shown after the statement that fired it.
- Parameters in comparisons, `VALUES` and `LIMIT` are described as strings to a prepared statement.
- `IF(c, datetime, time)` and a `UNION` of both give the text of each, not a common `DATETIME`.
- `group_concat_max_len` is 67,108,864 by default (MySQL: 1,024). `MIN(e) + 0` of an
  `ENUM` gives the member's number; MySQL reads the text as a number and gives 0.
- Duplicate-key messages (1062) of prefix and expression indexes name the expression, not the value.
- A replica that is newer than its primary reads computed indexes with the old keys until it is
  promoted, and a replica that is older stops when its primary has such an index. Upgrade both together.
- `rustsql check` does not compare index keys with the rows; `CHECK TABLE` does.

## Not a problem

- `perf2.cjs` can print `RESULTS DIFFER` for `g by month` and `g rollup`: MySQL describes some integer
  columns as `INT` or `BIGINT` depending on whether it uses a temporary table. The values are equal.
  For `g group_concat` it cuts the text at 1,024 bytes, and `j limit no sort` asks for no order.
- `SELECT id AS b ... FROM v GROUP BY b`, where the view or derived table `v` also has a column `b`:
  RustSQL groups by the column, as for a table and as MySQL documents. MySQL 8.4.10 gives the same
  warning (1052) for both but groups by the alias when `v` is a view.
- Indexes and virtual columns over a `TIMESTAMP`: MySQL 8.4 does accept them (only `UNIX_TIMESTAMP` is
  refused), writes the keys in the session's time zone and ends with a corrupt index. Here the keys are
  computed in UTC with the default settings, and a session for which they would differ does not read
  that index (`src/exec/stored_exprs.rs`).
- A `DATE` in a number column is `20240102`. MySQL does the same, except that it stores
  `20240102000000` when `INSERT ... SELECT` reads the date from a column.
- `RIGHT JOIN` with `(a.x * b.y) IN (SELECT ...)`: the rows were right. MySQL 8.4.2 and 8.4.10 are wrong here
  unless `optimizer_switch='semijoin=off'`; all differences found by the random comparison went away
  with it. `tests/audit_result_types.rs` pins the correct rows. Run the comparison with semi-joins
  off, or it reports these again.

## Still slower than MySQL 8.4

Ratios to MySQL 8.4.10 on the same machine with `tools/compare/perf2.cjs`, 100,000 rows, 2026-12-24;
1.0x is equal, higher is slower. Runs vary by about 20%.

| Query | Time |
|---|---|
| `STR_TO_DATE` with month names | 1.2-1.7x |
| a CTE that is read once (`q cte`) | 1.2-1.3x |
| `UNION` that removes duplicates | 1.1-1.7x |
| update of 1,000 rows | 1.0-1.4x on new tables, 1.5x on larger ones |
| range of an index with another filter | 1.2x |
| join of a few rows by key (`j point`) | 1.1-1.2x |
| last or first rows by key, `MIN`/`MAX` from an index | 1.0-1.2x |
| comparison with an average (`q > avg`) | 1.0-1.15x |
| `DELETE` of 100 rows, multi-row `INSERT` | 0.9-1.1x on new tables, 1.3-1.8x on larger ones |
| `INSERT` of one row | 0.75x on new tables, 1.1-1.25x on larger ones |

All other queries of `perf2.cjs` are as fast as MySQL or faster, also those that led this table before:
`GROUP_CONCAT` (0.6x), the top row of each group (0.8-0.9x), `ROW_NUMBER` (0.75x), running sums
(0.7-0.9x), `SELECT *` of all rows (1.0x), `DISTINCT` on text (0.7x), `LEFT JOIN` + `GROUP BY` (0.95x).
The rows of a simple `SELECT` now leave while the scan runs (`src/row_stream.rs`), but not over TLS and
not for prepared statements.

Ideas not tried: the faster hash in
`src/hash_join.rs`, link-time optimization (about 2.5% overall, 5-15% on scans, 2.5 times the build
time), parallel scans. For writes: one holder without a `HashMap` in `src/storage/lock_mgr.rs` (about
5% of a large update), `encode_page_delta` in `src/storage/wal.rs` (12% of a large insert), and
`persist_catalog_in_tx`, which writes the whole catalog for every insert with `AUTO_INCREMENT`.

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

- A power failure during the last commit can leave a hole in the log with intact parts of that commit after
  it. The server then refuses to start, although the commit was never acknowledged. Commit `3a2475e` drops
  such a commit and starts, but a disk that later lost a sector of an acknowledged last commit leaves the
  same bytes, and that commit would be dropped too, with only a warning in the log. It is undone on this
  branch until this is decided. A format change could tell the two cases apart.
- How a replica gets its startup account.
- The limits of 1,024 statements in a packet and 1,000,000 rows in a `LOAD DATA`.
- The licence.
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
