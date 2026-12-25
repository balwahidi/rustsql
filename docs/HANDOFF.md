# Hand-over: branch `fix/audit-critical`

State on 2026-12-24. Delete this file when its list is done.

## What the branch holds

Everything that was on `fix/audit-dml`, `fix/audit-clients`, `fix/audit-convert`, `fix/combined` and
the branches of the three open pull requests (block N2, blocks I1/I2, block M1), merged onto the
audit fixes, and the three commits of the cloud branch `main-i8o87i` (lost database file, spill
directories, `mysqldump` import). All of those branches are ancestors of this one, so nothing has to
be fetched from them.

## State of the tests

The full suite passes on Linux: 1,301 tests in 93 binaries, none ignored, debug build, 2026-12-25.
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
- **A damaged last commit** (decided 2026-12-24): a power failure during the sync of the last commit can
  leave a hole with intact parts of that commit after it. As in InnoDB, the commit is dropped, the server
  starts and the log says so. Damage followed by a later transaction is still refused.
- **Column flags in the catalog.** Section `0x0080` holds flags of columns (1 invisible, 2 the default reads
  columns, 4 the default is a moment, 8 no default, 16 long keys) and the checks that are not enforced.
  `TIMESTAMP` defaults without flag 4 come from older databases and stay local times. Every new section
  must also be in `CATALOG_SECTIONS` (`src/storage/build_format.rs`).
- **Long keys.** A B+ tree page holds up to 3,900 bytes of a key, the rest is a tail outside of it; a key
  has at most 7,168 bytes. Pages with tails carry leaf flag 2 or the internal bit `0x8000`.
- **Text keys.** When a collation sorts differently, raise `TEXT_KEY_REVISION` (catalog section `0x0100`);
  all text keys are then built again at the first start (`src/storage/index_rebuild.rs`).
- **Computed index keys** (decided by the owner): when a fix gives an expression another result, raise
  `INDEX_KEY_REVISION` in `src/storage/index_rebuild.rs`. The indexes on expressions and `VIRTUAL`
  columns of older databases are then built again once, when the database is first opened for writing or
  a replica is promoted. The revision is catalog section `0x0040`, which exists only in databases with
  such an index; older builds refuse to open these from then on. `STORED` columns keep their old values.

## Known problems

- A command that starts with a wrong sequence id is accepted (MySQL: 1156).
- `rustsql backup` makes its directory with mode 0755 and its manifest with 0644, and
  `rustsql dump --output` its file with 0644. The data files in a backup are 0600.
- If saving a change of the accounts fails, it stays in memory (found by reading, not reproduced).
- Timing-sensitive tests: `audit_locks`, the 150 ms limit in stage 6, one in `audit_subqueries`, and
  `replica_matches_primary_under_concurrent_writes...` when the machine is busy.
- `JSON_TABLE`: 14 unusual conversions to `DATE`, `TIME` and `ENUM` differ, and a `DECIMAL` in the document
  is rounded as a `DOUBLE`.

- A missing `rustsql.auth` starts silently without the accounts that were created. A missing log is
  refused, but not with a WAL archive; nor is a clean log of an earlier generation (needs a format change).
- `UPDATE ... LIMIT` without `ORDER BY` takes the first rows of the index that is read. On a table of a few
  rows MySQL reads the primary key instead, and so takes other rows.

- Warnings of statements inside a trigger are shown after the statement that fired it.
- Parameters in comparisons, `VALUES` and `LIMIT` are described as strings to a prepared statement.
- `group_concat_max_len` is 67,108,864 by default (MySQL: 1,024). `MIN(e) + 0` of an
  `ENUM` gives the member's number; MySQL reads the text as a number and gives 0.
- A replica that is newer than its primary reads computed indexes with the old keys until it is
  promoted, and a replica that is older stops when its primary has such an index. Upgrade both together.
- `rustsql check` does not compare index keys with the rows; `CHECK TABLE` does.

- `FOR UPDATE` and `FOR SHARE` over a view give 1235; MySQL locks the rows below it.

Found by the random comparisons (`tools/compare`) and left as they are:

- Writes: a string that is no number, compared with a number in a correlated subquery or a join, is error
  1292 for every row that is read. MySQL raises it depending on its plan and on the order of the rows.
- `REPLACE` counts 3 rows instead of 2 if a cascade removed the second conflicting row. An upsert that
  assigns `NULL` to a `NULL`, or whose trigger restores the old value, may count as no change.
- Deleting several parents: 1451 also if a later cascade of the same statement would remove the child.
- A few refusals are missing: 3823, 1215 for some generated columns, 1235 for `LIMIT` in an `IN` subquery,
  and 1690 where a branch of `IF` or `CASE` with a huge `DOUBLE` is cast to an integer (it saturates).
- Without a data directory, rows that the transaction changed are read last. If several rows have a bad
  value, error 1292 may name another one than MySQL does.
- `COERCIBILITY` of `CAST(.. AS CHAR)` and `CONVERT(.. USING ..)`, and of `@v` and `GROUP_CONCAT(number)` in
  a derived table, is 4, in MySQL 2: some comparisons with columns of another collation are not refused with
  1267. `CONVERT(.. USING utf8mb4)` has the collation of the connection, in MySQL that of the character set.
- Two string parameters in one `IN` beside a number (`? IN (n, ?)`) compare as strings, in MySQL as numbers.
- If a row has two errors, the other one may be reported (1364 before 1048, 1264, 1265 and 1366).
- The number of decimals of `IF`, `CASE`, `UNION` and parameters; the last digit of `VAR_SAMP` and
  `STDDEV_POP` over a frame.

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
- MySQL 8.4.10 is wrong, or depends on its plan, in: `INTERSECT ALL` and `EXCEPT ALL` in a CTE that is read
  twice; `HAVING` on a key of `WITH ROLLUP` (it tests another value than it selects); `ENUM` and `SET` in
  `IN (subquery)`; error 1048 for a row without `NULL` after an `UPDATE IGNORE` of a join; view columns in
  `INSERT ... SELECT ... ON DUPLICATE KEY UPDATE`.
- `RIGHT JOIN` with `(a.x * b.y) IN (SELECT ...)`: the rows were right. MySQL 8.4.2 and 8.4.10 are wrong here
  unless `optimizer_switch='semijoin=off'`; all differences found by the random comparison went away
  with it. `tests/audit_result_types.rs` pins the correct rows. Run the comparison with semi-joins
  off, or it reports these again.

## Still slower than MySQL 8.4

Ratios to MySQL 8.4.10 on the same machine with `tools/compare/perf2.cjs`, 100,000 rows, two runs of
all 84 queries, 2026-12-24; 1.0x is equal, higher is slower. Runs vary by about 20%.

| Query | Time |
|---|---|
| `STR_TO_DATE` with month names | 1.3-1.45x |
| join of a few rows by key (`j point`) | 1.1-1.25x |
| `DISTINCT` of an integer, full sort by an integer, `COALESCE`, `STR_TO_DATE`, update of 1,000 rows | 1.1x, within the noise |

All others are as fast as MySQL or faster. In the first query the time goes to `CONCAT` and `SUBSTRING`
(1.4-1.6x without `STR_TO_DATE`), not to reading the date (0.8x). On tables that have grown, inserts of
1,000 rows take 1.0-1.1x.

Rows of a simple `SELECT` leave while the scan runs (`src/row_stream.rs`), but not over TLS and not for
prepared statements. Link-time optimization was measured: no gain overall, 2.5 times the build time.
Not tried: the faster hash in `src/hash_join.rs`, parallel scans. An insert with `AUTO_INCREMENT` still
encodes the whole catalog, though it writes only the pages that change.

## Missing against MySQL

`ExtractValue`, `UpdateXML`, `STATEMENT_DIGEST`, the GTID functions, and a few forms of
`SQL_CALC_FOUND_ROWS`. `COMPATIBILITY.md` has the
details.

## Not done

- Limits on page memory, and the remaining places that hold the catalog lock for long.
- Runs on macOS and Windows, and power-loss evidence.

## Needs the owner's decision

- How a replica gets its startup account.
- The licence.
- Collations, where a fix changes the keys of existing indexes. `utf8mb4_bin`, the default, is
  `NO PAD` on purpose (`COMPATIBILITY.md`); in MySQL it is `PAD SPACE`, so `WHERE s = 'a '` also finds
  `'a'` there. `utf8mb4_0900_ai_ci`, `utf8mb4_0900_as_cs` and `utf8mb4_unicode_ci` sort punctuation and
  symbols by code point and not by their UCA weights (`'a_b'` comes after `'a%'` here, before it in
  MySQL). `utf8mb4_general_ci` sorts `[ \ ] ^ _` and the backtick before the letters (MySQL: after) and
  takes `ø` as equal to `o`, as does `utf8mb4_unicode_ci`; in MySQL they differ.
