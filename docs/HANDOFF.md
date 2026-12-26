# Hand-over

State on 2026-12-25. Delete this file when its list is done.

## What `main` holds

Everything that was on `fix/audit-dml`, `fix/audit-clients`, `fix/audit-convert`, `fix/combined` and
the branches of pull requests #21, #22 and #23 (block N2, blocks I1/I2, block M1), merged onto the
audit fixes, and the three commits of the cloud branch `main-i8o87i` (lost database file, spill
directories, `mysqldump` import). `fix/audit-critical` was merged into
`main` on 2026-12-25. All of those branches are ancestors of `main`, so nothing has to be fetched from
them.

## State of the tests

The full suite passes on Linux: 1,587 tests in 116 binaries, none ignored, debug build, 2026-12-25.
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
- **Triggers and table locks.** A statement takes the locks of its own tables and of all that their triggers and
  views use at once, before it reads (`src/session/trigger_locks.rs`, `src/storage/lock_mgr.rs`). `LOCK TABLES`
  does the same. If the schema has changed until it holds them, it is planned again. A transaction that has
  rows locked passes DDL that waits, or the two would wait for each other. A circle of a table lock and a row
  lock is not found and ends with 1205; circles of table locks give 1213.
- **Rows around triggers.** Each row of `VALUES` or of a plain `SELECT` is computed after the triggers of the row
  before it, as in MySQL. Rows that MySQL keeps in a temporary table (`DISTINCT`, `GROUP BY`, `UNION`) are read first.
- **Chains of triggers** end only when the stack does (1436), see `enter_trigger` in `src/parser.rs`.
- **Indexes on expressions over text** keep the collation of the connection that made them, and a query uses one only
  if it compares in that collation (`src/exec/expr_keys.rs`). `rustsql dump` sets `collation_connection` for them.
- **`AGAINST` in boolean mode** is read with the grammar of InnoDB (`src/fulltext/query.rs`), but the order of the
  clauses never changes the result.
- **Early lock release**: a transaction gives up its locks before its commit is synced. The next holder
  waits for it with `wait_published` before it reads. Never call that with the catalog lock held.
- Statements that write read the latest rows under REPEATABLE READ, triggers included, as in MySQL; only
  a plain `SELECT` reads the snapshot.
- The log is replaced through `rustsql.wal.new` and a rename. A database without its log is refused,
  with a WAL archive too: no file says that the lost log had no commits. An empty `rustsql.wal` gives them up.
- **`utf8mb4_bin`**, the default collation, is `NO PAD` on purpose (`COMPATIBILITY.md`). In MySQL it is
  `PAD SPACE`, so `WHERE s = 'a '` also finds `'a'` there.
- **Accounts of a replica** are its own: the first one comes from its `--user` and `RUSTSQL_PASSWORD`, and
  `GRANT` and the like are not replicated.
- **Order of texts from an index:** the key of a text can be shortened (`src/storage/text_key.rs`) and is
  then out of place. Whoever takes an order, or the first rows of one, from keys has to ask `LongTexts` for
  each key that it reads, and has to sort if one may be out of place.
- **Lock order** is unchanged: backup, metadata locks, schema lock, row locks, checkpoint gate, write
  gate, catalog, then MVCC and WAL. Never take the catalog lock twice on one thread.
- **The catalog lock** (`src/catalog/lock.rs`): small commits and the publishing of a synced batch are
  queued (`run_locked`), and the holder of the lock does them before it lets go. So never let go of it
  while holding a lock that comes after it. Names and definitions are read from a copy without the lock
  (`src/catalog/names.rs`, `Session::with_names`). That copy is good until somebody takes the schema
  lock for writing, so every change of the schema must hold it; debug builds check this.
- **Group commit** (`src/storage/tx.rs`): the next batch is written and synced while the last one still
  publishes, up to two at a time. They publish in the order of the log, and a commit is acknowledged
  only after its batch is synced and published. Whoever publishes a batch also finishes it
  (`finish_batch`), so that nobody waits for the thread that wrote it to wake up.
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
- **Later catalog sections.** `0x0200` holds flags of indexes (`src/storage/index_flags.rs`: invisible, generated and
  `PRIMARY`), `0x0400` the character sets of databases; older versions refuse both. The next free one is
  `0x0800`. A primary key with a prefix is a heap with a unique index named `PRIMARY` at position 0: ask
  `has_primary_key()`, `in_primary_key()` and `is_primary()`. `SET DEFAULT` of a foreign key is rule 5.
- **`CREATE INDEX` and `DROP INDEX`** run as `ALTER TABLE` (`alter_copy.rs`, `alter_trial.rs`). A dump writes all
  keys inside `CREATE TABLE`.
- **Before `TEXT_KEY_REVISION` is raised again,** keep primary keys with a prefix whose keys got too long:
  `rebuild_tree` would drop them.
- **Text keys.** When a collation sorts differently, raise `TEXT_KEY_REVISION` (catalog section `0x0100`);
  all text keys are then built again at the first start (`src/storage/index_rebuild.rs`).
- **Computed index keys** (decided by the owner): when a fix gives an expression another result, raise
  `INDEX_KEY_REVISION` in `src/storage/index_rebuild.rs`. The indexes on expressions and `VIRTUAL`
  columns of older databases are then built again once, when the database is first opened for writing or
  a replica is promoted. The revision is catalog section `0x0040`, which exists only in databases with
  such an index; older builds refuse to open these from then on. `STORED` columns keep their old values.

- **Values around triggers.** `src/session/buffered_rows.rs` decides which values of an
  `INSERT ... SELECT` are computed before the first trigger, as in MySQL: if the target is read, with
  `SQL_BUFFER_RESULT`, `DISTINCT`, a join with `ORDER BY`, `GROUP BY` without an index for it,
  `ORDER BY RAND()` and most windows. Where that depends on MySQL's plan they are computed first.
  Values that read no row follow the triggers.
- **Outdated plans.** A write whose definitions changed before it held its locks runs again with all
  locks taken first (`run_with_locked_definitions`), and starts over only if the plan of its own
  tables changed. A statement never takes `L0` twice; use `read_schema`.
- **`KILL QUERY`.** It does nothing between `CancelGuard::end_command` and `begin_command`, and the
  statements in `ignores_kill_query` always run.

### Memory

Measured 2026-12-26. Under small limits the server answers with an error or uses temporary files.
What the process may need at most:

| Part | Limit |
|---|---|
| Program, catalog, buffers of the log | about 40 MiB |
| Page cache | 32 MiB |
| Row history of open snapshots | `--max-undo-bytes` |
| Page images of running reads | larger of `--max-undo-bytes` and a quarter of `--max-total-query-memory-bytes` |
| Queries, temporary tables, write buffers, large packets, long data | `--max-total-query-memory-bytes` |
| Commits: pages and log of those that wait, pages of the one being made | 4 x `--max-transaction-bytes` |
| Connections | about 1 MiB each |
| SQL text of prepared statements | up to 1 GiB |

- With the defaults on a 16 GB machine these add up to about the whole machine. On a smaller budget set
  the four flags.
- A limit of the server as a whole comes from these settings, so there are no new flags.
- Not strictly limited: pages that commit during the early rounds of a checkpoint stay in the cache
  until it has written them; making them wait there could deadlock with the writer gate. `ALTER TABLE`,
  backups and replication were not looked at.
- glibc keeps what an arena held once, and there is no `malloc_trim` without `unsafe`. With many
  connections the process can be two to three times as large as what it uses: set `MALLOC_ARENA_MAX=2`
  where memory is short. What that costs in speed was not measured. `tests/audit_memory_process.rs`
  sets it, so that it does not depend on the number of cores.
- Estimates against the growth of the process: rows of sorts, windows and derived tables 0.7 to 1.1,
  long statements 0.8 to 1.3, hash joins 2.3 before and 1.1 now.

`tools/compare/memory.cjs` with query 32 MB, all queries 64 MB, undo 32 MB, transaction 64 MB and
200,000 rows of 200 bytes; most memory of the process in MB (4 cores):

| Case | Before | After | After, 2 arenas |
|---|---|---|---|
| Large sort | 77 | 80 | 80 |
| Hash join without index | 70 | 73 | 73 |
| `GROUP BY` with many groups | 51 | 54 | 55 |
| Window function | 61 | 64 | 65 |
| Large derived table | 70 | 75 | 75 |
| Large result to a slow client | 47 | 50 | 50 |
| `UPDATE` of 50,000 rows in a transaction | 106 | 109 | 109 |
| `INSERT ... SELECT` of 50,000 rows | 73 | 75 | 76 |
| Autocommit insert over the limit | 73 | 75 | 75 |
| Transaction over the limit | 79 | 81 | 81 |
| Open snapshot while all rows change 40 times | 133 | 135 | 135 |
| 8 long reads while rows change | 494 | 125, reads get 1412 | 125 |
| `INSERT` of 2 million short literals | 2086 | 34, 1038 | 33 |
| `IN` list of 4 million literals | 852 | 42, 1038 | 43 |
| 32 packets of 24 MB | 2897 | 112 | 111 |
| 8 x 56 MB of long data | 521 | 99 | 50 |
| 200 prepared statements of 20,000 literals | 25 | 27 | 27 |
| 200 connections that sort | 433 | 523 | 209 |
| 32 transactions of `UPDATE` | 382 | 282 | 219 |
| 32 transactions of inserts | 275 | 286 | 102 |
| 32 transactions with rows all over the table | 599 | 592 | 201 |
| Temporary tables in 16 sessions | 447 | 209 | 95 |
| 32 connections that sort one after the other | 396 | 399 | 68 |

### Memory: found by the review and still open

The work on the limits stopped on 2026-12-26 before these were fixed. Until then the table of limits above
is what is meant to hold, not what does. The first three were seen in a running server.

- A multi-table `UPDATE` of a temporary table never looks at the limit: `multi_table_change` and `change` in
  `src/session/temp_tables.rs` (789 MB with a limit of 32 MB). `DELETE` from a full table is refused with
  1114 instead, although it needs no more room.
- One idle session can take the whole limit of the server, with long data that it never executes; then even
  `SELECT` by key of the others fails with 1038. Planned: what sessions hold between statements gets at most
  half of the limit, and the first 256 KB of each statement are free.
- After a refused packet the connection is closed after `net_read_timeout`, not `wait_timeout`: the arm for
  `OutOfMemory` in `src/protocol.rs` does not reset `received` and `at_start`.
- `COMMIT` and `ROLLBACK` drop the undo copy of a temporary table without counting again (`end_temporary`).
- A refused packet of several parts keeps the charge of the first ones until the rest has arrived, and
  the charge is taken from the length in the header before the bytes are there (`held` in `src/protocol.rs`).
- `replaced_bytes` in `src/storage/mvcc.rs` does not shrink when a statement or savepoint is rolled back: up to
  8 MiB too much for a transaction.
- No test fails without the bytes of undo copies (`Undo.bytes`), the condition `has_grown` in `measure`, or the
  error in `refuse_long_data`. `tests/audit_memory_process.rs` only notices the count of the parser.
- Not tested: backups, replicas and a shutdown while commits wait for room.

Fixed after the review, but not reviewed again: small commits, updates of one row and bulk loads wait for
room too, the wait ends when the log halts, and long data counts until its statement has ended.

## Known problems

- Timing-sensitive tests: `audit_locks`, the 150 ms limit in stage 6, one in `audit_subqueries`, and
  `replica_matches_primary_under_concurrent_writes...` when the machine is busy.

- Lost files that are not noticed: an older copy of the log of the same generation; an older database beside
  a later log without commits; a missing log of a database that was never checkpointed, has no
  `rustsql.auth` and no WAL archive, as a crash while it was created leaves the same. A standby without `rustsql.auth` creates a new one, as at its first start.
- `UPDATE ... LIMIT` without `ORDER BY` takes the first rows of the index that is read. On a table of a few
  rows MySQL reads the primary key instead, and so takes other rows.

- Triggers: not supported in a body are labels, loops, the `CASE` statement, `DECLARE`, `CALL` and `SELECT ... INTO`.
  User variables inside a derived table are read before the first trigger runs.
- `LAST_INSERT_ID()` after a statement that failed can differ, `INSERT ... SELECT LAST_INSERT_ID(n)` into a table with
  triggers reports `n` as the new id (MySQL: 0), and the warning 1287 for `@a := ...` in a `SELECT` is missing.
- `LOCK TABLES`: a write to a table whose foreign key names a missing table gives 1146 (MySQL: 1100), and an
  ambiguous column in an `UPDATE` of two tables, one of them locked for reading, gives 1099 before 1052.
- Rounding to the digits of a `DECIMAL` column gives no note 1265.
- Connections of replicas have no TCP keep-alive.

- Not supported: `COM_CHANGE_USER` (`changeUser` in mysql2), zstd compression, `DIV` in an index expression.
- A few parameters of prepared statements are described with another type than MySQL's: in subqueries of
  `VALUES` and `SET`, in `MEMBER OF`, `CHAR(? USING ..)`, `KILL ?` and window frames, and next to a user
  variable. `LIMIT ?` takes a whole `DOUBLE`, because mysql2 sends all numbers so.
- `LOAD DATA` reports only the first bad column of a row that fails, counts at most 1,024 warnings in its
  answer, and mixes 1062 with conversion warnings in another order. Some 1292 warnings of comparisons are
  missing.
- `CHECK TABLE` holds the schema and catalog locks while it reads, so other sessions wait.
- `--max-transaction-bytes` stays: recovery and replicas read a transaction from the log as a whole. Beyond
  it a statement fails with 1197.
- The first start of an older database drops an index whose keys got too long, a unique one too, with an
  error in the log. Primary keys are kept (`src/storage/repeated_keys.rs`).
- If the disk gets full while a checkpoint writes the pages, the log goes on, and the checkpoint is tried
  again after 5 seconds. Writes still stop until the restart if there is no room for the checkpoint's own
  record in the log or for the next log file, or if a sync fails. No commit is lost then either.
- `ALTER TABLE t DROP PRIMARY KEY, ADD PRIMARY KEY (id), MODIFY id INT AUTO_INCREMENT` gives 1075; MySQL accepts it.

- Locks: no gap locks for ranges. Full scans, tables without a primary key and more than 10,000 rows lock the
  whole table. `UPDATE` and `FOR UPDATE` do not wait for a row of which only another transaction's
  uncommitted version matches. Locking clauses in subqueries, derived tables and `UNION` give 1235.
- Joins in locking reads and in DML of several tables are nested loops over full tables.
- DML: the depth limit of cascades (15, error 3008) is not applied; `DELETE` of several tables takes parents
  and children in any order; a row that a view's check option refuses uses up its `AUTO_INCREMENT` value.
- Warnings and messages: `@@warning_count` and `@@error_count` are unknown (1193); warnings of different
  kinds of one statement come in another order; 1305 and 1356 lack the name of the database.

- Comparisons of mixed types that can give other rows (`COMPATIBILITY.md` has more). In many of these MySQL's own
  answer depends on whether it uses an index:
  - `NULLIF(t, 23.5)`, `(t, id) IN ((23.5, 2), ...)` and `BETWEEN` a number and a string next to times with fractions;
    `ts BETWEEN x AND '9999-01-01'`; `ts IN (20240101, 'x')`; dates in `IN` lists with numbers that are none.
  - `TIME` next to strings that are dates or a time only in part (MySQL compares the texts); `NULLIF(..)` of a date
    next to a parameter that is a string; `YEAR` parameters over 2155 or strings with `:` or `-`; `DOUBLE`
    parameters in `BETWEEN` or `IN` next to a `BIGINT` beyond 2^53.
  - `IN` over rows or subqueries of another type, `>= ALL` and `<= ANY` between numbers and strings,
    `n IN (SELECT 0x35 FROM t)`, `COALESCE` or `IF` of a date and a time, `GREATEST` and `LEAST` of dates, times and
    fractions, `1 NOT IN (text, LEAST(date, 1))`.
  - JSON values or strings as a condition, next to dates or hexadecimal literals.
  - `BETWEEN` of a date with parameters of two kinds, such as `+d BETWEEN ? AND 99999999`; `TIME` parameters next to
    dates (MySQL reads `10:00:00` as `2010-00-00`); lists of `IN` where only some constants are dates, such as
    `d IN (20240105, NULL)`; rows in `IN` with numbers that have a time of day next to a date.
  - An index on an expression that reads a `TIME` as a date, such as `CAST(LEAST(d, tm) AS DATETIME)`, can miss rows.
  - Dates next to numbers: a date expression that is a column of a derived table or a view, `DATE '..'` or
    `STR_TO_DATE(..)` next to an integer column, `20240101 IN (date_column, 5)`, and `COALESCE(date, datetime)`
    in `/`, `DIV`, `SUM` and `AVG`.
- Errors not given: 1525, 1267, 1253 and 3995 in some mixed comparisons, 1690 in a few; 1241 for a scalar subquery over
  rows, which is not supported. A strict `UPDATE` gives 1292 for `s IN (SELECT n ..)`, MySQL does not.
- `LATERAL` with `LIMIT`, and `MIN` and `MAX` of an `ENUM` through an index.
- `MAX` of a `BIT` from a derived table, `BIT` in `ROLLUP`, `COALESCE(bit, text)` next to text and
  `MAX(enum) OVER (ORDER BY enum)`. `HAVING` on a grouped expression with `ROLLUP` can give 1054.
- `UPDATE ... JOIN` with several matches for a row can take another match than MySQL.
- `CREATE TABLE ... SELECT` of a long `GROUP_CONCAT` or XML gives `text` or `blob`, not the longer types.
- `REGEXP` has no `\X`, `\N{}` or `(?w)`. `DECIMAL` results above 67 digits and literals of 68 to 81 digits.

- A foreign key with `CASCADE` or `SET NULL` on the base column of a `STORED` column is accepted (MySQL: 1215).
- Messages and warnings of DDL: 3144 for 3140 or 3156, 1264 for 1292, 1146 for 1049 or 1109 in a few places;
  warnings 124, 1356 and 1831 are missing; `COLUMN_DEFAULT` of view columns is `NULL`.
- 18 of 743 strict conversions of `ALTER TABLE` differ, such as `DOUBLE` to `TIME` or text to `BIT`.
- Foreign keys over columns that differ in the scale of a `DECIMAL`, the length of a `BIT`, or `DATETIME` and
  `TIMESTAMP` are accepted (MySQL: 3780). Zero dates and `SET_VAR` hints are not supported, and the planner
  does not use indexes over a prefix.
- Character sets: others than `utf8mb4`, `utf8mb3`, `ascii`, `latin1` and `binary` give 1115; texts of the
  smaller ones compare with the nearest collation of `utf8mb4`, and `LENGTH` counts their bytes in UTF-8.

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
- `DELETE ... WHERE x IN (SELECT ..) ORDER BY .. LIMIT` decides on all rows first; in MySQL a row's cascade changes what
  the subquery finds for the next one.
- `REPLACE INTO p SELECT .. FROM c` reads all rows of `c` first; in MySQL a row can already show what the cascade of an
  earlier one changed in `c`.
- Gaps in `AUTO_INCREMENT` values differ after a rollback, so generated ids can differ.
- `1 IN (1 COLLATE utf8mb4_bin, column with another explicit collation)` is refused with 1267.
- A `BIGINT UNSIGNED` id can be 18446744073709551615; MySQL stops one before it with error 1467.
- The number of decimals of `IF`, `CASE`, `UNION` and parameters; the last digit of `VAR_SAMP` and
  `STDDEV_POP` over a frame.

- User variables in an `INSERT ... SELECT` into a table with triggers: joins with `ORDER BY` whose
  plan MySQL reads row by row, `SQL_BUFFER_RESULT` with a subquery that reads a variable the query
  assigns, and `@v` before a subquery whose derived table assigns it (first row only). Variables
  assigned in `WHERE`, `ON` or `HAVING` are not applied row by row.
- After some `REPLACE` statements with triggers the next `AUTO_INCREMENT` value is one lower than in
  MySQL. `LOCK TABLES ... WRITE` does not wait for a transaction whose trigger used the table, and
  `INSERT ... SELECT ... ON DUPLICATE KEY UPDATE` locks child tables of tables that it only reads.

- `FIELD`, `GREATEST`, `LEAST` and `NULLIF` over a user variable and a column of another collation fail
  with 1267 where MySQL takes one of the two. `KILL QUERY` does not interrupt an insert that waits for
  the uncommitted duplicate of another transaction; it ends with 1205.

## Not a problem

- MySQL 8.4.10 gives wrong rows for a CTE with `INTERSECT` or `EXCEPT` that is read twice, `'0.00' INTERSECT
  decimal` with a second column, a `SET` or `ENUM` `IN` a set operation, and `(s, enum) NOT IN (...)`.
- `perf2.cjs` can print `RESULTS DIFFER` for `g by month` and `g rollup`: MySQL describes some integer
  columns as `INT` or `BIGINT` depending on whether it uses a temporary table. The values are equal.
  `j limit no sort` asks for no order.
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

Ratios to MySQL 8.4.10 (`8.4.10-0ubuntu0.25.10.1`) on the same machine with `tools/compare/perf2.cjs`,
100,000 rows, 2026-12-25; 1.0x is equal, higher is slower. Median of seven runs, each with freshly loaded
tables; single runs vary by about 20%, some queries by more. RustSQL was a release build of `1c7dec1` with
its default page cache of 32 MB, MySQL had a buffer pool of 64 MB; 4 virtual CPUs (Intel Xeon, 2.1 GHz),
15 GB of memory. Of the 84 queries 71 are faster by more than 5% and 1 is slower by more than 10%, and the
geometric mean is 0.65. Of the 10 bulk writes (`b ...`) 4 are faster and 3 slower, mean 0.98. An earlier
session on this day had a mean of 0.90 for the bulk writes (`75e209f`). That build, `9f22a73` and this one,
run in turn, now give the same ratios for them, so the difference is the machine. `z update 1000` was at
0.97-1.00x for all three in that run.

Everything that was slower. Up to about 1.05 that is within the noise.

| Query | Time |
|---|---|
| `b update no index`: 1,000 rows, column without an index | 1.34x |
| `b insert select`: 1,000 rows | 1.25x |
| `z update 1000` | 1.19x |
| `b update index` | 1.17x |
| `b insert` | 1.10x |
| `r filter idx order` | 1.08x |
| `s select all`, `b insert unique` | 1.07x |
| `s coalesce` | 1.06x |
| `z update pk` | 1.05x |
| `b insert fk` | 1.04x |
| `z insert select` | 1.03x |
| `j point` | 1.02x |

`d distinct int` was 1.03x before `6e12918` and is 0.81x now, `s str_to_date names` 0.98x and 0.82x. The
distinct values of an index are read by jumps (`jump_in_leaf` in `src/storage/btree.rs`): within the leaf,
then in its neighbour, then from the root. A jump has to look in its own leaf first, because after an entry
with overflow pages the scan has not done that yet. `perf2.cjs` repeats the query only 8 times, and its
first repeats are slower than the later ones on both servers. On the merged code (`f887a75`), with 80 and
150 repeats that take turns with MySQL and the build before (two rounds), `d distinct int` has a median of
1.11 and 1.13 ms (MySQL 1.98 and 2.30), and `s str_to_date names` 24.4 and 25.8 ms (MySQL 25.1 and 29.1):
ahead of MySQL, the second one by little.

Not in `perf2.cjs`: `UPDATE ... SET a=a` of 1,000 rows, which changes nothing, took 1.6x. 3.9 million rows in
statements of 5,000, into a table with a second index, took 106 s against 71 s (once, both servers at
the same time).

Inside a transaction the bulk writes are about as fast as in MySQL or faster; the commit costs more. The
profile is flat: `malloc` and `free` lead, then the tree of buffered rows and the versions kept for
other readers. The reads by key spend their time on allocations and on parsing and planning each
statement again; the names of the result columns, copied twice for each statement, are the largest part
that could go. A digest is made before the reply is sent, so that the statistics are there when the
client has its answer.

With 8 and 32 connections (table in `README.md`) updates of one row are faster than in MySQL. Reads by key
reach 0.92-1.1 of its rate, and at 32 connections were slower in both runs. Inserts of one row with
`AUTO_INCREMENT` stay behind: 0.8-0.9, the same into a new table and one of 3.9 million rows.
The group commit works. 20 microseconds more
under the catalog lock cost 16% of the inserts at 32 connections, and 5% outside of it, so the lock counts
most. These were tried without a clear gain: the check of the keys together with the commit, or
queued on its own; and the next log file prepared before a checkpoint.

A setting to try for large tables: the comparison gives MySQL a buffer pool of 64 MB, and our page cache
has 32 MB. With 3.9 million rows a cache of 64 MB alone gained nothing, but with a checkpoint every
256 MB of log instead of 64 MB inserts at 32 connections were 10-16% faster (measured on an earlier build). It costs the memory, a
log of up to four times the size, and a recovery that has as much more to replay. The defaults stay.

### After the work on bulk writes (branch `work/b1-speed`, 2026-12-26)

One run of `perf2.cjs` with `REPS=50 OLD=<port>`: build `f6776ad`, build `01d8988` before it and MySQL 8.4.10 took
turns, 100,000 rows, same settings and kind of machine as above (2.3 GHz). Medians relative to MySQL:

| Query | Before | After | After, minima |
|---|---|---|---|
| `b update no index` | 1.27x | 1.03x | 1.08x |
| `b update index` | 1.18x | 1.03x | 0.92x |
| `b insert select` | 1.19x | 1.06x | 1.12x |
| `b insert unique` | 1.12x | 0.96x | 1.00x |
| `b insert` | 1.07x | 0.85x | 0.86x |
| `b insert fk` | 1.04x | 0.92x | 0.94x |
| `z update 1000` | 1.13x | 0.96x | 1.02x |
| `b update same` (`SET a=a`) | 1.99x | 1.57x | 1.69x |
| `z upsert` | 0.74x | 0.99x | 1.08x |
| `r filter idx order` | 0.99x | 1.10x | 1.05x |

- `z upsert` (one row) took 0.33 ms after 0.25 ms, its minimum 0.18 ms after 0.13 ms: perhaps a regression, not
  looked into. Repeat it first, then count its instructions.
- `SET a=a` still decodes every row, takes its lock and evaluates `SET`. Less than that needs rows that are decoded
  only where they are read.
- Rates (`rates.cjs`, seven rounds of 0.7 s) did not change: reads by key 0.85 of MySQL's with 8 connections and
  0.84 with 32, inserts of one row 0.76 and 0.57, updates of one row 1.12 with 8. MySQL's own rates jump: in the run
  before, inserts were at 0.95 and 1.18. Statements of trivial cost, the inserts with many connections, the
  catalog lock and the load of 3.9 million rows were not worked on.
- All queries of `perf2.cjs` were not run again, only the writes and a few reads.

To find what became slower, count instructions with callgrind: wall times of two builds differ by up to
20% for no reason, counts by about 1% if the pages
are in the cache. But compare the time as well. A value that is written in
small pieces and read back in larger ones stalls the processor, and no count shows it.

Rows of a simple `SELECT` leave while the scan runs (`src/row_stream.rs`), but not over TLS and not for
prepared statements. The release profile builds the server as one unit with link-time optimization
(`Cargo.toml`): 4-10% faster for most statements, and never clearly slower, with the two builds
interleaved and also with their ports and data swapped. An earlier measurement had found no gain. A
build takes about 6 minutes on 4 cores, not 2. For experiments, `CARGO_PROFILE_RELEASE_LTO=false` and
`CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16` give the short build; compare only builds of the same kind.
Not tried: the faster hash in `src/hash_join.rs`, parallel scans. An insert changes the
counters of its table in the stored catalog in place (`src/storage/catalog_patch.rs`), and encodes the
whole catalog only if the root of an index moved or the stored bytes are not the expected ones.

## Missing against MySQL

`COMPATIBILITY.md` has the list.

## Not done

- A limit on the page cache during a checkpoint ("Memory" above), and the remaining places that hold the
  catalog lock for long.
- Runs on macOS and Windows, and power-loss evidence.

## Needs the owner's decision

- The licence.

