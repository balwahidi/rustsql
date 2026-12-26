# Changelog

All notable milestones in RustSQL's staged development are recorded here. Release boundaries follow the project's evidence-gated roadmap: internal prototype after Stage 2, disposable-data preview after Stage 4, local application alpha after Stage 7, beta after Stage 9, and release candidate review at Stage 10.

---

## Unreleased

### Upgrading
- Expressions with `LOCATE`, `INSTR`, `POSITION`, `LIKE`, `IF`/`CASE` and times now give MySQL's results. Indexes on expressions and `VIRTUAL` columns made by an older version are therefore built again once, at the first start (or when a replica is promoted). That start takes longer on large tables, and older versions cannot open the database afterwards. Databases without such indexes are not changed.
- Text keys are built again at the same time, because collations now sort all characters as MySQL does. This takes time on large databases and starts over after a crash. Take a backup first: older versions cannot open the database afterwards. Rows whose keys in a primary key or a unique index have become equal are all kept, and the log has a warning for each such table; so are rows whose primary key is now too long. Another index whose keys are now too long is dropped, a unique one too, and the log has an error for it. **Look at the log after the first start.** A dump of a table with equal keys cannot be imported until they are changed. `rustsql dump` names these rows, and keys that can be longer than 3,072 bytes, in warnings on stderr.
- **Foreign keys** need a unique key in the parent table (6125), unless `restrict_fk_on_non_standard_key` is 0, and get an index of their own. `REFERENCES` behind a single column no longer makes a foreign key, as in MySQL; those that exist stay.
- `INSERT ... VALUES` without a list of columns no longer computes the default of an `INVISIBLE` column.
- `STORED` generated columns keep the values that the older version computed until the row is updated.
- Backups are now written in format 4, which older versions cannot restore. Older backups can still be restored.
- Upgrade the replicas first, then the primary. For this version a replica waits until its primary is upgraded too, and says so in `Last_Error` and the log.
- `CREATE SQL SECURITY INVOKER VIEW` was accepted but had no effect: such views read their tables with the rights of the administrator. They are now checked against the caller's rights. **Views created before the upgrade have lost the clause; create them again.**
- **Accounts:** an account that relied on `GRANT OPTION` alone to give away rights it does not hold, or that wrote to tables whose rows its statements read without having `SELECT` on them, now gets an error as in MySQL.
- A log that is older than the database or the WAL archive is refused.
- **`group_concat_max_len` is 1,024 bytes by default, as in MySQL (it was 64 MiB).** Longer results of `GROUP_CONCAT` are cut with a warning, which is an error in a strict `INSERT` or `UPDATE`. Set the variable if you need more.
- A database without its log (`rustsql.wal`) is refused, also after a clean stop and with a WAL archive. Restore a backup instead of copying `rustsql.db` alone.

### Added
- **Replication, point-in-time recovery and hot backup:** asynchronous replicas (`--replica-of`, `replica-init`, `replica-promote`), a WAL archive with `restore --target-time | --target-lsn | --target-tx`, and `BACKUP DATABASE TO` while the server runs.
- **Network:** `--bind-address` with TLS required beyond the loopback interface unless plaintext is allowed on purpose, IPv6, client certificates, and hosts in account names.
- **SQL:** temporary tables, invisible columns, triggers, `CHECK` constraints, generated columns, expression, prefix and descending indexes, full-text search, window functions, recursive common table expressions, `JSON_TABLE` and the JSON functions, `ROLLUP`, `INTERSECT` and `EXCEPT`, `LOAD DATA`, `SELECT ... INTO OUTFILE`, a `time_zone` offset for each session and changeable `sql_mode`.
- **SQL that MySQL 8.4 has:** writing through views, subqueries in `ON DUPLICATE KEY UPDATE`, `FOR UPDATE` and `FOR SHARE` on views and with `OF`, `NOWAIT` and `SKIP LOCKED`, `DEFAULT (expr)` over other columns, `CHECK ... NOT ENFORCED`, and index keys of up to 3,072 bytes.
- **Keys:** `PRIMARY KEY` over a prefix, `ALTER INDEX ... VISIBLE | INVISIBLE`, foreign keys on `ENUM`, `SET`, `BINARY` and `DECIMAL`, and `ON DELETE | UPDATE SET DEFAULT`.
- **Character sets:** databases with `latin1`, `ascii` or `utf8mb3`, which their tables inherit, and `COLLATE` with their collations in expressions. Older versions cannot open a database that has one; those made with `utf8mb3` before stay `utf8mb4`.
- `DECIMAL` with up to 65 digits, 30 of them after the point.
- **Functions:** `ExtractValue`, `UpdateXML`, `STATEMENT_DIGEST`, `GTID_SUBSET` and `GTID_SUBTRACT`, lookahead, lookbehind and back references in `REGEXP`, `default_week_format`, `SQL_CALC_FOUND_ROWS` with `UNION`, and the ODBC forms `{d '...'}` and `{fn ...}`.
- **Accounts:** the privileges of MySQL 8.4 down to single columns, `SET PASSWORD`, expired passwords, locked accounts and `SHOW CREATE USER`.
- **Limits:** the memory of one query and of all queries together (`--max-query-memory-bytes`, `--max-total-query-memory-bytes`). `LOAD DATA` reads files of any size without holding them in memory.
- **Protocol:** zlib compression, and MySQL's types for the parameters of prepared statements.
- `rustsql check` and `CHECK TABLE` compare all index entries with the rows.
- **Import:** files written by MySQL 8.4 `mysqldump` load with `rustsql import` and through the `mysql` client.
- **Operation:** Prometheus metrics, a slow-query log, statement digests, an event log on stderr, `CHECK TABLE`, `SHUTDOWN` and optimizer statistics (`ANALYZE TABLE`).
- `tools/compare`: scripts that run the same statements, random queries, crashes and benchmarks on RustSQL and MySQL 8.4 and compare the results.

### Security
- Data files, logs, spill files and backups of the data can be read by the server's account only.
- A client has ten seconds to log in. Passwords in `PREPARE ... FROM` do not show in the process list.
- `GRANT` and `REVOKE` need the rights that they give or take, and statements that read a table to write another need `SELECT` on it.
- Backups, WAL archives and dump files can be read by the server's account only, too. A packet with a wrong number ends the connection (1156). A database that had accounts does not start without its `rustsql.auth`; `serve --new-accounts` starts it with new ones.
- `SQL SECURITY INVOKER` views check the rights of the caller.
- Triggers run with the rights of their definer, column by column, and a definer that lost `TRIGGER` on the table stops the write (1142), as in MySQL.
- A login over TLS no longer shows which accounts exist, and connections that never log in no longer keep replicas out.

### Fixed
- **Deadlocks** end the transaction that MySQL would end: the one with the fewest rows changed and kinds of locks held, on a tie the one that closed the circle. It used to be the newest one.
- `performance_schema.data_locks` has `INDEX_NAME`, and `LOCK_MODE` reads as in MySQL (`X,REC_NOT_GAP` for a locked row).
Durability:
- A database of an older version starts although a primary key of a `TEXT` or of several long columns gets longer than a page allows. Before, the first start failed, and every one after it.
- The server starts after a power failure that left the last commit half written in the log. That commit was never confirmed; it is dropped with a warning. Before, the server refused to start. Damage followed by a later commit is still refused.
- A disk that is full at a checkpoint no longer stops all writes until a restart. The checkpoint is tried again, and writes go on as long as there is room for the log.
- An older copy of the log beside the database is refused. Before, the commits in between were lost without a word.
- The log is replaced in one step, so that a crash at that moment cannot lose it. An interrupted restore is refused instead of opened.
- A broken foreign key in the data no longer stops every backup of the server; it is reported.

Transactions:
- `UPDATE`, `DELETE` and the statements of triggers read the latest rows under `REPEATABLE READ`, as in MySQL, so that no update of another transaction is lost.
- Statements that read rows to write others lock what they read under `REPEATABLE READ` and `SERIALIZABLE`, and a write of a unique value that an open transaction is removing waits instead of failing.
- Rows are changed and checked one by one, as in MySQL: `UPDATE t SET id = id + 1` and an `UPDATE` that swaps two unique values fail with 1062 when they meet a row that is still to be changed (add `ORDER BY`, or change the rows in two steps). `UPDATE IGNORE` and `DELETE IGNORE` of several tables skip single rows.
- `ON UPDATE CASCADE` of a table on itself is refused with 1451, and a table that has used its last `AUTO_INCREMENT` value gives 1062.
- A change of an account that cannot be saved is undone.
- `SIGTERM` and `Ctrl+C` stop the server cleanly on Unix.
- A transaction that gets a lock from one that is committing sees all of that commit.
- `LOCK TABLES` and single statements lock what the triggers and views of their tables use before anything runs, a deadlock between table locks is found at once (1213), and a locked table that is renamed keeps its lock.
- `ALTER TABLE` while a trigger of another session writes to the table could damage it, and sessions went on with the old definition of a table, a view or a trigger.
- A dump of a table whose indexes on expressions came from connections with different collations gave them all the first one: a unique index then refused rows on import, or let equal ones in.
- `import` of a file with a `DELIMITER` line removed the blanks at the ends of all its lines, also inside strings, and a line of a text that starts with the word `delimiter`; a script with `--continue-on-error` ran the end of a trigger with a `DECLARE ... HANDLER ... BEGIN` as statements of their own.
- A write in a transaction finishes however many tables other sessions create and drop meanwhile.
- `KILL QUERY` on a connection that runs nothing no longer hits its next statement, and it never stops a `COMMIT` or `ROLLBACK`.
- `INSERT ... SELECT` with user variables into a table with triggers computes them before the triggers where MySQL does, and no longer reports 1052 for columns that are not ambiguous.

Results. Several thousand expressions and random queries were compared with MySQL 8.4.10; among the errors found and fixed:
- `UPDATE` and `DELETE` with `key = 'A' COLLATE utf8mb4_bin` changed rows with other letter cases.
- Expressions over the columns of an outer query used the connection's collation instead of the column's.
- `NOT IN` and `NOT BETWEEN` over values of different types, comparisons of binary strings, `ENUM`, `SET`, `TIME` and `BIT`, and `COALESCE`, `IF` and `CASE` over a number and a date.
- An `INSERT` of a binary string into a numeric column stored the number of its bytes if the table has triggers or a subquery gave the string: `'12'` became 12594. `INSERT ... SELECT 0x41` was refused.
- A subquery that reads a variable which the query assigns, as in `SELECT @n := a, (SELECT COUNT(*) FROM t WHERE b < @n)`, ran only once.
- `SELECT @n := @n + 1 ... ORDER BY` numbers the rows in the order of the result.
- `utf8mb4_0900_ai_ci`, `utf8mb4_0900_as_cs`, `utf8mb4_unicode_ci` and `utf8mb4_general_ci` compare and sort all characters with the weights of MySQL 8.4.10.
- Indexes on expressions with a `DECIMAL` cut digits off, so that a condition on the expression lost rows and unique indexes reported duplicates that were none.
- Strings of `latin1`, `ascii` and `utf8mb3` connections compare without regard to case; they compared by byte.
- `GROUP_CONCAT` and other functions over binary strings keep every byte, `ZEROFILL` columns keep their zeros in strings, and values are rounded to the fraction digits of `TIME(n)`, `DATETIME(n)` and `TIMESTAMP(n)`.
- Types, scales and overflow errors of `DECIMAL` results, `AVG` of a wide `DECIMAL`, and `IF` and `UNION` of times and dates.
- Comments, character sets and collations are listed as in MySQL, and `SHOW INDEX` uses MySQL's order.
- `IF` and `CASE` that give a number next to a date lost rows, and so did `BETWEEN` on a `YEAR` column with a year of two digits.
- `_latin1 x'..'`, `CONVERT(... USING latin1)` and `UPPER` and `LOWER` of `latin1` texts. A column with `CHARACTER SET utf8mb4` in a `latin1` table refused characters that it should hold.
- Error 1146 names the database of the table.
- Constants next to date and time columns are rounded to the digits of the column (`t > 23.5`), whole `DOUBLE` values compare exactly with integers, and parameters next to `YEAR`, date and time columns mean what they mean in MySQL.
- `ON DUPLICATE KEY UPDATE id = VALUES(id)` stored 0 if the server makes the id and the table has a trigger, or an assignment has a subquery. A string column that was set to the `MAX` of a `BIT` column stored the byte and not the number.
- `ON DUPLICATE KEY UPDATE` on a table with a trigger whose id column has reached its last value updates the row with that id. It was error 1062, or another row with an equal key was updated.
- `ON UPDATE CASCADE` and `SET NULL` also act if only the case of the parent's key changes. `+column` of an `ENUM` or `SET` is the label, and `-column` of a `BIGINT UNSIGNED` that is out of range is error 1690.
- `WHERE column IS NULL` and `IS NOT NULL` with an index that holds the column, columns of derived tables that are `NULL`, `NULL` in upserts and from triggers, and `HAVING` on the keys of `WITH ROLLUP`.
- Dates compare with strings of rows as in MySQL, and `BIT` columns next to strings are binary strings.
- Settings that are out of range are cut to it with a warning.
- `STR_TO_DATE` takes a whole word for the name of a month or day (`'4 Maybe'` is no date).
- `LOAD DATA LOCAL` treats bad values like `IGNORE`, and a failed `LOAD DATA` leaves user variables as they are.
- `ORDER BY` through an index, and `LIMIT` after it, among texts of characters that weigh as much as many others (`㌀`, `ﷺ`).
- `LIMIT` with `ORDER BY` on some indexes, binary keys of nine bytes, and `TIMESTAMP` values of rows that are not committed yet.
- Types and labels of nested set operations, `ROLLUP`, `LAG` and `LEAD`; aggregates of an outer query; `YEAR` in prepared statements; results for `latin1` clients; string functions over binary strings.
- `ALTER TABLE` in a session whose `time_zone` is not UTC moved values by the offset of the zone when a column became a `TIMESTAMP` or stopped being one, when a `TIMESTAMP` column with a default was added, and in `STORED` columns computed from one. Rows changed that way by an older version keep the wrong time.
- A `DATETIME(n)` or `TIME(n)` stored in a string column has all `n` fraction digits, as in MySQL, not six or none.
- `ALTER TABLE` converts values to a new column type as MySQL does (a `TIME` becomes that time of today) and reports the rows that it copies. The default of a new `TIMESTAMP` column is a moment, not a local time; defaults of older databases stay as they were.
- Triggers: rows of `INSERT ... VALUES` are computed one after the other, so that they see what the triggers of the rows before have set; `NOW()` is one time for the whole statement; `USER()` is the client; `REPLACE` no longer removes a row with id 0; `NEW.x` can be selected and grouped by; and a chain of triggers may be as long as the stack allows.
- Scripts, dumps and statements that are sent together are cut correctly around `"..."` and around triggers whose body is an `IF` without `BEGIN`.
- The first account can log in to a server that listens on one address other than loopback.
- `CREATE TABLE ... SELECT` of a table with generated columns makes plain columns of them, and generated columns of numbers and times take `JSON` values.
- Indexes on the text of an expression compare in the collation of the connection that made them. Queries with another collation missed rows.
- Full-text search: `( )`, `<`, `>`, `~` and `"words"@n` in boolean mode, phrases in natural language mode, the errors of MySQL for queries that it cannot read, `MATCH` on columns of views and derived tables, and `TIMESTAMP` values in the session's time zone.
- `COALESCE`, `IFNULL` and `CASE` over dates next to numbers compare as in MySQL: a `DATE` stays `20240101` also where the others are `DATETIME`. An alias, or a plus sign before a column, counts as what it stands for, and a number that is a parameter is read as a date next to every date expression.
- An index on an expression that gives a `DATE` for some rows and a `DATETIME` for others, such as `COALESCE(d, dt)`, lost rows next to strings, and `BETWEEN` a string and a number lost rows through an index on an expression.
- `IN` lists of many thousand items took a time that grew with the square of their length.
- The warnings of a trigger's statements no longer show after the statement that fired it, and bad values in a trigger fail exactly when they do in MySQL.
- Times can be stored in number columns (`20240102030405`), which gave error 1366.
- `CREATE TABLE ... SELECT` and `INSERT` give omitted columns the types and defaults that MySQL gives them.

### Changed
- Much faster, measured against MySQL 8.4 with `tools/compare/perf2.cjs`: grouping, `DISTINCT`, `UNION`, hash joins, window functions, `GROUP_CONCAT`, rows found through an index, and changes of many rows. A plain `SELECT` over an unencrypted connection sends its rows while it runs instead of collecting them first.

## `[0.1.0-rc]` — Stages 1–10 Milestone Summary

### Phase 0 — Evidence-Gated Architecture Lab (Waves A, Gate B, Gate C)
- **E01 / E02 / E03 (Wave A):** Established reproducible Windows differential harness against MySQL 8.4.9, pinned `mysql2` `3.27.0` and PHP `PDO_MYSQL`, and selected a zero-dependency handwritten streaming SQL parser (`41/41` cases, `643 ns`/stmt on P-core 0).
- **E04 / E05 / E06 / E09 (Gate B):** Locked the core storage & durability design on real NVMe and deterministic fault injection:
  - Mutable `8 KiB` slotted-page B+ tree (`FORMAT_VERSION = 1`) + overflow page chains + `85/15` rightmost-append leaf splitting (`-42.2%` sequential SAF, `64/64` fail-closed corruption checks).
  - Hybrid adaptive row identity (Clustered PK for `<= 8 B`, generation-tagged 64-bit `RowID` + PK map for wide keys).
  - Redo WAL with `0.25 ms` QPC-backed adaptive bounded group commit (`0 ms` solo fast path, `44/44` crash-matrix pass).
- **E14 (Gate C):** Selected pessimistic per-row write locking + targeted per-waiter `Condvar`s + immediate Wait-For Graph deadlock detection (`25/25` cycles caught, exact `1213 / 40001`, youngest victim) + in-place MVCC undo (`100%` reclamation) + Early Lock Release (ELR).

### Stage 1 — In-Memory SQL Engine & CLI
- Implemented handwritten streaming tokenizer/parser, typed expression evaluator (`INT`, `BIGINT`, `DOUBLE`, `VARCHAR`, `NULL` 3-valued logic), strict-mode coercion, statement atomicity, and structured MySQL `errno`/`SQLSTATE` diagnostics under `#![forbid(unsafe_code)]`.
- Delivered `rustsql` CLI script runner passing `FIRST.md` acceptance and MySQL 8.4 differential tests.

### Stage 2 — Loopback MySQL 8.4 Classic Wire Server
- Implemented loopback-only (`127.0.0.1`) MySQL 4.1+ classic wire protocol (`HandshakeV10`), constant-time `caching_sha2_password` authentication (`sha2` + `subtle`), `RUSTSQL_PASSWORD`-only secret handling, bounded packet/connection caps, and explicit rejection of unsupported wire flags.
- Verified live against Oracle `mysql.exe` `8.4.9` and Node.js `mysql2` `3.27.0` (`5.19 MiB` idle RSS, `-98.8%` vs. MySQL 8.4.9; `33.1 KiB/conn` idle slope).

### Stage 3 — Persistent 8 KiB Slotted-Page B+ Tree & Versioned Catalog
- Implemented `RSQLDB01` (`FORMAT_VERSION = 1`) on-disk storage (`rustsql.db` + exclusive `rustsql.lock`), Page 0 `Superblock`, IEEE CRC32 per-page verification, `85/15` rightmost-append splits, overflow page chains, free-list reclamation, and bounded CLOCK `Pager`.
- Verified randomized insert/update/delete/reinsert/reopen equivalence against an ordered in-memory oracle and fail-closed corruption rejection.

### Stage 4 — Atomic Transactions, Binary Redo WAL & Crash Recovery
- Implemented `BEGIN` / `START TRANSACTION` / `COMMIT` / `ROLLBACK`, `autocommit = 0 | 1`, disconnect rollback, implicit DDL commit, and statement-level savepoints inside private `TxOverlay` buffers.
- Implemented `RSQLWAL1` binary Redo WAL (`rustsql.wal`) with generation-salted CRC32 frames, `0.25 ms` adaptive bounded group commit, off-path checkpointing and safe WAL recycling, and double-crash-safe tail-vs-interior fail-closed recovery.
- Passed the 10-point `FaultPageStore` crash matrix and live `TerminateProcess` recovery drills (`11.1 ms` recovery, `0` lost acknowledged commits).

### Stage 5 — Query Coverage, E05 Hybrid RowID Secondary Indexes & EXPLAIN
- Added `CREATE [UNIQUE] INDEX`, `DROP INDEX`, composite secondary indexes, E05 hybrid `RowID` tables for wide `VARCHAR(>8)` PKs, range scans, covering index scans, `INNER JOIN` / `LEFT JOIN`, `GROUP BY` / `HAVING`, aggregates (`COUNT`/`SUM`/`MIN`/`MAX`/`AVG`), `ORDER BY`, `LIMIT`/`OFFSET`, `DISTINCT`, and 10-column `EXPLAIN`.
- Verified `5/5` canonical query SHA-256 hash matches against MySQL 8.4.9 and **`-79.27%`** disk footprint on 10,000 wide-UUID rows + 5 secondary indexes (`3.52 MiB` vs. `17.00 MiB`).

### Stage 6 — Concurrent Sessions, Row-Level Locking & MVCC Snapshots
- Replaced global serialized writer gating with `RowLockManager` per-row & unique-key exclusive locks, Wait-For Graph deadlock detection (`1213 / 40001`), lock wait timeouts (`1205 / HY000`), bounded in-memory `MvccVersionStore` undo chains (`REPEATABLE READ` and `READ COMMITTED`), and Early Lock Release after FIFO WAL enqueue.
- Lifted `explicit_tx_durable c=32` from `0.42x` to `0.82x` of MySQL 8.4.9 while maintaining `-36%` lower `autocommit c=32` p99 (`3.20 ms` vs. `5.00 ms`), `74.7x` faster `TerminateProcess` crash recovery (`19.2 ms` vs. `1,434 ms`), and `-97.8%` active RSS (`11.3 MiB` vs. `520 MiB`).

### Stage 7 — Usable MySQL Server (TLS, Accounts, Grants, Native Binary Prepares)
- Added TLS 1.2/1.3 transport via `rustls` (`--tls-cert`, `--tls-key`), multi-account management (`CREATE USER`, `ALTER USER`, `DROP USER`, `GRANT`, `REVOKE`, `SHOW GRANTS` persisted atomically in `rustsql.auth` with `1142 / 42000` privilege enforcement), `SHOW TABLES`, `COM_RESET_CONNECTION` session/pool reset, cooperative `KILL QUERY` / `--max-execution-time-ms` cancellation (`1317 / 70100`), and native binary prepared statements (`COM_STMT_PREPARE`, `COM_STMT_EXECUTE`, `COM_STMT_CLOSE`, `COM_STMT_RESET`) verified live with Node `mysql2` `conn.execute(...)` and PHP `8.2.12` `PDO_MYSQL` (`ATTR_EMULATE_PREPARES => false`).

### Stage 8 — Migration & Administration Tooling
- Added `ALTER TABLE` (`ADD COLUMN`, `DROP COLUMN`, `RENAME COLUMN`, `ADD [UNIQUE] INDEX`, `DROP INDEX`, `ADD FOREIGN KEY`, `DROP FOREIGN KEY`), `DEFAULT` column values, single-column `FOREIGN KEY` constraints (`ON DELETE RESTRICT | CASCADE`, `1451` / `1452`), `migrate-preview` rewrite/lock risk planner, offline physical `backup` / `verify` / `restore` (with SHA-256 `backup-manifest.json` covering `rustsql.db`, `rustsql.wal`, and `rustsql.auth`), read-only `check` / `status` / `doctor`, and deterministic logical `dump` / `import` (including `--check-only` unsupported-clause validation).

### Stage 9 — Performance & Hardening (First-Touch FPI + `PageDelta` WAL & Zero-Copy Scans)
- Added first-touch Full-Page Image + compact byte-run `PageDelta` redo WAL records (`WAL_KIND_PAGE_DELTA = 5`) cutting update WAL write volume **`59.7x`** (`137.2 B/tx` average, `~88 B/tx` steady-state) plus zero-copy inline leaf scans and a 5,000-op / 33-crash delta-WAL fuzz harness.
- Final quiet-CPU equal-durability re-benchmark (`stage9-delta-wal-vs-mysql84.json`): RustSQL beats MySQL 8.4.9 across **all three** explicit durable transaction concurrencies (`c=1`: **`1.80x`**, `c=8`: **`1.12x`**, `c=32`: **`1.22x`** at `18,258` vs. `14,960 TPS` with `1.41x` lower p99), beats MySQL on `autocommit c=1` (`1.05x`) and `c=8` (`1.30x`), achieves **`48.75x`** faster cold start (`11.36 ms`), **`107.38x`** faster `TerminateProcess` crash recovery (`11.55 ms`, `0` lost commits), **`-78.31%`** wide-UUID disk footprint (`3.69 MiB` vs. `17.00 MiB`), and **`-98.02%`** active RSS (`10.36 MiB` vs. `522.91 MiB`).

### Stage 10 — Release Candidate Documentation, Query Execution Optimization & Cross-Platform CI
- Published public documentation grounded in verified measurements and explicit unsupported limits: [README.md](README.md), [COMPATIBILITY.md](COMPATIBILITY.md), [RECOVERY.md](RECOVERY.md), and [CHANGELOG.md](CHANGELOG.md).
- Added O(1) direct-indexed `Pager` frame table (eliminating `HashMap` hashing on page reads), zero-copy `BTree::get_with` / `BTree::visit_range` + binary-search `count_range`, projected raw-filter row decoding (`decode_row_projected`), hoisted zero-clone `PrimaryEqRef` join probes, streaming single-pass `GROUP BY`, `COUNT(*)` covering-count dispatch fix (`AggFunc::CountStar`), and reusable stack-formatted text resultset row encoding.
- Flipped `Q3` (`3.08x` p50), `Q4` (`1.56x` p50), and `Q5` (`1.59x` p50) from trailing to beating MySQL 8.4.9, accelerated `Q1` (`1.50x` p50) and lifted `Q2` from `0.39x` to `0.68x–0.73x` p50 (`0.89x` p99), with `5/5` canonical query SHA-256 matches and `105/105` passing tests (`4.08 MiB` release binary SHA-256 `cad4e22f1d4451697f860f7f2ec94d85918cbaff0adf6106f4d3fc1a7f9ea69a`).
- Expanded GitHub Actions CI matrix in `.github/workflows/ci.yml` to cover `ubuntu-latest`, `macos-latest`, and `windows-latest`.
