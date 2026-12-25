# RustSQL audit: full findings

Date: 2026-12-23. Reference: MySQL 8.4.9 on the same machine.

**Trees checked**
- `main` = `d7015ff`
- `readiness/combined` = `4826693` (local branch: `main` + open PRs #21, #22, #23)

**How to read this**
- "Where": `main` means the bug is in `main` today (and in combined). `PR #n` means it is only in that open pull request.
- Line numbers are for the combined tree, so they can be off by some lines in `main`.
- "Checked": **L** = re-run or confirmed in code by the lead reviewer. **A** = reproduced by the Sonnet auditor only.

## 1. Fix first

| # | Problem | Where | Code | Checked |
|---|---|---|---|---|
| 1 | A query with about 250 `OR` terms (2.4 KB), or about 200 `+` terms, overflows the 256 KiB connection stack and kills the whole server. Debug builds use 1 MiB, so tests cannot see it | main | server.rs:33 | L |
| 2 | Permanent whole-server deadlock: session B has an open transaction, A runs `CREATE VIEW`, B runs `DESCRIBE` on that view. Needs a restart | main | session.rs:9942, lock_mgr.rs:47 | L |
| 3 | `ANALYZE TABLE`, `CREATE/ALTER DATABASE`, `CREATE/DROP VIEW` freeze all sessions while any idle transaction is open. `KILL` does not help | main | session.rs | L |
| 4 | One slow `SELECT` plus one waiting write freezes every session until the `SELECT` ends (catalog mutex held during execution) | main | session.rs:13933, 5045 | L |
| 5 | Joins keep every intermediate row in memory: `COUNT(*)` over three 200-row tables peaks at 1.8 GB. No limit found | main | exec.rs:27222 | L |
| 6 | Exponent numbers are misread: `SELECT 1e3` returns 1, and `price*1e3` stores 7 instead of 7000. `VALUES (1e3)` is a syntax error | main | lexer.rs:778 | L |
| 7 | `GROUP BY 1` returns one row for everything; `ORDER BY 2` is ignored, so `LIMIT` picks wrong rows | main | exec.rs:32579, 5906, 29518 | L |
| 8 | `UPDATE t SET a=a+1, b=a` stores the old `a` in `b`; MySQL stores the new one. Same for `ON DUPLICATE KEY UPDATE` | main | session.rs:31381, 35225, 14338 | L |
| 9 | DOUBLE values lose digits when written as text: `2.5e-20` becomes 0. `dump` then `import` silently changes data | main | types.rs:144, 369; catalog.rs:1105 | L |
| 10 | Deleting a parent row while another session inserts a child leaves an orphan foreign key | main | session.rs:35716 | L |
| 11 | A dump of a self-referencing table cannot be imported (1452) | main | admin.rs:7205 | L |
| 12 | A replica started once without `--replica-of` accepts writes, then silently diverges after it is reattached ("Lag 0") | main | replication | L |

## 2. Only in the open pull requests

| # | Problem | Where | Code | Checked |
|---|---|---|---|---|
| 13 | Under 8 insert clients, only 1 DDL statement finished in 15 s (3 timed out). `main` 4,422, MySQL 1,638: a regression | PR #21 | session.rs:9598-9780, lock_mgr.rs:75 | L |
| 14 | `LOCK TABLES`: a failed lock does not commit/release, FK DDL locks the wrong database, permissions per alias ignored | PR #21 | session.rs | L |
| 15 | `UPDATE ... WHERE id=` skips a functional UNIQUE index, so duplicates are stored | PR #22 | session.rs:14255 | L |
| 16 | `DELETE/UPDATE ... MATCH()` outside the default database reads the same-named table in the default database and changes the wrong rows, or fails with 1146 | PR #22 | exec.rs:2094, 15860 | L |
| 17 | FULLTEXT ignores collation: `cafe` misses `café`, `resume` misses `résumé` | PR #22 | fulltext.rs:59 | L |
| 18 | FULLTEXT boolean groups `( )` are silently ignored: wrong rows | PR #22 | fulltext.rs:785 | L |
| 19 | Triggers do not check column SELECT/UPDATE privileges; `DROP TRIGGER` resolves the name again without rechecking | PR #23 | session.rs:42658, 42278 | L (code) |
| 20 | UPDATE with triggers and cascades writes stale rows, brings back a deleted child, or raises a false 1452 | PR #23 | session.rs:45235, 46097 | L |
| 21 | Self-cascading DELETE fires extra triggers; BEFORE triggers see old/NULL generated columns | PR #23 | session.rs | L |
| 22 | UPDATE/DELETE through a join view fails with 1146 once triggers exist | PR #23 | session.rs | L |
| 23 | Trigger `WHERE id=NEW.pid` scans the table: 2.9 / 19 / 174 ms at 1k / 10k / 100k rows. Upserts with a trigger scan too | PR #23 | session.rs | L |
| 24 | A chain of nested triggers can crash the server (same stack problem as #1) | PR #23 | server.rs:33 | A |

Earlier review findings: PR #22, all 7 fixed. PR #23, items 1-6, 9, 10 fixed; 7 and 8 (privileges) still broken. PR #21, snapshot deadlock, buffered writes and view DDL fixed; three items in row 14 still broken; its networking and login findings were not checked.

PRs #21 and #23 conflict with each other in 4 places. The combined branch already has them resolved, but exists only on this computer.

## 3. Serious, all in `main`

**Performance and limits**
- `UPDATE`/`DELETE` use an index only for exactly `pk = constant`. Secondary or unique index, `IN`, `BETWEEN`, `pk AND x`, aliases and composite keys scan the table and hold the shared lock. session.rs:34787. (L)
- A JavaScript number bound to a prepared statement is sent as DOUBLE and loses the index, for reads and writes. exec.rs:18128, 19281. (L)
- Correlated `EXISTS` and scalar subqueries re-run the inner query for each outer row without its index. exec.rs:12382. (L)
- `LEFT JOIN` with a filter on the right table: 5.5 s against 2 ms in MySQL. (L)
- 4,096-byte limit per SQL statement, no flag. A 150-row insert or a 5,000-character value fails. session.rs:810. (L)
- 1,024 dirty pages (8 MiB) per transaction, no flag. `ALTER ADD COLUMN`, full UPDATE and DELETE fail on 8,000 rows of 1.5 KB; adding FULLTEXT fails at 30,000 short rows. storage/tx.rs:26. (L)
- 256 prepared statements per connection; after that every new one fails. mysql2 caches up to 16,000. binary_proto.rs:66. (L)
- An idle snapshot can exhaust the 64 MiB undo space, then inserts on unrelated tables fail. (L)

**Wrong results**
- Division is rounded before the next step: `2/3*100` = 66.6700. types.rs:302. (L)
- `GROUP BY name` picks the alias before the column. exec.rs:34101. (L)
- Window functions and scalar subqueries lose the collation, so later filters and groups are case-sensitive. exec.rs:10470. (L)
- `CASE`/`IF` mixing text and numbers compares as numbers. exec.rs:16179. (L)
- `MIN`/`MAX` on ENUM use the index order, not the text. exec.rs:16987. (L)
- Column order of `NATURAL RIGHT JOIN` and `RIGHT JOIN USING`. exec.rs:2540. (L)
- ADDTIME on a datetime is wrong; `æ` and `ae` count as duplicates under unicode_ci. (L)
- `INSERT ... SELECT` in a repeatable-read transaction writes stale data. (L)
- `SET TRANSACTION ISOLATION LEVEL` stays for the whole session. (L)

**Clients and frameworks**
- Text results such as `CONCAT(1,2)`, `->>`, `LAG(varchar)` arrive as a Buffer in Node. exec.rs:10470. (L)
- MySQL conversions fail: number into VARCHAR, `varchar = 456`, `'2'+'3'`, 2.5 into INT. (L)
- Normal connection statements fail: `SET SESSION wait_timeout`, multi-part `SET NAMES`, `ONLY_FULL_GROUP_BY`, `@@init_connect`, `@@sql_auto_is_null`, `START TRANSACTION READ ONLY`. (L)
- The collation requested by the client is ignored, so `'a'='A'` is false. protocol.rs:862. (L)
- Comparing `utf8mb4_bin` with a `_ci` column fails with 1267. collation.rs:478. (L)

**Operations**
- Default replication breaks under load: 66,325 commits on the primary, 2,140 on the replica, then a permanent gap that needs a reseed. (L)
- An offline backup of a standby breaks it. `replica-promote` on a primary makes it unable to start. (L)
- The startup admin lacks SUPER, so the documented hot backup fails with 1227. (L)
- `import` rejects normal mysqldump files. (L)
- A comment inside a CHECK or generated column makes the dump impossible to import. parser.rs:1532. (L)
- `serve` starts empty and accepts writes if `rustsql.db` is missing or empty, while `check` refuses. pager.rs:262. (L)
- No page checksum check at startup, although RECOVERY.md 2.4 says there is one. (L)
- No graceful shutdown; the server logs nothing, even when writes stop. main.rs:1119. (A)
- An empty or wrong archive folder passes verification. `import` commits row by row (31x slower). (A)
- B+ tree leaves are never merged, so files do not shrink. Spill folders are left behind after a crash. (A)

**Smaller**
- Any open transaction blocks `CREATE`/`ALTER` on unrelated tables; `main` waits forever, combined times out after 5 s. (L)
- Duplicate-key messages show the key definition (`'(b+1)'`), not the value. (L)
- Over-long keys are accepted at `CREATE` and fail at `INSERT` with 1030. (L)
- Rolled-back AUTO_INCREMENT ids are reused after a restart. (L)
- `MAX(k)`, `MIN(id)` and `ORDER BY ... DESC LIMIT` scan; `EXPLAIN` shows "filesort" where none happens. (L)
- Bad data in a functional index is reported as "corrupt page 0". (L)
- `AVG` of integers returns a float, `BOOLEAN` reports length 4, a `ROWS ? PRECEDING` parameter fails. (L)
- Only `YYYY-MM-DD` dates are accepted; punctuation sorts differently in `_ci` collations. (L)

## 4. Missing features

Of 375 MySQL functions and operators: 118 work, 50 are partial, **207 are missing**, and only 3 of those are declared in COMPATIBILITY.md.

- **Syntax:** `"double quotes"`, `ON UPDATE CURRENT_TIMESTAMP`, `ADD COLUMN ... AFTER`, `ALTER COLUMN SET DEFAULT`, `DEFAULT (now())`, `SERIAL`, `DECIMAL UNSIGNED`, `CREATE TABLE LIKE / AS SELECT`, temporary tables, `INSERT ... SET`, subqueries in `SET`/`VALUES`, `RENAME INDEX`, index `COMMENT`, `WITH ROLLUP`, named windows, `FROM DUAL`.
- **Operators:** `&&`, `||`, `XOR`, `!`, `DIV`, all bit operators, `IS TRUE`.
- **Date:** `CURDATE`, `DATE`, `DATE_FORMAT`, `STR_TO_DATE`, `UNIX_TIMESTAMP`, `FROM_UNIXTIME`, `TIMESTAMPDIFF`, `EXTRACT`, `LAST_DAY`, `WEEK`.
- **Math and general:** `GREATEST`, `LEAST`, `RAND`, `UUID`, `POW`, `SQRT`, `TRUNCATE`, `USER()`, `ROW_COUNT`, `FOUND_ROWS`, `GET_LOCK`, `SLEEP`.
- **Text and hash:** `REPEAT`, `MID`, `REGEXP_REPLACE`, `TO_BASE64`, `MD5`, `SHA1`, `SHA2`.
- **Aggregates and windows:** `STDDEV`, `VARIANCE`, `BIT_AND/OR`, `NTILE`, `PERCENT_RANK`, `CUME_DIST`.
- **JSON:** `JSON_TABLE`, `JSON_SEARCH`, `JSON_VALUE`, `JSON_MERGE_PATCH`, `MEMBER OF`.

## 5. Unfinished project work (from the roadmap)

- PRs #21, #22, #23 are open; the combined branch is not on GitHub.
- No CI run since 2026-12-17 (manual only, switched off on purpose).
- No recent Linux or macOS evidence, no 2 vCPU / 2 GiB run, no physical power-loss test, no sustained use or outside review.
- Licence not chosen.
- Experiments E07, E08, E10-E13, E15-E21 pending.
- README and CHANGELOG are out of date: 4.08 MiB binary (now 14.94), 105 tests (now 583), "only 127.0.0.1" (now configurable). Neither mentions triggers, FULLTEXT, replicas or point-in-time recovery.

## 6. Performance

Machine idle, 120,000 rows, both servers on default settings except a 64 MB MySQL buffer pool. Median milliseconds.

| Query | RustSQL | MySQL | |
|---|---|---|---|
| Primary-key lookup | 0.067 | 0.066 | same |
| Lookup by secondary index | 0.54 | 0.79 | RustSQL faster |
| Join + group | 11.2 | 18.2 | RustSQL faster |
| Group by, few groups | 15.7 | 20.0 | RustSQL faster |
| Window rank | 5.8 | 6.4 | RustSQL faster |
| Full scan with LIKE | 43.5 | 9.3 | 4.7x slower |
| Large sort, all rows returned | 464 | 88 | 5.3x slower |
| `ORDER BY price DESC LIMIT 20` (indexed) | 14.8 | 0.28 | 52x slower |
| `COUNT(DISTINCT cat)` (indexed) | 32.4 | 0.45 | 73x slower |
| Prepared lookup with a JavaScript number | 29.1 | 0.24 | 119x slower |
| `LIMIT 20 OFFSET 50000` | 421 | 2.8 | 151x slower |
| Correlated scalar subquery, 500 rows | 4,036 | 1.1 | about 3,700x slower |
| Correlated `EXISTS`, 10,000 rows | 15,813 | 2.0 | about 8,000x slower, and 4x worse each time the table doubles |

Durable updates by primary key, per second (one 3-second run each):

| Clients | RustSQL | MySQL |
|---|---|---|
| 1 | 2,026 | 1,466 |
| 8 | 7,483 | 7,421 |
| 32 | 11,783 | 17,834 |

Updates by a secondary index, 8 clients, 20,000 rows: 133 per second against 7,490. An unrelated lookup slowed from 0.10 to 13.9 ms during that test (MySQL: 0.12 ms).

A release build with full link-time optimisation is 7% smaller and up to 9% faster on scans and sorts. It is not a fix for anything above. All results matched MySQL except the order of tied rows and the type of `AVG` on integers.

## 7. What held up

- Tests: `main` 509/509, combined 583/583; formatting and lint clean.
- 66 forced kills with a ledger: no lost or half-written commits. 63,000 damaged-file trials: no panics.
- Lost-update, bank-total, deadlock, `NOWAIT`, `SKIP LOCKED` tests.
- Hot backup under load, restore, point-in-time recovery, upgrade from `main`.
- Indexed and unindexed tables agreed in 12 fuzz runs over 4 collations; several thousand random queries matched MySQL outside the families above.
- Pools with 100 clients, mysql CLI, Drizzle and Kysely basics.

## 8. Not covered

- **Security:** login, privileges, TLS, hostile network input and file-path limits. The Sonnet auditor for this area was stopped by a safety filter.
- Linux, macOS, real power loss, long-running use.
- Real PHP, Java, Python and Ruby clients. The connection statements were tested, the frameworks were not.
- LOAD DATA into generated columns; replication of the new index types.
