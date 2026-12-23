# MySQL 8.4 Compatibility Matrix

RustSQL (`8.4.9-rustsql`) targets a measured, well-defined subset of **MySQL Community Server 8.4.9 (InnoDB)** with strict mode enforced (`STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION`), UTC session timezone (`+00:00`), and `utf8mb4` (defaulting to `utf8mb4_bin` wire ID `46` for backward compatibility, with real Unicode collations `utf8mb4_0900_ai_ci`, `utf8mb4_unicode_ci`, `utf8mb4_general_ci`, `utf8mb4_0900_as_cs`, `utf8mb4_0900_bin`, and `binary`).

- **Policy:** Unsupported syntax, system variables, and wire flags fail explicitly with MySQL-compatible error numbers and `SQLSTATE`s before producing side effects. RustSQL never silently accepts settings that alter semantics.
- **MariaDB:** MariaDB compatibility is **not inferred** from MySQL 8.4 results and is currently untested; MariaDB executable comments (`/*M!...*/`) are explicitly rejected (`1235 / 42000`).

---

## Loading `mysqldump` files

`rustsql import --input dump.sql` and `mysql ... < dump.sql` against the running server both load the files that MySQL 8.4 `mysqldump` writes: tables, keys, foreign keys (including cycles), views, data with or without `--hex-blob`, `LOCK TABLES`, `DISABLE KEYS` and the `/*!NNNNN ... */` settings around them.

- **Accepted and without effect:** `UNIQUE_CHECKS`, `SQL_LOG_BIN`, `@@GLOBAL.GTID_PURGED` (there is no binary log and there are no GTIDs), `DEFAULT ENCRYPTION='N'`, column and index comments, `USING BTREE|HASH`, `ASC`/`DESC` and `INVISIBLE` on keys, the table options `ROW_FORMAT`, `STATS_*`, `PACK_KEYS`, `CHECKSUM`, `DELAY_KEY_WRITE`, `AVG_ROW_LENGTH`, `MIN_ROWS`, `MAX_ROWS`, `KEY_BLOCK_SIZE`, and the character set of the client that created a view (`cp850`, `latin1` and similar). Statement text must still be UTF-8: other text is rejected, never converted.
- **Rejected by name:** triggers, stored routines and events (dump with `--skip-triggers` and without `--routines`/`--events`), generated columns, prefix and functional index keys, `ON UPDATE CURRENT_TIMESTAMP`, invisible columns, encryption. `rustsql import` checks the whole file first and runs nothing if it finds one of these; the `mysql` client stops at the first one.
- **Size:** a statement is limited by the statement size limit of the server or of `rustsql import`. `mysqldump` writes rows many at a time; `--skip-extended-insert` or a smaller `--net-buffer-length` keeps statements short.

## 1. Verified Client Drivers & ORMs

Measured head-to-head against live **MySQL Community Server 8.4.9** on Windows 11 (`SERVER_VERSION = "8.4.9-rustsql"`, TCP loopback, `caching_sha2_password`):

| Driver / ORM | Version Verified | Transport & Auth | Status | Verified Coverage & Notes |
|---|---|---|---|---|
| Oracle `mysql` CLI | `8.4.9` (Win64) | TCP loopback, `caching_sha2_password` (`--ssl-mode=DISABLED`) | **Passing** | **10/10** checks vs. MySQL 8.4.9 (~**2.4× faster**): interactive queries, DDL, views, `SHOW`, `DESCRIBE`, `EXPLAIN FORMAT=JSON`. |
| Oracle `mysqldump` | `8.4.9` (Win64) | TCP loopback, `caching_sha2_password` | **Import only** | Files that `mysqldump` writes from MySQL 8.4 load into RustSQL (see *Loading `mysqldump` files* below). Running `mysqldump` **against** RustSQL is still unsupported: it executes `/*!40100 SET @@SQL_MODE='' */`, which is rejected to keep strict mode. Use `rustsql dump` to export from RustSQL. |
| Node.js `mysql2` / `mysql2/promise` | `3.27.0` (Node `v24.16.0`) | TCP loopback, `caching_sha2_password` | **Passing** | **7/7** vs. MySQL 8.4.9 (**1.89× faster**): pooling, all 14 column types over native binary `COM_STMT_PREPARE`/`COM_STMT_EXECUTE`, `namedPlaceholders`, `ON DUPLICATE KEY UPDATE`, `SAVEPOINT`, `COM_RESET_CONNECTION`, concurrent `FOR UPDATE SKIP LOCKED`/`NOWAIT`, recursive CTEs, `EXPLAIN FORMAT=JSON`. |
| Drizzle ORM (`drizzle-orm/mysql2`) | with `mysql2` `3.27.0` (Node `v24.16.0`) | TCP loopback, `caching_sha2_password` | **Passing** | **6/6** vs. MySQL 8.4.9 (**1.73× faster**): schema DDL, `VALUES (DEFAULT)`, `$returningId()`, `onDuplicateKeyUpdate`, joins + `GROUP BY`, prepared queries, relational queries API (`LEFT JOIN LATERAL` + `JSON_ARRAYAGG` + `ROW_NUMBER() OVER (...)`), nested savepoint transactions, CTEs, `.for('update', { skipLocked: true })`. |
| Python `PyMySQL` + `SQLAlchemy` | `PyMySQL` `2.2.8` + `SQLAlchemy` `2.1.10` | TCP loopback, `caching_sha2_password` | **Passing** | **10/10** vs. MySQL 8.4.9 (**1.84× faster**): `create_engine` + `pool_pre_ping`, `Base.metadata.create_all`/`drop_all`, full `inspect(engine)` & `MetaData.reflect()` schema reflection, ORM CRUD + `selectinload`/`joinedload` across `Numeric`/`Boolean`/`Date`/`DateTime`/`JSON`/`LargeBinary`, `begin_nested()` savepoints, `mysql_insert().on_duplicate_key_update()` with `AS new`, `with_for_update(skip_locked=True/nowait=True)`, recursive CTE + window + view, FK `ON DELETE SET NULL`/`CASCADE`. |
| Prisma (`prisma db push` + `@prisma/client`) | `6.19.3` (Node `v24.16.0`) | TCP loopback, `caching_sha2_password` | **Passing** | **7/7** vs. MySQL 8.4.9 (**1.72× faster**): schema introspection over `INFORMATION_SCHEMA` + `BINARY` operator, `prisma db push` + idempotent re-push with multi-action `ALTER TABLE`, nested relation `create`, `createMany`, `upsert`, `findMany` + `include` + `contains`, `aggregate`, `groupBy`, interactive `$transaction` + rollback, `$queryRaw`, cascade `delete`, parameterized `LIMIT ? OFFSET ?`. |
| PHP `PDO_MYSQL` (`mysqlnd`) | PHP `8.2.12` | TCP loopback, `caching_sha2_password` | **Passing** *(Stage 7 verified)* | Verified with `PDO::ATTR_EMULATE_PREPARES => false` (native binary `COM_STMT_PREPARE`/`COM_STMT_EXECUTE` + column metadata via `getColumnMeta`). |

---

## 2. Data Types & Engine Limits

RustSQL implements **28** column data type variants (including `UNSIGNED`/`ZEROFILL` integer widths) plus SQL `NULL`:

| Type (and Aliases) | Wire Type Code | Storage & Semantics | Status |
|---|---:|---|---|
| `TINYINT [UNSIGNED] [ZEROFILL]` / `BOOLEAN` / `BOOL` | `MYSQL_TYPE_TINY` (`1`) | Signed 8-bit (`-128` .. `127`) or unsigned 8-bit (`0` .. `255`). Optional display width accepted (zero-padded in text wire output with `ZEROFILL`, which implies `UNSIGNED`); `TRUE`/`FALSE` map to `1`/`0`. Overflow rejected in strict mode (`1264 / 22003`). | **Passing** |
| `SMALLINT [UNSIGNED] [ZEROFILL]` | `MYSQL_TYPE_SHORT` (`2`) | Signed 16-bit (`-32,768` .. `32,767`) or unsigned 16-bit (`0` .. `65,535`). Overflow rejected (`1264 / 22003`). | **Passing** |
| `MEDIUMINT [UNSIGNED] [ZEROFILL]` | `MYSQL_TYPE_INT24` (`9`) | Signed 24-bit (`-8,388,608` .. `8,388,607`) or unsigned 24-bit (`0` .. `16,777,215`). Overflow rejected (`1264 / 22003`). | **Passing** |
| `INT [UNSIGNED] [ZEROFILL]` / `INTEGER` | `MYSQL_TYPE_LONG` (`3`) | Signed 32-bit (`-2,147,483,648` .. `2,147,483,647`) or unsigned 32-bit (`0` .. `4,294,967,295`). Optional display width accepted. Overflow rejected (`1264 / 22003`). | **Passing** |
| `BIGINT [UNSIGNED] [ZEROFILL]` | `MYSQL_TYPE_LONGLONG` (`8`) | Signed 64-bit (`i64::MIN` .. `i64::MAX`) or unsigned 64-bit (`0` .. `u64::MAX`, stored as `Value::UInt(u64)`). Wire `column_length = 20`. Overflow rejected (`1264 / 22003`). | **Passing** |
| `FLOAT[(p)]` | `MYSQL_TYPE_FLOAT` (`4`) | IEEE-754 32-bit float (`f32`; `-0.0` normalized to `0.0`). `FLOAT(p)` for `p <= 24` maps to `FLOAT`, `25 <= p <= 53` maps to `DOUBLE` per MySQL 8.4. The two-argument `FLOAT(M,D)` form is rejected because scale enforcement is unsupported. `UNSIGNED` and `ZEROFILL` are explicitly rejected on floating-point types. Shown with six significant digits, as MySQL does; `rustsql dump` writes every digit. | **Passing** |
| `DOUBLE` / `DOUBLE PRECISION` / `REAL` | `MYSQL_TYPE_DOUBLE` (`5`) | IEEE-754 64-bit float (`-0.0` normalized to `0.0`; wire `decimals = 31`). A literal with an exponent (`1e3`, `2.5E-20`) is a `DOUBLE`; one that is not finite is rejected (`1367 / 22007`). Text output uses the shortest digits that read back exactly, in MySQL's exponent form below `1e-15` and for whole numbers from `1e15`. `UNSIGNED` and `ZEROFILL` are explicitly rejected. | **Passing** |
| `DECIMAL(p, s)` / `NUMERIC(p, s)` | `MYSQL_TYPE_NEWDECIMAL` (`246`) | Exact fixed-point decimal (`i128` backing; `p` in `1..=38`, `s` in `0..=min(p, 18)`; defaults to `DECIMAL(10, 0)`). Half-away-from-zero rounding; exact 256-bit intermediate multiply/divide with zero float fallback; overflow rejected (`1264 / 22003`). Quotients carry MySQL's extra fraction digits (groups of nine, truncated) through further arithmetic, comparisons, casts and storage, and show four more digits than the dividend (at most 30). Unlike MySQL (65 digits), values beyond 38 digits are not held. | **Passing** |
| `DATE` | `MYSQL_TYPE_DATE` (`10`) | Strict Gregorian calendar date (`0001-01-01` .. `9999-12-31`, leap-year validated). Invalid/zero dates rejected (`1292 / 22007`). | **Passing** |
| `TIME[(fsp)]` | `MYSQL_TYPE_TIME` (`11`) | Signed microsecond duration (`-838:59:59.000000` .. `+838:59:59.000000`); persists per-column `fsp` (`0..=6`), truncates toward zero to `fsp` on write/`CAST`, propagates `fsp` into expression wire `decimals`, and encodes 0/8/12-byte binary wire packets. | **Passing** |
| `YEAR[(4)]` | `MYSQL_TYPE_YEAR` (`13`) | Calendar year `0000` or `1901` .. `2155` with MySQL 2-digit rules (`00 -> 2000`, `1..=69 -> 2001..=2069`, `70..=99 -> 1970..=1999`). Overflow rejected (`1264 / 22003`). | **Passing** |
| `DATETIME[(fsp)]` | `MYSQL_TYPE_DATETIME` (`12`) | UTC civil datetime (`0001-01-01 00:00:00` .. `9999-12-31 23:59:59.999999`), microsecond runtime resolution; persists per-column `fsp` (`0..=6`) across reopens, `SHOW CREATE TABLE`, `DESCRIBE`, `INFORMATION_SCHEMA.COLUMNS` (`COLUMN_TYPE` & `DATETIME_PRECISION`), and `rustsql dump`. Supports `DEFAULT CURRENT_TIMESTAMP[(0..=6)]` (with MySQL 8.4 precision-match validation `1067 / 42000`). | **Passing** |
| `TIMESTAMP[(fsp)]` | `MYSQL_TYPE_TIMESTAMP` (`7`) | UTC timestamp (`>= 1970-01-01 00:00:01` in strict mode; pre-epoch/zero values rejected with `1292 / 22007`); persists per-column `fsp` (`0..=6`) across reopens, `SHOW CREATE TABLE`, `DESCRIBE`, `INFORMATION_SCHEMA.COLUMNS` (`COLUMN_TYPE` & `DATETIME_PRECISION`), and `rustsql dump`. Supports `DEFAULT CURRENT_TIMESTAMP[(0..=6)]` (with MySQL 8.4 precision-match validation `1067 / 42000`). | **Passing** |
| `BIT[(M)]` | `MYSQL_TYPE_BIT` (`16`) | Bit-field value of width `1..=64` (default `1`). Supports `b'...'`/`B'...'` and `0b...` literals; overflow rejected (`1406 / 22001`). | **Passing** |
| `CHAR[(N)]` | `MYSQL_TYPE_STRING` (`254`) | Fixed-length UTF-8 character string (`0..=255`, default `1`). Trailing spaces stripped on write per MySQL 8.4; exceeding `N` rejected (`1406 / 22001`). Uses column collation. | **Passing** |
| `VARCHAR(N)` | `MYSQL_TYPE_VAR_STRING` (`253`) | UTF-8 string up to `N` characters (`1..=65,535`). Exceeding `N` rejected (`1406 / 22001`). Uses column collation (default `utf8mb4_bin`). | **Passing** |
| `TEXT` / `TINYTEXT` / `MEDIUMTEXT` / `LONGTEXT` | `MYSQL_TYPE_BLOB` (`252`) | Variable-length UTF-8 text up to `65,535` characters (`MAX_TEXT_CHARS`; overflow rejected `1406 / 22001`). Rejected as an index key without prefix length (`1170 / 42000`). Uses column collation. | **Passing** |
| `ENUM('a', ...)` | `MYSQL_TYPE_STRING` (`254`) + `FIELD_FLAG_ENUM` (`0x0100`) | Stored by 1-based member index (`u16`, max `65,535` members, max `65,535` bytes each), displayed as member label, sorted/indexed by numeric index; CI lookup respects column collation. Invalid member rejected (`1265 / 01000`); duplicates rejected (`1291 / HY000`). Mixed `ENUM` vs `TEXT` comparisons compare labels using resolved collation. | **Passing** |
| `SET('a', ...)` | `MYSQL_TYPE_STRING` (`254`) + `FIELD_FLAG_SET` (`0x0800`) | Stored as 64-bit bitmask (`u64`, max `64` members, max `65,535` bytes each), displayed in canonical definition order comma-joined; sorted/indexed by bitmask; CI lookup respects column collation. Invalid member rejected (`1265 / 01000`); duplicates rejected (`1291 / HY000`). Cross-table/ALTER `SET` coercions re-resolve member labels under target collation. | **Passing** |
| `JSON` | `MYSQL_TYPE_JSON` (`245`) | RFC 8259 validated JSON document stored in MySQL canonical form (nesting bounded at `MAX_JSON_DEPTH = 100`). Invalid JSON rejected (`3140 / 22032`); cannot be used in key specifications (`3152 / 42000`). | **Passing** |
| `BLOB[(N)]` / `TINYBLOB` / `MEDIUMBLOB` / `LONGBLOB` | `MYSQL_TYPE_BLOB` (`252`) | Raw binary byte string (optional `(1..=65,535)` syntax on `BLOB`; up to `16 MiB` row value limit). Rejected as an index key without prefix length (`1170 / 42000`). | **Passing** |
| `VARBINARY(N)` | `MYSQL_TYPE_VAR_STRING` (`253`) | Variable-length raw byte string (`1..=65,535` bytes, `CHARSET_BINARY = 63`). Exceeding `N` rejected (`1406 / 22001`). Indexable. | **Passing** |
| `BINARY(N)` | `MYSQL_TYPE_STRING` (`254`) | Fixed-length raw byte string (`1..=255` bytes, default `1`, `CHARSET_BINARY = 63`), right-padded with `0x00` to exact width `N`. Exceeding `N` rejected (`1406 / 22001`). Indexable. | **Passing** |
| `NULL` | — | 3-valued SQL logic (`TRUE` / `FALSE` / `UNKNOWN`). Sorts first in `ASC` and last in `DESC`. | **Passing** |

### Explicit Structural & Parser Bounds

- Default max SQL statement size: **`4,096` bytes** (`SessionConfig::max_sql_bytes`; rejected with `1064 / 42000`). Stored definitions (views / `CHECK` expressions) and `rustsql import` allow up to **`1 MiB`** (`MAX_STORED_SQL_BYTES`).
- Max expression depth: **`2,500`** levels of the syntax tree (`parser::MAX_EXPR_DEPTH`; `1436 / HY000`), counted over a statement together with the views it reads. Each table that a query joins counts as a level. `AND` / `OR` chains are built balanced, and `IN` lists, `CASE` branches, argument lists, CTE lists and `UNION` chains are flat, so their length does not count against it.
- Max tables in one join: **`61`** (`parser::MAX_JOIN_TABLES`; `1116 / HY000`).
- Default max query block nesting (subqueries, derived tables, CTE bodies, views): **`63`** (`SessionConfig::max_nesting`; `1473 / HY000`). Unlike MySQL, a chain of CTEs that each read the previous one is not limited.
- Connection threads reserve a **32 MiB** stack in release builds and 512 MiB in debug builds (`CONNECTION_THREAD_STACK_BYTES`; address space only, pages are committed as used). Programs that embed `Session` need a comparable stack on the calling thread for deeply nested statements.
- Default max wire packet payload: **`1 MiB`** (`DEFAULT_MAX_PACKET_BYTES`, configurable via `--max-packet-bytes`; rejected with `1153 / 08S01`).
- Default max concurrent connections: **`256`** (`DEFAULT_MAX_CONNECTIONS`, configurable via `--max-connections`; rejected with `1040 / 08004`).
- Default max live prepared statements per connection: **`256`** (`DEFAULT_MAX_PREPARED_STMTS`; rejected with `1461 / 42000`).
- Max B+ tree key length: **`1,536` bytes** (`MAX_KEY_BYTES`).
- Inline leaf value threshold: **`2,000` bytes** (`MAX_INLINE_VALUE_BYTES`); larger values spill into `PageType::Overflow` chains up to **`16 MiB`** (`MAX_VALUE_BYTES`).
- Default max dirty pages per transaction: **`1,024` pages (`8 MiB`)** (`DEFAULT_MAX_TX_DIRTY_PAGES`; `1197 / HY000`).
- Default max in-memory MVCC undo retention: **`64 MiB`** (`DEFAULT_MAX_UNDO_BYTES`; `1197 / HY000`).
- Default max row locks per transaction: **`100,000`** (`DEFAULT_MAX_LOCKS_PER_TX`; `1206 / HY000`).
- Default recursive CTE iteration depth: **`1,000`** (`DEFAULT_CTE_MAX_RECURSION_DEPTH`, configurable via `SET SESSION cte_max_recursion_depth`; `3636 / HY000`).
- JSON & regex safety bounds: `MAX_JSON_DEPTH = 100`, `MAX_PATH_EVAL_STEPS = 65,536`; linear-time NFA regex engine bounded by `MAX_REGEX_PATTERN_BYTES = 8,192`, `MAX_REGEX_NESTING_DEPTH = 99` (one group more is `3687 / HY000`), `MAX_REGEX_QUANTIFIER = 1,000`, `MAX_REGEX_STATES = 4,096`.

---

## 3. SQL Statements & Clauses

### Multi-Database DDL

| Feature | Status | Notes |
|---|---|---|
| `CREATE DATABASE [IF NOT EXISTS] <db>` / `CREATE SCHEMA` | **Passing** | Supports optional `[DEFAULT] CHARACTER SET / CHARSET = utf8mb4` and `[DEFAULT] COLLATE = ...`; rejects duplicate DB (`1007 / HY000`) and reserved names (`1044 / 42000`). |
| `DROP DATABASE [IF EXISTS] <db>` / `DROP SCHEMA` | **Passing** | Validates cross-database FK safety before dropping; rejects missing DB (`1008 / HY000`). |
| `USE <db>` / `COM_INIT_DB` | **Passing** | Switches active schema (including `INFORMATION_SCHEMA` and, for `SUPER`/embedded sessions, `performance_schema`; non-`SUPER` access to `performance_schema` fails with `1044 / 42000`); unknown database fails with `1049 / 42000`. |
| `SHOW DATABASES` / `SHOW SCHEMAS [LIKE '...']` | **Passing** | Privilege-filtered per authenticated user; includes `information_schema` and (for `SUPER`/embedded sessions) `performance_schema`. |
| Cross-database `db.table` qualification | **Passing** | Supported across `SELECT`, joins, `INSERT`/`UPDATE`/`DELETE`, views, `CREATE`/`ALTER`/`DROP`/`TRUNCATE`/`RENAME TABLE`, and cross-DB foreign keys. |

### Tables, Indexes, Views & Constraints

| Feature | Status | Notes |
|---|---|---|
| `CREATE TABLE [IF NOT EXISTS]` | **Passing** | Supports single-column and composite `PRIMARY KEY` (clustered for `<=8 B` single PK, RowID + PK-map for wide/composite PKs or heap), `AUTO_INCREMENT` (with `LAST_INSERT_ID()` and wire OK `insert_id`; as in MySQL 8, values of rolled-back and uncommitted rows are not handed out again after a restart: `serve` writes the counters down every 500 ms and at shutdown, so a killed server can hand out again only what it handed out within that last half second, which MySQL would not), `NOT NULL`, `UNIQUE`, `DEFAULT` literals and `DEFAULT CURRENT_TIMESTAMP[(fsp)]`, inline/table `INDEX`/`KEY`, `CHECK`, and `FOREIGN KEY`. Accepts table options `ENGINE = InnoDB \| RustSQL`, `AUTO_INCREMENT = N`, `[DEFAULT] CHARACTER SET / CHARSET = utf8mb4 \| binary`, `[DEFAULT] COLLATE = utf8mb4_bin \| utf8mb4_0900_ai_ci \| utf8mb4_unicode_ci \| utf8mb4_general_ci \| utf8mb4_0900_as_cs \| utf8mb4_0900_bin \| binary`, `ROW_FORMAT = DYNAMIC \| DEFAULT`, and `COMMENT = '...'`. |
| `DROP TABLE [IF EXISTS] t1 [, t2 ...]` | **Passing** | Atomic multi-table drop; enforces FK parent safety (`3730 / HY000`) unless `foreign_key_checks = 0` or referencing child tables are dropped in the same statement. |
| `TRUNCATE [TABLE] <table>` | **Passing** | Atomically clears rows, rebuilds indexes, and resets `AUTO_INCREMENT` to `1`; blocks if referenced by an FK (`1701 / 42000`) unless `foreign_key_checks = 0`. |
| `CREATE [UNIQUE] INDEX <name> ON <table> (<cols>)` & `DROP INDEX` | **Passing** | Single-column and composite secondary/unique indexes; atomic WAL-backed DDL (implicitly commits any active transaction first). |
| `ALTER TABLE` (single- and multi-action comma-separated DDL) | **Passing** | Supports `ADD [COLUMN]`, `DROP [COLUMN]`, `MODIFY [COLUMN]`, `CHANGE [COLUMN]`, `RENAME COLUMN`, `RENAME [TO \| AS]`, `DROP PRIMARY KEY`, `ADD [UNIQUE] INDEX/KEY`, `DROP INDEX/KEY`, `ADD [CONSTRAINT] FOREIGN KEY`, `DROP FOREIGN KEY`, `ADD [CONSTRAINT] CHECK`, `DROP CHECK` / `DROP CONSTRAINT`, and `DISABLE KEYS` / `ENABLE KEYS` (InnoDB-compatible no-op emitting Note `1031` when `sql_notes = 1`). Verified with `rustsql migrate-preview`. |
| `RENAME TABLE t1 TO t2 [, ...]` | **Passing** | Atomic catalog rename updating referencing constraints. |
| `CHECK (<expr>) [ENFORCED]` constraints | **Passing** | Inline column-level and table-level `CHECK` constraints enforced on `INSERT`, `UPDATE`, `REPLACE`, and `ALTER TABLE` (`3819 / HY000`); `NOT ENFORCED` is explicitly rejected (`1235 / 42000`). |
| `FOREIGN KEY (<cols>) REFERENCES <parent>(<cols>)` | **Passing** | Single-column and composite FKs with `ON DELETE` and `ON UPDATE` actions: `RESTRICT`, `CASCADE`, `NO ACTION`, and `SET NULL` (enforces child `1452 / 23000` and parent `1451 / 23000`; respects `SET foreign_key_checks = 0`). Under concurrent transactions a child write holds a shared lock on the referenced primary or unique key until it commits, so a parent delete or re-key waits and then re-checks; `RESTRICT` also waits for an uncommitted removal of the last matching child. Unlike MySQL 8.4's default, a referenced key that is not unique is accepted; concurrent deletes of two parent rows that share such a value are not serialized. An `INSERT IGNORE` of an existing parent key waits for transactions that hold child rows of it (MySQL does not), and a failed statement gives up its parent locks as it does its other row locks (InnoDB keeps them). |
| `CREATE [OR REPLACE] VIEW <name> [(cols)] AS <query> [WITH [LOCAL \| CASCADED] CHECK OPTION]` & `DROP VIEW` | **Passing** | Single-table updatable views (and nested chains) support `INSERT`, `IGNORE`, `REPLACE`, `ON DUPLICATE KEY UPDATE`, `UPDATE`, `DELETE`, prepared statements, and `WITH [LOCAL \| CASCADED] CHECK OPTION` persisted in Catalog V10 (`1368`/`1369`/`1348`/`1471`/`1423`; non-updatable views fail DML with `1288 / HY000`). Wildcards frozen at definition time; `SHOW CREATE VIEW` and `INFORMATION_SCHEMA.VIEWS.{CHECK_OPTION, IS_UPDATABLE}` reflect live updatability and check options. Explicit TEMPTABLE views stay read-only. Authenticated DML through a view requires matching base-table permissions. |

### DML

| Feature | Status | Notes |
|---|---|---|
| `INSERT [IGNORE] [INTO] <table> [(cols)] VALUES (...), (...)` | **Passing** | Statement-atomic multi-row inserts; supports `VALUES (DEFAULT)` and `AUTO_INCREMENT` generation; `INSERT IGNORE` converts key/constraint errors into warnings and skips conflicting rows. |
| `INSERT [IGNORE] [INTO] <table> [(cols)] SELECT ...` | **Passing** | Supports `SELECT`, `WITH` (including recursive CTEs), and `UNION` sources. |
| `INSERT ... [AS alias] ON DUPLICATE KEY UPDATE col = expr \| DEFAULT, ...` | **Passing** | Supports both legacy `VALUES(col)` and MySQL 8.4 row-alias syntax (`VALUES (...) AS new ON DUPLICATE KEY UPDATE col = new.col`). |
| `REPLACE [INTO] <table> [(cols)] VALUES (...) \| SELECT ...` | **Passing** | Atomically deletes conflicting PK/unique rows and inserts replacement rows. |
| `UPDATE <table> [alias] SET col = expr \| DEFAULT, ... [WHERE ...] [ORDER BY ...] [LIMIT ?]` | **Passing** | Respects `CLIENT_FOUND_ROWS` (matched rows for `mysql2`, changed rows for `mysql` CLI); supports subqueries and parameterized `LIMIT ?`. `SET` assignments run left to right, each one reading the values the earlier ones stored. |
| `DELETE FROM <table> [WHERE ...] [ORDER BY ...] [LIMIT ?]` | **Passing** | Atomically maintains primary, PK-map, secondary indexes, and FK cascades/checks; supports subqueries and parameterized `LIMIT ?`. |
| Multi-table `UPDATE ... JOIN` & `DELETE ... JOIN` / `DELETE FROM ... USING ...` | **Passing** | Supports updating or deleting across joined tables (both `DELETE t1 FROM t1 JOIN t2 ...` and `DELETE FROM t1 USING t1 JOIN t2 ...`). `SET` order is that of MySQL 8.4 when it joins in the written order: the first table is updated in place (unless self-joined or its primary key is assigned) and the others compute from the rows as they were. MySQL's optimizer may pick another order. |

### Queries, Expressions, Functions & Optimizer

| Feature | Status | Notes |
|---|---|---|
| `SELECT [DISTINCT \| ALL] [SQL_NO_CACHE]` | **Passing** | `*`, `alias.*`, `db.table.*`, expressions, `AS` aliases; column metadata preserved on empty result sets. |
| Joins (`INNER`, `CROSS`, comma, `LEFT [OUTER]`, `RIGHT [OUTER]`, `NATURAL`, `USING`, `LATERAL`) | **Passing** | Supports `NATURAL [INNER \| LEFT \| RIGHT] JOIN`, `JOIN ... USING (c1, c2, ...)` with coalesced `COALESCE(...)` columns and MySQL 8.4 `SELECT *` ordering, and `LEFT`/`INNER`/`CROSS`/`RIGHT JOIN LATERAL` (`RIGHT JOIN LATERAL` rejects references to its left operand with `1064`, allowing uncorrelated/outer/earlier-comma references per MySQL 8.4 §15.2.15.9). `FULL OUTER JOIN` is unsupported. |
| Derived tables & subqueries | **Passing** | Derived tables `FROM (SELECT ...) AS alias`, scalar subqueries, `[NOT] IN (SELECT ...)`, `[NOT] EXISTS (SELECT ...)`, and quantified comparisons `<op> ANY \| SOME \| ALL (SELECT ...)` (both correlated and uncorrelated, with statement-scoped caching of uncorrelated subqueries and exact MySQL 8.4 NULL/empty-set truth tables). |
| CTEs (`WITH` & `WITH RECURSIVE`) | **Passing** | Non-recursive and recursive CTEs with optional column lists; enforces MySQL 8.4 recursive CTE structural rules (`3573`–`3577`) and `@@cte_max_recursion_depth` (`3636`). |
| Set operations (`UNION`, `INTERSECT`, `EXCEPT` `[ALL \| DISTINCT]`) | **Passing** | Two-level precedence (`INTERSECT` binds tighter than `UNION`/`EXCEPT`), parenthesized nesting, outer and branch-level `ORDER BY`/`LIMIT`/`OFFSET`, SQL NULL equality, multiset `ALL` counts, spill-to-disk above `tmp_table_size`, and `1222 / 21000` on column count mismatch. Recursive CTE definitions reject `INTERSECT`/`EXCEPT` (`3573`). |
| Grouping & Aggregates | **Passing** | `GROUP BY`, `HAVING`, `COUNT(*)`, `COUNT([DISTINCT] e)`, `SUM([DISTINCT] e)`, `AVG([DISTINCT] e)`, `MIN([DISTINCT] e)`, `MAX([DISTINCT] e)`, `GROUP_CONCAT([DISTINCT] e ... [ORDER BY ...] [SEPARATOR '...'])`, `JSON_ARRAYAGG(e)`, and `JSON_OBJECTAGG(k, v)` (`3158 / 22032` on `NULL` key). `SUM`/`AVG` of integers and decimals are `DECIMAL` (`AVG` with four more fraction digits), of other types `DOUBLE`. A grouped `SUM` of quotients keeps every internal digit; MySQL, when it groups through a temporary table, rounds them away row by row. |
| Window Functions (`OVER (...)`) | **Passing** | `ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, and windowed `COUNT(*)`/`COUNT`/`SUM`/`AVG`/`MIN`/`MAX` with `PARTITION BY`, `ORDER BY`, `ROWS` frames, and `RANGE` frames with numeric and `INTERVAL` `PRECEDING`/`FOLLOWING` bounds (including `ASC`/`DESC`, NULL peer-group rules, overflow clamping, `DATE`/`TIME` promotion, and `3586`–`3589` validation). |
| Predicates & Operators | **Passing** | `=`, `!=`/`<>`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`, `IS [NOT] NULL`, `[NOT] BETWEEN`, `[NOT] IN (...)`, `[NOT] LIKE ... [ESCAPE ...]`, `[NOT] REGEXP`/`RLIKE`, arithmetic `+`, `-`, `*`, `/`, `%`, unary `+`/`-`, unary `BINARY`, JSON `->` and `->>`, `CASE`, `CAST`/`CONVERT`, `DATE_ADD`/`DATE_SUB`, `+/- INTERVAL n unit`, hex literals (`0x...`, `X'...'`), `@user_var` and `:=`. |
| Built-in Scalar Functions | **Passing** | Control: `IF`, `IFNULL`, `NULLIF`, `COALESCE`. String/Binary: `LOWER`/`LCASE`, `UPPER`/`UCASE`, `LENGTH`/`OCTET_LENGTH`, `CHAR_LENGTH`/`CHARACTER_LENGTH`, `BIT_LENGTH`, `CONCAT`, `CONCAT_WS`, `SUBSTRING`/`SUBSTR`, `TRIM`, `LTRIM`, `RTRIM`, `LEFT`, `RIGHT`, `REPLACE`, `REVERSE`, `LPAD`, `RPAD`, `INSTR`, `LOCATE`/`POSITION`, `HEX`, `UNHEX`, `REGEXP_LIKE`, `REGEXP_INSTR`, `REGEXP_SUBSTR`, `REGEXP_REPLACE`, `ASCII`, `ORD`, `CHAR`, `ELT`, `EXPORT_SET`, `MAKE_SET`, `FORMAT`, `TO_BASE64`, `FROM_BASE64`, `INSERT`, `MID`, `QUOTE`, `REPEAT`, `SPACE`, `SOUNDEX`, `WEIGHT_STRING`, `LOAD_FILE` (always `NULL`). Math: `ABS`, `ROUND`, `FLOOR`, `CEIL`/`CEILING`, `MOD`, `TRUNCATE`, `SIGN`, `SQRT`, `EXP`, `LN`, `LOG`, `LOG2`, `LOG10`, `POW`/`POWER`, `PI`, `RAND` (seeded form uses MySQL's generator), `SIN`, `COS`, `TAN`, `COT`, `ASIN`, `ACOS`, `ATAN`/`ATAN2`, `DEGREES`, `RADIANS`, `CONV`, `BIN`, `OCT`, `CRC32`, `BIT_COUNT`. Comparison: `GREATEST`, `LEAST`, `INTERVAL()`, `ISNULL`. Hash: `MD5`, `SHA1`/`SHA`, `SHA2`, `RANDOM_BYTES`. Misc: `UUID`, `UUID_SHORT`, `UUID_TO_BIN`, `BIN_TO_UUID`, `IS_UUID`, `INET_ATON`, `INET_NTOA`, `INET6_ATON`, `INET6_NTOA`, `IS_IPV4`, `IS_IPV6`, `IS_IPV4_COMPAT`, `IS_IPV4_MAPPED`, `NAME_CONST`, `SLEEP`, `DEFAULT(column)`, `VALUES()`, `FORMAT_BYTES`, `FORMAT_PICO_TIME`. User locks: `GET_LOCK`, `RELEASE_LOCK`, `IS_FREE_LOCK`, `IS_USED_LOCK`, `RELEASE_ALL_LOCKS`. Temporal: `NOW`/`CURRENT_TIMESTAMP`, `CURRENT_DATE`, `YEAR`, `MONTH`, `DAY`/`DAYOFMONTH`, `HOUR`, `MINUTE`, `SECOND`, `DATEDIFF`. JSON: `JSON_VALID`, `JSON_TYPE`, `JSON_EXTRACT`, `JSON_UNQUOTE`, `JSON_LENGTH`, `JSON_KEYS`, `JSON_OBJECT`, `JSON_ARRAY`, `JSON_SET`, `JSON_INSERT`, `JSON_REPLACE`, `JSON_REMOVE`, `JSON_CONTAINS`, `JSON_CONTAINS_PATH`. Metadata: `VERSION()`, `DATABASE()`/`SCHEMA()`, `LAST_INSERT_ID([expr])`, `CURRENT_USER()`, `USER()`/`SESSION_USER()`/`SYSTEM_USER()`, `CURRENT_ROLE()` (always `NONE`), `CONNECTION_ID()`, `ROW_COUNT()`, `FOUND_ROWS()`, `CHARSET`, `COLLATION`, `COERCIBILITY`, `BENCHMARK`. |
| `ANALYZE [NO_WRITE_TO_BINLOG \| LOCAL] TABLE t1 [, t2 ...]` | **Passing** | Contextual non-reserved keyword; requires `SELECT` + `INSERT` privileges on each target table; rejects virtual schemas; implicitly commits active tx; persists column MCV/histogram/NDV and index `prefix_ndv` stats in Catalog V9 (outside `TableSchema`) and updates `INFORMATION_SCHEMA.{TABLES,STATISTICS}`, `SHOW TABLE STATUS`, and `SHOW INDEXES`. |
| Optimizer & Execution Engine | **Passing** | Cost-based access-path selection (`ANALYZE TABLE` stats vs `FullScan`), multi-table `INNER`/`CROSS` join reordering (DP `<= 8`, greedy `> 8`, with strict outer/`LATERAL`/`@var :=` barriers across `SELECT`/`ON`/`WHERE`/`GROUP BY`/`HAVING`/`ORDER BY`; without statistics, and only where the result does not show the join order, tables pinned by a primary or unique key value are read first; a join is reordered in these new ways only when no condition can raise an error), per-session prepared-statement parsed-AST plan cache (`256` entries with `param_shapes` guard and full schema/stats/mode/collation/privilege invalidation; re-binds optimizer choices on hit), index point/prefix/range/covering scans, covering `COUNT(*)`, single- and multi-column **Hash Join** (`Using join buffer (hash join)`), **bounded spill-to-disk execution** (offloading intermediate sort, `GROUP BY`, `DISTINCT`, and Grace partitioned `HashJoin` working sets to CRC32-framed temp files with closed run refs; table inputs and materialised results remain buffered in memory), **pipelined joins** (one joined row at a time into the next join, `WHERE`, aggregate, `DISTINCT`, `LIMIT` or sort, so `COUNT`/`SUM`/`AVG`/`MIN`/`MAX` with `GROUP BY` need memory for the groups only and `LIMIT` without a sort stops early), **outer-to-inner join conversion** when `WHERE` or a later join condition rejects the NULL-extended rows, a **per-query memory limit** on buffered rows (four times `SessionConfig::max_spill_bytes`, at least 16 MiB, 1 GiB by default; error `1038`), **inner-table predicate pushdown**, **bounded Top-K partial sort**, index-ordered `LIMIT` pushdown, and streaming aggregates/joins. |
| `EXPLAIN [ANALYZE] [FORMAT = TRADITIONAL \| TREE \| JSON]` | **Passing** | Standard 10-column `TRADITIONAL` table (`const`, `ref`, `range`, `index`, `ALL`, `Using index`, `Using where`, `Using temporary`, `Using filesort`, `Using join buffer (hash join)`, `Join reorder`), `FORMAT=TREE`, RFC 8259 `FORMAT=JSON` (`query_block`, `cost_info`, `table`/`nested_loop`, `plan_tree`), and `EXPLAIN ANALYZE` (`FORMAT=TREE` with observed `actual time`, `rows`, `loops`, and `[spilled <bytes> bytes in <runs> runs]` when spilling occurs). |

### Transactions & Locking Clauses

| Feature | Status | Notes |
|---|---|---|
| `BEGIN [WORK]` / `START TRANSACTION [WITH CONSISTENT SNAPSHOT]` / `COMMIT` / `ROLLBACK` | **Passing** | `WITH CONSISTENT SNAPSHOT` immediately registers an MVCC `ReadView`; DDL, nested `BEGIN`, and `autocommit 0 -> 1` implicitly commit first. |
| `SAVEPOINT <name>` / `ROLLBACK [WORK] TO [SAVEPOINT] <name>` / `RELEASE SAVEPOINT <name>` | **Passing** | Case-insensitive nested savepoints across in-memory, persistent, and concurrent MVCC transactions (`1305 / 42000` when missing). |
| `SELECT ... FOR UPDATE` / `FOR SHARE` / `LOCK IN SHARE MODE` (`NOWAIT`, `SKIP LOCKED`) | **Passing** | Acquires exclusive (`FOR UPDATE`) or shared (`FOR SHARE`) row locks on matched rows; `NOWAIT` fails immediately (`3572 / HY000`) and `SKIP LOCKED` skips contended rows. |
| `LOCK TABLES ...` / `UNLOCK TABLES` | **Different (Session-Level)** | Implicitly commits any active transaction, validates referenced tables/views, and tracks session lock state; does **not** acquire cross-session table-level blocking locks. |

### Introspection, Sessions, System Variables & Access Control

| Feature | Status | Notes |
|---|---|---|
| `INFORMATION_SCHEMA` (all **13** virtual tables) & `performance_schema` (all **7** virtual tables) | **Passing** | `INFORMATION_SCHEMA` (privilege-filtered per user): `SCHEMATA`, `TABLES`, `COLUMNS`, `STATISTICS`, `TABLE_CONSTRAINTS`, `KEY_COLUMN_USAGE`, `REFERENTIAL_CONSTRAINTS`, `VIEWS`, `CHECK_CONSTRAINTS`, `COLLATIONS`, `CHARACTER_SETS`, `ROUTINES` *(empty)*, and `FILES` *(empty)*. `performance_schema` (`SUPER`/embedded only; fail-closed `1044 / 42000` for non-`SUPER`): `events_statements_summary_by_digest`, `data_locks`, `data_lock_waits`, `global_status`, `persisted_variables`, `session_status`, and `rustsql_storage_metrics`. |
| `SHOW` & `DESCRIBE` metadata commands | **Passing** | `SHOW [FULL] TABLES [FROM\|IN db] [LIKE ...]`, `SHOW TABLE STATUS [FROM\|IN db] [LIKE ...]`, `SHOW CREATE DATABASE`, `SHOW CREATE TABLE`, `SHOW CREATE VIEW`, `SHOW COLLATION [LIKE ...]`, `SHOW CHARACTER SET` / `SHOW CHARSET [LIKE ...]`, `SHOW INDEX`/`INDEXES`/`KEYS`, `SHOW [FULL] COLUMNS`/`FIELDS`, `DESCRIBE`/`DESC`/`EXPLAIN <table>`, `SHOW [GLOBAL\|SESSION] VARIABLES [LIKE ...]`, `SHOW [GLOBAL\|SESSION\|LOCAL] STATUS [LIKE ...]`, `SHOW DATABASES`/`SCHEMAS`, `SHOW WARNINGS`, `SHOW GRANTS`, `SHOW [FULL] PROCESSLIST`. |
| Executable versioned comments `/*!...*/` & `/*!NNNNN ...*/` | **Passing** | Executes comments with `NNNNN <= 80409` (matching `8.4.9`), skips future versions `> 80409`; supports `-- `, `#`, and `/* ... */`. MariaDB `/*M!...*/` comments fail with `1235 / 42000`. |
| Multi-assignment `SET`, `@user_vars`, & Session Variables | **Passing** | Atomic multi-assignment `SET a = 1, @x = @@var, b = @x`, `SET NAMES utf8mb4 [COLLATE utf8mb4_bin \| utf8mb4_0900_ai_ci \| utf8mb4_unicode_ci \| utf8mb4_general_ci \| utf8mb4_0900_as_cs \| utf8mb4_0900_bin]`, `SET CHARACTER SET`/`CHARSET`, `SET [SESSION] TRANSACTION ISOLATION LEVEL` (`REPEATABLE READ` \| `READ COMMITTED`), and `SET [SESSION]` for `sql_mode` (`STRICT_ALL_TABLES` required; accepts `NO_ENGINE_SUBSTITUTION`, `NO_BACKSLASH_ESCAPES`, `NO_AUTO_VALUE_ON_ZERO`), `time_zone` (`+00:00`/`UTC`/`SYSTEM`), `autocommit`, `innodb_lock_wait_timeout`, `max_execution_time`, `cte_max_recursion_depth`, `sort_buffer_size` (`32768..=1073741824`, default `262144`), `tmp_table_size` (`1024..=1073741824`, default `16777216`), `max_heap_table_size` (`1024..=1073741824`, default `16777216`), `foreign_key_checks` (live FK enforcement toggle), `unique_checks` (compatibility toggle; unique keys remain enforced), `sql_notes`, `sql_quote_show_create` (`ON` only), `character_set_client`, `character_set_connection`, `character_set_results` (`utf8mb4` \| `binary` \| `NULL`), `collation_connection`, `net_read_timeout`, `net_write_timeout`, `information_schema_stats_expiry`, `long_query_time` (`0.000000`–`31536000.000000` s at exact microsecond precision; `DEFAULT` inherits live server threshold; also supports `SET GLOBAL` with `SUPER`), and `transaction_isolation`/`tx_isolation`. |
| `SELECT @@<sysvar>` | **Passing** | Exposes all writable session variables above plus `version` (`8.4.9-rustsql`), `version_comment`, `port`, `socket`, `character_set_server`, `collation_server`, `default_storage_engine` (`RustSQL`), `max_connections`, `local_infile`, `secure_file_priv` (read-only, masked to `NULL`/empty for non-admin sessions), `max_allowed_packet`, `wait_timeout` (`28800`), `lower_case_table_names` (`0`), `gtid_mode` (`OFF`), `auto_increment_increment` (`1`), `auto_increment_offset` (`1`), `slow_query_log` (`ON`/`OFF`, read-only), and `slow_query_log_file` (read-only, masked to `""` for non-`SUPER` sessions). Unknown sysvars return `1193 / HY000`; `SET GLOBAL` / `SET PERSIST` / `SET PERSIST_ONLY` / `RESET PERSIST` (`rustsql.auto.cnf`, CRC32-checksummed JSON) support `long_query_time`, `max_connections`, `max_execution_time`, `innodb_lock_wait_timeout`, `cte_max_recursion_depth`, `local_infile`, and `max_allowed_packet` (`SUPER`/admin required, `1227 / 42000` otherwise; read-only sysvars including `secure_file_priv` return `1238 / HY000` even on `PERSIST_ONLY`; session-only sysvars return `1228 / HY000`; `SET GLOBAL TRANSACTION` returns `1235 / 42000`; missing `RESET PERSIST` variable returns `3615 / HY000`). |
| `CREATE USER`, `ALTER USER`, `DROP USER`, `GRANT`, `REVOKE`, `SHOW GRANTS` | **Passing** | Persisted atomically in `rustsql.auth` (stage-2 SHA-256 hash only, zero plaintext); enforces per-command privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `INDEX`, `GRANT OPTION`, `SUPER`, `SHUTDOWN`, `USAGE`, `ALL`); denied operations return `1142 / 42000`. |
| `KILL [QUERY \| CONNECTION] <conn_id>` & `--max-execution-time-ms` | **Passing** | Cooperative query cancellation and connection termination returning `1317 / 70100` (`Query execution was interrupted`). |
| `SHUTDOWN` (and `mysqladmin shutdown`) | **Passing** | Needs the global `SHUTDOWN` privilege (included in `ALL PRIVILEGES` on `*.*`), else `1227 / 42000`; a database-level grant fails with `1221`. The server stops accepting, interrupts running statements, rolls back open transactions, checkpoints and exits `0`. Revoking only `SHUTDOWN` from an account with `ALL PRIVILEGES` is not supported. |

---

## 4. Transactions, MVCC & Locking Semantics (vs. MySQL 8.4 InnoDB)

| Behavior | RustSQL | Difference vs. MySQL 8.4 InnoDB |
|---|---|---|
| `BEGIN [WORK]` / `START TRANSACTION [WITH CONSISTENT SNAPSHOT]` / `COMMIT` / `ROLLBACK` | **Passing** | Matches InnoDB: `WITH CONSISTENT SNAPSHOT` pins an MVCC `ReadView` immediately; nested `BEGIN`, DDL, `LOCK TABLES`, and `autocommit 0 -> 1` perform an implicit durable commit first; abrupt client disconnect rolls back cleanly. |
| `SAVEPOINT` / `ROLLBACK TO [SAVEPOINT]` / `RELEASE SAVEPOINT` | **Passing** | Matches InnoDB: nested savepoints roll back buffered writes after the target savepoint, retain the target savepoint itself, and discard newer nested savepoints; missing savepoint returns `1305 / 42000`. |
| Statement atomicity | **Passing** | Failed statements inside an open transaction roll back only the failed statement, leaving earlier statements in the transaction intact. |
| Snapshot isolation (`REPEATABLE READ`, `READ COMMITTED`) | **Passing** | Lock-free MVCC `ReadView` via in-memory undo chains; zero dirty reads, zero non-repeatable reads, zero snapshot phantoms under `REPEATABLE READ`. |
| Row-level locking (`FOR UPDATE` / `FOR SHARE`, `NOWAIT`, `SKIP LOCKED`) & deadlock detection | **Passing** | Shared (`S`) and exclusive (`X`) locks on `(table_id, primary_key)` and unique secondary keys with cycle-safe lock upgrades; `NOWAIT` fails immediately (`3572 / HY000`); `SKIP LOCKED` skips contended rows; immediate Wait-For Graph DFS detects cycles and aborts the youngest transaction (`max(tx_id)`) with `1213 / 40001`. |
| **Next-key / gap locking** | **Different (Unsupported)** | RustSQL does **not** take InnoDB next-key or gap locks on index ranges. Concurrent inserts into a scanned range will not block on a gap lock; snapshot consistency is maintained via MVCC `ReadView` instead. |
| **Table-level locking (`LOCK TABLES`)** | **Different** | Accepted for session/driver compatibility (commits active tx and verifies target tables/views) without cross-session table-level blocking locks. |
| **Default lock wait timeout** | **Different** | Default `innodb_lock_wait_timeout` is **`5 s`** (`5,000 ms`) in RustSQL vs. `50 s` in InnoDB (adjustable per session with `SET SESSION innodb_lock_wait_timeout = N`). |

---

## 5. Wire Protocol, Authentication & Capabilities

- **Protocol:** MySQL 4.1+ classic (`HandshakeV10`), `SERVER_VERSION = "8.4.9-rustsql"`, loopback `127.0.0.1` listener, `SERVER_STATUS_IN_TRANS` (`0x0001`) and `SERVER_STATUS_AUTOCOMMIT` (`0x0002`) flags, and `last_insert_id` propagation in `OK` packets.
- **Authentication & TLS:** `caching_sha2_password` (SHA-256 scramble verification using constant-time comparison via `subtle`); optional TLS 1.2/1.3 via `rustls` (`CLIENT_SSL` when `--tls-cert` and `--tls-key` are configured); plaintext passwords are never stored in memory or logged.
- **Negotiated Capabilities:** `CLIENT_LONG_PASSWORD`, `CLIENT_FOUND_ROWS`, `CLIENT_LONG_FLAG`, `CLIENT_CONNECT_WITH_DB`, `CLIENT_LOCAL_FILES`, `CLIENT_PROTOCOL_41`, `CLIENT_TRANSACTIONS`, `CLIENT_SECURE_CONNECTION`, `CLIENT_MULTI_STATEMENTS`, `CLIENT_MULTI_RESULTS`, `CLIENT_PLUGIN_AUTH`, `CLIENT_CONNECT_ATTRS`, `CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA`, `CLIENT_DEPRECATE_EOF`, and `CLIENT_SSL` (when TLS is configured). `CLIENT_PS_MULTI_RESULTS` is intentionally omitted.
- **Commands:** `COM_QUIT` (`0x01`), `COM_INIT_DB` (`0x02`), `COM_QUERY` (`0x03`, including opt-in `CLIENT_MULTI_STATEMENTS` up to 1,024 statements with `SERVER_MORE_RESULTS_EXISTS = 0x0008`, and `LOAD DATA LOCAL INFILE` `0xFB` exchange gated by `local_infile` + `CLIENT_LOCAL_FILES`), `COM_PING` (`0x0E`), `COM_STMT_PREPARE` (`0x16`), `COM_STMT_EXECUTE` (`0x17`), `COM_STMT_CLOSE` (`0x19`), `COM_STMT_RESET` (`0x1A`), and `COM_RESET_CONNECTION` (`0x1F`).
- **Binary Prepared Statements:** Native `COM_STMT_PREPARE`/`COM_STMT_EXECUTE` encoding and decoding across all 14 column types, cached parameter type reuse (`new_params_bind_flag = 0`), prepare-time schema binding across `USE`, and **parameterized `LIMIT ? [OFFSET ?]`** in `SELECT`, `UPDATE`, and `DELETE`.
- **`character_set_results = 'binary'`:** Text-protocol `ColumnDefinition41` packets emit `CHARSET_BINARY` (`63`) for string and JSON columns when `SET character_set_results = 'binary'` is active.
- **Comment-Only & Empty `COM_QUERY` Handling:** Comment-only SQL statements (including skipped future-version `/*!99999 ... */` comments) return an empty `OK` packet (0 affected rows), whereas genuinely empty or whitespace-only queries return `1065 / 42000` (`Query was empty`).
- **Explicitly Rejected:** Wire compression (`CLIENT_COMPRESS`, `CLIENT_ZSTD_COMPRESSION_ALGORITHM`) is rejected at handshake; multi-statement `COM_QUERY` batches from clients that did **not** negotiate `CLIENT_MULTI_STATEMENTS` (and all multi-statement `COM_STMT_PREPARE`) are rejected (`1064 / 42000`); `LOAD DATA` and `RESET PERSIST` are rejected in prepared statements (`1295 / HY000`); unknown commands fail with `1235 / 42000`.

---

## 6. Verified Error Codes & SQLSTATEs

All error numbers and `SQLSTATE`s below are verified directly in `src/error.rs` (and `src/session.rs` for Note `1031`):

| Errno | SQLSTATE | Condition |
|---:|---|---|
| `1007` | `HY000` | `Can't create database; database exists` |
| `1008` | `HY000` | `Can't drop database; database doesn't exist` |
| `1030` | `HY000` | Storage engine / I/O / corruption / `WalHalted` / `DiskFull` error |
| `1031` | *(Note)* | `Table storage engine for '<table>' doesn't have this option` (`ALTER TABLE ... DISABLE/ENABLE KEYS` note in `SHOW WARNINGS` when `sql_notes = 1`) |
| `1038` | `HY001` | `Out of sort memory` / per-query spill byte budget or memory limit exceeded |
| `1040` | `08004` | `Too many connections` (`--max-connections` limit reached) |
| `1044` | `42000` | `Access denied for user to database` (e.g., writes targeting `information_schema`/`performance_schema`, or non-`SUPER` access to `performance_schema`) |
| `1045` | `28000` | Authentication failed (`Access denied`) |
| `1046` | `3D000` | `No database selected` |
| `1048` | `23000` | `NOT NULL` column violation |
| `1049` | `42000` | `Unknown database` |
| `1050` | `42S01` | `Table already exists` |
| `1051` | `42S02` | `Unknown table` (in `DROP TABLE`) |
| `1052` | `23000` | Ambiguous column reference in join/query |
| `1054` | `42S22` | `Unknown column` (detected at prepare or bind time) |
| `1060` | `42S21` | `Duplicate column name` |
| `1061` | `42000` | `Duplicate key name` |
| `1062` | `23000` | `Duplicate entry` for primary or unique key |
| `1064` | `42000` | SQL syntax error, reserved keyword misuse, or statement size limit exceeded |
| `1065` | `42000` | `Query was empty` |
| `1066` | `42000` | `Not unique table/alias` |
| `1067` | `42000` | `Invalid default value` for column |
| `1068` | `42000` | `Multiple primary key defined` |
| `1075` | `42000` | `Cannot drop PRIMARY KEY column` |
| `1090` | `42000` | `You can't delete all columns with ALTER TABLE` |
| `1091` | `42000` | `Can't DROP` non-existent index/column/key |
| `1094` | `HY000` | `Unknown thread id` (`KILL`) |
| `1095` | `HY000` | `You are not owner of thread` (`KILL`) |
| `1102` | `42000` | `Incorrect database name` |
| `1109` | `42S02` | `Unknown table in MULTI DELETE` |
| `1110` | `42000` | Column specified twice in `INSERT` |
| `1115` | `42000` | Unknown or unsupported character set (only `utf8mb4` and `binary` are supported) |
| `1136` | `21S01` | `Column count doesn't match value count` |
| `1138` | `22004` | Invalid use of `NULL` value |
| `1142` | `42000` | Command/privilege denied to user for table |
| `1146` | `42S02` | `Table doesn't exist` |
| `1153` | `08S01` | Packet larger than `max_allowed_packet` |
| `1170` | `42000` | `BLOB`/`TEXT` column used in key specification without a key length |
| `1171` | `42000` | All parts of a `PRIMARY KEY` must be `NOT NULL` |
| `1193` | `HY000` | `Unknown system variable` |
| `1197` | `HY000` | Transaction dirty-page limit or MVCC undo memory budget exceeded |
| `1205` | `HY000` | `Lock wait timeout exceeded` |
| `1206` | `HY000` | `The total number of locks exceeds the lock table size` |
| `1210` | `HY000` | Unbound `?` placeholder, invalid `LIMIT` argument, or invalid prepared-statement arguments |
| `1213` | `40001` | `Deadlock found when trying to get lock; try restarting transaction` |
| `1221` | `HY000` | Incorrect usage of clauses (e.g., `ORDER BY`/`LIMIT` in multi-table `UPDATE`) |
| `1222` | `21000` | Set operation (`UNION` / `INTERSECT` / `EXCEPT`) `SELECT` statements have a different number of columns |
| `1227` | `42000` | `Access denied; you need the SUPER privilege for this operation` (`SET GLOBAL long_query_time` without `SUPER`) |
| `1228` | `HY000` | `Variable is a SESSION variable and can't be used with SET GLOBAL` |
| `1231` | `42000` | Variable cannot be set to the requested value (e.g., non-strict `sql_mode`, non-UTC `time_zone`) |
| `1232` | `42000` | `Incorrect argument type` / out-of-range value for a system variable (e.g., negative `long_query_time`) |
| `1235` | `42000` | Unsupported SQL feature, clause, or command |
| `1238` | `HY000` | `Variable is a read-only variable` (e.g., `SET slow_query_log_file = ...`) |
| `1241` | `21000` | Subquery operand column count mismatch |
| `1242` | `21000` | Scalar subquery returns more than 1 row |
| `1243` | `HY000` | Unknown prepared statement handler (`COM_STMT_EXECUTE` / `COM_STMT_RESET`) |
| `1248` | `42000` | Every derived table must have its own alias |
| `1253` | `42000` | `COLLATION is not valid for CHARACTER SET` |
| `1264` | `22003` | Numeric value out of range (`TINYINT` / `INT` / `BIGINT` / `DECIMAL` / `TIME` / `YEAR` / scalar overflow) |
| `1265` | `01000` | Data truncated for `ENUM` / `SET` column (unknown member) |
| `1267` | `HY000` | Illegal mix of collations for operation |
| `1273` | `HY000` | Unknown or unsupported collation |
| `1288` | `HY000` | Target table or view is not updatable |
| `1292` | `22007` | Incorrect `DATE` / `DATETIME` / `TIMESTAMP` or `CAST` value |
| `1305` | `42000` | `SAVEPOINT <name> does not exist` |
| `1317` | `70100` | `Query execution was interrupted` (`KILL QUERY` / `KILL CONNECTION` / `--max-execution-time-ms`) |
| `1347` | `HY000` | Wrong object type (e.g., view where `BASE TABLE` expected) |
| `1348` | `HY000` | `Column '<col>' is not updatable` (derived/expression column in updatable view `UPDATE` / `ON DUPLICATE KEY UPDATE`) |
| `1351` | `HY000` | View's `SELECT` contains a variable or parameter |
| `1353` | `HY000` | View, derived table, or CTE column-list count mismatch |
| `1356` | `HY000` | View references invalid table(s) or column(s) |
| `1364` | `HY000` | Required `NOT NULL` field has no default value |
| `1366` | `HY000` | Type mismatch / coercion error |
| `1368` | `HY000` | `CHECK OPTION on non-updatable view` |
| `1369` | `HY000` | `CHECK OPTION failed` (`FALSE` or `NULL` predicate on view `INSERT` / `UPDATE`) |
| `1396` | `HY000` | Account operation (`CREATE`/`ALTER`/`DROP USER`) failed |
| `1406` | `22001` | `Data too long for column` (`VARCHAR(N)` / `TEXT` / `VARBINARY(N)` / `BINARY(N)` overflow) |
| `1423` | `HY000` | `Field of view '<db>.<v>' underlying table doesn't have a default value` |
| `1116` | `HY000` | `Too many tables` (more than 61 tables in a join) |
| `1436` | `HY000` | `Thread stack overrun` (expression deeper than 2,500 levels) |
| `1451` | `23000` | Cannot delete or update a parent row (`FOREIGN KEY` constraint) |
| `1452` | `23000` | Cannot add or update a child row (`FOREIGN KEY` constraint) |
| `1461` | `42000` | `max_prepared_stmt_count` exceeded (`256` per connection) |
| `1467` | `HY000` | Failed to read auto-increment value from storage engine (`BIGINT UNSIGNED AUTO_INCREMENT` exhausted at `u64::MAX`) |
| `1473` | `HY000` | `Too high level of nesting for select` (more than 63 query blocks or views) |
| `1471` | `HY000` | `The target table <v> of the INSERT is not insertable-into` |
| `1553` | `HY000` | Cannot drop index needed in a foreign key constraint |
| `1582` | `42000` | Incorrect parameter count in the call to native function |
| `1690` | `22003` | `BIGINT`, `BIGINT UNSIGNED` or `DOUBLE` value is out of range (arithmetic overflow, unsigned underflow) |
| `1701` | `42000` | Cannot `TRUNCATE` a table referenced in a foreign key constraint |
| `1791` | `HY000` | Unknown `EXPLAIN` format name |
| `1819` | `HY000` | Password does not satisfy policy (empty password rejected) |
| `1822` | `HY000` | Foreign key referenced column missing |
| `1824` | `HY000` | Foreign key referenced parent table missing |
| `1828` / `1829` | `HY000` | Cannot drop column needed in a foreign key constraint |
| `1830` | `HY000` | Column cannot be `NOT NULL` when needed in a `SET NULL` foreign key |
| `3140` | `22032` | Invalid JSON text in column value |
| `3141` | `22032` | Invalid JSON text in argument to JSON function |
| `3143` | `42000` | Invalid JSON path expression |
| `3146` | `22032` | Invalid data type for JSON argument |
| `3152` | `42000` | JSON column cannot be used in key specification |
| `3158` | `22032` | JSON documents may not contain `NULL` member names (`JSON_OBJECT` / `JSON_OBJECTAGG`) |
| `3572` | `HY000` | Statement aborted because lock(s) could not be acquired immediately and `NOWAIT` is set |
| `3573`–`3577` | `HY000` | Recursive CTE structural errors (missing `UNION`, block ordering, aggregation/window in recursive block, forbidden join order, multiple/subquery self-reference) |
| `3586` | `HY000` | Invalid window frame specification |
| `3587`–`3589` | `HY000` | Invalid `RANGE` window frame `ORDER BY` type / temporal interval / numeric offset type |
| `3593` | `HY000` | Window function not allowed in this context |
| `3636` | `HY000` | Recursive query aborted after exceeding `@@cte_max_recursion_depth` |
| `3685` | `HY000` | Invalid regular expression pattern (`REGEXP`/`RLIKE`/`REGEXP_LIKE`); an unbalanced parenthesis is `3691` |
| `3687` | `HY000` | Regular expression groups nested deeper than 99 |
| `3730` | `HY000` | Cannot drop table referenced by a foreign key constraint |
| `3780` | `HY000` | Referencing and referenced foreign key columns have incompatible types |
| `3813` / `3814` | `HY000` | Disallowed expression or cross-column reference in `CHECK` constraint |
| `3819` | `HY000` | `CHECK` constraint violated |
| `3822` | `HY000` | Duplicate `CHECK` constraint name |
| `3940` | `HY000` | Named constraint does not exist |
| `3959` | `HY000` | Cannot drop or rename column referenced by a `CHECK` constraint |

---

## 7. Point-in-Time Recovery (PITR) & WAL Archiving

RustSQL uses its own WAL and backup format. This workflow requires a RustSQL base backup and archived WAL segments from the same 128-bit timeline.

- **Archiving & Persisted Config (`rustsql.archive.json`):** Start a persistent server with `rustsql serve ... --data-dir <DIR> --wal-archive-dir <ARCHIVE_DIR>` (alias `--wal-archive`). Enabling archiving durably persists `rustsql.archive.json` inside `<DIR>` and creates archive directories durably. All subsequent writable openers (`serve`, `backup`, `import`, writable CLI scripts) automatically enforce that persisted archive destination and reject a conflicting destination, preventing accidental unarchived WAL recycling. Torn Page 0 superblocks on archive-bound databases recover cleanly when the synced WAL holds a matching-timeline Page 0 FPI and fail closed on timeline-mismatching WAL before modifying disk. Pure read-only standalone CLI scripts (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, `USE`) against an existing `--data-dir` run via a shared-locked, bounded disk-backed snapshot with an in-memory WAL overlay (`open_locked_readonly_catalog`), avoiding full-database RAM loads, refusing concurrent writer locks to eliminate checkpoint races, and never modifying or recycling source files. To turn archiving off cleanly, stop the server and run `rustsql archive-disable --data-dir <DIR>` (checkpoints and archives pending WAL before removing `rustsql.archive.json`, or `--force` for break-glass removal when the archive is permanently unreachable); take a new base backup before starting a new PITR chain.
- **Checkpoint Recycling & Auto-Checkpoint Failure Semantics:** Checkpoint recycling atomically publishes each completed WAL generation (`wal-{G:020}.wal`) and its SHA-256 sidecar (`wal-{G:020}.meta.json`) before resetting the live WAL. If an auto-checkpoint triggered after a durable commit fails (e.g., archive I/O or disk-full error), the live WAL remains intact, the already-committed triggering write preserves its `OK` result, and storage transitions to a fault-halted state so `/readyz` returns `503` and all subsequent writes fail until the issue is resolved and the server is reopened. Explicit checkpoints (`flush` / `backup` / `archive-disable`) return the error directly.
- **128-Bit Database Timeline IDs & Base Backups:** Newly initialized databases generate a non-zero CSPRNG 128-bit `timeline_id` stamped into Page 0 (`Superblock`), `backup-manifest.json`, `CommitTimed` and `Checkpoint` WAL frames, and archived `.meta.json` sidecars. Create a quiescent base backup with `rustsql backup --data-dir <DIR> --output <BACKUP_DIR> [--wal-archive-dir <ARCHIVE_DIR>]` (`rustsql.archive.json` is never copied into backups). Backup validates output directory overlap against the effective WAL archive binding (explicit or persisted `rustsql.archive.json`) under the exclusive source database lock before WAL recovery, checkpointing, or creating output files. Backup output prints `backup_lsn`, `wal_generation`, and `timeline_id` anchors when present.
- **Streaming PITR Restore & Timeline Forking:** Restore into a fresh or empty, non-overlapping target directory with `rustsql restore --backup-dir <BACKUP_DIR> --target-dir <TARGET_DIR> --wal-archive <ARCHIVE_DIR>` (alias `--wal-archive-dir`). `recover_to_target` preflights all segment envelopes and target ordering before mutating `PageStore`, while `PitrReplayer` streams segments one file at a time directly onto staged/disposable target output (bounded memory; post-target verified segments are skipped without reading WAL bytes) and verifies timeline ID match across `rustsql.db` Page 0, `backup-manifest.json`, every archived segment, and any `--live-wal` tail before modifying `<TARGET_DIR>`. Every PITR restore stamps a fresh distinct 128-bit `new_timeline_id` onto the restored database (printed by `rustsql restore`) so future archives cannot mix with the source timeline. Legacy unbound backups (all-zero Page 0 `timeline_id`) fail closed if mixed with timeline-bound WAL archives, and legacy backups lacking `backup_ts_us` reject `--target-time` (use `--target-lsn` or take a new timestamped base backup).
- **Live WAL Tail Snapshots (`.live.wal`):** `archive_live_wal_snapshot` atomically writes non-colliding recovery tails as `wal-{G:020}.live.wal` (consumed via `--live-wal <PATH>` / `PitrRestoreOptions::with_live_wal`), leaving finalized archive names `wal-{G:020}.wal` immutable so subsequent checkpoints and backups of the same generation never collide.
- **Recovery Targets:** Choose at most one of `--target-lsn <N>`, `--target-time <UTC>`, and `--target-tx <N>` (`N >= 1`), or omit the target to replay all supplied generations. Targets are inclusive by default; pass `--exclusive` to stop strictly before the boundary. Supply enough WAL to reach the requested boundary. `--target-time <UTC>` uses `parse_pitr_timestamp_utc` and accepts UTC timestamps in `YYYY-MM-DDTHH:MM:SS[.ffffff]Z`, `YYYY-MM-DD HH:MM:SS[.ffffff]`, or `YYYY-MM-DD` (all interpreted as UTC; numeric timezone offsets are rejected). Time recovery rejects legacy untimestamped commits before the boundary and detected backward clock steps in the replay range. Use transaction IDs within one continuous server lifetime and use LSNs for an unambiguous target across restarts.
- **Credential & Grant Scope (`rustsql.auth`):** `rustsql.auth` is **not** WAL-logged. PITR replays database pages from WAL up to the requested target, while `rustsql.auth` restores to the base backup's account, password, and grant state; any post-backup user or grant changes must be reapplied or backed up separately.
- **Archive Verification & Crash-Safe Pruning:** Use `rustsql archive-verify --wal-archive <ARCHIVE_DIR> [--data-dir <DIR> | --backup-dir <DIR>]` to verify sidecars, SHA-256 digests, frame CRCs, timeline uniformity, and generation/LSN continuity. With `--data-dir` or `--backup-dir` it also proves that the archive belongs to that database (timeline) and holds every log generation before the one the database is writing. A directory with no segments passes only if a database is bound to it (marker file `.rustsql-wal-archive`, written by a backup or when a bound database is next opened); any other empty or wrong directory fails. `restore --wal-archive` refuses an archive that has nothing to replay and does not reach the backup. Use `rustsql archive-prune --wal-archive <ARCHIVE_DIR> --retain-from-lsn <N>` (`N >= 1`) to remove verified whole generations strictly older than the cutoff (choose the cutoff from the oldest base backup you intend to retain). Pruning writes a crash-safe `.prune-in-progress` marker so an interrupted prune never leaves an archive appearing spuriously broken or mid-deletion without recovery awareness. Use a separate archive directory for each timeline, including any database resumed from a PITR restore, and quiesce archive writes during restore, verification, or pruning.

Plain writable `rustsql restore` (without `--wal-archive`) restores the verified base backup, durably checkpoints recovered pages, forks a fresh distinct 128-bit `timeline_id`, and resets `rustsql.wal` cleanly so restored copies never collide with the source timeline's archive.

---

## 8. Explicit Unsupported List

The following MySQL 8.4 features are **currently unsupported** and fail explicitly where encountered:

- **Functions:** `COMPRESS`, `UNCOMPRESS`, `UNCOMPRESSED_LENGTH`, `AES_ENCRYPT` and `AES_DECRYPT` are not supported (no dependency offers them), nor is `SQL_CALC_FOUND_ROWS`. `WEIGHT_STRING` covers only `binary`, `utf8mb4_bin`, `utf8mb4_0900_bin`, ASCII in `utf8mb4_general_ci`, and integers, without the `AS` clause. `REGEXP_*` has no lookahead or lookbehind. `CHAR ... USING` takes only `utf8mb4`/`utf8mb3` and `binary`. An `UPDATE` or `DELETE` that calls `SLEEP` or a waiting `GET_LOCK` blocks other statements while it waits.
- **Data Types & Column Modifiers:** `DATETIME(fsp)`, `TIMESTAMP(fsp)`, and `TIME(fsp)` persist per-column `fsp` (`0..=6`) metadata across reopens, `SHOW CREATE TABLE`, `DESCRIBE`, `INFORMATION_SCHEMA.COLUMNS`, and `rustsql dump`; runtime `DATETIME`/`TIMESTAMP` storage preserves full microsecond values (explicit inserts are not rounded/truncated to `fsp`, though `DEFAULT CURRENT_TIMESTAMP(fsp)` truncates to `fsp`), while `TIME(fsp)` truncates toward zero (rather than half-up rounding) on write and `CAST` and formats to `fsp` digits on wire output (including `CAST`, `CURTIME(fsp)`, `TIME`, `TIMEDIFF`, `ADDTIME`, `SUBTIME`, `SEC_TO_TIME`, `COALESCE`, `IFNULL`, `IF`, `CASE`, `MIN`, and `MAX`). `UNSIGNED` and `ZEROFILL` are explicitly rejected on `FLOAT`/`DOUBLE`/`REAL`. Remaining unsupported types include spatial/GIS (`GEOMETRY`, `POINT`, etc.) and `YEAR(2)` (deprecated in MySQL 8.0).
- **Collations & Character Sets:** Only the `utf8mb4` and `binary` character sets are supported (legacy charsets such as `latin1`, `utf8mb3`, `ascii`, `cp1252` are rejected with `1115 / 42000` and unknown collations with `1273 / HY000` in DDL, while `SET NAMES` and `SET collation_connection` reject unsupported charsets/collations with `1231 / 42000`). Seven collations are fully implemented with real sort keys, comparisons, `LIKE`, `GROUP BY`, `DISTINCT`, `ORDER BY`, `HashJoin`, indexes, foreign keys, and MySQL's coercibility mixing (at equal coercibility `_bin` wins over `_ci`; two other implicit collations may build a string but not be compared, `1267` / `1270` / `1271`): `utf8mb4_bin` (wire ID `46`, default — **`NO PAD`** for backward compatibility with V1–V7 B+ trees; note MySQL 8.4 treats `utf8mb4_bin` as `PAD SPACE`), `utf8mb4_0900_ai_ci` (`255`, `NO PAD`), `utf8mb4_unicode_ci` (`224`, `PAD SPACE`), `utf8mb4_general_ci` (`45`, `PAD SPACE`, `ß -> s`), `utf8mb4_0900_as_cs` (`278`, accent+case-sensitive multi-level, `NO PAD`), `utf8mb4_0900_bin` (`309`, `NO PAD`), and `binary` (`63`, `NO PAD`). In `PAD SPACE` collations (`utf8mb4_unicode_ci`, `utf8mb4_general_ci`), trailing ASCII spaces (`0x20`) are stripped so `'a' == 'a '` consistently across comparisons and variable-length B+ tree keys; consequently, control characters `< 0x20` following a shorter string sort after the shorter string rather than before a conceptual `0x20` pad (while keeping `cmp_str(a, b) == sort_key(a).cmp(&sort_key(b))` exact). `REGEXP`/`RLIKE`/`REGEXP_LIKE` honor case-insensitivity for `_ci` collations, though `_ai_` accent-insensitive folding is not applied inside NFA regex matching. Mixed `ENUM`/`SET` vs `TEXT` comparisons compare labels using the resolved collation. Non-Latin scripts fall back to `char::to_lowercase()` rather than full UCA DUCET collation tables.
- **Concurrency, Isolation & Locking:** No InnoDB next-key or gap locking on index ranges; no `SERIALIZABLE` or `READ UNCOMMITTED` isolation levels; no cross-session table-level blocking locks (`LOCK TABLES` is session-level compatibility only).
- **SQL Surface (Remaining Gaps):** No `FULL OUTER JOIN`; no multi-table updatable views; no `NOT ENFORCED` `CHECK` constraints; no `SET GLOBAL TRANSACTION`.
- **Non-Strict `sql_mode` & Direct `mysqldump` Export:** Strict mode cannot be turned off: `SET sql_mode=''` and other lists without `STRICT_ALL_TABLES` are rejected (`1231 / 42000`), which blocks exporting from RustSQL with Oracle `mysqldump`. A list with `NO_AUTO_VALUE_ON_ZERO` is the exception, because dump files set it alone: it is accepted, and strict mode stays on. Use `rustsql dump` to export.
- **Programmability & Schema Objects:** No stored procedures, stored functions, triggers, scheduled events, materialized views, partitioned tables, or generated (`STORED`/`VIRTUAL`) columns.
- **Specialized Indexes:** No `FULLTEXT`, spatial (`SPATIAL` / GIS), hash, prefix-length (`col(N)`), or functional/expression indexes.
- **Replication & Distributed Systems:** Asynchronous WAL-streaming read replicas (`RSQLREP1` v1) are supported (see below). No MySQL binary log (`binlog`), GTID replication, clustering, or distributed (`XA`) transactions.
- **Storage Engines & Upstream Files:** No MyISAM, MEMORY, or direct opening of upstream MySQL `datadir` / `.ibd` / `ibdata1` files. Migration from MySQL is **logical SQL only** (`rustsql dump` / `rustsql import`).
- **Protocol & Extensions:** No wire compression (`zlib` / `zstd`), no `CLIENT_PS_MULTI_RESULTS`, no X Protocol (`mysqlx`), no loadable plugins or UDFs, and no MariaDB `/*M!...*/` executable comments. `LOAD DATA [LOCAL] INFILE` is supported (server-side requires strict `SUPER` + `--secure-file-priv`; because RustSQL uses `#![forbid(unsafe_code)]` with zero OS-bindings crates rather than per-component `openat(..., O_NOFOLLOW)`, `--secure-file-priv` and its subdirectories must not be writable by untrusted local users; `LOCAL` requires `local_infile = ON` + `CLIENT_LOCAL_FILES`, fail-closed in embedded/CLI).

### Async WAL-Streaming Read Replicas (Block R3)

- **Seeding & Startup:** `rustsql replica-init --backup-dir <DIR> --target-dir <DIR>` (`seed_replica_from_backup`) verifies backup SHA-256s, non-zero `timeline_id`, `backup_lsn`, and `wal_generation`, validates integrity/FKs/digests strictly read-only, preserves `rustsql.db` and `rustsql.wal` bit-for-bit with the source timeline, and marks the directory as a replica (`rustsql.standby`): it refuses writable opens without `--replica-of` until promoted, and `replica-promote` accepts nothing else. On attach the replica's last commit must be part of the primary's history (`HistoryDiverged` otherwise). Standbys started with `--replica-of <host:port>` skip `reclaim_all_pending_drops()`, do not persist startup `CREATE DATABASE`, refuse `--wal-archive-dir`, and enforce `super_read_only = ON` / `read_only = ON` regardless of `rustsql.auto.cnf`.
- **Standby accounts and isolation:** Seeding excludes primary accounts and grants. Configure a standby-local administrator at startup and manage local readers with SUPER and the usual account privileges. Standbys support READ COMMITTED isolation.
- **Streaming & Safety:** Primary serves framed binary WAL chunks (`--replication-port`, `--max-replicas`, `--wal-keep-bytes`) from active synced WAL (`<= synced_wal_len`), completed segments retained on disk in `<data-dir>/rustsql.replwal/` (`--wal-keep-bytes`, default 1 GiB), and optional `wal_archive_dir`. The standby applies the transactions of each received chunk with one WAL sync. Standby re-encodes first-touch pages per local WAL generation as full 8 KiB `FpiPage` frames for double-crash safety, reloads catalog on `catalog_root_page` change or `CatalogPage` writes, and reconnects with interruptible exponential backoff + jitter. TLS is automatic when primary enables `--tls-cert/--tls-key` (`--replica-tls-ca` on standby); auth uses CSPRNG 20-byte nonce + `compute_caching_sha2_scramble` requiring global `SUPER` (`RUSTSQL_REPLICA_PASSWORD` or `RUSTSQL_PASSWORD` env var only).
- **SQL & CLI:** Contextual commands `SHOW REPLICA STATUS`, `SHOW REPLICAS`, `START REPLICA`, `STOP REPLICA`, and `PROMOTE REPLICA` (all require global `SUPER`; `REPLICA`, `REPLICAS`, `START`, `STOP`, `PROMOTE`, `STATUS` remain non-reserved identifiers). Offline promotion is available via `rustsql replica-promote --data-dir <DIR>`.
- **`read_only` & `super_read_only`:** Dynamic global variables (compatible with `rustsql.auto.cnf` v1) blocking all mutating DML/DDL/`ANALYZE`/`GRANT`/`LOCK TABLES ... WRITE` with `1290 / HY000`, including `LOAD DATA LOCAL INFILE` before `0xFB` and mid-transaction `COMMIT` of buffered writes. `BACKUP DATABASE TO` remains allowed for `SUPER` even on standbys.
- **Observability:** Adds `rustsql_replication_*` Prometheus metrics (strictly alphabetical), `Rustsql_replication_*` rows in `SHOW GLOBAL STATUS`, and `replication` subsystem rows in `performance_schema.rustsql_storage_metrics` (still 7 tables in `performance_schema`).

### Online Hot Backups & PITR (Block R1/R2)

- **Online Hot Backups:** Non-blocking online physical backups are supported on live persistent servers via SQL `BACKUP DATABASE TO '<dir>'` (requires global `SUPER` strictly — not `GRANT OPTION` alone; rejected inside active transactions with `1314 / HY000`; confined under `--backup-dir <DIR>` when configured) and `LoopbackServer::hot_backup(&dir)` / `hot_backup_shared_catalog(...)`. Uses a lock-light fuzzy page copy + live WAL capture tap + FPI barrier + offline redo-to-cutoff-LSN materialization, emitting standard `BackupManifest` v3 directories compatible with `rustsql verify`, `rustsql restore`, and `restore_backup_pitr` (including seamless mid-generation PITR chaining to `Latest`, `TargetLsn`, `TargetTimeUs`, and `--live-wal`). Unsigned `u64` result columns (`backup_lsn`, `wal_generation`, `total_rows`, `replayed_txs`, `duration_ms`) return exact `ColumnType::BigIntUnsigned` (`FIELD_FLAG_UNSIGNED`) / `Value::UInt(u64)` values (`backup_ts_us` remains signed `BigInt`). `rustsql.auto.cnf` is excluded from backups and restores.

---

## 9. Observability & Diagnostics

- **Loopback Metrics Server:** `--metrics-port <port>` starts a zero-dependency HTTP listener bound exclusively to `127.0.0.1` (never exposed externally). Routes: `GET /metrics` (Prometheus text exposition `0.0.4`, strictly alphabetical metric families, base SI units, `+Inf` histogram buckets), `GET /healthz` (liveness), and `GET /readyz` (readiness — returns `503` when the WAL/storage engine is fault-halted or the server is shutting down). Request heads are capped at `8 KiB` (`431`), in-flight concurrency at `8` connections (`503`), and read/write timeouts at `2 s`. Metrics scrapes read exclusively from lock-free / non-`L2` handles and never acquire the catalog `L2` lock.
- **Metric Catalog (Prometheus `rustsql_*`):**
  - Health & process: `rustsql_up`, `rustsql_ready`, `rustsql_uptime_seconds`, `rustsql_threads_running`.
  - Connections & network: `rustsql_connections_total`, `rustsql_connections_active`, `rustsql_connections_max_used`, `rustsql_connections_rejected_total`, `rustsql_aborted_clients_total`, `rustsql_aborted_connects_total`, `rustsql_auth_failures_total`, `rustsql_network_bytes_received_total`, `rustsql_network_bytes_sent_total`.
  - Queries, latency & digests: `rustsql_queries_total{command="admin|begin|commit|ddl|delete|explain|insert|other|rollback|select|set|show|update"}`, `rustsql_prepared_commands_total{op="close|execute|prepare|reset"}`, `rustsql_plan_cache_{hits,misses}_total`, `rustsql_spill_{bytes,operations}_total`, `rustsql_query_duration_seconds` (single global latency histogram over 14 fixed buckets `0.0001` s–`60` s plus `+Inf`, `_sum`, `_count`), `rustsql_query_errors_total`, `rustsql_slow_queries_total`, `rustsql_slow_log_write_errors_total`, `rustsql_digest_table_entries`, `rustsql_digest_overflow_total`.
  - Storage subsystems: `rustsql_pager_{cache_hits_total,cache_misses_total,cached_pages,capacity_pages,dirty_evictions_total,dirty_pages,disk_reads_total,disk_writes_total,evictions_total,memory_bytes,total_pages}`, `rustsql_wal_{bytes_written_total,checkpoint_age_bytes,checkpoint_age_seconds,checkpoint_threshold_bytes,checkpoints_total,commits_total,delta_frames_total,fpi_frames_total,group_batches_total,halted,last_sync_seconds,pending_commits,size_bytes,sync_calls_total,sync_duration_seconds_total}`, `rustsql_mvcc_{active_snapshots,retained_chains,retained_undo_bytes,retained_undo_entries,staged_commits,undo_budget_bytes}`, `rustsql_lock_{deadlocks_total,timeouts_total,wait_duration_seconds_total,waits_total}`, `rustsql_locks_{active,waiting}`, and `rustsql_recovery_{discarded_uncommitted_txs,duration_seconds,replayed_pages,replayed_txs,truncated_tail_bytes}`.
- **Slow Query Log:** `--slow-query-log <path>` plus `--long-query-time-ms <n>` (default `1000` ms; max `31_536_000_000` ms) writes normalized JSONL slow-query records (`ts`, `conn_id`, `user`, `db`, `command`, `duration_ms`, `lock_wait_ms`, `rows_sent`, `rows_affected`, `errno`, `digest`, `sql`) where `sql` is the normalized, password-redacted digest text (all string, numeric, hex, bit, and scientific literals replaced by `?`, `IN` lists collapsed to `IN ( ...? )`, repeated `VALUES` tuples dropped, mode-aware for `NO_BACKSLASH_ESCAPES`, zero raw PII or secrets). Rotates automatically at `64 MiB` (`DEFAULT_MAX_SLOW_LOG_BYTES`) with a single `<path>.1` backup (`0o600` on Unix); runtime write errors are non-fatal and increment `rustsql_slow_log_write_errors_total`.
- **`SHOW [GLOBAL|SESSION|LOCAL] STATUS [LIKE '...']`:** Alphabetically sorted MySQL-compatible status rows with case-insensitive `LIKE` filtering, open to all authenticated users (aggregate counts only). `SESSION`/`LOCAL` (and unscoped `SHOW STATUS`) returns per-session counters (`Aborted_clients`, `Aborted_connects`, `Bytes_received`, `Bytes_sent`, `Com_*`, `Com_stmt_execute`, `Com_stmt_prepare`, `Connections`, `Created_tmp_disk_tables`, `Max_used_connections`, `Plan_cache_hits`, `Plan_cache_misses`, `Queries`, `Questions`, `Slow_queries`, `Sort_merge_passes`, `Uptime`); `GLOBAL` additionally includes server-wide connection gauges (`Threads_connected`, `Threads_running`), `Innodb_buffer_pool_*`, `Innodb_row_lock_*`, and `Rustsql_*` pager/WAL/MVCC/recovery status variables.
- **System Variables:** `long_query_time` (fixed 6-decimal seconds string, `0.000000`–`31536000.000000` stored at exact microsecond precision; session-writable, `DEFAULT` inherits live server threshold and `COM_RESET_CONNECTION` clears the session override; `SET GLOBAL long_query_time` requires `SUPER` and propagates immediately to all open sessions without a session override), `slow_query_log` (`ON`/`OFF`, read-only at runtime — `1238 / HY000`), and `slow_query_log_file` (read-only `1238 / HY000`, live-masked to `""` for non-`SUPER` sessions including immediately after `REVOKE SUPER`).
- **`performance_schema` Virtual Database:** Read-only, reserved, and strictly segregated from `information_schema` (`CREATE DATABASE performance_schema`, `DROP DATABASE performance_schema`, and DDL/DML targeting `performance_schema.*` fail with `1044 / 42000`; `SHOW FULL TABLES FROM performance_schema` reports `Table_type = 'BASE TABLE'`). Access is fail-closed: only `SUPER` users or unauthenticated local/embedded sessions may connect with `performance_schema`, `USE performance_schema`, `SHOW [FULL] TABLES` / `SHOW TABLE STATUS`, `DESCRIBE` / `SHOW COLUMNS`, `PREPARE`, or `SELECT` (directly or through views/subqueries/locking reads) from it; all other authenticated users receive `1044 / 42000` (zero cross-tenant query/lock disclosure). `SHOW DATABASES` lists `performance_schema` only for privileged sessions. Tables (all **7**):
  - `events_statements_summary_by_digest` — picosecond timers (`SUM`/`MIN`/`AVG`/`MAX_TIMER_WAIT`, `SUM_LOCK_TIME`), `DATETIME(6)` `FIRST_SEEN`/`LAST_SEEN`, normalized `DIGEST`/`DIGEST_TEXT` capped at `1,024` bytes and `1,024` entries with `<OVERFLOW>` aggregation.
  - `data_locks` & `data_lock_waits` — bounded `1,024`-row lock snapshots with hex-encoded keys (`L2` catalog lock skipped entirely when no active locks/waits exist).
  - `global_status` & `session_status` — `VARIABLE_NAME`/`VARIABLE_VALUE` rows matching `SHOW GLOBAL STATUS` / `SHOW SESSION STATUS`.
  - `persisted_variables` — `VARIABLE_NAME`/`VARIABLE_VALUE` rows matching `rustsql.auto.cnf`.
  - `rustsql_storage_metrics` — `SUBSYSTEM`/`METRIC_NAME`/`METRIC_VALUE`/`UNIT` telemetry rows for `pager`, `wal`, `locks`, `mvcc`, and `recovery` (works for both shared and owned catalogs).
