# MySQL 8.4 Compatibility Matrix

RustSQL (`8.4.9-rustsql`) targets a measured, well-defined subset of **MySQL Community Server 8.4.9 (InnoDB)** with strict mode enforced (`STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION`), UTC session timezone (`+00:00`), and `utf8mb4` / `utf8mb4_bin` collation.

- **Policy:** Unsupported syntax, system variables, and wire flags fail explicitly with MySQL-compatible error numbers and `SQLSTATE`s before producing side effects. RustSQL never silently accepts settings that alter semantics.
- **MariaDB:** MariaDB compatibility is **not inferred** from MySQL 8.4 results and is currently untested; MariaDB executable comments (`/*M!...*/`) are explicitly rejected (`1235 / 42000`).

---

## 1. Verified Client Drivers & ORMs

Measured head-to-head against live **MySQL Community Server 8.4.9** on Windows 11 (`SERVER_VERSION = "8.4.9-rustsql"`, TCP loopback, `caching_sha2_password`):

| Driver / ORM | Version Verified | Transport & Auth | Status | Verified Coverage & Notes |
|---|---|---|---|---|
| Oracle `mysql` CLI | `8.4.9` (Win64) | TCP loopback, `caching_sha2_password` (`--ssl-mode=DISABLED`) | **Passing** | **10/10** checks vs. MySQL 8.4.9 (~**2.4× faster**): interactive queries, DDL, views, `SHOW`, `DESCRIBE`, `EXPLAIN FORMAT=JSON`. |
| Oracle `mysqldump` | `8.4.9` (Win64) | TCP loopback, `caching_sha2_password` | **Different / Unsupported (Intentional)** | `mysqldump` unconditionally executes `/*!40100 SET @@SQL_MODE='' */` (and dump files emit `SQL_MODE='NO_AUTO_VALUE_ON_ZERO'` without `STRICT_ALL_TABLES`), which RustSQL explicitly rejects with `1231 / 42000` to preserve strict-mode safety. Use `rustsql dump` and `rustsql import` for logical SQL backup and migration. |
| Node.js `mysql2` / `mysql2/promise` | `3.27.0` (Node `v24.16.0`) | TCP loopback, `caching_sha2_password` | **Passing** | **7/7** vs. MySQL 8.4.9 (**1.89× faster**): pooling, all 14 column types over native binary `COM_STMT_PREPARE`/`COM_STMT_EXECUTE`, `namedPlaceholders`, `ON DUPLICATE KEY UPDATE`, `SAVEPOINT`, `COM_RESET_CONNECTION`, concurrent `FOR UPDATE SKIP LOCKED`/`NOWAIT`, recursive CTEs, `EXPLAIN FORMAT=JSON`. |
| Drizzle ORM (`drizzle-orm/mysql2`) | with `mysql2` `3.27.0` (Node `v24.16.0`) | TCP loopback, `caching_sha2_password` | **Passing** | **6/6** vs. MySQL 8.4.9 (**1.73× faster**): schema DDL, `VALUES (DEFAULT)`, `$returningId()`, `onDuplicateKeyUpdate`, joins + `GROUP BY`, prepared queries, relational queries API (`LEFT JOIN LATERAL` + `JSON_ARRAYAGG` + `ROW_NUMBER() OVER (...)`), nested savepoint transactions, CTEs, `.for('update', { skipLocked: true })`. |
| Python `PyMySQL` + `SQLAlchemy` | `PyMySQL` `2.2.8` + `SQLAlchemy` `2.1.10` | TCP loopback, `caching_sha2_password` | **Passing** | **10/10** vs. MySQL 8.4.9 (**1.84× faster**): `create_engine` + `pool_pre_ping`, `Base.metadata.create_all`/`drop_all`, full `inspect(engine)` & `MetaData.reflect()` schema reflection, ORM CRUD + `selectinload`/`joinedload` across `Numeric`/`Boolean`/`Date`/`DateTime`/`JSON`/`LargeBinary`, `begin_nested()` savepoints, `mysql_insert().on_duplicate_key_update()` with `AS new`, `with_for_update(skip_locked=True/nowait=True)`, recursive CTE + window + view, FK `ON DELETE SET NULL`/`CASCADE`. |
| Prisma (`prisma db push` + `@prisma/client`) | `6.19.3` (Node `v24.16.0`) | TCP loopback, `caching_sha2_password` | **Passing** | **7/7** vs. MySQL 8.4.9 (**1.72× faster**): schema introspection over `INFORMATION_SCHEMA` + `BINARY` operator, `prisma db push` + idempotent re-push with multi-action `ALTER TABLE`, nested relation `create`, `createMany`, `upsert`, `findMany` + `include` + `contains`, `aggregate`, `groupBy`, interactive `$transaction` + rollback, `$queryRaw`, cascade `delete`, parameterized `LIMIT ? OFFSET ?`. |
| PHP `PDO_MYSQL` (`mysqlnd`) | PHP `8.2.12` | TCP loopback, `caching_sha2_password` | **Passing** *(Stage 7 verified)* | Verified with `PDO::ATTR_EMULATE_PREPARES => false` (native binary `COM_STMT_PREPARE`/`COM_STMT_EXECUTE` + column metadata via `getColumnMeta`). |

---

## 2. Data Types & Engine Limits

RustSQL implements **14** column data types plus SQL `NULL`:

| Type (and Aliases) | Wire Type Code | Storage & Semantics | Status |
|---|---:|---|---|
| `TINYINT` / `BOOLEAN` / `BOOL` | `MYSQL_TYPE_TINY` (`1`) | Signed 8-bit integer (`-128` .. `127`). Optional display width (e.g., `TINYINT(1)`) accepted; `TRUE`/`FALSE` map to `1`/`0`. Overflow rejected in strict mode (`1264 / 22003`). | **Passing** |
| `INT` / `INTEGER` | `MYSQL_TYPE_LONG` (`3`) | Signed 32-bit integer (`-2,147,483,648` .. `2,147,483,647`). Optional display width accepted. Overflow rejected (`1264 / 22003`). | **Passing** |
| `BIGINT` | `MYSQL_TYPE_LONGLONG` (`8`) | Signed 64-bit integer (`i64::MIN` .. `i64::MAX`). Optional display width accepted. Overflow rejected (`1264 / 22003`). | **Passing** |
| `DOUBLE` / `DOUBLE PRECISION` | `MYSQL_TYPE_DOUBLE` (`5`) | IEEE-754 64-bit float (`-0.0` normalized to `0.0`; wire `decimals = 31`). | **Passing** |
| `DECIMAL(p, s)` / `NUMERIC(p, s)` | `MYSQL_TYPE_NEWDECIMAL` (`246`) | Exact fixed-point decimal (`i128` backing; `p` in `1..=38`, `s` in `0..=min(p, 18)`; defaults to `DECIMAL(10, 0)`). Half-away-from-zero rounding; exact 256-bit intermediate multiply/divide with zero float fallback; overflow rejected (`1264 / 22003`). | **Passing** |
| `DATE` | `MYSQL_TYPE_DATE` (`10`) | Strict Gregorian calendar date (`0001-01-01` .. `9999-12-31`, leap-year validated). Invalid/zero dates rejected (`1292 / 22007`). | **Passing** |
| `DATETIME[(fsp)]` | `MYSQL_TYPE_DATETIME` (`12`) | UTC civil datetime (`0001-01-01 00:00:00` .. `9999-12-31 23:59:59.999999`), microsecond runtime resolution; persists per-column `fsp` (`0..=6`) across reopens, `SHOW CREATE TABLE`, `DESCRIBE`, `INFORMATION_SCHEMA.COLUMNS` (`COLUMN_TYPE` & `DATETIME_PRECISION`), and `rustsql dump`. Supports `DEFAULT CURRENT_TIMESTAMP[(0..=6)]` (with MySQL 8.4 precision-match validation `1067 / 42000`). | **Passing** |
| `TIMESTAMP[(fsp)]` | `MYSQL_TYPE_TIMESTAMP` (`7`) | UTC timestamp (`>= 1970-01-01 00:00:01` in strict mode; pre-epoch/zero values rejected with `1292 / 22007`); persists per-column `fsp` (`0..=6`) across reopens, `SHOW CREATE TABLE`, `DESCRIBE`, `INFORMATION_SCHEMA.COLUMNS` (`COLUMN_TYPE` & `DATETIME_PRECISION`), and `rustsql dump`. Supports `DEFAULT CURRENT_TIMESTAMP[(0..=6)]` (with MySQL 8.4 precision-match validation `1067 / 42000`). | **Passing** |
| `VARCHAR(N)` | `MYSQL_TYPE_VAR_STRING` (`253`) | UTF-8 string up to `N` characters (`1..=65,535`). Exceeding `N` rejected (`1406 / 22001`). Binary byte comparison (`utf8mb4_bin`). | **Passing** |
| `TEXT` / `TINYTEXT` / `MEDIUMTEXT` / `LONGTEXT` | `MYSQL_TYPE_BLOB` (`252`) | Variable-length UTF-8 text up to `65,535` characters (`MAX_TEXT_CHARS`; overflow rejected `1406 / 22001`). Rejected as an index key without prefix length (`1170 / 42000`). | **Passing** |
| `JSON` | `MYSQL_TYPE_JSON` (`245`) | RFC 8259 validated JSON document stored in MySQL canonical form (nesting bounded at `MAX_JSON_DEPTH = 100`). Invalid JSON rejected (`3140 / 22032`); cannot be used in key specifications (`3152 / 42000`). | **Passing** |
| `BLOB[(N)]` / `TINYBLOB` / `MEDIUMBLOB` / `LONGBLOB` | `MYSQL_TYPE_BLOB` (`252`) | Raw binary byte string (optional `(1..=65,535)` syntax on `BLOB`; up to `16 MiB` row value limit). Rejected as an index key without prefix length (`1170 / 42000`). | **Passing** |
| `VARBINARY(N)` | `MYSQL_TYPE_VAR_STRING` (`253`) | Variable-length raw byte string (`1..=65,535` bytes, `CHARSET_BINARY = 63`). Exceeding `N` rejected (`1406 / 22001`). Indexable. | **Passing** |
| `BINARY(N)` | `MYSQL_TYPE_STRING` (`254`) | Fixed-length raw byte string (`1..=255` bytes, default `1`, `CHARSET_BINARY = 63`), right-padded with `0x00` to exact width `N`. Exceeding `N` rejected (`1406 / 22001`). Indexable. | **Passing** |
| `NULL` | — | 3-valued SQL logic (`TRUE` / `FALSE` / `UNKNOWN`). Sorts first in `ASC` and last in `DESC`. | **Passing** |

### Explicit Structural & Parser Bounds

- Default max SQL statement size: **`4,096` bytes** (`SessionConfig::max_sql_bytes`; rejected with `1064 / 42000`). Stored definitions (views / `CHECK` expressions) and `rustsql import` allow up to **`1 MiB`** (`MAX_STORED_SQL_BYTES`).
- Default max expression / subquery nesting depth: **`24`** (`SessionConfig::max_nesting`; rejected with `1064 / 42000`).
- Default max wire packet payload: **`1 MiB`** (`DEFAULT_MAX_PACKET_BYTES`, configurable via `--max-packet-bytes`; rejected with `1153 / 08S01`).
- Default max concurrent connections: **`256`** (`DEFAULT_MAX_CONNECTIONS`, configurable via `--max-connections`; rejected with `1040 / 08004`).
- Default max live prepared statements per connection: **`256`** (`DEFAULT_MAX_PREPARED_STMTS`; rejected with `1461 / 42000`).
- Max B+ tree key length: **`1,536` bytes** (`MAX_KEY_BYTES`).
- Inline leaf value threshold: **`2,000` bytes** (`MAX_INLINE_VALUE_BYTES`); larger values spill into `PageType::Overflow` chains up to **`16 MiB`** (`MAX_VALUE_BYTES`).
- Default max dirty pages per transaction: **`1,024` pages (`8 MiB`)** (`DEFAULT_MAX_TX_DIRTY_PAGES`; `1197 / HY000`).
- Default max in-memory MVCC undo retention: **`64 MiB`** (`DEFAULT_MAX_UNDO_BYTES`; `1197 / HY000`).
- Default max row locks per transaction: **`100,000`** (`DEFAULT_MAX_LOCKS_PER_TX`; `1206 / HY000`).
- Default recursive CTE iteration depth: **`1,000`** (`DEFAULT_CTE_MAX_RECURSION_DEPTH`, configurable via `SET SESSION cte_max_recursion_depth`; `3636 / HY000`).
- JSON & regex safety bounds: `MAX_JSON_DEPTH = 100`, `MAX_PATH_EVAL_STEPS = 65,536`; linear-time NFA regex engine bounded by `MAX_REGEX_PATTERN_BYTES = 8,192`, `MAX_REGEX_NESTING_DEPTH = 64`, `MAX_REGEX_QUANTIFIER = 1,000`, `MAX_REGEX_STATES = 4,096`.

---

## 3. SQL Statements & Clauses

### Multi-Database DDL

| Feature | Status | Notes |
|---|---|---|
| `CREATE DATABASE [IF NOT EXISTS] <db>` / `CREATE SCHEMA` | **Passing** | Supports optional `[DEFAULT] CHARACTER SET / CHARSET = utf8mb4` and `[DEFAULT] COLLATE = ...`; rejects duplicate DB (`1007 / HY000`) and reserved names (`1044 / 42000`). |
| `DROP DATABASE [IF EXISTS] <db>` / `DROP SCHEMA` | **Passing** | Validates cross-database FK safety before dropping; rejects missing DB (`1008 / HY000`). |
| `USE <db>` / `COM_INIT_DB` | **Passing** | Switches active schema (including `INFORMATION_SCHEMA` for read-only introspection); unknown database fails with `1049 / 42000`. |
| `SHOW DATABASES` / `SHOW SCHEMAS [LIKE '...']` | **Passing** | Privilege-filtered per authenticated user; includes `information_schema`. |
| Cross-database `db.table` qualification | **Passing** | Supported across `SELECT`, joins, `INSERT`/`UPDATE`/`DELETE`, views, `CREATE`/`ALTER`/`DROP`/`TRUNCATE`/`RENAME TABLE`, and cross-DB foreign keys. |

### Tables, Indexes, Views & Constraints

| Feature | Status | Notes |
|---|---|---|
| `CREATE TABLE [IF NOT EXISTS]` | **Passing** | Supports single-column and composite `PRIMARY KEY` (clustered for `<=8 B` single PK, RowID + PK-map for wide/composite PKs or heap), `AUTO_INCREMENT` (with `LAST_INSERT_ID()` and wire OK `insert_id`), `NOT NULL`, `UNIQUE`, `DEFAULT` literals and `DEFAULT CURRENT_TIMESTAMP[(fsp)]`, inline/table `INDEX`/`KEY`, `CHECK`, and `FOREIGN KEY`. Accepts table options `ENGINE = InnoDB \| RustSQL`, `AUTO_INCREMENT = N`, `[DEFAULT] CHARACTER SET / CHARSET = utf8mb4`, `[DEFAULT] COLLATE = utf8mb4_bin \| utf8mb4_0900_ai_ci \| utf8mb4_unicode_ci`, `ROW_FORMAT = DYNAMIC \| DEFAULT`, and `COMMENT = '...'`. |
| `DROP TABLE [IF EXISTS] t1 [, t2 ...]` | **Passing** | Atomic multi-table drop; enforces FK parent safety (`3730 / HY000`) unless `foreign_key_checks = 0` or referencing child tables are dropped in the same statement. |
| `TRUNCATE [TABLE] <table>` | **Passing** | Atomically clears rows, rebuilds indexes, and resets `AUTO_INCREMENT` to `1`; blocks if referenced by an FK (`1701 / 42000`) unless `foreign_key_checks = 0`. |
| `CREATE [UNIQUE] INDEX <name> ON <table> (<cols>)` & `DROP INDEX` | **Passing** | Single-column and composite secondary/unique indexes; atomic WAL-backed DDL (implicitly commits any active transaction first). |
| `ALTER TABLE` (single- and multi-action comma-separated DDL) | **Passing** | Supports `ADD [COLUMN]`, `DROP [COLUMN]`, `MODIFY [COLUMN]`, `CHANGE [COLUMN]`, `RENAME COLUMN`, `RENAME [TO \| AS]`, `DROP PRIMARY KEY`, `ADD [UNIQUE] INDEX/KEY`, `DROP INDEX/KEY`, `ADD [CONSTRAINT] FOREIGN KEY`, `DROP FOREIGN KEY`, `ADD [CONSTRAINT] CHECK`, `DROP CHECK` / `DROP CONSTRAINT`, and `DISABLE KEYS` / `ENABLE KEYS` (InnoDB-compatible no-op emitting Note `1031` when `sql_notes = 1`). Verified with `rustsql migrate-preview`. |
| `RENAME TABLE t1 TO t2 [, ...]` | **Passing** | Atomic catalog rename updating referencing constraints. |
| `CHECK (<expr>) [ENFORCED]` constraints | **Passing** | Inline column-level and table-level `CHECK` constraints enforced on `INSERT`, `UPDATE`, `REPLACE`, and `ALTER TABLE` (`3819 / HY000`); `NOT ENFORCED` is explicitly rejected (`1235 / 42000`). |
| `FOREIGN KEY (<cols>) REFERENCES <parent>(<cols>)` | **Passing** | Single-column and composite FKs with `ON DELETE` and `ON UPDATE` actions: `RESTRICT`, `CASCADE`, `NO ACTION`, and `SET NULL` (enforces child `1452 / 23000` and parent `1451 / 23000`; respects `SET foreign_key_checks = 0`). |
| `CREATE [OR REPLACE] VIEW <name> [(cols)] AS <query>` & `DROP VIEW` | **Passing** | Read-only views (wildcards frozen at definition time; `SHOW CREATE VIEW` and `INFORMATION_SCHEMA.VIEWS` supported). DML targeting a view fails with `1288 / HY000`. |

### DML

| Feature | Status | Notes |
|---|---|---|
| `INSERT [IGNORE] [INTO] <table> [(cols)] VALUES (...), (...)` | **Passing** | Statement-atomic multi-row inserts; supports `VALUES (DEFAULT)` and `AUTO_INCREMENT` generation; `INSERT IGNORE` converts key/constraint errors into warnings and skips conflicting rows. |
| `INSERT [IGNORE] [INTO] <table> [(cols)] SELECT ...` | **Passing** | Supports `SELECT`, `WITH` (including recursive CTEs), and `UNION` sources. |
| `INSERT ... [AS alias] ON DUPLICATE KEY UPDATE col = expr \| DEFAULT, ...` | **Passing** | Supports both legacy `VALUES(col)` and MySQL 8.4 row-alias syntax (`VALUES (...) AS new ON DUPLICATE KEY UPDATE col = new.col`). |
| `REPLACE [INTO] <table> [(cols)] VALUES (...) \| SELECT ...` | **Passing** | Atomically deletes conflicting PK/unique rows and inserts replacement rows. |
| `UPDATE <table> [alias] SET col = expr \| DEFAULT, ... [WHERE ...] [ORDER BY ...] [LIMIT ?]` | **Passing** | Respects `CLIENT_FOUND_ROWS` (matched rows for `mysql2`, changed rows for `mysql` CLI); supports subqueries and parameterized `LIMIT ?`. |
| `DELETE FROM <table> [WHERE ...] [ORDER BY ...] [LIMIT ?]` | **Passing** | Atomically maintains primary, PK-map, secondary indexes, and FK cascades/checks; supports subqueries and parameterized `LIMIT ?`. |
| Multi-table `UPDATE ... JOIN` & `DELETE ... JOIN` / `DELETE FROM ... USING ...` | **Passing** | Supports updating or deleting across joined tables (both `DELETE t1 FROM t1 JOIN t2 ...` and `DELETE FROM t1 USING t1 JOIN t2 ...`). |

### Queries, Expressions, Functions & Optimizer

| Feature | Status | Notes |
|---|---|---|
| `SELECT [DISTINCT \| ALL] [SQL_NO_CACHE]` | **Passing** | `*`, `alias.*`, `db.table.*`, expressions, `AS` aliases; column metadata preserved on empty result sets. |
| Joins (`INNER`, `CROSS`, comma, `LEFT [OUTER]`, `RIGHT [OUTER]`, `LATERAL`) | **Passing** | Supports `LEFT`, `INNER`, and `CROSS JOIN LATERAL (<derived query>) AS alias` (e.g., Drizzle ORM relational queries). `RIGHT JOIN LATERAL`, `FULL OUTER JOIN`, `NATURAL JOIN`, and `USING (...)` are unsupported. |
| Derived tables & subqueries | **Passing** | Derived tables `FROM (SELECT ...) AS alias`, scalar subqueries, `[NOT] IN (SELECT ...)`, and `[NOT] EXISTS (SELECT ...)` (both correlated and uncorrelated, with statement-scoped caching of uncorrelated subqueries). |
| CTEs (`WITH` & `WITH RECURSIVE`) | **Passing** | Non-recursive and recursive CTEs with optional column lists; enforces MySQL 8.4 recursive CTE structural rules (`3573`–`3577`) and `@@cte_max_recursion_depth` (`3636`). |
| Set operations (`UNION [ALL \| DISTINCT]`) | **Passing** | Supports chained `UNION` / `UNION ALL` / `UNION DISTINCT` with outer `ORDER BY` and `LIMIT` (`1222 / 21000` on column count mismatch). *(Note: `INTERSECT` and `EXCEPT` are not yet supported.)* |
| Grouping & Aggregates | **Passing** | `GROUP BY`, `HAVING`, `COUNT(*)`, `COUNT([DISTINCT] e)`, `SUM([DISTINCT] e)`, `AVG([DISTINCT] e)`, `MIN([DISTINCT] e)`, `MAX([DISTINCT] e)`, `GROUP_CONCAT([DISTINCT] e ... [ORDER BY ...] [SEPARATOR '...'])`, `JSON_ARRAYAGG(e)`, and `JSON_OBJECTAGG(k, v)` (`3158 / 22032` on `NULL` key). |
| Window Functions (`OVER (...)`) | **Passing** | `ROW_NUMBER`, `RANK`, `DENSE_RANK`, `LAG`, `LEAD`, `FIRST_VALUE`, `LAST_VALUE`, and windowed `COUNT(*)`/`COUNT`/`SUM`/`AVG`/`MIN`/`MAX` with `PARTITION BY`, `ORDER BY`, and `ROWS` / `RANGE` frames (`RANGE` numeric offset bounds explicitly rejected; use `ROWS`). |
| Predicates & Operators | **Passing** | `=`, `!=`/`<>`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`, `IS [NOT] NULL`, `[NOT] BETWEEN`, `[NOT] IN (...)`, `[NOT] LIKE ... [ESCAPE ...]`, `[NOT] REGEXP`/`RLIKE`, arithmetic `+`, `-`, `*`, `/`, `%`, unary `+`/`-`, unary `BINARY`, JSON `->` and `->>`, `CASE`, `CAST`/`CONVERT`, `DATE_ADD`/`DATE_SUB`, `+/- INTERVAL n unit`, hex literals (`0x...`, `X'...'`), `@user_var` and `:=`. |
| Built-in Scalar Functions | **Passing** | Control: `IF`, `IFNULL`, `NULLIF`, `COALESCE`. String/Binary: `LOWER`/`LCASE`, `UPPER`/`UCASE`, `LENGTH`/`OCTET_LENGTH`, `CHAR_LENGTH`/`CHARACTER_LENGTH`, `BIT_LENGTH`, `CONCAT`, `CONCAT_WS`, `SUBSTRING`/`SUBSTR`, `TRIM`, `LTRIM`, `RTRIM`, `LEFT`, `RIGHT`, `REPLACE`, `REVERSE`, `LPAD`, `RPAD`, `INSTR`, `LOCATE`, `HEX`, `UNHEX`, `REGEXP_LIKE`. Math: `ABS`, `ROUND`, `FLOOR`, `CEIL`/`CEILING`, `MOD`. Temporal: `NOW`/`CURRENT_TIMESTAMP`, `CURRENT_DATE`, `YEAR`, `MONTH`, `DAY`/`DAYOFMONTH`, `HOUR`, `MINUTE`, `SECOND`, `DATEDIFF`. JSON: `JSON_VALID`, `JSON_TYPE`, `JSON_EXTRACT`, `JSON_UNQUOTE`, `JSON_LENGTH`, `JSON_KEYS`, `JSON_OBJECT`, `JSON_ARRAY`, `JSON_SET`, `JSON_INSERT`, `JSON_REPLACE`, `JSON_REMOVE`, `JSON_CONTAINS`, `JSON_CONTAINS_PATH`. Metadata: `VERSION()`, `DATABASE()`/`SCHEMA()`, `LAST_INSERT_ID()`, `CURRENT_USER()`, `CONNECTION_ID()`. |
| Optimizer & Execution Engine | **Passing** | Index point/prefix/range/covering scans, covering `COUNT(*)`, single- and multi-column in-memory **Hash Join** (`Using join buffer (hash join)`), **inner-table predicate pushdown** for `INNER` joins, **bounded Top-K partial sort** for `ORDER BY ... LIMIT`, index-ordered `LIMIT` pushdown, and streaming aggregates/joins. |
| `EXPLAIN [ANALYZE] [FORMAT = TRADITIONAL \| TREE \| JSON]` | **Passing** | Standard 10-column `TRADITIONAL` table (`const`, `ref`, `range`, `index`, `ALL`, `Using index`, `Using where`, `Using temporary`, `Using filesort`, `Using join buffer (hash join)`), `FORMAT=TREE`, RFC 8259 `FORMAT=JSON` (`query_block`, `cost_info`, `table`/`nested_loop`, `plan_tree`), and `EXPLAIN ANALYZE` (`FORMAT=TREE` with observed `actual time`, `rows`, `loops`). |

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
| `INFORMATION_SCHEMA` (all **11** virtual tables) | **Passing** | Privilege-filtered per user: `SCHEMATA`, `TABLES`, `COLUMNS`, `STATISTICS`, `TABLE_CONSTRAINTS`, `KEY_COLUMN_USAGE`, `REFERENTIAL_CONSTRAINTS`, `VIEWS`, `CHECK_CONSTRAINTS`, `ROUTINES` *(empty)*, and `FILES` *(empty)*. |
| `SHOW` & `DESCRIBE` metadata commands | **Passing** | `SHOW [FULL] TABLES [FROM\|IN db] [LIKE ...]`, `SHOW TABLE STATUS [FROM\|IN db] [LIKE ...]`, `SHOW CREATE TABLE`, `SHOW CREATE VIEW`, `SHOW INDEX`/`INDEXES`/`KEYS`, `SHOW [FULL] COLUMNS`/`FIELDS`, `DESCRIBE`/`DESC`/`EXPLAIN <table>`, `SHOW [GLOBAL\|SESSION] VARIABLES [LIKE ...]`, `SHOW DATABASES`/`SCHEMAS`, `SHOW WARNINGS`, `SHOW GRANTS`, `SHOW [FULL] PROCESSLIST`. |
| Executable versioned comments `/*!...*/` & `/*!NNNNN ...*/` | **Passing** | Executes comments with `NNNNN <= 80409` (matching `8.4.9`), skips future versions `> 80409`; supports `-- `, `#`, and `/* ... */`. MariaDB `/*M!...*/` comments fail with `1235 / 42000`. |
| Multi-assignment `SET`, `@user_vars`, & Session Variables | **Passing** | Supports `SET a = 1, @x = @@var, b = @x`, `SET NAMES utf8mb4 [COLLATE utf8mb4_bin \| utf8mb4_0900_ai_ci \| utf8mb4_unicode_ci]`, `SET CHARACTER SET`/`CHARSET`, `SET [SESSION] TRANSACTION ISOLATION LEVEL` (`REPEATABLE READ` \| `READ COMMITTED`), and `SET [SESSION]` for `sql_mode` (`STRICT_ALL_TABLES` required; accepts `NO_ENGINE_SUBSTITUTION`, `NO_BACKSLASH_ESCAPES`, `NO_AUTO_VALUE_ON_ZERO`), `time_zone` (`+00:00`/`UTC`/`SYSTEM`), `autocommit`, `innodb_lock_wait_timeout`, `max_execution_time`, `cte_max_recursion_depth`, `foreign_key_checks` (live FK enforcement toggle), `unique_checks` (compatibility toggle; unique keys remain enforced), `sql_notes`, `sql_quote_show_create` (`ON` only), `character_set_client`, `character_set_connection`, `character_set_results` (`utf8mb4` \| `binary` \| `NULL`), `collation_connection`, `net_read_timeout`, `net_write_timeout`, `information_schema_stats_expiry`, and `transaction_isolation`/`tx_isolation`. |
| `SELECT @@<sysvar>` | **Passing** | Exposes all writable session variables above plus `version` (`8.4.9-rustsql`), `version_comment`, `port`, `socket`, `character_set_server`, `collation_server`, `default_storage_engine` (`RustSQL`), `max_allowed_packet`, `wait_timeout` (`28800`), `lower_case_table_names` (`0`), `gtid_mode` (`OFF`), `auto_increment_increment` (`1`), and `auto_increment_offset` (`1`). Unknown sysvars return `1193 / HY000`; `SET GLOBAL` is supported for `long_query_time` only (requires `SUPER`, `1227 / 42000` otherwise); other `SET GLOBAL` targets and `SET PERSIST` return `1235 / 42000`. |
| `CREATE USER`, `ALTER USER`, `DROP USER`, `GRANT`, `REVOKE`, `SHOW GRANTS` | **Passing** | Persisted atomically in `rustsql.auth` (stage-2 SHA-256 hash only, zero plaintext); enforces per-command privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `INDEX`, `GRANT OPTION`, `SUPER`, `USAGE`, `ALL`); denied operations return `1142 / 42000`. |
| `KILL [QUERY \| CONNECTION] <conn_id>` & `--max-execution-time-ms` | **Passing** | Cooperative query cancellation and connection termination returning `1317 / 70100` (`Query execution was interrupted`). |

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
- **Negotiated Capabilities:** `CLIENT_LONG_PASSWORD`, `CLIENT_FOUND_ROWS`, `CLIENT_LONG_FLAG`, `CLIENT_CONNECT_WITH_DB`, `CLIENT_PROTOCOL_41`, `CLIENT_TRANSACTIONS`, `CLIENT_SECURE_CONNECTION`, `CLIENT_PLUGIN_AUTH`, `CLIENT_CONNECT_ATTRS`, `CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA`, `CLIENT_DEPRECATE_EOF`, and `CLIENT_SSL` (when TLS is configured).
- **Commands:** `COM_QUIT` (`0x01`), `COM_INIT_DB` (`0x02`), `COM_QUERY` (`0x03`), `COM_PING` (`0x0E`), `COM_STMT_PREPARE` (`0x16`), `COM_STMT_EXECUTE` (`0x17`), `COM_STMT_CLOSE` (`0x19`), `COM_STMT_RESET` (`0x1A`), and `COM_RESET_CONNECTION` (`0x1F`).
- **Binary Prepared Statements:** Native `COM_STMT_PREPARE`/`COM_STMT_EXECUTE` encoding and decoding across all 14 column types, cached parameter type reuse (`new_params_bind_flag = 0`), prepare-time schema binding across `USE`, and **parameterized `LIMIT ? [OFFSET ?]`** in `SELECT`, `UPDATE`, and `DELETE`.
- **`character_set_results = 'binary'`:** Text-protocol `ColumnDefinition41` packets emit `CHARSET_BINARY` (`63`) for string and JSON columns when `SET character_set_results = 'binary'` is active.
- **Comment-Only & Empty `COM_QUERY` Handling:** Comment-only SQL statements (including skipped future-version `/*!99999 ... */` comments) return an empty `OK` packet (0 affected rows), whereas genuinely empty or whitespace-only queries return `1065 / 42000` (`Query was empty`).
- **Explicitly Rejected:** Wire compression (`CLIENT_COMPRESS`, `CLIENT_ZSTD_COMPRESSION_ALGORITHM`) is rejected at handshake; multi-statement `COM_QUERY` batches are rejected (`1064 / 42000`); unknown commands fail with `1235 / 42000`.

---

## 6. Verified Error Codes & SQLSTATEs

All error numbers and `SQLSTATE`s below are verified directly in `src/error.rs` (and `src/session.rs` for Note `1031`):

| Errno | SQLSTATE | Condition |
|---:|---|---|
| `1007` | `HY000` | `Can't create database; database exists` |
| `1008` | `HY000` | `Can't drop database; database doesn't exist` |
| `1030` | `HY000` | Storage engine / I/O / corruption / `WalHalted` / `DiskFull` error |
| `1031` | *(Note)* | `Table storage engine for '<table>' doesn't have this option` (`ALTER TABLE ... DISABLE/ENABLE KEYS` note in `SHOW WARNINGS` when `sql_notes = 1`) |
| `1040` | `08004` | `Too many connections` (`--max-connections` limit reached) |
| `1044` | `42000` | `Access denied for user to database` (e.g., writes targeting reserved `information_schema`) |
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
| `1064` | `42000` | SQL syntax error, reserved keyword misuse, or statement/nesting limit exceeded |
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
| `1222` | `21000` | `UNION` `SELECT` statements have a different number of columns |
| `1227` | `42000` | `Access denied; you need the SUPER privilege for this operation` (`SET GLOBAL long_query_time` without `SUPER`) |
| `1231` | `42000` | Variable cannot be set to the requested value (e.g., non-strict `sql_mode`, non-UTC `time_zone`) |
| `1232` | `42000` | `Incorrect argument type` / out-of-range value for a system variable (e.g., negative `long_query_time`) |
| `1235` | `42000` | Unsupported SQL feature, clause, or command |
| `1238` | `HY000` | `Variable is a read-only variable` (e.g., `SET slow_query_log_file = ...`) |
| `1241` | `21000` | Subquery operand column count mismatch |
| `1242` | `21000` | Scalar subquery returns more than 1 row |
| `1243` | `HY000` | Unknown prepared statement handler (`COM_STMT_EXECUTE` / `COM_STMT_RESET`) |
| `1248` | `42000` | Every derived table must have its own alias |
| `1264` | `22003` | Numeric value out of range (`TINYINT` / `INT` / `BIGINT` / `DECIMAL` / scalar overflow) |
| `1288` | `HY000` | Target table or view is not updatable |
| `1292` | `22007` | Incorrect `DATE` / `DATETIME` / `TIMESTAMP` or `CAST` value |
| `1305` | `42000` | `SAVEPOINT <name> does not exist` |
| `1317` | `70100` | `Query execution was interrupted` (`KILL QUERY` / `KILL CONNECTION` / `--max-execution-time-ms`) |
| `1347` | `HY000` | Wrong object type (e.g., view where `BASE TABLE` expected) |
| `1351` | `HY000` | View's `SELECT` contains a variable or parameter |
| `1353` | `HY000` | View, derived table, or CTE column-list count mismatch |
| `1356` | `HY000` | View references invalid table(s) or column(s) |
| `1364` | `HY000` | Required `NOT NULL` field has no default value |
| `1366` | `HY000` | Type mismatch / coercion error |
| `1396` | `HY000` | Account operation (`CREATE`/`ALTER`/`DROP USER`) failed |
| `1406` | `22001` | `Data too long for column` (`VARCHAR(N)` / `TEXT` / `VARBINARY(N)` / `BINARY(N)` overflow) |
| `1451` | `23000` | Cannot delete or update a parent row (`FOREIGN KEY` constraint) |
| `1452` | `23000` | Cannot add or update a child row (`FOREIGN KEY` constraint) |
| `1461` | `42000` | `max_prepared_stmt_count` exceeded (`256` per connection) |
| `1553` | `HY000` | Cannot drop index needed in a foreign key constraint |
| `1582` | `42000` | Incorrect parameter count in the call to native function |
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
| `3593` | `HY000` | Window function not allowed in this context |
| `3636` | `HY000` | Recursive query aborted after exceeding `@@cte_max_recursion_depth` |
| `3685` | `HY000` | Invalid regular expression pattern (`REGEXP`/`RLIKE`/`REGEXP_LIKE`) |
| `3730` | `HY000` | Cannot drop table referenced by a foreign key constraint |
| `3780` | `HY000` | Referencing and referenced foreign key columns have incompatible types |
| `3813` / `3814` | `HY000` | Disallowed expression or cross-column reference in `CHECK` constraint |
| `3819` | `HY000` | `CHECK` constraint violated |
| `3822` | `HY000` | Duplicate `CHECK` constraint name |
| `3940` | `HY000` | Named constraint does not exist |
| `3959` | `HY000` | Cannot drop or rename column referenced by a `CHECK` constraint |

---

## 7. Explicit Unsupported List

The following MySQL 8.4 features are **currently unsupported** and fail explicitly where encountered:

- **Data Types & Column Modifiers:** No `SMALLINT`, `MEDIUMINT`, `FLOAT` (as a column type), `TIME`, `YEAR`, `BIT`, `CHAR(N)` (as a column type), `ENUM`, `SET`, or `UNSIGNED` / `ZEROFILL` column modifiers. `DATETIME(fsp)` and `TIMESTAMP(fsp)` persist per-column `fsp` (`0..=6`) metadata across reopens, `SHOW CREATE TABLE`, `DESCRIBE`, `INFORMATION_SCHEMA.COLUMNS`, and `rustsql dump`, while runtime column storage preserves full microsecond values (explicit inserts are not rounded/truncated to `fsp`, though `DEFAULT CURRENT_TIMESTAMP(fsp)` truncates to `fsp`).
- **Collations & Character Sets:** Only `utf8mb4` is supported. `utf8mb4_0900_ai_ci` and `utf8mb4_unicode_ci` are accepted on session/table clauses for driver/ORM compatibility, but string comparison and index key ordering remain exact byte order (`utf8mb4_bin`) without locale-aware case or accent folding.
- **Concurrency, Isolation & Locking:** No InnoDB next-key or gap locking on index ranges; no `SERIALIZABLE` or `READ UNCOMMITTED` isolation levels; no cross-session table-level blocking locks (`LOCK TABLES` is session-level compatibility only).
- **SQL Surface (Remaining Gaps):** No `INTERSECT` or `EXCEPT` set operations; no quantified comparison subqueries (`= ANY`, `> ALL`, `= SOME`); no `FULL OUTER JOIN`, `NATURAL JOIN`, `JOIN ... USING (...)`, or `RIGHT JOIN LATERAL`; no `RANGE` window frames with numeric offset bounds (use `ROWS`); no updatable views; no `NOT ENFORCED` `CHECK` constraints; `SET GLOBAL` only for `long_query_time`; no general `SET GLOBAL` or `SET PERSIST`.
- **Non-Strict `sql_mode` & Direct `mysqldump` Export:** Disabling `STRICT_ALL_TABLES` (including `SET @@SQL_MODE=''` and `NO_AUTO_VALUE_ON_ZERO` without `STRICT_ALL_TABLES`) is intentionally rejected (`1231 / 42000`), which blocks direct export via Oracle `mysqldump`. Use `rustsql dump` and `rustsql import` for logical SQL backup and migration.
- **Programmability & Schema Objects:** No stored procedures, stored functions, triggers, scheduled events, materialized views, partitioned tables, or generated (`STORED`/`VIRTUAL`) columns.
- **Specialized Indexes:** No `FULLTEXT`, spatial (`SPATIAL` / GIS), hash, prefix-length (`col(N)`), or functional/expression indexes.
- **Replication & Distributed Systems:** No binary log (`binlog`), GTID replication, read replicas, point-in-time recovery (PITR), clustering, or distributed (`XA`) transactions.
- **Storage Engines & Upstream Files:** No MyISAM, MEMORY, or direct opening of upstream MySQL `datadir` / `.ibd` / `ibdata1` files. Migration from MySQL is **logical SQL only** (`rustsql dump` / `rustsql import`).
- **Protocol & Extensions:** No wire compression (`zlib` / `zstd`), no `LOAD DATA LOCAL INFILE`, no `CLIENT_MULTI_STATEMENTS`, no X Protocol (`mysqlx`), no loadable plugins or UDFs, and no MariaDB `/*M!...*/` executable comments.
- **Online Hot Backups:** No live streaming/hot backups; use offline/quiescent `rustsql backup` / `rustsql restore` / `rustsql verify` snapshots or `rustsql dump` / `rustsql import`.

---

## 8. Observability & Diagnostics

- **Loopback Metrics Server:** `--metrics-port <port>` starts a zero-dependency HTTP listener bound to `127.0.0.1` only (never exposed externally). Routes: `GET /metrics` (Prometheus text format `0.0.4`, alphabetically ordered families, base SI units, `+Inf` histogram buckets), `GET /healthz` (liveness), `GET /readyz` (readiness — `503` when the storage engine or WAL is fault-halted or the server is shutting down). Requests are capped at 8 KiB (`431`), concurrency at 8 connections (`503`), and read/write timeouts at 2s. Metrics acquisition never takes the catalog `L2` lock.
- **Metric Catalog:** `rustsql_up`, `rustsql_uptime_seconds`, connection counters (`rustsql_connections_{accepted,active,rejected,aborted,auth_failures}`), traffic (`rustsql_client_bytes_{received,sent}_total`), `rustsql_queries_total{kind}` / `rustsql_queries_slow_total` / `rustsql_query_errors_total`, `rustsql_query_duration_seconds` histograms per statement class, storage telemetry (`rustsql_pager_*`, `rustsql_wal_*`, `rustsql_mvcc_*`, `rustsql_locks_*`, `rustsql_recovery_*`), and `rustsql_build_info`.
- **Slow Query Log:** `--slow-query-log <path>` plus `--long-query-time-ms <n>` (default `1000`) writes JSON-lines slow records containing **only digests** — SQL text is normalized with every string/number/hex/binary literal replaced by `?`, so user PII and secrets never appear in the log. Rotation happens at 256 MiB with a single `.1` generation.
- **`SHOW [GLOBAL|SESSION|LOCAL] STATUS`:** MySQL-compatible rows (`Aborted_clients`, `Aborted_connects`, `Bytes_*`, `Com_*`, `Connections`, `Innodb_buffer_pool_*`, `Innodb_row_lock_*`, `Max_used_connections`, `Queries`, `Questions`, `Slow_queries`, `Threads_connected`, `Threads_running`, `Uptime`) plus `Rustsql_*` storage metrics; `LIKE` filter is case-insensitive; rows sorted alphabetically. Available to all authenticated users (aggregate counts only).
- **System Variables:** `long_query_time` (seconds, `0.0 ..= 31536000.0`, session-writable; `SET GLOBAL` requires `SUPER`), `slow_query_log` (`ON`/`OFF`, read-only at runtime — controlled by `--slow-query-log`), `slow_query_log_file` (read-only, masked to empty string for non-`SUPER` users).
- **`performance_schema` Virtual Database:** read-only, reserved (like `information_schema`); `CREATE DATABASE performance_schema`, `DROP DATABASE performance_schema`, and DDL/DML targeting `performance_schema.*` fail with `1044 / 42000`. Access is fail-closed: only `SUPER` users or unauthenticated local/embedded sessions may `USE performance_schema`, `SHOW TABLES FROM performance_schema`, `DESCRIBE`, or `SELECT` from it; all other authenticated users get `1044 / 42000` (zero cross-tenant query/lock disclosure). `SHOW DATABASES` lists `performance_schema` only for privileged sessions. Tables: `events_statements_summary_by_digest` (picosecond timers, normalized `DIGEST`/`DIGEST_TEXT` capped at 1024 bytes and 1024 entries with `<OVERFLOW>` folding), `data_locks` / `data_lock_waits` (bounded 1024-row snapshots, hex-encoded keys), `global_status` / `session_status` (identical keys/values to `SHOW STATUS`), and `rustsql_storage_metrics` (`SUBSYSTEM`/`METRIC_NAME`/`METRIC_VALUE`/`UNIT` rows for pager, WAL, MVCC, locks, and crash recovery).
