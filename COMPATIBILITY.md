# MySQL 8.4 Compatibility Matrix

RustSQL targets a measured, well-defined subset of **MySQL Community Server 8.4.9 (InnoDB)** with strict mode enabled (`STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION`), UTC session timezone (`+00:00`), and `utf8mb4` / `utf8mb4_bin` collation.

- **Policy:** Unsupported syntax, system variables, and wire flags fail explicitly with MySQL-compatible error numbers and `SQLSTATE`s before producing side effects. RustSQL never silently accepts settings that alter semantics.
- **MariaDB:** MariaDB compatibility is **not inferred** from MySQL 8.4 results and is currently untested for RustSQL releases.

---

## 1. Verified Client Drivers

| Driver | Version Verified | Transport & Auth | Status | Notes |
|---|---|---|---|---|
| Oracle `mysql` CLI | `8.4.9` (Win64) | TCP loopback, `caching_sha2_password` | **Passing** | Text protocol (`COM_QUERY`), `SHOW TABLES`, `EXPLAIN`, `ALTER TABLE`, `FOREIGN KEY`; pass `--ssl-mode=DISABLED` when TLS is not configured. |
| Node.js `mysql2` / `mysql2/promise` | `3.27.0` (Node `v24.16.0`) | TCP loopback, `caching_sha2_password` | **Passing** | Text protocol (`conn.query`), native binary prepared statements (`conn.execute`, Stage 7), `conn.reset()` (`COM_RESET_CONNECTION`, Stage 7), connection pooling. |
| PHP `PDO_MYSQL` (`mysqlnd`) | PHP `8.2.12` | TCP loopback, `caching_sha2_password` | **Passing** *(Stage 7)* | Verified with `PDO::ATTR_EMULATE_PREPARES => false` (native `COM_STMT_PREPARE` / `COM_STMT_EXECUTE` + column metadata via `getColumnMeta`). |

---

## 2. Data Types & Engine Limits

| Type | Wire Type Code | Storage & Semantics | Status |
|---|---:|---|---|
| `INT` | `MYSQL_TYPE_LONG` (`3`) | Signed 32-bit integer (`-2,147,483,648` .. `2,147,483,647`). Overflow rejected in strict mode (`1264 / 22003`). | **Passing** |
| `BIGINT` | `MYSQL_TYPE_LONGLONG` (`8`) | Signed 64-bit integer (`i64::MIN` .. `i64::MAX`). Overflow rejected (`1264 / 22003`). | **Passing** |
| `DOUBLE` | `MYSQL_TYPE_DOUBLE` (`5`) | IEEE-754 64-bit float (`-0.0` normalized to `0.0`). | **Passing** |
| `VARCHAR(N)` | `MYSQL_TYPE_VAR_STRING` (`253`) | UTF-8 string up to `N` characters. Exceeding `N` rejected (`1406 / 22001`). Binary byte comparison (`utf8mb4_bin`). | **Passing** |
| `NULL` | — | 3-valued SQL logic (`TRUE` / `FALSE` / `UNKNOWN`). Sorts first in `ASC` and last in `DESC`. | **Passing** |

### Explicit Structural & Parser Bounds

- Default max SQL statement size: **`4,096` bytes** (`SessionConfig::max_sql_bytes`; rejected with `1064 / 42000`).
- Default max expression nesting depth: **`24`** (`SessionConfig::max_nesting`; rejected with `1064 / 42000`).
- Default max wire packet payload: **`1 MiB`** (`--max-packet-bytes` configurable; rejected with `1153 / 08S01`).
- Max B+ tree key length: **`1,536` bytes** (`MAX_KEY_BYTES`).
- Inline leaf value threshold: **`2,000` bytes** (`MAX_INLINE_VALUE_BYTES`); larger values spill into `PageType::Overflow` chains up to **`16 MiB`** (`MAX_VALUE_BYTES`).
- Default max dirty pages per transaction: **`1,024` pages (`8 MiB`)** (`1197 / HY000`).
- Default max in-memory MVCC undo retention: **`64 MiB`** (`1197 / HY000`).
- Default max row locks per transaction: **`100,000`** (`1206 / HY000`).

---

## 3. SQL Statements & Clauses

### DDL & Schema Introspection

| Feature | Status | Notes |
|---|---|---|
| `CREATE TABLE` (`PRIMARY KEY`, `NOT NULL`, `UNIQUE`, `DEFAULT`, inline `INDEX`/`KEY`, `FOREIGN KEY`) | **Passing** | Single-column PK (clustered for `<=8 B`, E05 RowID for `VARCHAR(>8)` or heap); composite secondary indexes and single-column `FOREIGN KEY` (`ON DELETE RESTRICT \| CASCADE`) supported. |
| `CREATE [UNIQUE] INDEX <name> ON <table> (<cols>)` | **Passing** | Atomic WAL-backed DDL; implicitly commits any active session transaction first. |
| `DROP INDEX <name> ON <table>` | **Passing** | Rejects missing index with `1091 / 42000`. |
| `ALTER TABLE` (`ADD COLUMN`, `DROP COLUMN`, `RENAME COLUMN`, `ADD [UNIQUE] INDEX`, `DROP INDEX`, `ADD FOREIGN KEY`, `DROP FOREIGN KEY`) | **Passing** *(Stage 8)* | Verified end-to-end with `rustsql migrate-preview` cost/lock classification; unsupported clauses fail explicitly before mutating catalog. |
| `FOREIGN KEY (<col>) REFERENCES <parent>(<col>) [ON DELETE RESTRICT \| CASCADE]` | **Passing** *(Stage 8)* | Enforces parent existence on child `INSERT`/`UPDATE` (`1452 / 23000`) and blocks or cascades deleting/updating referenced parent rows (`1451 / 23000`). |
| `SHOW TABLES` | **Passing** *(Stage 7)* | Returns table names in active database. |
| `SHOW CREATE TABLE <table>` | **Passing** | Returns canonical table DDL. |
| `SHOW WARNINGS` | **Passing** | Returns structured session diagnostic entries. |

### DML & Queries

| Feature | Status | Notes |
|---|---|---|
| `INSERT INTO <table> [(cols)] VALUES (...), (...)` | **Passing** | Multi-row inserts are statement-atomic (a `1062`/`1264`/`1406` failure on row `k` rolls back rows `1..k-1` inside the statement). |
| `UPDATE <table> SET col = expr, ... [WHERE ...]` | **Passing** | Respects `CLIENT_FOUND_ROWS` (matched rows for `mysql2`, changed rows for `mysql` CLI). |
| `DELETE FROM <table> [WHERE ...]` | **Passing** | Maintains primary, PK-map, and all secondary indexes atomically. |
| `SELECT [DISTINCT]` (`*`, `alias.*`, expressions, `AS` aliases) | **Passing** | Column metadata is preserved even on empty result sets. |
| `INNER JOIN` / `LEFT JOIN ... ON <expr>` | **Passing** | Index-assisted probes when join keys match primary or secondary indexes. |
| Predicates (`=`, `!=`/`<>`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`, `IS [NOT] NULL`, `[NOT] BETWEEN`, `[NOT] IN (...)`) | **Passing** | Arithmetic `+`, `-`, `*`, unary `+`/`-` supported. |
| `GROUP BY`, `HAVING`, aggregates (`COUNT(*)`, `COUNT(expr)`, `SUM`, `MIN`, `MAX`, `AVG`) | **Passing** | Verified on empty groups, duplicate keys, and `NULL` values. |
| `ORDER BY <expr> [ASC\|DESC]`, `LIMIT [offset,] count` / `LIMIT count OFFSET offset` | **Passing** | Index-ordered scan pushdown where available; filesort fallback otherwise. |
| `EXPLAIN <SELECT>` | **Passing** | Standard 10-column MySQL `EXPLAIN` output (`const`, `ref`, `range`, `index`, `ALL`, `Using index`, `Using where`, `Using temporary`, `Using filesort`). |

### Sessions, System Variables & Access Control

| Feature | Status | Notes |
|---|---|---|
| `USE <db>` / `COM_INIT_DB` | **Passing** | Unknown database fails with `1049 / 42000`. |
| `SET SESSION sql_mode` | **Passing** | Accepts strict modes (`STRICT_ALL_TABLES`, `NO_ENGINE_SUBSTITUTION`, `NO_BACKSLASH_ESCAPES`); rejects non-strict modes explicitly (`1231 / 42000`). |
| `SET SESSION time_zone = '+00:00'` | **Passing** | UTC (`+00:00` / `UTC`) only; non-UTC offsets rejected (`1231 / 42000`). |
| `SET NAMES utf8mb4 [COLLATE utf8mb4_bin \| utf8mb4_0900_ai_ci]` | **Passing** | Non-`utf8mb4` charsets rejected explicitly. |
| `SET SESSION TRANSACTION ISOLATION LEVEL` | **Passing** | Supports `REPEATABLE READ` (default) and `READ COMMITTED`; rejects `SERIALIZABLE` and `READ UNCOMMITTED`. |
| `SET SESSION autocommit = 0 \| 1` (`ON`/`OFF`/`TRUE`/`FALSE`) | **Passing** | Switching `0 -> 1` while in a transaction implicitly commits first. |
| `SET SESSION innodb_lock_wait_timeout = <N>` | **Passing** | Bounded row-lock wait timeout (seconds). |
| `SELECT @@<sysvar>` | **Passing** | Supports `version` (`8.4.9-rustsql`), `version_comment`, `port`, `sql_mode`, `time_zone`, `character_set_connection`, `character_set_client`, `character_set_results`, `collation_connection`, `transaction_isolation`, `innodb_lock_wait_timeout`, `autocommit`, `default_storage_engine` (`RustSQL`). Unknown sysvars return `1193 / HY000`. |
| `CREATE USER`, `ALTER USER`, `DROP USER`, `GRANT`, `REVOKE`, `SHOW GRANTS` | **Passing** *(Stage 7)* | Persisted atomically in `rustsql.auth` (stage-2 hash only, zero plaintext); enforces per-command privileges (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `INDEX`, `GRANT OPTION`); denied operations return `1142 / 42000`. |
| `KILL QUERY <conn_id>` & `--max-execution-time-ms` | **Passing** *(Stage 7)* | Cooperative query cancellation returning `1317 / 70100` (`Query execution was interrupted`). |

---

## 4. Transactions & Isolation Semantics (vs. MySQL InnoDB)

| Behavior | RustSQL | Difference vs. MySQL 8.4 InnoDB |
|---|---|---|
| `BEGIN [WORK]` / `START TRANSACTION` / `COMMIT` / `ROLLBACK` | **Passing** | Matches InnoDB: nested `BEGIN`, DDL, and `autocommit 0 -> 1` perform an implicit durable commit first; abrupt client disconnect rolls back cleanly. |
| Statement atomicity | **Passing** | Failed statements inside an open transaction roll back only the failed statement, leaving earlier statements in the transaction intact. |
| Snapshot isolation (`REPEATABLE READ`, `READ COMMITTED`) | **Passing** | Lock-free MVCC `ReadView` via in-memory undo chains; zero dirty reads, zero non-repeatable reads, zero snapshot phantoms under `REPEATABLE READ`. |
| Row-level write locking & deadlock detection | **Passing** | Exclusive locks on `(table_id, primary_key)` and unique secondary keys; immediate Wait-For Graph detects cycles and aborts the youngest transaction (`max(tx_id)`) with `1213 / 40001`. |
| **Next-key / gap locking** | **Different (Unsupported)** | RustSQL does **not** take InnoDB next-key or gap locks on index ranges. Concurrent inserts into a scanned range will not block on a gap lock; snapshot consistency is maintained via MVCC `ReadView` instead. |
| **Default lock wait timeout** | **Different** | Default `innodb_lock_wait_timeout` is **`5 s`** (`5,000 ms`) in RustSQL vs. `50 s` in InnoDB (adjustable per session with `SET SESSION innodb_lock_wait_timeout = N`). |

---

## 5. Wire Protocol, Authentication & Capabilities

- **Protocol:** MySQL 4.1+ classic (`HandshakeV10`), `SERVER_VERSION = "8.4.9-rustsql"`, loopback `127.0.0.1` listener, `SERVER_STATUS_IN_TRANS` (`0x0001`) and `SERVER_STATUS_AUTOCOMMIT` (`0x0002`) flags.
- **Authentication:** `caching_sha2_password` (SHA-256 scramble verification using constant-time comparison via `subtle`); plaintext passwords are never stored in memory or logged.
- **Negotiated Capabilities:** `CLIENT_LONG_PASSWORD`, `CLIENT_FOUND_ROWS`, `CLIENT_LONG_FLAG`, `CLIENT_CONNECT_WITH_DB`, `CLIENT_PROTOCOL_41`, `CLIENT_TRANSACTIONS`, `CLIENT_SECURE_CONNECTION`, `CLIENT_PLUGIN_AUTH`, `CLIENT_CONNECT_ATTRS`, `CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA`, `CLIENT_DEPRECATE_EOF`, and `CLIENT_SSL` (TLS 1.2/1.3 via `rustls` when TLS cert/key are configured in Stage 7).
- **Commands:** `COM_QUIT` (`0x01`), `COM_INIT_DB` (`0x02`), `COM_QUERY` (`0x03`), `COM_PING` (`0x0E`), plus Stage 7 `COM_STMT_PREPARE` (`0x16`), `COM_STMT_EXECUTE` (`0x17`), `COM_STMT_CLOSE` (`0x19`), `COM_STMT_RESET` (`0x1A`), and `COM_RESET_CONNECTION` (`0x1F`).
- **Explicitly Rejected:** Wire compression (`CLIENT_COMPRESS`, `CLIENT_ZSTD_COMPRESSION_ALGORITHM`) is rejected at handshake; multi-statement `COM_QUERY` batches are rejected (`1064 / 42000`).

---

## 6. Verified Error Codes & SQLSTATEs

| Errno | SQLSTATE | Condition |
|---:|---|---|
| `1030` | `HY000` | Storage engine / I/O / corruption / `WalHalted` / `DiskFull` error |
| `1040` | `08004` | `Too many connections` (`--max-connections` limit reached) |
| `1045` | `28000` | Authentication failed (`Access denied`) |
| `1048` | `23000` | `NOT NULL` column violation |
| `1049` | `42000` | `Unknown database` |
| `1050` | `42S01` | `Table already exists` |
| `1052` | `23000` | Ambiguous column reference in join/query |
| `1054` | `42S22` | `Unknown column` (detected at prepare or bind time) |
| `1060` | `42S21` | `Duplicate column name` |
| `1061` | `42000` | `Duplicate key name` |
| `1062` | `23000` | `Duplicate entry` for primary or unique key |
| `1064` | `42000` | SQL syntax error, reserved keyword misuse, or statement/nesting limit exceeded |
| `1066` | `42000` | `Not unique table/alias` |
| `1068` | `42000` | `Multiple primary key defined` |
| `1091` | `42000` | `Can't DROP` non-existent index/column |
| `1110` | `42000` | Column specified twice in `INSERT` |
| `1136` | `21S01` | `Column count doesn't match value count` |
| `1142` | `42000` | Command/privilege denied to user for table *(Stage 7 grants)* |
| `1146` | `42S02` | `Table doesn't exist` |
| `1153` | `08S01` | Packet larger than `max_allowed_packet` |
| `1193` | `HY000` | `Unknown system variable` |
| `1197` | `HY000` | Transaction dirty-page limit or MVCC undo memory budget exceeded |
| `1205` | `HY000` | `Lock wait timeout exceeded` |
| `1206` | `HY000` | `The total number of locks exceeds the lock table size` |
| `1210` | `HY000` | Unbound parameter placeholder `?` in text query |
| `1213` | `40001` | `Deadlock found when trying to get lock; try restarting transaction` |
| `1231` | `42000` | Variable cannot be set to the requested value |
| `1235` | `42000` | Unsupported SQL feature or clause |
| `1264` | `22003` | Numeric value out of range (`INT` / `BIGINT` / scalar overflow) |
| `1317` | `70100` | `Query execution was interrupted` (`KILL QUERY` or `--max-execution-time-ms`) |
| `1364` | `HY000` | Required `NOT NULL` field has no default value |
| `1366` | `HY000` | Type mismatch / coercion error |
| `1406` | `22001` | `Data too long for column` (`VARCHAR(N)` overflow) |
| `1451` | `23000` | Cannot delete or update a parent row (`FOREIGN KEY` constraint, *Stage 8*) |
| `1452` | `23000` | Cannot add or update a child row (`FOREIGN KEY` constraint, *Stage 8*) |

---

## 7. Explicit Unsupported List (`0.1` / Release Candidate)

The following MySQL 8.4 features are **intentionally out of scope** for `0.1`:

- **Concurrency & Locking:** No InnoDB next-key/gap locking, no `SELECT ... FOR UPDATE` / `FOR SHARE` gap semantics, no `SERIALIZABLE` or `READ UNCOMMITTED` isolation levels, no `SAVEPOINT` SQL syntax.
- **Replication & Distributed Systems:** No binary log (`binlog`), GTID replication, read replicas, point-in-time recovery (PITR), clustering, or distributed (`XA`) transactions.
- **Programmability & Schema Objects:** No stored procedures, stored functions, triggers, scheduled events, views, materialized views, partitioned tables, or generated columns.
- **SQL Surface:** No subqueries, CTEs (`WITH`), window functions (`OVER`), `UNION` / `INTERSECT` / `EXCEPT`, `FULL OUTER JOIN`, `INSERT ... ON DUPLICATE KEY UPDATE`, `REPLACE`, `TRUNCATE`, or `CREATE DATABASE` multi-database catalogs inside one server instance.
- **Data Types & Features:** No `DECIMAL`/`NUMERIC`, `DATE`/`DATETIME`/`TIMESTAMP`/`TIME`, `JSON`, `BLOB`/`VARBINARY`/`BINARY`, `ENUM`/`SET`, `UNSIGNED` integers, `AUTO_INCREMENT`, or locale-aware collations (`utf8mb4_0900_ai_ci` collation folding is not applied to byte-ordered index keys).
- **Specialized Indexes:** No `FULLTEXT`, spatial (`SPATIAL` / GIS), hash, or functional indexes.
- **Storage Engines & Upstream Files:** No MyISAM, MEMORY, or direct opening of upstream MySQL `datadir` / `.ibd` / `ibdata1` files. Migration from MySQL is **logical SQL only** (`dump` / `import`).
- **Protocol & Extensions:** No wire compression (`zlib` / `zstd`), no `LOAD DATA LOCAL INFILE`, no `CLIENT_MULTI_STATEMENTS`, no X Protocol (`mysqlx`), and no loadable plugins or UDFs.
- **Online Hot Backups:** No live streaming/hot backups; use offline/quiescent `rustsql backup` snapshots only.
