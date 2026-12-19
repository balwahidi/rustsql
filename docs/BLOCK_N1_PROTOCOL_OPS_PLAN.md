# Block N1: Protocol & Operations Parity Plan

Scope: `CLIENT_MULTI_STATEMENTS`, `LOAD DATA [LOCAL] INFILE`, `SET GLOBAL` / `SET PERSIST` / `SET PERSIST_ONLY` / `RESET PERSIST` (`rustsql.auto.cnf`), and post-merge `BACKUP DATABASE` `Value::UInt(u64)` metadata polish.

## 1. `CLIENT_MULTI_STATEMENTS` & Incremental Scanner
- Advertise `CLIENT_LOCAL_FILES | CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS` in `SERVER_CAPABILITIES` (omit `CLIENT_PS_MULTI_RESULTS`).
- Export `SERVER_MORE_RESULTS_EXISTS = 0x0008` in `protocol.rs` and `lib.rs`.
- Add zero-allocation `lexer::take_next_statement(remaining, no_backslash_escapes)` shared with `split_statements`:
  - Re-evaluated per statement so mid-batch `SET sql_mode = '...NO_BACKSLASH_ESCAPES...'` immediately updates subsequent statement boundaries.
  - Emits `Some(("", rest))` on bare empty `;` between statements (`1065 Query was empty`), ignores single trailing `;`, preserves standalone `""` (`1065`) and `"/* comment */"` (`OK`).
- Enforce `CLIENT_MULTI_STATEMENTS` negotiation strictly in `COM_QUERY` (unnegotiated clients bypass splitting and hit `1064 / 42000` SQLi defense).
- Cap multi-statement batches at `MAX_MULTI_STATEMENTS_PER_QUERY = 1024`, maintain continuous wrapping `next_seq`, set `SERVER_MORE_RESULTS_EXISTS` only on final row-end `EOF`/`OK` terminators (never on column-definition `EOF`), stop on first `ERR`, check `cancel_guard` between statements (`1317 / 70100`), flush when `out_buf > 256 KiB`, and emit per-statement observability events.

## 2. `LOAD DATA [LOCAL] INFILE`
- Parse `LOAD DATA [LOW_PRIORITY | CONCURRENT] [LOCAL] INFILE '<file>' [REPLACE | IGNORE] INTO TABLE [db.]tbl [CHARACTER SET <cs>] [{FIELDS|COLUMNS} ...] [LINES ...] [IGNORE <n> {LINES|ROWS}] [(col_or_var, ...)] [SET col = {expr|DEFAULT}, ...]`.
- Validate options (`utf8mb4`/`binary`, single-char `ENCLOSED BY`/`ESCAPED BY` else `1083 / 42000`, non-empty NUL-free path).
- Reject `Statement::LoadData` in prepared statements (`1295 / HY000`); classify `LOAD` as `StatementKind::Insert` and `RESET` as `StatementKind::Admin`; mark non-readonly in CLI.
- `src/load_data.rs`: pure-Rust CSV/TSV parser supporting delimiters, `[OPTIONALLY] ENCLOSED BY`, doubled enclosures, `ESCAPED BY` (`\0`, `\b`, `\n`, `\r`, `\t`, `\Z`, `\\`, unenclosed `\N` -> `NULL`), `LINES STARTING BY`, `IGNORE n LINES|ROWS`, UTF-8 validation, `max_load_data_bytes` (64 MiB), `MAX_LOAD_DATA_RECORD_BYTES` (4 MiB), and cooperative cancellation.
- Server-side `LOAD DATA INFILE`: require strict global `SUPER` first (`1227 / 42000`, zero path oracle), then `--secure-file-priv` (`1290 / HY000` when unset), then `INSERT`/`DELETE` privileges, then strict containment reusing `admin.rs` path validation helpers (non-symlink existing dir, no overlap with `data_dir`/`wal_archive_dir`/`backup_base_dir`, reject `..`/symlinks/reparse points/Windows device names/ADS/drive-relative paths, Unix `O_NOFOLLOW | O_NONBLOCK`, regular-file & size check before reading).
- Wire `LOAD DATA LOCAL INFILE`: validate everything before sending `[0xFB][filename]`; stream until 0-byte packet with timeout/kill/overflow protection (terminal `ERR` + connection close on mid-stream overflow; normal `ERR` keeping connection alive on post-EOF parse/constraint error). Embedded/CLI fail closed (`3948 / 42000`).
- Execute parsed rows via existing `PreparedInsertInput::Materialized` paths (`exec_insert_in_memory`, `exec_insert_persistent`, `exec_insert_concurrent`) with `@user_var` bindings + `SET col = expr`, restoring `user_vars` on error, returning `Records: N  Deleted: M  Skipped: S  Warnings: W`.

## 3. `SET GLOBAL` / `SET PERSIST` / `SET PERSIST_ONLY` / `RESET PERSIST`
- `src/runtime_config.rs`: lock-free `RuntimeConfig` atomics for `long_query_time`, `max_connections`, `max_execution_time`, `innodb_lock_wait_timeout`, `cte_max_recursion_depth`, `local_infile`, and `max_allowed_packet`, plus immutable `secure_file_priv`.
- Leaf `Mutex<PersistedStore>` managing `<data_dir>/rustsql.auto.cnf`: CRC32-checksummed JSON envelope (`format_version: 1`, `crc32`, `variables`), symlink/reparse rejection, atomic `0o600` writes via `write_file_atomic_replace`, fail-closed on tamper/corruption/wrong version/unknown/read-only/out-of-range vars, excluded from backups/restores.
- Startup precedence: `defaults -> ServerConfig/CLI -> rustsql.auto.cnf`. Security flags (`--secure-file-priv`, `--backup-dir`, `--tls-*`, `--slow-query-log`, `--port`) are strictly non-persistable (`1238 / HY000` even on `PERSIST_ONLY`).
- In-memory servers fail closed on `PERSIST`/`PERSIST_ONLY`/`RESET PERSIST`.
- Add `performance_schema.persisted_variables` (`VARIABLE_NAME`, `VARIABLE_VALUE`, SUPER-only).
- Add `--local-infile` and `--secure-file-priv <DIR>` CLI flags to `rustsql serve`.

## 4. Post-Merge `BACKUP DATABASE` `Value::UInt(u64)` Polish
- Update `exec_backup_database` and `backup_database_columns()` to emit `ColumnType::BigIntUnsigned` (`FIELD_FLAG_UNSIGNED`) and exact `Value::UInt(u64)` for `backup_lsn`, `wal_generation`, `total_rows`, `replayed_txs`, and `duration_ms` (`backup_ts_us` stays signed `BigInt`).
- Add combined online hot backup + PITR restore integration test covering Catalog V8 tables with non-binary collations and MySQL 8.4 types.
