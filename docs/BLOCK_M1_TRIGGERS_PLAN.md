# Block M1 — Triggers (Catalog V12)

Implementation plan and design record for **PR #23 — Block M1 (Triggers)**, stacked cleanly on PR #22 (`feat/block-i1-i2-gen-cols-indexes-fulltext`).

## Scope

- **Syntax & Compound Splitting:**
  - `CREATE [DEFINER = {CURRENT_USER[()] | user_spec}] TRIGGER [IF NOT EXISTS] [db.]trig_name {BEFORE | AFTER} {INSERT | UPDATE | DELETE} ON [db.]tbl_name FOR EACH ROW [{FOLLOWS | PRECEDES} other_trig] <body>`
  - Single-statement bodies and compound `BEGIN ... END` blocks with `SET NEW.col = expr`, `SET @var = expr`, `IF ... THEN ... [ELSEIF ... THEN ...] [ELSE ...] END IF`, `SIGNAL SQLSTATE [VALUE] '45000' [SET MESSAGE_TEXT = expr [, MYSQL_ERRNO = expr]]`, and DML (`INSERT`, `REPLACE`, `UPDATE`, multi-table `UPDATE`, `DELETE`, multi-table `DELETE`).
  - `DROP TRIGGER [IF EXISTS] [db.]trig_name`
  - `SHOW TRIGGERS [{FROM | IN} db] [LIKE 'pattern' | WHERE expr]` (11 columns; `LIKE` matches table name per MySQL 8.4)
  - `SHOW CREATE TRIGGER [db.]trig_name` (6 columns)
  - `INFORMATION_SCHEMA.TRIGGERS` (22 MySQL 8.4 columns; `INFO_SCHEMA_TABLES.len() == 14`; `PERF_SCHEMA_TABLES.len() == 7`)
  - Contextual non-reserved keywords: `TRIGGERS`, `BEFORE`, `AFTER`, `EACH`, `ROW`, `NEW`, `OLD`, `SIGNAL`, `SQLSTATE`, `MESSAGE_TEXT`, `MYSQL_ERRNO`, `BEGIN`, `END`, `ELSEIF`, `DEFINER`, `FOLLOWS`, `PRECEDES`.
  - Compound statement splitter in `take_next_statement_inner` activates `BEGIN ... END` tracking only after `CREATE [DEFINER=...] TRIGGER ... FOR EACH ROW [FOLLOWS|PRECEDES other] BEGIN`, preserving normal semicolon splitting for transaction `BEGIN;` and handling nested `IF ... END IF`, scalar `IF(...)`, and `CASE ... END`.

- **Storage & Catalog V12:**
  - Bumps `CATALOG_FORMAT_VERSION` from `11` to `12`.
  - Encodes triggers in the existing V11/V12 extensible TLV trailer under tag **`0x0010` (`CATALOG_EXT_TRIGGERS`)**, omitted when empty so empty V12 catalogs keep the exact 4-byte `ext_section_count = 0u32` trailer.
  - Fail-closed TLV decoding rejects invalid timing/event tags, empty name/table/body, `action_order == 0`, duplicate CI `(db, name)`, unknown target tables, duplicate `action_order`, and duplicate storage keys.
  - Mirrors `views` across `CatalogInner::InMemory`, `PersistentStore`, `StagedTx`, `TxOverlay`, and `DecodedCatalog`, and caches grouped ordered `TableTriggers` in `CachedTableMeta` so trigger-free tables pay zero extra `L2` locks or batch-path overhead.

- **Privileges & Security:**
  - Adds **`Privilege::TRIGGER = Self(1 << 10)`** (leaving bits `11` and `12` reserved for PR #21).
  - Keeps `Privilege::ALL` = bits `0..=7` for V2 `0xFF` account backward compatibility while `GRANT ALL PRIVILEGES` grants `ALL | TRIGGER` and `format_grant_list` formats `ALL | TRIGGER` as `"ALL PRIVILEGES"`. `account_has_privilege` checks `effective_privs` strictly with no implicit `ALL_WITH_GRANT`/`SUPER` bypass so `REVOKE TRIGGER` is enforced; existing V2 `rustsql.auth` accounts (`0x1FF` without bit `10`) keep least-privilege defaults after upgrading and must run `GRANT TRIGGER ON *.*` (or `GRANT ALL PRIVILEGES ON *.*`) once.
  - Explicit `DEFINER != CURRENT_USER` requires `SUPER` (`1227`).
  - Nested trigger statements execute under the stored `DEFINER` account (`1449` if dropped) and fail closed via `check_stmt_privileges`.
  - `SHOW TRIGGERS`, `SHOW CREATE TRIGGER`, and `INFORMATION_SCHEMA.TRIGGERS` filter to tables where the caller holds `Privilege::TRIGGER`.

- **Row-by-Row DML Execution, Ordering & Atomicity:**
  - Trigger-free tables retain existing batch/fused fast paths untouched (`try_exec_autocommit_point_update_fused` bails out when `meta.triggers.has_update()`).
  - Exact MySQL 8.4 firing order across `InMemory`, `Persistent`, `ConcurrentInMemory`, and `ConcurrentPersistent`:
    1. `BEFORE` trigger (`NEW.ai_col = 0` when auto-generated; `NOT NULL` deferred until after `BEFORE INSERT`; `SET NEW.gen_col` rejected with `3105`).
    2. Generated columns (`VIRTUAL`/`STORED`) via `compute_generated_columns`.
    3. `NOT NULL`, `CHECK`, `WITH CHECK OPTION`, and `AUTO_INCREMENT` allocation (explicit non-zero value set in `BEFORE INSERT` is preserved).
    4. Row write and PK/Unique/Secondary/Prefix/Functional/`FULLTEXT` index maintenance.
    5. `AFTER` trigger (observes allocated `AUTO_INCREMENT` and computed generated columns).
  - `ON DUPLICATE KEY UPDATE`: `BI -> AI` on insert; `BI -> BU -> AU` on conflict.
  - `REPLACE`: `BI -> BD -> AD -> AI`.
  - `UPDATE` fires triggers even on unchanged matched rows.
  - `TRUNCATE TABLE` preserves triggers and does not fire `DELETE` triggers; FK cascades do not fire child triggers.
  - Self-table mutation guard (`1442`) tracks active tables across direct DML, updatable views, and multi-table DML; a chain of triggers ends only where the stack does (`1436`, `enter_trigger` in `src/parser.rs`).
  - `run_in_trigger_atomic_boundary` guarantees atomic multi-table rollback on `SIGNAL`/error across all 4 backends (including `InMemory` autocommit) and releases `SharedCatalog` `L2` before firing trigger bodies.

- **DDL Lifecycle & Logical Backup:**
  - `DROP TABLE` and `DROP DATABASE` cascade attached triggers.
  - `RENAME TABLE` and `ALTER TABLE RENAME TO` update `table_name` for same-DB renames and reject cross-DB moves of tables with triggers (`1435`).
  - `export_logical_sql` emits triggers after tables, rows, deferred FKs, and views, grouped by DB and ordered by `(table_name, timing, event, action_order)`.
  - `analyze_statement_tokens` permits `CREATE`/`DROP TRIGGER` while rejecting `ALTER TRIGGER`.

## Error Codes

- `1227` (`42000`): non-`SUPER` specifying `DEFINER != CURRENT_USER`
- `1290` (`HY000`): `read_only` / `super_read_only` blocking `CREATE`/`DROP TRIGGER`
- `1295` (`HY000`): `CREATE`/`DROP TRIGGER` unsupported in prepared statements
- `1347` (`HY000`): trigger on view
- `1359` (`HY000`): trigger already exists
- `1360` (`HY000`): trigger does not exist
- `1362` (`HY000`): updating `OLD` row or `NEW` row in `AFTER` trigger disallowed
- `1363` (`HY000`): no `OLD` row in `INSERT` or `NEW` row in `DELETE` trigger
- `1422` (`HY000`): explicit/implicit commit (DDL or tx-control) disallowed in trigger
- `1435` (`HY000`): trigger in wrong schema / cross-DB rename of triggered table
- `1442` (`HY000`): self-table mutation in trigger
- `1449` (`HY000`): definer account does not exist
- `1644` (`45000` / custom SQLSTATE): `SIGNAL` user-defined error (custom `MYSQL_ERRNO` supported)
- `3011` (`HY000`): referenced trigger in `FOLLOWS`/`PRECEDES` does not exist
- `3105` (`HY000`): writing to generated column in trigger

## Verification

Covered by `tests/block_m1_triggers.rs` across all 4 backends (`InMemory`, `Persistent`, `ConcurrentInMemory`, `ConcurrentPersistent`), plus updated catalog downgrade tests (`V12 -> V10/V9/V8/V7/V6/V5`) and `tests/stage8_admin_backup.rs`.
