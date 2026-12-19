# Block Q2: Cost-Based Optimizer, `ANALYZE TABLE` Statistics, Prepared-Statement Plan Cache & Bounded Spill-to-Disk Execution

## Overview

Block Q2 adds four tightly integrated query-engine subsystems while keeping `#![forbid(unsafe_code)]`, Rust edition 2024, zero new crate dependencies, and full Catalog V1–V8 backward compatibility:

1. **Statistics Engine & Catalog V9 (`src/stats.rs`, `src/storage/mod.rs`, `src/storage/tx.rs`, `src/catalog.rs`)**
2. **Cost-Based Optimizer & Multi-Table `INNER` Join Reordering (`src/exec.rs`, `src/explain.rs`)**
3. **Prepared-Statement Plan Cache (`src/ast.rs`, `src/session.rs`, `src/perf_schema.rs`, `src/observability.rs`)**
4. **Bounded Spill-to-Disk Execution (`src/spill.rs`, `src/exec.rs`, `src/session.rs`)**

---

## 1. Statistics Engine & Catalog V9

- **`src/stats.rs`:**
  - `ColumnStats`: `ndv`, `null_count`, `min_val`, `max_val`, top `<= 16` MCVs (`mcv`), and `<= 32` equi-height histogram boundaries (`histogram_bounds`).
  - `IndexStats`: `index_name` and per-prefix distinct tuple counts `prefix_ndv` (`1..=columns.len()`), including `PRIMARY`.
  - `TableStats`: `row_count` (exact), `sample_rows`, `analyzed_at_us`, per-column `columns`, and per-index `indexes`.
  - Variable-length values (`Text`, `Json`, `Bytes`, and `Enum`/`Set` labels) are truncated to `<= 64` UTF-8-boundary-safe bytes.
  - Deterministic stride sampling caps in-memory collection sample work at `50_000` rows while retaining the exact `row_count`.
  - Pure collation-aware selectivity estimators: `estimate_is_null_selectivity`, `estimate_eq_selectivity`, `estimate_in_list_selectivity`, and `estimate_range_selectivity` (clamped to `[1 / total_rows.max(1), 1.0]`).
  - Self-describing binary codec (`encode_stats_value` / `decode_stats_value`, `encode_table_stats_section` / `decode_table_stats_section`) covering all 19 `Value` variants (including `Enum`/`Set` labels) with strict count and remaining-byte bounds checks to reject corrupt payloads safely.
- **Catalog V9 (`src/storage/mod.rs`):**
  - `CATALOG_FORMAT_VERSION` bumped from `8` to `9` (`CATALOG_FORMAT_VERSION_V8 = 8` preserved).
  - `table_stats: BTreeMap<String, TableStats>` lives **parallel to** `entries` on `PersistentStore`, `CatalogInner::InMemory`, and `TxOverlay` — **never** inside `TableSchema` — keeping `TableSchema::eq` and V1–V3 `hash_logical_schema` digests byte-for-byte identical.
  - Encoded as a trailing section after `database_collations`; decoded only when `ver >= CATALOG_FORMAT_VERSION && pos < bytes.len()`, preserving 100% V1–V8 compatibility. Orphan keys not present in `entries` are pruned on decode.
  - Automatically invalidated on `DROP TABLE`, `TRUNCATE TABLE`, `ALTER TABLE`, `RENAME TABLE`, `CREATE/DROP INDEX`, `DROP DATABASE`, and `clear_all_tables_in_tx`.
- **`SharedCatalog` & `Catalog` Metadata:**
  - `SharedCatalog` adds `stats_version: Arc<AtomicU64>` (starts at `1`, `Acquire`/`Release`) and leaf `RwLock` `stats_cache: Arc<RwLock<HashMap<String, Arc<TableStats>>>>` (never acquires another lock while held).
  - Owned `Catalog` mirrors `schema_version` and `stats_version` counters for parity.
  - `INFORMATION_SCHEMA.TABLES.TABLE_ROWS`, `SHOW TABLE STATUS`, `INFORMATION_SCHEMA.STATISTICS.CARDINALITY`, and `SHOW INDEXES` serve `TableStats` directly when analyzed (avoiding B+ tree full-tree counts on persistent tables) and fall back cleanly when unanalyzed.
- **`ANALYZE [NO_WRITE_TO_BINLOG | LOCAL] TABLE t1 [, t2 ...]`:**
  - `ANALYZE` remains a non-reserved contextual keyword.
  - Requires `SELECT` + `INSERT` privileges on every target table; rejects reserved virtual databases (`information_schema`, `performance_schema`); implicitly commits any active transaction first; returns the 4-column MySQL result set `("Table", "Op", "Msg_type", "Msg_text")`.
  - On `SharedCatalog`, scans rows under `L0 read` (never holding `L0 write` during scan), computes `TableStats` lock-free, then briefly acquires `L0 write -> L1.5 -> L2` to re-verify `schema_version` and exact `TableSchema`, persist Catalog V9, commit WAL, update `stats_cache`, and bump `stats_version`.

---

## 2. Cost-Based Optimizer & Multi-Table `INNER` Join Reordering

- **Access-path costing (`plan_base_table` / `plan_base_table_at`):**
  - Constants: `CBO_MIN_TABLE_ROWS = 64`, `SEQ_ROW_COST = 1.0`, `RANDOM_LOOKUP_COST = 3.0`, `INDEX_SCAN_OVERHEAD = 2.0`, `COVERING_SCAN_ROW_COST = 0.7`.
  - When a table has `TableStats` with `row_count >= 64`, non-covering `SecondaryRef` / `SecondaryRange` plans compete on estimated cost against `FullScan` (`rows * SEQ_ROW_COST`), so low-cardinality non-covering indexes matching > ~35% of rows fall back to `FullScan`.
  - Competing secondary indexes are ranked by selectivity / estimated cost while preserving `PrimaryConst`, `UniqueIndexConst`, `CoveringIndexScan`, and `HashJoin` preferences.
- **Multi-table `INNER` / `CROSS` join reordering (`compute_inner_join_exec_order`):**
  - Reorders pure `INNER`/`CROSS` join components when at least one participating table has `TableStats`, using DP subset search for `<= 8` tables and greedy connected-component ordering for `> 8` tables.
  - Strict safety barriers disable reordering whenever any of the following hold: `LEFT`/`RIGHT` joins, `LATERAL`, `@user_var :=` assignments in `SELECT`/`ON`/`WHERE`/`GROUP BY`/`HAVING`/`ORDER BY`, `has_comma_then_right`, `ON` subqueries, correlated outer scope (`outer.is_some()`), non-user tables, or `force_full_scan = true`.
  - Lexical column offsets in `QueryScope` remain untouched; `build_reordered_join_plan` produces the shared per-step plan metadata consumed by `execute_reordered_inner_joins`, Traditional `EXPLAIN`, `FORMAT=TREE`, `FORMAT=JSON`, and `EXPLAIN ANALYZE`. `execute_reordered_inner_joins` runs in `plan.exec_order` over a compact permuted scope, pushes single-table and ready join predicates, records enforced `WHERE` conjunct indices so remaining (e.g., subquery) conjuncts still execute post-join, and scatters output rows back into canonical lexical column order.
  - `EXPLAIN` (Traditional, `FORMAT=TREE`, `FORMAT=JSON`, and `ANALYZE`) accurately renders the reordered driving table's access method (`const`/`ref`/`range`/`index`/`ALL`), `possible_keys`, `key`, enforced `WHERE` terms, per-step `HashJoin` vs nested-loop method, `TableStats`-derived row/cost estimates, and `actual` telemetry.

---

## 3. Prepared-Statement Plan Cache

- `Statement<'a>` and child AST nodes expose total `into_owned(self) -> ...<'static>` conversions (`Cow::Borrowed` -> `Cow::Owned`).
- Bounded per-`Session` `PreparedPlanCache` (capacity `256`, cleared on `COM_RESET_CONNECTION` / `Session::reset_connection()`), keyed by `(sql, prepare_db)`.
- Stores `Arc<Statement<'static>>` and lightweight `CachedSelectTemplate { param_shapes }` (avoiding any redundant second planning pass on cache misses; skips SQL lexing/parsing on cache hits while re-binding optimizer choices and runtime `classify_bound_const` checks against the live snapshot and current `params`).
- **Invalidation fingerprint & guards:**
  1. `schema_version`
  2. `stats_version`
  3. `effective_db` / `prepare_db`
  4. `sql_mode` (`no_backslash_escapes`, `no_auto_value_on_zero`, `strict_mode`)
  5. `collation_connection` & `database_collation`
  6. `force_full_scan`
  7. Spill buffer settings (`sort_buffer_size`, `tmp_table_size`, `max_heap_table_size`, `max_spill_bytes`)
  8. Never caches/serves while `active_tx` has staged DDL (or an in-memory tx overlay) or for virtual schema queries (`information_schema` / `performance_schema`).
  9. Always re-runs `check_stmt_privileges` on every execute (`REVOKE` after `PREPARE` fails immediately) and verifies parameter shape compatibility (`is_null`, value type tag, `string_wire_raw`, finite floats), falling back cleanly on `NULL` or non-finite floats.
- Accelerates both binary wire `COM_STMT_EXECUTE` and direct Rust `Session::execute_with_params*` calls.

---

## 4. Bounded Spill-to-Disk Execution

- **`src/spill.rs`:**
  - `SpillArena`: creates a lazy per-query private temp directory (`0o700` on Unix) under `std::env::temp_dir()` using PID + atomic counter + `getrandom` nonce; creates run/partition files exclusively (`create_new`, `0o600` on Unix).
  - Windows-safe RAII `Drop`: `SpillFile` and `SpillReader` drop/close the `File` handle before calling `fs::remove_file`; `SpillArena::drop` removes the temp directory on success, error, cancellation, or panic.
  - `SpillBudget`: hard per-query byte cap (default `256 MiB`, configurable via `SessionConfig::max_spill_bytes`) failing cleanly with `1038 / HY001` (`ErrorCategory::LimitExceeded`) when breached.
  - Self-describing CRC32-framed binary codec (`encode_spill_row` / `decode_spill_row`) covering all 19 `Value` variants (including `Enum { idx, label }` and `Set { bits, label }`) with strict `<= MAX_VALUE_BYTES` bounds.
  - Primitives wired into `src/exec.rs` (note: disk spilling offloads intermediate sort, `GROUP BY`, `DISTINCT`, and hash-join build working sets; inputs and outputs surrounding operators remain buffered in memory):
    - `ExternalPairSorter`: external k-way min-heap merge sort (max fan-in `64`) for `ORDER BY`, single-table `ORDER BY`, `UNION ORDER BY`, and ordered `DISTINCT`. Stores closed `SpillRunRef` handles between passes (opening `<= 64` readers at a time to avoid `EMFILE`) and drops completed input runs immediately on EOF; peak disk usage during a merge pass transiently includes both remaining input runs and the output run (bounded by `SpillBudget::max_bytes`).
    - `run_spilled_group_by`: spills sorted group runs when buffered bytes exceed `tmp_table_size.min(max_heap_table_size)` and merges groups in streaming fashion.
    - `run_spilled_distinct`: spills sorted distinct runs and deduplicates adjacent merged keys (with `ORDER BY` tiebreaker in `execute_select_inner` so representative rows match in-memory execution).
    - `run_grace_hash_join`: partitions build and probe streams into `16` closed hash-partitioned spill files (recursive re-partitioning up to depth `4` on skew, keeping peak open FDs strictly `<= 16`, checking on-disk partition budget before loading into RAM, and proceeding cleanly on single-hash skewed partitions whose on-disk size fits `max_spill_bytes`) for `INNER`/`CROSS`, `LEFT`, `LEFT ANTI`, and `RIGHT` joins while preserving unmatched/NULL rows accurately.
- **Session variables** (default / range):
  - `sort_buffer_size`: `262_144` (`32_768..=1_073_741_824`)
  - `tmp_table_size`: `16_777_216` (`1_024..=1_073_741_824`)
  - `max_heap_table_size`: `16_777_216` (`1_024..=1_073_741_824`)
- **Observability & `EXPLAIN ANALYZE`:**
  - Status variables (`SHOW [GLOBAL|SESSION] STATUS`, strictly alphabetical): `Created_tmp_disk_tables`, `Plan_cache_hits`, `Plan_cache_misses`, `Sort_merge_passes`.
  - Prometheus metrics (strictly alphabetical): `rustsql_plan_cache_hits_total`, `rustsql_plan_cache_misses_total`, `rustsql_spill_bytes_total`, `rustsql_spill_operations_total`.
  - `EXPLAIN ANALYZE` appends `[spilled <bytes> bytes in <runs> runs]` to the root node when `spilled_bytes > 0`.

---

## Limitations & Follow-Up Opportunities

- Prepared-statement plan cache re-uses the parsed owned AST (`Arc<Statement<'static>>`) and `CachedSelectTemplate { param_shapes }` while re-binding optimizer plans and runtime `classify_bound_const` checks on execution; caching pre-bound executable plans directly is a safe future fast-path.
- Disk spilling offloads intermediate sort, `GROUP BY`, `DISTINCT`, and hash-join build working sets to bounded CRC32-framed temp files; operator inputs/outputs remain buffered in memory, and multi-pass k-way merge transiently needs headroom for remaining input runs plus the merged output run within `max_spill_bytes`.
- `ANALYZE TABLE` checks `sc.schema_version() != schema_ver_before` during Phase 3 on `SharedCatalog`, so an unrelated concurrent DDL can ask the caller to retry cleanly (`Error: Table definition changed during ANALYZE; please retry`).
- Multi-table `INNER` join reordering currently uses `HashJoin` when chosen and nested-loop fallback otherwise inside `execute_reordered_inner_joins` (reordered secondary-index `eq_ref` probing can be added in a subsequent optimizer block).
