# Block S1 — Remaining Core SQL Completeness

Status: Implemented on `feat/block-s1-core-sql-completeness` (PR #19).

## Scope

Block S1 delivers the five remaining core MySQL 8.4 SQL language items while preserving `#![forbid(unsafe_code)]`, `edition = "2024"`, `std::mem::size_of::<Value>() == 32`, `align_of::<Value>() == 8`, `WAL_HEADER_SIZE == 32`, `WAL_VERSION == 1`, and zero new crates.

### 1. `INTERSECT` & `EXCEPT` (`ALL` / `DISTINCT`, Precedence, Nesting)
- **Lexer (`src/lexer.rs`)**: Added `"EXCEPT"` and `"INTERSECT"` to `RESERVED_KEYWORDS` (sorted order). `"ANY"`, `"SOME"`, `"CASCADED"`, `"LOCAL"`, and `"INTERVAL"` remain non-reserved contextual keywords.
- **AST (`src/ast.rs`)**: Replaced `UnionBranch` with `SetOpBranch { op: SetOpKind, all, body: QueryBody<'a>, span }` and generalized `SetOpQuery::first` to `Box<QueryBody<'a>>`, keeping `QueryBody::Union` / `Statement::Union` variant names.
- **Parser (`src/parser.rs`)**: Two-level precedence (`INTERSECT` binds tighter than `UNION` and `EXCEPT`), `ALL`/`DISTINCT` (default `DISTINCT`), arbitrary parenthesized nesting, outer and branch-level `ORDER BY`/`LIMIT`/`OFFSET`, and `lparen_starts_query()` in `parse_between_or_in`.
- **Execution (`src/exec.rs`, `src/session.rs`)**:
  - `exists_early_stop` only engages when all branches recursively are `SetOpKind::Union`.
  - `split_recursive_cte_union` rejects `INTERSECT`/`EXCEPT` and nested set-op trees inside recursive CTE definitions with MySQL error `3573`.
  - Column names come from leftmost leaf `SELECT`; column count mismatch raises `1222`; types/collations merge recursively across all branches.
  - Collation-aware `GroupKey` with SQL NULL equality (`NULL` matches `NULL`), multiset `min(left, right)` for `INTERSECT ALL`, `left.saturating_sub(right)` for `EXCEPT ALL`, cooperative cancellation every 256 rows, and `ExternalPairSorter` spill path above `tmp_table_size`.

### 2. Quantified Comparison Subqueries (`<op> ANY | SOME | ALL (subquery)`)
- **AST (`src/ast.rs`)**: Added `SubqueryQuantifier { Any, All }` and `ExprKind::QuantifiedSubquery`.
- **Parser (`src/parser.rs`)**: Supports `=`, `!=`/`<>`, `<`, `<=`, `>`, `>=` (rejects `<=>` with `1064`). Contextual `ANY`/`SOME` only parse as quantified subqueries when followed by `(`, preserving valid column references such as `WHERE x = any`.
- **Execution (`src/exec.rs`, `src/session.rs`)**:
  - Validates single-column subquery output (`1241`).
  - Resolves binary collation (`1267`) before empty-set or NULL short-circuiting.
  - Exact MySQL 8.4 three-valued truth table: empty set returns `FALSE` for `ANY`/`SOME` and `TRUE` for `ALL` even when `lhs IS NULL`; non-empty set with `lhs IS NULL` returns `NULL`; otherwise folds with short-circuiting and `has_null` handling.
  - Reuses `CachedInSet` for uncorrelated subqueries (`= ANY` / `<> ALL` delegate to `eval_in_set`) and threads `OuterCtx` for correlated subqueries.

### 3. `NATURAL [LEFT|RIGHT] JOIN`, `JOIN ... USING (...)`, and `RIGHT JOIN LATERAL`
- **AST & Parser (`src/ast.rs`, `src/parser.rs`)**: Added `natural` and `using_cols` on `JoinClause`; `NATURAL` rejects trailing `ON`/`USING` (`1064`); `USING` is mutually exclusive with `ON`, requires at least one column, and deduplicates preserving first-seen order.
- **Execution (`src/exec.rs`)**:
  - Tracks coalesced columns and MySQL 8.4 `SELECT *` layout order in `QueryScope` (coalesced columns first, then remaining left columns, then remaining right columns).
  - Enforces `1054` (missing), `1052` (ambiguous on either side), and `1267` (incompatible collations).
  - Unqualified references resolve to `COALESCE(...)` across the join chain; qualified refs (`t.col`, `t.*`) retain physical table columns; `freeze_view_definition_wildcards` emits explicit `COALESCE(...) AS col`.
  - Disables join reordering, optimized join access, and WHERE pushdown on `NATURAL`/`USING` joins.
  - `RIGHT JOIN LATERAL` (MySQL 8.4 §15.2.15.9): rejects references to the left operand of that `RIGHT JOIN` with `1064`, while allowing uncorrelated, outer-correlated, and earlier comma-separated table references with NULL padding for unmatched right rows.

### 4. `RANGE` Window Frames with Numeric & `INTERVAL` Bounds
- **AST & Parser (`src/ast.rs`, `src/parser.rs`)**: Replaced frame bound scalar offsets with `WindowFrameOffset { Expr, Interval }`; parses `INTERVAL` or `parse_additive()` (preventing `AND` consumption inside `BETWEEN ... AND ...`); rejects `ROWS` with `INTERVAL` (`3586`).
- **Errors (`src/error.rs`)**: Added `3587` (`ER_WINDOW_RANGE_FRAME_ORDER_TYPE`), `3588` (`ER_WINDOW_RANGE_FRAME_TEMPORAL_TYPE`), and `3589` (`ER_WINDOW_RANGE_FRAME_NUMERIC_TYPE`).
- **Execution (`src/exec.rs`, `src/session.rs`)**:
  - Validates constant-only frame offsets across all `ExprKind::Window` walkers (allowing `?` placeholders at runtime).
  - Implements `ASC`/`DESC` range matching, SQL NULL peer-group rules, exact `i128`/`DecimalVal`/`f64` arithmetic clamped to `-∞`/`+∞` on underflow/overflow, `DATE` + time-unit `INTERVAL` promotion to `DateTime` microseconds, and `TIME` + `INTERVAL` arithmetic.
  - Guards `SlidingWindowAgg` against non-monotonic range transitions and empty frames.

### 5. Updatable Single-Table Views & `WITH [LOCAL | CASCADED] CHECK OPTION` (Catalog V10)
- **AST, Parser & Catalog (`src/ast.rs`, `src/parser.rs`, `src/catalog.rs`)**: Added `ViewCheckOption { None, Local, Cascaded }` on `CreateViewStmt` and `ViewDef`; bare `WITH CHECK OPTION` defaults to `Cascaded`; `definition_sql` stores pure query SQL; `render_create_view_ddl()` appends the clause for `SHOW CREATE VIEW` and logical dump export.
- **Catalog V10 (`src/storage/mod.rs`)**: Added `CATALOG_FORMAT_VERSION_V9 = 9` guard before bumping `CATALOG_FORMAT_VERSION = 10` and appended a trailing section storing non-`None` view check options. V7/V8/V9 catalogs decode seamlessly with `ViewCheckOption::None`.
- **Errors (`src/error.rs`)**: Added `1348`, `1368`, `1369`, `1423`, and `1471`.
- **Execution (`src/exec.rs`, `src/session.rs`)**:
  - Updatability analyzer computes real `INFORMATION_SCHEMA.VIEWS.{CHECK_OPTION, IS_UPDATABLE}` and rejects non-updatable `WITH CHECK OPTION` DDL with `1368`.
  - Shared `resolve_updatable_view_chain` + AST rewriters intercept `INSERT` (including `IGNORE`, `REPLACE`, `ON DUPLICATE KEY UPDATE`), `UPDATE` (skipping the fused point-update fast path on `1288`), `DELETE`, and prepared statements across all three backends (`in_memory`, `persistent`, and `SharedCatalog` concurrent MVCC under schema read lock).
  - Authenticated writes require the corresponding privileges on the view and its resolved base table. Definer-based privilege delegation for writes requires persistent definer metadata.
  - Enforces `1348` (derived/expression column in `UPDATE`/`ON DUPLICATE KEY UPDATE`), `1471` (non-insertable view), `1423` (hidden `NOT NULL` base column without default), and `1369` (`CHECK OPTION` failure on `FALSE` or `NULL`, with `INSERT IGNORE` converting `1369` into a warning and skipping the row).
  - Chains nested view `WHERE` visibility predicates with `AND` and evaluates nested `LOCAL` vs `CASCADED` checks atomically across all backends.
