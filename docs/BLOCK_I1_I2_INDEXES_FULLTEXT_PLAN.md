# Block I1 & I2 Plan — Generated Columns, Prefix/Functional Indexes & `FULLTEXT` Search

## Scope

PR #22 implements Blocks **I1** (Stage 2A, commit `95099d4`) and **I2** (Stage 2B) on top of
Catalog Format **V11** without changing any core ABI, page-header, WAL, or `performance_schema`
invariants:

- `#![forbid(unsafe_code)]`, `edition = "2024"`
- `size_of::<Value>() == 32`, `align_of::<Value>() == 8`
- `WAL_HEADER_SIZE == 32`, `WAL_VERSION == 1`
- `CATALOG_FORMAT_VERSION == 11` (TLV `0x0001` generated columns/comments, TLV `0x0002` sparse
  non-plain index metadata including `IndexKind::Fulltext`)
- `performance_schema` table count stays `7`
- Zero changes to `Cargo.toml` / `Cargo.lock` and zero new B+ tree page types

## Stage 2A — Block I1 (Generated Columns, Prefix & Functional Indexes)

- **`VIRTUAL` and `STORED` generated columns** (`AS (<expr>) [VIRTUAL | STORED]`), plus column
  `COMMENT '...'`, persisted via Catalog V11 TLV `0x0001` with authentic V10 -> V11 upgrade support.
- **Validation**: rejects nondeterministic functions, subqueries, aggregates, windows, and `MATCH`
  (`3102`), `AUTO_INCREMENT` references (`3109`), forward/self/cyclic dependencies (`3107`),
  non-`DEFAULT` explicit writes (`3105`), and dropping referenced base columns (`3108`).
- **Prefix-length indexes** (`col(N)` on `CHAR`/`VARCHAR`/`TEXT`/`BINARY`/`VARBINARY`/`BLOB`,
  enforcing `1089` and `1071` key budget).
- **Functional / expression indexes** (`((expr))`, validating determinism `3758`, `AUTO_INCREMENT`
  `3759`, type inference `3757`, and column drop/rename dependency `3837`).

## Stage 2B — Block I2 (`FULLTEXT` Inverted Indexes & `MATCH ... AGAINST`)

### Grammar & AST (`src/ast.rs`, `src/parser.rs`)
- `FULLTEXT`, `MATCH`, and `NATURAL` remain reserved; `AGAINST`, `LANGUAGE`, `MODE`, `BOOLEAN`,
  and `EXPANSION` remain contextual (non-reserved).
- DDL: `CREATE FULLTEXT INDEX`, `CREATE TABLE ... FULLTEXT [INDEX | KEY] [name] (...)`,
  `ALTER TABLE ADD FULLTEXT [INDEX | KEY] [name] (...)`.
- Rejections: `UNIQUE FULLTEXT` / `FULLTEXT UNIQUE` / `CONSTRAINT ... FULLTEXT` (`1221`),
  functional key parts in `FULLTEXT` (`1221`), prefix lengths (`1089`), non-string columns (`1283`),
  and `VIRTUAL` generated columns (`3106`). `MATCH` is rejected in generated columns (`3102`),
  functional indexes (`3758`), and `CHECK` constraints (`3814`).
- Queries: `MATCH (c1, ...) AGAINST (<expr> [IN NATURAL LANGUAGE MODE [WITH QUERY EXPANSION] | IN BOOLEAN MODE | WITH QUERY EXPANSION])`.

### Inverted-Index Storage (`src/fulltext.rs`, `src/catalog.rs`, `src/storage/mod.rs`)
- Reuses existing `BTree` (persistent) and `InMemIndexTree::Fulltext(BTreeMap<Vec<u8>, Vec<u8>>)`
  (in-memory) with a collision-free 1-byte key tag namespace:
  - `[0x00]` -> corpus header (16 B LE): `[doc_count: u64][total_tokens: u64]`
  - `[0x01 || locator]` -> doc metadata (4 B LE): `[doc_len_tokens: u32]`
  - `[0x02 || escaped_folded_token || 0x00 || locator]` -> posting (4 B LE): `[term_freq: u32]`
- Escapes `0x00 -> [0x01, 0x01]` and `0x01 -> [0x01, 0x02]` so byte order and prefix scans are
  collision-free.
- Tokenization: Unicode `is_alphanumeric() || '_'`, `.to_lowercase()`, `MIN_TOKEN_LEN = 3`,
  `MAX_TOKEN_LEN = 84`, InnoDB English stopword list (35 distinct entries). Multi-column indexes
  aggregate term frequencies while preserving per-column word boundaries for exact phrase matching.
- Incremental maintenance across `INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `UPSERT`, `TRUNCATE`,
  `DROP INDEX`, `DROP TABLE`, `ALTER TABLE DROP COLUMN`, `ALTER TABLE` rewrites, and
  `CREATE FULLTEXT INDEX` on populated tables across all 4 backends.
- `PersistentStore::verify_integrity` validates B+ tree structure, page ownership, and internal
  `FULLTEXT` invariants (`header.doc_count == count(0x01) == primary_count`,
  `header.total_tokens == sum(0x01.doc_len) == sum(0x02.term_freq)`).
- `ANALYZE TABLE` skips `FULLTEXT` indexes cleanly.

### Query Evaluation, MVCC & `EXPLAIN` (`src/exec.rs`, `src/session.rs`, `src/admin.rs`)
- Order-insensitive exact column-set index matching (`1191` otherwise, including cross-table
  columns, subset columns, views, CTEs, and virtual tables).
- `f64` BM25 scoring (`k1 = 1.2`, `b = 0.75`, `idf = ln((N - df + 0.5)/(df + 0.5) + 1.0) > 0`).
- `WITH QUERY EXPANSION`: 2-pass expansion over the top 5 pass-1 documents (up to 16 terms weighted
  strictly below original terms).
- `IN BOOLEAN MODE`: `+word`, `-word`, `word`, `word*` (single B+ tree prefix scan),
  `"exact phrase"`, `+"exact phrase"`, `-"exact phrase"`; prohibited-only queries return 0 rows.
- Full MVCC snapshot & uncommitted write-buffer delta reconciliation (handling both `Clustered` and
  wide-PK `RowId` layouts) plus non-concurrent persistent `TxOverlay` visibility.
- `AccessMethod::Fulltext` drives top-level `WHERE MATCH(...) AGAINST(...)` predicates; `EXPLAIN`
  (`TRADITIONAL`, `TREE`, `JSON`, `ANALYZE`) emits `type = "fulltext"`, `key`, and `possible_keys`.
- `SHOW CREATE TABLE`, `SHOW INDEXES`, `INFORMATION_SCHEMA.STATISTICS` (`Index_type = 'FULLTEXT'`,
  `Collation = NULL`), and `rustsql dump` / `import` round-trip (`FULLTEXT` removed from
  `check_import_sql`'s unsupported-clause list).

## Verification

Tested in `tests/block_i1_i2_indexes_fulltext.rs` across `in_memory`, `persistent`,
`concurrent_in_memory`, and `concurrent_persistent` backends, plus `tests/stage8_admin_backup.rs`
and unit tests in `src/fulltext.rs`.
