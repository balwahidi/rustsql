# Block C — Real Collations & Remaining MySQL 8.4 Types

## Goals
1. Implement pure-Rust Unicode collations (`src/collation.rs`) with zero external crates and wire them end-to-end through DDL, persistence (Catalog V8), indexes, joins, aggregates, sorting, predicates, string functions, foreign keys, introspection, and MySQL wire protocol.
2. Implement the remaining MySQL 8.4 column types and modifiers while preserving `std::mem::size_of::<Value>() == 32`, `std::mem::align_of::<Value>() == 8`, `#![forbid(unsafe_code)]`, `WAL_HEADER_SIZE == 32`, and `WAL_VERSION == 1`.
3. Maintain 100% backward compatibility with V1–V7 on-disk catalogs (`utf8mb4_bin`, wire ID `46`, remains the default collation when unspecified, using `NO PAD` semantics to preserve existing B+ tree keys and digest stability).

## Supported Collations
| Name | Wire ID | Charset | Case / Accent | Pad | Notes |
|---|---:|---|---|---|---|
| `utf8mb4_bin` | `46` | `utf8mb4` | Binary (UTF-8 bytes) | `NO PAD` | Default when unspecified (V1–V7 compat) |
| `utf8mb4_0900_ai_ci` | `255` | `utf8mb4` | CI + AI | `NO PAD` | `ß -> ss`, `æ -> ae`, `œ -> oe`, combining marks stripped |
| `utf8mb4_unicode_ci` | `224` | `utf8mb4` | CI + AI | `PAD SPACE` | `ß -> ss`, trailing ASCII spaces stripped |
| `utf8mb4_general_ci` | `45` | `utf8mb4` | CI + AI | `PAD SPACE` | `ß -> s`, trailing ASCII spaces stripped |
| `utf8mb4_0900_as_cs` | `278` | `utf8mb4` | AS + CS (multi-level) | `NO PAD` | Primary base weight, secondary accent, tertiary case |
| `utf8mb4_0900_bin` | `309` | `utf8mb4` | Codepoint / UTF-8 | `NO PAD` | Strict binary UTF-8 ordering |
| `binary` | `63` | `binary` | Raw bytes | `NO PAD` | Byte-wise ordering, wins coercibility `>= Implicit` |

### Core Invariant
For every collation `c` and all strings `a`, `b`:
`c.cmp_str(a, b) == c.sort_key(a).cmp(&c.sort_key(b))`.

### Coercibility & Mixing
- Levels: `Explicit(0) < None(1) < Implicit(2) < SysConst(3) < Coercible(4) < Numeric(5) < Ignorable(6)`.
- Conflicting explicit or conflicting implicit `utf8mb4_*` collations raise **`1267 / HY000` (Illegal mix of collations)**.
- `binary` overrides `utf8mb4_*` at coercibility `>= Implicit`.

## Catalog Format V8
- Keeps `CATALOG_FORMAT_VERSION_V7 = 7` decoding untouched; bumps `CATALOG_FORMAT_VERSION = 8`.
- Persists per-column `collation`, `zerofill`, `display_width`, `enum_values`; per-table `default_collation`; and per-database `database_collations` (omitting default `utf8mb4_bin` entries).
- Legacy V1–V7 catalogs load with `utf8mb4_bin`, signed, `zerofill = false`, `display_width = None`, empty `enum_values`, and unchanged logical schema/row digests.

## New Column Types & `Value` Variants (`size_of::<Value>() == 32`)
- `ColumnType`: `TinyIntUnsigned`, `SmallInt`, `SmallIntUnsigned`, `MediumInt`, `MediumIntUnsigned`, `IntUnsigned`, `BigIntUnsigned`, `Float`, `Char(u32)`, `Time`, `Year`, `Bit(u8)`, `Enum`, `Set`.
- `Value`: `SmallInt(i16)`, `UInt(u64)`, `Float32(f32)`, `Time(i64)`, `Year(u16)`, `Bit { value: u64, width: u8 }`, `Enum { idx: u16, label: Box<str> }`, `Set { bits: u64, label: Box<str> }`.
- Storage row tags `11..=18`; `Enum`/`Set` labels are reconstructed from `ColumnDef::enum_values` on decode.
- Tables with non-binary text/char primary keys force `TableLayoutMode::RowId` so primary rows retain original casing/accents while PK maps index normalized sort keys.
- Covering scans are disabled when `needed_cols` includes a non-binary text/char column, and index predicate pushdown / `ORDER BY` elision are skipped when effective expression collation differs from the indexed column's collation.

## Wire Protocol
- Real collation IDs (`45`, `46`, `63`, `224`, `255`, `278`, `309`) in `ColumnDefinition41`.
- Accurate flags: `UNSIGNED (0x0020)`, `ZEROFILL (0x0040)`, `ENUM (0x0100)`, `AUTO_INCREMENT (0x0200)`, `SET (0x0800)`; `BINARY` omitted for CI/AS_CS collations.
- `BigInt` wire `column_length` corrected to `20`.
- Binary prepared protocol (`COM_STMT_PREPARE`/`COM_STMT_EXECUTE`) adds `MYSQL_TYPE_TIME (0x0B)` (0/8/12-byte packets), unsigned `LONGLONG` (`> i64::MAX -> Value::UInt`), `SHORT`, `INT24`, `FLOAT` (4-byte LE), `YEAR`, `BIT`, `CHAR`, `ENUM`, and `SET`.

## Verification Plan
Comprehensive tests in `tests/block_c_collations_types.rs`:
1. Collation sort-key/cmp property tests across all 7 collations.
2. End-to-end SQL (in-memory, persistent reopen, backup/restore, logical dump/import) for collation inheritance, indexes, joins (`HashJoin`), aggregates, sorting, predicates, string functions, FKs, `ALTER TABLE CONVERT TO CHARACTER SET` (incl. duplicate-key rollback), explicit `COLLATE`, `BINARY`, and `1267 / HY000`.
3. All new types and modifiers (`SMALLINT`, `MEDIUMINT`, all 5 `UNSIGNED` ints incl. `u64::MAX`, `ZEROFILL`, `FLOAT` / `FLOAT(24)` vs `FLOAT(53)`, `CHAR(N)`, `TIME(0..6)` + temporal functions, `YEAR`, `BIT(1..64)`, `ENUM`, `SET`).
4. Classic wire protocol + binary prepared statement packet verification.
5. Legacy V7 catalog compatibility and unchanged digests.
