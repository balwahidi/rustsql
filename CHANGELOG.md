# Changelog

All notable milestones in RustSQL's staged development are recorded here. Release boundaries follow the project's evidence-gated roadmap: internal prototype after Stage 2, disposable-data preview after Stage 4, local application alpha after Stage 7, beta after Stage 9, and release candidate review at Stage 10.

---

## Unreleased

### Upgrading
- Expressions with `LOCATE`, `INSTR`, `POSITION`, `LIKE`, `IF`/`CASE` and times now give MySQL's results. Indexes on expressions and `VIRTUAL` columns made by an older version are therefore built again once, at the first start (or when a replica is promoted). That start takes longer on large tables, and older versions cannot open the database afterwards. Databases without such indexes are not changed.
- If new keys of a unique index are equal, both rows are kept and the log names the index.
- `STORED` generated columns keep the values that the older version computed until the row is updated.
- Backups are now written in format 4, which older versions cannot restore. Older backups can still be restored.
- Upgrade a primary and its replicas together.
- `CREATE SQL SECURITY INVOKER VIEW` was accepted but had no effect: such views read their tables with the rights of the administrator. They are now checked against the caller's rights. **Views created before the upgrade have lost the clause; create them again.**

### Fixed
- `ALTER TABLE` in a session whose `time_zone` is not UTC moved values by the offset of the zone when a column became a `TIMESTAMP` or stopped being one, when a `TIMESTAMP` column with a default was added, and in `STORED` columns computed from one. Rows changed that way by an older version keep the wrong time.
- The server starts after a power failure that left the last commit half written in the log. That commit was never confirmed; it is dropped with a warning. Before, the server refused to start.
- A `DATETIME(n)` or `TIME(n)` stored in a string column has all `n` fraction digits, as in MySQL, not six or none.
- Times can be stored in number columns (`20240102030405`), which gave error 1366.

## `[0.1.0-rc]` — Stages 1–10 Milestone Summary

### Phase 0 — Evidence-Gated Architecture Lab (Waves A, Gate B, Gate C)
- **E01 / E02 / E03 (Wave A):** Established reproducible Windows differential harness against MySQL 8.4.9, pinned `mysql2` `3.27.0` and PHP `PDO_MYSQL`, and selected a zero-dependency handwritten streaming SQL parser (`41/41` cases, `643 ns`/stmt on P-core 0).
- **E04 / E05 / E06 / E09 (Gate B):** Locked the core storage & durability design on real NVMe and deterministic fault injection:
  - Mutable `8 KiB` slotted-page B+ tree (`FORMAT_VERSION = 1`) + overflow page chains + `85/15` rightmost-append leaf splitting (`-42.2%` sequential SAF, `64/64` fail-closed corruption checks).
  - Hybrid adaptive row identity (Clustered PK for `<= 8 B`, generation-tagged 64-bit `RowID` + PK map for wide keys).
  - Redo WAL with `0.25 ms` QPC-backed adaptive bounded group commit (`0 ms` solo fast path, `44/44` crash-matrix pass).
- **E14 (Gate C):** Selected pessimistic per-row write locking + targeted per-waiter `Condvar`s + immediate Wait-For Graph deadlock detection (`25/25` cycles caught, exact `1213 / 40001`, youngest victim) + in-place MVCC undo (`100%` reclamation) + Early Lock Release (ELR).

### Stage 1 — In-Memory SQL Engine & CLI
- Implemented handwritten streaming tokenizer/parser, typed expression evaluator (`INT`, `BIGINT`, `DOUBLE`, `VARCHAR`, `NULL` 3-valued logic), strict-mode coercion, statement atomicity, and structured MySQL `errno`/`SQLSTATE` diagnostics under `#![forbid(unsafe_code)]`.
- Delivered `rustsql` CLI script runner passing `FIRST.md` acceptance and MySQL 8.4 differential tests.

### Stage 2 — Loopback MySQL 8.4 Classic Wire Server
- Implemented loopback-only (`127.0.0.1`) MySQL 4.1+ classic wire protocol (`HandshakeV10`), constant-time `caching_sha2_password` authentication (`sha2` + `subtle`), `RUSTSQL_PASSWORD`-only secret handling, bounded packet/connection caps, and explicit rejection of unsupported wire flags.
- Verified live against Oracle `mysql.exe` `8.4.9` and Node.js `mysql2` `3.27.0` (`5.19 MiB` idle RSS, `-98.8%` vs. MySQL 8.4.9; `33.1 KiB/conn` idle slope).

### Stage 3 — Persistent 8 KiB Slotted-Page B+ Tree & Versioned Catalog
- Implemented `RSQLDB01` (`FORMAT_VERSION = 1`) on-disk storage (`rustsql.db` + exclusive `rustsql.lock`), Page 0 `Superblock`, IEEE CRC32 per-page verification, `85/15` rightmost-append splits, overflow page chains, free-list reclamation, and bounded CLOCK `Pager`.
- Verified randomized insert/update/delete/reinsert/reopen equivalence against an ordered in-memory oracle and fail-closed corruption rejection.

### Stage 4 — Atomic Transactions, Binary Redo WAL & Crash Recovery
- Implemented `BEGIN` / `START TRANSACTION` / `COMMIT` / `ROLLBACK`, `autocommit = 0 | 1`, disconnect rollback, implicit DDL commit, and statement-level savepoints inside private `TxOverlay` buffers.
- Implemented `RSQLWAL1` binary Redo WAL (`rustsql.wal`) with generation-salted CRC32 frames, `0.25 ms` adaptive bounded group commit, off-path checkpointing and safe WAL recycling, and double-crash-safe tail-vs-interior fail-closed recovery.
- Passed the 10-point `FaultPageStore` crash matrix and live `TerminateProcess` recovery drills (`11.1 ms` recovery, `0` lost acknowledged commits).

### Stage 5 — Query Coverage, E05 Hybrid RowID Secondary Indexes & EXPLAIN
- Added `CREATE [UNIQUE] INDEX`, `DROP INDEX`, composite secondary indexes, E05 hybrid `RowID` tables for wide `VARCHAR(>8)` PKs, range scans, covering index scans, `INNER JOIN` / `LEFT JOIN`, `GROUP BY` / `HAVING`, aggregates (`COUNT`/`SUM`/`MIN`/`MAX`/`AVG`), `ORDER BY`, `LIMIT`/`OFFSET`, `DISTINCT`, and 10-column `EXPLAIN`.
- Verified `5/5` canonical query SHA-256 hash matches against MySQL 8.4.9 and **`-79.27%`** disk footprint on 10,000 wide-UUID rows + 5 secondary indexes (`3.52 MiB` vs. `17.00 MiB`).

### Stage 6 — Concurrent Sessions, Row-Level Locking & MVCC Snapshots
- Replaced global serialized writer gating with `RowLockManager` per-row & unique-key exclusive locks, Wait-For Graph deadlock detection (`1213 / 40001`), lock wait timeouts (`1205 / HY000`), bounded in-memory `MvccVersionStore` undo chains (`REPEATABLE READ` and `READ COMMITTED`), and Early Lock Release after FIFO WAL enqueue.
- Lifted `explicit_tx_durable c=32` from `0.42x` to `0.82x` of MySQL 8.4.9 while maintaining `-36%` lower `autocommit c=32` p99 (`3.20 ms` vs. `5.00 ms`), `74.7x` faster `TerminateProcess` crash recovery (`19.2 ms` vs. `1,434 ms`), and `-97.8%` active RSS (`11.3 MiB` vs. `520 MiB`).

### Stage 7 — Usable MySQL Server (TLS, Accounts, Grants, Native Binary Prepares)
- Added TLS 1.2/1.3 transport via `rustls` (`--tls-cert`, `--tls-key`), multi-account management (`CREATE USER`, `ALTER USER`, `DROP USER`, `GRANT`, `REVOKE`, `SHOW GRANTS` persisted atomically in `rustsql.auth` with `1142 / 42000` privilege enforcement), `SHOW TABLES`, `COM_RESET_CONNECTION` session/pool reset, cooperative `KILL QUERY` / `--max-execution-time-ms` cancellation (`1317 / 70100`), and native binary prepared statements (`COM_STMT_PREPARE`, `COM_STMT_EXECUTE`, `COM_STMT_CLOSE`, `COM_STMT_RESET`) verified live with Node `mysql2` `conn.execute(...)` and PHP `8.2.12` `PDO_MYSQL` (`ATTR_EMULATE_PREPARES => false`).

### Stage 8 — Migration & Administration Tooling
- Added `ALTER TABLE` (`ADD COLUMN`, `DROP COLUMN`, `RENAME COLUMN`, `ADD [UNIQUE] INDEX`, `DROP INDEX`, `ADD FOREIGN KEY`, `DROP FOREIGN KEY`), `DEFAULT` column values, single-column `FOREIGN KEY` constraints (`ON DELETE RESTRICT | CASCADE`, `1451` / `1452`), `migrate-preview` rewrite/lock risk planner, offline physical `backup` / `verify` / `restore` (with SHA-256 `backup-manifest.json` covering `rustsql.db`, `rustsql.wal`, and `rustsql.auth`), read-only `check` / `status` / `doctor`, and deterministic logical `dump` / `import` (including `--check-only` unsupported-clause validation).

### Stage 9 — Performance & Hardening (First-Touch FPI + `PageDelta` WAL & Zero-Copy Scans)
- Added first-touch Full-Page Image + compact byte-run `PageDelta` redo WAL records (`WAL_KIND_PAGE_DELTA = 5`) cutting update WAL write volume **`59.7x`** (`137.2 B/tx` average, `~88 B/tx` steady-state) plus zero-copy inline leaf scans and a 5,000-op / 33-crash delta-WAL fuzz harness.
- Final quiet-CPU equal-durability re-benchmark (`stage9-delta-wal-vs-mysql84.json`): RustSQL beats MySQL 8.4.9 across **all three** explicit durable transaction concurrencies (`c=1`: **`1.80x`**, `c=8`: **`1.12x`**, `c=32`: **`1.22x`** at `18,258` vs. `14,960 TPS` with `1.41x` lower p99), beats MySQL on `autocommit c=1` (`1.05x`) and `c=8` (`1.30x`), achieves **`48.75x`** faster cold start (`11.36 ms`), **`107.38x`** faster `TerminateProcess` crash recovery (`11.55 ms`, `0` lost commits), **`-78.31%`** wide-UUID disk footprint (`3.69 MiB` vs. `17.00 MiB`), and **`-98.02%`** active RSS (`10.36 MiB` vs. `522.91 MiB`).

### Stage 10 — Release Candidate Documentation, Query Execution Optimization & Cross-Platform CI
- Published public documentation grounded in verified measurements and explicit unsupported limits: [README.md](README.md), [COMPATIBILITY.md](COMPATIBILITY.md), [RECOVERY.md](RECOVERY.md), and [CHANGELOG.md](CHANGELOG.md).
- Added O(1) direct-indexed `Pager` frame table (eliminating `HashMap` hashing on page reads), zero-copy `BTree::get_with` / `BTree::visit_range` + binary-search `count_range`, projected raw-filter row decoding (`decode_row_projected`), hoisted zero-clone `PrimaryEqRef` join probes, streaming single-pass `GROUP BY`, `COUNT(*)` covering-count dispatch fix (`AggFunc::CountStar`), and reusable stack-formatted text resultset row encoding.
- Flipped `Q3` (`3.08x` p50), `Q4` (`1.56x` p50), and `Q5` (`1.59x` p50) from trailing to beating MySQL 8.4.9, accelerated `Q1` (`1.50x` p50) and lifted `Q2` from `0.39x` to `0.68x–0.73x` p50 (`0.89x` p99), with `5/5` canonical query SHA-256 matches and `105/105` passing tests (`4.08 MiB` release binary SHA-256 `cad4e22f1d4451697f860f7f2ec94d85918cbaff0adf6106f4d3fc1a7f9ea69a`).
- Expanded GitHub Actions CI matrix in `.github/workflows/ci.yml` to cover `ubuntu-latest`, `macos-latest`, and `windows-latest`.
