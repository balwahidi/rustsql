# RustSQL

A single-node relational SQL database written in safe Rust (`#![forbid(unsafe_code)]`, Rust edition 2024) for small transactional applications. RustSQL implements its own SQL parser, planner, execution engine, 8 KiB slotted-page B+ tree, binary Redo WAL, per-row lock manager with MVCC snapshots, and MySQL 8.4 classic wire protocol listener—with zero embedded database engines or upstream servers in the runtime.

> **Status:** `0.1.0` release candidate track. The full test suite passes on Linux; macOS and Windows have not been run since the last large merges. Results are compared statement by statement with MySQL Community 8.4.10 (`tools/compare/`). Physical power-loss tests are still required before any 1.0 production claim. See [COMPATIBILITY.md](COMPATIBILITY.md) for the exact supported surface and the unsupported list, and [RECOVERY.md](RECOVERY.md) for backup, crash recovery, and corruption response.

## What it does

- **SQL:** joins, subqueries, common table expressions (also recursive), window functions, set operations, `ROLLUP`, views, triggers, foreign keys, `CHECK` constraints, generated and invisible columns, temporary tables, JSON with `JSON_TABLE`, full-text search, and expression, prefix and descending indexes.
- **Transactions:** `READ COMMITTED`, `REPEATABLE READ` and `SERIALIZABLE`, row locks, savepoints, deadlock detection, and a redo log that is synced before a commit is confirmed. There are no gap locks; COMPATIBILITY.md describes what that changes.
- **MySQL clients:** the classic protocol with text and prepared statements, TLS and client certificates, accounts with privileges down to single columns, `LOAD DATA`, and import of `mysqldump` files.
- **Operation:** hot backup, point-in-time recovery from a log archive, asynchronous replicas, metrics for Prometheus, and a slow-query log.

Stored procedures, stored functions, events, partitions, roles, a MySQL binary log and GTIDs are missing. COMPATIBILITY.md has the full list.

---

## Architecture Highlights

Every major storage, durability, and concurrency choice was selected through isolated head-to-head lab experiments before engine integration:

- **Safe, minimal-dependency binary (`#![forbid(unsafe_code)]`):** Compiles to a single Cargo package with few dependencies (`crc32fast`, `getrandom`, `ring`, `rustls`, `rustls-pemfile`, `rustls-pki-types`, `sha2`, `subtle`, and `signal-hook` on Unix). All but `ring`, the cryptography below TLS, which has parts in C and assembly, are written in Rust.
- **8 KiB Slotted-Page Mutable B+ Tree (`RSQLDB01`, `FORMAT_VERSION = 1`):**
  - IEEE CRC32 per-page checksums, overflow page chains for values above `2,000 B` (`128 B` inline prefix), bounded CLOCK page cache (`4,096` pages / `32 MiB` default, allocated lazily on touch), and on-disk free-list reclamation.
  - Rightmost-append leaf splitting (`85/15` selected in Gate B; `90/10` implemented in `src/storage/btree.rs`) achieves **`87.06%`** sequential leaf fill and **`1.272x`** space amplification factor (`-42%+` vs. symmetric `50/50` splitting) with zero regression on random inserts.
  - Strictly fail-closed on format mismatches, torn/unaligned files, out-of-bounds slots, overflow cycles, and checksum errors (`64/64` injected fault cases rejected with zero panics).
- **E05 Hybrid Adaptive Row Identity (`-79.3%` wide-UUID disk footprint):**
  - Compact primary keys (`INT`, `BIGINT`, `DOUBLE`, `VARCHAR(<=8)`) use **Clustered PK** storage (`0` extra PK mapping index).
  - Wide primary keys (`VARCHAR(>8)`, such as `VARCHAR(36)` UUIDs) and heap tables automatically use **Generation-Tagged 64-bit `RowID`** (`(gen: u24 << 40) | slot: u40`) + a compact unique PK map, keeping secondary indexes small and immune to wide-key duplication.
  - Measured on 10,000 wide-UUID rows + 5 secondary indexes: **`3.69 MiB`** (`3,866,624 B` `rustsql.db` on final Stage 9 binary; `3.52 MiB` in Stage 5) vs. MySQL 8.4.9 InnoDB **`17.00 MiB`** (`17,825,792 B` `wide_items.ibd`), a **`-78.31%`** disk reduction.
- **Redo WAL (`RSQLWAL1`) + `0.25 ms` Adaptive Bounded Group Commit:**
  - Uncommitted pages live exclusively in private transaction state and never touch `rustsql.db`.
  - Commits append generation-salted CRC32 WAL frames and execute `wal.sync_data()` before publishing or acknowledging `OK`.
  - Solo writers take a `0 ms` fast path; concurrent writers batch inside a QPC-backed **`0.25 ms`** bounded yield window (avoiding Windows's 64 Hz `15.625 ms` `Condvar::wait_timeout` quantization cliff).
  - First-touch Full-Page Image (FPI) + compact byte-run `PageDelta` redo frames (`WAL_KIND_PAGE_DELTA = 5`, Stage 9) cut steady-state update WAL bytes by **`59.7x`** (`137.2 B/tx` average, `~88 B/tx` steady state) while preserving torn-page recovery guarantees.
  - Double-crash-safe idempotent replay distinguishes incomplete tail writes from interior corruption and fails closed on ambiguous damage.
- **Pessimistic Per-Row Locking + In-Memory Undo MVCC + Early Lock Release (ELR):**
  - Per-row write locks `(table_id, key)` and unique-key locks use dedicated per-waiter `Condvar`s (eliminating thundering-herd wakeups) and immediate Wait-For Graph deadlock detection (aborting the transaction of the cycle that has changed the fewest rows and holds the fewest kinds of locks, as MySQL does, with `1213 / 40001`).
  - Lock-free `REPEATABLE READ` and `READ COMMITTED` snapshot reads traverse a bounded in-memory undo store (`512 MiB` by default, `--max-undo-bytes`) without bloating on-disk B+ tree pages.
  - Early Lock Release hands off row locks right after FIFO WAL enqueue while keeping `visible_seq` strictly behind `synced_lsn`.
- **Small Footprint & Fast Recovery:**
  - A single binary of about 21 MB. An idle server with a new database takes 8 MiB of memory (Linux, measured 2026-12-24).
  - **`11.55 ms` abrupt-kill (`TerminateProcess`) crash recovery** to first authenticated `SELECT` vs. MySQL 8.4.9's **`1,240.19 ms`** (**`107.4x` faster**), with `0` lost acknowledged commits.

---

## Quickstart

### Build and Test

Requires Rust `1.98+` (`edition = "2024"`):

```sh
cargo build --release
cargo test
cargo clippy --all-targets -- -D warnings
```

A release build takes several minutes, because the whole program is optimized as one unit.

### Local SQL Script Mode (CLI)

Execute SQL from stdin against an in-memory session or a persistent `--data-dir`:

```sh
rustsql --data-dir ./mydb <<'SQL'
CREATE TABLE stock (
    id INT PRIMARY KEY,
    item VARCHAR(64) NOT NULL,
    qty INT NOT NULL
);
INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10);
BEGIN;
UPDATE stock SET qty = qty - 3 WHERE id = 1;
COMMIT;
SELECT id, item, qty FROM stock ORDER BY id;
SQL
```

Useful script flags: `--data-dir <PATH>`, `--continue-on-error`, `--found-rows`, `--no-backslash-escapes`.

### MySQL-Compatible Server (`serve`)

RustSQL binds to `127.0.0.1` unless `--bind-address` names another address. Other addresses need TLS (`--tls-cert`, `--tls-key`), or `--allow-insecure-non-loopback` to accept plaintext on purpose. The first account can log in from `127.0.0.1` and `::1`, and from the one address that `--bind-address` names. There is **no default password**. Supply the initial account password via `RUSTSQL_PASSWORD` (passing `--password` / `-p` on the command line is rejected):

```powershell
# PowerShell (Windows)
$env:RUSTSQL_PASSWORD = "replace-with-strong-local-secret"
.\target\release\rustsql.exe serve --port 3307 --user app --database app_db --data-dir .\mydb
```

```sh
# POSIX shell
RUSTSQL_PASSWORD="replace-with-strong-local-secret" \
  ./target/release/rustsql serve --port 3307 --user app --database app_db --data-dir ./mydb
```

On startup, `serve` prints a single JSON readiness line on stdout:

```json
{"ready":true,"host":"127.0.0.1","port":3307,"database":"app_db","tls":false}
```

Connect with the Oracle MySQL 8.4 CLI, Node.js `mysql2`, or PHP `PDO_MYSQL`:

```sh
mysql --protocol=TCP --host=127.0.0.1 --port=3307 --user=app --database=app_db --ssl-mode=DISABLED
```

`serve` logs its events (start, recovery, sign-in failures, storage errors, replication, shutdown) to stderr; `--log-level off|error|warn|info` selects how much.

To stop the server cleanly, run `SHUTDOWN` (or `mysqladmin shutdown`), create the file `rustsql.stop` in the data directory, or, except on Windows, send it `SIGTERM` or press `Ctrl+C`; see [RECOVERY.md](RECOVERY.md).

### Administration & Recovery CLI

Run maintenance, integrity checks, offline/snapshot backups, and logical SQL migrations directly from the `rustsql` binary (see [RECOVERY.md](RECOVERY.md) for the complete operational runbook):

```sh
rustsql check           --data-dir ./mydb
rustsql status          --data-dir ./mydb
rustsql doctor          --data-dir ./mydb
rustsql migrate-preview --data-dir ./mydb --sql "ALTER TABLE stock ADD COLUMN tag VARCHAR(16) NOT NULL DEFAULT 'hot'"

rustsql backup  --data-dir ./mydb --output ./backups/mydb-20261217
rustsql verify  --backup-dir ./backups/mydb-20261217
rustsql restore --backup-dir ./backups/mydb-20261217 --target-dir ./mydb-restored

rustsql dump    --data-dir ./mydb --output ./mydb.sql
rustsql import  --data-dir ./mydb-imported --input ./mydb.sql --check-only
rustsql import  --data-dir ./mydb-imported --input ./mydb.sql
```

---

## Speed against MySQL 8.4

`tools/compare/perf2.cjs` runs 84 kinds of statements and 10 kinds of larger writes, one at a time on one connection, on both servers in turn. Measured on 2026-12-25 with MySQL 8.4.10 (`8.4.10-0ubuntu0.25.10.1`) on the same Linux machine (4 virtual CPUs, Intel Xeon at 2.1 GHz, 15 GB of memory), 100,000 rows in the main table; the median of seven runs, in which each time is a median. The table is for the 84:

| RustSQL against MySQL | Statements |
|---|---:|
| faster by more than 5% | 71 |
| between that and 10% slower | 12 |
| slower by more than 10% | 1 |

The geometric mean of the times is 0.65 of MySQL's. The one is an `UPDATE` of 1,000 rows (1.19 times MySQL's time). Of the 10 writes of 1,000 rows each, three are slower by more than 10%: an `UPDATE` of a column without an index (1.34), `INSERT ... SELECT` (1.25) and an `UPDATE` of an indexed column (1.17); their geometric mean is 0.98. Runs differ by about 20%, for some statements by more. Everything that was slower at all is listed in [docs/HANDOFF.md](docs/HANDOFF.md).

RustSQL was a release build of commit `1c7dec1` with its default page cache of 32 MB. MySQL had a buffer pool of 64 MB. Some of the others:

| Statement | Time relative to MySQL |
|---|---:|
| `COUNT(*)` of a table | 0.06 |
| grouping by a column with many values | 0.16 |
| join of three tables with `GROUP BY` | 0.26 |
| `UNION` that removes duplicates | 0.16 |
| `IN (SELECT ...)` | 0.51 |
| `INSERT` of one row | 0.66 |
| all rows of a table | 1.07 |
| `INSERT` of 1,000 rows | 0.94 |
| `STR_TO_DATE` with names of months | 0.82 |
| `SELECT DISTINCT` of an indexed integer column | 0.81 |
| `DELETE` of 100 rows | 0.88 |
| one row by primary key | 0.85 |
| join of a few rows by key | 1.02 |

Many connections at once, measured on an earlier build (`75e209f`) on the same day, with the client on the same machine (2.3 GHz). Both servers sync the log before they answer a write (`innodb_flush_log_at_trx_commit=1`, no binary log). Statements per second, the median of nine runs of 1.5 seconds. Only the ratio of the two servers says something: the same machine was about half as fast on another occasion.

| Statement | Connections | RustSQL | MySQL |
|---|---:|---:|---:|
| one row by primary key | 1 | 14,265 | 13,559 |
| | 8 | 53,992 | 49,165 |
| | 32 | 62,618 | 68,240 |
| `UPDATE` of one row by primary key | 1 | 6,121 | 3,793 |
| | 8 | 16,318 | 14,557 |
| | 32 | 23,152 | 22,207 |
| `INSERT` of one row with `AUTO_INCREMENT`, new table | 1 | 6,122 | 5,010 |
| | 8 | 12,725 | 14,525 |
| | 32 | 17,963 | 20,067 |
| the same, table of 3.9 million rows | 1 | 4,671 | 4,097 |
| | 8 | 11,091 | 12,966 |
| | 32 | 15,389 | 18,057 |

Slower than MySQL are inserts from 8 and 32 connections into one table (0.85-0.9 of its rate, 0.8 in another run) and reads by key from 32 connections (0.92). Tables larger than the memory of the machine have not been measured on this version.

## Earlier measurements on Windows (`0.1.0-rc`)

These numbers were taken at the release candidate and have not been repeated since. The server has many more features now, and its binary and its memory use have grown.

All measurements below were captured live on the **same machine**, using identical Node.js `mysql2/promise` `3.27.0` workloads over loopback TCP (`127.0.0.1`), with **equal durability settings** (`innodb_flush_log_at_trx_commit=1`, `skip-log-bin`, `innodb_buffer_pool_size=64M`, `max_connections=256` on MySQL 8.4.9 vs. full WAL `sync_data()` + adaptive group commit on RustSQL):

### Transactional Durability, Startup, Recovery & Memory

*Source: verified quiet-CPU final Stage 9 (`8e41715`) equal-durability run (`stage9-delta-wal-vs-mysql84.json`), plus Stage 2 wire-layer idle-connection slope (`stage2-vs-mysql84.json`).*

| Metric | RustSQL (`0.1.0-rc`) | MySQL 8.4.9 (InnoDB) | Comparison |
|---|---:|---:|---|
| Cold startup -> first auth `SELECT 1` | **11.36 ms** | 553.84 ms | **48.75x faster** |
| Abrupt kill (`TerminateProcess`) -> first `SELECT` | **11.55 ms** | 1,240.19 ms | **107.38x faster** *(0 lost commits)* |
| Idle RSS (0 connections) | **5.93 MiB** *(1.01 MiB private)* | 440.46 MiB | **-98.65%** |
| Active RSS (32 concurrent durable writers) | **10.36 MiB** | 522.91 MiB | **-98.02%** |
| Idle-connection RSS slope (1 -> 128 conns, Stage 2) | **33.1 KiB/conn** | 315.9 KiB/conn | **-89.52%** |
| `autocommit_durable` `c=1` TPS / p99 | **2,061.7 TPS / 0.68 ms** | 1,966.7 TPS / 0.92 ms | **1.05x TPS**, **1.36x lower p99** |
| `autocommit_durable` `c=8` TPS / p99 | **10,556.9 TPS / 1.29 ms** | 8,129.4 TPS / 1.31 ms | **1.30x TPS**, **1.02x lower p99** |
| `autocommit_durable` `c=32` TPS / p99 | 28,136.4 TPS / **1.83 ms** | **30,048.8 TPS** / 1.90 ms | 0.94x TPS, **1.04x lower p99** |
| `explicit_tx_durable` `c=1` TPS / p99 | **1,958.1 TPS / 0.75 ms** | 1,087.5 TPS / 1.29 ms | **1.80x TPS**, **1.71x lower p99** |
| `explicit_tx_durable` `c=8` TPS / p99 | **7,873.6 TPS / 1.54 ms** | 7,019.1 TPS / 1.76 ms | **1.12x TPS**, **1.14x lower p99** |
| `explicit_tx_durable` `c=32` TPS / p99 | **18,258.0 TPS / 2.55 ms** | 14,959.9 TPS / 3.61 ms | **1.22x TPS**, **1.41x lower p99** |

### Wide-Key Disk Footprint (E05) & Query Suite

*Source: verified post-optimization differential run (`stage10-q2-q5-vs-mysql84.json`): 10,000 rows `wide_items` (`VARCHAR(36)` UUID PK + 5 secondary indexes) + 2,000 rows `orders` (2 secondary indexes), 200 measured iterations/query, **5/5 canonical result SHA-256 hashes matched identically**.*

| Metric / Query | RustSQL (`0.1.0-rc`) | MySQL 8.4.9 (InnoDB) | Comparison |
|---|---:|---:|---|
| 10k UUID + 5 sec-index disk file | **3.69 MiB** (`3,866,624 B`) | 17.00 MiB (`17,825,792 B`) | **-78.31%** |
| Post-query resident memory (RSS) | **11.14 MiB** | 458.22 MiB | **-97.57%** |
| `Q1_sec_eq` (secondary index `=` lookup) p50 / p99 | **0.146 / 0.216 ms** | 0.218 / 0.304 ms | **1.50x p50**, **1.41x p99** |
| `Q2_range_500` (range + `ORDER BY LIMIT 500`) p50 / p99 | 0.630 / 0.822 ms | **0.430 / 0.729 ms** | 0.68x p50 *(0.73x in rehearsal)*, 0.89x p99 |
| `Q3_covering_count` (`COUNT(*)` covering idx) p50 / p99 | **0.104 / 0.136 ms** | 0.321 / 0.374 ms | **3.08x p50**, **2.75x p99** |
| `Q4_join_groupby` (`INNER JOIN` + `GROUP BY`) p50 / p99 | **2.718 / 3.465 ms** | 4.244 / 5.288 ms | **1.56x p50**, **1.53x p99** |
| `Q5_left_join_null` (`LEFT JOIN` + `IS NULL`) p50 / p99 | **0.236 / 0.306 ms** | 0.377 / 0.479 ms | **1.59x p50**, **1.56x p99** |

### Honest Caveats & Measurement Scope

- **Hardware & OS:** Unconstrained Windows 11 Pro (`10.0.26300`) desktop, Intel Core i7-14700KF (28 logical CPUs), 31.8 GiB RAM, NTFS on Kingston `SNV3S2000G` NVMe, Balanced power plan, loopback TCP (`127.0.0.1`).
- **Verification at that time:** live against Oracle `mysql.exe` `8.4.9`, Node.js `mysql2` `3.27.0`, and PHP `8.2.12` `PDO_MYSQL` (`mysqlnd`), plus full offline `backup` -> `verify` -> `restore` and `dump` -> `import` 3-way canonical SHA-256 digest rehearsal.
- **What is not represented:** Constrained hosts (`2 vCPU / 2 GiB`), macOS hardware, working sets larger than RAM (`1M–10M` rows), and physical power-cut durability drills.
- **Where MySQL 8.4.9 leads:** `Q2_range_500` (`0.68x–0.73x` p50, `0.89x` p99 — because InnoDB duplicates the 36-byte UUID PK inside `idx_price`, making `SELECT id, price` a covering index scan at 4.61× higher disk usage, whereas RustSQL's E05 `RowId` layout saves `-78.31%` disk space and resolves 500 primary rows) and `autocommit_durable c=32` peak throughput (`0.94x`, though RustSQL achieves lower p99 latency at `1.83 ms` vs. `1.90 ms`). RustSQL leads on `Q1`, `Q3`, `Q4`, `Q5` (`1.50x–3.08x`), explicit durable transactions (`1.12x–1.80x` across `c=1, 8, 32`), cold startup (`48.8x`), crash recovery (`107.4x`), wide-UUID storage footprint (`-78.3%`), and resident RAM (`-98.0%`).

---

## Documentation

- [COMPATIBILITY.md](COMPATIBILITY.md) — Exact MySQL 8.4.9 compatibility matrix, verified drivers, error codes, isolation differences, and explicit unsupported list.
- [RECOVERY.md](RECOVERY.md) — WAL crash recovery internals, fail-closed corruption diagnostics, offline backup/verify/restore runbook, and logical `dump`/`import` migration safety.
- [CHANGELOG.md](CHANGELOG.md) — Stage-by-stage development history from Phase 0 research gates through Stage 10 release candidate deliverables.
