# Cross-Platform Verification Report — PR #1 (`perf/query-exec-and-cross-platform-ci`, `87ca925`)

Date: 2026-12-17
Tested ref: `perf/query-exec-and-cross-platform-ci` (`87ca92596f53fe62faaa7dfce742e4a05103cc65`)
PR: [#1 — Optimize Q2-Q5 query execution, O(1) Pager frame table, and add macOS CI](https://github.com/balwahidi/rustsql/pull/1)

Two independent verification runs were executed on Ubuntu Linux (`ext4`) and macOS (`APFS`) with no edits to the tested branch.

---

## 1. Environments

| Dimension | Ubuntu Linux Run | macOS Run |
|---|---|---|
| OS / Kernel | Ubuntu 22.04.5 LTS (`jammy`), Linux `6.8.0-1061-aws` (`x86_64`) | macOS `26.6.2` (Build `25G83`, Darwin `25.6.0`) |
| CPU / RAM | 8 vCPU (`Intel Xeon`), 31 GiB RAM | Apple M4 Pro (Virtual), `arm64`, 12 vCPUs, 16 GiB RAM |
| Filesystem | `ext4` (`/dev/vda1`, 115 GiB available) | APFS (`/System/Volumes/Data`) |
| Rust Toolchain | `rustc 1.97.1`, `cargo 1.97.1` | `rustc 1.99.0` (`b940084d7`), `cargo 1.99.0`, `rustfmt 1.10.0-stable`, `clippy 0.1.99` |
| Clients / Baseline | Node.js `v24.19.0` (`mysql2/promise`), Docker `29.7.2` (`mysql:8.4` → MySQL `8.4.13` server + Oracle `mysql` 8.4.13 CLI); PHP `PDO_MYSQL` not installed | `PyMySQL 2.2.8` + `cryptography 51.0.1` on Python `3.15.3` (Homebrew `node@24` on the VM aborted on missing `libsimdjson.33.dylib`) |
| Release Binary | `target/release/rustsql` (`5.0 MiB` unstripped ELF) | `target/release/rustsql` (arm64 Mach-O; built with VM `rust-objcopy` `libLLVM.dylib` strip warning) |

---

## 2. Check & Rehearsal Summary

| Check / Rehearsal | Ubuntu (`ext4`, `rustc 1.97.1`) | macOS (`APFS`, `rustc 1.99.0`) |
|---|---|---|
| `cargo fmt --all -- --check` | **PASS** (0 diffs) | **PASS** (exit `0`) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | **PASS** (0 warnings on `rustc 1.97.1`) | **FAIL** (1 error: deprecated `AtomicUsize::fetch_update` at `src/server.rs:145`; passes with `-A deprecated`, 0 other warnings) |
| `cargo test --workspace --locked` | **PASS** (`105/105`: 34 unit + 71 integration, incl. indexed-vs-full-scan oracle & 5,000-op delta-WAL crash fuzz) | **PASS** (`105/105`, 0 failed, 0 ignored) |
| Stage 8 offline admin (`check`, `status`, `doctor`, `migrate-preview`) | **PASS** (0 findings, 0 FK violations; `migrate-preview` reported `ExclusiveTableRewrite`, `safe_to_execute: true`) | **PASS** |
| Stage 8 `backup` → `verify` → `restore` & `dump` → `import` | **PASS** (3-way canonical SHA-256 matched `08fedbfe...1d069`; tampered `rustsql.db` backup rejected fail-closed with `ERROR 1030`) | **PASS** (3-way canonical SHA-256 matched `fb8f6b436483fa3b...`; tampered backup rejected fail-closed) |
| Live wire protocol | **PASS** (Node `mysql2/promise`: text queries, binary prepared `execute()`, `COM_RESET_CONNECTION` tx rollback, `CREATE USER`/`GRANT`, `ER_TABLEACCESS_DENIED_ERROR (1142)`; Oracle `mysql` 8.4.13 CLI over loopback TCP `--ssl-mode=DISABLED`) | **PASS** (`PyMySQL 2.2.8`: `caching_sha2_password` auth, DDL/DML, `BEGIN`/`COMMIT`/`ROLLBACK`, `CREATE USER`/`GRANT` enforcement with `1142` denied on read-only user `INSERT`, `EXPLAIN`) |
| Abrupt `SIGKILL` crash recovery | **PASS** (`16.59 ms` restart to ready JSON, `57.44 ms` to first `SELECT COUNT(*)`, 0 lost acked commits out of `3,891`) | **PASS** (`8.38 ms` to first auth `SELECT 1`, `278` WAL frames replayed, `220/220` committed rows intact, uncommitted `INSERT` + `UPDATE` rolled back, `rustsql check` OK) |
| Out-of-cache eviction & `SIGKILL` drill | **PASS** (`1,000,000` rows / `169.27 MiB` = `5.29x` cache; RSS bounded at `58.57 MiB`) | **PASS** (`80,000` rows / `48.27 MiB` = `1.51x` cache; RSS bounded at `41.39 MiB`; `18.76 ms` post-eviction recovery) |

### GitHub Actions CI Status on PR #1 (`87ca925`)

All 3 matrix jobs (`ubuntu-latest`, `macos-latest`, `windows-latest`) failed `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` with the same single error on `src/server.rs:145`:

```text
error: use of deprecated method `std::sync::atomic::Atomic::<usize>::fetch_update`: renamed to `try_update` for consistency
   --> src/server.rs:145:10
```

---

## 3. Benchmarks

### 3.1 Ubuntu Linux (`ext4`) vs. Live MySQL 8.4.13 (InnoDB)

Same-machine loopback (`127.0.0.1`) equal-durability comparison:
- **RustSQL (`87ca925`):** WAL `sync_data()` per commit / group-commit batch.
- **MySQL 8.4.13 (Docker `mysql:8.4`):** `innodb_flush_log_at_trx_commit=1`, `skip-log-bin`, `innodb_buffer_pool_size=64M`, `max_connections=256`.
- **Dataset:** `10,000` `wide_items` (`VARCHAR(36)` UUID PK + 5 secondary indexes) + `2,000` `orders` (2 secondary indexes), `200` measured iterations per query via Node.js `mysql2/promise`.

#### Query Latencies, Footprint, and Result Equivalence (`Q1`–`Q5`)

| Metric / Query | RustSQL (`87ca925`) | MySQL 8.4.13 | Comparison | Canonical SHA-256 |
|---|---:|---:|---|---|
| Disk footprint (`wide_items` + `orders` + `tx_bench`) | **4.72 MiB** (`4,947,968 B` `rustsql.db`) | 18.59 MiB (`19,496,960 B` `.ibd`) | **-74.6%** | — |
| Post-query RSS | **28.35 MiB** | 464.15 MiB | **-93.9%** | — |
| `Q1_sec_eq` p50 / p99 | 0.065 / 0.729 ms | **0.062 / 0.333 ms** | 0.95x p50 | Match (`3304da94...`) |
| `Q2_range_500` (`ORDER BY price LIMIT 500`) p50 | 0.527 ms | **0.405 ms** | 0.77x p50 | Match |
| `Q2_range_500` (`ORDER BY price, id LIMIT 500`) p50 / p99 | 3.957 / 8.965 ms | **0.227 / 0.575 ms** | **0.06x p50** | Match (`2bf363df...`) |
| `Q3_covering_count` p50 / p99 | **0.055 / 0.543 ms** | 0.270 / 0.465 ms | **4.91x p50** | Match (`ef6fe648...`) |
| `Q4_join_groupby` p50 / p99 | **2.593** / 12.708 ms | 4.857 / **11.357 ms** | **1.87x p50** | Match (`fb14906f...`) |
| `Q5_left_join_null` (`wide_items LEFT JOIN orders WHERE o.id IS NULL LIMIT 50`) p50 / p99 | 18.969 / 52.168 ms | **0.230 / 0.301 ms** | **0.01x p50** | Match (`9492b400...`) |

#### Equal-Durability Transactional Writes (Ubuntu `ext4`, 3 s per cell, 1,000-row `tx_bench`)

| Mode / Concurrency | RustSQL TPS (p50 / p99) | MySQL 8.4.13 TPS (p50 / p99) | Ratio (RustSQL / MySQL) |
|---|---:|---:|---:|
| `autocommit_durable` `c=1` | 2,317.9 (0.25 / 3.14 ms) | **4,187.7** (0.15 / 1.24 ms) | 0.55x |
| `autocommit_durable` `c=8` | 5,198.3 (0.88 / 11.99 ms) | **11,240.4** (0.38 / 5.74 ms) | 0.46x |
| `autocommit_durable` `c=32` | 14,352.4 (1.65 / 13.26 ms) | **19,571.0** (1.00 / 10.75 ms) | 0.73x |
| `explicit_tx_durable` `c=1` | 1,727.6 (0.33 / 5.81 ms) | **3,223.5** (0.20 / 1.99 ms) | 0.54x |
| `explicit_tx_durable` `c=8` | 4,274.3 (1.13 / 13.67 ms) | **5,435.7** (0.98 / 10.08 ms) | 0.79x |
| `explicit_tx_durable` `c=32` | **10,373.4** (2.36 / 14.94 ms) | 9,920.8 (2.42 / 12.31 ms) | **1.05x** |

---

### 3.2 macOS (`APFS`, M4 Pro arm64) `Q1`–`Q5` Sanity Run

- **Dataset:** `10,000` `wide_items` (`VARCHAR(36)` UUID PK + 5 secondary indexes; confirmed `RowId` layout) + `2,000` `orders` (2 secondary indexes), `529` total pages (`4.13 MiB` combined).
- **Client:** `PyMySQL 2.2.8` over loopback TCP, `200` measured iterations per query.
- **Memory:** Idle RSS `2.16 MiB`, Post-query RSS `20.55 MiB`.

| Query | p50 (ms) | p99 (ms) | Rows | Plan summary |
|---|---:|---:|---:|---|
| `Q1_sec_eq` | `0.102` | `0.234` | `1` | `ref` on `idx_sku` |
| `Q2_range_500` | `0.689` | `1.016` | `500` | `range` on `idx_price` + filesort |
| `Q3_covering_count` | `0.095` | `0.332` | `1` | `range` on `idx_price` (`Using index`) |
| `Q4_join_groupby` | `1.477` | `1.930` | `50` | `orders` scan + `eq_ref` `PRIMARY` on `wide_items` |
| `Q5_left_join_null` | `6.660` | `8.227` | `100` | `wide_items` `PRIMARY` index + `ref` `idx_ord_item` |

---

### 3.3 Out-of-Cache Page-Cache Eviction & `SIGKILL` Crash-Recovery Drills

#### Ubuntu (`ext4`) — `1,000,000`-Row Drill
- **Dataset:** `1,000,000` rows in `big_items` (`INT PK`, `grp INT`, `VARCHAR(100)` + secondary index `idx_grp`), loaded in `20.17 s` (`~49.6k rows/s`).
- **On-disk size:** `169.27 MiB` (`21,666` 8 KiB pages = `5.29x` the default `4,096`-page / `32 MiB` Pager cache).
- **RSS across O(1) CLOCK eviction:**
  - Idle: `3.29 MiB` → 250k rows (`40.66 MiB` DB): `52.90 MiB` → 500k (`83.21 MiB`): `59.57 MiB` → 750k (`125.95 MiB`): `60.06 MiB` → 1M (`169.27 MiB`): `58.45 MiB`.
  - Full `SELECT COUNT(*) FROM big_items` (`16.64 ms`, `1,000,000` rows): `58.57 MiB` RSS.
  - `2,000` random PK point lookups across `1..1,000,000` (`129.09 ms`, `2,000/2,000` exact hits): `58.57 MiB` RSS (`+0.00 MiB` growth).
- **Abrupt `SIGKILL` recovery:**
  - 4 concurrent durable writers reached `3,891` acknowledged inserts into `crash_log` (`1.54 MiB` pending WAL) when `SIGKILL` terminated `rustsql serve`.
  - Restart to ready JSON: `16.59 ms`; recovery + auth + first `SELECT COUNT(*) FROM big_items`: `57.44 ms` (`38.52 MiB` post-recovery RSS).
  - Recovered counts: `big_items` = `1,000,000`, `crash_log` = `3,894` (`3,891` acked + `3` WAL-synced pre-reply), `0` lost acknowledged commits.
  - Post-crash offline `rustsql check`: `ok: true`, `total_pages: 21693`, `total_rows: 1003894`, `wal_frames_replayed: 3995`, `fk_violations: 0`; `rustsql doctor`: `healthy: true` (1 `[INFO] WAL_PENDING_CHECKPOINT`).

#### macOS (`APFS`) — `80,000`-Row Drill
- **Dataset:** `80,000` rows (`big_kv`, ~`550 B`/row) → `6,178` pages (`48.27 MiB` `rustsql.db`, `1.51x` the `4,096`-page / `32 MiB` cache cap).
- **Eviction & I/O:** Auto-checkpoint triggered cleanly (`checkpoint_lsn: 6842`); RSS stayed at `39.62 MiB` post-load and `41.39 MiB` after `500` random reads (`0.064 ms/op`) + `200` durable random updates (`0.443 ms/op`).
- **Abrupt `SIGKILL` recovery:** Killed with an open uncommitted transaction (`UPDATE id=1` + `INSERT id=999999`) + `50` additional committed updates; recovered in `18.76 ms` (`251` WAL frames replayed); all `80,000` rows and `250/250` committed updates intact, uncommitted writes rolled back, `rustsql check` passed (`ok: true`, `fk_violations: 0`).

---

## 4. Findings & Observations

1. **Toolchain-dependent CI failure (`src/server.rs:145`):**
   - `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` passed on Ubuntu (`rustc 1.97.1`) and failed on macOS (`rustc 1.99.0`) as well as all 3 GitHub Actions runners (`ubuntu-latest`, `macos-latest`, `windows-latest`) due to `std::sync::atomic::Atomic::<usize>::fetch_update` being deprecated in favor of `try_update`.

2. **Query latency regressions / planner sensitivity (`Q2` and `Q5`):**
   - `Q2` with `ORDER BY price LIMIT 500` ran at `0.527 ms` p50 on Ubuntu (`0.77x` MySQL 8.4.13). Adding a secondary tie-breaker (`ORDER BY price, id LIMIT 500`) ran at `3.957 ms` p50 / `8.965 ms` p99 (`0.06x` MySQL 8.4.13 at `0.227 ms` p50) because index-order early stop did not apply.
   - `Q5` anti-join (`wide_items LEFT JOIN orders ... WHERE o.id IS NULL LIMIT 50`) ran at `18.969 ms` p50 / `52.168 ms` p99 on Ubuntu (`0.01x` MySQL 8.4.13 at `0.230 ms` p50) and `6.660 ms` p50 / `8.227 ms` p99 on macOS (`LIMIT 100`). All 10,000 outer rows were materialized because early `LIMIT` pushdown was blocked by the post-join `WHERE` filter.

3. **Linux `ext4` durable write throughput vs. MySQL 8.4.13:**
   - Under equal durability on Linux `ext4`, MySQL 8.4.13 recorded higher TPS than RustSQL on `autocommit_durable` across `c=1, 8, 32` (`0.55x`, `0.46x`, `0.73x`) and on `explicit_tx_durable` at `c=1, 8` (`0.54x`, `0.79x`), while RustSQL recorded `1.05x` MySQL on `explicit_tx_durable` at `c=32` (`10,373.4` vs `9,920.8` TPS).

4. **macOS (`APFS`) `fsync` / `F_FULLFSYNC` durability audit:**
   - Rust stdlib `File::sync_all()` and `File::sync_data()` on macOS (`rustc 1.99.0`) linked `_fcntl` (`fcntl(fd, F_FULLFSYNC)`). A standalone APFS probe measured `0.607 ms/op` (`sync_data`) and `0.444 ms/op` (`sync_all`); both `dir.sync_all()` and read-only `File::open().sync_all()` returned `Ok(())`.
   - `src/storage/wal.rs` (`FileWalStore`) calls `sync_data()?` on commit / group-commit, Checkpoint Sync #2, and post-recovery WAL truncation, and `sync_all()?` + `#[cfg(unix)] sync_parent_dir()` (`let _ = dir.sync_all()`) on WAL reset/creation.
   - `src/storage/pager.rs` (`FilePageStore`) calls `db_file.sync_all()?` on checkpoint Sync #1 and flushes; it does not call `sync_parent_dir()` on `rustsql.db` creation (indirectly covered when `FileWalStore::reset()` syncs the same `data_dir`).
   - `src/auth.rs` (`persist_accounts_atomic`, lines 947–965) calls `f.sync_all()?` on `.auth.tmp` before `fs::rename()`, and does not sync the parent directory after `rename()`.
   - `src/admin.rs` (lines 1385, 1883) calls `let _ = f.sync_all()` (discarding any error) on copied backup/restore files and manifest, and does not sync the target directory.

5. **Operational limits exercised cleanly (no crashes):**
   - `DROP TABLE` returned `ER_PARSE_ERROR (1064)`.
   - SQL statements larger than `4,096` bytes returned `ER_PARSE_ERROR (1064)`.
   - Transactions exceeding `1,024` dirty pages returned `ER_TRANS_CACHE_FULL (1197)`.
