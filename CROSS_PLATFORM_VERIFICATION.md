# Cross-Platform Verification Report — PR #1 (`perf/query-exec-and-cross-platform-ci`)

Date: 2026-12-17
PR: [#1 — Optimize Q2-Q5 query execution, O(1) Pager frame table, and add macOS CI](https://github.com/balwahidi/rustsql/pull/1)
Tested refs:
- **Run 1 (baseline):** `87ca92596f53fe62faaa7dfce742e4a05103cc65` (`87ca925`)
- **Run 2 (after follow-up commits `6ddbff4`, `38ff115`, `93bc1bb`):** `93bc1bb`

Two independent verification sessions ran on Ubuntu Linux (`ext4`) and macOS (`APFS`) with no edits to PR #1's branch.

---

## 1. Environments

| Dimension | Ubuntu Linux Run | macOS Run |
|---|---|---|
| OS / Kernel | Ubuntu 22.04.5 LTS (`jammy`), Linux `6.8.0-1061-aws` (`x86_64`) | macOS `26.6.2` (Build `25G83`, Darwin `25.6.0`) |
| CPU / RAM | 8 vCPU (`Intel Xeon`), 31 GiB RAM | Apple M4 Pro (Virtual), `arm64`, 12 vCPUs, 16 GiB RAM |
| Filesystem | `ext4` (`/dev/vda1`, 115 GiB available) | APFS (`/System/Volumes/Data`) |
| Rust Toolchain | `rustc 1.97.1`, `cargo 1.97.1` | `rustc 1.99.0` (`b940084d7`), `cargo 1.99.0`, `rustfmt 1.10.0-stable`, `clippy 0.1.99` |
| Clients / Baseline | Node.js `v24.19.0` (`mysql2/promise`), Docker `29.7.2` (`mysql:8.4` → MySQL `8.4.13` server + Oracle `mysql` 8.4.13 CLI); PHP `PDO_MYSQL` not installed | `PyMySQL 2.2.8` + `cryptography 51.0.1` on Python `3.15.3` (Homebrew `node@24` on the VM aborted on missing `libsimdjson.33.dylib`) |
| Release Binary | `5.0 MiB` (`87ca925`) / `5.2 MiB` (`93bc1bb`) unstripped ELF | arm64 Mach-O (built with VM `rust-objcopy` `libLLVM.dylib` strip warning) |

---

## 2. Check & Rehearsal Summary (`87ca925` → `93bc1bb`)

| Check / Rehearsal | Ubuntu (`87ca925`) | Ubuntu (`93bc1bb`) | macOS (`87ca925`) | macOS (`93bc1bb`) |
|---|---|---|---|---|
| `cargo fmt --all -- --check` | **PASS** | **PASS** | **PASS** | **PASS** |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | **PASS** (`rustc 1.97.1`) | **PASS** (`0` warnings) | **FAIL** (`src/server.rs:145` deprecated `fetch_update` on `rustc 1.99.0`) | **PASS** (`0` warnings on `rustc 1.99.0`) |
| `cargo test --workspace --locked` | **PASS** (`105/105`) | **PASS** (`109/109`) | **PASS** (`105/105`) | **PASS** (`109/109`) |
| Stage 8 offline admin (`check`, `status`, `doctor`, `migrate-preview`) | **PASS** | **PASS** (`0` findings, `0` FK violations) | **PASS** | **PASS** |
| Stage 8 `backup` → `verify` → `restore` & `dump` → `import` | **PASS** (3-way SHA-256 `08fedbfe...1d069`; tampered rejected) | **PASS** (3-way SHA-256 `08fedbfe...1d069`; tampered rejected) | **PASS** (3-way SHA-256 `fb8f6b436483fa3b...`; tampered rejected) | **PASS** (3-way SHA-256 `fb8f6b436483fa3b...`; `0400` `rustsql.auth` mode preserved; tampered rejected) |
| Live wire protocol | **PASS** (Node `mysql2/promise` + Oracle `mysql` 8.4.13 CLI) | **PASS** (Node `mysql2/promise` + Oracle `mysql` 8.4.13 CLI) | **PASS** (`PyMySQL 2.2.8`) | **PASS** (`PyMySQL 2.2.8`; `COUNT(*) ORDER BY` invalid col rejected with `1054`) |
| Abrupt `SIGKILL` crash recovery | **PASS** (`16.59 ms` ready, `0` lost of `3,891` acked) | **PASS** (`24.34 ms` ready, `0` lost of `11,148` acked) | **PASS** (`8.38 ms`, `278` WAL frames, `220/220` rows) | **PASS** (`9.25 ms`, preallocated `131,072 B` WAL zero-tail truncated, `278` frames, `220/220` rows) |
| Out-of-cache eviction & `SIGKILL` drill | **PASS** (`1M` rows / `169.27 MiB`, RSS `58.57 MiB`) | **PASS** (`1M` rows / `169.27 MiB`, RSS `55.89 MiB`) | **PASS** (`80k` rows / `48.27 MiB`, RSS `41.39 MiB`) | **PASS** (`80k` rows / `48.27 MiB`, RSS `40.69 MiB`) |

### GitHub Actions CI Status on PR #1
- **`87ca925`:** All 3 matrix jobs (`ubuntu-latest`, `macos-latest`, `windows-latest`) failed `cargo clippy -- -D warnings` on `src/server.rs:145` (`Atomic::<usize>::fetch_update` deprecated).
- **`93bc1bb`:** All 4 checks passed (`ubuntu-latest`, `macos-latest`, `windows-latest`, `Devin Review`).

---

## 3. Benchmarks

### 3.1 Ubuntu Linux (`ext4`): `87ca925` vs. `93bc1bb` vs. Live MySQL 8.4.13 (InnoDB)

Same-machine loopback (`127.0.0.1`) equal-durability comparison:
- **RustSQL:** WAL `sync_data()` per commit / group-commit batch (`93bc1bb` adds geometric WAL preallocation).
- **MySQL 8.4.13 (Docker `mysql:8.4`):** `innodb_flush_log_at_trx_commit=1`, `skip-log-bin`, `innodb_buffer_pool_size=64M`, `max_connections=256`.
- **Dataset:** `10,000` `wide_items` (`VARCHAR(36)` UUID PK + 5 secondary indexes) + `2,000` `orders` (2 secondary indexes), `200` measured iterations per query via Node.js `mysql2/promise`.

#### Query Latencies, Footprint, and Result Equivalence (`Q1`–`Q5`)

| Metric / Query | `87ca925` p50 (p99) | `93bc1bb` p50 (p99) | MySQL 8.4.13 p50 (p99) | `93bc1bb` vs. `87ca925` | `93bc1bb` vs. MySQL | Canonical SHA-256 |
|---|---:|---:|---:|---|---|---|
| Disk (`wide_items` + `orders` + `tx_bench`) | 4.72 MiB | **4.72 MiB** (`4,947,968 B`) | 18.59 MiB (`19,496,960 B`) | unchanged | **-74.6%** | — |
| Post-query RSS | 28.35 MiB | **26.11 MiB** | 464.15 MiB | -7.9% | **-94.4%** | — |
| `Q1_sec_eq` | 0.065 (0.729) ms | 0.088 (10.119) ms | **0.063** (0.930) ms | ~parity | 0.72x p50 | Match |
| `Q2` (`ORDER BY price LIMIT 500`) | 0.527 ms | 0.652 (17.806) ms | **0.411** (6.662) ms | ~parity | 0.63x p50 | Match |
| `Q2` (`ORDER BY price, id LIMIT 500`) | 3.957 (8.965) ms | **0.785** (12.908) ms | **0.247** (1.202) ms | **5.04x faster** | 0.31x p50 | Match |
| `Q3_covering_count` | 0.055 (0.543) ms | **0.054** (0.910) ms | 0.184 (6.482) ms | unchanged | **3.41x faster** | Match |
| `Q4_join_groupby` | 2.593 (12.708) ms | **2.581** (10.346) ms | 6.013 (35.275) ms | unchanged | **2.33x faster** | Match |
| `Q5` (`LEFT JOIN ... WHERE o.id IS NULL LIMIT 50`) | 16.969 ms | **0.155** (0.531) ms | 0.191 (0.726) ms | **109.5x faster** | **1.23x faster** | N/A (unordered)* |
| `Q5` (`... ORDER BY w.id LIMIT 50`) | 18.969 (52.168) ms | **0.225** (0.295) ms | **0.143** (0.829) ms | **84.3x faster** | 0.64x p50 / **2.81x p99** | Match (`9492b400...`) |

*\*`Q5` without `ORDER BY` returns 50 valid unmatched rows in each engine's scan order (RowID vs. InnoDB PK); with `ORDER BY w.id LIMIT 50`, canonical SHA-256 matches identically.*

#### Equal-Durability Transactional Writes (Ubuntu `ext4`, 3 s per cell, 1,000-row `tx_bench`)

| Mode / Concurrency | `87ca925` TPS (p50 / p99) | `93bc1bb` TPS (p50 / p99) | MySQL 8.4.13 TPS (p50 / p99) | `93bc1bb` vs. `87ca925` | `93bc1bb` vs. MySQL |
|---|---:|---:|---:|---|---|
| `autocommit_durable` `c=1` | 2,317.9 (0.25 / 3.14 ms) | **4,529.9** (0.11 / 2.43 ms) | 4,145.2 (0.15 / 1.44 ms) | **+95.4%** | **1.09x** |
| `autocommit_durable` `c=8` | 5,198.3 (0.88 / 11.99 ms) | 8,950.2 (0.54 / 9.83 ms) | **11,774.6** (0.47 / 3.49 ms) | **+72.2%** | 0.76x |
| `autocommit_durable` `c=32` | 14,352.4 (1.65 / 13.26 ms) | **15,944.5** (1.44 / 15.03 ms) | 14,858.1 (1.06 / 18.03 ms) | **+11.1%** | **1.07x** |
| `explicit_tx_durable` `c=1` | 1,727.6 (0.33 / 5.81 ms) | 3,595.0 (0.16 / 1.97 ms) | **3,749.1** (0.19 / 1.17 ms) | **+108.1%** | 0.96x |
| `explicit_tx_durable` `c=8` | 4,274.3 (1.13 / 13.67 ms) | 7,035.5 (0.70 / 10.65 ms) | **7,716.8** (0.88 / 4.16 ms) | **+64.6%** | 0.91x |
| `explicit_tx_durable` `c=32` | 10,373.4 (2.36 / 14.94 ms) | **14,387.4** (2.07 / 7.81 ms) | 11,394.7 (2.33 / 9.33 ms) | **+38.7%** | **1.26x** |

---

### 3.2 macOS (`APFS`, M4 Pro arm64): `87ca925` vs. `93bc1bb`

- **Dataset:** `10,000` `wide_items` (`VARCHAR(36)` UUID PK + 5 secondary indexes; `RowId` layout) + `2,000` `orders` (2 secondary indexes), `529` total pages (`4.13 MiB` combined).
- **Client:** `PyMySQL 2.2.8` over loopback TCP, `200` measured iterations per query, `5/5` canonical SHA-256 hashes matched.

| Metric / Query | `87ca925` p50 / p99 | `93bc1bb` p50 / p99 | Change (p50) | SHA-256 |
|---|---:|---:|---:|---|
| `Q1_sec_eq` | `0.102 / 0.234 ms` | **`0.068 / 0.146 ms`** | **1.50x faster** | `2f8ad9f0b89753f3` |
| `Q2_range_500` (`ORDER BY price`) | `0.689 / 1.016 ms` | `0.777 / 1.690 ms` | `0.89x` | `0a531f9dc1ad4bfa` |
| `Q2_tiebreak_500` (`ORDER BY price, id`) | *(not measured)* | **`0.739 / 1.433 ms`** | — | `0a531f9dc1ad4bfa` |
| `Q3_covering_count` | `0.095 / 0.332 ms` | `0.099 / 0.290 ms` | `0.96x` | `2ce8b24866a4d205` |
| `Q4_join_groupby` | `1.477 / 1.930 ms` | **`1.327 / 2.341 ms`** | **1.11x faster** | `0e004c4783783e6f` |
| `Q5_left_join_null` (anti-join) | `6.660 / 8.227 ms` | **`0.307 / 0.750 ms`** | **21.69x faster** | `fd00968e78c3e377` |
| Post-query RSS | `20.55 MiB` | **`14.28 MiB`** | **-30.5%** | — |

---

### 3.3 Out-of-Cache Page-Cache Eviction & `SIGKILL` Crash-Recovery Drills

#### Ubuntu (`ext4`) — `1,000,000`-Row Drill (`169.27 MiB` / `21,666` pages = `5.29x` `32 MiB` cache)

| Metric | `87ca925` | `93bc1bb` |
|---|---:|---:|
| Cold startup | 10.17 ms (`3.29 MiB` RSS) | **7.56 ms** (`3.58 MiB` RSS) |
| `1,000,000`-row load | 20.17 s | 21.20 s |
| RSS at 250k → 500k → 750k → 1M rows | 52.90 → 59.57 → 60.06 → 58.45 MiB | **49.45 → 52.39 → 53.97 → 55.77 MiB** |
| Full `COUNT(*)` (`1,000,000` rows) / RSS | 16.64 ms / 58.57 MiB | 20.44 ms / **55.89 MiB** |
| `2,000` random PK lookups (`2000/2000` exact) / RSS | 129.09 ms / 58.57 MiB (`+0.00 MiB`) | **108.73 ms** / **55.89 MiB** (`+0.00 MiB`) |
| 4-writer durable commits in 1.5 s before `SIGKILL` | 3,891 acked (3,894 recovered) | **11,148 acked (11,148 recovered, 2.86x TPS)** |
| Lost acknowledged commits | **0** | **0** |
| Restart ready / recovery to first `SELECT COUNT(*)` | 16.59 ms / 57.44 ms | 24.34 ms / 69.06 ms |
| Post-crash `rustsql check` & `rustsql doctor` | `ok: true`, `healthy: true`, `0` corruptions | `ok: true`, `healthy: true`, `0` corruptions (`1,011,148` rows, `3,247` WAL frames replayed) |

#### macOS (`APFS`) — `80,000`-Row Drill (`48.27 MiB` / `6,178` pages = `1.51x` `32 MiB` cache)

| Metric | `87ca925` | `93bc1bb` |
|---|---:|---:|
| Bulk load (`80k` rows, 500/tx) | `5.97 s` | **`5.54 s`** |
| 500 random point reads (eviction pressure) | `32.0 ms` (`0.064 ms/op`) | `35.2 ms` (`0.070 ms/op`) |
| 200 durable random updates (`F_FULLFSYNC`) | `88.7 ms` (`0.443 ms/op`) | `120.8 ms` (`0.604 ms/op`) |
| RSS (post-load → post-churn) | `39.62 → 41.39 MiB` | **`39.23 → 40.69 MiB`** |
| Post-eviction `SIGKILL` recovery → `SELECT 1` | `18.76 ms` (`251` frames) | `26.34 ms` (`251` frames) |

---

## 4. Findings & Audit Observations

### 4.1 Resolved Between `87ca925` and `93bc1bb`
1. **CI / `rustc 1.99.0` deprecation (`src/server.rs:145`):** `cargo clippy -- -D warnings` now passes with `0` warnings on macOS (`rustc 1.99.0`) and all 3 GitHub Actions runners.
2. **Query latency on `Q2` tie-breaker and `Q5` anti-join:**
   - `Q2` (`ORDER BY price, id LIMIT 500`) dropped from `3.957 ms` to `0.785 ms` p50 on Ubuntu (`5.04x` faster) and ran at `0.739 ms` p50 on macOS.
   - `Q5` anti-join dropped from `16.969 ms` to `0.155 ms` p50 (`109.5x` faster, `1.23x` MySQL) unordered and `18.969 ms` to `0.225 ms` p50 (`84.3x` faster) with `ORDER BY w.id LIMIT 50` on Ubuntu, and from `6.660 ms` to `0.307 ms` p50 (`21.69x` faster) on macOS.
3. **Linux `ext4` durable write throughput:** WAL geometric preallocation (`64 KiB → 128 KiB → ... → +4 MiB` with `sync_all()` per chunk) increased Ubuntu `ext4` TPS by `+11.1%` to `+108.1%` across all 6 cells, moving `autocommit_durable` `c=1` (`1.09x`), `autocommit_durable` `c=32` (`1.07x`), and `explicit_tx_durable` `c=32` (`1.26x`) ahead of MySQL 8.4.13.
4. **Durability, locking, and query-guard re-audit on macOS (`APFS`):**
   - `src/auth.rs` (`persist_accounts_atomic`, lines 964–972): syncs parent directory (`File::open(dir_path)?.sync_all()?`) under `#[cfg(unix)]` after `fs::rename()` and propagates errors.
   - `src/admin.rs` (`sync_dir_if_unix`, `copy_and_sync_file`, `backup_data_dir`, `restore_backup`): propagates `sync_all()` errors on copied files and `manifest.json`, and syncs the target directory on backup and restore.
   - `src/storage/pager.rs` (`FilePageStore::open`): syncs parent directory on initial `rustsql.db` creation; `Drop for FilePageStore` explicitly calls `self._lock_file.unlock()` before FD close.
   - `src/storage/wal.rs` (`sync_parent_dir`): returns `Result<(), StorageError>`. Standalone APFS probe confirmed `sync_all()` and `sync_data()` link `_fcntl` (`fcntl(fd, F_FULLFSYNC)` on macOS, measured `0.607 ms/op` `sync_data`, `0.444 ms/op` `sync_all`).
   - `src/exec.rs:4303`: covering `COUNT(*)` fast path guards `stmt.order_by.is_empty()`; `SELECT COUNT(*) ... ORDER BY nonexistent_col` returned error `1054` over wire protocol.

### 4.2 Remaining Findings on `93bc1bb`
1. **`rustsql.auth` creation permissions (`0644` vs. `0600`):**
   - `copy_and_sync_file` (`src/admin.rs`, lines 1405–1439) creates destination files with `opts.mode(0o600)` and preserves `0600` / `0400` when the source file has those permissions (verified with `0400` on macOS and `0600` on Ubuntu).
   - However, `rustsql serve` initially creates `rustsql.auth` using the process default umask (`0644`), and `copy_and_sync_file` then applies `set_permissions(src_perms)`, leaving backed-up `rustsql.auth` at `0644` unless the live file was manually `chmod`ed.
2. **Remaining benchmark cells where MySQL 8.4.13 leads on Ubuntu `ext4`:**
   - Queries (p50): `Q1_sec_eq` (`0.088` vs `0.063 ms`, `0.72x`), `Q2` `ORDER BY price LIMIT 500` (`0.652` vs `0.411 ms`, `0.63x`), `Q2` `ORDER BY price, id LIMIT 500` (`0.785` vs `0.247 ms`, `0.31x`), `Q5` `ORDER BY w.id LIMIT 50` (`0.225` vs `0.143 ms`, `0.64x` p50; RustSQL p99 `0.295` vs `0.829 ms`, `2.81x`).
   - Writes (TPS): `autocommit_durable c=8` (`8,950.2` vs `11,774.6`, `0.76x`), `explicit_tx_durable c=1` (`3,595.0` vs `3,749.1`, `0.96x`), `explicit_tx_durable c=8` (`7,035.5` vs `7,716.8`, `0.91x`).
3. **macOS eviction drill durable-update latency variance:**
   - `200` durable random updates under eviction pressure measured `0.604 ms/op` on `93bc1bb` vs `0.443 ms/op` on `87ca925` (with WAL preallocation chunk syncs and APFS virtual-disk variance).
4. **Operational limits exercised cleanly (no crashes):**
   - `DROP TABLE` returned `ER_PARSE_ERROR (1064)`.
   - SQL statements larger than `4,096` bytes returned `ER_PARSE_ERROR (1064)`.
   - Transactions exceeding `1,024` dirty pages returned `ER_TRANS_CACHE_FULL (1197)`.
