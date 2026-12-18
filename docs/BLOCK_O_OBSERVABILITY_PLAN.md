# Block O — Observability Implementation Plan

> **Status:** Ready for Implementation (Draft PR Blueprint)  
> **Base Commit:** `main` @ `40ae719` (post-Block T PR #12)  
> **Target Crate:** `rustsql` (`edition = "2024"`, `#![forbid(unsafe_code)]`, `--locked`)  
> **Roadmap Ref:** Tier 1 — Block O (*Observability*: metrics, slow-query log, `SHOW STATUS`, `performance_schema`)

---

## 1. Objective, Scope & Hard Invariants

### 1.1 Goal
Make RustSQL **operationally diagnosable under production load** without adding external dependencies, degrading hot-path OLTP throughput, risking lock inversions, or leaking user secrets/query literals.

Every operational signal called out in the roadmap must be live, accurate, bounded in memory, and accessible via standard interfaces:
1. **Connection counts & health** (`active`, `total`, `max_used`, `rejected_limit`, `auth_failed`, `aborted_clients`, `threads_running`, server uptime, `/healthz`, `/readyz`).
2. **Query throughput, error counts & latency distribution** (per-command counters, total errors, 14-bucket latency histogram in seconds, slow query counts, normalized statement digests).
3. **Lock contention** (`active_locks`, `active_waiters`, `total_lock_waits`, `lock_wait_duration_seconds_total`, `deadlocks_detected`, `lock_wait_timeouts`, live `performance_schema.data_locks` & `data_lock_waits`).
4. **Page cache pressure** (`cache_hits`, `cache_misses`, `evictions`, `dirty_evictions`, `disk_reads`, `disk_writes`, `cached_pages`, `max_cached_pages`, `dirty_pages`, `estimated_memory_bytes`, `total_pages`).
5. **MVCC & undo retention** (`active_snapshots`, `retained_chains`, `retained_undo_entries`, `retained_undo_bytes`, `undo_budget_bytes`, `staged_commits`, `visible_seq`, `next_commit_seq`).
6. **WAL size, group-commit & checkpoint age** (`wal_len_bytes`, `wal_bytes_written_total`, `wal_commits_total`, `wal_sync_calls_total`, `wal_group_batches_total`, `wal_fpi_frames_total`, `wal_delta_frames_total`, `wal_last_sync_seconds`, `wal_sync_duration_seconds_total`, `wal_checkpoints_total`, `wal_checkpoint_age_bytes`, `wal_checkpoint_age_seconds`, `wal_checkpoint_threshold_bytes`, `wal_halted`).
7. **Startup recovery telemetry** (`recovery_duration_seconds`, `recovery_replayed_txs`, `recovery_replayed_pages`, `recovery_discarded_uncommitted_txs`, `recovery_truncated_tail_bytes`).

### 1.2 Explicit Non-Goals (Out of Scope for Block O)
- **No new Cargo dependencies.** Do NOT add `tokio`, `hyper`, `tiny_http`, `prometheus`, `tracing`, `serde`, or any other crate. `Cargo.toml` and `Cargo.lock` MUST remain completely untouched (`--locked`).
- **No remote/network push or OpenTelemetry gRPC exporter.** Pull-based Prometheus text exposition over loopback HTTP (`127.0.0.1`) + local JSONL slow-query file + SQL interfaces only.
- **No non-loopback binding.** The metrics HTTP listener MUST bind strictly to `127.0.0.1:<port>` (opt-in, disabled by default unless `--metrics-port` is specified).
- **No arbitrary host file writes from SQL.** `slow_query_log_file` is configured strictly at server startup via CLI/`ServerConfig` and MUST NEVER be writable via `SET GLOBAL`/`SET SESSION` SQL statements.
- **No background polling threads for metrics aggregation.** All metrics are either updated inline via `AtomicU64` (`Ordering::Relaxed`) or read on-demand in `O(1)` time during scrapes/`SHOW STATUS`.

### 1.3 Non-Negotiable Repository Invariants
Every implementing agent MUST preserve all of the following:
- `#![forbid(unsafe_code)]` across every file in `src/` and `tests/`.
- `std::mem::size_of::<crate::types::Value>() == 32` unchanged.
- `Cargo.toml`, `Cargo.lock`, and `.planning/` untouched.
- **256 KiB release worker thread stack budget** (`CONNECTION_THREAD_STACK_BYTES` in `src/server.rs`): do NOT allocate large arrays/buffers (`> 4 KiB`) on the stack in `protocol.rs`, `session.rs`, `observability.rs`, or `metrics_http.rs`; heap-allocate HTTP buffers and formatting buffers via `Vec`/`String`.
- **Zero secret or literal leakage:**
  - Slow-query log MUST sanitize SQL through `crate::auth::sanitize_sql_for_processlist` before writing so passwords in `CREATE USER`, `ALTER USER`, `SET PASSWORD`, `IDENTIFIED BY` are never persisted.
  - Statement digests (`performance_schema.events_statements_summary_by_digest`) MUST normalize all string/number/hex/binary literals to `?` so user PII/secrets never appear in digest tables.
  - Non-`SUPER` authenticated users MUST NOT be able to query `performance_schema` tables (prevents cross-tenant query/lock disclosure); `SHOW [GLOBAL|SESSION] STATUS` remains accessible to all authenticated users (aggregate counts only, matching MySQL 8.4).
- **Strict Global Lock Hierarchy (`L0 -> L1 -> L1.5 -> L2 -> L2.5 / L3 -> L4`) MUST NEVER be inverted.** See Section 2.2 for the exact proof.
- **Hot-path performance budget:** `< 1%` p50 and `< 2%` p99 latency overhead on OLTP microbenchmarks with observability active (and `0%` file I/O when slow-query logging is disabled or query duration is below threshold).

---

## 2. Architecture, Data Flow & Lock Hierarchy

### 2.1 Component Topology

```mermaid
flowchart LR
    subgraph Storage["Storage & Concurrency Layer"]
        P["Pager (src/storage/pager.rs)\nArc&lt;PagerStats&gt; atomics"]
        W["WalCoordinator (src/storage/tx.rs)\nWalMetrics + checkpoint Instant"]
        R["PersistentStore (src/storage/mod.rs)\nArc&lt;RecoveryMetrics&gt;"]
        M["MvccVersionStore (src/storage/mvcc.rs)\nMvccMetrics"]
        L["RowLockManager (src/storage/lock_mgr.rs)\nLockManagerMetrics + wait_us + lock snapshots"]
    end

    subgraph Runtime["Server & Protocol Hot Path"]
        S["LoopbackServer (src/server.rs)\nactive_conns, max_used, uptime"]
        PR["serve_connection (src/protocol.rs)\nbytes_in/out, cmd timing, auth_fail, errors"]
        SE["Session (src/session.rs)\nSessionStatusCounters + sysvars"]
    end

    subgraph Core["Observability Core (src/observability.rs)"]
        REG["ObservabilityRegistry (Arc-shared)\n• Lock-free AtomicU64 counters\n• Fixed 14-bucket LatencyHistogram\n• Bounded DigestTable (L5 leaf Mutex, <=1024)\n• Bounded SlowQueryLog (L5 leaf Mutex, JSONL)"]
    end

    subgraph Surfaces["4 Consumer Surfaces"]
        HTTP["Loopback HTTP (src/metrics_http.rs)\n127.0.0.1:--metrics-port\nGET /metrics | /healthz | /readyz"]
        SLOG["Slow-Query Log File\n--slow-query-log &lt;path&gt;\nJSONL + 64 MiB rotation"]
        STATUS["SQL: SHOW [GLOBAL|SESSION] STATUS\n[LIKE 'pattern']"]
        PS["SQL: performance_schema.*\n• events_statements_summary_by_digest\n• data_locks / data_lock_waits\n• global_status / session_status\n• rustsql_storage_metrics"]
    end

    P --> REG
    W --> REG
    R --> REG
    M --> REG
    L --> REG
    S --> REG
    PR --> REG
    SE --> REG

    REG --> HTTP
    REG --> SLOG
    REG --> STATUS
    REG --> PS
```

### 2.2 Global Lock Hierarchy & Non-Blocking Scrape Guarantee

Existing lock order in `src/catalog.rs`:
```
L0 (SharedCatalog::schema_lock)
  -> L1 (RowLockManager::state)
    -> L1.5 (SharedCatalog::checkpoint_gate)
      -> L2 (SharedCatalog::inner / Catalog / PersistentStore / Pager)
        -> L2.5 (MvccVersionStore::state)
        -> L3 (WalCoordinator::state)
          -> L4 (WalCoordinator::io — standalone, never holds L3)
```

New locks introduced by Block O:
```
L5a (ObservabilityRegistry::digests: Mutex<DigestTable>)   — LEAF LOCK ONLY
L5b (ObservabilityRegistry::slow_log: Mutex<SlowLogSink>)  — LEAF LOCK ONLY
```

**Invariants for `L5a` and `L5b`:**
1. Neither `L5a` nor `L5b` may EVER call into `SharedCatalog`, `RowLockManager`, `MvccVersionStore`, `WalCoordinator`, `AccountStore`, or `CancelRegistry` while locked.
2. Neither `L5a` nor `L5b` is acquired while holding `L0..L4` — query recording happens in `protocol.rs` (and `Session` outside any catalog lock) strictly **after** statement execution finishes and releases `L0..L4`.
3. **Zero `L2` acquisition on `/metrics` scrapes:**
   - `Pager` owns an `Arc<PagerStats>` containing `AtomicU64` counters; `SharedCatalog` clones and caches `Option<Arc<PagerStats>>` and `Option<Arc<RecoveryMetrics>>` directly on `SharedCatalog` at construction (`SharedCatalog::new` / `from_catalog`) — completely outside `Mutex<Catalog>` (`L2`)!
   - `SharedCatalog::is_halted()` reads an `Arc<AtomicBool>` cached on `SharedCatalog` (mirrored whenever `PersistentStore::halted_error` is set or `WalCoordinator::is_halted()` flips true) — so `/readyz` NEVER blocks on `L2` either!
   - `WalCoordinator::metrics()` takes `L3` for ~50 ns (`Copy` struct); `RowLockManager::metrics()` takes `L1` for ~50 ns (`Copy` struct); `MvccVersionStore::metrics()` takes `L2.5` for ~50 ns (`Copy` struct).
   - **Result:** Even if a slow analytical query or `ALTER TABLE` holds `L0` or `L2` for seconds, `GET /metrics`, `GET /healthz`, and `GET /readyz` respond in `< 1 ms` without blocking!

### 2.3 Bounded Memory Proof

| Component | Structure | Hard Bound | Worst-Case RAM |
|---|---|---|---:|
| Lock-free counters & histogram | `ObservabilityCore` (`AtomicU64` fields + `[AtomicU64; 14]`) | Fixed static struct | ~`1 KiB` |
| Statement digest table | `DigestTable` (`HashMap<u64, DigestEntry>` + LRU order) | `MAX_DIGEST_ENTRIES = 1024` + 1 `<OVERFLOW>` bucket; `MAX_DIGEST_TEXT_BYTES = 1024` | `~1.5 MiB` |
| Slow-query file sink | `BufWriter` / single `String` line buffer | `MAX_SLOW_SQL_BYTES = 2048`; file rotates at `MAX_SLOW_LOG_BYTES = 64 MiB` (`.1` single backup) | `~8 KiB` RAM (`<= 128 MiB` disk) |
| HTTP metrics server | `MAX_METRICS_CONCURRENCY = 8` threads | `MAX_HTTP_REQ_BYTES = 8192` per conn; response `~16 KiB` | `~192 KiB` |
| `performance_schema.data_locks` / `data_lock_waits` | On-demand bounded snapshot | `MAX_PS_LOCK_ROWS = 1024` | Transient `~128 KiB` |
| **Total steady-state overhead** | | | **`< 1.8 MiB`** |

---

## 3. File-by-File Implementation Specification

### 3.1 NEW FILE: `src/observability.rs`

Core observability engine, 100% safe stdlib Rust. Exported via `pub mod observability;` in `src/lib.rs`.

#### 3.1.1 Constants & Buckets
```rust
/// Fixed Prometheus query-latency histogram buckets in microseconds (14 buckets + +Inf).
/// Covers sub-millisecond OLTP (100 µs) through slow analytical queries (60 s).
pub const QUERY_LATENCY_BUCKETS_US: [u64; 14] = [
    100,        // 0.0001 s (100 µs)
    250,        // 0.00025 s
    500,        // 0.0005 s
    1_000,      // 0.001 s (1 ms)
    2_500,      // 0.0025 s
    5_000,      // 0.005 s
    10_000,     // 0.01 s (10 ms)
    25_000,     // 0.025 s
    50_000,     // 0.05 s
    100_000,    // 0.1 s (100 ms)
    250_000,    // 0.25 s
    1_000_000,  // 1.0 s
    5_000_000,  // 5.0 s
    60_000_000, // 60.0 s
];

pub const DEFAULT_LONG_QUERY_TIME_MS: u64 = 1_000;
pub const MAX_DIGEST_ENTRIES: usize = 1_024;
pub const MAX_DIGEST_TEXT_BYTES: usize = 1_024;
pub const MAX_SLOW_SQL_BYTES: usize = 2_048;
pub const DEFAULT_MAX_SLOW_LOG_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB single-backup rotation
```

#### 3.1.2 `StatementKind` & Lock-Free `LatencyHistogram`
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementKind {
    Select,
    Insert,
    Update,
    Delete,
    Ddl,        // CREATE / ALTER / DROP / TRUNCATE / RENAME
    TxBegin,
    TxCommit,
    TxRollback,
    Show,
    Set,
    Explain,
    Admin,      // GRANT / REVOKE / CREATE USER / KILL / LOCK TABLES / ANALYZE / CHECK
    Other,
}

#[derive(Debug)]
pub struct LatencyHistogram {
    /// Non-cumulative per-bucket counts (`buckets[i]` counts samples <= `QUERY_LATENCY_BUCKETS_US[i]`
    /// and > previous bucket); `overflow` counts samples > 60s.
    buckets: [AtomicU64; 14],
    overflow: AtomicU64,
    sum_us: AtomicU64,
    count: AtomicU64,
}
```
- `observe_us(&self, us: u64)`: linear scan over the 14-element stack array (2 cache lines, ~5 ns, zero branches after unroll), increments the matching bucket + `sum_us` + `count` with `Ordering::Relaxed`.
- `snapshot(&self) -> LatencyHistogramSnapshot`: computes cumulative Prometheus bucket totals monotonically (`cum[i] = sum(buckets[0..=i])`, `total = cum[13] + overflow`). Guarantee monotonic `le` buckets even under concurrent writes by snapping `buckets` + `overflow` and deriving `count = total` from the bucket sum (so `bucket[+Inf] == _count` ALWAYS holds!).

#### 3.1.3 `SlowQueryConfig` & `SlowQueryRecord`
```rust
#[derive(Debug, Clone)]
pub struct SlowQueryConfig {
    pub path: PathBuf,
    pub long_query_time_ms: u64,
    pub max_file_bytes: u64, // default DEFAULT_MAX_SLOW_LOG_BYTES
}
```
- `SlowLogSink` (behind leaf `Mutex`):
  - Opens file lazily or at server startup (`OpenOptions::new().create(true).append(true).open(&path)`). If the startup open fails (e.g. invalid directory or permission denied), `LoopbackServer::bind` returns `io::Error` immediately (fail-fast on bad operator config).
  - Once running, runtime write errors increment `slow_log_write_errors: AtomicU64` and NEVER propagate to SQL clients.
  - Before writing a record, checks `written_bytes + line.len() as u64 > max_file_bytes`: if exceeded, flushes & closes `File`, renames `<path>` -> `<path>.1` (overwriting previous `.1` backup), reopens fresh `<path>`, resets `written_bytes = 0`.
  - **JSONL Schema (hand-formatted with strict RFC 8259 string escaping — zero `serde` dependency):**
    ```json
    {"ts":"2026-12-18T12:34:56.789012Z","conn_id":42,"user":"app@127.0.0.1","db":"mydb","command":"Query","duration_ms":1245.321,"lock_wait_ms":12.400,"rows_sent":150,"rows_affected":0,"errno":0,"digest":"a1b2c3d4e5f60718293a4b5c6d7e8f90","sql":"SELECT * FROM orders WHERE id = 99"}
    ```
  - **Redaction Rule:** `sql` is ALWAYS passed through `crate::auth::sanitize_sql_for_processlist(raw_sql)` AND truncated cleanly on a UTF-8 char boundary to `<= MAX_SLOW_SQL_BYTES` (appending `"..."` if truncated). Control characters (`\n`, `\r`, `\t`, `< 0x20`), `"`, and `\` are JSON-escaped so log injection / forged JSONL lines are impossible!
  - **Threshold Check:** `duration_us >= effective_threshold_ms.saturating_mul(1_000)` (where `effective_threshold_ms` is the session's `long_query_time_ms` override if explicitly set via `SET SESSION long_query_time`, else the server's `long_query_time_ms`).
  - Note: For `COM_STMT_EXECUTE`, log the prepared statement template SQL (which already contains `?` placeholders — never inline bound parameter values into the slow log, preventing accidental secret leakage via bound params!).

#### 3.1.4 SQL Digest Normalizer & Bounded `DigestTable`
```rust
/// Normalizes SQL into `(digest_hex_32, normalized_text)`:
/// - Uses `crate::lexer::Lexer` (or dedicated token scanner) to replace:
///   - String literals (`'...'`, `"..."` when not ident) -> `?`
///   - Integer / float / decimal / hex (`0x...`, `X'...'`) / bit (`b'...'`) literals -> `?`
///   - Collapses `IN ( ? , ? , ... )` -> `IN ( ...? )`
///   - Collapses `VALUES ( ? , ? ) , ( ? , ? )` -> `VALUES ( ? , ? ) /* , ... */`
///   - Uppercases SQL keywords, strips `--`, `#`, and non-hint `/* ... */` comments
///   - Collapses runs of whitespace to a single ASCII space
///   - Truncates `normalized_text` on UTF-8 char boundary to `MAX_DIGEST_TEXT_BYTES` (1024)
/// - Computes `digest_hex_32` = first 16 bytes (32 lowercase hex chars) of `Sha256::digest(schema_prefix + normalized_text)` (using existing `sha2` crate!).
pub fn normalize_sql_digest(sql: &str) -> (String, String);
```
- **Critical security property:** Even if a client sends `CREATE USER 'alice' IDENTIFIED BY 'SuperSecret!'`, normalize first via `sanitize_sql_for_processlist` + literal-to-`?` normalization so the digest text becomes `CREATE USER ? IDENTIFIED BY ?` — zero chance of any credential or PII entering `DigestTable`!
- **Bounded `DigestTable` (`MAX_DIGEST_ENTRIES = 1024`):**
  - Key: `(Option<String /* schema */>, String /* digest_hex_32 */)`.
  - Value (`DigestEntry`):
    - `digest_text: String`
    - `count_star: u64`
    - `sum_timer_us: u64`, `min_timer_us: u64`, `max_timer_us: u64`
    - `sum_lock_time_us: u64`
    - `sum_errors: u64`
    - `sum_rows_affected: u64`
    - `sum_rows_sent: u64`
    - `first_seen_us: i64` (UTC microsecond epoch via `crate::types::current_utc_datetime_us_precise()`)
    - `last_seen_us: i64`
  - **Eviction / Overflow Policy:** When `entries.len() == MAX_DIGEST_ENTRIES` and a new digest arrives, aggregate it into a single reserved `overflow_entry` (`digest = "00000000000000000000000000000000"`, `digest_text = "<OVERFLOW>"`) instead of evicting hot entries or growing memory unboundedly. Increment `digest_overflow_total: AtomicU64`.
  - Provide `reset_digests(&self)` (useful for tests and future `TRUNCATE TABLE performance_schema.events_statements_summary_by_digest`).

#### 3.1.5 `ObservabilityRegistry` (Cloneable `Arc` Handle)
```rust
#[derive(Clone, Debug)]
pub struct ObservabilityRegistry {
    inner: Arc<ObservabilityInner>,
}
```
Lock-free `AtomicU64` counters inside `ObservabilityInner`:
- Process lifecycle: `started_at: Instant`, `started_at_utc_us: i64`
- Connections: `connections_total`, `active_connections`, `max_used_connections` (updated via `fetch_max`), `rejected_connections_limit`, `auth_failures_total`, `aborted_clients_total`, `threads_running`
- Wire traffic: `bytes_received_total`, `bytes_sent_total`
- Commands / Queries:
  - `questions_total` (client queries via `COM_QUERY` / `COM_STMT_EXECUTE`)
  - `queries_total` (all executed commands including prepare/ping/init_db)
  - `errors_total`
  - `slow_queries_total`
  - `com_select`, `com_insert`, `com_update`, `com_delete`, `com_ddl`, `com_begin`, `com_commit`, `com_rollback`, `com_show`, `com_set`, `com_explain`, `com_admin`, `com_other`
  - `com_stmt_prepare`, `com_stmt_execute`, `com_stmt_close`, `com_stmt_reset`, `com_ping`, `com_init_db`, `com_reset_connection`
- Latency: `query_latency: LatencyHistogram`
- Slow log & digests:
  - `slow_query_threshold_ms: AtomicU64`
  - `slow_log_enabled: AtomicBool`
  - `slow_log_write_errors: AtomicU64`
  - `digest_overflow_total: AtomicU64`
  - `digests: Mutex<DigestTable>` (`L5a`)
  - `slow_log: Mutex<Option<SlowLogSink>>` (`L5b`)

Key methods:
- `ObservabilityRegistry::new(slow_log: Option<SlowQueryConfig>) -> io::Result<Self>`
- `ObservabilityRegistry::new_default() -> Self` (infallible, slow log off — used by standalone `Session` and tests)
- `record_connection_accepted(&self)` / `record_connection_closed(&self, aborted: bool)` / `record_connection_rejected(&self)` / `record_auth_failure(&self)`
- `record_bytes_in(&self, n: u64)` / `record_bytes_out(&self, n: u64)`
- `begin_running_query(&self) -> RunningQueryGuard` (RAII increments/decrements `threads_running` — panic-safe!)
- `record_query(&self, ev: QueryEvent<'_>)` — updates lock-free counters + histogram, records digest under `L5a`, and writes slow-query JSONL under `L5b` ONLY if `slow_log_enabled && duration_us >= threshold_us`!
- `snapshot_digests(&self) -> Vec<DigestSnapshot>` — returns sorted by `sum_timer_us DESC`
- `render_prometheus(&self, catalog: &SharedCatalog) -> String` — produces full Prometheus 0.0.4 exposition text (see Section 4.1)
- `global_status_rows(&self, catalog: &SharedCatalog) -> Vec<(&'static str, String)>` — produces sorted `SHOW GLOBAL STATUS` pairs (see Section 4.3)

---

### 3.2 Storage & Lock Instrumentation Edits

#### 3.2.1 `src/storage/pager.rs` — Lock-Free `PagerStats`
Add a shared atomic counter struct so `Pager` reports cache pressure without needing `L2` during scrapes:
```rust
#[derive(Debug, Default)]
pub struct PagerStats {
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub evictions: AtomicU64,
    pub dirty_evictions: AtomicU64,
    pub disk_reads: AtomicU64,
    pub disk_writes: AtomicU64,
    pub cached_pages: AtomicU64,
    pub max_cached_pages: AtomicU64,
    pub dirty_pages: AtomicU64,
    pub total_pages: AtomicU64,
    pub estimated_memory_bytes: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PagerMetrics {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub evictions: u64,
    pub dirty_evictions: u64,
    pub disk_reads: u64,
    pub disk_writes: u64,
    pub cached_pages: u64,
    pub max_cached_pages: u64,
    pub dirty_pages: u64,
    pub total_pages: u64,
    pub estimated_memory_bytes: u64,
}
```
Exact hook points inside `Pager`:
- Add field `stats: Arc<PagerStats>` to `Pager` (initialized in `Pager::open` with `max_cached_pages` and `total_pages`).
- Expose `pub fn stats_handle(&self) -> Arc<PagerStats>` and `pub fn metrics(&self) -> PagerMetrics`.
- In `Pager::read_page`:
  - Cache hit (`self.slot_index(page_id)` is `Some`): `self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);`
  - Cache miss: `self.stats.cache_misses.fetch_add(1, Ordering::Relaxed);` and after `self.store.read_page(...)`: `self.stats.disk_reads.fetch_add(1, Ordering::Relaxed);`
- In `Pager::insert_frame`:
  - When growing `self.frames`: update `cached_pages`, `estimated_memory_bytes`, and if `dirty` increment `dirty_pages`.
  - When evicting a CLOCK victim: `self.stats.evictions.fetch_add(1, Ordering::Relaxed);`. If victim was dirty and written out via `self.store.write_page`: `self.stats.dirty_evictions.fetch_add(1, Ordering::Relaxed); self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);` and adjust `dirty_pages`.
- In `Pager::write_page` / `publish_committed_pages` / `flush_dirty` / `allocate_page`:
  - Maintain `dirty_pages` (keep an exact `dirty_count: usize` field on `Pager` and store to `stats.dirty_pages` on transitions so `dirty_page_count()` also becomes O(1)!), `total_pages`, and increment `disk_writes` on every `self.store.write_page(...)`.

#### 3.2.2 `src/storage/tx.rs` — `WalMetrics` & Checkpoint Age
Extend `WalMetrics` (existing struct at `src/storage/tx.rs:685`) with:
```rust
pub struct WalMetrics {
    pub commits: u64,
    pub sync_calls: u64,
    pub group_batches: u64,
    pub wal_bytes_written: u64,
    pub wal_fpi_frames: u64,
    pub wal_delta_frames: u64,
    pub checkpoints: u64,
    pub wal_generation: u64,
    pub wal_len: u64,
    pub synced_lsn: u64,
    // --- Block O additions ---
    pub last_sync_us: u64,
    pub total_sync_us: u64,
    pub checkpoint_threshold_bytes: u64,
    pub checkpoint_age_bytes: u64,
    pub checkpoint_age_ms: u64,
    pub uncheckpointed_page_frames: u64,
    pub pending_commits: u64,
    pub pending_bytes: u64,
    pub halted: bool,
}
```
Exact hook points in `WalCoordinator`:
- Add `last_checkpoint_at: Instant` to `GroupState` (initialized to `Instant::now()` in `WalCoordinator::new`, reset to `Instant::now()` in `record_checkpoint_and_recycle`).
- In `wait_or_lead` after `wal.sync_data()`: accumulate `st.metrics.total_sync_us = st.metrics.total_sync_us.saturating_add(io_us)` and mirror `last_sync_us`.
- In `WalCoordinator::metrics(&self) -> WalMetrics`:
  - Populate `last_sync_us = st.last_sync_us`, `checkpoint_threshold_bytes = self.checkpoint_wal_bytes.load(Ordering::Acquire)`, `checkpoint_age_bytes = st.wal_len.saturating_sub(WAL_HEADER_SIZE as u64)`, `checkpoint_age_ms = if st.wal_len <= WAL_HEADER_SIZE as u64 { 0 } else { st.last_checkpoint_at.elapsed().as_millis() as u64 }`, `uncheckpointed_page_frames = st.uncheckpointed_page_frames`, `pending_commits = st.pending.len() as u64`, `pending_bytes = st.pending_bytes as u64`, `halted = st.halted_error.is_some()`.
  - Note: When WAL has no uncheckpointed writes (`wal_len <= WAL_HEADER_SIZE`), `checkpoint_age_bytes = 0` and `checkpoint_age_ms = 0` so an idle freshly-checkpointed server never triggers false checkpoint-age alerts!

#### 3.2.3 `src/storage/mod.rs` — `RecoveryMetrics` & Lock-Free Halted Flag
Add:
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecoveryMetrics {
    pub duration_us: u64,
    pub wal_generation: u64,
    pub checkpoint_lsn: u64,
    pub replayed_txs: u64,
    pub replayed_pages: u64,
    pub discarded_uncommitted_txs: u64,
    pub truncated_tail_bytes: u64,
}
```
Exact hook points in `PersistentStore`:
- In `PersistentStore::open_with_stores` (`src/storage/mod.rs:452`):
  - Capture `let recovery_start = Instant::now();` immediately before `wal::recover(...)`, stop right after `wal::recover(...)` returns `report`, compute `duration_us = recovery_start.elapsed().as_micros().min(u64::MAX as u128) as u64`.
  - Store `recovery_metrics: Arc<RecoveryMetrics>` and `halted_flag: Arc<AtomicBool>` on `PersistentStore`.
  - Whenever `self.halted_error = Some(...)` is assigned anywhere in `PersistentStore`, also call `self.halted_flag.store(true, Ordering::Release)`.
- Expose:
  - `pub fn pager_stats_handle(&self) -> Arc<PagerStats>`
  - `pub fn pager_metrics(&self) -> PagerMetrics`
  - `pub fn recovery_metrics(&self) -> RecoveryMetrics`
  - `pub fn recovery_metrics_handle(&self) -> Arc<RecoveryMetrics>`
  - `pub fn halted_flag_handle(&self) -> Arc<AtomicBool>`

#### 3.2.4 `src/storage/lock_mgr.rs` — Wait Duration & Bounded Lock Snapshots
Extend `LockManagerMetrics`:
- Add `pub total_lock_wait_us: u64` (and `pub max_lock_wait_us: u64`) accumulated whenever a waiter blocks on `Condvar::wait_timeout` in `acquire_with_timeout`!
- Also track per-query waited microseconds by returning waited duration from a helper `RowLockManager::acquire_with_timeout_timed(...) -> (AcquireResult, u64)` (keeping existing `acquire_with_timeout` signature intact so zero existing unit tests break!). `Session` accumulates the returned `u64` into `SessionStatusCounters::session_lock_wait_us`, so `protocol.rs` can measure exact per-query `lock_wait_us` deltas for both `events_statements_summary_by_digest.SUM_LOCK_TIME` and the slow-query JSONL `lock_wait_ms` field!
- Add bounded snapshot structs & methods for `performance_schema`:
  ```rust
  #[derive(Debug, Clone)]
  pub struct ActiveLockSnapshot {
      pub tx_id: u64,
      pub table: String,
      pub pk_display: String, // hex or safe key repr, truncated <= 128 chars
      pub mode: LockMode,
      pub status: &'static str, // "GRANTED" or "WAITING"
  }

  #[derive(Debug, Clone)]
  pub struct LockWaitSnapshot {
      pub requesting_tx_id: u64,
      pub blocking_tx_id: u64,
      pub table: String,
      pub pk_display: String,
  }
  ```
  - `pub fn snapshot_active_locks(&self, limit: usize) -> Vec<ActiveLockSnapshot>` (locks `L1`, collects at most `limit` granted + waiting entries, drops `L1`).
  - `pub fn snapshot_lock_waits(&self, limit: usize) -> Vec<LockWaitSnapshot>` (locks `L1`, walks `wait_for` edges up to `limit`, drops `L1`).

#### 3.2.5 `src/catalog.rs` — Lock-Free Observability Getters on `SharedCatalog`
Add cached `Arc` handles directly on `SharedCatalog` (initialized once in `SharedCatalog::from_catalog` without adding any mutex):
- `pager_stats: Option<Arc<PagerStats>>`
- `recovery_metrics: Option<Arc<RecoveryMetrics>>`
- `store_halted: Option<Arc<AtomicBool>>`
- `wal_coordinator: Option<Arc<WalCoordinator>>` (NOTE: check if `SharedCatalog` already caches `wal` — right now `SharedCatalog::wal_metrics()` locks `L2`! Caching `Option<Arc<WalCoordinator>>` directly on `SharedCatalog` lets `wal_metrics()` and `is_halted()` read `L3` / `AtomicBool` **WITHOUT EVER TOUCHING `L2`**! Verify `Catalog::store` is immutable after `SharedCatalog::from_catalog` — YES, `Catalog::open` creates `PersistentStore` once!).

New lock-free / non-`L2` methods on `SharedCatalog`:
- `pub fn pager_metrics(&self) -> Option<PagerMetrics>` (reads `Arc<PagerStats>` atomics — **zero locks**!)
- `pub fn recovery_metrics(&self) -> Option<RecoveryMetrics>` (reads `Arc<RecoveryMetrics>` — **zero locks**!)
- `pub fn is_halted(&self) -> bool` (checks `store_halted` atomic + `wal_coordinator.is_halted()` — **zero `L2` lock**!)
- Update `pub fn wal_metrics(&self) -> Option<WalMetrics>` to read via cached `self.wal_coordinator` directly (**zero `L2` lock**!).
- `pub fn snapshot_active_locks(&self, limit: usize) -> Vec<ActiveLockSnapshot>` (delegates to `self.lock_mgr`).
- `pub fn snapshot_lock_waits(&self, limit: usize) -> Vec<LockWaitSnapshot>` (delegates to `self.lock_mgr`).

---

### 3.3 NEW FILE: `src/metrics_http.rs` — Pure-Stdlib Loopback HTTP Server

Zero external crates. Hardened against malformed HTTP, oversized requests, slowloris, and unbounded thread spawning.

#### 3.3.1 Configuration & Limits
```rust
const MAX_HTTP_REQ_BYTES: usize = 8 * 1024;          // 8 KiB max request head
const MAX_METRICS_CONCURRENCY: usize = 8;            // hard cap on concurrent scrapers
const METRICS_READ_TIMEOUT: Duration = Duration::from_secs(2);
const METRICS_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const METRICS_THREAD_STACK_BYTES: usize = 256 * 1024; // matches release worker stack
```

#### 3.3.2 `MetricsHttpServer` Struct & Lifecycle
```rust
pub struct MetricsHttpServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}
```
- `MetricsHttpServer::bind(port: u16, catalog: SharedCatalog, registry: ObservabilityRegistry, server_shutdown: Arc<AtomicBool>) -> io::Result<Self>`:
  - Always binds `SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)`. Never `0.0.0.0`.
  - Spawns `"rustsql-metrics-accept"` thread with `METRICS_THREAD_STACK_BYTES`.
  - On each `accept()`:
    - Checks `shutdown.load(Ordering::Acquire)`.
    - Uses atomic `try_acquire_slot(&active_http, MAX_METRICS_CONCURRENCY)`: if full, writes `HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n` immediately and drops socket (no thread spawned!).
    - Spawns short-lived handler thread `"rustsql-metrics-req"` with `METRICS_THREAD_STACK_BYTES` (or handles synchronously with 2s timeout — spawning up to 8 bounded threads ensures one slow scraper cannot stall `/readyz` for Kubernetes probes!).
- `MetricsHttpServer::shutdown(&mut self)`:
  - Sets `shutdown = true`, performs `TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(250))` to wake `accept()`, joins `accept_thread`.
  - Implements `Drop` calling `self.shutdown()`.

#### 3.3.3 Request Parsing & Endpoint Routing
Read loop: reads chunks into a heap `Vec<u8>` up to `MAX_HTTP_REQ_BYTES` until `\r\n\r\n` (or `\n\n`) is found:
- EOF before complete request line -> drop silently.
- Exceeds `MAX_HTTP_REQ_BYTES` before `\r\n\r\n` -> `431 Request Header Fields Too Large`.
- Non-UTF-8 or malformed request line (not `METHOD TARGET HTTP/1.x`) -> `400 Bad Request`.
- Strip optional query string (`path = target.split('?').next().unwrap_or(target)`).
- Method != `GET` -> `405 Method Not Allowed` with `Allow: GET`.
- Routes:
  | Path | Status | Content-Type | Body |
  |---|---|---|---|
  | `/metrics` | `200 OK` | `text/plain; version=0.0.4; charset=utf-8` | `registry.render_prometheus(&catalog)` |
  | `/healthz` | `200 OK` | `application/json; charset=utf-8` | `{"status":"ok","uptime_seconds":<u64>}\n` |
  | `/readyz` | `200 OK` if `!server_shutdown && !catalog.is_halted()` else `503 Service Unavailable` | `application/json; charset=utf-8` | `{"status":"ready","halted":false,"uptime_seconds":<u64>}\n` or `{"status":"not_ready","halted":<bool>,"shutting_down":<bool>}\n` |
  | Anything else | `404 Not Found` | `text/plain; charset=utf-8` | `not found\n` |
- Every response sets:
  - `Content-Length: <body.len()>`
  - `Connection: close`
  - `Cache-Control: no-store`
  - `X-Content-Type-Options: nosniff`

---

### 3.4 Server, Protocol & CLI Integration

#### 3.4.1 `src/server.rs`
- Extend `ServerConfig`:
  - `pub metrics_port: Option<u16>` (default `None` — disabled unless explicitly configured)
  - `pub slow_query_log: Option<PathBuf>` (default `None`)
  - `pub long_query_time_ms: u64` (default `DEFAULT_LONG_QUERY_TIME_MS = 1000`)
  - Builder helpers: `.with_metrics_port(port: u16)`, `.with_slow_query_log(path: PathBuf)`, `.with_long_query_time_ms(ms: u64)`.
- In `LoopbackServer::bind_with_catalog`:
  - Create `ObservabilityRegistry::new(slow_cfg)?` (fails fast if slow-query log path cannot be opened/created!).
  - If `let Some(mport) = config.metrics_port`, bind `MetricsHttpServer::bind(mport, catalog.clone(), observability.clone(), Arc::clone(&shutdown))?`.
  - Pass `observability: ObservabilityRegistry` into `ConnectionContext`.
  - Record `observability.record_connection_rejected()` on `max_connections` rejection alongside `accept_telemetry.record_rejected_limit()`.
  - Add getters on `LoopbackServer`:
    - `pub fn observability(&self) -> &ObservabilityRegistry`
    - `pub fn metrics_addr(&self) -> Option<SocketAddr>`
  - In `LoopbackServer::shutdown`: also call `if let Some(mut m) = self.metrics_server.take() { m.shutdown(); }` BEFORE flushing catalog so `/readyz` reports `shutting_down` cleanly and the metrics port is released immediately!

#### 3.4.2 `src/main.rs`
Add three CLI flags to `rustsql serve` (and update `print_usage()`):
- `--metrics-port <PORT>` (`u16`, binds `127.0.0.1:<PORT>`, `0` allowed for ephemeral testing; omitted = disabled)
- `--slow-query-log <PATH>` (enables JSONL slow-query log at `<PATH>`)
- `--long-query-time-ms <MS>` (`u64`, default `1000`; `0` logs every query when `--slow-query-log` is set)
- Print `Metrics HTTP: http://127.0.0.1:<port>/metrics` on startup when enabled.

#### 3.4.3 `src/protocol.rs`
- Add `pub observability: ObservabilityRegistry` to `ConnectionContext`.
- On connection start in `serve_connection`:
  - Call `ctx.observability.record_connection_accepted()`. Use an RAII guard `ConnMetricsGuard` that calls `ctx.observability.record_connection_closed(aborted)` on drop (setting `aborted = false` only on clean `COM_QUIT`!).
  - On authentication failure: call `ctx.observability.record_auth_failure()`.
  - Attach `ctx.observability.clone()` to the connection's `Session` via `session.set_observability(ctx.observability.clone())` so `SHOW GLOBAL STATUS` and `performance_schema` queries executed on that connection see live server-wide metrics!
- Byte accounting:
  - After `read_packet` returns payload `pkt`: `let bytes_in = (pkt.len() + 4) as u64; ctx.observability.record_bytes_in(bytes_in); session.record_bytes_received(bytes_in);`
  - After writing `out_buf` to the stream: `let bytes_out = out_buf.len() as u64; ctx.observability.record_bytes_out(bytes_out); session.record_bytes_sent(bytes_out);`
- Command & Query instrumentation:
  - In `COM_QUERY`:
    - `let _run_guard = ctx.observability.begin_running_query();`
    - `let t0 = Instant::now();`
    - `let lock_wait_before = session.session_lock_wait_us();`
    - Execute `session.execute_one_wire(sql)`
    - Compute `duration_us = t0.elapsed().as_micros() as u64`, `lock_wait_us = session.session_lock_wait_us().saturating_sub(lock_wait_before)`, `rows_sent`, `rows_affected`, `errno`, `stmt_kind = classify_sql_statement(sql)` (fast O(1) first-keyword classifier — skips leading whitespace & comments, avoids extra parse!), `db = session.config().database.as_deref()`.
    - Call `ctx.observability.record_query(QueryEvent { ... })` and `session.record_session_query(stmt_kind, duration_us, is_error, is_slow)`.
  - In `COM_STMT_PREPARE`: increment `com_stmt_prepare`, `queries_total`, and `errors_total` on failure.
  - In `COM_STMT_EXECUTE`: same timing, `begin_running_query()`, `record_query(...)` (passing `command: "Execute"`, template `&decoded.sql` — NEVER bound parameter literals!), and `com_stmt_execute` counter!
  - In `COM_STMT_CLOSE`, `COM_STMT_RESET`, `COM_PING`, `COM_INIT_DB`, `COM_RESET_CONNECTION`: increment the corresponding `com_*` & `queries_total` counters.
  - **Fast-path overhead note:** `classify_sql_statement(sql)` inspects only the first SQL keyword (`SELECT`, `WITH`, `INSERT`, `REPLACE`, `UPDATE`, `DELETE`, `CREATE`, `ALTER`, `DROP`, `TRUNCATE`, `RENAME`, `BEGIN`, `START`, `COMMIT`, `ROLLBACK`, `SHOW`, `SET`, `EXPLAIN`, `DESCRIBE`, `DESC`, `GRANT`, `REVOKE`, `KILL`, `LOCK`, `UNLOCK`, `USE`) in `< 30 ns` with zero heap allocation!

---

### 3.5 SQL Surface: `SHOW STATUS`, Sysvars & `performance_schema`

#### 3.5.1 `src/ast.rs` & `src/parser.rs`
- In `src/ast.rs` (`enum Statement<'a>`):
  ```rust
  ShowStatus {
      global: bool,
      like: Option<String>,
  },
  ```
- In `src/parser.rs::parse_show` (around `L3147` right alongside `SHOW [GLOBAL|SESSION] VARIABLES`):
  - Support ALL four MySQL forms:
    - `SHOW STATUS [LIKE 'pattern']` (`global = false`, matching MySQL 8.4 default = SESSION)
    - `SHOW SESSION STATUS [LIKE 'pattern']` (`global = false`)
    - `SHOW LOCAL STATUS [LIKE 'pattern']` (`global = false`, MySQL alias for `SESSION`)
    - `SHOW GLOBAL STATUS [LIKE 'pattern']` (`global = true`)
  - Also allow `SHOW LOCAL VARIABLES [LIKE 'pattern']` as a clean alias for `SHOW SESSION VARIABLES`!
  - Update the unsupported `SHOW` error message at `L3173` to include `SHOW STATUS`.

#### 3.5.2 `src/exec.rs` & `src/session.rs` — System Variables
Add 3 read/configure sysvars to `SessionConfig`, `exec::list_sysvars`, `exec::eval_sysvar`, and `session::exec_set_var`:
- `long_query_time`: `f64` / `u64` milliseconds (`long_query_time_ms: Option<u64>` on `SessionConfig` — `None` inherits server default; formatted as fixed 6-decimal seconds like `"1.000000"` matching MySQL 8.4!).
  - `SET [SESSION] long_query_time = <num>` accepts non-negative integer/decimal/float seconds (`0.0` to `31536000.0`, rejects negative / NaN / Inf with `1232 / 42000`).
  - `SET GLOBAL long_query_time = <num>` requires `SUPER` privilege (else `1227 / 42000`) and updates `ObservabilityRegistry::set_long_query_time_ms(...)` atomically!
- `slow_query_log`: read-only `"ON"` / `"OFF"` (reflects whether server started with `--slow-query-log`); attempting `SET slow_query_log = ...` fails explicitly with `1238 / HY000` (read-only variable) — never silently ignored!
- `slow_query_log_file`: read-only string — returns configured filename ONLY when session has `SUPER` (or unauthenticated local session), and `""` (empty) for non-`SUPER` users (prevents leaking host filesystem paths!). Attempting `SET slow_query_log_file = ...` ALWAYS fails with `1238 / HY000` (security invariant: prevents arbitrary file write from SQL!).

#### 3.5.3 `src/session.rs` — `SHOW [GLOBAL|SESSION] STATUS`
- Add `SessionStatusCounters` struct directly on `Session` (`questions`, `queries`, `slow_queries`, `errors`, `bytes_received`, `bytes_sent`, `com_select`, `com_insert`, `com_update`, `com_delete`, `com_ddl`, `com_begin`, `com_commit`, `com_rollback`, `com_show`, `com_set`, `com_explain`, `com_admin`, `com_other`, `com_stmt_prepare`, `com_stmt_execute`, `session_lock_wait_us`, `started_at: Instant`).
- Add `observability: Option<ObservabilityRegistry>` to `Session` (attached by `protocol.rs`; when `None` in standalone CLI/unit-test `Session`, `SHOW GLOBAL STATUS` falls back to `Session`'s own counters + `Catalog`'s storage/WAL/MVCC/lock metrics so `SHOW GLOBAL STATUS` works identically in embedded Rust tests too!).
- Implement `Session::exec_show_status(&self, global: bool, like: Option<&str>) -> QueryOutput`:
  - Returns exact 2-column MySQL schema:
    - `Variable_name` (`ColumnType::Varchar(64)`, not null)
    - `Value` (`ColumnType::Varchar(1024)`, nullable)
  - Filters by `sql_like_match(name, pat, '\\')` when `like` is `Some` (case-insensitive matching MySQL `SHOW STATUS LIKE`!).
  - Sorted alphabetically by `Variable_name`.
  - Wire `Statement::ShowStatus { .. }` in ALL dispatch points in `src/session.rs` (search for `Statement::ShowVariables` — there are 3 match arms: privilege check, `prepare_statement` column metadata, and execution!).

#### 3.5.4 `src/catalog.rs` & `src/session.rs` — Virtual `performance_schema` Database
Mirror the battle-tested `INFORMATION_SCHEMA` virtual table architecture (`build_information_schema_tables` at `src/session.rs:9703`):

1. **Reserved Database Name (`src/catalog.rs:94`):**
   - Keep `is_reserved_database_name(db: &str) -> bool` returning `true` for BOTH `"information_schema"` AND `"performance_schema"` (case-insensitive) — blocks `CREATE DATABASE performance_schema`, `DROP DATABASE performance_schema`, and any DDL/DML targeting `performance_schema.*` (`1044 / 42000`!).
   - Helper `is_performance_schema_name(schema: Option<&str>) -> bool`.

2. **Privilege & Visibility Policy (Strict Fail-Closed):**
   - `USE performance_schema`, `SHOW TABLES FROM performance_schema`, `DESCRIBE performance_schema.<tbl>`, and `SELECT ... FROM performance_schema.<tbl>` are allowed ONLY when:
     - `self.account_store` is `None` (local embedded/CLI session), OR
     - the authenticated user holds `Privilege::Super` (i.e. `root` or granted `SUPER`).
   - Any non-`SUPER` authenticated user targeting `performance_schema` receives `SqlError::db_access_denied(...)` (`1044 / 42000`).
   - In `SHOW DATABASES`: include `"performance_schema"` ONLY for `SUPER` / unauthenticated sessions (never for unprivileged users).
   - **Existing Test Impact Note (IMPORTANT!):** In `tests/block_b4_multi_db.rs`, unprivileged user `dev` (`L1108`) is unaffected! Root/unauthenticated `SHOW DATABASES` exact-equality assertions at `tests/block_b4_multi_db.rs` lines `148`, `262`, `293`, `1967`, `2459`, `2504` (and `tests/block_b1_subqueries_union_orm.rs:785` if exact) MUST be updated to expect `"performance_schema"` alongside `"information_schema"` (verify via `cargo test --test block_b4_multi_db --test block_b1_subqueries_union_orm`).

3. **6 Virtual Tables in `build_performance_schema_tables(...)`:**
   - **`performance_schema.events_statements_summary_by_digest`**
     | Column | Type | Notes |
     |---|---|---|
     | `SCHEMA_NAME` | `VARCHAR(64)` | Nullable default schema |
     | `DIGEST` | `VARCHAR(64)` | 32-char lowercase hex SHA-256 prefix |
     | `DIGEST_TEXT` | `TEXT` | Normalized SQL with literals replaced by `?` (`<= 1024 B`) |
     | `COUNT_STAR` | `BIGINT` | Total executions |
     | `SUM_TIMER_WAIT` | `BIGINT` | Total duration in picoseconds (`us * 1_000_000`, matching MySQL 8.4!) |
     | `MIN_TIMER_WAIT` | `BIGINT` | Min duration in picoseconds |
     | `AVG_TIMER_WAIT` | `BIGINT` | Avg duration in picoseconds |
     | `MAX_TIMER_WAIT` | `BIGINT` | Max duration in picoseconds |
     | `SUM_LOCK_TIME` | `BIGINT` | Total lock wait in picoseconds |
     | `SUM_ERRORS` | `BIGINT` | Total failed executions |
     | `SUM_ROWS_AFFECTED` | `BIGINT` | Total rows affected |
     | `SUM_ROWS_SENT` | `BIGINT` | Total rows sent |
     | `FIRST_SEEN` | `DATETIME(6)` | UTC timestamp |
     | `LAST_SEEN` | `DATETIME(6)` | UTC timestamp |
   - **`performance_schema.data_locks`** (bounded to `1024` rows from `RowLockManager::snapshot_active_locks`)
     | Column | Type | Notes |
     |---|---|---|
     | `ENGINE` | `VARCHAR(32)` | `"RustSQL"` |
     | `ENGINE_TRANSACTION_ID` | `BIGINT` | Internal tx id |
     | `OBJECT_SCHEMA` | `VARCHAR(64)` | Database name |
     | `OBJECT_NAME` | `VARCHAR(64)` | Table name |
     | `LOCK_TYPE` | `VARCHAR(32)` | `"RECORD"` |
     | `LOCK_MODE` | `VARCHAR(32)` | `"S"` or `"X"` |
     | `LOCK_STATUS` | `VARCHAR(32)` | `"GRANTED"` or `"WAITING"` |
     | `LOCK_DATA` | `VARCHAR(128)` | Safe encoded key display |
   - **`performance_schema.data_lock_waits`** (bounded to `1024` rows from `RowLockManager::snapshot_lock_waits`)
     | Column | Type | Notes |
     |---|---|---|
     | `ENGINE` | `VARCHAR(32)` | `"RustSQL"` |
     | `REQUESTING_ENGINE_TRANSACTION_ID` | `BIGINT` | Blocked tx id |
     | `BLOCKING_ENGINE_TRANSACTION_ID` | `BIGINT` | Holder tx id |
     | `OBJECT_SCHEMA` | `VARCHAR(64)` | Database name |
     | `OBJECT_NAME` | `VARCHAR(64)` | Table name |
     | `LOCK_DATA` | `VARCHAR(128)` | Contended key display |
   - **`performance_schema.global_status`** & **`performance_schema.session_status`**
     | Column | Type | Notes |
     |---|---|---|
     | `VARIABLE_NAME` | `VARCHAR(64)` | Identical keys to `SHOW GLOBAL/SESSION STATUS` |
     | `VARIABLE_VALUE` | `VARCHAR(1024)` | Identical values to `SHOW GLOBAL/SESSION STATUS` |
   - **`performance_schema.rustsql_storage_metrics`**
     | Column | Type | Notes |
     |---|---|---|
     | `SUBSYSTEM` | `VARCHAR(32)` | `"pager"`, `"wal"`, `"mvcc"`, `"locks"`, `"recovery"` |
     | `METRIC_NAME` | `VARCHAR(64)` | Exact metric name |
     | `METRIC_VALUE` | `VARCHAR(64)` | Formatted numeric/status string |
     | `UNIT` | `VARCHAR(16)` | `"bytes"`, `"pages"`, `"seconds"`, `"count"`, `"ratio"`, `"bool"` |

4. **`src/lib.rs` Exports & `COMPATIBILITY.md`:**
   - Export `pub mod metrics_http;` and `pub mod observability;`, plus public types (`ObservabilityRegistry`, `SlowQueryConfig`, `LatencyHistogramSnapshot`, `DigestSnapshot`, `PagerMetrics`, `RecoveryMetrics`, `MetricsHttpServer`).
   - Update `COMPATIBILITY.md` with a dedicated **Observability & Diagnostics** section documenting `/metrics`, `/healthz`, `/readyz`, `--slow-query-log`, `--long-query-time-ms`, `SHOW [GLOBAL|SESSION] STATUS`, and `performance_schema.*`.

---

## 4. Exact Output Contracts

### 4.1 Complete Prometheus Metric Catalog (`GET /metrics`, format `0.0.4`)

Every metric MUST have `# HELP` and `# TYPE` lines, base SI units (`_seconds`, `_bytes`, `_total`), deterministic alphabetical ordering, and valid Prometheus exposition syntax (`+Inf` bucket, `NaN`-free values):

| Metric Name | Type | Labels | Source |
|---|---|---|---|
| `rustsql_up` | `gauge` | — | Always `1` when serving |
| `rustsql_uptime_seconds` | `gauge` | — | `registry.started_at.elapsed().as_secs_f64()` |
| `rustsql_ready` | `gauge` | — | `1` if `!halted && !shutting_down`, else `0` |
| `rustsql_connections_active` | `gauge` | — | `active_connections` |
| `rustsql_connections_max_used` | `gauge` | — | `max_used_connections` |
| `rustsql_connections_total` | `counter` | — | `connections_total` |
| `rustsql_connections_rejected_total` | `counter` | — | `rejected_connections_limit` |
| `rustsql_auth_failures_total` | `counter` | — | `auth_failures_total` |
| `rustsql_aborted_clients_total` | `counter` | — | `aborted_clients_total` |
| `rustsql_threads_running` | `gauge` | — | `threads_running` |
| `rustsql_network_bytes_received_total` | `counter` | — | `bytes_received_total` |
| `rustsql_network_bytes_sent_total` | `counter` | — | `bytes_sent_total` |
| `rustsql_queries_total` | `counter` | `command="select\|insert\|update\|delete\|ddl\|begin\|commit\|rollback\|show\|set\|explain\|admin\|other"` | `com_*` (counts both `COM_QUERY` and `COM_STMT_EXECUTE` by classified SQL kind) |
| `rustsql_prepared_commands_total` | `counter` | `op="prepare\|execute\|close\|reset"` | `com_stmt_*` |
| `rustsql_query_errors_total` | `counter` | — | `errors_total` |
| `rustsql_slow_queries_total` | `counter` | — | `slow_queries_total` |
| `rustsql_slow_log_write_errors_total` | `counter` | — | `slow_log_write_errors` |
| `rustsql_digest_table_entries` | `gauge` | — | Current count in `DigestTable` (`<= 1024`) |
| `rustsql_digest_overflow_total` | `counter` | — | `digest_overflow_total` |
| `rustsql_query_duration_seconds` | `histogram` | `le="0.0001\|...\|60\|+Inf"` | `LatencyHistogram` (`_bucket`, `_sum`, `_count`) |
| `rustsql_locks_active` | `gauge` | — | `LockManagerMetrics::active_locks` |
| `rustsql_locks_waiting` | `gauge` | — | `LockManagerMetrics::active_waiters` |
| `rustsql_lock_waits_total` | `counter` | — | `LockManagerMetrics::total_lock_waits` |
| `rustsql_lock_wait_duration_seconds_total` | `counter` | — | `LockManagerMetrics::total_lock_wait_us / 1e6` |
| `rustsql_lock_deadlocks_total` | `counter` | — | `LockManagerMetrics::deadlocks_detected` |
| `rustsql_lock_timeouts_total` | `counter` | — | `LockManagerMetrics::lock_wait_timeouts` |
| `rustsql_mvcc_active_snapshots` | `gauge` | — | `MvccMetrics::active_snapshots` |
| `rustsql_mvcc_retained_chains` | `gauge` | — | `MvccMetrics::retained_chains` |
| `rustsql_mvcc_retained_undo_entries` | `gauge` | — | `MvccMetrics::retained_undo_entries` |
| `rustsql_mvcc_retained_undo_bytes` | `gauge` | — | `MvccMetrics::retained_undo_bytes` |
| `rustsql_mvcc_undo_budget_bytes` | `gauge` | — | `DEFAULT_MAX_UNDO_BYTES` |
| `rustsql_mvcc_staged_commits` | `gauge` | — | `MvccMetrics::staged_commits` |
| `rustsql_pager_cache_hits_total` | `counter` | — | `PagerMetrics::cache_hits` *(when persistent)* |
| `rustsql_pager_cache_misses_total` | `counter` | — | `PagerMetrics::cache_misses` |
| `rustsql_pager_evictions_total` | `counter` | — | `PagerMetrics::evictions` |
| `rustsql_pager_dirty_evictions_total` | `counter` | — | `PagerMetrics::dirty_evictions` |
| `rustsql_pager_disk_reads_total` | `counter` | — | `PagerMetrics::disk_reads` |
| `rustsql_pager_disk_writes_total` | `counter` | — | `PagerMetrics::disk_writes` |
| `rustsql_pager_cached_pages` | `gauge` | — | `PagerMetrics::cached_pages` |
| `rustsql_pager_capacity_pages` | `gauge` | — | `PagerMetrics::max_cached_pages` |
| `rustsql_pager_dirty_pages` | `gauge` | — | `PagerMetrics::dirty_pages` |
| `rustsql_pager_total_pages` | `gauge` | — | `PagerMetrics::total_pages` |
| `rustsql_pager_memory_bytes` | `gauge` | — | `PagerMetrics::estimated_memory_bytes` |
| `rustsql_wal_size_bytes` | `gauge` | — | `WalMetrics::wal_len` |
| `rustsql_wal_bytes_written_total` | `counter` | — | `WalMetrics::wal_bytes_written` |
| `rustsql_wal_commits_total` | `counter` | — | `WalMetrics::commits` |
| `rustsql_wal_sync_calls_total` | `counter` | — | `WalMetrics::sync_calls` |
| `rustsql_wal_group_batches_total` | `counter` | — | `WalMetrics::group_batches` |
| `rustsql_wal_fpi_frames_total` | `counter` | — | `WalMetrics::wal_fpi_frames` |
| `rustsql_wal_delta_frames_total` | `counter` | — | `WalMetrics::wal_delta_frames` |
| `rustsql_wal_last_sync_seconds` | `gauge` | — | `WalMetrics::last_sync_us / 1e6` |
| `rustsql_wal_sync_duration_seconds_total` | `counter` | — | `WalMetrics::total_sync_us / 1e6` |
| `rustsql_wal_checkpoints_total` | `counter` | — | `WalMetrics::checkpoints` |
| `rustsql_wal_checkpoint_age_bytes` | `gauge` | — | `WalMetrics::checkpoint_age_bytes` |
| `rustsql_wal_checkpoint_age_seconds` | `gauge` | — | `WalMetrics::checkpoint_age_ms / 1e3` |
| `rustsql_wal_checkpoint_threshold_bytes` | `gauge` | — | `WalMetrics::checkpoint_threshold_bytes` |
| `rustsql_wal_pending_commits` | `gauge` | — | `WalMetrics::pending_commits` |
| `rustsql_wal_halted` | `gauge` | — | `1` if `WalMetrics::halted`, else `0` |
| `rustsql_recovery_duration_seconds` | `gauge` | — | `RecoveryMetrics::duration_us / 1e6` |
| `rustsql_recovery_replayed_txs` | `gauge` | — | `RecoveryMetrics::replayed_txs` |
| `rustsql_recovery_replayed_pages` | `gauge` | — | `RecoveryMetrics::replayed_pages` |
| `rustsql_recovery_discarded_uncommitted_txs` | `gauge` | — | `RecoveryMetrics::discarded_uncommitted_txs` |
| `rustsql_recovery_truncated_tail_bytes` | `gauge` | — | `RecoveryMetrics::truncated_tail_bytes` |

*(When running in pure in-memory mode without a `PersistentStore`, pager/WAL/recovery gauges emit `0` cleanly so Prometheus dashboards never break with missing series!)*

### 4.2 `SHOW [GLOBAL | SESSION] STATUS` Variable Catalog

| Variable_name | Scope | Value Source |
|---|---|---|
| `Aborted_clients` | Global | `aborted_clients_total` |
| `Aborted_connects` | Global | `auth_failures_total + rejected_connections_limit` |
| `Bytes_received` | Global / Session | Wire bytes read |
| `Bytes_sent` | Global / Session | Wire bytes written |
| `Com_admin` | Global / Session | Admin/DCL statements |
| `Com_begin` | Global / Session | `BEGIN` / `START TRANSACTION` |
| `Com_commit` | Global / Session | `COMMIT` |
| `Com_ddl` | Global / Session | `CREATE` / `ALTER` / `DROP` / `TRUNCATE` / `RENAME` |
| `Com_delete` | Global / Session | `DELETE` |
| `Com_explain` | Global / Session | `EXPLAIN` |
| `Com_insert` | Global / Session | `INSERT` / `REPLACE` |
| `Com_rollback` | Global / Session | `ROLLBACK` |
| `Com_select` | Global / Session | `SELECT` / `WITH ... SELECT` |
| `Com_set` | Global / Session | `SET` |
| `Com_show` | Global / Session | `SHOW` |
| `Com_stmt_execute` | Global / Session | `COM_STMT_EXECUTE` |
| `Com_stmt_prepare` | Global / Session | `COM_STMT_PREPARE` |
| `Com_update` | Global / Session | `UPDATE` |
| `Connections` | Global | `connections_total` |
| `Innodb_buffer_pool_pages_data` | Global | `PagerMetrics::cached_pages` |
| `Innodb_buffer_pool_pages_dirty` | Global | `PagerMetrics::dirty_pages` |
| `Innodb_buffer_pool_pages_free` | Global | `max_cached_pages.saturating_sub(cached_pages)` |
| `Innodb_buffer_pool_pages_total` | Global | `PagerMetrics::max_cached_pages` |
| `Innodb_buffer_pool_read_requests` | Global | `cache_hits + cache_misses` |
| `Innodb_buffer_pool_reads` | Global | `PagerMetrics::disk_reads` |
| `Innodb_row_lock_current_waits` | Global | `LockManagerMetrics::active_waiters` |
| `Innodb_row_lock_time` | Global | `total_lock_wait_us / 1000` (milliseconds, matching MySQL!) |
| `Innodb_row_lock_waits` | Global | `LockManagerMetrics::total_lock_waits` |
| `Max_used_connections` | Global | `max_used_connections` |
| `Queries` | Global / Session | All client commands executed |
| `Questions` | Global / Session | Client SQL statements (`COM_QUERY` + `COM_STMT_EXECUTE`) |
| `Rustsql_mvcc_active_snapshots` | Global | `MvccMetrics::active_snapshots` |
| `Rustsql_mvcc_undo_bytes` | Global | `MvccMetrics::retained_undo_bytes` |
| `Rustsql_pager_evictions` | Global | `PagerMetrics::evictions` |
| `Rustsql_recovery_duration_ms` | Global | `RecoveryMetrics::duration_us / 1000` |
| `Rustsql_wal_checkpoint_age_bytes` | Global | `WalMetrics::checkpoint_age_bytes` |
| `Rustsql_wal_checkpoint_age_ms` | Global | `WalMetrics::checkpoint_age_ms` |
| `Rustsql_wal_checkpoints` | Global | `WalMetrics::checkpoints` |
| `Rustsql_wal_size_bytes` | Global | `WalMetrics::wal_len` |
| `Slow_queries` | Global / Session | Queries exceeding `long_query_time` |
| `Threads_connected` | Global | `active_connections` |
| `Threads_running` | Global | `threads_running` |
| `Uptime` | Global / Session | Elapsed seconds since server / session start |

---

## 5. Phased Execution Plan (Conflict-Free Parallel Waves)

An implementing agent (or multi-agent swarm) can execute Block O in **4 clean waves** with zero file collisions inside each wave:

### Wave 1 — Core Engine & Storage Instrumentation (Parallel)
- **Track 1A (`src/observability.rs` — new file):**
  - Implement `LatencyHistogram`, `StatementKind`, `classify_sql_statement`, `normalize_sql_digest`, `DigestTable` (1024 cap + `<OVERFLOW>`), `SlowLogSink` (JSONL + `sanitize_sql_for_processlist` + 64 MiB rotation + non-fatal I/O), `ObservabilityRegistry`, `render_prometheus`, `global_status_rows`, and unit tests for histogram monotonicity, digest normalization, password redaction, and JSON escaping.
- **Track 1B (`src/storage/pager.rs`, `src/storage/tx.rs`, `src/storage/mod.rs`, `src/storage/lock_mgr.rs`, `src/catalog.rs`):**
  - Add `PagerStats` / `PagerMetrics` to `Pager`.
  - Extend `WalMetrics` with sync latency, checkpoint age bytes/ms, pending commits, and halted state.
  - Record `RecoveryMetrics` & lock-free `halted_flag` in `PersistentStore::open_with_stores`.
  - Add `total_lock_wait_us`, per-tx lock-wait accumulation, and bounded `snapshot_active_locks`/`snapshot_lock_waits` to `RowLockManager`.
  - Cache `Arc<PagerStats>`, `Arc<RecoveryMetrics>`, `Arc<AtomicBool>`, and `Arc<WalCoordinator>` on `SharedCatalog` for lock-free / non-`L2` telemetry reads.

### Wave 2 — HTTP Endpoint, Server Lifecycle & Protocol Hooks (Parallel)
- **Track 2A (`src/metrics_http.rs` — new file, `src/server.rs`, `src/main.rs`):**
  - Build pure-stdlib loopback `MetricsHttpServer` (`/metrics`, `/healthz`, `/readyz`, 8 KiB req cap, 8-conn concurrency cap, 2s timeouts, clean shutdown).
  - Wire `metrics_port`, `slow_query_log`, `long_query_time_ms` into `ServerConfig`, `LoopbackServer`, and `rustsql serve` CLI.
- **Track 2B (`src/protocol.rs`):**
  - Wire `ObservabilityRegistry` into `ConnectionContext` and `serve_connection`: active/max/rejected/auth-fail/aborted connection tracking, wire bytes in/out, `COM_QUERY` & `COM_STMT_EXECUTE` timing + lock-wait delta + slow-query + digest recording, `COM_STMT_PREPARE`/other command counts, and `Session::set_observability(...)`.

### Wave 3 — SQL Surface (`SHOW STATUS`, Sysvars & `performance_schema`)
- **Track 3A (`src/ast.rs`, `src/parser.rs`, `src/exec.rs`, `src/session.rs`, `src/lib.rs`, `COMPATIBILITY.md`):**
  - Add `Statement::ShowStatus { global, like }` + parser support (`SHOW [GLOBAL|SESSION|LOCAL] STATUS [LIKE ...]`).
  - Add `SessionStatusCounters` + `exec_show_status` + `long_query_time`, `slow_query_log`, `slow_query_log_file` sysvars.
  - Add reserved `performance_schema` database (`SUPER`/local-only) with 6 virtual tables (`events_statements_summary_by_digest`, `data_locks`, `data_lock_waits`, `global_status`, `session_status`, `rustsql_storage_metrics`).
  - Update exact root `SHOW DATABASES` test expectations in `tests/block_b4_multi_db.rs` (and `tests/block_b1_subqueries_union_orm.rs` if affected).
  - Export new modules/types in `src/lib.rs` and document Block O in `COMPATIBILITY.md`.

### Wave 4 — Integration Test Suite, Adversarial Audit & Performance Gate
- **Track 4A (`tests/block_o_observability.rs` — new file):**
  - Write full end-to-end integration test suite covering all 14 scenarios in Section 6.1.
- **Track 4B (Adversarial Security & Lock-Order Review + Benchmark Gate):**
  - Audit every new lock acquisition against `L0..L4 -> L5`, verify zero secret leakage, verify `size_of::<Value>() == 32`, verify `< 1–2%` OLTP overhead, and run all mandatory quality gates (Section 6.2).

---

## 6. Verification Plan & Expected Results

### 6.1 Required Integration Tests (`tests/block_o_observability.rs`)
Every single scenario below MUST be implemented and passing:

1. **`test_prometheus_metrics_format_and_live_counters`**:
   - Start `LoopbackServer` with persistent `data_dir` and `.with_metrics_port(0)`.
   - Connect via wire client, execute `CREATE TABLE`, `INSERT`, `SELECT`, `UPDATE`, `DELETE`, a failing query (`1054`), and a prepared `COM_STMT_EXECUTE`.
   - `GET /metrics` over TCP -> verify `200 OK`, `Content-Type: text/plain; version=0.0.4; charset=utf-8`, parse every non-comment line for valid Prometheus grammar, assert monotonic histogram buckets (`le` non-decreasing and `+Inf == _count`), and assert exact `rustsql_queries_total{command="select"} >= 1`, `rustsql_query_errors_total >= 1`, `rustsql_connections_total >= 1`, `rustsql_network_bytes_received_total > 0`, `rustsql_network_bytes_sent_total > 0`.
2. **`test_healthz_and_readyz_endpoints`**:
   - Assert `GET /healthz` returns `200 OK` JSON with `"status":"ok"`.
   - Assert `GET /readyz` returns `200 OK` JSON with `"status":"ready"` while healthy.
   - Verify `readyz` flips to `503 Service Unavailable` when the underlying store/WAL enters halted state (via `FaultWalStore` sync failure) — AND responds immediately without blocking!
3. **`test_metrics_http_hardening`**:
   - Assert `POST /metrics` -> `405 Method Not Allowed`.
   - Assert `GET /nonexistent` -> `404 Not Found`.
   - Assert `> 8 KiB` request header -> `431 Request Header Fields Too Large`.
   - Assert invalid UTF-8 / malformed request line -> `400 Bad Request`.
   - Assert > `MAX_METRICS_CONCURRENCY` (8) simultaneous slow connections get fast `503` without deadlocking or leaking threads, and server shuts down cleanly on `LoopbackServer::shutdown()`.
   - Assert metrics endpoint is **disabled** (returns `metrics_addr() == None`) when `--metrics-port` is omitted.
4. **`test_slow_query_log_threshold_jsonl_and_redaction`**:
   - Start server with `.with_slow_query_log(path).with_long_query_time_ms(0)`.
   - Execute normal `SELECT`, a `CREATE USER 'sec_u' IDENTIFIED BY 'TopSecretPass#99'`, a `ALTER USER 'sec_u' IDENTIFIED BY 'NewSecret#88'`, a prepared `SELECT ... WHERE id = ?` with sensitive string param `'SSN-123-45-6789'`, and a query with embedded newlines/quotes (`SELECT 'a\n"b'`).
   - Read every line of the slow-query file:
     - Verify every line is valid single-line JSON (parseable with `crate::json::parse_json`!).
     - Assert `"TopSecretPass#99"`, `"NewSecret#88"`, and `"SSN-123-45-6789"` appear **ZERO** times anywhere in the file!
     - Assert threshold filtering works (`SET SESSION long_query_time = 60` suppresses fast queries; `SET SESSION long_query_time = 0` logs them).
     - Assert `SET GLOBAL slow_query_log_file = '/tmp/pwn'` fails with `1238 / HY000`.
5. **`test_slow_query_log_rotation_and_non_fatal_io`**:
   - Configure tiny `max_file_bytes` (e.g. `2048` bytes) via unit test on `ObservabilityRegistry`: write enough slow records to trigger rotation, verify `<path>.1` exists and `<path>` stays bounded under `2 * max_file_bytes`.
6. **`test_sql_digest_normalization_and_bounded_overflow`**:
   - Verify `SELECT * FROM users WHERE email = 'alice@example.com' AND id IN (1, 2, 3)` and `SELECT * FROM users WHERE email = 'bob@example.com' AND id IN (9, 8)` produce the **exact same digest hash** and contain neither email nor IDs in `DIGEST_TEXT`.
   - Insert `1200` distinct table-name queries into `ObservabilityRegistry` and verify `DigestTable` stays strictly bounded at `<= 1024` entries + `<OVERFLOW>` bucket and `digest_overflow_total >= 176`.
7. **`test_show_status_global_session_and_like`**:
   - Connect two concurrent wire clients `A` and `B`.
   - Run 5 `SELECT`s on `A` and 1 `SELECT` on `B`.
   - Verify `SHOW SESSION STATUS LIKE 'Com_select'` differs cleanly per session (`A` vs `B`), while `SHOW GLOBAL STATUS LIKE 'Com_select'` equals the sum across both connections!
   - Verify `SHOW STATUS` defaults to `SESSION`, `SHOW LOCAL STATUS` aliases `SESSION`, and `SHOW GLOBAL STATUS LIKE 'Innodb_%'` returns buffer pool and row lock counters.
8. **`test_performance_schema_tables_and_privilege_isolation`**:
   - As `root` (`SUPER`): query `performance_schema.events_statements_summary_by_digest`, `performance_schema.global_status`, `performance_schema.session_status`, `performance_schema.rustsql_storage_metrics`, and verify `SHOW TABLES FROM performance_schema` and `USE performance_schema`.
   - As an unprivileged user `app_user` (without `SUPER`): verify `USE performance_schema`, `SELECT * FROM performance_schema.events_statements_summary_by_digest`, and `SELECT * FROM performance_schema.data_locks` ALL fail with `1044 / 42000` (zero cross-tenant leakage!), while `SHOW STATUS` and `SHOW GLOBAL STATUS` still succeed!
   - Verify `CREATE TABLE performance_schema.evil (id INT)` and `DROP DATABASE performance_schema` fail with `1044 / 42000`.
9. **`test_live_lock_waits_and_data_locks_observability`**:
   - Start Tx1 (`BEGIN; SELECT * FROM t WHERE id = 1 FOR UPDATE;`), hold lock while Tx2 attempts `UPDATE t SET v = 2 WHERE id = 1` (blocks briefly, then either completes when Tx1 commits or times out with `1205`).
   - While Tx2 is waiting, query `performance_schema.data_locks`, `performance_schema.data_lock_waits`, and `GET /metrics`:
     - Verify `rustsql_locks_active >= 1`, `rustsql_locks_waiting >= 1`, `data_locks` shows both `GRANTED` and `WAITING` rows, and `data_lock_waits` shows `(requesting_tx, blocking_tx)`.
   - After commit/timeout, verify `rustsql_lock_waits_total >= 1` and `rustsql_lock_wait_duration_seconds_total > 0.0`.
10. **`test_pager_cache_pressure_metrics`**:
    - Open persistent `Catalog` with tiny cache (`max_cached_pages = 8`), insert enough rows to span `> 30` pages, then scan repeatedly.
    - Verify `rustsql_pager_cache_misses_total > 0`, `rustsql_pager_cache_hits_total > 0`, `rustsql_pager_evictions_total > 0`, `rustsql_pager_disk_reads_total > 0`, `rustsql_pager_disk_writes_total > 0`, `rustsql_pager_cached_pages <= 8`, and `rustsql_pager_capacity_pages == 8`.
11. **`test_wal_checkpoint_age_and_recovery_duration`**:
    - Write committed transactions without checkpointing -> assert `rustsql_wal_size_bytes > 32`, `rustsql_wal_checkpoint_age_bytes > 0`, `rustsql_wal_commits_total > 0`, `rustsql_wal_sync_calls_total > 0`.
    - Trigger explicit `catalog.checkpoint()` -> assert `rustsql_wal_checkpoints_total >= 1` and `rustsql_wal_checkpoint_age_bytes == 0`.
    - Simulate uncheckpointed WAL + reopen `PersistentStore` -> assert `rustsql_recovery_replayed_txs >= 1`, `rustsql_recovery_replayed_pages >= 1`, and `rustsql_recovery_duration_seconds >= 0.0` (and `RecoveryMetrics::duration_us` recorded cleanly).
12. **`test_metrics_scrape_does_not_block_behind_l2`**:
    - Hold `SharedCatalog::lock()` (`L2`) on a helper thread while performing `GET /metrics` and `GET /readyz` from another thread -> assert both HTTP requests return `200 OK` within `< 200 ms` while `L2` is still held! (Directly verifies the non-blocking lock-order invariant!)
13. **`test_auth_failure_and_max_connections_metrics`**:
    - Attempt login with wrong password -> assert `rustsql_auth_failures_total == 1` and `Aborted_connects >= 1`.
    - Exceed `--max-connections 2` -> assert `rustsql_connections_rejected_total >= 1` and `Max_used_connections == 2`.
14. **`test_concurrent_scrape_and_oltp_stress`**:
    - Spawn 8 worker threads executing mixed DML/SELECT queries + 2 scraper threads polling `/metrics` + 1 thread querying `SHOW GLOBAL STATUS` and `performance_schema.events_statements_summary_by_digest` simultaneously for 2 seconds -> zero panics, zero deadlocks, monotonic counters, `rustsql_connections_active` returns to `0` after disconnect.

### 6.2 Expected Quantitative Results & Mandatory Gates

Before marking Block O complete and ready for merge, ALL gates below must pass:

| Gate | Command | Expected Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | Exit `0`, zero diffs |
| Clippy (strict, locked) | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Exit `0`, `0` warnings |
| Unit + Integration Tests | `cargo test --workspace --locked` | Exit `0`; all existing 109+ unit & 20 integration suites + new `block_o_observability` pass |
| Release Build | `cargo build --release --locked` | Exit `0` |
| Static Invariant Audit | `python .planning/lab/audit.py` | Exit `0` (`0` unsafe, `Value == 32B`, zero extra deps) |
| OLTP Overhead Check | Compare release benchmark before vs. after with metrics enabled (slow log off) | `< 1%` p50 and `< 2%` p99 latency delta |
| Diff Hygiene | `git status --short` | Only intended `src/`, `tests/`, `COMPATIBILITY.md` changes; `Cargo.toml`, `Cargo.lock`, `.planning/` untouched |
| PR Review | Devin Review on PR | 0 unresolved security, correctness, or lock-order findings |

---

## 7. Quick-Start Checklist for the Implementing Agent

1. Check out a fresh branch off `main` (`git checkout -b feat/block-o-observability`).
2. Read the exact anchor sites verified in `main` (`40ae719`) before editing:
   - `src/storage/pager.rs` (`Pager` struct `L274`, `insert_frame` `L389`, `read_page` / `write_page`)
   - `src/storage/tx.rs` (`WalMetrics` `L685`, `GroupState` `L741`, `record_checkpoint_and_recycle` `L1377`)
   - `src/storage/mod.rs` (`PersistentStore::open_with_stores` `L452`, `wal_metrics` `L592`)
   - `src/storage/lock_mgr.rs` (`LockManagerMetrics` `L1–167`, `acquire_with_timeout`)
   - `src/catalog.rs` (`is_reserved_database_name` `L94`, `SharedCatalog` `L2327–2542`)
   - `src/server.rs` (`ServerConfig` `L33`, `LoopbackServer::bind_with_catalog` `L184`, `shutdown` `L389`)
   - `src/protocol.rs` (`ConnectionContext` `L1376`, `COM_QUERY` `L1911`, `COM_STMT_PREPARE` `L2009`, `COM_STMT_EXECUTE` `L2087`)
   - `src/parser.rs` (`parse_show` `L3065–3177`)
   - `src/exec.rs` (`list_sysvars` `L2209`)
   - `src/session.rs` (`SessionConfig` `L556`, `Session` `L1129`, `exec_show_variables` `L5042`, `build_information_schema_tables` `L9703`)
   - `src/auth.rs` (`sanitize_sql_for_processlist`)
3. Execute Waves 1 -> 4 in order, running `cargo check --all-targets --locked` after each wave.
4. Run all verification commands in Section 6.2 and record observed numbers (test counts, benchmark delta, sample `/metrics` output) in the implementation PR description.
