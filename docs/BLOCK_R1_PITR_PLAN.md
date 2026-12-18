# Block R1 — Point-in-Time Recovery (PITR) & WAL Archiving

> **Status** — PR #13 (Block O — Observability) is merged into `main`; Phase 1, Phase 2, and hardening pass are complete in PR #14.
>
> **Target Crate:** `rustsql` (`edition = "2024"`, `#![forbid(unsafe_code)]`, `--locked`)  
> **Roadmap Ref:** Tier 3 — Block R1 (*Continuous WAL Archiving & Point-in-Time Recovery*)

---

## 1. Staging History (Merged with PR #13)

During initial development, **PR #13 (Block O — Observability)** ran in parallel and touched shared integration files (`src/storage/pager.rs`, `src/storage/tx.rs`, `src/storage/mod.rs`, `src/storage/lock_mgr.rs`, `src/catalog.rs`, `src/server.rs`, `src/protocol.rs`, `src/main.rs`, `src/ast.rs`, `src/parser.rs`, `src/exec.rs`, `src/session.rs`, `src/lib.rs`, and `COMPATIBILITY.md`). PR #13 has since been merged into `main`, and both phases of Block R1 are complete:

| Phase | Files Touched | Status | Scope |
|---|---|---|---|
| **Phase 1 (Core engine)** | `docs/BLOCK_R1_PITR_PLAN.md`, `src/storage/wal.rs`, `src/admin.rs`, `tests/block_r1_pitr.rs` | **Complete** | Complete WAL `CommitTimed` frame codec, `ArchivingWalStore` decorator, atomic SHA-256 segment archiver/verifier/pruner, multi-segment `recover_to_target` PITR engine, backward-compatible `BackupManifest` PITR metadata, end-to-end `restore_backup_pitr`, and integration/fault-injection tests. |
| **Phase 2 (Live integration & hardening)** | `src/storage/tx.rs`, `src/storage/mod.rs`, `src/admin.rs`, `src/server.rs`, `src/main.rs`, `src/lib.rs`, `COMPATIBILITY.md`, `tests/stage4_transactions_wal.rs`, `tests/block_r1_pitr.rs` | **Complete** | Emit `CommitTimed` on live commits in `WalCoordinator`, add `PersistentStoreConfig::wal_archive_dir`, `ServerConfig::with_wal_archive_dir`, `backup_data_dir_with_wal_archive`, wire `rustsql serve --wal-archive-dir`, `rustsql backup --wal-archive-dir`, `rustsql restore --wal-archive --target-lsn/--target-time/--target-tx`, `rustsql archive-verify`, `rustsql archive-prune`, re-export high-level PITR symbols in `src/lib.rs`, and update `COMPATIBILITY.md`. |

---

## 2. On-Disk WAL & Archive Specification

### 2.1 Timestamped Commit Frame (`RSQLWAL1` v1 Backward-Compatible)
- Adds `WAL_KIND_COMMIT_TIMED: u8 = 6` (`WalFrameKind::CommitTimed = 6`) alongside existing `Commit = 2` (`0 B` payload) and `PageDelta = 5`.
- Payload: fixed `8`-byte little-endian `i64` UTC timestamp in microseconds since Unix epoch (`crate::types::current_utc_datetime_us_precise()`).
- Header & trailer unchanged (`32 B` header + `8 B` payload + `4 B` generation-salted IEEE CRC32 = `44 B`).
- `wal::recover(...)` and `wal::recover_to_target(...)` accept BOTH legacy `Commit = 2` and `CommitTimed = 6`.
- Unknown frame kinds fail closed (`CorruptWal`).

### 2.2 WAL Archive Directory Layout
Each archived WAL generation `G` is stored as two atomically published files inside `<archive_dir>`:
- `wal-{G:020}.wal` — immutable copy of the completed WAL generation bytes (exact header + valid committed/checkpoint frames).
- `wal-{G:020}.meta.json` — checksummed metadata sidecar containing:
  - `format_version`: `1`
  - `wal_generation`: `u64`
  - `file_name`: `String` (`wal-{G:020}.wal`)
  - `sha256`: 64-char lowercase hex SHA-256 of `wal-{G:020}.wal`
  - `byte_len`: `u64`
  - `first_lsn`, `last_lsn`, `first_commit_lsn`, `last_commit_lsn`, `checkpoint_lsn`: `u64`
  - `first_commit_ts_us`, `last_commit_ts_us`: `Option<i64>`
  - `committed_txs`: `u64`
  - `ended_with_checkpoint`: `bool`
  - `has_untimestamped_commits`: `bool`

**Atomic Publish Protocol:**
1. Write `<filename>.tmp.<seq>` -> `sync_all()`.
2. Atomic `rename` to final canonical name -> sync parent archive directory (on Unix).
3. **Fail-Closed Recycle Protection (`ArchivingWalStore::reset`):**
   - `ArchivingWalStore` wraps any `Box<dyn WalStore>` (`FileWalStore`, `MemWalStore`, `FaultWalStore`).
   - Inside `WalStore::reset(&new_header)` — called by `WalCoordinator::record_checkpoint_and_recycle` right after the `Checkpoint` frame sync — `ArchivingWalStore` archives the completed generation **BEFORE** calling `inner.reset(&new_header)`.
   - If archiving fails (disk full, permission denied, read-only directory), `reset()` returns `Err(...)` and **NEVER truncates the live WAL**.
   - **Timeline-Split / Tamper Protection:** If `wal-{G:020}.wal` already exists in `archive_dir`:
     - Identical SHA-256 -> idempotent success (safe on retry).
     - Different bytes -> fail closed with `StorageError::CorruptWal` (prevents silent timeline clobbering!).

### 2.3 Backward-Compatible `BackupManifest` PITR Extensions (`src/admin.rs`)
`BackupManifest` (`format_version = 3`) records optional PITR anchor metadata in `backup-manifest.json`:
- `backup_lsn: Option<u64>` — `Superblock.checkpoint_lsn` at snapshot time.
- `wal_generation: Option<u64>` — `WalHeader.wal_generation` of the backed-up `rustsql.wal`.
- `backup_ts_us: Option<i64>` — UTC microsecond timestamp when snapshot completed.

Older v1/v2/v3 manifests lacking these optional fields continue parsing and restoring identically (`None`).

---

## 3. Multi-Segment PITR Recovery Algorithm (`wal::recover_to_target` & `admin::restore_backup_pitr`)

### 3.1 Supported Recovery Targets (`PitrTarget`)
- `PitrTarget::Latest` — replay all valid committed transactions across every contiguous archived segment (plus optional live WAL tail).
- `PitrTarget::TargetLsn { lsn: u64, inclusive: bool }` — stop at the last committed transaction whose `commit_lsn <= lsn` (or `< lsn` when `inclusive == false`).
- `PitrTarget::TargetTimeUs { ts_us: i64, inclusive: bool }` — stop at the last committed transaction whose `commit_ts_us <= ts_us` (or `< ts_us` when `inclusive == false`).
- `PitrTarget::TargetTxId { tx_id: u64, inclusive: bool }` — stop at the last committed transaction whose `tx_id <= tx_id` (or `< tx_id` when `inclusive == false`). LSNs order the timeline across restarts. UTC timestamps come from the wall clock and time recovery rejects detected clock regressions. Transaction IDs are scoped to one continuous server lifetime.

### 3.2 Fail-Closed Safety Invariants
1. **No Backward Rollback Past Base Backup:** If `TargetLsn` is `< base_checkpoint_lsn` (or `TargetTimeUs` is strictly `< backup_ts_us` when known), fail closed rather than silently returning a later state.
2. **Strict Generation & LSN Continuity:**
   - Segments are sorted by `wal_generation` and validated for zero duplicates and zero missing generations (`next.wal_generation == prev.wal_generation + 1`).
   - Within each segment, frame LSNs strictly increment by `+1` (`frame.lsn == prev + 1`).
   - Across segment boundaries `G -> G+1`, `next.first_lsn` MUST equal `prev.last_lsn + 1` (live recycle) OR `prev.checkpoint_lsn + 1` when `prev` ended with a `Checkpoint(cp_lsn)` frame (clean restart after checkpoint recycle).
   - Between `base_checkpoint_lsn = B` and the first replayed segment, `first_lsn <= B + 2` (covers both restart-after-backup `B + 1` and live checkpoint `B + 2`); any larger jump indicates missing WAL and fails closed!
3. **Zero Partial Transaction Bleed:** A transaction's `FpiPage` and `PageDelta` frames are buffered in `pending_ops[tx_id]` and applied ONLY when its `Commit` / `CommitTimed` satisfies `target`. Any transaction committing after `target` or left uncommitted is discarded cleanly.
4. **No Silent Guessing on Legacy Untimestamped Commits:** When recovering with `PitrTarget::TargetTimeUs`, encountering a legacy `WalFrameKind::Commit` (0-byte payload, no timestamp) before the target is crossed fails closed with `StorageError::CorruptWal` instead of guessing its timestamp.
5. **SHA-256 & Frame CRC Verification:** Every archived segment is SHA-256 verified against its `.meta.json` sidecar AND every WAL header/frame CRC32 is verified before applying pages.
6. **Atomic Target Directory & Post-Recovery Verification:**
   - `restore_backup_pitr` refuses non-empty `target_dir` and refuses directories overlapping `backup_dir` or `archive_dir`.
   - On any verification/replay failure, staging/partial files in `target_dir` are cleaned up cleanly so operators never accidentally boot a half-recovered directory.
   - After replay, `Page 0` is stamped with `checkpoint_lsn = stopped_at_lsn.max(base_checkpoint_lsn)` and synced durably, `target_dir/rustsql.wal` is initialized to a fresh `WalHeader::new(next_wal_generation)` and synced durably, and full `Catalog::verify_integrity()` + `verify_foreign_keys()` + table digests are computed and asserted before returning `Ok(PitrRestoreReport)`.

---

## 4. Phase 2 Integration (Complete)

Phase 2 live integration and hardening are complete across the crate:
1. **`src/storage/tx.rs`**: Switch `encode_commit_frame` -> `encode_commit_timed_frame(..., current_utc_datetime_us_precise())` so every live commit automatically carries a microsecond UTC timestamp for `--target-time` PITR.
2. **`src/storage/mod.rs`**: Add `pub wal_archive_dir: Option<PathBuf>` to `PersistentStoreConfig` and wrap `FileWalStore` with `ArchivingWalStore` when `Some`.
3. **`src/admin.rs`**: Add `backup_data_dir_with_wal_archive`, robust canonical/ancestor overlap checks across backup/restore/archive paths, timeline mismatch rejection, TOCTOU-free segment SHA-256 verification on load, read-only backup WAL skip + `0o600` post-PITR WAL creation, `next_wal_generation` lower-bound clamping, and strict `to_time_us` + ISO-8601 UTC formatting.
4. **`src/server.rs`**: Add `pub wal_archive_dir: Option<PathBuf>` and `with_wal_archive_dir(...)` to `ServerConfig` and forward to `Catalog::open_with_config`.
5. **`src/main.rs`**:
   - `rustsql serve --wal-archive-dir <DIR>` (alias `--wal-archive`)
   - `rustsql backup --data-dir <D> --output <B> [--wal-archive-dir <A>]` (prints `backup_lsn` & `wal_generation`)
   - `rustsql restore --backup-dir <B> --target-dir <T> [--wal-archive <A>] [--live-wal <W>] [--target-lsn <N> | --target-time <UTC> | --target-tx <N>] [--exclusive]`
   - `rustsql archive-verify --wal-archive <A>`
   - `rustsql archive-prune --wal-archive <A> --retain-from-lsn <N>`
6. **`src/lib.rs` & `COMPATIBILITY.md`**: Re-export high-level PITR APIs at crate root and document Block R1 in `COMPATIBILITY.md`.
7. **`tests/stage4_transactions_wal.rs` & `tests/block_r1_pitr.rs`**: Accept `WalFrameKind::Commit | WalFrameKind::CommitTimed` and verify end-to-end PITR & CLI invariants.
