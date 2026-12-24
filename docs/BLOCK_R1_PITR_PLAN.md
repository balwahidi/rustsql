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

### 2.1 Timestamped & Timeline-Bound WAL Frames (`RSQLWAL1` v1 Backward-Compatible)
- `WAL_KIND_COMMIT_TIMED: u8 = 6` (`WalFrameKind::CommitTimed = 6`) alongside existing `Commit = 2` (`0 B` payload) and `PageDelta = 5`:
  - Legacy `8`-byte payload: little-endian `i64` UTC microsecond timestamp (`crate::types::current_utc_datetime_us_precise()`).
  - Timeline-bound `24`-byte payload (`encode_commit_timed_with_timeline_frame`): `8`-byte `commit_ts_us` followed by the `16`-byte database `timeline_id`.
- `WalFrameKind::Checkpoint`:
  - Legacy `8`-byte payload: `checkpoint_lsn`.
  - Timeline-bound `24`-byte payload (`encode_checkpoint_with_timeline_frame`): `8`-byte `checkpoint_lsn` followed by the `16`-byte database `timeline_id`.
- Header & trailer unchanged (`32 B` header + payload + `4 B` generation-salted IEEE CRC32).
- `Superblock::timeline_id: [u8; 16]` on Page 0 stores the database's CSPRNG 128-bit timeline ID (`[0u8; 16]` for legacy unbound databases).
- `wal::recover(...)`, `wal::recover_with_expected_timeline(...)`, `wal::recover_to_target(...)`, and `PitrReplayer` accept both legacy and timeline-bound frames while failing closed on mixed or mismatched timelines and unknown frame kinds (`CorruptWal`). On archive-bound databases with torn Page 0 superblocks, `recover_with_expected_timeline` heals Page 0 when the synced WAL holds a matching-timeline Page 0 FPI and rejects timeline-mismatching WAL before mutating disk.

### 2.2 WAL Archive Directory Layout & Live Tail Snapshots
Each archived WAL generation `G` is stored as two atomically published files inside `<archive_dir>` (created durably via `create_dir_all_durable`):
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
  - `timeline_id`: `Option<String>` (32-char lowercase hex when timeline-bound)

**Non-Colliding Live WAL Tail Snapshots (`.live.wal`):**
- `archive_live_wal_snapshot` / `archive_live_wal_snapshot_bytes` atomically writes uncheckpointed live tails to `wal-{G:020}.live.wal` (`WAL_LIVE_SNAPSHOT_SUFFIX`, `wal_live_snapshot_file_name`) for consumption via `--live-wal` / `PitrRestoreOptions::with_live_wal`.
- Finalized archive names (`wal-{G:020}.wal`) remain strictly immutable and untouched so subsequent checkpoints and backups of generation `G` never collide with a previously captured live snapshot.

**Crash-Safe Pruning (`.prune-in-progress`):**
- `prune_wal_archive` records a durable `.prune-in-progress` marker before unlinking obsolete prefix segments/sidecars and removes the marker once pruning completes and the archive directory is synced, ensuring interrupted prunes are cleanly detected/resumed without corrupting continuity checks.

**Persisted Archive Enforcement (`rustsql.archive.json`) & `archive-disable`:**
- Opening a persistent database with `wal_archive_dir` writes `rustsql.archive.json` (`WAL_ARCHIVE_CONFIG_FILE`, `PersistedWalArchiveConfig`) atomically inside `data_dir` (never copied into backups).
- Every subsequent writable opener (`Catalog::open`, `Catalog::open_with_config`, `Catalog::open_with_config_checked`, `serve`, `backup`, `import`, writable CLI scripts) loads `rustsql.archive.json` and enforces that exact archive destination (failing closed on destination conflict). `backup` validates output overlap against the effective archive binding (explicit or persisted) under the exclusive source database lock before WAL recovery/checkpoint or creating output files.
- Pure read-only standalone CLI scripts (`SELECT`, `SHOW`, `DESCRIBE`, `EXPLAIN`, `USE`) against an existing `--data-dir` route through `open_locked_readonly_catalog` — a shared-locked, bounded disk-backed snapshot (`ReadOnlyFileOverlayPageStore` + `ReadOnlyFileWalStore`) with an in-memory overlay solely for WAL-replayed pages (zero full-DB RAM load, refuses concurrent writer locks to eliminate checkpoint torn-snapshot races, never modifies or recycles source files).
- `rustsql archive-disable --data-dir <DIR> [--force]` (`disable_wal_archiving`) explicitly disables archiving under the exclusive directory lock: cleanly checkpoints and archives pending WAL before removing `rustsql.archive.json` by default, or removes it without checkpointing under `--force` for break-glass recovery.

**Atomic Publish Protocol & Auto-Checkpoint Failure Semantics:**
1. Create directories durably (`create_dir_all_durable`), write `<filename>.tmp.<seq>` -> `sync_all()`, and atomically replace via `write_file_atomic_replace` + `sync_dir_best_effort`.
2. **Fail-Closed Recycle Protection (`ArchivingWalStore::reset`):**
   - `ArchivingWalStore` wraps any `Box<dyn WalStore>` (`FileWalStore`, `MemWalStore`, `FaultWalStore`).
   - Inside `WalStore::reset(&new_header)` — called by `WalCoordinator::record_checkpoint_and_recycle` right after the `Checkpoint` frame sync — `ArchivingWalStore` archives the completed generation **BEFORE** calling `inner.reset(&new_header)`.
   - If archiving fails (disk full, permission denied, read-only directory), `reset()` returns `Err(...)` and **NEVER truncates the live WAL**.
   - **Auto-Checkpoint vs. Explicit Checkpoint Failures:** When a post-commit auto-checkpoint fails after the triggering transaction has already durably committed to the live WAL, the triggering write preserves its committed `OK` result while storage transitions to a fault-halted state (exposing `/readyz` `503` and rejecting all subsequent writes until resolved and reopened). Explicit checkpoints (`flush`, `backup`, `archive-disable`) return the storage error directly.
   - **Timeline-Split / Tamper Protection:** If `wal-{G:020}.wal` already exists in `archive_dir`:
     - Identical SHA-256 -> idempotent success (safe on retry).
     - Different bytes -> fail closed with `StorageError::CorruptWal` (prevents silent timeline clobbering!).

### 2.3 Backward-Compatible `BackupManifest` PITR Extensions (`src/admin.rs`)
`BackupManifest` (`format_version = 3`) records optional PITR anchor metadata in `backup-manifest.json`:
- `backup_lsn: Option<u64>` — `Superblock.checkpoint_lsn` at snapshot time.
- `wal_generation: Option<u64>` — `WalHeader.wal_generation` of the backed-up `rustsql.wal`.
- `backup_ts_us: Option<i64>` — UTC microsecond timestamp when snapshot completed.
- `timeline_id: Option<String>` — 32-char lowercase hex 128-bit `Superblock.timeline_id` (`None` for legacy unbound databases).

Older v1/v2/v3 manifests lacking these optional fields continue parsing and restoring cleanly (`None`), except that timestamp-based PITR (`--target-time` / `TargetTimeUs`) fails closed when `backup_ts_us` is absent (requiring `--target-lsn` or a new timestamped base backup), and legacy unbound backups fail closed if paired with timeline-bound WAL archives.

---

## 3. Streaming Multi-Segment PITR Recovery (`PitrReplayer` & `admin::restore_backup_pitr`)

### 3.1 Supported Recovery Targets (`PitrTarget`)
- `PitrTarget::Latest` — replay all valid committed transactions across every contiguous archived segment (plus optional live WAL tail).
- `PitrTarget::TargetLsn { lsn: u64, inclusive: bool }` — stop at the last committed transaction whose `commit_lsn <= lsn` (or `< lsn` when `inclusive == false`).
- `PitrTarget::TargetTimeUs { ts_us: i64, inclusive: bool }` — stop at the last committed transaction whose `commit_ts_us <= ts_us` (or `< ts_us` when `inclusive == false`).
- `PitrTarget::TargetTxId { tx_id: u64, inclusive: bool }` — stop at the last committed transaction whose `tx_id <= tx_id` (or `< tx_id` when `inclusive == false`). LSNs order the timeline across restarts. UTC timestamps come from the wall clock and time recovery rejects detected clock regressions. Transaction IDs are scoped to one continuous server lifetime.

### 3.2 Fail-Closed Safety Invariants & Bounded-Memory Streaming
1. **No Backward Rollback Past Base Backup & Legacy Timestamp Policy:** If `TargetLsn` is `< base_checkpoint_lsn` or `TargetTimeUs` precedes `backup_ts_us` (or equals it under `--exclusive`), fail closed. Legacy backups without `backup_ts_us` fail closed on `TargetTimeUs` rather than silently bypassing the base-time boundary.
2. **Cryptographic 128-Bit Timeline Verification & Forking:**
   - `restore_backup_pitr` reads Page 0 `Superblock::timeline_id`, cross-checks `backup-manifest.json`'s `timeline_id` against Page 0, and verifies every archived segment and optional `--live-wal` tail against that timeline ID before touching `target_dir`.
   - Legacy unbound backups (`timeline_id == [0u8; 16]`) fail closed if paired with any timeline-bound archive or live WAL.
   - `PitrReplayer::finish` stamps a fresh CSPRNG `new_timeline_id` (distinct from the source timeline) onto restored Page 0 (`PitrRestoreReport::new_timeline_id`), isolating the recovered fork from the source archive. Plain writable `restore_backup` likewise checkpoints recovered pages, forks Page 0 onto a fresh distinct 128-bit timeline ID, and atomically resets `rustsql.wal` cleanly.
3. **Bounded-Memory Streaming Replay (`PitrReplayer`) & Atomic Preflight (`recover_to_target`):**
   - `recover_to_target` preflights all segment envelopes and target ordering via `PitrReplayer::preflight_segment` before mutating `PageStore`.
   - `restore_backup_pitr` selects lightweight `&ArchivedSegmentMeta` references up front without buffering archive bytes in RAM, streams one segment file at a time into `PitrReplayer::apply_segment` directly onto staged/disposable `target_dir` output (re-verifying SHA-256 on load, rolled back cleanly on error), drops each segment buffer immediately, and calls `PitrReplayer::record_skipped_verified_segment` without reading disk once `PitrReplayer::can_skip_remaining_segments()` is true.
   - Optional `--live-wal` tails are metadata/timeline/SHA-256 verified up front (including deduplication against already-archived generations and strict generation ordering) and re-verified on load when streamed at the end.
4. **Strict Generation & LSN Continuity:**
   - Segments are ordered by `wal_generation` and validated for zero duplicates and zero missing generations (`next.wal_generation == prev.wal_generation + 1`).
   - Within each segment, frame LSNs strictly increment by `+1` (`frame.lsn == prev + 1`).
   - Across segment boundaries `G -> G+1`, `next.first_lsn` MUST equal `prev.last_lsn + 1` (live recycle) OR `prev.checkpoint_lsn + 1` when `prev` ended with a `Checkpoint(cp_lsn)` frame (clean restart after checkpoint recycle).
   - Between `base_checkpoint_lsn = B` and the first replayed segment, `first_lsn <= B + 2` (covers both restart-after-backup `B + 1` and live checkpoint `B + 2`); any larger jump indicates missing WAL and fails closed!
5. **Zero Partial Transaction Bleed:** A transaction's `FpiPage` and `PageDelta` frames are buffered in `pending_ops[tx_id]` and applied ONLY when its `Commit` / `CommitTimed` satisfies `target`. Any transaction committing after `target` or left uncommitted is discarded cleanly.
6. **No Silent Guessing on Legacy Untimestamped Commits:** When recovering with `PitrTarget::TargetTimeUs`, encountering a legacy `WalFrameKind::Commit` (0-byte payload, no timestamp) before the target is crossed fails closed with `StorageError::CorruptWal` instead of guessing its timestamp.
7. **SHA-256 & Frame CRC Verification:** Every archived segment is SHA-256 verified against its `.meta.json` sidecar AND every WAL header/frame CRC32 is verified before applying pages.
8. **Atomic Target Directory & Post-Recovery Verification:**
   - `restore_backup_pitr` refuses non-empty `target_dir` and refuses directories overlapping `backup_dir`, `archive_dir`, or `live_wal_path`'s parent.
   - On any verification/replay failure, staging/partial files in `target_dir` are cleaned up cleanly so operators never accidentally boot a half-recovered directory.
   - After replay, `Page 0` is stamped with `checkpoint_lsn = stopped_at_lsn.max(base_checkpoint_lsn)` and the fresh `new_timeline_id` and synced durably, `target_dir/rustsql.wal` is initialized to a fresh `WalHeader::new(next_wal_generation)` (`0o600` on Unix) and synced durably, and full `Catalog::verify_integrity()` + `verify_foreign_keys()` + table digests are computed and asserted before returning `Ok(PitrRestoreReport)`. Broken foreign keys are reported in it and no longer make the restore fail (owner's decision, 2026-12-24).

---

## 4. Phase 2 Integration (Complete)

Phase 2 live integration and hardening are complete across the crate:
1. **`src/storage/tx.rs`**: Switch `encode_commit_frame` -> `encode_commit_timed_frame(..., current_utc_datetime_us_precise())` so every live commit automatically carries a microsecond UTC timestamp for `--target-time` PITR.
2. **`src/storage/mod.rs`**: Add `pub wal_archive_dir: Option<PathBuf>` to `PersistentStoreConfig` and wrap `FileWalStore` with `ArchivingWalStore` when `Some`.
3. **`src/admin.rs`**: Add `backup_data_dir_with_wal_archive`, robust canonical/ancestor overlap checks across backup/restore/archive paths, timeline mismatch rejection, TOCTOU-free segment SHA-256 verification on load, read-only backup WAL skip + `0o600` post-PITR WAL creation, `next_wal_generation` lower-bound clamping, and strict `to_time_us` + ISO-8601 UTC formatting.
4. **`src/server.rs`**: Add `pub wal_archive_dir: Option<PathBuf>` and `with_wal_archive_dir(...)` to `ServerConfig` and forward to `Catalog::open_with_config`.
5. **`src/main.rs`**:
   - `rustsql serve --wal-archive-dir <DIR>` (alias `--wal-archive`)
   - `rustsql backup --data-dir <D> --output <B> [--wal-archive-dir <A>]` (prints `backup_lsn`, `wal_generation`, and `timeline_id`)
   - `rustsql restore --backup-dir <B> --target-dir <T> [--wal-archive <A>] [--live-wal <W>] [--target-lsn <N> | --target-time <UTC> | --target-tx <N>] [--exclusive]` (prints `new_timeline_id`)
   - `rustsql archive-verify --wal-archive <A>`
   - `rustsql archive-prune --wal-archive <A> --retain-from-lsn <N>`
   - `rustsql archive-disable --data-dir <D> [--force]`
   - Standalone CLI script runner (`rustsql --data-dir <D> < script.sql`) routes strictly read-only scripts through `open_locked_readonly_catalog` (shared-locked, bounded disk-backed snapshot with an in-memory WAL overlay; refuses concurrent writer locks and never modifies or recycles source WAL), and flushes writable sessions only when write statements execute.
6. **`src/lib.rs` & `COMPATIBILITY.md`**: Re-export high-level PITR APIs at crate root and document Block R1 in `COMPATIBILITY.md`.
7. **`tests/stage4_transactions_wal.rs` & `tests/block_r1_pitr.rs`**: Accept `WalFrameKind::Commit | WalFrameKind::CommitTimed` and verify end-to-end PITR & CLI invariants.
