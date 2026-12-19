# Block R2 — Online Hot Backups Design & Implementation Plan

## Goal

Provide non-blocking, crash-consistent online physical backups on live persistent `rustsql` servers (`BACKUP DATABASE TO '<dir>'`, `LoopbackServer::hot_backup`, and `hot_backup_shared_catalog`) that emit standard Block R1 `BackupManifest` v3 directories compatible with `verify_backup`, `restore_backup`, and `restore_backup_pitr` (including mid-generation PITR chaining).

## Lock Hierarchy (Strict — Zero Inversions)

`L_backup (hot_backup_lock) -> L0 (schema_lock) -> L1 (lock_mgr) -> L1.5 (checkpoint_gate) -> L2 (catalog) -> L2.5 (mvcc) / L3 (wal.state) -> L4 (wal.io; BackupWalTap::inner leaf under L4)`

- `L_backup` serializes overlapping hot backups only and never blocks DML, DDL, or checkpoints.
- `checkpoint_gate` (`L1.5`) is never acquired during backups so writer-preferring `SchemaLock` semantics cannot stall live DML behind auto-checkpoints.
- `L3` and `L4` are never nested.

## 7-Phase Protocol

0. **Validation & Staging:** Validate non-empty/non-whitespace/NUL-free path, portable filename rules (no trailing space/dot, no non-prefix `:`, no Windows reserved device names), strict `--backup-dir` containment (no rooted/drive-relative relative path, no `..`, no `output_dir == backup_base_dir`, no target or intermediate symlinks), non-overlap with `data_dir` and effective `wal_archive_dir` (including persisted `rustsql.archive.json`), empty/creatable non-symlink target, and `!is_halted()`. Acquire `L_backup` (polling with cancellation when `cancel` is set) and create an exclusive `0o700` staging directory with `0o700` `.wal-spool/` (re-checking symlink/containment invariants before staging and before publish).
1. **Start Fence:** Register `BackupWalTapGuard` under `L4` (captures `start_wal_gen` and spools every completed WAL generation before `wal.reset`), then capture untorn `start_sb` + `start_page0_bytes` under brief `L2`.
2. **Zero-Lock Fuzzy Copy:** Open `rustsql.db` read-only, write `start_page0_bytes` to offset `0`, stream-copy `[PAGE_SIZE .. aligned_len]` in 64 KiB chunks checking cancellation, sync, and close handles before Phase 3. Normal DML commits proceed unblocked; concurrent checkpoint recycles spool the completed WAL segment before truncation (single-pass read when `wal_archive_dir` is enabled).
3. **Auth Snapshot & End Fence:** With `accounts: Some(persistent_store)`, encode `rustsql.auth` in memory via `AccountStore::snapshot_encoded_bytes()` (avoiding Windows sharing violations with concurrent `CREATE USER` / `GRANT`) and write with `0o600` on Unix + sync; fail closed if a non-persistent `AccountStore` is passed while `data_dir/rustsql.auth` exists; with `accounts: None`, copy `data_dir/rustsql.auth` from disk directly with `0o600` on Unix (never widening permissions, handling `NotFound` without `exists()` TOCTOU). Check cancellation, then acquire `L2 -> L3` to call `force_fpi_barrier()` and capture `BackupEndFence { end_lsn, end_wal_gen, abort_epoch, backup_ts_us }`.
4. **Sync Wait & Tap Teardown:** Wait on `WalCoordinator::wait_for_synced_lsn(end_lsn, abort_epoch, cancel)` (failing closed on `WalHalted`, `AbortDiskFull`, or cancel; woken by `cvar.notify_all()` on both commits and checkpoints), then atomically unregister the tap and spool any active live WAL tail under `L4`.
5. **Offline Redo Materialization:** Verify contiguous spooled WAL generations, open `staging/rustsql.db` via lockless `StagingFilePageStore`, replay segments via `PitrReplayer` to `TargetLsn { lsn: end_lsn, inclusive: true }` (preserving source `timeline_id`), or reject unaligned/short copies with `StorageError::TruncatedFile` when no WAL replay runs, and `sync_all()` with cancellation checks throughout.
6. **Read-Only Verify & Publish:** Delete `.wal-spool/`, write fresh synced `rustsql.wal` header at `end_wal_gen`, verify integrity + FKs + deterministic table digests via `open_readonly_catalog_internal` (zero mutations to `rustsql.db` or `rustsql.wal`, zero `rustsql.lock`, `pending_drop_roots` reclaimed strictly in the in-memory overlay), compute SHA-256 hashes (cancellable in 64 KiB chunks), write `backup-manifest.json` v3 (`verified: false`), re-verify symlink/containment invariants, and publish via single directory `rename` for new targets or marker-guarded (`.rustsql-restore-in-progress`) multi-file publish for pre-existing empty directories.

## Key Edge Cases Handled

- **Spool failure isolation:** Destination I/O failures (`SpoolError::SpoolTarget`) record the error on that backup tap only and never fail or halt the live server's checkpoint, while live WAL read faults (`SpoolError::LiveWal`) propagate into the checkpoint error/halt path.
- **Single-pass archiving + spool:** `WalStore::reset_with_wal_observer` lets `ArchivingWalStore` read the completed WAL once, archive it to `archive_dir`, and spool the validated bytes to active backup taps before truncating the live WAL.
- **Page-0 / `PageDelta` FPI barrier:** `force_fpi_barrier()` forces commits with `lsn > end_lsn` to emit fresh full-page images for Page 0 and every modified page, guaranteeing clean PITR chaining without `PageDelta` base mismatch.
- **Mid-checkpoint `backup_end_fence()`:** `GroupState::pending_checkpoint_new_gen` ensures `end_wal_gen` matches the post-checkpoint generation once `wait_for_synced_lsn` returns (and `record_checkpoint_and_recycle` calls `cvar.notify_all()`).
- **Strict timestamp monotonicity:** `backup_end_fence()` advances `last_commit_ts_us` to `backup_ts_us.saturating_add(1)`, ensuring commits `<= end_lsn` have `ts <= backup_ts_us` and commits `> end_lsn` have `ts > backup_ts_us` (so `TargetTimeUs(backup_ts_us, true)` recovers the exact backup cut).
- **Strict `SUPER` authorization:** `BACKUP DATABASE` checks `AccountStore::has_super` strictly (not `GRANT_OPTION`) in both `check_stmt_privileges` (`COM_STMT_PREPARE` / `COM_QUERY`) and `exec_backup_database`, while leaving `has_super_or_admin` unchanged for existing features.
- **Concurrent `rustsql.auth` rename on Windows:** In-memory CRC32 encoding via `AccountStore::snapshot_encoded_bytes()` eliminates file-handle sharing violations.
- **Read-only Phase 6 verification:** Using `open_readonly_catalog_internal` ensures pending `DROP TABLE` roots execute only in the in-memory overlay and never mutate the staged `rustsql.db` or append frames into the backup's 32-byte `rustsql.wal`.
- **Startup `--backup-dir` validation:** `LoopbackServer::bind_with_catalog` validates and canonicalizes `--backup-dir` once at startup (requiring `--data-dir`, rejecting empty/whitespace/NUL, symlinks, regular files, and overlap with `--data-dir` or effective `wal_archive_dir` including persisted `rustsql.archive.json`).
