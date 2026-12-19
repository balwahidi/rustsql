# Block R2 — Online Hot Backups Design & Implementation Plan

## Goal

Provide non-blocking, crash-consistent online physical backups on live persistent `rustsql` servers (`BACKUP DATABASE TO '<dir>'`, `LoopbackServer::hot_backup`, and `hot_backup_shared_catalog`) that emit standard Block R1 `BackupManifest` v3 directories compatible with `verify_backup`, `restore_backup`, and `restore_backup_pitr` (including mid-generation PITR chaining).

## Lock Hierarchy (Strict — Zero Inversions)

`L_backup (hot_backup_lock) -> L0 (schema_lock) -> L1 (lock_mgr) -> L1.5 (checkpoint_gate) -> L2 (catalog) -> L2.5 (mvcc) / L3 (wal.state) -> L4 (wal.io; BackupWalTap::inner leaf under L4)`

- `L_backup` serializes overlapping hot backups only and never blocks DML, DDL, or checkpoints.
- `checkpoint_gate` (`L1.5`) is never acquired during backups so writer-preferring `SchemaLock` semantics cannot stall live DML behind auto-checkpoints.
- `L3` and `L4` are never nested.

## 7-Phase Protocol

0. **Validation & Staging:** Validate non-empty/NUL-free path, `--backup-dir` containment (no `..` traversal or symlink escape), non-overlap with `data_dir` and effective `wal_archive_dir`, empty/creatable target, and `!is_halted()`. Acquire `L_backup` and create an exclusive staging directory with `.wal-spool/`.
1. **Start Fence:** Register `BackupWalTapGuard` under `L4` (captures `start_wal_gen` and spools every completed WAL generation before `wal.reset`), then capture untorn `start_sb` + `start_page0_bytes` under brief `L2`.
2. **Zero-Lock Fuzzy Copy:** Open `rustsql.db` read-only, write `start_page0_bytes` to offset `0`, stream-copy `[PAGE_SIZE .. aligned_len]` in 64 KiB chunks checking cancellation, sync, and close handles before Phase 3.
3. **Auth Snapshot & End Fence:** Encode `rustsql.auth` in memory via `AccountStore::snapshot_encoded_bytes()` (avoiding Windows sharing violations with concurrent `CREATE USER` / `GRANT`), write with `0o600` on Unix + sync, then acquire `L2 -> L3` to call `force_fpi_barrier()` and capture `BackupEndFence { end_lsn, end_wal_gen, abort_epoch, backup_ts_us }`.
4. **Sync Wait & Tap Teardown:** Wait on `WalCoordinator::wait_for_synced_lsn(end_lsn, abort_epoch, cancel)` (failing closed on `WalHalted`, `AbortDiskFull`, or cancel; woken by `cvar.notify_all()` on both commits and checkpoints), then atomically unregister the tap and spool any active live WAL tail under `L4`.
5. **Offline Redo Materialization:** Verify contiguous spooled WAL generations, open `staging/rustsql.db` via lockless `StagingFilePageStore`, replay segments via `PitrReplayer` to `TargetLsn { lsn: end_lsn, inclusive: true }` (preserving source `timeline_id`), and `sync_all()`.
6. **Read-Only Verify & Atomic Publish:** Delete `.wal-spool/`, write fresh synced `rustsql.wal` header at `end_wal_gen`, verify integrity + FKs + deterministic table digests via `open_readonly_catalog_internal` (zero mutations to `rustsql.db` or `rustsql.wal`, zero `rustsql.lock`), compute SHA-256 hashes, write `backup-manifest.json` v3 (`verified: false`), and publish atomically via `RestoreStaging::publish()`.

## Key Edge Cases Handled

- **Spool failure isolation:** Any I/O failure writing to a backup tap records the error on that tap only and never fails or halts the live server's checkpoint.
- **Page-0 / `PageDelta` FPI barrier:** `force_fpi_barrier()` forces commits with `lsn > end_lsn` to emit fresh full-page images for Page 0 and every modified page, guaranteeing clean PITR chaining without `PageDelta` base mismatch.
- **Mid-checkpoint `backup_end_fence()`:** `GroupState::pending_checkpoint_new_gen` ensures `end_wal_gen` matches the post-checkpoint generation once `wait_for_synced_lsn` returns (and `record_checkpoint_and_recycle` calls `cvar.notify_all()`).
- **Timestamp monotonicity:** `backup_end_fence()` advances `last_commit_ts_us` to `backup_ts_us`, ensuring commits `<= end_lsn` have `ts <= backup_ts_us` and commits `> end_lsn` have `ts >= backup_ts_us`.
- **Concurrent `rustsql.auth` rename on Windows:** In-memory CRC32 encoding via `AccountStore::snapshot_encoded_bytes()` eliminates file-handle sharing violations.
- **Read-only Phase 6 verification:** Using `open_readonly_catalog_internal` ensures pending `DROP TABLE` roots never mutate the staged `rustsql.db` or append frames into the backup's `rustsql.wal`.
