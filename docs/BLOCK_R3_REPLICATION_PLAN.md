# Block R3 — Async WAL-Streaming Read Replicas

## Overview

Block R3 implements asynchronous, crash-safe, read-replica WAL streaming on top of RustSQL's
existing `RSQLWAL1` v1 binary WAL format, 128-bit `timeline_id` lineage, `BACKUP DATABASE` hot
backups, and `rustls` TLS stack — with **zero new dependencies**, **zero `#![forbid(unsafe_code)]`
exceptions**, and **zero on-disk format version bumps** (`WAL_VERSION == 1`, `WAL_HEADER_SIZE == 32`,
`rustsql.auth` and `rustsql.auto.cnf` v1 unchanged).

## Global Lock Hierarchy

Block R3 strictly preserves:

`L_backup -> L0 (schema_lock) -> L1 (lock_mgr) -> L1.5 (checkpoint_gate) -> WriteGate -> L2 (catalog) -> L2.5 (mvcc) / L3 (wal.state) -> L4 (wal.io; BackupWalTap leaf)`

- `L3` and `L4` are **never** nested.
- Primary sender threads clone `Arc<RetainedWalSegment>` under `L4` and read archived segments
  unlocked; no storage lock is ever held across socket I/O.
- Standby receiver threads decode and verify frames with zero locks held, read base pages under a
  brief `L2` lock only when `PageDelta` frames are present, fsync re-encoded local WAL frames under
  `L4` only, and publish into `Pager`/`Catalog` under `L0 try_write_timeout -> L2 -> L3`.
- Idle primary writers pay a single relaxed atomic load (`repl_waiters.load(Relaxed)`) when no
  replica is connected.

## Double-Crash Safety

On the standby, the first touch of each page in a local WAL generation is **re-encoded as a full
8 KiB `FpiPage`** (preserving primary's `lsn`, `tx_id`, `page_id`, `commit_ts_us`, and
`timeline_id`, salted with the standby's `wal_generation`). Subsequent touches in the same
generation may emit `PageDelta`. This guarantees `wal::recover_with_expected_timeline` can never
apply a `PageDelta` onto a torn page after consecutive crashes.

## Replica Seeding & Standby Startup Guards

- `rustsql replica-init --backup-dir <DIR> --target-dir <DIR>` (`seed_replica_from_backup`) verifies
  manifest SHA-256s, non-zero `timeline_id`, `backup_lsn`, and `wal_generation`, then validates
  integrity/FKs/digests strictly read-only via `open_readonly_catalog_internal` so `rustsql.db` and
  `rustsql.wal` remain bit-for-bit untouched with the source `timeline_id`.
- Seeds omit primary accounts and grants. The standby bootstraps its local administrator from its own server configuration. Provision additional standby readers using local SQL account statements. These statements require SUPER as well as their usual privileges and leave replicated data read-only.
- Standbys use READ COMMITTED. The page applier does not retain the undo history required for REPEATABLE READ.
- Standbys (`PersistentStoreConfig::standby_mode = true`):
  1. Skip `reclaim_all_pending_drops()` during open.
  2. Pass `persist_if_new = false` to `ensure_startup_database`.
  3. Refuse `--wal-archive-dir` (or archive-bound data directories) at startup.
  4. Force `super_read_only = ON` and `read_only = ON` regardless of `rustsql.auto.cnf`.

## Replica Identity, History, and Retention

- `rustsql.standby` marks a replica directory (timeline, WAL generation, and what the directory
  held then: the last applied commit, or the seed's backup time). While it names the timeline on
  Page 0, a writable open without `standby_mode` fails; offline promotion requires it and removes it.
- `ClientAuth` ends with an optional history claim (tag, kind, LSN, commit timestamp). The primary
  refuses a replica that is ahead of it, or whose last commit is not the primary's commit at or
  before the replica's position (`HistoryDiverged`). Replicas without a claim are accepted.
- Completed generations are written to `rustsql.replwal/` (segments up to `--wal-keep-bytes`, and a
  one-line history entry per generation that outlives the segment).
- The standby appends, syncs, and publishes all complete transactions of a received chunk at once.

## Promotion

- Online `PROMOTE REPLICA` (requires global `SUPER`, rejected inside an active transaction or on
  non-replicas): stops/joins the receiver thread, checkpoints & forks a fresh 128-bit `timeline_id`
  on Page 0, recycles `rustsql.wal` to `wal_gen + 1`, clears `SharedCatalog::auto_inc`, transitions
  role to `PROMOTED`, and clears `super_read_only` and `read_only`.
- Offline `rustsql replica-promote --data-dir <DIR>`: acquires exclusive `FilePageStore` lock,
  runs WAL recovery, forks `timeline_id` on Page 0 with `sync_all()`, recycles WAL to `gen + 1`,
  and prints old/new timelines and promoted LSN.

## Protocol, TLS, Auth, and Enforcement

- Framed binary protocol (`RSQLREP1` v1) bound to `127.0.0.1:<replication-port>`, capped at
  `--max-replicas` (default `16`).
- Primary TLS (`--tls-cert/--tls-key`) secures replication automatically; standby verifies with
  `--replica-tls-ca <PEM>`. Password is supplied solely via `RUSTSQL_REPLICA_PASSWORD` (or
  `RUSTSQL_PASSWORD`), never CLI arguments.
- CSPRNG 20-byte nonce + `compute_caching_sha2_scramble` verified via `AccountStore::authenticate`
  and `AccountStore::has_super`.
- `read_only` / `super_read_only` reject all mutating statements with errno `1290 / HY000` at:
  1. `Session::execute_statement` (after privilege check)
  2. `Session::prepare_load_data_local` (before sending `0xFB`)
  3. `Session::execute_load_data_until` (after upload)
  4. `Session::commit_active_tx` (rejecting buffered writes if toggled mid-transaction)
  `BACKUP DATABASE TO` remains allowed for `SUPER` even on standbys.
