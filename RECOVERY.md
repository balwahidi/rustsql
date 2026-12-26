# Backup, Crash Recovery & Corruption Runbook

This guide documents how RustSQL persists data on disk, how automatic WAL crash recovery operates after abrupt process termination, how to respond to fail-closed integrity errors without causing further damage, and how to rehearse physical backups (`backup`/`verify`/`restore`) and logical migrations (`dump`/`import`).

---

## Before upgrading: unique keys that depend on the current day

A virtual column or functional key that converts a TIME to a calendar value
can make two distinct keys equal on another day. For example, with a fixed
2023 date, `LEAST(CAST(tm AS DATETIME), d)` may return that same date for
both 10:00 and 11:00. The previous build can report `CHECK TABLE ... OK`
because it checks stored keys, not whether today's projected values are unique.

RustSQL now refuses writable startup **before rebuilding indexes** if it
detects an unsafe unique key (error 1235, naming the table and index). It
also refuses to create one. This is deliberately more restrictive than
MySQL. A direct `CAST(tm AS DATETIME)` of a nonvirtual TIME column preserves
equality across days and is allowed. Detection is conservative and follows
references through other virtual columns, even without a TIME column.

1. Stop writers. Keep the previous binary and the original directory. Using
   that binary, take and verify a physical backup and restore it to a **new**
   directory. Do not point an older binary at an upgraded production directory.
2. On the restored copy, use the previous binary to inspect `SHOW CREATE TABLE`
   and record row IDs and base column values. Identify the actual business
   rule for uniqueness. If it depends on a date, store that date explicitly
   rather than relying on the day of the query.
3. Replace the named index on the copy. For example, **only if the time
   itself must be unique**, add `ALTER TABLE u ADD UNIQUE KEY stable_tm(tm)`
   and remove `ALTER TABLE u DROP INDEX k` using the previous binary.
   If a replacement conflicts, stop and reconcile the rows. Do not discard
   duplicates or resume writes with the constraint missing.
4. Open the copy with the new binary, compare base rows, test a duplicate
   insert in a transaction, then close and run `rustsql check --data-dir <copy>`.
   Reopen and recheck before switching over. A virtual result can change even
   when the stored rows did not. If any step fails, keep the original offline
   or resume on the untouched original with the previous binary.

## 1. Data Directory Layout

Every persistent RustSQL instance owns one directory (`--data-dir <PATH>`) protected by an exclusive OS lock:

| File | Format Magic / Version | Role |
|---|---|---|
| `rustsql.db` | `RSQLDB01`, `FORMAT_VERSION = 1` | Fixed `8 KiB` (`8,192 B`) slotted-page B+ tree data file. Page `0` is the `Superblock` (`checkpoint_lsn`, `generation`, `total_pages`, catalog root, free-list head). Every page carries an IEEE CRC32 checksum. |
| `rustsql.wal` | `RSQLWAL1`, `WAL_VERSION = 1` | Binary Redo WAL (`32 B` checksummed header with monotonic `wal_generation`, followed by generation-salted CRC32 frames: `FpiPage`, `Commit`, `Rollback`, `Checkpoint`, and Stage 9 `PageDelta` redo frames). |
| `rustsql.auth` | `RSQLAUTH`, version `1` | Optional Stage 7 multi-account & privilege catalog (CRC32-checksummed, atomic temp+rename writes, stores SHA-256 stage-2 hashes only—never plaintext passwords). Included automatically in `rustsql backup` / `verify` / `restore` when present. |
| `rustsql.lock` | OS file lock | Exclusively locked via `File::try_lock()` on open. A second process attempting to open the same directory fails immediately with `DirectoryLocked`. |

**Never** point RustSQL at an existing MySQL `datadir`, and **never** allow two processes to copy or mutate `rustsql.db` / `rustsql.wal` concurrently without stopping writes or using `rustsql backup`.

### Stopping the server

Stop `serve` in one of these ways. Each stops accepting connections, interrupts running statements, rolls back open transactions, checkpoints and exits with status `0` (non-zero if the checkpoint failed):

- the SQL statement `SHUTDOWN`, or `mysqladmin --protocol=TCP --port <PORT> --user <USER> -p shutdown` (needs the `SHUTDOWN` privilege);
- creating the file `rustsql.stop` in the data directory, which the server removes. A file left from before the start is removed and ignored. This needs no account, so a service manager can use it as its stop command.
- on Unix, `SIGTERM` (what `kill`, systemd and container runtimes send) or `SIGINT` (`Ctrl+C`). A second one while the server stops ends it at once. Give the service manager's stop timeout enough time for a checkpoint; `SIGKILL` after it is a crash, which loses no acknowledged commit but needs recovery at the next start.

**On Windows, `Ctrl+C`, closing the console window and a service stop are not handled** and end the process like a crash. Configure the service to use one of the first two ways.

### The server log

`serve` writes one line per event to standard error, as `<UTC time> [LEVEL] message`; redirect it to a file or let the service manager collect it. `--log-level` takes `off`, `error`, `warn` or `info` (the default).

| Level | Events |
|---|---|
| `ERROR` | `storage: writes are stopped until the server is restarted: ...` (the server is now read-only), `storage: commit failed, the disk is full`, page read and checksum failures, `checkpoint failed`, shutdown that could not checkpoint |
| `WARN` | failed sign-ins (at most 5 lines in 10 seconds; the next line says how many were left out), connections that did not end at shutdown |
| `INFO` | start, recovery result, listening addresses, replication state changes, shutdown |

Statements, their values and passwords are never logged. Alert on `ERROR`.

Large sorts and joins write temporary files to `rustsql_spill_*` folders in the system temporary directory and remove them when the statement ends. A folder left by a server that was killed or lost power is removed when `serve` next starts with the same temporary directory; folders of running processes are kept.

---

## 2. Automatic WAL Crash Recovery

When `rustsql` opens a `--data-dir` after an abrupt process crash (`SIGKILL` / `TerminateProcess`), recovery runs automatically on the raw `PageStore` **before** `Pager::open()` accepts any query:

1. **Header Validation:** Verifies the 32-byte `RSQLWAL1` header, format version (`1`), page size (`8,192`), zero flags, `wal_generation >= 1`, and header CRC32.
2. **Frame Scan & Tail-vs-Interior Classification:**
   - Validates every frame's magic (`0x5741_4C46`), strict LSN monotonicity (`prev_lsn + 1`), generation-salted CRC32 (`wal_generation || frame`), and internal page CRC32 for `FpiPage` records.
   - Only transactions terminated by a valid `Commit` frame enter the replay set; uncommitted frames are discarded.
   - If scanning encounters a bad or short record at offset `pos`, RustSQL performs a **lookahead scan** through the remainder of `rustsql.wal` and cross-checks against Page 0's `Superblock.checkpoint_lsn`:
     - **Clean tail truncation:** If the trailing bytes are an incomplete final write (short header/payload, trailing zeros, or torn final uncommitted frame) AND **zero** valid subsequent frames exist, recovery truncates cleanly at `last_valid_commit_end`.
     - **Last commit torn out of order:** A power failure during the sync of the last commit can leave any of its sectors unwritten while later ones are on disk. If the damaged frame has a sector that is still all zero where the frame needs other bytes, and every valid frame after it belongs to that one last transaction, recovery truncates before that transaction. It was never acknowledged. (When several transactions were written with that one sync and one of the later ones is intact, recovery cannot tell this from damage to a durable commit, and fails closed.)
     - **Interior corruption:** Otherwise, if **any** valid frame exists after the damaged region, or if `max_valid_wal_lsn < Superblock.checkpoint_lsn` within the same `wal_generation`, recovery **fails closed** with `CorruptWal`.
3. **Double-Crash-Safe Replay Order:**
   1. Replays all committed redo frames to `rustsql.db` in LSN order (always overwriting any torn 4 KiB half-page in `rustsql.db` from the WAL Full-Page Image).
   2. Aligns `rustsql.db` to `Superblock.total_pages * 8192` if a prior checkpoint file extension was interrupted.
   3. Calls **`sync_all()` on `rustsql.db`** so replayed pages are durable before modifying the WAL.
   4. **Only after `rustsql.db` is synced**, truncates any incomplete WAL tail and calls `wal.sync_data()`. A second crash mid-recovery is therefore idempotent.
4. **What startup checks, and what it does not:** Page 0 (`Superblock`) and the catalog pages are verified before the server socket opens. Table and index pages are **not** read at startup, so that a large database starts quickly. Each of them is verified (CRC32) every time it is read from disk: a statement that reaches a damaged page fails with error `1030` (`page checksum mismatch`) and the damaged bytes are never returned as data. A result that is already streaming ends in that error. `rustsql check` reads every page; run it after a hardware or filesystem incident, and against restored backups.

### Recovery Guarantees & Caveats

- **Verified invariants:** Zero lost acknowledged commits, zero partial/uncommitted transactions, idempotent repeat recovery (verified across a 10-point deterministic `FaultPageStore` crash matrix, a 5,000-op delta-WAL fuzz across 33 crashes, and live `TerminateProcess` drills taking `~11.6 ms` on NVMe).
- **Hardware caveat:** Software `sync_data()` / `sync_all()` guarantees durability only when the OS and storage controller honor flush barriers (disable volatile drive write caching without battery/UPS backup for critical workloads; physical power-cut testing has not yet been run on this RC).

---

## 3. Fail-Closed Corruption & Fault Response

RustSQL **intentionally refuses destructive automatic repair**. Silently discarding an interior corrupt WAL record or skipping a corrupt B+ tree leaf can silently drop acknowledged commits or desynchronize secondary indexes from primary rows.

A data directory whose `rustsql.db` is missing or empty while its log, accounts or archive settings remain is refused as well, and left as it is: restore it from a backup. So is a directory that an interrupted `restore` left without a database. The exception is a log that was never recycled and still holds every commit; the database is then rebuilt from it.

A database that was in use but whose `rustsql.wal` is missing is refused too, also after a clean stop, with a WAL archive, and on a replica (`serve`, `replica-promote`, `dump`, `check` and `backup`). The commits since the last checkpoint were in that file, and nothing else says whether there were any: the archive gets a log only when a checkpoint has completed it. What to do:

1. Put the file back if you still have it.
2. With a WAL archive, restore a backup and replay the archive into a new directory: `rustsql restore --backup-dir <DIR> --target-dir <DIR> --wal-archive <DIR>`. That brings back every commit up to the last checkpoint. Without an archive, restore a backup.
3. Set a replica up again with `rustsql replica-init`.
4. To give the commits since the last checkpoint up, create an empty `rustsql.wal`. The database opens as of that checkpoint, and with an archive the log's numbering goes on from there. A replica gets the commits again from its primary. Replicas of a primary that gave commits up may hold them: set those up again if they report `HistoryDiverged`.

A `rustsql.wal` that starts later than `rustsql.db` ends, such as an old copy of the database beside a newer log, is refused with `CorruptWal`: `commits are missing`.

A `rustsql.wal` that is older than `rustsql.db` is refused as well (`rustsql.wal is older than rustsql.db`), and so are files that are older than the WAL archive: the commits in between would be lost, and new commits would get their numbers. Put back the files that belong together, or restore a backup. A database last checkpointed by an older build does not say which log belongs to it; an older log without commits is noticed only after its next checkpoint.

A server does not start on a database that had accounts if `rustsql.auth` is missing. Put the file back, or restore a backup. To start with the account of the command line alone, pass `--new-accounts` to `serve` once; all other accounts and their privileges are gone then. A database last used by an older build gets this protection with its first start.

### Storage Error Reference

| Error | SQL Errno | Meaning | Immediate Action |
|---|---:|---|---|
| `CorruptChecksum` | `1030` | Stored IEEE CRC32 does not match page bytes in `rustsql.db` (or WAL header). Indicates media bitflip, external overwrite, or torn page outside WAL coverage. | **Do not edit files in place.** Preserve the directory and restore from a verified backup. |
| `CorruptPage` | `1030` | Structural violation (out-of-bounds slot offset, truncated inline record, record CRC mismatch, overflow chain cycle, unknown page type). | Preserve directory, inspect with `rustsql doctor` / `rustsql check`, and restore from verified backup. |
| `CorruptWal` | `1030` | Interior WAL corruption, non-monotonic LSN, corrupt WAL header, or missing pre-checkpoint LSNs. | Preserve directory; restore from last verified backup. |
| `TruncatedFile` | `1030` | `rustsql.db` byte length is not a multiple of `8,192` or is smaller than `Superblock.total_pages`. | Preserve directory; check disk/filesystem health and restore from backup. |
| `WalHalted` | `1030` | `wal.sync_data()` returned an OS error, leaving durability of the in-flight commit batch **uncertain**. RustSQL immediately halts all further writes so unconfirmed commits are never published. | Stop the process, inspect OS/disk logs, preserve a copy of `--data-dir`, restart on the directory to run recovery, and **reconcile uncertain client transactions** before retrying writes. |
| `DiskFull` | `1030` | `ENOSPC` during WAL append or checkpoint. A checkpoint that finds no room for its pages is tried again later, and writes go on meanwhile. If pre-sync WAL truncation succeeds, prior commits remain intact and only the failing batch aborts; if truncation fails, RustSQL escalates to `WalHalted`. | Free disk space immediately, verify with `rustsql check` / `rustsql status`, then resume. |
| `DirectoryLocked` | `1030` | Another `rustsql` process holds `rustsql.lock`. | Confirm whether another instance is running; never delete `rustsql.lock` while another `rustsql` process is alive. |
| `UnsupportedVersion` / `UnsupportedWalVersion` / `UnsupportedPageSize` | `1030` | On-disk format version or page size does not match this binary (`FORMAT_VERSION = 1`, `WAL_VERSION = 1`, `8,192 B`). | Stop and check binary version; do not downgrade a data directory without a backup. |

### Incident Response Playbook

1. **Freeze and preserve the original directory first:**
   Stop the `rustsql` process and copy the entire `--data-dir` (including `rustsql.db` and `rustsql.wal`) to a read-only forensic path before running any recovery or restore command.
2. **Diagnose without mutating:**
   Run `rustsql doctor --data-dir <copy>` and `rustsql check --data-dir <copy>` to capture the exact page ID, checksum mismatch, or WAL diagnostic.
3. **Reconcile `WalHalted` (if applicable):**
   If the failure was `WalHalted` (uncertain sync rather than media corruption), restart against a verified copy (or the preserved directory after fixing storage) so WAL replay determines cleanly whether the final batch committed, then query the application ledger before replaying client retries.
4. **Restore into a fresh empty directory:**
   Follow Section 4 below—never restore directly on top of the damaged directory.

---

## 4. Backup, Verification & Restore Runbook (Stage 8 CLI)

RustSQL provides offline / quiescent physical backup tooling. **Golden rule:** Always restore into a **fresh, empty directory**, verify integrity and application queries there, and keep the original directory untouched until verification succeeds.

### Check Health & Telemetry

```sh
rustsql check  --data-dir ./mydb
rustsql status --data-dir ./mydb
rustsql doctor --data-dir ./mydb
```

- `check`: Audits Page 0 `Superblock`, every allocated page CRC32, B+ tree structural invariants, overflow chains, the entries of every index against the rows (as `CHECK TABLE` does), and foreign-key integrity. Indexes whose keys an older version computed are not compared: the next start builds them again.
- `status`: Prints compact database state (pages, tables, checkpoint LSN, WAL size, format version).
- `doctor`: Runs read-only environment, lock, permissions, disk-space, and format diagnostics.

### Take and Verify a Physical Backup

1. Quiesce or stop writes to `./mydb` (offline snapshot required in `0.1`).
2. Create the backup snapshot into a new target path:
   ```sh
   rustsql backup --data-dir ./mydb --output ./backups/mydb-20261217
   ```
   Without a WAL archive the source directory is only read. With one (`--wal-archive-dir`, or a bound `rustsql.archive.json`) the backup first checkpoints and archives the pending WAL.

   To check an archive, name the database it must belong to: `rustsql archive-verify --wal-archive ./wal-archive --data-dir ./mydb` (or `--backup-dir ./backups`). Without that, only the segments' consistency among themselves is checked, and the output says `database: not checked`.
3. Immediately verify the backup checksums and structural integrity:
   ```sh
   rustsql verify --backup-dir ./backups/mydb-20261217
   ```
   A backup that has not passed `rustsql verify` is not a valid recovery point.

### Restore to a Fresh Directory

```sh
rustsql restore --backup-dir ./backups/mydb-20261217 --target-dir ./mydb-restored
rustsql check   --data-dir ./mydb-restored
```

Verify row counts and key application invariants against `./mydb-restored` before pointing `rustsql serve --data-dir ./mydb-restored` at it and archiving the previous directory.

Backups and restores do not stop at a broken foreign key: rows without their parent row, a missing parent table, or columns of incompatible types, all of which `SET foreign_key_checks = 0` allows. They copy the data as it is and name each such key with the number of its rows: `BACKUP DATABASE` in `SHOW WARNINGS`, the commands `backup`, `verify`, `restore` and `replica-init` in lines that begin with `warning:`, `verify` and `restore` also as `fk_integrity_ok: false`. Damaged files still stop them. `rustsql check` fails for such rows.

### Online Hot Backups (Live Server, Non-Blocking DML Copy)

While `rustsql serve` is actively serving concurrent reads, writes, DDL, and checkpoints, sessions holding global `Privilege::SUPER` (strictly — `GRANT OPTION` alone is insufficient) can capture a crash-consistent physical snapshot without stopping the server:

```sh
# Start server with backup directory confinement (optional but recommended; requires --data-dir)
rustsql serve --port 3306 --user root --database app \
  --data-dir ./mydb --wal-archive-dir ./wal-archive --backup-dir ./backups
```

The account created at first startup holds every privilege with `GRANT OPTION` but not `SUPER`. It may grant `SUPER` to itself. This is needed only once, as the grant persists in `rustsql.auth`:

```sql
GRANT SUPER ON *.* TO 'root'@'127.0.0.1';
BACKUP DATABASE TO 'mydb-hot-20261219';
```

Returns a single-row report (`backup_dir`, `backup_lsn`, `wal_generation`, `timeline_id`, `backup_ts_us`, `total_rows`, `replayed_txs`, `duration_ms`; `u64` columns saturate at `i64::MAX`).

- **Protocol:** Serialized by top-level `hot_backup_lock` (`L_backup`) without holding `checkpoint_gate`. Captures a live WAL spool tap (`L4`) before taking an untorn Page 0 snapshot (`L2`), fuzzy-copies `rustsql.db` with zero live locks so normal DML commits proceed unblocked during the Phase 2 DB copy, snapshots `rustsql.auth` directly from memory when `accounts: Some(persistent_store)` is supplied (avoiding Windows sharing-violation races; `accounts: None` copies `rustsql.auth` from disk with `0o600` on Unix without widening permissions, and passing a non-persistent `AccountStore` when `rustsql.auth` exists fails closed), triggers an FPI barrier + strictly monotonic `backup_ts_us` end fence (`L2 -> L3`, advancing `last_commit_ts_us` by +1 µs), waits for `end_lsn` durability, replays spooled WAL offline to `end_lsn`, verifies integrity/FKs/digests strictly read-only (any queued `pending_drop_roots` reclamation runs solely in the in-memory overlay, leaving `rustsql.db` and the 32-byte `rustsql.wal` untouched), writes a `BackupManifest` v3 (`verified: false`), and publishes via a single directory `rename` for new targets or marker-guarded (`.rustsql-restore-in-progress`) multi-file publish for pre-existing empty directories.
- **Checkpoint Recycle Window:** If a checkpoint recycles a WAL segment while a hot backup tap is active, the completed segment is spooled to the backup before truncation (single-pass read when `wal_archive_dir` is enabled). Destination spool I/O errors fail closed for that backup only and never halt live checkpoints; live WAL read faults propagate and halt the checkpoint.
- **Seamless PITR Chaining:** Hot backups emit the exact `backup_lsn`, `wal_generation`, `backup_ts_us`, and `timeline_id` anchors required by `rustsql restore --backup-dir ... --wal-archive ...` (and `--live-wal`), and reset FPI tracking at `end_lsn` so post-backup WAL frames always start with fresh full-page images. Because `last_commit_ts_us` advances to `backup_ts_us.saturating_add(1)`, post-backup commits have `commit_ts_us > backup_ts_us`.
- **Safety Guarantees:**
  - Rejected without global `SUPER` (`1227 / 42000`), inside an explicit transaction (`1314 / HY000`), or on in-memory/non-shared catalogs (`1235 / HY000`).
  - Validates `--backup-dir` at startup (requires `--data-dir`, rejects empty/whitespace/NUL, symlinks, regular files, and overlap with `--data-dir` or persisted `rustsql.archive.json` / `--wal-archive-dir`).
  - Refuses paths overlapping `--data-dir` or effective `wal_archive_dir` (including persisted `rustsql.archive.json`), non-empty targets, empty/whitespace/NUL paths, trailing spaces/dots, non-prefix `:`, Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), `output_dir == backup_base_dir`, rooted/drive-relative relative paths, `..` traversal, and target or intermediate symlinks (re-checked before staging and before publish).
  - Restricts staging, spool, `rustsql.lock`, `rustsql.db`, `rustsql.auth`, and manifest outputs to `0o700` / `0o600` on Unix.
  - Supports `KILL QUERY` / `cancel` checks across lock wait, DB copy, auth snapshot, sync fence wait, WAL replay, read-only verification, and chunked SHA-256 hashing.
  - Always verify with `rustsql verify --backup-dir <path>` before relying on a backup as a recovery point.

---

## 5. Logical Export / Import & Migration Safety (`dump` / `import`)

Logical SQL export/import is the **only supported path** for migrating data from MySQL 8.4 or rebuilding a database across format boundaries:

```sh
# Export deterministic schema + rows from an existing RustSQL directory
rustsql dump --data-dir ./mydb --output ./mydb-export.sql

# Dry-run unsupported-clause precheck before importing
rustsql import --data-dir ./mydb-rebuilt --input ./mydb-export.sql --check-only

# Import into a fresh empty directory
rustsql import --data-dir ./mydb-rebuilt --input ./mydb-export.sql

# Verify physical and relational integrity on the rebuilt directory
rustsql check --data-dir ./mydb-rebuilt
```

- **MySQL dumps:** `rustsql import` reads files written by MySQL 8.4 `mysqldump`; see *Loading `mysqldump` files* in [COMPATIBILITY.md](COMPATIBILITY.md) for what is ignored and what is rejected.
- **Fail-before-import validation:** `rustsql import` parses the whole file and reports unsupported clauses (triggers, stored routines, events, generated columns, prefix keys and the like) with their line numbers **before** it changes the target directory, so partial or silently altered schemas cannot slip through.
- **What a failed import leaves:** `rustsql import` commits up to 1,000 consecutive `INSERT` statements together (a `BEGIN` or `autocommit=0` in the file keeps the file's own transactions). If a statement fails, everything before it is committed and nothing of the failing statement; the error names the statement's number. If the process is killed, what is left ends at the last committed batch, so import into a fresh directory again.
- **Foreign keys:** A dump turns `FOREIGN_KEY_CHECKS` off while it loads and restores the old value at its end, so self-referencing tables and foreign key cycles load in any row order. The rows are restored as they are, including rows that were inserted while checks were off; `rustsql check` reports those.
- **Equivalence verification:** After rebuilding via `restore` or `import`, compare canonical `ORDER BY` query digests and run `rustsql check` on both source and destination directories before cutting over.

---

## 6. Upgrade & Rollback Rehearsal Checklist

Before upgrading `rustsql` to a newer release:

1. Stop the running server cleanly (triggers final checkpoint and recycles `rustsql.wal`).
2. Run `rustsql check --data-dir ./mydb`.
3. Take and verify a backup: `rustsql backup` -> `rustsql verify`.
4. Optionally capture a logical dump: `rustsql dump --data-dir ./mydb > ./pre-upgrade.sql`.
5. Start the new binary against a **restored copy** first, run `rustsql check` and application tests, then cut over.
6. **Rollback:** Stop the upgraded binary, switch back to the previous binary version, and point it at a clean `rustsql restore` of the pre-upgrade backup.

---

## 7. Async WAL-Streaming Read Replicas & Promotion (Block R3)

The primary runs with `--replication-port` and `--backup-dir`. The account the replica logs in with needs global `SUPER`:

```sql
-- On the live primary:
GRANT SUPER ON *.* TO 'root'@'127.0.0.1';
BACKUP DATABASE TO 'seed-bkp';
```

```sh
# 1. The backup above is ./backups/seed-bkp. With the primary stopped, an offline copy works too:
#    rustsql backup --data-dir ./primary --output ./backups/seed-bkp

# 2. Seed replica read-only (does NOT fork timeline_id or modify rustsql.db / rustsql.wal)
rustsql replica-init --backup-dir ./backups/seed-bkp --target-dir ./replica

# 3. Start standby (password ONLY via env var; refuses --wal-archive-dir)
RUSTSQL_PASSWORD=... rustsql serve --port 3307 --user root --database app \
  --data-dir ./replica --replica-of 127.0.0.1:3308 [--replica-tls-ca ./ca.pem]

# 4. Promote online (requires SUPER, outside active tx) OR offline
# SQL: PROMOTE REPLICA;
# Offline CLI:
rustsql replica-promote --data-dir ./replica
```

- A replica directory (`rustsql.standby` marker, written by `replica-init` and by the first successful attach) refuses every writable open without `--replica-of`: a local write would silently diverge it from its primary. `replica-promote` accepts only such a directory and changes nothing on any other. A replica set up by an older version is marked the first time the new version attaches it; until then `replica-promote` refuses it, so if its primary is already gone, start it with `--replica-of` and run `PROMOTE REPLICA`.
- On attach the replica shows the primary the last commit it holds (LSN and commit timestamp; for a fresh seed, the backup time). A replica that is ahead of the primary, or holds a commit the primary never made (for example after the primary was rolled back to an older copy of its directory), is refused with `HistoryDiverged`; reseed it.
- The primary keeps completed WAL generations in `<data-dir>/rustsql.replwal/` for replicas that are behind or restarting, up to `--wal-keep-bytes` in total (by default twice `--max-transaction-bytes`, 2 GiB). A completed generation is at most about 64 MiB and often much smaller; one larger than the limit is not kept. Once the directory exists, every writable open keeps feeding it, also without `--replication-port`; delete it to reclaim the space after removing all replicas.
- Standbys re-encode the first touch of every page in a local WAL generation as a full 8 KiB `FpiPage`, preventing double-crash `PageDelta` corruption during `wal::recover_with_expected_timeline`.
- Promotion checkpoints dirty pages, resets `rustsql.wal` to `wal_gen + 1`, forks a fresh distinct 128-bit `timeline_id` onto Page 0 (`generation += 1`, `sync_all()`), clears `auto_inc`, and clears persisted `read_only`/`super_read_only` entries from `rustsql.auto.cnf` before disabling the in-memory read-only flags so the promoted primary is isolated from the old primary's timeline. If a crash interrupts promotion after `rustsql.wal` is reset and before Page 0 is forked (scenario b), retry `rustsql replica-promote --data-dir ./replica` (the on-disk database still carries the old `timeline_id` cleanly). If clearing `rustsql.auto.cnf` fails after Page 0 has already forked, the in-memory role is still updated to `PROMOTED`; fix the filesystem error and remove persisted `read_only`/`super_read_only` before accepting writes.
- SQL accounts and grants are local to each server. A replica seed omits the primary's account file. Configure a standby-local administrator and provision additional standby readers locally as a SUPER user. Standbys use READ COMMITTED isolation.
- **Upgrades:** upgrade the replicas first, then the primary. A replica that is older than its primary and does not know its formats or its index keys says so in `SHOW REPLICA STATUS` and in the log, and keeps the data that it has until it is upgraded. This version also changed the protocol between the two: a replica that is upgraded before its primary waits, and goes on by itself once the primary is upgraded too.
- If offline promotion reports that the timeline committed but persisted settings could not be cleared, fix the configuration write failure and restart without `--replica-of`. An administrator can then reset the persisted `read_only` and `super_read_only` settings and disable them for the running server.
- If a standby falls behind both `--wal-keep-bytes` retention and `wal_archive_dir` (when configured), the primary fails closed with `WalGap`: both servers log it, `SHOW REPLICA STATUS` shows it in `Last_Error` with `NULL` lag, and the replica must be reseeded (`BACKUP DATABASE TO` + `rustsql replica-init`).
