# Row, gap and next-key locks

How `src/storage/lock_mgr.rs` and the statements that use it lock rows and ranges. The reference is InnoDB
in MySQL 8.4.10; what is stated about it was read from `performance_schema.data_locks` and from scripted
sessions. Table locks (`LOCK TABLES`), metadata locks and `L0` are outside of this: see `docs/HANDOFF.md`.

## State of the work

Work stopped on 2026-12-26 before it was complete. The rest of this document describes the goal; this section says
how much of it is code.

| Statement | Locks |
|---|---|
| `INSERT`, `REPLACE`, `ON DUPLICATE KEY UPDATE`, changes by `UPDATE` and `DELETE`, cascades, trigger statements | *write* request (`src/session/row_writes.rs`). Several paths in `src/session.rs` also take point locks as before, among them DML of several tables; not every path was checked |
| Failed statements, `ROLLBACK TO SAVEPOINT` | give back entries, keep gaps |
| Bulk load | claim of the table |
| `SELECT ... FOR UPDATE` / `FOR SHARE`, finding the rows of `UPDATE` and `DELETE` | as before: locks on single rows, or on the whole table (`locking_reads.rs`, `read_locks.rs`) |
| `INSERT ... SELECT`, subqueries of DML, reads under `SERIALIZABLE`, joins | as before |

No statement calls the *scan* request yet (`src/storage/lock_mgr/scan.rs`); only its tests do. So a range that was read is not protected
against inserts by a gap lock, and gaps come only from duplicates, failed statements and savepoints.

Not started: scans in SQL statements, ranges in the read log, locking clauses in subqueries, derived tables and
`UNION` (1235), joins and DML of several tables through indexes, gaps for foreign keys, `ORDER BY ... LIMIT` along an index.

To do first, because it was written but not reviewed:

1. The second version of the lock manager. The review of the first found two ways to get two exclusive holders
   of one row; the second version is meant to fix them. Its speed was not measured.
2. The conversion of the row writes, and its speed.
3. The limits and circles of table locks (`src/session/waits.rs`).

Then the *scan* request in reads of one table, the read log, joins, and `tools/compare/lockfuzz.cjs` against MySQL after each step.
Before the new locks 93 of its 170 scripted runs differed from MySQL; it was not run again since.

## What there is to lock

A row has a **canonical key** (encoded primary key, or the row id of a table without one) and one **entry**
in each secondary index. The name of an entry is `index prefix + canonical key`, *also where the index
stores a row id behind the prefix* (composite and most text primary keys): that id is unknown when a row is
inserted, and equal values are read in the order of the primary key anyway. The canonical keys are treated as one more index, *the
clustered one*. A new row of a table without a primary key has the canonical key "infinity + transaction + number of the row", also as the suffix of its entries: it is behind
all rows that exist, and no two new rows share a name.
If such a table has a unique key that MySQL clusters by, intervals that end inside a group of equal values take all of the group.

| Lock | Held as | Blocks others from |
|---|---|---|
| Row `S`/`X` | one canonical key | locking the row in a mode that conflicts |
| Entry `S`/`X` | one entry | the same for the entry |
| Unique key `X` | prefix in a unique index (as before) | writing the same value |
| Range | an interval of one index, `gap` or `S`/`X` | **inserting** a key into the interval; with `S`/`X` also from locking, in a mode that conflicts, any row or entry *that exists* in it |
| Touched entries | the entries that a transaction has added *or removed* and not committed, and the canonical key of a new row without a primary key | an implicit `X` lock on each |

Ranges never conflict with ranges as such. `gap` parts are compatible with everything but inserts. A
conflict between the `S`/`X` parts needs a row in both, and whoever asks knows the rows that he read: he
asks for them, never for "the overlap". A next-key lock is a range that includes the key at its end.

### Why intervals and not locks on every record

InnoDB ties a gap to the record after it, and has to move locks when records come and go. Here pages are
versions, and nobody can see another transaction's new records. An interval needs no record at its ends,
stays right when rows in it are deleted or added, and costs the same for ten rows and ten million: a
full scan holds a single range. So there is no escalation at 10,000 rows any more.

## The lock manager

One mutex, as before; it is a leaf (nothing else is locked while it is held).

- The hash map of keys with holders and a FIFO queue stays as it is. Entries of secondary indexes are keys too.
- **Sorted runs.** What a transaction has locked in a table, and the entries it touched, are kept per index as runs of at most
  4,096 keys, flat in one buffer. The last run is unsorted and searched one by one; a full one is sorted (keys that
  came in order are only checked) and has its smallest and largest key and its highest statement number noted, so that a search or an undo skips it. A range request looks into the runs of the *other* transactions of the
  table and asks the hash map whether what it finds is still held. Each key carries the number of the statement that added it, so that undoing one is a filter.
  Keys that were given back stay until half of the runs is dead; then they are compacted.
- **Touched entries** are also in a hash map from the entry to its owners and how often they touched it, so that a point request never searches the runs of others.
- **Ranges** per index and transaction: three sets of disjoint, sorted intervals (`gap`, `S`, `X`), merged where they touch
  or overlap. Whether a key is covered is one binary search per transaction that holds ranges on that index.
- Per table the keys that have a queue, sorted, the inserts that wait, and the claim of a bulk load.

A table without ranges costs a statement that takes none one check of an empty map per lock.

### Requests

- **Row or entry, `S`/`X`.** Granted if no other transaction holds it in a conflicting mode, as a key, as a touched entry or
  through a range, and nobody waits in its queue before it whose mode conflicts. Else it is queued
  at that key. Covered by an own range of enough strength: held already, nothing is recorded.
- **Write of a row**, one atomic request: the new canonical key and unique prefixes `X`, "no foreign range over a new key", and `X` on
  each entry that goes away, against entry locks and `S`/`X` ranges. If all of it is free, the locks are taken and the
  touched entries recorded *in the same critical section*: either the scan sees the entry or the writer sees the range.
  If anything is not, **what this request has added is given up before it waits**, and all is checked again afterwards. What the transaction held before stays, such as the row that
  an `UPDATE` changes. Duplicates are looked for before ranges are waited for, and before the wait for the row that any insert met the new keys are given up as well.
  An `X` lock that was made from a touched entry goes with the last touch.
  A key that a queue has granted to a request whose new check fails is released like any other, so that the next waiter wakes. All waits for one row share one deadline (1205). The lock of a new row, and of each row that is written, is always
  recorded, also under an own range: the next holder has to learn of the commit that gave it up (see *Early lock release*). Rows of a statement are written one after the other. Waiting for ranges, a write blocks nobody.
- **Scan** of one index: the bounds of the predicate, the extension to the neighbours `p` and `n`, the keys that the caller
  read inside (up to 10,000, else "unknown"), `S`/`X`, with or without gaps, and what to do with a conflict (wait, fail, skip). It goes through the bounds in
  order up to the first key that conflicts: held or touched by another transaction, or read by the caller and inside a foreign `S`/`X` range ("unknown": any overlap). All before that key
  is granted, *the gap in front of it as well*; then the scan queues for the key itself like any other
  request (a touched entry first becomes a real `X` lock of its owner; the mode that he held before is noted, and an undo of his statement restores it). In a secondary index the
  row lock follows the entry before the next entry is looked at. The gap of the extension never waits: it ends at the first key that
  another transaction has added. Where the neighbour `n` is locked itself (see the table below), the scan waits for it like for any key. A scan that had to wait returns as soon as it has the key. With `SKIP LOCKED` `(previous key, skipped key]` is left out of the range.
  **Where a conflicting foreign `S`/`X` range lies, the new range gets only the gap**, and the keys that the caller named are locked one by one: there may be a row that he has not read yet and the other one has locked.
  He finds it when he reads again, and then has to ask for it.
- All of them wait for a foreign claim of the table. Only a gap that an undo or a missing row leaves does not; the loader knows the key itself from the list that the claim gave him.

Without gaps (`READ COMMITTED`) the scan does the same, but keeps only locks on keys, not the range.

### Waiting, deadlocks

The edges of the wait-for graph are computed from the state: conflicting holders, owners of ranges or touched entries, conflicting waiters
before it. The search runs before a request sleeps. A range granted over a key for which a write is waiting adds an edge without anybody
starting to wait; its owner is running then, so the circle can only close when he waits himself, and his own search finds it.

The victim is the lightest transaction: rows changed plus the number of its different (table, index, mode), as InnoDB counts
lock structures and not keys. On a tie it is the one that closes the circle.

When locks go away, the queues of the keys in question are looked at, for a range all queues inside the interval, and the writes that wait at the table.

### Early lock release

Locks go when a commit is staged, before it is published. For keys the slot table stays. A scan waits for everything that is staged before it
opens the view of its next attempt; `table_may_have_changed_since` knows staged commits too.

## How a statement scans

**`REPEATABLE READ`: chunk by chunk.** Read the next chunk of the index from a view, lock it in the order of the scan, and accept
it if nothing had to wait and nothing of the table was committed since the view was opened. Otherwise read *this chunk* again from a new view; if all
that it shows was locked before that view was opened, it is final. What was accepted cannot change any more, so each wait costs
one chunk and not the scan from its start. A chunk has at most 10,000 rows and ends where a group of equal values ends if the index stores row ids; a larger group is one chunk.
With subqueries in the condition a chunk is accepted only when what they read is locked and final too; else it is tested again without their cached results.
`ORDER BY ... LIMIT` that cannot be read in the order of an index would lock all that it reads, as in InnoDB. Where MySQL follows an index (also backwards) and this server does not yet, only the rows of the result
are locked, until it does. Every row that was read stays locked, whether it matches or not.

**`READ COMMITTED`:** lock what was read, load the latest version of just these rows, test it, and give back what does not match. After a wait the scan goes on from the key that it waited for with a new view, so a row that was inserted there is found; with `LIMIT` it goes on
past rows that were given back. Rows committed before that place may be missed, as in InnoDB. An `UPDATE` that scans a range of the clustered index or all of it does not wait for a
locked row whose committed version does not match; with `=` or `IN` on the whole key it does.

**Point reads** by a full unique key lock first and read then. If the row is not there, its lock becomes a gap lock. If only a foreign range is in the way, the
row is looked up first: one that is not there never waits.

Extent of the intervals under `REPEATABLE READ`, `p` and `n` being the neighbours that exist (committed, own or added by others):

| Read | Locks |
|---|---|
| All columns of a unique key `=`, row exists | the row and its entry, no gap |
| The same, no row | gap `(p, n)` |
| Other key or prefix `=`, or a range in a secondary index `=` | `(p, last match]`, gap up to `n` |
| Range in the primary key | `(p, last]`, gap up to `n`; a lower bound `>=` that exists has no gap before it, an upper bound `<=` that exists none behind it |
| Other range in a secondary index | `(p, n]`: the entry `n` is locked too, and its row as well, except by a `SELECT` that has to read the row and whose condition the index decides alone (index condition pushdown) |
| To the end of the index | up to infinity |
| No index | the whole clustered index |
| Stops at a `LIMIT` | up to and with the last row read |
| Backwards | `data_locks` decides, see the matrix of the tests |

A read that needs only the columns of a secondary index locks no rows with `FOR SHARE`, only entries.

Keys of long texts are shortened. An interval is made of the bounds that the scan itself uses, so a value
that would match is always inside.

## Writes

- Every change of a row goes through the *write* request before it is buffered, also those of cascades and triggers. A table without a primary key inserts at infinity.
- A duplicate (1062) leaves a shared lock on what it met: the row for a primary key, `(p, entry]` for a
  secondary one; `REPLACE` and `ON DUPLICATE KEY UPDATE` take it exclusively.
- A statement that fails keeps its locks, as in InnoDB. The entries it touched are forgotten, with the `X` locks made from them, and whoever waited for one goes on.
  Each index that had got a key keeps the gap `(p, n)` around it, under `READ COMMITTED` nothing. The same for `ROLLBACK TO SAVEPOINT`; back to a savepoint that
  was set before the transaction first used a table, all locks go.
- Foreign keys under `REPEATABLE READ`: a parent that is missing leaves a gap lock in its index, and deleting or re-keying a parent locks the gaps in the indexes of its children.
- A bulk load checks for foreign ranges in the critical section that gives it the claim. If there are any it gives the claim up, waits for their owners like any waiter, and tries again.

## What reads but does not lock by itself

`INSERT ... SELECT`, subqueries of DML, plain reads under `SERIALIZABLE`, joins and locking clauses in inner query blocks run in
the general executor, which notes what it reads (`src/exec/read_log.rs`). The log notes
intervals per index and the stored keys of the rows (not keys encoded again from values), and for each the mode and the `NOWAIT` or `SKIP LOCKED` of the query block and
table that read it. The session locks this footprint and accepts the result as above; else all is read again. Rows to skip are handed
to the next attempt, whose scans leave them out. Under `READ COMMITTED` `INSERT ... SELECT` and subqueries of DML lock nothing that they only read.

Locking joins and DML of several tables read whole tables today and lock the rows of the result. "Every row that was read" may be applied to them only
once they read through indexes; until then they keep the locks they take now.

## Limits

Each key and each interval counts as one lock against the limit (1206). A statement that only reads for a write and would
exceed it takes a single range over the clustered index instead.

## Known differences from InnoDB

If several sessions insert the same key and the first one rolls back, the second one gets it and the third one waits; in InnoDB both got a shared lock and one ends with 1213.
