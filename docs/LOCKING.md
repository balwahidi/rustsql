# Row, gap and next-key locks

How `src/storage/lock_mgr.rs` and the statements that use it lock rows and ranges. The reference is InnoDB
in MySQL 8.4.10; what is stated about it was read from `performance_schema.data_locks` and from scripted
sessions. Table locks (`LOCK TABLES`), metadata locks and `L0` are outside of this: see `docs/HANDOFF.md`.

## What there is to lock

A row has a **canonical key** (encoded primary key, or the row id of a table without one) and one **entry**
in each secondary index (`index key + suffix`). Both are byte strings whose order is that of the B+ tree.
The canonical keys are treated as one more index, *the clustered one*.

| Lock | Held as | Blocks others from |
|---|---|---|
| Row `S`/`X` | one key of the clustered index | locking the row in a mode that conflicts |
| Entry `S`/`X` | one key of a secondary index | the same for the entry |
| Unique key `X` | prefix in a unique index (as before) | writing the same value |
| Range | an interval of one index, `gap` or `S`/`X` | **inserting** a key into the interval; with `S`/`X` also from locking, in a mode that conflicts, any row or entry *that exists* in it |
| Pending entries | the keys that a transaction has added to secondary indexes, not committed yet | an implicit `X` lock on each |

Ranges never conflict with ranges as such. `gap` parts are compatible with everything but inserts. A
conflict between the `S`/`X` parts needs a row in both, and whoever asks knows the rows that he read: he
asks for them, never for "the overlap".

A next-key lock is not a kind of its own: it is a range that includes the key at its end.

### Why intervals and not locks on every record

InnoDB ties a gap to the record after it, and has to move locks when records come and go. Here pages are
versions, and nobody can see another transaction's new records. An interval needs no record at its ends,
stays right when rows in it are deleted or added, and costs the same for ten rows and ten million: a
full scan holds a single range. So there is no escalation at 10,000 rows any more.

## The lock manager

One mutex, as before; it is a leaf (nothing else is locked while it is held). State per table:

- `keys: BTreeMap<(index, key), entry>` with holders and a FIFO queue. Ordered, so that a range request
  finds the locks inside its interval without looking at others.
- `ranges`: per index and transaction three sets of disjoint, sorted intervals (`gap`, `S`, `X`); intervals that touch
  or overlap are merged. Whether a key is covered is one binary search per transaction that
  holds ranges on that index.
- `pending`: per transaction, batches of the entries it added, flat in one buffer. A batch is sorted when
  the first scan looks at it, not before: writers only append.
- inserts that wait.
- the newest commit that gave up locks of the table before it was published (see *Early lock release*).

A table without ranges costs a statement that takes none one check of an empty map per lock.

### Requests

- **Row or entry, `S`/`X`.** Granted if no other transaction holds it in a conflicting mode, by itself or
  through a range, and nobody waits in its queue before it whose mode conflicts. Else it is queued
  at that key. Covered by an own range of enough strength: held already, nothing is recorded.
- **Insert** of a row: all its keys (canonical, entries, unique prefixes) at once. It waits while another transaction has
  any range over one of them. If there is none, the entries are added to `pending` *in the same critical
  section*: either the scan sees the new entry or the insert sees the range. Waiting inserts block
  nobody, and nobody blocks them but the owners of ranges.
- **Scan** of an interval of one index, `S`/`X`, with or without gaps. It goes through the interval in the
  order of the index up to the first key that conflicts: a lock of another transaction, an entry that
  is pending, or a row *that the caller has read* inside a range of another transaction. All before that key
  is granted, *the gap in front of it as well*; then the scan queues for the key itself like any other
  request (a pending entry first becomes a real `X` lock of its owner). In a secondary index the
  row lock follows the entry before the next entry is looked at. For more than 10,000 rows that were read the
  caller may say "unknown", and any overlap with another transaction's `S`/`X` range counts as a conflict.
  A scan that had to wait returns at once after it got the key: what comes behind may have changed.

Without gaps (`READ COMMITTED`) the scan does the same, but keeps only locks on keys, not the range.

### Waiting, deadlocks

Every waiter waits for one key, or as an insert for the owners of ranges. The edges of the wait-for
graph are computed from the state: conflicting holders, owners of ranges over the key, conflicting waiters
before it. The search runs before a request sleeps, *and again for a waiter whose edges grow*: a range that is granted
over a key for which an insert is waiting adds an edge without anybody starting to wait. As the owner of that range is running then, the
cycle can only close when he waits himself, and his own search finds it.

The victim is the transaction with the least weight: rows changed plus locks held. On a tie it is the one
that closes the circle.

When locks go away, the queues of the keys in question are looked at, for a range all keys in the interval with a
queue, and the inserts that wait at the table.

### Early lock release

Locks go when a commit is staged, before it is published, and the next holder waits for the publication
before it reads. For keys the slot table stays. For a scan the newest such commit of the *table* counts.

## How a statement scans

`find` reads a view without locks, as before. The change is what happens with what it read:

1. Read a view. Note the **footprint**: per index the intervals that were read, in order, and the rows in them;
   with a `LIMIT` only up to the last row that was taken.
2. If all of the footprint was locked *before the view was opened*, the result is final.
3. Lock the footprint in the order of the scan. If nothing of the table was committed since the view was
   opened (`table_may_have_changed_since`) and nothing had to wait, the result is final too.
4. Else start again at 1. Locks are only added, so this ends.

Under `REPEATABLE READ` *every row that was read* stays locked, whether it matches or not, as in InnoDB.
Under `READ COMMITTED` each row that was read is locked (it waits), and given back if it does not match. `UPDATE` through the
clustered index does not wait there for a locked row whose committed version does not match.

Extent of the intervals under `REPEATABLE READ`, `p` and `n` being the entries that exist (committed, own or pending)
before and after:

| Read | Locks |
|---|---|
| All columns of a unique key `=`, row exists | the row and its entry, no gap |
| The same, no row | gap `(p, n)` |
| Other key or prefix `=`, or a range in a secondary index `=` | `(p, last match]`, gap up to `n` |
| Range in the primary key | `(p, last]`, gap up to `n`; a lower bound `>=` that exists has no gap before it |
| Other range in a secondary index | as above, and the entry `n` itself is locked, not its row |
| To the end of the index | up to infinity |
| No index | the whole clustered index |
| Stops at a `LIMIT` | up to and with the last row read |
| Backwards | `data_locks` decides, see the matrix of the tests |

A read that needs only the columns of a secondary index locks no rows with `FOR SHARE`, only entries.

Keys of long texts are shortened. An interval is made of the bounds that the scan itself uses, so a value
that would match is always inside.

## Writes

- `INSERT` and the new keys of an `UPDATE` go through the *insert* request before the change is buffered, also for
  each cascade and trigger. A table without a primary key inserts at infinity. The row lock of a new row stays explicit.
- An `UPDATE` that changes an entry leaves the old one (the row lock protects it) and adds the new one.
- A duplicate (1062) leaves a shared lock on what it met: the row for a primary key, `(p, entry]` for a
  secondary one; `REPLACE` and `ON DUPLICATE KEY UPDATE` take it exclusively.
- A statement that fails keeps its locks, as in InnoDB. Its pending entries go; a key that it had
  inserted becomes a gap lock. The same for `ROLLBACK TO SAVEPOINT`.
- Bulk inserts that claim the table (`claim_table`) do so only if no other transaction holds a range in it.

## What reads but does not lock by itself

`INSERT ... SELECT`, subqueries of DML, plain reads under `SERIALIZABLE`, joins and locking clauses in inner query blocks run in
the general executor, which notes what it reads (`src/exec/read_log.rs`). The log notes
intervals per index as well as rows, and for each the mode and the `NOWAIT` or `SKIP LOCKED` of the query block and
table that read it. The session then locks this footprint with steps 1 to 4 above. Rows to skip are handed
to the next attempt, whose scans leave them out.

## Limits

Each key and each interval counts as one lock against the limit (1206). A statement that only reads for a write and would
exceed it takes a single range over the clustered index instead.
