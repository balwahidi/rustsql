# PR 21 reviews
**Devin Review** found 10 potential issues.

<!-- devin-review-body-findings ae5ec47d226d5d6ad595a54ff28ea2188be4eb06ed5eb10af12c5f737281ec39 8 -->
<details><summary>🐛 8 issues in files not directly in the diff</summary>

<!-- devin-review-comment {"id": "BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0001", "file_path": "src/session.rs", "start_line": 5455, "end_line": 5461, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Consistent snapshots deadlock after locked truncates](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L5455-L5461)

After a locked truncate, `execute_statement` starts the consistent snapshot before draining pending drops. The snapshot holds the schema read lock that [drain_shared_pending_drops](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L19750-L19757 "src/session.rs:19750-19757") needs exclusively. The session hangs and the waiting writer blocks new schema readers.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/21#bug-BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0001)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0002", "file_path": "src/session.rs", "start_line": 5455, "end_line": 5455, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Buffered writes cross explicit table locks](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L5455)

After an uncommitted write, `execute_statement` releases the table lock, letting another session lock the table for reading. [commit_active_tx](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L2133-L2173 "src/session.rs:2133-2173") then publishes the write without checking that lock.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/21#bug-BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0002)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0003", "file_path": "src/session.rs", "start_line": 9270, "end_line": 9275, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Rejected table definitions commit pending writes](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L9270-L9275)

For duplicate `ENUM` or `SET` members, `acquire_ddl_table_locks` commits before [collation validation](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L10520-L10522 "src/session.rs:10520-10522") rejects the definition. A subsequent rollback cannot undo the earlier writes.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/21#bug-BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0003)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0005", "file_path": "src/session.rs", "start_line": 9046, "end_line": 9081, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [View DDL ignores cross-session locks](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L9046-L9081)

When another session holds a view lock, `plan_stmt_table_locks` never locks the target of `DROP VIEW` or `CREATE OR REPLACE VIEW`. The lock holder can lose the view or see its definition change before unlocking.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/21#bug-BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0005)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0006", "file_path": "src/session.rs", "start_line": 9437, "end_line": 9448, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Missing lock target skips implicit commit](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L9437-L9448)

When a target table is missing, `exec_lock_tables` returns before the implicit commit. A later rollback now discards writes that the lock request previously committed.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/21#bug-BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0006)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0007", "file_path": "src/session.rs", "start_line": 8900, "end_line": 8919, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### ⚠️ [Foreign-key DDL locks the wrong database](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L8900-L8919)

For a qualified child table, `plan_stmt_table_locks` resolves unqualified foreign-key parents in the session database. [Foreign-key validation](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L20190-L20209 "src/session.rs:20190-20209") uses the child’s database instead. The DDL can proceed despite a WRITE lock on the actual parent.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/21#bug-BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0007)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0008", "file_path": "src/session.rs", "start_line": 9486, "end_line": 9496, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### ⚠️ [Table locks ignore per-alias permissions](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L9486-L9496)

When a table is locked under an alias, `exec_lock_tables` records access by table name alone. Reads under unlocked aliases succeed, and a WRITE alias makes a READ alias writable.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/21#bug-BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0008)

---

<!-- devin-review-comment {"id": "SEC_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0001", "file_path": "src/session.rs", "start_line": 6400, "end_line": 6407, "side": "RIGHT", "kind": "security"} -->

### 🟥 [Grant option can confer WAL access](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L6400-L6407)

Pre-existing pattern: [check_stmt_privileges](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/session.rs#L3703-L3716 "src/session.rs:3703-3716") checks grant authority but not ownership of the privileges being granted. `exec_grant` now extends that pattern to `REPLICATION SLAVE`. An account with global `GRANT OPTION` alone can grant access to the server’s WAL stream.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/21#security-SEC_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0001)

</details>

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/21" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->
# PR 21 inline
src/server.rs:709
<!-- devin-review-comment {"id": "BUG_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0004", "file_path": "src/server.rs", "start_line": 709, "end_line": 709, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

🔴 **Fresh IPv6 listeners reject bootstrap login**

On a fresh server bound to `::1`, `LoopbackServer::bind` seeds only the [IPv4 bootstrap account](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/auth.rs#L1151-L1159 "src/auth.rs:1151-1159"). [Host matching](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/auth.rs#L833-L846 "src/auth.rs:833-846") rejects the IPv6 peer, so the only account cannot log in.

<details>
<summary>Learn more</summary>

The startup guardrail accepts IPv6 loopback without TLS, and the new listener can bind exclusively to that address. The [in-memory bootstrap](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/auth.rs#L1151-L1159 "src/auth.rs:1151-1159") and [persistent bootstrap](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/auth.rs#L1188-L1200 "src/auth.rs:1188-1200") still assign the administrator only to `127.0.0.1`. The [SQL handshake](https://github.com/balwahidi/rustsql/blob/1fb23f98ea27406df98304d2258e7d04eac84285/src/protocol.rs#L2622-L2629 "src/protocol.rs:2622-2629") checks the actual peer IP, so the sole account does not match.

**Example:** Start a new instance with `--bind-address ::1` and connect to `::1` using the configured user and password. Startup succeeds but login returns access denied.

**Recommended fix:** Make the bootstrap account reachable on the configured loopback family without broadening it to remote peers. Preserve bootstrap protections and cover both fresh persistent and in-memory servers.

</details>

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/21" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->

---
*Was this helpful? React with 👍 or 👎 to provide feedback.*
---
src/server.rs:463
<!-- devin-review-comment {"id": "SEC_pr-review-job-3b356d5934214470ac4b555ad2c9b2dc_0002", "file_path": "src/server.rs", "start_line": 456, "end_line": 463, "side": "RIGHT", "kind": "security"} -->

🟨 **Remote SQL still accepts plaintext**

Pre-existing pattern: the SQL handshake allowed plaintext alongside TLS on loopback. `validate_network_and_tls_config` now permits remote binds based on TLS availability alone. Remote sessions without an account TLS requirement still expose queries and results to network observers.

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/21" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->

---
*Was this helpful? React with 👍 or 👎 to provide feedback.*
---
