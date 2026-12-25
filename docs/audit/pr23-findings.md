# PR 23 reviews
**Devin Review** found 10 potential issues.

<!-- devin-review-body-findings ae5ec47d226d5d6ad595a54ff28ea2188be4eb06ed5eb10af12c5f737281ec39 8 -->
<details><summary>🐛 8 issues in files not directly in the diff</summary>

<!-- devin-review-comment {"id": "BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0001", "file_path": "src/session.rs", "start_line": 40745, "end_line": 40750, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Trigger writes commit despite disabled autocommit](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L40745-L40750)

On the first write with `autocommit = 0`, `run_in_trigger_atomic_boundary` commits the statement and its trigger writes. A subsequent `ROLLBACK` leaves both changes in place.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/23#bug-BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0001)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0002", "file_path": "src/session.rs", "start_line": 41146, "end_line": 41154, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Generated IDs collide with row zero](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L41146-L41154)

When a triggered `REPLACE` or upsert requests a generated ID, `probe_insert_conflicts_in_active_tx` can match an existing ID of zero. It then deletes or updates that row instead of inserting a new one. With `NO_AUTO_VALUE_ON_ZERO` enabled, probing an omitted ID fails instead.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/23#bug-BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0002)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0003", "file_path": "src/session.rs", "start_line": 42321, "end_line": 42328, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Concurrent upserts lose committed updates](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L42321-L42328)

A triggered upsert computes its update from `probe_insert_conflicts_in_active_tx` before locking the conflicting row. After waiting, `update_single_row_in_active_tx` writes that stale result without rereading the row.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/23#bug-BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0003)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0004", "file_path": "src/session.rs", "start_line": 40382, "end_line": 40387, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Trigger cache survives with stale definitions](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L40382-L40387)

During persistent trigger DDL, `get_or_load` can cache the old definitions under the new schema version. After commit, that session keeps skipping new triggers or firing dropped ones until another schema change.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/23#bug-BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0004)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0005", "file_path": "src/session.rs", "start_line": 42138, "end_line": 42143, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Load triggers reuse the final record](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L42138-L42143)

When `LOAD DATA` binds file fields to user variables, `exec_insert_with_triggers` fires only after all records are materialized. Every trigger reads the final record’s bindings, so earlier rows can store the wrong values.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/23#bug-BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0005)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0006", "file_path": "src/session.rs", "start_line": 42177, "end_line": 42186, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Generated column writes silently discarded](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L42177-L42186)

With an INSERT trigger, `exec_insert_with_triggers` accepts `INSERT ... SELECT` targeting a generated column. `build_initial_trigger_insert_row` discards that value and inserts the row instead of returning error 3105.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/23#bug-BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0006)

---

<!-- devin-review-comment {"id": "SEC_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0001", "file_path": "src/session.rs", "start_line": 40819, "end_line": 40843, "side": "RIGHT", "kind": "security"} -->

### 🟥 [Trigger rows bypass table privileges](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L40819-L40843)

`fire_triggers_with_omitted` exposes row values to a trigger definer without checking SELECT on the subject table. It also allows BEFORE triggers to change incoming values without checking UPDATE.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/23#security-SEC_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0001)

---

<!-- devin-review-comment {"id": "SEC_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0002", "file_path": "src/session.rs", "start_line": 40444, "end_line": 40455, "side": "RIGHT", "kind": "security"} -->

### 🟥 [Trigger drop can cross table grants](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L40444-L40455)

`exec_drop_trigger_stmt` can delete a replacement trigger on another table after authorization checked the original trigger’s table. The drop resolves the name again without rechecking privileges.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/23#security-SEC_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0002)

</details>

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/23" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->
# PR 23 inline
src/admin.rs:7306
<!-- devin-review-comment {"id": "BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0007", "file_path": "src/admin.rs", "start_line": 7304, "end_line": 7306, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

🔴 **Logical restore changes trigger literals**

For triggers created with `NO_BACKSLASH_ESCAPES`, `export_logical_sql` emits the original body under the dump’s backslash-escape mode. Restore can change literal values or reject the dump.

<details>
<summary>Learn more</summary>

[The dump header](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/admin.rs#L7040-L7044 "src/admin.rs:7040-7044") sets a fixed SQL mode without `NO_BACKSLASH_ESCAPES`. [render_create_trigger_ddl](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/catalog.rs#L751-L769 "src/catalog.rs:751-769") emits the stored body unchanged. [import_logical_sql](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/admin.rs#L7683-L7686 "src/admin.rs:7683-7686") parses that body using the dump session’s current mode, not the mode in which the body was created. [check_import_sql](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/admin.rs#L7613-L7633 "src/admin.rs:7613-7633") also splits and parses the entire script with fixed lexer settings.

**Example:** Create a trigger under `NO_BACKSLASH_ESCAPES` that writes a path literal containing `\n` as two characters. After dump and restore, it writes a newline instead.

**Recommended fix:** Preserve a trigger’s creation mode across export and import. If emitting SQL mode changes, make import splitting and preflight follow those changes as well, and test both a mode-sensitive literal and a literal ending in a backslash.

</details>

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/23" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->

---
*Was this helpful? React with 👍 or 👎 to provide feedback.*
---
src/parser.rs:724
<!-- devin-review-comment {"id": "BUG_pr-review-job-0e9299f8124c4bda9d2ea2c86241b000_0008", "file_path": "src/parser.rs", "start_line": 713, "end_line": 724, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

🔴 **Stored triggers lose executable-comment boundaries**

When an executable comment wraps a trigger body’s final expression, `parse_trigger_body` drops the comment terminator from the stored SQL. Creation succeeds, but every firing fails to parse.

<details>
<summary>Learn more</summary>

RustSQL’s [lexer](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/lexer.rs#L372-L376 "src/lexer.rs:372-376") consumes an active executable comment’s closing delimiter without emitting a token. The trigger parser records the end of the last SQL token, not the closing delimiter. [fire_triggers_with_omitted](https://github.com/balwahidi/rustsql/blob/08497bde3ee43c99d54fa1700cee5366e3cc3128/src/session.rs#L40830-L40843 "src/session.rs:40830-40843") then reparses the truncated text as a standalone body.

**Example:** `CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW SET NEW.n = /*!50003 1 */` succeeds. The stored body ends at `1`, so the next INSERT fails with an unterminated block comment.

**Recommended fix:** Store a standalone, token-equivalent body with balanced executable-comment delimiters. Test comments that wrap only the start or end of a body as well as comments that wrap the entire CREATE.

</details>

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/23" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->

---
*Was this helpful? React with 👍 or 👎 to provide feedback.*
---
