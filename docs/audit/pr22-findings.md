# PR 22 reviews
**Devin Review** found 7 potential issues.

<!-- devin-review-body-findings ae5ec47d226d5d6ad595a54ff28ea2188be4eb06ed5eb10af12c5f737281ec39 5 -->
<details><summary>🐛 5 issues in files not directly in the diff</summary>

<!-- devin-review-comment {"id": "BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0001", "file_path": "src/session.rs", "start_line": 20820, "end_line": 20822, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Generated column changes orphan foreign keys](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/session.rs#L20820-L20822)

Changing a stored generated expression without changing its type recomputes key values in `plan_modify_or_change_column`. [Foreign-key validation](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/session.rs#L20882-L20980 "src/session.rs:20882-20980") skips existing references when the type stays unchanged. The rebuild commits rows that no longer satisfy their foreign keys.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/22#bug-BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0001)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0002", "file_path": "src/exec.rs", "start_line": 19629, "end_line": 19635, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Prefix indexes miss collation matches](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L19629-L19635)

`plan_base_table_at` uses a truncated key for equality even when the collation expands characters. [Key encoding](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/storage/format.rs#L1094-L1107 "src/storage/format.rs:1094-1107") truncates before folding, so `ß` and `ss` land in different one-character prefixes. The lookup misses matching rows.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/22#bug-BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0002)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0003", "file_path": "src/exec.rs", "start_line": 19665, "end_line": 19673, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Prefix index lookups duplicate rows](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L19665-L19673)

`plan_base_table_at` builds duplicate ranges when different `IN` values share an indexed prefix. [execute_base_access](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L37008-L37035 "src/exec.rs:37008-37035") appends each range’s rows, so matching rows appear more than once.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/22#bug-BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0003)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0004", "file_path": "src/exec.rs", "start_line": 41211, "end_line": 41215, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Functional time keys lose fractional seconds](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L41211-L41215)

`eval_index_expr_value` drops fractional seconds from `TIME` expressions, even with an explicit `TIME(6)` cast. Unique indexes reject distinct times within one second, and [exact lookups](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L18213-L18217 "src/exec.rs:18213-18217") miss fractional values.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/22#bug-BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0004)

---

<!-- devin-review-comment {"id": "BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0005", "file_path": "src/exec.rs", "start_line": 40103, "end_line": 40103, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

### 🐛 [Functional indexes conflate enum labels and ordinals](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L40103)

`canonical_expr_key` treats `CONCAT(status, '')` and `CONCAT(+status, '')` as identical. For enums, [unary plus](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L15947-L15956 "src/exec.rs:15947-15956") converts the label to its ordinal. The optimizer probes the label index for the ordinal and misses matching rows.

[View finding in Devin Review](https://app.devin.ai/review/balwahidi/rustsql/pull/22#bug-BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0005)

</details>

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/22" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->
# PR 22 inline
src/admin.rs:1900
<!-- devin-review-comment {"id": "BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0006", "file_path": "src/admin.rs", "start_line": 1894, "end_line": 1900, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

🟡 **Migration preview misjudges generated column additions**

`preview_alter` treats a generated column on a populated table as a column without a default. It rejects valid `NOT NULL` additions and misses duplicate generated values on nullable `UNIQUE` additions.

<details>
<summary>Learn more</summary>

The ADD COLUMN preview records the generated expression but still applies [the ordinary default-value check](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/admin.rs#L1945-L1976 "src/admin.rs:1945-1976"). It then [adds the same backfill value to each simulated row](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/admin.rs#L2053-L2070 "src/admin.rs:2053-2070"). The [DDL executor](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/session.rs#L21442-L21491 "src/session.rs:21442-21491") instead evaluates the expression for each existing row and validates the resulting values.

**Example:** On a table with two rows containing the same `x`, `ADD g INT AS (x + 1) STORED NOT NULL` is valid but flagged unsafe. `ADD g INT AS (x + 1) STORED UNIQUE` is flagged safe but fails with a duplicate-key error.

**Recommended fix:** Share the generated-column backfill and validation logic with the preview, then use the computed values for constraint checks and subsequent simulated ALTER actions.

</details>

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/22" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->

---
*Was this helpful? React with 👍 or 👎 to provide feedback.*
---
src/fulltext.rs:1109
<!-- devin-review-comment {"id": "BUG_pr-review-job-c997c3d764d04753bc9087c70b8e63eb_0007", "file_path": "src/fulltext.rs", "start_line": 1100, "end_line": 1109, "side": "RIGHT", "based_on_repo_rules": false, "kind": "bug"} -->

🟡 **Query expansion drops wide-key document terms**

`eval_query_expansion_with_cancel` retokenizes snapshot rows using their synthetic locator length. [The overlay](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L1497-L1503 "src/exec.rs:1497-1503") uses the shorter physical locator when indexing those rows. Expansion drops terms that fit on disk and misses related documents.

<details>
<summary>Learn more</summary>

[Full-text snapshot reconciliation](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L1451-L1470 "src/exec.rs:1451-1470") gives an uncommitted wide-primary-key row a synthetic locator when it has no physical row ID yet. [Overlay creation](https://github.com/balwahidi/rustsql/blob/cbb349e0bae13ebf50f7d20af2daadd48f2e8663/src/exec.rs#L1497-L1503 "src/exec.rs:1497-1503") tokenizes the row using the physical eight-byte budget so first-pass search still finds it. Expansion retokenizes the row using the synthetic locator length and discards terms that already passed the correct budget check.

**Example:** Commit a row containing `photonics`. In a new transaction, insert a row with a 1,534-character primary key and text `quantum photonics`. Searching for `quantum` with query expansion finds the inserted row in the first pass but misses the committed row because expansion drops `photonics`.

**Recommended fix:** Reuse the overlay entry’s `DocTokens` for expansion. Tokenize only rows fetched from the base index, where the locator is already physical.

</details>

<!-- devin-review-badge-begin -->
<a href="https://app.devin.ai/review/balwahidi/rustsql/pull/22" target="_blank"><picture><source media="(prefers-color-scheme: dark)" srcset="https://static.devin.ai/assets/gh-devin-review-dark.svg?v=4"><img src="https://static.devin.ai/assets/gh-devin-review-light.svg?v=4" alt="Devin Review"></picture></a>
<!-- devin-review-badge-end -->

---
*Was this helpful? React with 👍 or 👎 to provide feedback.*
---
