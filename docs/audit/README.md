# Audit of December 2026

- `audit-report.md`: the bugs found on 2026-12-23, before any was fixed. Most are fixed on
  `fix/audit-critical`; `docs/HANDOFF.md` lists what is still open. Its line numbers are those of the
  trees that it names.
- `pr21-findings.md`, `pr22-findings.md`, `pr23-findings.md`: review comments on the three pull
  requests, copied from GitHub.
- `merge-log.md`: how each conflict was resolved when the pull requests were merged into the fixes. It
  says which side was kept where, which helps when a test fails after the merge.
- `tools/compare/`: the scripts that compare RustSQL with MySQL.

## Notes on the code

- Every scalar function outside the parser's special forms lives in `src/exec/functions/` and is found by `functions::lookup(name)`. Add new ones there, in a file per family, with result type, collation and argument checks as the existing ones do. A volatile function must be marked (`is_volatile`), because subquery results are cached only if no volatile call happened.
- Operators without their own AST node are `FuncCall` nodes with a name no user can type (`src/exec/operators.rs`).
- `src/exec/scan.rs` compiles WHERE conditions, group keys and outputs of single-table queries, and `join_pipeline.rs` uses the same compiler. It must give exactly the result of the general evaluator in src/exec.rs. In it `node()` calls `pred()` for conditions and `pred()`'s last arm calls `node()`: a condition kind that is in neither recurses for ever. If you change how something is compared, converted or typed, change or check both. Adding `@scan_test := 1` to the select list turns the one-pass path off, and `SessionConfig.force_full_scan` turns indexes, hash joins and set lookups off: run your cases in all ways and compare.
- Expression trees are limited to 2,500 levels, counted while parsing (`grow()` and the height functions in the parser). Anything new that nests or repeats must be counted and must not take quadratic time: try it with 60,000 repetitions. All tree walks that you add must go through `Expr::for_each_child`/`for_each_child_mut` in src/ast.rs, and new AST fields must be added there.
- Lock order: backup gate, metadata locks, schema lock, row locks, checkpoint gate, write gate, catalog mutex, MVCC state, WAL state. Never call `sc.lock()` or open a second read view on a thread that has one open.
- Tests known to depend on machine load: `ddl_makes_progress_under_write_load` in tests/audit_locks.rs, the time ratio in tests/audit_subqueries.rs, and one connection reset in block_r3_wal_replication. Run such a test again by itself before you call it broken.
- Read the whole existing function or statement path before you add to it. The best change here is usually one new file plus a few lines at the call site.
