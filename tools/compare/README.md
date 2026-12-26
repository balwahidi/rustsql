# Comparison with MySQL

Scripts that run the same statements on RustSQL and on a real MySQL 8.4 and print what differs. They
found most of the bugs in `docs/audit/`. Nothing here is part of the product or of `cargo test`.

## Set up

- `npm install` in this folder (it needs only `mysql2`), and `cargo build --release --locked`.
- A MySQL 8.4 that holds nothing of value: the scripts create and drop databases, and connect as
  `root`. `MYSQL_PORT` (default 33984) and `MYSQL_PASSWORD` (default empty) say where it is. The results
  in `docs/audit/` came from a server started with
  `--sql-mode=STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION --default-time-zone=+00:00
  --character-set-server=utf8mb4 --collation-server=utf8mb4_0900_ai_ci --skip-log-bin
  --innodb-buffer-pool-size=64M`.
- `./mysql84.sh start` sets up such a server under `run/` on x86-64 Linux without root rights, in half a
  minute; `./mysql84.sh stop` ends it.
- `./serve.sh start 34100` and `./serve.sh stop 34100` run RustSQL with a data directory under `run/`.
  `RUSTSQL_BIN` chooses another build. The password `auditpass` is only for these servers.

## Scripts

| Script | What it does |
|---|---|
| `node diff.cjs file.sql --port 34100 [--all] [--unordered]` | Runs one SQL file on both servers; `smoke.sql` is an example |
| `node fuzz.cjs --port 34100 --seed 1 --rounds 10 --queries 150 [--kinds join,sub]` | Random queries of every kind, with and without indexes |
| `node idxfuzz.cjs --port 34100 --seed 1` | Random queries that can use an index |
| `node joinfuzz.cjs --port 34100 [--before-port 34101] --seed 1` | Random joins; also compares with an older build on the second port |
| `node dmlfuzz.cjs --port 34100 --seed 1 --rounds 10` | Random writes on tables with keys, foreign keys, `CHECK`, generated columns and triggers; compares errors, affected rows and contents after each statement, and shrinks what differs |
| `node reduce.cjs --port 34100 fuzz_34100_1.jsonl` | Shrinks what `fuzz.cjs` found to the smallest queries that still differ |
| `node lost.cjs 34100 18` | Lost updates: 16 connections count up the same rows for 18 seconds, in both isolation levels |
| `node matrix.cjs --port 34100 [--only between,in]` | Operators over every combination of operand types |
| `node numfuzz.cjs 34100 1 20000` | Random numeric expressions |
| `node datefuzz.cjs --port 34100 --old 34102 --seed 1 --count 15000` | Random dates, times, numbers and strings next to each other, also as typed parameters (`typed.cjs`); tells differences that an older build has from new ones |
| `node oncefuzz.cjs --port 34100 --old 34102 --seed 1 --count 6000` | How often the arguments of an expression are evaluated |
| `node collfuzz.cjs 1 utf8mb4_0900_ai_ci --port 34100` | Indexes under a collation |
| `node record.cjs [--port 34100] ../../tests/data/answers/x.txt` | Writes MySQL's answers into the files that `tests/audit_answers.rs` replays |
| `node ../collations/generate.cjs --check` | Whether the weights in `src/collation` are those of MySQL; without `--check` writes them |
| `node functions.cjs 34100` | Every built-in function and operator of MySQL 8.4 |
| `RSPORT=34100 node pool.cjs` | Connection pools, transactions, streaming |
| `PORT=34100 node locks.cjs rustsql <case>` | Locking and isolation; `mysql` in place of `rustsql` for the reference |
| `node lockfuzz.cjs --port 34100 --cases lockcases.txt` | Scripted interleavings of 2 to 4 sessions: which sessions wait after each step, what finishes with which result, the data at the end |
| `node lockfuzz.cjs --port 34100 --seed 1 --rounds 200` | The same with random transactions, shrunk when they differ; `--mysql-only` runs MySQL against itself, `--timeouts` lets every wait run into 1205, `--locks "<setup>" "<statement>"` shows what MySQL locks |
| `node crash.cjs 34100 <data dir> 5 1` | Kills its own server under load and checks that no commit is lost |
| `node perf2.cjs 34100 [filter]` | Speed of each kind of query next to MySQL (`ROWS=100000`) |
| `./rebench.sh <binary> 34100` | The shorter benchmark for one build |
| `probe_storage.rs` | Damaged pages and logs; see its first lines |

A fuzzer that finds something prints the seed and the query. Reduce the query, then add it to `tests/`
with the result that MySQL gives.
