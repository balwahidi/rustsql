#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use rustsql::{
    ErrorCategory, QueryOutput, Session, SessionConfig, Value, parse_statement, split_statements,
};

const FIRST_STMTS: [&str; 8] = [
    "SELECT 1;",
    "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
    "INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10);",
    "INSERT INTO stock (id, item, qty) VALUES (2, 'Tea', 5);",
    "UPDATE stock SET qty = qty - 3 WHERE id = 1;",
    "SELECT item, qty FROM stock WHERE id = 1;",
    "DELETE FROM stock WHERE id = 2;",
    "SELECT item, qty FROM stock WHERE id = 2;",
];

const STEADY_STATE_STMTS: [&str; 8] = [
    "SELECT 1;",
    "INSERT INTO stock (id, item, qty) VALUES (2, 'Tea', 5);",
    "UPDATE stock SET qty = qty - 3 WHERE id = 1;",
    "SELECT item, qty FROM stock WHERE id = 1;",
    "UPDATE stock SET qty = qty + 3 WHERE id = 1;",
    "DELETE FROM stock WHERE id = 2;",
    "UPDATE stock SET qty = qty WHERE id = 1;",
    "SELECT item, qty FROM stock WHERE id = 2;",
];

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn median_f64(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    sorted[sorted.len() / 2]
}

fn percentile_us(samples_ns: &mut [u64], pct: f64) -> f64 {
    if samples_ns.is_empty() {
        return 0.0;
    }
    samples_ns.sort_unstable();
    let idx = ((samples_ns.len() - 1) as f64 * pct).round() as usize;
    samples_ns[idx] as f64 / 1_000.0
}

fn read_linux_vm_rss_bytes() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

struct CorpusSummary {
    e03_loaded: usize,
    e03_passed: usize,
    edge_total: usize,
    edge_passed: usize,
    failures: Vec<String>,
    edge_results: Vec<(String, bool, String)>,
}

fn run_corpus() -> CorpusSummary {
    let cfg = SessionConfig::default();
    let mut failures = Vec::new();
    let mut e03_loaded = 0usize;
    let mut e03_passed = 0usize;

    let candidates = [
        PathBuf::from(r"D:\rustsql\.planning\runs\E03\20261217-002\cases.tsv"),
        PathBuf::from(".planning/runs/E03/20261217-002/cases.tsv"),
    ];
    let corpus_path = candidates.into_iter().find(|p| p.exists());

    if let Some(path) = corpus_path {
        let raw = fs::read_to_string(&path).expect("read E03 cases.tsv");
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let mut parts = line.splitn(3, '\t');
            let id = parts.next().unwrap_or("");
            let expected = parts.next().unwrap_or("") == "true";
            let sql = parts.next().unwrap_or("");
            e03_loaded += 1;
            let actual = parse_statement(sql, &cfg).is_ok();
            if actual == expected {
                e03_passed += 1;
            } else {
                failures.push(format!("e03:{id} expected={expected} actual={actual}"));
            }
        }
    } else {
        failures.push("e03:cases.tsv not found".to_string());
    }

    // 7 new edge cases verifying Wave A fixes and Stage 1 extensions.
    let mut edge_results = Vec::new();

    // 1. tab-comment
    {
        let ok = parse_statement("SELECT 1; --\tcomment after tab", &cfg).is_ok();
        edge_results.push((
            "tab-comment".to_string(),
            ok,
            "parse --\\t comment".to_string(),
        ));
        if !ok {
            failures.push("edge:tab-comment".to_string());
        }
    }

    // 2. backslash-escape (default mode: no_backslash_escapes = false)
    {
        let mut s = Session::new();
        let ok = matches!(
            s.execute_one(r"SELECT 'it\'s \\ escaped';"),
            Ok(QueryOutput::Rows { ref rows, .. })
                if rows.len() == 1 && rows[0][0] == Value::Text(r"it's \ escaped".to_string())
        );
        edge_results.push((
            "backslash-escape".to_string(),
            ok,
            "decoded \\' and \\\\ under default mode".to_string(),
        ));
        if !ok {
            failures.push("edge:backslash-escape".to_string());
        }
    }

    // 3. backslash-no-escape-exec (no_backslash_escapes = true vs false + executable comment bypass)
    {
        let mut s_default = Session::new();
        let rejected_default = s_default.execute_one(r"SELECT 'abc\';").is_err();
        let no_bs_cfg = SessionConfig {
            no_backslash_escapes: true,
            ..SessionConfig::default()
        };
        let mut s_no_bs = Session::with_config(no_bs_cfg.clone());
        let accepted_no_bs = matches!(
            s_no_bs.execute_one(r"SELECT 'abc\';"),
            Ok(QueryOutput::Rows { ref rows, .. })
                if rows.len() == 1 && rows[0][0] == Value::Text(r"abc\".to_string())
        );
        // Exact Wave A sqlparser-guard bypass: `/*!80000` is inside string in default mode,
        // but exposed as an unsupported executable comment under NO_BACKSLASH_ESCAPES.
        let bypass_sql = r"SELECT 'x\' /*!80000 , 1 */ -- ';";
        let bypass_default_str = matches!(
            s_default.execute_one(bypass_sql),
            Ok(QueryOutput::Rows { ref rows, .. })
                if rows.len() == 1 && rows[0][0] == Value::Text("x' /*!80000 , 1 */ -- ".to_string())
        );
        let bypass_no_bs_rejected = matches!(
            parse_statement(bypass_sql, &no_bs_cfg),
            Err(err) if err.category == ErrorCategory::Unsupported
        );
        let ok = rejected_default && accepted_no_bs && bypass_default_str && bypass_no_bs_rejected;
        edge_results.push((
            "backslash-no-escape-exec".to_string(),
            ok,
            "mode-aware backslash escapes + rejects exposed /*!80000 under NO_BACKSLASH_ESCAPES"
                .to_string(),
        ));
        if !ok {
            failures.push("edge:backslash-no-escape-exec".to_string());
        }
    }

    // 4. select-no-where
    {
        let ok = parse_statement("SELECT item, qty FROM stock;", &cfg).is_ok();
        edge_results.push((
            "select-no-where".to_string(),
            ok,
            "SELECT without WHERE clause".to_string(),
        ));
        if !ok {
            failures.push("edge:select-no-where".to_string());
        }
    }

    // 5. multirow-insert
    {
        let mut s = Session::new();
        let _ = s.execute_one(
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
        );
        let ok = matches!(
            s.execute_one(
                "INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10), (2, 'Tea', 5);"
            ),
            Ok(QueryOutput::Exec {
                affected_rows: 2,
                ..
            })
        );
        edge_results.push((
            "multirow-insert".to_string(),
            ok,
            "multi-row INSERT VALUES (..), (..)".to_string(),
        ));
        if !ok {
            failures.push("edge:multirow-insert".to_string());
        }
    }

    // 6. negative-int
    {
        let mut s = Session::new();
        let ok = matches!(
            s.execute_one("SELECT -42;"),
            Ok(QueryOutput::Rows { ref rows, .. })
                if rows.len() == 1 && rows[0][0] == Value::BigInt(-42)
        );
        edge_results.push((
            "negative-int".to_string(),
            ok,
            "unary minus negative integer literal".to_string(),
        ));
        if !ok {
            failures.push("edge:negative-int".to_string());
        }
    }

    // 7. semicolon-in-string
    {
        let parts = split_statements("SELECT 'alpha;beta;gamma';", false);
        let mut s = Session::new();
        let ok = parts.len() == 1
            && matches!(
                s.execute_one(parts[0]),
                Ok(QueryOutput::Rows { ref rows, .. })
                    if rows.len() == 1 && rows[0][0] == Value::Text("alpha;beta;gamma".to_string())
            );
        edge_results.push((
            "semicolon-in-string".to_string(),
            ok,
            "semicolon inside single quotes does not split statement".to_string(),
        ));
        if !ok {
            failures.push("edge:semicolon-in-string".to_string());
        }
    }

    let edge_total = edge_results.len();
    let edge_passed = edge_results.iter().filter(|(_, ok, _)| *ok).count();

    CorpusSummary {
        e03_loaded,
        e03_passed,
        edge_total,
        edge_passed,
        failures,
        edge_results,
    }
}

struct BenchSummary {
    batches: usize,
    stmts_per_batch: usize,
    warmup_cycles: usize,
    parse_only_batches_ns: Vec<f64>,
    parse_only_median_ns: f64,
    full_with_reset_batches_ns: Vec<f64>,
    full_with_reset_median_ns: f64,
    full_without_reset_batches_ns: Vec<f64>,
    full_without_reset_median_ns: f64,
    steady_state_no_reset_batches_ns: Vec<f64>,
    steady_state_no_reset_median_ns: f64,
}

fn run_benchmarks() -> BenchSummary {
    const BATCHES: usize = 5;
    const CYCLES_PER_BATCH: usize = 1_000; // 1,000 * 8 = 8,000 statements per batch
    const STMTS_PER_BATCH: usize = CYCLES_PER_BATCH * FIRST_STMTS.len();
    const WARMUP_CYCLES: usize = 2_000;

    let cfg = SessionConfig::default();

    // Warmup parse-only (2,000 cycles = 16,000 statements).
    for _ in 0..WARMUP_CYCLES {
        for &sql in &FIRST_STMTS {
            let stmt = parse_statement(black_box(sql), &cfg).expect("warmup parse");
            black_box(stmt);
        }
    }

    // 1. Parse-only benchmark: 5 batches x 8,000 statements.
    let mut parse_only_batches_ns = Vec::with_capacity(BATCHES);
    for _ in 0..BATCHES {
        let start = Instant::now();
        for _ in 0..CYCLES_PER_BATCH {
            for &sql in &FIRST_STMTS {
                let stmt = parse_statement(black_box(sql), &cfg).expect("bench parse");
                black_box(stmt);
            }
        }
        let elapsed_ns = start.elapsed().as_nanos() as f64;
        parse_only_batches_ns.push(elapsed_ns / STMTS_PER_BATCH as f64);
    }

    // Warmup full execution (2,000 cycles = 16,000 statements).
    let mut session = Session::new();
    for _ in 0..WARMUP_CYCLES {
        session.reset();
        for &sql in &FIRST_STMTS {
            let out = session.execute_one(black_box(sql)).expect("warmup exec");
            black_box(out);
        }
    }

    // 2. Full parse+bind+execute WITH session reset included in timed batch.
    let mut full_with_reset_batches_ns = Vec::with_capacity(BATCHES);
    for _ in 0..BATCHES {
        let start = Instant::now();
        for _ in 0..CYCLES_PER_BATCH {
            session.reset();
            for &sql in &FIRST_STMTS {
                let out = session.execute_one(black_box(sql)).expect("bench exec");
                black_box(out);
            }
        }
        let elapsed_ns = start.elapsed().as_nanos() as f64;
        full_with_reset_batches_ns.push(elapsed_ns / STMTS_PER_BATCH as f64);
    }

    // 3. Full parse+bind+execute WITHOUT session reset (reset executed outside timed span).
    let mut full_without_reset_batches_ns = Vec::with_capacity(BATCHES);
    for _ in 0..BATCHES {
        let mut acc_ns: u128 = 0;
        for _ in 0..CYCLES_PER_BATCH {
            session.reset();
            let start = Instant::now();
            for &sql in &FIRST_STMTS {
                let out = session.execute_one(black_box(sql)).expect("bench exec");
                black_box(out);
            }
            acc_ns += start.elapsed().as_nanos();
        }
        full_without_reset_batches_ns.push(acc_ns as f64 / STMTS_PER_BATCH as f64);
    }

    // 4. Steady-state DML + SELECT (no DDL, no session reset: 8,000 consecutive statements).
    session.reset();
    session
        .execute_one(
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
        )
        .unwrap();
    session
        .execute_one("INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10);")
        .unwrap();
    for _ in 0..WARMUP_CYCLES {
        for &sql in &STEADY_STATE_STMTS {
            let out = session.execute_one(black_box(sql)).expect("warmup steady");
            black_box(out);
        }
    }
    let mut steady_state_no_reset_batches_ns = Vec::with_capacity(BATCHES);
    for _ in 0..BATCHES {
        let start = Instant::now();
        for _ in 0..CYCLES_PER_BATCH {
            for &sql in &STEADY_STATE_STMTS {
                let out = session.execute_one(black_box(sql)).expect("bench steady");
                black_box(out);
            }
        }
        let elapsed_ns = start.elapsed().as_nanos() as f64;
        steady_state_no_reset_batches_ns.push(elapsed_ns / STMTS_PER_BATCH as f64);
    }

    BenchSummary {
        batches: BATCHES,
        stmts_per_batch: STMTS_PER_BATCH,
        warmup_cycles: WARMUP_CYCLES,
        parse_only_median_ns: median_f64(&parse_only_batches_ns),
        parse_only_batches_ns,
        full_with_reset_median_ns: median_f64(&full_with_reset_batches_ns),
        full_with_reset_batches_ns,
        full_without_reset_median_ns: median_f64(&full_without_reset_batches_ns),
        full_without_reset_batches_ns,
        steady_state_no_reset_median_ns: median_f64(&steady_state_no_reset_batches_ns),
        steady_state_no_reset_batches_ns,
    }
}

struct WorkloadSummary {
    seed: u64,
    initial_rows: usize,
    final_rows: usize,
    load_ms: f64,
    read_ops: usize,
    read_hits: usize,
    read_misses: usize,
    read_ms: f64,
    read_p50_us: f64,
    read_p95_us: f64,
    read_p99_us: f64,
    write_ops: usize,
    write_dup_rollbacks: usize,
    write_ms: f64,
    tx_ops: usize,
    tx_checkouts_committed: usize,
    tx_exhaustion_rollbacks: usize,
    tx_restocks: usize,
    tx_ms: f64,
    tx_p50_us: f64,
    tx_p95_us: f64,
    tx_p99_us: f64,
    total_qty_sum: i64,
    session_checksum_hex: String,
    oracle_checksum_hex: String,
    oracle_match: bool,
    peak_catalog_bytes: usize,
    final_catalog_bytes: usize,
    linux_vm_rss_bytes: Option<u64>,
}

fn run_workload_replay() -> WorkloadSummary {
    const SEED: u64 = 1729;
    const INITIAL_ROWS: usize = 10_000;
    const BATCH_SIZE: usize = 50; // stays comfortably under default 4096-byte max_sql_bytes

    let mut rng = XorShift64::new(SEED);
    let mut session = Session::new();
    let mut oracle: BTreeMap<i32, (String, i32)> = BTreeMap::new();

    session
        .execute_one(
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
        )
        .expect("create stock");

    // 1. Deterministic load of 10,000 stock rows in 50-row multi-row INSERT batches.
    let load_start = Instant::now();
    let mut sql_buf = String::with_capacity(2048);
    for batch_start in (1..=INITIAL_ROWS).step_by(BATCH_SIZE) {
        sql_buf.clear();
        sql_buf.push_str("INSERT INTO stock (id, item, qty) VALUES ");
        let batch_end = (batch_start + BATCH_SIZE - 1).min(INITIAL_ROWS);
        for id in batch_start..=batch_end {
            if id > batch_start {
                sql_buf.push(',');
            }
            let qty = (rng.next_range(20) + 1) as i32; // small quantities (1..=20) so checkouts hit exhaustion
            let item = format!("SKU-{id:05}");
            sql_buf.push_str(&format!("({id},'{item}',{qty})"));
            oracle.insert(id as i32, (item, qty));
        }
        sql_buf.push(';');
        let out = session.execute_one(&sql_buf).expect("batch insert");
        assert!(matches!(
            out,
            QueryOutput::Exec { affected_rows, .. } if affected_rows == (batch_end - batch_start + 1) as u64
        ));
    }
    let load_ms = load_start.elapsed().as_secs_f64() * 1_000.0;
    let mut peak_catalog_bytes = session.catalog().estimated_memory_bytes();

    // 2. Phase R: 10,000 point reads (9,000 hits with hot-key skew + 1,000 misses).
    const READ_OPS: usize = 10_000;
    let mut read_latencies_ns = Vec::with_capacity(READ_OPS);
    let mut read_hits = 0usize;
    let mut read_misses = 0usize;
    let read_start = Instant::now();
    for i in 0..READ_OPS {
        let key: i32 = if i % 10 == 0 {
            (INITIAL_ROWS + 1 + (i / 10)) as i32 // guaranteed miss
        } else if i % 3 == 0 {
            (rng.next_range(100) + 1) as i32 // hot key
        } else {
            (rng.next_range(INITIAL_ROWS) + 1) as i32
        };
        let q = format!("SELECT item, qty FROM stock WHERE id = {key};");
        let t0 = Instant::now();
        let out = session.execute_one(&q).expect("point read");
        read_latencies_ns.push(t0.elapsed().as_nanos() as u64);

        let QueryOutput::Rows { rows, .. } = out else {
            panic!("expected rows");
        };
        match oracle.get(&key) {
            Some((exp_item, exp_qty)) => {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0][0], Value::Text(exp_item.clone()));
                assert_eq!(rows[0][1], Value::Int(*exp_qty));
                read_hits += 1;
            }
            None => {
                assert!(rows.is_empty());
                read_misses += 1;
            }
        }
    }
    let read_ms = read_start.elapsed().as_secs_f64() * 1_000.0;

    // 3. Phase W: 1,000 updates + 20 multi-row inserts (10 valid, 10 duplicate-2nd-key rollbacks) + 20 deletes.
    let write_start = Instant::now();
    let mut write_ops = 0usize;
    let mut write_dup_rollbacks = 0usize;

    for _ in 0..1_000 {
        let key = (rng.next_range(INITIAL_ROWS) + 1) as i32;
        let delta = (rng.next_range(5) + 1) as i32;
        let q = format!("UPDATE stock SET qty = qty + {delta} WHERE id = {key};");
        session.execute_one(&q).expect("phase W update");
        oracle.get_mut(&key).unwrap().1 += delta;
        write_ops += 1;
    }

    for k in 0..10 {
        let id1 = (INITIAL_ROWS + 100 + k * 2) as i32;
        let id2 = id1 + 1;
        let q = format!(
            "INSERT INTO stock (id, item, qty) VALUES ({id1}, 'NEW-{id1}', 15), ({id2}, 'NEW-{id2}', 25);"
        );
        session.execute_one(&q).expect("phase W multi-insert");
        oracle.insert(id1, (format!("NEW-{id1}"), 15));
        oracle.insert(id2, (format!("NEW-{id2}"), 25));
        write_ops += 1;
    }

    // 10 multi-row INSERTs with duplicate 2nd key -> must roll back atomically!
    for k in 0..10 {
        let fresh_id = (INITIAL_ROWS + 500 + k) as i32;
        let dup_id = (k + 1) as i32;
        let q = format!(
            "INSERT INTO stock (id, item, qty) VALUES ({fresh_id}, 'GHOST', 1), ({dup_id}, 'DUP', 99);"
        );
        let err = session.execute_one(&q).expect_err("expected duplicate key");
        assert_eq!(err.category, ErrorCategory::Constraint);
        assert_eq!(err.errno, 1062);
        write_dup_rollbacks += 1;
        write_ops += 1;
    }

    peak_catalog_bytes = peak_catalog_bytes.max(session.catalog().estimated_memory_bytes());

    for k in 0..20 {
        let del_id = (INITIAL_ROWS + 100 + k) as i32;
        let q = format!("DELETE FROM stock WHERE id = {del_id};");
        let out = session.execute_one(&q).expect("phase W delete");
        assert!(matches!(
            out,
            QueryOutput::Exec {
                affected_rows: 1,
                ..
            }
        ));
        oracle.remove(&del_id);
        write_ops += 1;
    }
    let write_ms = write_start.elapsed().as_secs_f64() * 1_000.0;

    // 4. Phase T: 5,000 mixed read/checkout/restock operations (70/20/10) including stock-exhaustion rollback.
    const TX_OPS: usize = 5_000;
    let mut tx_latencies_ns = Vec::with_capacity(TX_OPS);
    let mut tx_checkouts_committed = 0usize;
    let mut tx_exhaustion_rollbacks = 0usize;
    let mut tx_restocks = 0usize;
    let tx_start = Instant::now();

    for _ in 0..TX_OPS {
        let roll = rng.next_range(100);
        // Concentrate checkout/restock traffic on keys 1..=200 so stock exhaustion triggers reliably.
        let key = (rng.next_range(200) + 1) as i32;
        let t0 = Instant::now();
        if roll < 70 {
            let q = format!("SELECT qty FROM stock WHERE id = {key};");
            let QueryOutput::Rows { rows, .. } = session.execute_one(&q).expect("tx read") else {
                panic!("expected rows");
            };
            assert_eq!(rows[0][0], Value::Int(oracle[&key].1));
        } else if roll < 90 {
            // Checkout attempt of 5..=15 units.
            let wanted = (rng.next_range(11) + 5) as i32;
            let read_q = format!("SELECT qty FROM stock WHERE id = {key};");
            let QueryOutput::Rows { rows, .. } = session.execute_one(&read_q).expect("tx pre-read")
            else {
                panic!("expected rows");
            };
            let current_qty = rows[0][0].as_i32().expect("int qty");
            if current_qty < wanted {
                // Stock exhaustion: reject checkout and also verify strict i32 underflow rollback leaves row intact.
                let bad_q = format!("UPDATE stock SET qty = -2147483649 WHERE id = {key};");
                let err = session
                    .execute_one(&bad_q)
                    .expect_err("expected strict overflow rollback");
                assert_eq!(err.category, ErrorCategory::RangeOverflow);
                assert_eq!(err.errno, 1264);
                tx_exhaustion_rollbacks += 1;
            } else {
                let upd_q = format!("UPDATE stock SET qty = qty - {wanted} WHERE id = {key};");
                let out = session.execute_one(&upd_q).expect("tx checkout update");
                assert!(matches!(
                    out,
                    QueryOutput::Exec {
                        affected_rows: 1,
                        ..
                    }
                ));
                oracle.get_mut(&key).unwrap().1 -= wanted;
                tx_checkouts_committed += 1;
            }
        } else {
            // Restock/cancellation of 1..=10 units.
            let amount = (rng.next_range(10) + 1) as i32;
            let upd_q = format!("UPDATE stock SET qty = qty + {amount} WHERE id = {key};");
            session.execute_one(&upd_q).expect("tx restock");
            oracle.get_mut(&key).unwrap().1 += amount;
            tx_restocks += 1;
        }
        tx_latencies_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let tx_ms = tx_start.elapsed().as_secs_f64() * 1_000.0;

    // 5. Full table integrity verification & FNV-1a checksum against independent oracle.
    let QueryOutput::Rows { rows, .. } = session
        .execute_one("SELECT id, item, qty FROM stock ORDER BY id;")
        .expect("final scan")
    else {
        panic!("expected rows");
    };

    let mut session_hash: u64 = 0xCBF2_9CE4_8422_2325;
    let mut total_qty_sum: i64 = 0;
    for row in &rows {
        let id = row[0].as_i32().expect("id");
        let item = row[1].as_str().expect("item");
        let qty = row[2].as_i32().expect("qty");
        fnv1a_update(&mut session_hash, &id.to_le_bytes());
        fnv1a_update(&mut session_hash, item.as_bytes());
        fnv1a_update(&mut session_hash, &qty.to_le_bytes());
        total_qty_sum += i64::from(qty);
    }

    let mut oracle_hash: u64 = 0xCBF2_9CE4_8422_2325;
    for (&id, (item, qty)) in &oracle {
        fnv1a_update(&mut oracle_hash, &id.to_le_bytes());
        fnv1a_update(&mut oracle_hash, item.as_bytes());
        fnv1a_update(&mut oracle_hash, &qty.to_le_bytes());
    }

    let oracle_match = rows.len() == oracle.len() && session_hash == oracle_hash;
    assert!(oracle_match, "session diverged from oracle!");
    assert!(
        tx_exhaustion_rollbacks > 0,
        "expected stock-exhaustion rollbacks to trigger"
    );

    let final_catalog_bytes = session.catalog().estimated_memory_bytes();
    peak_catalog_bytes = peak_catalog_bytes.max(final_catalog_bytes);

    WorkloadSummary {
        seed: SEED,
        initial_rows: INITIAL_ROWS,
        final_rows: rows.len(),
        load_ms,
        read_ops: READ_OPS,
        read_hits,
        read_misses,
        read_ms,
        read_p50_us: percentile_us(&mut read_latencies_ns, 0.50),
        read_p95_us: percentile_us(&mut read_latencies_ns, 0.95),
        read_p99_us: percentile_us(&mut read_latencies_ns, 0.99),
        write_ops,
        write_dup_rollbacks,
        write_ms,
        tx_ops: TX_OPS,
        tx_checkouts_committed,
        tx_exhaustion_rollbacks,
        tx_restocks,
        tx_ms,
        tx_p50_us: percentile_us(&mut tx_latencies_ns, 0.50),
        tx_p95_us: percentile_us(&mut tx_latencies_ns, 0.95),
        tx_p99_us: percentile_us(&mut tx_latencies_ns, 0.99),
        total_qty_sum,
        session_checksum_hex: format!("{session_hash:016x}"),
        oracle_checksum_hex: format!("{oracle_hash:016x}"),
        oracle_match,
        peak_catalog_bytes,
        final_catalog_bytes,
        linux_vm_rss_bytes: read_linux_vm_rss_bytes(),
    }
}

fn fmt_f64_slice(vals: &[f64]) -> String {
    let items: Vec<String> = vals.iter().map(|v| format!("{v:.2}")).collect();
    format!("[{}]", items.join(", "))
}

fn main() {
    let corpus = run_corpus();
    let bench = run_benchmarks();
    let wl = run_workload_replay();

    let edge_json: Vec<String> = corpus
        .edge_results
        .iter()
        .map(|(id, passed, note)| {
            format!(
                "      {{\"id\": \"{}\", \"passed\": {}, \"note\": \"{}\"}}",
                json_escape(id),
                passed,
                json_escape(note)
            )
        })
        .collect();

    let failures_json: Vec<String> = corpus
        .failures
        .iter()
        .map(|f| format!("\"{}\"", json_escape(f)))
        .collect();

    let rss_json = match wl.linux_vm_rss_bytes {
        Some(v) => v.to_string(),
        None => "null".to_string(),
    };

    let json = format!(
        r#"{{
  "e03_corpus": {{
    "e03_loaded": {},
    "e03_passed": {},
    "edge_total": {},
    "edge_passed": {},
    "total_passed": {},
    "total_cases": {},
    "failures": [{}],
    "edge_cases": [
{}
    ]
  }},
  "benchmarks": {{
    "batches": {},
    "stmts_per_batch": {},
    "warmup_cycles": {},
    "parse_only_ns_per_stmt": {{
      "batches": {},
      "median": {:.2}
    }},
    "full_exec_with_reset_ns_per_stmt": {{
      "batches": {},
      "median": {:.2}
    }},
    "full_exec_without_reset_ns_per_stmt": {{
      "batches": {},
      "median": {:.2}
    }},
    "steady_state_no_reset_ns_per_stmt": {{
      "batches": {},
      "median": {:.2}
    }}
  }},
  "workload_replay": {{
    "seed": {},
    "initial_rows": {},
    "final_rows": {},
    "load_ms": {:.3},
    "reads": {{
      "ops": {},
      "hits": {},
      "misses": {},
      "ms": {:.3},
      "p50_us": {:.3},
      "p95_us": {:.3},
      "p99_us": {:.3}
    }},
    "writes": {{
      "ops": {},
      "duplicate_key_rollbacks": {},
      "ms": {:.3}
    }},
    "transactions": {{
      "ops": {},
      "checkouts_committed": {},
      "stock_exhaustion_rollbacks": {},
      "restocks": {},
      "ms": {:.3},
      "p50_us": {:.3},
      "p95_us": {:.3},
      "p99_us": {:.3}
    }},
    "integrity": {{
      "total_qty_sum": {},
      "session_checksum": "{}",
      "oracle_checksum": "{}",
      "oracle_match": {}
    }},
    "memory": {{
      "peak_catalog_bytes": {},
      "final_catalog_bytes": {},
      "linux_vm_rss_bytes": {}
    }}
  }}
}}"#,
        corpus.e03_loaded,
        corpus.e03_passed,
        corpus.edge_total,
        corpus.edge_passed,
        corpus.e03_passed + corpus.edge_passed,
        corpus.e03_loaded + corpus.edge_total,
        failures_json.join(", "),
        edge_json.join(",\n"),
        bench.batches,
        bench.stmts_per_batch,
        bench.warmup_cycles,
        fmt_f64_slice(&bench.parse_only_batches_ns),
        bench.parse_only_median_ns,
        fmt_f64_slice(&bench.full_with_reset_batches_ns),
        bench.full_with_reset_median_ns,
        fmt_f64_slice(&bench.full_without_reset_batches_ns),
        bench.full_without_reset_median_ns,
        fmt_f64_slice(&bench.steady_state_no_reset_batches_ns),
        bench.steady_state_no_reset_median_ns,
        wl.seed,
        wl.initial_rows,
        wl.final_rows,
        wl.load_ms,
        wl.read_ops,
        wl.read_hits,
        wl.read_misses,
        wl.read_ms,
        wl.read_p50_us,
        wl.read_p95_us,
        wl.read_p99_us,
        wl.write_ops,
        wl.write_dup_rollbacks,
        wl.write_ms,
        wl.tx_ops,
        wl.tx_checkouts_committed,
        wl.tx_exhaustion_rollbacks,
        wl.tx_restocks,
        wl.tx_ms,
        wl.tx_p50_us,
        wl.tx_p95_us,
        wl.tx_p99_us,
        wl.total_qty_sum,
        wl.session_checksum_hex,
        wl.oracle_checksum_hex,
        wl.oracle_match,
        wl.peak_catalog_bytes,
        wl.final_catalog_bytes,
        rss_json,
    );
    println!("{json}");

    assert!(
        corpus.failures.is_empty(),
        "corpus failures: {:?}",
        corpus.failures
    );
}
