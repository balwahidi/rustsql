//! Structured query plan representation, MySQL 8.4 `EXPLAIN FORMAT=TREE` /
//! `EXPLAIN ANALYZE` / `EXPLAIN FORMAT=JSON` renderers, and zero-overhead
//! execution telemetry structs.

use std::fmt::Write as _;
use std::time::Duration;

/// Maximum finite magnitude accepted for costs and timings before clamping so
/// formatted JSON numbers always round-trip cleanly as finite `f64` values.
const MAX_FINITE_METRIC: f64 = 1.0e300;

/// Converts a `Duration` to floating-point milliseconds.
#[inline]
pub fn duration_ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Normalizes a metric float to a finite, non-negative value (turning `NaN`,
/// infinities, and negative values including `-0.0` into `+0.0`).
#[inline]
fn sanitize_nonneg(v: f64) -> f64 {
    if !v.is_finite() || v <= 0.0 {
        0.0
    } else {
        v.min(MAX_FINITE_METRIC)
    }
}

// ============================================================================
// Actual Execution Statistics & Telemetry
// ============================================================================

/// Observed execution timing and cardinality metrics attached to a [`PlanNode`]
/// during `EXPLAIN ANALYZE`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PlanActualStats {
    pub first_row_ms: f64,
    pub total_ms: f64,
    pub rows: u64,
    pub loops: u64,
}

impl PlanActualStats {
    /// Builds actual stats from a single elapsed duration (setting both
    /// `first_row_ms` and `total_ms` to the elapsed duration in milliseconds).
    pub fn from_elapsed(elapsed: Duration, rows: u64, loops: u64) -> Self {
        let ms = sanitize_nonneg(duration_ms(elapsed));
        Self {
            first_row_ms: ms,
            total_ms: ms,
            rows,
            loops,
        }
    }

    /// Builds actual stats with explicit first-row and total times in
    /// milliseconds, clamping `first_row_ms` to at most `total_ms`.
    pub fn with_first_row(first_ms: f64, total_ms: f64, rows: u64, loops: u64) -> Self {
        let total = sanitize_nonneg(total_ms);
        let first = sanitize_nonneg(first_ms).min(total);
        Self {
            first_row_ms: first,
            total_ms: total,
            rows,
            loops,
        }
    }

    /// Converts an [`OpTiming`] directly into [`PlanActualStats`].
    pub fn from_timing(timing: &OpTiming) -> Self {
        Self::with_first_row(
            timing.first_row_ms,
            timing.total_ms,
            timing.rows,
            timing.loops,
        )
    }
}

impl From<&OpTiming> for PlanActualStats {
    fn from(timing: &OpTiming) -> Self {
        Self::from_timing(timing)
    }
}

impl From<OpTiming> for PlanActualStats {
    fn from(timing: OpTiming) -> Self {
        Self::from_timing(&timing)
    }
}

/// Per-operator execution timing and row counters collected inside
/// [`QueryExecTelemetry`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OpTiming {
    pub first_row_ms: f64,
    pub total_ms: f64,
    pub rows: u64,
    pub loops: u64,
}

impl OpTiming {
    /// Builds an [`OpTiming`] from a single elapsed duration, row count, and loop count.
    pub fn from_elapsed(elapsed: Duration, rows: u64, loops: u64) -> Self {
        let ms = sanitize_nonneg(duration_ms(elapsed));
        Self {
            first_row_ms: ms,
            total_ms: ms,
            rows,
            loops,
        }
    }

    /// Builds an [`OpTiming`] with explicit first-row and total milliseconds.
    pub fn with_first_row(first_ms: f64, total_ms: f64, rows: u64, loops: u64) -> Self {
        let total = sanitize_nonneg(total_ms);
        let first = sanitize_nonneg(first_ms).min(total);
        Self {
            first_row_ms: first,
            total_ms: total,
            rows,
            loops,
        }
    }

    /// Accumulates one execution loop into cumulative timing and row counters.
    pub fn record_loop(&mut self, first_ms: f64, total_ms: f64, rows: u64) {
        let total = sanitize_nonneg(total_ms);
        let first = sanitize_nonneg(first_ms).min(total);
        self.first_row_ms += first;
        self.total_ms += total;
        self.rows = self.rows.saturating_add(rows);
        self.loops = self.loops.saturating_add(1);
    }

    /// Converts this timing record directly into [`PlanActualStats`].
    pub fn to_actual_stats(&self) -> PlanActualStats {
        PlanActualStats::from_timing(self)
    }

    /// Converts cumulative multi-loop timing counters (e.g. gathered via
    /// [`OpTiming::record_loop`]) into per-loop average [`PlanActualStats`].
    pub fn to_per_loop_actual_stats(&self) -> PlanActualStats {
        if self.loops <= 1 {
            PlanActualStats::from_timing(self)
        } else {
            let denom = self.loops as f64;
            PlanActualStats::with_first_row(
                self.first_row_ms / denom,
                self.total_ms / denom,
                self.rows,
                self.loops,
            )
        }
    }
}

/// Execution telemetry for a single join step during `EXPLAIN ANALYZE`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct JoinExecTelemetry {
    pub join_idx: usize,
    pub build_timing: Option<OpTiming>,
    pub probe_timing: OpTiming,
    pub inner_scan_timing: OpTiming,
    pub built_on_left: bool,
    pub hash_distinct_keys: usize,
    pub fell_back_to_nested_loop: bool,
    /// The table was hashed in the end, whether or not that was planned.
    pub hashed: bool,
}

/// End-to-end query execution telemetry collected when `EXPLAIN ANALYZE` is
/// active (`Option<&mut QueryExecTelemetry>` incurs zero overhead when `None`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct QueryExecTelemetry {
    pub base_scan: OpTiming,
    pub base_filter: Option<OpTiming>,
    pub joins: Vec<JoinExecTelemetry>,
    pub post_filter: Option<OpTiming>,
    pub group_agg: Option<OpTiming>,
    pub having_filter: Option<OpTiming>,
    pub window: Option<OpTiming>,
    pub sort: Option<OpTiming>,
    pub used_top_k_sort: bool,
    pub distinct: Option<OpTiming>,
    pub limit: Option<OpTiming>,
    pub used_covering_count: bool,
    /// The statement was answered by reading an index in order, without scanning the table.
    pub used_index_order: bool,
    pub used_streaming_agg: bool,
    pub spilled_bytes: u64,
    pub spill_runs: u64,
    pub total_output_rows: u64,
    pub total_ms: f64,
}

// ============================================================================
// Unified Plan Tree Node
// ============================================================================

/// Structured operator tree node shared by `EXPLAIN FORMAT=TREE`,
/// `EXPLAIN ANALYZE`, and `EXPLAIN FORMAT=JSON`.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanNode {
    pub op: String,
    pub cost: f64,
    pub est_rows: f64,
    pub actual: Option<PlanActualStats>,
    pub children: Vec<PlanNode>,
    // Structured metadata for FORMAT=JSON:
    pub table_name: Option<String>,
    pub access_type: Option<String>,
    pub key: Option<String>,
    pub key_len: Option<String>,
    pub ref_cols: Vec<String>,
    pub possible_keys: Vec<String>,
    pub extra: Vec<String>,
    pub attached_condition: Option<String>,
    pub select_id: Option<i64>,
    pub select_type: Option<String>,
}

impl PlanNode {
    /// Creates a new operator node with sanitized non-negative cost and row estimate.
    pub fn new(op: impl Into<String>, cost: f64, est_rows: f64) -> Self {
        Self {
            op: op.into(),
            cost: sanitize_nonneg(cost),
            est_rows: sanitize_nonneg(est_rows),
            actual: None,
            children: Vec::new(),
            table_name: None,
            access_type: None,
            key: None,
            key_len: None,
            ref_cols: Vec::new(),
            possible_keys: Vec::new(),
            extra: Vec::new(),
            attached_condition: None,
            select_id: None,
            select_type: None,
        }
    }

    /// Appends a single child operator to this node.
    pub fn with_child(mut self, child: PlanNode) -> Self {
        self.children.push(child);
        self
    }

    /// Appends multiple child operators to this node.
    pub fn with_children(mut self, children: impl IntoIterator<Item = PlanNode>) -> Self {
        self.children.extend(children);
        self
    }

    /// Attaches observed `EXPLAIN ANALYZE` execution statistics to this node.
    pub fn with_actual(mut self, actual: PlanActualStats) -> Self {
        self.actual = Some(actual);
        self
    }

    /// Attaches optional `EXPLAIN ANALYZE` execution statistics to this node.
    pub fn with_actual_opt(mut self, actual: Option<PlanActualStats>) -> Self {
        self.actual = actual;
        self
    }

    /// Attaches core table access metadata used by `EXPLAIN FORMAT=JSON`.
    pub fn with_table_meta(
        mut self,
        table_name: impl Into<String>,
        access_type: impl Into<String>,
        key: Option<String>,
        key_len: Option<String>,
    ) -> Self {
        self.table_name = Some(table_name.into());
        self.access_type = Some(access_type.into());
        self.key = key;
        self.key_len = key_len;
        self
    }

    /// Sets the index lookup reference columns (`ref` in MySQL EXPLAIN).
    pub fn with_ref_cols(mut self, ref_cols: Vec<String>) -> Self {
        self.ref_cols = ref_cols;
        self
    }

    /// Sets the candidate index names (`possible_keys` in MySQL EXPLAIN).
    pub fn with_possible_keys(mut self, possible_keys: Vec<String>) -> Self {
        self.possible_keys = possible_keys;
        self
    }

    /// Replaces the `Extra` annotations attached to this node.
    pub fn with_extra(mut self, extra: Vec<String>) -> Self {
        self.extra = extra;
        self
    }

    /// Appends a single `Extra` annotation to this node.
    pub fn push_extra(mut self, entry: impl Into<String>) -> Self {
        self.extra.push(entry.into());
        self
    }

    /// Sets the attached predicate/filter expression for `FORMAT=JSON`.
    pub fn with_attached_condition(mut self, cond: impl Into<String>) -> Self {
        self.attached_condition = Some(cond.into());
        self
    }

    /// Sets `select_id` and `select_type` metadata for this query block node.
    pub fn with_select_meta(mut self, select_id: i64, select_type: impl Into<String>) -> Self {
        self.select_id = Some(select_id);
        self.select_type = Some(select_type.into());
        self
    }
}

// ============================================================================
// EXPLAIN FORMAT=TREE / EXPLAIN ANALYZE Renderer
// ============================================================================

/// Renders a [`PlanNode`] tree in MySQL 8.4 `EXPLAIN FORMAT=TREE` (when
/// `include_actual == false`) or `EXPLAIN ANALYZE` (when `include_actual == true`)
/// format.
///
/// Lines are indented by 4 spaces per depth level, prefixed with `-> `, and
/// joined with `\n` without a trailing blank line.
pub fn render_explain_tree(root: &PlanNode, include_actual: bool) -> String {
    let mut out = String::with_capacity(256);
    render_tree_node(&mut out, root, 0, include_actual);
    out
}

fn render_tree_node(out: &mut String, node: &PlanNode, depth: usize, include_actual: bool) {
    if !out.is_empty() {
        out.push('\n');
    }
    for _ in 0..depth {
        out.push_str("    ");
    }

    let cost = sanitize_nonneg(node.cost);
    let op = &node.op;
    let _ = write!(out, "-> {op}  (cost={cost:.2} rows=");
    write_est_rows(out, node.est_rows);
    out.push(')');

    if include_actual {
        match &node.actual {
            Some(actual) if actual.loops > 0 => {
                let total = sanitize_nonneg(actual.total_ms);
                let first = sanitize_nonneg(actual.first_row_ms).min(total);
                let loops = actual.loops;
                let _ = write!(out, " (actual time={first:.3}..{total:.3} rows=");
                write_avg_rows(out, actual.rows, loops);
                let _ = write!(out, " loops={loops})");
            }
            Some(_) | None => {
                out.push_str(" (never executed)");
            }
        }
    }

    for child in &node.children {
        render_tree_node(out, child, depth + 1, include_actual);
    }
}

fn write_est_rows(out: &mut String, rows: f64) {
    let r = sanitize_nonneg(rows);
    if r == 0.0 {
        out.push('0');
    } else if r < 1.0 {
        if (r * 10.0).round() >= 10.0 {
            out.push('1');
        } else {
            let _ = write!(out, "{r:.1}");
        }
    } else {
        let _ = write!(out, "{r:.0}");
    }
}

fn write_avg_rows(out: &mut String, rows: u64, loops: u64) {
    match rows % loops {
        0 => {
            let exact = rows / loops;
            let _ = write!(out, "{exact}");
        }
        _ => {
            let avg = (rows as f64) / (loops as f64);
            let _ = write!(out, "{avg:.1}");
        }
    }
}

// ============================================================================
// EXPLAIN FORMAT=JSON Renderer (RFC 8259)
// ============================================================================

/// Renders a [`PlanNode`] tree as pretty-printed, RFC 8259-compliant MySQL 8.4
/// `EXPLAIN FORMAT=JSON` text.
///
/// Produces a top-level `query_block` object containing MySQL-standard fields
/// (`select_id`, `cost_info`, `table` / `nested_loop`, `using_filesort`,
/// `using_temporary_table`, etc.) alongside a full recursive `plan_tree`.
pub fn render_explain_json(root: &PlanNode, select_id: i64) -> String {
    let mut w = JsonWriter::new();
    let effective_select_id = root.select_id.unwrap_or(select_id);
    let query_cost = format!("{:.2}", sanitize_nonneg(root.cost));

    let mut tables = Vec::new();
    collect_table_entries(root, None, None, &mut tables);
    let has_filesort = tree_has_extra_substr(root, "using filesort");
    let has_temporary = tree_has_extra_substr(root, "using temporary");

    w.begin_object();
    w.key("query_block");
    w.begin_object();
    w.field_i64("select_id", effective_select_id);
    if let Some(select_type) = &root.select_type {
        w.field_str("select_type", select_type);
    }

    w.key("cost_info");
    w.begin_object();
    w.field_str("query_cost", &query_cost);
    w.end_object();

    w.field_str("operator", &root.op);
    w.field_est_rows("estimated_rows", root.est_rows);

    if has_filesort {
        w.field_bool("using_filesort", true);
    }
    if has_temporary {
        w.field_bool("using_temporary_table", true);
    }

    match tables.as_slice() {
        [] => {}
        [single] => {
            w.key("table");
            write_table_json(&mut w, single);
        }
        many => {
            w.key("nested_loop");
            w.begin_array();
            for entry in many {
                w.next_item();
                w.begin_object();
                w.key("table");
                write_table_json(&mut w, entry);
                w.end_object();
            }
            w.end_array();
        }
    }

    w.key("plan_tree");
    write_plan_tree_json(&mut w, root);

    w.end_object();
    w.end_object();
    w.finish()
}

struct TableEntry<'a> {
    node: &'a PlanNode,
    inherited_join_buffer: Option<String>,
    inherited_condition: Option<&'a str>,
}

fn collect_table_entries<'a>(
    node: &'a PlanNode,
    inherited_join_buffer: Option<&str>,
    inherited_condition: Option<&'a str>,
    out: &mut Vec<TableEntry<'a>>,
) {
    if node.table_name.is_some() {
        out.push(TableEntry {
            node,
            inherited_join_buffer: inherited_join_buffer.map(ToOwned::to_owned),
            inherited_condition,
        });
        for child in &node.children {
            collect_table_entries(child, None, None, out);
        }
        return;
    }

    let node_jb = extract_join_buffer_from_node(node);
    let node_cond = node.attached_condition.as_deref().or(inherited_condition);

    if node.children.len() >= 2 {
        for (idx, child) in node.children.iter().enumerate() {
            let child_jb = if idx == 0 {
                inherited_join_buffer
            } else {
                node_jb.as_deref().or(inherited_join_buffer)
            };
            let child_cond = if idx == 0 {
                None
            } else {
                node.attached_condition.as_deref()
            };
            collect_table_entries(child, child_jb, child_cond, out);
        }
    } else if let Some(child) = node.children.first() {
        let child_jb = node_jb.as_deref().or(inherited_join_buffer);
        collect_table_entries(child, child_jb, node_cond, out);
    }
}

fn write_table_json(w: &mut JsonWriter, entry: &TableEntry<'_>) {
    let node = entry.node;
    w.begin_object();

    if let Some(table_name) = &node.table_name {
        w.field_str("table_name", table_name);
    }
    if let Some(access_type) = &node.access_type {
        w.field_str("access_type", access_type);
    }
    if !node.possible_keys.is_empty() {
        w.field_str_array("possible_keys", &node.possible_keys);
    }
    if let Some(key) = &node.key {
        w.field_str("key", key);
    }
    if let Some(key_len) = &node.key_len {
        w.field_str("key_length", key_len);
    }
    if !node.ref_cols.is_empty() {
        w.field_str_array("ref", &node.ref_cols);
    }

    w.field_u64("rows_examined_per_scan", est_rows_u64(node.est_rows));

    let prefix_cost = format!("{:.2}", sanitize_nonneg(node.cost));
    w.key("cost_info");
    w.begin_object();
    w.field_str("prefix_cost", &prefix_cost);
    w.end_object();

    if has_extra_token(&node.extra, "using index") {
        w.field_bool("using_index", true);
    }
    if let Some(jb) =
        extract_join_buffer_from_extra(&node.extra).or_else(|| entry.inherited_join_buffer.clone())
    {
        w.field_str("using_join_buffer", &jb);
    }
    if has_extra_substr(&node.extra, "using filesort") {
        w.field_bool("using_filesort", true);
    }
    if has_extra_substr(&node.extra, "using temporary") {
        w.field_bool("using_temporary_table", true);
    }
    if let Some(cond) = node
        .attached_condition
        .as_deref()
        .or(entry.inherited_condition)
    {
        w.field_str("attached_condition", cond);
    }
    if !node.extra.is_empty() {
        w.field_str_array("extra", &node.extra);
    }
    if let Some(actual) = &node.actual {
        w.key("actual");
        write_actual_json(w, actual);
    }

    w.end_object();
}

fn write_plan_tree_json(w: &mut JsonWriter, node: &PlanNode) {
    w.begin_object();
    w.field_str("operator", &node.op);
    w.field_f64_2("cost", node.cost);
    w.field_est_rows("estimated_rows", node.est_rows);

    if let Some(table_name) = &node.table_name {
        w.field_str("table_name", table_name);
    }
    if let Some(access_type) = &node.access_type {
        w.field_str("access_type", access_type);
    }
    if !node.possible_keys.is_empty() {
        w.field_str_array("possible_keys", &node.possible_keys);
    }
    if let Some(key) = &node.key {
        w.field_str("key", key);
    }
    if let Some(key_len) = &node.key_len {
        w.field_str("key_length", key_len);
    }
    if !node.ref_cols.is_empty() {
        w.field_str_array("ref", &node.ref_cols);
    }
    if let Some(cond) = &node.attached_condition {
        w.field_str("attached_condition", cond);
    }
    if !node.extra.is_empty() {
        w.field_str_array("extra", &node.extra);
    }
    if let Some(sid) = node.select_id {
        w.field_i64("select_id", sid);
    }
    if let Some(select_type) = &node.select_type {
        w.field_str("select_type", select_type);
    }
    if let Some(actual) = &node.actual {
        w.key("actual");
        write_actual_json(w, actual);
    }
    if !node.children.is_empty() {
        w.key("children");
        w.begin_array();
        for child in &node.children {
            w.next_item();
            write_plan_tree_json(w, child);
        }
        w.end_array();
    }

    w.end_object();
}

fn write_actual_json(w: &mut JsonWriter, actual: &PlanActualStats) {
    w.begin_object();
    if actual.loops == 0 {
        w.field_bool("never_executed", true);
        w.field_u64("rows", 0);
        w.field_u64("loops", 0);
    } else {
        let total = sanitize_nonneg(actual.total_ms);
        let first = sanitize_nonneg(actual.first_row_ms).min(total);
        w.field_f64_3("first_row_ms", first);
        w.field_f64_3("total_ms", total);
        w.field_u64("rows", actual.rows);
        w.field_u64("loops", actual.loops);
    }
    w.end_object();
}

fn est_rows_u64(rows: f64) -> u64 {
    let r = sanitize_nonneg(rows).round();
    if r >= (u64::MAX as f64) {
        u64::MAX
    } else {
        r as u64
    }
}

fn has_extra_token(extra: &[String], needle_lower: &str) -> bool {
    extra.iter().any(|entry| {
        entry
            .split(';')
            .any(|part| part.trim().eq_ignore_ascii_case(needle_lower))
    })
}

fn has_extra_substr(extra: &[String], needle_lower: &str) -> bool {
    extra
        .iter()
        .any(|entry| entry.to_ascii_lowercase().contains(needle_lower))
}

fn tree_has_extra_substr(node: &PlanNode, needle_lower: &str) -> bool {
    has_extra_substr(&node.extra, needle_lower)
        || node
            .children
            .iter()
            .any(|child| tree_has_extra_substr(child, needle_lower))
}

fn extract_join_buffer_from_extra(extra: &[String]) -> Option<String> {
    for item in extra {
        let lower = item.to_ascii_lowercase();
        if lower.contains("hash join") {
            return Some("hash join".to_string());
        }
        if lower.contains("join buffer") {
            if let (Some(start), Some(end)) = (item.find('('), item.rfind(')'))
                && start + 1 < end
            {
                let inner = item[start + 1..end].trim();
                if !inner.is_empty() {
                    return Some(inner.to_string());
                }
            }
            return Some("join buffer".to_string());
        }
    }
    None
}

fn extract_join_buffer_from_node(node: &PlanNode) -> Option<String> {
    if let Some(jb) = extract_join_buffer_from_extra(&node.extra) {
        return Some(jb);
    }
    if node.op.to_ascii_lowercase().contains("hash join") {
        return Some("hash join".to_string());
    }
    None
}

// ============================================================================
// Minimal Zero-Dependency Pretty JSON Writer
// ============================================================================

struct JsonWriter {
    out: String,
    indent: usize,
    needs_comma: Vec<bool>,
}

impl JsonWriter {
    fn new() -> Self {
        Self {
            out: String::with_capacity(512),
            indent: 0,
            needs_comma: Vec::new(),
        }
    }

    fn finish(self) -> String {
        self.out
    }

    fn push_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn begin_object(&mut self) {
        self.out.push('{');
        self.indent += 1;
        self.needs_comma.push(false);
    }

    fn end_object(&mut self) {
        let had_items = self.needs_comma.pop().unwrap_or(false);
        self.indent = self.indent.saturating_sub(1);
        if had_items {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push('}');
    }

    fn begin_array(&mut self) {
        self.out.push('[');
        self.indent += 1;
        self.needs_comma.push(false);
    }

    fn end_array(&mut self) {
        let had_items = self.needs_comma.pop().unwrap_or(false);
        self.indent = self.indent.saturating_sub(1);
        if had_items {
            self.out.push('\n');
            self.push_indent();
        }
        self.out.push(']');
    }

    fn next_item(&mut self) {
        if let Some(flag) = self.needs_comma.last_mut() {
            if *flag {
                self.out.push(',');
            } else {
                *flag = true;
            }
        }
        self.out.push('\n');
        self.push_indent();
    }

    fn key(&mut self, name: &str) {
        self.next_item();
        write_json_string(&mut self.out, name);
        self.out.push_str(": ");
    }

    fn field_str(&mut self, name: &str, val: &str) {
        self.key(name);
        write_json_string(&mut self.out, val);
    }

    fn field_i64(&mut self, name: &str, val: i64) {
        self.key(name);
        let _ = write!(self.out, "{val}");
    }

    fn field_u64(&mut self, name: &str, val: u64) {
        self.key(name);
        let _ = write!(self.out, "{val}");
    }

    fn field_bool(&mut self, name: &str, val: bool) {
        self.key(name);
        self.out.push_str(if val { "true" } else { "false" });
    }

    fn field_f64_2(&mut self, name: &str, val: f64) {
        self.key(name);
        let v = sanitize_nonneg(val);
        let _ = write!(self.out, "{v:.2}");
    }

    fn field_f64_3(&mut self, name: &str, val: f64) {
        self.key(name);
        let v = sanitize_nonneg(val);
        let _ = write!(self.out, "{v:.3}");
    }

    fn field_est_rows(&mut self, name: &str, rows: f64) {
        self.key(name);
        write_est_rows(&mut self.out, rows);
    }

    fn field_str_array(&mut self, name: &str, items: &[String]) {
        self.key(name);
        self.begin_array();
        for item in items {
            self.next_item();
            write_json_string(&mut self.out, item);
        }
        self.end_array();
    }
}

/// Writes an RFC 8259-escaped JSON string literal, escaping `"`, `\`, `\n`,
/// `\r`, `\t`, and all remaining ASCII control characters `< 0x20` as `\u00xx`.
fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let code = u32::from(c);
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{JsonKey, JsonValue, parse_json};

    fn obj_get<'a>(val: &'a JsonValue, key: &str) -> &'a JsonValue {
        match val {
            JsonValue::Object(map) => map
                .get(&JsonKey(key.to_string()))
                .unwrap_or_else(|| panic!("missing JSON key `{key}`")),
            other => panic!("expected JSON object for key `{key}`, got {other:?}"),
        }
    }

    fn obj_has(val: &JsonValue, key: &str) -> bool {
        matches!(val, JsonValue::Object(map) if map.contains_key(&JsonKey(key.to_string())))
    }

    #[test]
    fn plan_actual_stats_and_op_timing_helpers() {
        let dur = Duration::from_micros(2_500);
        assert!((duration_ms(dur) - 2.5).abs() < 1e-9);

        let from_el = PlanActualStats::from_elapsed(dur, 42, 1);
        assert!((from_el.first_row_ms - 2.5).abs() < 1e-9);
        assert!((from_el.total_ms - 2.5).abs() < 1e-9);
        assert_eq!(from_el.rows, 42);
        assert_eq!(from_el.loops, 1);

        // `first_ms` exceeding `total_ms` is clamped cleanly.
        let clamped = PlanActualStats::with_first_row(5.0, 2.0, 10, 2);
        assert!((clamped.first_row_ms - 2.0).abs() < 1e-9);
        assert!((clamped.total_ms - 2.0).abs() < 1e-9);

        // Non-finite and negative durations sanitize to 0.0.
        let bad = PlanActualStats::with_first_row(f64::NAN, -3.0, 0, 0);
        assert!(bad.first_row_ms.abs() < 1e-9);
        assert!(bad.total_ms.abs() < 1e-9);

        // Multi-loop accumulation and per-loop conversion.
        let mut timing = OpTiming::default();
        timing.record_loop(0.1, 0.4, 5);
        timing.record_loop(0.3, 0.8, 7);
        assert_eq!(timing.loops, 2);
        assert_eq!(timing.rows, 12);
        let per_loop = timing.to_per_loop_actual_stats();
        assert!((per_loop.first_row_ms - 0.2).abs() < 1e-9);
        assert!((per_loop.total_ms - 0.6).abs() < 1e-9);
        assert_eq!(per_loop.rows, 12);
        assert_eq!(per_loop.loops, 2);
    }

    #[test]
    fn render_tree_without_actual_nested_join() {
        let leaf_t1 = PlanNode::new("Table scan on t1", 1.25, 10.0);
        let leaf_t2 = PlanNode::new("Index lookup on t2 using idx_a (a=t1.a)", 0.75, 5.0);
        let filter_t2 = PlanNode::new("Filter: (t2.active = 1)", 0.90, 0.5).with_child(leaf_t2);
        let join =
            PlanNode::new("Nested loop inner join", 12.5, 50.0).with_children([leaf_t1, filter_t2]);
        let limit = PlanNode::new("Limit: 20 row(s)", 12.5, 20.0).with_child(join);

        let rendered = render_explain_tree(&limit, false);
        let expected = concat!(
            "-> Limit: 20 row(s)  (cost=12.50 rows=20)\n",
            "    -> Nested loop inner join  (cost=12.50 rows=50)\n",
            "        -> Table scan on t1  (cost=1.25 rows=10)\n",
            "        -> Filter: (t2.active = 1)  (cost=0.90 rows=0.5)\n",
            "            -> Index lookup on t2 using idx_a (a=t1.a)  (cost=0.75 rows=5)"
        );
        assert_eq!(rendered, expected);
        assert!(!rendered.ends_with('\n'));
    }

    #[test]
    fn render_tree_with_actual_loops_and_never_executed() {
        // loops = 1 (exact integer rows)
        let left = PlanNode::new("Table scan on t1", 1.25, 10.0)
            .with_actual(PlanActualStats::with_first_row(0.01, 0.05, 10, 1));
        // loops > 1 exact division (40 / 10 = 4)
        let right_exact = PlanNode::new("Index lookup on t2 using idx_a", 0.75, 5.0)
            .with_actual(PlanActualStats::with_first_row(0.005, 0.04, 40, 10));
        // loops > 1 fractional division (10 / 3 = 3.3)
        let right_frac = PlanNode::new("Filter: (t2.score > 50)", 0.80, 3.0)
            .with_actual(PlanActualStats::with_first_row(0.002, 0.015, 10, 3))
            .with_child(right_exact);
        // loops = 0 -> (never executed)
        let never_zero = PlanNode::new("Index lookup on t3 using PRIMARY", 0.25, 1.0)
            .with_actual(PlanActualStats::with_first_row(0.0, 0.0, 0, 0));
        // actual = None -> (never executed)
        let never_none = PlanNode::new("Subquery materialize", 0.10, 1.0);

        let root = PlanNode::new("Nested loop inner join", 15.0, 30.0)
            .with_actual(PlanActualStats::with_first_row(0.045, 0.52, 30, 1))
            .with_children([left, right_frac, never_zero, never_none]);

        let rendered = render_explain_tree(&root, true);
        let expected = concat!(
            "-> Nested loop inner join  (cost=15.00 rows=30) (actual time=0.045..0.520 rows=30 loops=1)\n",
            "    -> Table scan on t1  (cost=1.25 rows=10) (actual time=0.010..0.050 rows=10 loops=1)\n",
            "    -> Filter: (t2.score > 50)  (cost=0.80 rows=3) (actual time=0.002..0.015 rows=3.3 loops=3)\n",
            "        -> Index lookup on t2 using idx_a  (cost=0.75 rows=5) (actual time=0.005..0.040 rows=4 loops=10)\n",
            "    -> Index lookup on t3 using PRIMARY  (cost=0.25 rows=1) (never executed)\n",
            "    -> Subquery materialize  (cost=0.10 rows=1) (never executed)"
        );
        assert_eq!(rendered, expected);
    }

    #[test]
    fn render_tree_sanitizes_zero_negative_and_non_finite_values() {
        let zero = PlanNode::new("Zero rows", -0.0, 0.0);
        assert_eq!(
            render_explain_tree(&zero, false),
            "-> Zero rows  (cost=0.00 rows=0)"
        );

        let nan_node = PlanNode::new("NaN cost", f64::NAN, f64::INFINITY);
        assert_eq!(
            render_explain_tree(&nan_node, false),
            "-> NaN cost  (cost=0.00 rows=0)"
        );

        let near_one = PlanNode::new("Near one row", 0.0, 0.99);
        assert_eq!(
            render_explain_tree(&near_one, false),
            "-> Near one row  (cost=0.00 rows=1)"
        );
    }

    #[test]
    fn render_json_single_table_with_index_and_condition() {
        let scan = PlanNode::new(
            "Covering index lookup on users using idx_age (age=30)",
            4.25,
            12.0,
        )
        .with_table_meta(
            "users",
            "ref",
            Some("idx_age".to_string()),
            Some("4".to_string()),
        )
        .with_possible_keys(vec!["idx_age".to_string(), "idx_age_name".to_string()])
        .with_ref_cols(vec!["const".to_string()])
        .with_extra(vec!["Using index".to_string()])
        .with_actual(PlanActualStats::with_first_row(0.012, 0.089, 12, 1));

        let root = PlanNode::new("Filter: (users.active = 1)", 4.25, 6.0)
            .with_attached_condition("(users.active = 1)")
            .with_select_meta(1, "SIMPLE")
            .with_child(scan);

        let rendered = render_explain_json(&root, 1);
        let parsed = parse_json(&rendered, None).expect("single-table JSON must parse");

        let qb = obj_get(&parsed, "query_block");
        assert_eq!(obj_get(qb, "select_id"), &JsonValue::Int(1));
        assert_eq!(
            obj_get(qb, "select_type"),
            &JsonValue::String("SIMPLE".to_string())
        );
        assert_eq!(
            obj_get(obj_get(qb, "cost_info"), "query_cost"),
            &JsonValue::String("4.25".to_string())
        );
        assert_eq!(obj_get(qb, "estimated_rows"), &JsonValue::Int(6));
        assert!(!obj_has(qb, "nested_loop"));

        let tbl = obj_get(qb, "table");
        assert_eq!(
            obj_get(tbl, "table_name"),
            &JsonValue::String("users".to_string())
        );
        assert_eq!(
            obj_get(tbl, "access_type"),
            &JsonValue::String("ref".to_string())
        );
        assert_eq!(
            obj_get(tbl, "key"),
            &JsonValue::String("idx_age".to_string())
        );
        assert_eq!(
            obj_get(tbl, "key_length"),
            &JsonValue::String("4".to_string())
        );
        assert_eq!(obj_get(tbl, "rows_examined_per_scan"), &JsonValue::Int(12));
        assert_eq!(obj_get(tbl, "using_index"), &JsonValue::Bool(true));
        assert_eq!(
            obj_get(tbl, "attached_condition"),
            &JsonValue::String("(users.active = 1)".to_string())
        );

        let tree = obj_get(qb, "plan_tree");
        assert_eq!(
            obj_get(tree, "operator"),
            &JsonValue::String("Filter: (users.active = 1)".to_string())
        );
        assert!(obj_has(tree, "children"));
    }

    #[test]
    fn render_json_multi_table_hash_join() {
        let outer = PlanNode::new("Table scan on orders", 10.0, 100.0)
            .with_table_meta("orders", "ALL", None, None);
        let inner = PlanNode::new("Table scan on customers", 2.5, 25.0).with_table_meta(
            "customers",
            "ALL",
            None,
            None,
        );
        let hash_build = PlanNode::new("Hash", 2.5, 25.0).with_child(inner);
        let join = PlanNode::new(
            "Inner hash join (orders.cust_id = customers.id)",
            35.75,
            100.0,
        )
        .with_extra(vec!["Using join buffer (hash join)".to_string()])
        .with_children([outer, hash_build]);

        let rendered = render_explain_json(&join, 1);
        let parsed = parse_json(&rendered, None).expect("hash-join JSON must parse");

        let qb = obj_get(&parsed, "query_block");
        assert!(!obj_has(qb, "table"));
        let JsonValue::Array(steps) = obj_get(qb, "nested_loop") else {
            panic!("expected nested_loop array");
        };
        assert_eq!(steps.len(), 2);

        let first_tbl = obj_get(&steps[0], "table");
        assert_eq!(
            obj_get(first_tbl, "table_name"),
            &JsonValue::String("orders".to_string())
        );
        assert!(!obj_has(first_tbl, "using_join_buffer"));

        let second_tbl = obj_get(&steps[1], "table");
        assert_eq!(
            obj_get(second_tbl, "table_name"),
            &JsonValue::String("customers".to_string())
        );
        assert_eq!(
            obj_get(second_tbl, "using_join_buffer"),
            &JsonValue::String("hash join".to_string())
        );
    }

    #[test]
    fn render_json_filesort_temporary_and_icp_extra() {
        let scan = PlanNode::new("Index range scan on events using idx_ts", 8.0, 200.0)
            .with_table_meta(
                "events",
                "range",
                Some("idx_ts".to_string()),
                Some("8".to_string()),
            )
            .with_extra(vec!["Using index condition".to_string()]);
        let agg = PlanNode::new("Aggregate using temporary table", 28.0, 40.0)
            .with_extra(vec!["Using temporary".to_string()])
            .with_child(scan);
        let sort = PlanNode::new("Sort: cnt DESC", 32.5, 40.0)
            .with_extra(vec!["Using filesort".to_string()])
            .with_child(agg);

        let rendered = render_explain_json(&sort, 2);
        let parsed = parse_json(&rendered, None).expect("filesort/temp JSON must parse");

        let qb = obj_get(&parsed, "query_block");
        assert_eq!(obj_get(qb, "select_id"), &JsonValue::Int(2));
        assert_eq!(obj_get(qb, "using_filesort"), &JsonValue::Bool(true));
        assert_eq!(obj_get(qb, "using_temporary_table"), &JsonValue::Bool(true));

        let tbl = obj_get(qb, "table");
        // "Using index condition" must NOT be confused with covering "Using index".
        assert!(!obj_has(tbl, "using_index"));
    }

    #[test]
    fn render_json_escapes_special_and_control_characters() {
        let weird_table = "t\"quote\\slash\nline\rret\ttab\x00nul\x08bs\x1fus_café";
        let weird_op = format!("Table scan on `{weird_table}`");
        let weird_cond = "(a = \"x\\y\n\t\x01\")";

        let node = PlanNode::new(weird_op.clone(), 1.5, 3.0)
            .with_table_meta(weird_table, "ALL", None, None)
            .with_attached_condition(weird_cond);

        let rendered = render_explain_json(&node, 1);

        // Verify expected escape sequences appear in the raw JSON output.
        assert!(rendered.contains("\\\""));
        assert!(rendered.contains("\\\\"));
        assert!(rendered.contains("\\n"));
        assert!(rendered.contains("\\r"));
        assert!(rendered.contains("\\t"));
        assert!(rendered.contains("\\u0000"));
        assert!(rendered.contains("\\u0008"));
        assert!(rendered.contains("\\u001f"));

        // Verify strict RFC 8259 parser accepts it and round-trips exact strings.
        let parsed = parse_json(&rendered, None).expect("escaped JSON must parse");
        let qb = obj_get(&parsed, "query_block");
        assert_eq!(obj_get(qb, "operator"), &JsonValue::String(weird_op));
        let tbl = obj_get(qb, "table");
        assert_eq!(
            obj_get(tbl, "table_name"),
            &JsonValue::String(weird_table.to_string())
        );
        assert_eq!(
            obj_get(tbl, "attached_condition"),
            &JsonValue::String(weird_cond.to_string())
        );
    }

    #[test]
    fn render_json_sanitizes_non_finite_numbers_and_tableless_plan() {
        let node =
            PlanNode::new("Rows fetched before execution", f64::NAN, f64::INFINITY).with_actual(
                PlanActualStats::with_first_row(f64::NEG_INFINITY, f64::INFINITY, 1, 1),
            );

        let rendered = render_explain_json(&node, 1);
        assert!(!rendered.contains("NaN"));
        assert!(!rendered.contains(": inf"));
        assert!(!rendered.contains(": -inf"));
        assert!(!rendered.contains("Infinity"));

        let parsed = parse_json(&rendered, None).expect("sanitized JSON must parse");
        let qb = obj_get(&parsed, "query_block");
        assert!(!obj_has(qb, "table"));
        assert!(!obj_has(qb, "nested_loop"));
        assert_eq!(
            obj_get(obj_get(qb, "cost_info"), "query_cost"),
            &JsonValue::String("0.00".to_string())
        );
        assert_eq!(obj_get(qb, "estimated_rows"), &JsonValue::Int(0));

        // Also verify `loops == 0` renders `never_executed: true` in `plan_tree.actual`.
        let unexecuted = PlanNode::new("Zero-loop op", 0.0, 0.0)
            .with_actual(PlanActualStats::with_first_row(0.0, 0.0, 0, 0));
        let unexec_json = render_explain_json(&unexecuted, 1);
        let unexec_parsed = parse_json(&unexec_json, None).expect("unexecuted JSON must parse");
        let actual = obj_get(
            obj_get(obj_get(&unexec_parsed, "query_block"), "plan_tree"),
            "actual",
        );
        assert_eq!(obj_get(actual, "never_executed"), &JsonValue::Bool(true));
        assert_eq!(obj_get(actual, "loops"), &JsonValue::Int(0));
    }

    #[test]
    fn query_exec_telemetry_defaults() {
        let tel = QueryExecTelemetry::default();
        assert_eq!(tel.base_scan.rows, 0);
        assert_eq!(tel.base_scan.loops, 0);
        assert!(tel.base_filter.is_none());
        assert!(tel.joins.is_empty());
        assert!(tel.post_filter.is_none());
        assert!(tel.group_agg.is_none());
        assert!(tel.having_filter.is_none());
        assert!(tel.window.is_none());
        assert!(tel.sort.is_none());
        assert!(!tel.used_top_k_sort);
        assert!(tel.distinct.is_none());
        assert!(tel.limit.is_none());
        assert!(!tel.used_covering_count);
        assert!(!tel.used_streaming_agg);
        assert_eq!(tel.total_output_rows, 0);
        assert!(tel.total_ms.abs() < 1e-9);

        let join = JoinExecTelemetry::default();
        assert_eq!(join.join_idx, 0);
        assert!(join.build_timing.is_none());
        assert!(!join.built_on_left);
        assert_eq!(join.hash_distinct_keys, 0);
    }
}
