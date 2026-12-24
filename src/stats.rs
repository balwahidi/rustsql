//! Table, column, and index statistics (`ANALYZE TABLE`), Catalog V9 binary codec,
//! and pure selectivity estimators for the cost-based optimizer.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use crate::catalog::TableSchema;
use crate::collation::Collation;
use crate::storage::format::StorageError;
use crate::types::{
    DecimalVal, MAX_DECIMAL_SCALE, Value, normalize_f32, normalize_f64,
    sql_cmp_values_with_collation,
};

/// Maximum number of most-common values retained per column.
pub const MAX_MCV_COUNT: usize = 16;

/// Maximum number of equi-height histogram boundaries retained per column.
pub const MAX_HISTOGRAM_BUCKETS: usize = 32;

/// Maximum byte length of any variable-length value retained in statistics
/// (`Text`, `Json`, `Bytes`, and `Enum`/`Set` labels).
pub const MAX_STATS_VALUE_BYTES: usize = 64;

/// Deterministic stride-sampling threshold: tables larger than this are sampled
/// uniformly while keeping the exact `row_count`.
pub const MAX_STATS_SAMPLE_ROWS: usize = 50_000;

/// Safety cap for decoding table statistics arrays from Catalog V9 payloads.
const MAX_DECODED_STATS_TABLES: usize = 1_000_000;
const MAX_DECODED_STATS_COLS: usize = 16_384;
const MAX_DECODED_STATS_INDEXES: usize = 4_096;
// A valid index may span every column. Keep the encoder and decoder in sync.
const MAX_DECODED_INDEX_PREFIX: usize = MAX_DECODED_STATS_COLS;

// Self-describing binary tags for `encode_stats_value` / `decode_stats_value`
// covering all 19 `Value` variants.
const SV_NULL: u8 = 0;
const SV_TINYINT: u8 = 1;
const SV_SMALLINT: u8 = 2;
const SV_INT: u8 = 3;
const SV_BIGINT: u8 = 4;
const SV_UINT: u8 = 5;
const SV_FLOAT32: u8 = 6;
const SV_FLOAT: u8 = 7;
const SV_DECIMAL: u8 = 8;
const SV_DATE: u8 = 9;
const SV_DATETIME: u8 = 10;
const SV_TIME: u8 = 11;
const SV_YEAR: u8 = 12;
const SV_BIT: u8 = 13;
const SV_ENUM: u8 = 14;
const SV_SET: u8 = 15;
const SV_TEXT: u8 = 16;
const SV_JSON: u8 = 17;
const SV_BYTES: u8 = 18;

/// Per-column statistical summary collected by `ANALYZE TABLE`.
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnStats {
    /// Estimated number of distinct non-NULL values (scaled to `TableStats::row_count`).
    pub ndv: u64,
    /// Estimated number of NULL values (scaled to `TableStats::row_count`).
    pub null_count: u64,
    /// Minimum observed non-NULL value (truncated to `<= MAX_STATS_VALUE_BYTES`).
    pub min_val: Option<Value>,
    /// Maximum observed non-NULL value (truncated to `<= MAX_STATS_VALUE_BYTES`).
    pub max_val: Option<Value>,
    /// Top `<= MAX_MCV_COUNT` most common non-NULL values paired with scaled row counts.
    pub mcv: Vec<(Value, u64)>,
    /// Up to `MAX_HISTOGRAM_BUCKETS` equi-height quantile boundary values (sorted ascending).
    pub histogram_bounds: Vec<Value>,
}

/// Per-index statistical summary collected by `ANALYZE TABLE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexStats {
    pub index_name: String,
    /// Distinct tuple count (treating `NULL` as a distinct key value) for each prefix length `1..=columns.len()`.
    pub prefix_ndv: Vec<u64>,
}

/// Table-level statistics persisted outside `TableSchema` in Catalog V9 so
/// `TableSchema::eq` and logical schema digests remain unchanged.
#[derive(Debug, Clone, PartialEq)]
pub struct TableStats {
    pub row_count: u64,
    pub sample_rows: u64,
    pub analyzed_at_us: i64,
    pub columns: Vec<ColumnStats>,
    pub indexes: Vec<IndexStats>,
}

impl TableStats {
    /// Looks up the distinct tuple count for prefix length `prefix_len` (1-based)
    /// of `index_name` (case-insensitive, including `"PRIMARY"`).
    pub fn index_prefix_ndv(&self, index_name: &str, prefix_len: usize) -> Option<u64> {
        if prefix_len == 0 {
            return None;
        }
        let idx = self
            .indexes
            .iter()
            .find(|i| i.index_name.eq_ignore_ascii_case(index_name))?;
        idx.prefix_ndv.get(prefix_len - 1).copied()
    }

    /// Returns column statistics for column position `col_idx`.
    pub fn column_stats(&self, col_idx: usize) -> Option<&ColumnStats> {
        self.columns.get(col_idx)
    }
}

/// Truncates a UTF-8 string to at most `max_bytes` bytes without splitting a scalar value.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Returns a copy of `val` safe for compact statistics storage (`Text`, `Json`, `Bytes`,
/// and `Enum`/`Set` labels truncated to `<= MAX_STATS_VALUE_BYTES`; floats normalized).
pub fn truncate_stats_value(val: &Value) -> Value {
    match val {
        Value::Text(s) => Value::Text(truncate_utf8(s, MAX_STATS_VALUE_BYTES).to_owned()),
        Value::Json(s) => Value::Json(truncate_utf8(s, MAX_STATS_VALUE_BYTES).into()),
        Value::Bytes(b) => {
            let end = b.len().min(MAX_STATS_VALUE_BYTES);
            Value::Bytes(b[..end].to_vec().into_boxed_slice())
        }
        Value::Enum { idx, label } => Value::Enum {
            idx: *idx,
            label: truncate_utf8(label, MAX_STATS_VALUE_BYTES).into(),
        },
        Value::Set { bits, label } => Value::Set {
            bits: *bits,
            label: truncate_utf8(label, MAX_STATS_VALUE_BYTES).into(),
        },
        Value::Float(f) => Value::Float(normalize_f64(*f)),
        Value::Float32(f) => Value::Float32(normalize_f32(*f)),
        other => other.clone(),
    }
}

fn value_exceeds_stats_bytes(val: &Value) -> bool {
    match val {
        Value::Text(s) => s.len() > MAX_STATS_VALUE_BYTES,
        Value::Json(s) => s.len() > MAX_STATS_VALUE_BYTES,
        Value::Bytes(b) => b.len() > MAX_STATS_VALUE_BYTES,
        _ => false,
    }
}

fn scale_count(sample_count: u64, sample_rows: u64, total_rows: u64) -> u64 {
    if sample_rows == 0 || total_rows == 0 {
        return 0;
    }
    if sample_rows == total_rows {
        return sample_count;
    }
    let scaled = ((u128::from(sample_count) * u128::from(total_rows))
        + (u128::from(sample_rows) / 2))
        / u128::from(sample_rows);
    (scaled as u64).min(total_rows)
}

fn scale_ndv(distinct_in_sample: u64, singletons: u64, sample_rows: u64, total_rows: u64) -> u64 {
    if distinct_in_sample == 0 || sample_rows == 0 || total_rows == 0 {
        return 0;
    }
    if sample_rows == total_rows {
        return distinct_in_sample;
    }
    // All sampled values distinct (likely unique/PK): scale linearly to total_rows.
    if distinct_in_sample == sample_rows {
        return total_rows;
    }
    // Blend toward total_rows proportionally to the singleton fraction (bounded smoothly).
    let singleton_frac = (singletons as f64) / (distinct_in_sample as f64);
    let ratio = (total_rows as f64) / (sample_rows as f64);
    let est = (distinct_in_sample as f64) * (1.0 + singleton_frac * (ratio - 1.0));
    est.round()
        .clamp(distinct_in_sample as f64, total_rows as f64) as u64
}

pub(crate) fn select_sample_indices(total: usize) -> Vec<usize> {
    if total <= MAX_STATS_SAMPLE_ROWS {
        return (0..total).collect();
    }
    let mut out = Vec::with_capacity(MAX_STATS_SAMPLE_ROWS);
    let n = total as u128;
    let m = MAX_STATS_SAMPLE_ROWS as u128;
    for i in 0..MAX_STATS_SAMPLE_ROWS {
        out.push(((i as u128) * n / m) as usize);
    }
    out
}

/// Deterministic wrapper giving canonical hash/eq for index-prefix tuple NDV counting
/// respecting column collations and SQL numeric normalization.
fn canonical_stats_key(val: &Value, collation: Collation) -> Vec<u8> {
    let mut key = Vec::with_capacity(16);
    match val {
        Value::Null => key.push(0),
        Value::TinyInt(v) => {
            key.push(1);
            key.extend_from_slice(&i128::from(*v).to_le_bytes());
        }
        Value::SmallInt(v) => {
            key.push(1);
            key.extend_from_slice(&i128::from(*v).to_le_bytes());
        }
        Value::Int(v) => {
            key.push(1);
            key.extend_from_slice(&i128::from(*v).to_le_bytes());
        }
        Value::BigInt(v) => {
            key.push(1);
            key.extend_from_slice(&i128::from(*v).to_le_bytes());
        }
        Value::UInt(v) => {
            key.push(1);
            key.extend_from_slice(&i128::from(*v).to_le_bytes());
        }
        Value::Year(v) => {
            key.push(1);
            key.extend_from_slice(&i128::from(*v).to_le_bytes());
        }
        Value::Bit { value, .. } => {
            key.push(1);
            key.extend_from_slice(&i128::from(*value).to_le_bytes());
        }
        Value::Float32(f) => {
            key.push(2);
            let n = normalize_f32(*f);
            let bits = if n.is_nan() {
                f64::NAN.to_bits()
            } else {
                normalize_f64(f64::from(n)).to_bits()
            };
            key.extend_from_slice(&bits.to_le_bytes());
        }
        Value::Float(f) => {
            key.push(2);
            let n = normalize_f64(*f);
            let bits = if n.is_nan() {
                f64::NAN.to_bits()
            } else {
                n.to_bits()
            };
            key.extend_from_slice(&bits.to_le_bytes());
        }
        Value::Decimal(d) => {
            let (m, s) = crate::hash_join::canonicalize_decimal(*d);
            key.push(3);
            key.push(s);
            key.extend_from_slice(&m.to_le_bytes());
        }
        Value::Date(d) => {
            key.push(4);
            key.extend_from_slice(&d.to_le_bytes());
        }
        Value::DateTime(us) => {
            key.push(5);
            key.extend_from_slice(&us.to_le_bytes());
        }
        Value::Time(us) => {
            key.push(6);
            key.extend_from_slice(&us.to_le_bytes());
        }
        Value::Enum { idx, .. } => {
            key.push(7);
            key.extend_from_slice(&idx.to_le_bytes());
        }
        Value::Set { bits, .. } => {
            key.push(8);
            key.extend_from_slice(&bits.to_le_bytes());
        }
        Value::Text(s) => {
            key.push(9);
            let sk = collation.sort_key(s);
            key.extend_from_slice(&(sk.len() as u32).to_le_bytes());
            key.extend_from_slice(sk.as_ref());
        }
        Value::Json(s) => {
            key.push(10);
            key.extend_from_slice(&(s.len() as u32).to_le_bytes());
            key.extend_from_slice(s.as_bytes());
        }
        Value::Bytes(b) => {
            key.push(11);
            key.extend_from_slice(&(b.len() as u32).to_le_bytes());
            key.extend_from_slice(b);
        }
    }
    key
}

impl TableStats {
    /// Sorts the bounds of the histograms of texts again, after their collation changed its order.
    pub(crate) fn sort_bounds(&mut self, schema: &TableSchema) {
        for (column, stats) in schema.columns.iter().zip(&mut self.columns) {
            if !column.collation.is_binary() {
                stats
                    .histogram_bounds
                    .sort_by(|a, b| cmp_stats_values(a, b, column.collation));
            }
        }
    }
}

fn cmp_stats_values(a: &Value, b: &Value, collation: Collation) -> Ordering {
    // Handle NaN deterministically so slice::sort_by always obeys strict weak ordering.
    match (a, b) {
        (Value::Float(x), Value::Float(y)) if x.is_nan() || y.is_nan() => {
            return x.is_nan().cmp(&y.is_nan());
        }
        (Value::Float32(x), Value::Float32(y)) if x.is_nan() || y.is_nan() => {
            return x.is_nan().cmp(&y.is_nan());
        }
        _ => {}
    }
    sql_cmp_values_with_collation(a, b, collation)
}

/// Collects column and index statistics for `rows` against `schema`.
///
/// Uses deterministic stride sampling when `rows.len() > MAX_STATS_SAMPLE_ROWS`
/// while preserving the exact `row_count`.
pub fn collect_table_stats(schema: &TableSchema, rows: &[Vec<Value>], now_us: i64) -> TableStats {
    let Ok(stats) = collect_sample_stats(schema, rows, rows.len() as u64, now_us, &|| {
        Ok::<_, std::convert::Infallible>(())
    });
    stats
}

pub(crate) fn collect_sample_stats<E>(
    schema: &TableSchema,
    rows: &[Vec<Value>],
    row_count: u64,
    now_us: i64,
    check: &impl Fn() -> Result<(), E>,
) -> Result<TableStats, E> {
    let sample_indices = select_sample_indices(rows.len());
    let sample_rows = sample_indices.len() as u64;

    let mut columns = Vec::with_capacity(schema.columns.len());
    for (col_idx, col_def) in schema.columns.iter().enumerate() {
        check()?;
        let coll = col_def.collation;
        let mut null_sample = 0u64;
        let mut non_null: Vec<&Value> = Vec::with_capacity(sample_indices.len());
        for &r_idx in &sample_indices {
            let v = rows[r_idx].get(col_idx).unwrap_or(&Value::Null);
            if matches!(v, Value::Null) {
                null_sample += 1;
            } else {
                non_null.push(v);
            }
        }

        check()?;
        non_null.sort_unstable_by(|a, b| cmp_stats_values(a, b, coll));

        let min_val = non_null.first().map(|v| truncate_stats_value(v));
        let max_val = non_null.last().map(|v| truncate_stats_value(v));

        // Run-length encode sorted non-null values to compute exact sample NDV, singletons, and MCVs.
        let mut distinct_sample = 0u64;
        let mut singletons = 0u64;
        let mut freqs: Vec<(&Value, u64)> = Vec::new();
        let mut i = 0usize;
        while i < non_null.len() {
            let start = i;
            let val = non_null[i];
            i += 1;
            while i < non_null.len() && cmp_stats_values(val, non_null[i], coll) == Ordering::Equal
            {
                i += 1;
            }
            let count = (i - start) as u64;
            distinct_sample += 1;
            if count == 1 {
                singletons += 1;
            }
            freqs.push((val, count));
        }

        let non_null_sample = non_null.len() as u64;
        let keep_all_small = distinct_sample <= MAX_MCV_COUNT as u64;
        let mut mcv_candidates: Vec<(&Value, u64)> = freqs
            .into_iter()
            .filter(|(v, cnt)| {
                !value_exceeds_stats_bytes(v)
                    && (keep_all_small
                        || (*cnt >= 2 && (*cnt).saturating_mul(100) >= non_null_sample))
            })
            .collect();
        mcv_candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| cmp_stats_values(a.0, b.0, coll)));
        mcv_candidates.truncate(MAX_MCV_COUNT);

        let null_count = scale_count(null_sample, sample_rows, row_count);
        let non_null_total = row_count.saturating_sub(null_count);
        let ndv = scale_ndv(distinct_sample, singletons, non_null_sample, non_null_total);

        let mut remaining_non_null = non_null_total;
        let mut mcv = Vec::with_capacity(mcv_candidates.len());
        for (v, cnt) in mcv_candidates {
            let scaled = scale_count(cnt, sample_rows, row_count).min(remaining_non_null);
            if scaled > 0 {
                remaining_non_null = remaining_non_null.saturating_sub(scaled);
                mcv.push((truncate_stats_value(v), scaled));
            }
        }

        // Equi-height histogram boundaries (<= MAX_HISTOGRAM_BUCKETS).
        let histogram_bounds = if non_null.is_empty() {
            Vec::new()
        } else if non_null.len() == 1 {
            vec![truncate_stats_value(non_null[0])]
        } else {
            let num_bounds = non_null.len().min(MAX_HISTOGRAM_BUCKETS);
            let mut bounds = Vec::with_capacity(num_bounds);
            let last_idx = non_null.len() - 1;
            for b in 0..num_bounds {
                let idx = (b * last_idx) / (num_bounds - 1);
                bounds.push(truncate_stats_value(non_null[idx]));
            }
            bounds
        };

        columns.push(ColumnStats {
            ndv,
            null_count,
            min_val,
            max_val,
            mcv,
            histogram_bounds,
        });
    }

    let mut indexes = Vec::with_capacity(schema.indexes.len() + usize::from(schema.has_pk()));
    let compute_prefix_ndv = |cols: &[usize]| -> Result<Vec<u64>, E> {
        let mut out = Vec::with_capacity(cols.len());
        for prefix_len in 1..=cols.len() {
            check()?;
            let mut seen: HashSet<Vec<u8>> = HashSet::new();
            let mut single_seen_count = 0u64;
            let mut key_counts: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
            let use_exact_singletons = sample_rows < row_count;
            let mut non_null_sample = 0u64;
            for (i, &r_idx) in sample_indices.iter().enumerate() {
                if i.is_multiple_of(256) {
                    check()?;
                }
                let row = &rows[r_idx];
                let mut tuple_key = Vec::new();
                for &c_idx in &cols[..prefix_len] {
                    let v = row.get(c_idx).unwrap_or(&Value::Null);
                    let coll = schema
                        .columns
                        .get(c_idx)
                        .map_or(Collation::Utf8mb4Bin, |c| c.collation);
                    let part = canonical_stats_key(v, coll);
                    tuple_key.extend_from_slice(&(part.len() as u32).to_le_bytes());
                    tuple_key.extend_from_slice(&part);
                }
                non_null_sample += 1;
                if use_exact_singletons {
                    *key_counts.entry(tuple_key).or_insert(0) += 1;
                } else {
                    seen.insert(tuple_key);
                }
            }
            let distinct = if use_exact_singletons {
                for &cnt in key_counts.values() {
                    if cnt == 1 {
                        single_seen_count += 1;
                    }
                }
                key_counts.len() as u64
            } else {
                seen.len() as u64
            };
            out.push(scale_ndv(
                distinct,
                single_seen_count,
                non_null_sample,
                row_count,
            ));
        }
        Ok(out)
    };

    if schema.has_pk() {
        let pk_cols = schema.pk_cols();
        indexes.push(IndexStats {
            index_name: "PRIMARY".to_owned(),
            prefix_ndv: compute_prefix_ndv(pk_cols)?,
        });
    }
    for idx in &schema.indexes {
        if idx.is_fulltext() || idx.has_expr_part() {
            continue;
        }
        indexes.push(IndexStats {
            index_name: idx.name.clone(),
            prefix_ndv: compute_prefix_ndv(&idx.columns)?,
        });
    }

    check()?;
    Ok(TableStats {
        row_count,
        sample_rows,
        analyzed_at_us: now_us,
        columns,
        indexes,
    })
}

// ============================================================================
// Pure Selectivity Estimators
// ============================================================================

/// Estimates selectivity of `col IS NULL`, clamped to `[1 / total_rows.max(1), 1.0]`.
pub fn estimate_is_null_selectivity(col_stats: &ColumnStats, total_rows: u64) -> f64 {
    let denom = total_rows.max(1) as f64;
    let min_sel = 1.0 / denom;
    if total_rows == 0 {
        return min_sel;
    }
    ((col_stats.null_count as f64) / denom).clamp(min_sel, 1.0)
}

/// Estimates selectivity of `col = val`, using exact MCV frequency on hits and
/// remaining uniform density `(1 - null_frac - mcv_frac) / remaining_ndv` on misses.
/// Clamped to `[1 / total_rows.max(1), 1.0]`.
pub fn estimate_eq_selectivity(
    col_stats: &ColumnStats,
    val: &Value,
    total_rows: u64,
    col_collation: Collation,
) -> f64 {
    let denom = total_rows.max(1) as f64;
    let min_sel = 1.0 / denom;
    if total_rows == 0 {
        return min_sel;
    }
    if matches!(val, Value::Null) {
        return estimate_is_null_selectivity(col_stats, total_rows);
    }

    let val_too_long = value_exceeds_stats_bytes(val);
    let mut mcv_total = 0u64;
    for (mcv_val, cnt) in &col_stats.mcv {
        mcv_total = mcv_total.saturating_add(*cnt);
        if !val_too_long && cmp_stats_values(mcv_val, val, col_collation) == Ordering::Equal {
            return ((*cnt as f64) / denom).clamp(min_sel, 1.0);
        }
    }

    let null_frac = (col_stats.null_count as f64) / denom;
    let mcv_frac = (mcv_total as f64) / denom;
    let remaining_frac = (1.0 - null_frac - mcv_frac).max(0.0);
    let remaining_ndv = col_stats
        .ndv
        .saturating_sub(col_stats.mcv.len() as u64)
        .max(1) as f64;
    if remaining_frac <= 0.0 {
        return min_sel;
    }
    (remaining_frac / remaining_ndv).clamp(min_sel, 1.0)
}

/// Estimates selectivity of `col IN (v1, v2, ...)`, deduplicating equal literals
/// and clamping the sum to `[1 / total_rows.max(1), 1.0]`.
pub fn estimate_in_list_selectivity(
    col_stats: &ColumnStats,
    vals: &[Value],
    total_rows: u64,
    col_collation: Collation,
) -> f64 {
    let denom = total_rows.max(1) as f64;
    let min_sel = 1.0 / denom;
    if vals.is_empty() || total_rows == 0 {
        return min_sel;
    }
    let mut seen: Vec<&Value> = Vec::with_capacity(vals.len());
    let mut total_sel = 0.0;
    for v in vals {
        if matches!(v, Value::Null) {
            continue;
        }
        if seen
            .iter()
            .any(|prev| cmp_stats_values(prev, v, col_collation) == Ordering::Equal)
        {
            continue;
        }
        seen.push(v);
        total_sel += estimate_eq_selectivity(col_stats, v, total_rows, col_collation);
    }
    total_sel.clamp(min_sel, 1.0)
}

/// Returns `true` when `bound` may have been truncated to `MAX_STATS_VALUE_BYTES`
/// (backing up to a UTF-8 char boundary for text/JSON) and `val` is longer while
/// sharing that exact prefix under `col_collation`.
fn truncated_bound_matches_prefix(val: &Value, bound: &Value, col_collation: Collation) -> bool {
    match (val, bound) {
        (Value::Text(vs), Value::Text(bs))
            if bs.len() >= MAX_STATS_VALUE_BYTES.saturating_sub(3) && vs.len() > bs.len() =>
        {
            let vp = truncate_utf8(vs, bs.len());
            vp.len() == bs.len()
                && cmp_stats_values(&Value::Text(vp.to_owned()), bound, col_collation)
                    == Ordering::Equal
        }
        (Value::Json(vs), Value::Json(bs))
            if bs.len() >= MAX_STATS_VALUE_BYTES.saturating_sub(3) && vs.len() > bs.len() =>
        {
            let vp = truncate_utf8(vs, bs.len());
            vp.len() == bs.len()
                && cmp_stats_values(&Value::Json(vp.into()), bound, col_collation)
                    == Ordering::Equal
        }
        (Value::Bytes(vb), Value::Bytes(bb))
            if bb.len() == MAX_STATS_VALUE_BYTES && vb.len() > bb.len() =>
        {
            &vb[..bb.len()] == bb.as_ref()
        }
        _ => false,
    }
}

/// Returns the estimated CDF `P(col <= val | col IS NOT NULL)` (or `<` if `!inclusive`)
/// using equi-height histogram interpolation and min/max bounds.
///
/// When `val` matches a truncated `> MAX_STATS_VALUE_BYTES` boundary prefix, `conservative_high`
/// widens the CDF upward (for upper-bound `<=`/`<` predicates) when `true`, and downward (for
/// lower-bound `>=`/`>` predicates, which subtract `lo_cdf` from `hi_cdf`) when `false`.
fn histogram_cdf(
    col_stats: &ColumnStats,
    val: &Value,
    inclusive: bool,
    conservative_high: bool,
    col_collation: Collation,
) -> f64 {
    let bounds = &col_stats.histogram_bounds;
    let cmp_bound = |b: &Value| -> (Ordering, bool) {
        let ord = cmp_stats_values(val, b, col_collation);
        if ord == Ordering::Greater && truncated_bound_matches_prefix(val, b, col_collation) {
            (Ordering::Equal, true)
        } else {
            (ord, false)
        }
    };
    if let (Some(min_v), Some(max_v)) = (&col_stats.min_val, &col_stats.max_val) {
        let cmp_min = cmp_stats_values(val, min_v, col_collation);
        if cmp_min == Ordering::Less {
            return 0.0;
        }
        if cmp_min == Ordering::Equal && !inclusive {
            return 0.0;
        }
        let (cmp_max, max_trunc_match) = cmp_bound(max_v);
        if cmp_max == Ordering::Greater {
            return 1.0;
        }
        if cmp_max == Ordering::Equal && inclusive && !max_trunc_match {
            return 1.0;
        }
    }
    if bounds.len() < 2 {
        if let Some(b0) = bounds.first()
            && cmp_bound(b0).1
        {
            return if conservative_high { 1.0 } else { 0.0 };
        }
        return 0.5;
    }
    let num_buckets = (bounds.len() - 1) as f64;
    let last_bound_idx = bounds.len() - 1;
    let mut i = 0usize;
    while i < last_bound_idx {
        let (c_lo, lo_trunc) = cmp_bound(&bounds[i]);
        if c_lo == Ordering::Less {
            return (i as f64) / num_buckets;
        }
        if c_lo == Ordering::Equal {
            // Scan the contiguous run `[first..=last]` of boundaries matching `val`
            // so heavily skewed duplicate boundaries report accurate CDF mass.
            let first = i;
            let mut last = i;
            let mut any_trunc = lo_trunc;
            while last + 1 < bounds.len() {
                let (c_next, next_trunc) = cmp_bound(&bounds[last + 1]);
                if c_next == Ordering::Equal {
                    last += 1;
                    any_trunc |= next_trunc;
                } else {
                    break;
                }
            }
            return if any_trunc {
                // Truncated string/bytes prefix match: widen conservatively so in-range
                // >64-byte values are never clipped on either upper (`<=`/`<`) or lower (`>`/`>=`)
                // range bounds.
                if conservative_high {
                    ((last + 1).min(last_bound_idx) as f64) / num_buckets
                } else {
                    (first.saturating_sub(1) as f64) / num_buckets
                }
            } else if !inclusive {
                (first as f64) / num_buckets
            } else if first == last {
                (((last as f64) + 0.005) / num_buckets).min(1.0)
            } else {
                (last as f64) / num_buckets
            };
        }
        let (c_hi, _) = cmp_bound(&bounds[i + 1]);
        if c_hi == Ordering::Less {
            let frac = interpolate_bucket_fraction(&bounds[i], &bounds[i + 1], val).unwrap_or(0.5);
            return ((i as f64) + frac) / num_buckets;
        }
        i += 1;
    }
    // Check if `val` matched the final boundary `bounds[last_bound_idx]` only.
    let (c_last, last_trunc) = cmp_bound(&bounds[last_bound_idx]);
    if c_last == Ordering::Equal {
        return if last_trunc && !conservative_high {
            (last_bound_idx.saturating_sub(1) as f64) / num_buckets
        } else if inclusive {
            1.0
        } else {
            (last_bound_idx as f64) / num_buckets
        };
    }
    1.0
}

fn value_as_interp_f64(v: &Value) -> Option<f64> {
    match v {
        Value::TinyInt(n) => Some(f64::from(*n)),
        Value::SmallInt(n) => Some(f64::from(*n)),
        Value::Int(n) => Some(f64::from(*n)),
        Value::BigInt(n) => Some(*n as f64),
        Value::UInt(n) => Some(*n as f64),
        Value::Year(n) => Some(f64::from(*n)),
        Value::Bit { value, .. } => Some(*value as f64),
        Value::Enum { idx, .. } => Some(f64::from(*idx)),
        Value::Set { bits, .. } => Some(*bits as f64),
        Value::Float32(f) if f.is_finite() => Some(f64::from(*f)),
        Value::Float(f) if f.is_finite() => Some(*f),
        Value::Decimal(d) => Some(d.to_f64()),
        Value::Date(d) => Some(f64::from(*d)),
        Value::DateTime(us) => Some(*us as f64),
        Value::Time(us) => Some(*us as f64),
        _ => None,
    }
}

fn interpolate_bucket_fraction(lo: &Value, hi: &Value, val: &Value) -> Option<f64> {
    let (a, b, x) = (
        value_as_interp_f64(lo)?,
        value_as_interp_f64(hi)?,
        value_as_interp_f64(val)?,
    );
    let span = b - a;
    if !span.is_finite() || span <= 0.0 {
        return None;
    }
    Some(((x - a) / span).clamp(0.0, 1.0))
}

/// Estimates selectivity of a range predicate `low <= col <= high` (with optional open/closed
/// endpoints), using equi-height histogram bucket interpolation and min/max bounds.
/// Clamped to `[1 / total_rows.max(1), 1.0]`.
pub fn estimate_range_selectivity(
    col_stats: &ColumnStats,
    low: Option<(&Value, bool)>,
    high: Option<(&Value, bool)>,
    total_rows: u64,
    col_collation: Collation,
) -> f64 {
    let denom = total_rows.max(1) as f64;
    let min_sel = 1.0 / denom;
    if total_rows == 0 {
        return min_sel;
    }
    let non_null_frac = ((total_rows.saturating_sub(col_stats.null_count)) as f64) / denom;
    if non_null_frac <= 0.0 {
        return min_sel;
    }
    if low.is_none() && high.is_none() {
        return non_null_frac.clamp(min_sel, 1.0);
    }
    // Check if low > high (contradiction -> floor).
    if let (Some((lv, l_inc)), Some((hv, h_inc))) = (low, high) {
        let ord = cmp_stats_values(lv, hv, col_collation);
        if ord == Ordering::Greater {
            return min_sel;
        }
        if ord == Ordering::Equal {
            return if l_inc && h_inc {
                estimate_eq_selectivity(col_stats, lv, total_rows, col_collation)
            } else {
                min_sel
            };
        }
    }

    let lo_cdf = match low {
        Some((lv, inc)) => histogram_cdf(col_stats, lv, !inc, false, col_collation),
        None => 0.0,
    };
    let hi_cdf = match high {
        Some((hv, inc)) => histogram_cdf(col_stats, hv, inc, true, col_collation),
        None => 1.0,
    };
    let bucket_frac = (hi_cdf - lo_cdf).max(0.0);
    // Ensure a non-empty in-range bucket gets at least one-row selectivity.
    (non_null_frac * bucket_frac).clamp(min_sel, 1.0)
}

// ============================================================================
// Catalog V9 Binary Codec (self-describing, length-bounded, all 19 Value variants)
// ============================================================================

fn read_bytes<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    n: usize,
    page_id: u32,
) -> Result<&'a [u8], StorageError> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| StorageError::CorruptPage {
            page_id,
            reason: "catalog stats offset overflow".to_owned(),
        })?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| StorageError::CorruptPage {
            page_id,
            reason: format!("catalog stats truncated at offset {}", *pos),
        })?;
    *pos = end;
    Ok(slice)
}

fn read_u8(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<u8, StorageError> {
    Ok(read_bytes(bytes, pos, 1, page_id)?[0])
}

fn read_u16(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<u16, StorageError> {
    let b = read_bytes(bytes, pos, 2, page_id)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_i16(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<i16, StorageError> {
    let b = read_bytes(bytes, pos, 2, page_id)?;
    Ok(i16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<u32, StorageError> {
    let b = read_bytes(bytes, pos, 4, page_id)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_i32(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<i32, StorageError> {
    let b = read_bytes(bytes, pos, 4, page_id)?;
    Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<u64, StorageError> {
    let b = read_bytes(bytes, pos, 8, page_id)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_i64(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<i64, StorageError> {
    let b = read_bytes(bytes, pos, 8, page_id)?;
    Ok(i64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_i128(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<i128, StorageError> {
    let b = read_bytes(bytes, pos, 16, page_id)?;
    let arr: [u8; 16] = b.try_into().expect("slice len 16");
    Ok(i128::from_le_bytes(arr))
}

fn read_bounded_utf8(
    bytes: &[u8],
    pos: &mut usize,
    max_len: usize,
    page_id: u32,
    ctx: &str,
) -> Result<String, StorageError> {
    let len = read_u16(bytes, pos, page_id)? as usize;
    if len > max_len {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!("catalog stats {ctx} length {len} exceeds max {max_len}"),
        });
    }
    let raw = read_bytes(bytes, pos, len, page_id)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|err| StorageError::CorruptPage {
            page_id,
            reason: format!("invalid UTF-8 in catalog stats {ctx}: {err}"),
        })
}

/// Encodes any of the 19 `Value` variants for Catalog V9 table statistics,
/// truncating variable-length payloads to `<= MAX_STATS_VALUE_BYTES` safely.
pub fn encode_stats_value(out: &mut Vec<u8>, val: &Value) -> Result<(), StorageError> {
    match val {
        Value::Null => out.push(SV_NULL),
        Value::TinyInt(v) => {
            out.push(SV_TINYINT);
            out.push(*v as u8);
        }
        Value::SmallInt(v) => {
            out.push(SV_SMALLINT);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Value::Int(v) => {
            out.push(SV_INT);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Value::BigInt(v) => {
            out.push(SV_BIGINT);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Value::UInt(v) => {
            out.push(SV_UINT);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Value::Float32(v) => {
            out.push(SV_FLOAT32);
            out.extend_from_slice(&normalize_f32(*v).to_bits().to_le_bytes());
        }
        Value::Float(v) => {
            out.push(SV_FLOAT);
            out.extend_from_slice(&normalize_f64(*v).to_bits().to_le_bytes());
        }
        Value::Decimal(d) => {
            out.push(SV_DECIMAL);
            out.push(d.scale());
            out.extend_from_slice(&d.unscaled().to_le_bytes());
        }
        Value::Date(d) => {
            out.push(SV_DATE);
            out.extend_from_slice(&d.to_le_bytes());
        }
        Value::DateTime(us) => {
            out.push(SV_DATETIME);
            out.extend_from_slice(&us.to_le_bytes());
        }
        Value::Time(us) => {
            out.push(SV_TIME);
            out.extend_from_slice(&us.to_le_bytes());
        }
        Value::Year(y) => {
            out.push(SV_YEAR);
            out.extend_from_slice(&y.to_le_bytes());
        }
        Value::Bit { value, width } => {
            out.push(SV_BIT);
            out.push((*width).clamp(1, 64));
            out.extend_from_slice(&value.to_le_bytes());
        }
        Value::Enum { idx, label } => {
            let t = truncate_utf8(label, MAX_STATS_VALUE_BYTES).as_bytes();
            out.push(SV_ENUM);
            out.extend_from_slice(&idx.to_le_bytes());
            out.extend_from_slice(&(t.len() as u16).to_le_bytes());
            out.extend_from_slice(t);
        }
        Value::Set { bits, label } => {
            let t = truncate_utf8(label, MAX_STATS_VALUE_BYTES).as_bytes();
            out.push(SV_SET);
            out.extend_from_slice(&bits.to_le_bytes());
            out.extend_from_slice(&(t.len() as u16).to_le_bytes());
            out.extend_from_slice(t);
        }
        Value::Text(s) => {
            let t = truncate_utf8(s, MAX_STATS_VALUE_BYTES).as_bytes();
            out.push(SV_TEXT);
            out.extend_from_slice(&(t.len() as u16).to_le_bytes());
            out.extend_from_slice(t);
        }
        Value::Json(s) => {
            let t = truncate_utf8(s, MAX_STATS_VALUE_BYTES).as_bytes();
            out.push(SV_JSON);
            out.extend_from_slice(&(t.len() as u16).to_le_bytes());
            out.extend_from_slice(t);
        }
        Value::Bytes(b) => {
            let end = b.len().min(MAX_STATS_VALUE_BYTES);
            out.push(SV_BYTES);
            out.extend_from_slice(&(end as u16).to_le_bytes());
            out.extend_from_slice(&b[..end]);
        }
    }
    Ok(())
}

/// Decodes a self-describing `Value` produced by [`encode_stats_value`],
/// rejecting unknown tags, out-of-range metadata, invalid UTF-8, and oversized lengths.
pub fn decode_stats_value(
    bytes: &[u8],
    pos: &mut usize,
    page_id: u32,
) -> Result<Value, StorageError> {
    let tag = read_u8(bytes, pos, page_id)?;
    match tag {
        SV_NULL => Ok(Value::Null),
        SV_TINYINT => Ok(Value::TinyInt(read_u8(bytes, pos, page_id)? as i8)),
        SV_SMALLINT => Ok(Value::SmallInt(read_i16(bytes, pos, page_id)?)),
        SV_INT => Ok(Value::Int(read_i32(bytes, pos, page_id)?)),
        SV_BIGINT => Ok(Value::BigInt(read_i64(bytes, pos, page_id)?)),
        SV_UINT => Ok(Value::UInt(read_u64(bytes, pos, page_id)?)),
        SV_FLOAT32 => Ok(Value::Float32(normalize_f32(f32::from_bits(read_u32(
            bytes, pos, page_id,
        )?)))),
        SV_FLOAT => Ok(Value::Float(normalize_f64(f64::from_bits(read_u64(
            bytes, pos, page_id,
        )?)))),
        SV_DECIMAL => {
            let scale = read_u8(bytes, pos, page_id)?;
            if scale > MAX_DECIMAL_SCALE {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!("invalid decimal scale {scale} in catalog stats"),
                });
            }
            let unscaled = read_i128(bytes, pos, page_id)?;
            Ok(Value::Decimal(DecimalVal::new(unscaled, scale)))
        }
        SV_DATE => Ok(Value::Date(read_i32(bytes, pos, page_id)?)),
        SV_DATETIME => Ok(Value::DateTime(read_i64(bytes, pos, page_id)?)),
        SV_TIME => Ok(Value::Time(read_i64(bytes, pos, page_id)?)),
        SV_YEAR => Ok(Value::Year(read_u16(bytes, pos, page_id)?)),
        SV_BIT => {
            let width = read_u8(bytes, pos, page_id)?;
            if !(1..=64).contains(&width) {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!("invalid BIT width {width} in catalog stats"),
                });
            }
            let value = read_u64(bytes, pos, page_id)?;
            if width < 64 && (value >> width) != 0 {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!("BIT value {value} exceeds width {width} in catalog stats"),
                });
            }
            Ok(Value::Bit { value, width })
        }
        SV_ENUM => {
            let idx = read_u16(bytes, pos, page_id)?;
            let label =
                read_bounded_utf8(bytes, pos, MAX_STATS_VALUE_BYTES, page_id, "ENUM label")?;
            Ok(Value::Enum {
                idx,
                label: label.into_boxed_str(),
            })
        }
        SV_SET => {
            let bits = read_u64(bytes, pos, page_id)?;
            let label = read_bounded_utf8(bytes, pos, MAX_STATS_VALUE_BYTES, page_id, "SET label")?;
            Ok(Value::Set {
                bits,
                label: label.into_boxed_str(),
            })
        }
        SV_TEXT => Ok(Value::Text(read_bounded_utf8(
            bytes,
            pos,
            MAX_STATS_VALUE_BYTES,
            page_id,
            "TEXT value",
        )?)),
        SV_JSON => Ok(Value::Json(
            read_bounded_utf8(bytes, pos, MAX_STATS_VALUE_BYTES, page_id, "JSON value")?
                .into_boxed_str(),
        )),
        SV_BYTES => {
            let len = read_u16(bytes, pos, page_id)? as usize;
            if len > MAX_STATS_VALUE_BYTES {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!(
                        "catalog stats BYTES length {len} exceeds max {MAX_STATS_VALUE_BYTES}"
                    ),
                });
            }
            let raw = read_bytes(bytes, pos, len, page_id)?;
            Ok(Value::Bytes(raw.to_vec().into_boxed_slice()))
        }
        other => Err(StorageError::CorruptPage {
            page_id,
            reason: format!("unknown value tag {other} in catalog stats"),
        }),
    }
}

/// Encodes the trailing Catalog V9 `table_stats` section.
pub fn encode_table_stats_section(
    out: &mut Vec<u8>,
    table_stats: &BTreeMap<String, TableStats>,
) -> Result<(), StorageError> {
    if table_stats.len() > MAX_DECODED_STATS_TABLES
        || table_stats.values().any(|stats| {
            stats.columns.len() > MAX_DECODED_STATS_COLS
                || stats.indexes.len() > MAX_DECODED_STATS_INDEXES
                || stats
                    .indexes
                    .iter()
                    .any(|idx| idx.prefix_ndv.len() > MAX_DECODED_INDEX_PREFIX)
        })
    {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: "statistics exceed catalog decoder limits".to_owned(),
        });
    }
    let tcount = u32::try_from(table_stats.len()).map_err(|_| StorageError::CorruptPage {
        page_id: 0,
        reason: "table_stats entry count exceeds u32::MAX".to_owned(),
    })?;
    out.extend_from_slice(&tcount.to_le_bytes());

    for (key, stats) in table_stats {
        let kb = key.as_bytes();
        let klen = u16::try_from(kb.len()).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: format!("table_stats key '{key}' exceeds u16::MAX bytes"),
        })?;
        out.extend_from_slice(&klen.to_le_bytes());
        out.extend_from_slice(kb);
        out.extend_from_slice(&stats.row_count.to_le_bytes());
        out.extend_from_slice(&stats.sample_rows.to_le_bytes());
        out.extend_from_slice(&stats.analyzed_at_us.to_le_bytes());

        let ccount = u16::try_from(stats.columns.len()).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: format!("table_stats '{key}' column count exceeds u16::MAX"),
        })?;
        out.extend_from_slice(&ccount.to_le_bytes());
        for col in &stats.columns {
            out.extend_from_slice(&col.ndv.to_le_bytes());
            out.extend_from_slice(&col.null_count.to_le_bytes());
            match &col.min_val {
                Some(v) => {
                    out.push(1);
                    encode_stats_value(out, v)?;
                }
                None => out.push(0),
            }
            match &col.max_val {
                Some(v) => {
                    out.push(1);
                    encode_stats_value(out, v)?;
                }
                None => out.push(0),
            }
            let mcv_len = col.mcv.len().min(MAX_MCV_COUNT);
            out.push(mcv_len as u8);
            for (v, cnt) in &col.mcv[..mcv_len] {
                encode_stats_value(out, v)?;
                out.extend_from_slice(&cnt.to_le_bytes());
            }
            let hist_len = col.histogram_bounds.len().min(MAX_HISTOGRAM_BUCKETS);
            out.push(hist_len as u8);
            for v in &col.histogram_bounds[..hist_len] {
                encode_stats_value(out, v)?;
            }
        }

        let icount = u16::try_from(stats.indexes.len()).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: format!("table_stats '{key}' index count exceeds u16::MAX"),
        })?;
        out.extend_from_slice(&icount.to_le_bytes());
        for idx in &stats.indexes {
            let ib = idx.index_name.as_bytes();
            let ilen = u16::try_from(ib.len()).map_err(|_| StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "table_stats index name '{}' exceeds u16::MAX",
                    idx.index_name
                ),
            })?;
            out.extend_from_slice(&ilen.to_le_bytes());
            out.extend_from_slice(ib);
            let plen =
                u16::try_from(idx.prefix_ndv.len()).map_err(|_| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!(
                        "table_stats index '{}' prefix_ndv exceeds u16::MAX",
                        idx.index_name
                    ),
                })?;
            out.extend_from_slice(&plen.to_le_bytes());
            for &ndv in &idx.prefix_ndv {
                out.extend_from_slice(&ndv.to_le_bytes());
            }
        }
    }
    Ok(())
}

/// Decodes the trailing Catalog V9 `table_stats` section with strict bounds checking
/// against remaining bytes to prevent corrupt-file OOM allocations.
pub fn decode_table_stats_section(
    bytes: &[u8],
    pos: &mut usize,
    page_id: u32,
) -> Result<BTreeMap<String, TableStats>, StorageError> {
    let tcount = read_u32(bytes, pos, page_id)? as usize;
    let remaining = bytes.len().saturating_sub(*pos);
    // Minimum per-table entry: key_len(2) + row_count(8) + sample_rows(8) + analyzed_at(8) + ccnt(2) + icnt(2) = 30B
    if tcount > MAX_DECODED_STATS_TABLES || tcount > remaining / 30 {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!(
                "catalog table_stats count {tcount} exceeds remaining {remaining} bytes"
            ),
        });
    }

    let mut map = BTreeMap::new();
    for _ in 0..tcount {
        let key = read_bounded_utf8(bytes, pos, u16::MAX as usize, page_id, "table key")?;
        if key.is_empty() {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: "empty table key in catalog table_stats".to_owned(),
            });
        }
        if map.contains_key(&key) {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!("duplicate table key '{key}' in catalog table_stats"),
            });
        }
        let row_count = read_u64(bytes, pos, page_id)?;
        let sample_rows = read_u64(bytes, pos, page_id)?;
        let analyzed_at_us = read_i64(bytes, pos, page_id)?;

        let ccount = read_u16(bytes, pos, page_id)? as usize;
        let rem_cols = bytes.len().saturating_sub(*pos);
        // Minimum per-column entry: ndv(8) + null_count(8) + has_min(1) + has_max(1) + mcv_len(1) + hist_len(1) = 20B
        if ccount > MAX_DECODED_STATS_COLS || ccount > rem_cols / 20 {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "catalog table_stats '{key}' column count {ccount} exceeds remaining {rem_cols} bytes"
                ),
            });
        }
        let mut columns = Vec::with_capacity(ccount);
        for _ in 0..ccount {
            let ndv = read_u64(bytes, pos, page_id)?;
            let null_count = read_u64(bytes, pos, page_id)?;
            let has_min = read_u8(bytes, pos, page_id)?;
            let min_val = match has_min {
                0 => None,
                1 => Some(decode_stats_value(bytes, pos, page_id)?),
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id,
                        reason: format!("invalid has_min flag {other} in catalog table_stats"),
                    });
                }
            };
            let has_max = read_u8(bytes, pos, page_id)?;
            let max_val = match has_max {
                0 => None,
                1 => Some(decode_stats_value(bytes, pos, page_id)?),
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id,
                        reason: format!("invalid has_max flag {other} in catalog table_stats"),
                    });
                }
            };
            let mcv_len = read_u8(bytes, pos, page_id)? as usize;
            let rem_mcv = bytes.len().saturating_sub(*pos);
            if mcv_len > MAX_MCV_COUNT || mcv_len > rem_mcv / 9 {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!(
                        "catalog table_stats '{key}' mcv length {mcv_len} exceeds bounds"
                    ),
                });
            }
            let mut mcv = Vec::with_capacity(mcv_len);
            for _ in 0..mcv_len {
                let v = decode_stats_value(bytes, pos, page_id)?;
                let cnt = read_u64(bytes, pos, page_id)?;
                mcv.push((v, cnt));
            }
            let hist_len = read_u8(bytes, pos, page_id)? as usize;
            let rem_hist = bytes.len().saturating_sub(*pos);
            if hist_len > MAX_HISTOGRAM_BUCKETS || hist_len > rem_hist {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!(
                        "catalog table_stats '{key}' histogram length {hist_len} exceeds bounds"
                    ),
                });
            }
            let mut histogram_bounds = Vec::with_capacity(hist_len);
            for _ in 0..hist_len {
                histogram_bounds.push(decode_stats_value(bytes, pos, page_id)?);
            }
            columns.push(ColumnStats {
                ndv,
                null_count,
                min_val,
                max_val,
                mcv,
                histogram_bounds,
            });
        }

        let icount = read_u16(bytes, pos, page_id)? as usize;
        let rem_idx = bytes.len().saturating_sub(*pos);
        // Minimum per-index entry: name_len(2) + prefix_len(2) = 4B
        if icount > MAX_DECODED_STATS_INDEXES || icount > rem_idx / 4 {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "catalog table_stats '{key}' index count {icount} exceeds remaining {rem_idx} bytes"
                ),
            });
        }
        let mut indexes = Vec::with_capacity(icount);
        for _ in 0..icount {
            let index_name =
                read_bounded_utf8(bytes, pos, u16::MAX as usize, page_id, "index name")?;
            let plen = read_u16(bytes, pos, page_id)? as usize;
            let rem_p = bytes.len().saturating_sub(*pos);
            if plen > MAX_DECODED_INDEX_PREFIX || plen > rem_p / 8 {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!(
                        "catalog table_stats '{key}' index '{index_name}' prefix len {plen} exceeds bounds"
                    ),
                });
            }
            let mut prefix_ndv = Vec::with_capacity(plen);
            for _ in 0..plen {
                prefix_ndv.push(read_u64(bytes, pos, page_id)?);
            }
            indexes.push(IndexStats {
                index_name,
                prefix_ndv,
            });
        }

        map.insert(
            key,
            TableStats {
                row_count,
                sample_rows,
                analyzed_at_us,
                columns,
                indexes,
            },
        );
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ColumnDef, IndexDef, TableSchema};
    use crate::types::ColumnType;

    fn sample_schema() -> TableSchema {
        TableSchema {
            name: "items".to_owned(),
            columns: vec![
                ColumnDef {
                    name: "id".to_owned(),
                    col_type: ColumnType::Int,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: true,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Utf8mb4Bin,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "status".to_owned(),
                    col_type: ColumnType::Varchar(64),
                    temporal_fsp: 0,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Utf8mb40900AiCi,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
            ],
            pk_index: Some(0),
            pk_columns: vec![0],
            indexes: vec![IndexDef::plain(
                "idx_status_id".to_owned(),
                vec![1, 0],
                false,
                0,
            )],
            column_defaults: vec![None, None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        }
    }

    #[test]
    fn bounded_stats_sample_preserves_cardinality_and_can_be_interrupted() {
        let schema = sample_schema();
        let rows = vec![vec![Value::Int(1), Value::Null]; MAX_STATS_SAMPLE_ROWS + 1];
        let sample: Vec<_> = select_sample_indices(rows.len())
            .into_iter()
            .map(|i| rows[i].clone())
            .collect();
        let checks = std::cell::Cell::new(0);
        let result = collect_sample_stats(&schema, &sample, rows.len() as u64, 0, &|| {
            checks.set(checks.get() + 1);
            if checks.get() == 3 {
                Err("interrupted")
            } else {
                Ok(())
            }
        });
        assert_eq!(result.unwrap_err(), "interrupted");
        let stats = collect_table_stats(&schema, &rows, 0);
        assert_eq!(stats.row_count, rows.len() as u64);
        assert_eq!(stats.sample_rows, MAX_STATS_SAMPLE_ROWS as u64);
    }

    #[test]
    fn stats_collect_mcv_histogram_and_selectivity() {
        let schema = sample_schema();
        let mut rows = Vec::new();
        for i in 1..=100 {
            let status = if i <= 80 {
                Value::Text("ACTIVE".to_owned())
            } else if i <= 90 {
                Value::Null
            } else {
                Value::Text(format!("rare_{i}"))
            };
            rows.push(vec![Value::Int(i), status]);
        }
        let stats = collect_table_stats(&schema, &rows, 123_456);
        assert_eq!(stats.row_count, 100);
        assert_eq!(stats.sample_rows, 100);
        assert_eq!(stats.columns[0].ndv, 100);
        assert_eq!(
            stats.columns[0].histogram_bounds.len(),
            MAX_HISTOGRAM_BUCKETS
        );
        assert_eq!(stats.columns[1].null_count, 10);
        assert_eq!(stats.columns[1].ndv, 11);
        assert_eq!(stats.index_prefix_ndv("PRIMARY", 1), Some(100));
        assert_eq!(stats.index_prefix_ndv("idx_status_id", 1), Some(12));
        assert_eq!(stats.index_prefix_ndv("idx_status_id", 2), Some(100));

        // Case-insensitive MCV hit on utf8mb4_0900_ai_ci!
        let hot_sel = estimate_eq_selectivity(
            &stats.columns[1],
            &Value::Text("active".to_owned()),
            100,
            Collation::Utf8mb40900AiCi,
        );
        assert!((hot_sel - 0.80).abs() < 1e-6);

        let null_sel = estimate_is_null_selectivity(&stats.columns[1], 100);
        assert!((null_sel - 0.10).abs() < 1e-6);

        let rare_sel = estimate_eq_selectivity(
            &stats.columns[1],
            &Value::Text("rare_95".to_owned()),
            100,
            Collation::Utf8mb40900AiCi,
        );
        assert!((rare_sel - 0.01).abs() < 1e-6);

        let range_sel = estimate_range_selectivity(
            &stats.columns[0],
            Some((&Value::Int(1), true)),
            Some((&Value::Int(25), true)),
            100,
            Collation::Utf8mb4Bin,
        );
        assert!(range_sel > 0.20 && range_sel < 0.30, "got {range_sel}");
    }

    #[test]
    fn stats_codec_round_trips_all_19_variants_and_truncates_utf8() {
        let long_utf8 = "é".repeat(50); // 100 bytes
        let values = vec![
            Value::Null,
            Value::TinyInt(-7),
            Value::SmallInt(-1234),
            Value::Int(42),
            Value::BigInt(-9_000_000_000),
            Value::UInt(u64::MAX),
            Value::Float32(1.5),
            Value::Float(-2.25),
            Value::Decimal(DecimalVal::new(12345, 2)),
            Value::Date(19000),
            Value::DateTime(1_700_000_000_000_000),
            Value::Time(-500_000),
            Value::Year(2026),
            Value::Bit { value: 5, width: 4 },
            Value::Enum {
                idx: 2,
                label: long_utf8.clone().into(),
            },
            Value::Set {
                bits: 3,
                label: long_utf8.clone().into(),
            },
            Value::Text(long_utf8.clone()),
            Value::Json(format!("{{\"k\":\"{long_utf8}\"}}").into()),
            Value::Bytes(vec![0xAB; 100].into_boxed_slice()),
        ];

        let mut buf = Vec::new();
        for v in &values {
            encode_stats_value(&mut buf, v).unwrap();
        }
        let mut pos = 0;
        let mut decoded = Vec::new();
        while pos < buf.len() {
            decoded.push(decode_stats_value(&buf, &mut pos, 0).unwrap());
        }
        assert_eq!(decoded.len(), 19);
        for (orig, dec) in values.iter().zip(decoded.iter()) {
            assert_eq!(&truncate_stats_value(orig), dec);
        }

        // Section round-trip + corruption rejection
        let mut map = BTreeMap::new();
        map.insert(
            "items".to_owned(),
            collect_table_stats(
                &sample_schema(),
                &[vec![Value::Int(1), Value::Text("a".into())]],
                99,
            ),
        );
        let mut sec = Vec::new();
        encode_table_stats_section(&mut sec, &map).unwrap();
        let mut spos = 0;
        let roundtrip = decode_table_stats_section(&sec, &mut spos, 1).unwrap();
        assert_eq!(spos, sec.len());
        assert_eq!(roundtrip, map);

        // Tampered count must fail without OOM
        let bad = [0xFFu8, 0xFF, 0xFF, 0x7F];
        let mut bpos = 0;
        assert!(decode_table_stats_section(&bad, &mut bpos, 1).is_err());
    }

    #[test]
    fn histogram_cdf_skewed_duplicates_truncated_strings_and_bit_bounds() {
        let mut id_col = sample_schema().columns[0].clone();
        id_col.primary_key = false;
        let schema = TableSchema {
            name: "skew".to_owned(),
            columns: vec![
                id_col,
                ColumnDef {
                    name: "s".to_owned(),
                    col_type: ColumnType::Varchar(128),
                    temporal_fsp: 0,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Utf8mb4Bin,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
            ],
            pk_index: None,
            pk_columns: Vec::new(),
            indexes: Vec::new(),
            column_defaults: vec![None, None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        };

        let prefix = "p".repeat(64);
        let mut rows = Vec::new();
        for i in 0..100 {
            let v = if i < 90 { 1 } else { i - 88 }; // 90 rows = 1, 10 rows = 2..=11
            rows.push(vec![Value::Int(v), Value::Text(format!("{prefix}_{i:03}"))]);
        }
        let stats = collect_table_stats(&schema, &rows, 1);

        let le_1 = estimate_range_selectivity(
            &stats.columns[0],
            None,
            Some((&Value::Int(1), true)),
            100,
            Collation::Utf8mb4Bin,
        );
        let gt_1 = estimate_range_selectivity(
            &stats.columns[0],
            Some((&Value::Int(1), false)),
            None,
            100,
            Collation::Utf8mb4Bin,
        );
        assert!(le_1 > 0.85 && le_1 < 0.95, "expected ~0.90, got {le_1}");
        assert!(gt_1 > 0.05 && gt_1 < 0.15, "expected ~0.10, got {gt_1}");

        // >64-byte string sharing the 64-byte truncated max_val prefix must NOT be treated as past max_val.
        let s_ge = estimate_range_selectivity(
            &stats.columns[1],
            Some((&Value::Text(format!("{prefix}_050")), true)),
            None,
            100,
            Collation::Utf8mb4Bin,
        );
        assert!(
            s_ge > 0.90,
            "expected truncated prefix match to stay conservative, got {s_ge}"
        );
        let s_gt_other = estimate_range_selectivity(
            &stats.columns[1],
            Some((&Value::Text(format!("{}_000", "z".repeat(64))), false)),
            None,
            100,
            Collation::Utf8mb4Bin,
        );
        assert!(s_gt_other <= 0.011, "expected floor, got {s_gt_other}");

        // Truncated >64-byte prefix match on lower-bound `>` must stay conservative (not clip to floor).
        let final_trunc_cs = ColumnStats {
            ndv: 50,
            null_count: 0,
            min_val: Some(Value::Text("a".to_owned())),
            max_val: Some(Value::Text(prefix.clone())),
            mcv: Vec::new(),
            histogram_bounds: vec![
                Value::Text("a".to_owned()),
                Value::Text("m".to_owned()),
                Value::Text(prefix.clone()),
            ],
        };
        let gt_final_trunc = estimate_range_selectivity(
            &final_trunc_cs,
            Some((&Value::Text(format!("{prefix}_050")), false)),
            None,
            100,
            Collation::Utf8mb4Bin,
        );
        assert!(
            gt_final_trunc >= 0.49,
            "expected final truncated lower-bound `>` >= 0.49, got {gt_final_trunc}"
        );
        let dup_trunc_cs = ColumnStats {
            ndv: 50,
            null_count: 0,
            min_val: Some(Value::Text("a".to_owned())),
            max_val: Some(Value::Text(prefix.clone())),
            mcv: Vec::new(),
            histogram_bounds: vec![
                Value::Text("a".to_owned()),
                Value::Text(prefix.clone()),
                Value::Text(prefix.clone()),
            ],
        };
        let gt_dup_trunc = estimate_range_selectivity(
            &dup_trunc_cs,
            Some((&Value::Text(format!("{prefix}_050")), false)),
            None,
            100,
            Collation::Utf8mb4Bin,
        );
        assert!(
            gt_dup_trunc >= 0.49,
            "expected duplicate truncated lower-bound `>` >= 0.49, got {gt_dup_trunc}"
        );

        // SV_BIT with excess high bits for width < 64 must be rejected as corrupt.
        let mut buf = Vec::new();
        buf.push(SV_BIT);
        buf.push(4); // max value 15
        buf.extend_from_slice(&16u64.to_le_bytes());
        let mut pos = 0;
        assert!(decode_stats_value(&buf, &mut pos, 7).is_err());
    }
}
