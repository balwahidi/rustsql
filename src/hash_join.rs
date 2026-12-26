//! In-memory equi-join hash table and Top-K partial sort utilities.
//!
//! All domain classification and key canonicalization strictly mirror RustSQL's
//! SQL equality semantics (`compare_eval_values`), ensuring hash joins only
//! accelerate pairs of column types that share a lossless, error-free equality
//! domain.

use std::cmp::Ordering;
use std::collections::hash_map::Entry;
use std::hash::Hash;

use crate::collation::{Coercibility, Collation};
use crate::fast_hash::{FastMap, FastState};
use crate::types::{ColumnType, DecimalVal, MICROS_PER_DAY, Value, normalize_f64};

/// Lossless, error-free SQL equality domain shared by both sides of an equi-join key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashJoinDomain {
    /// All integer widths (signed/unsigned) / `Year` / `Bit` -> `i128`.
    Int,
    /// Integers / `Year` / `Bit` / `Decimal` -> reduced `(mantissa, scale)`.
    Decimal,
    /// `Float` / `Double` -> `normalize_f64(f).to_bits()` (`NaN` -> `None`).
    Float,
    /// `Char` / `Varchar` / `Text` under matching `Collation` -> `coll.sort_key(s)`.
    Text(Collation),
    /// `VarBinary` / `Binary` / `Blob` (or mixed text + binary) -> exact raw bytes.
    Bytes,
    /// `Date` / `DateTime` / `Timestamp` -> microseconds since `1970-01-01 00:00:00`.
    Temporal,
    /// `Time` -> signed microseconds duration.
    Time,
    /// A string next to a number -> the `DOUBLE` of both. Not lossless: a join compares the rows
    /// that share a key again.
    Numeric,
}

/// Returns the shared lossless [`HashJoinDomain`] for an equi-join predicate
/// `left = right` assuming `Collation::Utf8mb4Bin` for text columns.
pub const fn hash_join_domain(left: ColumnType, right: ColumnType) -> Option<HashJoinDomain> {
    hash_join_domain_with_collations(
        left,
        right,
        Collation::Utf8mb4Bin,
        Coercibility::Implicit,
        Collation::Utf8mb4Bin,
        Coercibility::Implicit,
    )
}

/// Returns the shared lossless [`HashJoinDomain`] for an equi-join predicate
/// `left = right` using each operand's column collation and coercibility.
///
/// Returns `None` when comparing text columns with differing collations or when an explicit
/// text collation mixes with a binary column so execution falls back to nested loop and surfaces
/// `1267 / HY000` (illegal mix of collations) where appropriate.
pub const fn hash_join_domain_with_collations(
    left: ColumnType,
    right: ColumnType,
    left_coll: Collation,
    left_coerc: Coercibility,
    right_coll: Collation,
    right_coerc: Coercibility,
) -> Option<HashJoinDomain> {
    use ColumnType::{
        BigInt, BigIntUnsigned, Binary, Bit, Blob, Char, Date, DateTime, Decimal, Double, Float,
        Int, IntUnsigned, MediumInt, MediumIntUnsigned, SmallInt, SmallIntUnsigned, Text, Time,
        Timestamp, TinyInt, TinyIntUnsigned, VarBinary, Varchar, Year,
    };

    match (left, right) {
        (
            TinyInt | TinyIntUnsigned | SmallInt | SmallIntUnsigned | MediumInt | MediumIntUnsigned
            | Int | IntUnsigned | BigInt | BigIntUnsigned | Year | Bit(_),
            TinyInt | TinyIntUnsigned | SmallInt | SmallIntUnsigned | MediumInt | MediumIntUnsigned
            | Int | IntUnsigned | BigInt | BigIntUnsigned | Year | Bit(_),
        ) => Some(HashJoinDomain::Int),
        (
            TinyInt
            | TinyIntUnsigned
            | SmallInt
            | SmallIntUnsigned
            | MediumInt
            | MediumIntUnsigned
            | Int
            | IntUnsigned
            | BigInt
            | BigIntUnsigned
            | Year
            | Bit(_)
            | Decimal { .. },
            Decimal { .. },
        )
        | (
            Decimal { .. },
            TinyInt | TinyIntUnsigned | SmallInt | SmallIntUnsigned | MediumInt | MediumIntUnsigned
            | Int | IntUnsigned | BigInt | BigIntUnsigned | Year | Bit(_),
        ) => Some(HashJoinDomain::Decimal),
        (Float | Double, Float | Double) => Some(HashJoinDomain::Float),
        (Char(_) | Varchar(_) | Text, Char(_) | Varchar(_) | Text) => {
            if left_coll.wire_id() == right_coll.wire_id() {
                Some(HashJoinDomain::Text(left_coll))
            } else {
                None
            }
        }
        (VarBinary(_) | Binary(_) | Blob, VarBinary(_) | Binary(_) | Blob) => {
            Some(HashJoinDomain::Bytes)
        }
        (Char(_) | Varchar(_) | Text, VarBinary(_) | Binary(_) | Blob) => {
            if matches!(left_coerc, Coercibility::Explicit) && !left_coll.is_binary() {
                None
            } else {
                Some(HashJoinDomain::Bytes)
            }
        }
        (VarBinary(_) | Binary(_) | Blob, Char(_) | Varchar(_) | Text) => {
            if matches!(right_coerc, Coercibility::Explicit) && !right_coll.is_binary() {
                None
            } else {
                Some(HashJoinDomain::Bytes)
            }
        }
        (Date | DateTime | Timestamp, Date | DateTime | Timestamp) => {
            Some(HashJoinDomain::Temporal)
        }
        (Time, Time) => Some(HashJoinDomain::Time),
        _ => None,
    }
}

/// Canonicalized value for one equi-join key column inside a [`HashJoinDomain`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HashJoinKeyPart {
    Int(i128),
    Decimal(DecimalVal),
    Float(u64),
    Text(Vec<u8>),
    Bytes(Vec<u8>),
    Temporal(i64),
    Time(i64),
}

/// Canonicalized equi-join key for single-column or composite hash joins.
///
/// Using a dedicated `Single` variant avoids allocating an outer `Vec` for
/// single-key joins.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HashJoinKey {
    Single(HashJoinKeyPart),
    Composite(Vec<HashJoinKeyPart>),
}

#[inline]
fn canonicalize_int(val: &Value) -> Option<i128> {
    val.as_i128()
}

#[inline]
fn canonicalize_decimal_value(val: &Value) -> Option<DecimalVal> {
    val.as_decimal().map(DecimalVal::normalized)
}

#[inline]
fn canonicalize_float(val: &Value) -> Option<u64> {
    match val {
        Value::Float(f) if !f.is_nan() => Some(normalize_f64(*f).to_bits()),
        Value::Float32(f) if !f.is_nan() => Some(normalize_f64(f64::from(*f)).to_bits()),
        _ => None,
    }
}

#[inline]
fn canonicalize_text_ref(val: &Value) -> Option<&str> {
    match val {
        Value::Text(s) => Some(s.as_str()),
        _ => None,
    }
}

#[inline]
fn canonicalize_bytes_ref(val: &Value) -> Option<&[u8]> {
    match val {
        Value::Bytes(b) => Some(b.as_ref()),
        Value::Text(s) => Some(s.as_bytes()),
        _ => None,
    }
}

#[inline]
fn canonicalize_temporal(val: &Value) -> Option<i64> {
    match val {
        Value::Date(days) => i64::from(*days).checked_mul(MICROS_PER_DAY),
        Value::DateTime(us) => Some(*us),
        _ => None,
    }
}

#[inline]
fn canonicalize_time(val: &Value) -> Option<i64> {
    match val {
        Value::Time(us) => Some(*us),
        _ => None,
    }
}

/// Canonicalizes a single runtime [`Value`] within `domain`.
///
/// Returns `None` for `Value::Null`, `NaN` floats (neither matches under SQL
/// `=`), out-of-range dates, or values incompatible with `domain`.
pub fn canonicalize_hash_key_part(domain: HashJoinDomain, val: &Value) -> Option<HashJoinKeyPart> {
    match domain {
        HashJoinDomain::Int => canonicalize_int(val).map(HashJoinKeyPart::Int),
        HashJoinDomain::Decimal => canonicalize_decimal_value(val).map(HashJoinKeyPart::Decimal),
        HashJoinDomain::Float => canonicalize_float(val).map(HashJoinKeyPart::Float),
        HashJoinDomain::Text(coll) => {
            canonicalize_text_ref(val).map(|s| HashJoinKeyPart::Text(coll.sort_key(s).into_owned()))
        }
        HashJoinDomain::Bytes => {
            canonicalize_bytes_ref(val).map(|b| HashJoinKeyPart::Bytes(b.to_vec()))
        }
        HashJoinDomain::Temporal => canonicalize_temporal(val).map(HashJoinKeyPart::Temporal),
        HashJoinDomain::Time => canonicalize_time(val).map(HashJoinKeyPart::Time),
        HashJoinDomain::Numeric => canonicalize_numeric(val).map(HashJoinKeyPart::Float),
    }
}

/// The bits of the `DOUBLE` that a number, or the start of a string, stands for.
fn canonicalize_numeric(val: &Value) -> Option<u64> {
    let number = match val {
        Value::Text(s) => crate::exec::string_as_double(s),
        Value::Float(f) => *f,
        Value::Float32(f) => f64::from(*f),
        Value::Decimal(d) => d.to_f64(),
        other => other.as_i128()? as f64,
    };
    (!number.is_nan()).then(|| normalize_f64(number).to_bits())
}

/// The domain of a string column joined with a number column.
pub fn numeric_join_domain(left: ColumnType, right: ColumnType) -> Option<HashJoinDomain> {
    let text = |t: ColumnType| t.is_text_like() && !matches!(t, ColumnType::Enum | ColumnType::Set);
    let number = |t: ColumnType| {
        t.is_integer()
            || matches!(
                t,
                ColumnType::Float | ColumnType::Double | ColumnType::Decimal { .. }
            )
    };
    (text(left) && number(right) || number(left) && text(right)).then_some(HashJoinDomain::Numeric)
}

/// Builds a canonical [`HashJoinKey`] by projecting `cols` out of `row`.
///
/// Returns `None` if `cols` and `domains` have mismatched or zero length, any
/// column index is out of bounds, or any key part evaluates to `None`.
pub fn canonicalize_hash_key_from_slice(
    row: &[Value],
    cols: &[usize],
    domains: &[HashJoinDomain],
) -> Option<HashJoinKey> {
    if cols.len() != domains.len() || domains.is_empty() {
        return None;
    }
    if domains.len() == 1 {
        let val = row.get(cols[0])?;
        return canonicalize_hash_key_part(domains[0], val).map(HashJoinKey::Single);
    }
    let mut parts = Vec::with_capacity(domains.len());
    for (&col, &domain) in cols.iter().zip(domains) {
        let val = row.get(col)?;
        parts.push(canonicalize_hash_key_part(domain, val)?);
    }
    Some(HashJoinKey::Composite(parts))
}

/// Builds a canonical [`HashJoinKey`] from pre-extracted key `vals`.
///
/// Returns `None` if `vals` and `domains` have mismatched or zero length or if
/// any key part evaluates to `None`.
pub fn canonicalize_hash_key_from_values(
    vals: &[Value],
    domains: &[HashJoinDomain],
) -> Option<HashJoinKey> {
    if vals.len() != domains.len() || domains.is_empty() {
        return None;
    }
    if domains.len() == 1 {
        return canonicalize_hash_key_part(domains[0], &vals[0]).map(HashJoinKey::Single);
    }
    let mut parts = Vec::with_capacity(domains.len());
    for (val, &domain) in vals.iter().zip(domains) {
        parts.push(canonicalize_hash_key_part(domain, val)?);
    }
    Some(HashJoinKey::Composite(parts))
}

/// Compact row-index bucket that avoids heap allocation for unique keys.
#[derive(Debug, Clone)]
enum RowIndexBucket {
    Single(usize),
    Multi(Vec<usize>),
}

impl RowIndexBucket {
    #[inline]
    fn push(&mut self, row_idx: usize) {
        match self {
            Self::Single(first) => {
                let prev = *first;
                *self = Self::Multi(vec![prev, row_idx]);
            }
            Self::Multi(indices) => indices.push(row_idx),
        }
    }

    #[inline]
    fn as_slice(&self) -> &[usize] {
        match self {
            Self::Single(idx) => std::slice::from_ref(idx),
            Self::Multi(indices) => indices.as_slice(),
        }
    }
}

#[derive(Debug, Clone)]
enum InnerMap {
    Int(FastMap<i128, RowIndexBucket>),
    Int2(FastMap<(i128, i128), RowIndexBucket>),
    Decimal(FastMap<DecimalVal, RowIndexBucket>),
    Float(FastMap<u64, RowIndexBucket>),
    Text(FastMap<Vec<u8>, RowIndexBucket>),
    Bytes(FastMap<Vec<u8>, RowIndexBucket>),
    Temporal(FastMap<i64, RowIndexBucket>),
    Time(FastMap<i64, RowIndexBucket>),
    Generic(FastMap<HashJoinKey, RowIndexBucket>),
}

#[inline]
fn insert_bucket<K: Eq + Hash>(map: &mut FastMap<K, RowIndexBucket>, key: K, row_idx: usize) {
    match map.entry(key) {
        Entry::Occupied(mut entry) => entry.get_mut().push(row_idx),
        Entry::Vacant(entry) => {
            entry.insert(RowIndexBucket::Single(row_idx));
        }
    }
}

fn insert_single_value(
    inner: &mut InnerMap,
    domain: HashJoinDomain,
    val: &Value,
    row_idx: usize,
) -> bool {
    match (inner, domain) {
        (InnerMap::Int(map), HashJoinDomain::Int) => {
            let Some(key) = val.as_i128() else {
                return false;
            };
            insert_bucket(map, key, row_idx);
            true
        }
        (InnerMap::Decimal(map), HashJoinDomain::Decimal) => {
            let Some(key) = canonicalize_decimal_value(val) else {
                return false;
            };
            insert_bucket(map, key, row_idx);
            true
        }
        (InnerMap::Float(map), HashJoinDomain::Float) => {
            let Some(key) = canonicalize_float(val) else {
                return false;
            };
            insert_bucket(map, key, row_idx);
            true
        }
        (InnerMap::Text(map), HashJoinDomain::Text(coll)) => {
            let Some(s) = canonicalize_text_ref(val) else {
                return false;
            };
            let sk = coll.sort_key(s);
            if let Some(bucket) = map.get_mut(sk.as_ref()) {
                bucket.push(row_idx);
            } else {
                map.insert(sk.into_owned(), RowIndexBucket::Single(row_idx));
            }
            true
        }
        (InnerMap::Bytes(map), HashJoinDomain::Bytes) => {
            let Some(bytes) = canonicalize_bytes_ref(val) else {
                return false;
            };
            if let Some(bucket) = map.get_mut(bytes) {
                bucket.push(row_idx);
            } else {
                map.insert(bytes.to_vec(), RowIndexBucket::Single(row_idx));
            }
            true
        }
        (InnerMap::Temporal(map), HashJoinDomain::Temporal) => {
            let Some(key) = canonicalize_temporal(val) else {
                return false;
            };
            insert_bucket(map, key, row_idx);
            true
        }
        (InnerMap::Time(map), HashJoinDomain::Time) => {
            let Some(key) = canonicalize_time(val) else {
                return false;
            };
            insert_bucket(map, key, row_idx);
            true
        }
        (InnerMap::Generic(map), domain) => {
            let Some(part) = canonicalize_hash_key_part(domain, val) else {
                return false;
            };
            insert_bucket(map, HashJoinKey::Single(part), row_idx);
            true
        }
        _ => false,
    }
}

fn probe_single_value<'a>(inner: &'a InnerMap, domain: HashJoinDomain, val: &Value) -> &'a [usize] {
    match (inner, domain) {
        (InnerMap::Int(map), HashJoinDomain::Int) => val
            .as_i128()
            .and_then(|key| map.get(&key))
            .map_or(&[], RowIndexBucket::as_slice),
        (InnerMap::Decimal(map), HashJoinDomain::Decimal) => canonicalize_decimal_value(val)
            .and_then(|key| map.get(&key))
            .map_or(&[], RowIndexBucket::as_slice),
        (InnerMap::Float(map), HashJoinDomain::Float) => canonicalize_float(val)
            .and_then(|key| map.get(&key))
            .map_or(&[], RowIndexBucket::as_slice),
        (InnerMap::Text(map), HashJoinDomain::Text(coll)) => canonicalize_text_ref(val)
            .and_then(|s| {
                let sk = coll.sort_key(s);
                map.get(sk.as_ref())
            })
            .map_or(&[], RowIndexBucket::as_slice),
        (InnerMap::Bytes(map), HashJoinDomain::Bytes) => canonicalize_bytes_ref(val)
            .and_then(|bytes| map.get(bytes))
            .map_or(&[], RowIndexBucket::as_slice),
        (InnerMap::Temporal(map), HashJoinDomain::Temporal) => canonicalize_temporal(val)
            .and_then(|key| map.get(&key))
            .map_or(&[], RowIndexBucket::as_slice),
        (InnerMap::Time(map), HashJoinDomain::Time) => canonicalize_time(val)
            .and_then(|key| map.get(&key))
            .map_or(&[], RowIndexBucket::as_slice),
        (InnerMap::Generic(map), domain) => canonicalize_hash_key_part(domain, val)
            .and_then(|part| map.get(&HashJoinKey::Single(part)))
            .map_or(&[], RowIndexBucket::as_slice),
        _ => &[],
    }
}

/// Build-side hash table specialized for single-key zero-allocation probes and
/// composite equi-join keys.
#[derive(Debug, Clone)]
pub struct HashJoinTable {
    inner: InnerMap,
    build_rows: usize,
    indexed_rows: usize,
}

fn fast_map<K>(capacity: usize) -> FastMap<K, RowIndexBucket> {
    FastMap::with_capacity_and_hasher(capacity, FastState::default())
}

impl HashJoinTable {
    /// About what a table for `rows` rows takes beside them: its slots, which are made for that
    /// many keys, the lists of rows and the keys on the heap.
    pub(crate) fn estimated_bytes(domains: &[HashJoinDomain], rows: usize) -> usize {
        let bucket = size_of::<RowIndexBucket>();
        let (key, heap) = match domains {
            [HashJoinDomain::Int] => (size_of::<i128>(), 0),
            [HashJoinDomain::Int, HashJoinDomain::Int] => (size_of::<(i128, i128)>(), 0),
            [HashJoinDomain::Float | HashJoinDomain::Temporal | HashJoinDomain::Time] => {
                (size_of::<u64>(), 0)
            }
            [HashJoinDomain::Decimal] => (size_of::<DecimalVal>(), 0),
            _ => (size_of::<Vec<u8>>(), 32),
        };
        let slots = (rows.saturating_mul(8) / 7).next_power_of_two();
        let slot = (key + bucket).next_multiple_of(16) + 1;
        slots
            .saturating_mul(slot)
            .saturating_add(rows.saturating_mul(heap + 8))
    }

    /// Creates an empty [`HashJoinTable`] pre-sized for `capacity` distinct keys
    /// and specialized for `domains`.
    pub fn with_domains(domains: &[HashJoinDomain], capacity: usize) -> Self {
        let inner = match domains {
            [HashJoinDomain::Int] => InnerMap::Int(fast_map(capacity)),
            [HashJoinDomain::Int, HashJoinDomain::Int] => InnerMap::Int2(fast_map(capacity)),
            [HashJoinDomain::Decimal] => InnerMap::Decimal(fast_map(capacity)),
            [HashJoinDomain::Float] => InnerMap::Float(fast_map(capacity)),
            [HashJoinDomain::Text(_)] => InnerMap::Text(fast_map(capacity)),
            [HashJoinDomain::Bytes] => InnerMap::Bytes(fast_map(capacity)),
            [HashJoinDomain::Temporal] => InnerMap::Temporal(fast_map(capacity)),
            [HashJoinDomain::Time] => InnerMap::Time(fast_map(capacity)),
            [] => InnerMap::Generic(FastMap::default()),
            _ => InnerMap::Generic(fast_map(capacity)),
        };
        Self {
            inner,
            build_rows: 0,
            indexed_rows: 0,
        }
    }

    /// Indexes `row_idx` using the key columns `cols` projected from `row`.
    ///
    /// Returns `true` if `row_idx` was indexed, or `false` if any key part was
    /// `NULL`, `NaN`, out of bounds, or incompatible with `domains`.
    pub fn insert_from_slice(
        &mut self,
        row: &[Value],
        cols: &[usize],
        domains: &[HashJoinDomain],
        row_idx: usize,
    ) -> bool {
        self.build_rows += 1;
        if cols.len() != domains.len() || domains.is_empty() {
            return false;
        }
        let inserted = if domains.len() == 1 {
            row.get(cols[0])
                .is_some_and(|val| insert_single_value(&mut self.inner, domains[0], val, row_idx))
        } else {
            match &mut self.inner {
                InnerMap::Int2(map) => {
                    if !matches!(domains, [HashJoinDomain::Int, HashJoinDomain::Int]) {
                        return false;
                    }
                    let Some(k0) = row.get(cols[0]).and_then(Value::as_i128) else {
                        return false;
                    };
                    let Some(k1) = row.get(cols[1]).and_then(Value::as_i128) else {
                        return false;
                    };
                    insert_bucket(map, (k0, k1), row_idx);
                    true
                }
                InnerMap::Generic(map) => {
                    let Some(key) = canonicalize_hash_key_from_slice(row, cols, domains) else {
                        return false;
                    };
                    insert_bucket(map, key, row_idx);
                    true
                }
                _ => false,
            }
        };
        if inserted {
            self.indexed_rows += 1;
        }
        inserted
    }

    /// Indexes `row_idx` using pre-extracted key `vals`.
    ///
    /// Returns `true` if `row_idx` was indexed, or `false` if any key part was
    /// `NULL`, `NaN`, or incompatible with `domains`.
    pub fn insert_from_values(
        &mut self,
        vals: &[Value],
        domains: &[HashJoinDomain],
        row_idx: usize,
    ) -> bool {
        self.build_rows += 1;
        if vals.len() != domains.len() || domains.is_empty() {
            return false;
        }
        let inserted = if domains.len() == 1 {
            insert_single_value(&mut self.inner, domains[0], &vals[0], row_idx)
        } else {
            match &mut self.inner {
                InnerMap::Int2(map) => {
                    if !matches!(domains, [HashJoinDomain::Int, HashJoinDomain::Int]) {
                        return false;
                    }
                    let Some(k0) = vals[0].as_i128() else {
                        return false;
                    };
                    let Some(k1) = vals[1].as_i128() else {
                        return false;
                    };
                    insert_bucket(map, (k0, k1), row_idx);
                    true
                }
                InnerMap::Generic(map) => {
                    let Some(key) = canonicalize_hash_key_from_values(vals, domains) else {
                        return false;
                    };
                    insert_bucket(map, key, row_idx);
                    true
                }
                _ => false,
            }
        };
        if inserted {
            self.indexed_rows += 1;
        }
        inserted
    }

    /// Probes the hash table using `cols` projected from `row`, returning all
    /// matching build-side row indices in build insertion order.
    pub fn probe_from_slice(
        &self,
        row: &[Value],
        cols: &[usize],
        domains: &[HashJoinDomain],
    ) -> &[usize] {
        if cols.len() != domains.len() || domains.is_empty() {
            return &[];
        }
        if domains.len() == 1 {
            let Some(val) = row.get(cols[0]) else {
                return &[];
            };
            return probe_single_value(&self.inner, domains[0], val);
        }
        match &self.inner {
            InnerMap::Int2(map) => {
                if !matches!(domains, [HashJoinDomain::Int, HashJoinDomain::Int]) {
                    return &[];
                }
                let Some(k0) = row.get(cols[0]).and_then(Value::as_i128) else {
                    return &[];
                };
                let Some(k1) = row.get(cols[1]).and_then(Value::as_i128) else {
                    return &[];
                };
                map.get(&(k0, k1)).map_or(&[], RowIndexBucket::as_slice)
            }
            InnerMap::Generic(map) => {
                let Some(key) = canonicalize_hash_key_from_slice(row, cols, domains) else {
                    return &[];
                };
                map.get(&key).map_or(&[], RowIndexBucket::as_slice)
            }
            _ => &[],
        }
    }

    /// Probes the hash table using pre-extracted key `vals`, returning all
    /// matching build-side row indices in build insertion order.
    pub fn probe_from_values(&self, vals: &[Value], domains: &[HashJoinDomain]) -> &[usize] {
        if vals.len() != domains.len() || domains.is_empty() {
            return &[];
        }
        if domains.len() == 1 {
            return probe_single_value(&self.inner, domains[0], &vals[0]);
        }
        match &self.inner {
            InnerMap::Int2(map) => {
                if !matches!(domains, [HashJoinDomain::Int, HashJoinDomain::Int]) {
                    return &[];
                }
                let Some(k0) = vals[0].as_i128() else {
                    return &[];
                };
                let Some(k1) = vals[1].as_i128() else {
                    return &[];
                };
                map.get(&(k0, k1)).map_or(&[], RowIndexBucket::as_slice)
            }
            InnerMap::Generic(map) => {
                let Some(key) = canonicalize_hash_key_from_values(vals, domains) else {
                    return &[];
                };
                map.get(&key).map_or(&[], RowIndexBucket::as_slice)
            }
            _ => &[],
        }
    }

    /// Returns `true` if at least one build-side row matches `cols` in `row`.
    #[inline]
    pub fn contains_from_slice(
        &self,
        row: &[Value],
        cols: &[usize],
        domains: &[HashJoinDomain],
    ) -> bool {
        !self.probe_from_slice(row, cols, domains).is_empty()
    }

    /// Returns `true` if at least one build-side row matches `vals`.
    #[inline]
    pub fn contains_from_values(&self, vals: &[Value], domains: &[HashJoinDomain]) -> bool {
        !self.probe_from_values(vals, domains).is_empty()
    }

    /// Total number of build rows attempted via `insert_*` (including skipped `NULL` keys).
    #[inline]
    pub fn build_rows(&self) -> usize {
        self.build_rows
    }

    /// Number of build rows actually indexed (non-null, valid keys).
    #[inline]
    pub fn indexed_rows(&self) -> usize {
        self.indexed_rows
    }

    /// Number of distinct keys currently stored in the hash table.
    #[inline]
    pub fn distinct_keys(&self) -> usize {
        match &self.inner {
            InnerMap::Int(map) => map.len(),
            InnerMap::Int2(map) => map.len(),
            InnerMap::Decimal(map) => map.len(),
            InnerMap::Float(map) => map.len(),
            InnerMap::Text(map) => map.len(),
            InnerMap::Bytes(map) => map.len(),
            InnerMap::Temporal(map) => map.len(),
            InnerMap::Time(map) => map.len(),
            InnerMap::Generic(map) => map.len(),
        }
    }

    /// Returns `true` if no rows have been indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.indexed_rows == 0
    }
}

/// Returns `true` when partial selection (`O(N + K log K)`) should be preferred
/// over a full sort (`O(N log N)`) for keeping `keep_k` rows out of `total_rows`.
#[inline]
pub const fn should_use_top_k(total_rows: usize, keep_k: usize) -> bool {
    keep_k > 0 && keep_k.saturating_mul(2) < total_rows
}

/// Retains and sorts the smallest `k` elements of `items` according to `cmp`
/// in place.
///
/// Uses `select_nth_unstable_by` + `truncate(k)` + `sort_by` when
/// [`should_use_top_k`] holds (`O(N + K log K)`), and falls back to full
/// `sort_by` + `truncate(k)` otherwise.
pub fn top_k_sort_in_place<T, F>(items: &mut Vec<T>, k: usize, mut cmp: F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    if k == 0 {
        items.clear();
        return;
    }
    if items.len() <= 1 {
        return;
    }
    if k >= items.len() {
        items.sort_by(cmp);
        return;
    }
    if should_use_top_k(items.len(), k) {
        items.select_nth_unstable_by(k - 1, &mut cmp);
        items.truncate(k);
        items.sort_by(cmp);
    } else {
        items.sort_by(cmp);
        items.truncate(k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{parse_date_str, parse_datetime_str};

    #[test]
    fn hash_join_domain_classification_and_symmetry() {
        let all_types = [
            ColumnType::TinyInt,
            ColumnType::Int,
            ColumnType::BigInt,
            ColumnType::Double,
            ColumnType::Decimal {
                precision: 10,
                scale: 2,
            },
            ColumnType::Date,
            ColumnType::DateTime,
            ColumnType::Timestamp,
            ColumnType::Varchar(64),
            ColumnType::Text,
            ColumnType::Json,
            ColumnType::Blob,
            ColumnType::VarBinary(64),
            ColumnType::Binary(16),
        ];

        for a in all_types {
            for b in all_types {
                assert_eq!(
                    hash_join_domain(a, b),
                    hash_join_domain(b, a),
                    "domain classification must be symmetric for {a:?} vs {b:?}"
                );
            }
        }

        // Integer family
        for a in [ColumnType::TinyInt, ColumnType::Int, ColumnType::BigInt] {
            for b in [ColumnType::TinyInt, ColumnType::Int, ColumnType::BigInt] {
                assert_eq!(hash_join_domain(a, b), Some(HashJoinDomain::Int));
            }
        }

        // Decimal family (Decimal with Decimal or any integer)
        let dec = ColumnType::Decimal {
            precision: 12,
            scale: 4,
        };
        assert_eq!(hash_join_domain(dec, dec), Some(HashJoinDomain::Decimal));
        for int_ty in [ColumnType::TinyInt, ColumnType::Int, ColumnType::BigInt] {
            assert_eq!(hash_join_domain(int_ty, dec), Some(HashJoinDomain::Decimal));
            assert_eq!(hash_join_domain(dec, int_ty), Some(HashJoinDomain::Decimal));
        }

        // Double only matches Double (no precision-lossy Int/Decimal mix)
        assert_eq!(
            hash_join_domain(ColumnType::Double, ColumnType::Double),
            Some(HashJoinDomain::Float)
        );
        for other in [
            ColumnType::TinyInt,
            ColumnType::Int,
            ColumnType::BigInt,
            dec,
            ColumnType::Text,
            ColumnType::Blob,
            ColumnType::Date,
        ] {
            assert_eq!(hash_join_domain(ColumnType::Double, other), None);
        }

        // Text family
        for a in [ColumnType::Varchar(32), ColumnType::Text] {
            for b in [ColumnType::Varchar(128), ColumnType::Text] {
                assert_eq!(
                    hash_join_domain(a, b),
                    Some(HashJoinDomain::Text(Collation::Utf8mb4Bin))
                );
            }
        }

        // Bytes family and Text+Bytes mix
        let bytes_family = [
            ColumnType::VarBinary(32),
            ColumnType::Binary(8),
            ColumnType::Blob,
        ];
        for a in bytes_family {
            for b in bytes_family {
                assert_eq!(hash_join_domain(a, b), Some(HashJoinDomain::Bytes));
            }
            for txt in [ColumnType::Varchar(32), ColumnType::Text] {
                assert_eq!(hash_join_domain(a, txt), Some(HashJoinDomain::Bytes));
                assert_eq!(hash_join_domain(txt, a), Some(HashJoinDomain::Bytes));
            }
        }

        // Temporal family
        for a in [
            ColumnType::Date,
            ColumnType::DateTime,
            ColumnType::Timestamp,
        ] {
            for b in [
                ColumnType::Date,
                ColumnType::DateTime,
                ColumnType::Timestamp,
            ] {
                assert_eq!(hash_join_domain(a, b), Some(HashJoinDomain::Temporal));
            }
        }

        // Incompatible pairs must return None
        for other in all_types {
            assert_eq!(hash_join_domain(ColumnType::Json, other), None);
        }
        for txt in [ColumnType::Varchar(16), ColumnType::Text] {
            for non_str in [
                ColumnType::TinyInt,
                ColumnType::Int,
                ColumnType::BigInt,
                ColumnType::Double,
                dec,
                ColumnType::Date,
                ColumnType::DateTime,
                ColumnType::Timestamp,
            ] {
                assert_eq!(hash_join_domain(txt, non_str), None);
            }
        }
        for bin in bytes_family {
            for non_bin in [
                ColumnType::TinyInt,
                ColumnType::Int,
                ColumnType::BigInt,
                ColumnType::Double,
                dec,
                ColumnType::Date,
                ColumnType::DateTime,
                ColumnType::Timestamp,
            ] {
                assert_eq!(hash_join_domain(bin, non_bin), None);
            }
        }
    }

    #[test]
    fn canonicalize_decimal_and_cross_numeric_equality() {
        assert_eq!(
            DecimalVal::parse_str("1.50").unwrap().normalized(),
            DecimalVal::new(15, 1)
        );
        assert_eq!(
            DecimalVal::parse_str("1.5").unwrap().normalized(),
            DecimalVal::new(15, 1)
        );
        assert_eq!(
            DecimalVal::parse_str("1.000").unwrap().normalized(),
            DecimalVal::new(1, 0)
        );
        assert_eq!(
            DecimalVal::parse_str("0.0000").unwrap().normalized(),
            DecimalVal::new(0, 0)
        );
        assert_eq!(
            DecimalVal::parse_str("-0.00").unwrap().normalized(),
            DecimalVal::new(0, 0)
        );
        assert_eq!(
            DecimalVal::parse_str("-2.500").unwrap().normalized(),
            DecimalVal::new(-25, 1)
        );
        // Trailing integer zeros must not be stripped when scale == 0.
        assert_eq!(
            DecimalVal::parse_str("1000.00").unwrap().normalized(),
            DecimalVal::new(1000, 0)
        );
        assert_eq!(
            DecimalVal::from_i128(1000).normalized(),
            DecimalVal::new(1000, 0)
        );

        assert_eq!(
            canonicalize_hash_key_part(
                HashJoinDomain::Decimal,
                &Value::Decimal(DecimalVal::parse_str("1.50").unwrap()),
            ),
            canonicalize_hash_key_part(
                HashJoinDomain::Decimal,
                &Value::Decimal(DecimalVal::parse_str("1.5").unwrap()),
            )
        );
        assert_eq!(
            canonicalize_hash_key_part(
                HashJoinDomain::Decimal,
                &Value::Decimal(DecimalVal::parse_str("1.00").unwrap()),
            ),
            canonicalize_hash_key_part(HashJoinDomain::Decimal, &Value::Int(1))
        );
        assert_ne!(
            canonicalize_hash_key_part(
                HashJoinDomain::Decimal,
                &Value::Decimal(DecimalVal::parse_str("1.50").unwrap()),
            ),
            canonicalize_hash_key_part(HashJoinDomain::Decimal, &Value::Int(1))
        );
        assert_eq!(
            canonicalize_hash_key_part(
                HashJoinDomain::Decimal,
                &Value::Decimal(DecimalVal::parse_str("0.00").unwrap()),
            ),
            canonicalize_hash_key_part(HashJoinDomain::Decimal, &Value::TinyInt(0))
        );
        assert_eq!(
            canonicalize_hash_key_part(HashJoinDomain::Decimal, &Value::Float(1.5)),
            None
        );
        assert_eq!(
            canonicalize_hash_key_part(HashJoinDomain::Decimal, &Value::Null),
            None
        );
    }

    #[test]
    fn float_normalization_negative_zero_and_nan() {
        let domains = [HashJoinDomain::Float];
        let mut table = HashJoinTable::with_domains(&domains, 8);

        assert!(table.insert_from_values(&[Value::Float(-0.0)], &domains, 0));
        assert!(!table.insert_from_values(&[Value::Float(f64::NAN)], &domains, 1));
        assert!(!table.insert_from_values(&[Value::Null], &domains, 2));
        assert!(table.insert_from_values(&[Value::Float(12.75)], &domains, 3));
        assert!(table.insert_from_values(&[Value::Float(0.0)], &domains, 4));
        assert!(table.insert_from_values(&[Value::Float(f64::INFINITY)], &domains, 5));
        assert!(!table.insert_from_values(&[Value::Int(0)], &domains, 6));

        assert_eq!(table.build_rows(), 7);
        assert_eq!(table.indexed_rows(), 4);
        assert_eq!(table.distinct_keys(), 3);

        // -0.0 and +0.0 hash identically and transition Single -> Multi.
        assert_eq!(
            table.probe_from_values(&[Value::Float(0.0)], &domains),
            &[0, 4]
        );
        assert_eq!(
            table.probe_from_values(&[Value::Float(-0.0)], &domains),
            &[0, 4]
        );
        assert_eq!(
            table.probe_from_values(&[Value::Float(12.75)], &domains),
            &[3]
        );
        assert_eq!(
            table.probe_from_values(&[Value::Float(f64::INFINITY)], &domains),
            &[5]
        );
        assert!(
            table
                .probe_from_values(&[Value::Float(f64::NEG_INFINITY)], &domains)
                .is_empty()
        );
        // NaN never matches NaN; NULL and non-float values never match.
        assert!(
            table
                .probe_from_values(&[Value::Float(f64::NAN)], &domains)
                .is_empty()
        );
        assert!(!table.contains_from_values(&[Value::Float(f64::NAN)], &domains));
        assert!(table.probe_from_values(&[Value::Null], &domains).is_empty());
        assert!(
            table
                .probe_from_values(&[Value::Int(0)], &domains)
                .is_empty()
        );
    }

    #[test]
    fn int_map_cross_widths_duplicates_and_null_rejection() {
        let domains = [HashJoinDomain::Int];
        let mut table = HashJoinTable::with_domains(&domains, 16);

        let r0 = [Value::Text("ignore".to_owned()), Value::TinyInt(7)];
        let r1 = [Value::Text("ignore".to_owned()), Value::Int(7)];
        let r2 = [Value::Text("ignore".to_owned()), Value::BigInt(7)];
        let r3 = [Value::Text("ignore".to_owned()), Value::Null];
        let r4 = [Value::Text("ignore".to_owned()), Value::BigInt(i64::MAX)];
        let r5 = [Value::Text("ignore".to_owned()), Value::BigInt(i64::MIN)];

        assert!(table.insert_from_slice(&r0, &[1], &domains, 10));
        assert!(table.insert_from_slice(&r1, &[1], &domains, 20));
        assert!(table.insert_from_slice(&r2, &[1], &domains, 30));
        assert!(!table.insert_from_slice(&r3, &[1], &domains, 40));
        assert!(table.insert_from_slice(&r4, &[1], &domains, 50));
        assert!(table.insert_from_slice(&r5, &[1], &domains, 60));
        // Out-of-bounds column index is safely rejected.
        assert!(!table.insert_from_slice(&r0, &[9], &domains, 70));

        assert_eq!(table.build_rows(), 7);
        assert_eq!(table.indexed_rows(), 5);
        assert_eq!(table.distinct_keys(), 3);
        assert!(!table.is_empty());

        assert_eq!(
            table.probe_from_slice(&[Value::BigInt(7)], &[0], &domains),
            &[10, 20, 30]
        );
        assert_eq!(
            table.probe_from_values(&[Value::TinyInt(7)], &domains),
            &[10, 20, 30]
        );
        assert_eq!(
            table.probe_from_values(&[Value::BigInt(i64::MAX)], &domains),
            &[50]
        );
        assert_eq!(
            table.probe_from_values(&[Value::BigInt(i64::MIN)], &domains),
            &[60]
        );
        assert!(table.probe_from_values(&[Value::Null], &domains).is_empty());
        assert!(
            table
                .probe_from_values(&[Value::Int(999)], &domains)
                .is_empty()
        );
        assert!(!table.contains_from_slice(&r3, &[1], &domains));
        assert!(table.contains_from_slice(&r1, &[1], &domains));
    }

    #[test]
    fn decimal_map_probe_and_duplicates() {
        let domains = [HashJoinDomain::Decimal];
        let mut table = HashJoinTable::with_domains(&domains, 8);

        assert!(table.insert_from_values(
            &[Value::Decimal(DecimalVal::parse_str("1.50").unwrap())],
            &domains,
            0,
        ));
        assert!(table.insert_from_values(
            &[Value::Decimal(DecimalVal::parse_str("1.500").unwrap())],
            &domains,
            1,
        ));
        assert!(table.insert_from_values(&[Value::Int(1)], &domains, 2));
        assert!(table.insert_from_values(
            &[Value::Decimal(DecimalVal::parse_str("0.00").unwrap())],
            &domains,
            3,
        ));

        assert_eq!(
            table.probe_from_values(
                &[Value::Decimal(DecimalVal::parse_str("1.5").unwrap())],
                &domains,
            ),
            &[0, 1]
        );
        assert_eq!(
            table.probe_from_values(
                &[Value::Decimal(DecimalVal::parse_str("1.0000").unwrap())],
                &domains,
            ),
            &[2]
        );
        assert_eq!(table.probe_from_values(&[Value::BigInt(0)], &domains), &[3]);
        assert!(
            table
                .probe_from_values(&[Value::Int(2)], &domains)
                .is_empty()
        );
    }

    #[test]
    fn text_and_bytes_maps_zero_alloc_probe_and_cross_domain() {
        // Pure Text domain
        let text_domains = [HashJoinDomain::Text(Collation::Utf8mb4Bin)];
        let mut text_table = HashJoinTable::with_domains(&text_domains, 8);
        assert!(text_table.insert_from_values(
            &[Value::Text("alpha".to_owned())],
            &text_domains,
            0
        ));
        assert!(text_table.insert_from_values(
            &[Value::Text("alpha".to_owned())],
            &text_domains,
            1
        ));
        assert!(text_table.insert_from_values(&[Value::Text(String::new())], &text_domains, 2));
        assert!(!text_table.insert_from_values(
            &[Value::Bytes(b"alpha".to_vec().into_boxed_slice())],
            &text_domains,
            3,
        ));
        assert!(!text_table.insert_from_values(
            &[Value::Json(Box::<str>::from("\"alpha\""))],
            &text_domains,
            4,
        ));

        assert_eq!(
            text_table.probe_from_values(&[Value::Text("alpha".to_owned())], &text_domains),
            &[0, 1]
        );
        assert!(
            text_table
                .probe_from_values(&[Value::Text("ALPHA".to_owned())], &text_domains)
                .is_empty()
        );
        assert!(
            text_table
                .probe_from_values(&[Value::Text("alpha ".to_owned())], &text_domains)
                .is_empty()
        );
        assert_eq!(
            text_table.probe_from_values(&[Value::Text(String::new())], &text_domains),
            &[2]
        );
        assert!(
            text_table
                .probe_from_values(
                    &[Value::Bytes(b"alpha".to_vec().into_boxed_slice())],
                    &text_domains,
                )
                .is_empty()
        );

        // Bytes domain (supports Bytes + Text matching byte-for-byte)
        let bytes_domains = [HashJoinDomain::Bytes];
        let mut bytes_table = HashJoinTable::with_domains(&bytes_domains, 8);
        assert!(bytes_table.insert_from_values(
            &[Value::Bytes(b"hello".to_vec().into_boxed_slice())],
            &bytes_domains,
            10,
        ));
        assert!(bytes_table.insert_from_values(
            &[Value::Text("hello".to_owned())],
            &bytes_domains,
            11,
        ));
        assert!(bytes_table.insert_from_values(
            &[Value::Bytes(b"\x00\xFF\x80".to_vec().into_boxed_slice())],
            &bytes_domains,
            12,
        ));
        assert!(!bytes_table.insert_from_values(&[Value::Null], &bytes_domains, 13));

        assert_eq!(
            bytes_table.probe_from_values(&[Value::Text("hello".to_owned())], &bytes_domains),
            &[10, 11]
        );
        assert_eq!(
            bytes_table.probe_from_values(
                &[Value::Bytes(b"hello".to_vec().into_boxed_slice())],
                &bytes_domains,
            ),
            &[10, 11]
        );
        assert_eq!(
            bytes_table.probe_from_values(
                &[Value::Bytes(b"\x00\xFF\x80".to_vec().into_boxed_slice())],
                &bytes_domains,
            ),
            &[12]
        );
    }

    #[test]
    fn temporal_map_date_equals_midnight_datetime() {
        let domains = [HashJoinDomain::Temporal];
        let mut table = HashJoinTable::with_domains(&domains, 8);

        let d_2026 = parse_date_str("2026-12-17").unwrap();
        let dt_midnight = parse_datetime_str("2026-12-17 00:00:00").unwrap();
        let dt_plus_1us = parse_datetime_str("2026-12-17 00:00:00.000001").unwrap();
        let d_pre_epoch = parse_date_str("1969-12-31").unwrap();
        let dt_pre_epoch = parse_datetime_str("1969-12-31 00:00:00").unwrap();

        assert!(table.insert_from_values(&[Value::Date(d_2026)], &domains, 0));
        assert!(table.insert_from_values(&[Value::DateTime(dt_midnight)], &domains, 1));
        assert!(table.insert_from_values(&[Value::DateTime(dt_plus_1us)], &domains, 2));
        assert!(table.insert_from_values(&[Value::Date(d_pre_epoch)], &domains, 3));
        assert!(!table.insert_from_values(&[Value::Date(i32::MAX)], &domains, 4));
        assert!(!table.insert_from_values(&[Value::Null], &domains, 5));

        assert_eq!(
            table.probe_from_values(&[Value::DateTime(dt_midnight)], &domains),
            &[0, 1]
        );
        assert_eq!(
            table.probe_from_values(&[Value::Date(d_2026)], &domains),
            &[0, 1]
        );
        assert_eq!(
            table.probe_from_values(&[Value::DateTime(dt_plus_1us)], &domains),
            &[2]
        );
        assert_eq!(
            table.probe_from_values(&[Value::DateTime(dt_pre_epoch)], &domains),
            &[3]
        );
    }

    #[test]
    fn composite_and_generic_map_paths() {
        let domains = [
            HashJoinDomain::Int,
            HashJoinDomain::Decimal,
            HashJoinDomain::Bytes,
        ];
        let mut table = HashJoinTable::with_domains(&domains, 8);

        let b0 = [
            Value::Text("pad".to_owned()),
            Value::Int(42),
            Value::Decimal(DecimalVal::parse_str("2.50").unwrap()),
            Value::Bytes(b"abc".to_vec().into_boxed_slice()),
        ];
        let b1 = [
            Value::Text("pad".to_owned()),
            Value::BigInt(42),
            Value::Decimal(DecimalVal::parse_str("2.5").unwrap()),
            Value::Text("abc".to_owned()),
        ];
        let b_null = [
            Value::Text("pad".to_owned()),
            Value::Int(42),
            Value::Null,
            Value::Text("abc".to_owned()),
        ];

        assert!(table.insert_from_slice(&b0, &[1, 2, 3], &domains, 100));
        assert!(table.insert_from_slice(&b1, &[1, 2, 3], &domains, 101));
        assert!(!table.insert_from_slice(&b_null, &[1, 2, 3], &domains, 102));

        assert_eq!(table.build_rows(), 3);
        assert_eq!(table.indexed_rows(), 2);
        assert_eq!(table.distinct_keys(), 1);

        let probe_hit = [
            Value::TinyInt(42),
            Value::Decimal(DecimalVal::parse_str("2.500").unwrap()),
            Value::Text("abc".to_owned()),
        ];
        let probe_miss = [
            Value::TinyInt(42),
            Value::Decimal(DecimalVal::parse_str("2.500").unwrap()),
            Value::Text("abd".to_owned()),
        ];
        let probe_null = [
            Value::Null,
            Value::Decimal(DecimalVal::parse_str("2.5").unwrap()),
            Value::Text("abc".to_owned()),
        ];

        assert_eq!(table.probe_from_values(&probe_hit, &domains), &[100, 101]);
        assert!(table.contains_from_values(&probe_hit, &domains));
        assert!(table.probe_from_values(&probe_miss, &domains).is_empty());
        assert!(table.probe_from_values(&probe_null, &domains).is_empty());

        // Verify key helper Single vs Composite variants and boundary checks directly.
        assert_eq!(
            canonicalize_hash_key_from_slice(&b0, &[1], &[HashJoinDomain::Int]),
            Some(HashJoinKey::Single(HashJoinKeyPart::Int(42)))
        );
        assert_eq!(
            canonicalize_hash_key_from_values(&[Value::BigInt(42)], &[HashJoinDomain::Int]),
            Some(HashJoinKey::Single(HashJoinKeyPart::Int(42)))
        );
        assert_eq!(
            canonicalize_hash_key_from_slice(&b0, &[1, 2, 3], &domains),
            canonicalize_hash_key_from_values(&probe_hit, &domains)
        );
        assert_eq!(
            canonicalize_hash_key_from_slice(&b0, &[99], &[HashJoinDomain::Int]),
            None
        );
        assert_eq!(canonicalize_hash_key_from_slice(&b0, &[1], &domains), None);
        assert_eq!(canonicalize_hash_key_from_values(&[], &[]), None);

        // Also exercise single-key Generic fallback path directly.
        let mut generic_single = HashJoinTable {
            inner: InnerMap::Generic(FastMap::default()),
            build_rows: 0,
            indexed_rows: 0,
        };
        let single_dom = [HashJoinDomain::Int];
        assert!(generic_single.insert_from_values(&[Value::Int(9)], &single_dom, 1));
        assert!(generic_single.insert_from_values(&[Value::BigInt(9)], &single_dom, 2));
        assert_eq!(
            generic_single.probe_from_values(&[Value::TinyInt(9)], &single_dom),
            &[1, 2]
        );
        assert_eq!(generic_single.distinct_keys(), 1);

        // Empty domains gracefully refuse insert/probe without panicking.
        let mut empty_dom = HashJoinTable::with_domains(&[], 4);
        assert!(!empty_dom.insert_from_values(&[], &[], 0));
        assert!(empty_dom.probe_from_values(&[], &[]).is_empty());
        assert!(empty_dom.is_empty());
    }

    #[test]
    fn int2_composite_map_cross_widths_duplicates_and_nulls() {
        let domains = [HashJoinDomain::Int, HashJoinDomain::Int];
        let mut table = HashJoinTable::with_domains(&domains, 8);
        assert!(matches!(table.inner, InnerMap::Int2(_)));
        assert!(table.is_empty());

        let r0 = [
            Value::Text("pad".to_owned()),
            Value::TinyInt(5),
            Value::Text("mid".to_owned()),
            Value::Int(100),
        ];
        let r1 = [
            Value::Text("pad".to_owned()),
            Value::Int(5),
            Value::Text("mid".to_owned()),
            Value::BigInt(100),
        ];
        let r_null_first = [
            Value::Text("pad".to_owned()),
            Value::Null,
            Value::Text("mid".to_owned()),
            Value::Int(100),
        ];
        let r_null_second = [
            Value::Text("pad".to_owned()),
            Value::Int(5),
            Value::Text("mid".to_owned()),
            Value::Null,
        ];
        let r_swapped = [
            Value::Text("pad".to_owned()),
            Value::Int(100),
            Value::Text("mid".to_owned()),
            Value::Int(5),
        ];

        assert!(table.insert_from_slice(&r0, &[1, 3], &domains, 0));
        assert!(table.insert_from_slice(&r1, &[1, 3], &domains, 1));
        assert!(table.insert_from_values(&[Value::BigInt(5), Value::TinyInt(100)], &domains, 2));
        assert!(table.insert_from_values(
            &[Value::BigInt(i64::MIN), Value::BigInt(i64::MAX)],
            &domains,
            3,
        ));
        assert!(table.insert_from_slice(&r_swapped, &[1, 3], &domains, 4));
        assert!(!table.insert_from_slice(&r_null_first, &[1, 3], &domains, 5));
        assert!(!table.insert_from_slice(&r_null_second, &[1, 3], &domains, 6));
        assert!(!table.insert_from_values(&[Value::Null, Value::Null], &domains, 7));
        assert!(!table.insert_from_values(
            &[Value::Int(5), Value::Text("100".to_owned())],
            &domains,
            8,
        ));
        assert!(!table.insert_from_slice(&r0, &[1, 9], &domains, 9));

        assert_eq!(table.build_rows(), 10);
        assert_eq!(table.indexed_rows(), 5);
        assert_eq!(table.distinct_keys(), 3);
        assert!(!table.is_empty());

        // Cross-width probe_from_values and contains_from_values
        assert_eq!(
            table.probe_from_values(&[Value::BigInt(5), Value::TinyInt(100)], &domains),
            &[0, 1, 2]
        );
        assert!(table.contains_from_values(&[Value::Int(5), Value::Int(100)], &domains));
        assert_eq!(
            table.probe_from_values(
                &[Value::BigInt(i64::MIN), Value::BigInt(i64::MAX)],
                &domains
            ),
            &[3]
        );
        assert_eq!(
            table.probe_from_values(&[Value::Int(100), Value::Int(5)], &domains),
            &[4]
        );

        // Slice-based probe and contains
        assert_eq!(table.probe_from_slice(&r1, &[1, 3], &domains), &[0, 1, 2]);
        assert!(table.contains_from_slice(&r0, &[1, 3], &domains));
        assert!(table.contains_from_slice(&r_swapped, &[1, 3], &domains));

        // Misses, NULLs in either/both positions, and out-of-bounds columns
        assert!(
            table
                .probe_from_values(&[Value::Int(5), Value::Int(101)], &domains)
                .is_empty()
        );
        assert!(!table.contains_from_values(&[Value::Int(6), Value::Int(100)], &domains));
        assert!(
            table
                .probe_from_values(&[Value::Null, Value::Int(100)], &domains)
                .is_empty()
        );
        assert!(
            table
                .probe_from_values(&[Value::Int(5), Value::Null], &domains)
                .is_empty()
        );
        assert!(
            table
                .probe_from_values(&[Value::Null, Value::Null], &domains)
                .is_empty()
        );
        assert!(!table.contains_from_slice(&r_null_first, &[1, 3], &domains));
        assert!(!table.contains_from_slice(&r_null_second, &[1, 3], &domains));
        assert!(!table.contains_from_slice(&r0, &[1, 9], &domains));
    }

    #[test]
    fn top_k_sort_matches_full_sort_across_edge_cases() {
        assert!(!should_use_top_k(0, 0));
        assert!(!should_use_top_k(10, 0));
        assert!(!should_use_top_k(4, 2));
        assert!(should_use_top_k(5, 2));
        assert!(!should_use_top_k(100, usize::MAX));

        // Empty and single-element edge cases (especially k = 0 on len = 1).
        for k in [0, 1, 5] {
            let mut empty: Vec<i32> = Vec::new();
            top_k_sort_in_place(&mut empty, k, Ord::cmp);
            assert!(empty.is_empty());

            let mut one = vec![42];
            top_k_sort_in_place(&mut one, k, Ord::cmp);
            if k == 0 {
                assert!(one.is_empty());
            } else {
                assert_eq!(one, [42]);
            }
        }

        // Small, duplicate, sorted, and reverse-sorted slices.
        let fixtures: [&[i32]; 4] = [
            &[5, 4, 3, 2, 1],
            &[1, 2, 3, 4, 5],
            &[3, 1, 2, 1, 3, 2, 1, 1, 3, 2],
            &[9, -4, 7, 0, -4, 12, 3, 3, -100, 50],
        ];
        for data in fixtures {
            for k in [0, 1, 2, 3, 4, 5, data.len(), data.len() + 5, usize::MAX] {
                let mut expected = data.to_vec();
                expected.sort();
                expected.truncate(k);

                let mut actual = data.to_vec();
                top_k_sort_in_place(&mut actual, k, Ord::cmp);
                assert_eq!(actual, expected, "asc mismatch for k={k} on {data:?}");

                // Descending comparator check.
                let mut expected_desc = data.to_vec();
                expected_desc.sort_by(|a, b| b.cmp(a));
                expected_desc.truncate(k);

                let mut actual_desc = data.to_vec();
                top_k_sort_in_place(&mut actual_desc, k, |a, b| b.cmp(a));
                assert_eq!(
                    actual_desc, expected_desc,
                    "desc mismatch for k={k} on {data:?}"
                );
            }
        }

        // Large deterministic pseudo-random slice (LCG).
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut large = Vec::with_capacity(2_000);
        for _ in 0..2_000 {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            large.push(((seed >> 32) as i32) % 250);
        }

        for k in [0, 1, 2, 5, 50, 500, 999, 1_000, 1_001, 2_000, 2_500] {
            let mut expected = large.clone();
            expected.sort();
            expected.truncate(k);

            let mut actual = large.clone();
            top_k_sort_in_place(&mut actual, k, Ord::cmp);
            assert_eq!(actual, expected, "large LCG mismatch for k={k}");
        }
    }
}
