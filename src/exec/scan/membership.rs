//! Subqueries of a `WHERE` clause as set lookups.
//!
//! `EXISTS (SELECT ... FROM t2 WHERE t2.k = t1.k AND ...)` and `x IN (SELECT ...)` depend on the
//! outer row through a few values only. The rows of the subquery are read once, before the outer
//! table, and every outer row is then answered by a lookup that needs no decoded row. Conditions of
//! any other shape are left to the interpreter.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::ast::SubqueryQuantifier;
use crate::exec::correlated::{CorrelatedQuery, Want};
use crate::hash_join::canonicalize_decimal;

/// Without an index, a subquery reads its table for every outer row.
const MIN_ROWS_WITHOUT_INDEX: u64 = 2;

/// A subquery condition that may become a set lookup.
pub(super) struct Candidate<'e> {
    query: &'e QueryBody<'e>,
    /// The left side of `IN`.
    value: Option<&'e Expr<'e>>,
    negated: bool,
    correlated: Option<Rc<CorrelatedQuery>>,
}

/// Where a value of the outer row is, and how it is compared.
struct Part<'e> {
    node: Node<'e>,
    domain: HashJoinDomain,
}

/// Whether a value can equal another one.
enum Appended {
    Key,
    Never,
    /// Not a value that the domain knows.
    Unknown,
}

/// The rows of a subquery as sets of keys.
pub(super) struct Membership<'e> {
    /// Outer columns that the subquery compares its own columns with.
    keys: Vec<Part<'e>>,
    /// The left side of `IN`.
    value: Option<Part<'e>>,
    found: KeySet,
    groups: Groups,
    scratch: RefCell<Vec<u8>>,
}

/// The rows that a value is looked up in with `IN`.
enum Groups {
    /// The subquery does not depend on the outer row.
    Same { empty: bool, has_null: bool },
    /// For each key: whether one of its values is `NULL`.
    ByKey(FastMap<Box<[u8]>, bool>),
}

enum KeySet {
    /// Integers close to each other, as bits after `first`.
    Dense {
        first: i64,
        words: Vec<u64>,
    },
    Ints(FastSet<i64>),
    Encoded(FastSet<Box<[u8]>>),
}

impl KeySet {
    fn from_ints(values: FastSet<i64>) -> Self {
        /// One value in this many keeps the bits smaller than a hash table.
        const MAX_SPREAD: u64 = 128;
        let (Some(&first), Some(&last)) = (values.iter().min(), values.iter().max()) else {
            return Self::Ints(values);
        };
        let span = last.abs_diff(first);
        if span / MAX_SPREAD > values.len() as u64 {
            return Self::Ints(values);
        }
        let mut words = vec![0u64; (span / 64) as usize + 1];
        for value in values {
            let bit = value.abs_diff(first);
            words[(bit / 64) as usize] |= 1 << (bit % 64);
        }
        Self::Dense { first, words }
    }

    fn has_int(&self, value: i128) -> bool {
        let Ok(value) = i64::try_from(value) else {
            return false;
        };
        match self {
            Self::Dense { first, words } => {
                value >= *first && {
                    let bit = value.abs_diff(*first);
                    words
                        .get((bit / 64) as usize)
                        .is_some_and(|word| word >> (bit % 64) & 1 == 1)
                }
            }
            Self::Ints(values) => values.contains(&value),
            Self::Encoded(_) => false,
        }
    }
}

/// Appends bytes that are equal for values that are equal in `domain`.
fn append_part(value: &EvalValue<'_>, domain: HashJoinDomain, out: &mut Vec<u8>) -> Appended {
    let int = match value {
        EvalValue::Null => return Appended::Never,
        EvalValue::Int(n) => Some(*n),
        EvalValue::UInt(n) => Some(i128::from(*n)),
        EvalValue::Year(n) => Some(i128::from(*n)),
        EvalValue::Bit { value, .. } => Some(i128::from(*value)),
        _ => None,
    };
    match (domain, value) {
        (HashJoinDomain::Int, _) => match int {
            Some(n) => out.extend_from_slice(&n.to_ne_bytes()),
            None => return Appended::Unknown,
        },
        (HashJoinDomain::Decimal, _) => {
            let (mantissa, scale) = match (int, value) {
                (Some(n), _) => (n, 0),
                (None, EvalValue::Decimal(d)) => canonicalize_decimal(*d),
                _ => return Appended::Unknown,
            };
            out.extend_from_slice(&mantissa.to_ne_bytes());
            out.push(scale);
        }
        (HashJoinDomain::Float, EvalValue::Float(_) | EvalValue::Float32(_)) => {
            let v = match value {
                EvalValue::Float32(v) => f64::from(*v),
                EvalValue::Float(v) => *v,
                _ => return Appended::Unknown,
            };
            if v.is_nan() {
                return Appended::Unknown;
            }
            out.extend_from_slice(&normalize_f64(v).to_bits().to_ne_bytes());
        }
        (HashJoinDomain::Text(collation), EvalValue::Text(s)) => {
            append_bytes(&collation.sort_key(s), out);
        }
        (HashJoinDomain::Bytes, EvalValue::Text(s)) => append_bytes(s.as_bytes(), out),
        (HashJoinDomain::Bytes, EvalValue::Bytes(b) | EvalValue::RawStringBytes(b)) => {
            append_bytes(b, out);
        }
        (HashJoinDomain::Temporal, EvalValue::Date(days)) => {
            let Some(micros) = i64::from(*days).checked_mul(MICROS_PER_DAY) else {
                return Appended::Unknown;
            };
            out.extend_from_slice(&micros.to_ne_bytes());
        }
        (HashJoinDomain::Temporal, EvalValue::DateTime(t))
        | (HashJoinDomain::Time, EvalValue::Time(t)) => out.extend_from_slice(&t.to_ne_bytes()),
        _ => return Appended::Unknown,
    }
    Appended::Key
}

/// Whether [`append_part`] knows the value.
pub(super) fn is_in_domain(value: &EvalValue<'_>, domain: HashJoinDomain) -> bool {
    !matches!(
        append_part(value, domain, &mut Vec::new()),
        Appended::Unknown
    )
}

fn unexpected_value(value: &EvalValue<'_>) -> SqlError {
    SqlError::type_error(format!("Unexpected value {value:?} in a column"), None)
}

impl Part<'_> {
    /// Appends the value for this row. Returns `false` if it equals nothing.
    fn append(&self, row: &RowRef<'_>, env: &Env<'_>, out: &mut Vec<u8>) -> Result<bool, SqlError> {
        let value = self.node.eval(row, env)?;
        match append_part(&value, self.domain, out) {
            Appended::Key => Ok(true),
            Appended::Never => Ok(false),
            Appended::Unknown => Err(unexpected_value(&value)),
        }
    }
}

impl Membership<'_> {
    pub(super) fn eval(&self, row: &RowRef<'_>, env: &Env<'_>) -> Result<TriBool, SqlError> {
        let found = match &self.found {
            KeySet::Encoded(found) => found,
            ints => {
                // There is one value to look up.
                let part = self.value.as_ref().or_else(|| self.keys.first());
                let value = match part {
                    Some(part) => part.node.eval(row, env)?,
                    None => return Ok(TriBool::False),
                };
                let n = match value {
                    EvalValue::Int(n) => n,
                    EvalValue::UInt(n) => i128::from(n),
                    EvalValue::Year(n) => i128::from(n),
                    EvalValue::Bit { value, .. } => i128::from(value),
                    EvalValue::Null => return Ok(self.not_found(true)),
                    other => return Err(unexpected_value(&other)),
                };
                return Ok(if ints.has_int(n) {
                    TriBool::True
                } else {
                    self.not_found(false)
                });
            }
        };
        let mut key = self.scratch.borrow_mut();
        key.clear();
        for part in &self.keys {
            if !part.append(row, env, &mut key)? {
                // The subquery has no rows.
                return Ok(TriBool::False);
            }
        }
        let Some(value) = &self.value else {
            return Ok(TriBool::from_bool(found.contains(key.as_slice())));
        };
        let has_null = match &self.groups {
            Groups::Same { empty: true, .. } => return Ok(TriBool::False),
            Groups::Same { has_null, .. } => *has_null,
            Groups::ByKey(groups) => match groups.get(key.as_slice()) {
                Some(has_null) => *has_null,
                None => return Ok(TriBool::False),
            },
        };
        Ok(if !value.append(row, env, &mut key)? {
            TriBool::Unknown
        } else if found.contains(key.as_slice()) {
            TriBool::True
        } else if has_null {
            TriBool::Unknown
        } else {
            TriBool::False
        })
    }

    /// The column that has to hold one of a few integers, and those integers in ascending order.
    pub(super) fn column_values(&self) -> Option<(usize, Vec<i64>)> {
        let part = self.value.as_ref().or_else(|| self.keys.first())?;
        let Node::Column(column) = part.node else {
            return None;
        };
        let values = match &self.found {
            KeySet::Dense { first, words } => words
                .iter()
                .zip(0i64..)
                .filter(|&(&word, _)| word != 0)
                .flat_map(|(&word, i)| {
                    let bits = (0..64).filter(move |bit| word >> bit & 1 == 1);
                    bits.map(move |bit| first.wrapping_add(i * 64 + bit))
                })
                .collect(),
            KeySet::Ints(values) => {
                let mut values: Vec<i64> = values.iter().copied().collect();
                values.sort_unstable();
                values
            }
            KeySet::Encoded(_) => return None,
        };
        Some((column, values))
    }

    /// The answer for a value that is not in the set of a subquery with a single value.
    fn not_found(&self, value_is_null: bool) -> TriBool {
        match (&self.value, &self.groups) {
            (Some(_), Groups::Same { empty, has_null })
                if !empty && (value_is_null || *has_null) =>
            {
                TriBool::Unknown
            }
            _ => TriBool::False,
        }
    }
}

impl<'e> Candidate<'e> {
    /// Recognizes `[NOT] EXISTS`, `[NOT] IN`, `= ANY` and `<> ALL`.
    pub(super) fn new(
        term: &'e Expr<'e>,
        sq: &mut SubqueryExecCtx<'_, '_>,
        env: &Env<'_>,
    ) -> Option<Self> {
        let (query, value, negated) = match &term.kind {
            ExprKind::Not(inner) => {
                let mut candidate = Self::new(inner, sq, env)?;
                candidate.negated = !candidate.negated;
                return Some(candidate);
            }
            ExprKind::Exists { query, negated } => (query, None, *negated),
            ExprKind::InSubquery {
                expr,
                query,
                negated,
            } => (query, Some(&**expr), *negated),
            ExprKind::QuantifiedSubquery {
                expr,
                op: BinaryOp::Eq,
                quantifier: SubqueryQuantifier::Any,
                query,
            } => (query, Some(&**expr), false),
            ExprKind::QuantifiedSubquery {
                expr,
                op: BinaryOp::Neq,
                quantifier: SubqueryQuantifier::All,
                query,
            } => (query, Some(&**expr), true),
            _ => return None,
        };
        // Rows are compared by the interpreter.
        if value.is_some_and(super::row_subquery::is_row) {
            return None;
        }
        if env.ctx.config.force_full_scan || sq.depth + 1 > env.ctx.config.max_nesting {
            return None;
        }
        let key = (term.span.start, term.span.end);
        let correlated = if sq.uncorrelated.contains(&key) {
            // One run of `EXISTS` answers every row, which the interpreter does as well.
            value?;
            None
        } else {
            let QueryBody::Select(stmt) = &**query else {
                return None;
            };
            let want = if value.is_some() {
                Want::Values
            } else {
                Want::Exists
            };
            let outer = OuterCtx {
                scope: env.scope,
                src: EvalSource::None,
                parent: env.outer,
            };
            let prepared = correlated::prepared(sq, key, stmt, &outer, want, env.ctx, env.params)?;
            if !prepared.is_set_lookup(stmt, want) {
                return None;
            }
            Some(prepared)
        };
        Some(Self {
            query,
            value,
            negated,
            correlated,
        })
    }

    /// Whether reading all rows of the subquery costs less than looking them up for `outer_rows`.
    pub(super) fn pays_off(
        &self,
        outer_rows: u64,
        store: &mut QueryStore<'_>,
    ) -> Result<bool, SqlError> {
        let Some(correlated) = &self.correlated else {
            return Ok(outer_rows > 0);
        };
        let Some(bt) = correlated.indexed_table() else {
            return Ok(outer_rows >= MIN_ROWS_WITHOUT_INDEX);
        };
        let rows = store.estimated_row_count(&bt.table_name)?;
        Ok(rows <= outer_rows.saturating_mul(correlated::HASH_ROWS_PER_PROBE))
    }

    /// Runs the subquery. Returns `None` if the interpreter has to evaluate the condition.
    pub(super) fn build(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        compiler: &Compiler<'_>,
    ) -> Result<Option<Pred<'e>>, SqlError> {
        let env = compiler.env;
        let column = |expr: &'e Expr<'e>| {
            let node = compiler.node(expr)?;
            let (_, column) = match &node {
                Node::Column(idx) => find_col_def_by_global(env.scope, *idx)
                    .filter(|(table, _)| table.is_user_table())?,
                _ => return None,
            };
            Some((node, column))
        };
        let value = match self.value.map(column) {
            None => None,
            Some(None) => return Ok(None),
            Some(value) => value,
        };
        let value_domain = |col_type: ColumnType, collation: DerivedCollation| {
            let (_, left) = value.as_ref()?;
            hash_join_domain_with_collations(
                left.col_type,
                col_type,
                left.collation,
                Coercibility::Implicit,
                collation.collation,
                collation.coercibility,
            )
        };

        let mut keys = Vec::new();
        let (rows, domain) = match (&self.correlated, self.query) {
            (Some(correlated), QueryBody::Select(stmt)) => {
                let mut terms = Vec::new();
                if let Some(w) = &stmt.where_clause {
                    flatten_and_terms(w, &mut terms);
                }
                for (outer_side, domain) in correlated.outer_keys(&terms) {
                    let Some(node) = compiler.outer_key(outer_side, domain) else {
                        return Ok(None);
                    };
                    keys.push(Part { node, domain });
                }
                let domain = match correlated.selected_column() {
                    _ if value.is_none() => None,
                    Some((col_type, collation)) => match value_domain(col_type, collation) {
                        Some(domain) => Some(domain),
                        None => return Ok(None),
                    },
                    None => return Ok(None),
                };
                let with_value = value.is_some();
                match correlated.set_rows(sq, stmt, &terms, with_value, env.ctx, env.params)? {
                    Some(rows) => (rows, domain),
                    None => return Ok(None),
                }
            }
            _ => {
                let volatile_calls = env.ctx.config.functions.volatile_calls();
                let found = execute_query_body_inner(
                    sq.store,
                    self.query,
                    env.ctx,
                    env.params,
                    None,
                    sq.ctes,
                    sq.depth + 1,
                    false,
                )?;
                // Its rows are others for each outer row.
                if env.ctx.config.functions.volatile_calls() != volatile_calls {
                    return Ok(None);
                }
                let [meta] = found.columns.as_slice() else {
                    return Ok(None);
                };
                let collation = found
                    .derived_collations
                    .first()
                    .copied()
                    .unwrap_or_else(DerivedCollation::ignorable);
                let Some(domain) = value_domain(meta.col_type, collation) else {
                    return Ok(None);
                };
                (found.rows, Some(domain))
            }
        };
        let value = match (value, domain) {
            (Some((node, _)), Some(domain)) => Some(Part { node, domain }),
            _ => None,
        };
        let ints_only = match (keys.as_slice(), &value) {
            ([part], None) | ([], Some(part)) => part.domain == HashJoinDomain::Int,
            _ => false,
        };
        let sets = collect(&rows, &keys, value.as_ref(), ints_only, env.ctx)?;
        let Some((found, groups)) = sets else {
            return Ok(None);
        };
        let pred = Pred::Member(Box::new(Membership {
            keys,
            value,
            found,
            groups,
            scratch: RefCell::default(),
        }));
        Ok(Some(if self.negated {
            Pred::Not(Box::new(pred))
        } else {
            pred
        }))
    }
}

/// Puts rows with the key columns followed by the value, if there is one, into sets. With
/// `ints_only` there is one column, and its values are integers.
fn collect(
    rows: &[Vec<Value>],
    keys: &[Part<'_>],
    value: Option<&Part<'_>>,
    ints_only: bool,
    ctx: EvalCtx<'_>,
) -> Result<Option<(KeySet, Groups)>, SqlError> {
    let mut ints = FastSet::default();
    let mut encoded: FastSet<Box<[u8]>> = FastSet::default();
    let mut groups: FastMap<Box<[u8]>, bool> = FastMap::default();
    let mut has_null = false;
    let mut key = Vec::new();
    'rows: for (i, row) in rows.iter().enumerate() {
        if (i as u64).is_multiple_of(CANCEL_CHECK_ROWS) {
            ctx.check_cancelled()?;
        }
        if row.len() != keys.len() + usize::from(value.is_some()) {
            return Ok(None);
        }
        if ints_only && let Some(n) = row[0].as_i128() {
            let Ok(n) = i64::try_from(n) else {
                return collect(rows, keys, value, false, ctx);
            };
            ints.insert(n);
            continue;
        }
        key.clear();
        for (part, v) in keys.iter().zip(row) {
            match append_part(&value_to_eval(v), part.domain, &mut key) {
                Appended::Key => {}
                // No outer row finds this one.
                Appended::Never => continue 'rows,
                Appended::Unknown => return Ok(None),
            }
        }
        if let Some(part) = value {
            let keys_end = key.len();
            let is_null = match append_part(&value_to_eval(&row[keys.len()]), part.domain, &mut key)
            {
                Appended::Key => false,
                Appended::Never => true,
                Appended::Unknown => return Ok(None),
            };
            has_null |= is_null;
            if !keys.is_empty() {
                match groups.get_mut(&key[..keys_end]) {
                    Some(group_has_null) => *group_has_null |= is_null,
                    None => {
                        groups.insert(key[..keys_end].into(), is_null);
                    }
                }
            }
            if is_null {
                continue;
            }
        }
        if !encoded.contains(key.as_slice()) {
            encoded.insert(key.as_slice().into());
        }
    }
    let found = if ints_only {
        KeySet::from_ints(ints)
    } else {
        KeySet::Encoded(encoded)
    };
    let groups = if keys.is_empty() {
        Groups::Same {
            empty: rows.is_empty(),
            has_null,
        }
    } else {
        Groups::ByKey(groups)
    };
    Ok(Some((found, groups)))
}
