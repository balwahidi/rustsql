//! Candidate selection for locking reads and multi-table writes.
use super::*;

pub(super) type SlotRow = (Option<Vec<u8>>, Vec<Value>);

/// Buckets store positions, preserving duplicate order and the original row keys.
struct Candidates {
    table: HashJoinTable,
    probe: usize,
    domain: HashJoinDomain,
    _memory: Charge,
}

impl Candidates {
    fn build(
        scope: &QueryScope,
        slot: usize,
        join: &JoinClause<'_>,
        outer_len: usize,
        rows: &[SlotRow],
        ctx: EvalCtx<'_>,
    ) -> Result<Option<Self>, SqlError> {
        if outer_len < 2
            || rows.len() < 2
            || ctx.config.force_full_scan
            || join.natural
            || !join.using_cols.is_empty()
        {
            return Ok(None);
        }
        let Some((probe, build, domain)) = equality(scope, slot, join) else {
            return Ok(None);
        };
        // Budget for sparse buckets, duplicate lists, and owned variable-width keys.
        let tmp_cap = ctx
            .config
            .tmp_table_size
            .min(ctx.config.max_heap_table_size);
        let mut charged = rows.len().saturating_mul(128);
        let mut memory = memory_charge(ctx);
        if charged > tmp_cap || memory.add(charged).is_err() {
            return Ok(None);
        }
        let variable_keys = matches!(domain, HashJoinDomain::Text(_) | HashJoinDomain::Bytes);
        let mut table = HashJoinTable::with_domains(&[domain], rows.len());
        for (i, (_, row)) in rows.iter().enumerate() {
            if i & 255 == 0 {
                ctx.check_cancelled()?;
            }
            if variable_keys
                && let Some(val) = row.get(build)
                && !matches!(val, Value::Null)
                && table.probe_from_slice(row, &[build], &[domain]).is_empty()
            {
                let key_bytes = crate::hash_join::key_owned_bytes(domain, val);
                let Some(next) = charged.checked_add(key_bytes) else {
                    return Ok(None);
                };
                if next > tmp_cap || memory.add(key_bytes).is_err() {
                    return Ok(None);
                }
                charged = next;
            }
            if !table.insert_from_slice(row, &[build], &[domain], i)
                && !matches!(row.get(build), Some(Value::Null))
            {
                return Ok(None);
            }
        }
        Ok(Some(Self {
            table,
            probe,
            domain,
            _memory: memory,
        }))
    }

    /// Fall back to all pairs for a runtime value outside the declared domain.
    fn matches(&self, row: &[Value]) -> Option<&[usize]> {
        if !value_matches_hash_domain(self.domain, row.get(self.probe)?) {
            return None;
        }
        Some(
            self.table
                .probe_from_slice(row, &[self.probe], &[self.domain]),
        )
    }
}

/// Extract a standalone lossless equi-join predicate without side effects or reordered ON errors.
fn equality(
    scope: &QueryScope,
    slot: usize,
    join: &JoinClause<'_>,
) -> Option<(usize, usize, HashJoinDomain)> {
    let on = join.on.as_ref()?;
    if expr_has_user_var_assign(on) || expr_is_volatile(on) || expr_has_subquery(on) {
        return None;
    }
    let ExprKind::Binary {
        op: BinaryOp::Eq,
        left,
        right,
    } = &on.kind
    else {
        return None;
    };
    let resolve = |expr: &Expr<'_>| {
        let ExprKind::Column {
            schema,
            table,
            column,
        } = &expr.kind
        else {
            return None;
        };
        let (index, local, absolute) = scope
            .resolve_column(schema.as_deref(), table.as_ref(), column, "on clause")
            .ok()?;
        let bound = &scope.tables[index];
        if !matches!(
            bound.source,
            BoundTableSource::UserTable
                | BoundTableSource::Derived { .. }
                | BoundTableSource::Cte { .. }
        ) {
            return None;
        }
        let col = &bound.schema.columns[local];
        Some((index, local, absolute, col.col_type, col.collation))
    };
    let (a, b) = (resolve(left)?, resolve(right)?);
    let (outer, inner) = if a.0 == slot { (b, a) } else { (a, b) };
    if !(outer.0 < slot && inner.0 == slot) {
        return None;
    }
    let domain = hash_join_domain_with_collations(
        outer.3,
        inner.3,
        outer.4,
        Coercibility::Implicit,
        inner.4,
        Coercibility::Implicit,
    )?;
    if matches!(domain, HashJoinDomain::Numeric) {
        return None;
    }
    Some((outer.2, inner.1, domain))
}

type Group = (KeyedJoinRow, std::ops::Range<usize>);

/// For a, b RIGHT JOIN c, each row of a starts an independent join, even when
/// b is empty. Keep its keys for unmatched c rows and track its output range.
pub(super) fn prefixes(rows: Vec<KeyedJoinRow>, ctx: EvalCtx<'_>) -> Result<Vec<Group>, SqlError> {
    let mut groups = Vec::with_capacity(rows.len());
    for (i, row) in rows.into_iter().enumerate() {
        if i & 255 == 0 {
            ctx.check_cancelled()?;
        }
        groups.push((row, 0..0));
    }
    Ok(groups)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn step(
    scope: &QueryScope,
    t_idx: usize,
    join: &JoinClause<'_>,
    acc: &[KeyedJoinRow],
    inner_rows: &[SlotRow],
    mut groups: Option<&mut [Group]>,
    ctx: EvalCtx<'_>,
    keep: &mut dyn FnMut(&[Value]) -> Result<bool, SqlError>,
) -> Result<(Vec<KeyedJoinRow>, Charge), SqlError> {
    // A plain integer equality has no side effects, so a failed indexed step
    // can release its buckets and partial output before retrying as a scan.
    if let Some(index) = Candidates::build(scope, t_idx, join, acc.len(), inner_rows, ctx)? {
        match collect(
            scope,
            t_idx,
            join,
            acc,
            inner_rows,
            groups.as_deref_mut(),
            ctx,
            keep,
            Some(index),
        ) {
            Err(error) if error.errno == 1038 => ctx.check_cancelled()?,
            result => return result,
        }
    }
    collect(scope, t_idx, join, acc, inner_rows, groups, ctx, keep, None)
}

#[allow(clippy::too_many_arguments)]
fn collect(
    scope: &QueryScope,
    t_idx: usize,
    join: &JoinClause<'_>,
    acc: &[KeyedJoinRow],
    inner_rows: &[SlotRow],
    groups: Option<&mut [Group]>,
    ctx: EvalCtx<'_>,
    keep: &mut dyn FnMut(&[Value]) -> Result<bool, SqlError>,
    candidates: Option<Candidates>,
) -> Result<(Vec<KeyedJoinRow>, Charge), SqlError> {
    let left_col_count = scope.tables[t_idx].col_offset;
    let inner_col_count = scope.tables[t_idx].schema.columns.len();
    let mut next_acc = Vec::new();
    let mut memory = memory_charge(ctx);
    let mut push = |out: &mut Vec<KeyedJoinRow>,
                    keys: Vec<Option<Vec<u8>>>,
                    row: Vec<Value>|
     -> Result<(), SqlError> {
        let key_bytes = keys.iter().fold(size_of_val(&keys), |bytes, key| {
            bytes
                .saturating_add(size_of_val(key))
                .saturating_add(key.as_ref().map_or(0, Vec::len))
        });
        memory.add(estimate_row_bytes(&row).saturating_add(key_bytes))?;
        out.push(KeyedJoinRow { keys, row });
        Ok(())
    };
    let mut join_group = |rows: &[KeyedJoinRow],
                          prefix: Option<&KeyedJoinRow>|
     -> Result<std::ops::Range<usize>, SqlError> {
        let start = next_acc.len();
        let mut right_matched =
            (join.join_type == JoinType::Right).then(|| vec![false; inner_rows.len()]);
        let mut scratch = Vec::with_capacity(left_col_count + inner_col_count);
        for left_item in rows {
            ctx.check_cancelled()?;
            let hits = candidates
                .as_ref()
                .and_then(|index| index.matches(&left_item.row));
            let mut matched_any = false;
            for i in 0..hits.map_or(inner_rows.len(), <[usize]>::len) {
                if i & 255 == 0 {
                    ctx.check_cancelled()?;
                }
                let r_idx = hits.map_or(i, |positions| positions[i]);
                let (rk, r_row) = &inner_rows[r_idx];
                scratch.clear();
                scratch.extend_from_slice(&left_item.row);
                scratch.extend_from_slice(r_row);

                if keep(&scratch)? {
                    matched_any = true;
                    if let Some(matched) = &mut right_matched {
                        matched[r_idx] = true;
                    }
                    let combined = std::mem::replace(
                        &mut scratch,
                        Vec::with_capacity(left_col_count + inner_col_count),
                    );
                    let mut keys = Vec::with_capacity(left_item.keys.len() + 1);
                    keys.extend(left_item.keys.iter().cloned());
                    keys.push(rk.clone());
                    push(&mut next_acc, keys, combined)?;
                }
            }
            if !matched_any && join.join_type == JoinType::Left {
                let mut combined = Vec::with_capacity(left_col_count + inner_col_count);
                combined.extend_from_slice(&left_item.row);
                combined.resize(left_col_count + inner_col_count, Value::Null);
                let mut keys = Vec::with_capacity(left_item.keys.len() + 1);
                keys.extend(left_item.keys.iter().cloned());
                keys.push(None);
                push(&mut next_acc, keys, combined)?;
            }
        }
        if let Some(matched) = right_matched {
            for (i, (key, row)) in inner_rows.iter().enumerate() {
                if i & 255 == 0 {
                    ctx.check_cancelled()?;
                }
                if !matched[i] {
                    let mut combined = Vec::with_capacity(left_col_count + inner_col_count);
                    let mut keys = Vec::with_capacity(t_idx + 1);
                    if let Some(prefix) = prefix {
                        combined.extend_from_slice(&prefix.row);
                        keys.extend_from_slice(&prefix.keys);
                    }
                    combined.resize(left_col_count, Value::Null);
                    combined.extend_from_slice(row);
                    keys.resize(t_idx, None);
                    keys.push(key.clone());
                    push(&mut next_acc, keys, combined)?;
                }
            }
        }
        Ok(start..next_acc.len())
    };
    if let Some(groups) = groups {
        // Only indexed attempts can retry. Preserve their input ranges until
        // all groups succeed. Scans can publish each range in place.
        let mut range_memory = memory_charge(ctx);
        let mut ranges = Vec::new();
        if candidates.is_some() {
            range_memory.add(
                groups
                    .len()
                    .saturating_mul(size_of::<std::ops::Range<usize>>()),
            )?;
            ranges.reserve_exact(groups.len());
        }
        for (prefix, range) in groups.iter_mut() {
            let rows = if join.is_comma {
                std::slice::from_ref(prefix)
            } else {
                &acc[range.clone()]
            };
            let output = join_group(rows, Some(prefix))?;
            if candidates.is_some() {
                ranges.push(output);
            } else {
                *range = output;
            }
        }
        for ((_, range), output) in groups.iter_mut().zip(ranges) {
            *range = output;
        }
    } else {
        join_group(acc, None)?;
    }

    Ok((next_acc, memory))
}
