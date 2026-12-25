//! `GROUP_CONCAT` while the rows of a query come in. Only the text that each row adds is kept, with
//! the key that puts it in order; the texts of a group are joined when all rows have been read.

use std::io::Write;

use super::*;
use crate::exec::sort::{KeyMaker, Run, SortTerm};

/// A `GROUP_CONCAT` call, compiled.
pub(super) struct Concat<'e> {
    pub(super) expr: &'e Expr<'e>,
    parts: Vec<(Node<'e>, Collation)>,
    distinct: bool,
    order: Vec<(Node<'e>, Span)>,
    terms: Vec<SortTerm>,
    separator: &'e str,
    /// Rows that `DISTINCT` takes for equal have the same place in the order, so the first of them
    /// stands for all.
    first_stands: bool,
    is_binary: bool,
}

impl<'e> Concat<'e> {
    /// `None` if some part of the call has no compiled form.
    pub(super) fn new(compiler: &Compiler<'_>, expr: &'e Expr<'e>) -> Option<Self> {
        let ExprKind::GroupConcat {
            distinct,
            exprs,
            order_by,
            separator,
        } = &expr.kind
        else {
            return None;
        };
        let env = &compiler.env;
        let collation = |e: &Expr<'_>| {
            let derived = env.collation(e).ok()?;
            Some(derived.collation)
        };
        let is_sorted = *distinct || !order_by.is_empty();
        let parts = exprs
            .iter()
            .map(|e| {
                let mut node = compiler.string_operand(e, compiler.node(e)?, false);
                if let Node::TimeText { node, .. } = &mut node
                    && (is_sorted || !matches!(e.kind, ExprKind::Column { .. }))
                {
                    let bits = std::mem::replace(&mut **node, Node::Const(EvalValue::Null));
                    **node = Node::BitNumber(Box::new(bits));
                }
                Some((node, collation(e)?))
            })
            .collect::<Option<Vec<_>>>()?;
        let mut order = Vec::with_capacity(order_by.len());
        let mut terms = Vec::with_capacity(order_by.len());
        let mut first_stands = true;
        // MySQL gives the values of a `DISTINCT` in their own order.
        if *distinct && order_by.is_empty() {
            for expr in exprs {
                terms.push((SortDirection::Asc, collation(expr)?));
                order.push((compiler.node(expr)?, expr.span));
            }
        }
        for item in order_by {
            let position = match item.expr.kind {
                ExprKind::IntLit(n) => usize::try_from(n).ok().and_then(|n| n.checked_sub(1)),
                _ => None,
            };
            let key = position.and_then(|i| exprs.get(i)).unwrap_or(&item.expr);
            let node = compiler.node(key)?;
            first_stands &= match &node {
                Node::Const(_) => true,
                Node::Column(column) => parts
                    .iter()
                    .any(|(part, _)| matches!(part, Node::Column(c) if c == column)),
                _ => false,
            };
            terms.push((item.direction, collation(key)?));
            order.push((node, key.span));
        }
        Some(Self {
            expr,
            parts,
            distinct: *distinct,
            order,
            terms,
            separator: separator.as_deref().unwrap_or(","),
            first_stands,
            is_binary: is_binary_together(
                exprs
                    .iter()
                    .map(|e| infer_expr_collation(e, Some(env.scope), None, env.ctx)),
            ),
        })
    }
}

/// What one row adds to its group.
struct Entry {
    group: u32,
    /// Where its parts end. They begin where those of the entry before it end.
    text: usize,
    sort_key: usize,
    /// The end of what tells it from other rows of a `DISTINCT`, unless that has been done.
    distinct_key: usize,
}

/// The texts of one `GROUP_CONCAT`, for all groups.
pub(super) struct Texts<'p, 'e> {
    concat: &'p Concat<'e>,
    maker: KeyMaker<'p>,
    entries: Vec<Entry>,
    texts: Vec<u8>,
    keys: Vec<u8>,
    /// Bytes that each group has so far, if its texts are in their final order.
    lengths: Option<Vec<usize>>,
    max_length: usize,
    /// Bytes that all of this may take here.
    max_bytes: usize,
    /// The numbers that a `DISTINCT` of one integer has seen, with their groups.
    numbers: FastSet<(u32, i64)>,
    /// All other rows that a `DISTINCT` has seen: the group, and the parts as they are compared.
    others: KeyTable,
    /// Whether `numbers` is in use.
    has_numbers: Option<bool>,
    /// The text and the key of the row at hand.
    text: Vec<u8>,
    key: Vec<u8>,
    memory: Charge,
}

/// The value for each group, and for those that were cut the number of the last row.
pub(super) struct Joined {
    pub(super) values: Vec<Value>,
    pub(super) cut: Vec<(usize, u64, Span)>,
}

impl<'p, 'e> Texts<'p, 'e> {
    pub(super) fn new(concat: &'p Concat<'e>, max_bytes: Option<usize>, ctx: EvalCtx<'_>) -> Self {
        let in_order = concat.order.is_empty();
        Self {
            concat,
            maker: KeyMaker::new(&concat.terms),
            entries: Vec::new(),
            texts: Vec::new(),
            keys: Vec::new(),
            lengths: in_order.then(Vec::new),
            max_length: stmt_env::get().group_concat_max_len,
            max_bytes: max_bytes.unwrap_or(usize::MAX),
            numbers: FastSet::default(),
            others: KeyTable::default(),
            has_numbers: None,
            text: Vec::new(),
            key: Vec::new(),
            memory: memory_charge(ctx),
        }
    }

    /// Adds a row to a group. Returns `false` if that is something for the general path: if there
    /// is too much for memory, if a value has no key, and if one cannot be computed. As that path
    /// takes one group after the other, another row can be the first with an error.
    pub(super) fn add(
        &mut self,
        group: u32,
        row: &RowRef<'_>,
        env: &Env<'_>,
    ) -> Result<bool, SqlError> {
        let concat = self.concat;
        if let Some(lengths) = &mut self.lengths {
            if lengths.len() <= group as usize {
                lengths.resize(group as usize + 1, 0);
            }
            // What follows would be cut off. A value that cannot be computed is still an error.
            if lengths[group as usize] > self.max_length {
                for (node, _) in &concat.parts {
                    match node.eval(row, env) {
                        Ok(EvalValue::Null) => break,
                        Ok(_) => {}
                        Err(_) => return Ok(false),
                    }
                }
                return Ok(true);
            }
        }
        self.text.clear();
        self.key.clear();
        let checks_now = concat.distinct && concat.first_stands;
        let mut number = None;
        for (node, collation) in &concat.parts {
            let value = match node.eval(row, env) {
                Ok(EvalValue::Null) => return Ok(true),
                Ok(value) => value,
                Err(_) => return Ok(false),
            };
            if checks_now && let [_] = concat.parts.as_slice() {
                let int = int_constant(&value);
                // A number and a text can look the same, so one of them must not go unnoticed.
                if *self.has_numbers.get_or_insert(int.is_some()) != int.is_some() {
                    return Ok(false);
                }
                number = int.and_then(|n| i64::try_from(n).ok());
                if let Some(n) = number
                    && !self.numbers.insert((group, n))
                {
                    return Ok(true);
                }
            }
            let from = self.text.len();
            append_text(&value, &mut self.text);
            if concat.distinct && number.is_none() {
                if self.key.is_empty() {
                    self.key.extend_from_slice(&group.to_ne_bytes());
                }
                let part = &self.text[from..];
                match std::str::from_utf8(part) {
                    Ok(part) => append_bytes(&collation.sort_key(part), &mut self.key),
                    Err(_) => append_bytes(part, &mut self.key),
                }
            }
        }
        if checks_now && number.is_none() {
            match self.others.insert(&self.key) {
                None => return Ok(false),
                Some((_, false)) => return Ok(true),
                Some((_, true)) => {}
            }
        }
        for (term, (node, span)) in concat.order.iter().enumerate() {
            let value = node.eval(row, env).and_then(|v| v.into_result(*span));
            let Ok(value) = value else {
                return Ok(false);
            };
            if !self.maker.append(term, value, &mut self.keys) {
                return Ok(false);
            }
        }
        let sort_key = self.keys.len();
        if concat.distinct && !concat.first_stands {
            self.keys.extend_from_slice(&self.key);
        }
        self.texts.extend_from_slice(&self.text);
        self.entries.push(Entry {
            group,
            text: self.texts.len(),
            sort_key,
            distinct_key: self.keys.len(),
        });
        if let Some(lengths) = &mut self.lengths {
            let length = &mut lengths[group as usize];
            *length += self.text.len()
                + if *length > 0 {
                    concat.separator.len()
                } else {
                    0
                };
        }
        let bytes = self.bytes();
        self.memory.grow_to(bytes)?;
        Ok(bytes <= self.max_bytes && self.entries.len() < u32::MAX as usize)
    }

    fn bytes(&self) -> usize {
        self.texts.len()
            + self.keys.len()
            + self.entries.len() * (size_of::<Entry>() + size_of::<u32>())
            + self.numbers.len() * TABLE_ENTRY_BYTES
            + self.others.bytes()
    }

    /// Joins the texts of the groups, which are wanted in this order.
    pub(super) fn finish(self, groups: &[u32], ctx: EvalCtx<'_>) -> Result<Joined, SqlError> {
        let Self {
            concat,
            entries,
            texts,
            keys,
            ..
        } = self;
        // The entries of each group, one group after the other.
        let mut ends = vec![0u32; groups.len() + 1];
        for entry in &entries {
            ends[entry.group as usize + 1] += 1;
        }
        for i in 1..ends.len() {
            ends[i] += ends[i - 1];
        }
        let mut next = ends.clone();
        let mut by_group = vec![0u32; entries.len()];
        for (i, entry) in entries.iter().enumerate() {
            let place = &mut next[entry.group as usize];
            by_group[*place as usize] = i as u32;
            *place += 1;
        }
        drop(next);

        let checks_now = concat.distinct && !concat.first_stands;
        let mut seen = KeyTable::default();
        let mut run = Run::default();
        let mut joined = Joined {
            values: Vec::with_capacity(groups.len()),
            cut: Vec::new(),
        };
        let mut unchecked = 0;
        // MySQL counts the rows of all groups in its warning.
        let mut row_number = 0u64;
        for (i, &group) in groups.iter().enumerate() {
            let group = group as usize;
            let members = &mut by_group[ends[group] as usize..ends[group + 1] as usize];
            unchecked += members.len() + 1;
            if unchecked >= CANCEL_CHECK_ROWS as usize {
                ctx.check_cancelled()?;
                unchecked = 0;
            }
            if members.is_empty() {
                joined.values.push(Value::Null);
                continue;
            }
            let start = |entry: u32| (entry as usize).checked_sub(1).map(|i| &entries[i]);
            if !concat.order.is_empty() && members.len() > 1 {
                run.clear();
                for &entry in &*members {
                    let from = start(entry).map_or(0, |e| e.distinct_key);
                    run.push(&keys[from..entries[entry as usize].sort_key], entry);
                }
                run.sort();
                for (place, entry) in members.iter_mut().zip(run.rows()) {
                    *place = entry;
                }
            }
            let mut out = Vec::new();
            for (nth, &entry) in members.iter().enumerate() {
                let Entry {
                    text,
                    sort_key,
                    distinct_key,
                    ..
                } = entries[entry as usize];
                // `None` means too many keys, which `add` has ruled out.
                if checks_now && let Some((_, false)) = seen.insert(&keys[sort_key..distinct_key]) {
                    continue;
                }
                if nth > 0 {
                    out.extend_from_slice(concat.separator.as_bytes());
                }
                out.extend_from_slice(&texts[start(entry).map_or(0, |e| e.text)..text]);
                row_number += 1;
                if cut_group_concat(&mut out, self.max_length, concat.is_binary) {
                    joined.cut.push((i, row_number, concat.expr.span));
                    break;
                }
            }
            joined
                .values
                .push(match group_concat_value(out, concat.is_binary) {
                    EvalValue::Bytes(bytes) => Value::Bytes(bytes.into()),
                    text => Value::Text(eval_value_to_string(&text)),
                });
        }
        Ok(joined)
    }
}

/// Appends a value as `GROUP_CONCAT` shows it.
fn append_text(value: &EvalValue<'_>, out: &mut Vec<u8>) {
    match value {
        EvalValue::Text(s) => out.extend_from_slice(s.as_bytes()),
        EvalValue::Enum { label, .. } | EvalValue::Set { label, .. } => {
            out.extend_from_slice(label.as_bytes());
        }
        value => match int_constant(value).map(i64::try_from) {
            // Writing to memory cannot fail.
            Some(Ok(n)) => drop(write!(out, "{n}")),
            _ => out.extend_from_slice(&eval_value_to_bytes(value)),
        },
    }
}
