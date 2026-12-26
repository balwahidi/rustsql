//! One value compared with many constants, as in `x IN (1, 2, ...)` and
//! `x = 1 AND ... OR x = 2 AND ... OR ...`.
//!
//! The constants are hashed, so a row is compared with those that its value equals, not with all.

use super::*;
use crate::exec::constants::InItems;

/// Fewer constants than this are compared one after the other.
const MIN_KEYS: usize = 4;

/// What belongs to each of the constants. All are integers, or all are strings of one collation.
enum Keys<T> {
    Ints(FastMap<i64, T>),
    Text(FastMap<Box<[u8]>, T>, Collation),
}

/// The outcome of looking for a value among [`Keys`].
enum Found<'k, T> {
    Key(&'k T),
    No,
    /// The value is of another type than the constants, or `NULL`.
    CannotTell,
}

impl<T: Default> Keys<T> {
    /// Calls `add` with what belongs to each constant and the position of the constant. Returns
    /// `None` if the constants are of different types.
    fn new<'v>(
        constants: impl Iterator<Item = &'v EvalValue<'v>>,
        collation: Collation,
        mut add: impl FnMut(&mut T, usize),
    ) -> Option<Self> {
        let mut constants = constants.enumerate().peekable();
        let mut keys = match constants.peek()?.1 {
            EvalValue::Text(_) => Self::Text(FastMap::default(), collation),
            _ => Self::Ints(FastMap::default()),
        };
        for (i, constant) in constants {
            let entry = match (&mut keys, constant) {
                (Self::Text(map, _), EvalValue::Text(s)) => {
                    map.entry(collation.sort_key(s).into()).or_default()
                }
                (Self::Text(..), _) => return None,
                (Self::Ints(map), n) => {
                    let n = i64::try_from(int_constant(n)?).ok()?;
                    map.entry(n).or_default()
                }
            };
            add(entry, i);
        }
        Some(keys)
    }
}

impl<T> Keys<T> {
    fn len(&self) -> usize {
        match self {
            Self::Ints(map) => map.len(),
            Self::Text(map, _) => map.len(),
        }
    }

    fn find(&self, value: &EvalValue<'_>) -> Found<'_, T> {
        let found = match (self, value) {
            (Self::Ints(map), value) => match int_constant(value) {
                Some(n) => i64::try_from(n).ok().and_then(|n| map.get(&n)),
                None => return Found::CannotTell,
            },
            (Self::Text(map, collation), EvalValue::Text(s)) => {
                map.get(collation.sort_key(s).as_ref())
            }
            _ => return Found::CannotTell,
        };
        found.map_or(Found::No, Found::Key)
    }
}

/// `x IN (...)` as it stands in the statement.
struct InOperands<'e> {
    target: &'e Expr<'e>,
    list: InItems<'e>,
    /// What the constant strings of the list are next to a date, in microseconds since 1970.
    moments: Vec<Option<i64>>,
}

/// The constants of `x IN (...)`.
pub(super) struct InList<'e> {
    items: Vec<EvalValue<'static>>,
    /// For an operand that is computed for each row.
    operands: Option<InOperands<'e>>,
    collation: Collation,
    span: Span,
    /// The same constants without `NULL`, if there are many.
    keys: Option<Keys<()>>,
    has_null: bool,
    /// Whether [`mixes_kinds`] holds for some of the constants and any string or number.
    has_special: bool,
}

impl<'e> InList<'e> {
    pub(super) fn new(items: Vec<EvalValue<'static>>, collation: Collation, span: Span) -> Self {
        let is_null = |item: &&EvalValue<'_>| matches!(item, EvalValue::Null);
        let constants = items.iter().filter(|item| !is_null(item));
        Self {
            keys: (items.len() >= MIN_KEYS)
                .then(|| Keys::new(constants, collation, |(), _| ()))
                .flatten(),
            has_null: items.iter().any(|item| is_null(&item)),
            has_special: items
                .iter()
                .any(|item| is_temporal(item) || is_year_or_binary(item)),
            items,
            operands: None,
            collation,
            span,
        }
    }

    /// Lets the expressions decide where the values do not say how they compare.
    pub(super) fn compare_by_expression(&mut self, target: &'e Expr<'e>, list: InItems<'e>) {
        let moments = self.items.iter().map(|item| match item {
            EvalValue::Text(text) => whole_moment(text),
            _ => None,
        });
        self.has_special |= convert::is_own_number(target);
        self.operands = Some(InOperands {
            target,
            list,
            moments: moments.collect(),
        });
    }

    fn mixes_kinds(&self, value: &EvalValue<'_>) -> bool {
        let special = self.has_special || is_temporal(value) || is_year_or_binary(value);
        special && self.items.iter().any(|item| mixes_kinds(value, item))
    }

    fn has_by_expression(
        &self,
        operands: &InOperands<'_>,
        value: &EvalValue<'_>,
        ctx: EvalCtx<'_>,
    ) -> Result<TriBool, SqlError> {
        let InOperands {
            target,
            list,
            moments,
        } = operands;
        let moment = match value {
            EvalValue::Date(days) => Some(i64::from(*days) * MICROS_PER_DAY),
            EvalValue::DateTime(us) => Some(*us),
            _ => None,
        };
        let mut found = TriBool::False;
        for ((item, expr), item_moment) in self.items.iter().zip(list.items).zip(moments) {
            found = found.or(match (moment, item_moment) {
                (Some(a), Some(b)) => TriBool::from_bool(a == *b),
                _ => equals_item(
                    (target, value.reborrow()),
                    (expr, item.reborrow()),
                    list,
                    self.collation,
                    ctx,
                    self.span,
                    None,
                )?,
            });
            if found == TriBool::True {
                break;
            }
        }
        Ok(found)
    }

    pub(super) fn has(&self, value: &EvalValue<'_>, ctx: EvalCtx<'_>) -> Result<TriBool, SqlError> {
        // Most lists hold integers and are asked for one.
        if let (Some(Keys::Ints(keys)), EvalValue::Int(n)) = (&self.keys, value)
            && !self.has_special
        {
            let is_key = i64::try_from(*n).is_ok_and(|n| keys.contains_key(&n));
            return Ok(match is_key {
                true => TriBool::True,
                false if self.has_null => TriBool::Unknown,
                false => TriBool::False,
            });
        }
        if let Some(operands) = &self.operands
            && self.mixes_kinds(value)
        {
            return self.has_by_expression(operands, value, ctx);
        }
        match self.keys.as_ref().map(|keys| keys.find(value)) {
            Some(Found::Key(())) => return Ok(TriBool::True),
            Some(Found::No) if self.has_null => return Ok(TriBool::Unknown),
            Some(Found::No) => return Ok(TriBool::False),
            Some(Found::CannotTell) | None => {}
        }
        let mut found = TriBool::False;
        for item in &self.items {
            found = found.or(compare_eval_values_collated(
                value,
                item,
                BinaryOp::Eq,
                self.collation,
                ctx,
                self.span,
            )?);
            if found == TriBool::True {
                break;
            }
        }
        Ok(found)
    }
}

/// Conditions of which one must be true, where most can only be true for one value of a column.
pub(super) struct Cases<'e> {
    all: Vec<Pred<'e>>,
    column: usize,
    /// For each value of the column: the conditions that need it, in ascending order.
    by_value: Keys<Vec<u32>>,
    /// The other conditions, in ascending order.
    always: Vec<u32>,
}

/// The value that a column must have for `pred` to be true, for each column that has one. A
/// condition that can fail hides the ones after it, since they are not always reached.
fn needed_values<'p>(
    pred: &'p Pred<'_>,
    add: &mut dyn FnMut(usize, EvalValue<'p>, Collation),
) -> bool {
    match pred {
        Pred::And(left, right) => needed_values(left, add) && needed_values(right, add),
        Pred::All(filter) => filter.0.iter().all(|pred| needed_values(pred, add)),
        Pred::IntRange { column, low, high } => {
            if low == high {
                add(*column, EvalValue::Int(*low), Collation::Utf8mb4Bin);
            }
            true
        }
        Pred::IntIn { .. } | Pred::Const(_) => true,
        Pred::Compare {
            op: BinaryOp::Eq,
            left: Node::Column(column),
            right: Node::Const(EvalValue::Text(s)),
            collation,
            ..
        }
        | Pred::Compare {
            op: BinaryOp::Eq,
            left: Node::Const(EvalValue::Text(s)),
            right: Node::Column(column),
            collation,
            ..
        } => {
            add(*column, EvalValue::Text(Cow::Borrowed(s)), *collation);
            // The column may be of a type that does not compare with a string.
            false
        }
        Pred::IsNull(Node::Column(_)) => true,
        Pred::Not(inner) => match &**inner {
            Pred::And(..) | Pred::All(_) => false,
            inner => needed_values(inner, &mut |_, _, _| ()),
        },
        _ => false,
    }
}

/// The disjunction of `all`.
pub(super) fn any_of(all: Vec<Pred<'_>>) -> Pred<'_> {
    if all.len() < MIN_KEYS || u32::try_from(all.len()).is_err() {
        return Pred::Any(all);
    }
    // For each column, type and collation: the conditions that need a value, and that value.
    let mut needed: FastMap<(usize, bool, Collation), Vec<(u32, EvalValue<'_>)>> =
        FastMap::default();
    for (i, pred) in (0..).zip(&all) {
        needed_values(pred, &mut |column, value, collation| {
            let is_text = matches!(value, EvalValue::Text(_));
            let conditions = needed.entry((column, is_text, collation)).or_default();
            if conditions.last().is_none_or(|(last, _)| *last != i) {
                conditions.push((i, value));
            }
        });
    }
    let best = needed
        .iter()
        .filter(|(_, conditions)| conditions.len() >= MIN_KEYS)
        .filter_map(|(&(column, _, collation), conditions)| {
            let keys = Keys::new(
                conditions.iter().map(|(_, value)| value),
                collation,
                |preds: &mut Vec<u32>, n| preds.push(conditions[n].0),
            )?;
            // How many conditions a row need not be compared with if values are equally common.
            let spared = conditions.len() - conditions.len() / keys.len();
            Some((spared, std::cmp::Reverse(column), keys, conditions))
        })
        .max_by_key(|(spared, column, ..)| (*spared, *column));
    let Some((_, std::cmp::Reverse(column), by_value, conditions)) = best else {
        return Pred::Any(all);
    };
    let mut keyed = conditions.iter().map(|(i, _)| *i).peekable();
    let always = (0..)
        .zip(&all)
        .map(|(i, _)| i)
        .filter(|i| keyed.next_if_eq(i).is_none())
        .collect();
    Pred::Cases(Box::new(Cases {
        all,
        column,
        by_value,
        always,
    }))
}

/// Whether one of `preds` is true. Those after the first one that is are not evaluated.
pub(super) fn eval_any<'p, 'e: 'p>(
    preds: impl Iterator<Item = &'p Pred<'e>>,
    row: &RowRef<'_>,
    env: &Env<'_>,
) -> Result<TriBool, SqlError> {
    let mut result = TriBool::False;
    for pred in preds {
        result = result.or(pred.eval(row, env)?);
        if result == TriBool::True {
            break;
        }
    }
    Ok(result)
}

impl Cases<'_> {
    pub(super) fn eval(&self, row: &RowRef<'_>, env: &Env<'_>) -> Result<TriBool, SqlError> {
        let value = match row.int(self.column) {
            Ok(Some(n)) => EvalValue::Int(n.into()),
            Ok(None) => EvalValue::Null,
            Err(NotInt) => row.column(self.column)?,
        };
        let matching = match self.by_value.find(&value) {
            Found::Key(preds) => preds.as_slice(),
            Found::No => &[],
            Found::CannotTell => return eval_any(self.all.iter(), row, env),
        };
        // Both lists are ascending, and so is the order in which conditions are evaluated.
        let (mut matching, mut always) = (matching, self.always.as_slice());
        let in_order = std::iter::from_fn(|| {
            let from = match (matching, always) {
                ([a, ..], [b, ..]) if b < a => &mut always,
                ([], _) => &mut always,
                _ => &mut matching,
            };
            let (first, rest) = from.split_first()?;
            *from = rest;
            Some(&self.all[*first as usize])
        });
        eval_any(in_order, row, env)
    }
}
