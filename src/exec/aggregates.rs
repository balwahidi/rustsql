//! `STD`, `VARIANCE` and the bit aggregates. Each row gives a state, and states combine
//! associatively, so the same code serves groups and moving window frames.

use super::*;
use crate::ast::StatFunc;

#[derive(Clone, Debug)]
pub(super) enum Stat {
    /// The count, the mean and the sum of squared distances from it.
    Spread {
        n: u64,
        mean: f64,
        m2: f64,
    },
    Bits(u64),
    /// A bit aggregate of binary strings, which are all of one length.
    ByteBits(Vec<u8>),
}

fn bit_op(func: StatFunc, a: u64, b: u64) -> u64 {
    match func {
        StatFunc::BitAnd => a & b,
        StatFunc::BitOr => a | b,
        _ => a ^ b,
    }
}

fn is_bit(func: StatFunc) -> bool {
    matches!(func, StatFunc::BitAnd | StatFunc::BitOr | StatFunc::BitXor)
}

/// The state of one row, `None` for `NULL`.
pub(super) fn state(
    func: StatFunc,
    arg: &Expr<'_>,
    v: &EvalValue<'_>,
    ctx: EvalCtx<'_>,
) -> Option<Stat> {
    if matches!(v, EvalValue::Null) {
        return None;
    }
    if !is_bit(func) {
        let x = functions::double_of(arg, v, ctx);
        return Some(Stat::Spread {
            n: 1,
            mean: x,
            m2: 0.0,
        });
    }
    Some(match v {
        EvalValue::Bytes(b) if !matches!(arg.kind, ExprKind::HexLit(_) | ExprKind::BitLit(..)) => {
            Stat::ByteBits(b.to_vec())
        }
        EvalValue::Bytes(b) => Stat::Bits(b.iter().fold(0, |acc, &b| acc << 8 | u64::from(b))),
        EvalValue::Int(n) => Stat::Bits(*n as u64),
        EvalValue::UInt(n) => Stat::Bits(*n),
        EvalValue::Bit { value, .. } => Stat::Bits(*value),
        EvalValue::Decimal(d) => Stat::Bits(d.to_i128_rounded() as u64),
        v => Stat::Bits(functions::double_of(arg, v, ctx).round_ties_even() as i128 as u64),
    })
}

pub(super) fn combine(func: StatFunc, a: &Stat, b: &Stat) -> Stat {
    match (a, b) {
        // One more value: the recurrence MySQL uses, so that the last digit agrees.
        (
            &Stat::Spread { n, mean, m2 },
            &Stat::Spread {
                n: 1,
                mean: x,
                m2: _,
            },
        ) => {
            let next = mean + (x - mean) / (n + 1) as f64;
            Stat::Spread {
                n: n + 1,
                mean: next,
                m2: m2 + (x - mean) * (x - next),
            }
        }
        (
            &Stat::Spread { n, mean, m2 },
            &Stat::Spread {
                n: n2,
                mean: mean2,
                m2: more,
            },
        ) => {
            let total = n + n2;
            let delta = mean2 - mean;
            let share = n2 as f64 / total as f64;
            Stat::Spread {
                n: total,
                mean: mean + delta * share,
                m2: m2 + more + delta * delta * n as f64 * share,
            }
        }
        (&Stat::Bits(a), &Stat::Bits(b)) => Stat::Bits(bit_op(func, a, b)),
        (Stat::ByteBits(a), Stat::ByteBits(b)) => Stat::ByteBits(
            a.iter()
                .zip(b)
                .map(|(&a, &b)| bit_op(func, u64::from(a), u64::from(b)) as u8)
                .collect(),
        ),
        (a, _) => a.clone(),
    }
}

/// Adds the state of one more row to `total`.
pub(super) fn add(
    func: StatFunc,
    total: &mut Option<Stat>,
    row: Option<Stat>,
    span: Span,
) -> Result<(), SqlError> {
    let Some(row) = row else { return Ok(()) };
    *total = Some(match total {
        None => row,
        Some(total) => {
            if let (Stat::ByteBits(a), Stat::ByteBits(b)) = (&*total, &row)
                && a.len() != b.len()
            {
                return Err(SqlError::new(
                    ErrorCategory::TypeError,
                    3513,
                    "HY000",
                    "Binary operands of bitwise operators must be of equal length",
                    Some(span),
                ));
            }
            combine(func, total, &row)
        }
    });
    Ok(())
}

/// The result over the rows of `total`. `width` is the length of a binary argument, for the
/// value of an empty group.
pub(super) fn finish(
    func: StatFunc,
    total: Option<&Stat>,
    width: Option<u32>,
) -> EvalValue<'static> {
    let binary = |b: Vec<u8>| EvalValue::Bytes(Cow::Owned(b));
    match total {
        Some(&Stat::Spread { n, m2, .. }) => {
            let sample = matches!(func, StatFunc::VarSamp | StatFunc::StdSamp);
            if sample && n < 2 {
                return EvalValue::Null;
            }
            let variance = m2 / (n - u64::from(sample)) as f64;
            EvalValue::Float(match func {
                StatFunc::StdPop | StatFunc::StdSamp => variance.sqrt(),
                _ => variance,
            })
        }
        Some(&Stat::Bits(b)) => EvalValue::UInt(b),
        Some(Stat::ByteBits(b)) => binary(b.clone()),
        None if !is_bit(func) => EvalValue::Null,
        None => {
            let all = func == StatFunc::BitAnd;
            match width {
                Some(w) => binary(vec![if all { 0xff } else { 0 }; w.min(512) as usize]),
                None => EvalValue::UInt(if all { u64::MAX } else { 0 }),
            }
        }
    }
}

/// One value per row of a partition, for an aggregate over the frames `bounds`. `inputs` holds
/// the values of `args` for each row.
pub(super) fn over_frames(
    func: AggFunc,
    args: &[Expr<'_>],
    inputs: &[Vec<EvalValue<'static>>],
    bounds: &[Option<(usize, usize)>],
    width: Option<u32>,
    scope: Option<&QueryScope>,
    ctx: EvalCtx<'_>,
) -> Result<Vec<Value>, SqlError> {
    let span = args.first().map_or(Span::new(0, 0, 1, 1), |a| a.span);
    let mut out = Vec::with_capacity(bounds.len());
    if let AggFunc::Stat(stat) = func {
        let states: Vec<Option<Stat>> = inputs
            .iter()
            .map(|row| state(stat, &args[0], &row[0], ctx))
            .collect();
        // Refuses binary strings of different lengths, as for a group.
        let mut all = None;
        for row in &states {
            add(stat, &mut all, row.clone(), span)?;
        }
        let merge = |a: &Option<Stat>, b: &Option<Stat>| match (a, b) {
            (Some(a), Some(b)) => Some(combine(stat, a, b)),
            (a, b) => a.clone().or_else(|| b.clone()),
        };
        let mut window: SlidingWindowAgg<Option<Stat>> = SlidingWindowAgg::new();
        for (i, frame) in bounds.iter().enumerate() {
            if (i & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let total = match *frame {
                Some((lo, hi)) => {
                    if lo < window.win_lo || lo >= window.win_hi || hi + 1 < window.win_hi {
                        window.clear_at(lo);
                    } else {
                        while window.win_lo < lo {
                            window.pop_front(&merge);
                        }
                    }
                    while window.win_hi <= hi {
                        window.push(states[window.win_hi].clone(), &merge);
                    }
                    window.query(&merge).flatten()
                }
                None => None,
            };
            out.push(finish(stat, total.as_ref(), width).to_sql_value(span)?);
        }
        return Ok(out);
    }
    // A document of every frame: the work is the size of the result, as in MySQL.
    let object = func == AggFunc::JsonObjectAgg;
    let binary_type = json_value::BinaryType::of(&args[usize::from(object)], scope);
    let mut values = Vec::with_capacity(inputs.len());
    for row in inputs {
        values.push(if object {
            if matches!(row[0], EvalValue::Null) {
                return Err(SqlError::json_null_member_name(Some(span)));
            }
            (
                eval_value_to_string(&row[0]),
                json_value::of_typed(&row[1], binary_type, args[1].span)?,
            )
        } else {
            (
                String::new(),
                json_value::of_typed(&row[0], binary_type, span)?,
            )
        });
    }
    let mut work = 0usize;
    for frame in bounds {
        ctx.check_cancelled()?;
        let Some((lo, hi)) = *frame else {
            out.push(Value::Null);
            continue;
        };
        let rows = &values[lo..=hi];
        work = work.saturating_add(rows.len());
        if work > 20_000_000 {
            return Err(SqlError::limit_exceeded(
                "The frames of a JSON window function are too large".to_owned(),
                Some(span),
            ));
        }
        let document = if object {
            JsonValue::Object(
                rows.iter()
                    .map(|(k, v)| (JsonKey(k.clone()), v.clone()))
                    .collect(),
            )
        } else {
            JsonValue::Array(rows.iter().map(|(_, v)| v.clone()).collect())
        };
        out.push(Value::Json(document.to_canonical_string().into()));
    }
    Ok(out)
}
