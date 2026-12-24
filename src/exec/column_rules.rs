//! Value checks of columns with a character set of their own, `DOUBLE(M,D)` or `UNSIGNED` on a
//! number that is not an integer.

use crate::catalog::{ColumnDef, charset_has};
use crate::error::SqlError;
use crate::types::{ColumnType, DecimalVal, Value};

pub(crate) fn apply(
    value: Value,
    column: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    let Some(extra) = column.extra.as_deref() else {
        return Ok(value);
    };
    if let (Some(collation), Value::Text(text)) = (extra.legacy_collation, &value)
        && !text.chars().all(|c| charset_has(collation, c))
    {
        if strict_mode {
            let bad = text
                .chars()
                .skip_while(|&c| charset_has(collation, c))
                .flat_map(|c| c.to_string().into_bytes())
                .take(6)
                .map(|b| format!("\\x{b:02X}"))
                .collect::<String>();
            return Err(SqlError::type_error(
                format!(
                    "Incorrect string value: '{bad}' for column '{}' at row {row_num}",
                    column.name
                ),
                None,
            ));
        }
        return Ok(Value::Text(
            text.chars()
                .map(|c| if charset_has(collation, c) { c } else { '?' })
                .collect(),
        ));
    }
    let number = match &value {
        Value::Float(v) => *v,
        Value::Float32(v) => f64::from(*v),
        Value::Decimal(v) if extra.unsigned => {
            if !v.to_string().starts_with('-') {
                return Ok(value);
            }
            if strict_mode {
                return Err(SqlError::out_of_range(&column.name, row_num));
            }
            let ColumnType::Decimal { scale, .. } = column.col_type else {
                return Ok(value);
            };
            return Ok(Value::Decimal(DecimalVal::new(0, scale)));
        }
        _ => return Ok(value),
    };
    let mut checked = number;
    if let Some((m, d)) = extra.float_scale {
        let factor = 10f64.powi(i32::from(d));
        // MySQL rounds the fraction by itself, so that the whole part does not disturb the tie.
        let whole = checked.floor();
        let rounded = whole + ((checked - whole) * factor).round_ties_even() / factor;
        if rounded.is_finite() {
            checked = rounded;
        }
        let limit = 10f64.powi(i32::from(m) - i32::from(d));
        if checked.abs() >= limit {
            if strict_mode {
                return Err(SqlError::out_of_range(&column.name, row_num));
            }
            checked = (limit - 1.0 / factor).copysign(checked);
        }
    }
    if extra.unsigned && checked < 0.0 {
        if strict_mode {
            return Err(SqlError::out_of_range(&column.name, row_num));
        }
        checked = 0.0;
    }
    Ok(match value {
        Value::Float32(_) => Value::Float32(checked as f32),
        _ => Value::Float(checked),
    })
}
