//! SQL values that are put into a JSON document.

use super::*;
use crate::types::{LOB_MEDIUM, LOB_TINY};

/// MySQL's number of a type, which a document keeps with a binary string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BinaryType(u8);

impl BinaryType {
    const VAR_STRING: Self = Self(15);
    const BIT: Self = Self(16);
    const TINY_BLOB: Self = Self(249);
    const MEDIUM_BLOB: Self = Self(250);
    const LONG_BLOB: Self = Self(251);
    const BLOB: Self = Self(252);
    const STRING: Self = Self(254);

    fn of_column(column: &ColumnDef) -> Self {
        match (column.col_type, column.display_width) {
            (ColumnType::Bit(_), _) => Self::BIT,
            (ColumnType::Binary(_), _) => Self::STRING,
            (ColumnType::Blob, Some(LOB_TINY)) => Self::TINY_BLOB,
            (ColumnType::Blob, Some(LOB_MEDIUM)) => Self::MEDIUM_BLOB,
            (ColumnType::Blob, Some(LOB_LONG)) => Self::LONG_BLOB,
            (ColumnType::Blob, _) => Self::BLOB,
            _ => Self::VAR_STRING,
        }
    }

    /// The type of the binary strings that `expr` gives.
    pub(super) fn of(expr: &Expr<'_>, scope: Option<&QueryScope>) -> Self {
        match &expr.kind {
            ExprKind::Column { .. } => window_column(expr, scope)
                .and_then(|index| find_col_def_by_global(scope?, index))
                .map_or(Self::VAR_STRING, |(_, column)| Self::of_column(column)),
            ExprKind::UserVar(_) => Self::MEDIUM_BLOB,
            ExprKind::Aggregate {
                func: AggFunc::Min | AggFunc::Max,
                args,
                ..
            } => args
                .first()
                .map_or(Self::VAR_STRING, |arg| Self::of(arg, scope)),
            // Text next to a `BLOB` column.
            ExprKind::FuncCall { name, args }
                if name.eq_ignore_ascii_case("CONCAT")
                    && args.iter().any(|arg| {
                        matches!(arg.kind, ExprKind::Column { .. })
                            && Self::of(arg, scope).is_blob()
                    }) =>
            {
                Self::MEDIUM_BLOB
            }
            _ => Self::VAR_STRING,
        }
    }

    fn is_blob(self) -> bool {
        (Self::TINY_BLOB.0..=Self::BLOB.0).contains(&self.0)
    }
}

/// Bytes are not text: MySQL keeps them as an opaque value.
fn opaque(bytes: &[u8], binary_type: BinaryType) -> JsonValue {
    JsonValue::String(format!(
        "base64:type{}:{}",
        binary_type.0,
        functions::encode_base64(bytes).replace('\n', "")
    ))
}

/// The value that `expr` gave, as a part of a document.
pub(super) fn of_expr(
    expr: &Expr<'_>,
    value: &EvalValue<'_>,
    scope: Option<&QueryScope>,
) -> Result<JsonValue, SqlError> {
    let bits;
    let bytes = match value {
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => b.as_ref(),
        EvalValue::Bit { value, width } => {
            bits = crate::types::bit_to_be_bytes(*value, *width);
            &bits
        }
        value => return of_value(value, expr.span),
    };
    Ok(opaque(bytes, BinaryType::of(expr, scope)))
}

/// The same for an argument whose [`BinaryType`] is known.
pub(super) fn of_typed(
    value: &EvalValue<'_>,
    binary_type: BinaryType,
    span: Span,
) -> Result<JsonValue, SqlError> {
    match value {
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => Ok(opaque(b, binary_type)),
        EvalValue::Bit { value, width } => Ok(opaque(
            &crate::types::bit_to_be_bytes(*value, *width),
            binary_type,
        )),
        value => of_value(value, span),
    }
}

/// A value of a place without a column, as a part of a document.
pub(super) fn of_value(val: &EvalValue<'_>, span: Span) -> Result<JsonValue, SqlError> {
    let double = |f: f64| {
        if f.is_finite() {
            Ok(JsonValue::Double(normalize_f64(f)))
        } else {
            Err(SqlError::invalid_json_text(
                "Invalid JSON number (NaN/Inf)",
                Some(span),
            ))
        }
    };
    Ok(match val {
        EvalValue::Null => JsonValue::Null,
        EvalValue::Bool(b) => JsonValue::Bool(*b),
        EvalValue::Int(n) => match (i64::try_from(*n), u64::try_from(*n)) {
            (Ok(n), _) => JsonValue::Int(n),
            (_, Ok(n)) => JsonValue::UInt(n),
            _ => JsonValue::Double(*n as f64),
        },
        EvalValue::UInt(u) => i64::try_from(*u).map_or(JsonValue::UInt(*u), JsonValue::Int),
        EvalValue::Year(y) => JsonValue::Int(i64::from(*y)),
        EvalValue::Enum { label, .. } | EvalValue::Set { label, .. } => {
            JsonValue::String(label.as_ref().to_owned())
        }
        // Temporal values carry six fractional digits into a document.
        EvalValue::Time(us) => {
            JsonValue::String(functions::datetime::with_precision(format_time(*us), 6))
        }
        EvalValue::Float32(f) => double(f64::from(*f))?,
        EvalValue::Float(f) => double(*f)?,
        EvalValue::Decimal(d) => {
            let d = d.unpadded();
            match d.small().and_then(|n| i64::try_from(n).ok()) {
                Some(n) if d.scale() == 0 => JsonValue::Int(n),
                _ => JsonValue::Decimal(d),
            }
        }
        EvalValue::Date(days) => JsonValue::String(format_date(*days)),
        EvalValue::DateTime(us) => {
            JsonValue::String(functions::datetime::with_precision(format_datetime(*us), 6))
        }
        EvalValue::Text(s) => JsonValue::String(s.as_ref().to_owned()),
        EvalValue::Json(s) => parse_document(s, Some(span))?,
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => opaque(b, BinaryType::VAR_STRING),
        // Compared with a document, a `BIT` is its number.
        EvalValue::Bit { value, .. } => {
            i64::try_from(*value).map_or(JsonValue::UInt(*value), JsonValue::Int)
        }
    })
}
