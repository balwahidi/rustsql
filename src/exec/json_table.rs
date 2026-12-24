//! `JSON_TABLE`: a derived table whose rows are read from a document.
//!
//! The parser makes it a lateral derived table with one projected expression, the document, so
//! references to earlier tables work as in any other derived table.

use super::*;
use crate::ast::{JsonTable, JsonTableColumn, JsonTableOn, JsonTableValue};
use crate::json::JsonPath;

fn column_def(name: &str, v: &JsonTableValue) -> ColumnDef {
    ColumnDef {
        name: name.to_owned(),
        col_type: v.col_type,
        temporal_fsp: v.fsp,
        not_null: false,
        primary_key: false,
        auto_increment: false,
        default_current_timestamp: false,
        default_current_timestamp_fsp: 0,
        collation: Collation::Utf8mb4Bin,
        zerofill: false,
        display_width: None,
        enum_values: v.members.clone(),
        generated: None,
        extra: None,
    }
}

fn metas(columns: &[JsonTableColumn], out: &mut Vec<TypedCol>) {
    for column in columns {
        let meta = match column {
            JsonTableColumn::Ordinality(name) => {
                ColumnMeta::new(name.as_str(), "", ColumnType::BigIntUnsigned, false, false)
            }
            JsonTableColumn::Value(name, v) => {
                let mut meta = ColumnMeta::new(name.as_str(), "", v.col_type, false, false);
                if v.fsp > 0 {
                    meta.decimals = v.fsp;
                }
                meta
            }
            JsonTableColumn::Nested(_, inner) => {
                metas(inner, out);
                continue;
            }
        };
        let derived_collation = if meta.col_type.is_text_like() {
            DerivedCollation::new(Collation::Utf8mb4Bin, Coercibility::Implicit)
        } else {
            DerivedCollation::new(Collation::Binary, Coercibility::Numeric)
        };
        out.push(TypedCol {
            meta,
            is_untyped_null: false,
            derived_collation,
        });
    }
}

/// The columns of the table, in the order they are written.
pub(super) fn columns(table: &JsonTable) -> Vec<TypedCol> {
    let mut out = Vec::new();
    metas(&table.columns, &mut out);
    out
}

fn width(columns: &[JsonTableColumn]) -> usize {
    columns
        .iter()
        .map(|c| match c {
            JsonTableColumn::Nested(_, inner) => width(inner),
            _ => 1,
        })
        .sum()
}

struct Run {
    span: Span,
    rows: usize,
}

fn no_value(column: &str, errno: u16, message: &str, span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::TypeError,
        errno,
        "22035",
        format!("{message} column '{column}'"),
        Some(span),
    )
}

impl Run {
    fn find<'d>(&self, doc: &'d JsonValue, path: &str) -> Result<Vec<&'d JsonValue>, SqlError> {
        let path: JsonPath = parse_json_path(path, Some(self.span))?;
        let mut out = Vec::new();
        crate::json::eval_path(doc, &path, &mut out, Some(self.span))?;
        Ok(out)
    }

    fn convert(&self, v: &JsonValue, column: &ColumnDef) -> Result<Value, SqlError> {
        if matches!(v, JsonValue::Null) {
            return Ok(Value::Null);
        }
        let value = if column.col_type == ColumnType::Json {
            EvalValue::Json(Cow::Owned(v.to_canonical_string()))
        } else {
            match v {
                JsonValue::String(s) => EvalValue::Text(Cow::Borrowed(s.as_str())),
                JsonValue::Bool(b) if !column.col_type.is_text_like() => {
                    EvalValue::Int(i128::from(*b))
                }
                JsonValue::Int(n) => EvalValue::Int(i128::from(*n)),
                JsonValue::UInt(n) => EvalValue::Int(i128::from(*n)),
                JsonValue::Double(f) => EvalValue::Float(*f),
                JsonValue::Array(_) | JsonValue::Object(_) => {
                    return Err(no_value(
                        &column.name,
                        3665,
                        "Can't store an array or an object in the scalar",
                        self.span,
                    ));
                }
                other => EvalValue::Text(Cow::Owned(other.to_canonical_string())),
            }
        };
        coerce_for_column(value, column, self.rows + 1, true)
    }

    fn on(
        &self,
        action: &JsonTableOn,
        column: &ColumnDef,
        error: SqlError,
    ) -> Result<Value, SqlError> {
        match action {
            JsonTableOn::Null => Ok(Value::Null),
            JsonTableOn::Error => Err(error),
            JsonTableOn::Default(raw) => {
                let v = parse_json(raw, Some(self.span))?;
                self.convert(&v, column)
            }
        }
    }

    fn value(&self, node: &JsonValue, name: &str, v: &JsonTableValue) -> Result<Value, SqlError> {
        let column = column_def(name, v);
        let found = self.find(node, &v.path)?;
        if v.exists {
            let exists = EvalValue::Int(i128::from(!found.is_empty()));
            return coerce_for_column(exists, &column, self.rows + 1, true);
        }
        let many = || {
            no_value(
                name,
                3665,
                "Can't store an array or an object in the scalar",
                self.span,
            )
        };
        match found.as_slice() {
            [] => {
                let missing = no_value(name, 3665, "Missing value for JSON_TABLE", self.span);
                self.on(&v.on_empty, &column, missing)
            }
            [one] => match self.convert(one, &column) {
                Ok(value) => Ok(value),
                Err(e) => self.on(&v.on_error, &column, e),
            },
            found if column.col_type == ColumnType::Json => {
                let all = JsonValue::Array(found.iter().map(|&v| v.clone()).collect());
                self.convert(&all, &column)
            }
            _ => self.on(&v.on_error, &column, many()),
        }
    }

    /// The rows one match of a path gives for `columns`; `ordinal` numbers the match.
    fn rows(
        &mut self,
        node: &JsonValue,
        columns: &[JsonTableColumn],
        ordinal: u64,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        let mut base = Vec::with_capacity(width(columns));
        let mut nested = Vec::new();
        for column in columns {
            match column {
                JsonTableColumn::Ordinality(_) => base.push(Value::UInt(ordinal)),
                JsonTableColumn::Value(name, v) => base.push(self.value(node, name, v)?),
                JsonTableColumn::Nested(path, inner) => {
                    nested.push((base.len(), path, inner));
                    base.resize(base.len() + width(inner), Value::Null);
                }
            }
        }
        let mut out = Vec::new();
        for (at, path, inner) in nested {
            for (i, found) in self.find(node, path)?.into_iter().enumerate() {
                for part in self.rows(found, inner, i as u64 + 1)? {
                    let mut row = base.clone();
                    row.splice(at..at + part.len(), part);
                    out.push(row);
                    self.rows += 1;
                    if self.rows > MAX_JSON_TABLE_ROWS {
                        return Err(SqlError::limit_exceeded(
                            format!("JSON_TABLE gives more than {MAX_JSON_TABLE_ROWS} rows"),
                            Some(self.span),
                        ));
                    }
                }
            }
        }
        if out.is_empty() {
            out.push(base);
        }
        Ok(out)
    }
}

const MAX_JSON_TABLE_ROWS: usize = 1_000_000;

/// The rows of the table for the document the projection of its query gave.
pub(super) fn rows(
    table: &JsonTable,
    document: Option<&Value>,
    span: Span,
    ctx: EvalCtx<'_>,
) -> Result<Vec<Vec<Value>>, SqlError> {
    let doc = match document {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Json(s)) => parse_json(s, Some(span))?,
        Some(Value::Text(s)) => parse_json(s, Some(span)).map_err(|e| {
            SqlError::invalid_json_text_in_param(
                format!(
                    "Invalid JSON text in argument 1 to function json_table: {}",
                    e.message
                ),
                Some(span),
            )
        })?,
        Some(_) => return Err(SqlError::invalid_json_data_type(Some(span))),
    };
    let mut run = Run { span, rows: 0 };
    let mut out = Vec::new();
    for (i, found) in run.find(&doc, &table.path)?.into_iter().enumerate() {
        ctx.check_cancelled()?;
        out.extend(run.rows(found, &table.columns, i as u64 + 1)?);
        run.rows = out.len();
    }
    Ok(out)
}
