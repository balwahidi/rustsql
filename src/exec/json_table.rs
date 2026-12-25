//! `JSON_TABLE`: a derived table whose rows are read from a document.
//!
//! The parser makes it a lateral derived table with one projected expression, the document, so
//! references to earlier tables work as in any other derived table.

use std::sync::{Arc, OnceLock};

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

/// What is the same for every document of a `JSON_TABLE`: its paths, columns and default values.
#[derive(Debug)]
pub struct Plan {
    path: JsonPath,
    columns: Vec<Column>,
}

/// A [`Plan`] that a statement keeps once it is made.
#[derive(Debug, Clone, Default)]
pub struct JsonTablePlan(OnceLock<Arc<Plan>>);

impl PartialEq for JsonTablePlan {
    /// It follows from the rest of the statement.
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for JsonTablePlan {}

#[derive(Debug)]
enum Column {
    Ordinality,
    Value(Box<ValueColumn>),
    Nested {
        path: JsonPath,
        columns: Vec<Column>,
        width: usize,
    },
}

#[derive(Debug)]
struct ValueColumn {
    target: Target,
    path: JsonPath,
    exists: bool,
    on_empty: On,
    on_error: On,
}

/// What values are converted to.
#[derive(Debug)]
struct Target {
    def: ColumnDef,
    /// Fraction digits that a time is rounded to. `def` has room for all of them.
    fsp: u8,
}

#[derive(Debug)]
enum On {
    Error,
    Value(Value),
}

/// Whether the document can be calculated without a query around it.
pub(super) fn is_per_row(expr: &Expr<'_>) -> bool {
    !scan::expr_any(expr, &|kind| {
        matches!(
            kind,
            ExprKind::Aggregate { .. }
                | ExprKind::GroupConcat { .. }
                | ExprKind::Window { .. }
                | ExprKind::ScalarSubquery(_)
                | ExprKind::Exists { .. }
                | ExprKind::InSubquery { .. }
                | ExprKind::QuantifiedSubquery { .. }
                | ExprKind::MatchAgainst { .. }
        )
    })
}

fn width(columns: &[Column]) -> usize {
    columns
        .iter()
        .map(|c| match c {
            Column::Nested { width, .. } => *width,
            _ => 1,
        })
        .sum()
}

fn plan(table: &JsonTable, span: Span) -> Result<Arc<Plan>, SqlError> {
    if let Some(plan) = table.plan.0.get() {
        return Ok(Arc::clone(plan));
    }
    let plan = Arc::new(Plan {
        path: parse_json_path(&table.path, Some(span))?,
        columns: plan_columns(&table.columns, span)?,
    });
    Ok(Arc::clone(table.plan.0.get_or_init(|| plan)))
}

fn plan_columns(columns: &[JsonTableColumn], span: Span) -> Result<Vec<Column>, SqlError> {
    let planned = columns.iter().map(|column| {
        Ok(match column {
            JsonTableColumn::Ordinality(_) => Column::Ordinality,
            JsonTableColumn::Value(name, v) => {
                let mut def = column_def(name, v);
                def.temporal_fsp = 6;
                let target = Target { def, fsp: v.fsp };
                Column::Value(Box::new(ValueColumn {
                    path: parse_json_path(&v.path, Some(span))?,
                    exists: v.exists,
                    on_empty: plan_action(&v.on_empty, &target, span)?,
                    on_error: plan_action(&v.on_error, &target, span)?,
                    target,
                }))
            }
            JsonTableColumn::Nested(path, inner) => {
                let columns = plan_columns(inner, span)?;
                Column::Nested {
                    path: parse_json_path(path, Some(span))?,
                    width: width(&columns),
                    columns,
                }
            }
        })
    });
    planned.collect()
}

fn plan_action(action: &JsonTableOn, target: &Target, span: Span) -> Result<On, SqlError> {
    Ok(match action {
        JsonTableOn::Null => On::Value(Value::Null),
        JsonTableOn::Error => On::Error,
        JsonTableOn::Default(raw) => {
            let v =
                parse_json(raw, Some(span)).map_err(|e| invalid_text("JSON_TABLE", &e, span))?;
            On::Value(convert(&v, target, span).map_err(|stop| match stop {
                Stop::Error(e) => e,
                Stop::Malformed => SqlError::invalid_json_text(raw.as_str(), Some(span)),
            })?)
        }
    })
}

fn invalid_text(function: &str, error: &SqlError, span: Span) -> SqlError {
    SqlError::invalid_json_text_in_param(
        format!(
            "Invalid JSON text in argument 1 to function {function}: {}",
            error.message
        ),
        Some(span),
    )
}

/// Why a table could not be read.
enum Stop {
    Error(SqlError),
    /// The text of the document is not what [`crate::json`] writes, so it has to be parsed.
    Malformed,
}

impl From<SqlError> for Stop {
    fn from(error: SqlError) -> Self {
        Self::Error(error)
    }
}

/// What a value of a document is to a column that is not `JSON`.
enum Content<'d> {
    Null,
    Bool(bool),
    Int(i128),
    /// The number and how JSON writes it.
    Real(f64, Cow<'d, str>),
    Decimal(DecimalVal, Cow<'d, str>),
    Text(Cow<'d, str>),
    Container,
}

/// A value of a document: a part of its tree, or of its text.
trait Node<'d>: Copy {
    fn find(self, path: &JsonPath, out: &mut Vec<Self>, span: Span) -> Result<(), Stop>;
    fn content(self) -> Result<Content<'d>, Stop>;
    fn text(self) -> Cow<'d, str>;
}

impl<'d> Node<'d> for &'d JsonValue {
    fn find(self, path: &JsonPath, out: &mut Vec<Self>, span: Span) -> Result<(), Stop> {
        crate::json::eval_path(self, path, out, Some(span))?;
        Ok(())
    }

    fn content(self) -> Result<Content<'d>, Stop> {
        Ok(match self {
            JsonValue::Null => Content::Null,
            JsonValue::Bool(b) => Content::Bool(*b),
            JsonValue::Int(n) => Content::Int(i128::from(*n)),
            JsonValue::UInt(n) => Content::Int(i128::from(*n)),
            JsonValue::Double(f) => Content::Real(*f, self.text()),
            JsonValue::Decimal(d) => Content::Decimal(*d, self.text()),
            JsonValue::String(s) => Content::Text(Cow::Borrowed(s)),
            JsonValue::Array(_) | JsonValue::Object(_) => Content::Container,
        })
    }

    fn text(self) -> Cow<'d, str> {
        Cow::Owned(self.to_canonical_string())
    }
}

impl<'d> Node<'d> for &'d str {
    fn find(self, path: &JsonPath, out: &mut Vec<Self>, _: Span) -> Result<(), Stop> {
        crate::json::texts_at_path(self, path, out).ok_or(Stop::Malformed)
    }

    fn content(self) -> Result<Content<'d>, Stop> {
        let bytes = self.as_bytes();
        Ok(match bytes.first() {
            Some(b'"') if bytes.len() > 1 && !bytes.contains(&b'\\') => {
                Content::Text(Cow::Borrowed(&self[1..self.len() - 1]))
            }
            Some(b'[' | b'{') => Content::Container,
            _ if bytes.len() < 19 && bytes.iter().all(u8::is_ascii_digit) => {
                Content::Int(bytes.iter().fold(0, |n, d| n * 10 + i128::from(d - b'0')))
            }
            _ => match parse_document(self, None).map_err(|_| Stop::Malformed)? {
                JsonValue::Null => Content::Null,
                JsonValue::Bool(b) => Content::Bool(b),
                JsonValue::Int(n) => Content::Int(i128::from(n)),
                JsonValue::UInt(n) => Content::Int(i128::from(n)),
                JsonValue::Double(f) => Content::Real(f, Cow::Borrowed(self)),
                JsonValue::Decimal(d) => Content::Decimal(d, Cow::Borrowed(self)),
                JsonValue::String(s) => Content::Text(Cow::Owned(s)),
                _ => return Err(Stop::Malformed),
            },
        })
    }

    fn text(self) -> Cow<'d, str> {
        Cow::Borrowed(self)
    }
}

/// An error about column `column` of the table.
fn column_error(errno: u16, state: &'static str, message: String, span: Span) -> SqlError {
    SqlError::new(ErrorCategory::TypeError, errno, state, message, Some(span))
}

const MANY_VALUES_ERRNO: u16 = 3666;

fn many_values(column: &str, span: Span) -> SqlError {
    let message =
        format!("Can't store an array or an object in the scalar JSON_TABLE column '{column}'");
    column_error(MANY_VALUES_ERRNO, "2203F", message, span)
}

fn out_of_range(column: &str, span: Span) -> SqlError {
    let message = format!("Value is out of range for JSON_TABLE's column '{column}'");
    column_error(3669, "22003", message, span)
}

/// MySQL gives row 1, whatever row it is.
fn invalid_cast(kind: &str, column: &str, span: Span) -> SqlError {
    let message = format!("Invalid JSON value for CAST to {kind} from column {column} at row 1");
    column_error(3156, "22018", message, span)
}

/// A value of the document as a column holds it.
fn convert<'d>(node: impl Node<'d>, target: &Target, span: Span) -> Result<Value, Stop> {
    use ColumnType as T;
    let Target { def, fsp } = target;
    let content = node.content()?;
    if matches!(content, Content::Null) {
        return Ok(Value::Null);
    }
    if def.col_type == T::Json {
        return Ok(Value::Json(node.text().into()));
    }
    let col_type = def.col_type;
    let invalid = |kind| Stop::Error(invalid_cast(kind, &def.name, span));
    let is_integer = col_type.is_integer() || matches!(col_type, T::Year | T::Bit(_));
    let as_written =
        col_type.is_text_like() || matches!(col_type, T::Binary(_) | T::VarBinary(_) | T::Blob);
    let is_date = matches!(col_type, T::Date | T::DateTime | T::Timestamp);
    let is_member = matches!(col_type, T::Enum | T::Set);
    // A number for these is the string it is written like.
    let as_written = as_written || is_date || is_member;
    let too_large = || {
        let message = format!(
            "Out of range JSON value for CAST to INTEGER from column {} at row 1",
            def.name
        );
        Err(column_error(3155, "22003", message, span).into())
    };
    let value = match content {
        Content::Null => return Ok(Value::Null),
        Content::Container => return Err(many_values(&def.name, span).into()),
        Content::Bool(_) if col_type == T::Time => {
            return Err(out_of_range(&def.name, span).into());
        }
        Content::Bool(b) if !as_written || is_date => EvalValue::Int(i128::from(b)),
        Content::Bool(b) => EvalValue::Text(Cow::Borrowed(if b { "true" } else { "false" })),
        Content::Int(n) => match (col_type, i32::try_from(n)) {
            (T::Int, Ok(n)) => return Ok(Value::Int(n)),
            _ if as_written => EvalValue::Text(Cow::Owned(n.to_string())),
            _ => EvalValue::Int(n),
        },
        Content::Real(_, text) | Content::Decimal(_, text) if as_written => EvalValue::Text(text),
        Content::Real(f, _) if is_integer => {
            let n = f.round_ties_even();
            if !(-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&n) {
                return too_large();
            }
            EvalValue::Int(n as i128)
        }
        Content::Real(f, _) => EvalValue::Float(f),
        Content::Decimal(d, _) if is_integer => match i64::try_from(d.to_i128_rounded()) {
            Ok(n) => EvalValue::Int(n.into()),
            Err(_) => return too_large(),
        },
        Content::Decimal(d, _) => EvalValue::Decimal(d),
        Content::Text(s) if is_integer => match s.trim_ascii_start().parse::<i128>() {
            Ok(n) => EvalValue::Int(n),
            Err(_) => return Err(invalid("INTEGER")),
        },
        Content::Text(s) if matches!(col_type, T::Double | T::Float) => {
            let number = convert::number_prefix(&s);
            if number.rest || s.ends_with([' ', '\t', '\n', '\r']) {
                return Err(invalid("DOUBLE"));
            }
            EvalValue::Float(number.value)
        }
        Content::Text(s) if matches!(col_type, T::Decimal { .. }) => {
            let number = convert::number_prefix(&s);
            if number.rest || number.digits.is_empty() {
                return Err(invalid("DECIMAL"));
            }
            EvalValue::Text(Cow::Owned(number.digits.to_owned()))
        }
        // The part of a string that is a time is enough, but there has to be one.
        Content::Text(s) if col_type == T::Time => match crate::temporal::parse_time(&s) {
            Some(t) if t.micros.abs() < crate::temporal::MAX_TIME || !t.truncated => {
                EvalValue::Time(t.micros)
            }
            _ => return Err(out_of_range(&def.name, span).into()),
        },
        Content::Text(s) => EvalValue::Text(s),
    };
    // MySQL only looks for the number of a member in short strings. A longer one that is no label is
    // the empty member, without an error.
    let longest = if col_type == T::Enum { 5 } else { 21 };
    if is_member && matches!(&value, EvalValue::Text(s) if s.trim_end_matches(' ').len() > longest)
    {
        return Ok(coerce_for_column(value, def, 1, false)?);
    }
    let stored = coerce_for_column(value, def, 1, true)
        .map_err(|_| Stop::Error(out_of_range(&def.name, span)))?;
    Ok(match stored {
        Value::DateTime(us) => Value::DateTime(functions::datetime::round_to(us, *fsp)),
        Value::Time(us) => Value::Time(functions::datetime::round_to(us, *fsp)),
        other => other,
    })
}

/// The rows of one document.
struct Run {
    span: Span,
    rows: usize,
}

impl Run {
    /// A row of the columns, and where the values of nested paths go in it.
    fn row<'d, 'p, N: Node<'d>>(
        &self,
        node: N,
        columns: &'p [Column],
        ordinal: u64,
        nested: &mut Vec<(usize, &'p Column)>,
        found: &mut Vec<N>,
    ) -> Result<Vec<Value>, Stop> {
        let mut row = Vec::with_capacity(width(columns));
        for column in columns {
            match column {
                Column::Ordinality => row.push(Value::UInt(ordinal)),
                Column::Value(column) => row.push(self.value(node, column, found)?),
                Column::Nested { width, .. } => {
                    nested.push((row.len(), column));
                    row.resize(row.len() + width, Value::Null);
                }
            }
        }
        Ok(row)
    }

    /// The value of a column. `found` is scratch space.
    fn value<'d, N: Node<'d>>(
        &self,
        node: N,
        column: &ValueColumn,
        found: &mut Vec<N>,
    ) -> Result<Value, Stop> {
        found.clear();
        node.find(&column.path, found, self.span)?;
        let def = &column.target.def;
        if column.exists {
            let exists = EvalValue::Int(i128::from(!found.is_empty()));
            return Ok(coerce_for_column(exists, def, 1, true)?);
        }
        match found.as_slice() {
            [] => match &column.on_empty {
                On::Value(value) => Ok(value.clone()),
                On::Error => {
                    let message = format!("Missing value for JSON_TABLE column '{}'", def.name);
                    Err(column_error(3665, "22035", message, self.span).into())
                }
            },
            [one] => match (convert(*one, &column.target, self.span), &column.on_error) {
                // As in MySQL, a value that is no member is the empty one, unless errors are asked for.
                (Err(Stop::Error(e)), On::Value(_))
                    if def.col_type == ColumnType::Enum && e.errno != MANY_VALUES_ERRNO =>
                {
                    Ok(Value::Enum {
                        idx: 0,
                        label: Box::from(""),
                    })
                }
                (Err(Stop::Error(_)), On::Value(value)) => Ok(value.clone()),
                (result, _) => result,
            },
            found if def.col_type == ColumnType::Json => {
                let items: Vec<Cow<'d, str>> = found.iter().map(|n| n.text()).collect();
                let all = format!("[{}]", items.join(", "));
                Ok(Value::Json(all.into()))
            }
            _ => match &column.on_error {
                On::Value(value) => Ok(value.clone()),
                On::Error => Err(many_values(&def.name, self.span).into()),
            },
        }
    }

    /// The rows one match of a path gives for `columns`; `ordinal` numbers the match.
    fn rows<'d, N: Node<'d>>(
        &mut self,
        node: N,
        columns: &[Column],
        ordinal: u64,
        out: &mut Vec<Vec<Value>>,
    ) -> Result<(), Stop> {
        let mut nested = Vec::new();
        let base = self.row(node, columns, ordinal, &mut nested, &mut Vec::new())?;
        let before = out.len();
        for (at, column) in nested {
            let Column::Nested { path, columns, .. } = column else {
                continue;
            };
            let mut matches = Vec::new();
            node.find(path, &mut matches, self.span)?;
            for (i, found) in matches.into_iter().enumerate() {
                let mut parts = Vec::new();
                self.rows(found, columns, i as u64 + 1, &mut parts)?;
                for part in parts {
                    let mut row = base.clone();
                    row.splice(at..at + part.len(), part);
                    out.push(row);
                    self.rows += 1;
                    if self.rows > MAX_JSON_TABLE_ROWS {
                        let message =
                            format!("JSON_TABLE gives more than {MAX_JSON_TABLE_ROWS} rows");
                        return Err(SqlError::limit_exceeded(message, Some(self.span)).into());
                    }
                }
            }
        }
        if out.len() == before {
            out.push(base);
        }
        Ok(())
    }

    fn table<'d, N: Node<'d>>(
        &mut self,
        document: N,
        plan: &Plan,
        ctx: EvalCtx<'_>,
    ) -> Result<Vec<Vec<Value>>, Stop> {
        let mut matches = Vec::new();
        document.find(&plan.path, &mut matches, self.span)?;
        let is_flat = !plan
            .columns
            .iter()
            .any(|c| matches!(c, Column::Nested { .. }));
        let mut out = Vec::with_capacity(matches.len());
        let mut scratch = Vec::new();
        for (i, found) in matches.into_iter().enumerate() {
            if i.is_multiple_of(ROWS_PER_CHECK) {
                ctx.check_cancelled()?;
            }
            let ordinal = i as u64 + 1;
            if is_flat {
                let mut nested = Vec::new();
                out.push(self.row(found, &plan.columns, ordinal, &mut nested, &mut scratch)?);
            } else {
                self.rows(found, &plan.columns, ordinal, &mut out)?;
            }
            self.rows = out.len();
        }
        Ok(out)
    }
}

const MAX_JSON_TABLE_ROWS: usize = 1_000_000;

fn not_a_document(span: Span) -> SqlError {
    SqlError::invalid_json_data_type("1 to function json_table", Some(span))
}

/// Rows between two checks for cancellation.
const ROWS_PER_CHECK: usize = 256;

/// The rows of the table for the document the projection of its query gave.
pub(super) fn rows(
    table: &JsonTable,
    document: Option<&Value>,
    span: Span,
    ctx: EvalCtx<'_>,
) -> Result<Vec<Vec<Value>>, SqlError> {
    let plan = plan(table, span)?;
    let tree = match document {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Json(s)) => {
            // Its text can be read as it is.
            match (Run { span, rows: 0 }).table(&**s, &plan, ctx) {
                Ok(rows) => return Ok(rows),
                Err(Stop::Error(error)) => return Err(error),
                Err(Stop::Malformed) => parse_document(s, Some(span))?,
            }
        }
        Some(Value::Text(s)) => {
            parse_json(s, Some(span)).map_err(|e| invalid_text("json_table", &e, span))?
        }
        Some(Value::Bytes(_)) => return Err(SqlError::json_from_binary(Some(span))),
        Some(_) => return Err(not_a_document(span)),
    };
    match (Run { span, rows: 0 }).table(&tree, &plan, ctx) {
        Ok(rows) => Ok(rows),
        Err(Stop::Error(error)) => Err(error),
        Err(Stop::Malformed) => Err(not_a_document(span)),
    }
}
