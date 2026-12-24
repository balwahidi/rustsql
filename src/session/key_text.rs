//! How the error 1062 shows the key that is there already.

use std::fmt::Write as _;

use crate::catalog::{IndexDef, IndexKeyPart, TableSchema};
use crate::exec::{EvalValue, eval_index_expr_value, temporal_text};
use crate::types::{ColumnType, Value};

/// MySQL shows no more of a key.
const MAX_BYTES: usize = 64;

pub(super) fn primary_key_text(schema: &TableSchema, row: &[Value]) -> String {
    let mut out = String::new();
    for &col in schema.pk_cols() {
        push_column(&mut out, schema, row, col, None);
    }
    finish(out)
}

pub(super) fn index_key_text(schema: &TableSchema, index: &IndexDef, row: &[Value]) -> String {
    let mut out = String::new();
    for part in &index.key_parts {
        match part {
            IndexKeyPart::Column {
                col_idx,
                prefix_len,
            } => push_column(&mut out, schema, row, *col_idx, *prefix_len),
            IndexKeyPart::Expr {
                expr_sql,
                inferred_type,
                ..
            } => match eval_index_expr_value(schema, row, expr_sql, *inferred_type) {
                Ok(value) => push(&mut out, &value, *inferred_type, 0),
                Err(_) => push(&mut out, &Value::Null, *inferred_type, 0),
            },
        }
    }
    finish(out)
}

fn push_column(
    out: &mut String,
    schema: &TableSchema,
    row: &[Value],
    col: usize,
    prefix_len: Option<u32>,
) {
    let column = &schema.columns[col];
    let max = prefix_len.map_or(usize::MAX, |n| n as usize);
    let cut = match &row[col] {
        Value::Text(text) => match text.char_indices().nth(max) {
            Some((end, _)) => Value::Text(text[..end].into()),
            None => row[col].clone(),
        },
        Value::Bytes(bytes) => Value::Bytes(bytes[..bytes.len().min(max)].into()),
        value => value.clone(),
    };
    push(out, &cut, column.col_type, column.temporal_fsp);
}

fn push(out: &mut String, value: &Value, col_type: ColumnType, fsp: u8) {
    if !out.is_empty() {
        out.push('-');
    }
    match value {
        Value::Bytes(bytes) => {
            let end = if matches!(col_type, ColumnType::Binary(_)) {
                bytes
                    .iter()
                    .rposition(|&b| b != 0)
                    .map_or(0, |last| last + 1)
            } else {
                bytes.len()
            };
            push_bytes(out, &bytes[..end]);
        }
        Value::Bit { value, .. } => {
            let bytes = value.to_be_bytes();
            let len = match col_type {
                ColumnType::Bit(bits) => usize::from(bits).div_ceil(8).max(1),
                _ => bytes.len(),
            };
            push_bytes(out, &bytes[bytes.len() - len..]);
        }
        Value::Time(us) => out.push_str(&temporal_text(&EvalValue::Time(*us), fsp)),
        Value::DateTime(us) => out.push_str(&temporal_text(&EvalValue::DateTime(*us), fsp)),
        _ => out.push_str(&value.to_string()),
    }
}

fn push_bytes(out: &mut String, bytes: &[u8]) {
    for &b in bytes {
        if matches!(b, b' '..=b'~') {
            out.push(b.into());
        } else {
            let _ = write!(out, "\\x{b:02X}");
        }
    }
}

fn finish(mut text: String) -> String {
    let end = text.find('\0').unwrap_or(text.len());
    text.truncate(text.floor_char_boundary(end.min(MAX_BYTES)));
    text
}
