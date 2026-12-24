//! The value of a key as `Duplicate entry '...'` shows it.

use super::*;
use crate::exec::{eval_index_expr_value, temporal_text};
use crate::types::bit_to_be_bytes;

/// MySQL cuts the text of a key to this many bytes.
const MAX_LEN: usize = 64;

pub(super) fn primary_key_text(schema: &TableSchema, row: &[Value]) -> String {
    let parts = schema.pk_cols().iter();
    join(parts.map(|&col| part_text(Some(&schema.columns[col]), &row[col], None)))
}

pub(super) fn index_key_text(schema: &TableSchema, idx: &IndexDef, row: &[Value]) -> String {
    join(idx.key_parts.iter().map(|part| match part {
        IndexKeyPart::Column {
            col_idx,
            prefix_len,
        } => part_text(Some(&schema.columns[*col_idx]), &row[*col_idx], *prefix_len),
        IndexKeyPart::Expr {
            expr_sql,
            inferred_type,
            ..
        } => match eval_index_expr_value(schema, row, expr_sql, *inferred_type) {
            Ok(value) => part_text(None, &value, None),
            Err(_) => expr_sql.clone(),
        },
    }))
}

fn join(parts: impl Iterator<Item = String>) -> String {
    let mut text = parts.collect::<Vec<_>>().join("-");
    if text.len() > MAX_LEN {
        text.truncate(text.floor_char_boundary(MAX_LEN));
    }
    text
}

fn part_text(col: Option<&ColumnDef>, value: &Value, prefix_len: Option<u32>) -> String {
    let prefix_len = prefix_len.map_or(usize::MAX, |len| len as usize);
    if let Some(col) = col {
        match value {
            Value::DateTime(us) => {
                return temporal_text(&EvalValue::DateTime(*us), col.temporal_fsp);
            }
            Value::Time(us) => return temporal_text(&EvalValue::Time(*us), col.temporal_fsp),
            _ => {}
        }
    }
    match value {
        Value::Text(text) => text.chars().take(prefix_len.min(MAX_LEN + 1)).collect(),
        Value::Bytes(bytes) => bytes_text(&bytes[..bytes.len().min(prefix_len)]),
        Value::Bit { value, width } => bytes_text(&bit_to_be_bytes(*value, *width)),
        other => other.to_string(),
    }
}

/// Bytes outside of printable ASCII become `\xNN`.
fn bytes_text(bytes: &[u8]) -> String {
    let mut text = String::new();
    for &byte in bytes.iter().take(MAX_LEN + 1) {
        match byte {
            b' '..=b'~' => text.push(byte.into()),
            _ => text.push_str(&format!("\\x{byte:02X}")),
        }
    }
    text
}
