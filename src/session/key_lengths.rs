//! How long the key of an index can be. MySQL adds up the declared bytes of its columns, so a table
//! can or cannot have an index whatever its rows are.

use super::*;

const MAX_BYTES: usize = 3072;
const MAX_PARTS: usize = 16;
/// The type of a string expression from this length on is `TEXT` or `BLOB`.
const TEXT_CHARS: u32 = 513;

fn decimal_bytes(digits: usize) -> usize {
    digits / 9 * 4 + (digits % 9).div_ceil(2)
}

/// The bytes that a value of a type of fixed size takes in a key.
fn fixed_bytes(col_type: ColumnType, fsp: u8, members: usize) -> usize {
    let fraction = usize::from(fsp).div_ceil(2);
    match col_type {
        ColumnType::TinyInt | ColumnType::TinyIntUnsigned | ColumnType::Year => 1,
        ColumnType::SmallInt | ColumnType::SmallIntUnsigned => 2,
        ColumnType::MediumInt | ColumnType::MediumIntUnsigned | ColumnType::Date => 3,
        ColumnType::Int | ColumnType::IntUnsigned | ColumnType::Float => 4,
        ColumnType::Time => 3 + fraction,
        ColumnType::Timestamp => 4 + fraction,
        ColumnType::DateTime => 5 + fraction,
        ColumnType::Bit(bits) => usize::from(bits).div_ceil(8),
        ColumnType::Enum => 1 + usize::from(members > 255),
        ColumnType::Set => match members.div_ceil(8) {
            bytes @ 0..=4 => bytes,
            _ => 8,
        },
        ColumnType::Decimal { precision, scale } => {
            decimal_bytes(usize::from(precision.saturating_sub(scale)))
                + decimal_bytes(usize::from(scale))
        }
        _ => 8,
    }
}

fn part_bytes(schema: &TableSchema, part: &IndexKeyPart) -> usize {
    match part {
        IndexKeyPart::Column {
            col_idx,
            prefix_len,
        } => {
            let column = &schema.columns[*col_idx];
            let length = |declared: u32| prefix_len.unwrap_or(declared) as usize;
            match column.col_type {
                ColumnType::Char(n) | ColumnType::Varchar(n) => {
                    length(n) * column.char_bytes() as usize
                }
                ColumnType::Text => length(u32::MAX) * column.char_bytes() as usize,
                ColumnType::Binary(n) | ColumnType::VarBinary(n) => length(n),
                ColumnType::Blob => length(u32::MAX),
                fixed => fixed_bytes(fixed, column.temporal_fsp, column.enum_values.len()),
            }
        }
        IndexKeyPart::Expr { inferred_type, .. } => match *inferred_type {
            ColumnType::Char(n) | ColumnType::Varchar(n) => n as usize * 4,
            ColumnType::Binary(n) | ColumnType::VarBinary(n) => n as usize,
            fixed => fixed_bytes(fixed, 0, 0),
        },
    }
}

/// The prefix length of a key part, unless the prefix is the whole column.
pub(super) fn shorter_prefix(column: &ColumnDef, prefix_len: Option<u32>) -> Option<u32> {
    prefix_len.filter(|&prefix| match column.col_type {
        ColumnType::Char(n)
        | ColumnType::Varchar(n)
        | ColumnType::Binary(n)
        | ColumnType::VarBinary(n) => prefix < n,
        ColumnType::Text | ColumnType::Blob => true,
        _ => false,
    })
}

fn too_many_parts(span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::Constraint,
        1070,
        "42000",
        format!("Too many key parts specified; max {MAX_PARTS} parts allowed"),
        Some(span),
    )
}

fn too_long(span: Span) -> SqlError {
    SqlError::key_too_long(MAX_BYTES, Some(span))
}

/// Refuses a key that is too long. Without strict mode a column of a key that is not unique is cut
/// to as many characters as fit, with a warning.
pub(crate) fn limit_index(
    schema: &TableSchema,
    index: &mut IndexDef,
    config: &SessionConfig,
    span: Span,
) -> Result<(), SqlError> {
    crate::exec::check_unique_day_key(schema, index)?;
    if index.key_parts.len() > MAX_PARTS {
        return Err(too_many_parts(span));
    }
    if index.is_fulltext() {
        return Ok(());
    }
    let mut total = 0;
    for part in &mut index.key_parts {
        let bytes = match part {
            IndexKeyPart::Expr { inferred_type, .. } => {
                if let ColumnType::Text
                | ColumnType::Blob
                | ColumnType::Char(TEXT_CHARS..)
                | ColumnType::Varchar(TEXT_CHARS..)
                | ColumnType::Binary(TEXT_CHARS..)
                | ColumnType::VarBinary(TEXT_CHARS..) = inferred_type
                {
                    return Err(SqlError::functional_index_on_blob(Some(span)));
                }
                part_bytes(schema, part)
            }
            IndexKeyPart::Column { .. } => part_bytes(schema, part),
        };
        if bytes <= MAX_BYTES {
            total += bytes;
            continue;
        }
        let IndexKeyPart::Column {
            col_idx,
            prefix_len,
        } = part
        else {
            return Err(too_long(span));
        };
        if index.unique || config.strict_mode {
            return Err(too_long(span));
        }
        let column = &schema.columns[*col_idx];
        let per_unit = match column.col_type {
            ColumnType::Blob | ColumnType::Binary(_) | ColumnType::VarBinary(_) => 1,
            _ => column.char_bytes() as usize,
        };
        *prefix_len = Some((MAX_BYTES / per_unit) as u32);
        let warning = too_long(span);
        config.functions.warn(warning.errno, warning.message);
        total += part_bytes(schema, part);
    }
    if total > MAX_BYTES {
        return Err(too_long(span));
    }
    Ok(())
}

/// Refuses `ADD COLUMN ... UNIQUE` for a column that is too long.
pub(super) fn limit_added_unique(
    schema: &TableSchema,
    column: &ColumnDef,
    config: &SessionConfig,
    span: Span,
) -> Result<(), SqlError> {
    let mut with_column = schema.clone();
    let position = with_column.columns.len();
    with_column.columns.push(column.clone());
    let mut index = IndexDef::plain(column.name.clone(), vec![position], true, 0);
    limit_index(&with_column, &mut index, config, span)
}

/// Refuses a primary key that is too long.
pub(super) fn check_primary_key(schema: &TableSchema, span: Span) -> Result<(), SqlError> {
    let columns = schema.pk_cols();
    if columns.len() > MAX_PARTS {
        return Err(too_many_parts(span));
    }
    let bytes: usize = columns
        .iter()
        .map(|&col_idx| {
            let part = IndexKeyPart::Column {
                col_idx,
                prefix_len: None,
            };
            part_bytes(schema, &part)
        })
        .sum();
    match bytes > MAX_BYTES {
        true => Err(too_long(span)),
        false => Ok(()),
    }
}

/// Whether a definition of `index`, or of the primary key, is refused because it is too long.
pub(crate) fn is_key_too_long(schema: &TableSchema, index: Option<&IndexDef>) -> bool {
    let Some(index) = index else {
        return check_primary_key(schema, Span::new(0, 0, 0, 0)).is_err();
    };
    let parts = index.key_parts.iter();
    parts.map(|part| part_bytes(schema, part)).sum::<usize>() > MAX_BYTES
}

/// Checks the keys that the column at `changed` is in after it got a new definition. A prefix that
/// is not shorter than the column goes.
pub(super) fn limit_keys_of_column(
    schema: &mut TableSchema,
    changed: usize,
    config: &SessionConfig,
    span: Span,
) -> Result<(), SqlError> {
    if schema.pk_cols().contains(&changed) {
        check_primary_key(schema, span)?;
    }
    let mut indexes = std::mem::take(&mut schema.indexes);
    let column = &schema.columns[changed];
    for index in &mut indexes {
        let mut concerned = false;
        let is_fulltext = index.is_fulltext();
        for part in &mut index.key_parts {
            match part {
                IndexKeyPart::Column {
                    col_idx,
                    prefix_len,
                } if *col_idx == changed => {
                    concerned = true;
                    *prefix_len = shorter_prefix(column, *prefix_len);
                    if prefix_len.is_none() && !is_fulltext {
                        validate_key_column_type(column, Some(span))?;
                    }
                }
                IndexKeyPart::Column { .. } => {}
                IndexKeyPart::Expr { .. } => concerned = true,
            }
        }
        if concerned {
            limit_index(schema, index, config, span)?;
        }
    }
    schema.indexes = indexes;
    Ok(())
}

/// Checks all keys of `schema` after its text columns got another character set.
pub(super) fn limit_all_keys(
    schema: &mut TableSchema,
    config: &SessionConfig,
    span: Span,
) -> Result<(), SqlError> {
    check_primary_key(schema, span)?;
    let mut indexes = std::mem::take(&mut schema.indexes);
    for index in &mut indexes {
        limit_index(schema, index, config, span)?;
    }
    schema.indexes = indexes;
    Ok(())
}
