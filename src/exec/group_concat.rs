//! The type of a `GROUP_CONCAT`, which depends on `group_concat_max_len`, and the warning that a
//! result was cut.

use super::functions::ResultType;
use super::*;

/// Longer strings are of a `TEXT` type.
const MAX_VARCHAR: u32 = 512;
const TEXT: u8 = 251;

pub(super) fn result_type(is_binary: bool) -> ResultType {
    let max = u32::try_from(crate::stmt_env::get().group_concat_max_len).unwrap_or(u32::MAX);
    if max <= MAX_VARCHAR {
        let col = if is_binary {
            ColumnType::VarBinary(max)
        } else {
            ColumnType::Varchar(max)
        };
        return ResultType::new(col, false);
    }
    let mut result = if is_binary {
        ResultType::new(ColumnType::Blob, false).len(max)
    } else {
        ResultType::new(ColumnType::Text, false).len(max.saturating_mul(64))
    };
    result.mysql_type = Some(TEXT);
    result
}

/// Warns that the text of a group was cut at the row with this number, counted over all groups.
/// A statement that writes rows in strict mode fails.
pub(super) fn warn_of_cut(ctx: EvalCtx<'_>, row: u64, span: Span) -> Result<(), SqlError> {
    let functions = &ctx.config.functions;
    functions.warn(1260, format!("Row {row} was cut by GROUP_CONCAT()"));
    functions.check_failure(span)
}
