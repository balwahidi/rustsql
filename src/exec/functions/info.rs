//! Information functions.

use super::string::{string_value, text_result};
use super::*;

/// What `CHARSET`, `COLLATION` and `COERCIBILITY` say about their argument: the collation name,
/// or `None` for a binary value, and the coercibility.
fn described(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<(&'static str, i128), SqlError> {
    let arg = &call.args[0];
    // Server strings, such as user and database names.
    let system = match &arg.kind {
        ExprKind::CurrentUser => true,
        ExprKind::FuncCall { name, .. } => [
            "USER",
            "SESSION_USER",
            "SYSTEM_USER",
            "DATABASE",
            "SCHEMA",
            "VERSION",
            "ICU_VERSION",
        ]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n)),
        _ => false,
    };
    if system {
        return Ok(("utf8mb3_general_ci", 3));
    }
    if matches!(&arg.kind, ExprKind::FuncCall { name, .. } if name.eq_ignore_ascii_case("UUID")) {
        return Ok(("utf8mb3_general_ci", 4));
    }
    if matches!(&arg.kind, ExprKind::UserVar(name) if call.ctx.get_user_var(name) == Value::Null) {
        return Ok((Collation::Binary.name(), 2));
    }
    let t = &call.arg_types()?[0];
    let mut collation = t.collation;
    // A function whose collation isn't derived still returns text.
    if t.col.is_text_like()
        && matches!(
            collation.coercibility,
            Coercibility::Numeric | Coercibility::Ignorable
        )
        && !matches!(arg.kind, ExprKind::NullLit)
    {
        collation =
            DerivedCollation::named(connection_collation(call.ctx), Coercibility::Coercible);
    }
    let coercibility = match arg.kind {
        ExprKind::NullLit => 6,
        ExprKind::UserVar(_) | ExprKind::AssignUserVar { .. } => 2,
        _ => collation.coercibility.level().into(),
    };
    Ok((collation.as_named().name(), coercibility))
}

fn name_type() -> Result<ResultType, SqlError> {
    Ok(text_result(false, 64, false))
}

fn user(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let config = call.ctx.config;
    let (user, host) = match &config.invoker {
        Some((user, host)) => (user, host),
        None => (&config.current_user, &config.current_host),
    };
    let user = user.as_deref().unwrap_or("root");
    let shown = match config.functions.client_host() {
        Some(host) => format!("{user}@{host}"),
        None => format!("{user}@{host}"),
    };
    Ok(string_value(false, shown.into_bytes()))
}

fn benchmark(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(n) = call.int_arg(0)? else {
        return Ok(EvalValue::Null);
    };
    if n < 0 {
        call.warn(
            1411,
            format!("Incorrect count value: '{n}' for function benchmark"),
        );
        return Ok(EvalValue::Null);
    }
    for i in 0..n {
        if i % 1024 == 0 {
            call.ctx.check_cancelled()?;
        }
        call.value(1)?;
    }
    Ok(EvalValue::Int(0))
}

fn last_insert_id(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let session = &call.ctx.config.functions;
    if call.args.is_empty() {
        let id = session
            .new_last_insert_id()
            .unwrap_or(call.ctx.last_insert_id);
        return Ok(
            i64::try_from(id).map_or(EvalValue::UInt(id), |id| EvalValue::Int(i128::from(id)))
        );
    }
    let id = call.int_arg(0)?;
    call.ctx
        .config
        .functions
        .set_last_insert_id(id.map_or(0, |id| id as u64));
    Ok(id.map_or(EvalValue::Null, |id| EvalValue::UInt(id as u64)))
}

fn thread_id(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let value = call.value(0)?;
    let id = match &value {
        EvalValue::Null => return Ok(EvalValue::Null),
        EvalValue::Int(id) => *id,
        EvalValue::UInt(id) => i128::from(*id),
        // Other values are converted, for the warning, but name no connection.
        value => {
            call.integer(0, value);
            return Ok(EvalValue::Null);
        }
    };
    let config = call.ctx.config;
    let lives = u32::try_from(id)
        .is_ok_and(|id| id == config.connection_id || config.functions.has_connection(id));
    Ok(if lives {
        EvalValue::Int(id)
    } else {
        EvalValue::Null
    })
}

const INFO: Function = Function {
    check_ok: false,
    collation: CollationRule::Text(|_| false),
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["USER", "SESSION_USER", "SYSTEM_USER"],
        result: |_| Ok(text_result(false, 288, false)),
        eval: user,
        ..INFO
    },
    // Roles are not supported, so none is active.
    Function {
        names: &["CURRENT_ROLE"],
        result: |_| {
            let mut out = text_result(false, 1 << 24, false);
            out.mysql_type = Some(251);
            Ok(out)
        },
        eval: |_| Ok(string_value(false, b"NONE".to_vec())),
        ..INFO
    },
    Function {
        names: &["ROW_COUNT"],
        volatile: |_| true,
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::int(21, true)),
        eval: |call| {
            let count = call.ctx.config.functions.row_count();
            Ok(EvalValue::Int(i128::from(count)))
        },
        ..INFO
    },
    Function {
        names: &["FOUND_ROWS"],
        volatile: |_| true,
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::int(21, true)),
        eval: |call| {
            call.warn(
                1287,
                "FOUND_ROWS() is deprecated and will be removed in a future release. Consider \
                 using COUNT(*) instead."
                    .to_owned(),
            );
            let rows = call.ctx.config.functions.found_rows();
            Ok(EvalValue::Int(i128::from(rows)))
        },
        ..INFO
    },
    // The version of the library that MySQL matches regular expressions with; this server has its
    // syntax.
    Function {
        names: &["ICU_VERSION"],
        result: |_| Ok(text_result(false, 4, true)),
        eval: |_| Ok(string_value(false, b"76.1".to_vec())),
        ..INFO
    },
    // A connection has one thread, with the number of the connection.
    Function {
        names: &["PS_CURRENT_THREAD_ID"],
        volatile: |_| true,
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::new(ColumnType::BigIntUnsigned, false).len(20)),
        eval: |call| Ok(EvalValue::Int(i128::from(call.ctx.config.connection_id))),
        ..INFO
    },
    Function {
        names: &["PS_THREAD_ID"],
        min_args: 1,
        max_args: 1,
        volatile: |_| true,
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::new(ColumnType::BigIntUnsigned, false).len(20)),
        eval: thread_id,
        ..INFO
    },
    Function {
        names: &["LAST_INSERT_ID"],
        max_args: 1,
        volatile: |argc| argc == 1,
        collation: CollationRule::Numeric,
        result: |args| {
            let not_null = args.first().is_none_or(|a| a.not_null);
            Ok(ResultType::new(ColumnType::BigIntUnsigned, not_null).len(21))
        },
        eval: last_insert_id,
        ..INFO
    },
    Function {
        names: &["BENCHMARK"],
        min_args: 2,
        max_args: 2,
        volatile: |_| true,
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::int(1, false)),
        eval: benchmark,
        ..INFO
    },
    Function {
        names: &["CHARSET"],
        min_args: 1,
        max_args: 1,
        check_ok: true,
        result: |_| name_type(),
        eval: |call| {
            let (collation, _) = described(call)?;
            let charset = collation.split('_').next().unwrap_or(collation);
            Ok(string_value(false, charset.as_bytes().to_vec()))
        },
        ..INFO
    },
    Function {
        names: &["COLLATION"],
        min_args: 1,
        max_args: 1,
        check_ok: true,
        result: |_| name_type(),
        eval: |call| {
            let (collation, _) = described(call)?;
            Ok(string_value(false, collation.as_bytes().to_vec()))
        },
        ..INFO
    },
    Function {
        names: &["COERCIBILITY"],
        min_args: 1,
        max_args: 1,
        check_ok: true,
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::int(10, true)),
        eval: |call| {
            let (_, coercibility) = described(call)?;
            Ok(EvalValue::Int(coercibility))
        },
        ..INFO
    },
];
