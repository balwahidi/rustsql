//! UUIDs, network addresses, `SLEEP`, `NAME_CONST`, `DEFAULT(column)` and the unit formatters.

use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::string::{string_value, text_result};
use super::*;

/// 100-nanosecond steps from 1582-10-15, the epoch of a version 1 UUID, to 1970.
const UUID_EPOCH: u64 = 0x01B2_1DD2_1381_4000;

/// The clock sequence and node of this server's UUIDs, drawn once.
fn uuid_node() -> u64 {
    static NODE: OnceLock<u64> = OnceLock::new();
    *NODE.get_or_init(|| {
        let mut bytes = [0u8; 8];
        if getrandom::getrandom(&mut bytes).is_err() {
            bytes = u64::from(std::process::id()).to_le_bytes();
        }
        // The variant of RFC 4122, and a node that is no network card's address.
        (u64::from_le_bytes(bytes) & 0x3FFF_FFFF_FFFF_FFFF) | 0x8000_0100_0000_0000
    })
}

fn uuid() -> String {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() / 100) as u64
        + UUID_EPOCH;
    // Each call takes a later time than the one before it.
    let last = LAST
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |last| {
            Some(now.max(last + 1))
        })
        .unwrap_or_default();
    let time = now.max(last + 1);
    let node = uuid_node();
    format!(
        "{:08x}-{:04x}-1{:03x}-{:04x}-{:012x}",
        time as u32,
        (time >> 32) as u16,
        (time >> 48) & 0x0FFF,
        node >> 48,
        node & 0xFFFF_FFFF_FFFF
    )
}

/// A number unique on this server: its start time above a counter.
fn uuid_short() -> u64 {
    static NEXT: OnceLock<AtomicU64> = OnceLock::new();
    NEXT.get_or_init(|| {
        let started = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        AtomicU64::new((1 << 56) | ((started & 0xFFFF_FFFF) << 24))
    })
    .fetch_add(1, Ordering::Relaxed)
}

/// The bytes of a UUID written with dashes, in braces, or as 32 digits.
fn parse_uuid(text: &[u8]) -> Option<[u8; 16]> {
    let dashed = match text {
        [b'{', inner @ .., b'}'] if inner.len() == 36 => inner,
        t => t,
    };
    let digits: Vec<u8> = match dashed.len() {
        36 => {
            if [8, 13, 18, 23].iter().any(|&i| dashed[i] != b'-') {
                return None;
            }
            dashed
                .iter()
                .enumerate()
                .filter(|&(i, _)| ![8, 13, 18, 23].contains(&i))
                .map(|(_, &b)| b)
                .collect()
        }
        32 if text.len() == 32 => dashed.to_vec(),
        _ => return None,
    };
    let mut out = [0u8; 16];
    for (byte, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        *byte = (high * 16 + low) as u8;
    }
    Some(out)
}

fn incorrect_value(call: &Call<'_, '_, '_, '_, '_>, kind: &str, value: &[u8]) -> SqlError {
    SqlError::new(
        ErrorCategory::TypeError,
        1411,
        "HY000",
        format!(
            "Incorrect {kind} value: '{}' for function {}",
            String::from_utf8_lossy(value),
            call.name.to_ascii_lowercase()
        ),
        Some(call.span),
    )
}

/// The optional `swap_flag` of `UUID_TO_BIN` and `BIN_TO_UUID`.
fn swap_flag(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<bool, SqlError> {
    Ok(call.args.len() > 1 && call.int_arg(1)?.is_some_and(|n| n != 0))
}

fn uuid_to_bin(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    let Some(mut out) = parse_uuid(&s.bytes) else {
        return Err(incorrect_value(call, "string", &s.bytes));
    };
    if swap_flag(call)? {
        // Time high, then middle, then low, so that the values sort by time.
        let u = out;
        out[..2].copy_from_slice(&u[6..8]);
        out[2..4].copy_from_slice(&u[4..6]);
        out[4..8].copy_from_slice(&u[..4]);
    }
    Ok(EvalValue::Bytes(Cow::Owned(out.to_vec())))
}

fn bin_to_uuid(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    let Ok(mut u) = <[u8; 16]>::try_from(s.bytes.as_slice()) else {
        return Err(incorrect_value(call, "string", &s.bytes));
    };
    if swap_flag(call)? {
        let b = u;
        u[..4].copy_from_slice(&b[4..8]);
        u[4..6].copy_from_slice(&b[2..4]);
        u[6..8].copy_from_slice(&b[..2]);
    }
    let mut out = String::with_capacity(36);
    for (i, b) in u.iter().enumerate() {
        if [4, 6, 8, 10].contains(&i) {
            out.push('-');
        }
        out.push_str(&format!("{b:02x}"));
    }
    Ok(string_value(false, out.into_bytes()))
}

/// An IPv4 address of four decimal parts.
fn parse_v4(text: &[u8]) -> Option<[u8; 4]> {
    let mut parts = text.split(|&b| b == b'.');
    let mut out = [0u8; 4];
    for byte in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.iter().all(u8::is_ascii_digit) {
            return None;
        }
        *byte = std::str::from_utf8(part).ok()?.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn parse_v6(text: &[u8]) -> Option<[u8; 16]> {
    let address: Ipv6Addr = std::str::from_utf8(text).ok()?.parse().ok()?;
    Some(address.octets())
}

/// `INET_ATON`, which also reads the short forms `127.1` and `127.0.1`.
fn inet_aton(text: &[u8]) -> Option<u32> {
    let (mut out, mut part, mut dots) = (0u32, 0u32, 0);
    if text.is_empty() || text.ends_with(b".") {
        return None;
    }
    for &b in text {
        match b {
            b'0'..=b'9' => {
                part = part * 10 + u32::from(b - b'0');
                if part > 255 {
                    return None;
                }
            }
            b'.' if dots < 3 => {
                out = out << 8 | part;
                part = 0;
                dots += 1;
            }
            _ => return None,
        }
    }
    match dots {
        1 => out <<= 16,
        2 => out <<= 8,
        _ => {}
    }
    Some(out << 8 | part)
}

/// The text of an IPv6 address the way MySQL writes it.
fn format_v6(octets: [u8; 16]) -> String {
    let group = |i: usize| u16::from_be_bytes([octets[2 * i], octets[2 * i + 1]]);
    let v4 = || {
        let [.., a, b, c, d] = octets;
        format!("{a}.{b}.{c}.{d}")
    };
    if octets[..10] == [0; 10] && octets[10..12] == [0xFF, 0xFF] {
        return format!("::ffff:{}", v4());
    }
    if octets[..12] == [0; 12] && octets[12..14] != [0, 0] {
        return format!("::{}", v4());
    }
    // The first of the longest runs of zero groups becomes `::`.
    let (mut at, mut len) = (0, 0);
    let mut i = 0;
    while i < 8 {
        let run = (i..8).take_while(|&j| group(j) == 0).count();
        if run > len {
            (at, len) = (i, run);
        }
        i += run.max(1);
    }
    let join = |range: std::ops::Range<usize>| {
        range
            .map(|i| format!("{:x}", group(i)))
            .collect::<Vec<_>>()
            .join(":")
    };
    if len == 0 {
        join(0..8)
    } else {
        format!("{}::{}", join(0..at), join(at + len..8))
    }
}

/// A function of one string giving `0` or `1`.
fn flag(
    call: &mut Call<'_, '_, '_, '_, '_>,
    test: fn(&[u8]) -> bool,
) -> Result<EvalValue<'static>, SqlError> {
    Ok(match call.string(0)? {
        Some(s) => EvalValue::Int(i128::from(test(&s.bytes))),
        None => EvalValue::Null,
    })
}

fn invalid_address(call: &Call<'_, '_, '_, '_, '_>, kind: &str, value: &str) {
    let name = call.name.to_ascii_lowercase();
    call.warn(
        1411,
        format!("Incorrect {kind} value: '{value}' for function {name}"),
    );
}

/// How long `SLEEP` and `GET_LOCK` wait between looks at the cancel flag.
pub(super) const POLL: Duration = Duration::from_millis(10);

/// The longest wait that can be told apart from forever.
pub(super) fn deadline_after(seconds: f64) -> Option<Instant> {
    Instant::now().checked_add(Duration::try_from_secs_f64(seconds).ok()?)
}

fn sleep(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let v = call.value(0)?;
    let seconds = match v {
        EvalValue::Null => -1.0,
        ref v => call.real(0, v),
    };
    if seconds < 0.0 {
        return Err(SqlError::new(
            ErrorCategory::TypeError,
            1210,
            "HY000",
            "Incorrect arguments to sleep.",
            Some(call.span),
        ));
    }
    let until = deadline_after(seconds);
    loop {
        // As in MySQL, an interrupted `SLEEP` gives 1 without a table and fails with one.
        if let Err(interrupted) = call.ctx.check_cancelled() {
            return match call.src {
                EvalSource::None => Ok(EvalValue::Int(1)),
                _ => Err(interrupted),
            };
        }
        let left = until.map_or(POLL, |u| u.saturating_duration_since(Instant::now()));
        if left.is_zero() {
            return Ok(EvalValue::Int(0));
        }
        std::thread::sleep(left.min(POLL));
    }
}

fn name_const_type(args: &[ArgType<'_, '_>]) -> Result<ResultType, SqlError> {
    let literal = |e: &Expr<'_>| {
        matches!(
            e.kind,
            ExprKind::NullLit
                | ExprKind::BoolLit(_)
                | ExprKind::IntLit(_)
                | ExprKind::DecLit(_)
                | ExprKind::StrLit(_)
                | ExprKind::HexLit(_)
                | ExprKind::BitLit(..)
        )
    };
    let value = match &args[1].expr.kind {
        ExprKind::UnaryNeg(e) | ExprKind::Collate { expr: e, .. } => e,
        _ => args[1].expr,
    };
    if !literal(args[0].expr) || !literal(value) {
        return Err(SqlError::new(
            ErrorCategory::TypeError,
            1210,
            "HY000",
            "Incorrect arguments to NAME_CONST",
            Some(args[0].expr.span),
        ));
    }
    Ok(ResultType::new(args[1].col, args[1].not_null))
}

/// `DEFAULT(column)`.
fn default_of(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let ExprKind::Column {
        schema,
        table,
        column,
    } = &call.args[0].kind
    else {
        return Err(SqlError::syntax(
            "DEFAULT() requires a column name",
            Some(call.span),
        ));
    };
    let Some(scope) = call.scope else {
        return Err(SqlError::unsupported(
            "DEFAULT() is not supported here",
            Some(call.span),
        ));
    };
    let (table, col, _) =
        scope.resolve_column(schema.as_deref(), table.as_ref(), column, "field list")?;
    let schema = &scope.tables[table].schema;
    let def = &schema.columns[col];
    if let Some(v) = schema.column_default(col) {
        return Ok(value_to_eval(v).into_owned());
    }
    if def.auto_increment {
        return Ok(EvalValue::Int(0));
    }
    if def.not_null && !def.default_current_timestamp {
        return Err(SqlError::new(
            ErrorCategory::Constraint,
            1364,
            "HY000",
            format!("Field '{}' doesn't have a default value", def.name),
            Some(call.span),
        ));
    }
    Ok(EvalValue::Null)
}

/// `%.2f`, or `%.2e` once the number is too long to read.
fn two_decimals(v: f64) -> String {
    if v.abs() < 1e6 {
        return format!("{v:.2}");
    }
    let text = format!("{v:.2e}");
    match text.split_once('e') {
        Some((mantissa, exponent)) if !exponent.starts_with('-') => {
            format!("{mantissa}e+{exponent:0>2}")
        }
        _ => text,
    }
}

/// `v` in the largest of `units` (size and name, ascending) that it reaches; below the second
/// one as a whole number of `width` characters.
fn in_units(v: f64, units: &[(f64, &str)], width: usize) -> String {
    match units.iter().rev().find(|(size, _)| v.abs() >= *size) {
        Some(&(size, name)) if size > 1.0 => format!("{} {name}", two_decimals(v / size)),
        _ => format!("{:width$} {}", v.trunc() as i64, units[0].1),
    }
}

fn format_units(
    call: &mut Call<'_, '_, '_, '_, '_>,
    units: &[(f64, &str)],
    width: usize,
) -> Result<EvalValue<'static>, SqlError> {
    let v = call.value(0)?;
    if matches!(v, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let text = in_units(call.real(0, &v), units, width);
    Ok(string_value(false, text.into_bytes()))
}

const BYTES: &[(f64, &str)] = &[
    (1.0, "bytes"),
    (1024.0, "KiB"),
    (1_048_576.0, "MiB"),
    (1_073_741_824.0, "GiB"),
    (1_099_511_627_776.0, "TiB"),
    (1_125_899_906_842_624.0, "PiB"),
    (1_152_921_504_606_846_976.0, "EiB"),
];

const PICOSECONDS: &[(f64, &str)] = &[
    (1.0, "ps"),
    (1e3, "ns"),
    (1e6, "us"),
    (1e9, "ms"),
    (1e12, "s"),
    (60e12, "min"),
    (3600e12, "h"),
    (86_400e12, "d"),
];

/// A function from a string to a flag, `NULL` for `NULL`.
const FLAG: Function = Function {
    min_args: 1,
    max_args: 1,
    result: |args| Ok(ResultType::int(1, args[0].not_null)),
    ..Function::PURE
};

const TEXT: Function = Function {
    min_args: 1,
    max_args: 1,
    collation: CollationRule::Text(|_| false),
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    // This server is never a replica that could be waited for.
    Function {
        names: &["SOURCE_POS_WAIT"],
        min_args: 2,
        max_args: 4,
        volatile: |_| true,
        check_ok: false,
        eval: |_| Ok(EvalValue::Null),
        ..Function::PURE
    },
    // Without the `validate_password` component every password scores 0.
    Function {
        names: &["VALIDATE_PASSWORD_STRENGTH"],
        min_args: 1,
        max_args: 1,
        eval: |call| {
            Ok(match call.value(0)? {
                EvalValue::Null => EvalValue::Null,
                _ => EvalValue::Int(0),
            })
        },
        ..Function::PURE
    },
    // Text in a character set that UTF-8 text can stand for: what it cannot hold becomes `?`.
    Function {
        names: &["CHARSET LOSSY"],
        min_args: 2,
        max_args: 2,
        collation: CollationRule::Text(|i| i == 0),
        result: |args| {
            Ok(text_result(
                false,
                u64::from(args[0].chars()),
                args[0].not_null,
            ))
        },
        eval: |call| {
            let v = call.value(0)?;
            if matches!(v, EvalValue::Null) {
                return Ok(v);
            }
            let limit = match &call.args[1].kind {
                ExprKind::StrLit(cs) if cs.eq_ignore_ascii_case("ascii") => '\x7f',
                ExprKind::StrLit(cs) if cs.eq_ignore_ascii_case("latin1") => '\u{ff}',
                _ => '\u{ffff}',
            };
            let text: String = match &v {
                // `CHAR(233 USING latin1)`: the bytes are in that character set.
                EvalValue::Bytes(b) if limit == '\u{ff}' => {
                    b.iter().map(|&b| char::from(b)).collect()
                }
                v => call.text_of(0, v),
            };
            Ok(EvalValue::Text(Cow::Owned(
                text.chars()
                    .map(|c| if c > limit { '?' } else { c })
                    .collect(),
            )))
        },
        ..Function::PURE
    },
    Function {
        names: &["ANY_VALUE"],
        min_args: 1,
        max_args: 1,
        collation: CollationRule::Text(|_| true),
        result: |args| {
            let mut t = ResultType::new(args[0].col, args[0].not_null);
            if args[0].fsp > 0 {
                t = t.decimals(args[0].fsp);
            }
            Ok(t)
        },
        eval: |call| {
            Ok(match call.value(0)? {
                EvalValue::Enum { label, .. } | EvalValue::Set { label, .. } => {
                    EvalValue::Text(label)
                }
                value => value,
            })
        },
        ..Function::PURE
    },
    Function {
        names: &["UUID"],
        min_args: 0,
        max_args: 0,
        volatile: |_| true,
        check_ok: false,
        result: |_| Ok(text_result(false, 36, true)),
        eval: |_| Ok(string_value(false, uuid().into_bytes())),
        ..TEXT
    },
    Function {
        names: &["UUID_SHORT"],
        volatile: |_| true,
        check_ok: false,
        result: |_| Ok(ResultType::new(ColumnType::BigIntUnsigned, true).len(21)),
        eval: |_| Ok(EvalValue::UInt(uuid_short())),
        ..Function::PURE
    },
    Function {
        names: &["UUID_TO_BIN"],
        max_args: 2,
        result: |args| Ok(text_result(true, 16, args[0].not_null)),
        eval: uuid_to_bin,
        ..TEXT
    },
    Function {
        names: &["BIN_TO_UUID"],
        max_args: 2,
        result: |args| Ok(text_result(false, 36, args[0].not_null)),
        eval: bin_to_uuid,
        ..TEXT
    },
    Function {
        names: &["IS_UUID"],
        eval: |call| flag(call, |s| parse_uuid(s).is_some()),
        ..FLAG
    },
    Function {
        names: &["INET_ATON"],
        min_args: 1,
        max_args: 1,
        result: |_| Ok(ResultType::new(ColumnType::BigIntUnsigned, false).len(21)),
        eval: |call| {
            let Some(s) = call.string(0)? else {
                return Ok(EvalValue::Null);
            };
            Ok(match inet_aton(&s.bytes) {
                Some(n) => EvalValue::UInt(u64::from(n)),
                None => {
                    let text = format!("'{}'", String::from_utf8_lossy(&s.bytes));
                    invalid_address(call, "string", &text);
                    EvalValue::Null
                }
            })
        },
        ..Function::PURE
    },
    Function {
        names: &["INET_NTOA"],
        result: |_| Ok(text_result(false, 31, false)),
        eval: |call| {
            let Some(n) = call.int_arg(0)? else {
                return Ok(EvalValue::Null);
            };
            let Ok(n) = u32::try_from(n) else {
                let shown = if n < 0 {
                    format!("-({})", n.unsigned_abs())
                } else {
                    n.to_string()
                };
                invalid_address(call, "integer", &shown);
                return Ok(EvalValue::Null);
            };
            let text = std::net::Ipv4Addr::from(n).to_string();
            Ok(string_value(false, text.into_bytes()))
        },
        ..TEXT
    },
    Function {
        names: &["INET6_ATON"],
        result: |_| Ok(text_result(true, 16, false)),
        eval: |call| {
            let Some(s) = call.string(0)? else {
                return Ok(EvalValue::Null);
            };
            let bytes = match parse_v4(&s.bytes) {
                Some(v4) => Some(v4.to_vec()),
                None => parse_v6(&s.bytes).map(|v6| v6.to_vec()),
            };
            Ok(match bytes {
                Some(b) => EvalValue::Bytes(Cow::Owned(b)),
                None => {
                    let text = format!("'{}'", String::from_utf8_lossy(&s.bytes));
                    invalid_address(call, "string", &text);
                    EvalValue::Null
                }
            })
        },
        ..TEXT
    },
    Function {
        names: &["INET6_NTOA"],
        result: |_| Ok(text_result(false, 39, false)),
        eval: |call| {
            let Some(s) = call.string(0)? else {
                return Ok(EvalValue::Null);
            };
            let text = if !s.binary {
                None
            } else if let Ok(v4) = <[u8; 4]>::try_from(s.bytes.as_slice()) {
                Some(std::net::Ipv4Addr::from(v4).to_string())
            } else {
                <[u8; 16]>::try_from(s.bytes.as_slice()).ok().map(format_v6)
            };
            Ok(match text {
                Some(t) => string_value(false, t.into_bytes()),
                None => {
                    let text = String::from_utf8_lossy(&s.bytes).into_owned();
                    invalid_address(call, "string", &text);
                    EvalValue::Null
                }
            })
        },
        ..TEXT
    },
    Function {
        names: &["IS_IPV4"],
        eval: |call| flag(call, |s| parse_v4(s).is_some()),
        ..FLAG
    },
    Function {
        names: &["IS_IPV6"],
        eval: |call| flag(call, |s| parse_v6(s).is_some()),
        ..FLAG
    },
    Function {
        names: &["IS_IPV4_COMPAT"],
        eval: |call| {
            flag(call, |s| {
                s.len() == 16 && s[..12] == [0; 12] && s[12..] > [0, 0, 0, 1][..]
            })
        },
        ..FLAG
    },
    Function {
        names: &["IS_IPV4_MAPPED"],
        eval: |call| {
            flag(call, |s| {
                s.len() == 16 && s[..10] == [0; 10] && s[10..12] == [0xFF, 0xFF]
            })
        },
        ..FLAG
    },
    Function {
        names: &["SLEEP"],
        min_args: 1,
        max_args: 1,
        volatile: |_| true,
        check_ok: false,
        result: |_| Ok(ResultType::int(21, true)),
        eval: sleep,
        ..Function::PURE
    },
    Function {
        names: &["NAME_CONST"],
        min_args: 2,
        max_args: 2,
        collation: CollationRule::Text(|i| i == 1),
        result: name_const_type,
        eval: |call| call.value(1).map(EvalValue::into_owned),
        ..Function::PURE
    },
    // `VALUES(column)` outside `INSERT .. ON DUPLICATE KEY UPDATE`.
    Function {
        names: &["VALUES"],
        min_args: 1,
        max_args: 1,
        check_ok: false,
        result: |_| Ok(text_result(true, 0, false)),
        eval: |call| {
            call.warn(
                1681,
                "'VALUES function' is deprecated and will be removed in a future release."
                    .to_owned(),
            );
            Ok(EvalValue::Null)
        },
        ..TEXT
    },
    Function {
        names: &["DEFAULT"],
        min_args: 1,
        max_args: 1,
        check_ok: true,
        collation: CollationRule::Text(|_| true),
        result: |args| {
            if !matches!(args[0].expr.kind, ExprKind::Column { .. }) {
                return Err(SqlError::syntax(
                    "DEFAULT() requires a column name",
                    Some(args[0].expr.span),
                ));
            }
            Ok(ResultType::new(args[0].col, args[0].not_null))
        },
        eval: default_of,
        ..Function::PURE
    },
    Function {
        names: &["FORMAT_BYTES"],
        result: |_| Ok(text_result(false, 11, false)),
        eval: |call| format_units(call, BYTES, 4),
        ..TEXT
    },
    Function {
        names: &["FORMAT_PICO_TIME"],
        result: |_| Ok(text_result(false, 11, false)),
        eval: |call| format_units(call, PICOSECONDS, 3),
        ..TEXT
    },
];
