//! The JSON functions that are not `ScalarFunc` variants.

use std::collections::{BTreeMap, HashSet};

use super::string::text_result;
use super::*;
use crate::json::{ArrayIndex, JsonKey, JsonPath, PathLeg};
use crate::regex::{CompiledRegex, RegexFlags};

type Result_<T> = Result<T, SqlError>;

fn json_error(errno: u16, state: &'static str, message: String, span: Span) -> SqlError {
    SqlError::new(ErrorCategory::TypeError, errno, state, message, Some(span))
}

fn json_text<'a>(v: &JsonValue) -> EvalValue<'a> {
    EvalValue::Json(Cow::Owned(v.to_canonical_string()))
}

fn text<'a>(s: String) -> EvalValue<'a> {
    EvalValue::Text(Cow::Owned(s))
}

fn flag<'a>(b: bool) -> EvalValue<'a> {
    EvalValue::Int(i128::from(b))
}

/// Argument `i` as a JSON document, `None` for `NULL`.
fn document(call: &mut Call<'_, '_, '_, '_, '_>, i: usize) -> Result_<Option<JsonValue>> {
    let v = call.value(i)?;
    if matches!(v, EvalValue::Null) {
        return Ok(None);
    }
    let name = call.name.to_ascii_lowercase();
    eval_to_json_doc(&v, &name, i + 1, call.args[i].span).map(Some)
}

/// Argument `i` as a value to put into a document.
fn element(call: &mut Call<'_, '_, '_, '_, '_>, i: usize) -> Result_<JsonValue> {
    let v = call.value(i)?;
    eval_to_json_value(&v, call.args[i].span)
}

fn string(call: &mut Call<'_, '_, '_, '_, '_>, i: usize) -> Result_<Option<String>> {
    let v = call.value(i)?;
    Ok((!matches!(v, EvalValue::Null)).then(|| call.text_of(i, &v)))
}

fn path(call: &mut Call<'_, '_, '_, '_, '_>, i: usize) -> Result_<Option<JsonPath>> {
    let Some(raw) = string(call, i)? else {
        return Ok(None);
    };
    parse_json_path(&raw, Some(call.args[i].span)).map(Some)
}

fn matches_of<'d>(doc: &'d JsonValue, path: &JsonPath, span: Span) -> Result_<Vec<&'d JsonValue>> {
    let mut out = Vec::new();
    crate::json::eval_path(doc, path, &mut out, Some(span))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Searching and comparing
// ---------------------------------------------------------------------------

struct Search<'p> {
    pattern: &'p str,
    escape: Option<char>,
    one: bool,
    selected: Option<HashSet<*const JsonValue>>,
    found: Vec<String>,
}

impl Search<'_> {
    fn walk(&mut self, node: &JsonValue, at: &mut String, inside: bool) {
        if self.one && !self.found.is_empty() {
            return;
        }
        let inside = inside
            || self
                .selected
                .as_ref()
                .is_none_or(|s| s.contains(&std::ptr::from_ref(node)));
        let len = at.len();
        match node {
            JsonValue::String(s)
                if inside && Collation::Utf8mb4Bin.like_match(s, self.pattern, self.escape) =>
            {
                self.found.push(at.clone());
            }
            JsonValue::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    at.push_str(&format!("[{i}]"));
                    self.walk(item, at, inside);
                    at.truncate(len);
                }
            }
            JsonValue::Object(map) => {
                for (key, item) in map {
                    push_member(at, key.as_str());
                    self.walk(item, at, inside);
                    at.truncate(len);
                }
            }
            _ => {}
        }
    }
}

fn push_member(at: &mut String, key: &str) {
    at.push('.');
    let plain = key
        .chars()
        .enumerate()
        .all(|(i, c)| c == '_' || c == '$' || c.is_alphabetic() || (i > 0 && c.is_numeric()));
    if plain && !key.is_empty() {
        at.push_str(key);
    } else {
        crate::json::write_json_escaped_str(at, key);
    }
}

fn search<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let Some(doc) = document(call, 0)? else {
        return Ok(EvalValue::Null);
    };
    let Some(mode) = string(call, 1)? else {
        return Ok(EvalValue::Null);
    };
    let one = mode.eq_ignore_ascii_case("one");
    if !one && !mode.eq_ignore_ascii_case("all") {
        return Err(json_error(
            3154,
            "42000",
            "The oneOrAll argument to json_search may take these values: 'one' or 'all'.".into(),
            call.span,
        ));
    }
    let Some(pattern) = string(call, 2)? else {
        return Ok(EvalValue::Null);
    };
    let mut escape = Some('\\');
    if call.args.len() > 3
        && let Some(e) = string(call, 3)?
    {
        let mut chars = e.chars();
        match (chars.next(), chars.next()) {
            (c, None) => escape = c.or(escape),
            _ => {
                return Err(json_error(
                    1210,
                    "HY000",
                    "Incorrect arguments to ESCAPE".into(),
                    call.span,
                ));
            }
        }
    }
    let mut selected = None;
    for i in 4..call.args.len() {
        let Some(p) = path(call, i)? else {
            return Ok(EvalValue::Null);
        };
        selected.get_or_insert_with(HashSet::new).extend(
            matches_of(&doc, &p, call.span)?
                .into_iter()
                .map(std::ptr::from_ref),
        );
    }
    let mut search = Search {
        pattern: &pattern,
        escape,
        one,
        selected,
        found: Vec::new(),
    };
    search.walk(&doc, &mut String::from("$"), false);
    Ok(match search.found.len() {
        0 => EvalValue::Null,
        1 => json_text(&JsonValue::String(search.found.remove(0))),
        _ => json_text(&JsonValue::Array(
            search.found.into_iter().map(JsonValue::String).collect(),
        )),
    })
}

fn member_of<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let v = call.value(0)?;
    let Some(array) = document(call, 1)? else {
        return Ok(EvalValue::Null);
    };
    if matches!(v, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let v = eval_to_json_value(&v, call.args[0].span)?;
    Ok(flag(match &array {
        JsonValue::Array(items) => items.contains(&v),
        other => *other == v,
    }))
}

fn overlaps<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let Some(a) = document(call, 0)? else {
        return Ok(EvalValue::Null);
    };
    let Some(b) = document(call, 1)? else {
        return Ok(EvalValue::Null);
    };
    Ok(flag(match (&a, &b) {
        (JsonValue::Array(x), JsonValue::Array(y)) => x.iter().any(|v| y.contains(v)),
        (JsonValue::Array(x), v) | (v, JsonValue::Array(x)) => x.contains(v),
        (JsonValue::Object(x), JsonValue::Object(y)) => x.iter().any(|(k, v)| y.get(k) == Some(v)),
        (x, y) => x == y,
    }))
}

// ---------------------------------------------------------------------------
// Merging and changing
// ---------------------------------------------------------------------------

fn patch(target: JsonValue, change: JsonValue) -> JsonValue {
    let JsonValue::Object(change) = change else {
        return change;
    };
    let mut target = match target {
        JsonValue::Object(map) => map,
        _ => BTreeMap::new(),
    };
    for (key, v) in change {
        if matches!(v, JsonValue::Null) {
            target.remove(&key);
        } else {
            let old = target.remove(&key).unwrap_or(JsonValue::Null);
            target.insert(key, patch(old, v));
        }
    }
    JsonValue::Object(target)
}

fn merge_patch<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let mut merged = document(call, 0)?;
    for i in 1..call.args.len() {
        merged = match (merged, document(call, i)?) {
            (_, None) => None,
            (Some(a), Some(b)) => Some(patch(a, b)),
            // Whatever `NULL` stands for, a value that is not an object replaces it.
            (None, Some(b)) => (!matches!(b, JsonValue::Object(_))).then_some(b),
        };
    }
    Ok(merged.map_or(EvalValue::Null, |v| json_text(&v)))
}

fn preserve(a: JsonValue, b: JsonValue) -> JsonValue {
    match (a, b) {
        (JsonValue::Object(mut a), JsonValue::Object(b)) => {
            for (key, v) in b {
                let v = match a.remove(&key) {
                    Some(old) => preserve(old, v),
                    None => v,
                };
                a.insert(key, v);
            }
            JsonValue::Object(a)
        }
        (a, b) => {
            let wrap = |v| match v {
                JsonValue::Array(items) => items,
                v => vec![v],
            };
            let mut items = wrap(a);
            items.extend(wrap(b));
            JsonValue::Array(items)
        }
    }
}

fn merge_preserve<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    if call.name.eq_ignore_ascii_case("JSON_MERGE") {
        call.warn(
            1287,
            "'JSON_MERGE' is deprecated and will be removed in a future release. Please use \
             JSON_MERGE_PRESERVE/JSON_MERGE_PATCH instead"
                .into(),
        );
    }
    let Some(mut merged) = document(call, 0)? else {
        return Ok(EvalValue::Null);
    };
    for i in 1..call.args.len() {
        let Some(next) = document(call, i)? else {
            return Ok(EvalValue::Null);
        };
        merged = preserve(merged, next);
    }
    Ok(json_text(&merged))
}

fn resolve(index: &ArrayIndex, len: usize) -> Option<usize> {
    match *index {
        ArrayIndex::FromStart(i) => Some(i),
        ArrayIndex::FromLast(back) => len.checked_sub(back + 1),
    }
}

/// The one value that `legs` lead to.
fn target<'d>(mut at: &'d mut JsonValue, legs: &[PathLeg]) -> Option<&'d mut JsonValue> {
    for leg in legs {
        at = match (leg, at) {
            (PathLeg::Member(name), JsonValue::Object(map)) => {
                map.get_mut(&JsonKey(name.clone()))?
            }
            (PathLeg::ArrayIndex(i), JsonValue::Array(items)) => {
                let i = resolve(i, items.len())?;
                items.get_mut(i)?
            }
            (PathLeg::ArrayIndex(i), other) if resolve(i, 1) == Some(0) => other,
            _ => return None,
        };
    }
    Some(at)
}

/// `JSON_ARRAY_APPEND` and `JSON_ARRAY_INSERT`.
fn array_change<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let insert = call.name.eq_ignore_ascii_case("JSON_ARRAY_INSERT");
    if call.args.len().is_multiple_of(2) {
        return Err(SqlError::incorrect_param_count(
            &call.name.to_ascii_lowercase(),
            Some(call.span),
        ));
    }
    let Some(mut doc) = document(call, 0)? else {
        return Ok(EvalValue::Null);
    };
    for i in (1..call.args.len()).step_by(2) {
        let Some(p) = path(call, i)? else {
            return Ok(EvalValue::Null);
        };
        require_single_target_path(&p, Some(call.args[i].span))?;
        let v = element(call, i + 1)?;
        if insert {
            let Some((PathLeg::ArrayIndex(index), parent)) = p.legs.split_last() else {
                return Err(json_error(
                    3165,
                    "42000",
                    "A path expression is not a path to a cell in an array.".into(),
                    call.args[i].span,
                ));
            };
            if let Some(JsonValue::Array(items)) = target(&mut doc, parent) {
                let at = resolve(index, items.len()).unwrap_or(0).min(items.len());
                items.insert(at, v);
            }
        } else if let Some(at) = target(&mut doc, &p.legs) {
            match at {
                JsonValue::Array(items) => items.push(v),
                other => {
                    let old = std::mem::replace(other, JsonValue::Null);
                    *other = JsonValue::Array(vec![old, v]);
                }
            }
        }
    }
    Ok(json_text(&doc))
}

// ---------------------------------------------------------------------------
// Describing
// ---------------------------------------------------------------------------

fn depth(v: &JsonValue) -> i128 {
    1 + match v {
        JsonValue::Array(items) => items.iter().map(depth).max().unwrap_or(0),
        JsonValue::Object(map) => map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn pretty(v: &JsonValue, indent: usize, out: &mut String) {
    let pad = |out: &mut String, n: usize| out.extend(std::iter::repeat_n(' ', n));
    match v {
        JsonValue::Array(items) if !items.is_empty() => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                out.push_str(if i == 0 { "\n" } else { ",\n" });
                pad(out, indent + 2);
                pretty(item, indent + 2, out);
            }
            out.push('\n');
            pad(out, indent);
            out.push(']');
        }
        JsonValue::Object(map) if !map.is_empty() => {
            out.push('{');
            for (i, (key, item)) in map.iter().enumerate() {
                out.push_str(if i == 0 { "\n" } else { ",\n" });
                pad(out, indent + 2);
                crate::json::write_json_escaped_str(out, key.as_str());
                out.push_str(": ");
                pretty(item, indent + 2, out);
            }
            out.push('\n');
            pad(out, indent);
            out.push('}');
        }
        other => out.push_str(&other.to_canonical_string()),
    }
}

/// Bytes a length takes in MySQL's binary format, seven bits to a byte.
fn length_bytes(n: usize) -> usize {
    (usize::BITS - n.max(1).leading_zeros()).div_ceil(7) as usize
}

/// The size of `v` in MySQL's binary format without its type byte, and whether a container can
/// hold it in the entry itself.
fn binary_size(v: &JsonValue) -> (usize, bool) {
    let container = |keys: usize, values: Vec<&JsonValue>| {
        // Measured once: doing it again for the large format would double the work at each level.
        let sizes: Vec<(usize, bool, bool)> = values
            .into_iter()
            .map(|v| {
                let (n, inline) = binary_size(v);
                (n, inline, n == 4 && matches!(v, JsonValue::Int(_)))
            })
            .collect();
        let mut large = false;
        loop {
            let word = if large { 4 } else { 2 };
            let count = sizes.len();
            let mut size = 2 * word + count * (1 + word);
            if keys != usize::MAX {
                size += count * (word + 2) + keys;
            }
            for &(n, inline, int32) in &sizes {
                // 32-bit integers fit in an entry only in the large format.
                if !inline && !(large && int32) {
                    size += n;
                }
            }
            if large || size <= usize::from(u16::MAX) {
                return size;
            }
            large = true;
        }
    };
    match v {
        JsonValue::Null | JsonValue::Bool(_) => (1, true),
        JsonValue::Int(n) if i16::try_from(*n).is_ok() => (2, true),
        JsonValue::Int(n) if u16::try_from(*n).is_ok() => (2, true),
        JsonValue::Int(n) if i32::try_from(*n).is_ok() || u32::try_from(*n).is_ok() => (4, false),
        JsonValue::Int(_) | JsonValue::UInt(_) | JsonValue::Double(_) => (8, false),
        JsonValue::Decimal(d) => (4 + d.to_string().len() / 2, false),
        JsonValue::String(s) => (length_bytes(s.len()) + s.len(), false),
        JsonValue::Array(items) => (container(usize::MAX, items.iter().collect()), false),
        JsonValue::Object(map) => (
            container(
                map.keys().map(|k| k.as_str().len()).sum(),
                map.values().collect(),
            ),
            false,
        ),
    }
}

/// `JSON_DEPTH`, `JSON_PRETTY`, `JSON_STORAGE_SIZE` and `JSON_STORAGE_FREE`.
fn describe<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let Some(doc) = document(call, 0)? else {
        return Ok(EvalValue::Null);
    };
    let name = call.name.to_ascii_uppercase();
    Ok(match name.as_str() {
        "JSON_DEPTH" => EvalValue::Int(depth(&doc)),
        "JSON_PRETTY" => {
            let mut out = String::new();
            pretty(&doc, 0, &mut out);
            text(out)
        }
        "JSON_STORAGE_SIZE" => EvalValue::Int(1 + binary_size(&doc).0 as i128),
        // Documents are never updated in place.
        _ => EvalValue::Int(0),
    })
}

fn quote<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let v = call.value(0)?;
    match v {
        EvalValue::Null => Ok(EvalValue::Null),
        EvalValue::Text(s) => {
            let mut out = String::new();
            crate::json::write_json_escaped_str(&mut out, &s);
            Ok(text(out))
        }
        _ => Err(json_error(
            3064,
            "HY000",
            "Incorrect type for argument 1 in function json_quote.".into(),
            call.span,
        )),
    }
}

// ---------------------------------------------------------------------------
// JSON_VALUE
// ---------------------------------------------------------------------------

/// The parser writes `ERROR ON EMPTY` or `ERROR ON ERROR` as a call of this name.
pub(crate) const RAISE: &str = "JSON_VALUE ERROR";

/// A JSON value as the SQL type `to`; `Err` when it does not fit.
fn returned<'a>(
    v: &JsonValue,
    to: CastType,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<EvalValue<'a>, ()> {
    if matches!(v, JsonValue::Null) {
        return Ok(EvalValue::Null);
    }
    if to == CastType::Json {
        return Ok(json_text(v));
    }
    let scalar = match v {
        JsonValue::String(s) => text(s.clone()),
        JsonValue::Bool(b) if !matches!(to, CastType::Char(_) | CastType::Binary(_)) => flag(*b),
        JsonValue::Int(n) => EvalValue::Int(i128::from(*n)),
        JsonValue::UInt(n) => EvalValue::Int(i128::from(*n)),
        JsonValue::Double(f) => EvalValue::Float(*f),
        JsonValue::Decimal(d) => EvalValue::Decimal(*d),
        JsonValue::Array(_) | JsonValue::Object(_) => match to {
            CastType::Char(_) | CastType::Binary(_) => text(v.to_canonical_string()),
            _ => return Err(()),
        },
        other => text(other.to_canonical_string()),
    };
    match to {
        CastType::Char(limit) => {
            let s = eval_value_to_string(&scalar);
            let limit = limit.map_or(512, |n| n as usize);
            if s.chars().count() > limit {
                return Err(());
            }
            Ok(text(s))
        }
        CastType::Signed | CastType::Unsigned | CastType::Decimal { .. } | CastType::Double => {
            if let EvalValue::Text(s) = &scalar
                && s.trim().parse::<f64>().is_err()
            {
                return Err(());
            }
            let negative = eval_as_f64(&scalar).is_some_and(|f| f < 0.0);
            let before = ctx.config.functions.warning_count();
            let out = eval_cast_value(scalar, to, ctx, span).map_err(|_| ())?;
            let bad = ctx.config.functions.warning_count() != before;
            ctx.config.functions.truncate_warnings(before);
            // An integer with the sign bit set is another number in the other type.
            let wrapped = match out {
                EvalValue::Int(n) => !negative && n < 0,
                EvalValue::UInt(_) => negative,
                _ => false,
            };
            if bad || wrapped { Err(()) } else { Ok(out) }
        }
        CastType::Date | CastType::DateTime(_) | CastType::Time(_) => {
            let before = ctx.config.functions.warning_count();
            let out = eval_cast_value(scalar, to, ctx, span).map_err(|_| ())?;
            let bad = ctx.config.functions.warning_count() != before;
            ctx.config.functions.truncate_warnings(before);
            if bad || matches!(out, EvalValue::Null) {
                return Err(());
            }
            Ok(out)
        }
        _ => eval_cast_value(scalar, to, ctx, span).map_err(|_| ()),
    }
}

fn returning(args: &[Expr<'_>]) -> CastType {
    match &args[2].kind {
        ExprKind::Cast { target, .. } => *target,
        _ => CastType::Char(None),
    }
}

/// The value of an `ON EMPTY` or `ON ERROR` clause.
fn clause<'a>(
    call: &mut Call<'_, 'a, '_, '_, '_>,
    i: usize,
    to: CastType,
    error: SqlError,
) -> Result_<EvalValue<'a>> {
    if matches!(&call.args[i].kind, ExprKind::FuncCall { name, .. } if name == RAISE) {
        return Err(error);
    }
    let v = call.value(i)?;
    if matches!(v, EvalValue::Null) {
        return Ok(v);
    }
    let v = match (&v, to) {
        (EvalValue::Text(s), CastType::Json) => parse_json(s, Some(call.span))?,
        _ => eval_to_json_value(&v, call.span)?,
    };
    returned(&v, to, call.ctx, call.span).map_err(|()| error)
}

fn value_of<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let to = returning(call.args);
    let conversion = || {
        let kind = match to {
            CastType::Signed => "SIGNED",
            CastType::Unsigned => "UNSIGNED",
            CastType::Decimal { .. } => "DECIMAL",
            CastType::Double => "DOUBLE",
            CastType::Date => "DATE",
            CastType::DateTime(_) => "DATETIME",
            CastType::Time(_) => "TIME",
            CastType::Year => "YEAR",
            CastType::Json => "JSON",
            CastType::Char(_) | CastType::Binary(_) => "STRING",
        };
        json_error(
            1690,
            "22003",
            format!("{kind} value is out of range in 'json_value'"),
            call.span,
        )
    };
    let conversion = conversion();
    let doc = match document(call, 0) {
        Ok(Some(doc)) => doc,
        Ok(None) => return Ok(EvalValue::Null),
        Err(e) if e.errno == 3141 => {
            let v = clause(call, 4, to, e.clone())?;
            call.warn(3141, e.message);
            return Ok(v);
        }
        Err(e) => return Err(e),
    };
    let Some(p) = path(call, 1)? else {
        return Ok(EvalValue::Null);
    };
    let found = matches_of(&doc, &p, call.span)?;
    match found.as_slice() {
        [] => {
            let missing = json_error(
                3966,
                "22035",
                "No value was found by 'json_value' on the specified path.".into(),
                call.span,
            );
            clause(call, 3, to, missing)
        }
        [one] => match returned(one, to, call.ctx, call.span) {
            Ok(v) => Ok(v),
            Err(()) => clause(call, 4, to, conversion),
        },
        _ => {
            let many = json_error(
                3967,
                "22034",
                "More than one value was found by 'json_value' on the specified path.".into(),
                call.span,
            );
            clause(call, 4, to, many)
        }
    }
}

fn value_type(args: &[ArgType<'_, '_>]) -> Result_<ResultType> {
    let new = |col| ResultType::new(col, false);
    let target = match &args[2].expr.kind {
        ExprKind::Cast { target, .. } => *target,
        _ => CastType::Char(None),
    };
    Ok(match target {
        CastType::Signed => ResultType::int(21, false),
        CastType::Unsigned => new(ColumnType::BigIntUnsigned).len(21),
        CastType::Decimal { precision, scale } => {
            new(ColumnType::Decimal { precision, scale }).decimals(scale)
        }
        CastType::Double => ResultType::double(false),
        CastType::Date => new(ColumnType::Date),
        CastType::DateTime(fsp) => new(ColumnType::DateTime).decimals(fsp),
        CastType::Time(fsp) => new(ColumnType::Time).decimals(fsp),
        CastType::Year => new(ColumnType::Year),
        CastType::Json => new(ColumnType::Json),
        CastType::Char(n) => text_result(false, u64::from(n.unwrap_or(512)), false),
        CastType::Binary(n) => text_result(true, u64::from(n.unwrap_or(512)), false),
    })
}

// ---------------------------------------------------------------------------
// JSON Schema (draft 4)
// ---------------------------------------------------------------------------

struct Failure {
    keyword: &'static str,
    schema: String,
    document: String,
}

struct Schema<'d> {
    root: &'d JsonValue,
    steps: u32,
    span: Span,
}

fn member<'d>(v: &'d JsonValue, name: &str) -> Option<&'d JsonValue> {
    match v {
        JsonValue::Object(map) => map.get(&JsonKey(name.to_owned())),
        _ => None,
    }
}

fn number(v: &JsonValue) -> Option<f64> {
    match v {
        JsonValue::Int(n) => Some(*n as f64),
        JsonValue::UInt(n) => Some(*n as f64),
        JsonValue::Double(f) => Some(*f),
        JsonValue::Decimal(d) => Some(d.to_f64()),
        _ => None,
    }
}

fn has_type(v: &JsonValue, name: &JsonValue) -> bool {
    let JsonValue::String(name) = name else {
        return false;
    };
    match name.as_str() {
        "null" => matches!(v, JsonValue::Null),
        "boolean" => matches!(v, JsonValue::Bool(_)),
        "object" => matches!(v, JsonValue::Object(_)),
        "array" => matches!(v, JsonValue::Array(_)),
        "string" => matches!(v, JsonValue::String(_)),
        "number" => number(v).is_some(),
        "integer" => matches!(v, JsonValue::Int(_) | JsonValue::UInt(_)),
        _ => false,
    }
}

impl Schema<'_> {
    fn check(
        &mut self,
        schema: &JsonValue,
        doc: &JsonValue,
        at: &str,
        doc_at: &str,
    ) -> Result_<Option<Failure>> {
        self.steps += 1;
        let depth = at.matches('/').count();
        if self.steps > 100_000 || depth > 200 {
            return Err(SqlError::limit_exceeded(
                "JSON schema validation is too deep".to_owned(),
                Some(self.span),
            ));
        }
        let fail = |keyword| {
            Ok(Some(Failure {
                keyword,
                schema: at.to_owned(),
                document: doc_at.to_owned(),
            }))
        };
        if let Some(JsonValue::String(target)) = member(schema, "$ref") {
            let Some(mut to) = target.strip_prefix('#').map(|_| self.root) else {
                return Err(json_error(
                    1235,
                    "42000",
                    "This version of MySQL doesn't yet support 'references to remote resources \
                     in JSON schema'"
                        .into(),
                    self.span,
                ));
            };
            for part in target[1..].split('/').filter(|p| !p.is_empty()) {
                let part = part.replace("~1", "/").replace("~0", "~");
                match member(to, &part) {
                    Some(next) => to = next,
                    None => return fail("$ref"),
                }
            }
            return self.check(to, doc, &format!("{at}/$ref"), doc_at);
        }
        if let Some(t) = member(schema, "type") {
            let ok = match t {
                JsonValue::Array(any) => any.iter().any(|t| has_type(doc, t)),
                t => has_type(doc, t),
            };
            if !ok {
                return fail("type");
            }
        }
        if let Some(JsonValue::Array(all)) = member(schema, "enum")
            && !all.contains(doc)
        {
            return fail("enum");
        }
        let limit = |name| member(schema, name).and_then(number);
        let exclusive = |name| matches!(member(schema, name), Some(JsonValue::Bool(true)));
        if let Some(n) = number(doc) {
            if limit("minimum").is_some_and(|m| n < m || (n == m && exclusive("exclusiveMinimum")))
            {
                return fail("minimum");
            }
            if limit("maximum").is_some_and(|m| n > m || (n == m && exclusive("exclusiveMaximum")))
            {
                return fail("maximum");
            }
            if limit("multipleOf").is_some_and(|m| (n / m - (n / m).round()).abs() > 1e-9) {
                return fail("multipleOf");
            }
        }
        match doc {
            JsonValue::String(s) => {
                let n = s.chars().count() as f64;
                if limit("minLength").is_some_and(|m| n < m) {
                    return fail("minLength");
                }
                if limit("maxLength").is_some_and(|m| n > m) {
                    return fail("maxLength");
                }
                if let Some(JsonValue::String(pattern)) = member(schema, "pattern")
                    && !self.regex(pattern)?.is_match(s)
                {
                    return fail("pattern");
                }
            }
            JsonValue::Array(items) => {
                let n = items.len() as f64;
                if limit("minItems").is_some_and(|m| n < m) {
                    return fail("minItems");
                }
                if limit("maxItems").is_some_and(|m| n > m) {
                    return fail("maxItems");
                }
                if exclusive("uniqueItems") {
                    let mut sorted: Vec<&JsonValue> = items.iter().collect();
                    sorted.sort();
                    if sorted.windows(2).any(|w| w[0] == w[1]) {
                        return fail("uniqueItems");
                    }
                }
                let each = member(schema, "items");
                for (i, item) in items.iter().enumerate() {
                    let (sub, sub_at) = match each {
                        Some(JsonValue::Array(list)) => match list.get(i) {
                            Some(s) => (Some(s), format!("{at}/items/{i}")),
                            None => (
                                member(schema, "additionalItems"),
                                format!("{at}/additionalItems"),
                            ),
                        },
                        s => (s, format!("{at}/items")),
                    };
                    match sub {
                        Some(JsonValue::Bool(false)) => return fail("additionalItems"),
                        Some(sub @ JsonValue::Object(_)) => {
                            let failed =
                                self.check(sub, item, &sub_at, &format!("{doc_at}/{i}"))?;
                            if failed.is_some() {
                                return Ok(failed);
                            }
                        }
                        _ => {}
                    }
                }
            }
            JsonValue::Object(map) => {
                let n = map.len() as f64;
                if limit("minProperties").is_some_and(|m| n < m) {
                    return fail("minProperties");
                }
                if limit("maxProperties").is_some_and(|m| n > m) {
                    return fail("maxProperties");
                }
                if let Some(JsonValue::Array(required)) = member(schema, "required") {
                    for name in required {
                        if let JsonValue::String(name) = name
                            && !map.contains_key(&JsonKey(name.clone()))
                        {
                            return fail("required");
                        }
                    }
                }
                if let Some(JsonValue::Object(dependencies)) = member(schema, "dependencies") {
                    for (name, needs) in dependencies {
                        if !map.contains_key(name) {
                            continue;
                        }
                        match needs {
                            JsonValue::Array(others) => {
                                if others.iter().any(|o| {
                                    matches!(o, JsonValue::String(o)
                                        if !map.contains_key(&JsonKey(o.clone())))
                                }) {
                                    return fail("dependencies");
                                }
                            }
                            sub => {
                                if self.check(sub, doc, at, doc_at)?.is_some() {
                                    return fail("dependencies");
                                }
                            }
                        }
                    }
                }
                for (key, v) in map {
                    let key = key.as_str();
                    let doc_at = format!("{doc_at}/{key}");
                    let mut known = false;
                    if let Some(sub) = member(schema, "properties").and_then(|p| member(p, key)) {
                        known = true;
                        let failed =
                            self.check(sub, v, &format!("{at}/properties/{key}"), &doc_at)?;
                        if failed.is_some() {
                            return Ok(failed);
                        }
                    }
                    if let Some(JsonValue::Object(patterns)) = member(schema, "patternProperties") {
                        for (pattern, sub) in patterns {
                            if self.regex(pattern.as_str())?.is_match(key) {
                                known = true;
                                let sub_at = format!("{at}/patternProperties/{}", pattern.0);
                                let failed = self.check(sub, v, &sub_at, &doc_at)?;
                                if failed.is_some() {
                                    return Ok(failed);
                                }
                            }
                        }
                    }
                    if !known {
                        match member(schema, "additionalProperties") {
                            Some(JsonValue::Bool(false)) => return fail("additionalProperties"),
                            Some(sub @ JsonValue::Object(_)) => {
                                let sub_at = format!("{at}/additionalProperties");
                                let failed = self.check(sub, v, &sub_at, &doc_at)?;
                                if failed.is_some() {
                                    return Ok(failed);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
        if let Some(JsonValue::Array(all)) = member(schema, "allOf") {
            for (i, sub) in all.iter().enumerate() {
                if self
                    .check(sub, doc, &format!("{at}/allOf/{i}"), doc_at)?
                    .is_some()
                {
                    return fail("allOf");
                }
            }
        }
        for keyword in ["anyOf", "oneOf"] {
            if let Some(JsonValue::Array(list)) = member(schema, keyword) {
                let mut passed = 0;
                for (i, sub) in list.iter().enumerate() {
                    let sub_at = format!("{at}/{keyword}/{i}");
                    passed += usize::from(self.check(sub, doc, &sub_at, doc_at)?.is_none());
                }
                if passed == 0 || (keyword == "oneOf" && passed > 1) {
                    return fail(keyword);
                }
            }
        }
        if let Some(sub) = member(schema, "not")
            && self
                .check(sub, doc, &format!("{at}/not"), doc_at)?
                .is_none()
        {
            return fail("not");
        }
        Ok(None)
    }

    fn regex(&self, pattern: &str) -> Result_<CompiledRegex> {
        let flags = RegexFlags::from_collation_and_match_type(false, None, Some(self.span))?;
        CompiledRegex::compile(pattern, flags, Some(self.span))
    }
}

/// `JSON_SCHEMA_VALID` and `JSON_SCHEMA_VALIDATION_REPORT`.
fn schema_valid<'a>(call: &mut Call<'_, 'a, '_, '_, '_>) -> Result_<EvalValue<'a>> {
    let Some(schema) = document(call, 0)? else {
        return Ok(EvalValue::Null);
    };
    if !matches!(schema, JsonValue::Object(_)) {
        let name = call.name.to_ascii_lowercase();
        return Err(json_error(
            3853,
            "22032",
            format!("Invalid JSON type in argument 1 to function {name}; an object is required."),
            call.span,
        ));
    }
    let Some(doc) = document(call, 1)? else {
        return Ok(EvalValue::Null);
    };
    let mut check = Schema {
        root: &schema,
        steps: 0,
        span: call.span,
    };
    let failed = check.check(&schema, &doc, "#", "#")?;
    if call.name.eq_ignore_ascii_case("JSON_SCHEMA_VALID") {
        return Ok(flag(failed.is_none()));
    }
    let mut report = BTreeMap::new();
    let mut put = |key: &str, v| report.insert(JsonKey(key.to_owned()), v);
    put("valid", JsonValue::Bool(failed.is_none()));
    if let Some(f) = failed {
        let reason = format!(
            "The JSON document location '{}' failed requirement '{}' at JSON Schema location '{}'",
            f.document, f.keyword, f.schema
        );
        put("reason", JsonValue::String(reason));
        put("schema-location", JsonValue::String(f.schema));
        put("document-location", JsonValue::String(f.document));
        put("schema-failed-keyword", JsonValue::String(f.keyword.into()));
    }
    Ok(json_text(&JsonValue::Object(report)))
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

fn json_type(_: &[ArgType<'_, '_>]) -> Result_<ResultType> {
    Ok(ResultType::new(ColumnType::Json, false))
}

fn flag_type(_: &[ArgType<'_, '_>]) -> Result_<ResultType> {
    Ok(ResultType::int(1, false))
}

fn count_type(_: &[ArgType<'_, '_>]) -> Result_<ResultType> {
    Ok(ResultType::int(21, false))
}

const JSON: Function = Function {
    min_args: 2,
    max_args: usize::MAX,
    result: json_type,
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    // The `ERROR ON ..` marker of `JSON_VALUE`: typed like any argument, never evaluated.
    Function {
        names: &[RAISE],
        min_args: 0,
        max_args: 0,
        ..JSON
    },
    Function {
        names: &["JSON_SEARCH"],
        min_args: 3,
        eval: search,
        ..JSON
    },
    Function {
        names: &["MEMBER OF"],
        max_args: 2,
        result: flag_type,
        eval: member_of,
        ..JSON
    },
    Function {
        names: &["JSON_OVERLAPS"],
        max_args: 2,
        result: flag_type,
        eval: overlaps,
        ..JSON
    },
    Function {
        names: &["JSON_MERGE_PATCH"],
        eval: merge_patch,
        ..JSON
    },
    Function {
        names: &["JSON_MERGE_PRESERVE", "JSON_MERGE"],
        eval: merge_preserve,
        ..JSON
    },
    Function {
        names: &["JSON_ARRAY_APPEND", "JSON_ARRAY_INSERT"],
        min_args: 3,
        eval: array_change,
        ..JSON
    },
    Function {
        names: &["JSON_DEPTH", "JSON_STORAGE_SIZE", "JSON_STORAGE_FREE"],
        min_args: 1,
        max_args: 1,
        result: count_type,
        eval: describe,
        ..JSON
    },
    Function {
        names: &["JSON_PRETTY"],
        min_args: 1,
        max_args: 1,
        collation: CollationRule::Text(|_| false),
        result: |_| {
            let mut t = ResultType::new(ColumnType::Text, false).len(268_435_456);
            t.mysql_type = Some(251);
            Ok(t)
        },
        eval: describe,
        ..JSON
    },
    Function {
        names: &["JSON_QUOTE"],
        min_args: 1,
        max_args: 1,
        collation: CollationRule::Text(|_| false),
        result: |args| {
            let chars = u64::from(args[0].chars()) * 6 + 2;
            Ok(text_result(false, chars, false))
        },
        eval: quote,
        ..JSON
    },
    Function {
        names: &["JSON_VALUE"],
        min_args: 5,
        max_args: 5,
        collation: CollationRule::Text(|_| false),
        result: value_type,
        eval: value_of,
        ..JSON
    },
    Function {
        names: &["JSON_SCHEMA_VALID"],
        max_args: 2,
        result: flag_type,
        eval: schema_valid,
        ..JSON
    },
    Function {
        names: &["JSON_SCHEMA_VALIDATION_REPORT"],
        max_args: 2,
        eval: schema_valid,
        ..JSON
    },
];
