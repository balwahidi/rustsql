//! String functions.

use super::*;

/// Longest result, in characters, typed as `VARCHAR`; past it the column is long text.
const MAX_VARCHAR_CHARS: u64 = 16_383;

/// The type of a string result of at most `chars` characters.
pub(super) fn text_result(binary: bool, chars: u64, not_null: bool) -> ResultType {
    let short = u32::try_from(chars.min(MAX_VARCHAR_CHARS)).unwrap_or(0);
    if chars <= MAX_VARCHAR_CHARS {
        let col = if binary {
            ColumnType::VarBinary(short)
        } else {
            ColumnType::Varchar(short)
        };
        return ResultType::new(col, not_null);
    }
    let (col, bytes) = if binary {
        (ColumnType::Blob, chars)
    } else {
        (ColumnType::Text, chars.saturating_mul(4))
    };
    let mut out = ResultType::new(col, not_null).len(u32::try_from(bytes).unwrap_or(u32::MAX));
    out.mysql_type = Some(251);
    out
}

fn any_binary(args: &[ArgType<'_, '_>]) -> bool {
    args.iter().any(ArgType::is_binary)
}

fn sum_chars(args: &[ArgType<'_, '_>]) -> u64 {
    args.iter().map(|a| u64::from(a.chars())).sum()
}

fn max_chars(args: &[ArgType<'_, '_>]) -> u64 {
    args.iter().map(|a| u64::from(a.chars())).max().unwrap_or(0)
}

/// A string argument: its bytes, and whether it is a binary string.
pub(super) struct Str {
    pub bytes: Vec<u8>,
    pub binary: bool,
}

impl Str {
    /// As the operand of a function that gives text or binary strings, whatever this is.
    fn converted(self, binary: bool) -> Result<Self, SqlError> {
        if self.binary && !binary && std::str::from_utf8(&self.bytes).is_err() {
            return Err(SqlError::not_convertible(&self.bytes));
        }
        Ok(Self { binary, ..self })
    }

    /// The byte offset of every character, and the end.
    fn boundaries(&self) -> Vec<usize> {
        let mut out: Vec<usize> = (0..self.bytes.len())
            .filter(|&i| self.binary || self.bytes[i] & 0xC0 != 0x80)
            .collect();
        out.push(self.bytes.len());
        out
    }
}

/// A string result: binary bytes, or text in the connection character set.
pub(super) fn string_value(binary: bool, bytes: Vec<u8>) -> EvalValue<'static> {
    if binary {
        return EvalValue::Bytes(Cow::Owned(bytes));
    }
    match String::from_utf8(bytes) {
        Ok(s) => EvalValue::Text(Cow::Owned(s)),
        Err(e) => EvalValue::Bytes(Cow::Owned(e.into_bytes())),
    }
}

impl Call<'_, '_, '_, '_, '_> {
    /// Argument `i` as a string, or `None` if it is `NULL`.
    pub(super) fn string(&mut self, i: usize) -> Result<Option<Str>, SqlError> {
        let v = self.value(i)?;
        Ok(match v {
            EvalValue::Null => None,
            v => Some(Str {
                binary: matches!(
                    v,
                    EvalValue::Bytes(_) | EvalValue::RawStringBytes(_) | EvalValue::Bit { .. }
                ),
                bytes: self.bytes_of(i, &v),
            }),
        })
    }

    /// Argument `i` as an integer, or `None` if it is `NULL`.
    pub(super) fn int_arg(&mut self, i: usize) -> Result<Option<i128>, SqlError> {
        let v = self.value(i)?;
        Ok(match v {
            EvalValue::Null => None,
            v => Some(self.integer(i, &v)),
        })
    }

    /// Whether a result of `bytes` bytes is past `max_allowed_packet`, with MySQL's warning.
    pub(super) fn too_large(&self, bytes: u128) -> bool {
        over_max_packet(self.ctx, self.name, bytes)
    }
}

/// Whether a result of `bytes` bytes of the function `name` is past `max_allowed_packet`, with
/// MySQL's warning: the result is then `NULL`.
#[inline]
pub(crate) fn over_max_packet(ctx: EvalCtx<'_>, name: &str, bytes: u128) -> bool {
    let over = bytes > ctx.config.max_packet_bytes as u128;
    if over {
        warn_of_packet(ctx, name);
    }
    over
}

#[cold]
fn warn_of_packet(ctx: EvalCtx<'_>, name: &str) {
    let (name, max) = (name.to_ascii_lowercase(), ctx.config.max_packet_bytes);
    let message =
        format!("Result of {name}() was larger than max_allowed_packet ({max}) - truncated");
    ctx.config.functions.warn(1301, message);
}

fn ascii(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    Ok(match call.string(0)? {
        None => EvalValue::Null,
        Some(s) => EvalValue::Int(i128::from(s.bytes.first().copied().unwrap_or(0))),
    })
}

fn ord(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    Ok(match call.string(0)? {
        None => EvalValue::Null,
        Some(s) => {
            let first = s.boundaries().get(1).copied().unwrap_or(0).min(4);
            let code = s.bytes[..first]
                .iter()
                .fold(0u32, |acc, &b| acc << 8 | u32::from(b));
            EvalValue::Int(i128::from(code))
        }
    })
}

/// `CHAR(n, ..)`, with a binary result unless `text`.
fn char_codes(
    call: &mut Call<'_, '_, '_, '_, '_>,
    text: bool,
) -> Result<EvalValue<'static>, SqlError> {
    let mut out = Vec::new();
    for i in 0..call.args.len() {
        if let Some(n) = call.int_arg(i)? {
            let code = (n as u32).to_be_bytes();
            let skip = code.iter().take(3).take_while(|&&b| b == 0).count();
            out.extend_from_slice(&code[skip..]);
        }
    }
    if text && let Err(e) = std::str::from_utf8(&out) {
        let bad: String = out[e.valid_up_to()..]
            .iter()
            .take(6)
            .map(|b| format!("{b:02X}"))
            .collect();
        call.warn(1300, format!("Invalid utf8mb4 character string: '{bad}'"));
        return Ok(EvalValue::Null);
    }
    Ok(string_value(!text, out))
}

fn elt(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let n = call.int_arg(0)?.unwrap_or(0);
    let picked = usize::try_from(n)
        .ok()
        .filter(|&n| n >= 1 && n < call.args.len());
    let Some(i) = picked else {
        return Ok(EvalValue::Null);
    };
    Ok(match call.string(i)? {
        None => EvalValue::Null,
        Some(s) => {
            let binary = s.binary || is_binary_among(call, 1..call.args.len())?;
            string_value(binary, s.bytes)
        }
    })
}

/// Whether one of these arguments makes the result a binary string.
fn is_binary_among(
    call: &Call<'_, '_, '_, '_, '_>,
    mut args: std::ops::Range<usize>,
) -> Result<bool, SqlError> {
    args.try_fold(false, |found, i| {
        if found || is_plain_literal(&call.args[i]) {
            return Ok(found);
        }
        let c = call.collation(i)?;
        Ok(c.collation == Collation::Binary && c.coercibility < Coercibility::Numeric)
    })
}

fn make_set(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(bits) = call.int_arg(0)? else {
        return Ok(EvalValue::Null);
    };
    let bits = bits as u64;
    let mut out = Vec::new();
    let (mut binary, mut any) = (false, false);
    for i in 1..call.args.len().min(65) {
        if bits & (1 << (i - 1)) == 0 {
            continue;
        }
        let Some(s) = call.string(i)? else {
            continue;
        };
        if call.too_large(out.len() as u128 + s.bytes.len() as u128 + 1) {
            return Ok(EvalValue::Null);
        }
        if any {
            out.push(b',');
        }
        any = true;
        binary |= s.binary;
        out.extend(s.bytes);
    }
    let binary = binary || is_binary_among(call, 1..call.args.len())?;
    Ok(string_value(binary, out))
}

fn export_set(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(bits) = call.int_arg(0)? else {
        return Ok(EvalValue::Null);
    };
    let (Some(on), Some(off)) = (call.string(1)?, call.string(2)?) else {
        return Ok(EvalValue::Null);
    };
    let sep = if call.args.len() > 3 {
        match call.string(3)? {
            Some(s) => s,
            None => return Ok(EvalValue::Null),
        }
    } else {
        Str {
            bytes: vec![b','],
            binary: false,
        }
    };
    let mut count = 64;
    if call.args.len() > 4 {
        let Some(n) = call.int_arg(4)? else {
            return Ok(EvalValue::Null);
        };
        count = u64::try_from(n).map_or(64, |n| n.min(64)) as u32;
    }
    let longest = on.bytes.len().max(off.bytes.len()) + sep.bytes.len();
    if call.too_large(longest as u128 * u128::from(count)) {
        return Ok(EvalValue::Null);
    }
    let mut out = Vec::new();
    for i in 0..count {
        if i > 0 {
            out.extend_from_slice(&sep.bytes);
        }
        let set = (bits as u64) >> i & 1 == 1;
        out.extend_from_slice(if set { &on.bytes } else { &off.bytes });
    }
    Ok(string_value(on.binary || off.binary || sep.binary, out))
}

fn insert(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    let (Some(pos), Some(len), Some(new)) = (call.int_arg(1)?, call.int_arg(2)?, call.string(3)?)
    else {
        return Ok(EvalValue::Null);
    };
    let new = new.converted(s.binary)?;
    let bounds = s.boundaries();
    let chars = bounds.len() - 1;
    let start = usize::try_from(pos - 1).ok().filter(|&p| p < chars);
    let Some(start) = start else {
        return Ok(string_value(s.binary, s.bytes));
    };
    let end = usize::try_from(len)
        .ok()
        .and_then(|len| start.checked_add(len))
        .map_or(chars, |end| end.min(chars));
    if call.too_large(s.bytes.len() as u128 + new.bytes.len() as u128) {
        return Ok(EvalValue::Null);
    }
    let mut out = s.bytes[..bounds[start]].to_vec();
    out.extend_from_slice(&new.bytes);
    out.extend_from_slice(&s.bytes[bounds[end]..]);
    Ok(string_value(s.binary, out))
}

fn repeat(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let (Some(s), Some(n)) = (call.string(0)?, call.int_arg(1)?) else {
        return Ok(EvalValue::Null);
    };
    let n = if s.bytes.is_empty() { 0 } else { n.max(0) };
    if call.too_large((n as u128).saturating_mul(s.bytes.len() as u128)) {
        return Ok(EvalValue::Null);
    }
    Ok(string_value(s.binary, s.bytes.repeat(n as usize)))
}

fn space(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(n) = call.int_arg(0)? else {
        return Ok(EvalValue::Null);
    };
    let n = n.max(0) as u128;
    if call.too_large(n) {
        return Ok(EvalValue::Null);
    }
    Ok(string_value(false, vec![b' '; n as usize]))
}

/// The type of `REPEAT` and `SPACE`, whose length is known only for a constant count.
fn repeated_type(count: &ArgType<'_, '_>, unit: u32, binary: bool) -> ResultType {
    match count.expr.kind {
        ExprKind::IntLit(n) => {
            let n = u64::try_from(n).unwrap_or(0);
            text_result(binary, n.saturating_mul(u64::from(unit)), false)
        }
        _ => text_result(binary, 1 << 26, false),
    }
}

fn quote(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(s) = call.string(0)? else {
        return Ok(string_value(false, b"NULL".to_vec()));
    };
    if call.too_large(s.bytes.len() as u128 * 2 + 2) {
        return Ok(EvalValue::Null);
    }
    let s = s.converted(false)?;
    let mut out = vec![b'\''];
    for &b in &s.bytes {
        match b {
            b'\\' | b'\'' => out.extend([b'\\', b]),
            0 => out.extend(*b"\\0"),
            0x1A => out.extend(*b"\\Z"),
            b => out.push(b),
        }
    }
    out.push(b'\'');
    Ok(string_value(s.binary, out))
}

fn soundex(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    // Every character past ASCII counts as a letter without a code.
    const CODES: &[u8; 26] = b"01230120022455012623010202";
    let code = |c: char| {
        if c.is_ascii_alphabetic() {
            CODES[usize::from(c.to_ascii_uppercase() as u8 - b'A')] as char
        } else {
            '0'
        }
    };
    // The bytes of a binary string are its characters, and none past ASCII is a letter.
    let text: String = if s.binary {
        s.bytes
            .iter()
            .filter(|b| b.is_ascii())
            .copied()
            .map(char::from)
            .collect()
    } else {
        String::from_utf8_lossy(&s.bytes).into_owned()
    };
    let mut letters = text
        .chars()
        .filter(|c| c.is_ascii_alphabetic() || !c.is_ascii());
    let mut out = String::new();
    if let Some(first) = letters.next() {
        out.push(first.to_ascii_uppercase());
        let mut last = code(first);
        for c in letters {
            let next = code(c);
            if next != '0' && next != last {
                out.push(next);
                last = next;
            }
        }
        for _ in out.chars().count()..4 {
            out.push('0');
        }
    }
    Ok(string_value(s.binary, out.into_bytes()))
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The length of the base64 form of `n` bytes, with a newline every 76 characters.
fn base64_len(n: u64) -> u64 {
    let chars = n.div_ceil(3).saturating_mul(4);
    chars.saturating_add(chars.saturating_sub(1) / 76)
}

fn to_base64(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    let len = base64_len(s.bytes.len() as u64);
    if call.too_large(u128::from(len)) {
        return Ok(EvalValue::Null);
    }
    Ok(string_value(false, encode_base64(&s.bytes).into_bytes()))
}

/// `bytes` in base64, with a newline every 76 characters.
pub(in crate::exec) fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(base64_len(bytes.len() as u64) as usize);
    let mut column = 0;
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 4];
        group[1..1 + chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes(group);
        for i in 0..4 {
            if column == 76 {
                out.push('\n');
                column = 0;
            }
            column += 1;
            out.push(if i <= chunk.len() {
                BASE64[(bits >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

fn decode_base64(text: &[u8]) -> Option<Vec<u8>> {
    let text: Vec<u8> = text
        .iter()
        .copied()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C))
        .collect();
    if !text.len().is_multiple_of(4) {
        return None;
    }
    let padding = text.iter().rev().take_while(|&&b| b == b'=').count();
    if padding > 2 {
        return None;
    }
    let data = &text[..text.len() - padding];
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut count) = (0u32, 0);
    for b in data {
        let digit = BASE64.iter().position(|d| d == b)?;
        bits = (bits << 6 | digit as u32) & 0xFF_FFFF;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

fn from_base64(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    Ok(
        match call.string(0)?.and_then(|s| decode_base64(&s.bytes)) {
            None => EvalValue::Null,
            Some(out) => EvalValue::Bytes(Cow::Owned(out)),
        },
    )
}

/// The group separator, the decimal point and whether groups follow the Indian system.
fn locale_format(locale: &str) -> Option<(Option<char>, char, bool)> {
    let (language, country) = locale.split_once('_')?;
    let l = format!(
        "{}_{}",
        language.to_ascii_lowercase(),
        country.to_ascii_uppercase()
    );
    Some(match l.as_str() {
        "en_IN" | "ta_IN" | "te_IN" => (Some(','), '.', true),
        "be_BY" | "da_DK" | "de_BE" | "de_DE" | "de_LU" | "es_AR" | "es_ES" | "fo_FO" | "hu_HU"
        | "id_ID" | "is_IS" | "lt_LT" | "mn_MN" | "nb_NO" | "no_NO" | "ro_RO" | "ru_UA"
        | "sq_AL" | "tr_TR" | "uk_UA" | "vi_VN" => (Some('.'), ',', false),
        "ca_ES" | "de_AT" | "el_GR" | "eu_ES" | "fr_BE" | "fr_CA" | "fr_CH" | "fr_FR" | "gl_ES"
        | "hr_HR" | "it_IT" | "nl_BE" | "nl_NL" | "pl_PL" | "pt_BR" | "pt_PT" | "sl_SI" => {
            (None, ',', false)
        }
        "cs_CZ" | "et_EE" | "fi_FI" | "lv_LV" | "mk_MK" | "ru_RU" | "sk_SK" | "sv_FI" | "sv_SE" => {
            (Some(' '), ',', false)
        }
        "bg_BG" => (Some('\0'), ',', false),
        "de_CH" => (Some('\''), '.', false),
        "it_CH" | "rm_CH" => (Some('\''), ',', false),
        "sr_RS" => (None, '.', false),
        "gu_IN" | "he_IL" | "hi_IN" | "ja_JP" | "ko_KR" | "ms_MY" | "th_TH" | "ur_PK" | "es_MX"
        | "es_US" => (Some(','), '.', false),
        l if ["ar_", "en_", "zh_"].iter().any(|p| l.starts_with(p)) => (Some(','), '.', false),
        _ => return None,
    })
}

fn format(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let x = call.value(0)?;
    let d = call.int_arg(1)?;
    let (Some(d), false) = (d, matches!(x, EvalValue::Null)) else {
        return Ok(EvalValue::Null);
    };
    let d = d.clamp(0, 30) as usize;
    let mut style = (Some(','), '.', false);
    if call.args.len() > 2 {
        let name = call.string(2)?.map(|s| s.bytes);
        let name = name.map_or_else(
            || "NULL".to_owned(),
            |b| String::from_utf8_lossy(&b).into_owned(),
        );
        match locale_format(&name) {
            Some(found) => style = found,
            None => call.warn(1649, format!("Unknown locale: '{name}'")),
        }
    }
    let number = match x {
        EvalValue::Int(n) => n.to_string(),
        EvalValue::UInt(u) => u.to_string(),
        EvalValue::Decimal(dec) if usize::from(dec.scale()) <= d => dec.to_string(),
        EvalValue::Decimal(dec) => match dec.round_to(d as i32) {
            Ok(dec) => dec.to_string(),
            Err(_) => return Err(call.out_of_range("DECIMAL")),
        },
        x => format!("{:.d$}", call.real(0, &x)),
    };
    let (negative, number) = match number.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, number.as_str()),
    };
    let (int, frac) = number.split_once('.').unwrap_or((number, ""));
    let (group, point, indian) = style;
    let mut out = String::new();
    // A value that rounds to zero has no sign.
    if negative && number.bytes().any(|b| (b'1'..=b'9').contains(&b)) {
        out.push('-');
    }
    for (i, c) in int.char_indices() {
        let left = int.len() - i;
        let boundary = if indian {
            left == 3 || (left > 3 && (left - 3).is_multiple_of(2))
        } else {
            left.is_multiple_of(3)
        };
        if i > 0 && boundary {
            out.extend(group);
        }
        out.push(c);
    }
    if d > 0 {
        out.push(point);
        out.push_str(frac);
        out.extend(std::iter::repeat_n('0', d.saturating_sub(frac.len())));
    }
    Ok(string_value(false, out.into_bytes()))
}

fn weight_string(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let mut v = call.value(0)?;
    // `AS CHAR(n)` and `AS BINARY(n)` cut or pad the value before it is weighed.
    if call.args.len() > 1 && !matches!(v, EvalValue::Null) {
        let n = call.value(1)?;
        let n = usize::try_from(call.integer(1, &n)).unwrap_or(0);
        if call.too_large(n as u128 * 3) {
            return Ok(EvalValue::Null);
        }
        if call.name.eq_ignore_ascii_case("WEIGHT_STRING BINARY") {
            let mut bytes = call.bytes_of(0, &v);
            bytes.resize(n, 0);
            return Ok(EvalValue::Bytes(Cow::Owned(bytes)));
        }
        let text = call.text_of(0, &v);
        // Not where MySQL does not pad to compare.
        let padding = match call.arg_types()?[0].collation.collation {
            Collation::Utf8mb40900AiCi | Collation::Utf8mb40900AsCs | Collation::Utf8mb40900Bin => {
                0
            }
            _ => n.saturating_sub(text.chars().count()),
        };
        let text = text
            .chars()
            .take(n)
            .chain(std::iter::repeat_n(' ', padding))
            .collect();
        v = EvalValue::Text(Cow::Owned(text));
    }
    let unsupported =
        |span| SqlError::unsupported("WEIGHT_STRING is not supported for this value", Some(span));
    let text = match v {
        EvalValue::Null => return Ok(EvalValue::Null),
        EvalValue::Text(_) => call.text_of(0, &v),
        EvalValue::Bytes(ref b) => return Ok(EvalValue::Bytes(Cow::Owned(b.to_vec()))),
        EvalValue::Int(n) => {
            let flipped = (n as i64 as u64) ^ (1 << 63);
            return Ok(EvalValue::Bytes(Cow::Owned(flipped.to_be_bytes().to_vec())));
        }
        EvalValue::Decimal(_) | EvalValue::Float(_) | EvalValue::Float32(_) => {
            return Ok(EvalValue::Null);
        }
        _ => return Err(unsupported(call.span)),
    };
    if call.too_large(text.len() as u128 * 3) {
        return Ok(EvalValue::Null);
    }
    let out = call.arg_types()?[0]
        .collation
        .collation
        .weight_string(&text);
    Ok(EvalValue::Bytes(Cow::Owned(out)))
}

/// `TRIM([LEADING | TRAILING | BOTH] remstr FROM str)`, given `(str [, remstr])`.
fn trim(
    call: &mut Call<'_, '_, '_, '_, '_>,
    leading: bool,
    trailing: bool,
) -> Result<EvalValue<'static>, SqlError> {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    let remove = if call.args.len() > 1 {
        match call.string(1)? {
            Some(r) => r.converted(s.binary)?,
            None => return Ok(EvalValue::Null),
        }
    } else {
        Str {
            bytes: vec![b' '],
            binary: false,
        }
    };
    let binary = s.binary;
    let mut out = s.bytes.as_slice();
    if !remove.bytes.is_empty() {
        while let Some(rest) = out
            .strip_prefix(remove.bytes.as_slice())
            .filter(|_| leading)
        {
            out = rest;
        }
        while let Some(rest) = out
            .strip_suffix(remove.bytes.as_slice())
            .filter(|_| trailing)
        {
            out = rest;
        }
    }
    Ok(string_value(binary, out.to_vec()))
}

const TRIM: Function = Function {
    max_args: 2,
    collation: CollationRule::Text(|i| i == 0),
    result: |args| {
        let chars = u64::from(args[0].chars());
        let not_null = args.iter().all(|a| a.not_null);
        Ok(text_result(args[0].is_binary(), chars, not_null))
    },
    ..STRING
};

const STRING: Function = Function {
    min_args: 1,
    max_args: 1,
    collation: CollationRule::Text(|_| false),
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["ASCII"],
        min_args: 1,
        max_args: 1,
        result: |args| Ok(ResultType::int(3, args[0].not_null)),
        eval: ascii,
        ..Function::PURE
    },
    Function {
        names: &["ORD"],
        min_args: 1,
        max_args: 1,
        result: |args| Ok(ResultType::int(21, args[0].not_null)),
        eval: ord,
        ..Function::PURE
    },
    // The parser names `CHAR(..)` and `CHAR(.. USING charset)` so.
    Function {
        names: &["CHAR", "CHAR BINARY"],
        max_args: usize::MAX,
        result: |args| Ok(text_result(true, 4 * args.len() as u64, false)),
        eval: |call| char_codes(call, false),
        ..STRING
    },
    Function {
        names: &["CHAR UTF8MB4"],
        max_args: usize::MAX,
        result: |args| Ok(text_result(false, 4 * args.len() as u64, false)),
        eval: |call| char_codes(call, true),
        ..STRING
    },
    Function {
        names: &["ELT"],
        min_args: 2,
        max_args: usize::MAX,
        collation: CollationRule::Text(|i| i > 0),
        result: |args| {
            let rest = &args[1..];
            Ok(text_result(any_binary(rest), max_chars(rest), false))
        },
        eval: elt,
        ..STRING
    },
    Function {
        names: &["MAKE_SET"],
        min_args: 2,
        max_args: usize::MAX,
        collation: CollationRule::Text(|i| i > 0),
        result: |args| {
            let rest = &args[1..];
            let chars = sum_chars(rest) + rest.len() as u64 - 1;
            Ok(text_result(any_binary(rest), chars, args[0].not_null))
        },
        eval: make_set,
        ..STRING
    },
    Function {
        names: &["EXPORT_SET"],
        min_args: 3,
        max_args: 5,
        collation: CollationRule::Text(|i| (1..4).contains(&i)),
        result: |args| {
            let strings = &args[1..args.len().min(4)];
            let sep = args.get(3).map_or(1, |a| u64::from(a.chars()));
            let chars = 64 * max_chars(&args[1..3]) + 63 * sep;
            Ok(text_result(any_binary(strings), chars, false))
        },
        eval: export_set,
        ..STRING
    },
    Function {
        names: &["INSERT"],
        min_args: 4,
        max_args: 4,
        collation: CollationRule::Text(|i| i == 0),
        result: |args| {
            let binary = args[0].is_binary();
            let chars = u64::from(args[0].chars()) + u64::from(args[3].chars());
            Ok(text_result(binary, chars, false))
        },
        eval: insert,
        ..STRING
    },
    Function {
        names: &["REPEAT"],
        min_args: 2,
        max_args: 2,
        collation: CollationRule::Text(|i| i == 0),
        result: |args| {
            Ok(repeated_type(
                &args[1],
                args[0].chars(),
                args[0].is_binary(),
            ))
        },
        eval: repeat,
        ..STRING
    },
    Function {
        names: &["SPACE"],
        // `SPACE(-1)` is an empty `VARCHAR`, though `REPEAT('a', -1)` is long text.
        result: |args| {
            Ok(match args[0].expr.kind {
                ExprKind::UnaryNeg(_) => text_result(false, 0, false),
                _ => repeated_type(&args[0], 1, false),
            })
        },
        eval: space,
        ..STRING
    },
    Function {
        names: &["QUOTE"],
        result: |args| {
            let chars = u64::from(args[0].chars()) * 2 + 2;
            Ok(text_result(false, chars, args[0].not_null))
        },
        eval: quote,
        ..STRING
    },
    Function {
        names: &["SOUNDEX"],
        collation: CollationRule::Text(|_| true),
        result: |args| {
            let chars = u64::from(args[0].chars().max(4));
            Ok(text_result(args[0].is_binary(), chars, args[0].not_null))
        },
        eval: soundex,
        ..STRING
    },
    Function {
        names: &["TO_BASE64"],
        result: |args| {
            let number = args[0].collation.coercibility == Coercibility::Numeric;
            let is_text = !number && !args[0].is_binary();
            let bytes = u64::from(args[0].chars()) * if is_text { 4 } else { 1 };
            Ok(text_result(false, base64_len(bytes), args[0].not_null))
        },
        eval: to_base64,
        ..STRING
    },
    Function {
        names: &["FROM_BASE64"],
        result: |args| {
            let bytes = u64::from(args[0].chars()) * 3;
            Ok(text_result(true, bytes, false))
        },
        eval: from_base64,
        ..STRING
    },
    Function {
        names: &["FORMAT"],
        min_args: 2,
        max_args: 3,
        result: |args| {
            let chars = u64::from(args[0].chars());
            Ok(text_result(false, chars + chars / 3 + 32, false))
        },
        eval: format,
        ..STRING
    },
    Function {
        names: &["WEIGHT_STRING CHAR", "WEIGHT_STRING BINARY"],
        min_args: 2,
        max_args: 2,
        result: |args| {
            let n = match args[1].expr.kind {
                ExprKind::IntLit(n) => u64::try_from(n).unwrap_or(0),
                _ => 0,
            };
            Ok(text_result(true, n.saturating_mul(3), args[0].not_null))
        },
        eval: weight_string,
        ..STRING
    },
    Function {
        names: &["WEIGHT_STRING"],
        result: |args| {
            let bytes = u64::from(args[0].chars()) * 8;
            Ok(text_result(true, bytes, args[0].not_null))
        },
        eval: weight_string,
        ..STRING
    },
    // The parser names the forms of `TRIM` with `FROM` so.
    Function {
        names: &["TRIM BOTH"],
        eval: |call| trim(call, true, true),
        ..TRIM
    },
    Function {
        names: &["TRIM LEADING"],
        eval: |call| trim(call, true, false),
        ..TRIM
    },
    Function {
        names: &["TRIM TRAILING"],
        eval: |call| trim(call, false, true),
        ..TRIM
    },
    // The server never lets a client read its files.
    Function {
        names: &["LOAD_FILE"],
        result: |_| {
            let mut out = text_result(true, 16_777_216, false);
            out.mysql_type = Some(251);
            Ok(out)
        },
        eval: |call| {
            call.value(0)?;
            Ok(EvalValue::Null)
        },
        ..STRING
    },
];
