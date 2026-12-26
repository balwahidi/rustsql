//! Function registry: the built-in functions that are not `ScalarFunc` variants.
//!
//! To add a function, add one `Function` entry to the `FUNCTIONS` table of its family file (or a
//! new family file, listed in `FAMILIES`). `src/exec.rs` finds it by name and does the rest:
//! `result` gives the column type (a text result is `Varchar(chars)`, a binary one
//! `VarBinary(bytes)`), `collation` how the result's collation is derived, `volatile` keeps it from
//! being folded, used as an index bound or cached, and `eval` computes one row. Arguments are
//! evaluated only when `eval` asks for them.

use std::sync::OnceLock;

use super::*;
use crate::fast_hash::FastMap;

mod codec;
pub(in crate::exec) mod compare;
pub(in crate::exec) mod datetime;
mod digest;
mod gtid;
mod hash;
mod info;
pub(crate) mod json;
mod latin1;
mod locks;
mod misc;
mod numeric;
mod regexp;
mod state;
mod string;
mod xml;

pub(crate) use codec::{zlib_pack, zlib_unpack};
pub(super) use latin1::{is_latin1, latin1_differs, latin1_in_case};
pub use locks::UserLocks;
pub(super) use misc::CONVERT_LOSSY;
pub use state::SessionFunctions;
pub(crate) use state::{NullRule, StatementOutcome};
pub(super) use string::{encode_base64, over_max_packet};

/// What type inference knows about one argument.
pub(super) struct ArgType<'e, 'a> {
    pub expr: &'e Expr<'a>,
    pub col: ColumnType,
    pub not_null: bool,
    pub collation: DerivedCollation,
    /// Fractional digits of a temporal argument.
    pub fsp: u8,
    /// The format of `STR_TO_DATE`, if it is constant.
    pub format: Option<String>,
}

impl ArgType<'_, '_> {
    /// MySQL's `max_char_length` of the argument.
    pub(super) fn chars(&self) -> u32 {
        match &self.expr.kind {
            ExprKind::IntLit(n) => return n.to_string().len() as u32 + u32::from(*n >= 0),
            ExprKind::DecLit(raw) => return raw.len() as u32 + 1,
            ExprKind::StrLit(s) => return s.chars().count() as u32,
            ExprKind::NullLit => return 0,
            _ => {}
        }
        match self.col {
            ColumnType::Varchar(n)
            | ColumnType::Char(n)
            | ColumnType::VarBinary(n)
            | ColumnType::Binary(n) => n,
            ColumnType::Text | ColumnType::Blob => 65_535,
            ColumnType::Json => u32::MAX / 4,
            ColumnType::TinyInt => 4,
            ColumnType::TinyIntUnsigned => 3,
            ColumnType::SmallInt => 6,
            ColumnType::SmallIntUnsigned => 5,
            ColumnType::MediumInt => 9,
            ColumnType::MediumIntUnsigned => 8,
            ColumnType::Int => 11,
            ColumnType::IntUnsigned => 10,
            ColumnType::BigInt | ColumnType::BigIntUnsigned => 20,
            ColumnType::Float => 12,
            ColumnType::Double => 22,
            ColumnType::Decimal { precision, .. } => u32::from(precision) + 2,
            ColumnType::Date | ColumnType::Time => 10,
            ColumnType::DateTime | ColumnType::Timestamp => 19,
            ColumnType::Year => 4,
            ColumnType::Bit(w) => u32::from(w),
            ColumnType::Enum | ColumnType::Set => 255,
        }
    }

    pub(super) fn is_binary(&self) -> bool {
        is_binary_collation(self.collation)
    }
}

/// Whether a derived collation is that of a binary string, not of a number or `NULL`.
pub(super) fn is_binary_collation(c: DerivedCollation) -> bool {
    c.collation == Collation::Binary && c.coercibility.is_string()
}

/// Column metadata of a result.
#[derive(Clone, Copy)]
pub(super) struct ResultType {
    pub col: ColumnType,
    pub not_null: bool,
    /// Wire length, where it differs from the length of `col`.
    pub length: Option<u32>,
    pub decimals: Option<u8>,
    pub mysql_type: Option<u8>,
}

impl ResultType {
    pub(super) fn new(col: ColumnType, not_null: bool) -> Self {
        Self {
            col,
            not_null,
            length: None,
            decimals: None,
            mysql_type: None,
        }
    }

    pub(super) fn len(mut self, length: u32) -> Self {
        self.length = Some(length);
        self
    }

    pub(super) fn decimals(mut self, decimals: u8) -> Self {
        self.decimals = Some(decimals);
        self
    }

    /// A `DOUBLE` as MySQL describes one of its math functions.
    pub(super) fn double(not_null: bool) -> Self {
        Self::new(ColumnType::Double, not_null).len(23)
    }

    /// A signed `BIGINT` of `digits` display characters.
    pub(super) fn int(digits: u32, not_null: bool) -> Self {
        Self::new(ColumnType::BigInt, not_null).len(digits)
    }
}

/// How `infer_expr_collation` derives the collation of a result.
#[derive(Clone, Copy)]
pub(super) enum CollationRule {
    /// The result is not a string.
    Numeric,
    /// A string with the collation of the string arguments that this selects by position, or of
    /// the connection if none of those is a string.
    Text(fn(usize) -> bool),
}

/// The collation of a call of `f`; `arg` gives the collation of an argument.
pub(super) fn result_collation(
    f: &Function,
    argc: usize,
    connection: DerivedCollation,
    mut arg: impl FnMut(usize) -> Result<DerivedCollation, SqlError>,
) -> Result<DerivedCollation, SqlError> {
    let CollationRule::Text(uses) = f.collation else {
        return Ok(DerivedCollation::new(
            Collation::Binary,
            Coercibility::Numeric,
        ));
    };
    let mut all = DerivedCollation::ignorable();
    for i in (0..argc).filter(|&i| uses(i)) {
        let c = arg(i)?;
        if c.coercibility != Coercibility::Numeric {
            all = resolve_binary_collation(all, c.of_bytes(), None)?;
        }
    }
    Ok(if all.coercibility == Coercibility::Ignorable {
        connection
    } else {
        all
    })
}

pub(super) struct Function {
    /// Upper case.
    pub names: &'static [&'static str],
    pub min_args: usize,
    pub max_args: usize,
    /// Whether a call with this many arguments can give another value each time it is evaluated.
    pub volatile: fn(usize) -> bool,
    /// Whether a `CHECK` constraint may use it.
    pub check_ok: bool,
    pub collation: CollationRule,
    pub result: fn(&[ArgType<'_, '_>]) -> Result<ResultType, SqlError>,
    pub eval: for<'c, 'a> fn(&mut Call<'c, 'a, '_, '_, '_>) -> Result<EvalValue<'a>, SqlError>,
}

impl Function {
    /// A deterministic function of its arguments with a numeric result.
    pub(super) const PURE: Function = Function {
        names: &[],
        min_args: 0,
        max_args: 0,
        volatile: |_| false,
        check_ok: true,
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::new(ColumnType::BigInt, false)),
        eval: |_| Ok(EvalValue::Null),
    };
}

impl std::fmt::Debug for Function {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.names.first().unwrap_or(&""))
    }
}

impl PartialEq for Function {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for Function {}

const FAMILIES: &[&[Function]] = &[
    numeric::FUNCTIONS,
    compare::FUNCTIONS,
    string::FUNCTIONS,
    regexp::FUNCTIONS,
    hash::FUNCTIONS,
    info::FUNCTIONS,
    misc::FUNCTIONS,
    locks::FUNCTIONS,
    datetime::FUNCTIONS,
    json::FUNCTIONS,
    codec::FUNCTIONS,
    xml::FUNCTIONS,
    digest::FUNCTIONS,
    gtid::FUNCTIONS,
];

pub(super) fn lookup(name: &str) -> Option<&'static Function> {
    match by_name(name)? {
        ScalarFunc::Registry(f) => Some(f),
        _ => None,
    }
}

/// Finds a function that has a name, unlike an operator.
pub(super) fn by_name(name: &str) -> Option<ScalarFunc> {
    static BY_NAME: OnceLock<FastMap<&'static str, ScalarFunc>> = OnceLock::new();
    let by_name = BY_NAME.get_or_init(|| {
        FAMILIES
            .iter()
            .flat_map(|family| family.iter())
            .flat_map(|f| f.names.iter().map(move |n| (*n, ScalarFunc::Registry(f))))
            .chain(SCALAR_FUNCS.iter().copied())
            .collect()
    });
    let mut upper = [0u8; 40];
    let upper = upper.get_mut(..name.len())?;
    upper.copy_from_slice(name.as_bytes());
    upper.make_ascii_uppercase();
    by_name.get(std::str::from_utf8(upper).ok()?).copied()
}

/// Whether a function computes with its arguments as numbers.
pub(super) fn reads_numbers(name: &str) -> bool {
    match resolve_scalar_func(name) {
        Some(ScalarFunc::Operator(op)) => op.is_compiled(),
        Some(ScalarFunc::Registry(f)) => {
            numeric::FUNCTIONS.iter().any(|n| n.names == f.names) && !f.names.contains(&"CONV")
        }
        Some(ScalarFunc::Abs | ScalarFunc::Round | ScalarFunc::Floor | ScalarFunc::Ceil) => true,
        _ => false,
    }
}

/// Whether a function computes with the `DOUBLE` of its arguments, for which `COALESCE` gives another
/// number of a date than for whole numbers (see [`choices::Row::first_date`]).
pub(super) fn reads_doubles(name: &str) -> bool {
    let reads_others = ["BIT_COUNT", "BIN", "OCT", "CRC32"];
    reads_numbers(name)
        && !matches!(resolve_scalar_func(name), Some(ScalarFunc::Operator(_)))
        && !reads_others.iter().any(|n| name.eq_ignore_ascii_case(n))
}

/// Arguments that a scan has compiled, for one row.
pub(super) trait CompiledArgs<'a> {
    fn value(&self, i: usize) -> Result<EvalValue<'a>, SqlError>;
    fn collation(&self, i: usize) -> Result<DerivedCollation, SqlError>;
    /// The enclosing query.
    fn outer(&self) -> Option<&OuterCtx<'_>>;
    /// The digits of an argument that is a `ZEROFILL` column.
    fn zerofill(&self, i: usize) -> Option<u8>;
    /// The type of a result that is one of the arguments from `first` on.
    fn result_type(&self, first: usize, digits: Digits) -> Result<CommonType, SqlError>;
}

/// One evaluation of a function call, for one row.
pub(super) struct Call<'c, 'a, 'u, 's, 'q> {
    pub name: &'c str,
    pub args: &'a [Expr<'a>],
    pub span: Span,
    pub scope: Option<&'c QueryScope>,
    pub src: EvalSource<'a>,
    pub aliases: Option<&'c AliasMap<'a>>,
    pub ctx: EvalCtx<'c>,
    pub params: &'a [Value],
    pub context: &'c str,
    pub upsert: Option<UpsertEvalCtx<'a, 'u>>,
    pub subq: Option<&'c mut SubqueryExecCtx<'s, 'q>>,
    /// Gives the arguments in place of `args` and `src`.
    pub compiled: Option<&'c dyn CompiledArgs<'a>>,
    /// The memory of the arguments that have been evaluated.
    pub memory: Option<Charge>,
}

/// Smaller arguments are not worth the counting.
const COUNTED_ARGUMENT_BYTES: usize = 1024;

impl<'c, 'a, 'u> Call<'c, 'a, 'u, '_, '_> {
    pub(super) fn value(&mut self, i: usize) -> Result<EvalValue<'a>, SqlError> {
        let value = match self.compiled {
            Some(compiled) => compiled.value(i)?,
            None if choices::is_choice(&self.args[i]) && reads_numbers(self.name) => {
                self.row().number(&self.args[i], self.subq.as_deref_mut())?
            }
            None if choices::passes_a_date_on(&self.args[i]) && reads_doubles(self.name) => {
                let operand = (self.row()).operand(&self.args[i], self.subq.as_deref_mut())?;
                operand.beside_number()
            }
            None => self.row().value(&self.args[i], self.subq.as_deref_mut())?,
        };
        // A function of times reads no time in a `NULLIF` of a date, only its digits.
        let value = match value {
            EvalValue::Date(_)
                if datetime::reads_times(self.name) && choices::is_typed_as_text(&self.args[i]) =>
            {
                convert::temporal_number(&value)
            }
            value => value,
        };
        self.count(value)
    }

    /// The value of an argument that can be the result of the function.
    pub(super) fn operand(&mut self, i: usize) -> Result<choices::Operand<'a>, SqlError> {
        if self.compiled.is_some() {
            return self.value(i).map(choices::Operand::from);
        }
        let row = self.row();
        let mut operand = row.argument_to_give(&self.args[i], self.subq.as_deref_mut())?;
        operand.value = self.count(operand.value)?;
        Ok(operand)
    }

    /// Counts the memory of an argument's value.
    fn count(&mut self, value: EvalValue<'a>) -> Result<EvalValue<'a>, SqlError> {
        let bytes = value.owned_bytes();
        if bytes >= COUNTED_ARGUMENT_BYTES {
            let ctx = self.ctx;
            (self.memory.get_or_insert_with(|| memory_charge(ctx))).add(bytes)?;
        }
        Ok(value)
    }

    fn row(&self) -> choices::Row<'c, 'a, 'u> {
        choices::Row {
            scope: self.scope,
            src: self.src,
            aliases: self.aliases,
            ctx: self.ctx,
            params: self.params,
            context: self.context,
            upsert: self.upsert,
        }
    }

    /// The value of an argument that is a number: a hexadecimal literal is the number of its bytes.
    pub(super) fn number(&mut self, i: usize) -> Result<EvalValue<'a>, SqlError> {
        if let Some(compiled) = self.compiled {
            return Ok(convert::operand_number(&self.args[i], compiled.value(i)?));
        }
        self.row().number(&self.args[i], self.subq.as_deref_mut())
    }

    /// The value of argument `i` for a function that reads it as a string.
    pub(super) fn text_value(&mut self, i: usize) -> Result<EvalValue<'a>, SqlError> {
        let v = self.value(i)?;
        Ok(self.string_operand(i, v))
    }

    pub(super) fn string_operand<'v>(&self, i: usize, v: EvalValue<'v>) -> EvalValue<'v> {
        if let Some(compiled) = self.compiled
            && matches!(v, EvalValue::Int(_) | EvalValue::UInt(_))
        {
            return match compiled.zerofill(i) {
                Some(width) => zerofill::fill(v, width),
                None => v,
            };
        }
        let subq = self.subq.as_deref();
        as_string_operand(
            &self.args[i],
            v,
            self.scope,
            self.aliases,
            subq.map(|sq| (&*sq.store, sq.ctes, sq.depth)),
            match self.compiled {
                Some(compiled) => compiled.outer(),
                None => subq.and_then(|sq| sq.outer),
            },
            self.ctx,
            self.params,
        )
    }

    pub(super) fn collation(&self, i: usize) -> Result<DerivedCollation, SqlError> {
        match self.compiled {
            Some(compiled) => compiled.collation(i),
            None => {
                let outer = self.subq.as_deref().and_then(|sq| sq.outer);
                correlated_collation(
                    &self.args[i],
                    self.scope,
                    self.aliases,
                    outer.map(OuterScope::Ctx).as_ref(),
                    self.ctx,
                )
            }
        }
    }

    /// `value`, that of argument `chosen`, as the result of a function that gives one of its
    /// arguments from `first` on.
    pub(super) fn result(
        &mut self,
        value: EvalValue<'a>,
        chosen: usize,
        first: usize,
        digits: Digits,
    ) -> Result<EvalValue<'a>, SqlError> {
        if let Some(compiled) = self.compiled {
            if !is_converted(&value)
                && !is_of_another_kind(
                    &value,
                    (first..self.args.len())
                        .filter(|&i| i != chosen && !is_plain_literal(&self.args[i]))
                        .map(|i| compiled.collation(i)),
                )
            {
                return Ok(value);
            }
            let result = compiled.result_type(first, digits)?;
            return Ok(result.convert_with(value, |v| self.string_operand(chosen, v)));
        }
        as_result_type(
            value,
            &self.args[chosen],
            self.args[first..].iter(),
            digits,
            self.scope,
            self.aliases,
            self.ctx,
            self.params,
            &mut self.subq,
        )
    }

    pub(super) fn warn(&self, code: u16, message: String) {
        self.ctx.config.functions.warn(code, message);
    }

    /// The call as an error message shows it.
    pub(super) fn text_of_call(&self) -> String {
        let args: Vec<String> = self
            .args
            .iter()
            .map(|a| format_expr_brief(a, self.scope))
            .collect();
        format!("{}({})", self.name.to_ascii_lowercase(), args.join(","))
    }

    pub(super) fn out_of_range(&self, what: &str) -> SqlError {
        SqlError::unsigned_out_of_range(
            format!("{what} value is out of range in '{}'", self.text_of_call()),
            Some(self.span),
        )
    }

    /// The string form of the value of argument `i`.
    pub(super) fn text_of(&self, i: usize, v: &EvalValue<'_>) -> String {
        if let EvalValue::DateTime(_)
        | EvalValue::Time(_)
        | EvalValue::Int(_)
        | EvalValue::UInt(_) = v
        {
            let text = self.string_operand(i, v.clone());
            return argument_text(&self.args[i], &text).into_owned();
        }
        argument_text(&self.args[i], v).into_owned()
    }

    pub(super) fn bytes_of(&self, i: usize, v: &EvalValue<'_>) -> Vec<u8> {
        match v {
            EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => b.to_vec(),
            EvalValue::Bit { value, width } => bit_to_be_bytes(*value, *width),
            v => self.text_of(i, v).into_bytes(),
        }
    }

    /// Whether the string `v` of argument `i` is read as a number: a hexadecimal or bit literal.
    fn is_number_literal(&self, i: usize) -> bool {
        is_number_literal(&self.args[i])
    }

    /// The value of argument `i` as a `DOUBLE`, with MySQL's warning for a string that is not
    /// a number. `NULL` gives 0.
    pub(super) fn real(&self, i: usize, v: &EvalValue<'_>) -> f64 {
        double_of(&self.args[i], v, self.ctx)
    }

    /// The value of argument `i` as an integer: numbers are rounded, strings read up to the
    /// first other character. `NULL` gives 0.
    pub(super) fn integer(&self, i: usize, v: &EvalValue<'_>) -> i128 {
        match v {
            EvalValue::Int(n) => *n,
            EvalValue::UInt(u) => i128::from(*u),
            EvalValue::Decimal(d) => d.to_i128_rounded(),
            EvalValue::Text(_) | EvalValue::Json(_) | EvalValue::RawStringBytes(_) => {
                self.leading_integer(i, v)
            }
            EvalValue::Bytes(_) if !self.is_number_literal(i) => self.leading_integer(i, v),
            v => self.real(i, v).round_ties_even() as i128,
        }
    }

    fn leading_integer(&self, i: usize, v: &EvalValue<'_>) -> i128 {
        let text = number_text(&self.args[i], v);
        let trimmed = text.trim();
        if let Ok(n) = trimmed.parse::<i128>() {
            return n;
        }
        self.warn(1292, format!("Truncated incorrect INTEGER value: '{text}'"));
        let end = trimmed
            .char_indices()
            .find(|&(at, c)| !(c.is_ascii_digit() || (at == 0 && (c == '-' || c == '+'))))
            .map_or(trimmed.len(), |(at, _)| at);
        trimmed[..end].parse().unwrap_or(0)
    }

    /// The types of the arguments, for an `eval` that must treat them as `result` does.
    pub(super) fn arg_types(&self) -> Result<Vec<ArgType<'a, 'a>>, SqlError> {
        let subq = self.subq.as_deref();
        let outer = subq.and_then(|sq| sq.outer);
        arg_types(
            self.args,
            self.scope,
            self.aliases,
            subq.map(|sq| &*sq.store),
            outer.map(OuterScope::Ctx).as_ref(),
            subq.and_then(|sq| sq.ctes),
            self.ctx,
            self.params,
            subq.map_or(0, |sq| sq.depth),
        )
    }

    /// All argument values, or `None` if one is `NULL`.
    pub(super) fn non_null_values(&mut self) -> Result<Option<Vec<EvalValue<'a>>>, SqlError> {
        let mut out = Vec::with_capacity(self.args.len());
        for i in 0..self.args.len() {
            let v = self.value(i)?;
            if matches!(v, EvalValue::Null) {
                return Ok(None);
            }
            out.push(v);
        }
        Ok(Some(out))
    }
}

/// Whether the call `name(..)` with `argc` arguments must be evaluated each time.
pub(super) fn is_volatile(name: &str, argc: usize) -> bool {
    lookup(name).is_some_and(|f| (f.volatile)(argc))
}

pub(in crate::exec) fn is_number_literal(expr: &Expr<'_>) -> bool {
    matches!(expr.kind, ExprKind::HexLit(_) | ExprKind::BitLit(_))
}

/// The text of `v` where it is read as a number.
fn number_text<'v>(arg: &Expr<'_>, v: &'v EvalValue<'_>) -> Cow<'v, str> {
    match v {
        EvalValue::Json(_) => convert::string_of(v).unwrap_or_default(),
        v => argument_text(arg, v),
    }
}

pub(in crate::exec) fn double_of(arg: &Expr<'_>, v: &EvalValue<'_>, ctx: EvalCtx<'_>) -> f64 {
    let warn = |text: &str| {
        let message = format!("Truncated incorrect DOUBLE value: '{text}'");
        ctx.config.functions.warn(1292, message);
    };
    match v {
        EvalValue::Text(_) | EvalValue::Json(_) | EvalValue::RawStringBytes(_) => {}
        EvalValue::Bytes(_) if !is_number_literal(arg) => {}
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_) => {
            // `2024-01-02 03:04:05` is the number 20240102030405.
            let digits: String = eval_value_to_string(v)
                .char_indices()
                .filter(|&(at, c)| c.is_ascii_digit() || c == '.' || (c == '-' && at == 0))
                .map(|(_, c)| c)
                .collect();
            return digits.parse().unwrap_or(0.0);
        }
        EvalValue::Bytes(literal) => {
            return bytes_to_u64_be(literal).unwrap_or(0) as f64;
        }
        v => return eval_as_f64(v).unwrap_or(0.0),
    }
    let text = number_text(arg, v);
    match text.trim().parse::<f64>() {
        Ok(f) if f.is_finite() => f,
        _ => {
            if !text.trim().is_empty() {
                warn(&text);
            }
            parse_leading_f64_mysql(&text)
        }
    }
}

/// A string, `ENUM`, temporal or hexadecimal argument of `ABS`, `CEIL`, `FLOOR` or `ROUND` as the number
/// MySQL computes with.
pub(super) fn numeric_argument<'a>(
    arg: &Expr<'_>,
    v: EvalValue<'a>,
    ctx: EvalCtx<'_>,
) -> EvalValue<'a> {
    match v {
        EvalValue::Bytes(_) if is_number_literal(arg) => convert::literal_number(arg, v),
        EvalValue::Text(_) if convert::is_own_number(arg) => convert::own_number(arg, v),
        EvalValue::Text(_)
        | EvalValue::Json(_)
        | EvalValue::Bytes(_)
        | EvalValue::RawStringBytes(_)
        | EvalValue::Date(_)
        | EvalValue::DateTime(_)
        | EvalValue::Time(_)
        | EvalValue::Enum { .. }
        | EvalValue::Set { .. } => EvalValue::Float(double_of(arg, &v, ctx)),
        v => v,
    }
}

/// Whether [`numeric_argument`] makes a `DOUBLE` of arguments of this type.
pub(super) fn read_as_double(arg: &Expr<'_>, col: ColumnType) -> bool {
    // MySQL types the result for a literal `NULL` as `DOUBLE`.
    if matches!(arg.kind, ExprKind::NullLit) {
        return true;
    }
    !is_number_literal(arg)
        && matches!(
            col,
            ColumnType::Varchar(_)
                | ColumnType::Char(_)
                | ColumnType::Text
                | ColumnType::VarBinary(_)
                | ColumnType::Binary(_)
                | ColumnType::Blob
                | ColumnType::Json
                | ColumnType::Date
                | ColumnType::DateTime
                | ColumnType::Timestamp
                | ColumnType::Time
                | ColumnType::Enum
                | ColumnType::Set
        )
}
