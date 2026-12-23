//! Function registry: the built-in functions that are not `ScalarFunc` variants.
//!
//! To add a function, add one `Function` entry to the `FUNCTIONS` table of its family file (or a
//! new family file, listed in `FAMILIES`). `src/exec.rs` finds it by name and does the rest:
//! `result` gives the column type (a text result is `Varchar(chars)`, a binary one
//! `VarBinary(bytes)`), `collation` how the result's collation is derived, `volatile` keeps it from
//! being folded, used as an index bound or cached, and `eval` computes one row. Arguments are
//! evaluated only when `eval` asks for them.

use std::collections::HashMap;
use std::sync::OnceLock;

use super::*;

mod numeric;

/// What type inference knows about one argument.
pub(super) struct ArgType<'e, 'a> {
    pub expr: &'e Expr<'a>,
    pub col: ColumnType,
    pub not_null: bool,
    pub collation: DerivedCollation,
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
    c.collation == Collation::Binary
        && !matches!(
            c.coercibility,
            Coercibility::Numeric | Coercibility::Ignorable
        )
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

const FAMILIES: &[&[Function]] = &[numeric::FUNCTIONS];

pub(super) fn lookup(name: &str) -> Option<&'static Function> {
    static BY_NAME: OnceLock<HashMap<&'static str, &'static Function>> = OnceLock::new();
    let by_name = BY_NAME.get_or_init(|| {
        FAMILIES
            .iter()
            .flat_map(|family| family.iter())
            .flat_map(|f| f.names.iter().map(move |n| (*n, f)))
            .collect()
    });
    let mut upper = [0u8; 40];
    let upper = upper.get_mut(..name.len())?;
    upper.copy_from_slice(name.as_bytes());
    upper.make_ascii_uppercase();
    by_name.get(std::str::from_utf8(upper).ok()?).copied()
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
}

impl<'a> Call<'_, 'a, '_, '_, '_> {
    pub(super) fn value(&mut self, i: usize) -> Result<EvalValue<'a>, SqlError> {
        eval_expr_with_upsert(
            &self.args[i],
            self.scope,
            self.src,
            self.aliases,
            self.ctx,
            self.params,
            self.context,
            self.upsert,
            self.subq.as_deref_mut(),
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
