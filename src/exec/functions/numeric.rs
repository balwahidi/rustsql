//! Numeric functions.

use super::*;

pub(super) const FUNCTIONS: &[Function] = &[Function {
    names: &["PI"],
    result: |_| Ok(ResultType::new(ColumnType::Double, true).len(8).decimals(6)),
    eval: |_| Ok(EvalValue::Float(std::f64::consts::PI)),
    ..Function::PURE
}];
