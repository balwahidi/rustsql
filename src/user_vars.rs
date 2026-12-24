//! User variables, `@name`. As in MySQL, a variable holds an integer, a `DECIMAL`, a `DOUBLE` or a
//! string, and the string keeps the collation of the expression it comes from. Dates and times,
//! members of an `ENUM` or a `SET`, and JSON documents are strings once a variable has them.

use std::collections::HashMap;

use crate::collation::{Coercibility, Collation, DerivedCollation};
use crate::spill::estimate_row_bytes;
use crate::types::Value;

#[derive(Debug, Clone)]
struct UserVar {
    value: Value,
    collation: DerivedCollation,
}

/// The variables of a session. Their names are not case-sensitive.
#[derive(Debug, Clone, Default)]
pub struct UserVars(HashMap<String, UserVar>);

impl UserVars {
    /// `None` for a variable that has never been set, which is `NULL` in an expression.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(&name.to_ascii_lowercase()).map(|v| &v.value)
    }

    /// The collation of a variable as an operand, `None` for one that is `NULL`: a statement that
    /// reads it may store a string in it first.
    pub fn collation(&self, name: &str) -> Option<DerivedCollation> {
        self.0
            .get(&name.to_ascii_lowercase())
            .filter(|var| var.value != Value::Null)
            .map(|var| var.collation)
    }

    /// Stores the value of an expression that has this collation. `connection` is the collation of
    /// the connection, for the text of a date or a time.
    pub fn set(
        &mut self,
        name: &str,
        value: Value,
        collation: DerivedCollation,
        connection: Collation,
    ) {
        let is_binary = collation.collation == Collation::Binary
            && collation.coercibility < Coercibility::Numeric;
        let text = DerivedCollation::new(connection, Coercibility::Coercible);
        let (value, collation) = match value {
            Value::Null => (Value::Null, text),
            // A `BIT` column gives a number, `b'101'` a binary string.
            Value::Bit { value, width } if is_binary => {
                let bytes = value.to_be_bytes();
                let len = usize::from(width).div_ceil(8).clamp(1, bytes.len());
                (
                    Value::Bytes(bytes[bytes.len() - len..].into()),
                    DerivedCollation::new(Collation::Binary, Coercibility::Implicit),
                )
            }
            Value::Bit { value, .. } => (Value::UInt(value), DerivedCollation::numeric()),
            Value::Year(year) => (Value::UInt(year.into()), DerivedCollation::numeric()),
            Value::Bytes(_) => (
                value,
                DerivedCollation::new(Collation::Binary, Coercibility::Implicit),
            ),
            Value::Float32(f) => (Value::Float(f.into()), DerivedCollation::numeric()),
            // A variable keeps and shows every digit of a quotient.
            Value::Decimal(d) => (Value::Decimal(d.unhidden()), DerivedCollation::numeric()),
            Value::Date(_) | Value::DateTime(_) | Value::Time(_) => {
                (Value::Text(value.to_string()), text)
            }
            Value::Json(_) => (
                Value::Text(value.to_string()),
                DerivedCollation::new(Collation::Utf8mb4Bin, Coercibility::Implicit),
            ),
            Value::Text(_) | Value::Enum { .. } | Value::Set { .. } => {
                let value = match value {
                    Value::Enum { label, .. } | Value::Set { label, .. } => {
                        Value::Text(label.into_string())
                    }
                    text => text,
                };
                let collation = match collation.coercibility {
                    Coercibility::Numeric | Coercibility::Ignorable => text,
                    _ => DerivedCollation::new(collation.collation, Coercibility::Implicit),
                };
                (value, collation)
            }
            number => (number, DerivedCollation::numeric()),
        };
        self.0
            .insert(name.to_ascii_lowercase(), UserVar { value, collation });
    }

    /// Gives the value of the variable `from`, which goes away, to the variable `to`.
    pub fn rename(&mut self, from: &str, to: &str) {
        if let Some(var) = self.0.remove(from) {
            self.0.insert(to.to_ascii_lowercase(), var);
        }
    }

    /// The memory that the variables take.
    pub(crate) fn memory_bytes(&self) -> u64 {
        let bytes = |(name, var): (&String, &UserVar)| {
            name.len() + estimate_row_bytes(std::slice::from_ref(&var.value))
        };
        self.0.iter().map(bytes).sum::<usize>() as u64
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}
