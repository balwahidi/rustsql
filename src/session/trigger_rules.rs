//! The rules of the statements inside a trigger for bad values, and what remains of the
//! diagnostics of these statements.

use super::*;
use crate::stmt_env::{self, EnvGuard, StmtEnv};

/// A part of a trigger body that evaluates expressions.
#[derive(Clone, Copy)]
pub(super) enum TriggerPart<'a, 'b> {
    /// The value of a user variable.
    UserVariable,
    /// The value of a column of `NEW`.
    NewColumn,
    /// The condition of an `IF`, or a value of a `SIGNAL`.
    Condition,
    Statement(&'a Statement<'b>),
}

/// The warnings there were before a trigger ran.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct WarningsBefore {
    session: usize,
    functions: (usize, usize),
    others: usize,
}

fn ignores_errors(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::Insert(insert) => insert.mode == InsertMode::Ignore,
        Statement::Update(update) => update.ignore,
        Statement::MultiUpdate(update) => update.ignore,
        Statement::Delete(delete) => delete.ignore,
        Statement::MultiDelete(delete) => delete.ignore,
        _ => false,
    }
}

impl Session {
    /// Applies the rules of a part of the running trigger. The mode the trigger was created with
    /// counts. Where the part does not say itself what bad values do, they fail if they would in
    /// one of the statements that led to the trigger.
    pub(super) fn enter_trigger_part(&self, part: TriggerPart<'_, '_>) -> EnvGuard {
        let strict = self.config.strict_mode;
        let is_caller_strict = self.trigger_stack.has_strict_caller;
        let (strict, ignores) = match part {
            TriggerPart::UserVariable => (false, false),
            TriggerPart::NewColumn => (strict, false),
            TriggerPart::Condition => (strict && is_caller_strict, false),
            TriggerPart::Statement(stmt) => {
                let ignores = ignores_errors(stmt) && !(strict && is_caller_strict);
                (strict, ignores)
            }
        };
        self.config.functions.set_write_rules((strict, ignores));
        let env = stmt_env::get();
        stmt_env::enter(StmtEnv {
            zero_div_error: env.zero_div_warn && strict && !ignores,
            ..env
        })
    }

    pub(super) fn warnings_before(&self) -> WarningsBefore {
        WarningsBefore {
            session: self.last_warnings.len(),
            functions: self.config.functions.warnings_so_far(),
            others: stmt_env::warning_count(),
        }
    }

    /// Forgets the warnings of a trigger's statement. MySQL shows them only with the error that
    /// ends the statement.
    pub(super) fn forget_trigger_warnings(&mut self) {
        let before = self.trigger_stack.warnings_before;
        self.last_warnings.truncate(before.session);
        self.config.functions.keep_warnings(before.functions);
        stmt_env::keep_warnings(before.others);
    }
}
