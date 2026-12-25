//! `LOCK TABLES t WRITE` also locks what the triggers of `t` use, so that a statement that fires
//! them can run.

use super::*;

/// The table locks a statement needs, by table and by view.
type Tables = BTreeMap<TableLockKey, (TableLockMode, String)>;
type Views = BTreeMap<TableLockKey, (bool, String)>;

/// The expressions that a trigger evaluates itself, and the statements it runs.
fn parts_of<'t, 'a>(
    stmts: &'t [TriggerStmt<'a>],
    exprs: &mut Vec<&'t Expr<'a>>,
    changes: &mut Vec<&'t Statement<'a>>,
) {
    for stmt in stmts {
        match stmt {
            TriggerStmt::Set(items) => exprs.extend(items.iter().filter_map(|item| match item {
                TriggerSetTarget::New { value, .. } | TriggerSetTarget::UserVar { value, .. } => {
                    Some(value)
                }
                TriggerSetTarget::Old { .. } => None,
            })),
            TriggerStmt::If {
                branches,
                else_body,
                ..
            } => {
                for (condition, body) in branches {
                    exprs.push(condition);
                    parts_of(body, exprs, changes);
                }
                parts_of(else_body, exprs, changes);
            }
            TriggerStmt::Signal {
                message_text,
                mysql_errno,
                ..
            } => exprs.extend(message_text.iter().chain(mysql_errno)),
            TriggerStmt::Dml(change) => changes.push(change),
        }
    }
}

impl Session {
    /// Adds the tables and views that the triggers of the tables locked for writing use, and those
    /// that the triggers of these use. As in MySQL, a statement may name them as the triggers do.
    pub(super) fn add_trigger_locks(
        &mut self,
        tables: &mut Tables,
        views: &mut Views,
        names: &mut lock_alias::LockedNames,
    ) -> Result<(), SqlError> {
        let mut done: BTreeSet<TableLockKey> = BTreeSet::new();
        while let Some(key) = (tables.iter())
            .find(|(key, (mode, _))| mode.is_write() && !done.contains(*key))
            .map(|(key, _)| key.clone())
        {
            let triggers = self.with_catalog(|cat| cat.table_triggers_ordered(&key.0, &key.1));
            for trigger in triggers {
                let database = self.config.database.replace(key.0.clone());
                let modes = self.config.saved_sql_modes();
                self.config.set_stored_sql_modes(&trigger.sql_mode);
                let used = self.locks_of_trigger(&trigger, names);
                self.config.restore_sql_modes(modes);
                self.config.database = database;
                let (more_tables, more_views) = used?;
                for (used, (mode, display)) in more_tables {
                    let mode = match mode.is_write() {
                        true => TableLockMode::TableWrite,
                        false => TableLockMode::TableRead,
                    };
                    Self::merge_table_lock_req(tables, used, mode, display);
                }
                for (used, (write, display)) in more_views {
                    (views.entry(used))
                        .and_modify(|(old, _)| *old |= write)
                        .or_insert((write, display));
                }
            }
            done.insert(key);
        }
        Ok(())
    }

    /// Adds the names that the locked views use for their tables, which a statement may use too.
    pub(super) fn add_names_in_views(&self, views: &Views, names: &mut lock_alias::LockedNames) {
        for ((db, name), (write, _)) in views {
            if let Some((view_db, view)) = self.lookup_view_def_in_db(db, name)
                && let Ok(body) = parse_query_body_standalone(&view.definition_sql, &self.config)
            {
                lock_alias::add_names_in_query(&body, &view_db, *write, names);
            }
        }
    }

    fn locks_of_trigger(
        &self,
        trigger: &TriggerDef,
        names: &mut lock_alias::LockedNames,
    ) -> Result<(Tables, Views), SqlError> {
        let body = parse_trigger_body_standalone(&trigger.body_sql, &self.config)?;
        let (mut exprs, mut changes) = (Vec::new(), Vec::new());
        parts_of(&body, &mut exprs, &mut changes);
        let session_db = self.config.database.as_deref().unwrap_or(DEFAULT_DATABASE);
        let (mut tables, mut views) = (Tables::new(), Views::new());
        for change in changes {
            let (more_tables, more_views) = self.plan_stmt_table_locks(change)?;
            for (key, (mode, display)) in more_tables {
                Self::merge_table_lock_req(&mut tables, key, mode, display);
            }
            for (key, (write, display)) in more_views {
                (views.entry(key))
                    .and_modify(|(old, _)| *old |= write)
                    .or_insert((write, display));
            }
            lock_alias::add_names_of(change, session_db, names);
        }
        let mut read = Vec::new();
        for expr in exprs {
            collect_expr_table_refs(expr, &mut read);
        }
        let mut visited = HashMap::new();
        for (db, table) in read {
            let db = db.unwrap_or(session_db);
            self.resolve_lock_ref_expanding_views(
                Some(db),
                table,
                TableLockMode::StmtRead,
                &mut tables,
                &mut views,
                &mut visited,
                0,
                false,
                None,
            )?;
            (names.entry((db.to_ascii_lowercase(), table.to_owned())))
                .or_default()
                .push((table.to_owned(), false));
        }
        Ok((tables, views))
    }

    /// Whether an `UPDATE` of several tables may change `table` through `column`, which it names
    /// without a table.
    pub(super) fn has_column_for_lock(&self, db: Option<&str>, table: &str, column: &str) -> bool {
        let Some(db) = db.or(self.config.database.as_deref()) else {
            return true;
        };
        let ident = |name: &str| Ident {
            name: Cow::Owned(name.to_owned()),
            quoted: false,
            span: Span::new(0, 0, 1, 1),
        };
        let target = QualifiedTable {
            schema: Some(ident(db)),
            table: ident(table),
        };
        if self.is_temporary(&target) {
            return true;
        }
        // The columns of a view are not known here, so it may have any.
        (self.lookup_table_schema(&target, false))
            .map_or(true, |(_, _, schema)| schema.find_column(column).is_some())
    }
}
