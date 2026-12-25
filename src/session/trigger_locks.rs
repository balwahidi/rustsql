//! The tables that the triggers of a statement or of a locked table use. As in MySQL, they are
//! locked before the statement runs: once it does, it holds other locks and must not wait.

use super::*;

/// The table locks a statement needs, by table and by view.
type Tables = BTreeMap<TableLockKey, (TableLockMode, String)>;
type Views = BTreeMap<TableLockKey, (bool, String)>;

const ALL_EVENTS: [TriggerEvent; 3] = [
    TriggerEvent::Insert,
    TriggerEvent::Update,
    TriggerEvent::Delete,
];

/// The events that fire triggers of the tables that a statement changes.
pub(super) fn events_of(stmt: &Statement<'_>) -> &'static [TriggerEvent] {
    match stmt {
        Statement::Insert(insert) if insert.mode == InsertMode::Replace => {
            &[TriggerEvent::Insert, TriggerEvent::Delete]
        }
        Statement::Insert(insert) if !insert.on_duplicate.is_empty() => {
            &[TriggerEvent::Insert, TriggerEvent::Update]
        }
        Statement::Insert(_) => &[TriggerEvent::Insert],
        Statement::Update(_) | Statement::MultiUpdate(_) => &[TriggerEvent::Update],
        Statement::Delete(_) | Statement::MultiDelete(_) => &[TriggerEvent::Delete],
        _ => &[],
    }
}

/// What the triggers of some tables use.
#[derive(Default)]
struct Used {
    tables: Tables,
    views: Views,
    names: lock_alias::LockedNames,
    /// The tables that their statements change, with the events of these changes.
    changed: Vec<(TableLockKey, TriggerEvent)>,
}

impl Used {
    fn add(&mut self, tables: Tables, views: Views) {
        for (key, (mode, display)) in tables {
            Session::merge_table_lock_req(&mut self.tables, key, mode, display);
        }
        for (key, (write, display)) in views {
            (self.views.entry(key))
                .and_modify(|(old, _)| *old |= write)
                .or_insert((write, display));
        }
    }
}

fn written(tables: &Tables, events: &[TriggerEvent]) -> Vec<(TableLockKey, TriggerEvent)> {
    (tables.iter())
        .filter(|(_, (mode, _))| mode.is_write())
        .flat_map(|(key, _)| events.iter().map(|event| (key.clone(), *event)))
        .collect()
}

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
    /// Adds what the triggers of the tables locked for writing use, and what the triggers of these
    /// use. A statement may name these tables and views as the triggers do.
    pub(super) fn add_trigger_locks(
        &self,
        tables: &mut Tables,
        views: &mut Views,
        names: &mut lock_alias::LockedNames,
    ) {
        let used = self.used_by_triggers(written(tables, &ALL_EVENTS));
        for (key, mut more) in used.names {
            names.entry(key).or_default().append(&mut more);
        }
        Self::add_used(tables, views, used.tables, used.views);
    }

    /// Adds what the triggers use that a statement with these events fires.
    pub(super) fn add_trigger_locks_of(
        &mut self,
        events: &[TriggerEvent],
        tables: &mut Tables,
        views: &mut Views,
    ) {
        self.trigger_stack.used_tables.clear();
        if events.is_empty() {
            return;
        }
        let mut fires = written(tables, events);
        fires
            .retain(|((db, table), _)| self.with_names(|cat, _| cat.table_has_triggers(db, table)));
        for change in fires {
            let used = self.used_after(change);
            self.trigger_stack
                .used_tables
                .extend(used.0.keys().chain(used.1.keys()).cloned());
            Self::add_used(tables, views, used.0.clone(), used.1.clone());
        }
    }

    /// What the triggers of one change use. It is remembered until a definition changes.
    fn used_after(&mut self, change: (TableLockKey, TriggerEvent)) -> Arc<(Tables, Views)> {
        // A temporary table hides the table that a trigger names, and only this session sees it.
        let version = match &self.catalog {
            CatalogBackend::Shared(sc) if self.temp.is_none() => Some(sc.schema_version()),
            _ => None,
        };
        if let Some(version) = version {
            self.schema_cache.keep_only(version);
            if let Some(used) = self.schema_cache.used_by_triggers.get(&change) {
                return Arc::clone(used);
            }
        }
        let used = self.used_by_triggers(vec![change.clone()]);
        let used = Arc::new((used.tables, used.views));
        if version.is_some() {
            (self.schema_cache.used_by_triggers).insert(change, Arc::clone(&used));
        }
        used
    }

    fn add_used(tables: &mut Tables, views: &mut Views, more: Tables, more_views: Views) {
        for (key, (mode, display)) in more {
            Self::merge_table_lock_req(tables, key, mode, display);
        }
        for (key, (write, display)) in more_views {
            (views.entry(key))
                .and_modify(|(old, _)| *old |= write)
                .or_insert((write, display));
        }
    }

    fn used_by_triggers(&self, mut changed: Vec<(TableLockKey, TriggerEvent)>) -> Used {
        let mut used = Used::default();
        let mut done = HashSet::new();
        while let Some((key, event)) = changed.pop() {
            let triggers = self.with_names(|cat, _| match cat.table_has_triggers(&key.0, &key.1) {
                true => cat.table_triggers_ordered(&key.0, &key.1),
                false => Vec::new(),
            });
            for trigger in triggers.iter().filter(|trigger| trigger.event == event) {
                // A trigger that cannot be read or uses something invalid fails when it fires.
                let _ = self.add_used_by(trigger, &key.0, &mut used);
            }
            done.insert((key, event));
            changed.extend(
                std::mem::take(&mut used.changed)
                    .into_iter()
                    .filter(|change| !done.contains(change)),
            );
        }
        used
    }

    fn add_used_by(&self, trigger: &TriggerDef, db: &str, used: &mut Used) -> Result<(), SqlError> {
        let mut config = self.config.clone();
        config.set_stored_sql_modes(&trigger.sql_mode);
        let body = parse_trigger_body_standalone(&trigger.body_sql, &config)?;
        let (mut exprs, mut changes) = (Vec::new(), Vec::new());
        parts_of(&body, &mut exprs, &mut changes);
        for change in changes {
            let (mut tables, views) = self.plan_named_table_locks_in(change, Some(db))?;
            used.changed.extend(written(&tables, events_of(change)));
            self.add_foreign_key_locks(change, &mut tables);
            used.add(tables, views);
            lock_alias::add_names_of(change, db, &mut used.names);
        }
        let mut read = Vec::new();
        for expr in exprs {
            collect_expr_table_refs(expr, &mut read);
        }
        let (mut tables, mut views) = (Tables::new(), Views::new());
        for (schema, table) in read {
            let db = schema.unwrap_or(db);
            self.resolve_lock_ref_expanding_views(
                Some(db),
                table,
                TableLockMode::StmtRead,
                &mut tables,
                &mut views,
                &mut HashMap::new(),
                0,
                false,
                None,
            )?;
            (used
                .names
                .entry((db.to_ascii_lowercase(), table.to_owned())))
            .or_default()
            .push((table.to_owned(), false));
        }
        used.add(tables, views);
        Ok(())
    }

    /// Adds the tables that foreign keys make a statement read or change.
    pub(super) fn add_foreign_key_locks(&self, stmt: &Statement<'_>, tables: &mut Tables) {
        let (checks_parents, deletes, updates) = match stmt {
            Statement::Insert(insert) => (
                true,
                insert.mode == InsertMode::Replace,
                !insert.on_duplicate.is_empty(),
            ),
            Statement::Update(_) | Statement::MultiUpdate(_) => (true, false, true),
            Statement::Delete(_) | Statement::MultiDelete(_) => (false, true, false),
            _ => return,
        };
        self.expand_fk_locks_for_writes(tables, checks_parents, deletes, updates);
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
