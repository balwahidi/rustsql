//! `LOCK TABLES` and `UNLOCK TABLES`.

use super::*;

/// What a `LOCK TABLES` statement locks.
struct Plan {
    tables: BTreeMap<TableLockKey, (TableLockMode, String)>,
    views: BTreeMap<TableLockKey, (bool, String)>,
    names: lock_alias::LockedNames,
}

impl Plan {
    fn requests(&self) -> Vec<(TableLockKey, TableLockMode)> {
        let tables = (self.tables.iter()).map(|(key, (mode, _))| (key.clone(), *mode));
        let views = (self.views.iter()).map(|(key, (write, _))| {
            let mode = match write {
                true => TableLockMode::TableWrite,
                false => TableLockMode::TableRead,
            };
            (key.clone(), mode)
        });
        tables.chain(views).collect()
    }
}

/// Fails if two of the tables have the same name in the same database.
fn check_unique_names(items: &[TableLockItem<'_>], session_db: &str) -> Result<(), SqlError> {
    let mut seen = HashSet::new();
    for item in items {
        let name = item.table.table_name();
        let alias = item.alias.as_ref().map_or(name, |a| a.name.as_ref());
        let db = item.table.schema_name().unwrap_or(session_db);
        if !seen.insert((db.to_ascii_lowercase(), alias)) {
            let span = Some(item.table.span());
            return Err(SqlError::non_unique_table_alias(alias, span));
        }
    }
    Ok(())
}

impl Session {
    pub(super) fn exec_lock_tables(
        &mut self,
        items: &[TableLockItem<'_>],
    ) -> Result<QueryOutput, SqlError> {
        // Like an error of syntax, this one leaves the transaction and the earlier locks alone.
        let session_db = self.config.database.as_deref();
        check_unique_names(items, session_db.unwrap_or(DEFAULT_DATABASE))?;
        // `LOCK TABLES` implicitly commits any active transaction (even when autocommit=0) and
        // releases any previously held explicit table locks before acquiring the new set.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }
        self.release_explicit_table_locks();

        let owner_id = self.table_lock_owner_id;
        let deadline = Instant::now() + self.table_lock_timeout();
        let mut plan = self.plan_lock_tables(items)?;
        let (mgr, held_base_tables) = loop {
            let CatalogBackend::Shared(sc) = &self.catalog else {
                break (None, Vec::new());
            };
            let mgr = Arc::clone(sc.table_lock_mgr());
            let requests = plan.requests();
            let left = deadline.saturating_duration_since(Instant::now());
            let cancel_flag = self.cancel_flag.as_deref();
            let held = mgr.acquire_sorted(owner_id, &requests, left, cancel_flag)?;
            // The tables, views and triggers may have changed while this waited.
            match self.plan_lock_tables(items) {
                Ok(now) if now.requests() == requests => {
                    plan = now;
                    break (Some(mgr), held);
                }
                now => {
                    mgr.release_keys(owner_id, &held);
                    plan = now?;
                }
            }
        };

        self.explicit_table_locks = Some(ExplicitTableLockGuard {
            mgr,
            owner_id,
            held_base_tables,
            modes: (plan.tables.into_iter())
                .map(|(key, (mode, _))| (key, mode == TableLockMode::TableWrite))
                .collect(),
            views: plan.views.into_keys().collect(),
            names: plan.names,
        });
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn plan_lock_tables(&self, items: &[TableLockItem<'_>]) -> Result<Plan, SqlError> {
        let mut tables: BTreeMap<TableLockKey, (TableLockMode, String)> = BTreeMap::new();
        let mut views: BTreeMap<TableLockKey, (bool, String)> = BTreeMap::new();
        let mut visited_views: HashMap<TableLockKey, u8> = HashMap::new();
        let mut names = lock_alias::LockedNames::new();
        for item in items.iter().filter(|item| !self.is_temporary(&item.table)) {
            // Those of a statement until all are known: a write of a trigger or a foreign key
            // counts for more than the `READ` of the statement.
            let mode = if item.write {
                TableLockMode::StmtWrite
            } else {
                TableLockMode::StmtRead
            };
            let req_db = item.table.schema_name().or(self.config.database.as_deref());
            let name = item.table.table_name();
            let alias = item.alias.as_ref().map_or(name, |a| a.name.as_ref());
            let db = req_db.unwrap_or(DEFAULT_DATABASE).to_ascii_lowercase();
            names
                .entry((db, name.to_owned()))
                .or_default()
                .push((alias.to_owned(), item.write));
            self.resolve_lock_ref_expanding_views(
                req_db,
                name,
                mode,
                &mut tables,
                &mut views,
                &mut visited_views,
                0,
                true,
                Some(item.table.span()),
            )?;
        }

        // As in MySQL, the tables that triggers and foreign keys reach are locked with these. A
        // statement cannot name those of foreign keys, so they get no name below.
        self.add_trigger_locks(&mut tables, &mut views, &mut names);
        self.add_names_in_views(&views, &mut names);
        // Whether a view can be written depends on the locks of the tables behind it.
        for key in views.keys() {
            for (_, for_writing) in names.get_mut(key).into_iter().flatten() {
                *for_writing = true;
            }
        }
        let named: BTreeSet<TableLockKey> = tables.keys().cloned().collect();
        self.expand_fk_locks_for_writes(&mut tables, true, true, true);
        for (key, (mode, _)) in &mut tables {
            if !named.contains(key) {
                names.entry(key.clone()).or_default();
            }
            *mode = match mode.is_write() {
                true => TableLockMode::TableWrite,
                false => TableLockMode::TableRead,
            };
        }
        Ok(Plan {
            tables,
            views,
            names,
        })
    }

    pub(super) fn exec_unlock_tables(&mut self) -> Result<QueryOutput, SqlError> {
        if self.explicit_table_locks.is_some() && self.active_tx.is_some() {
            self.commit_active_tx()?;
        }
        self.release_explicit_table_locks();
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    /// The keys of the old and new names of a statement that renames tables, in its order.
    fn renames_in(&self, stmt: &Statement<'_>) -> Vec<(TableLockKey, TableLockKey)> {
        let key = |table: &QualifiedTable<'_>| {
            let db = table.schema_name().or(self.config.database.as_deref());
            let db = db.unwrap_or(DEFAULT_DATABASE).to_ascii_lowercase();
            (db, table.table_name().to_owned())
        };
        match stmt {
            Statement::RenameTables(pairs) => (pairs.iter())
                .map(|(old, new)| (key(old), key(new)))
                .collect(),
            Statement::AlterTable(alter) => (alter.actions.iter())
                .filter_map(|action| match action {
                    AlterTableAction::RenameTable(new) => Some((key(&alter.table), key(new))),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Under `LOCK TABLES`: locks the names that `stmt` gives to tables, so that no other session
    /// comes between the change of a name and the move of its lock.
    pub(super) fn lock_new_names(
        &self,
        stmt: &Statement<'_>,
        mgr: &Arc<TableLockManager>,
    ) -> Result<StmtTableLockGuard, SqlError> {
        let requests: Vec<_> = (self.renames_in(stmt).into_iter())
            .map(|(_, new)| (new, TableLockMode::TableWrite))
            .collect();
        let held_keys = mgr.acquire_sorted(
            self.table_lock_owner_id,
            &requests,
            self.table_lock_timeout(),
            self.cancel_flag.as_deref(),
        )?;
        Ok(StmtTableLockGuard {
            mgr: Some(Arc::clone(mgr)),
            owner_id: self.table_lock_owner_id,
            held_keys,
            lease_keys: Vec::new(),
            upgraded: Vec::new(),
        })
    }

    /// Moves the locks of `LOCK TABLES` to the new names after `stmt` has renamed tables.
    pub(super) fn follow_renames(&mut self, stmt: &Statement<'_>, guard: &mut StmtTableLockGuard) {
        if self.explicit_table_locks.is_none() {
            return;
        }
        let renames = self.renames_in(stmt);
        let Some(explicit) = &mut self.explicit_table_locks else {
            return;
        };
        let mut old_keys = Vec::new();
        for (old, new) in renames {
            let Some(write) = explicit.modes.remove(&old) else {
                continue;
            };
            // It keeps an alias; its own name is now the new one.
            let mut names = explicit.names.remove(&old).unwrap_or_default();
            for (name, _) in names.iter_mut().filter(|(name, _)| *name == old.1) {
                name.clone_from(&new.1);
            }
            explicit.modes.insert(new.clone(), write);
            explicit.names.insert(new, names);
            old_keys.push(old);
        }
        let modes = &explicit.modes;
        let (kept, unused) = std::mem::take(&mut guard.held_keys)
            .into_iter()
            .partition(|key| modes.contains_key(key));
        guard.held_keys = unused;
        explicit.held_base_tables.extend::<Vec<_>>(kept);
        old_keys.retain(|key| !explicit.modes.contains_key(key));
        explicit
            .held_base_tables
            .retain(|key| !old_keys.contains(key));
        if let Some(mgr) = &explicit.mgr {
            mgr.release_keys(explicit.owner_id, &old_keys);
        }
    }
}
