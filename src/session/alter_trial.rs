//! Runs an `ALTER TABLE` without keeping what it does.

use super::*;

/// The error that `stmt` ends with, if any. Nothing in `catalog` changes.
pub(crate) fn try_alter(
    catalog: &mut Catalog,
    stmt: &AlterTableStmt<'_>,
    config: &SessionConfig,
) -> Result<(), SqlError> {
    let mut config = config.clone();
    config
        .database
        .get_or_insert_with(|| catalog.effective_default_db().to_owned());
    let database = stmt.table.schema_name().or(config.database.as_deref());
    let database_collation = catalog.database_collation(database.unwrap_or(DEFAULT_DATABASE));
    let ctx = EvalCtx {
        config: &config,
        autocommit: true,
        cancel_flag: None,
        deadline: None,
        last_insert_id: 0,
        now_utc_us: config.now_us(),
        active_views: &[],
        string_wire_params: &[],
        user_vars: None,
        dml_target_db: None,
        live_database: None,
        database_collation,
        spill_arena: None,
        text_rows: None,
        trigger_rows: None,
    };
    check_target_not_view(catalog, &stmt.table, config.database.as_deref())?;
    let warnings = crate::stmt_env::warning_count();
    let result = if let Some(store) = catalog.persistent_store_mut() {
        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
        exec_alter_table_persistent(store, &mut overlay, stmt, ctx, None)
    } else {
        let (tables, views, triggers, databases, default_db) = catalog
            .in_memory_all_parts_with_triggers_mut()
            .expect("in-memory catalog");
        exec_alter_table_in_memory(
            &mut tables.clone(),
            Some(views),
            Some(&mut triggers.clone()),
            databases,
            default_db.unwrap_or(DEFAULT_DATABASE),
            stmt,
            ctx,
            None,
            true,
        )
    };
    crate::stmt_env::keep_warnings(warnings);
    result.map(|_| ())
}
