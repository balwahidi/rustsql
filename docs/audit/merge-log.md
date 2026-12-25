# Merge of readiness/combined into fix/combined

Hunk numbers are those of `git merge-file --diff3 --diff-algorithm=histogram` over the three stages; the files are in conf/ next to this log (git's own markers split a few session.rs hunks differently). "both" means both sides' lines are kept.

## COMPATIBILITY.md (7)

- H0: combined the rows/bullets of both sides: each keeps its own new support, limits one side removed are removed (file re-checked in part 2)
- H1: combined the rows/bullets of both sides: each keeps its own new support, limits one side removed are removed (file re-checked in part 2)
- H2: combined the rows/bullets of both sides: each keeps its own new support, limits one side removed are removed (file re-checked in part 2)
- H3: combined the rows/bullets of both sides: each keeps its own new support, limits one side removed are removed (file re-checked in part 2)
- H4: combined the rows/bullets of both sides: each keeps its own new support, limits one side removed are removed (file re-checked in part 2)
- H5: combined the rows/bullets of both sides: each keeps its own new support, limits one side removed are removed (file re-checked in part 2)
- H6: combined the rows/bullets of both sides: each keeps its own new support, limits one side removed are removed (file re-checked in part 2)

## src/admin.rs (13)

- H0 (near `preview_alter`): both: EvalCtx gets text_rows and trigger_rows
- H1 (near `preview_alter`): both: `extra:` and `generated:`; comment goes through `extra`
- H2 (near `analyze_statement_tokens`): theirs' clause list minus LOCK TABLES and executable comments (ours runs them); ALTER TRIGGER/PROCEDURE/FUNCTION/EVENT detection kept
- H3 (near `check_import_sql_with_mode`): theirs' statement-by-statement check with the sql_mode tracking; ours' DELIMITER rule and line numbers of the code kept
- H4 (near `check_import_sql_with_mode`): theirs' statement-by-statement check with the sql_mode tracking; ours' DELIMITER rule and line numbers of the code kept
- H5 (near `check_import_sql_with_mode`): both: advance_import_mode (now calls session::apply_session_sql_mode) and ours' import batch constants
- H6 (near `import_logical_sql`): both: saves and restores foreign_key_checks, collation_connection, character_set_results
- H7 (near `import_logical_sql`): both: ours' batched autocommit inserts and failed-statement number, theirs' per-statement splitting under the current sql_mode and error closure
- H8 (near `import_logical_sql`): both: saves and restores foreign_key_checks, collation_connection, character_set_results
- H9 (near `composite_pk_schema`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H10 (near `composite_pk_schema`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H11 (near `composite_pk_schema`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H12 (near `schema_hash_distinguishes_temporal_fsp`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`

## src/ast.rs (4)

- H0 (near `span`): both: PrivilegeKind gets Shutdown, Trigger, ReplicationSlave, ReplicationClient
- H1 (near `as_sql_str`): both: ExprKind gets SelectRef (ours) and MatchAgainst (theirs); Expr::for_each_child/_mut visit MatchAgainst's query
- H2 (near `into_owned`): both: DefaultExprAst and GeneratedColAst impls
- H3 (near `into_owned`): both: into_owned arms for SelectRef and MatchAgainst

## src/auth.rs (6)

- H0 (near `validate_dn_string`): both; SHUTDOWN moved from bit 10 to bit 13 because theirs (the merged format, V3) uses 10 for TRIGGER, 11-12 for replication
- H1 (near `from_kinds`): both privileges
- H2 (near `from_kinds`): theirs' scope-aware conversion and formatter; SHUTDOWN added to ALL, GLOBAL_ONLY and the name list, refused off *.* with 1221
- H3 (near `format_grant_list_for_scope`): both privileges
- H4 (near `fmt`): both helpers
- H5 (near `revoke`): ours' REVOKE ALL arm clears global bits (SHUTDOWN is now inside ALL); ours' refusal of "revoke only SHUTDOWN from ALL" dropped as privileges are separate bits now

## src/binary_proto.rs (1)

- H0: import union

## src/catalog.rs (14)

- H0: import union (MetadataLocks and TableLockManager)
- H1 (near `as_sql`): both: ColumnDef gets `extra` (ours, holds comment/on_update/default_expr) and `generated` (theirs)
- H2 (near `as_sql`): both accessor sets
- H3 (near `quote_ident`): SHOW CREATE TABLE column line merged: collate, generated clause, null, default, ON UPDATE, auto_increment, comment
- H4 (near `quote_ident`): SHOW CREATE TABLE column line merged: collate, generated clause, null, default, ON UPDATE, auto_increment, comment
- H5 (near `estimated_memory_bytes`): one lock-hierarchy comment naming metadata locks and L_table
- H6 (near `estimated_memory_bytes`): both: SharedCatalog has metadata_locks and table_lock_mgr and both accessors; ours' read-view API kept
- H7 (near `from_catalog`): both: SharedCatalog has metadata_locks and table_lock_mgr and both accessors; ours' read-view API kept
- H8 (near `lock`): both: SharedCatalog has metadata_locks and table_lock_mgr and both accessors; ours' read-view API kept
- H9 (near `render_create_table_ddl_preserves_current_timestamp_fsp`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H10 (near `render_create_table_ddl_preserves_current_timestamp_fsp`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H11 (near `render_create_table_ddl_preserves_current_timestamp_fsp`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H12 (near `render_create_table_ddl_preserves_current_timestamp_fsp`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H13 (near `render_create_table_ddl_preserves_current_timestamp_fsp`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`

## src/exec.rs (13)

- H0: both: join_pipeline module and TriggerRowCtx
- H1 (near `resolve_value`): both: EvalCtx gets text_rows and trigger_rows
- H2 (near `schema_from_column_metas`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H3 (near `resolve_column_meta`): both: subquery cache variants and the Fulltext variant
- H4 (near `format_expr_brief`): both match arms (SelectRef, MatchAgainst)
- H5 (near `validate_expr_full`): both match arms (SelectRef, MatchAgainst)
- H6 (near `floor_or_ceil_f64`): merged FLOOR/CEIL: theirs' non-finite check in front of ours' span-carrying result
- H7 (near `execute_select_once`): ours' structure (scan, then join_pipeline); theirs' base-access method choice is passed into execute_base_access, which now takes the EvalCtx
- H8 (near `execute_select_once`): ours' structure (scan, then join_pipeline); theirs' base-access method choice is passed into execute_base_access, which now takes the EvalCtx
- H9 (near `execute_select_once`): ours (empty on our side): the join step and reordered-join code theirs edited lives in src/exec/join_pipeline.rs now; theirs' prefix-index join probe was NOT ported (join_pipeline probes plain indexes only, a plan difference, not a result difference)
- H10 (near `eval_hash_probe_keys`): ours (empty on our side): the join step and reordered-join code theirs edited lives in src/exec/join_pipeline.rs now; theirs' prefix-index join probe was NOT ported (join_pipeline probes plain indexes only, a plan difference, not a result difference)
- H11 (near `check_expr_disallowed_constructs`): theirs' is_nondeterministic_func_name, which now also consults the function registry
- H12 (near `build_reordered_join_plan`): ours (empty on our side): the join step and reordered-join code theirs edited lives in src/exec/join_pipeline.rs now; theirs' prefix-index join probe was NOT ported (join_pipeline probes plain indexes only, a plan difference, not a result difference)

## src/lib.rs (1)

- H0: both modules

## src/main.rs (4)

- H0 (near `print_root_help`): help text lists both sides' flags
- H1 (near `print_root_help`): help text lists both sides' flags
- H2 (near `parse_serve_args`): both option variables and parse arms
- H3 (near `parse_serve_args`): both option variables and parse arms

## src/parser.rs (7)

- H0: import union
- H1 (near `enter_view`): both parser fields (query depth/into flags and executable-comment tracking)
- H2 (near `with_modes`): both parser fields (query depth/into flags and executable-comment tracking)
- H3 (near `parse_create_index_body`): both: ours' unsupported_column_attribute keeps only INVISIBLE columns (theirs implements generated columns); theirs' index key part parsing kept
- H4 (near `parse_create_table_body`): theirs' parse_index_key_parts_parens; ours' index options handled by consume_index_options inside it
- H5 (near `parse_create_table_body`): theirs' parse_index_key_parts_parens; ours' index options handled by consume_index_options inside it
- H6 (near `parse_privilege_list`): both privilege keywords

## src/perf_schema.rs (1)

- H0 (near `make_perf_schema`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`

## src/protocol.rs (3)

- H0: import union
- H1 (near `read_timeout`): both stream methods (discard_input, peer_client_cert_info)
- H2 (near `wire_text_batch_matches_standard_text_resultset_byte_for_byte`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`

## src/server.rs (4)

- H0 (near `wakeup_connect_addr`): both config fields
- H1 (near `fmt`): both config fields
- H2 (near `new`): both config fields
- H3 (near `bind`): both: ours' recovery log lines, then theirs' bind_configured

## src/session.rs (55)

- H0: import union
- H1: import union
- H2: import union
- H3: import union
- H4 (near `with_shared_catalog`): both: resets config.functions (ours) and allocates the table-lock owner id (theirs)
- H5 (near `make_eval_ctx`): both: EvalCtx literal gets text_rows and trigger_rows
- H6 (near `check_target_db`): ours' Shutdown arm and theirs' split privilege arms for SHOW REPLICA*/START/STOP
- H7 (near `validate_query_prepare`): both: EvalCtx literal gets text_rows and trigger_rows
- H8 (near `collect_view_where_outer_spans`): both: EvalCtx literal gets text_rows and trigger_rows
- H9 (near `validate_dml_where_with_subquery`): both: EvalCtx literal gets text_rows and trigger_rows
- H10 (near `eval_tableless_expr`): both: EvalCtx literal gets text_rows and trigger_rows
- H11 (near `exec_kill`): both: EvalCtx literal gets text_rows and trigger_rows
- H12 (near `exec_describe_table`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H13 (near `infer_view_columns_in_session`): both: EvalCtx literal gets text_rows and trigger_rows
- H14 (near `exec_drop_database_stmt`): ours' lock_for_ddl (metadata locks then L0); theirs' ddl_holds_l0 removed, its table locks are now TableLockMode::Ddl taken before (see "Beyond the hunks")
- H15 (near `exec_query_stmt_inner`): both: EvalCtx literal gets text_rows and trigger_rows
- H16 (near `exec_create_table_stmt`): both: EvalCtx literal gets text_rows and trigger_rows
- H17 (near `exec_create_table_stmt`): ours' lock_for_ddl (metadata locks then L0); theirs' ddl_holds_l0 removed, its table locks are now TableLockMode::Ddl taken before (see "Beyond the hunks")
- H18 (near `exec_drop_table_stmt`): ours' lock_for_ddl (metadata locks then L0); theirs' ddl_holds_l0 removed, its table locks are now TableLockMode::Ddl taken before (see "Beyond the hunks")
- H19 (near `exec_truncate_table_stmt`): ours' lock_for_ddl (metadata locks then L0); theirs' ddl_holds_l0 removed, its table locks are now TableLockMode::Ddl taken before (see "Beyond the hunks")
- H20 (near `exec_create_view_stmt`): both: EvalCtx literal gets text_rows and trigger_rows
- H21 (near `exec_rename_tables_stmt`): ours' lock_for_ddl (metadata locks then L0); theirs' ddl_holds_l0 removed, its table locks are now TableLockMode::Ddl taken before (see "Beyond the hunks")
- H22 (near `exec_alter_table_stmt`): both: EvalCtx literal gets text_rows and trigger_rows
- H23 (near `exec_alter_table_stmt`): ours' lock_for_ddl (metadata locks then L0); theirs' ddl_holds_l0 removed, its table locks are now TableLockMode::Ddl taken before (see "Beyond the hunks")
- H24 (near `exec_create_index_stmt`): ours' lock_for_ddl (metadata locks then L0); theirs' ddl_holds_l0 removed, its table locks are now TableLockMode::Ddl taken before (see "Beyond the hunks")
- H25 (near `exec_drop_index_stmt`): ours' lock_for_ddl (metadata locks then L0); theirs' ddl_holds_l0 removed, its table locks are now TableLockMode::Ddl taken before (see "Beyond the hunks")
- H26 (near `exec_locking_select_shared`): both: EvalCtx literal gets text_rows and trigger_rows
- H27 (near `validate_multi_update_prepare`): both: EvalCtx literal gets text_rows and trigger_rows
- H28 (near `validate_multi_delete_prepare`): both: EvalCtx literal gets text_rows and trigger_rows
- H29 (near `drop`): both: EvalCtx literal gets text_rows and trigger_rows
- H30 (near `exec_shared_dml`): both: EvalCtx literal gets text_rows and trigger_rows
- H31 (near `exec_autocommit_dml_owned`): both: EvalCtx literal gets text_rows and trigger_rows
- H32 (near `exec_tx_dml_owned`): both: EvalCtx literal gets text_rows and trigger_rows
- H33 (near `format_column_default`): both: VIRTUAL/STORED GENERATED first, then ours' on update / DEFAULT_GENERATED text
- H34 (near `parse_long_query_time_us`): both: ours' mysqldump character-set list and one apply_session_sql_mode (theirs' name, ours' mode handling)
- H35 (near `apply_sysvar_assignment`): call apply_session_sql_mode (same code as ours had inline)
- H36 (near `apply_sysvar_assignment`): call apply_session_sql_mode (same code as ours had inline)
- H37 (near `make_virtual_table`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H38 (near `bind_view_filter_correlations`): both: EvalCtx literal gets text_rows and trigger_rows
- H39 (near `build_view_scope_schema`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H40 (near `build_information_schema_tables`): ours' col.comment(); theirs' generation expression column added
- H41 (near `validate_create_table_local`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H42 (near `plan_modify_or_change_column`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H43 (near `exec_alter_table_action_persistent`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H44 (near `exec_alter_table_action_in_memory`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H45 (near `compute_upsert_updated_row`): both: stamp_on_update, then compute_generated_columns
- H46 (near `stage_and_validate_insert_rows`): both: a generated column takes NULL in the first pass, others ours' row-reading evaluation
- H47 (near `prepare_updates`): theirs' "only DEFAULT for a generated column" check plus ours' subquery condition
- H48 (near `prepare_updates`): ours' apply_set_assignments, which now skips generated columns and recomputes them at the end (so every caller does)
- H49 (near `exec_update_in_memory`): ours' apply_set_assignments, which now skips generated columns and recomputes them at the end (so every caller does)
- H50 (near `exec_update_persistent`): ours' apply_set_assignments, which now skips generated columns and recomputes them at the end (so every caller does)
- H51 (near `find_unique_owner_in_concurrent_tx`): ours' buffered keys_with_prefix, with theirs' encode_index_prefix_for_def
- H52 (near `exec_update_concurrent`): theirs' "only DEFAULT for a generated column" check plus ours' subquery condition
- H53 (near `exec_update_concurrent`): ours' apply_set_assignments, which now skips generated columns and recomputes them at the end (so every caller does)
- H54 (near `exec_update_concurrent`): ours' apply_set_assignments, which now skips generated columns and recomputes them at the end (so every caller does)

## src/stats.rs (3)

- H0 (near `sample_schema`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H1 (near `sample_schema`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H2 (near `histogram_cdf_skewed_duplicates_truncated_strings_and_bit_bounds`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`

## src/storage/format.rs (18)

- H0 (near `row_id_slot`): ours: UndoBudgetExceeded stays removed (undo eviction replaced it); theirs' QueryCancelled added
- H1 (near `fmt`): ours: UndoBudgetExceeded stays removed (undo eviction replaced it); theirs' QueryCancelled added
- H2 (near `from`): ours: UndoBudgetExceeded stays removed (undo eviction replaced it); theirs' QueryCancelled added
- H3 (near `decode_secondary_index_key`): theirs' decode_secondary_index_key_for_def plus ours' decode_index_row, adapted to the owned primary key
- H4 (near `row_codec_round_trip_and_rejects_corrupt_inputs`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H5 (near `row_codec_round_trip_and_rejects_corrupt_inputs`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H6 (near `row_codec_round_trip_and_rejects_corrupt_inputs`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H7 (near `composite_index_key_order_and_round_trip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H8 (near `composite_index_key_order_and_round_trip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H9 (near `new_types_row_codec_and_projected_decoding`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H10 (near `new_types_row_codec_and_projected_decoding`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H11 (near `new_types_row_codec_and_projected_decoding`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H12 (near `new_types_row_codec_and_projected_decoding`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H13 (near `new_types_row_codec_and_projected_decoding`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H14 (near `new_types_row_codec_and_projected_decoding`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H15 (near `new_types_index_keys_and_pk_locators_preserve_order`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H16 (near `new_types_index_keys_and_pk_locators_preserve_order`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H17 (near `scan_raw_row_spans_rejects_corrupt_bit_width`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`

## src/storage/mod.rs (31)

- H0: import union (decode_index_row and decode_secondary_index_key_for_def)
- H1: theirs' V12 and TLV tags; new tag 0x0008 for ours' column attributes
- H2 (near `encode_catalog`): theirs' TLV directory is the only writer; ours' column_extras::encode is called from it (tag 0x0008), comments go in tag 0x0004. The catalog is always written as V12
- H3 (near `decode_catalog`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H4 (near `decode_catalog`): theirs' TLV decoder (calls column_extras::decode for tag 0x0008), triggers, post-TLV validation
- H5 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H6 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H7 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H8 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H9 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H10 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H11 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H12 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H13 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H14 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H15 (near `decode_catalog_supports_v2_v3_and_v4_roundtrip`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H16 (near `composite_pk_drop_and_truncate_preserve_integrity`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H17 (near `composite_pk_drop_and_truncate_preserve_integrity`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H18 (near `composite_pk_drop_and_truncate_preserve_integrity`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H19 (near `composite_pk_drop_and_truncate_preserve_integrity`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H20 (near `drop`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H21 (near `drop`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H22 (near `drop`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H23 (near `drop`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H24 (near `drop`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H25 (near `drop`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H26 (near `drop`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H27 (near `drop`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H28 (near `decode_catalog_promotes_legacy_zero_temporal_fsp_for_fractional_default`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H29 (near `decode_catalog_promotes_legacy_zero_temporal_fsp_for_fractional_default`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`
- H30 (near `open_with_config_guards_needs_wal_init_against_existing_archive_and_mirrors_checkpoint_halt`): both: struct literal takes `extra: None`/`extra:` (ours) and `generated:` (theirs); theirs' separate `comment` field dropped, the comment lives in `extra`

## tests/stage8_admin_backup.rs (1)

- H0 (near `logical_dump_import_roundtrip_and_unsupported_clause_rejection`): ours' assertion that lines 2 and 3 are not reported; FULLTEXT is supported now, so theirs' SPATIAL text for line 4

## Beyond the hunks (semantic changes, in c811c73 and the commits after it)
- session.rs: trigger statements pin metadata locks and L0 until they end (`statement_pins`, `pin_trigger_statement`).
- storage/lock_mgr.rs + session.rs: DDL takes theirs' table locks in a new `Ddl` mode, then ours `lock_for_ddl`; DROP DATABASE takes late table locks without waiting under L0.
- storage/mod.rs: catalog always written as version 12; V11 files from the unreleased audit branch cannot be read.
- exec (scan, ordered, join_pipeline) and DML row source: virtual, prefix and functional indexes kept off ordinary access paths; theirs' prefix-index join probe not ported.
- session/alter_syntax.rs: column moves rewrite index key parts.
- session/lock_alias.rs (new): LOCK TABLES aliases. admin/delimiter.rs (new): DELIMITER lines in import.
- parser.rs: DROP TRIGGER no longer rejected as a stored program; IF nesting limit; small recursion frames.
- session.rs: metadata lock names listed once each (the base branch 653ecdf has the same bug: DDL later hangs).
