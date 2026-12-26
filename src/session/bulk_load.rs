//! `LOAD DATA` of more rows than a transaction holds in memory.
//!
//! The rows are sorted by their primary key, and their unique keys by index, in temporary files.
//! Then the table is claimed, which stands for a lock on every new key, the keys are compared with
//! each other and with the stored rows, and the rows are added to the table in one commit.

use std::collections::btree_map::Entry;

use super::load_rows::{FileChunk, FileRows, LoadOutcome, MAX_WARNINGS};
use super::*;
use crate::memory::Charge;
use crate::sorted_runs::{RecordSorter, SortedRecords};
use crate::spill::SpillArena;
use crate::storage::format::{encode_u64_key, pack_row_id};
use crate::storage::mvcc::AddedRows;

/// Memory for the records of one key, before they go to a temporary file.
const SORT_BYTES: usize = 32 << 20;
/// So many keys are looked up, or rows added, without letting other sessions read in between.
const BATCH_ROWS: usize = 5_000;
const BATCH_BYTES: usize = 4 << 20;
/// What a lock on a parent row takes.
const LOCK_BYTES: usize = 200;

/// Where the rows go.
struct Target {
    db: String,
    storage_key: String,
    table_id: u32,
    schema: Arc<TableSchema>,
    layout_mode: TableLayoutMode,
    /// The unique indexes beside the primary key.
    unique: Vec<usize>,
    /// Whether a row that violates a constraint is skipped with a warning.
    skips_bad_rows: bool,
}

impl Target {
    /// The error for a second row with the key at `place`: 0 is the primary key, then `unique`.
    fn duplicate(&self, place: usize, row: &[Value]) -> SqlError {
        let schema = &self.schema;
        let Some(index) = place
            .checked_sub(1)
            .map(|i| &schema.indexes[self.unique[i]])
        else {
            let key = primary_key_text(schema, row);
            return SqlError::duplicate_primary_key(&schema.name, &key);
        };
        let key = index_key_text(schema, index, row);
        SqlError::duplicate_key(&schema.name, &index.name, &key)
    }

    fn lock_key(&self, place: usize, key: Vec<u8>) -> LockKey {
        let table_id = self.table_id;
        match place.checked_sub(1) {
            None => LockKey::PrimaryRow {
                table_id,
                key: key.into(),
            },
            Some(i) => LockKey::UniqueKey {
                table_id,
                index_id: self.unique[i] as u32,
                key: key.into(),
            },
        }
    }
}

/// The rows while they are read.
struct Sorting<'a> {
    rows: RecordSorter<'a>,
    unique: Vec<RecordSorter<'a>>,
    /// The number of the last row, counted from 1.
    last_row: u64,
    parent_locks: Charge,
}

/// What follows the key of a row: its number, whether its id was generated, and the values.
struct StoredRow<'a> {
    number: u64,
    has_generated_id: bool,
    values: &'a [u8],
}

const ROW_HEADER_BYTES: usize = 9;

impl<'a> StoredRow<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            number: number_of(bytes),
            has_generated_id: bytes[8] != 0,
            values: &bytes[ROW_HEADER_BYTES..],
        }
    }

    fn values(&self) -> Result<Vec<Value>, SqlError> {
        crate::spill::decode_spill_row(self.values, &mut 0)
    }
}

fn number_of(bytes: &[u8]) -> u64 {
    let mut number = [0; 8];
    number.copy_from_slice(&bytes[..8]);
    u64::from_be_bytes(number)
}

/// Warnings about rows, of which only the first few are kept.
#[derive(Default)]
struct RowWarnings {
    first: BTreeMap<u64, SqlError>,
    count: u64,
    /// How many of them are for rows that a `CHECK` rejected.
    unchecked: u64,
}

impl RowWarnings {
    fn add(&mut self, row: u64, error: SqlError) {
        self.count += 1;
        self.first.insert(row, error);
        if self.first.len() > MAX_WARNINGS {
            self.first.pop_last();
        }
    }
}

/// Rows whose keys are taken.
#[derive(Default)]
struct Conflicts {
    /// By number, those that are not stored. Empty if there are none.
    skipped: Vec<u64>,
    skipped_count: u64,
    /// The first of them, with the place of the key.
    first: BTreeMap<u64, usize>,
    /// Locks of others on new keys.
    locked: Vec<LockKey>,
    /// Rows with a key that others of the new rows have too: the row and the number of the key.
    shared: Vec<(u64, u32)>,
    /// For each such key its place, and whether a row has it already.
    shared_keys: Vec<(usize, bool)>,
}

impl Conflicts {
    fn is_skipped(&self, row: u64) -> bool {
        let word = self.skipped.get(row as usize / 64);
        word.is_some_and(|word| word >> (row % 64) & 1 == 1)
    }

    fn skip(&mut self, row: u64, place: usize, last_row: u64) {
        if self.skipped.is_empty() {
            self.skipped.resize(last_row as usize / 64 + 1, 0);
        }
        if !self.is_skipped(row) {
            self.skipped[row as usize / 64] |= 1 << (row % 64);
            self.skipped_count += 1;
        }
        match self.first.entry(row) {
            Entry::Occupied(mut known) => *known.get_mut() = place.min(*known.get()),
            Entry::Vacant(free) => {
                free.insert(place);
            }
        }
        if self.first.len() > MAX_WARNINGS {
            self.first.pop_last();
        }
    }

    /// Of rows with the same key the first one is stored, unless it is skipped for another key.
    fn resolve_shared(&mut self, last_row: u64) {
        let mut shared = std::mem::take(&mut self.shared);
        shared.sort_unstable();
        for keys in shared.chunk_by(|a, b| a.0 == b.0) {
            let row = keys[0].0;
            let taken = keys
                .iter()
                .map(|&(_, key)| self.shared_keys[key as usize])
                .find(|&(_, is_taken)| is_taken);
            if let Some((place, _)) = taken {
                self.skip(row, place, last_row);
            } else if !self.is_skipped(row) {
                for &(_, key) in keys {
                    self.shared_keys[key as usize].1 = true;
                }
            }
        }
    }
}

impl Session {
    /// Whether [`Self::load_sorted`] can store the rows.
    pub(super) fn can_load_sorted(
        &self,
        insert: &InsertStmt<'_>,
        plan: &ValidatedLoadDataPlan,
    ) -> bool {
        let CatalogBackend::Shared(sc) = &self.catalog else {
            return false;
        };
        let is_child_of_itself = || {
            let cat = sc.lock();
            let (db, table) = (&plan.target_db, &plan.schema.name);
            plan.schema
                .foreign_keys
                .iter()
                .any(|fk| fk_targets_table_in_catalog(&cat, db, fk, db, table))
        };
        sc.has_data_directory()
            && self.active_tx.is_none()
            && self.autocommit
            && insert.mode != InsertMode::Replace
            && !self.is_temporary(&insert.table)
            && !is_child_of_itself()
    }

    /// Stores the rows of `first` and all that follow in `file`, or none of them.
    pub(super) fn load_sorted(
        &mut self,
        insert: &InsertStmt<'_>,
        file: &mut FileRows<'_, '_>,
        first: FileChunk,
    ) -> Result<LoadOutcome, SqlError> {
        let CatalogBackend::Shared(sc) = &self.catalog else {
            unreachable!("can_load_sorted has looked");
        };
        let sc = sc.clone();
        let mut tx = ConcurrentTx::new(&sc);
        let mut warnings = RowWarnings::default();
        let loaded = self.load_sorted_in(&sc, &mut tx, insert, file, first, &mut warnings);
        let waited_us = tx.take_lock_wait_us();
        if waited_us > 0 {
            self.session_counters.record_lock_wait_us(waited_us);
        }
        let (mut outcome, commit_seq, ticket) = loaded?;
        finish_concurrent_commit(tx, &sc, commit_seq, ticket)?;
        outcome.warnings = warnings.count;
        outcome.unchecked = warnings.unchecked;
        self.last_warnings
            .extend(warnings.first.into_values().map(warning_from_error));
        Ok(outcome)
    }

    fn load_sorted_in(
        &mut self,
        sc: &SharedCatalog,
        tx: &mut ConcurrentTx,
        insert: &InsertStmt<'_>,
        file: &mut FileRows<'_, '_>,
        first: FileChunk,
        warnings: &mut RowWarnings,
    ) -> Result<(LoadOutcome, u64, Option<StagedCommitTicket>), SqlError> {
        let mut cache = std::mem::take(&mut self.schema_cache);
        let meta = tx
            .begin_table_access(
                sc,
                &mut cache,
                &[(insert.table.schema_name(), insert.table.table_name())],
                self.config.database.as_deref(),
                TableAccess::Direct,
                self.make_eval_ctx(),
            )
            .and_then(|_| cache.get_or_load(sc, &insert.table, &self.config));
        self.schema_cache = cache;
        let meta = meta?;
        // The statement was checked against the definition from before the first rows were read.
        if !is_same_definition(&meta.schema, &file.plan().schema) {
            return Err(SqlError::table_definition_changed());
        }
        load_rows::check_no_new_trigger(sc, &mut self.schema_cache, insert, &self.config)?;
        let unique = |index: &IndexDef| index.unique && !index.is_fulltext();
        let target = Target {
            unique: (0..meta.schema.indexes.len())
                .filter(|&i| unique(&meta.schema.indexes[i]))
                .collect(),
            db: meta.db_name,
            storage_key: meta.storage_key,
            table_id: meta.table_id,
            schema: meta.schema,
            layout_mode: meta.layout_mode,
            skips_bad_rows: insert.mode == InsertMode::Ignore,
        };
        tx.end_table_access();
        tx.mark_writer();

        let arena = SpillArena::new(self.config.max_spill_bytes);
        let most = self.config.memory.limit() / 16;
        let sort_bytes =
            most.min(crate::spill::memory_for_spill_limit(self.config.max_spill_bytes) / 4);
        let sort_bytes = sort_bytes.min(SORT_BYTES as u64) as usize;
        let sorter = || RecordSorter::new(&arena, sort_bytes);
        let mut sorting = Sorting {
            rows: sorter(),
            unique: target.unique.iter().map(|_| sorter()).collect(),
            last_row: 0,
            parent_locks: crate::memory::charge(),
        };
        let failure = self.sort_file(
            sc,
            tx,
            insert,
            &target,
            file,
            first,
            meta.next_auto_inc_floor,
            &mut sorting,
            warnings,
        )?;

        let ctx = self.make_eval_ctx();
        let last_row = sorting.last_row;
        let mut places = vec![sorting.rows.finish()?];
        for sorter in sorting.unique {
            places.push(sorter.finish()?);
        }
        let lock_timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
        read_locks::lock_table_for_write(tx, sc, target.table_id, lock_timeout, ctx.cancel_flag)?;
        let conflicts = loop {
            let held = sc.lock_mgr().claim_table(
                tx.tx_id,
                target.table_id,
                lock_timeout,
                ctx.cancel_flag,
            )?;
            let held: HashSet<LockKey> = held.into_iter().collect();
            tx.ensure_schema_read(sc);
            let mut conflicts = find_conflicts(sc, tx, &target, &mut places, &held, last_row, ctx)?;
            tx.end_table_access();
            if conflicts.locked.is_empty() {
                break conflicts;
            }
            sc.lock_mgr().release_claim(tx.tx_id, target.table_id);
            for key in conflicts.locked.drain(..) {
                acquire_tx_lock(tx, sc, key, lock_timeout)?;
            }
        };
        let rows = &mut places[0];
        if let Some((&row, &place)) = conflicts.first.first_key_value()
            && !target.skips_bad_rows
        {
            let values = find_row(rows, row)?;
            return Err(target.duplicate(place, &values));
        }
        if let Some(error) = failure {
            return Err(error);
        }
        store_rows(sc, tx, &target, rows, &conflicts, warnings, ctx)
    }

    /// Reads the file to its end or up to a row that is refused. That error comes back, because
    /// an earlier row can still have a duplicate key.
    #[allow(clippy::too_many_arguments)]
    fn sort_file(
        &self,
        sc: &SharedCatalog,
        tx: &mut ConcurrentTx,
        insert: &InsertStmt<'_>,
        target: &Target,
        file: &mut FileRows<'_, '_>,
        first: FileChunk,
        auto_inc_floor: u64,
        sorting: &mut Sorting<'_>,
        warnings: &mut RowWarnings,
    ) -> Result<Option<SqlError>, SqlError> {
        let schema = &*target.schema;
        let strict = self.config.strict_mode;
        let columns = resolve_insert_column_indices(schema, insert)?;
        if !target.skips_bad_rows {
            check_missing_required_insert_fields(schema, &columns, strict)?;
        }
        let id_column = schema.auto_increment_index();
        let names_id = id_column.is_some_and(|column| columns.contains(&column));
        let floor = std::cell::Cell::new(auto_inc_floor);
        let used_last_id = std::cell::Cell::new(false);
        let has_made_id = std::cell::Cell::new(false);
        let mut next_id = |_| {
            let column = &schema.columns[id_column.expect("only asked for with such a column")];
            if used_last_id.get() && column.col_type == ColumnType::BigIntUnsigned {
                return Err(SqlError::auto_inc_read_failed(None));
            }
            let max = max_auto_inc_for_col(column);
            let id = sc.try_reserve_auto_inc(target.table_id, floor.get(), 1, max);
            let repeats_last = !has_made_id.replace(true) || target.skips_bad_rows;
            let id = auto_ids::usable_id(column, id, repeats_last)?;
            used_last_id.set(used_last_id.get() || id == u64::MAX);
            Ok(id)
        };
        let mut given_id = |id: u64| {
            used_last_id.set(used_last_id.get() || id == u64::MAX);
            floor.set(floor.get().max(id.saturating_add(1)));
        };

        let mut chunk = first;
        while !chunk.rows.is_empty() {
            let mut failure = file.failure.take();
            let mut ctx = self.make_eval_ctx();
            ctx.dml_target_db = Some(&target.db);
            let mut numbers = Vec::with_capacity(chunk.rows.len());
            let mut rows: Vec<StagedInsertRow> = Vec::with_capacity(chunk.rows.len());
            for (i, values) in chunk.rows.drain(..).enumerate() {
                let number = chunk.rows_before + i as u64 + 1;
                let values = (values.into_iter()).map(|value| Ok(sql_value_to_eval_value(value)));
                let row = stage_one_insert_row(
                    schema,
                    target.layout_mode,
                    ctx,
                    strict,
                    &columns,
                    id_column,
                    names_id,
                    false,
                    number as usize,
                    values,
                    &mut next_id,
                    &mut given_id,
                );
                let row = row.and_then(|row| {
                    eval_check_constraints(schema, &row.row, ctx, None)?;
                    Ok(row)
                });
                match row {
                    Ok(row) => {
                        numbers.push((number, row.auto_generated_id.is_some()));
                        rows.push((row.raw_pk, row.row));
                    }
                    Err(error) if target.skips_bad_rows && is_ignorable_dml_constraint(&error) => {
                        warnings.unchecked += 1;
                        warnings.add(number, error);
                    }
                    Err(error) => {
                        failure = Some(error);
                        break;
                    }
                }
            }
            if !schema.foreign_keys.is_empty() && !rows.is_empty() {
                let error = self.check_parents(
                    sc,
                    tx,
                    target,
                    &mut numbers,
                    &mut rows,
                    &mut sorting.parent_locks,
                    warnings,
                    ctx,
                )?;
                failure = error.or(failure);
            }
            let mut rest = Vec::new();
            for ((number, has_generated_id), (key, row)) in numbers.into_iter().zip(rows) {
                let number_bytes = number.to_be_bytes();
                for (&index, sorter) in target.unique.iter().zip(&mut sorting.unique) {
                    let index = &schema.indexes[index];
                    let (key, has_null) =
                        encode_index_prefix_for_def(schema, index, &row).map_err(SqlError::from)?;
                    if !has_null {
                        sorter.push(&key, &number_bytes)?;
                    }
                }
                rest.clear();
                rest.extend(number_bytes);
                rest.push(u8::from(has_generated_id));
                crate::spill::encode_spill_row(&mut rest, &row)?;
                let key = key.as_deref().unwrap_or(&number_bytes);
                sorting.rows.push(key, &rest)?;
                sorting.last_row = number;
            }
            if failure.is_some() {
                return Ok(failure);
            }
            chunk = file.next_chunk(self)?;
        }
        Ok(file.failure.take())
    }

    /// Locks the parents of the rows. Without one a row is skipped, or it ends the rows with an
    /// error.
    #[allow(clippy::too_many_arguments)]
    fn check_parents(
        &self,
        sc: &SharedCatalog,
        tx: &mut ConcurrentTx,
        target: &Target,
        numbers: &mut Vec<(u64, bool)>,
        rows: &mut Vec<StagedInsertRow>,
        locks: &mut Charge,
        warnings: &mut RowWarnings,
        ctx: EvalCtx<'_>,
    ) -> Result<Option<SqlError>, SqlError> {
        let schema = &*target.schema;
        let timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
        tx.ensure_schema_read(sc);
        let held = sc.lock_mgr().held_locks(tx.tx_id);
        let values: Vec<&[Value]> = rows.iter().map(|(_, row)| row.as_slice()).collect();
        lock_fk_parents(tx, sc, &target.db, schema, &values, ctx, timeout)?;
        locks.add((sc.lock_mgr().held_locks(tx.tx_id) - held) * LOCK_BYTES)?;
        let mut check = |rows: &[StagedInsertRow]| {
            let mut cat = sc.lock();
            tx.observe_staged_epoch(&cat);
            let checks = ctx.config.foreign_key_checks;
            check_insert_fks_concurrent(&mut cat, tx, &target.db, schema, rows, checks)
        };
        let mut failure = None;
        if check(rows).is_err() {
            let mut kept = 0;
            for i in 0..rows.len() {
                match check(&rows[i..=i]) {
                    Ok(()) => {
                        rows.swap(kept, i);
                        numbers.swap(kept, i);
                        kept += 1;
                    }
                    Err(error) if !is_ignorable_dml_constraint(&error) => return Err(error),
                    Err(error) if target.skips_bad_rows => warnings.add(numbers[i].0, error),
                    Err(error) => {
                        // A duplicate key of this row comes first.
                        kept = i + 1;
                        failure = Some(error);
                        break;
                    }
                }
            }
            rows.truncate(kept);
            numbers.truncate(kept);
        }
        tx.end_table_access();
        Ok(failure)
    }
}

/// Whether the tables differ in nothing but where their indexes are stored, which changes with the
/// rows.
fn is_same_definition(a: &TableSchema, b: &TableSchema) -> bool {
    let without_pages = |schema: &TableSchema| {
        let mut schema = schema.clone();
        for index in &mut schema.indexes {
            index.root_page_id = 0;
        }
        schema
    };
    without_pages(a) == without_pages(b)
}

fn find_row(rows: &mut SortedRecords<'_>, number: u64) -> Result<Vec<Value>, SqlError> {
    rows.restart()?;
    while let Some((_, rest)) = rows.next()? {
        let row = StoredRow::new(rest);
        if row.number == number {
            return row.values();
        }
    }
    unreachable!("the number is that of a row")
}

/// Compares the keys at every place with each other, with the stored rows and with `held`, the
/// locks of others. The first of the rows is the only one that matters if none may be skipped.
fn find_conflicts(
    sc: &SharedCatalog,
    tx: &mut ConcurrentTx,
    target: &Target,
    places: &mut [SortedRecords<'_>],
    held: &HashSet<LockKey>,
    last_row: u64,
    ctx: EvalCtx<'_>,
) -> Result<Conflicts, SqlError> {
    let mut conflicts = Conflicts::default();
    let mut memory = crate::memory::charge();
    for (place, records) in places.iter_mut().enumerate() {
        // Rows without a primary key come under their number.
        if place == 0 && !target.schema.has_pk() {
            continue;
        }
        records.restart()?;
        // Different keys, each with its first row and with its number if other rows have it too.
        let mut batch: Vec<(Vec<u8>, u64, Option<u32>)> = Vec::with_capacity(BATCH_ROWS);
        loop {
            let next = records.next()?;
            if let Some((key, rest)) = next
                && let Some((_, first, shared)) = batch.last_mut().filter(|last| last.0 == key)
            {
                let row = number_of(rest);
                if target.skips_bad_rows {
                    let shared = *shared.get_or_insert_with(|| {
                        conflicts.shared_keys.push((place, false));
                        let number = conflicts.shared_keys.len() as u32 - 1;
                        conflicts.shared.push((*first, number));
                        number
                    });
                    conflicts.shared.push((row, shared));
                    memory.grow_to(
                        conflicts.shared.capacity() * size_of::<(u64, u32)>()
                            + conflicts.shared_keys.capacity() * size_of::<(usize, bool)>(),
                    )?;
                } else if shared.replace(0).is_none() {
                    conflicts.skip(row, place, last_row);
                }
                continue;
            }
            if batch.len() >= BATCH_ROWS || next.is_none() {
                ctx.check_cancelled()?;
                let exist = keys_exist(sc, tx, target, place, &batch)?;
                for ((key, first, shared), exists) in batch.drain(..).zip(exist) {
                    if !held.is_empty() {
                        let key = target.lock_key(place, key);
                        if held.contains(&key) {
                            conflicts.locked.push(key);
                        }
                    }
                    match shared {
                        _ if !exists => {}
                        Some(number) if target.skips_bad_rows => {
                            conflicts.shared_keys[number as usize].1 = true;
                        }
                        _ => conflicts.skip(first, place, last_row),
                    }
                }
            }
            let Some((key, rest)) = next else { break };
            batch.push((key.to_vec(), number_of(rest), None));
        }
    }
    conflicts.resolve_shared(last_row);
    Ok(conflicts)
}

/// Whether the latest rows have the keys.
fn keys_exist(
    sc: &SharedCatalog,
    tx: &mut ConcurrentTx,
    target: &Target,
    place: usize,
    batch: &[(Vec<u8>, u64, Option<u32>)],
) -> Result<Vec<bool>, SqlError> {
    let mut cat = sc.lock();
    tx.observe_latest_rows(sc, &cat);
    let store = cat.persistent_store_mut().expect("the catalog is on disk");
    let Some(index) = place.checked_sub(1).map(|i| target.unique[i]) else {
        let keys = batch.iter().map(|(key, ..)| key.as_slice());
        return Ok(store.latest_contains_keys(&target.storage_key, keys)?);
    };
    let mut exist = Vec::with_capacity(batch.len());
    for (key, ..) in batch {
        let owner = store.latest_unique_prefix_canonical_key(&target.storage_key, index, key)?;
        exist.push(owner.is_some());
    }
    Ok(exist)
}

/// Adds the rows to the table and hands the commit to the log. Sessions can read meanwhile, but
/// not commit.
fn store_rows(
    sc: &SharedCatalog,
    tx: &mut ConcurrentTx,
    target: &Target,
    rows: &mut SortedRecords<'_>,
    conflicts: &Conflicts,
    warnings: &mut RowWarnings,
    ctx: EvalCtx<'_>,
) -> Result<(LoadOutcome, u64, Option<StagedCommitTicket>), SqlError> {
    let schema = &*target.schema;
    let id_column = schema.auto_increment_index();
    let mut outcome = LoadOutcome::default();
    let mut last_given_id = (0, 0);
    let mut max_given_id = 0;
    let mut added = AddedRows::new(target.table_id);
    let mut memory = crate::memory::charge();
    rows.restart()?;

    tx.ensure_schema_read(sc);
    // Not while other commits fill the room for those that wait for their log. None is added while
    // the gate is held.
    let gate = loop {
        sc.wait_for_commit_room()?;
        let gate = sc.checkpoint_gate().write();
        if !sc.commit_room_is_full() {
            break gate;
        }
    };
    let (mut overlay, staged_commits, first_slot) = {
        let mut cat = sc.lock();
        let store = cat.persistent_store_mut().expect("the catalog is on disk");
        if let Some(expected_epoch) = tx.base_staged_epoch {
            check_staged_epoch(store, expected_epoch)?;
        }
        let overlay = store.begin_overlay()?;
        let entry = overlay.staged_entries.get(&target.storage_key);
        let first_slot = entry.map_or(0, |entry| entry.next_row_id);
        (overlay, store.staged_commits(), first_slot)
    };
    let mut is_done = false;
    while !is_done {
        ctx.check_cancelled()?;
        let mut batch: Vec<StagedInsertRow> = Vec::new();
        let mut batch_bytes = 0;
        while batch.len() < BATCH_ROWS && batch_bytes < BATCH_BYTES {
            let Some((key, rest)) = rows.next()? else {
                is_done = true;
                break;
            };
            let row = StoredRow::new(rest);
            if conflicts.is_skipped(row.number) {
                if let Some(&place) = conflicts.first.get(&row.number) {
                    warnings.add(row.number, target.duplicate(place, &row.values()?));
                }
                continue;
            }
            batch_bytes += rest.len();
            let values = row.values()?;
            if let Some(id) = id_column.and_then(|column| values[column].as_u64()) {
                if row.has_generated_id {
                    let first = outcome.ids.first_auto_id.get_or_insert(id);
                    *first = id.min(*first);
                } else if id > 0 {
                    last_given_id = last_given_id.max((row.number, id));
                    max_given_id = max_given_id.max(id);
                }
            }
            if schema.has_pk() {
                added.push(key);
                batch.push((Some(key.to_vec()), values));
            } else {
                batch.push((None, values));
            }
            outcome.affected += 1;
        }
        memory.grow_to(added.approx_bytes() + batch_bytes * 2)?;
        let mut cat = sc.lock();
        let store = cat.persistent_store_mut().expect("the catalog is on disk");
        store.insert_rows_in_tx(&mut overlay, &target.storage_key, batch)?;
    }
    // Those beyond the first few are only counted.
    warnings.count += conflicts.skipped_count - conflicts.first.len() as u64;
    outcome.ids.ok_insert_id = outcome.ids.first_auto_id.unwrap_or(last_given_id.1);
    if max_given_id > 0 {
        sc.observe_auto_inc(target.table_id, max_given_id);
    }
    if !schema.has_pk() {
        for slot in first_slot..first_slot + outcome.affected {
            added.push(&encode_u64_key(pack_row_id(1, slot)));
        }
    }

    let mut commit_seq = 0;
    let mut cat = sc.lock();
    let store = cat.persistent_store_mut().expect("the catalog is on disk");
    if store.staged_commits() != staged_commits {
        return Err(SqlError::from(StorageError::DiskFull(
            "transaction aborted because another one was committed inside it".to_owned(),
        )));
    }
    sc.mvcc().make_undo_room_for(added.approx_bytes());
    let ticket = store.stage_commit(overlay)?;
    if let Some(ticket) = &ticket {
        commit_seq = (sc.mvcc()).stage_commit_adding(ticket.commit_lsn, Vec::new(), Some(added));
    }
    drop(cat);
    drop(gate);
    Ok((outcome, commit_seq, ticket))
}
