//! The system variables: one table says which exist, their scope, kind and default. `SELECT
//! @@x`, `SHOW VARIABLES`, `performance_schema` and `SET` all read it.
//!
//! A variable whose behaviour RustSQL does not have accepts only the value that describes what
//! the server really does (`Kind::Pinned`). `Kind::Field` variables are kept in a field of
//! [`SessionConfig`] and are read and written by the code that owns the field.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use super::{ResolvedSetVal, SessionConfig, parse_bool_setting};
use crate::collation::Collation;
use crate::error::Span;
use crate::error::{ErrorCategory, SqlError};
use crate::stmt_env::{self, StmtEnv};
use crate::types::ColumnType;
use crate::types::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Has a session and a global value.
    Both,
    /// Session value only.
    Session,
    /// Global value only, settable.
    Global,
    /// Global value only, read-only.
    Const,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Kind {
    Bool,
    Uint(u64, u64),
    Text,
    Enum(&'static [&'static str]),
    /// Only the default can be set.
    Pinned,
    PinnedBool,
    /// Read and written by the owner of a `SessionConfig` field.
    Field,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Var {
    pub name: &'static str,
    pub scope: Scope,
    pub kind: Kind,
    /// Booleans are `"1"` or `"0"`.
    pub default: &'static str,
}

const fn v(name: &'static str, scope: Scope, kind: Kind, default: &'static str) -> Var {
    Var {
        name,
        scope,
        kind,
        default,
    }
}

use Kind::{Bool, Enum, Field, Pinned, PinnedBool, Text, Uint};
use Scope::{Both, Const, Global, Session};

const U64: u64 = u64::MAX;
const U32: u64 = u32::MAX as u64;
const OPTIMIZER_SWITCH: &str = "index_merge=on,index_merge_union=on,index_merge_sort_union=on,index_merge_intersection=on,engine_condition_pushdown=on,index_condition_pushdown=on,mrr=on,mrr_cost_based=on,block_nested_loop=on,batched_key_access=off,materialization=on,semijoin=on,loosescan=on,firstmatch=on,duplicateweedout=on,subquery_materialization_cost_based=on,use_index_extensions=on,condition_fanout_filter=on,derived_merge=on,use_invisible_indexes=off,skip_scan=on,hash_join=on,subquery_to_derived=off,prefer_ordering_index=on,hypergraph_optimizer=off,derived_condition_pushdown=on,hash_set_operations=on";
const VERSION_OS: &str = if cfg!(windows) { "Win64" } else { "Linux" };

/// Sorted by name.
pub(crate) const VARIABLES: &[Var] = &[
    v("auto_increment_increment", Both, Uint(1, 65535), "1"),
    v("auto_increment_offset", Both, Uint(1, 65535), "1"),
    v("autocommit", Both, Field, "1"),
    v("basedir", Const, Text, ""),
    v("big_tables", Both, Bool, "0"),
    v("bulk_insert_buffer_size", Both, Uint(0, U64), "8388608"),
    v("character_set_client", Both, Field, "utf8mb4"),
    v("character_set_connection", Both, Field, "utf8mb4"),
    v("character_set_database", Both, Field, "utf8mb4"),
    v("character_set_filesystem", Both, Pinned, "binary"),
    v("character_set_results", Both, Field, "utf8mb4"),
    v("character_set_server", Both, Pinned, "utf8mb4"),
    v("character_set_system", Const, Text, "utf8mb3"),
    v("character_sets_dir", Const, Text, ""),
    v("collation_connection", Both, Field, "utf8mb4_bin"),
    v("collation_database", Both, Field, "utf8mb4_bin"),
    v("collation_server", Both, Pinned, "utf8mb4_bin"),
    v(
        "completion_type",
        Both,
        Enum(&["NO_CHAIN", "CHAIN", "RELEASE"]),
        "NO_CHAIN",
    ),
    v("cte_max_recursion_depth", Both, Field, "1000"),
    v("datadir", Const, Text, ""),
    v(
        "default_collation_for_utf8mb4",
        Both,
        Pinned,
        "utf8mb4_0900_ai_ci",
    ),
    v("default_storage_engine", Both, Pinned, "RustSQL"),
    v("default_week_format", Both, Uint(0, 7), "0"),
    v("div_precision_increment", Both, Uint(0, 30), "4"),
    v("eq_range_index_dive_limit", Both, Uint(0, U32), "200"),
    v("explain_format", Both, Pinned, "TRADITIONAL"),
    v("explicit_defaults_for_timestamp", Both, PinnedBool, "1"),
    v("foreign_key_checks", Both, Field, "1"),
    v("general_log", Global, PinnedBool, "0"),
    v("group_concat_max_len", Both, Uint(4, U64), "1024"),
    v("gtid_mode", Const, Text, "OFF"),
    v("have_statement_timeout", Const, Text, "YES"),
    v("hostname", Const, Text, ""),
    v("identity", Session, Field, "0"),
    v("information_schema_stats_expiry", Both, Field, "86400"),
    v("init_connect", Global, Pinned, ""),
    v("innodb_autoinc_lock_mode", Const, Uint(0, 2), "2"),
    v("innodb_buffer_pool_size", Const, Uint(0, U64), "134217728"),
    v("innodb_default_row_format", Const, Text, "dynamic"),
    v("innodb_file_per_table", Const, Bool, "0"),
    v("innodb_flush_log_at_trx_commit", Const, Uint(0, 2), "1"),
    v("innodb_lock_wait_timeout", Both, Field, "50"),
    v("innodb_page_size", Const, Uint(0, U64), "16384"),
    v("innodb_rollback_on_timeout", Const, Bool, "0"),
    v("innodb_strict_mode", Both, PinnedBool, "1"),
    v("innodb_version", Const, Text, "8.4.9"),
    v("insert_id", Session, Pinned, "0"),
    v("interactive_timeout", Both, Uint(1, 31_536_000), "28800"),
    v("join_buffer_size", Both, Uint(128, U64), "262144"),
    v("last_insert_id", Session, Field, "0"),
    v("lc_messages", Both, Pinned, "en_US"),
    v("lc_time_names", Both, Pinned, "en_US"),
    v("license", Const, Text, "GPL"),
    v("local_infile", Global, Field, "0"),
    v("lock_wait_timeout", Both, Field, "31536000"),
    v("log_bin", Const, Bool, "0"),
    v("long_query_time", Both, Field, "10.000000"),
    v("low_priority_updates", Both, Bool, "0"),
    v("lower_case_file_system", Const, Bool, "0"),
    v("lower_case_table_names", Const, Uint(0, 2), "0"),
    v("max_allowed_packet", Both, Field, "67108864"),
    v("max_connections", Global, Field, "151"),
    v("max_error_count", Both, Pinned, "1024"),
    v("max_execution_time", Both, Field, "0"),
    v("max_heap_table_size", Both, Field, "16777216"),
    v("max_join_size", Both, Pinned, "18446744073709551615"),
    v("max_prepared_stmt_count", Global, Field, "16382"),
    v("max_sort_length", Both, Pinned, "1024"),
    v("net_buffer_length", Both, Pinned, "16384"),
    v("net_read_timeout", Both, Field, "30"),
    v("net_write_timeout", Both, Field, "60"),
    v("optimizer_search_depth", Both, Uint(0, 62), "62"),
    v("optimizer_switch", Both, Text, OPTIMIZER_SWITCH),
    v("performance_schema", Const, Bool, "1"),
    v("port", Const, Field, "3306"),
    v(
        "protocol_compression_algorithms",
        Const,
        Pinned,
        "zlib,uncompressed",
    ),
    v("protocol_version", Const, Uint(0, U64), "10"),
    v("rand_seed1", Session, Pinned, "0"),
    v("rand_seed2", Session, Pinned, "0"),
    v(
        "read_buffer_size",
        Both,
        Uint(8192, 2_147_479_552),
        "131072",
    ),
    v("read_only", Global, Field, "0"),
    v(
        "read_rnd_buffer_size",
        Both,
        Uint(1, 2_147_479_552),
        "262144",
    ),
    v("restrict_fk_on_non_standard_key", Both, Bool, "1"),
    v("resultset_metadata", Session, Pinned, "FULL"),
    v("secure_file_priv", Const, Field, ""),
    v("server_id", Global, Pinned, "1"),
    v(
        "server_uuid",
        Const,
        Text,
        "00000000-0000-0000-0000-000000000000",
    ),
    v("show_create_table_verbosity", Both, Bool, "0"),
    v("slow_query_log", Global, Field, "0"),
    v("slow_query_log_file", Global, Field, ""),
    v("socket", Const, Field, ""),
    v("sort_buffer_size", Both, Field, "262144"),
    v("sql_auto_is_null", Both, PinnedBool, "0"),
    v("sql_big_selects", Both, Bool, "1"),
    v("sql_buffer_result", Both, Bool, "0"),
    v("sql_generate_invisible_primary_key", Both, PinnedBool, "0"),
    v("sql_log_bin", Session, Field, "1"),
    v(
        "sql_mode",
        Both,
        Field,
        "STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION",
    ),
    v("sql_notes", Both, Field, "1"),
    v("sql_quote_show_create", Both, Field, "1"),
    v("sql_require_primary_key", Both, Bool, "0"),
    v("sql_safe_updates", Both, Bool, "0"),
    v(
        "sql_select_limit",
        Both,
        Uint(0, U64),
        "18446744073709551615",
    ),
    v("sql_warnings", Both, Bool, "0"),
    v("super_read_only", Global, Field, "0"),
    v("system_time_zone", Const, Text, "UTC"),
    v(
        "terminology_use_previous",
        Both,
        Enum(&["NONE", "BEFORE_8_0_26", "BEFORE_8_2_0"]),
        "NONE",
    ),
    v("time_zone", Both, Field, "+00:00"),
    v("timestamp", Session, Field, "0"),
    v("tls_version", Global, Pinned, "TLSv1.2,TLSv1.3"),
    v("tmp_table_size", Both, Field, "16777216"),
    v("tmpdir", Const, Text, ""),
    v("transaction_isolation", Both, Field, "REPEATABLE-READ"),
    v("transaction_read_only", Both, Bool, "0"),
    v("unique_checks", Both, Field, "1"),
    v(
        "updatable_views_with_limit",
        Both,
        Enum(&["NO", "YES"]),
        "YES",
    ),
    v("version", Const, Field, ""),
    v("version_comment", Const, Field, ""),
    v(
        "version_compile_machine",
        Const,
        Text,
        std::env::consts::ARCH,
    ),
    v("version_compile_os", Const, Text, VERSION_OS),
    v("wait_timeout", Both, Uint(1, 31_536_000), "28800"),
    v("windowing_use_high_precision", Both, PinnedBool, "1"),
];

impl Var {
    /// Whether `SET GLOBAL` keeps the value here rather than in the server's runtime settings.
    pub(crate) fn is_stored_global(&self) -> bool {
        matches!(self.scope, Scope::Both | Scope::Global)
            && !matches!(
                self.name,
                "cte_max_recursion_depth"
                    | "character_set_server"
                    | "collation_server"
                    | "default_storage_engine"
                    | "innodb_lock_wait_timeout"
                    | "local_infile"
                    | "lock_wait_timeout"
                    | "long_query_time"
                    | "max_allowed_packet"
                    | "max_connections"
                    | "max_execution_time"
                    | "max_prepared_stmt_count"
                    | "read_only"
                    | "slow_query_log"
                    | "slow_query_log_file"
                    | "super_read_only"
            )
    }
}

pub(crate) fn find(name: &str) -> Option<&'static Var> {
    let lower = name.to_ascii_lowercase();
    VARIABLES
        .binary_search_by(|var| var.name.cmp(&lower))
        .ok()
        .map(|i| &VARIABLES[i])
}

/// The values `SET GLOBAL` has changed, shared by every session of a server.
#[derive(Debug, Clone, Default)]
pub struct Globals(Arc<RwLock<BTreeMap<&'static str, String>>>);

impl PartialEq for Globals {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for Globals {}

impl Globals {
    pub(crate) fn get(&self, name: &str) -> Option<String> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    /// `None` returns the variable to its default.
    pub(crate) fn set(&self, name: &'static str, value: Option<String>) {
        let mut map = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match value {
            Some(value) => map.insert(name, value),
            None => map.remove(name),
        };
    }

    pub(crate) fn all(&self) -> Vec<(&'static str, String)> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }
}

impl SessionConfig {
    /// The session value of a variable without a field of its own.
    pub(crate) fn var(&self, name: &str) -> Cow<'_, str> {
        if let Some(value) = self.vars.get(name) {
            return Cow::Borrowed(value);
        }
        let var = find(name);
        // A session took the global values when it began; only global variables stay live.
        if var.is_some_and(|var| var.scope == Scope::Global)
            && let Some(value) = self.globals.get(name)
        {
            return Cow::Owned(value);
        }
        Cow::Borrowed(var.map_or("", |var| var.default))
    }

    pub(crate) fn var_u64(&self, name: &str) -> u64 {
        self.var(name).parse().unwrap_or(0)
    }

    pub(crate) fn var_bool(&self, name: &str) -> bool {
        self.var(name) == "1"
    }

    /// The statement time `NOW()` reads: `@@timestamp` or the clock, in `@@time_zone`.
    pub(crate) fn now_us(&self) -> i64 {
        let set = self
            .vars
            .get("timestamp")
            .and_then(|t| t.parse::<f64>().ok());
        let utc = match set {
            Some(secs) => (secs * 1e6).round() as i64,
            None => crate::types::current_utc_datetime_us_precise(),
        };
        utc + self.tz_offset_us()
    }

    /// Offset of `@@time_zone` from UTC in microseconds.
    pub(crate) fn tz_offset_us(&self) -> i64 {
        self.vars
            .get("time_zone")
            .and_then(|tz| parse_offset_us(tz))
            .unwrap_or(0)
    }

    /// What the statement about to run takes from the session. `writes` is true for a
    /// statement that changes data.
    pub(crate) fn stmt_env(&self, writes: bool) -> StmtEnv {
        let zero = self.sql_modes & MODE_ERROR_FOR_DIVISION_BY_ZERO != 0;
        let mut env = StmtEnv {
            tz_offset_us: self.tz_offset_us(),
            zero_div_warn: zero,
            zero_div_error: zero && writes && self.strict_mode,
            now_us: self.now_us(),
            time_truncate: self.sql_modes & MODE_TIME_TRUNCATE_FRACTIONAL != 0,
            ..StmtEnv::DEFAULT
        };
        if !self.vars.is_empty() {
            env.div_increment = self.var_u64("div_precision_increment") as u8;
            env.week_format = self.var_u64("default_week_format") as u8;
            env.auto_inc_step = self.var_u64("auto_increment_increment").max(1);
            env.auto_inc_offset = self.var_u64("auto_increment_offset").max(1);
            env.group_concat_max_len =
                usize::try_from(self.var_u64("group_concat_max_len")).unwrap_or(usize::MAX);
            let switch = self.var("optimizer_switch");
            env.invisible_indexes = switch.split(',').any(|f| f == "use_invisible_indexes=on");
        }
        env
    }
}

// ---------------------------------------------------------------------------------------------
// sql_mode
// ---------------------------------------------------------------------------------------------

/// The modes in the order MySQL lists them.
const MODES: &[&str] = &[
    "REAL_AS_FLOAT",
    "PIPES_AS_CONCAT",
    "ANSI_QUOTES",
    "IGNORE_SPACE",
    "ONLY_FULL_GROUP_BY",
    "NO_UNSIGNED_SUBTRACTION",
    "NO_DIR_IN_CREATE",
    "ANSI",
    "NO_AUTO_VALUE_ON_ZERO",
    "NO_BACKSLASH_ESCAPES",
    "STRICT_TRANS_TABLES",
    "STRICT_ALL_TABLES",
    "NO_ZERO_IN_DATE",
    "NO_ZERO_DATE",
    "ALLOW_INVALID_DATES",
    "ERROR_FOR_DIVISION_BY_ZERO",
    "TRADITIONAL",
    "HIGH_NOT_PRECEDENCE",
    "NO_ENGINE_SUBSTITUTION",
    "PAD_CHAR_TO_FULL_LENGTH",
    "TIME_TRUNCATE_FRACTIONAL",
];

const fn bit(i: u32) -> u32 {
    1 << i
}

pub(crate) const MODE_REAL_AS_FLOAT: u32 = bit(0);
const MODE_PIPES: u32 = bit(1);
const MODE_ANSI_QUOTES: u32 = bit(2);
pub(crate) const MODE_IGNORE_SPACE: u32 = bit(3);
pub(crate) const MODE_ONLY_FULL_GROUP_BY: u32 = bit(4);
const MODE_NO_UNSIGNED_SUBTRACTION: u32 = bit(5);
const MODE_ANSI: u32 = bit(7);
const MODE_NO_AUTO_VALUE_ON_ZERO: u32 = bit(8);
const MODE_NO_BACKSLASH: u32 = bit(9);
const MODE_STRICT_TRANS: u32 = bit(10);
pub(crate) const MODE_STRICT_ALL: u32 = bit(11);
const MODE_NO_ZERO_IN_DATE: u32 = bit(12);
const MODE_NO_ZERO_DATE: u32 = bit(13);
const MODE_ALLOW_INVALID_DATES: u32 = bit(14);
pub(crate) const MODE_ERROR_FOR_DIVISION_BY_ZERO: u32 = bit(15);
const MODE_TRADITIONAL: u32 = bit(16);
const MODE_HIGH_NOT_PRECEDENCE: u32 = bit(17);
const MODE_NO_ENGINE_SUBSTITUTION: u32 = bit(18);
const MODE_PAD_CHAR: u32 = bit(19);
const MODE_TIME_TRUNCATE_FRACTIONAL: u32 = bit(20);

pub(crate) const DEFAULT_SQL_MODES: u32 = MODE_STRICT_ALL | MODE_NO_ENGINE_SUBSTITUTION;

/// Modes whose behaviour RustSQL does not have.
const UNSUPPORTED_MODES: u32 = MODE_NO_UNSIGNED_SUBTRACTION
    | MODE_ALLOW_INVALID_DATES
    | MODE_PAD_CHAR
    | MODE_HIGH_NOT_PRECEDENCE;

/// The settings that `@@sql_mode` stands for.
#[derive(Clone, Copy)]
pub(crate) struct SqlModes {
    bits: u32,
    strict: bool,
    pipes_as_concat: bool,
    ansi_quotes: bool,
    no_auto_value_on_zero: bool,
    no_backslash_escapes: bool,
}

impl SessionConfig {
    pub(crate) fn saved_sql_modes(&self) -> SqlModes {
        SqlModes {
            bits: self.sql_modes,
            strict: self.strict_mode,
            pipes_as_concat: self.pipes_as_concat,
            ansi_quotes: self.ansi_quotes,
            no_auto_value_on_zero: self.no_auto_value_on_zero,
            no_backslash_escapes: self.no_backslash_escapes,
        }
    }

    pub(crate) fn restore_sql_modes(&mut self, modes: SqlModes) {
        self.sql_modes = modes.bits;
        self.strict_mode = modes.strict;
        self.pipes_as_concat = modes.pipes_as_concat;
        self.ansi_quotes = modes.ansi_quotes;
        self.no_auto_value_on_zero = modes.no_auto_value_on_zero;
        self.no_backslash_escapes = modes.no_backslash_escapes;
    }

    /// The modes a trigger was created with, by their names.
    pub(crate) fn set_stored_sql_modes(&mut self, names: &str) {
        let modes = names
            .split(',')
            .filter_map(|name| MODES.iter().position(|m| m.eq_ignore_ascii_case(name)))
            .fold(0, |modes, i| modes | 1 << i);
        self.set_sql_modes(modes);
    }

    /// Returns the effective `@@sql_mode` string for this session.
    pub fn effective_sql_mode(&self) -> String {
        // The fields that other code reads win over the bits.
        let mut modes = self.sql_modes;
        let mut put = |bit: u32, on: bool| {
            if on {
                modes |= bit;
            } else {
                modes &= !bit;
            }
        };
        put(MODE_PIPES, self.pipes_as_concat);
        put(MODE_ANSI_QUOTES, self.ansi_quotes);
        put(MODE_NO_AUTO_VALUE_ON_ZERO, self.no_auto_value_on_zero);
        put(MODE_NO_BACKSLASH, self.no_backslash_escapes);
        if !self.strict_mode {
            modes &= !(MODE_STRICT_ALL | MODE_STRICT_TRANS);
        } else if modes & (MODE_STRICT_ALL | MODE_STRICT_TRANS) == 0 {
            modes |= MODE_STRICT_ALL;
        }
        mode_names(modes)
    }

    pub(crate) fn has_mode(&self, mode: u32) -> bool {
        self.sql_modes & mode != 0
    }

    pub(crate) fn set_sql_modes(&mut self, modes: u32) {
        self.sql_modes = modes;
        self.strict_mode = modes & (MODE_STRICT_ALL | MODE_STRICT_TRANS) != 0;
        self.pipes_as_concat = modes & MODE_PIPES != 0;
        self.ansi_quotes = modes & MODE_ANSI_QUOTES != 0;
        self.no_auto_value_on_zero = modes & MODE_NO_AUTO_VALUE_ON_ZERO != 0;
        self.no_backslash_escapes = modes & MODE_NO_BACKSLASH != 0;
    }
}

fn mode_names(modes: u32) -> String {
    let names: Vec<&str> = MODES
        .iter()
        .enumerate()
        .filter(|(i, _)| modes & (1 << i) != 0)
        .map(|(_, name)| *name)
        .collect();
    names.join(",")
}

/// `SET sql_mode` for a session that a dump is imported into; `None` is the default.
pub(crate) fn apply_session_sql_mode(
    cfg: &mut SessionConfig,
    mode: Option<&str>,
    span: Span,
) -> Result<(), SqlError> {
    let modes = match mode {
        Some(text) => parse_sql_modes(text, span)?,
        None => DEFAULT_SQL_MODES,
    };
    cfg.set_sql_modes(modes);
    Ok(())
}

fn parse_sql_modes(text: &str, span: Span) -> Result<u32, SqlError> {
    let mut modes = 0u32;
    for raw in text.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        let Some(i) = MODES.iter().position(|m| m.eq_ignore_ascii_case(token)) else {
            return Err(SqlError::invalid_setting("sql_mode", token, "", Some(span)));
        };
        modes |= 1 << i;
    }
    if modes & MODE_ANSI != 0 {
        modes |= MODE_REAL_AS_FLOAT
            | MODE_PIPES
            | MODE_ANSI_QUOTES
            | MODE_IGNORE_SPACE
            | MODE_ONLY_FULL_GROUP_BY;
    }
    if modes & MODE_TRADITIONAL != 0 {
        modes |= MODE_STRICT_TRANS
            | MODE_STRICT_ALL
            | MODE_NO_ZERO_IN_DATE
            | MODE_NO_ZERO_DATE
            | MODE_ERROR_FOR_DIVISION_BY_ZERO
            | MODE_NO_ENGINE_SUBSTITUTION;
    }
    let refused = modes & UNSUPPORTED_MODES;
    if refused != 0 {
        let name = mode_names(refused);
        return Err(SqlError::invalid_setting(
            "sql_mode",
            &name,
            "RustSQL does not have this mode",
            Some(span),
        ));
    }
    Ok(modes)
}

/// MySQL warns when strictness and the date and division modes do not go together.
fn warn_sql_modes(modes: u32) {
    let checks = MODE_NO_ZERO_IN_DATE | MODE_NO_ZERO_DATE | MODE_ERROR_FOR_DIVISION_BY_ZERO;
    let strict = modes & (MODE_STRICT_ALL | MODE_STRICT_TRANS) != 0;
    if (strict && modes & checks != checks) || (!strict && modes & checks != 0) {
        stmt_env::warn(
            3135,
            "'NO_ZERO_DATE', 'NO_ZERO_IN_DATE' and 'ERROR_FOR_DIVISION_BY_ZERO' sql modes should be used with strict mode. They will be merged with strict mode in a future release.",
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Time zones and character sets
// ---------------------------------------------------------------------------------------------

/// `+hh:mm`, `-h:mm`, `SYSTEM` (the server runs in UTC) or `UTC`.
fn parse_offset_us(text: &str) -> Option<i64> {
    if text.eq_ignore_ascii_case("SYSTEM") || text.eq_ignore_ascii_case("UTC") {
        return Some(0);
    }
    let sign = match text.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let (h, m) = text[1..].split_once(':')?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 2 && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(h) || !digits(m) {
        return None;
    }
    let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
    let minutes = h * 60 + m;
    let limit = if sign < 0 { 13 * 60 + 59 } else { 14 * 60 };
    (m < 60 && minutes <= limit).then_some(sign * minutes * 60_000_000)
}

fn canonical_time_zone(text: &str) -> Option<String> {
    if text.eq_ignore_ascii_case("SYSTEM") {
        return Some("SYSTEM".to_owned());
    }
    let us = parse_offset_us(text)?;
    let minutes = us.abs() / 60_000_000;
    Some(format!(
        "{}{:02}:{:02}",
        if us < 0 { '-' } else { '+' },
        minutes / 60,
        minutes % 60
    ))
}

/// The character sets a connection can use, with the MySQL name of each.
pub(crate) fn charset_name(name: &str) -> Option<&'static str> {
    Some(match name.to_ascii_lowercase().as_str() {
        "utf8mb4" => "utf8mb4",
        "utf8mb3" | "utf8" => "utf8mb3",
        "latin1" => "latin1",
        "ascii" => "ascii",
        "binary" => "binary",
        _ => return None,
    })
}

/// Character sets that `mysqldump` names around a view after the client that made it, which are
/// accepted and leave the connection as it is.
fn is_dump_only_charset(name: &str) -> bool {
    [
        "latin2", "cp850", "cp852", "cp866", "cp1250", "cp1251", "cp1256", "cp1257",
    ]
    .iter()
    .any(|known| name.eq_ignore_ascii_case(known))
}

pub(crate) fn default_collation_of(charset: &str) -> &'static str {
    match charset {
        "utf8mb3" => "utf8mb3_general_ci",
        "latin1" => "latin1_swedish_ci",
        "ascii" => "ascii_general_ci",
        "binary" => "binary",
        _ => "utf8mb4_0900_ai_ci",
    }
}

/// A collation a connection can name, and its character set.
pub(crate) fn connection_collation(name: &str) -> Option<(&'static str, &'static str)> {
    if let Some(c) = Collation::from_name(name) {
        return Some((c.name(), c.charset_name()));
    }
    [
        ("utf8mb3_general_ci", "utf8mb3"),
        ("utf8_general_ci", "utf8mb3"),
        ("utf8mb3_bin", "utf8mb3"),
        ("utf8mb3_unicode_ci", "utf8mb3"),
        ("latin1_swedish_ci", "latin1"),
        ("latin1_general_ci", "latin1"),
        ("latin1_general_cs", "latin1"),
        ("latin1_bin", "latin1"),
        ("ascii_general_ci", "ascii"),
        ("ascii_bin", "ascii"),
    ]
    .into_iter()
    .find(|(known, _)| known.eq_ignore_ascii_case(name))
}

/// The character set and collation of a handshake collation id.
pub(crate) fn handshake_collation(id: u8) -> Option<(&'static str, &'static str)> {
    Some(match id {
        8 => ("latin1", "latin1_swedish_ci"),
        47 => ("latin1", "latin1_bin"),
        48 => ("latin1", "latin1_general_ci"),
        49 => ("latin1", "latin1_general_cs"),
        11 => ("ascii", "ascii_general_ci"),
        65 => ("ascii", "ascii_bin"),
        33 => ("utf8mb3", "utf8mb3_general_ci"),
        83 => ("utf8mb3", "utf8mb3_bin"),
        192 => ("utf8mb3", "utf8mb3_unicode_ci"),
        63 => ("binary", "binary"),
        _ => {
            let c = Collation::from_wire_id(u16::from(id))?;
            ("utf8mb4", c.name())
        }
    })
}

// ---------------------------------------------------------------------------------------------
// SET
// ---------------------------------------------------------------------------------------------

fn text_of(val: &ResolvedSetVal) -> Option<&str> {
    match val {
        ResolvedSetVal::Ident(s) | ResolvedSetVal::Val(Value::Text(s)) => Some(s),
        _ => None,
    }
}

fn wrong_value(name: &str, val: &ResolvedSetVal, span: Span) -> SqlError {
    SqlError::invalid_setting(name, &val.display_for_error(), "", Some(span))
}

fn integer_of(val: &ResolvedSetVal) -> Option<i128> {
    match val {
        ResolvedSetVal::Val(v) => match v {
            Value::TinyInt(n) => Some(i128::from(*n)),
            Value::SmallInt(n) => Some(i128::from(*n)),
            Value::Int(n) => Some(i128::from(*n)),
            Value::BigInt(n) => Some(i128::from(*n)),
            Value::UInt(n) => Some(i128::from(*n)),
            _ => None,
        },
        _ => None,
    }
}

/// The number that a variable is set to. One that is out of range is an error if `strict`, or else
/// the nearest that is not.
pub(super) fn integer_in_range(
    name: &str,
    val: &ResolvedSetVal,
    min: u64,
    max: u64,
    strict: bool,
    span: Span,
) -> Result<u64, SqlError> {
    let Some(n) = integer_of(val) else {
        return Err(SqlError::incorrect_value_type(name, Some(span)));
    };
    let nearest = n.clamp(i128::from(min), i128::from(max));
    if nearest != n {
        if strict {
            return Err(wrong_value(name, val, span));
        }
        stmt_env::warn(1292, format!("Truncated incorrect {name} value: '{n}'"));
    }
    Ok(nearest as u64)
}

/// The stored form of a new value of a variable without a field, `None` for `DEFAULT`.
fn stored_value(
    var: &Var,
    val: &ResolvedSetVal,
    strict: bool,
    span: Span,
) -> Result<Option<String>, SqlError> {
    let name = var.name;
    if matches!(val, ResolvedSetVal::Default) {
        warn_of_foreign_key_variable(name, true);
        return Ok(None);
    }
    let value = match var.kind {
        Kind::Bool | Kind::PinnedBool => {
            let on = parse_bool_setting(name, val, false, span)?;
            warn_of_foreign_key_variable(name, on);
            u8::from(on).to_string()
        }
        Kind::Uint(min, max) => integer_in_range(name, val, min, max, strict, span)?.to_string(),
        Kind::Enum(names) => {
            let chosen = match integer_of(val) {
                Some(i) => usize::try_from(i).ok().and_then(|i| names.get(i)),
                None => text_of(val).and_then(|t| names.iter().find(|n| n.eq_ignore_ascii_case(t))),
            };
            (*chosen.ok_or_else(|| wrong_value(name, val, span))?).to_owned()
        }
        Kind::Text | Kind::Pinned | Kind::Field => match val {
            ResolvedSetVal::Val(Value::Null) => String::new(),
            _ => match (text_of(val), integer_of(val)) {
                (Some(t), _) => t.to_owned(),
                (None, Some(n)) => n.to_string(),
                _ => return Err(wrong_value(name, val, span)),
            },
        },
    };
    if matches!(var.kind, Kind::Pinned | Kind::PinnedBool) {
        let same = value.eq_ignore_ascii_case(var.default)
            || (name == "default_storage_engine" && value.eq_ignore_ascii_case("InnoDB"));
        if !same {
            return Err(SqlError::invalid_setting(
                name,
                &val.display_for_error(),
                "RustSQL supports only the default",
                Some(span),
            ));
        }
        return Ok(None);
    }
    if name == "optimizer_switch" {
        return merge_optimizer_switch(&value)
            .map(Some)
            .ok_or_else(|| wrong_value(name, val, span));
    }
    Ok(Some(value))
}

fn warn_of_foreign_key_variable(name: &str, on: bool) {
    if name != "restrict_fk_on_non_standard_key" {
        return;
    }
    let deprecated =
        "'restrict_fk_on_non_standard_key' is deprecated and will be removed in a future release.";
    if on {
        stmt_env::warn(1681, deprecated);
    } else {
        stmt_env::warn(
            4166,
            format!(
                "{deprecated} Foreign key referring to non-unique or partial keys is unsafe and may break replication."
            ),
        );
    }
}

fn merge_optimizer_switch(change: &str) -> Option<String> {
    let mut flags: Vec<(&str, &str)> = OPTIMIZER_SWITCH
        .split(',')
        .filter_map(|f| f.split_once('='))
        .collect();
    let defaults = flags.clone();
    for item in change.split(',').filter(|i| !i.trim().is_empty()) {
        if item.trim().eq_ignore_ascii_case("default") {
            flags.clone_from(&defaults);
            continue;
        }
        let (name, value) = item.trim().split_once('=')?;
        let i = flags
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(name.trim()))?;
        flags[i].1 = match value.trim().to_ascii_lowercase().as_str() {
            "on" => "on",
            "off" => "off",
            "default" => defaults[i].1,
            _ => return None,
        };
    }
    let out: Vec<String> = flags.iter().map(|(n, v)| format!("{n}={v}")).collect();
    Some(out.join(","))
}

fn set_charset(
    cfg: &mut SessionConfig,
    name: &'static str,
    val: &ResolvedSetVal,
    span: Span,
) -> Result<(), SqlError> {
    let results = name == "character_set_results";
    let charset = match val {
        ResolvedSetVal::Default => "utf8mb4",
        // `NULL` results: send values as they are stored.
        ResolvedSetVal::Val(Value::Null) if results => "NULL",
        _ => {
            let Some(text) = text_of(val) else {
                return Err(wrong_value(name, val, span));
            };
            match charset_name(text) {
                Some(charset) => charset,
                None if is_dump_only_charset(text) => return Ok(()),
                None => return Err(unknown_charset(text, span)),
            }
        }
    };
    match name {
        "character_set_results" => {
            cfg.character_set_results = match charset {
                "NULL" => "utf8mb4".to_owned(),
                other => other.to_owned(),
            };
        }
        "character_set_client" => {
            cfg.vars.insert(name, charset.to_owned());
        }
        _ => {
            cfg.vars.insert(name, charset.to_owned());
            cfg.collation_connection = default_collation_of(charset).to_owned();
        }
    }
    Ok(())
}

pub(crate) fn unknown_charset(name: &str, span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::InvalidSetting,
        1115,
        "42000",
        format!("Unknown character set: '{name}'"),
        Some(span),
    )
}

/// `SET NAMES charset [COLLATE collation]` and `SET CHARACTER SET charset`.
pub(crate) fn set_names(
    cfg: &mut SessionConfig,
    charset: &str,
    collation: Option<&str>,
    span: Span,
) -> Result<(), SqlError> {
    let charset = if charset.eq_ignore_ascii_case("DEFAULT") {
        "utf8mb4"
    } else {
        charset_name(charset).ok_or_else(|| unknown_charset(charset, span))?
    };
    let collation = match collation {
        None => default_collation_of(charset),
        Some(name) => {
            let Some((collation, of)) = connection_collation(name) else {
                return Err(SqlError::new(
                    ErrorCategory::InvalidSetting,
                    1273,
                    "HY000",
                    format!("Unknown collation: '{name}'"),
                    Some(span),
                ));
            };
            if of != charset {
                return Err(SqlError::new(
                    ErrorCategory::InvalidSetting,
                    1253,
                    "42000",
                    format!("COLLATION '{collation}' is not valid for CHARACTER SET '{charset}'"),
                    Some(span),
                ));
            }
            collation
        }
    };
    cfg.vars.insert("character_set_client", charset.to_owned());
    cfg.vars
        .insert("character_set_connection", charset.to_owned());
    cfg.character_set_results = charset.to_owned();
    cfg.collation_connection = collation.to_owned();
    Ok(())
}

/// Assigns a session variable. `None` leaves the name to the caller, which owns its field.
pub(super) fn assign(
    cfg: &mut SessionConfig,
    name: &str,
    val: &ResolvedSetVal,
    span: Span,
) -> Option<Result<(), SqlError>> {
    let var = find(name)?;
    Some(match var.name {
        "sql_mode" => (|| {
            let modes = match val {
                ResolvedSetVal::Default => DEFAULT_SQL_MODES,
                ResolvedSetVal::Val(Value::BigInt(0) | Value::Int(0)) => 0,
                _ => match text_of(val) {
                    Some(text) => parse_sql_modes(text, span)?,
                    None => return Err(wrong_value("sql_mode", val, span)),
                },
            };
            if !matches!(val, ResolvedSetVal::Default) {
                warn_sql_modes(modes);
            }
            cfg.set_sql_modes(modes);
            Ok(())
        })(),
        "time_zone" => match val {
            ResolvedSetVal::Default => {
                cfg.vars.remove("time_zone");
                Ok(())
            }
            _ => match text_of(val).and_then(|t| {
                // `UTC` keeps the text the client knows the default by.
                canonical_time_zone(t)
            }) {
                Some(tz) => {
                    cfg.vars.insert("time_zone", tz);
                    Ok(())
                }
                None => Err(SqlError::new(
                    ErrorCategory::InvalidSetting,
                    1298,
                    "HY000",
                    format!(
                        "Unknown or incorrect time zone: '{}'",
                        val.display_for_error()
                    ),
                    Some(span),
                )),
            },
        },
        "character_set_client" | "character_set_connection" | "character_set_results" => {
            set_charset(cfg, var.name, val, span)
        }
        // `mysqldump` restores these around views, after the character set they belong to.
        "collation_connection"
            if text_of(val)
                .and_then(|t| t.split_once('_'))
                .is_some_and(|(charset, _)| is_dump_only_charset(charset)) =>
        {
            Ok(())
        }
        "collation_connection" => match val {
            ResolvedSetVal::Default => {
                cfg.collation_connection = var.default.to_owned();
                Ok(())
            }
            _ => match text_of(val).and_then(connection_collation) {
                Some((collation, charset)) => {
                    cfg.collation_connection = collation.to_owned();
                    cfg.vars
                        .insert("character_set_connection", charset.to_owned());
                    Ok(())
                }
                None => Err(SqlError::new(
                    ErrorCategory::InvalidSetting,
                    1273,
                    "HY000",
                    format!("Unknown collation: '{}'", val.display_for_error()),
                    Some(span),
                )),
            },
        },
        "timestamp" => match val {
            ResolvedSetVal::Default => {
                cfg.vars.remove("timestamp");
                Ok(())
            }
            ResolvedSetVal::Val(v) => {
                let secs: f64 = v.to_string().parse().unwrap_or(-1.0);
                if !(0.0..=2_147_483_647.0).contains(&secs) {
                    return Some(Err(wrong_value("timestamp", val, span)));
                }
                if secs == 0.0 {
                    cfg.vars.remove("timestamp");
                } else {
                    cfg.vars.insert("timestamp", v.to_string());
                }
                Ok(())
            }
            ResolvedSetVal::Ident(_) => Err(wrong_value("timestamp", val, span)),
        },
        _ if matches!(var.kind, Kind::Field) => return None,
        _ => match var.scope {
            Scope::Const => Err(SqlError::variable_is_readonly(var.name, Some(span))),
            Scope::Global => Err(SqlError::variable_is_global(var.name, Some(span))),
            _ if var.name == "net_buffer_length" => Err(SqlError::new(
                ErrorCategory::InvalidSetting,
                1621,
                "HY000",
                "SESSION variable 'net_buffer_length' is read-only. Use SET GLOBAL to assign the value",
                Some(span),
            )),
            _ => stored_value(var, val, cfg.has_mode(MODE_STRICT_ALL), span).map(|value| {
                match value {
                    Some(value) => cfg.vars.insert(var.name, value),
                    None => cfg.vars.remove(var.name),
                };
            }),
        },
    })
}

/// Gives a session the global values that `SET GLOBAL` changed.
pub(crate) fn apply_globals(cfg: &mut SessionConfig, autocommit: &mut bool) {
    for (name, value) in cfg.globals.all() {
        let Some(var) = find(name) else { continue };
        if var.scope == Scope::Both && !matches!(var.kind, Kind::Field) {
            cfg.vars.insert(name, value);
        } else if matches!(var.kind, Kind::Field) {
            let val = ResolvedSetVal::Val(match value.parse::<i64>() {
                Ok(n) => Value::BigInt(n),
                Err(_) => Value::Text(value),
            });
            let _ =
                super::apply_sysvar_assignment(cfg, autocommit, name, &val, Span::new(0, 0, 1, 1));
            stmt_env::take_warnings();
        }
    }
}

/// The value to keep for `SET GLOBAL name = val` of a variable that sessions also have, or a
/// global one without a field. `None` in the result is `DEFAULT`.
pub(super) fn global_value(
    var: &'static Var,
    val: &ResolvedSetVal,
    base: &SessionConfig,
    span: Span,
) -> Result<Option<String>, SqlError> {
    if var.scope == Scope::Session {
        return Err(SqlError::variable_is_session_only(var.name, Some(span)));
    }
    if matches!(val, ResolvedSetVal::Default) {
        return Ok(None);
    }
    if !matches!(var.kind, Kind::Field) && !matches!(var.name, "sql_mode" | "time_zone") {
        return stored_value(var, val, base.has_mode(MODE_STRICT_ALL), span);
    }
    // Validate by assigning to a scratch session and read back what it holds.
    let mut scratch = SessionConfig {
        vars: BTreeMap::new(),
        globals: Globals::default(),
        ..base.clone()
    };
    let mut autocommit = true;
    super::apply_sysvar_assignment(&mut scratch, &mut autocommit, var.name, val, span)?;
    let ctx = crate::exec::EvalCtx::bare(&scratch, autocommit);
    let (_, value) = crate::exec::resolve_sysvar(var.name, None, ctx, span)?;
    Ok(Some(value.to_sql_value(span)?.to_string()))
}

/// The type and value of a variable as `SELECT @@name` gives it, from its text form.
pub(crate) fn typed(var: &Var, text: String) -> (ColumnType, Value) {
    let numeric = matches!(var.kind, Kind::Bool | Kind::PinnedBool | Kind::Uint(..))
        || matches!(
            var.name,
            "max_join_size" | "max_sort_length" | "max_error_count" | "net_buffer_length"
        )
        || matches!(
            var.name,
            "insert_id" | "rand_seed1" | "rand_seed2" | "server_id"
        )
        || (matches!(var.kind, Kind::Field) && text.parse::<u64>().is_ok());
    if numeric {
        if let Ok(n) = text.parse::<i64>() {
            return (ColumnType::BigInt, Value::BigInt(n));
        }
        if let Ok(n) = text.parse::<u64>() {
            return (ColumnType::BigIntUnsigned, Value::UInt(n));
        }
    }
    let len = text.chars().count().max(64) as u32;
    (ColumnType::Varchar(len), Value::Text(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_sorted_for_lookup() {
        assert!(VARIABLES.windows(2).all(|w| w[0].name < w[1].name));
    }
}
