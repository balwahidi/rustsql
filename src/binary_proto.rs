//! Stage 7: MySQL 8.4 Binary Protocol Prepared Statements (`COM_STMT_PREPARE`,
//! `COM_STMT_EXECUTE`, `COM_STMT_CLOSE`, `COM_STMT_RESET`), per-connection `PreparedStmtStore`,
//! binary NULL bitmap & row codecs, and `rustls 0.23.45` (`ring` backend) TLS server config loader.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Cursor, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig as RustlsServerConfig, ServerConnection};
use rustls_pemfile::Item;
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};

use crate::auth::{ClientCertInfo, parse_x509_cert_dn_info};

use crate::error::{ErrorCategory, SqlError};
use crate::exec::{ParamKind, ParamType, ParamTypes};
use crate::memory::{Charge, SessionMemory};
use crate::protocol::{
    CHARSET_BINARY, FIELD_FLAG_BINARY, FIELD_FLAG_UNSIGNED, encode_column_definition_with_charset,
    encode_eof_packet, encode_resultset_ok_terminator, read_lenenc_int, write_lenenc_int,
    write_lenenc_str, write_packet,
};
use crate::runtime_config::RuntimeConfig;
use crate::types::{
    ColumnMeta, ColumnType, DecimalVal, MICROS_PER_DAY, MICROS_PER_SEC, Value, bit_to_be_bytes,
    datetime_to_ymdhms_us, days_to_ymd, format_time_fsp, parse_date_str, parse_datetime_str,
    parse_time_str, time_to_parts, ymd_to_days, ymdhms_us_to_datetime,
};
pub use crate::types::{
    MYSQL_TYPE_DATE, MYSQL_TYPE_DATETIME, MYSQL_TYPE_JSON, MYSQL_TYPE_TIME, MYSQL_TYPE_TIMESTAMP,
    MYSQL_TYPE_VAR_STRING,
};

// MySQL binary prepared statement & connection-reset command bytes.
pub const COM_STMT_PREPARE: u8 = 0x16;
pub const COM_STMT_EXECUTE: u8 = 0x17;
pub const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
pub const COM_STMT_CLOSE: u8 = 0x19;
pub const COM_STMT_RESET: u8 = 0x1A;
pub const COM_RESET_CONNECTION: u8 = 0x1F;

// MySQL wire field type codes for binary parameter decoding.
pub const MYSQL_TYPE_DECIMAL: u8 = 0x00;
pub const MYSQL_TYPE_TINY: u8 = 0x01;
pub const MYSQL_TYPE_SHORT: u8 = 0x02;
pub const MYSQL_TYPE_LONG: u8 = 0x03;
pub const MYSQL_TYPE_FLOAT: u8 = 0x04;
pub const MYSQL_TYPE_DOUBLE: u8 = 0x05;
pub const MYSQL_TYPE_NULL: u8 = 0x06;
pub const MYSQL_TYPE_LONGLONG: u8 = 0x08;
pub const MYSQL_TYPE_INT24: u8 = 0x09;
pub const MYSQL_TYPE_YEAR: u8 = 0x0D;
pub const MYSQL_TYPE_VARCHAR: u8 = 0x0F;
pub const MYSQL_TYPE_BIT: u8 = 0x10;
pub const MYSQL_TYPE_NEWDECIMAL: u8 = 0xF6;
pub const MYSQL_TYPE_ENUM: u8 = 0xF7;
pub const MYSQL_TYPE_SET: u8 = 0xF8;
pub const MYSQL_TYPE_TINY_BLOB: u8 = 0xF9;
pub const MYSQL_TYPE_MEDIUM_BLOB: u8 = 0xFA;
pub const MYSQL_TYPE_LONG_BLOB: u8 = 0xFB;
pub const MYSQL_TYPE_BLOB: u8 = 0xFC;
pub const MYSQL_TYPE_STRING: u8 = 0xFE;

/// Default `max_prepared_stmt_count`: the live prepared statements of a whole server.
pub const DEFAULT_MAX_PREPARED_STMTS: usize = 16_382;
/// Largest `max_prepared_stmt_count` that MySQL accepts.
pub const MAX_PREPARED_STMT_COUNT: usize = 4_194_304;
/// Most statement text that the prepared statements of one server keep. The count alone would
/// allow 16,382 statements of `max_allowed_packet` bytes each.
const MAX_PREPARED_SQL_BYTES: usize = 1024 * 1024 * 1024;

/// What the prepared statements of all connections of a server use.
#[derive(Debug, Default)]
pub struct PreparedStmtGauge {
    count: AtomicUsize,
    sql_bytes: AtomicUsize,
}

impl PreparedStmtGauge {
    /// Live prepared statements (`Prepared_stmt_count`).
    pub fn count(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }

    pub(crate) fn reserve(
        self: &Arc<Self>,
        sql_bytes: usize,
        max_count: usize,
    ) -> Result<PreparedStmtSlot, SqlError> {
        let below = |limit: usize, more: usize| {
            move |used: usize| used.checked_add(more).filter(|&total| total <= limit)
        };
        self.count
            .try_update(Ordering::AcqRel, Ordering::Acquire, below(max_count, 1))
            .map_err(|_| SqlError::max_prepared_stmts_exceeded(max_count))?;
        // Dropping the slot gives both back, so it is made before the second reservation.
        let mut slot = PreparedStmtSlot {
            gauge: Arc::clone(self),
            sql_bytes: 0,
        };
        self.sql_bytes
            .try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                below(MAX_PREPARED_SQL_BYTES, sql_bytes),
            )
            .map_err(|_| SqlError::prepared_statements_out_of_memory(MAX_PREPARED_SQL_BYTES))?;
        slot.sql_bytes = sql_bytes;
        Ok(slot)
    }
}

/// One statement's share of the [`PreparedStmtGauge`].
#[derive(Debug)]
pub(crate) struct PreparedStmtSlot {
    gauge: Arc<PreparedStmtGauge>,
    sql_bytes: usize,
}

impl Drop for PreparedStmtSlot {
    fn drop(&mut self) {
        self.gauge.count.fetch_sub(1, Ordering::AcqRel);
        self.gauge
            .sql_bytes
            .fetch_sub(self.sql_bytes, Ordering::AcqRel);
    }
}

/// One prepared statement registered on a single connection.
#[derive(Debug, Clone)]
pub struct PreparedStatement {
    pub stmt_id: u32,
    pub sql: String,
    /// Active database at `COM_STMT_PREPARE` time, used to resolve unqualified table references
    /// during `COM_STMT_EXECUTE` even after the session switches databases via `USE`/`COM_INIT_DB`.
    pub prepare_db: Option<String>,
    pub num_params: usize,
    pub num_cols: usize,
    /// Cached `(field_type, unsigned_flag)` pairs from the most recent `new_params_bind_flag == 1`.
    pub cached_param_types: Option<Vec<(u8, u8)>>,
    /// The types that the places of the parameters give them.
    param_types: ParamTypes,
    long_data: LongData,
    _slot: Option<Arc<PreparedStmtSlot>>,
}

/// Parameter values sent ahead of an execution with `COM_STMT_SEND_LONG_DATA`.
#[derive(Debug, Clone, Default)]
struct LongData {
    params: BTreeMap<u16, Vec<u8>>,
    /// Reported by every execution until the statement is reset.
    error: Option<SqlError>,
}

impl LongData {
    fn len(&self) -> usize {
        self.params.values().map(Vec::len).sum()
    }
}

/// Most long data one connection may have waiting, over all its statements.
const MAX_PENDING_LONG_DATA_BYTES: usize = 1024 * 1024 * 1024;

/// Per-connection prepared statement registry with bounded capacity.
#[derive(Debug)]
pub struct PreparedStmtStore {
    max_stmts: usize,
    next_id: u32,
    stmts: HashMap<u32, PreparedStatement>,
    pending_long_data: usize,
    /// Counts twice `pending_long_data` for the server, which holds it until it is executed.
    long_data_memory: Option<Charge>,
    /// The server's count of statements and where its limit is set.
    server: Option<(Arc<PreparedStmtGauge>, RuntimeConfig)>,
}

impl Default for PreparedStmtStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_PREPARED_STMTS)
    }
}

impl PreparedStmtStore {
    pub fn new(max_stmts: usize) -> Self {
        Self {
            max_stmts,
            next_id: 1,
            stmts: HashMap::new(),
            pending_long_data: 0,
            long_data_memory: None,
            server: None,
        }
    }

    /// Counts long data that waits for its execution for the server of `memory`.
    pub(crate) fn with_long_data_memory(mut self, memory: &SessionMemory) -> Self {
        self.long_data_memory = Some(memory.of_server().charge(u64::MAX));
        self
    }

    /// Long data of `bytes` does not wait any more.
    fn release_long_data(&mut self, bytes: usize) {
        self.take_long_data(bytes);
    }

    /// Long data of `bytes` does not wait any more, but whoever takes it may still hold it: it
    /// counts until the charge that comes back is dropped.
    fn take_long_data(&mut self, bytes: usize) -> Option<Charge> {
        self.pending_long_data -= bytes;
        let memory = self.long_data_memory.as_mut()?;
        Some(memory.split_off(2 * bytes))
    }

    /// The server had no memory for a part of a long value, so the execution fails.
    pub(crate) fn refuse_long_data(&mut self, body: &[u8], error: SqlError) {
        let Some((id, _)) = body.split_first_chunk::<4>() else {
            return;
        };
        let Some(stmt) = self.stmts.get_mut(&u32::from_le_bytes(*id)) else {
            return;
        };
        let held = std::mem::take(&mut stmt.long_data).len();
        stmt.long_data.error = Some(error);
        self.release_long_data(held);
    }

    /// Counts the statements against the `max_prepared_stmt_count` of `config` as well.
    pub(crate) fn counted_in(
        mut self,
        gauge: Arc<PreparedStmtGauge>,
        config: RuntimeConfig,
    ) -> Self {
        self.server = Some((gauge, config));
        self
    }

    pub fn len(&self) -> usize {
        self.stmts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.stmts.is_empty()
    }

    pub fn insert(
        &mut self,
        sql: String,
        num_params: usize,
        num_cols: usize,
    ) -> Result<u32, SqlError> {
        self.insert_with_db(sql, None, num_params, num_cols)
    }

    pub fn insert_with_db(
        &mut self,
        sql: String,
        prepare_db: Option<String>,
        num_params: usize,
        num_cols: usize,
    ) -> Result<u32, SqlError> {
        if self.stmts.len() >= self.max_stmts {
            return Err(SqlError::max_prepared_stmts_exceeded(self.max_stmts));
        }
        let slot = match &self.server {
            Some((gauge, config)) => Some(Arc::new(
                gauge.reserve(sql.len(), config.max_prepared_stmt_count())?,
            )),
            None => None,
        };
        let stmt_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.stmts.insert(
            stmt_id,
            PreparedStatement {
                stmt_id,
                sql,
                prepare_db,
                num_params,
                num_cols,
                cached_param_types: None,
                param_types: ParamTypes::default(),
                long_data: LongData::default(),
                _slot: slot,
            },
        );
        Ok(stmt_id)
    }

    pub(crate) fn set_param_types(&mut self, stmt_id: u32, types: ParamTypes) {
        if let Some(stmt) = self.stmts.get_mut(&stmt_id) {
            stmt.param_types = types;
        }
    }

    pub fn get(&self, stmt_id: u32) -> Option<&PreparedStatement> {
        self.stmts.get(&stmt_id)
    }

    pub fn get_mut(&mut self, stmt_id: u32) -> Option<&mut PreparedStatement> {
        self.stmts.get_mut(&stmt_id)
    }

    pub fn remove(&mut self, stmt_id: u32) -> bool {
        let Some(stmt) = self.stmts.remove(&stmt_id) else {
            return false;
        };
        self.release_long_data(stmt.long_data.len());
        true
    }

    pub fn reset_stmt(&mut self, stmt_id: u32) -> Result<(), SqlError> {
        let stmt = self
            .stmts
            .get_mut(&stmt_id)
            .ok_or_else(|| SqlError::unknown_stmt_handler(stmt_id))?;
        stmt.cached_param_types = None;
        let held = std::mem::take(&mut stmt.long_data).len();
        self.release_long_data(held);
        Ok(())
    }

    pub fn clear(&mut self) {
        self.stmts.clear();
        self.release_long_data(self.pending_long_data);
    }

    /// Handles a `COM_STMT_SEND_LONG_DATA` body. There is no reply: an unknown statement is
    /// ignored and any other problem is reported by the next execution.
    pub fn send_long_data(&mut self, body: &[u8], max_allowed_packet: usize) {
        let Some((id, rest)) = body.split_first_chunk::<4>() else {
            return;
        };
        let Some((param, data)) = rest.split_first_chunk::<2>() else {
            return;
        };
        let Some(stmt) = self.stmts.get_mut(&u32::from_le_bytes(*id)) else {
            return;
        };
        if stmt.long_data.error.is_some() {
            return;
        }
        let param = u16::from_le_bytes(*param);
        let error = if usize::from(param) >= stmt.num_params {
            SqlError::new(
                ErrorCategory::Protocol,
                1210,
                "HY000",
                "Incorrect arguments to mysql_stmt_precheck",
                None,
            )
        } else {
            let buffer = stmt.long_data.params.entry(param).or_default();
            if buffer.len() + data.len() <= max_allowed_packet
                && self.pending_long_data + data.len() <= MAX_PENDING_LONG_DATA_BYTES
            {
                let memory = self.long_data_memory.as_mut();
                match memory.map_or(Ok(()), |memory| memory.add(2 * data.len())) {
                    Ok(()) => {
                        buffer.extend_from_slice(data);
                        self.pending_long_data += data.len();
                        return;
                    }
                    Err(error) => error,
                }
            } else {
                SqlError::new(
                    ErrorCategory::LimitExceeded,
                    1105,
                    "HY000",
                    "Parameter of prepared statement which is set through mysql_send_long_data() is \
                 longer than 'max_allowed_packet' bytes",
                    None,
                )
            }
        };
        let held = std::mem::take(&mut stmt.long_data).len();
        stmt.long_data.error = Some(error);
        self.release_long_data(held);
    }
}

/// Encodes the 12-byte `COM_STMT_PREPARE_OK` packet payload.
pub fn encode_stmt_prepare_ok(
    stmt_id: u32,
    num_cols: u16,
    num_params: u16,
    warnings: u16,
) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = 0x00;
    out[1..5].copy_from_slice(&stmt_id.to_le_bytes());
    out[5..7].copy_from_slice(&num_cols.to_le_bytes());
    out[7..9].copy_from_slice(&num_params.to_le_bytes());
    out[9] = 0x00; // reserved filler
    out[10..12].copy_from_slice(&warnings.to_le_bytes());
    out
}

/// Encodes the `ColumnDefinition41` packet of one `?` parameter, as MySQL describes it. Some
/// clients send a number as an integer only if the parameter has an integer type.
pub fn encode_param_definition(kind: ParamKind, text_charset: u16) -> Vec<u8> {
    /// `LONGTEXT` and `LONGBLOB`.
    const MYSQL_TYPE_LONG_BLOB: u8 = 0xFB;
    const BINARY: u16 = FIELD_FLAG_BINARY;
    const UNSIGNED: u16 = FIELD_FLAG_UNSIGNED;
    let (field_type, length, charset, flags, decimals) = match kind {
        ParamKind::Integer { unsigned } => {
            let flags = if unsigned { BINARY | UNSIGNED } else { BINARY };
            (MYSQL_TYPE_LONGLONG, 21, CHARSET_BINARY, flags, 0)
        }
        ParamKind::Decimal => (MYSQL_TYPE_NEWDECIMAL, 67, CHARSET_BINARY, BINARY, 30),
        ParamKind::Double => (MYSQL_TYPE_DOUBLE, 23, CHARSET_BINARY, BINARY, 31),
        ParamKind::Year => (MYSQL_TYPE_YEAR, 4, CHARSET_BINARY, BINARY | UNSIGNED, 0),
        ParamKind::Bit => (MYSQL_TYPE_BIT, 64, CHARSET_BINARY, UNSIGNED, 0),
        ParamKind::Binary => (MYSQL_TYPE_VAR_STRING, 65_535, CHARSET_BINARY, BINARY, 31),
        ParamKind::LongBinary => (MYSQL_TYPE_LONG_BLOB, u32::MAX, CHARSET_BINARY, BINARY, 31),
        ParamKind::Text => (MYSQL_TYPE_VAR_STRING, 65_532, text_charset, 0, 31),
        ParamKind::LongText => (MYSQL_TYPE_LONG_BLOB, u32::MAX, text_charset, 0, 31),
        ParamKind::Json => (MYSQL_TYPE_JSON, u32::MAX - 3, text_charset, BINARY, 31),
        ParamKind::DateTime => (MYSQL_TYPE_DATETIME, 104, text_charset, 0, 6),
        ParamKind::Date => (MYSQL_TYPE_DATE, 40, text_charset, 0, 0),
        ParamKind::Time => (MYSQL_TYPE_TIME, 68, text_charset, 0, 6),
    };
    let mut buf = Vec::with_capacity(32);
    write_lenenc_str(&mut buf, b"def"); // catalog
    write_lenenc_str(&mut buf, b""); // schema
    write_lenenc_str(&mut buf, b""); // table
    write_lenenc_str(&mut buf, b""); // org_table
    write_lenenc_str(&mut buf, b"?"); // name
    write_lenenc_str(&mut buf, b""); // org_name
    buf.push(0x0C); // fixed fields length
    buf.extend_from_slice(&charset.to_le_bytes());
    buf.extend_from_slice(&u32::to_le_bytes(length)); // column_length
    buf.push(field_type);
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.push(decimals);
    buf.extend_from_slice(&[0, 0]); // filler
    buf
}

/// Writes the complete `COM_STMT_PREPARE` response sequence:
/// `COM_STMT_PREPARE_OK`, `num_params` param defs (+ optional `EOF`), and `num_cols` column defs
/// (+ optional `EOF`).
#[allow(clippy::too_many_arguments)]
pub fn write_stmt_prepare_response<W: Write>(
    writer: &mut W,
    mut seq: u8,
    stmt_id: u32,
    num_params: usize,
    param_types: &[Option<ParamType>],
    collation_id: u16,
    columns: &[ColumnMeta],
    schema: &str,
    deprecate_eof: bool,
    status_flags: u16,
    binary_results: bool,
) -> io::Result<u8> {
    let num_cols_u16 = u16::try_from(columns.len()).unwrap_or(u16::MAX);
    let num_params_u16 = u16::try_from(num_params).unwrap_or(u16::MAX);
    let ok = encode_stmt_prepare_ok(stmt_id, num_cols_u16, num_params_u16, 0);
    seq = write_packet(writer, seq, &ok)?;

    if num_params > 0 {
        for index in 0..num_params {
            let kind = param_types.get(index).copied().flatten();
            let kind = kind.map_or(ParamKind::Text, |param_type| param_type.kind);
            let text_charset = if binary_results {
                CHARSET_BINARY
            } else {
                collation_id
            };
            let param_def = encode_param_definition(kind, text_charset);
            seq = write_packet(writer, seq, &param_def)?;
        }
        if !deprecate_eof {
            let eof = encode_eof_packet(0, status_flags);
            seq = write_packet(writer, seq, &eof)?;
        }
    }

    if !columns.is_empty() {
        for col in columns {
            let col_def = encode_column_definition_with_charset(col, schema, binary_results);
            seq = write_packet(writer, seq, &col_def)?;
        }
        if !deprecate_eof {
            let eof = encode_eof_packet(0, status_flags);
            seq = write_packet(writer, seq, &eof)?;
        }
    }

    Ok(seq)
}

/// Decoded `COM_STMT_EXECUTE` payload combining SQL text, prepare-time default DB, parameter
/// values, and per-parameter non-UTF-8 string-wire metadata.
#[derive(Debug, Clone)]
pub struct DecodedStmtExecute {
    pub stmt_id: u32,
    pub sql: String,
    pub prepare_db: Option<String>,
    pub params: Vec<Value>,
    pub string_wire_raw: Vec<bool>,
    pub param_types: ParamTypes,
    /// Never read: it counts the long data among the parameters for as long as they are held.
    pub(crate) _long_data_charge: Option<Arc<Charge>>,
}

/// Parses a `COM_STMT_EXECUTE` payload, updates cached parameter types when
/// `new_params_bind_flag == 1`, and decodes binary parameter values into typed `Value`s.
pub fn decode_stmt_execute(
    body: &[u8],
    store: &mut PreparedStmtStore,
) -> Result<(String, Vec<Value>), SqlError> {
    let decoded = decode_stmt_execute_full(body, store)?;
    Ok((decoded.sql, decoded.params))
}

/// Like `decode_stmt_execute`, also returning the database that was active at `COM_STMT_PREPARE`.
pub fn decode_stmt_execute_with_db(
    body: &[u8],
    store: &mut PreparedStmtStore,
) -> Result<(String, Option<String>, Vec<Value>), SqlError> {
    let decoded = decode_stmt_execute_full(body, store)?;
    Ok((decoded.sql, decoded.prepare_db, decoded.params))
}

/// Parses a `COM_STMT_EXECUTE` payload and additionally reports, for each parameter, whether a
/// non-UTF-8 `Value::Bytes` originated from a MySQL string wire type (`MYSQL_TYPE_VAR_STRING` /
/// `MYSQL_TYPE_STRING` / `MYSQL_TYPE_VARCHAR` / `ENUM` / `SET`) rather than an explicit binary/BLOB
/// wire type (`Finding #7`).
pub fn decode_stmt_execute_with_meta(
    body: &[u8],
    store: &mut PreparedStmtStore,
) -> Result<(String, Vec<Value>, Vec<bool>), SqlError> {
    let decoded = decode_stmt_execute_full(body, store)?;
    Ok((decoded.sql, decoded.params, decoded.string_wire_raw))
}

/// Full `COM_STMT_EXECUTE` decoder returning SQL, prepare-time DB, typed params, and string-wire
/// raw-byte metadata.
pub fn decode_stmt_execute_full(
    body: &[u8],
    store: &mut PreparedStmtStore,
) -> Result<DecodedStmtExecute, SqlError> {
    if body.len() < 9 {
        return Err(SqlError::invalid_stmt_args(
            "Truncated COM_STMT_EXECUTE packet (expected at least 9 bytes)",
        ));
    }

    let stmt_id = u32::from_le_bytes(body[0..4].try_into().expect("4 bytes"));
    let _flags = body[4];
    let _iteration_count = u32::from_le_bytes(body[5..9].try_into().expect("4 bytes"));

    let stmt = store
        .get_mut(stmt_id)
        .ok_or_else(|| SqlError::unknown_stmt_handler(stmt_id))?;

    if let Some(err) = &stmt.long_data.error {
        return Err(err.clone());
    }
    let mut long_data = std::mem::take(&mut stmt.long_data.params);
    let long_data_charge = store
        .take_long_data(long_data.values().map(Vec::len).sum())
        .filter(|charge| charge.bytes() > 0)
        .map(Arc::new);
    let stmt = store
        .get_mut(stmt_id)
        .ok_or_else(|| SqlError::unknown_stmt_handler(stmt_id))?;

    let sql = stmt.sql.clone();
    let prepare_db = stmt.prepare_db.clone();
    let num_params = stmt.num_params;
    let types_of_places = stmt.param_types.clone();
    if num_params == 0 {
        return Ok(DecodedStmtExecute {
            stmt_id,
            sql,
            prepare_db,
            params: Vec::new(),
            string_wire_raw: Vec::new(),
            param_types: types_of_places,
            _long_data_charge: long_data_charge,
        });
    }

    let mut pos = 9usize;
    let null_bitmap_len = num_params.div_ceil(8);
    let after_bitmap = pos
        .checked_add(null_bitmap_len)
        .and_then(|p| p.checked_add(1))
        .ok_or_else(|| {
            SqlError::invalid_stmt_args("COM_STMT_EXECUTE NULL bitmap length overflow")
        })?;
    if after_bitmap > body.len() {
        return Err(SqlError::invalid_stmt_args(
            "Truncated COM_STMT_EXECUTE NULL bitmap or new_params_bind_flag",
        ));
    }
    let null_bitmap = &body[pos..pos + null_bitmap_len];
    pos += null_bitmap_len;

    let new_params_bind_flag = body[pos];
    pos += 1;

    let param_types: Vec<(u8, u8)> = match new_params_bind_flag {
        1 => {
            let needed = num_params
                .checked_mul(2)
                .ok_or_else(|| SqlError::invalid_stmt_args("Parameter count overflow"))?;
            let types_end = pos.checked_add(needed).ok_or_else(|| {
                SqlError::invalid_stmt_args("COM_STMT_EXECUTE parameter type section overflow")
            })?;
            if types_end > body.len() {
                return Err(SqlError::invalid_stmt_args(
                    "Truncated COM_STMT_EXECUTE parameter type declarations",
                ));
            }
            let mut types = Vec::with_capacity(num_params);
            for _ in 0..num_params {
                let field_type = body[pos];
                let unsigned_flag = body[pos + 1];
                pos += 2;
                types.push((field_type, unsigned_flag));
            }
            stmt.cached_param_types = Some(types.clone());
            types
        }
        0 => stmt.cached_param_types.clone().ok_or_else(|| {
            SqlError::invalid_stmt_args(
                "Missing parameter types: new_params_bind_flag=0 without prior binding",
            )
        })?,
        other => {
            return Err(SqlError::invalid_stmt_args(format!(
                "Invalid new_params_bind_flag {other} in COM_STMT_EXECUTE"
            )));
        }
    };

    let mut params = Vec::with_capacity(num_params);
    let mut string_wire_raw = Vec::with_capacity(num_params);
    for (idx, &(field_type, unsigned_flag)) in param_types.iter().enumerate() {
        let is_string_wire = matches!(
            field_type,
            MYSQL_TYPE_VAR_STRING
                | MYSQL_TYPE_STRING
                | MYSQL_TYPE_VARCHAR
                | MYSQL_TYPE_ENUM
                | MYSQL_TYPE_SET
        );
        // Data sent ahead takes the place of the value, which is then not in this packet.
        if let Some(data) = u16::try_from(idx).ok().and_then(|i| long_data.remove(&i)) {
            let val = long_data_value(data, field_type)?;
            string_wire_raw.push(is_string_wire && matches!(val, Value::Bytes(_)));
            params.push(val);
            continue;
        }
        let is_null = (null_bitmap[idx / 8] & (1u8 << (idx % 8))) != 0;
        if is_null || field_type == MYSQL_TYPE_NULL {
            params.push(Value::Null);
            string_wire_raw.push(false);
            continue;
        }
        let is_unsigned = (unsigned_flag & 0x80) != 0;
        let val = decode_binary_param(body, &mut pos, field_type, is_unsigned)?;
        let from_string_wire_non_utf8 = is_string_wire && matches!(val, Value::Bytes(_));
        params.push(val);
        string_wire_raw.push(from_string_wire_non_utf8);
    }

    Ok(DecodedStmtExecute {
        stmt_id,
        sql,
        prepare_db,
        params,
        string_wire_raw,
        param_types: types_of_places,
        _long_data_charge: long_data_charge,
    })
}

/// The value of a parameter that arrived with `COM_STMT_SEND_LONG_DATA`.
fn long_data_value(data: Vec<u8>, field_type: u8) -> Result<Value, SqlError> {
    match field_type {
        MYSQL_TYPE_TINY_BLOB | MYSQL_TYPE_MEDIUM_BLOB | MYSQL_TYPE_LONG_BLOB | MYSQL_TYPE_BLOB => {
            Ok(Value::Bytes(data.into_boxed_slice()))
        }
        MYSQL_TYPE_VAR_STRING
        | MYSQL_TYPE_STRING
        | MYSQL_TYPE_VARCHAR
        | MYSQL_TYPE_ENUM
        | MYSQL_TYPE_SET => Ok(match String::from_utf8(data) {
            Ok(s) => Value::Text(s),
            Err(e) => Value::Bytes(e.into_bytes().into_boxed_slice()),
        }),
        MYSQL_TYPE_JSON => {
            let s = std::str::from_utf8(&data).map_err(|_| {
                SqlError::invalid_json_text("Invalid UTF-8 in JSON parameter", None)
            })?;
            let canonical = crate::json::parse_and_canonicalize(s, None)?;
            Ok(Value::Json(canonical.into_boxed_str()))
        }
        _ => Err(SqlError::new(
            ErrorCategory::Protocol,
            1835,
            "HY000",
            "Malformed communication packet.",
            None,
        )),
    }
}

fn decode_binary_param(
    data: &[u8],
    pos: &mut usize,
    field_type: u8,
    is_unsigned: bool,
) -> Result<Value, SqlError> {
    let take_bytes = |p: &mut usize, n: usize| -> Result<&[u8], SqlError> {
        let end = p.checked_add(n).ok_or_else(|| {
            SqlError::invalid_stmt_args(format!(
                "Binary parameter length overflow ({n} bytes for type 0x{field_type:02X})"
            ))
        })?;
        if end > data.len() {
            return Err(SqlError::invalid_stmt_args(format!(
                "Truncated binary parameter value (needed {n} bytes for type 0x{field_type:02X})"
            )));
        }
        let slice = &data[*p..end];
        *p = end;
        Ok(slice)
    };
    let take_lenenc_len = |p: &mut usize| -> Result<usize, SqlError> {
        let raw = read_lenenc_int(data, p).map_err(SqlError::invalid_stmt_args)?;
        usize::try_from(raw).map_err(|_| {
            SqlError::invalid_stmt_args(format!(
                "Binary parameter length {raw} exceeds addressable size for type 0x{field_type:02X}"
            ))
        })
    };

    match field_type {
        MYSQL_TYPE_NULL => Ok(Value::Null),
        MYSQL_TYPE_TINY => {
            let b = take_bytes(pos, 1)?[0];
            if is_unsigned {
                Ok(Value::UInt(u64::from(b)))
            } else {
                Ok(Value::TinyInt(b as i8))
            }
        }
        MYSQL_TYPE_SHORT => {
            let b = take_bytes(pos, 2)?;
            if is_unsigned {
                Ok(Value::UInt(u64::from(u16::from_le_bytes([b[0], b[1]]))))
            } else {
                Ok(Value::SmallInt(i16::from_le_bytes([b[0], b[1]])))
            }
        }
        MYSQL_TYPE_YEAR => {
            let b = take_bytes(pos, 2)?;
            let yr = u16::from_le_bytes([b[0], b[1]]);
            if yr != 0 && !(1901..=2155).contains(&yr) {
                return Err(SqlError::scalar_out_of_range(
                    format!("YEAR parameter value {yr} out of range (0 or 1901..=2155)"),
                    None,
                ));
            }
            Ok(Value::Year(yr))
        }
        MYSQL_TYPE_LONG | MYSQL_TYPE_INT24 => {
            let b = take_bytes(pos, 4)?;
            let arr: [u8; 4] = b.try_into().expect("4 bytes");
            if is_unsigned {
                Ok(Value::UInt(u64::from(u32::from_le_bytes(arr))))
            } else {
                Ok(Value::Int(i32::from_le_bytes(arr)))
            }
        }
        MYSQL_TYPE_LONGLONG => {
            let b = take_bytes(pos, 8)?;
            let arr: [u8; 8] = b.try_into().expect("8 bytes");
            if is_unsigned {
                Ok(Value::UInt(u64::from_le_bytes(arr)))
            } else {
                Ok(Value::BigInt(i64::from_le_bytes(arr)))
            }
        }
        MYSQL_TYPE_FLOAT => {
            let b = take_bytes(pos, 4)?;
            let f = f32::from_le_bytes(b.try_into().expect("4 bytes"));
            if !f.is_finite() {
                return Err(SqlError::scalar_out_of_range(
                    "Non-finite FLOAT parameter value",
                    None,
                ));
            }
            Ok(Value::float32(f))
        }
        MYSQL_TYPE_DOUBLE => {
            let b = take_bytes(pos, 8)?;
            let f = f64::from_le_bytes(b.try_into().expect("8 bytes"));
            if !f.is_finite() {
                return Err(SqlError::scalar_out_of_range(
                    "Non-finite DOUBLE parameter value",
                    None,
                ));
            }
            Ok(Value::float(f))
        }
        MYSQL_TYPE_DECIMAL | MYSQL_TYPE_NEWDECIMAL => {
            let len = take_lenenc_len(pos)?;
            let raw = take_bytes(pos, len)?;
            let s = std::str::from_utf8(raw)
                .map_err(|_| SqlError::invalid_stmt_args("Invalid UTF-8 in DECIMAL parameter"))?
                .trim();
            let d = DecimalVal::parse_str(s).map_err(|reason| {
                SqlError::type_error(
                    format!("Invalid DECIMAL parameter value '{s}': {reason}"),
                    None,
                )
            })?;
            Ok(Value::Decimal(d))
        }
        MYSQL_TYPE_DATE => {
            let len = usize::from(take_bytes(pos, 1)?[0]);
            if len == 0 {
                return Err(SqlError::type_error(
                    "Invalid zero DATE parameter value '0000-00-00'",
                    None,
                ));
            }
            if !matches!(len, 4 | 7 | 11) {
                return Err(SqlError::invalid_stmt_args(format!(
                    "Invalid binary DATE parameter length {len} (expected 4, 7, or 11)"
                )));
            }
            let b = take_bytes(pos, len)?;
            let year = i32::from(u16::from_le_bytes([b[0], b[1]]));
            let month = b[2];
            let day = b[3];
            let days = ymd_to_days(year, month, day).ok_or_else(|| {
                SqlError::type_error(
                    format!("Invalid DATE parameter value '{year:04}-{month:02}-{day:02}'"),
                    None,
                )
            })?;
            Ok(Value::Date(days))
        }
        MYSQL_TYPE_TIME => {
            let len = usize::from(take_bytes(pos, 1)?[0]);
            if len == 0 {
                return Ok(Value::Time(0));
            }
            let (is_neg, days, hour, minute, second, micros) = match len {
                8 => {
                    let b = take_bytes(pos, 8)?;
                    (
                        b[0] != 0,
                        u32::from_le_bytes([b[1], b[2], b[3], b[4]]),
                        b[5],
                        b[6],
                        b[7],
                        0u32,
                    )
                }
                12 => {
                    let b = take_bytes(pos, 12)?;
                    (
                        b[0] != 0,
                        u32::from_le_bytes([b[1], b[2], b[3], b[4]]),
                        b[5],
                        b[6],
                        b[7],
                        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
                    )
                }
                other => {
                    return Err(SqlError::invalid_stmt_args(format!(
                        "Invalid binary TIME parameter length {other} (expected 0, 8, or 12)"
                    )));
                }
            };
            if days > 34 || hour > 23 || minute > 59 || second > 59 || micros >= 1_000_000 {
                return Err(SqlError::type_error(
                    "Invalid binary TIME parameter value",
                    None,
                ));
            }
            let total_secs = i64::from(days) * 86_400
                + i64::from(hour) * 3600
                + i64::from(minute) * 60
                + i64::from(second);
            let total_us = total_secs * MICROS_PER_SEC + i64::from(micros);
            if total_us > crate::types::MAX_TIME_MICROS {
                return Err(SqlError::scalar_out_of_range(
                    "TIME parameter value out of range",
                    None,
                ));
            }
            Ok(Value::Time(if is_neg && total_us != 0 {
                -total_us
            } else {
                total_us
            }))
        }
        MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP => {
            let len = usize::from(take_bytes(pos, 1)?[0]);
            if len == 0 {
                return Err(SqlError::type_error(
                    "Invalid zero DATETIME parameter value '0000-00-00 00:00:00'",
                    None,
                ));
            }
            let (year, month, day, hour, minute, second, micros) = match len {
                4 => {
                    let b = take_bytes(pos, 4)?;
                    (
                        i32::from(u16::from_le_bytes([b[0], b[1]])),
                        b[2],
                        b[3],
                        0u8,
                        0u8,
                        0u8,
                        0u32,
                    )
                }
                7 => {
                    let b = take_bytes(pos, 7)?;
                    (
                        i32::from(u16::from_le_bytes([b[0], b[1]])),
                        b[2],
                        b[3],
                        b[4],
                        b[5],
                        b[6],
                        0u32,
                    )
                }
                11 => {
                    let b = take_bytes(pos, 11)?;
                    (
                        i32::from(u16::from_le_bytes([b[0], b[1]])),
                        b[2],
                        b[3],
                        b[4],
                        b[5],
                        b[6],
                        u32::from_le_bytes([b[7], b[8], b[9], b[10]]),
                    )
                }
                other => {
                    return Err(SqlError::invalid_stmt_args(format!(
                        "Invalid binary DATETIME parameter length {other} (expected 4, 7, or 11)"
                    )));
                }
            };
            let us = ymdhms_us_to_datetime(year, month, day, hour, minute, second, micros)
                .ok_or_else(|| {
                    SqlError::type_error(
                        format!(
                            "Invalid DATETIME parameter value '{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}'"
                        ),
                        None,
                    )
                })?;
            Ok(Value::DateTime(us))
        }
        MYSQL_TYPE_JSON => {
            let len = take_lenenc_len(pos)?;
            let raw = take_bytes(pos, len)?;
            let s = std::str::from_utf8(raw).map_err(|_| {
                SqlError::invalid_json_text("Invalid UTF-8 in JSON parameter", None)
            })?;
            let canonical = crate::json::parse_and_canonicalize(s, None)?;
            Ok(Value::Json(canonical.into_boxed_str()))
        }
        MYSQL_TYPE_TINY_BLOB
        | MYSQL_TYPE_MEDIUM_BLOB
        | MYSQL_TYPE_LONG_BLOB
        | MYSQL_TYPE_BLOB
        | MYSQL_TYPE_BIT => {
            let len = take_lenenc_len(pos)?;
            let raw = take_bytes(pos, len)?;
            Ok(Value::Bytes(raw.to_vec().into_boxed_slice()))
        }
        MYSQL_TYPE_VAR_STRING
        | MYSQL_TYPE_STRING
        | MYSQL_TYPE_VARCHAR
        | MYSQL_TYPE_ENUM
        | MYSQL_TYPE_SET => {
            let len = take_lenenc_len(pos)?;
            let raw = take_bytes(pos, len)?;
            match std::str::from_utf8(raw) {
                Ok(s) => Ok(Value::Text(s.to_owned())),
                Err(_) => Ok(Value::Bytes(raw.to_vec().into_boxed_slice())),
            }
        }
        other => Err(SqlError::unsupported(
            format!("Unsupported binary parameter field type 0x{other:02X}"),
            None,
        )),
    }
}

/// Encodes one resultset row using MySQL Binary Protocol framing:
/// `[0x00]` header + NULL bitmap (`(num_cols + 7 + 2) / 8` bytes, bit offset `+2`) +
/// non-null binary values matching each column's declared `ColumnType`.
pub fn encode_binary_row(columns: &[ColumnMeta], row: &[Value]) -> Vec<u8> {
    let bitmap_len = (columns.len() + 2).div_ceil(8);
    let mut buf = Vec::with_capacity(1 + bitmap_len + columns.len() * 8);
    buf.push(0x00); // Binary protocol row header byte
    let bitmap_start = buf.len();
    buf.resize(bitmap_start + bitmap_len, 0u8);

    for (idx, val) in row.iter().enumerate() {
        if matches!(val, Value::Null) {
            let bit_pos = idx + 2;
            buf[bitmap_start + (bit_pos / 8)] |= 1u8 << (bit_pos % 8);
        }
    }

    for (col, val) in columns.iter().zip(row.iter()) {
        if matches!(val, Value::Null) {
            continue;
        }
        // `YEAR()` is computed as an integer but announced as a year, which has two bytes.
        let col_type = match col.mysql_type {
            MYSQL_TYPE_YEAR => ColumnType::Year,
            _ => col.col_type,
        };
        match col_type {
            ColumnType::TinyInt => {
                let v: i8 = val
                    .as_i128()
                    .map(|n| n as i8)
                    .or_else(|| val.as_f64().map(|f| f as i8))
                    .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as i8))
                    .or_else(|| val.as_str().and_then(|s| s.parse::<i8>().ok()))
                    .unwrap_or(0);
                buf.push(v as u8);
            }
            ColumnType::TinyIntUnsigned => {
                let v: u8 = val
                    .as_u64()
                    .map(|n| n as u8)
                    .or_else(|| val.as_f64().map(|f| f as u8))
                    .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as u8))
                    .or_else(|| val.as_str().and_then(|s| s.parse::<u8>().ok()))
                    .unwrap_or(0);
                buf.push(v);
            }
            ColumnType::SmallInt => {
                let v: i16 = val
                    .as_i128()
                    .map(|n| n as i16)
                    .or_else(|| val.as_f64().map(|f| f as i16))
                    .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as i16))
                    .or_else(|| val.as_str().and_then(|s| s.parse::<i16>().ok()))
                    .unwrap_or(0);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::SmallIntUnsigned => {
                let v: u16 = val
                    .as_u64()
                    .map(|n| n as u16)
                    .or_else(|| val.as_f64().map(|f| f as u16))
                    .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as u16))
                    .or_else(|| val.as_str().and_then(|s| s.parse::<u16>().ok()))
                    .unwrap_or(0);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::Year => {
                let v: u16 = val
                    .as_u64()
                    .map(|n| n as u16)
                    .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as u16))
                    .or_else(|| val.as_str().and_then(|s| s.parse::<u16>().ok()))
                    .unwrap_or(0);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::MediumInt | ColumnType::Int => {
                let v: i32 = match *val {
                    Value::Date(d) => d,
                    Value::DateTime(us) | Value::Time(us) => us as i32,
                    _ => val
                        .as_i128()
                        .map(|n| n as i32)
                        .or_else(|| val.as_f64().map(|f| f as i32))
                        .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as i32))
                        .or_else(|| val.as_str().and_then(|s| s.parse::<i32>().ok()))
                        .unwrap_or(0),
                };
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::MediumIntUnsigned | ColumnType::IntUnsigned => {
                let v: u32 = val
                    .as_u64()
                    .map(|n| n as u32)
                    .or_else(|| val.as_f64().map(|f| f as u32))
                    .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as u32))
                    .or_else(|| val.as_str().and_then(|s| s.parse::<u32>().ok()))
                    .unwrap_or(0);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::BigInt => {
                let v: i64 = match *val {
                    Value::Date(d) => i64::from(d),
                    Value::DateTime(us) | Value::Time(us) => us,
                    _ => val
                        .as_i128()
                        .map(|n| n as i64)
                        .or_else(|| val.as_f64().map(|f| f as i64))
                        .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as i64))
                        .or_else(|| val.as_str().and_then(|s| s.parse::<i64>().ok()))
                        .unwrap_or(0),
                };
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::BigIntUnsigned => {
                let v: u64 = val
                    .as_u64()
                    .or_else(|| val.as_f64().map(|f| f as u64))
                    .or_else(|| val.as_decimal().map(|d| d.to_i128_rounded() as u64))
                    .or_else(|| val.as_str().and_then(|s| s.parse::<u64>().ok()))
                    .unwrap_or(0);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::Float => {
                let v: f32 = val
                    .as_f64()
                    .map(|f| f as f32)
                    .or_else(|| val.as_str().and_then(|s| s.parse::<f32>().ok()))
                    .unwrap_or(0.0);
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::Double => {
                let v: f64 = match *val {
                    Value::Date(d) => f64::from(d),
                    Value::DateTime(us) | Value::Time(us) => us as f64,
                    _ => val
                        .as_f64()
                        .or_else(|| val.as_str().and_then(|s| s.parse::<f64>().ok()))
                        .unwrap_or(0.0),
                };
                buf.extend_from_slice(&v.to_le_bytes());
            }
            ColumnType::Decimal { .. } => {
                write_lenenc_str(&mut buf, val.to_string().as_bytes());
            }
            ColumnType::Date => {
                let days = match *val {
                    Value::Date(d) => d,
                    Value::DateTime(us) => us.div_euclid(MICROS_PER_DAY) as i32,
                    Value::Text(ref s) => parse_date_str(s).unwrap_or(0),
                    _ => 0,
                };
                let (year, month, day) = days_to_ymd(days);
                let y_bytes = u16::try_from(year).unwrap_or(0).to_le_bytes();
                buf.extend_from_slice(&[4, y_bytes[0], y_bytes[1], month, day]);
            }
            ColumnType::Time => {
                let us = match *val {
                    Value::Time(u) => u,
                    Value::DateTime(u) => u.rem_euclid(MICROS_PER_DAY),
                    Value::Text(ref s) => parse_time_str(s).unwrap_or(0),
                    _ => 0,
                };
                if us == 0 {
                    buf.push(0);
                } else {
                    let (neg, hours, minute, second, micros) = time_to_parts(us);
                    let days = hours / 24;
                    let rem_h = (hours % 24) as u8;
                    let db = days.to_le_bytes();
                    if micros == 0 {
                        buf.extend_from_slice(&[
                            8,
                            u8::from(neg),
                            db[0],
                            db[1],
                            db[2],
                            db[3],
                            rem_h,
                            minute,
                            second,
                        ]);
                    } else {
                        let mb = micros.to_le_bytes();
                        buf.extend_from_slice(&[
                            12,
                            u8::from(neg),
                            db[0],
                            db[1],
                            db[2],
                            db[3],
                            rem_h,
                            minute,
                            second,
                            mb[0],
                            mb[1],
                            mb[2],
                            mb[3],
                        ]);
                    }
                }
            }
            ColumnType::DateTime | ColumnType::Timestamp => {
                let us = match *val {
                    Value::DateTime(u) => u,
                    Value::Date(d) => i64::from(d) * MICROS_PER_DAY,
                    Value::Text(ref s) => parse_datetime_str(s).unwrap_or(0),
                    _ => 0,
                };
                let (year, month, day, hour, minute, second, micros) = datetime_to_ymdhms_us(us);
                let y_bytes = u16::try_from(year).unwrap_or(0).to_le_bytes();
                if micros == 0 {
                    buf.extend_from_slice(&[
                        7, y_bytes[0], y_bytes[1], month, day, hour, minute, second,
                    ]);
                } else {
                    let m_bytes = micros.to_le_bytes();
                    buf.extend_from_slice(&[
                        11, y_bytes[0], y_bytes[1], month, day, hour, minute, second, m_bytes[0],
                        m_bytes[1], m_bytes[2], m_bytes[3],
                    ]);
                }
            }
            ColumnType::Bit(w) => match *val {
                Value::Bit { value, width } => {
                    let be = bit_to_be_bytes(value, width);
                    write_lenenc_str(&mut buf, &be);
                }
                Value::UInt(v) => {
                    let be = bit_to_be_bytes(v, w);
                    write_lenenc_str(&mut buf, &be);
                }
                Value::Bytes(ref b) => write_lenenc_str(&mut buf, b),
                _ => {
                    let be = bit_to_be_bytes(val.as_u64().unwrap_or(0), w);
                    write_lenenc_str(&mut buf, &be);
                }
            },
            ColumnType::Char(_)
            | ColumnType::Varchar(_)
            | ColumnType::Text
            | ColumnType::Enum
            | ColumnType::Set => match val {
                Value::Text(s) => write_lenenc_str(&mut buf, s.as_bytes()),
                Value::Enum { label, .. } | Value::Set { label, .. } => {
                    write_lenenc_str(&mut buf, label.as_bytes())
                }
                Value::Json(s) => write_lenenc_str(&mut buf, s.as_bytes()),
                Value::Bytes(b) => write_lenenc_str(&mut buf, b),
                Value::Time(us) => {
                    let s = format_time_fsp(*us, col.decimals.min(6));
                    write_lenenc_str(&mut buf, s.as_bytes());
                }
                other => write_lenenc_str(&mut buf, other.to_string().as_bytes()),
            },
            ColumnType::Json => match val {
                Value::Json(s) => write_lenenc_str(&mut buf, s.as_bytes()),
                Value::Text(s) => write_lenenc_str(&mut buf, s.as_bytes()),
                other => write_lenenc_str(&mut buf, other.to_string().as_bytes()),
            },
            ColumnType::Blob | ColumnType::VarBinary(_) | ColumnType::Binary(_) => match val {
                Value::Bytes(b) => write_lenenc_str(&mut buf, b),
                Value::Text(s) => write_lenenc_str(&mut buf, s.as_bytes()),
                Value::Json(s) => write_lenenc_str(&mut buf, s.as_bytes()),
                other => write_lenenc_str(&mut buf, other.to_string().as_bytes()),
            },
        }
    }

    buf
}

/// Writes a complete MySQL Binary Protocol resultset (`COM_STMT_EXECUTE` response).
#[allow(clippy::too_many_arguments)]
pub fn write_binary_resultset<W: Write>(
    writer: &mut W,
    mut seq: u8,
    columns: &[ColumnMeta],
    rows: &[Vec<Value>],
    schema: &str,
    deprecate_eof: bool,
    status_flags: u16,
    binary_results: bool,
) -> io::Result<()> {
    let mut count_payload = Vec::with_capacity(9);
    write_lenenc_int(&mut count_payload, columns.len() as u64);
    seq = write_packet(writer, seq, &count_payload)?;

    for col in columns {
        let def_payload = encode_column_definition_with_charset(col, schema, binary_results);
        seq = write_packet(writer, seq, &def_payload)?;
    }

    if !deprecate_eof {
        let eof = encode_eof_packet(0, status_flags);
        seq = write_packet(writer, seq, &eof)?;
    }

    for row in rows {
        let row_payload = encode_binary_row(columns, row);
        seq = write_packet(writer, seq, &row_payload)?;
    }

    if deprecate_eof {
        let term = encode_resultset_ok_terminator(status_flags, 0);
        write_packet(writer, seq, &term)?;
    } else {
        let eof = encode_eof_packet(0, status_flags);
        write_packet(writer, seq, &eof)?;
    }
    Ok(())
}

// ============================================================================
// TLS Server Configuration Loader (`rustls 0.23.45` `ring` backend)
// ============================================================================

/// Parses PEM-encoded certificate chain and private key bytes (PKCS#8, RSA, or EC).
pub(crate) fn parse_certs_and_key_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut cert_reader = Cursor::new(cert_pem);
    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    while let Some(item) = rustls_pemfile::read_one(&mut cert_reader)? {
        if let Item::X509Certificate(der) = item {
            certs.push(CertificateDer::from(der));
        }
    }
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "No X.509 certificates found in TLS certificate PEM",
        ));
    }

    let mut key_reader = Cursor::new(key_pem);
    let mut private_key: Option<PrivateKeyDer<'static>> = None;
    while let Some(item) = rustls_pemfile::read_one(&mut key_reader)? {
        match item {
            Item::PKCS8Key(der) => {
                private_key = Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)));
                break;
            }
            Item::RSAKey(der) => {
                private_key = Some(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)));
                break;
            }
            Item::ECKey(der) => {
                private_key = Some(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)));
                break;
            }
            _ => {}
        }
    }
    let key = private_key.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "No private key found in TLS key PEM (expected PKCS#8, RSA, or EC private key)",
        )
    })?;
    Ok((certs, key))
}

/// Parses PEM-encoded certificate chain and private key files.
pub(crate) fn parse_certs_and_key_files(
    cert_path: &Path,
    key_path: &Path,
) -> io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_pem = fs::read(cert_path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "Failed to read TLS certificate '{}': {err}",
                cert_path.display()
            ),
        )
    })?;
    let key_pem = fs::read(key_path).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!(
                "Failed to read TLS private key '{}': {err}",
                key_path.display()
            ),
        )
    })?;
    parse_certs_and_key_pem(&cert_pem, &key_pem)
}

/// Loads a `rustls::RootCertStore` from PEM-encoded CA certificate bytes.
pub(crate) fn parse_root_cert_store_pem(ca_pem: &[u8]) -> io::Result<RootCertStore> {
    let mut reader = Cursor::new(ca_pem);
    let mut roots = RootCertStore::empty();
    let mut count = 0usize;
    while let Some(item) = rustls_pemfile::read_one(&mut reader)? {
        if let Item::X509Certificate(der) = item {
            roots
                .add(CertificateDer::from(der))
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
            count += 1;
        }
    }
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "No X.509 CA certificates found in TLS CA PEM",
        ));
    }
    Ok(roots)
}

/// Extracts verified leaf client certificate issuer/subject DNs from a completed `rustls` session.
/// Call only after reading decrypted application data (required for TLS 1.3 post-handshake certs).
pub fn extract_peer_client_cert_info(conn: &ServerConnection) -> Option<ClientCertInfo> {
    let leaf = conn.peer_certificates()?.first()?;
    parse_x509_cert_dn_info(leaf.as_ref())
}

/// Helper loading PEM certificate chains and private keys into a `rustls::ServerConfig`.
pub struct TlsServerConfig;

impl TlsServerConfig {
    /// Loads a TLS server configuration from PEM-encoded certificate chain and private key files.
    pub fn from_pem_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
    ) -> io::Result<Arc<RustlsServerConfig>> {
        let (certs, key) = parse_certs_and_key_files(cert_path.as_ref(), key_path.as_ref())?;
        Self::from_certs_and_key(certs, key)
    }

    /// Loads a TLS server configuration from PEM-encoded certificate chain and private key bytes.
    pub fn from_pem_bytes(cert_pem: &[u8], key_pem: &[u8]) -> io::Result<Arc<RustlsServerConfig>> {
        let (certs, key) = parse_certs_and_key_pem(cert_pem, key_pem)?;
        Self::from_certs_and_key(certs, key)
    }

    /// Loads an mTLS-capable server configuration verifying client certificates against `ca_path`.
    /// When `require_client_cert` is `false`, unauthenticated clients are still permitted so
    /// `NONE`, `SSL`, and `X509` accounts can coexist on the same listener.
    pub fn from_pem_files_with_client_ca(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        ca_path: impl AsRef<Path>,
        require_client_cert: bool,
    ) -> io::Result<Arc<RustlsServerConfig>> {
        let cert_pem = fs::read(cert_path.as_ref()).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "Failed to read TLS certificate '{}': {err}",
                    cert_path.as_ref().display()
                ),
            )
        })?;
        let key_pem = fs::read(key_path.as_ref()).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "Failed to read TLS private key '{}': {err}",
                    key_path.as_ref().display()
                ),
            )
        })?;
        let ca_pem = fs::read(ca_path.as_ref()).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!(
                    "Failed to read TLS client CA '{}': {err}",
                    ca_path.as_ref().display()
                ),
            )
        })?;
        Self::from_pem_bytes_with_client_ca(&cert_pem, &key_pem, &ca_pem, require_client_cert)
    }

    /// Loads an mTLS-capable server configuration from PEM bytes verifying client certificates
    /// against `ca_pem`.
    pub fn from_pem_bytes_with_client_ca(
        cert_pem: &[u8],
        key_pem: &[u8],
        ca_pem: &[u8],
        require_client_cert: bool,
    ) -> io::Result<Arc<RustlsServerConfig>> {
        let (certs, key) = parse_certs_and_key_pem(cert_pem, key_pem)?;
        let roots = parse_root_cert_store_pem(ca_pem)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut verifier_builder =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider));
        if !require_client_cert {
            verifier_builder = verifier_builder.allow_unauthenticated();
        }
        let verifier = verifier_builder
            .build()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        let cfg = RustlsServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        Ok(Arc::new(cfg))
    }

    fn from_certs_and_key(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> io::Result<Arc<RustlsServerConfig>> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = RustlsServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

        Ok(Arc::new(cfg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parameters are held while the statement runs.
    #[test]
    fn long_data_counts_until_the_parameters_are_dropped() {
        let pool = Arc::new(crate::memory::MemoryPool::new(1 << 20));
        let memory = SessionMemory::new(u64::MAX, Some(Arc::clone(&pool)));
        let mut store = PreparedStmtStore::new(8).with_long_data_memory(&memory);
        let id = store.insert("SELECT LENGTH(?)".to_owned(), 1, 1).unwrap();
        let mut body = [id.to_le_bytes().as_slice(), &0u16.to_le_bytes()].concat();
        body.resize(body.len() + 1000, b'a');
        store.send_long_data(&body, 1 << 20);
        assert_eq!(pool.used(), 2000);
        let mut execute = [id.to_le_bytes().as_slice(), &[0, 1, 0, 0, 0, 0, 1]].concat();
        execute.extend([MYSQL_TYPE_BLOB, 0]);
        let decoded = decode_stmt_execute_full(&execute, &mut store).unwrap();
        assert!(matches!(&decoded.params[..], [Value::Bytes(b)] if b.len() == 1000));
        assert_eq!(pool.used(), 2000);
        drop(decoded);
        assert_eq!(pool.used(), 0);
    }

    #[test]
    fn binary_row_null_bitmap_uses_offset_plus_two() {
        let cols = vec![
            ColumnMeta::new("c0", "t", ColumnType::Int, false, false),
            ColumnMeta::new("c1", "t", ColumnType::BigInt, false, false),
            ColumnMeta::new("c2", "t", ColumnType::Double, false, false),
            ColumnMeta::new("c3", "t", ColumnType::Varchar(16), false, false),
            ColumnMeta::new("c4", "t", ColumnType::Int, false, false),
            ColumnMeta::new("c5", "t", ColumnType::Int, false, false),
            ColumnMeta::new("c6", "t", ColumnType::Int, false, false),
        ];
        // 7 columns -> (7 + 7 + 2) / 8 = 2 bitmap bytes!
        // Mark col 0 (bit 2 -> byte 0 bit 2 = 0x04), col 5 (bit 7 -> byte 0 bit 7 = 0x80),
        // col 6 (bit 8 -> byte 1 bit 0 = 0x01) as NULL.
        let row = vec![
            Value::Null,
            Value::BigInt(42),
            Value::float(3.5),
            Value::Text("hi".to_owned()),
            Value::Int(-7),
            Value::Null,
            Value::Null,
        ];
        let encoded = encode_binary_row(&cols, &row);
        assert_eq!(encoded[0], 0x00);
        assert_eq!(encoded[1], 0x04 | 0x80);
        assert_eq!(encoded[2], 0x01);

        let mut pos = 3;
        let v1 = i64::from_le_bytes(encoded[pos..pos + 8].try_into().unwrap());
        pos += 8;
        assert_eq!(v1, 42);
        let v2 = f64::from_le_bytes(encoded[pos..pos + 8].try_into().unwrap());
        pos += 8;
        assert_eq!(v2, 3.5);
        assert_eq!(encoded[pos], 2);
        assert_eq!(&encoded[pos + 1..pos + 3], b"hi");
        pos += 3;
        let v4 = i32::from_le_bytes(encoded[pos..pos + 4].try_into().unwrap());
        pos += 4;
        assert_eq!(v4, -7);
        assert_eq!(pos, encoded.len());
    }

    #[test]
    fn decode_stmt_execute_caches_types_across_reuses() {
        let mut store = PreparedStmtStore::new(16);
        let id = store
            .insert("SELECT ?, ?, ?".to_owned(), 3, 3)
            .expect("insert");

        // First EXECUTE with new_params_bind_flag = 1: (Int(7), Null, Text("ok"))
        let mut body1 = Vec::new();
        body1.extend_from_slice(&id.to_le_bytes());
        body1.push(0); // flags
        body1.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
        body1.push(0b0000_0010); // param 1 is NULL
        body1.push(1); // new_params_bind_flag = 1
        body1.extend_from_slice(&[MYSQL_TYPE_LONG, 0x00]);
        body1.extend_from_slice(&[MYSQL_TYPE_NULL, 0x00]);
        body1.extend_from_slice(&[MYSQL_TYPE_VAR_STRING, 0x00]);
        body1.extend_from_slice(&7i32.to_le_bytes());
        write_lenenc_str(&mut body1, b"ok");

        let (sql1, params1) = decode_stmt_execute(&body1, &mut store).unwrap();
        assert_eq!(sql1, "SELECT ?, ?, ?");
        assert_eq!(
            params1,
            vec![Value::Int(7), Value::Null, Value::Text("ok".to_owned())]
        );

        // Second EXECUTE with new_params_bind_flag = 0 reusing cached types!
        let mut body2 = Vec::new();
        body2.extend_from_slice(&id.to_le_bytes());
        body2.push(0);
        body2.extend_from_slice(&1u32.to_le_bytes());
        body2.push(0b0000_0010); // param 1 still NULL
        body2.push(0); // new_params_bind_flag = 0
        body2.extend_from_slice(&99i32.to_le_bytes());
        write_lenenc_str(&mut body2, b"reused");

        let (_, params2) = decode_stmt_execute(&body2, &mut store).unwrap();
        assert_eq!(
            params2,
            vec![
                Value::Int(99),
                Value::Null,
                Value::Text("reused".to_owned())
            ]
        );
    }

    #[test]
    fn binary_decode_and_encode_decimal_date_datetime_tinyint_text() {
        let mut store = PreparedStmtStore::new(16);
        let id = store
            .insert("SELECT ?, ?, ?, ?".to_owned(), 4, 4)
            .expect("insert");

        let mut body = Vec::new();
        body.extend_from_slice(&id.to_le_bytes());
        body.push(0);
        body.extend_from_slice(&1u32.to_le_bytes());
        body.push(0); // null bitmap (no nulls)
        body.push(1); // new_params_bind_flag = 1
        body.extend_from_slice(&[MYSQL_TYPE_NEWDECIMAL, 0x00]);
        body.extend_from_slice(&[MYSQL_TYPE_DATE, 0x00]);
        body.extend_from_slice(&[MYSQL_TYPE_DATETIME, 0x00]);
        body.extend_from_slice(&[MYSQL_TYPE_TIMESTAMP, 0x00]);

        write_lenenc_str(&mut body, b"-123.45");
        let y = 2026u16.to_le_bytes();
        body.extend_from_slice(&[4, y[0], y[1], 12, 17]);
        body.extend_from_slice(&[7, y[0], y[1], 12, 17, 13, 45, 9]);
        let us = 123_456u32.to_le_bytes();
        body.extend_from_slice(&[
            11, y[0], y[1], 12, 17, 13, 45, 9, us[0], us[1], us[2], us[3],
        ]);

        let (_, params) = decode_stmt_execute(&body, &mut store).unwrap();
        assert_eq!(
            params,
            vec![
                Value::Decimal(DecimalVal::new(-12345, 2)),
                Value::Date(parse_date_str("2026-12-17").unwrap()),
                Value::DateTime(parse_datetime_str("2026-12-17 13:45:09").unwrap()),
                Value::DateTime(parse_datetime_str("2026-12-17 13:45:09.123456").unwrap()),
            ]
        );

        // Zero-date must be rejected.
        let mut zero_pos = 0usize;
        assert!(decode_binary_param(&[0u8], &mut zero_pos, MYSQL_TYPE_DATE, false).is_err());
        let mut zero_dt_pos = 0usize;
        assert!(decode_binary_param(&[0u8], &mut zero_dt_pos, MYSQL_TYPE_DATETIME, false).is_err());

        // Encode binary row with all new column types.
        let cols = vec![
            ColumnMeta::new("b", "t", ColumnType::TinyInt, true, false),
            ColumnMeta::new(
                "p",
                "t",
                ColumnType::Decimal {
                    precision: 10,
                    scale: 2,
                },
                true,
                false,
            ),
            ColumnMeta::new("d", "t", ColumnType::Date, true, false),
            ColumnMeta::new("dt", "t", ColumnType::DateTime, true, false),
            ColumnMeta::new("ts", "t", ColumnType::Timestamp, true, false),
            ColumnMeta::new("txt", "t", ColumnType::Text, true, false),
        ];
        let row = vec![
            Value::TinyInt(-5),
            params[0].clone(),
            params[1].clone(),
            params[2].clone(),
            params[3].clone(),
            Value::Text("memo".to_owned()),
        ];
        let enc = encode_binary_row(&cols, &row);
        // 6 cols -> (6 + 2).div_ceil(8) = 1 bitmap byte
        assert_eq!(enc[0], 0x00);
        assert_eq!(enc[1], 0x00);
        let mut pos = 2;
        assert_eq!(enc[pos] as i8, -5);
        pos += 1;
        assert_eq!(enc[pos], 7); // "-123.45"
        assert_eq!(&enc[pos + 1..pos + 8], b"-123.45");
        pos += 8;
        assert_eq!(&enc[pos..pos + 5], &[4, y[0], y[1], 12, 17]);
        pos += 5;
        assert_eq!(&enc[pos..pos + 8], &[7, y[0], y[1], 12, 17, 13, 45, 9]);
        pos += 8;
        assert_eq!(
            &enc[pos..pos + 12],
            &[
                11, y[0], y[1], 12, 17, 13, 45, 9, us[0], us[1], us[2], us[3]
            ]
        );
        pos += 12;
        assert_eq!(enc[pos], 4);
        assert_eq!(&enc[pos + 1..pos + 5], b"memo");
        pos += 5;
        assert_eq!(pos, enc.len());
    }
}
