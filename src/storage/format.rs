use std::borrow::Cow;
use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::catalog::{ColumnDef, IndexDef, IndexKeyPart};
use crate::collation::Collation;
use crate::error::{ErrorCategory, SqlError};
use crate::storage::decimal_codec::{self, LONG_LEN, SHORT_LEN};
use crate::storage::text_key::{chars, text_key};
use crate::types::{
    ColumnType, DecimalVal, Value, bit_to_be_bytes, format_time_fsp, normalize_f32, normalize_f64,
};

/// Fixed 8 KiB on-disk page size selected in Gate B (E04/E05).
pub const PAGE_SIZE: usize = 8192;

/// Magic header identifying a RustSQL database file (`RSQLDB01`).
pub const FILE_MAGIC: [u8; 8] = *b"RSQLDB01";

/// Current on-disk storage format version.
pub const FORMAT_VERSION: u32 = 1;

/// Fixed 32-byte header at the start of every 8 KiB page.
pub const PAGE_HEADER_SIZE: usize = 32;

/// Sentinel page ID representing an absent page pointer (`Page 0` is always the Superblock).
pub const INVALID_PAGE_ID: u32 = 0;

/// Byte offsets of key identification fields inside Page 0 (Superblock).
pub const SUPERBLOCK_MAGIC_OFFSET: usize = 32;
pub const SUPERBLOCK_VERSION_OFFSET: usize = 40;
pub const SUPERBLOCK_PAGE_SIZE_OFFSET: usize = 44;

/// Maximum B+ tree key length in bytes. It is more than what the 3,072 bytes that MySQL allows for
/// the columns of a key can become: a zero byte takes two, and a shortened
/// key of a text has a hash behind it, see `text_key`.
pub const MAX_KEY_BYTES: usize = 7168;

/// As much of a key is in its cell; what a longer one has behind it goes to an overflow chain.
/// Two of the largest cells fit in a page, so every node split always succeeds.
pub const MAX_INLINE_KEY_BYTES: usize = 3900;

/// Values larger than this threshold spill into `PageType::Overflow` page chains.
pub const MAX_INLINE_VALUE_BYTES: usize = 2000;

/// So do the values of longer keys if both have more bytes than this.
pub const MAX_INLINE_CELL_BYTES: usize = 3536;

/// Prefix bytes stored inline inside the leaf cell when a value overflows.
pub const OVERFLOW_INLINE_PREFIX: usize = 128;

/// Upper bound on a single encoded value (a row) read from disk; prevents OOM on corrupt lengths.
/// Above the largest `max_allowed_packet`, which is what bounds the values a client can send.
pub const MAX_VALUE_BYTES: usize = 1 << 30;

/// The longest `BINARY(N)` that `CAST` builds.
pub const MAX_CAST_BINARY_BYTES: usize = 16 * 1024 * 1024;

const ROW_FORMAT_VERSION: u8 = 1;
const VALUE_TAG_NULL: u8 = 0;
const VALUE_TAG_INT: u8 = 1;
const VALUE_TAG_BIGINT: u8 = 2;
const VALUE_TAG_TEXT: u8 = 3;
const VALUE_TAG_FLOAT: u8 = 4;
const VALUE_TAG_TINYINT: u8 = 5;
const VALUE_TAG_DECIMAL: u8 = 6;
const VALUE_TAG_DATE: u8 = 7;
const VALUE_TAG_DATETIME: u8 = 8;
const VALUE_TAG_JSON: u8 = 9;
const VALUE_TAG_BYTES: u8 = 10;
const VALUE_TAG_SMALLINT: u8 = 11;
const VALUE_TAG_UINT: u8 = 12;
const VALUE_TAG_FLOAT32: u8 = 13;
const VALUE_TAG_TIME: u8 = 14;
const VALUE_TAG_YEAR: u8 = 15;
const VALUE_TAG_BIT: u8 = 16;
const VALUE_TAG_ENUM: u8 = 17;
const VALUE_TAG_SET: u8 = 18;
/// A `DECIMAL` that is no `i128`, see [`decimal_codec`].
const VALUE_TAG_LONG_DECIMAL: u8 = 19;

/// Reconstructs the display label for a 1-based `ENUM` index from `col.enum_values`.
pub fn reconstruct_enum_label(enum_values: &[String], idx: u16) -> Box<str> {
    if idx == 0 {
        return Box::from("");
    }
    enum_values
        .get(usize::from(idx - 1))
        .map(|s| s.as_str().into())
        .unwrap_or_else(|| Box::from(""))
}

/// Reconstructs the canonical comma-joined label for a `SET` bitmask from `col.enum_values`.
pub fn reconstruct_set_label(enum_values: &[String], bits: u64) -> Box<str> {
    if bits == 0 {
        return Box::from("");
    }
    let mut parts: Vec<&str> = Vec::new();
    for (i, name) in enum_values.iter().enumerate() {
        if i >= 64 {
            break;
        }
        if (bits & (1u64 << i)) != 0 {
            parts.push(name.as_str());
        }
    }
    parts.join(",").into_boxed_str()
}

/// Bit layout for E05 generation-tagged 64-bit RowIDs: `(gen: u24 << 40) | slot: u40`.
pub const ROWID_SLOT_BITS: u32 = 40;
pub const ROWID_SLOT_MASK: u64 = (1u64 << ROWID_SLOT_BITS) - 1;
pub const ROWID_GEN_MASK: u64 = 0x00FF_FFFF;

/// Null-order prefix byte for composite secondary index keys (`NULL` sorts before all non-NULL).
pub const INDEX_NULL_PREFIX: u8 = 0x00;
pub const INDEX_NON_NULL_PREFIX: u8 = 0x01;

/// Packs a `(generation: u24, slot: u40)` pair into an E05 generation-tagged 64-bit RowID.
pub const fn pack_row_id(generation: u32, slot: u64) -> u64 {
    (((generation as u64) & ROWID_GEN_MASK) << ROWID_SLOT_BITS) | (slot & ROWID_SLOT_MASK)
}

/// Extracts the 24-bit generation counter from an E05 RowID.
pub const fn row_id_generation(row_id: u64) -> u32 {
    ((row_id >> ROWID_SLOT_BITS) & ROWID_GEN_MASK) as u32
}

/// Extracts the 40-bit monotonic slot identifier from an E05 RowID.
pub const fn row_id_slot(row_id: u64) -> u64 {
    row_id & ROWID_SLOT_MASK
}

/// Structured fail-closed error type for the storage engine.
#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    InvalidMagic([u8; 8]),
    UnsupportedVersion(u32),
    UnsupportedPageSize(u32),
    CorruptChecksum {
        page_id: u32,
        expected: u32,
        actual: u32,
    },
    CorruptPage {
        page_id: u32,
        reason: String,
    },
    TruncatedFile {
        actual_bytes: u64,
        expected_min_bytes: u64,
    },
    DirectoryLocked(PathBuf),
    KeyTooLarge {
        len: usize,
        max: usize,
    },
    UnsupportedWalVersion(u32),
    CorruptWal(String),
    TransactionTooLarge {
        dirty_pages: usize,
        max_pages: usize,
    },
    WalHalted(String),
    DiskFull(String),
    QueryCancelled,
    /// The expression of an index has no value for the row.
    IndexExpression(Box<SqlError>),
    /// The query holds more than it may.
    OutOfMemory(String),
    /// The pages that a read view needs were given up to make room.
    SnapshotTooOld,
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "storage I/O error: {err}"),
            Self::InvalidMagic(found) => {
                write!(
                    f,
                    "invalid database file magic {:?} (expected {:?})",
                    found, FILE_MAGIC
                )
            }
            Self::UnsupportedVersion(ver) => {
                write!(
                    f,
                    "unsupported database format version {ver} (supported: {FORMAT_VERSION})"
                )
            }
            Self::UnsupportedPageSize(sz) => {
                write!(
                    f,
                    "unsupported database page size {sz} (expected {PAGE_SIZE})"
                )
            }
            Self::CorruptChecksum {
                page_id,
                expected,
                actual,
            } => write!(
                f,
                "corrupt checksum on page {page_id}: stored 0x{expected:08x}, computed 0x{actual:08x}"
            ),
            Self::CorruptPage { page_id, reason } => {
                write!(f, "corrupt page {page_id}: {reason}")
            }
            Self::TruncatedFile {
                actual_bytes,
                expected_min_bytes,
            } => write!(
                f,
                "truncated database file: {actual_bytes} bytes on disk, expected at least {expected_min_bytes} bytes aligned to {PAGE_SIZE}"
            ),
            Self::DirectoryLocked(path) => {
                write!(
                    f,
                    "data directory '{}' is already locked by another RustSQL instance",
                    path.display()
                )
            }
            Self::KeyTooLarge { len, max } => {
                write!(
                    f,
                    "primary key length {len} bytes exceeds maximum {max} bytes"
                )
            }
            Self::UnsupportedWalVersion(ver) => {
                write!(f, "unsupported WAL format version {ver} (supported: 1)")
            }
            Self::CorruptWal(reason) => write!(f, "corrupt WAL: {reason}"),
            Self::TransactionTooLarge {
                dirty_pages,
                max_pages,
            } => write!(
                f,
                "transaction is too large: it needs {dirty_pages} pages of memory and may have {max_pages}; commit in smaller batches or raise --max-transaction-bytes"
            ),
            Self::WalHalted(reason) => {
                write!(
                    f,
                    "WAL halted after uncertain sync failure (recovery required): {reason}"
                )
            }
            Self::DiskFull(reason) => write!(f, "storage disk full: {reason}"),
            Self::OutOfMemory(message) => f.write_str(message),
            Self::SnapshotTooOld => write!(f, "the pages of a read view were given up"),
            Self::QueryCancelled => write!(f, "Query execution was interrupted"),
            Self::IndexExpression(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<StorageError> for SqlError {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::TransactionTooLarge { .. } => {
                SqlError::new(ErrorCategory::Storage, 1197, "HY000", err.to_string(), None)
            }
            StorageError::QueryCancelled => SqlError::query_interrupted(),
            StorageError::IndexExpression(error) => *error,
            StorageError::OutOfMemory(message) => crate::memory::out_of_memory(message),
            StorageError::SnapshotTooOld => SqlError::snapshot_expired(),
            other => SqlError::storage(other.to_string()),
        }
    }
}

/// Discriminant stored in byte 0 of every 8 KiB page header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PageType {
    Superblock = 1,
    BTreeLeaf = 2,
    BTreeInternal = 3,
    FreeList = 4,
    Overflow = 5,
    CatalogPage = 6,
}

impl PageType {
    pub fn from_u8(raw: u8, page_id: u32) -> Result<Self, StorageError> {
        match raw {
            1 => Ok(Self::Superblock),
            2 => Ok(Self::BTreeLeaf),
            3 => Ok(Self::BTreeInternal),
            4 => Ok(Self::FreeList),
            5 => Ok(Self::Overflow),
            6 => Ok(Self::CatalogPage),
            other => Err(StorageError::CorruptPage {
                page_id,
                reason: format!("unknown page type discriminant {other}"),
            }),
        }
    }
}

/// Common 32-byte little-endian header present at offset 0 of every 8 KiB page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageHeader {
    pub page_type: PageType,
    pub flags: u8,
    pub reserved: u16,
    pub page_id: u32,
    pub checksum: u32,
    /// Reserved for Stage 4 Redo WAL LSN (`0` in Stage 3).
    pub lsn: u64,
    pub aux0: u32,
    pub aux1: u32,
    pub aux2: u32,
}

impl PageHeader {
    pub const fn new(page_type: PageType, page_id: u32) -> Self {
        Self {
            page_type,
            flags: 0,
            reserved: 0,
            page_id,
            checksum: 0,
            lsn: 0,
            aux0: 0,
            aux1: 0,
            aux2: 0,
        }
    }

    /// Writes this header in explicit little-endian layout into `buf[..PAGE_HEADER_SIZE]`.
    pub fn encode(&self, buf: &mut [u8]) {
        debug_assert!(buf.len() >= PAGE_HEADER_SIZE);
        buf[0] = self.page_type as u8;
        buf[1] = self.flags;
        buf[2..4].copy_from_slice(&self.reserved.to_le_bytes());
        buf[4..8].copy_from_slice(&self.page_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.checksum.to_le_bytes());
        buf[12..20].copy_from_slice(&self.lsn.to_le_bytes());
        buf[20..24].copy_from_slice(&self.aux0.to_le_bytes());
        buf[24..28].copy_from_slice(&self.aux1.to_le_bytes());
        buf[28..32].copy_from_slice(&self.aux2.to_le_bytes());
    }

    /// Decodes a 32-byte little-endian page header without panicking on invalid inputs.
    pub fn decode(buf: &[u8], expected_page_id: u32) -> Result<Self, StorageError> {
        if buf.len() < PAGE_HEADER_SIZE {
            return Err(StorageError::CorruptPage {
                page_id: expected_page_id,
                reason: format!("page header truncated ({} bytes)", buf.len()),
            });
        }
        let page_type = PageType::from_u8(buf[0], expected_page_id)?;
        let flags = buf[1];
        let reserved = u16::from_le_bytes([buf[2], buf[3]]);
        let page_id = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let checksum = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let lsn = u64::from_le_bytes([
            buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
        ]);
        let aux0 = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let aux1 = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let aux2 = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);

        Ok(Self {
            page_type,
            flags,
            reserved,
            page_id,
            checksum,
            lsn,
            aux0,
            aux1,
            aux2,
        })
    }
}

/// Computes the CRC32 checksum over the entire 8 KiB page with bytes `[8..12]` zeroed.
pub fn compute_page_checksum(page: &[u8; PAGE_SIZE]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&page[..8]);
    hasher.update(&[0u8; 4]);
    hasher.update(&page[12..]);
    hasher.finalize()
}

/// Computes and writes the CRC32 checksum into bytes `[8..12]` of `page`.
pub fn stamp_page_checksum(page: &mut [u8; PAGE_SIZE]) {
    let crc = compute_page_checksum(page);
    page[8..12].copy_from_slice(&crc.to_le_bytes());
}

/// Stamps `lsn` into `PageHeader::lsn` (`bytes[12..20]`) and recomputes the page CRC32 checksum.
pub fn stamp_page_lsn_and_checksum(page: &mut [u8; PAGE_SIZE], lsn: u64) {
    page[12..20].copy_from_slice(&lsn.to_le_bytes());
    stamp_page_checksum(page);
}

/// Verifies the CRC32 checksum, header decoding, and `page_id` match of an 8 KiB page.
pub fn verify_page(
    page: &[u8; PAGE_SIZE],
    expected_page_id: u32,
) -> Result<PageHeader, StorageError> {
    let stored = u32::from_le_bytes([page[8], page[9], page[10], page[11]]);
    let actual = compute_page_checksum(page);
    if stored != actual {
        return Err(StorageError::CorruptChecksum {
            page_id: expected_page_id,
            expected: stored,
            actual,
        });
    }
    let header = PageHeader::decode(page, expected_page_id)?;
    if header.page_id != expected_page_id {
        return Err(StorageError::CorruptPage {
            page_id: expected_page_id,
            reason: format!(
                "page header page_id {} does not match expected {expected_page_id}",
                header.page_id
            ),
        });
    }
    Ok(header)
}

/// Database file Superblock stored on Page 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Superblock {
    pub magic: [u8; 8],
    pub format_version: u32,
    pub page_size: u32,
    pub total_pages: u32,
    pub catalog_root_page: u32,
    pub free_list_head: u32,
    pub free_page_count: u32,
    pub next_table_id: u32,
    pub generation: u64,
    pub checkpoint_lsn: u64,
    /// Random 128-bit database timeline identifier (`[0; 16]` for legacy untimelined databases).
    pub timeline_id: [u8; 16],
    /// The generation of the log that takes the commits after `checkpoint_lsn`. An earlier one is
    /// of use only if it reaches `checkpoint_lsn`. 0 in a database whose last checkpoint is of a
    /// build that does not write this field.
    pub log_generation: u64,
    /// The accounts are in a file next to the database (`rustsql.auth`), which must not get lost
    /// unnoticed. Builds without this field drop it with their next checkpoint.
    pub has_accounts: bool,
}

impl Superblock {
    /// Creates a brand-new empty Superblock occupying Page 0 (`total_pages = 1`).
    pub const fn new_empty() -> Self {
        Self {
            magic: FILE_MAGIC,
            format_version: FORMAT_VERSION,
            page_size: PAGE_SIZE as u32,
            total_pages: 1,
            catalog_root_page: INVALID_PAGE_ID,
            free_list_head: INVALID_PAGE_ID,
            free_page_count: 0,
            next_table_id: 1,
            generation: 1,
            checkpoint_lsn: 0,
            timeline_id: [0u8; 16],
            log_generation: 0,
            has_accounts: false,
        }
    }

    /// Sets `has_accounts` in an image of Page 0.
    pub(crate) fn mark_accounts(page: &mut [u8; PAGE_SIZE]) {
        page[108] = 1;
        stamp_page_checksum(page);
    }

    /// Serializes this Superblock into a checksummed 8 KiB Page 0 image with `header.lsn = checkpoint_lsn`.
    pub fn encode_page(&self) -> [u8; PAGE_SIZE] {
        self.encode_page_with_lsn(self.checkpoint_lsn)
    }

    /// Serializes this Superblock into a checksummed 8 KiB Page 0 image with an explicit `PageHeader::lsn`.
    pub fn encode_page_with_lsn(&self, page_lsn: u64) -> [u8; PAGE_SIZE] {
        let mut page = [0u8; PAGE_SIZE];
        let mut header = PageHeader::new(PageType::Superblock, 0);
        header.lsn = page_lsn;
        header.encode(&mut page);

        page[32..40].copy_from_slice(&self.magic);
        page[40..44].copy_from_slice(&self.format_version.to_le_bytes());
        page[44..48].copy_from_slice(&self.page_size.to_le_bytes());
        page[48..52].copy_from_slice(&self.total_pages.to_le_bytes());
        page[52..56].copy_from_slice(&self.catalog_root_page.to_le_bytes());
        page[56..60].copy_from_slice(&self.free_list_head.to_le_bytes());
        page[60..64].copy_from_slice(&self.free_page_count.to_le_bytes());
        page[64..68].copy_from_slice(&self.next_table_id.to_le_bytes());
        page[68..76].copy_from_slice(&self.generation.to_le_bytes());
        page[76..84].copy_from_slice(&self.checkpoint_lsn.to_le_bytes());
        page[84..100].copy_from_slice(&self.timeline_id);
        page[100..108].copy_from_slice(&self.log_generation.to_le_bytes());
        page[108] = u8::from(self.has_accounts);

        stamp_page_checksum(&mut page);
        page
    }

    /// Validates magic, version, page size, CRC32 checksum, and internal Superblock bounds
    /// without comparing `total_pages` against the backing file size (used during WAL recovery).
    pub fn decode_without_size_check(
        page: &[u8; PAGE_SIZE],
    ) -> Result<(Self, PageHeader), StorageError> {
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&page[32..40]);
        if magic != FILE_MAGIC {
            return Err(StorageError::InvalidMagic(magic));
        }

        let format_version = u32::from_le_bytes([page[40], page[41], page[42], page[43]]);
        if format_version != FORMAT_VERSION {
            return Err(StorageError::UnsupportedVersion(format_version));
        }

        let page_size = u32::from_le_bytes([page[44], page[45], page[46], page[47]]);
        if page_size != PAGE_SIZE as u32 {
            return Err(StorageError::UnsupportedPageSize(page_size));
        }

        let header = verify_page(page, 0)?;
        if header.page_type != PageType::Superblock {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!("expected Superblock page type, got {:?}", header.page_type),
            });
        }

        let total_pages = u32::from_le_bytes([page[48], page[49], page[50], page[51]]);
        let catalog_root_page = u32::from_le_bytes([page[52], page[53], page[54], page[55]]);
        let free_list_head = u32::from_le_bytes([page[56], page[57], page[58], page[59]]);
        let free_page_count = u32::from_le_bytes([page[60], page[61], page[62], page[63]]);
        let next_table_id = u32::from_le_bytes([page[64], page[65], page[66], page[67]]);
        let generation = u64::from_le_bytes([
            page[68], page[69], page[70], page[71], page[72], page[73], page[74], page[75],
        ]);
        let checkpoint_lsn = u64::from_le_bytes([
            page[76], page[77], page[78], page[79], page[80], page[81], page[82], page[83],
        ]);
        let mut timeline_id = [0u8; 16];
        timeline_id.copy_from_slice(&page[84..100]);
        let mut log_generation = [0u8; 8];
        log_generation.copy_from_slice(&page[100..108]);
        let log_generation = u64::from_le_bytes(log_generation);
        let has_accounts = page[108] != 0;

        if total_pages == 0 {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: "superblock total_pages is 0".to_owned(),
            });
        }
        if catalog_root_page >= total_pages {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "catalog_root_page ({catalog_root_page}) out of bounds (total_pages={total_pages})"
                ),
            });
        }
        if free_list_head >= total_pages {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "free_list_head ({free_list_head}) out of bounds (total_pages={total_pages})"
                ),
            });
        }
        if free_page_count >= total_pages {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "free_page_count ({free_page_count}) out of bounds (total_pages={total_pages})"
                ),
            });
        }
        if (free_list_head == INVALID_PAGE_ID) != (free_page_count == 0) {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "inconsistent free list metadata: head={free_list_head}, count={free_page_count}"
                ),
            });
        }
        if next_table_id == 0 {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: "superblock next_table_id must be >= 1".to_owned(),
            });
        }

        Ok((
            Self {
                magic,
                format_version,
                page_size,
                total_pages,
                catalog_root_page,
                free_list_head,
                free_page_count,
                next_table_id,
                generation,
                checkpoint_lsn,
                timeline_id,
                log_generation,
                has_accounts,
            },
            header,
        ))
    }

    /// Validates magic, version, page size, CRC32 checksum, and structural bounds of Page 0.
    pub fn decode_and_verify(
        page: &[u8; PAGE_SIZE],
        actual_page_count: u32,
    ) -> Result<Self, StorageError> {
        let (sb, _header) = Self::decode_without_size_check(page)?;
        if actual_page_count < sb.total_pages {
            return Err(StorageError::TruncatedFile {
                actual_bytes: u64::from(actual_page_count) * PAGE_SIZE as u64,
                expected_min_bytes: u64::from(sb.total_pages) * PAGE_SIZE as u64,
            });
        }
        if actual_page_count != sb.total_pages {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "superblock total_pages ({}) does not match backing store pages ({actual_page_count})",
                    sb.total_pages
                ),
            });
        }
        Ok(sb)
    }
}

/// Generates a random non-zero 128-bit database timeline identifier using the OS CSPRNG.
pub fn generate_timeline_id() -> [u8; 16] {
    let mut id = [0u8; 16];
    loop {
        getrandom::getrandom(&mut id).expect("OS CSPRNG unavailable while generating timeline_id");
        if id != [0u8; 16] {
            return id;
        }
    }
}

/// Generates a random non-zero 128-bit database timeline identifier guaranteed to differ from
/// `exclude`.
pub fn generate_distinct_timeline_id(exclude: Option<[u8; 16]>) -> [u8; 16] {
    loop {
        let id = generate_timeline_id();
        if Some(id) != exclude {
            return id;
        }
    }
}

/// Formats a 128-bit timeline identifier as 32 lowercase ASCII hexadecimal characters, returning
/// `None` when `id` is the all-zero legacy sentinel `[0u8; 16]`.
pub fn format_timeline_id_hex(id: [u8; 16]) -> Option<String> {
    use std::fmt::Write as _;

    if id == [0u8; 16] {
        return None;
    }
    let mut out = String::with_capacity(32);
    for b in id {
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses exactly 32 ASCII hexadecimal characters into a non-zero `[u8; 16]` timeline identifier,
/// failing closed with `StorageError::CorruptWal` on wrong length, invalid hex, or all-zero IDs.
pub fn parse_timeline_id_hex(s: &str) -> Result<[u8; 16], StorageError> {
    if s.len() != 32 || !s.is_ascii() {
        return Err(StorageError::CorruptWal(format!(
            "invalid timeline_id '{s}': expected 32 ASCII hex characters"
        )));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 16];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]).ok_or_else(|| {
            StorageError::CorruptWal(format!("invalid hex character in timeline_id '{s}'"))
        })?;
        let lo = hex_nibble(bytes[idx * 2 + 1]).ok_or_else(|| {
            StorageError::CorruptWal(format!("invalid hex character in timeline_id '{s}'"))
        })?;
        *slot = (hi << 4) | lo;
    }
    if out == [0u8; 16] {
        return Err(StorageError::CorruptWal(
            "invalid timeline_id: all-zero timeline_id is reserved for legacy databases".to_owned(),
        ));
    }
    Ok(out)
}

/// Encodes a signed `i8` into 1 byte whose lexicographic order equals signed ascending order.
pub const fn encode_i8_key(v: i8) -> [u8; 1] {
    [(v as u8) ^ 0x80]
}

/// Decodes a 1-byte sign-flipped `i8` key.
pub fn decode_i8_key(bytes: &[u8]) -> Result<i8, StorageError> {
    if bytes.len() != 1 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid i8 key length {} (expected 1)", bytes.len()),
        });
    }
    Ok((bytes[0] ^ 0x80) as i8)
}

/// Encodes a signed `i16` into 2 bytes whose lexicographic order equals signed ascending order.
pub const fn encode_i16_key(v: i16) -> [u8; 2] {
    ((v as u16) ^ 0x8000).to_be_bytes()
}

/// Decodes a 2-byte sign-flipped big-endian `i16` key.
pub fn decode_i16_key(bytes: &[u8]) -> Result<i16, StorageError> {
    if bytes.len() != 2 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid i16 key length {} (expected 2)", bytes.len()),
        });
    }
    Ok((u16::from_be_bytes([bytes[0], bytes[1]]) ^ 0x8000) as i16)
}

/// Encodes an unsigned `u16` into 2 big-endian bytes.
pub const fn encode_u16_key(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

/// Decodes a 2-byte big-endian unsigned `u16` key.
pub fn decode_u16_key(bytes: &[u8]) -> Result<u16, StorageError> {
    if bytes.len() != 2 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid u16 key length {} (expected 2)", bytes.len()),
        });
    }
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

/// Encodes an `f32` into 4 bytes whose lexicographic order matches total numeric order.
pub fn encode_f32_key(v: f32) -> [u8; 4] {
    let norm = normalize_f32(v);
    let bits = norm.to_bits();
    let ordered = if (bits & 0x8000_0000) != 0 {
        !bits
    } else {
        bits ^ 0x8000_0000
    };
    ordered.to_be_bytes()
}

/// Decodes a 4-byte order-preserving `f32` key.
pub fn decode_f32_key(bytes: &[u8]) -> Result<f32, StorageError> {
    if bytes.len() != 4 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid f32 key length {} (expected 4)", bytes.len()),
        });
    }
    let ordered = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let bits = if (ordered & 0x8000_0000) != 0 {
        ordered ^ 0x8000_0000
    } else {
        !ordered
    };
    Ok(f32::from_bits(bits))
}

/// Encodes a signed `i32` into 4 bytes whose lexicographic order equals signed ascending order.
pub const fn encode_i32_key(v: i32) -> [u8; 4] {
    ((v as u32) ^ 0x8000_0000).to_be_bytes()
}

/// Decodes a 4-byte sign-flipped big-endian `i32` key.
pub fn decode_i32_key(bytes: &[u8]) -> Result<i32, StorageError> {
    if bytes.len() != 4 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid i32 key length {} (expected 4)", bytes.len()),
        });
    }
    let raw = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    Ok((raw ^ 0x8000_0000) as i32)
}

/// Encodes a signed `i64` into 8 bytes whose lexicographic order equals signed ascending order.
pub const fn encode_i64_key(v: i64) -> [u8; 8] {
    ((v as u64) ^ 0x8000_0000_0000_0000).to_be_bytes()
}

/// Decodes an 8-byte sign-flipped big-endian `i64` key.
pub fn decode_i64_key(bytes: &[u8]) -> Result<i64, StorageError> {
    if bytes.len() != 8 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid i64 key length {} (expected 8)", bytes.len()),
        });
    }
    let raw = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    Ok((raw ^ 0x8000_0000_0000_0000) as i64)
}

/// Encodes a signed `i128` into 16 bytes whose lexicographic order equals signed ascending order.
pub const fn encode_i128_key(v: i128) -> [u8; 16] {
    ((v as u128) ^ (1u128 << 127)).to_be_bytes()
}

/// Decodes a 16-byte sign-flipped big-endian `i128` key.
#[inline]
pub fn decode_i128_key(bytes: &[u8]) -> Result<i128, StorageError> {
    if bytes.len() != 16 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid i128 key length {} (expected 16)", bytes.len()),
        });
    }
    let arr: [u8; 16] = bytes.try_into().expect("16 bytes");
    let raw = u128::from_be_bytes(arr);
    Ok((raw ^ (1u128 << 127)) as i128)
}

/// Encodes an unsigned 64-bit RowID in big-endian byte order for heap/RowID tables.
pub const fn encode_u64_key(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

/// Decodes an 8-byte big-endian unsigned RowID key.
pub fn decode_u64_key(bytes: &[u8]) -> Result<u64, StorageError> {
    if bytes.len() != 8 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid u64 key length {} (expected 8)", bytes.len()),
        });
    }
    Ok(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

/// Encodes an `f64` into 8 bytes whose lexicographic order matches total numeric order.
pub fn encode_f64_key(v: f64) -> [u8; 8] {
    let norm = if v == 0.0 { 0.0 } else { v };
    let bits = norm.to_bits();
    let ordered = if (bits & 0x8000_0000_0000_0000) != 0 {
        !bits
    } else {
        bits ^ 0x8000_0000_0000_0000
    };
    ordered.to_be_bytes()
}

/// Decodes an 8-byte order-preserving `f64` key.
pub fn decode_f64_key(bytes: &[u8]) -> Result<f64, StorageError> {
    if bytes.len() != 8 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid f64 key length {} (expected 8)", bytes.len()),
        });
    }
    let ordered = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let bits = if (ordered & 0x8000_0000_0000_0000) != 0 {
        ordered ^ 0x8000_0000_0000_0000
    } else {
        !ordered
    };
    Ok(f64::from_bits(bits))
}

/// Appends an order-preserving escaped arbitrary byte slice terminated by `0x00 0x00`
/// (literal `0x00` bytes are escaped as `0x00 0x01`).
pub fn encode_escaped_bytes(out: &mut Vec<u8>, data: &[u8]) {
    for &b in data {
        if b == 0x00 {
            out.push(0x00);
            out.push(0x01);
        } else {
            out.push(b);
        }
    }
    out.push(0x00);
    out.push(0x00);
}

/// Decodes a `0x00 0x00`-terminated order-preserving escaped byte slice starting at `*pos`.
pub fn decode_escaped_bytes(bytes: &[u8], pos: &mut usize) -> Result<Box<[u8]>, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    let mut raw = Vec::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        if b == 0x00 {
            let next = *bytes
                .get(*pos)
                .ok_or_else(|| corrupt("truncated escape sequence in index bytes".to_owned()))?;
            *pos += 1;
            match next {
                0x00 => return Ok(raw.into_boxed_slice()),
                0x01 => raw.push(0x00),
                other => {
                    return Err(corrupt(format!(
                        "invalid escape byte 0x{other:02x} in index bytes"
                    )));
                }
            }
        } else {
            raw.push(b);
        }
    }
    Err(corrupt(
        "unterminated escaped byte slice in index key".to_owned(),
    ))
}

/// Appends an order-preserving escaped UTF-8 string terminated by `0x00 0x00`
/// (literal `0x00` bytes are escaped as `0x00 0x01`).
pub fn encode_escaped_str(out: &mut Vec<u8>, s: &str) {
    encode_escaped_bytes(out, s.as_bytes());
}

/// Decodes a `0x00 0x00`-terminated order-preserving escaped UTF-8 string starting at `*pos`.
pub fn decode_escaped_str(bytes: &[u8], pos: &mut usize) -> Result<String, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    let mut raw = Vec::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        *pos += 1;
        if b == 0x00 {
            let next = *bytes
                .get(*pos)
                .ok_or_else(|| corrupt("truncated escape sequence in index string".to_owned()))?;
            *pos += 1;
            match next {
                0x00 => {
                    return String::from_utf8(raw)
                        .map_err(|err| corrupt(format!("invalid UTF-8 in index key: {err}")));
                }
                0x01 => raw.push(0x00),
                other => {
                    return Err(corrupt(format!(
                        "invalid escape byte 0x{other:02x} in index string"
                    )));
                }
            }
        } else {
            raw.push(b);
        }
    }
    Err(corrupt(
        "unterminated escaped string in index key".to_owned(),
    ))
}

/// A `DATETIME`-shaped value of a column of type `col_type` as stored: `TIMESTAMP` is kept in UTC.
#[inline]
fn stored_us(col_type: ColumnType, us: i64) -> i64 {
    if col_type == ColumnType::Timestamp {
        us.saturating_sub(crate::stmt_env::tz_offset_us())
    } else {
        us
    }
}

/// A stored `DATETIME`-shaped value of a column of type `col_type` in the session's time zone.
#[inline]
pub(crate) fn session_us(col_type: ColumnType, us: i64) -> i64 {
    if col_type == ColumnType::Timestamp {
        us.saturating_add(crate::stmt_env::tz_offset_us())
    } else {
        us
    }
}

/// Appends one null-prefixed, lexicographically order-preserving index column value.
pub fn encode_index_col(
    out: &mut Vec<u8>,
    col: &ColumnDef,
    val: &Value,
) -> Result<(), StorageError> {
    encode_index_col_with_prefix(out, col.col_type, col.collation, val, None)
}

/// Appends one null-prefixed, lexicographically order-preserving index key part value,
/// applying Unicode character truncation for text types or byte truncation for binary/BLOB types
/// when `prefix_len` is `Some(n)`.
pub fn encode_index_col_with_prefix(
    out: &mut Vec<u8>,
    col_type: ColumnType,
    collation: Collation,
    val: &Value,
    prefix_len: Option<u32>,
) -> Result<(), StorageError> {
    if matches!(val, Value::Null) {
        out.push(INDEX_NULL_PREFIX);
        return Ok(());
    }
    if prefix_len.is_some()
        && !matches!(
            col_type,
            ColumnType::Char(_)
                | ColumnType::Varchar(_)
                | ColumnType::Text
                | ColumnType::VarBinary(_)
                | ColumnType::Binary(_)
                | ColumnType::Blob
        )
    {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("prefix length is not supported for index key type {col_type:?}"),
        });
    }
    match (col_type, val) {
        (ColumnType::TinyInt, Value::TinyInt(v)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_i8_key(*v));
            Ok(())
        }
        (ColumnType::SmallInt, Value::SmallInt(v)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_i16_key(*v));
            Ok(())
        }
        (ColumnType::MediumInt | ColumnType::Int, Value::Int(v)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_i32_key(*v));
            Ok(())
        }
        (ColumnType::BigInt, Value::BigInt(v)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_i64_key(*v));
            Ok(())
        }
        (
            ColumnType::TinyIntUnsigned
            | ColumnType::SmallIntUnsigned
            | ColumnType::MediumIntUnsigned
            | ColumnType::IntUnsigned
            | ColumnType::BigIntUnsigned,
            Value::UInt(v),
        ) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_u64_key(*v));
            Ok(())
        }
        (ColumnType::Float, Value::Float32(v)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_f32_key(*v));
            Ok(())
        }
        (ColumnType::Double, Value::Float(v)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_f64_key(*v));
            Ok(())
        }
        (ColumnType::Decimal { precision, scale }, Value::Decimal(d)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            decimal_codec::append_key(out, *d, precision, scale)
        }
        (ColumnType::Date, Value::Date(days)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_i32_key(*days));
            Ok(())
        }
        (ColumnType::DateTime | ColumnType::Timestamp, Value::DateTime(us)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_i64_key(stored_us(col_type, *us)));
            Ok(())
        }
        (ColumnType::Time, Value::Time(us)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_i64_key(*us));
            Ok(())
        }
        (ColumnType::Year, Value::Year(y)) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_u16_key(*y));
            Ok(())
        }
        (ColumnType::Bit(_), Value::Bit { value, .. }) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_u64_key(*value));
            Ok(())
        }
        (ColumnType::Enum, Value::Enum { idx, .. }) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_u16_key(*idx));
            Ok(())
        }
        (ColumnType::Set, Value::Set { bits, .. }) => {
            out.push(INDEX_NON_NULL_PREFIX);
            out.extend_from_slice(&encode_u64_key(*bits));
            Ok(())
        }
        (ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text, Value::Text(s)) => {
            let truncated = match prefix_len {
                Some(n) => {
                    let end = s
                        .char_indices()
                        .nth(n as usize)
                        .map_or(s.len(), |(idx, _)| idx);
                    &s[..end]
                }
                None => s.as_str(),
            };
            out.push(INDEX_NON_NULL_PREFIX);
            let key = text_key(collation, truncated, chars(col_type, prefix_len));
            encode_escaped_bytes(out, key.as_ref());
            Ok(())
        }
        (ColumnType::VarBinary(_) | ColumnType::Binary(_), Value::Bytes(b)) => {
            let truncated = match prefix_len {
                Some(n) => &b[..b.len().min(n as usize)],
                None => b.as_ref(),
            };
            out.push(INDEX_NON_NULL_PREFIX);
            encode_escaped_bytes(out, truncated);
            Ok(())
        }
        (ColumnType::Blob, Value::Bytes(b)) if prefix_len.is_some() => {
            let n = prefix_len.expect("checked is_some") as usize;
            out.push(INDEX_NON_NULL_PREFIX);
            encode_escaped_bytes(out, &b[..b.len().min(n)]);
            Ok(())
        }
        (_, other) => Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "index column value {other:?} does not match expected type {col_type:?}"
            ),
        }),
    }
}

/// Decodes one null-prefixed index column value starting at `*pos`.
pub fn decode_index_col(
    bytes: &[u8],
    pos: &mut usize,
    col: &ColumnDef,
) -> Result<Value, StorageError> {
    decode_index_col_typed(
        bytes,
        pos,
        col.col_type,
        col.collation,
        &col.enum_values,
        false,
    )
}

/// Decodes one null-prefixed index key part value starting at `*pos`, optionally allowing
/// prefix-truncated `BLOB` values.
pub fn decode_index_col_typed(
    bytes: &[u8],
    pos: &mut usize,
    col_type: ColumnType,
    collation: Collation,
    enum_values: &[String],
    allow_blob_prefix: bool,
) -> Result<Value, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    let tag = *bytes
        .get(*pos)
        .ok_or_else(|| corrupt("truncated null prefix in index key".to_owned()))?;
    *pos += 1;
    match tag {
        INDEX_NULL_PREFIX => Ok(Value::Null),
        INDEX_NON_NULL_PREFIX => match col_type {
            ColumnType::TinyInt => {
                let end = pos.checked_add(1).ok_or_else(|| {
                    corrupt("offset overflow decoding TINYINT index col".to_owned())
                })?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated TINYINT in index key".to_owned()))?;
                *pos = end;
                Ok(Value::TinyInt(decode_i8_key(slice)?))
            }
            ColumnType::SmallInt => {
                let end = pos.checked_add(2).ok_or_else(|| {
                    corrupt("offset overflow decoding SMALLINT index col".to_owned())
                })?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated SMALLINT in index key".to_owned()))?;
                *pos = end;
                Ok(Value::SmallInt(decode_i16_key(slice)?))
            }
            ColumnType::MediumInt | ColumnType::Int => {
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow decoding INT index col".to_owned()))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated INT in index key".to_owned()))?;
                *pos = end;
                Ok(Value::Int(decode_i32_key(slice)?))
            }
            ColumnType::BigInt => {
                let end = pos.checked_add(8).ok_or_else(|| {
                    corrupt("offset overflow decoding BIGINT index col".to_owned())
                })?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated BIGINT in index key".to_owned()))?;
                *pos = end;
                Ok(Value::BigInt(decode_i64_key(slice)?))
            }
            ColumnType::TinyIntUnsigned
            | ColumnType::SmallIntUnsigned
            | ColumnType::MediumIntUnsigned
            | ColumnType::IntUnsigned
            | ColumnType::BigIntUnsigned => {
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow decoding UINT index col".to_owned()))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated UINT in index key".to_owned()))?;
                *pos = end;
                Ok(Value::UInt(decode_u64_key(slice)?))
            }
            ColumnType::Float => {
                let end = pos.checked_add(4).ok_or_else(|| {
                    corrupt("offset overflow decoding FLOAT index col".to_owned())
                })?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated FLOAT in index key".to_owned()))?;
                *pos = end;
                Ok(Value::float32(decode_f32_key(slice)?))
            }
            ColumnType::Double => {
                let end = pos.checked_add(8).ok_or_else(|| {
                    corrupt("offset overflow decoding DOUBLE index col".to_owned())
                })?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated DOUBLE in index key".to_owned()))?;
                *pos = end;
                Ok(Value::float(decode_f64_key(slice)?))
            }
            ColumnType::Decimal { precision, scale } => {
                let len = decimal_codec::key_len(precision);
                let end = pos.checked_add(len).ok_or_else(|| {
                    corrupt("offset overflow decoding DECIMAL index col".to_owned())
                })?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated DECIMAL in index key".to_owned()))?;
                *pos = end;
                if let Some(number) = decimal_codec::narrow_key(slice, precision) {
                    return Ok(Value::Decimal(DecimalVal::new(number, scale)));
                }
                Ok(Value::Decimal(decimal_codec::read_key(
                    slice, precision, scale,
                )?))
            }
            ColumnType::Date => {
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow decoding DATE index col".to_owned()))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated DATE in index key".to_owned()))?;
                *pos = end;
                Ok(Value::Date(decode_i32_key(slice)?))
            }
            ColumnType::DateTime | ColumnType::Timestamp => {
                let end = pos.checked_add(8).ok_or_else(|| {
                    corrupt("offset overflow decoding DATETIME index col".to_owned())
                })?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated DATETIME in index key".to_owned()))?;
                *pos = end;
                Ok(Value::DateTime(session_us(
                    col_type,
                    decode_i64_key(slice)?,
                )))
            }
            ColumnType::Time => {
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow decoding TIME index col".to_owned()))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated TIME in index key".to_owned()))?;
                *pos = end;
                Ok(Value::Time(decode_i64_key(slice)?))
            }
            ColumnType::Year => {
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| corrupt("offset overflow decoding YEAR index col".to_owned()))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated YEAR in index key".to_owned()))?;
                *pos = end;
                Ok(Value::Year(decode_u16_key(slice)?))
            }
            ColumnType::Bit(width) => {
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow decoding BIT index col".to_owned()))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated BIT in index key".to_owned()))?;
                *pos = end;
                Ok(Value::Bit {
                    value: decode_u64_key(slice)?,
                    width,
                })
            }
            ColumnType::Enum => {
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| corrupt("offset overflow decoding ENUM index col".to_owned()))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated ENUM in index key".to_owned()))?;
                *pos = end;
                let idx = decode_u16_key(slice)?;
                Ok(Value::Enum {
                    idx,
                    label: reconstruct_enum_label(enum_values, idx),
                })
            }
            ColumnType::Set => {
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow decoding SET index col".to_owned()))?;
                let slice = bytes
                    .get(*pos..end)
                    .ok_or_else(|| corrupt("truncated SET in index key".to_owned()))?;
                *pos = end;
                let bits = decode_u64_key(slice)?;
                Ok(Value::Set {
                    bits,
                    label: reconstruct_set_label(enum_values, bits),
                })
            }
            ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text => {
                if collation.is_binary() {
                    Ok(Value::Text(decode_escaped_str(bytes, pos)?))
                } else {
                    // Non-binary collated keys are lossy sort keys; callers must disable covering scans
                    // and fetch primary rows. Advance past the escaped byte sequence cleanly.
                    let _ = decode_escaped_bytes(bytes, pos)?;
                    Ok(Value::Text(String::new()))
                }
            }
            ColumnType::VarBinary(_) | ColumnType::Binary(_) => {
                Ok(Value::Bytes(decode_escaped_bytes(bytes, pos)?))
            }
            ColumnType::Blob if allow_blob_prefix => {
                Ok(Value::Bytes(decode_escaped_bytes(bytes, pos)?))
            }
            ColumnType::Json | ColumnType::Blob => Err(corrupt(format!(
                "non-indexable column type {col_type:?} in index key"
            ))),
        },
        other => Err(corrupt(format!(
            "invalid null-prefix tag 0x{other:02x} in index key"
        ))),
    }
}

/// Returns the leading encoded column byte slice (including its null-prefix byte) from a secondary
/// index key without allocating or decoding `Value`s. Used for tie-group top-K pushdown.
pub fn leading_index_col_slice(bytes: &[u8], col_type: ColumnType) -> Result<&[u8], StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    let tag = *bytes
        .first()
        .ok_or_else(|| corrupt("empty secondary index key".to_owned()))?;
    match tag {
        INDEX_NULL_PREFIX => Ok(&bytes[..1]),
        INDEX_NON_NULL_PREFIX => match col_type {
            ColumnType::TinyInt => bytes
                .get(..2)
                .ok_or_else(|| corrupt("truncated TINYINT leading index column".to_owned())),
            ColumnType::SmallInt | ColumnType::Year | ColumnType::Enum => bytes
                .get(..3)
                .ok_or_else(|| corrupt("truncated 2B leading index column".to_owned())),
            ColumnType::MediumInt | ColumnType::Int | ColumnType::Float | ColumnType::Date => bytes
                .get(..5)
                .ok_or_else(|| corrupt("truncated 4B leading index column".to_owned())),
            ColumnType::BigInt
            | ColumnType::TinyIntUnsigned
            | ColumnType::SmallIntUnsigned
            | ColumnType::MediumIntUnsigned
            | ColumnType::IntUnsigned
            | ColumnType::BigIntUnsigned
            | ColumnType::Double
            | ColumnType::DateTime
            | ColumnType::Timestamp
            | ColumnType::Time
            | ColumnType::Bit(_)
            | ColumnType::Set => bytes
                .get(..9)
                .ok_or_else(|| corrupt("truncated 8B leading index column".to_owned())),
            ColumnType::Decimal { precision, .. } => bytes
                .get(..1 + decimal_codec::key_len(precision))
                .ok_or_else(|| corrupt("truncated DECIMAL leading index column".to_owned())),
            ColumnType::Char(_)
            | ColumnType::Varchar(_)
            | ColumnType::Text
            | ColumnType::VarBinary(_)
            | ColumnType::Binary(_)
            | ColumnType::Blob => {
                let mut pos = 1usize;
                while pos < bytes.len() {
                    if bytes[pos] == 0x00 {
                        let next = *bytes.get(pos + 1).ok_or_else(|| {
                            corrupt("truncated escape in leading index string".to_owned())
                        })?;
                        pos += 2;
                        if next == 0x00 {
                            return Ok(&bytes[..pos]);
                        }
                        if next != 0x01 {
                            return Err(corrupt(format!(
                                "invalid escape byte 0x{next:02x} in leading index string"
                            )));
                        }
                    } else {
                        pos += 1;
                    }
                }
                Err(corrupt("unterminated leading index string".to_owned()))
            }
            ColumnType::Json => Err(corrupt(format!(
                "non-indexable leading index column type {col_type:?}"
            ))),
        },
        other => Err(corrupt(format!(
            "invalid null-prefix tag 0x{other:02x} in leading index key"
        ))),
    }
}

/// Encodes a non-null primary key value into a self-delimiting suffix for Clustered secondary indexes.
pub fn encode_pk_locator(
    out: &mut Vec<u8>,
    pk_col: &ColumnDef,
    pk_val: &Value,
) -> Result<(), StorageError> {
    let pk_type = pk_col.col_type;
    match (pk_type, pk_val) {
        (ColumnType::TinyInt, Value::TinyInt(v)) => {
            out.extend_from_slice(&encode_i8_key(*v));
            Ok(())
        }
        (ColumnType::SmallInt, Value::SmallInt(v)) => {
            out.extend_from_slice(&encode_i16_key(*v));
            Ok(())
        }
        (ColumnType::MediumInt | ColumnType::Int, Value::Int(v)) => {
            out.extend_from_slice(&encode_i32_key(*v));
            Ok(())
        }
        (ColumnType::BigInt, Value::BigInt(v)) => {
            out.extend_from_slice(&encode_i64_key(*v));
            Ok(())
        }
        (
            ColumnType::TinyIntUnsigned
            | ColumnType::SmallIntUnsigned
            | ColumnType::MediumIntUnsigned
            | ColumnType::IntUnsigned
            | ColumnType::BigIntUnsigned,
            Value::UInt(v),
        ) => {
            out.extend_from_slice(&encode_u64_key(*v));
            Ok(())
        }
        (ColumnType::Float, Value::Float32(v)) => {
            out.extend_from_slice(&encode_f32_key(*v));
            Ok(())
        }
        (ColumnType::Double, Value::Float(v)) => {
            out.extend_from_slice(&encode_f64_key(*v));
            Ok(())
        }
        (ColumnType::Decimal { precision, scale }, Value::Decimal(d)) => {
            decimal_codec::append_key(out, *d, precision, scale)
        }
        (ColumnType::Date, Value::Date(days)) => {
            out.extend_from_slice(&encode_i32_key(*days));
            Ok(())
        }
        (ColumnType::DateTime | ColumnType::Timestamp, Value::DateTime(us)) => {
            out.extend_from_slice(&encode_i64_key(stored_us(pk_col.col_type, *us)));
            Ok(())
        }
        (ColumnType::Time, Value::Time(us)) => {
            out.extend_from_slice(&encode_i64_key(*us));
            Ok(())
        }
        (ColumnType::Year, Value::Year(y)) => {
            out.extend_from_slice(&encode_u16_key(*y));
            Ok(())
        }
        (ColumnType::Bit(_), Value::Bit { value, .. }) => {
            out.extend_from_slice(&encode_u64_key(*value));
            Ok(())
        }
        (ColumnType::Enum, Value::Enum { idx, .. }) => {
            out.extend_from_slice(&encode_u16_key(*idx));
            Ok(())
        }
        (ColumnType::Set, Value::Set { bits, .. }) => {
            out.extend_from_slice(&encode_u64_key(*bits));
            Ok(())
        }
        (ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text, Value::Text(s)) => {
            let key = pk_col.collation.sort_key(s);
            encode_escaped_bytes(out, key.as_ref());
            Ok(())
        }
        (ColumnType::VarBinary(_) | ColumnType::Binary(_), Value::Bytes(b)) => {
            encode_escaped_bytes(out, b);
            Ok(())
        }
        _ => Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid clustered PK locator value {pk_val:?} for {pk_type:?}"),
        }),
    }
}

/// Decodes a clustered primary key locator back into `(decoded_pk_value, raw_primary_tree_key)`.
pub fn decode_pk_locator<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    pk_col: &ColumnDef,
) -> Result<(Value, Cow<'a, [u8]>), StorageError> {
    let pk_type = pk_col.col_type;
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    match pk_type {
        ColumnType::TinyInt => {
            let end = pos
                .checked_add(1)
                .ok_or_else(|| corrupt("offset overflow decoding TINYINT PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated TINYINT PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::TinyInt(decode_i8_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::SmallInt => {
            let end = pos.checked_add(2).ok_or_else(|| {
                corrupt("offset overflow decoding SMALLINT PK locator".to_owned())
            })?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated SMALLINT PK locator".to_owned()))?;
            *pos = end;
            Ok((
                Value::SmallInt(decode_i16_key(slice)?),
                Cow::Borrowed(slice),
            ))
        }
        ColumnType::MediumInt | ColumnType::Int => {
            let end = pos
                .checked_add(4)
                .ok_or_else(|| corrupt("offset overflow decoding INT PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated INT PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::Int(decode_i32_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::BigInt => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| corrupt("offset overflow decoding BIGINT PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated BIGINT PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::BigInt(decode_i64_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::TinyIntUnsigned
        | ColumnType::SmallIntUnsigned
        | ColumnType::MediumIntUnsigned
        | ColumnType::IntUnsigned
        | ColumnType::BigIntUnsigned => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| corrupt("offset overflow decoding UINT PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated UINT PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::UInt(decode_u64_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::Float => {
            let end = pos
                .checked_add(4)
                .ok_or_else(|| corrupt("offset overflow decoding FLOAT PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated FLOAT PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::float32(decode_f32_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::Double => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| corrupt("offset overflow decoding DOUBLE PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated DOUBLE PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::float(decode_f64_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::Decimal { precision, scale } => {
            let end = pos
                .checked_add(decimal_codec::key_len(precision))
                .ok_or_else(|| corrupt("offset overflow decoding DECIMAL PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated DECIMAL PK locator".to_owned()))?;
            *pos = end;
            Ok((
                Value::Decimal(decimal_codec::read_key(slice, precision, scale)?),
                Cow::Borrowed(slice),
            ))
        }
        ColumnType::Date => {
            let end = pos
                .checked_add(4)
                .ok_or_else(|| corrupt("offset overflow decoding DATE PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated DATE PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::Date(decode_i32_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::DateTime | ColumnType::Timestamp => {
            let end = pos.checked_add(8).ok_or_else(|| {
                corrupt("offset overflow decoding DATETIME PK locator".to_owned())
            })?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated DATETIME PK locator".to_owned()))?;
            *pos = end;
            Ok((
                Value::DateTime(session_us(pk_col.col_type, decode_i64_key(slice)?)),
                Cow::Borrowed(slice),
            ))
        }
        ColumnType::Time => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| corrupt("offset overflow decoding TIME PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated TIME PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::Time(decode_i64_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::Year => {
            let end = pos
                .checked_add(2)
                .ok_or_else(|| corrupt("offset overflow decoding YEAR PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated YEAR PK locator".to_owned()))?;
            *pos = end;
            Ok((Value::Year(decode_u16_key(slice)?), Cow::Borrowed(slice)))
        }
        ColumnType::Bit(width) => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| corrupt("offset overflow decoding BIT PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated BIT PK locator".to_owned()))?;
            *pos = end;
            Ok((
                Value::Bit {
                    value: decode_u64_key(slice)?,
                    width,
                },
                Cow::Borrowed(slice),
            ))
        }
        ColumnType::Enum => {
            let end = pos
                .checked_add(2)
                .ok_or_else(|| corrupt("offset overflow decoding ENUM PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated ENUM PK locator".to_owned()))?;
            *pos = end;
            let idx = decode_u16_key(slice)?;
            Ok((
                Value::Enum {
                    idx,
                    label: reconstruct_enum_label(&pk_col.enum_values, idx),
                },
                Cow::Borrowed(slice),
            ))
        }
        ColumnType::Set => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| corrupt("offset overflow decoding SET PK locator".to_owned()))?;
            let slice = bytes
                .get(*pos..end)
                .ok_or_else(|| corrupt("truncated SET PK locator".to_owned()))?;
            *pos = end;
            let bits = decode_u64_key(slice)?;
            Ok((
                Value::Set {
                    bits,
                    label: reconstruct_set_label(&pk_col.enum_values, bits),
                },
                Cow::Borrowed(slice),
            ))
        }
        ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text => {
            // Clustered text/char PKs always have binary collation (`select_layout_mode` enforces RowId otherwise).
            let s = decode_escaped_str(bytes, pos)?;
            let raw = s.as_bytes().to_vec();
            Ok((Value::Text(s), Cow::Owned(raw)))
        }
        ColumnType::VarBinary(_) | ColumnType::Binary(_) => {
            let b = decode_escaped_bytes(bytes, pos)?;
            let raw = b.to_vec();
            Ok((Value::Bytes(b), Cow::Owned(raw)))
        }
        ColumnType::Json | ColumnType::Blob => Err(corrupt(format!(
            "non-indexable PK locator type {pk_type:?}"
        ))),
    }
}

/// Encodes the secondary index column prefix `(c1, c2, ...)` and reports whether any column is NULL.
pub fn encode_index_prefix(
    row: &[Value],
    columns: &[ColumnDef],
    idx_cols: &[usize],
) -> Result<(Vec<u8>, bool), StorageError> {
    let mut out = Vec::with_capacity(idx_cols.len() * 10);
    let mut has_null = false;
    for &col_idx in idx_cols {
        let val = &row[col_idx];
        if matches!(val, Value::Null) {
            has_null = true;
        }
        encode_index_col(&mut out, &columns[col_idx], val)?;
    }
    Ok((out, has_null))
}

/// Returns the smallest byte slice strictly greater than every key that begins with `prefix`,
/// or `None` if `prefix` consists solely of `0xFF` bytes (or is empty).
pub fn next_prefix_key(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut out = prefix.to_vec();
    while let Some(&last) = out.last() {
        if last == 0xFF {
            out.pop();
        } else {
            let len = out.len();
            out[len - 1] = last + 1;
            return Some(out);
        }
    }
    None
}

/// Row locator stored at the tail of every secondary index B+ tree key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedLocator {
    /// Clustered table PK: decoded PK value + raw primary B+ tree key bytes.
    Clustered { pk_val: Value, raw_pk: Vec<u8> },
    /// RowID table 8-byte generation-tagged RowID + its big-endian 8-byte primary tree key.
    RowId { row_id: u64, raw_key: [u8; 8] },
}

/// Decodes a complete secondary index key back into `(indexed_col_values, locator)`.
pub fn decode_secondary_index_key(
    bytes: &[u8],
    columns: &[ColumnDef],
    idx_cols: &[usize],
    clustered_pk_col: Option<&ColumnDef>,
) -> Result<(Vec<Value>, DecodedLocator), StorageError> {
    let mut pos = 0usize;
    let mut vals = Vec::with_capacity(idx_cols.len());
    for &col_idx in idx_cols {
        vals.push(decode_index_col(bytes, &mut pos, &columns[col_idx])?);
    }
    let locator = match clustered_pk_col {
        Some(pk_col) => {
            let (pk_val, raw_pk) = decode_pk_locator(bytes, &mut pos, pk_col)?;
            DecodedLocator::Clustered {
                pk_val,
                raw_pk: raw_pk.into_owned(),
            }
        }
        None => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: "offset overflow decoding RowID locator".to_owned(),
                })?;
            let slice = bytes
                .get(pos..end)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: "truncated RowID locator in secondary index key".to_owned(),
                })?;
            pos = end;
            let row_id = decode_u64_key(slice)?;
            let mut raw_key = [0u8; 8];
            raw_key.copy_from_slice(slice);
            DecodedLocator::RowId { row_id, raw_key }
        }
    };
    if pos != bytes.len() {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "trailing {} bytes in secondary index key",
                bytes.len() - pos
            ),
        });
    }
    Ok((vals, locator))
}

/// Puts the column values that a secondary index key holds into their places in `row`: those of the
/// index, and the primary key of a clustered table.
pub fn decode_index_row(
    bytes: &[u8],
    columns: &[ColumnDef],
    idx_cols: &[usize],
    clustered_pk: Option<usize>,
    row: &mut [Value],
) -> Result<(), StorageError> {
    let mut pos = 0usize;
    for &col_idx in idx_cols {
        row[col_idx] = decode_index_col(bytes, &mut pos, &columns[col_idx])?;
    }
    if let Some(pk) = clustered_pk {
        row[pk] = decode_pk_locator(bytes, &mut pos, &columns[pk])?.0;
    }
    Ok(())
}

/// Decodes a complete secondary index key using `IndexDef::key_parts` (handling plain, prefix,
/// `BLOB(N)`, and functional/expression key parts).
pub fn decode_secondary_index_key_for_def(
    bytes: &[u8],
    columns: &[ColumnDef],
    idx: &IndexDef,
    clustered_pk_col: Option<&ColumnDef>,
) -> Result<(Vec<Value>, DecodedLocator), StorageError> {
    if idx.is_plain_col_index() {
        return decode_secondary_index_key(bytes, columns, &idx.columns, clustered_pk_col);
    }
    let mut pos = 0usize;
    let mut vals = Vec::with_capacity(idx.key_parts.len());
    for part in &idx.key_parts {
        match part {
            IndexKeyPart::Column {
                col_idx,
                prefix_len,
            } => {
                let col = &columns[*col_idx];
                vals.push(decode_index_col_typed(
                    bytes,
                    &mut pos,
                    col.col_type,
                    col.collation,
                    &col.enum_values,
                    prefix_len.is_some(),
                )?);
            }
            IndexKeyPart::Expr {
                inferred_type,
                collation,
                ..
            } => {
                vals.push(decode_index_col_typed(
                    bytes,
                    &mut pos,
                    *inferred_type,
                    *collation,
                    &[],
                    false,
                )?);
            }
        }
    }
    let locator = match clustered_pk_col {
        Some(pk_col) => {
            let (pk_val, raw_pk) = decode_pk_locator(bytes, &mut pos, pk_col)?;
            DecodedLocator::Clustered {
                pk_val,
                raw_pk: raw_pk.into_owned(),
            }
        }
        None => {
            let end = pos
                .checked_add(8)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: "offset overflow decoding RowID locator".to_owned(),
                })?;
            let slice = bytes
                .get(pos..end)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: "truncated RowID locator in secondary index key".to_owned(),
                })?;
            pos = end;
            let row_id = decode_u64_key(slice)?;
            let mut raw_key = [0u8; 8];
            raw_key.copy_from_slice(slice);
            DecodedLocator::RowId { row_id, raw_key }
        }
    };
    if pos != bytes.len() {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "trailing {} bytes in secondary index key",
                bytes.len() - pos
            ),
        });
    }
    Ok((vals, locator))
}

/// Encodes a typed row into an explicit little-endian self-describing byte vector.
pub fn encode_row(values: &[Value]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_row_into(&mut out, values);
    out
}

/// [`encode_row`] behind what `out` already holds, for a buffer that takes many rows.
pub(super) fn encode_row_into(out: &mut Vec<u8>, values: &[Value]) {
    let mut approx = 3usize;
    for v in values {
        approx += match v {
            Value::Null => 1,
            Value::TinyInt(_) => 2,
            Value::SmallInt(_) | Value::Year(_) | Value::Enum { .. } => 3,
            Value::Int(_) | Value::Float32(_) | Value::Date(_) => 5,
            Value::BigInt(_)
            | Value::UInt(_)
            | Value::Float(_)
            | Value::DateTime(_)
            | Value::Time(_)
            | Value::Set { .. } => 9,
            Value::Bit { .. } => 10,
            Value::Decimal(d) if decimal_codec::is_long(*d) => 1 + LONG_LEN,
            Value::Decimal(_) => 1 + SHORT_LEN,
            Value::Text(s) => 5 + s.len(),
            Value::Json(s) => 5 + s.len(),
            Value::Bytes(b) => 5 + b.len(),
        };
    }
    out.reserve(approx);
    out.push(ROW_FORMAT_VERSION);
    let count = u16::try_from(values.len()).expect("column count fits u16");
    out.extend_from_slice(&count.to_le_bytes());

    for val in values {
        match val {
            Value::Null => out.push(VALUE_TAG_NULL),
            Value::TinyInt(v) => {
                out.push(VALUE_TAG_TINYINT);
                out.push(*v as u8);
            }
            Value::SmallInt(v) => {
                out.push(VALUE_TAG_SMALLINT);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Value::Int(v) => {
                out.push(VALUE_TAG_INT);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Value::BigInt(v) => {
                out.push(VALUE_TAG_BIGINT);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Value::UInt(v) => {
                out.push(VALUE_TAG_UINT);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Value::Float32(v) => {
                out.push(VALUE_TAG_FLOAT32);
                out.extend_from_slice(&normalize_f32(*v).to_bits().to_le_bytes());
            }
            Value::Float(v) => {
                out.push(VALUE_TAG_FLOAT);
                out.extend_from_slice(&normalize_f64(*v).to_bits().to_le_bytes());
            }
            Value::Decimal(d) => {
                out.push(if decimal_codec::is_long(*d) {
                    VALUE_TAG_LONG_DECIMAL
                } else {
                    VALUE_TAG_DECIMAL
                });
                decimal_codec::append(out, *d);
            }
            Value::Date(days) => {
                out.push(VALUE_TAG_DATE);
                out.extend_from_slice(&days.to_le_bytes());
            }
            Value::DateTime(us) => {
                out.push(VALUE_TAG_DATETIME);
                out.extend_from_slice(&us.to_le_bytes());
            }
            Value::Time(us) => {
                out.push(VALUE_TAG_TIME);
                out.extend_from_slice(&us.to_le_bytes());
            }
            Value::Year(y) => {
                out.push(VALUE_TAG_YEAR);
                out.extend_from_slice(&y.to_le_bytes());
            }
            Value::Bit { value, width } => {
                out.push(VALUE_TAG_BIT);
                out.push(*width);
                out.extend_from_slice(&value.to_le_bytes());
            }
            Value::Enum { idx, .. } => {
                out.push(VALUE_TAG_ENUM);
                out.extend_from_slice(&idx.to_le_bytes());
            }
            Value::Set { bits, .. } => {
                out.push(VALUE_TAG_SET);
                out.extend_from_slice(&bits.to_le_bytes());
            }
            Value::Text(s) => {
                out.push(VALUE_TAG_TEXT);
                let byte_len = u32::try_from(s.len()).expect("text length fits u32");
                out.extend_from_slice(&byte_len.to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            Value::Json(s) => {
                out.push(VALUE_TAG_JSON);
                let byte_len = u32::try_from(s.len()).expect("json length fits u32");
                out.extend_from_slice(&byte_len.to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            Value::Bytes(b) => {
                out.push(VALUE_TAG_BYTES);
                let byte_len = u32::try_from(b.len()).expect("bytes length fits u32");
                out.extend_from_slice(&byte_len.to_le_bytes());
                out.extend_from_slice(b);
            }
        }
    }
}

/// Decodes and validates a binary row against `columns` with full bounds and UTF-8 checking.
pub fn decode_row(bytes: &[u8], columns: &[ColumnDef]) -> Result<Vec<Value>, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    if bytes.len() < 3 {
        return Err(corrupt(format!(
            "encoded row truncated ({} bytes, need at least 3)",
            bytes.len()
        )));
    }
    if bytes[0] != ROW_FORMAT_VERSION {
        return Err(corrupt(format!(
            "unsupported row encoding version {}",
            bytes[0]
        )));
    }
    let count = u16::from_le_bytes([bytes[1], bytes[2]]) as usize;
    if count != columns.len() {
        return Err(corrupt(format!(
            "row column count {count} does not match schema column count {}",
            columns.len()
        )));
    }

    let mut pos = 3usize;
    let mut values = Vec::with_capacity(count);

    for (idx, col) in columns.iter().enumerate() {
        let tag = *bytes
            .get(pos)
            .ok_or_else(|| corrupt(format!("unexpected EOF reading tag for column {idx}")))?;
        pos += 1;

        let val = match tag {
            VALUE_TAG_NULL => {
                if col.not_null && !col.is_virtual() {
                    return Err(corrupt(format!(
                        "NULL value decoded for NOT NULL column '{}'",
                        col.name
                    )));
                }
                Value::Null
            }
            VALUE_TAG_INT => {
                if !matches!(col.col_type, ColumnType::MediumInt | ColumnType::Int) {
                    return Err(corrupt(format!(
                        "INT value decoded for non-INT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading INT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated INT value at column {idx}")))?;
                pos = end;
                Value::Int(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
            }
            VALUE_TAG_SMALLINT => {
                if col.col_type != ColumnType::SmallInt {
                    return Err(corrupt(format!(
                        "SMALLINT value decoded for non-SMALLINT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| corrupt("offset overflow reading SMALLINT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated SMALLINT value at column {idx}")))?;
                pos = end;
                Value::SmallInt(i16::from_le_bytes([slice[0], slice[1]]))
            }
            VALUE_TAG_UINT => {
                if !col.col_type.is_unsigned() {
                    return Err(corrupt(format!(
                        "UINT value decoded for non-UNSIGNED column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading UINT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated UINT value at column {idx}")))?;
                pos = end;
                Value::UInt(u64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            VALUE_TAG_FLOAT32 => {
                if col.col_type != ColumnType::Float {
                    return Err(corrupt(format!(
                        "FLOAT32 value decoded for non-FLOAT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading FLOAT32".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated FLOAT32 value at column {idx}")))?;
                pos = end;
                let bits = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                Value::float32(f32::from_bits(bits))
            }
            VALUE_TAG_TIME => {
                if col.col_type != ColumnType::Time {
                    return Err(corrupt(format!(
                        "TIME value decoded for non-TIME column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading TIME".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated TIME value at column {idx}")))?;
                pos = end;
                Value::Time(i64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            VALUE_TAG_YEAR => {
                if col.col_type != ColumnType::Year {
                    return Err(corrupt(format!(
                        "YEAR value decoded for non-YEAR column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| corrupt("offset overflow reading YEAR".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated YEAR value at column {idx}")))?;
                pos = end;
                Value::Year(u16::from_le_bytes([slice[0], slice[1]]))
            }
            VALUE_TAG_BIT => {
                if !matches!(col.col_type, ColumnType::Bit(_)) {
                    return Err(corrupt(format!(
                        "BIT value decoded for non-BIT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(9)
                    .ok_or_else(|| corrupt("offset overflow reading BIT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated BIT value at column {idx}")))?;
                pos = end;
                let width = slice[0];
                if width == 0 || width > 64 {
                    return Err(corrupt(format!(
                        "invalid BIT width {width} at column {idx} (expected 1..=64)"
                    )));
                }
                let value = u64::from_le_bytes([
                    slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7], slice[8],
                ]);
                Value::Bit { value, width }
            }
            VALUE_TAG_ENUM => {
                if col.col_type != ColumnType::Enum {
                    return Err(corrupt(format!(
                        "ENUM value decoded for non-ENUM column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| corrupt("offset overflow reading ENUM".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated ENUM value at column {idx}")))?;
                pos = end;
                let eidx = u16::from_le_bytes([slice[0], slice[1]]);
                Value::Enum {
                    idx: eidx,
                    label: reconstruct_enum_label(&col.enum_values, eidx),
                }
            }
            VALUE_TAG_SET => {
                if col.col_type != ColumnType::Set {
                    return Err(corrupt(format!(
                        "SET value decoded for non-SET column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading SET".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated SET value at column {idx}")))?;
                pos = end;
                let bits = u64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]);
                Value::Set {
                    bits,
                    label: reconstruct_set_label(&col.enum_values, bits),
                }
            }
            VALUE_TAG_BIGINT => {
                if col.col_type != ColumnType::BigInt {
                    return Err(corrupt(format!(
                        "BIGINT value decoded for non-BIGINT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading BIGINT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated BIGINT value at column {idx}")))?;
                pos = end;
                Value::BigInt(i64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            VALUE_TAG_TEXT => {
                if !matches!(
                    col.col_type,
                    ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text
                ) {
                    return Err(corrupt(format!(
                        "TEXT value decoded for non-CHAR/VARCHAR/TEXT column '{}'",
                        col.name
                    )));
                }
                let len_end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading TEXT length".to_owned()))?;
                let len_slice = bytes
                    .get(pos..len_end)
                    .ok_or_else(|| corrupt(format!("truncated TEXT length at column {idx}")))?;
                pos = len_end;
                let byte_len =
                    u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                        as usize;
                let str_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading TEXT payload".to_owned()))?;
                let str_slice = bytes.get(pos..str_end).ok_or_else(|| {
                    corrupt(format!(
                        "truncated TEXT payload at column {idx}: need {byte_len} bytes"
                    ))
                })?;
                pos = str_end;
                let s = std::str::from_utf8(str_slice).map_err(|err| {
                    corrupt(format!("invalid UTF-8 in column '{}': {err}", col.name))
                })?;
                Value::Text(s.to_owned())
            }
            VALUE_TAG_FLOAT => {
                if col.col_type != ColumnType::Double {
                    return Err(corrupt(format!(
                        "FLOAT value decoded for non-DOUBLE column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading FLOAT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated FLOAT value at column {idx}")))?;
                pos = end;
                let bits = u64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]);
                Value::float(f64::from_bits(bits))
            }
            VALUE_TAG_TINYINT => {
                if col.col_type != ColumnType::TinyInt {
                    return Err(corrupt(format!(
                        "TINYINT value decoded for non-TINYINT column '{}'",
                        col.name
                    )));
                }
                let b = *bytes
                    .get(pos)
                    .ok_or_else(|| corrupt(format!("truncated TINYINT value at column {idx}")))?;
                pos += 1;
                Value::TinyInt(b as i8)
            }
            VALUE_TAG_DECIMAL | VALUE_TAG_LONG_DECIMAL => {
                if !matches!(col.col_type, ColumnType::Decimal { .. }) {
                    return Err(corrupt(format!(
                        "DECIMAL value decoded for non-DECIMAL column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(decimal_len(tag))
                    .ok_or_else(|| corrupt("offset overflow reading DECIMAL".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated DECIMAL value at column {idx}")))?;
                pos = end;
                Value::Decimal(decimal_codec::read(slice)?)
            }
            VALUE_TAG_DATE => {
                if col.col_type != ColumnType::Date {
                    return Err(corrupt(format!(
                        "DATE value decoded for non-DATE column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading DATE".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated DATE value at column {idx}")))?;
                pos = end;
                Value::Date(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
            }
            VALUE_TAG_DATETIME => {
                if !matches!(col.col_type, ColumnType::DateTime | ColumnType::Timestamp) {
                    return Err(corrupt(format!(
                        "DATETIME value decoded for non-DATETIME/TIMESTAMP column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading DATETIME".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated DATETIME value at column {idx}")))?;
                pos = end;
                Value::DateTime(session_us(
                    col.col_type,
                    i64::from_le_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ]),
                ))
            }
            VALUE_TAG_JSON => {
                if col.col_type != ColumnType::Json {
                    return Err(corrupt(format!(
                        "JSON value decoded for non-JSON column '{}'",
                        col.name
                    )));
                }
                let len_end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading JSON length".to_owned()))?;
                let len_slice = bytes
                    .get(pos..len_end)
                    .ok_or_else(|| corrupt(format!("truncated JSON length at column {idx}")))?;
                pos = len_end;
                let byte_len =
                    u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                        as usize;
                let str_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading JSON payload".to_owned()))?;
                let str_slice = bytes.get(pos..str_end).ok_or_else(|| {
                    corrupt(format!(
                        "truncated JSON payload at column {idx}: need {byte_len} bytes"
                    ))
                })?;
                pos = str_end;
                let s = std::str::from_utf8(str_slice).map_err(|err| {
                    corrupt(format!(
                        "invalid UTF-8 in JSON column '{}': {err}",
                        col.name
                    ))
                })?;
                Value::Json(s.to_owned().into_boxed_str())
            }
            VALUE_TAG_BYTES => {
                if !matches!(
                    col.col_type,
                    ColumnType::Blob | ColumnType::VarBinary(_) | ColumnType::Binary(_)
                ) {
                    return Err(corrupt(format!(
                        "BYTES value decoded for non-BLOB/VARBINARY column '{}'",
                        col.name
                    )));
                }
                let len_end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading BYTES length".to_owned()))?;
                let len_slice = bytes
                    .get(pos..len_end)
                    .ok_or_else(|| corrupt(format!("truncated BYTES length at column {idx}")))?;
                pos = len_end;
                let byte_len =
                    u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                        as usize;
                let data_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading BYTES payload".to_owned()))?;
                let data_slice = bytes.get(pos..data_end).ok_or_else(|| {
                    corrupt(format!(
                        "truncated BYTES payload at column {idx}: need {byte_len} bytes"
                    ))
                })?;
                pos = data_end;
                Value::Bytes(data_slice.to_vec().into_boxed_slice())
            }
            other => {
                return Err(corrupt(format!(
                    "unknown value tag 0x{other:02x} at column {idx}"
                )));
            }
        };
        values.push(val);
    }

    if pos != bytes.len() {
        return Err(corrupt(format!(
            "trailing {} bytes after encoded row",
            bytes.len() - pos
        )));
    }
    Ok(values)
}

/// A column of an [`EncodedRow`]. Text and bytes are borrowed from the row.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ValueRef<'a> {
    Null,
    Int(i64),
    UInt(u64),
    Float32(f32),
    Float(f64),
    Decimal(DecimalVal),
    Date(i32),
    DateTime(i64),
    Time(i64),
    Year(u16),
    Bit { value: u64, width: u8 },
    Enum(u16),
    Set(u64),
    Text(&'a str),
    Json(&'a str),
    Bytes(&'a [u8]),
}

/// The payload starts with its length, which has 4 bytes.
const VARIABLE_LEN: u8 = 0xFE;
const UNKNOWN_TAG: u8 = 0xFF;

/// How many bytes follow each value tag of a row.
const PAYLOAD_LEN: [u8; 256] = {
    let mut len = [UNKNOWN_TAG; 256];
    len[VALUE_TAG_NULL as usize] = 0;
    len[VALUE_TAG_TINYINT as usize] = 1;
    len[VALUE_TAG_SMALLINT as usize] = 2;
    len[VALUE_TAG_YEAR as usize] = 2;
    len[VALUE_TAG_ENUM as usize] = 2;
    len[VALUE_TAG_INT as usize] = 4;
    len[VALUE_TAG_FLOAT32 as usize] = 4;
    len[VALUE_TAG_DATE as usize] = 4;
    len[VALUE_TAG_BIGINT as usize] = 8;
    len[VALUE_TAG_UINT as usize] = 8;
    len[VALUE_TAG_FLOAT as usize] = 8;
    len[VALUE_TAG_DATETIME as usize] = 8;
    len[VALUE_TAG_TIME as usize] = 8;
    len[VALUE_TAG_SET as usize] = 8;
    len[VALUE_TAG_BIT as usize] = 9;
    len[VALUE_TAG_DECIMAL as usize] = SHORT_LEN as u8;
    len[VALUE_TAG_LONG_DECIMAL as usize] = LONG_LEN as u8;
    len[VALUE_TAG_TEXT as usize] = VARIABLE_LEN;
    len[VALUE_TAG_JSON as usize] = VARIABLE_LEN;
    len[VALUE_TAG_BYTES as usize] = VARIABLE_LEN;
    len
};

/// A stored row whose columns are read one at a time and in place.
#[derive(Debug, Clone, Copy)]
pub struct EncodedRow<'a> {
    bytes: &'a [u8],
    /// Where the tag of each located column is.
    starts: &'a [u32],
}

impl<'a> EncodedRow<'a> {
    /// Locates the first `width` columns of a row of a table with `column_count` columns. `starts`
    /// is scratch space that can be reused from row to row.
    pub fn locate(
        bytes: &'a [u8],
        column_count: usize,
        width: usize,
        starts: &'a mut Vec<u32>,
    ) -> Result<Self, StorageError> {
        if bytes.len() < 3
            || bytes[0] != ROW_FORMAT_VERSION
            || usize::from(u16::from_le_bytes([bytes[1], bytes[2]])) != column_count
        {
            return Err(corrupt_row(format!(
                "encoded row of {} bytes does not have version {ROW_FORMAT_VERSION} and {column_count} columns",
                bytes.len()
            )));
        }
        starts.resize(width.min(column_count), 0);
        let mut pos = 3usize;
        for (idx, start) in starts.iter_mut().enumerate() {
            let tag = *bytes
                .get(pos)
                .ok_or_else(|| corrupt_row(format!("row ends before column {idx}")))?;
            *start = pos as u32;
            pos += 1 + match PAYLOAD_LEN[usize::from(tag)] {
                VARIABLE_LEN => 4 + u32::from_le_bytes(payload(bytes, pos + 1, idx)?) as usize,
                UNKNOWN_TAG => {
                    return Err(corrupt_row(format!(
                        "unknown value tag 0x{tag:02x} at column {idx}"
                    )));
                }
                len => usize::from(len),
            };
        }
        if pos > bytes.len() {
            return Err(corrupt_row("row ends inside a column".to_owned()));
        }
        Ok(Self { bytes, starts })
    }

    /// The bytes of column `idx`, one of the located ones, if it has a text. Unlike
    /// [`column`](Self::column) this does not check that they are UTF-8.
    #[inline]
    pub fn text_bytes(&self, idx: usize) -> Option<&'a [u8]> {
        let start = self.starts[idx] as usize;
        if self.bytes[start] != VALUE_TAG_TEXT {
            return None;
        }
        let (len, text) = self.bytes[start + 1..].split_first_chunk()?;
        text.get(..u32::from_le_bytes(*len) as usize)
    }

    /// Reads column `idx`, which must be one of the located ones.
    #[inline]
    pub fn column(&self, idx: usize) -> Result<ValueRef<'a>, StorageError> {
        let bytes = self.bytes;
        let start = self.starts[idx] as usize;
        let at = start + 1;
        let varlen = || -> Result<&'a [u8], StorageError> {
            let len = u32::from_le_bytes(payload(bytes, at, idx)?) as usize;
            bytes
                .get(at + 4..at + 4 + len)
                .ok_or_else(|| corrupt_row(format!("row ends inside column {idx}")))
        };
        let text = || {
            std::str::from_utf8(varlen()?)
                .map_err(|err| corrupt_row(format!("invalid UTF-8 in column {idx}: {err}")))
        };
        Ok(match bytes[start] {
            VALUE_TAG_NULL => ValueRef::Null,
            VALUE_TAG_TINYINT => {
                ValueRef::Int(i64::from(i8::from_le_bytes(payload(bytes, at, idx)?)))
            }
            VALUE_TAG_SMALLINT => {
                ValueRef::Int(i64::from(i16::from_le_bytes(payload(bytes, at, idx)?)))
            }
            VALUE_TAG_INT => ValueRef::Int(i64::from(i32::from_le_bytes(payload(bytes, at, idx)?))),
            VALUE_TAG_BIGINT => ValueRef::Int(i64::from_le_bytes(payload(bytes, at, idx)?)),
            VALUE_TAG_UINT => ValueRef::UInt(u64::from_le_bytes(payload(bytes, at, idx)?)),
            VALUE_TAG_FLOAT32 => {
                ValueRef::Float32(normalize_f32(f32::from_le_bytes(payload(bytes, at, idx)?)))
            }
            VALUE_TAG_FLOAT => {
                ValueRef::Float(normalize_f64(f64::from_le_bytes(payload(bytes, at, idx)?)))
            }
            VALUE_TAG_DATE => ValueRef::Date(i32::from_le_bytes(payload(bytes, at, idx)?)),
            VALUE_TAG_DATETIME => ValueRef::DateTime(i64::from_le_bytes(payload(bytes, at, idx)?)),
            VALUE_TAG_TIME => ValueRef::Time(i64::from_le_bytes(payload(bytes, at, idx)?)),
            VALUE_TAG_YEAR => ValueRef::Year(u16::from_le_bytes(payload(bytes, at, idx)?)),
            VALUE_TAG_ENUM => ValueRef::Enum(u16::from_le_bytes(payload(bytes, at, idx)?)),
            VALUE_TAG_SET => ValueRef::Set(u64::from_le_bytes(payload(bytes, at, idx)?)),
            VALUE_TAG_BIT => ValueRef::Bit {
                width: payload::<1>(bytes, at, idx)?[0],
                value: u64::from_le_bytes(payload(bytes, at + 1, idx)?),
            },
            VALUE_TAG_DECIMAL => {
                ValueRef::Decimal(decimal_codec::read(&payload::<SHORT_LEN>(bytes, at, idx)?)?)
            }
            VALUE_TAG_LONG_DECIMAL => {
                ValueRef::Decimal(decimal_codec::read(&payload::<LONG_LEN>(bytes, at, idx)?)?)
            }
            VALUE_TAG_TEXT => ValueRef::Text(text()?),
            VALUE_TAG_JSON => ValueRef::Json(text()?),
            VALUE_TAG_BYTES => ValueRef::Bytes(varlen()?),
            other => {
                return Err(corrupt_row(format!(
                    "unknown value tag 0x{other:02x} at column {idx}"
                )));
            }
        })
    }
}

fn corrupt_row(reason: String) -> StorageError {
    StorageError::CorruptPage { page_id: 0, reason }
}

/// The `N` bytes at `at`, which belong to column `idx`.
#[inline]
fn payload<const N: usize>(bytes: &[u8], at: usize, idx: usize) -> Result<[u8; N], StorageError> {
    bytes
        .get(at..at + N)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| corrupt_row(format!("row ends inside column {idx}")))
}

/// Simple raw-byte nullability filter pushed down directly into projected row decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowColFilter {
    IsNull(usize),
    IsNotNull(usize),
}

/// Decodes only columns enabled in `needed_mask` (leaving unrequested columns as `Value::Null`),
/// optionally short-circuiting with zero heap allocations when `filter` does not match.
pub fn decode_row_projected(
    bytes: &[u8],
    columns: &[ColumnDef],
    needed_mask: Option<u64>,
    filter: Option<RowColFilter>,
) -> Result<Option<Vec<Value>>, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    if bytes.len() < 3 {
        return Err(corrupt(format!(
            "encoded row truncated ({} bytes, need at least 3)",
            bytes.len()
        )));
    }
    if bytes[0] != ROW_FORMAT_VERSION {
        return Err(corrupt(format!(
            "unsupported row encoding version {}",
            bytes[0]
        )));
    }
    let count = u16::from_le_bytes([bytes[1], bytes[2]]) as usize;
    if count != columns.len() {
        return Err(corrupt(format!(
            "row column count {count} does not match schema column count {}",
            columns.len()
        )));
    }

    // Fast zero-allocation raw-byte pre-filter pass when filtering on a single column's nullability.
    if let Some(filt) = filter {
        let target_col = match filt {
            RowColFilter::IsNull(c) | RowColFilter::IsNotNull(c) => c,
        };
        let mut scan_pos = 3usize;
        for idx in 0..=target_col {
            let tag = *bytes.get(scan_pos).ok_or_else(|| {
                corrupt(format!(
                    "unexpected EOF reading tag for column {idx} during filter"
                ))
            })?;
            scan_pos += 1;
            if idx == target_col {
                let matched = match filt {
                    RowColFilter::IsNull(_) => tag == VALUE_TAG_NULL,
                    RowColFilter::IsNotNull(_) => tag != VALUE_TAG_NULL,
                };
                if !matched {
                    return Ok(None);
                }
                break;
            }
            match tag {
                VALUE_TAG_NULL => {}
                VALUE_TAG_TINYINT => {
                    scan_pos = scan_pos
                        .checked_add(1)
                        .ok_or_else(|| corrupt("offset overflow skipping TINYINT".to_owned()))?;
                }
                VALUE_TAG_SMALLINT | VALUE_TAG_YEAR | VALUE_TAG_ENUM => {
                    scan_pos = scan_pos
                        .checked_add(2)
                        .ok_or_else(|| corrupt("offset overflow skipping 2B scalar".to_owned()))?;
                }
                VALUE_TAG_INT | VALUE_TAG_FLOAT32 | VALUE_TAG_DATE => {
                    scan_pos = scan_pos
                        .checked_add(4)
                        .ok_or_else(|| corrupt("offset overflow skipping 4B scalar".to_owned()))?;
                }
                VALUE_TAG_BIGINT | VALUE_TAG_UINT | VALUE_TAG_FLOAT | VALUE_TAG_DATETIME
                | VALUE_TAG_TIME | VALUE_TAG_SET => {
                    scan_pos = scan_pos
                        .checked_add(8)
                        .ok_or_else(|| corrupt("offset overflow skipping 8B scalar".to_owned()))?;
                }
                VALUE_TAG_BIT => {
                    scan_pos = scan_pos
                        .checked_add(9)
                        .ok_or_else(|| corrupt("offset overflow skipping BIT".to_owned()))?;
                }
                VALUE_TAG_DECIMAL | VALUE_TAG_LONG_DECIMAL => {
                    scan_pos = scan_pos
                        .checked_add(decimal_len(tag))
                        .ok_or_else(|| corrupt("offset overflow skipping DECIMAL".to_owned()))?;
                }
                VALUE_TAG_TEXT | VALUE_TAG_JSON | VALUE_TAG_BYTES => {
                    let len_end = scan_pos
                        .checked_add(4)
                        .ok_or_else(|| corrupt("offset overflow skipping varlen len".to_owned()))?;
                    let len_slice = bytes.get(scan_pos..len_end).ok_or_else(|| {
                        corrupt(format!("truncated varlen length at column {idx}"))
                    })?;
                    let byte_len = u32::from_le_bytes([
                        len_slice[0],
                        len_slice[1],
                        len_slice[2],
                        len_slice[3],
                    ]) as usize;
                    scan_pos = len_end.checked_add(byte_len).ok_or_else(|| {
                        corrupt("offset overflow skipping varlen body".to_owned())
                    })?;
                }
                other => {
                    return Err(corrupt(format!(
                        "unknown value tag 0x{other:02x} at column {idx}"
                    )));
                }
            }
            if scan_pos > bytes.len() {
                return Err(corrupt(format!("truncated payload at column {idx}")));
            }
        }
    }

    let mut pos = 3usize;
    let mut values = Vec::with_capacity(count);
    for (idx, col) in columns.iter().enumerate() {
        let want = match needed_mask {
            None => true,
            Some(mask) => idx < 64 && ((mask >> idx) & 1) != 0,
        };
        let tag = *bytes
            .get(pos)
            .ok_or_else(|| corrupt(format!("unexpected EOF reading tag for column {idx}")))?;
        pos += 1;

        let val = match tag {
            VALUE_TAG_NULL => {
                if col.not_null && !col.is_virtual() {
                    return Err(corrupt(format!(
                        "NULL value decoded for NOT NULL column '{}'",
                        col.name
                    )));
                }
                Value::Null
            }
            VALUE_TAG_INT => {
                if !matches!(col.col_type, ColumnType::MediumInt | ColumnType::Int) {
                    return Err(corrupt(format!(
                        "INT value decoded for non-INT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading INT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated INT value at column {idx}")))?;
                pos = end;
                if want {
                    Value::Int(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_SMALLINT => {
                if col.col_type != ColumnType::SmallInt {
                    return Err(corrupt(format!(
                        "SMALLINT value decoded for non-SMALLINT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| corrupt("offset overflow reading SMALLINT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated SMALLINT value at column {idx}")))?;
                pos = end;
                if want {
                    Value::SmallInt(i16::from_le_bytes([slice[0], slice[1]]))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_UINT => {
                if !col.col_type.is_unsigned() {
                    return Err(corrupt(format!(
                        "UINT value decoded for non-UNSIGNED column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading UINT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated UINT value at column {idx}")))?;
                pos = end;
                if want {
                    Value::UInt(u64::from_le_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ]))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_FLOAT32 => {
                if col.col_type != ColumnType::Float {
                    return Err(corrupt(format!(
                        "FLOAT32 value decoded for non-FLOAT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading FLOAT32".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated FLOAT32 value at column {idx}")))?;
                pos = end;
                if want {
                    let bits = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                    Value::float32(f32::from_bits(bits))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_TIME => {
                if col.col_type != ColumnType::Time {
                    return Err(corrupt(format!(
                        "TIME value decoded for non-TIME column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading TIME".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated TIME value at column {idx}")))?;
                pos = end;
                if want {
                    Value::Time(i64::from_le_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ]))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_YEAR => {
                if col.col_type != ColumnType::Year {
                    return Err(corrupt(format!(
                        "YEAR value decoded for non-YEAR column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| corrupt("offset overflow reading YEAR".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated YEAR value at column {idx}")))?;
                pos = end;
                if want {
                    Value::Year(u16::from_le_bytes([slice[0], slice[1]]))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_BIT => {
                if !matches!(col.col_type, ColumnType::Bit(_)) {
                    return Err(corrupt(format!(
                        "BIT value decoded for non-BIT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(9)
                    .ok_or_else(|| corrupt("offset overflow reading BIT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated BIT value at column {idx}")))?;
                pos = end;
                if want {
                    let width = slice[0];
                    if width == 0 || width > 64 {
                        return Err(corrupt(format!(
                            "invalid BIT width {width} at column {idx} (expected 1..=64)"
                        )));
                    }
                    let value = u64::from_le_bytes([
                        slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                        slice[8],
                    ]);
                    Value::Bit { value, width }
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_ENUM => {
                if col.col_type != ColumnType::Enum {
                    return Err(corrupt(format!(
                        "ENUM value decoded for non-ENUM column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| corrupt("offset overflow reading ENUM".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated ENUM value at column {idx}")))?;
                pos = end;
                if want {
                    let eidx = u16::from_le_bytes([slice[0], slice[1]]);
                    Value::Enum {
                        idx: eidx,
                        label: reconstruct_enum_label(&col.enum_values, eidx),
                    }
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_SET => {
                if col.col_type != ColumnType::Set {
                    return Err(corrupt(format!(
                        "SET value decoded for non-SET column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading SET".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated SET value at column {idx}")))?;
                pos = end;
                if want {
                    let bits = u64::from_le_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ]);
                    Value::Set {
                        bits,
                        label: reconstruct_set_label(&col.enum_values, bits),
                    }
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_BIGINT => {
                if col.col_type != ColumnType::BigInt {
                    return Err(corrupt(format!(
                        "BIGINT value decoded for non-BIGINT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading BIGINT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated BIGINT value at column {idx}")))?;
                pos = end;
                if want {
                    Value::BigInt(i64::from_le_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ]))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_TEXT => {
                if !matches!(
                    col.col_type,
                    ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text
                ) {
                    return Err(corrupt(format!(
                        "TEXT value decoded for non-CHAR/VARCHAR/TEXT column '{}'",
                        col.name
                    )));
                }
                let len_end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading TEXT length".to_owned()))?;
                let len_slice = bytes
                    .get(pos..len_end)
                    .ok_or_else(|| corrupt(format!("truncated TEXT length at column {idx}")))?;
                pos = len_end;
                let byte_len =
                    u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                        as usize;
                let str_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading TEXT payload".to_owned()))?;
                let str_slice = bytes.get(pos..str_end).ok_or_else(|| {
                    corrupt(format!(
                        "truncated TEXT payload at column {idx}: need {byte_len} bytes"
                    ))
                })?;
                pos = str_end;
                if want {
                    let s = std::str::from_utf8(str_slice).map_err(|err| {
                        corrupt(format!("invalid UTF-8 in column '{}': {err}", col.name))
                    })?;
                    Value::Text(s.to_owned())
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_FLOAT => {
                if col.col_type != ColumnType::Double {
                    return Err(corrupt(format!(
                        "FLOAT value decoded for non-DOUBLE column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading FLOAT".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated FLOAT value at column {idx}")))?;
                pos = end;
                if want {
                    let bits = u64::from_le_bytes([
                        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                        slice[7],
                    ]);
                    Value::float(f64::from_bits(bits))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_TINYINT => {
                if col.col_type != ColumnType::TinyInt {
                    return Err(corrupt(format!(
                        "TINYINT value decoded for non-TINYINT column '{}'",
                        col.name
                    )));
                }
                let b = *bytes
                    .get(pos)
                    .ok_or_else(|| corrupt(format!("truncated TINYINT value at column {idx}")))?;
                pos += 1;
                if want {
                    Value::TinyInt(b as i8)
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_DECIMAL | VALUE_TAG_LONG_DECIMAL => {
                if !matches!(col.col_type, ColumnType::Decimal { .. }) {
                    return Err(corrupt(format!(
                        "DECIMAL value decoded for non-DECIMAL column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(decimal_len(tag))
                    .ok_or_else(|| corrupt("offset overflow reading DECIMAL".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated DECIMAL value at column {idx}")))?;
                pos = end;
                if want {
                    Value::Decimal(decimal_codec::read(slice)?)
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_DATE => {
                if col.col_type != ColumnType::Date {
                    return Err(corrupt(format!(
                        "DATE value decoded for non-DATE column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading DATE".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated DATE value at column {idx}")))?;
                pos = end;
                if want {
                    Value::Date(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_DATETIME => {
                if !matches!(col.col_type, ColumnType::DateTime | ColumnType::Timestamp) {
                    return Err(corrupt(format!(
                        "DATETIME value decoded for non-DATETIME/TIMESTAMP column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| corrupt("offset overflow reading DATETIME".to_owned()))?;
                let slice = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated DATETIME value at column {idx}")))?;
                pos = end;
                if want {
                    Value::DateTime(session_us(
                        col.col_type,
                        i64::from_le_bytes([
                            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6],
                            slice[7],
                        ]),
                    ))
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_JSON => {
                if col.col_type != ColumnType::Json {
                    return Err(corrupt(format!(
                        "JSON value decoded for non-JSON column '{}'",
                        col.name
                    )));
                }
                let len_end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading JSON length".to_owned()))?;
                let len_slice = bytes
                    .get(pos..len_end)
                    .ok_or_else(|| corrupt(format!("truncated JSON length at column {idx}")))?;
                pos = len_end;
                let byte_len =
                    u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                        as usize;
                let str_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading JSON payload".to_owned()))?;
                let str_slice = bytes.get(pos..str_end).ok_or_else(|| {
                    corrupt(format!(
                        "truncated JSON payload at column {idx}: need {byte_len} bytes"
                    ))
                })?;
                pos = str_end;
                if want {
                    let s = std::str::from_utf8(str_slice).map_err(|err| {
                        corrupt(format!(
                            "invalid UTF-8 in JSON column '{}': {err}",
                            col.name
                        ))
                    })?;
                    Value::Json(s.to_owned().into_boxed_str())
                } else {
                    Value::Null
                }
            }
            VALUE_TAG_BYTES => {
                if !matches!(
                    col.col_type,
                    ColumnType::Blob | ColumnType::VarBinary(_) | ColumnType::Binary(_)
                ) {
                    return Err(corrupt(format!(
                        "BYTES value decoded for non-BLOB/VARBINARY column '{}'",
                        col.name
                    )));
                }
                let len_end = pos
                    .checked_add(4)
                    .ok_or_else(|| corrupt("offset overflow reading BYTES length".to_owned()))?;
                let len_slice = bytes
                    .get(pos..len_end)
                    .ok_or_else(|| corrupt(format!("truncated BYTES length at column {idx}")))?;
                pos = len_end;
                let byte_len =
                    u32::from_le_bytes([len_slice[0], len_slice[1], len_slice[2], len_slice[3]])
                        as usize;
                let data_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading BYTES payload".to_owned()))?;
                let data_slice = bytes.get(pos..data_end).ok_or_else(|| {
                    corrupt(format!(
                        "truncated BYTES payload at column {idx}: need {byte_len} bytes"
                    ))
                })?;
                pos = data_end;
                if want {
                    Value::Bytes(data_slice.to_vec().into_boxed_slice())
                } else {
                    Value::Null
                }
            }
            other => {
                return Err(corrupt(format!(
                    "unknown value tag 0x{other:02x} at column {idx}"
                )));
            }
        };
        values.push(val);
    }

    if pos != bytes.len() {
        return Err(corrupt(format!(
            "trailing {} bytes after encoded row",
            bytes.len() - pos
        )));
    }
    Ok(Some(values))
}

/// Parsed raw column span `(value_tag, payload_start, payload_end)` inside an encoded row slice.
pub type RawColSpan = (u8, usize, usize);

/// Scans an encoded row prefix `0..limit_cols` into a caller-owned stack slice of `RawColSpan`s
/// with zero heap allocations while validating format version, column count, column types, and bounds.
/// When `limit_cols == columns.len()`, also validates exact trailing byte consumption.
pub fn scan_raw_row_spans(
    bytes: &[u8],
    columns: &[ColumnDef],
    limit_cols: usize,
    out_spans: &mut [RawColSpan],
) -> Result<(), StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    if bytes.len() < 3 {
        return Err(corrupt(format!(
            "encoded row truncated ({} bytes, need at least 3)",
            bytes.len()
        )));
    }
    if bytes[0] != ROW_FORMAT_VERSION {
        return Err(corrupt(format!(
            "unsupported row encoding version {}",
            bytes[0]
        )));
    }
    let count = u16::from_le_bytes([bytes[1], bytes[2]]) as usize;
    if count != columns.len() || count > out_spans.len() {
        return Err(corrupt(format!(
            "row column count {count} does not match schema column count {}",
            columns.len()
        )));
    }
    let scan_end = limit_cols.min(columns.len());
    let mut pos = 3usize;
    for (idx, col) in columns.iter().enumerate().take(scan_end) {
        let tag = *bytes
            .get(pos)
            .ok_or_else(|| corrupt(format!("unexpected EOF reading tag for column {idx}")))?;
        pos += 1;
        let (start, end) = match tag {
            VALUE_TAG_NULL => {
                if col.not_null && !col.is_virtual() {
                    return Err(corrupt(format!(
                        "NULL value decoded for NOT NULL column '{}'",
                        col.name
                    )));
                }
                (pos, pos)
            }
            VALUE_TAG_TINYINT => {
                if col.col_type != ColumnType::TinyInt {
                    return Err(corrupt(format!(
                        "TINYINT value decoded for non-TINYINT column '{}'",
                        col.name
                    )));
                }
                let end = pos + 1;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated TINYINT at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_INT => {
                if !matches!(col.col_type, ColumnType::MediumInt | ColumnType::Int) {
                    return Err(corrupt(format!(
                        "INT value decoded for non-INT column '{}'",
                        col.name
                    )));
                }
                let end = pos + 4;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated INT at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_SMALLINT => {
                if col.col_type != ColumnType::SmallInt {
                    return Err(corrupt(format!(
                        "SMALLINT value decoded for non-SMALLINT column '{}'",
                        col.name
                    )));
                }
                let end = pos + 2;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated SMALLINT at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_YEAR => {
                if col.col_type != ColumnType::Year {
                    return Err(corrupt(format!(
                        "YEAR value decoded for non-YEAR column '{}'",
                        col.name
                    )));
                }
                let end = pos + 2;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated YEAR at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_ENUM => {
                if col.col_type != ColumnType::Enum {
                    return Err(corrupt(format!(
                        "ENUM value decoded for non-ENUM column '{}'",
                        col.name
                    )));
                }
                let end = pos + 2;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated ENUM at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_FLOAT32 => {
                if col.col_type != ColumnType::Float {
                    return Err(corrupt(format!(
                        "FLOAT32 value decoded for non-FLOAT column '{}'",
                        col.name
                    )));
                }
                let end = pos + 4;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated FLOAT32 at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_UINT => {
                if !col.col_type.is_unsigned() {
                    return Err(corrupt(format!(
                        "UINT value decoded for non-UNSIGNED column '{}'",
                        col.name
                    )));
                }
                let end = pos + 8;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated UINT at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_TIME => {
                if col.col_type != ColumnType::Time {
                    return Err(corrupt(format!(
                        "TIME value decoded for non-TIME column '{}'",
                        col.name
                    )));
                }
                let end = pos + 8;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated TIME at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_SET => {
                if col.col_type != ColumnType::Set {
                    return Err(corrupt(format!(
                        "SET value decoded for non-SET column '{}'",
                        col.name
                    )));
                }
                let end = pos + 8;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated SET at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_BIT => {
                if !matches!(col.col_type, ColumnType::Bit(_)) {
                    return Err(corrupt(format!(
                        "BIT value decoded for non-BIT column '{}'",
                        col.name
                    )));
                }
                let end = pos
                    .checked_add(9)
                    .ok_or_else(|| corrupt("offset overflow reading BIT".to_owned()))?;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated BIT at column {idx}")));
                }
                let width = bytes[pos];
                if width == 0 || width > 64 {
                    return Err(corrupt(format!(
                        "invalid BIT width {width} at column {idx} (expected 1..=64)"
                    )));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_DATE => {
                if col.col_type != ColumnType::Date {
                    return Err(corrupt(format!(
                        "DATE value decoded for non-DATE column '{}'",
                        col.name
                    )));
                }
                let end = pos + 4;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated DATE at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_BIGINT => {
                if col.col_type != ColumnType::BigInt {
                    return Err(corrupt(format!(
                        "BIGINT value decoded for non-BIGINT column '{}'",
                        col.name
                    )));
                }
                let end = pos + 8;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated BIGINT at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_FLOAT => {
                if col.col_type != ColumnType::Double {
                    return Err(corrupt(format!(
                        "FLOAT value decoded for non-DOUBLE column '{}'",
                        col.name
                    )));
                }
                let end = pos + 8;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated FLOAT at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_DATETIME => {
                if !matches!(col.col_type, ColumnType::DateTime | ColumnType::Timestamp) {
                    return Err(corrupt(format!(
                        "DATETIME value decoded for non-DATETIME/TIMESTAMP column '{}'",
                        col.name
                    )));
                }
                let end = pos + 8;
                if end > bytes.len() {
                    return Err(corrupt(format!("truncated DATETIME at column {idx}")));
                }
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_DECIMAL | VALUE_TAG_LONG_DECIMAL => {
                if !matches!(col.col_type, ColumnType::Decimal { .. }) {
                    return Err(corrupt(format!(
                        "DECIMAL value decoded for non-DECIMAL column '{}'",
                        col.name
                    )));
                }
                let end = pos + decimal_len(tag);
                let number = bytes
                    .get(pos..end)
                    .ok_or_else(|| corrupt(format!("truncated DECIMAL at column {idx}")))?;
                decimal_codec::read(number)?;
                let s = pos;
                pos = end;
                (s, end)
            }
            VALUE_TAG_TEXT => {
                if !matches!(
                    col.col_type,
                    ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text
                ) {
                    return Err(corrupt(format!(
                        "TEXT value decoded for non-CHAR/VARCHAR/TEXT column '{}'",
                        col.name
                    )));
                }
                let len_end = pos + 4;
                if len_end > bytes.len() {
                    return Err(corrupt(format!("truncated TEXT length at column {idx}")));
                }
                let byte_len = u32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]) as usize;
                pos = len_end;
                let str_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading TEXT payload".to_owned()))?;
                if str_end > bytes.len() {
                    return Err(corrupt(format!("truncated TEXT payload at column {idx}")));
                }
                let s = pos;
                pos = str_end;
                (s, str_end)
            }
            VALUE_TAG_JSON => {
                if col.col_type != ColumnType::Json {
                    return Err(corrupt(format!(
                        "JSON value decoded for non-JSON column '{}'",
                        col.name
                    )));
                }
                let len_end = pos + 4;
                if len_end > bytes.len() {
                    return Err(corrupt(format!("truncated JSON length at column {idx}")));
                }
                let byte_len = u32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]) as usize;
                pos = len_end;
                let str_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading JSON payload".to_owned()))?;
                if str_end > bytes.len() {
                    return Err(corrupt(format!("truncated JSON payload at column {idx}")));
                }
                let s = pos;
                pos = str_end;
                (s, str_end)
            }
            VALUE_TAG_BYTES => {
                if !matches!(
                    col.col_type,
                    ColumnType::Blob | ColumnType::VarBinary(_) | ColumnType::Binary(_)
                ) {
                    return Err(corrupt(format!(
                        "BYTES value decoded for non-BLOB/VARBINARY column '{}'",
                        col.name
                    )));
                }
                let len_end = pos + 4;
                if len_end > bytes.len() {
                    return Err(corrupt(format!("truncated BYTES length at column {idx}")));
                }
                let byte_len = u32::from_le_bytes([
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ]) as usize;
                pos = len_end;
                let data_end = pos
                    .checked_add(byte_len)
                    .ok_or_else(|| corrupt("offset overflow reading BYTES payload".to_owned()))?;
                if data_end > bytes.len() {
                    return Err(corrupt(format!("truncated BYTES payload at column {idx}")));
                }
                let s = pos;
                pos = data_end;
                (s, data_end)
            }
            other => {
                return Err(corrupt(format!(
                    "unknown value tag 0x{other:02x} at column {idx}"
                )));
            }
        };
        out_spans[idx] = (tag, start, end);
    }
    if scan_end == columns.len() && pos != bytes.len() {
        return Err(corrupt(format!(
            "trailing {} bytes after encoded row",
            bytes.len() - pos
        )));
    }
    Ok(())
}

#[inline]
fn write_mysql_lenenc_bytes(dst: &mut Vec<u8>, payload: &[u8]) {
    let n = payload.len() as u64;
    if n < 251 {
        dst.push(n as u8);
    } else if n < (1 << 16) {
        dst.push(0xFC);
        dst.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n < (1 << 24) {
        dst.push(0xFD);
        let b = (n as u32).to_le_bytes();
        dst.extend_from_slice(&b[..3]);
    } else {
        dst.push(0xFE);
        dst.extend_from_slice(&n.to_le_bytes());
    }
    dst.extend_from_slice(payload);
}

#[inline]
fn write_mysql_lenenc_i64(dst: &mut Vec<u8>, v: i64) {
    let mut digits = [0u8; 24];
    let neg = v < 0;
    let mut mag = v.unsigned_abs();
    let mut idx = digits.len();
    if mag == 0 {
        idx -= 1;
        digits[idx] = b'0';
    } else {
        while mag > 0 {
            idx -= 1;
            digits[idx] = b'0' + (mag % 10) as u8;
            mag /= 10;
        }
    }
    if neg {
        idx -= 1;
        digits[idx] = b'-';
    }
    let slice = &digits[idx..];
    dst.push(slice.len() as u8);
    dst.extend_from_slice(slice);
}

#[inline]
fn write_mysql_lenenc_display<T: std::fmt::Display>(dst: &mut Vec<u8>, v: T) {
    use std::io::Write;
    let mut stack = [0u8; 64];
    let mut cur = std::io::Cursor::new(&mut stack[..]);
    if write!(cur, "{v}").is_ok() {
        let len = cur.position() as usize;
        write_mysql_lenenc_bytes(dst, &stack[..len]);
    } else {
        let s = v.to_string();
        write_mysql_lenenc_bytes(dst, s.as_bytes());
    }
}

/// Encodes projected columns directly from raw B+ tree row bytes into MySQL text-protocol row
/// payload bytes in `dst` with zero per-cell `Value` or `String` heap allocations.
pub fn encode_raw_row_text_cells(
    bytes: &[u8],
    columns: &[ColumnDef],
    spans: &[RawColSpan],
    proj_cols: &[usize],
    dst: &mut Vec<u8>,
) -> Result<(), StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id: 0, reason };
    for &col_idx in proj_cols {
        let (tag, s, e) = spans[col_idx];
        let slice = &bytes[s..e];
        match tag {
            VALUE_TAG_NULL => dst.push(0xFB),
            VALUE_TAG_TINYINT => write_mysql_lenenc_i64(dst, i64::from(slice[0] as i8)),
            VALUE_TAG_SMALLINT => {
                let v = i16::from_le_bytes([slice[0], slice[1]]);
                write_mysql_lenenc_i64(dst, i64::from(v));
            }
            VALUE_TAG_INT => {
                let v = i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                write_mysql_lenenc_i64(dst, i64::from(v));
            }
            VALUE_TAG_BIGINT => {
                let v = i64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]);
                write_mysql_lenenc_i64(dst, v);
            }
            VALUE_TAG_UINT => {
                let v = u64::from_le_bytes(slice.try_into().expect("8 bytes"));
                let col = &columns[col_idx];
                if col.zerofill
                    && let Some(w) = col.display_width
                {
                    let s = format!("{v:0width$}", width = w as usize);
                    write_mysql_lenenc_bytes(dst, s.as_bytes());
                } else {
                    write_mysql_lenenc_display(dst, v);
                }
            }
            VALUE_TAG_FLOAT32 => {
                let bits = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                write_mysql_lenenc_display(dst, normalize_f32(f32::from_bits(bits)));
            }
            VALUE_TAG_TIME => {
                let us = i64::from_le_bytes(slice.try_into().expect("8 bytes"));
                let s = format_time_fsp(us, columns[col_idx].temporal_fsp.min(6));
                write_mysql_lenenc_bytes(dst, s.as_bytes());
            }
            VALUE_TAG_YEAR => {
                let y = u16::from_le_bytes([slice[0], slice[1]]);
                let s = format!("{y:04}");
                write_mysql_lenenc_bytes(dst, s.as_bytes());
            }
            VALUE_TAG_BIT => {
                let width = slice[0];
                if width == 0 || width > 64 {
                    return Err(corrupt(format!(
                        "invalid BIT width {width} at column {col_idx} (expected 1..=64)"
                    )));
                }
                let value = u64::from_le_bytes(slice[1..9].try_into().expect("8 bytes"));
                let be = bit_to_be_bytes(value, width);
                write_mysql_lenenc_bytes(dst, &be);
            }
            VALUE_TAG_ENUM => {
                let eidx = u16::from_le_bytes([slice[0], slice[1]]);
                let label = reconstruct_enum_label(&columns[col_idx].enum_values, eidx);
                write_mysql_lenenc_bytes(dst, label.as_bytes());
            }
            VALUE_TAG_SET => {
                let bits = u64::from_le_bytes(slice.try_into().expect("8 bytes"));
                let label = reconstruct_set_label(&columns[col_idx].enum_values, bits);
                write_mysql_lenenc_bytes(dst, label.as_bytes());
            }
            VALUE_TAG_FLOAT => {
                let bits = u64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]);
                let v = crate::types::normalize_f64(f64::from_bits(bits));
                write_mysql_lenenc_display(dst, v);
            }
            VALUE_TAG_DECIMAL | VALUE_TAG_LONG_DECIMAL => {
                let number = decimal_codec::read(slice).expect("checked before");
                write_mysql_lenenc_display(dst, number);
            }
            VALUE_TAG_DATE => {
                let days = i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                let (y, m, d) = crate::types::days_to_ymd(days);
                use std::io::Write;
                let mut stack = [0u8; 16];
                let mut cur = std::io::Cursor::new(&mut stack[..]);
                let _ = write!(cur, "{y:04}-{m:02}-{d:02}");
                let len = cur.position() as usize;
                write_mysql_lenenc_bytes(dst, &stack[..len]);
            }
            VALUE_TAG_DATETIME => {
                let us = i64::from_le_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]);
                let (y, m, d, hh, mm, ss, micros) = crate::types::datetime_to_ymdhms_us(us);
                use std::io::Write;
                let mut stack = [0u8; 32];
                let mut cur = std::io::Cursor::new(&mut stack[..]);
                if micros == 0 {
                    let _ = write!(cur, "{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}");
                } else {
                    let _ = write!(
                        cur,
                        "{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{micros:06}"
                    );
                }
                let len = cur.position() as usize;
                write_mysql_lenenc_bytes(dst, &stack[..len]);
            }
            VALUE_TAG_TEXT | VALUE_TAG_JSON => {
                if std::str::from_utf8(slice).is_err() {
                    return Err(corrupt(format!(
                        "invalid UTF-8 in column '{}'",
                        columns[col_idx].name
                    )));
                }
                write_mysql_lenenc_bytes(dst, slice);
            }
            VALUE_TAG_BYTES => {
                write_mysql_lenenc_bytes(dst, slice);
            }
            other => {
                return Err(corrupt(format!(
                    "unknown value tag 0x{other:02x} at column {col_idx}"
                )));
            }
        }
    }
    Ok(())
}

/// The length of a `DECIMAL` after its tag.
const fn decimal_len(tag: u8) -> usize {
    if tag == VALUE_TAG_LONG_DECIMAL {
        LONG_LEN
    } else {
        SHORT_LEN
    }
}

/// Compares two raw-encoded same-column values using exact MySQL `ORDER BY` (`sql_cmp_values`)
/// semantics without allocating `Value`s or `String`s (using `Utf8mb4Bin` for text).
#[inline]
pub fn compare_raw_encoded_col(
    tag_a: u8,
    bytes_a: &[u8],
    tag_b: u8,
    bytes_b: &[u8],
) -> std::cmp::Ordering {
    compare_raw_encoded_col_with_collation(tag_a, bytes_a, tag_b, bytes_b, Collation::Utf8mb4Bin)
}

/// Compares two raw-encoded same-column values using exact MySQL `ORDER BY` semantics and an
/// explicit `Collation` for text columns.
#[inline]
pub fn compare_raw_encoded_col_with_collation(
    tag_a: u8,
    bytes_a: &[u8],
    tag_b: u8,
    bytes_b: &[u8],
    collation: Collation,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (tag_a, tag_b) {
        (VALUE_TAG_NULL, VALUE_TAG_NULL) => Ordering::Equal,
        (VALUE_TAG_NULL, _) => Ordering::Less,
        (_, VALUE_TAG_NULL) => Ordering::Greater,
        (VALUE_TAG_TINYINT, VALUE_TAG_TINYINT) => (bytes_a[0] as i8).cmp(&(bytes_b[0] as i8)),
        (VALUE_TAG_SMALLINT, VALUE_TAG_SMALLINT) => {
            let a = i16::from_le_bytes([bytes_a[0], bytes_a[1]]);
            let b = i16::from_le_bytes([bytes_b[0], bytes_b[1]]);
            a.cmp(&b)
        }
        (VALUE_TAG_YEAR, VALUE_TAG_YEAR) | (VALUE_TAG_ENUM, VALUE_TAG_ENUM) => {
            let a = u16::from_le_bytes([bytes_a[0], bytes_a[1]]);
            let b = u16::from_le_bytes([bytes_b[0], bytes_b[1]]);
            a.cmp(&b)
        }
        (VALUE_TAG_INT, VALUE_TAG_INT) | (VALUE_TAG_DATE, VALUE_TAG_DATE) => {
            let a = i32::from_le_bytes([bytes_a[0], bytes_a[1], bytes_a[2], bytes_a[3]]);
            let b = i32::from_le_bytes([bytes_b[0], bytes_b[1], bytes_b[2], bytes_b[3]]);
            a.cmp(&b)
        }
        (VALUE_TAG_BIGINT, VALUE_TAG_BIGINT)
        | (VALUE_TAG_DATETIME, VALUE_TAG_DATETIME)
        | (VALUE_TAG_TIME, VALUE_TAG_TIME) => {
            let a = i64::from_le_bytes(bytes_a.try_into().expect("8 bytes"));
            let b = i64::from_le_bytes(bytes_b.try_into().expect("8 bytes"));
            a.cmp(&b)
        }
        (VALUE_TAG_UINT, VALUE_TAG_UINT) | (VALUE_TAG_SET, VALUE_TAG_SET) => {
            let a = u64::from_le_bytes(bytes_a.try_into().expect("8 bytes"));
            let b = u64::from_le_bytes(bytes_b.try_into().expect("8 bytes"));
            a.cmp(&b)
        }
        (VALUE_TAG_BIT, VALUE_TAG_BIT) => {
            let a = u64::from_le_bytes(bytes_a[1..9].try_into().expect("8 bytes"));
            let b = u64::from_le_bytes(bytes_b[1..9].try_into().expect("8 bytes"));
            a.cmp(&b)
        }
        (VALUE_TAG_FLOAT32, VALUE_TAG_FLOAT32) => {
            let a = normalize_f32(f32::from_bits(u32::from_le_bytes(
                bytes_a.try_into().expect("4 bytes"),
            )));
            let b = normalize_f32(f32::from_bits(u32::from_le_bytes(
                bytes_b.try_into().expect("4 bytes"),
            )));
            a.total_cmp(&b)
        }
        (VALUE_TAG_FLOAT, VALUE_TAG_FLOAT) => {
            let a = normalize_f64(f64::from_bits(u64::from_le_bytes(
                bytes_a.try_into().expect("8 bytes"),
            )));
            let b = normalize_f64(f64::from_bits(u64::from_le_bytes(
                bytes_b.try_into().expect("8 bytes"),
            )));
            a.total_cmp(&b)
        }
        (
            VALUE_TAG_DECIMAL | VALUE_TAG_LONG_DECIMAL,
            VALUE_TAG_DECIMAL | VALUE_TAG_LONG_DECIMAL,
        ) => {
            // Those of one column have the same scale, which comes first.
            if let ([a_scale, a @ ..], [b_scale, b @ ..]) = (bytes_a, bytes_b)
                && a_scale == b_scale
                && let (Ok(a), Ok(b)) = (a.try_into(), b.try_into())
            {
                return i128::from_le_bytes(a).cmp(&i128::from_le_bytes(b));
            }
            let read = |bytes| decimal_codec::read(bytes).expect("checked before");
            read(bytes_a).cmp_numeric(read(bytes_b))
        }
        (VALUE_TAG_TEXT, VALUE_TAG_TEXT) => {
            if collation.is_binary() {
                bytes_a.cmp(bytes_b)
            } else if let (Ok(sa), Ok(sb)) =
                (std::str::from_utf8(bytes_a), std::str::from_utf8(bytes_b))
            {
                collation.cmp_str(sa, sb)
            } else {
                bytes_a.cmp(bytes_b)
            }
        }
        (VALUE_TAG_BYTES, VALUE_TAG_BYTES) => bytes_a.cmp(bytes_b),
        (VALUE_TAG_JSON, VALUE_TAG_JSON) => crate::json::json_compare_bytes(bytes_a, bytes_b),
        _ => tag_a.cmp(&tag_b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn i32_key_encoding_preserves_signed_order() {
        let samples = [i32::MIN, -1_000_000, -1, 0, 1, 42, 1_000_000, i32::MAX];
        let encoded: Vec<[u8; 4]> = samples.iter().copied().map(encode_i32_key).collect();
        for pair in encoded.windows(2) {
            assert!(pair[0] < pair[1], "{:?} not < {:?}", pair[0], pair[1]);
        }
        for (&orig, enc) in samples.iter().zip(encoded.iter()) {
            assert_eq!(decode_i32_key(enc).unwrap(), orig);
        }
    }

    #[test]
    fn i64_and_u64_key_encoding_round_trip() {
        let signed = [i64::MIN, -100, -1, 0, 1, 100, i64::MAX];
        let enc_s: Vec<[u8; 8]> = signed.iter().copied().map(encode_i64_key).collect();
        for pair in enc_s.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for (&v, e) in signed.iter().zip(enc_s.iter()) {
            assert_eq!(decode_i64_key(e).unwrap(), v);
        }

        let unsigned = [0u64, 1, 255, 65536, u64::MAX];
        let enc_u: Vec<[u8; 8]> = unsigned.iter().copied().map(encode_u64_key).collect();
        for pair in enc_u.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for (&v, e) in unsigned.iter().zip(enc_u.iter()) {
            assert_eq!(decode_u64_key(e).unwrap(), v);
        }
    }

    #[test]
    fn superblock_round_trip_and_corruption_checks() {
        let sb = Superblock::new_empty();
        let page = sb.encode_page();
        assert_eq!(Superblock::decode_and_verify(&page, 1).unwrap(), sb);

        // Bad magic
        let mut bad_magic = page;
        bad_magic[SUPERBLOCK_MAGIC_OFFSET] ^= 0xFF;
        assert!(matches!(
            Superblock::decode_and_verify(&bad_magic, 1),
            Err(StorageError::InvalidMagic(_))
        ));

        // Bad version
        let mut bad_ver = page;
        bad_ver[SUPERBLOCK_VERSION_OFFSET..SUPERBLOCK_VERSION_OFFSET + 4]
            .copy_from_slice(&99u32.to_le_bytes());
        assert!(matches!(
            Superblock::decode_and_verify(&bad_ver, 1),
            Err(StorageError::UnsupportedVersion(99))
        ));

        // Bad page size
        let mut bad_ps = page;
        bad_ps[SUPERBLOCK_PAGE_SIZE_OFFSET..SUPERBLOCK_PAGE_SIZE_OFFSET + 4]
            .copy_from_slice(&4096u32.to_le_bytes());
        assert!(matches!(
            Superblock::decode_and_verify(&bad_ps, 1),
            Err(StorageError::UnsupportedPageSize(4096))
        ));

        // Single bit flip in payload -> CorruptChecksum
        let mut flipped = page;
        flipped[100] ^= 0x01;
        assert!(matches!(
            Superblock::decode_and_verify(&flipped, 1),
            Err(StorageError::CorruptChecksum { page_id: 0, .. })
        ));
    }

    #[test]
    fn row_codec_round_trip_and_rejects_corrupt_inputs() {
        let cols = vec![
            ColumnDef {
                name: "id".to_owned(),
                col_type: ColumnType::Int,
                temporal_fsp: 0,
                not_null: true,
                primary_key: true,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
            ColumnDef {
                name: "label".to_owned(),
                col_type: ColumnType::Varchar(64),
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
            ColumnDef {
                name: "big".to_owned(),
                col_type: ColumnType::BigInt,
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
        ];

        let row = vec![
            Value::Int(-42),
            Value::Text("Coffee 茶".to_owned()),
            Value::Null,
        ];
        let encoded = encode_row(&row);
        assert_eq!(decode_row(&encoded, &cols).unwrap(), row);

        // Truncated row never panics
        for cut in 0..encoded.len() {
            assert!(decode_row(&encoded[..cut], &cols).is_err());
        }

        // Trailing garbage fails
        let mut extra = encoded.clone();
        extra.push(0x00);
        assert!(decode_row(&extra, &cols).is_err());

        // Invalid UTF-8 fails
        let mut bad_utf8 = encoded;
        let last = bad_utf8.len() - 2;
        bad_utf8[last] = 0xFF;
        assert!(decode_row(&bad_utf8, &cols).is_err());
    }

    #[test]
    fn composite_index_key_order_and_round_trip() {
        let cols = vec![
            ColumnDef {
                name: "k".to_owned(),
                col_type: ColumnType::Varchar(32),
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
            ColumnDef {
                name: "n".to_owned(),
                col_type: ColumnType::Int,
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
        ];
        let samples = vec![
            vec![Value::Null, Value::Null],
            vec![Value::Null, Value::Int(-10)],
            vec![Value::Null, Value::Int(0)],
            vec![Value::Text("".to_owned()), Value::Int(1)],
            vec![Value::Text("\0".to_owned()), Value::Int(-1)],
            vec![Value::Text("\0a".to_owned()), Value::Int(0)],
            vec![Value::Text("a".to_owned()), Value::Null],
            vec![Value::Text("a".to_owned()), Value::Int(i32::MIN)],
            vec![Value::Text("a".to_owned()), Value::Int(0)],
            vec![Value::Text("a".to_owned()), Value::Int(i32::MAX)],
            vec![Value::Text("a\0".to_owned()), Value::Int(1)],
            vec![Value::Text("aa".to_owned()), Value::Int(-5)],
            vec![Value::Text("b".to_owned()), Value::Int(0)],
        ];

        let mut encoded = Vec::new();
        for (i, row) in samples.iter().enumerate() {
            let (mut key, _) = encode_index_prefix(row, &cols, &[0, 1]).unwrap();
            let rid = pack_row_id(1, (i + 1) as u64);
            assert_eq!(row_id_generation(rid), 1);
            assert_eq!(row_id_slot(rid), (i + 1) as u64);
            key.extend_from_slice(&encode_u64_key(rid));
            let (decoded, loc) = decode_secondary_index_key(&key, &cols, &[0, 1], None).unwrap();
            assert_eq!(decoded, *row);
            assert_eq!(
                loc,
                DecodedLocator::RowId {
                    row_id: rid,
                    raw_key: encode_u64_key(rid)
                }
            );
            encoded.push(key);
        }

        for pair in encoded.windows(2) {
            assert!(pair[0] < pair[1], "{:?} not < {:?}", pair[0], pair[1]);
        }

        // Prefix upper bound strictly separates matching prefix from successor.
        let (p_a, _) = encode_index_prefix(&samples[7], &cols, &[0]).unwrap();
        let hi_a = next_prefix_key(&p_a).unwrap();
        assert!(encoded[6] >= p_a && encoded[6] < hi_a); // ("a", NULL)
        assert!(encoded[9] >= p_a && encoded[9] < hi_a); // ("a", MAX)
        assert!(encoded[10] >= hi_a); // ("a\0", 1)
    }

    #[test]
    fn i8_and_i128_key_encoding_preserves_signed_order() {
        let i8_samples = [i8::MIN, -42, -1, 0, 1, 42, i8::MAX];
        let enc8: Vec<[u8; 1]> = i8_samples.iter().copied().map(encode_i8_key).collect();
        for pair in enc8.windows(2) {
            assert!(pair[0] < pair[1], "{:?} not < {:?}", pair[0], pair[1]);
        }
        for (&orig, enc) in i8_samples.iter().zip(enc8.iter()) {
            assert_eq!(decode_i8_key(enc).unwrap(), orig);
        }
        assert!(decode_i8_key(&[]).is_err());
        assert!(decode_i8_key(&[0, 1]).is_err());

        let i128_samples = [
            i128::MIN,
            -10_000_000_000_000_000_000_000_000i128,
            -1,
            0,
            1,
            10_000_000_000_000_000_000_000_000i128,
            i128::MAX,
        ];
        let enc128: Vec<[u8; 16]> = i128_samples.iter().copied().map(encode_i128_key).collect();
        for pair in enc128.windows(2) {
            assert!(pair[0] < pair[1], "{:?} not < {:?}", pair[0], pair[1]);
        }
        for (&orig, enc) in i128_samples.iter().zip(enc128.iter()) {
            assert_eq!(decode_i128_key(enc).unwrap(), orig);
        }
        assert!(decode_i128_key(&[0u8; 15]).is_err());
    }

    #[test]
    fn new_types_row_codec_and_projected_decoding() {
        let cols = vec![
            ColumnDef {
                name: "flag".to_owned(),
                col_type: ColumnType::TinyInt,
                temporal_fsp: 0,
                not_null: true,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
            ColumnDef {
                name: "price".to_owned(),
                col_type: ColumnType::Decimal {
                    precision: 12,
                    scale: 2,
                },
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
            ColumnDef {
                name: "d".to_owned(),
                col_type: ColumnType::Date,
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
            ColumnDef {
                name: "dt".to_owned(),
                col_type: ColumnType::DateTime,
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
            ColumnDef {
                name: "ts".to_owned(),
                col_type: ColumnType::Timestamp,
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: true,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
            ColumnDef {
                name: "body".to_owned(),
                col_type: ColumnType::Text,
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: crate::collation::Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            },
        ];

        let row = vec![
            Value::TinyInt(-12),
            Value::Decimal(DecimalVal::new(-123456, 2)),
            Value::Date(crate::types::parse_date_str("2026-12-17").unwrap()),
            Value::DateTime(
                crate::types::parse_datetime_str("2026-12-17 13:45:09.123456").unwrap(),
            ),
            Value::DateTime(crate::types::parse_datetime_str("2026-12-17 00:00:00").unwrap()),
            Value::Text("long body text".to_owned()),
        ];

        let encoded = encode_row(&row);
        assert_eq!(decode_row(&encoded, &cols).unwrap(), row);

        // Projected decode requesting only columns 1 (Decimal) and 5 (Text) with pre-filter on col 5
        let mask = (1u64 << 1) | (1u64 << 5);
        let projected = decode_row_projected(
            &encoded,
            &cols,
            Some(mask),
            Some(RowColFilter::IsNotNull(5)),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            projected,
            vec![
                Value::Null,
                row[1].clone(),
                Value::Null,
                Value::Null,
                Value::Null,
                row[5].clone(),
            ]
        );
        assert!(
            decode_row_projected(&encoded, &cols, Some(mask), Some(RowColFilter::IsNull(5)))
                .unwrap()
                .is_none()
        );

        // Every truncated prefix fails cleanly without panicking.
        for cut in 0..encoded.len() {
            assert!(decode_row(&encoded[..cut], &cols).is_err());
            assert!(decode_row_projected(&encoded[..cut], &cols, None, None).is_err());
        }
    }

    #[test]
    fn new_types_index_keys_and_pk_locators_preserve_order() {
        let dec_type = ColumnType::Decimal {
            precision: 10,
            scale: 2,
        };
        let cases: Vec<(ColumnType, Vec<Value>)> = vec![
            (
                ColumnType::TinyInt,
                vec![
                    Value::Null,
                    Value::TinyInt(i8::MIN),
                    Value::TinyInt(-1),
                    Value::TinyInt(0),
                    Value::TinyInt(1),
                    Value::TinyInt(i8::MAX),
                ],
            ),
            (
                dec_type,
                vec![
                    Value::Null,
                    Value::Decimal(DecimalVal::new(-10050, 2)),
                    Value::Decimal(DecimalVal::new(-1, 2)),
                    Value::Decimal(DecimalVal::new(0, 2)),
                    Value::Decimal(DecimalVal::new(50, 2)),
                    Value::Decimal(DecimalVal::new(999999, 2)),
                ],
            ),
            (
                ColumnType::Date,
                vec![
                    Value::Null,
                    Value::Date(crate::types::parse_date_str("1969-12-31").unwrap()),
                    Value::Date(crate::types::parse_date_str("1970-01-01").unwrap()),
                    Value::Date(crate::types::parse_date_str("2026-12-17").unwrap()),
                ],
            ),
            (
                ColumnType::DateTime,
                vec![
                    Value::Null,
                    Value::DateTime(
                        crate::types::parse_datetime_str("1969-12-31 23:59:59").unwrap(),
                    ),
                    Value::DateTime(
                        crate::types::parse_datetime_str("1970-01-01 00:00:00").unwrap(),
                    ),
                    Value::DateTime(
                        crate::types::parse_datetime_str("2026-12-17 13:45:09.123456").unwrap(),
                    ),
                ],
            ),
            (
                ColumnType::Timestamp,
                vec![
                    Value::Null,
                    Value::DateTime(
                        crate::types::parse_datetime_str("2020-01-01 00:00:00").unwrap(),
                    ),
                    Value::DateTime(
                        crate::types::parse_datetime_str("2026-12-17 12:00:00").unwrap(),
                    ),
                ],
            ),
            (
                ColumnType::Text,
                vec![
                    Value::Null,
                    Value::Text(String::new()),
                    Value::Text("alpha".to_owned()),
                    Value::Text("beta".to_owned()),
                ],
            ),
        ];

        for (col_type, vals) in cases {
            let col_def = ColumnDef {
                name: "k".to_owned(),
                col_type,
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: if col_type.is_text_like() {
                    crate::collation::Collation::Utf8mb4Bin
                } else {
                    crate::collation::Collation::Binary
                },
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            };
            let mut keys = Vec::new();
            for val in &vals {
                let mut key = Vec::new();
                encode_index_col(&mut key, &col_def, val).unwrap();
                let lead = leading_index_col_slice(&key, col_type).unwrap();
                assert_eq!(lead, key.as_slice());

                let mut pos = 0;
                let decoded = decode_index_col(&key, &mut pos, &col_def).unwrap();
                assert_eq!(decoded, *val);
                assert_eq!(pos, key.len());

                if !matches!(val, Value::Null) {
                    let mut loc = Vec::new();
                    encode_pk_locator(&mut loc, &col_def, val).unwrap();
                    let mut lpos = 0;
                    let (pk_val, _raw) = decode_pk_locator(&loc, &mut lpos, &col_def).unwrap();
                    assert_eq!(pk_val, *val);
                    assert_eq!(lpos, loc.len());
                }
                keys.push(key);
            }
            for pair in keys.windows(2) {
                assert!(
                    pair[0] < pair[1],
                    "order broken for {col_type:?}: {:?} not < {:?}",
                    pair[0],
                    pair[1]
                );
            }
        }

        // Rescaling a lower-scale Decimal during index key encoding produces canonical column scale.
        let dec_col = ColumnDef {
            name: "d".to_owned(),
            col_type: dec_type,
            temporal_fsp: 0,
            not_null: false,
            primary_key: false,
            auto_increment: false,
            default_current_timestamp: false,
            default_current_timestamp_fsp: 0,
            collation: crate::collation::Collation::Binary,
            zerofill: false,
            display_width: None,
            enum_values: Vec::new(),
            extra: None,
            generated: None,
        };
        let mut key = Vec::new();
        encode_index_col(&mut key, &dec_col, &Value::Decimal(DecimalVal::new(15, 1))).unwrap();
        let mut pos = 0;
        let decoded = decode_index_col(&key, &mut pos, &dec_col).unwrap();
        assert_eq!(decoded, Value::Decimal(DecimalVal::new(150, 2)));
    }

    #[test]
    fn superblock_timeline_id_round_trip_and_hex_helpers() {
        let legacy = Superblock::new_empty();
        assert_eq!(legacy.timeline_id, [0u8; 16]);
        assert_eq!(format_timeline_id_hex(legacy.timeline_id), None);
        let legacy_page = legacy.encode_page();
        let (decoded_legacy, _) = Superblock::decode_without_size_check(&legacy_page).unwrap();
        assert_eq!(decoded_legacy.timeline_id, [0u8; 16]);

        let tid_a = generate_timeline_id();
        assert_ne!(tid_a, [0u8; 16]);
        let tid_b = generate_distinct_timeline_id(Some(tid_a));
        assert_ne!(tid_b, [0u8; 16]);
        assert_ne!(tid_a, tid_b);

        let hex_a = format_timeline_id_hex(tid_a).unwrap();
        assert_eq!(hex_a.len(), 32);
        assert_eq!(parse_timeline_id_hex(&hex_a).unwrap(), tid_a);
        assert_eq!(parse_timeline_id_hex(&hex_a.to_uppercase()).unwrap(), tid_a);
        assert!(parse_timeline_id_hex(&"0".repeat(32)).is_err());
        assert!(parse_timeline_id_hex("abcd").is_err());
        assert!(parse_timeline_id_hex(&"z".repeat(32)).is_err());

        let mut sb = Superblock::new_empty();
        sb.timeline_id = tid_a;
        let page0 = sb.encode_page();
        let (decoded, _) = Superblock::decode_without_size_check(&page0).unwrap();
        assert_eq!(decoded.timeline_id, tid_a);
    }

    #[test]
    fn scan_raw_row_spans_rejects_corrupt_bit_width() {
        let cols = [ColumnDef {
            name: "b".to_owned(),
            col_type: ColumnType::Bit(8),
            temporal_fsp: 0,
            not_null: false,
            primary_key: false,
            auto_increment: false,
            default_current_timestamp: false,
            default_current_timestamp_fsp: 0,
            collation: crate::collation::Collation::Binary,
            zerofill: false,
            display_width: None,
            enum_values: Vec::new(),
            extra: None,
            generated: None,
        }];
        for bad_width in [0u8, 65u8] {
            let mut raw = Vec::with_capacity(13);
            raw.push(ROW_FORMAT_VERSION);
            raw.extend_from_slice(&1u16.to_le_bytes());
            raw.push(VALUE_TAG_BIT);
            raw.push(bad_width);
            raw.extend_from_slice(&42u64.to_le_bytes());
            let mut spans = vec![(0u8, 0usize, 0usize)];
            let err = scan_raw_row_spans(&raw, &cols, 1, &mut spans)
                .expect_err("corrupt BIT width must fail");
            assert!(
                err.to_string().contains("invalid BIT width"),
                "unexpected error for width {bad_width}: {err}"
            );

            let valid_spans = [(VALUE_TAG_BIT, 4usize, 13usize)];
            let mut dst = Vec::new();
            let err2 = encode_raw_row_text_cells(&raw, &cols, &valid_spans, &[0], &mut dst)
                .expect_err("corrupt BIT width in text encoding must fail");
            assert!(
                err2.to_string().contains("invalid BIT width"),
                "unexpected encode error for width {bad_width}: {err2}"
            );
        }
    }
}
