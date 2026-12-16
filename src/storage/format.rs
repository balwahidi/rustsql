use std::fmt;
use std::io;
use std::path::PathBuf;

use crate::catalog::ColumnDef;
use crate::error::{ErrorCategory, SqlError};
use crate::types::{ColumnType, Value};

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

/// Maximum B+ tree key length in bytes (guarantees >= 5 internal keys or >= 2 max inline leaf
/// cells per 8 KiB page so every node split always succeeds).
pub const MAX_KEY_BYTES: usize = 1536;

/// Values larger than this threshold spill into `PageType::Overflow` page chains.
pub const MAX_INLINE_VALUE_BYTES: usize = 2000;

/// Prefix bytes stored inline inside the leaf cell when a value overflows.
pub const OVERFLOW_INLINE_PREFIX: usize = 128;

/// Upper bound on a single encoded value read from disk (prevents OOM on corrupt lengths).
pub const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

const ROW_FORMAT_VERSION: u8 = 1;
const VALUE_TAG_NULL: u8 = 0;
const VALUE_TAG_INT: u8 = 1;
const VALUE_TAG_BIGINT: u8 = 2;
const VALUE_TAG_TEXT: u8 = 3;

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
                "transaction dirty page count {dirty_pages} exceeds maximum limit of {max_pages} pages"
            ),
            Self::WalHalted(reason) => {
                write!(
                    f,
                    "WAL halted after uncertain sync failure (recovery required): {reason}"
                )
            }
            Self::DiskFull(reason) => write!(f, "storage disk full: {reason}"),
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
        }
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

/// Encodes a typed row into an explicit little-endian self-describing byte vector.
pub fn encode_row(values: &[Value]) -> Vec<u8> {
    let mut approx = 3usize;
    for v in values {
        approx += match v {
            Value::Null => 1,
            Value::Int(_) => 5,
            Value::BigInt(_) => 9,
            Value::Text(s) => 5 + s.len(),
        };
    }
    let mut out = Vec::with_capacity(approx);
    out.push(ROW_FORMAT_VERSION);
    let count = u16::try_from(values.len()).expect("column count fits u16");
    out.extend_from_slice(&count.to_le_bytes());

    for val in values {
        match val {
            Value::Null => out.push(VALUE_TAG_NULL),
            Value::Int(v) => {
                out.push(VALUE_TAG_INT);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Value::BigInt(v) => {
                out.push(VALUE_TAG_BIGINT);
                out.extend_from_slice(&v.to_le_bytes());
            }
            Value::Text(s) => {
                out.push(VALUE_TAG_TEXT);
                let byte_len = u32::try_from(s.len()).expect("text length fits u32");
                out.extend_from_slice(&byte_len.to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
        }
    }
    out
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
                if col.not_null {
                    return Err(corrupt(format!(
                        "NULL value decoded for NOT NULL column '{}'",
                        col.name
                    )));
                }
                Value::Null
            }
            VALUE_TAG_INT => {
                if col.col_type != ColumnType::Int {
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
                if !matches!(col.col_type, ColumnType::Varchar(_)) {
                    return Err(corrupt(format!(
                        "TEXT value decoded for non-VARCHAR column '{}'",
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
                not_null: true,
                primary_key: true,
            },
            ColumnDef {
                name: "label".to_owned(),
                col_type: ColumnType::Varchar(64),
                not_null: false,
                primary_key: false,
            },
            ColumnDef {
                name: "big".to_owned(),
                col_type: ColumnType::BigInt,
                not_null: false,
                primary_key: false,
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
}
