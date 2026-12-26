use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;

use crate::storage::format::{
    INVALID_PAGE_ID, MAX_INLINE_KEY_BYTES, MAX_INLINE_VALUE_BYTES, MAX_KEY_BYTES, MAX_VALUE_BYTES,
    OVERFLOW_INLINE_PREFIX, PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, PageType, StorageError,
};
use crate::storage::pager::PageAccess;

const USABLE_PAGE_BYTES: usize = PAGE_SIZE - PAGE_HEADER_SIZE;
const SLOT_SIZE: usize = 4;
const OVERFLOW_PAYLOAD_CAPACITY: usize = PAGE_SIZE - PAGE_HEADER_SIZE;
const MAX_TREE_DEPTH: usize = 64;

const CELL_FLAG_INLINE: u8 = 0;
const CELL_FLAG_OVERFLOW: u8 = 1;
/// The key goes on in an overflow chain. The cell has its first [`MAX_INLINE_KEY_BYTES`] bytes.
const CELL_FLAG_KEY_TAIL: u8 = 2;
const CELL_FLAG_KEY_TAIL_AND_OVERFLOW: u8 = CELL_FLAG_KEY_TAIL | CELL_FLAG_OVERFLOW;
/// The same for an internal cell, in its key length.
const INTERNAL_KEY_TAIL: u16 = 0x8000;
/// The largest cell. A page that cannot take one more has at least two others, so that every split
/// leaves two pages that are not too full.
const MAX_CELL_BYTES: usize = USABLE_PAGE_BYTES / 2 - SLOT_SIZE;

/// Target left-leaf fill ratio during rightmost sequential appends (90% of usable bytes).
/// Directly applies Gate B E04/E05 findings to avoid symmetric 50/50 sequential split bloat.
const RIGHTMOST_SPLIT_TARGET_BYTES: usize = (USABLE_PAGE_BYTES * 90) / 100;

/// Raw `(key_bytes, value_bytes)` entry returned by B+ tree scans.
pub type KeyValuePair = (Vec<u8>, Vec<u8>);

/// Key range of [`BTree::scan_ordered`]. `None` leaves that side open.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScanBounds<'a> {
    pub lower: Option<&'a [u8]>,
    pub lower_inclusive: bool,
    pub upper: Option<&'a [u8]>,
    pub upper_inclusive: bool,
}

/// What [`BTree::scan_ordered`] does after the visitor has seen an entry.
#[derive(Debug)]
pub enum ScanStep {
    /// Go on with the next entry in scan order.
    Next,
    /// End the scan.
    Stop,
    /// Jump to the first entry with a key `>=` the given one, or, in a reverse scan, to the last
    /// entry with a key `<` it. Entries already passed are never visited again.
    Seek(Vec<u8>),
}

/// Diagnostic and occupancy metrics collected for a B+ tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BTreeStats {
    pub leaf_pages: u32,
    pub internal_pages: u32,
    pub overflow_pages: u32,
    pub height: u32,
    pub entry_count: u64,
    pub logical_bytes: u64,
    pub leaf_live_bytes: u64,
    pub leaf_capacity_bytes: u64,
}

impl BTreeStats {
    pub fn total_pages(&self) -> u32 {
        self.leaf_pages + self.internal_pages + self.overflow_pages
    }

    /// Fraction of allocated leaf-page bytes occupied by header, slot directory, and live cells.
    pub fn leaf_fill_factor(&self) -> f64 {
        if self.leaf_capacity_bytes == 0 {
            0.0
        } else {
            self.leaf_live_bytes as f64 / self.leaf_capacity_bytes as f64
        }
    }

    /// Space amplification factor (`total_tree_bytes / logical_key_value_bytes`).
    pub fn space_amplification(&self) -> f64 {
        if self.logical_bytes == 0 {
            0.0
        } else {
            (u64::from(self.total_pages()) * PAGE_SIZE as u64) as f64 / self.logical_bytes as f64
        }
    }
}

/// The key in a cell. `tail` is `(length of the whole key, first page of the chain)` for one that is
/// longer than [`MAX_INLINE_KEY_BYTES`], of which `inline` has that many bytes.
#[derive(Debug, Clone, Copy)]
struct CellKey<'a> {
    inline: &'a [u8],
    tail: Option<(u32, u32)>,
}

/// A key to look for that is no longer than what a cell holds, so that a cell shows how its key
/// compares without a look at an overflow chain.
#[derive(Debug, Clone, Copy)]
struct ShortKey<'a>(&'a [u8]);

impl<'a> ShortKey<'a> {
    #[inline]
    fn new(key: &'a [u8]) -> Option<Self> {
        (key.len() <= MAX_INLINE_KEY_BYTES).then_some(Self(key))
    }
}

impl<'a> CellKey<'a> {
    /// How this key compares with `other`.
    #[inline]
    fn compare(&self, other: ShortKey<'_>) -> Ordering {
        match compare_keys(self.inline, other.0) {
            Ordering::Equal if self.tail.is_some() => Ordering::Greater,
            order => order,
        }
    }

    /// The whole key.
    fn read<P: PageAccess + ?Sized>(&self, pager: &mut P) -> Result<Cow<'a, [u8]>, StorageError> {
        match self.tail {
            None => Ok(Cow::Borrowed(self.inline)),
            Some((len, head)) => read_overflow_value(pager, self.inline, len, head).map(Cow::Owned),
        }
    }

    fn len(&self) -> u64 {
        self.tail
            .map_or(self.inline.len() as u64, |(len, _)| u64::from(len))
    }
}

#[derive(Debug, Clone, Copy)]
struct LeafCellRef<'a> {
    key: CellKey<'a>,
    inline_val: &'a [u8],
    overflow: Option<(u32, u32)>, // (total_val_len, overflow_head)
}

impl LeafCellRef<'_> {
    /// Whether a part of the entry is on overflow pages.
    fn is_spilled(&self) -> bool {
        self.overflow.is_some() || self.key.tail.is_some()
    }

    /// The first pages of its overflow chains.
    fn chains(&self) -> impl Iterator<Item = u32> + use<> {
        let chains = [self.overflow, self.key.tail];
        chains.into_iter().flatten().map(|(_, head)| head)
    }

    fn read_value<P: PageAccess + ?Sized>(
        &self,
        pager: &mut P,
    ) -> Result<Cow<'_, [u8]>, StorageError> {
        match self.overflow {
            None => Ok(Cow::Borrowed(self.inline_val)),
            Some((len, head)) => {
                read_overflow_value(pager, self.inline_val, len, head).map(Cow::Owned)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct InternalCellRef<'a> {
    key: CellKey<'a>,
    right_child: u32,
}

#[inline]
const fn pack_aux0(cell_count: u16, free_end: u16) -> u32 {
    (cell_count as u32) | ((free_end as u32) << 16)
}

#[inline]
const fn unpack_aux0(aux0: u32) -> (u16, u16) {
    ((aux0 & 0xFFFF) as u16, ((aux0 >> 16) & 0xFFFF) as u16)
}

fn validate_slotted_layout(
    page_id: u32,
    cell_count: u16,
    free_end: u16,
) -> Result<(usize, usize), StorageError> {
    let count = cell_count as usize;
    let fe = free_end as usize;
    let slot_end = PAGE_HEADER_SIZE + count * SLOT_SIZE;
    if fe > PAGE_SIZE || slot_end > fe {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!(
                "invalid slotted page bounds: cell_count={count}, slot_end={slot_end}, free_end={fe}"
            ),
        });
    }
    Ok((count, fe))
}

#[inline]
fn read_slot(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    cell_count: usize,
    free_end: usize,
    idx: usize,
) -> Result<(usize, usize), StorageError> {
    let pos = PAGE_HEADER_SIZE + idx * SLOT_SIZE;
    if idx < cell_count
        && let Some(&[a, b, c, d]) = page.get(pos..pos + SLOT_SIZE)
    {
        let offset = usize::from(u16::from_le_bytes([a, b]));
        let len = usize::from(u16::from_le_bytes([c, d]));
        if offset >= free_end && offset + len <= PAGE_SIZE {
            return Ok((offset, len));
        }
    }
    read_bad_slot(page, page_id, cell_count, free_end, idx)
}

/// Says what is wrong with a slot.
#[cold]
fn read_bad_slot(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    cell_count: usize,
    free_end: usize,
    idx: usize,
) -> Result<(usize, usize), StorageError> {
    if idx >= cell_count {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!("slot index {idx} out of bounds (cell_count={cell_count})"),
        });
    }
    let pos = PAGE_HEADER_SIZE + idx * SLOT_SIZE;
    let offset = u16::from_le_bytes([page[pos], page[pos + 1]]) as usize;
    let len = u16::from_le_bytes([page[pos + 2], page[pos + 3]]) as usize;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| StorageError::CorruptPage {
            page_id,
            reason: "slot offset+len overflow".to_owned(),
        })?;
    if offset < free_end || end > PAGE_SIZE {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!(
                "slot {idx} range [{offset}..{end}) outside valid payload region [{free_end}..{PAGE_SIZE})"
            ),
        });
    }
    Ok((offset, len))
}

fn write_slot(page: &mut [u8; PAGE_SIZE], idx: usize, offset: u16, len: u16) {
    let pos = PAGE_HEADER_SIZE + idx * SLOT_SIZE;
    page[pos..pos + 2].copy_from_slice(&offset.to_le_bytes());
    page[pos + 2..pos + 4].copy_from_slice(&len.to_le_bytes());
}

/// Compares the key of a leaf cell with `target`. The rest of the cell is checked by
/// [`parse_leaf_cell`], for the one cell that a search ends at.
#[inline]
fn compare_leaf_cell(
    cell: &[u8],
    page_id: u32,
    target: ShortKey<'_>,
) -> Result<Ordering, StorageError> {
    if let Some(&[a, b, CELL_FLAG_INLINE, ..]) = cell.first_chunk::<6>()
        && let Some(key) = cell.get(6..6 + usize::from(u16::from_le_bytes([a, b])))
    {
        return Ok(compare_keys(key, target.0));
    }
    parse_leaf_cell(cell, page_id).map(|cell| cell.key.compare(target))
}

/// The first eight bytes of a key as a number, with zeros after a shorter one. A key of eight bytes
/// or more whose number is another one compares with this key as the numbers do: a byte after the end
/// of this key can only make it greater.
#[inline]
fn first_eight(key: &[u8]) -> u64 {
    let mut start = [0; 8];
    let len = key.len().min(8);
    start[..len].copy_from_slice(&key[..len]);
    u64::from_be_bytes(start)
}

/// Compares two keys. The first eight bytes decide most comparisons.
#[inline]
fn compare_keys(a: &[u8], b: &[u8]) -> Ordering {
    if let (Some(x), Some(y)) = (a.first_chunk::<8>(), b.first_chunk::<8>()) {
        let (x, y) = (u64::from_be_bytes(*x), u64::from_be_bytes(*y));
        if x != y {
            return x.cmp(&y);
        }
        return a[8..].cmp(&b[8..]);
    }
    let len = a.len().min(b.len());
    if let (Some(x), Some(y)) = (a[..len].first_chunk(), b[..len].first_chunk())
        && let (Some(x_end), Some(y_end)) = (a[..len].last_chunk(), b[..len].last_chunk())
    {
        // Such as an `INT`: the first and the last four of the bytes that both have. Where these
        // overlap, the first four were equal.
        let number = |start: &[u8; 4], end: &[u8; 4]| {
            u64::from(u32::from_be_bytes(*start)) << 32 | u64::from(u32::from_be_bytes(*end))
        };
        let order = number(x, x_end).cmp(&number(y, y_end));
        return order.then(a.len().cmp(&b.len()));
    }
    a.cmp(b)
}

#[inline]
fn parse_leaf_cell(cell: &[u8], page_id: u32) -> Result<LeafCellRef<'_>, StorageError> {
    if cell.len() < 6 {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!("leaf cell too short ({} bytes)", cell.len()),
        });
    }
    let key_len = u16::from_le_bytes([cell[0], cell[1]]) as usize;
    let flags = cell[2];
    let inline_len = u16::from_le_bytes([cell[4], cell[5]]) as usize;

    match flags {
        CELL_FLAG_INLINE => {
            let expected = 6usize
                .checked_add(key_len)
                .and_then(|v| v.checked_add(inline_len))
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id,
                    reason: "leaf inline cell length overflow".to_owned(),
                })?;
            if expected != cell.len() {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!(
                        "leaf inline cell length mismatch: header implies {expected}, slot has {}",
                        cell.len()
                    ),
                });
            }
            let key = &cell[6..6 + key_len];
            let inline_val = &cell[6 + key_len..6 + key_len + inline_len];
            Ok(LeafCellRef {
                key: CellKey {
                    inline: key,
                    tail: None,
                },
                inline_val,
                overflow: None,
            })
        }
        CELL_FLAG_KEY_TAIL | CELL_FLAG_KEY_TAIL_AND_OVERFLOW => {
            parse_tailed_leaf_cell(cell, page_id, key_len, inline_len)
        }
        CELL_FLAG_OVERFLOW => {
            if cell.len() < 14 {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!("leaf overflow cell too short ({} bytes)", cell.len()),
                });
            }
            let total_val_len = u32::from_le_bytes([cell[6], cell[7], cell[8], cell[9]]);
            let overflow_head = u32::from_le_bytes([cell[10], cell[11], cell[12], cell[13]]);
            let expected = 14usize
                .checked_add(key_len)
                .and_then(|v| v.checked_add(inline_len))
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id,
                    reason: "leaf overflow cell length overflow".to_owned(),
                })?;
            if expected != cell.len() {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!(
                        "leaf overflow cell length mismatch: header implies {expected}, slot has {}",
                        cell.len()
                    ),
                });
            }
            if overflow_head == INVALID_PAGE_ID {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: "overflow leaf cell has invalid head page 0".to_owned(),
                });
            }
            if (total_val_len as usize) <= inline_len || (total_val_len as usize) > MAX_VALUE_BYTES
            {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!(
                        "invalid overflow total_val_len {total_val_len} (inline={inline_len})"
                    ),
                });
            }
            let key = &cell[14..14 + key_len];
            let inline_val = &cell[14 + key_len..14 + key_len + inline_len];
            Ok(LeafCellRef {
                key: CellKey {
                    inline: key,
                    tail: None,
                },
                inline_val,
                overflow: Some((total_val_len, overflow_head)),
            })
        }
        other => Err(StorageError::CorruptPage {
            page_id,
            reason: format!("unknown leaf cell flags 0x{other:02x}"),
        }),
    }
}

/// Reads the length and the first page of a key tail, which `inline_len` bytes in the cell precede.
fn parse_key_tail(
    bytes: &[u8; 8],
    page_id: u32,
    inline_len: usize,
) -> Result<(u32, u32), StorageError> {
    let [a, b, c, d, e, f, g, h] = *bytes;
    let (total, head) = (
        u32::from_le_bytes([a, b, c, d]),
        u32::from_le_bytes([e, f, g, h]),
    );
    if inline_len != MAX_INLINE_KEY_BYTES
        || total as usize <= inline_len
        || total as usize > MAX_KEY_BYTES
        || head == INVALID_PAGE_ID
    {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!(
                "invalid key tail: {inline_len} of {total} bytes in the cell, first page {head}"
            ),
        });
    }
    Ok((total, head))
}

/// A leaf cell with [`CELL_FLAG_KEY_TAIL`]: the header, the fields of an overflow value if it has one,
/// those of the key tail, the start of the key and the value.
fn parse_tailed_leaf_cell(
    cell: &[u8],
    page_id: u32,
    key_len: usize,
    inline_len: usize,
) -> Result<LeafCellRef<'_>, StorageError> {
    let corrupt = |reason: &str| StorageError::CorruptPage {
        page_id,
        reason: format!("leaf cell with a key tail: {reason}"),
    };
    let mut rest = cell.get(6..).unwrap_or_default();
    let mut overflow = None;
    if cell[2] == CELL_FLAG_KEY_TAIL_AND_OVERFLOW {
        let Some((&[a, b, c, d, e, f, g, h], after)) = rest.split_first_chunk::<8>() else {
            return Err(corrupt("too short"));
        };
        let (total, head) = (
            u32::from_le_bytes([a, b, c, d]),
            u32::from_le_bytes([e, f, g, h]),
        );
        if head == INVALID_PAGE_ID
            || total as usize <= inline_len
            || total as usize > MAX_VALUE_BYTES
        {
            return Err(corrupt("invalid overflow value"));
        }
        overflow = Some((total, head));
        rest = after;
    }
    let Some((tail, rest)) = rest.split_first_chunk::<8>() else {
        return Err(corrupt("too short"));
    };
    let tail = parse_key_tail(tail, page_id, key_len)?;
    if rest.len() != key_len + inline_len {
        return Err(corrupt("length mismatch"));
    }
    let (inline, inline_val) = rest.split_at(key_len);
    Ok(LeafCellRef {
        key: CellKey {
            inline,
            tail: Some(tail),
        },
        inline_val,
        overflow,
    })
}

fn parse_internal_cell(cell: &[u8], page_id: u32) -> Result<InternalCellRef<'_>, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage { page_id, reason };
    let Some((&[a, b, c, d, e, f], mut rest)) = cell.split_first_chunk::<6>() else {
        return Err(corrupt(format!(
            "internal cell too short ({} bytes)",
            cell.len()
        )));
    };
    let key_field = u16::from_le_bytes([a, b]);
    let key_len = usize::from(key_field & !INTERNAL_KEY_TAIL);
    let right_child = u32::from_le_bytes([c, d, e, f]);
    let mut tail = None;
    if key_field & INTERNAL_KEY_TAIL != 0 {
        let Some((fields, after)) = rest.split_first_chunk::<8>() else {
            return Err(corrupt(
                "internal cell with a key tail too short".to_owned(),
            ));
        };
        tail = Some(parse_key_tail(fields, page_id, key_len)?);
        rest = after;
    }
    if rest.len() != key_len {
        return Err(corrupt(format!(
            "internal cell length mismatch: header implies a key of {key_len}, slot has {}",
            rest.len()
        )));
    }
    if right_child == INVALID_PAGE_ID {
        return Err(corrupt(
            "internal cell has invalid right_child 0".to_owned(),
        ));
    }
    Ok(InternalCellRef {
        key: CellKey { inline: rest, tail },
        right_child,
    })
}

fn encode_inline_leaf_cell(key: &[u8], val: &[u8]) -> Vec<u8> {
    let mut cell = Vec::with_capacity(6 + key.len() + val.len());
    cell.extend_from_slice(&(key.len() as u16).to_le_bytes());
    cell.push(CELL_FLAG_INLINE);
    cell.push(0);
    cell.extend_from_slice(&(val.len() as u16).to_le_bytes());
    cell.extend_from_slice(key);
    cell.extend_from_slice(val);
    cell
}

fn encode_overflow_leaf_cell(
    key: &[u8],
    inline_prefix: &[u8],
    total_val_len: u32,
    overflow_head: u32,
) -> Vec<u8> {
    let mut cell = Vec::with_capacity(14 + key.len() + inline_prefix.len());
    cell.extend_from_slice(&(key.len() as u16).to_le_bytes());
    cell.push(CELL_FLAG_OVERFLOW);
    cell.push(0);
    cell.extend_from_slice(&(inline_prefix.len() as u16).to_le_bytes());
    cell.extend_from_slice(&total_val_len.to_le_bytes());
    cell.extend_from_slice(&overflow_head.to_le_bytes());
    cell.extend_from_slice(key);
    cell.extend_from_slice(inline_prefix);
    cell
}

/// Encodes a leaf cell whose key goes on in the chain at `key_head`. `overflow` is as in
/// [`LeafCellRef`].
fn encode_tailed_leaf_cell(
    key: &[u8],
    key_head: u32,
    inline_val: &[u8],
    overflow: Option<(u32, u32)>,
) -> Vec<u8> {
    let mut cell = Vec::with_capacity(22 + MAX_INLINE_KEY_BYTES + inline_val.len());
    cell.extend_from_slice(&(MAX_INLINE_KEY_BYTES as u16).to_le_bytes());
    cell.push(if overflow.is_some() {
        CELL_FLAG_KEY_TAIL_AND_OVERFLOW
    } else {
        CELL_FLAG_KEY_TAIL
    });
    cell.push(0);
    cell.extend_from_slice(&(inline_val.len() as u16).to_le_bytes());
    if let Some((total, head)) = overflow {
        cell.extend_from_slice(&total.to_le_bytes());
        cell.extend_from_slice(&head.to_le_bytes());
    }
    cell.extend_from_slice(&(key.len() as u32).to_le_bytes());
    cell.extend_from_slice(&key_head.to_le_bytes());
    cell.extend_from_slice(&key[..MAX_INLINE_KEY_BYTES]);
    cell.extend_from_slice(inline_val);
    cell
}

/// Encodes an internal cell. A long key gets an overflow chain of its own, as the entry that it was
/// read from can go before the separator does.
fn build_internal_cell<P: PageAccess + ?Sized>(
    pager: &mut P,
    key: &[u8],
    right_child: u32,
) -> Result<Vec<u8>, StorageError> {
    let inline = &key[..key.len().min(MAX_INLINE_KEY_BYTES)];
    let tail = &key[inline.len()..];
    let mut cell = Vec::with_capacity(14 + inline.len());
    let flag = if tail.is_empty() {
        0
    } else {
        INTERNAL_KEY_TAIL
    };
    cell.extend_from_slice(&(inline.len() as u16 | flag).to_le_bytes());
    cell.extend_from_slice(&right_child.to_le_bytes());
    if !tail.is_empty() {
        let head = write_overflow_chain(pager, tail)?;
        cell.extend_from_slice(&(key.len() as u32).to_le_bytes());
        cell.extend_from_slice(&head.to_le_bytes());
    }
    cell.extend_from_slice(inline);
    Ok(cell)
}

fn init_leaf_page(page_id: u32, prev_leaf: u32, next_leaf: u32) -> Box<[u8; PAGE_SIZE]> {
    let mut page = Box::new([0u8; PAGE_SIZE]);
    let mut header = PageHeader::new(PageType::BTreeLeaf, page_id);
    header.aux0 = pack_aux0(0, PAGE_SIZE as u16);
    header.aux1 = prev_leaf;
    header.aux2 = next_leaf;
    header.encode(page.as_mut());
    page
}

fn init_internal_page(page_id: u32, leftmost_child: u32, height: u32) -> Box<[u8; PAGE_SIZE]> {
    let mut page = Box::new([0u8; PAGE_SIZE]);
    let mut header = PageHeader::new(PageType::BTreeInternal, page_id);
    header.aux0 = pack_aux0(0, PAGE_SIZE as u16);
    header.aux1 = leftmost_child;
    header.aux2 = height;
    header.encode(page.as_mut());
    page
}

fn rebuild_leaf_page<C: AsRef<[u8]>>(
    page_id: u32,
    prev_leaf: u32,
    next_leaf: u32,
    cells: &[C],
) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
    let mut page = init_leaf_page(page_id, prev_leaf, next_leaf);
    let mut free_end = PAGE_SIZE;
    let slot_end = PAGE_HEADER_SIZE + cells.len() * SLOT_SIZE;
    for (idx, cell) in cells.iter().map(AsRef::as_ref).enumerate() {
        if free_end < slot_end + cell.len() {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: "cells overflow leaf page during rebuild".to_owned(),
            });
        }
        free_end -= cell.len();
        page[free_end..free_end + cell.len()].copy_from_slice(cell);
        write_slot(page.as_mut(), idx, free_end as u16, cell.len() as u16);
    }
    let aux0 = pack_aux0(cells.len() as u16, free_end as u16);
    page[20..24].copy_from_slice(&aux0.to_le_bytes());
    Ok(page)
}

fn rebuild_internal_page<C: AsRef<[u8]>>(
    page_id: u32,
    leftmost_child: u32,
    height: u32,
    cells: &[C],
) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
    let mut page = init_internal_page(page_id, leftmost_child, height);
    let mut free_end = PAGE_SIZE;
    let slot_end = PAGE_HEADER_SIZE + cells.len() * SLOT_SIZE;
    for (idx, cell) in cells.iter().map(AsRef::as_ref).enumerate() {
        if free_end < slot_end + cell.len() {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: "cells overflow internal page during rebuild".to_owned(),
            });
        }
        free_end -= cell.len();
        page[free_end..free_end + cell.len()].copy_from_slice(cell);
        write_slot(page.as_mut(), idx, free_end as u16, cell.len() as u16);
    }
    let aux0 = pack_aux0(cells.len() as u16, free_end as u16);
    page[20..24].copy_from_slice(&aux0.to_le_bytes());
    Ok(page)
}

/// The cells of a page in the order of their slots, where they lie in it.
fn cell_slices(page: &[u8; PAGE_SIZE], page_id: u32) -> Result<Vec<&[u8]>, StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    let (cell_count, free_end) = unpack_aux0(header.aux0);
    let (count, fe) = validate_slotted_layout(page_id, cell_count, free_end)?;
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let (off, len) = read_slot(page, page_id, count, fe, idx)?;
        out.push(&page[off..off + len]);
    }
    Ok(out)
}

/// Copies of the cells of a page, see [`cell_slices`].
fn extract_all_cells(page: &[u8; PAGE_SIZE], page_id: u32) -> Result<Vec<Vec<u8>>, StorageError> {
    let cells = cell_slices(page, page_id)?;
    Ok(cells.into_iter().map(<[u8]>::to_vec).collect())
}

fn compact_slotted_page(page: &mut [u8; PAGE_SIZE], page_id: u32) -> Result<(), StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    let before = *page;
    let cells = cell_slices(&before, page_id)?;
    let rebuilt = match header.page_type {
        PageType::BTreeLeaf => rebuild_leaf_page(page_id, header.aux1, header.aux2, &cells)?,
        PageType::BTreeInternal => {
            rebuild_internal_page(page_id, header.aux1, header.aux2, &cells)?
        }
        other => {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!("cannot compact non-btree page {other:?}"),
            });
        }
    };
    page.copy_from_slice(rebuilt.as_ref());
    Ok(())
}

/// Binary searches the leaf `page_id` for `key`, as [`search_leaf`].
fn find_in_leaf<P: PageAccess + ?Sized>(
    pager: &mut P,
    page_id: u32,
    key: &[u8],
) -> Result<Result<usize, usize>, StorageError> {
    if let Some(key) = ShortKey::new(key) {
        return search_leaf(pager.read_page(page_id)?, page_id, key);
    }
    let (count, _, _) = leaf_layout(pager.read_page(page_id)?, page_id)?;
    let (mut lo, mut hi) = (0, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match compare_slot(pager, page_id, mid, key)? {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => return Ok(Ok(mid)),
        }
    }
    Ok(Err(lo))
}

/// Compares the key in slot `idx` of a leaf with `other`, both of any length.
fn compare_slot<P: PageAccess + ?Sized>(
    pager: &mut P,
    page_id: u32,
    idx: usize,
    other: &[u8],
) -> Result<Ordering, StorageError> {
    let page = pager.read_page(page_id)?;
    let (count, free_end, _) = leaf_layout(page, page_id)?;
    let key = leaf_cell_at(page, page_id, count, free_end, idx)?.key;
    if let Some(other) = ShortKey::new(other) {
        return Ok(key.compare(other));
    }
    let Some((len, head)) = key.tail else {
        return Ok(compare_keys(key.inline, other));
    };
    let inline = key.inline.to_vec();
    match inline.as_slice().cmp(&other[..inline.len()]) {
        Ordering::Equal => {
            let key = read_overflow_value(pager, &inline, len, head)?;
            Ok(key.as_slice().cmp(other))
        }
        order => Ok(order),
    }
}

/// The key and the value in slot `idx` of a leaf.
fn read_entry<P: PageAccess + ?Sized>(
    pager: &mut P,
    page_id: u32,
    idx: usize,
) -> Result<KeyValuePair, StorageError> {
    let page = pager.read_page(page_id)?;
    let (count, free_end, _) = leaf_layout(page, page_id)?;
    let (off, len) = read_slot(page, page_id, count, free_end, idx)?;
    let cell = page[off..off + len].to_vec();
    let cell = parse_leaf_cell(&cell, page_id)?;
    let key = cell.key.read(pager)?.into_owned();
    Ok((key, cell.read_value(pager)?.into_owned()))
}

/// Binary searches a leaf page for `target_key`.
/// Returns `Ok(Ok(idx))` if exact match found, or `Ok(Err(insert_idx))` if absent.
fn search_leaf(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    target_key: ShortKey<'_>,
) -> Result<Result<usize, usize>, StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    let (cell_count, free_end) = unpack_aux0(header.aux0);
    let (count, fe) = validate_slotted_layout(page_id, cell_count, free_end)?;

    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (off, len) = read_slot(page, page_id, count, fe, mid)?;
        match compare_leaf_cell(&page[off..off + len], page_id, target_key)? {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => return Ok(Ok(mid)),
        }
    }
    Ok(Err(lo))
}

/// [`first_eight`] of the key in a slot, if the cell has at least that much of a key and no overflow.
#[inline]
fn first_eight_in(
    page: &[u8; PAGE_SIZE],
    (count, free_end): (usize, usize),
    slot: usize,
) -> Option<u64> {
    let pos = PAGE_HEADER_SIZE + slot * SLOT_SIZE;
    let &[a, b, c, d] = page.get(pos..)?.first_chunk()?;
    let offset = usize::from(u16::from_le_bytes([a, b]));
    let len = usize::from(u16::from_le_bytes([c, d]));
    if slot >= count || offset < free_end || offset + len > PAGE_SIZE || len < 14 {
        return None;
    }
    let (head, key) = page.get(offset..)?.split_first_chunk::<6>()?;
    let is_long = u16::from_le_bytes([head[0], head[1]]) >= 8;
    (is_long && head[2] == CELL_FLAG_INLINE)
        .then(|| key.first_chunk().map(|key| u64::from_be_bytes(*key)))?
}

/// Whether the key in a slot is less than `target`.
#[inline(never)]
fn is_slot_less(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    (count, free_end): (usize, usize),
    slot: usize,
    target: ShortKey<'_>,
) -> Result<bool, StorageError> {
    let (off, len) = read_slot(page, page_id, count, free_end, slot)?;
    Ok(compare_leaf_cell(&page[off..off + len], page_id, target)?.is_lt())
}

/// Where a scan goes on in a leaf after a jump to `target`, as a slot boundary (see
/// [`BTree::scan_ordered`]): `None` when no entry of the leaf is on that side of it. A forward scan
/// has visited the slots before `from`, a reverse scan those from it on.
fn jump_in_leaf(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    (count, free_end): (usize, usize),
    from: usize,
    target: ShortKey<'_>,
    reverse: bool,
) -> Result<Option<usize>, StorageError> {
    // Most cells hold a whole key of eight bytes or more, and differ from the target in those.
    let start = first_eight(target.0);
    let is_less = |slot| match first_eight_in(page, (count, free_end), slot) {
        Some(key) if key != start => Ok(key < start),
        _ => is_slot_less(page, page_id, (count, free_end), slot, target),
    };
    let (mut lo, mut hi) = if reverse { (0, from) } else { (from, count) };
    // The last slot of the leaf on the way decides whether the walk goes on in it.
    if lo >= hi || is_less(if reverse { lo } else { hi - 1 })? != reverse {
        return Ok(None);
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if is_less(mid)? {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok(Some(lo))
}

/// Whether the page is a leaf and has `target_key` in `slot`.
fn is_key_in_slot(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    slot: usize,
    target_key: ShortKey<'_>,
) -> Result<bool, StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    if header.page_type != PageType::BTreeLeaf {
        return Ok(false);
    }
    let (count, free_end) = unpack_aux0(header.aux0);
    let (count, free_end) = validate_slotted_layout(page_id, count, free_end)?;
    if slot >= count {
        return Ok(false);
    }
    let (off, len) = read_slot(page, page_id, count, free_end, slot)?;
    Ok(compare_leaf_cell(&page[off..off + len], page_id, target_key)?.is_eq())
}

/// [`search_leaf`] on a leaf that may not be the one `target_key` belongs to: `None` when the key can
/// be on another leaf, or when the page is no leaf.
fn search_leaf_if_owner(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    target_key: ShortKey<'_>,
) -> Result<Option<Result<usize, usize>>, StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    if header.page_type != PageType::BTreeLeaf {
        return Ok(None);
    }
    let (count, free_end) = unpack_aux0(header.aux0);
    // New rows mostly come behind all others.
    if header.aux2 == INVALID_PAGE_ID {
        let (count, free_end) = validate_slotted_layout(page_id, count, free_end)?;
        if let Some(last) = count.checked_sub(1) {
            let (off, len) = read_slot(page, page_id, count, free_end, last)?;
            let last_cell = &page[off..off + len];
            if compare_leaf_cell(last_cell, page_id, target_key)? == Ordering::Less {
                return Ok(Some(Err(count)));
            }
        }
    }
    let slot = search_leaf(page, page_id, target_key)?;
    let is_owner = match slot {
        Ok(_) => true,
        Err(0) if header.aux1 != INVALID_PAGE_ID => false,
        Err(idx) => idx < usize::from(count) || header.aux2 == INVALID_PAGE_ID,
    };
    Ok(is_owner.then_some(slot))
}

/// Changes page `page_id` with `f`, in place where the pager allows it.
fn edit_page<P: PageAccess + ?Sized, T>(
    pager: &mut P,
    page_id: u32,
    f: impl FnOnce(&mut [u8; PAGE_SIZE]) -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    if let Some(page) = pager.page_mut(page_id)? {
        return f(page);
    }
    let mut page = pager.read_page_box(page_id)?;
    let out = f(&mut page)?;
    pager.write_page(page_id, page)?;
    Ok(out)
}

/// Result of binary-searching a single loaded leaf page for a key.
enum LeafCellMatch<'a> {
    NotFound,
    Inline(&'a [u8]),
    Overflow {
        inline_prefix: Vec<u8>,
        total_len: u32,
        head: u32,
    },
}

/// Binary searches slots `range` of an already-loaded leaf page for `key`.
fn find_cell_in_leaf_range<'a>(
    page: &'a [u8; PAGE_SIZE],
    page_id: u32,
    count: usize,
    free_end: usize,
    range: std::ops::Range<usize>,
    key: ShortKey<'_>,
) -> Result<LeafCellMatch<'a>, StorageError> {
    let mut lo = range.start;
    let mut hi = range.end;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (off, len) = read_slot(page, page_id, count, free_end, mid)?;
        let cell = &page[off..off + len];
        match compare_leaf_cell(cell, page_id, key)? {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => {
                let cell = parse_leaf_cell(cell, page_id)?;
                return Ok(match cell.overflow {
                    None => LeafCellMatch::Inline(cell.inline_val),
                    Some((total_len, head)) => LeafCellMatch::Overflow {
                        inline_prefix: cell.inline_val.to_vec(),
                        total_len,
                        head,
                    },
                });
            }
        }
    }
    Ok(LeafCellMatch::NotFound)
}

/// Finds the child branch index in an internal page (`0` = `leftmost_child`, `i + 1` = `cell[i].right_child`).
fn find_branch<P: PageAccess + ?Sized>(
    pager: &mut P,
    page_id: u32,
    key: &[u8],
) -> Result<(usize, u32), StorageError> {
    if let Some(key) = ShortKey::new(key) {
        let page = pager.read_page(page_id)?;
        let header = PageHeader::decode(page, page_id)?;
        return search_internal_branch_with_header(page, page_id, &header, key);
    }
    let page = pager.read_page_box(page_id)?;
    let header = PageHeader::decode(&page[..], page_id)?;
    let (cell_count, free_end) = unpack_aux0(header.aux0);
    let (count, fe) = validate_slotted_layout(page_id, cell_count, free_end)?;
    // As below, with the whole key where the start of it does not decide.
    let (mut lo, mut hi) = (0, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (off, len) = read_slot(&page, page_id, count, fe, mid)?;
        let cell = parse_internal_cell(&page[off..off + len], page_id)?.key;
        let order = match cell.inline.cmp(&key[..cell.inline.len().min(key.len())]) {
            Ordering::Equal => cell.read(pager)?.as_ref().cmp(key),
            order => order,
        };
        if order.is_le() {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    branch_child(&page, page_id, &header, lo).map(|child| (lo, child))
}

/// Child `idx` of an internal page (`0` = `leftmost_child`, `i + 1` = `cell[i].right_child`).
fn branch_child(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    header: &PageHeader,
    idx: usize,
) -> Result<u32, StorageError> {
    if idx == 0 {
        if header.aux1 == INVALID_PAGE_ID {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: "internal node has invalid leftmost_child 0".to_owned(),
            });
        }
        return Ok(header.aux1);
    }
    let (cell_count, free_end) = unpack_aux0(header.aux0);
    let (count, fe) = validate_slotted_layout(page_id, cell_count, free_end)?;
    let (off, len) = read_slot(page, page_id, count, fe, idx - 1)?;
    Ok(parse_internal_cell(&page[off..off + len], page_id)?.right_child)
}

/// How the key of an internal cell compares with `target`.
#[inline]
fn compare_internal_cell(
    cell: &[u8],
    page_id: u32,
    target: ShortKey<'_>,
) -> Result<Ordering, StorageError> {
    // The length of a key with a tail has another bit set, so it is not that of `key`.
    if let Some((&[a, b, c, d, e, f], key)) = cell.split_first_chunk::<6>()
        && usize::from(u16::from_le_bytes([a, b])) == key.len()
        && u32::from_le_bytes([c, d, e, f]) != INVALID_PAGE_ID
    {
        return Ok(compare_keys(key, target.0));
    }
    parse_internal_cell(cell, page_id).map(|cell| cell.key.compare(target))
}

/// Finds the child branch index in an internal page whose `PageHeader` was already decoded.
fn search_internal_branch_with_header(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    header: &PageHeader,
    target_key: ShortKey<'_>,
) -> Result<(usize, u32), StorageError> {
    let (cell_count, free_end) = unpack_aux0(header.aux0);
    let (count, fe) = validate_slotted_layout(page_id, cell_count, free_end)?;

    // First index `idx` where `cell[idx].key > target_key`.
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (off, len) = read_slot(page, page_id, count, fe, mid)?;
        if compare_internal_cell(&page[off..off + len], page_id, target_key)?.is_le() {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    branch_child(page, page_id, header, lo).map(|child| (lo, child))
}

/// Tries inserting a pre-encoded cell into a slotted page at `insert_idx`, compacting first if needed.
/// Returns `Ok(true)` if inserted, `Ok(false)` if the page does not have enough space and must split.
fn try_insert_cell_at(
    page: &mut [u8; PAGE_SIZE],
    page_id: u32,
    insert_idx: usize,
    cell: &[u8],
) -> Result<bool, StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    let (cell_count, free_end) = unpack_aux0(header.aux0);
    let (count, fe) = validate_slotted_layout(page_id, cell_count, free_end)?;
    if insert_idx > count {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!("insert_idx {insert_idx} > cell_count {count}"),
        });
    }

    let slot_end = PAGE_HEADER_SIZE + count * SLOT_SIZE;
    let contiguous_free = fe - slot_end;
    let needed = SLOT_SIZE + cell.len();

    if contiguous_free < needed {
        // Compute live payload bytes to check whether in-page compaction suffices.
        let mut live_bytes = 0usize;
        for idx in 0..count {
            let (_, len) = read_slot(page, page_id, count, fe, idx)?;
            live_bytes += len;
        }
        let total_after = (count + 1) * SLOT_SIZE + live_bytes + cell.len();
        if total_after > USABLE_PAGE_BYTES {
            return Ok(false);
        }
        compact_slotted_page(page, page_id)?;
    }

    // Re-read free_end after possible compaction.
    let header2 = PageHeader::decode(page, page_id)?;
    let (cc2, fe2) = unpack_aux0(header2.aux0);
    let (count2, free_end2) = validate_slotted_layout(page_id, cc2, fe2)?;
    let new_off = free_end2 - cell.len();
    page[new_off..new_off + cell.len()].copy_from_slice(cell);

    // Shift slots [insert_idx..count2] right by 1 slot.
    let src_start = PAGE_HEADER_SIZE + insert_idx * SLOT_SIZE;
    let src_end = PAGE_HEADER_SIZE + count2 * SLOT_SIZE;
    page.copy_within(src_start..src_end, src_start + SLOT_SIZE);
    write_slot(page, insert_idx, new_off as u16, cell.len() as u16);

    let new_aux0 = pack_aux0((count2 + 1) as u16, new_off as u16);
    page[20..24].copy_from_slice(&new_aux0.to_le_bytes());
    Ok(true)
}

/// Tries replacing slot `slot_idx` in a leaf page with `new_cell`, compacting if needed.
/// Returns `Ok(true)` if replaced in place, `Ok(false)` if the page must split.
fn try_replace_slot_cell(
    page: &mut [u8; PAGE_SIZE],
    page_id: u32,
    slot_idx: usize,
    new_cell: &[u8],
) -> Result<bool, StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    let (cell_count, free_end) = unpack_aux0(header.aux0);
    let (count, fe) = validate_slotted_layout(page_id, cell_count, free_end)?;
    let (old_off, old_len) = read_slot(page, page_id, count, fe, slot_idx)?;

    if new_cell.len() <= old_len {
        // Direct in-place overwrite (zero allocation, zero compaction!).
        page[old_off..old_off + new_cell.len()].copy_from_slice(new_cell);
        write_slot(page, slot_idx, old_off as u16, new_cell.len() as u16);
        return Ok(true);
    }

    let slot_end = PAGE_HEADER_SIZE + count * SLOT_SIZE;
    let contiguous_free = fe - slot_end;
    if contiguous_free >= new_cell.len() {
        let new_off = fe - new_cell.len();
        page[new_off..new_off + new_cell.len()].copy_from_slice(new_cell);
        write_slot(page, slot_idx, new_off as u16, new_cell.len() as u16);
        let new_aux0 = pack_aux0(count as u16, new_off as u16);
        page[20..24].copy_from_slice(&new_aux0.to_le_bytes());
        return Ok(true);
    }

    // Check if total live bytes after replacing slot_idx fit within the page.
    let mut live_bytes = 0usize;
    for idx in 0..count {
        let (_, len) = read_slot(page, page_id, count, fe, idx)?;
        live_bytes += len;
    }
    let total_after = count * SLOT_SIZE + (live_bytes - old_len) + new_cell.len();
    if total_after > USABLE_PAGE_BYTES {
        return Ok(false);
    }

    let before = *page;
    let mut cells = cell_slices(&before, page_id)?;
    cells[slot_idx] = new_cell;
    let rebuilt = rebuild_leaf_page(page_id, header.aux1, header.aux2, &cells)?;
    page.copy_from_slice(rebuilt.as_ref());
    Ok(true)
}

fn remove_slot_at(
    page: &mut [u8; PAGE_SIZE],
    page_id: u32,
    slot_idx: usize,
) -> Result<(), StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    let (cell_count, free_end) = unpack_aux0(header.aux0);
    let (count, fe) = validate_slotted_layout(page_id, cell_count, free_end)?;
    if slot_idx >= count {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!("remove_slot_at index {slot_idx} out of bounds ({count})"),
        });
    }
    let dst_start = PAGE_HEADER_SIZE + slot_idx * SLOT_SIZE;
    let src_start = dst_start + SLOT_SIZE;
    let src_end = PAGE_HEADER_SIZE + count * SLOT_SIZE;
    page.copy_within(src_start..src_end, dst_start);
    let new_count = count - 1;
    let new_free_end = if new_count == 0 {
        PAGE_SIZE as u16
    } else {
        fe as u16
    };
    let new_aux0 = pack_aux0(new_count as u16, new_free_end);
    page[20..24].copy_from_slice(&new_aux0.to_le_bytes());
    Ok(())
}

/// Writes an overflow chain for `tail` bytes and returns the head overflow `page_id`.
fn write_overflow_chain<P: PageAccess + ?Sized>(
    pager: &mut P,
    tail: &[u8],
) -> Result<u32, StorageError> {
    debug_assert!(!tail.is_empty());
    let num_pages = tail.len().div_ceil(OVERFLOW_PAYLOAD_CAPACITY);
    let mut page_ids = Vec::with_capacity(num_pages);
    for _ in 0..num_pages {
        page_ids.push(pager.alloc_page()?);
    }

    for (i, chunk) in tail.chunks(OVERFLOW_PAYLOAD_CAPACITY).enumerate() {
        let pid = page_ids[i];
        let next_pid = page_ids.get(i + 1).copied().unwrap_or(INVALID_PAGE_ID);
        let mut page = Box::new([0u8; PAGE_SIZE]);
        let mut header = PageHeader::new(PageType::Overflow, pid);
        header.aux0 = chunk.len() as u32;
        header.aux1 = next_pid;
        header.encode(page.as_mut());
        page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + chunk.len()].copy_from_slice(chunk);
        pager.write_page(pid, page)?;
    }

    Ok(page_ids[0])
}

/// Reads an overflow value by concatenating `inline_prefix` with the overflow page chain.
fn read_overflow_value<P: PageAccess + ?Sized>(
    pager: &mut P,
    inline_prefix: &[u8],
    total_val_len: u32,
    overflow_head: u32,
) -> Result<Vec<u8>, StorageError> {
    let total = total_val_len as usize;
    if total > MAX_VALUE_BYTES || total <= inline_prefix.len() {
        return Err(StorageError::CorruptPage {
            page_id: overflow_head,
            reason: format!(
                "invalid overflow value length {total} (inline={})",
                inline_prefix.len()
            ),
        });
    }

    let mut out = Vec::with_capacity(total.min(65_536));
    out.extend_from_slice(inline_prefix);

    let max_hops = pager.superblock().total_pages;
    let mut cur = overflow_head;
    let mut hops = 0u32;

    while cur != INVALID_PAGE_ID {
        if hops >= max_hops {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: "cycle detected in overflow page chain".to_owned(),
            });
        }
        hops += 1;

        let page = pager.read_page(cur)?;
        let header = PageHeader::decode(page, cur)?;
        if header.page_type != PageType::Overflow {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: format!("expected Overflow page, got {:?}", header.page_type),
            });
        }
        let chunk_len = header.aux0 as usize;
        if chunk_len == 0 || chunk_len > OVERFLOW_PAYLOAD_CAPACITY {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: format!("invalid overflow chunk_len {chunk_len}"),
            });
        }
        if out.len() + chunk_len > total {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: format!(
                    "overflow chain exceeds declared total_val_len {total} (have {} + {chunk_len})",
                    out.len()
                ),
            });
        }
        out.extend_from_slice(&page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + chunk_len]);
        cur = header.aux1;
    }

    if out.len() != total {
        return Err(StorageError::CorruptPage {
            page_id: overflow_head,
            reason: format!(
                "overflow chain truncated: read {} bytes, expected {total}",
                out.len()
            ),
        });
    }

    Ok(out)
}

/// Frees every page in an overflow chain back to the pager's free-list.
fn free_overflow_chain<P: PageAccess + ?Sized>(
    pager: &mut P,
    overflow_head: u32,
) -> Result<(), StorageError> {
    let max_hops = pager.superblock().total_pages;
    let mut cur = overflow_head;
    let mut hops = 0u32;

    while cur != INVALID_PAGE_ID {
        if hops >= max_hops {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: "cycle detected while freeing overflow chain".to_owned(),
            });
        }
        hops += 1;

        let next = {
            let page = pager.read_page(cur)?;
            let header = PageHeader::decode(page, cur)?;
            if header.page_type != PageType::Overflow {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: format!(
                        "expected Overflow page while freeing chain, got {:?}",
                        header.page_type
                    ),
                });
            }
            header.aux1
        };
        pager.free_page(cur)?;
        cur = next;
    }
    Ok(())
}

/// Encodes a leaf cell. What of the value or of the key is too long for it goes to overflow pages.
fn build_leaf_cell<P: PageAccess + ?Sized>(
    pager: &mut P,
    key: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, StorageError> {
    if key.len() > MAX_KEY_BYTES {
        return Err(StorageError::KeyTooLarge {
            len: key.len(),
            max: MAX_KEY_BYTES,
        });
    }
    if value.len() > MAX_VALUE_BYTES {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "value length {} exceeds maximum {MAX_VALUE_BYTES}",
                value.len()
            ),
        });
    }

    let has_tail = key.len() > MAX_INLINE_KEY_BYTES;
    let key_bytes = if has_tail {
        8 + MAX_INLINE_KEY_BYTES
    } else {
        key.len()
    };
    let overflow =
        if value.len() <= MAX_INLINE_VALUE_BYTES && 6 + key_bytes + value.len() <= MAX_CELL_BYTES {
            None
        } else {
            let head = write_overflow_chain(pager, &value[OVERFLOW_INLINE_PREFIX..])?;
            Some((value.len() as u32, head))
        };
    let inline_val = match overflow {
        None => value,
        Some(_) => &value[..OVERFLOW_INLINE_PREFIX],
    };
    if has_tail {
        let key_head = write_overflow_chain(pager, &key[MAX_INLINE_KEY_BYTES..])?;
        return Ok(encode_tailed_leaf_cell(key, key_head, inline_val, overflow));
    }
    Ok(match overflow {
        None => encode_inline_leaf_cell(key, inline_val),
        Some((total, head)) => encode_overflow_leaf_cell(key, inline_val, total, head),
    })
}

/// Chooses the split index `k` in `1..cells.len()` for splitting a leaf cell list.
fn choose_leaf_split_index<C: AsRef<[u8]>>(
    cells: &[C],
    rightmost_append: bool,
    page_id: u32,
) -> Result<usize, StorageError> {
    let n = cells.len();
    if n < 2 {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!("cannot split leaf with {n} cells"),
        });
    }
    let mut prefix = Vec::with_capacity(n + 1);
    prefix.push(0usize);
    for c in cells {
        let next = prefix.last().copied().unwrap_or(0) + SLOT_SIZE + c.as_ref().len();
        prefix.push(next);
    }
    let total = prefix[n];

    if rightmost_append {
        // Prefer the largest split point <= 90% usable bytes where the right half also fits.
        let mut best: Option<usize> = None;
        for (k, &left_b) in prefix.iter().enumerate().take(n).skip(1) {
            let right_b = total - left_b;
            if left_b <= RIGHTMOST_SPLIT_TARGET_BYTES && right_b <= USABLE_PAGE_BYTES {
                best = Some(k);
            }
        }
        if let Some(k) = best {
            return Ok(k);
        }
        // Fallback when trailing cell(s) are very large: pick smallest valid k where both halves fit.
        for (k, &left_b) in prefix.iter().enumerate().take(n).skip(1) {
            let right_b = total - left_b;
            if left_b <= USABLE_PAGE_BYTES && right_b <= USABLE_PAGE_BYTES {
                return Ok(k);
            }
        }
    } else {
        // Balanced ~50/50 byte split.
        let mut best: Option<(usize, usize)> = None;
        for (k, &left_b) in prefix.iter().enumerate().take(n).skip(1) {
            let right_b = total - left_b;
            if left_b <= USABLE_PAGE_BYTES && right_b <= USABLE_PAGE_BYTES {
                let diff = left_b.abs_diff(right_b);
                if best.is_none_or(|(_, best_diff)| diff < best_diff) {
                    best = Some((k, diff));
                }
            }
        }
        if let Some((k, _)) = best {
            return Ok(k);
        }
    }

    Err(StorageError::CorruptPage {
        page_id,
        reason: format!("no valid leaf split point found (n={n}, total_bytes={total})"),
    })
}

/// Chooses the promoted separator index `mid` in `1..(cells.len() - 1)` for splitting an internal node.
fn choose_internal_split_index(cells: &[Vec<u8>], page_id: u32) -> Result<usize, StorageError> {
    let m = cells.len();
    if m < 3 {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!("cannot split internal node with {m} cells"),
        });
    }
    let mut prefix = Vec::with_capacity(m + 1);
    prefix.push(0usize);
    for c in cells {
        let next = prefix.last().copied().unwrap_or(0) + SLOT_SIZE + c.len();
        prefix.push(next);
    }
    let total = prefix[m];

    let mut best: Option<(usize, usize)> = None;
    for mid in 1..(m - 1) {
        let left_b = prefix[mid];
        let right_b = total - prefix[mid + 1];
        if left_b <= USABLE_PAGE_BYTES && right_b <= USABLE_PAGE_BYTES {
            let diff = left_b.abs_diff(right_b);
            if best.is_none_or(|(_, best_diff)| diff < best_diff) {
                best = Some((mid, diff));
            }
        }
    }
    best.map(|(mid, _)| mid)
        .ok_or_else(|| StorageError::CorruptPage {
            page_id,
            reason: format!("no valid internal split point found (m={m}, total_bytes={total})"),
        })
}

/// Mutable 8 KiB slotted-page B+ tree namespace operating over `PageAccess` (`Pager` or `OverlayPager`).
/// Parses the leaf cell in slot `idx`.
fn leaf_cell_at(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
    count: usize,
    free_end: usize,
    idx: usize,
) -> Result<LeafCellRef<'_>, StorageError> {
    let (off, len) = read_slot(page, page_id, count, free_end, idx)?;
    parse_leaf_cell(&page[off..off + len], page_id)
}

/// Cell count, end of the free space and header of a page that must be a leaf.
fn leaf_layout(
    page: &[u8; PAGE_SIZE],
    page_id: u32,
) -> Result<(usize, usize, PageHeader), StorageError> {
    let header = PageHeader::decode(page, page_id)?;
    if header.page_type != PageType::BTreeLeaf {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!(
                "expected BTreeLeaf in sibling scan, got {:?}",
                header.page_type
            ),
        });
    }
    let (cc, fe) = unpack_aux0(header.aux0);
    let (count, free_end) = validate_slotted_layout(page_id, cc, fe)?;
    Ok((count, free_end, header))
}

/// Checks the overflow chain `(length of the whole, first page)` of a value or key of which the cell
/// has `inline_len` bytes, and adds its pages to those that the tree owns.
fn own_chain<P: PageAccess + ?Sized>(
    pager: &mut P,
    (total, head): (u32, u32),
    inline_len: usize,
    seen: &mut HashSet<u32>,
    owned_pages: &mut Vec<u32>,
    stats: &mut BTreeStats,
) -> Result<(), StorageError> {
    let corrupt = |page_id: u32, reason: String| StorageError::CorruptPage { page_id, reason };
    let mut cur = head;
    let mut bytes = inline_len;
    let max_hops = pager.superblock().total_pages;
    let mut hops = 0u32;
    while cur != INVALID_PAGE_ID {
        if hops >= max_hops || !seen.insert(cur) {
            let reason = "cycle or shared page in overflow chain".to_owned();
            return Err(corrupt(cur, reason));
        }
        hops += 1;
        owned_pages.push(cur);
        stats.overflow_pages += 1;

        let header = PageHeader::decode(pager.read_page(cur)?, cur)?;
        if header.page_type != PageType::Overflow {
            let reason = format!("expected Overflow page, got {:?}", header.page_type);
            return Err(corrupt(cur, reason));
        }
        let chunk = header.aux0 as usize;
        if chunk == 0 || chunk > OVERFLOW_PAYLOAD_CAPACITY {
            return Err(corrupt(cur, format!("invalid overflow chunk_len {chunk}")));
        }
        bytes += chunk;
        cur = header.aux1;
    }
    if bytes != total as usize {
        let reason = format!("overflow chain byte count {bytes} != declared {total}");
        return Err(corrupt(head, reason));
    }
    Ok(())
}

pub struct BTree;

impl BTree {
    /// Allocates and initializes a brand-new empty B+ tree root leaf page.
    pub fn create<P: PageAccess + ?Sized>(pager: &mut P) -> Result<u32, StorageError> {
        let root_id = pager.alloc_page()?;
        let leaf = init_leaf_page(root_id, INVALID_PAGE_ID, INVALID_PAGE_ID);
        pager.write_page(root_id, leaf)?;
        Ok(root_id)
    }

    /// Descends from `root_page_id` to the leaf containing `key`, returning `(leaf_id, path)`.
    /// Each path entry is `(internal_page_id, branch_idx)` where `0` = `leftmost_child`, `i+1` = `cell[i].right_child`.
    fn find_leaf_path<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
    ) -> Result<(u32, Vec<(u32, usize)>), StorageError> {
        let mut path = Vec::with_capacity(4);
        let mut cur = root_page_id;

        for _ in 0..MAX_TREE_DEPTH {
            let page = pager.read_page(cur)?;
            let header = PageHeader::decode(page, cur)?;
            match header.page_type {
                PageType::BTreeLeaf => return Ok((cur, path)),
                PageType::BTreeInternal => {
                    let (branch_idx, child) = find_branch(pager, cur, key)?;
                    path.push((cur, branch_idx));
                    cur = child;
                }
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id: cur,
                        reason: format!("unexpected page type {other:?} during B+ tree traversal"),
                    });
                }
            }
        }

        Err(StorageError::CorruptPage {
            page_id: root_page_id,
            reason: format!("B+ tree depth exceeded maximum {MAX_TREE_DEPTH} (possible cycle)"),
        })
    }

    /// Descends from `root_page_id` to the leaf containing `key` without allocating a path vector.
    fn find_leaf<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
    ) -> Result<u32, StorageError> {
        let mut cur = root_page_id;

        for _ in 0..MAX_TREE_DEPTH {
            let page = pager.read_page(cur)?;
            let header = PageHeader::decode(page, cur)?;
            match header.page_type {
                PageType::BTreeLeaf => return Ok(cur),
                PageType::BTreeInternal => {
                    cur = match ShortKey::new(key) {
                        Some(key) => search_internal_branch_with_header(page, cur, &header, key)?.1,
                        None => find_branch(pager, cur, key)?.1,
                    };
                }
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id: cur,
                        reason: format!("unexpected page type {other:?} during B+ tree traversal"),
                    });
                }
            }
        }

        Err(StorageError::CorruptPage {
            page_id: root_page_id,
            reason: format!("B+ tree depth exceeded maximum {MAX_TREE_DEPTH} (possible cycle)"),
        })
    }

    /// About how many entries the tree has, from one page of each level.
    pub fn estimate_entry_count<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
    ) -> Result<u64, StorageError> {
        let mut cur = root_page_id;
        let mut estimate = 1u64;
        for _ in 0..MAX_TREE_DEPTH {
            let page = pager.read_page(cur)?;
            let header = PageHeader::decode(page, cur)?;
            let (cc, fe) = unpack_aux0(header.aux0);
            let (count, free_end) = validate_slotted_layout(cur, cc, fe)?;
            match header.page_type {
                PageType::BTreeLeaf => return Ok(estimate.saturating_mul(count as u64)),
                PageType::BTreeInternal => {
                    // The child left of the first key has no cell of its own.
                    estimate = estimate.saturating_mul(count as u64 + 1);
                    if count == 0 {
                        cur = header.aux1;
                        continue;
                    }
                    // A page at an edge may be less full than the others.
                    let (off, len) = read_slot(page, cur, count, free_end, count / 2)?;
                    cur = parse_internal_cell(&page[off..off + len], cur)?.right_child;
                }
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id: cur,
                        reason: format!("unexpected page type {other:?} during B+ tree traversal"),
                    });
                }
            }
        }
        Err(StorageError::CorruptPage {
            page_id: root_page_id,
            reason: format!("B+ tree depth exceeded maximum {MAX_TREE_DEPTH} (possible cycle)"),
        })
    }

    /// Looks up `key` in the B+ tree, using `leaf_hint` to skip root/internal descent whenever
    /// `key` falls within the hinted leaf's `[first_key..=last_key]` range, and invokes `f` on the
    /// borrowed inline value bytes (materializing only when spilled to overflow pages).
    pub fn get_with_leaf_hint<P, F, T>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        leaf_hint: &mut Option<u32>,
        f: F,
    ) -> Result<Option<T>, StorageError>
    where
        P: PageAccess + ?Sized,
        F: FnOnce(&[u8]) -> Result<T, StorageError>,
    {
        let Some(short) = ShortKey::new(key) else {
            let leaf_id = Self::find_leaf(pager, root_page_id, key)?;
            return match find_in_leaf(pager, leaf_id, key)? {
                Ok(slot) => f(&read_entry(pager, leaf_id, slot)?.1).map(Some),
                Err(_) => Ok(None),
            };
        };
        let mut overflow_state: Option<(Vec<u8>, u32, u32)> = None;

        if let Some(hint_pid) = *leaf_hint {
            let mut next_leaf_candidate: u32 = INVALID_PAGE_ID;
            {
                let page = pager.read_page(hint_pid)?;
                let header = PageHeader::decode(page, hint_pid)?;
                if header.page_type != PageType::BTreeLeaf {
                    return Err(StorageError::CorruptPage {
                        page_id: hint_pid,
                        reason: format!(
                            "expected BTreeLeaf for hinted page, got {:?}",
                            header.page_type
                        ),
                    });
                }
                let (cc, fe) = unpack_aux0(header.aux0);
                let (count, free_end) = validate_slotted_layout(hint_pid, cc, fe)?;
                if count > 0 {
                    let (f_off, f_len) = read_slot(page, hint_pid, count, free_end, 0)?;
                    let first_cell = parse_leaf_cell(&page[f_off..f_off + f_len], hint_pid)?;
                    match first_cell.key.compare(short).reverse() {
                        Ordering::Less => {}
                        Ordering::Equal => match first_cell.overflow {
                            None => return Ok(Some(f(first_cell.inline_val)?)),
                            Some((total_len, head)) => {
                                overflow_state =
                                    Some((first_cell.inline_val.to_vec(), total_len, head));
                            }
                        },
                        Ordering::Greater if count > 1 => {
                            let (l_off, l_len) =
                                read_slot(page, hint_pid, count, free_end, count - 1)?;
                            let last_cell = parse_leaf_cell(&page[l_off..l_off + l_len], hint_pid)?;
                            match last_cell.key.compare(short).reverse() {
                                Ordering::Greater if header.aux2 == INVALID_PAGE_ID => {
                                    // Behind the last key of the last leaf.
                                    return Ok(None);
                                }
                                Ordering::Greater => {
                                    next_leaf_candidate = header.aux2;
                                }
                                Ordering::Equal => match last_cell.overflow {
                                    None => return Ok(Some(f(last_cell.inline_val)?)),
                                    Some((total_len, head)) => {
                                        overflow_state =
                                            Some((last_cell.inline_val.to_vec(), total_len, head));
                                    }
                                },
                                Ordering::Less => {
                                    match find_cell_in_leaf_range(
                                        page,
                                        hint_pid,
                                        count,
                                        free_end,
                                        1..(count - 1),
                                        short,
                                    )? {
                                        LeafCellMatch::Inline(val) => return Ok(Some(f(val)?)),
                                        LeafCellMatch::Overflow {
                                            inline_prefix,
                                            total_len,
                                            head,
                                        } => {
                                            overflow_state = Some((inline_prefix, total_len, head));
                                        }
                                        LeafCellMatch::NotFound => return Ok(None),
                                    }
                                }
                            }
                        }
                        Ordering::Greater => {
                            next_leaf_candidate = header.aux2;
                        }
                    }
                }
            }

            // Sorted-batch sequential leaf hop: if `key > hint_leaf.last_key`, peek `next_leaf`
            // directly without re-descending from the root.
            if overflow_state.is_none() && next_leaf_candidate != INVALID_PAGE_ID {
                let page = pager.read_page(next_leaf_candidate)?;
                let header = PageHeader::decode(page, next_leaf_candidate)?;
                if header.page_type != PageType::BTreeLeaf {
                    return Err(StorageError::CorruptPage {
                        page_id: next_leaf_candidate,
                        reason: format!(
                            "expected BTreeLeaf for next_leaf page, got {:?}",
                            header.page_type
                        ),
                    });
                }
                let (cc, fe) = unpack_aux0(header.aux0);
                let (count, free_end) = validate_slotted_layout(next_leaf_candidate, cc, fe)?;
                if count > 0 {
                    let (f_off, f_len) = read_slot(page, next_leaf_candidate, count, free_end, 0)?;
                    let first_cell =
                        parse_leaf_cell(&page[f_off..f_off + f_len], next_leaf_candidate)?;
                    match first_cell.key.compare(short).reverse() {
                        Ordering::Less => {
                            // Strictly between adjacent leaves `hint_pid` and `next_leaf_candidate`.
                            return Ok(None);
                        }
                        Ordering::Equal => {
                            *leaf_hint = Some(next_leaf_candidate);
                            match first_cell.overflow {
                                None => return Ok(Some(f(first_cell.inline_val)?)),
                                Some((total_len, head)) => {
                                    overflow_state =
                                        Some((first_cell.inline_val.to_vec(), total_len, head));
                                }
                            }
                        }
                        Ordering::Greater if count > 1 => {
                            let (l_off, l_len) =
                                read_slot(page, next_leaf_candidate, count, free_end, count - 1)?;
                            let last_cell =
                                parse_leaf_cell(&page[l_off..l_off + l_len], next_leaf_candidate)?;
                            match last_cell.key.compare(short).reverse() {
                                Ordering::Greater => {}
                                Ordering::Equal => {
                                    *leaf_hint = Some(next_leaf_candidate);
                                    match last_cell.overflow {
                                        None => return Ok(Some(f(last_cell.inline_val)?)),
                                        Some((total_len, head)) => {
                                            overflow_state = Some((
                                                last_cell.inline_val.to_vec(),
                                                total_len,
                                                head,
                                            ));
                                        }
                                    }
                                }
                                Ordering::Less => {
                                    *leaf_hint = Some(next_leaf_candidate);
                                    match find_cell_in_leaf_range(
                                        page,
                                        next_leaf_candidate,
                                        count,
                                        free_end,
                                        1..(count - 1),
                                        short,
                                    )? {
                                        LeafCellMatch::Inline(val) => return Ok(Some(f(val)?)),
                                        LeafCellMatch::Overflow {
                                            inline_prefix,
                                            total_len,
                                            head,
                                        } => {
                                            overflow_state = Some((inline_prefix, total_len, head));
                                        }
                                        LeafCellMatch::NotFound => return Ok(None),
                                    }
                                }
                            }
                        }
                        Ordering::Greater => {}
                    }
                }
            }
        }

        if overflow_state.is_none() {
            let mut cur = root_page_id;
            let mut found_leaf = false;

            for _ in 0..MAX_TREE_DEPTH {
                let page = pager.read_page(cur)?;
                let header = PageHeader::decode(page, cur)?;
                match header.page_type {
                    PageType::BTreeLeaf => {
                        found_leaf = true;
                        *leaf_hint = Some(cur);
                        let (cc, fe) = unpack_aux0(header.aux0);
                        let (count, free_end) = validate_slotted_layout(cur, cc, fe)?;
                        match find_cell_in_leaf_range(page, cur, count, free_end, 0..count, short)?
                        {
                            LeafCellMatch::Inline(val) => return Ok(Some(f(val)?)),
                            LeafCellMatch::Overflow {
                                inline_prefix,
                                total_len,
                                head,
                            } => {
                                overflow_state = Some((inline_prefix, total_len, head));
                            }
                            LeafCellMatch::NotFound => return Ok(None),
                        }
                        break;
                    }
                    PageType::BTreeInternal => {
                        let (_, child) =
                            search_internal_branch_with_header(page, cur, &header, short)?;
                        cur = child;
                    }
                    other => {
                        return Err(StorageError::CorruptPage {
                            page_id: cur,
                            reason: format!(
                                "unexpected page type {other:?} during B+ tree traversal"
                            ),
                        });
                    }
                }
            }

            if !found_leaf {
                return Err(StorageError::CorruptPage {
                    page_id: root_page_id,
                    reason: format!(
                        "B+ tree depth exceeded maximum {MAX_TREE_DEPTH} (possible cycle)"
                    ),
                });
            }
        }

        let Some((inline_prefix, total_len, head)) = overflow_state else {
            return Ok(None);
        };
        let full = read_overflow_value(pager, &inline_prefix, total_len, head)?;
        Ok(Some(f(&full)?))
    }

    /// Looks up `key` in the B+ tree and invokes `f` on the borrowed inline value bytes
    /// (zero allocation on the inline path; materializes only when spilled to overflow pages).
    pub fn get_with<P, T, F>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        f: F,
    ) -> Result<Option<T>, StorageError>
    where
        P: PageAccess + ?Sized,
        F: FnOnce(&[u8]) -> Result<T, StorageError>,
    {
        let mut leaf_hint = None;
        Self::get_with_leaf_hint(pager, root_page_id, key, &mut leaf_hint, f)
    }

    /// Looks up `key` in the B+ tree, materializing inline or overflowed value bytes.
    pub fn get<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        Self::get_with(pager, root_page_id, key, |val| Ok(val.to_vec()))
    }

    /// Checks whether `key` exists without reading any overflow pages.
    pub fn contains_key<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
    ) -> Result<bool, StorageError> {
        let leaf_id = Self::find_leaf(pager, root_page_id, key)?;
        Ok(find_in_leaf(pager, leaf_id, key)?.is_ok())
    }

    /// [`Self::contains_key`] that first looks at the leaf in `leaf_hint`, and leaves there the one
    /// that `key` belongs to.
    pub fn contains_key_with_leaf_hint<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        leaf_hint: &mut Option<u32>,
    ) -> Result<bool, StorageError> {
        if let Some(leaf_id) = *leaf_hint
            && let Some(key) = ShortKey::new(key)
            && let Some(slot) = search_leaf_if_owner(pager.read_page(leaf_id)?, leaf_id, key)?
        {
            return Ok(slot.is_ok());
        }
        let leaf_id = Self::find_leaf(pager, root_page_id, key)?;
        *leaf_hint = Some(leaf_id);
        Ok(find_in_leaf(pager, leaf_id, key)?.is_ok())
    }

    /// O(log N) existence check returning `true` iff at least one key exists in
    /// `[start_key..end_key]` without reading values.
    #[allow(clippy::too_many_arguments)]
    pub fn has_key_in_range<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        start_key: Option<&[u8]>,
        start_inclusive: bool,
        end_key: Option<&[u8]>,
        end_inclusive: bool,
    ) -> Result<bool, StorageError> {
        if let (Some(sk), Some(ek)) = (start_key, end_key) {
            match sk.cmp(ek) {
                Ordering::Greater => return Ok(false),
                Ordering::Equal if !start_inclusive || !end_inclusive => return Ok(false),
                _ => {}
            }
        }

        let (mut cur, mut start_slot) = if let Some(sk) = start_key {
            let leaf_id = Self::find_leaf(pager, root_page_id, sk)?;
            let slot_idx = match find_in_leaf(pager, leaf_id, sk)? {
                Ok(idx) => {
                    if start_inclusive {
                        idx
                    } else {
                        idx + 1
                    }
                }
                Err(idx) => idx,
            };
            (leaf_id, slot_idx)
        } else {
            let mut leaf_id = root_page_id;
            let mut found_leaf = false;
            for _ in 0..MAX_TREE_DEPTH {
                let page = pager.read_page(leaf_id)?;
                let header = PageHeader::decode(page, leaf_id)?;
                match header.page_type {
                    PageType::BTreeLeaf => {
                        found_leaf = true;
                        break;
                    }
                    PageType::BTreeInternal => {
                        let left = header.aux1;
                        if left == INVALID_PAGE_ID {
                            return Err(StorageError::CorruptPage {
                                page_id: leaf_id,
                                reason: "internal node has invalid leftmost_child 0".to_owned(),
                            });
                        }
                        leaf_id = left;
                    }
                    other => {
                        return Err(StorageError::CorruptPage {
                            page_id: leaf_id,
                            reason: format!(
                                "unexpected page type {other:?} descending to leftmost leaf"
                            ),
                        });
                    }
                }
            }
            if !found_leaf {
                return Err(StorageError::CorruptPage {
                    page_id: root_page_id,
                    reason: format!("B+ tree depth exceeded maximum {MAX_TREE_DEPTH}"),
                });
            }
            (leaf_id, 0usize)
        };

        let max_leaves = pager.superblock().total_pages;
        let mut visited_leaves = 0u32;
        while cur != INVALID_PAGE_ID {
            if visited_leaves >= max_leaves {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: "cycle detected in leaf sibling chain".to_owned(),
                });
            }
            visited_leaves += 1;

            let page = pager.read_page(cur)?;
            let header = PageHeader::decode(page, cur)?;
            if header.page_type != PageType::BTreeLeaf {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: format!(
                        "expected BTreeLeaf in range exists check, got {:?}",
                        header.page_type
                    ),
                });
            }
            let (cc, fe) = unpack_aux0(header.aux0);
            let (count, free_end) = validate_slotted_layout(cur, cc, fe)?;
            if start_slot < count {
                // Checks the cell also without an upper bound.
                leaf_cell_at(page, cur, count, free_end, start_slot)?;
                if let Some(ek) = end_key {
                    return Ok(match compare_slot(pager, cur, start_slot, ek)? {
                        Ordering::Less => true,
                        Ordering::Equal => end_inclusive,
                        Ordering::Greater => false,
                    });
                }
                return Ok(true);
            }
            cur = header.aux2;
            start_slot = 0;
        }
        Ok(false)
    }

    /// Finds the leaf and slot where `key` is (`Ok`) or belongs (`Err`). `leaf_hint` is the leaf of the
    /// previous key of a run: neighbouring keys mostly share it, which saves the way from the root.
    /// The leaf of `key` and its slot there. `guess` is a slot of the hinted leaf that is looked
    /// at before the leaf is searched.
    fn find_slot<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        leaf_hint: &mut Option<u32>,
        guess: Option<usize>,
    ) -> Result<(u32, Result<usize, usize>), StorageError> {
        if let Some(leaf_id) = *leaf_hint
            && let Some(key) = ShortKey::new(key)
        {
            let page = pager.read_page(leaf_id)?;
            // Keys are not repeated, so the slot that holds this one is its own.
            if let Some(slot) = guess
                && is_key_in_slot(page, leaf_id, slot, key)?
            {
                return Ok((leaf_id, Ok(slot)));
            }
            if let Some(slot) = search_leaf_if_owner(page, leaf_id, key)? {
                return Ok((leaf_id, slot));
            }
        }
        let leaf_id = Self::find_leaf(pager, root_page_id, key)?;
        *leaf_hint = Some(leaf_id);
        let slot = find_in_leaf(pager, leaf_id, key)?;
        Ok((leaf_id, slot))
    }

    /// Inserts or upserts `(key, value)` into the B+ tree.
    ///
    /// Returns `(new_root_page_id, existed)`. When `overwrite` is `false` and `key` already
    /// exists, leaves the tree unmodified and returns `(root_page_id, true)`.
    pub fn insert<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        value: &[u8],
        overwrite: bool,
    ) -> Result<(u32, bool), StorageError> {
        Self::insert_with_leaf_hint(pager, root_page_id, key, value, overwrite, &mut None)
    }

    /// [`Self::insert`] for a run of keys, fastest in ascending order. `leaf_hint` starts as `None` and
    /// is only good for one tree, and while nothing but this run changes it.
    pub fn insert_with_leaf_hint<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        value: &[u8],
        overwrite: bool,
        leaf_hint: &mut Option<u32>,
    ) -> Result<(u32, bool), StorageError> {
        let (root, existed, _) =
            Self::insert_at(pager, root_page_id, key, value, overwrite, leaf_hint, None)?;
        Ok((root, existed))
    }

    /// [`Self::insert_with_leaf_hint`] with `overwrite`, for a run that mostly replaces keys next
    /// to each other. `next_slot` starts as 0 and is where the next key is looked for first.
    /// Returns the new root.
    pub fn upsert_in_run<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        value: &[u8],
        leaf_hint: &mut Option<u32>,
        next_slot: &mut usize,
    ) -> Result<u32, StorageError> {
        let guess = Some(*next_slot);
        let (root, _, slot) =
            Self::insert_at(pager, root_page_id, key, value, true, leaf_hint, guess)?;
        *next_slot = slot + 1;
        Ok(root)
    }

    /// [`Self::insert_with_leaf_hint`], which also returns the slot of the key in its leaf, as it
    /// was before a split.
    #[allow(clippy::too_many_arguments)]
    fn insert_at<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        value: &[u8],
        overwrite: bool,
        leaf_hint: &mut Option<u32>,
        guess: Option<usize>,
    ) -> Result<(u32, bool, usize), StorageError> {
        if key.len() > MAX_KEY_BYTES {
            return Err(StorageError::KeyTooLarge {
                len: key.len(),
                max: MAX_KEY_BYTES,
            });
        }

        let (leaf_id, slot) = Self::find_slot(pager, root_page_id, key, leaf_hint, guess)?;
        match slot {
            Ok(existing_idx) => {
                if !overwrite {
                    return Ok((root_page_id, true, existing_idx));
                }
                let old_chains = {
                    let leaf = pager.read_page(leaf_id)?;
                    let (count, free_end, _) = leaf_layout(leaf, leaf_id)?;
                    leaf_cell_at(leaf, leaf_id, count, free_end, existing_idx)?.chains()
                };

                let new_cell = build_leaf_cell(pager, key, value)?;
                let fits = edit_page(pager, leaf_id, |leaf| {
                    try_replace_slot_cell(leaf, leaf_id, existing_idx, &new_cell)
                })?;
                let new_root = if fits {
                    root_page_id
                } else {
                    *leaf_hint = None;
                    let leaf = pager.read_page_box(leaf_id)?;
                    let header = PageHeader::decode(leaf.as_ref(), leaf_id)?;
                    let mut cells = cell_slices(&leaf, leaf_id)?;
                    cells[existing_idx] = &new_cell;
                    let (_, path) = Self::find_leaf_path(pager, root_page_id, key)?;
                    Self::split_leaf_and_propagate(
                        pager,
                        root_page_id,
                        leaf_id,
                        header.aux1,
                        header.aux2,
                        &cells,
                        false,
                        path,
                    )?
                };

                for old_head in old_chains {
                    free_overflow_chain(pager, old_head)?;
                }
                Ok((new_root, true, existing_idx))
            }
            Err(insert_idx) => {
                let new_cell = build_leaf_cell(pager, key, value)?;
                let fits = edit_page(pager, leaf_id, |leaf| {
                    try_insert_cell_at(leaf, leaf_id, insert_idx, &new_cell)
                })?;
                if fits {
                    return Ok((root_page_id, false, insert_idx));
                }

                // Leaf full -> split! Detect sequential rightmost append for 90% fill optimization.
                *leaf_hint = None;
                let leaf = pager.read_page_box(leaf_id)?;
                let header = PageHeader::decode(leaf.as_ref(), leaf_id)?;
                let mut cells = cell_slices(&leaf, leaf_id)?;
                let rightmost_append = header.aux2 == INVALID_PAGE_ID && insert_idx == cells.len();
                cells.insert(insert_idx, &new_cell);
                let (_, path) = Self::find_leaf_path(pager, root_page_id, key)?;
                let new_root = Self::split_leaf_and_propagate(
                    pager,
                    root_page_id,
                    leaf_id,
                    header.aux1,
                    header.aux2,
                    &cells,
                    rightmost_append,
                    path,
                )?;
                Ok((new_root, false, insert_idx))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn split_leaf_and_propagate<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        left_leaf_id: u32,
        prev_leaf: u32,
        old_next_leaf: u32,
        cells: &[&[u8]],
        rightmost_append: bool,
        mut path: Vec<(u32, usize)>,
    ) -> Result<u32, StorageError> {
        let split_idx = choose_leaf_split_index(cells, rightmost_append, left_leaf_id)?;
        let (left_cells, right_cells) = cells.split_at(split_idx);

        let promoted_key = parse_leaf_cell(right_cells[0], left_leaf_id)?
            .key
            .read(pager)?
            .into_owned();

        let right_leaf_id = pager.alloc_page()?;
        let left_page = rebuild_leaf_page(left_leaf_id, prev_leaf, right_leaf_id, left_cells)?;
        let right_page =
            rebuild_leaf_page(right_leaf_id, left_leaf_id, old_next_leaf, right_cells)?;
        pager.write_page(left_leaf_id, left_page)?;
        pager.write_page(right_leaf_id, right_page)?;

        if old_next_leaf != INVALID_PAGE_ID {
            let mut next_page = pager.read_page_box(old_next_leaf)?;
            let next_hdr = PageHeader::decode(next_page.as_ref(), old_next_leaf)?;
            if next_hdr.page_type != PageType::BTreeLeaf {
                return Err(StorageError::CorruptPage {
                    page_id: old_next_leaf,
                    reason: format!(
                        "expected BTreeLeaf sibling at {old_next_leaf}, got {:?}",
                        next_hdr.page_type
                    ),
                });
            }
            // Update aux1 (`prev_leaf`) to point to the newly created right leaf.
            next_page[24..28].copy_from_slice(&right_leaf_id.to_le_bytes());
            pager.write_page(old_next_leaf, next_page)?;
        }

        // Propagate `(promoted_key, right_child)` upward through parent internal nodes.
        let mut new_cell = build_internal_cell(pager, &promoted_key, right_leaf_id)?;
        let mut sep_key = promoted_key;
        let mut child_height = 0u32;

        while let Some((parent_id, _)) = path.pop() {
            let mut parent = pager.read_page_box(parent_id)?;
            let parent_hdr = PageHeader::decode(parent.as_ref(), parent_id)?;
            if parent_hdr.page_type != PageType::BTreeInternal {
                return Err(StorageError::CorruptPage {
                    page_id: parent_id,
                    reason: format!(
                        "expected BTreeInternal parent at {parent_id}, got {:?}",
                        parent_hdr.page_type
                    ),
                });
            }
            let leftmost_child = parent_hdr.aux1;
            let parent_height = parent_hdr.aux2;
            let (insert_idx, _) = find_branch(pager, parent_id, &sep_key)?;

            if try_insert_cell_at(parent.as_mut(), parent_id, insert_idx, &new_cell)? {
                pager.write_page(parent_id, parent)?;
                return Ok(root_page_id);
            }

            // Internal node full -> split and promote middle separator key!
            let mut p_cells = extract_all_cells(parent.as_ref(), parent_id)?;
            p_cells.insert(insert_idx, new_cell);
            let mid = choose_internal_split_index(&p_cells, parent_id)?;

            let mut tail = p_cells.split_off(mid);
            let mut mid_cell = tail.remove(0);
            let mid_parsed = parse_internal_cell(&mid_cell, parent_id)?;
            let next_sep_key = mid_parsed.key.read(pager)?.into_owned();
            let right_leftmost = mid_parsed.right_child;

            let right_internal_id = pager.alloc_page()?;
            let left_internal =
                rebuild_internal_page(parent_id, leftmost_child, parent_height, &p_cells)?;
            let right_internal =
                rebuild_internal_page(right_internal_id, right_leftmost, parent_height, &tail)?;
            pager.write_page(parent_id, left_internal)?;
            pager.write_page(right_internal_id, right_internal)?;

            // It goes up as it is, with the chain of a long key.
            mid_cell[2..6].copy_from_slice(&right_internal_id.to_le_bytes());
            new_cell = mid_cell;
            sep_key = next_sep_key;
            child_height = parent_height;
        }

        // Root itself split -> allocate a new root internal node one level higher.
        let new_root_id = pager.alloc_page()?;
        let new_root =
            rebuild_internal_page(new_root_id, root_page_id, child_height + 1, &[new_cell])?;
        pager.write_page(new_root_id, new_root)?;
        Ok(new_root_id)
    }

    /// Deletes `key` from the B+ tree, reclaiming overflow pages, empty leaves, and collapsed
    /// internal/root pages back to the pager's free-list.
    ///
    /// Returns `(new_root_page_id, deleted)`.
    pub fn delete<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
    ) -> Result<(u32, bool), StorageError> {
        Self::delete_with_leaf_hint(pager, root_page_id, key, &mut None)
    }

    /// [`Self::delete`] for a run of keys; `leaf_hint` is as in [`Self::insert_with_leaf_hint`].
    pub fn delete_with_leaf_hint<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        key: &[u8],
        leaf_hint: &mut Option<u32>,
    ) -> Result<(u32, bool), StorageError> {
        let (leaf_id, slot) = Self::find_slot(pager, root_page_id, key, leaf_hint, None)?;
        let Ok(slot_idx) = slot else {
            return Ok((root_page_id, false));
        };
        let leaf = pager.read_page(leaf_id)?;
        let (count, free_end, leaf_hdr) = leaf_layout(leaf, leaf_id)?;
        let chains = leaf_cell_at(leaf, leaf_id, count, free_end, slot_idx)?.chains();

        edit_page(pager, leaf_id, |leaf| {
            remove_slot_at(leaf, leaf_id, slot_idx)
        })?;
        for head in chains {
            free_overflow_chain(pager, head)?;
        }

        if count > 1 || leaf_id == root_page_id {
            return Ok((root_page_id, true));
        }
        *leaf_hint = None;
        let (_, mut path) = Self::find_leaf_path(pager, root_page_id, key)?;

        // Non-root leaf became empty: unlink from sibling chain and reclaim the page!
        let prev_leaf = leaf_hdr.aux1;
        let next_leaf = leaf_hdr.aux2;
        if prev_leaf != INVALID_PAGE_ID {
            let mut prev_page = pager.read_page_box(prev_leaf)?;
            let phdr = PageHeader::decode(prev_page.as_ref(), prev_leaf)?;
            if phdr.page_type != PageType::BTreeLeaf {
                return Err(StorageError::CorruptPage {
                    page_id: prev_leaf,
                    reason: format!("expected BTreeLeaf prev sibling, got {:?}", phdr.page_type),
                });
            }
            prev_page[28..32].copy_from_slice(&next_leaf.to_le_bytes());
            pager.write_page(prev_leaf, prev_page)?;
        }
        if next_leaf != INVALID_PAGE_ID {
            let mut next_page = pager.read_page_box(next_leaf)?;
            let nhdr = PageHeader::decode(next_page.as_ref(), next_leaf)?;
            if nhdr.page_type != PageType::BTreeLeaf {
                return Err(StorageError::CorruptPage {
                    page_id: next_leaf,
                    reason: format!("expected BTreeLeaf next sibling, got {:?}", nhdr.page_type),
                });
            }
            next_page[24..28].copy_from_slice(&prev_leaf.to_le_bytes());
            pager.write_page(next_leaf, next_page)?;
        }
        pager.free_page(leaf_id)?;

        // Remove the dead child pointer from ancestors, collapsing single-child root(s).
        while let Some((parent_id, branch_idx)) = path.pop() {
            let mut parent = pager.read_page_box(parent_id)?;
            let phdr = PageHeader::decode(parent.as_ref(), parent_id)?;
            if phdr.page_type != PageType::BTreeInternal {
                return Err(StorageError::CorruptPage {
                    page_id: parent_id,
                    reason: format!(
                        "expected BTreeInternal parent during delete, got {:?}",
                        phdr.page_type
                    ),
                });
            }
            let (p_cc, p_fe) = unpack_aux0(phdr.aux0);
            let (p_count, p_free_end) = validate_slotted_layout(parent_id, p_cc, p_fe)?;

            if p_count == 0 {
                // Non-root internal node lost its sole remaining child -> reclaim it too!
                if branch_idx != 0 {
                    return Err(StorageError::CorruptPage {
                        page_id: parent_id,
                        reason: format!("invalid branch_idx {branch_idx} for 0-key internal node"),
                    });
                }
                pager.free_page(parent_id)?;
                continue;
            }

            // The separator that goes with the child: its own, or the next one for the leftmost.
            let slot = branch_idx.saturating_sub(1);
            let (off, len) = read_slot(parent.as_ref(), parent_id, p_count, p_free_end, slot)?;
            let cell = parse_internal_cell(&parent[off..off + len], parent_id)?;
            let (tail, right_child) = (cell.key.tail, cell.right_child);
            if branch_idx == 0 {
                parent[24..28].copy_from_slice(&right_child.to_le_bytes());
            }
            remove_slot_at(parent.as_mut(), parent_id, slot)?;
            if let Some((_, head)) = tail {
                free_overflow_chain(pager, head)?;
            }

            let new_p_count = p_count - 1;
            if path.is_empty() && new_p_count == 0 {
                let mut new_root = PageHeader::decode(parent.as_ref(), parent_id)?.aux1;
                pager.free_page(parent_id)?;

                // Collapse any top-level 0-key internal nodes until reaching a leaf or >=1-key internal.
                for _ in 0..MAX_TREE_DEPTH {
                    let cand = pager.read_page_box(new_root)?;
                    let chdr = PageHeader::decode(cand.as_ref(), new_root)?;
                    if chdr.page_type == PageType::BTreeInternal {
                        let (cand_cc, _) = unpack_aux0(chdr.aux0);
                        if cand_cc == 0 {
                            let child = chdr.aux1;
                            pager.free_page(new_root)?;
                            new_root = child;
                            continue;
                        }
                    }
                    break;
                }
                return Ok((new_root, true));
            }

            pager.write_page(parent_id, parent)?;
            return Ok((root_page_id, true));
        }

        // Unreachable for valid trees (root internal always has >= 1 key), but fail closed.
        Err(StorageError::CorruptPage {
            page_id: root_page_id,
            reason: "root internal node unexpectedly became empty with no children".to_owned(),
        })
    }

    /// Scans every `(key, value)` entry in ascending key order by following the leaf sibling chain.
    pub fn scan_all<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
    ) -> Result<Vec<KeyValuePair>, StorageError> {
        Self::scan_range(pager, root_page_id, None, true, None, true)
    }

    /// Range-scans `(key, value)` entries in ascending key order, seeking directly to `start_key`
    /// in O(log N) and stopping immediately once `end_key` is passed.
    pub fn scan_range<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        start_key: Option<&[u8]>,
        start_inclusive: bool,
        end_key: Option<&[u8]>,
        end_inclusive: bool,
    ) -> Result<Vec<KeyValuePair>, StorageError> {
        Self::scan_range_limit(
            pager,
            root_page_id,
            start_key,
            start_inclusive,
            end_key,
            end_inclusive,
            None,
        )
    }

    /// Range-scans up to `limit` `(key, value)` entries in ascending key order.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_range_limit<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        start_key: Option<&[u8]>,
        start_inclusive: bool,
        end_key: Option<&[u8]>,
        end_inclusive: bool,
        limit: Option<usize>,
    ) -> Result<Vec<KeyValuePair>, StorageError> {
        if limit == Some(0) {
            return Ok(Vec::new());
        }
        if let (Some(sk), Some(ek)) = (start_key, end_key) {
            match sk.cmp(ek) {
                Ordering::Greater => return Ok(Vec::new()),
                Ordering::Equal if !start_inclusive || !end_inclusive => return Ok(Vec::new()),
                _ => {}
            }
        }

        // Locate starting (leaf_id, slot_idx).
        let (mut cur, mut start_slot) = if let Some(sk) = start_key {
            let leaf_id = Self::find_leaf(pager, root_page_id, sk)?;
            let slot_idx = match find_in_leaf(pager, leaf_id, sk)? {
                Ok(idx) => {
                    if start_inclusive {
                        idx
                    } else {
                        idx + 1
                    }
                }
                Err(idx) => idx,
            };
            (leaf_id, slot_idx)
        } else {
            let mut leaf_id = root_page_id;
            let mut found_leaf = false;
            for _ in 0..MAX_TREE_DEPTH {
                let page = pager.read_page(leaf_id)?;
                let header = PageHeader::decode(page, leaf_id)?;
                match header.page_type {
                    PageType::BTreeLeaf => {
                        found_leaf = true;
                        break;
                    }
                    PageType::BTreeInternal => {
                        let left = header.aux1;
                        if left == INVALID_PAGE_ID {
                            return Err(StorageError::CorruptPage {
                                page_id: leaf_id,
                                reason: "internal node has invalid leftmost_child 0".to_owned(),
                            });
                        }
                        leaf_id = left;
                    }
                    other => {
                        return Err(StorageError::CorruptPage {
                            page_id: leaf_id,
                            reason: format!(
                                "unexpected page type {other:?} descending to leftmost leaf"
                            ),
                        });
                    }
                }
            }
            if !found_leaf {
                return Err(StorageError::CorruptPage {
                    page_id: root_page_id,
                    reason: format!("B+ tree depth exceeded maximum {MAX_TREE_DEPTH}"),
                });
            }
            (leaf_id, 0usize)
        };

        let mut results = Vec::new();
        let max_leaves = pager.superblock().total_pages;
        let mut visited_leaves = 0u32;

        enum FastLeafOutcome {
            Done,
            NextLeaf(u32),
            /// Overflow pages have a part of the entry in this slot.
            OverflowAt {
                slot: usize,
                next_leaf: u32,
            },
        }

        while cur != INVALID_PAGE_ID {
            if visited_leaves >= max_leaves {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: "cycle detected in leaf sibling chain".to_owned(),
                });
            }
            visited_leaves += 1;

            // Zero-copy inline fast path: borrow the leaf page directly via `pager.read_page(cur)`
            // without any 8 KiB heap allocation or memcpy. Only if a cell spills into overflow pages
            // (requiring `&mut pager` to walk overflow chains) do we release the borrow and fall back
            // to `read_page_box` for the remaining slots on this single leaf.
            let outcome = {
                let page = pager.read_page(cur)?;
                let header = PageHeader::decode(page, cur)?;
                if header.page_type != PageType::BTreeLeaf {
                    return Err(StorageError::CorruptPage {
                        page_id: cur,
                        reason: format!(
                            "expected BTreeLeaf in sibling scan, got {:?}",
                            header.page_type
                        ),
                    });
                }
                let (cc, fe) = unpack_aux0(header.aux0);
                let (count, free_end) = validate_slotted_layout(cur, cc, fe)?;
                let next_leaf = header.aux2;

                let mut step = FastLeafOutcome::NextLeaf(next_leaf);
                for idx in start_slot..count {
                    let (off, len) = read_slot(page, cur, count, free_end, idx)?;
                    let cell = parse_leaf_cell(&page[off..off + len], cur)?;
                    if cell.is_spilled() {
                        step = FastLeafOutcome::OverflowAt {
                            slot: idx,
                            next_leaf,
                        };
                        break;
                    }
                    let key = cell.key.inline;
                    if let Some(ek) = end_key {
                        match key.cmp(ek) {
                            Ordering::Greater => {
                                step = FastLeafOutcome::Done;
                                break;
                            }
                            Ordering::Equal if !end_inclusive => {
                                step = FastLeafOutcome::Done;
                                break;
                            }
                            _ => {}
                        }
                    }
                    results.push((key.to_vec(), cell.inline_val.to_vec()));
                    if let Some(lim) = limit
                        && results.len() >= lim
                    {
                        step = FastLeafOutcome::Done;
                        break;
                    }
                }
                step
            };

            match outcome {
                FastLeafOutcome::Done => return Ok(results),
                FastLeafOutcome::NextLeaf(next_leaf) => {
                    cur = next_leaf;
                    start_slot = 0;
                }
                FastLeafOutcome::OverflowAt { slot, next_leaf } => {
                    let leaf = pager.read_page_box(cur)?;
                    let (leaf_count, free_end, _) = leaf_layout(&leaf, cur)?;
                    for idx in slot..leaf_count {
                        let cell = leaf_cell_at(&leaf, cur, leaf_count, free_end, idx)?;
                        let key = cell.key.read(pager)?;
                        if let Some(ek) = end_key {
                            match key.as_ref().cmp(ek) {
                                Ordering::Greater => return Ok(results),
                                Ordering::Equal if !end_inclusive => return Ok(results),
                                _ => {}
                            }
                        }
                        results.push((key.into_owned(), cell.read_value(pager)?.into_owned()));
                        if let Some(lim) = limit
                            && results.len() >= lim
                        {
                            return Ok(results);
                        }
                    }
                    cur = next_leaf;
                    start_slot = 0;
                }
            }
        }

        Ok(results)
    }

    /// Zero-copy range visitor: invokes `visitor(key, value)` directly on borrowed inline leaf
    /// slices in ascending key order without allocating per-entry `Vec<u8>` buffers.
    ///
    /// Returns early when `visitor` returns `Ok(false)` (stop). Falls back cleanly to overflow
    /// materialization only on leaves with cells that spill to overflow pages.
    #[allow(clippy::too_many_arguments)]
    pub fn visit_range<P, F>(
        pager: &mut P,
        root_page_id: u32,
        start_key: Option<&[u8]>,
        start_inclusive: bool,
        end_key: Option<&[u8]>,
        end_inclusive: bool,
        mut visitor: F,
    ) -> Result<(), StorageError>
    where
        P: PageAccess + ?Sized,
        F: FnMut(&[u8], &[u8]) -> Result<bool, StorageError>,
    {
        if let (Some(sk), Some(ek)) = (start_key, end_key) {
            match sk.cmp(ek) {
                Ordering::Greater => return Ok(()),
                Ordering::Equal if !start_inclusive || !end_inclusive => return Ok(()),
                _ => {}
            }
        }

        let (mut cur, mut start_slot) = if let Some(sk) = start_key {
            let leaf_id = Self::find_leaf(pager, root_page_id, sk)?;
            let slot_idx = match find_in_leaf(pager, leaf_id, sk)? {
                Ok(idx) => {
                    if start_inclusive {
                        idx
                    } else {
                        idx + 1
                    }
                }
                Err(idx) => idx,
            };
            (leaf_id, slot_idx)
        } else {
            let mut leaf_id = root_page_id;
            let mut found_leaf = false;
            for _ in 0..MAX_TREE_DEPTH {
                let page = pager.read_page(leaf_id)?;
                let header = PageHeader::decode(page, leaf_id)?;
                match header.page_type {
                    PageType::BTreeLeaf => {
                        found_leaf = true;
                        break;
                    }
                    PageType::BTreeInternal => {
                        let left = header.aux1;
                        if left == INVALID_PAGE_ID {
                            return Err(StorageError::CorruptPage {
                                page_id: leaf_id,
                                reason: "internal node has invalid leftmost_child 0".to_owned(),
                            });
                        }
                        leaf_id = left;
                    }
                    other => {
                        return Err(StorageError::CorruptPage {
                            page_id: leaf_id,
                            reason: format!(
                                "unexpected page type {other:?} descending to leftmost leaf"
                            ),
                        });
                    }
                }
            }
            if !found_leaf {
                return Err(StorageError::CorruptPage {
                    page_id: root_page_id,
                    reason: format!("B+ tree depth exceeded maximum {MAX_TREE_DEPTH}"),
                });
            }
            (leaf_id, 0usize)
        };

        let max_leaves = pager.superblock().total_pages;
        let mut visited_leaves = 0u32;

        enum VisitLeafOutcome {
            Done,
            NextLeaf(u32),
            /// Overflow pages have a part of the entry in this slot.
            OverflowAt {
                slot: usize,
                next_leaf: u32,
            },
        }

        while cur != INVALID_PAGE_ID {
            if visited_leaves >= max_leaves {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: "cycle detected in leaf sibling chain".to_owned(),
                });
            }
            visited_leaves += 1;

            let outcome = {
                let page = pager.read_page(cur)?;
                let header = PageHeader::decode(page, cur)?;
                if header.page_type != PageType::BTreeLeaf {
                    return Err(StorageError::CorruptPage {
                        page_id: cur,
                        reason: format!(
                            "expected BTreeLeaf in sibling scan, got {:?}",
                            header.page_type
                        ),
                    });
                }
                let (cc, fe) = unpack_aux0(header.aux0);
                let (count, free_end) = validate_slotted_layout(cur, cc, fe)?;
                let next_leaf = header.aux2;

                let mut step = VisitLeafOutcome::NextLeaf(next_leaf);
                for idx in start_slot..count {
                    let (off, len) = read_slot(page, cur, count, free_end, idx)?;
                    let cell = parse_leaf_cell(&page[off..off + len], cur)?;
                    if cell.is_spilled() {
                        step = VisitLeafOutcome::OverflowAt {
                            slot: idx,
                            next_leaf,
                        };
                        break;
                    }
                    let key = cell.key.inline;
                    if let Some(ek) = end_key {
                        match key.cmp(ek) {
                            Ordering::Greater => {
                                step = VisitLeafOutcome::Done;
                                break;
                            }
                            Ordering::Equal if !end_inclusive => {
                                step = VisitLeafOutcome::Done;
                                break;
                            }
                            _ => {}
                        }
                    }
                    if !visitor(key, cell.inline_val)? {
                        step = VisitLeafOutcome::Done;
                        break;
                    }
                }
                step
            };

            match outcome {
                VisitLeafOutcome::Done => return Ok(()),
                VisitLeafOutcome::NextLeaf(next_leaf) => {
                    cur = next_leaf;
                    start_slot = 0;
                }
                VisitLeafOutcome::OverflowAt { slot, next_leaf } => {
                    let leaf = pager.read_page_box(cur)?;
                    let (leaf_count, free_end, _) = leaf_layout(&leaf, cur)?;
                    for idx in slot..leaf_count {
                        let cell = leaf_cell_at(&leaf, cur, leaf_count, free_end, idx)?;
                        let key = cell.key.read(pager)?;
                        if let Some(ek) = end_key {
                            match key.as_ref().cmp(ek) {
                                Ordering::Greater => return Ok(()),
                                Ordering::Equal if !end_inclusive => return Ok(()),
                                _ => {}
                            }
                        }
                        if !visitor(&key, &cell.read_value(pager)?)? {
                            return Ok(());
                        }
                    }
                    cur = next_leaf;
                    start_slot = 0;
                }
            }
        }

        Ok(())
    }

    /// Counts matching keys in `[start_key..end_key]` directly on zero-copy leaf pages without
    /// reading values.
    #[allow(clippy::too_many_arguments)]
    pub fn count_range<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        start_key: Option<&[u8]>,
        start_inclusive: bool,
        end_key: Option<&[u8]>,
        end_inclusive: bool,
    ) -> Result<u64, StorageError> {
        if let (Some(sk), Some(ek)) = (start_key, end_key) {
            match sk.cmp(ek) {
                Ordering::Greater => return Ok(0),
                Ordering::Equal if !start_inclusive || !end_inclusive => return Ok(0),
                _ => {}
            }
        }

        let (mut cur, mut start_slot) = if let Some(sk) = start_key {
            let leaf_id = Self::find_leaf(pager, root_page_id, sk)?;
            let slot_idx = match find_in_leaf(pager, leaf_id, sk)? {
                Ok(idx) => {
                    if start_inclusive {
                        idx
                    } else {
                        idx + 1
                    }
                }
                Err(idx) => idx,
            };
            (leaf_id, slot_idx)
        } else {
            let mut leaf_id = root_page_id;
            let mut found_leaf = false;
            for _ in 0..MAX_TREE_DEPTH {
                let page = pager.read_page(leaf_id)?;
                let header = PageHeader::decode(page, leaf_id)?;
                match header.page_type {
                    PageType::BTreeLeaf => {
                        found_leaf = true;
                        break;
                    }
                    PageType::BTreeInternal => {
                        let left = header.aux1;
                        if left == INVALID_PAGE_ID {
                            return Err(StorageError::CorruptPage {
                                page_id: leaf_id,
                                reason: "internal node has invalid leftmost_child 0".to_owned(),
                            });
                        }
                        leaf_id = left;
                    }
                    other => {
                        return Err(StorageError::CorruptPage {
                            page_id: leaf_id,
                            reason: format!(
                                "unexpected page type {other:?} descending to leftmost leaf"
                            ),
                        });
                    }
                }
            }
            if !found_leaf {
                return Err(StorageError::CorruptPage {
                    page_id: root_page_id,
                    reason: format!("B+ tree depth exceeded maximum {MAX_TREE_DEPTH}"),
                });
            }
            (leaf_id, 0usize)
        };

        let mut total = 0u64;
        let max_leaves = pager.superblock().total_pages;
        let mut visited_leaves = 0u32;

        while cur != INVALID_PAGE_ID {
            if visited_leaves >= max_leaves {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: "cycle detected in leaf sibling chain".to_owned(),
                });
            }
            visited_leaves += 1;

            let page = pager.read_page(cur)?;
            let header = PageHeader::decode(page, cur)?;
            if header.page_type != PageType::BTreeLeaf {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: format!(
                        "expected BTreeLeaf in sibling count, got {:?}",
                        header.page_type
                    ),
                });
            }
            let (cc, fe) = unpack_aux0(header.aux0);
            let (count, free_end) = validate_slotted_layout(cur, cc, fe)?;
            let next_leaf = header.aux2;

            if start_slot >= count {
                cur = next_leaf;
                start_slot = 0;
                continue;
            }

            if let Some(ek) = end_key {
                let last = leaf_cell_at(page, cur, count, free_end, count - 1)?.key;
                let order = match ShortKey::new(ek) {
                    Some(ek) => last.compare(ek),
                    None => compare_slot(pager, cur, count - 1, ek)?,
                };
                let all_fit = match order {
                    Ordering::Less => true,
                    Ordering::Equal => end_inclusive,
                    Ordering::Greater => false,
                };
                if all_fit {
                    total += (count - start_slot) as u64;
                    cur = next_leaf;
                    start_slot = 0;
                    continue;
                }
                let end_slot = match find_in_leaf(pager, cur, ek)? {
                    Ok(idx) => {
                        if end_inclusive {
                            idx + 1
                        } else {
                            idx
                        }
                    }
                    Err(idx) => idx,
                };
                if end_slot > start_slot {
                    total += (end_slot - start_slot) as u64;
                }
                return Ok(total);
            } else {
                total += (count - start_slot) as u64;
            }

            cur = next_leaf;
            start_slot = 0;
        }

        Ok(total)
    }

    /// The first leaf of the tree, or the last one when `rightmost`.
    fn edge_leaf<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
        rightmost: bool,
    ) -> Result<u32, StorageError> {
        let mut cur = root_page_id;
        for _ in 0..MAX_TREE_DEPTH {
            let page = pager.read_page(cur)?;
            let header = PageHeader::decode(page, cur)?;
            match header.page_type {
                PageType::BTreeLeaf => return Ok(cur),
                PageType::BTreeInternal => {
                    let (cc, fe) = unpack_aux0(header.aux0);
                    let (count, free_end) = validate_slotted_layout(cur, cc, fe)?;
                    let child = if rightmost && count > 0 {
                        let (off, len) = read_slot(page, cur, count, free_end, count - 1)?;
                        parse_internal_cell(&page[off..off + len], cur)?.right_child
                    } else {
                        header.aux1
                    };
                    if child == INVALID_PAGE_ID {
                        return Err(StorageError::CorruptPage {
                            page_id: cur,
                            reason: "internal node has invalid leftmost_child 0".to_owned(),
                        });
                    }
                    cur = child;
                }
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id: cur,
                        reason: format!("unexpected page type {other:?} during B+ tree traversal"),
                    });
                }
            }
        }
        Err(StorageError::CorruptPage {
            page_id: root_page_id,
            reason: format!("B+ tree depth exceeded maximum {MAX_TREE_DEPTH} (possible cycle)"),
        })
    }

    /// Scans `bounds` in ascending key order, or descending when `reverse`. The first `skip`
    /// entries are passed over, then `visitor(key, value)` sees at most `limit` entries.
    /// Returns how many entries were skipped.
    ///
    /// A leaf that lies completely inside `skip` is passed with its cell count; only the cell that
    /// shows the whole leaf is within the bounds is parsed.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_ordered<P, F>(
        pager: &mut P,
        root_page_id: u32,
        bounds: ScanBounds<'_>,
        reverse: bool,
        mut skip: u64,
        mut limit: Option<u64>,
        mut visitor: F,
    ) -> Result<u64, StorageError>
    where
        P: PageAccess + ?Sized,
        F: FnMut(&[u8], &[u8]) -> Result<ScanStep, StorageError>,
    {
        /// Why the walk over one leaf ended.
        enum LeafEnd {
            /// Every slot of the window was visited.
            Window {
                bound_reached: bool,
            },
            Stop,
            /// Overflow pages have a part of the entry in this slot.
            Overflow {
                slot: usize,
            },
            Seek {
                slot: usize,
                target: Vec<u8>,
            },
        }

        if limit == Some(0) {
            return Ok(0);
        }
        if let (Some(lower), Some(upper)) = (bounds.lower, bounds.upper)
            && (lower > upper
                || (lower == upper && !(bounds.lower_inclusive && bounds.upper_inclusive)))
        {
            return Ok(0);
        }

        // A position is a leaf and a slot boundary: a forward scan reads the slots from the
        // boundary up, a reverse scan the slots below it. `None` is the whole leaf.
        let near = if reverse { bounds.upper } else { bounds.lower };
        let (mut cur, mut cursor) = match near {
            Some(key) => {
                let leaf = Self::find_leaf(pager, root_page_id, key)?;
                let at = match find_in_leaf(pager, leaf, key)? {
                    Ok(i) if reverse => i + usize::from(bounds.upper_inclusive),
                    Ok(i) => i + usize::from(!bounds.lower_inclusive),
                    Err(i) => i,
                };
                (leaf, Some(at))
            }
            None => (Self::edge_leaf(pager, root_page_id, reverse)?, None),
        };

        let mut skipped = 0u64;
        let max_leaves = pager.superblock().total_pages;
        let mut sibling_hops = 0u32;

        while cur != INVALID_PAGE_ID {
            let (mut lo, mut hi, bound_reached) = {
                let (count, _, _) = leaf_layout(pager.read_page(cur)?, cur)?;
                // The window `lo..hi`: slots still to visit that are within the bounds.
                let (mut lo, mut hi) = if reverse {
                    (0, cursor.map_or(count, |c| c.min(count)))
                } else {
                    (cursor.map_or(0, |c| c.min(count)), count)
                };
                let mut bound_reached = false;
                let far = if reverse { bounds.lower } else { bounds.upper };
                if lo < hi
                    && let Some(key) = far
                {
                    let edge = compare_slot(pager, cur, if reverse { lo } else { hi - 1 }, key)?;
                    if reverse && !(edge.is_gt() || edge.is_eq() && bounds.lower_inclusive) {
                        let at = match find_in_leaf(pager, cur, key)? {
                            Ok(i) => i + usize::from(!bounds.lower_inclusive),
                            Err(i) => i,
                        };
                        lo = at.min(hi);
                        bound_reached = true;
                    } else if !reverse && !(edge.is_lt() || edge.is_eq() && bounds.upper_inclusive)
                    {
                        let at = match find_in_leaf(pager, cur, key)? {
                            Ok(i) => i + usize::from(bounds.upper_inclusive),
                            Err(i) => i,
                        };
                        hi = at.max(lo);
                        bound_reached = true;
                    }
                }
                (lo, hi, bound_reached)
            };
            let (end, prev_leaf, next_leaf) = {
                let page = pager.read_page(cur)?;
                let (count, free_end, header) = leaf_layout(page, cur)?;

                if skip > 0 {
                    let here = skip.min((hi - lo) as u64);
                    skip -= here;
                    skipped += here;
                    // `here` is at most the window, so it fits in `usize`.
                    if reverse {
                        hi -= here as usize;
                    } else {
                        lo += here as usize;
                    }
                }

                let mut end = LeafEnd::Window { bound_reached };
                while lo < hi {
                    let slot = if reverse { hi - 1 } else { lo };
                    let cell = leaf_cell_at(page, cur, count, free_end, slot)?;
                    if cell.is_spilled() {
                        end = LeafEnd::Overflow { slot };
                        break;
                    }
                    let next = visitor(cell.key.inline, cell.inline_val)?;
                    if let Some(left) = limit.as_mut() {
                        *left -= 1;
                        if *left == 0 {
                            end = LeafEnd::Stop;
                            break;
                        }
                    }
                    let mut at = if reverse { slot } else { slot + 1 };
                    match next {
                        ScanStep::Next => {}
                        ScanStep::Stop => {
                            end = LeafEnd::Stop;
                            break;
                        }
                        ScanStep::Seek(target) => {
                            // The next one wanted is mostly near, and this page is at hand.
                            let near = match ShortKey::new(&target) {
                                Some(key) => {
                                    jump_in_leaf(page, cur, (count, free_end), at, key, reverse)?
                                }
                                None => None,
                            };
                            let Some(near) = near else {
                                end = LeafEnd::Seek { slot, target };
                                break;
                            };
                            at = near;
                        }
                    }
                    if reverse {
                        hi = at;
                    } else {
                        lo = at;
                    }
                }
                (end, header.aux1, header.aux2)
            };

            // An overflow entry is visited here, after the borrow of its page has ended.
            let end = match end {
                LeafEnd::Overflow { slot } => {
                    let (key, value) = read_entry(pager, cur, slot)?;
                    let next = visitor(&key, &value)?;
                    if let Some(left) = limit.as_mut() {
                        *left -= 1;
                        if *left == 0 {
                            break;
                        }
                    }
                    match next {
                        ScanStep::Next => {
                            // The rest of the window of this leaf.
                            cursor = Some(if reverse { slot } else { slot + 1 });
                            continue;
                        }
                        ScanStep::Stop => LeafEnd::Stop,
                        ScanStep::Seek(target) => LeafEnd::Seek { slot, target },
                    }
                }
                other => other,
            };

            match end {
                LeafEnd::Stop => break,
                LeafEnd::Seek { slot, target } => {
                    let (count, _, _) = leaf_layout(pager.read_page(cur)?, cur)?;
                    // Is the target inside this leaf? It can be, after an overflow entry.
                    let here = if reverse {
                        compare_slot(pager, cur, 0, &target)?.is_lt()
                    } else {
                        compare_slot(pager, cur, count - 1, &target)?.is_ge()
                    };
                    let neighbour = if reverse { prev_leaf } else { next_leaf };
                    if !here
                        && let Some(key) = ShortKey::new(&target)
                        && neighbour != INVALID_PAGE_ID
                    {
                        // Cheaper than the way down from the root, when it is not far.
                        let page = pager.read_page(neighbour)?;
                        let (count, free_end, header) = leaf_layout(page, neighbour)?;
                        let all = if reverse { count } else { 0 };
                        let layout = (count, free_end);
                        if (!reverse || header.aux2 == cur)
                            && let Some(at) =
                                jump_in_leaf(page, neighbour, layout, all, key, reverse)?
                        {
                            (cur, cursor) = (neighbour, Some(at));
                            continue;
                        }
                    }
                    let leaf = if here {
                        cur
                    } else {
                        Self::find_leaf(pager, root_page_id, &target)?
                    };
                    let at = match find_in_leaf(pager, leaf, &target)? {
                        Ok(i) | Err(i) => i,
                    };
                    // Within one leaf the jump always moves at least one entry on.
                    cursor = Some(match (leaf == cur, reverse) {
                        (true, true) => at.min(slot),
                        (true, false) => at.max(slot + 1),
                        (false, _) => at,
                    });
                    cur = leaf;
                }
                LeafEnd::Window { bound_reached } => {
                    if bound_reached {
                        break;
                    }
                    sibling_hops += 1;
                    if sibling_hops > max_leaves {
                        return Err(StorageError::CorruptPage {
                            page_id: cur,
                            reason: "cycle detected in leaf sibling chain".to_owned(),
                        });
                    }
                    let sibling = if reverse { prev_leaf } else { next_leaf };
                    if reverse && sibling != INVALID_PAGE_ID {
                        // A reverse scan depends on the back pointers: check that they agree.
                        let page = pager.read_page(sibling)?;
                        let (_, _, header) = leaf_layout(page, sibling)?;
                        if header.aux2 != cur {
                            return Err(StorageError::CorruptPage {
                                page_id: sibling,
                                reason: format!(
                                    "leaf sibling pointer mismatch: next={} of the previous leaf of {cur}",
                                    header.aux2
                                ),
                            });
                        }
                    }
                    cur = sibling;
                    cursor = None;
                }
                LeafEnd::Overflow { .. } => unreachable!("handled above"),
            }
        }

        Ok(skipped)
    }

    /// Reclaims every page belonging to the B+ tree (internal, leaf, and overflow pages) iteratively.
    pub fn drop_tree<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
    ) -> Result<(), StorageError> {
        let mut stack = vec![root_page_id];
        let mut seen = HashSet::new();

        while let Some(pid) = stack.pop() {
            if !seen.insert(pid) {
                return Err(StorageError::CorruptPage {
                    page_id: pid,
                    reason: "cycle detected while dropping B+ tree".to_owned(),
                });
            }
            let page = pager.read_page_box(pid)?;
            let header = PageHeader::decode(page.as_ref(), pid)?;
            match header.page_type {
                PageType::BTreeInternal => {
                    let (cc, fe) = unpack_aux0(header.aux0);
                    let (count, free_end) = validate_slotted_layout(pid, cc, fe)?;
                    stack.push(header.aux1);
                    for idx in 0..count {
                        let (off, len) = read_slot(page.as_ref(), pid, count, free_end, idx)?;
                        let cell = parse_internal_cell(&page[off..off + len], pid)?;
                        stack.push(cell.right_child);
                        if let Some((_, head)) = cell.key.tail {
                            free_overflow_chain(pager, head)?;
                        }
                    }
                    pager.free_page(pid)?;
                }
                PageType::BTreeLeaf => {
                    let (cc, fe) = unpack_aux0(header.aux0);
                    let (count, free_end) = validate_slotted_layout(pid, cc, fe)?;
                    for idx in 0..count {
                        for head in leaf_cell_at(&page, pid, count, free_end, idx)?.chains() {
                            free_overflow_chain(pager, head)?;
                        }
                    }
                    pager.free_page(pid)?;
                }
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id: pid,
                        reason: format!("unexpected page type {other:?} while dropping tree"),
                    });
                }
            }
        }

        Ok(())
    }

    /// Incrementally reclaims up to `max_pages` pages from the `pending` DFS stack of dropped
    /// B+ tree roots, subtrees, and overflow chains, pushing discovered child/next pages onto
    /// `pending` before freeing each popped page.
    ///
    /// Every iteration frees strictly 1 page so callers can bound dirty-page counts per WAL commit
    /// well below `max_tx_dirty_pages` regardless of total tree size.
    pub fn reclaim_pending_step<P: PageAccess + ?Sized>(
        pager: &mut P,
        pending: &mut Vec<u32>,
        max_pages: usize,
    ) -> Result<usize, StorageError> {
        let mut freed = 0usize;
        while freed < max_pages
            && let Some(pid) = pending.pop()
        {
            {
                let page = pager.read_page(pid)?;
                let header = PageHeader::decode(page, pid)?;
                match header.page_type {
                    PageType::BTreeInternal => {
                        let (cc, fe) = unpack_aux0(header.aux0);
                        let (count, free_end) = validate_slotted_layout(pid, cc, fe)?;
                        if header.aux1 == INVALID_PAGE_ID || header.aux1 == pid {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: format!(
                                    "internal node has invalid leftmost_child {}",
                                    header.aux1
                                ),
                            });
                        }
                        pending.push(header.aux1);
                        for idx in 0..count {
                            let (off, len) = read_slot(page, pid, count, free_end, idx)?;
                            let cell = parse_internal_cell(&page[off..off + len], pid)?;
                            if cell.right_child == pid {
                                return Err(StorageError::CorruptPage {
                                    page_id: pid,
                                    reason: "self-referential internal child pointer".to_owned(),
                                });
                            }
                            pending.push(cell.right_child);
                            pending.extend(cell.key.tail.map(|(_, head)| head));
                        }
                    }
                    PageType::BTreeLeaf => {
                        let (cc, fe) = unpack_aux0(header.aux0);
                        let (count, free_end) = validate_slotted_layout(pid, cc, fe)?;
                        for idx in 0..count {
                            let (off, len) = read_slot(page, pid, count, free_end, idx)?;
                            let cell = parse_leaf_cell(&page[off..off + len], pid)?;
                            for head in cell.chains() {
                                if head == pid {
                                    return Err(StorageError::CorruptPage {
                                        page_id: pid,
                                        reason: "self-referential overflow pointer".to_owned(),
                                    });
                                }
                                pending.push(head);
                            }
                        }
                    }
                    PageType::Overflow => {
                        let clen = header.aux0 as usize;
                        if clen == 0 || clen > OVERFLOW_PAYLOAD_CAPACITY {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: format!("invalid overflow chunk_len {clen}"),
                            });
                        }
                        let next = header.aux1;
                        if next == pid {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: "self-referential overflow next pointer".to_owned(),
                            });
                        }
                        if next != INVALID_PAGE_ID {
                            pending.push(next);
                        }
                    }
                    other => {
                        return Err(StorageError::CorruptPage {
                            page_id: pid,
                            reason: format!(
                                "unexpected page type {other:?} while reclaiming dropped tree"
                            ),
                        });
                    }
                }
            }
            pager.free_page(pid)?;
            freed += 1;
        }
        Ok(freed)
    }

    /// Walks every page reachable from `pending_roots` (internal, leaf, and overflow pages)
    /// read-only without mutating the pager, returning all unique reachable page IDs for
    /// integrity verification and zero-leak page accounting.
    pub fn collect_pending_drop_pages<P: PageAccess + ?Sized>(
        pager: &mut P,
        pending_roots: &[u32],
    ) -> Result<Vec<u32>, StorageError> {
        let mut stack: Vec<u32> = pending_roots.to_vec();
        let mut seen: HashSet<u32> = HashSet::new();
        let mut owned: Vec<u32> = Vec::new();

        while let Some(pid) = stack.pop() {
            if !seen.insert(pid) {
                return Err(StorageError::CorruptPage {
                    page_id: pid,
                    reason: format!("duplicate or cyclic page {pid} in pending drop set"),
                });
            }
            owned.push(pid);

            let page = pager.read_page(pid)?;
            let header = PageHeader::decode(page, pid)?;
            match header.page_type {
                PageType::BTreeInternal => {
                    let (cc, fe) = unpack_aux0(header.aux0);
                    let (count, free_end) = validate_slotted_layout(pid, cc, fe)?;
                    if header.aux1 == INVALID_PAGE_ID {
                        return Err(StorageError::CorruptPage {
                            page_id: pid,
                            reason: "internal node has invalid leftmost_child 0".to_owned(),
                        });
                    }
                    stack.push(header.aux1);
                    for idx in 0..count {
                        let (off, len) = read_slot(page, pid, count, free_end, idx)?;
                        let cell = parse_internal_cell(&page[off..off + len], pid)?;
                        stack.push(cell.right_child);
                        stack.extend(cell.key.tail.map(|(_, head)| head));
                    }
                }
                PageType::BTreeLeaf => {
                    let (cc, fe) = unpack_aux0(header.aux0);
                    let (count, free_end) = validate_slotted_layout(pid, cc, fe)?;
                    for idx in 0..count {
                        let (off, len) = read_slot(page, pid, count, free_end, idx)?;
                        let cell = parse_leaf_cell(&page[off..off + len], pid)?;
                        stack.extend(cell.chains());
                    }
                }
                PageType::Overflow => {
                    let clen = header.aux0 as usize;
                    if clen == 0 || clen > OVERFLOW_PAYLOAD_CAPACITY {
                        return Err(StorageError::CorruptPage {
                            page_id: pid,
                            reason: format!("invalid overflow chunk_len {clen}"),
                        });
                    }
                    if header.aux1 != INVALID_PAGE_ID {
                        stack.push(header.aux1);
                    }
                }
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id: pid,
                        reason: format!("unexpected page type {other:?} in pending drop set"),
                    });
                }
            }
        }

        Ok(owned)
    }

    /// Performs a full structural, ordering, sibling-chain, overflow-chain, and checksum
    /// verification of the B+ tree, returning stats and every owned page ID.
    pub fn verify_integrity<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
    ) -> Result<(BTreeStats, Vec<u32>), StorageError> {
        struct Frame {
            page_id: u32,
            depth: u32,
            min_bound: Option<Vec<u8>>,
            max_bound: Option<Vec<u8>>,
        }

        let mut stats = BTreeStats::default();
        let mut owned_pages: Vec<u32> = Vec::new();
        let mut seen: HashSet<u32> = HashSet::new();
        let mut dfs_leaves: Vec<(u32, u32, u32)> = Vec::new(); // (leaf_id, prev_leaf, next_leaf)
        let mut expected_leaf_depth: Option<u32> = None;

        // Iterative left-to-right DFS (push children in reverse order onto stack).
        let mut stack = vec![Frame {
            page_id: root_page_id,
            depth: 0,
            min_bound: None,
            max_bound: None,
        }];

        while let Some(frame) = stack.pop() {
            let pid = frame.page_id;
            if frame.depth as usize >= MAX_TREE_DEPTH {
                return Err(StorageError::CorruptPage {
                    page_id: pid,
                    reason: "tree depth exceeds MAX_TREE_DEPTH".to_owned(),
                });
            }
            if !seen.insert(pid) {
                return Err(StorageError::CorruptPage {
                    page_id: pid,
                    reason: format!("duplicate/shared page {pid} in B+ tree"),
                });
            }
            owned_pages.push(pid);

            let page = pager.read_page_box(pid)?;
            let header = PageHeader::decode(page.as_ref(), pid)?;

            match header.page_type {
                PageType::BTreeInternal => {
                    stats.internal_pages += 1;
                    let (cc, fe) = unpack_aux0(header.aux0);
                    let (count, free_end) = validate_slotted_layout(pid, cc, fe)?;
                    if pid == root_page_id && count == 0 {
                        return Err(StorageError::CorruptPage {
                            page_id: pid,
                            reason: "root internal node must have at least 1 key".to_owned(),
                        });
                    }
                    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(count);
                    let mut children: Vec<u32> = Vec::with_capacity(count + 1);
                    children.push(header.aux1);
                    if header.aux1 == INVALID_PAGE_ID {
                        return Err(StorageError::CorruptPage {
                            page_id: pid,
                            reason: "internal node has invalid leftmost_child 0".to_owned(),
                        });
                    }

                    for idx in 0..count {
                        let (off, len) = read_slot(page.as_ref(), pid, count, free_end, idx)?;
                        let cell = parse_internal_cell(&page[off..off + len], pid)?;
                        if let Some(tail) = cell.key.tail {
                            let inline = cell.key.inline.len();
                            own_chain(
                                pager,
                                tail,
                                inline,
                                &mut seen,
                                &mut owned_pages,
                                &mut stats,
                            )?;
                        }
                        let key = cell.key.read(pager)?.into_owned();
                        if let Some(prev) = keys.last()
                            && *prev >= key
                        {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: "unsorted or duplicate separator keys in internal node"
                                    .to_owned(),
                            });
                        }
                        if let Some(ref lo) = frame.min_bound
                            && key < *lo
                        {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: "internal separator key below parent min bound".to_owned(),
                            });
                        }
                        if let Some(ref hi) = frame.max_bound
                            && key >= *hi
                        {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: "internal separator key >= parent max bound".to_owned(),
                            });
                        }
                        keys.push(key);
                        children.push(cell.right_child);
                    }

                    // Push children in reverse order so leftmost is visited first.
                    for i in (0..children.len()).rev() {
                        let child_min = if i == 0 {
                            frame.min_bound.clone()
                        } else {
                            Some(keys[i - 1].clone())
                        };
                        let child_max = if i < keys.len() {
                            Some(keys[i].clone())
                        } else {
                            frame.max_bound.clone()
                        };
                        stack.push(Frame {
                            page_id: children[i],
                            depth: frame.depth + 1,
                            min_bound: child_min,
                            max_bound: child_max,
                        });
                    }
                }
                PageType::BTreeLeaf => {
                    match expected_leaf_depth {
                        None => {
                            expected_leaf_depth = Some(frame.depth);
                            stats.height = frame.depth;
                        }
                        Some(d) if d != frame.depth => {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: format!(
                                    "non-uniform B+ tree leaf depth: expected {d}, got {}",
                                    frame.depth
                                ),
                            });
                        }
                        _ => {}
                    }
                    stats.leaf_pages += 1;
                    stats.leaf_capacity_bytes += PAGE_SIZE as u64;

                    let (cc, fe) = unpack_aux0(header.aux0);
                    let (count, free_end) = validate_slotted_layout(pid, cc, fe)?;
                    if pid != root_page_id && count == 0 {
                        return Err(StorageError::CorruptPage {
                            page_id: pid,
                            reason: "non-root leaf node must not be empty".to_owned(),
                        });
                    }

                    dfs_leaves.push((pid, header.aux1, header.aux2));

                    let mut live_cell_bytes = 0u64;
                    let mut prev_key: Option<Vec<u8>> = None;

                    for idx in 0..count {
                        let (off, len) = read_slot(page.as_ref(), pid, count, free_end, idx)?;
                        live_cell_bytes += len as u64;
                        let cell = parse_leaf_cell(&page[off..off + len], pid)?;
                        // Validates the overflow chains and accounts for their pages.
                        for (tail, inline) in [
                            (cell.key.tail, cell.key.inline.len()),
                            (cell.overflow, cell.inline_val.len()),
                        ] {
                            if let Some(tail) = tail {
                                own_chain(
                                    pager,
                                    tail,
                                    inline,
                                    &mut seen,
                                    &mut owned_pages,
                                    &mut stats,
                                )?;
                            }
                        }
                        let key = cell.key.read(pager)?;
                        if let Some(ref pk) = prev_key
                            && pk.as_slice() >= key.as_ref()
                        {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: "unsorted or duplicate keys in leaf node".to_owned(),
                            });
                        }
                        if let Some(ref lo) = frame.min_bound
                            && key.as_ref() < lo.as_slice()
                        {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: "leaf key below parent separator min bound".to_owned(),
                            });
                        }
                        if let Some(ref hi) = frame.max_bound
                            && key.as_ref() >= hi.as_slice()
                        {
                            return Err(StorageError::CorruptPage {
                                page_id: pid,
                                reason: "leaf key >= parent separator max bound".to_owned(),
                            });
                        }

                        stats.entry_count += 1;
                        let val_len = cell
                            .overflow
                            .map_or(cell.inline_val.len() as u64, |(len, _)| u64::from(len));
                        stats.logical_bytes += cell.key.len() + val_len;
                        prev_key = Some(key.into_owned());
                    }

                    stats.leaf_live_bytes +=
                        PAGE_HEADER_SIZE as u64 + (count * SLOT_SIZE) as u64 + live_cell_bytes;
                }
                other => {
                    return Err(StorageError::CorruptPage {
                        page_id: pid,
                        reason: format!("unexpected page type {other:?} inside B+ tree"),
                    });
                }
            }
        }

        // Verify doubly-linked leaf sibling chain matches left-to-right DFS leaf order exactly!
        for (i, &(leaf_id, prev, next)) in dfs_leaves.iter().enumerate() {
            let expected_prev = if i == 0 {
                INVALID_PAGE_ID
            } else {
                dfs_leaves[i - 1].0
            };
            let expected_next = if i + 1 == dfs_leaves.len() {
                INVALID_PAGE_ID
            } else {
                dfs_leaves[i + 1].0
            };
            if prev != expected_prev || next != expected_next {
                return Err(StorageError::CorruptPage {
                    page_id: leaf_id,
                    reason: format!(
                        "leaf sibling pointer mismatch: got (prev={prev}, next={next}), expected (prev={expected_prev}, next={expected_next})"
                    ),
                });
            }
        }

        Ok((stats, owned_pages))
    }

    pub fn stats<P: PageAccess + ?Sized>(
        pager: &mut P,
        root_page_id: u32,
    ) -> Result<BTreeStats, StorageError> {
        let (stats, _) = Self::verify_integrity(pager, root_page_id)?;
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::storage::format::encode_i32_key;
    use crate::storage::pager::{MemPageStore, Pager};

    #[test]
    fn btree_sequential_append_achieves_high_fill_and_low_saf() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 64).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();

        for i in 0..2000i32 {
            let key = encode_i32_key(i);
            let val = format!("row-payload-{i:06}-{}", "x".repeat(80));
            let (new_root, existed) =
                BTree::insert(&mut pager, root, &key, val.as_bytes(), false).unwrap();
            assert!(!existed);
            root = new_root;
        }

        let (stats, _) = BTree::verify_integrity(&mut pager, root).unwrap();
        assert_eq!(stats.entry_count, 2000);
        let estimate = BTree::estimate_entry_count(&mut pager, root).unwrap();
        assert!(
            (1000..=4000).contains(&estimate),
            "about 2000, not {estimate}"
        );
        assert!(stats.height >= 1, "expected multi-level tree");
        assert!(
            stats.leaf_fill_factor() >= 0.80,
            "expected >= 80% leaf fill, got {:.2}%",
            stats.leaf_fill_factor() * 100.0
        );
        assert!(
            stats.space_amplification() <= 1.35,
            "expected SAF <= 1.35x, got {:.3}x",
            stats.space_amplification()
        );
    }

    #[test]
    fn a_run_of_replacements_leaves_the_same_pages_as_replacing_one_by_one() {
        let key = |i: i32| encode_i32_key(i);
        let build = || {
            let mut pager = Pager::open(Box::new(MemPageStore::new()), 4096).unwrap();
            let mut root = BTree::create(&mut pager).unwrap();
            let mut hint = None;
            for i in 0..3000i32 {
                let val = [i as u8; 30];
                (root, _) =
                    BTree::insert_with_leaf_hint(&mut pager, root, &key(i), &val, false, &mut hint)
                        .unwrap();
            }
            (pager, root)
        };
        // Neighbours, gaps, keys that are not there, a jump back, and values that grow until
        // leaves are compacted and split.
        let run: Vec<(i32, usize)> = (100..900)
            .map(|i| (i, 30))
            .chain((900..1500).step_by(7).map(|i| (i, 10)))
            .chain((200..400).map(|i| (i, 90)))
            .chain((5000..5050).map(|i| (i, 30)))
            .chain((0..3000).map(|i| (i, 60)))
            .collect();
        let value = |i: i32, len: usize| vec![(i * 3) as u8; len];
        let (mut one, mut one_root) = build();
        let (mut many, mut many_root) = build();
        let (mut hint, mut run_hint, mut next_slot) = (None, None, 0);
        for &(i, len) in &run {
            (one_root, _) = BTree::insert_with_leaf_hint(
                &mut one,
                one_root,
                &key(i),
                &value(i, len),
                true,
                &mut hint,
            )
            .unwrap();
            many_root = BTree::upsert_in_run(
                &mut many,
                many_root,
                &key(i),
                &value(i, len),
                &mut run_hint,
                &mut next_slot,
            )
            .unwrap();
        }
        assert_eq!(one_root, many_root);
        assert_eq!(one.superblock().total_pages, many.superblock().total_pages);
        for page in 1..one.superblock().total_pages {
            let a = *one.read_page(page).unwrap();
            assert_eq!(a, *many.read_page(page).unwrap(), "page {page}");
        }
        let (stats, _) = BTree::verify_integrity(&mut many, many_root).unwrap();
        assert_eq!(stats.entry_count, 3050);
        for i in (0..3000).chain(5000..5050) {
            let len = if i < 3000 { 60 } else { 30 };
            assert_eq!(
                BTree::get(&mut many, many_root, &key(i)).unwrap(),
                Some(value(i, len)),
                "{i}"
            );
        }
    }

    #[test]
    fn btree_overflow_upsert_delete_and_full_reclamation() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 32).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();

        let big1 = vec![0xABu8; 20_000];
        let big2 = vec![0xCDu8; 30_000];
        let small = b"tiny-value".to_vec();

        let k1 = encode_i32_key(1);
        let (r, _) = BTree::insert(&mut pager, root, &k1, &big1, false).unwrap();
        root = r;
        assert_eq!(BTree::get(&mut pager, root, &k1).unwrap(), Some(big1));

        let pages_after_big1 = pager.superblock().total_pages;
        assert!(pages_after_big1 >= 4, "expected overflow pages allocated");

        // Overwrite with bigger overflow value -> old overflow pages reclaimed & reused.
        let (r, existed) = BTree::insert(&mut pager, root, &k1, &big2, true).unwrap();
        assert!(existed);
        root = r;
        assert_eq!(BTree::get(&mut pager, root, &k1).unwrap(), Some(big2));

        // Overwrite with tiny inline value -> all overflow pages freed!
        let (r, existed) = BTree::insert(&mut pager, root, &k1, &small, true).unwrap();
        assert!(existed);
        root = r;
        assert_eq!(BTree::get(&mut pager, root, &k1).unwrap(), Some(small));
        assert!(pager.superblock().free_page_count >= 3);

        // Delete key -> tree intact and empty, free list verified.
        let (r, deleted) = BTree::delete(&mut pager, root, &k1).unwrap();
        assert!(deleted);
        root = r;
        assert_eq!(BTree::get(&mut pager, root, &k1).unwrap(), None);
        let (stats, owned) = BTree::verify_integrity(&mut pager, root).unwrap();
        assert_eq!(stats.entry_count, 0);
        assert_eq!(stats.overflow_pages, 0);
        let free = pager.verify_free_list().unwrap();
        assert_eq!(
            owned.len() + free.len(),
            (pager.superblock().total_pages - 1) as usize
        );
    }

    #[test]
    fn btree_delete_all_collapses_height_and_reclaims_every_page() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 32).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();
        let mut oracle = BTreeMap::new();

        for i in 0..800i32 {
            let k = encode_i32_key(i).to_vec();
            let v = format!("value-{i:04}-{}", "z".repeat(120)).into_bytes();
            let (r, _) = BTree::insert(&mut pager, root, &k, &v, false).unwrap();
            root = r;
            oracle.insert(k, v);
        }

        let (stats_full, _) = BTree::verify_integrity(&mut pager, root).unwrap();
        assert!(stats_full.height >= 1);
        assert!(stats_full.leaf_pages >= 10);

        for k in oracle.keys() {
            let (r, deleted) = BTree::delete(&mut pager, root, k).unwrap();
            assert!(deleted);
            root = r;
        }

        let (stats_empty, owned) = BTree::verify_integrity(&mut pager, root).unwrap();
        assert_eq!(stats_empty.entry_count, 0);
        assert_eq!(stats_empty.height, 0);
        assert_eq!(stats_empty.leaf_pages, 1);
        assert_eq!(stats_empty.internal_pages, 0);
        let free = pager.verify_free_list().unwrap();
        assert_eq!(
            owned.len() + free.len(),
            (pager.superblock().total_pages - 1) as usize
        );
    }

    #[test]
    fn btree_scan_range_seeks_and_bounds_accurately() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 64).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();

        for i in -500..=500i32 {
            let k = encode_i32_key(i);
            let v = format!("v{i}").into_bytes();
            let (r, _) = BTree::insert(&mut pager, root, &k, &v, false).unwrap();
            root = r;
        }

        let lo = encode_i32_key(-10);
        let hi = encode_i32_key(10);

        // Inclusive [ -10, 10 ]
        let inc = BTree::scan_range(&mut pager, root, Some(&lo), true, Some(&hi), true).unwrap();
        assert_eq!(inc.len(), 21);
        assert_eq!(inc.first().unwrap().0, lo.to_vec());
        assert_eq!(inc.last().unwrap().0, hi.to_vec());

        // Exclusive ( -10, 10 )
        let exc = BTree::scan_range(&mut pager, root, Some(&lo), false, Some(&hi), false).unwrap();
        assert_eq!(exc.len(), 19);
        assert_eq!(exc.first().unwrap().0, encode_i32_key(-9).to_vec());
        assert_eq!(exc.last().unwrap().0, encode_i32_key(9).to_vec());

        // Limit 1
        let lim1 =
            BTree::scan_range_limit(&mut pager, root, Some(&lo), true, Some(&hi), true, Some(1))
                .unwrap();
        assert_eq!(lim1.len(), 1);
        assert_eq!(lim1[0].0, lo.to_vec());

        // Empty inverted range
        let empty = BTree::scan_range(&mut pager, root, Some(&hi), true, Some(&lo), true).unwrap();
        assert!(empty.is_empty());

        // Exact equal exclusive -> empty
        let empty_eq =
            BTree::scan_range(&mut pager, root, Some(&lo), false, Some(&lo), true).unwrap();
        assert!(empty_eq.is_empty());
    }

    #[test]
    fn btree_scan_inline_is_zero_copy_and_overflow_fallback_is_exact() {
        struct CountingPager<'a> {
            inner: &'a mut Pager,
            read_page_calls: usize,
            read_page_box_calls: usize,
        }

        impl PageAccess for CountingPager<'_> {
            fn superblock(&self) -> &crate::storage::format::Superblock {
                self.inner.superblock()
            }

            fn read_page(&mut self, page_id: u32) -> Result<&[u8; PAGE_SIZE], StorageError> {
                self.read_page_calls += 1;
                self.inner.read_page(page_id)
            }

            fn read_page_box(
                &mut self,
                page_id: u32,
            ) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
                self.read_page_box_calls += 1;
                self.inner.read_page_box(page_id)
            }

            fn write_page(
                &mut self,
                page_id: u32,
                data: Box<[u8; PAGE_SIZE]>,
            ) -> Result<(), StorageError> {
                self.inner.write_page(page_id, data)
            }

            fn alloc_page(&mut self) -> Result<u32, StorageError> {
                self.inner.alloc_page()
            }

            fn free_page(&mut self, page_id: u32) -> Result<(), StorageError> {
                self.inner.free_page(page_id)
            }
        }

        let mut pager = Pager::open(Box::new(MemPageStore::new()), 128).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();
        let mut oracle = BTreeMap::new();

        // Insert 600 inline rows spanning multiple leaves.
        for i in 0..600i32 {
            let k = encode_i32_key(i).to_vec();
            let v = format!("inline-row-{i:04}-{}", "a".repeat(60)).into_bytes();
            let (r, _) = BTree::insert(&mut pager, root, &k, &v, false).unwrap();
            root = r;
            oracle.insert(k, v);
        }

        let (stats, _) = BTree::verify_integrity(&mut pager, root).unwrap();
        assert!(stats.leaf_pages >= 5, "expected multi-leaf inline tree");

        // Full scan of inline tree MUST make ZERO `read_page_box` calls!
        {
            let mut cp = CountingPager {
                inner: &mut pager,
                read_page_calls: 0,
                read_page_box_calls: 0,
            };
            let got = BTree::scan_all(&mut cp, root).unwrap();
            assert_eq!(got.len(), oracle.len());
            for ((gk, gv), (ok, ov)) in got.iter().zip(oracle.iter()) {
                assert_eq!(gk, ok);
                assert_eq!(gv, ov);
            }
            assert_eq!(
                cp.read_page_box_calls, 0,
                "inline scan must never call read_page_box"
            );
            assert!(cp.read_page_calls >= stats.leaf_pages as usize);
        }

        // Now insert 5 overflow rows scattered across the tree and verify mixed scans + limits.
        for &i in &[5i32, 150, 300, 301, 599] {
            let k = encode_i32_key(i).to_vec();
            let v = vec![(i & 0xFF) as u8; 10_500];
            let (r, _) = BTree::insert(&mut pager, root, &k, &v, true).unwrap();
            root = r;
            oracle.insert(k, v);
        }

        let got_all = BTree::scan_all(&mut pager, root).unwrap();
        assert_eq!(got_all.len(), oracle.len());
        for ((gk, gv), (ok, ov)) in got_all.iter().zip(oracle.iter()) {
            assert_eq!(gk, ok);
            assert_eq!(gv, ov);
        }

        // Range scan hitting overflow row with tight limit = 2 (keys 300, 301 both overflow!)
        let lo = encode_i32_key(300);
        let hi = encode_i32_key(305);
        let lim2 =
            BTree::scan_range_limit(&mut pager, root, Some(&lo), true, Some(&hi), true, Some(2))
                .unwrap();
        assert_eq!(lim2.len(), 2);
        assert_eq!(lim2[0].0, encode_i32_key(300).to_vec());
        assert_eq!(lim2[0].1, oracle[&encode_i32_key(300).to_vec()]);
        assert_eq!(lim2[1].0, encode_i32_key(301).to_vec());
        assert_eq!(lim2[1].1, oracle[&encode_i32_key(301).to_vec()]);

        // Range scan on purely inline middle range [10..140] STILL uses ZERO read_page_box!
        {
            let mut cp = CountingPager {
                inner: &mut pager,
                read_page_calls: 0,
                read_page_box_calls: 0,
            };
            let lo_in = encode_i32_key(10);
            let hi_in = encode_i32_key(140);
            let sub =
                BTree::scan_range(&mut cp, root, Some(&lo_in), true, Some(&hi_in), true).unwrap();
            assert_eq!(sub.len(), 131);
            assert_eq!(
                cp.read_page_box_calls, 0,
                "inline sub-range scan must never call read_page_box"
            );
        }
    }

    #[test]
    fn btree_reclaim_pending_step_drains_internal_leaf_and_overflow_cleanly() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 64).unwrap();
        let mut root = BTree::create(&mut pager).unwrap();

        for i in 0..150i32 {
            let k = encode_i32_key(i);
            let v = if i % 3 == 0 {
                vec![(i & 0xFF) as u8; 20_000]
            } else {
                format!("inline-row-{i:04}-{}", "p".repeat(120)).into_bytes()
            };
            let (new_root, existed) = BTree::insert(&mut pager, root, &k, &v, false).unwrap();
            assert!(!existed);
            root = new_root;
        }

        let (stats_before, owned_before) = BTree::verify_integrity(&mut pager, root).unwrap();
        assert!(stats_before.internal_pages >= 1);
        assert!(stats_before.leaf_pages >= 2);
        assert!(stats_before.overflow_pages >= 100);

        let mut pending = vec![root];
        let mut total_freed = 0usize;
        let expected_data_pages = (pager.superblock().total_pages - 1) as usize;

        while !pending.is_empty() {
            let freed = BTree::reclaim_pending_step(&mut pager, &mut pending, 7).unwrap();
            assert!((1..=7).contains(&freed));
            total_freed += freed;

            let remaining = BTree::collect_pending_drop_pages(&mut pager, &pending).unwrap();
            let free = pager.verify_free_list().unwrap();
            assert_eq!(remaining.len() + free.len(), expected_data_pages);
        }

        assert_eq!(total_freed, owned_before.len());
        let free = pager.verify_free_list().unwrap();
        assert_eq!(free.len(), expected_data_pages);
    }
}

#[cfg(test)]
impl ScanBounds<'_> {
    fn above_lower(&self, key: &[u8]) -> bool {
        self.lower
            .is_none_or(|b| key > b || (self.lower_inclusive && key == b))
    }

    fn below_upper(&self, key: &[u8]) -> bool {
        self.upper
            .is_none_or(|b| key < b || (self.upper_inclusive && key == b))
    }
}

#[cfg(test)]
mod long_key_tests;

#[cfg(test)]
mod scan_ordered_tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::storage::pager::{MemPageStore, Pager};

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    fn key_of(n: u64) -> Vec<u8> {
        // Keys of different lengths, so that leaves hold different numbers of cells.
        let mut key = format!("{n:08}").into_bytes();
        key.resize(8 + (n % 7) as usize * 23, b'k');
        key
    }

    fn value_of(n: u64) -> Vec<u8> {
        // Every 31st value spills into overflow pages.
        let len = if n.is_multiple_of(31) { 9000 } else { 40 };
        vec![(n % 251) as u8; len]
    }

    fn build(pager: &mut Pager, keys: &[u64]) -> (u32, BTreeMap<Vec<u8>, Vec<u8>>) {
        let mut root = BTree::create(pager).unwrap();
        let mut model = BTreeMap::new();
        for &n in keys {
            root = BTree::insert(pager, root, &key_of(n), &value_of(n), false)
                .unwrap()
                .0;
            model.insert(key_of(n), value_of(n));
        }
        (root, model)
    }

    fn check(
        pager: &mut Pager,
        root: u32,
        model: &BTreeMap<Vec<u8>, Vec<u8>>,
        bounds: ScanBounds<'_>,
        reverse: bool,
        skip: u64,
        limit: Option<u64>,
    ) {
        let mut all: Vec<KeyValuePair> = model
            .iter()
            .filter(|(k, _)| bounds.above_lower(k) && bounds.below_upper(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if reverse {
            all.reverse();
        }
        let in_range = all.len() as u64;
        let expected: Vec<KeyValuePair> = all
            .into_iter()
            .skip(skip as usize)
            .take(limit.map_or(usize::MAX, |l| l as usize))
            .collect();
        let mut got = Vec::new();
        let skipped = BTree::scan_ordered(pager, root, bounds, reverse, skip, limit, |k, v| {
            got.push((k.to_vec(), v.to_vec()));
            Ok(ScanStep::Next)
        })
        .unwrap();
        let what = format!("{bounds:?} reverse={reverse} skip={skip} limit={limit:?}");
        assert_eq!(got.len(), expected.len(), "{what}");
        assert!(got == expected, "{what}");
        if limit != Some(0) {
            assert_eq!(skipped, skip.min(in_range), "{what}");
        }
    }

    fn random_checks(pager: &mut Pager, root: u32, model: &BTreeMap<Vec<u8>, Vec<u8>>, seed: u64) {
        let mut rng = Rng(seed);
        let keys: Vec<&Vec<u8>> = model.keys().collect();
        for _ in 0..600 {
            let mut bound = || match rng.below(4) {
                0 => None,
                1 if !keys.is_empty() => Some(keys[rng.below(keys.len() as u64) as usize].clone()),
                // A key that is not in the tree.
                2 => Some(format!("{:08}!", rng.below(4200)).into_bytes()),
                _ => Some(key_of(rng.below(4200))),
            };
            let (lower, upper) = (bound(), bound());
            let bounds = ScanBounds {
                lower: lower.as_deref(),
                lower_inclusive: rng.below(2) == 0,
                upper: upper.as_deref(),
                upper_inclusive: rng.below(2) == 0,
            };
            let skip = match rng.below(4) {
                0 => 0,
                1 => rng.below(10),
                2 => rng.below(3000),
                _ => model.len() as u64 + rng.below(3),
            };
            let limit = match rng.below(4) {
                0 => None,
                1 => Some(rng.below(3)),
                _ => Some(rng.below(200)),
            };
            check(pager, root, model, bounds, rng.below(2) == 0, skip, limit);
        }
    }

    #[test]
    fn both_directions_with_skip_and_limit_match_a_sorted_vec() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 4096).unwrap();
        let mut rng = Rng(7);
        let mut keys: Vec<u64> = (0..4000).collect();
        for i in (1..keys.len()).rev() {
            keys.swap(i, rng.below(i as u64 + 1) as usize);
        }
        let (mut root, mut model) = build(&mut pager, &keys);
        assert!(BTree::stats(&mut pager, root).unwrap().height >= 2);
        random_checks(&mut pager, root, &model, 11);

        // Empty whole leaves in the middle and at both ends.
        for n in (0..300).chain(1000..2600).chain(3800..4000) {
            root = BTree::delete(&mut pager, root, &key_of(n)).unwrap().0;
            model.remove(&key_of(n));
        }
        BTree::verify_integrity(&mut pager, root).unwrap();
        random_checks(&mut pager, root, &model, 13);
    }

    #[test]
    fn keys_compare_as_their_bytes() {
        let mut rng = Rng(23);
        let mut key = |len: u64| -> Vec<u8> {
            let bytes = [0u8, 1, 0x7F, 0x80, 0xFF];
            (0..len).map(|_| bytes[rng.below(5) as usize]).collect()
        };
        for len in 0..14 {
            for other in 0..14 {
                for _ in 0..200 {
                    let a = key(len);
                    let mut b = key(other);
                    assert_eq!(compare_keys(&a, &b), a.cmp(&b), "{a:?} {b:?}");
                    // With the same start.
                    let same = a.len().min(b.len());
                    for equal in [same, same.saturating_sub(1), same / 2] {
                        b[..equal].copy_from_slice(&a[..equal]);
                        assert_eq!(compare_keys(&a, &b), a.cmp(&b), "{a:?} {b:?}");
                    }
                }
            }
        }
    }

    /// Scans with a jump after some of the entries, near and far, and compares every key visited.
    fn random_jumps(pager: &mut Pager, root: u32, keys: &BTreeSet<Vec<u8>>, seed: u64) {
        let mut rng = Rng(seed);
        let sorted: Vec<&Vec<u8>> = keys.iter().collect();
        if sorted.is_empty() {
            return;
        }
        for round in 0..400 {
            let reverse = round % 2 == 1;
            let mut bound = || {
                (rng.below(3) == 0).then(|| sorted[rng.below(sorted.len() as u64) as usize].clone())
            };
            let (lower, upper) = (bound(), bound());
            let bounds = ScanBounds {
                lower: lower.as_deref(),
                lower_inclusive: rng.below(2) == 0,
                upper: upper.as_deref(),
                upper_inclusive: rng.below(2) == 0,
            };
            let in_bounds = |k: &&&Vec<u8>| bounds.above_lower(k) && bounds.below_upper(k);
            let wanted: Vec<&Vec<u8>> = sorted.iter().filter(in_bounds).copied().collect();
            let farthest = [2, 12, 90, 900][rng.below(4) as usize];
            // Where the model stands: the entries of `wanted` that are not passed yet.
            let (mut lo, mut hi) = (0, wanted.len());
            BTree::scan_ordered(pager, root, bounds, reverse, 0, None, |key, _| {
                assert!(lo < hi, "nothing is left, but {key:?} came");
                let at = if reverse { hi - 1 } else { lo };
                assert!(
                    key == wanted[at].as_slice(),
                    "round {round}: got {key:?}, not {:?}",
                    wanted[at]
                );
                (lo, hi) = if reverse { (lo, at) } else { (at + 1, hi) };
                if rng.below(4) == 0 {
                    return Ok(ScanStep::Next);
                }
                // A key that is there, its start, or one behind it.
                let near = sorted.partition_point(|k| k.as_slice() < key);
                let step = rng.below(farthest) as usize;
                let to = if reverse {
                    near.saturating_sub(step)
                } else {
                    (near + 1 + step).min(sorted.len() - 1)
                };
                let mut target = sorted[to].clone();
                match rng.below(3) {
                    0 => target.truncate(1 + rng.below(8) as usize),
                    1 => target.push(0),
                    _ => {}
                }
                if reverse && target.as_slice() <= key {
                    let below = wanted.partition_point(|k| **k < target);
                    hi = hi.min(below.max(lo));
                } else if !reverse && target.as_slice() > key {
                    let below = wanted.partition_point(|k| **k < target);
                    lo = lo.max(below.min(hi));
                } else {
                    return Ok(ScanStep::Next);
                }
                Ok(ScanStep::Seek(target))
            })
            .unwrap();
            assert!(lo == hi, "round {round}: {} entries were left out", hi - lo);
        }
    }

    #[test]
    fn jumps_leave_out_nothing() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 4096).unwrap();
        let mut rng = Rng(29);
        let mut order: Vec<u64> = (0..3000).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i as u64 + 1) as usize);
        }
        // Every 13th key is so long that the end of it is on overflow pages.
        let key = |n: u64| {
            let mut key = key_of(n);
            if n.is_multiple_of(13) {
                key.resize(2500, b'z');
            }
            key
        };
        let mut root = BTree::create(&mut pager).unwrap();
        let mut keys = BTreeSet::new();
        for n in order {
            let (key, value) = (key(n), value_of(n));
            root = BTree::insert(&mut pager, root, &key, &value, false)
                .unwrap()
                .0;
            keys.insert(key);
        }
        random_jumps(&mut pager, root, &keys, 31);
        for n in (0..200)
            .chain(900..1900)
            .chain((1900..2500).filter(|n| n % 9 != 0))
        {
            root = BTree::delete(&mut pager, root, &key(n)).unwrap().0;
            keys.remove(&key(n));
        }
        BTree::verify_integrity(&mut pager, root).unwrap();
        random_jumps(&mut pager, root, &keys, 37);
    }

    #[test]
    fn jumps_between_keys_of_few_bytes() {
        // Keys that are the starts of others, or differ only in zeros at the end.
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 1024).unwrap();
        let mut rng = Rng(41);
        let mut root = BTree::create(&mut pager).unwrap();
        let mut keys = BTreeSet::new();
        while keys.len() < 3000 {
            let len = 1 + rng.below(12);
            let key: Vec<u8> = (0..len)
                .map(|_| [0, 0, 1, 0x7F, 0xFF][rng.below(5) as usize])
                .collect();
            if keys.insert(key.clone()) {
                root = BTree::insert(&mut pager, root, &key, b"v", false)
                    .unwrap()
                    .0;
            }
        }
        random_jumps(&mut pager, root, &keys, 43);
    }

    #[test]
    fn small_trees() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 64).unwrap();
        let (root, model) = build(&mut pager, &[]);
        random_checks(&mut pager, root, &model, 17);
        let (root, model) = build(&mut pager, &[5, 31, 7, 9]);
        assert_eq!(BTree::stats(&mut pager, root).unwrap().height, 0);
        random_checks(&mut pager, root, &model, 19);
    }

    #[test]
    fn seek_skips_from_one_key_prefix_to_the_next() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 1024).unwrap();
        // Groups of very different sizes: some inside one leaf, some over many leaves.
        let mut root = BTree::create(&mut pager).unwrap();
        let mut model = BTreeSet::new();
        for i in 0..5000u32 {
            let group = match i {
                0..3000 => 1,
                3000..3400 => i / 2,
                _ => 9000 + i / 700,
            };
            let mut key = group.to_be_bytes().to_vec();
            key.extend_from_slice(&i.to_be_bytes());
            let value = vec![1u8; if i.is_multiple_of(97) { 9000 } else { 8 }];
            root = BTree::insert(&mut pager, root, &key, &value, false)
                .unwrap()
                .0;
            model.insert(group);
        }
        for reverse in [false, true] {
            let mut groups = Vec::new();
            let mut visits = 0;
            BTree::scan_ordered(
                &mut pager,
                root,
                ScanBounds::default(),
                reverse,
                0,
                None,
                |key, _| {
                    visits += 1;
                    let group = u32::from_be_bytes(key[..4].try_into().unwrap());
                    groups.push(group);
                    let target = if reverse { group } else { group + 1 };
                    Ok(ScanStep::Seek(target.to_be_bytes().to_vec()))
                },
            )
            .unwrap();
            let mut expected: Vec<u32> = model.iter().copied().collect();
            if reverse {
                expected.reverse();
            }
            assert_eq!(groups, expected, "reverse={reverse}");
            assert_eq!(visits, expected.len(), "reverse={reverse}");
        }
    }
}
