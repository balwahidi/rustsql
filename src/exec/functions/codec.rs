//! `AES_ENCRYPT`, `AES_DECRYPT` and `COMPRESS` with its companions. AES is the mode MySQL uses
//! unless `block_encryption_mode` is changed, AES-128-ECB; it is not written to run in constant
//! time. Compressed data is a zlib stream (RFC 1950/1951), also in the compressed protocol.

use std::sync::OnceLock;

use super::string::{string_value, text_result};
use super::*;

type Value_ = Result<EvalValue<'static>, SqlError>;

// ---------------------------------------------------------------------------
// AES-128
// ---------------------------------------------------------------------------

/// Multiplication in the field of AES.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
    }
    p
}

struct Boxes {
    forward: [u8; 256],
    back: [u8; 256],
}

fn boxes() -> &'static Boxes {
    static BOXES: OnceLock<Boxes> = OnceLock::new();
    BOXES.get_or_init(|| {
        let mut forward = [0u8; 256];
        let mut back = [0u8; 256];
        for x in 0..=255u8 {
            let inverse = (1..=255u8).find(|&y| mul(x, y) == 1).unwrap_or(0);
            let s = (0..5).fold(0x63, |s, i| s ^ inverse.rotate_left(i));
            forward[usize::from(x)] = s;
            back[usize::from(s)] = x;
        }
        Boxes { forward, back }
    })
}

type Block = [u8; 16];

/// The eleven round keys. A key of any length is folded into 16 bytes, as MySQL does.
fn expand(key: &[u8]) -> [Block; 11] {
    let mut folded = [0u8; 16];
    for (i, &b) in key.iter().enumerate() {
        folded[i % 16] ^= b;
    }
    let s = &boxes().forward;
    let mut keys = [folded; 11];
    let mut rcon = 1u8;
    for round in 1..11 {
        let prev = keys[round - 1];
        let mut next = prev;
        let mut word = [
            s[usize::from(prev[13])] ^ rcon,
            s[usize::from(prev[14])],
            s[usize::from(prev[15])],
            s[usize::from(prev[12])],
        ];
        for column in next.as_chunks_mut::<4>().0 {
            for (b, w) in column.iter_mut().zip(&mut word) {
                *b ^= *w;
                *w = *b;
            }
        }
        keys[round] = next;
        rcon = mul(rcon, 2);
    }
    keys
}

fn add_key(block: &mut Block, key: &Block) {
    for (b, k) in block.iter_mut().zip(key) {
        *b ^= k;
    }
}

fn substitute(block: &mut Block, table: &[u8; 256]) {
    for b in block {
        *b = table[usize::from(*b)];
    }
}

/// Rotates row `r` of the column-major state by `r` places, to the left for encryption.
fn shift_rows(block: &mut Block, back: bool) {
    let old = *block;
    for (i, b) in block.iter_mut().enumerate() {
        let row = i % 4;
        let turn = if back { 4 - row } else { row };
        *b = old[(i + 4 * turn) % 16];
    }
}

fn mix_columns(block: &mut Block, factors: [u8; 4]) {
    for column in block.as_chunks_mut::<4>().0 {
        let old = [column[0], column[1], column[2], column[3]];
        for (r, b) in column.iter_mut().enumerate() {
            *b = (0..4).fold(0, |acc, c| acc ^ mul(old[c], factors[(c + 4 - r) % 4]));
        }
    }
}

fn encrypt_block(block: &mut Block, keys: &[Block; 11]) {
    add_key(block, &keys[0]);
    for (round, key) in keys.iter().enumerate().skip(1) {
        substitute(block, &boxes().forward);
        shift_rows(block, false);
        if round < 10 {
            mix_columns(block, [2, 3, 1, 1]);
        }
        add_key(block, key);
    }
}

fn decrypt_block(block: &mut Block, keys: &[Block; 11]) {
    add_key(block, &keys[10]);
    for round in (0..10).rev() {
        shift_rows(block, true);
        substitute(block, &boxes().back);
        add_key(block, &keys[round]);
        if round > 0 {
            mix_columns(block, [14, 11, 13, 9]);
        }
    }
}

/// ECB with PKCS #7 padding.
fn encrypt(data: &[u8], key: &[u8]) -> Vec<u8> {
    let keys = expand(key);
    let pad = 16 - data.len() % 16;
    let mut out = data.to_vec();
    out.extend(std::iter::repeat_n(pad as u8, pad));
    for block in out.as_chunks_mut::<16>().0 {
        encrypt_block(block, &keys);
    }
    out
}

fn decrypt(data: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }
    let keys = expand(key);
    let mut out = data.to_vec();
    for block in out.as_chunks_mut::<16>().0 {
        decrypt_block(block, &keys);
    }
    let pad = usize::from(*out.last()?);
    let body = out.len().checked_sub(pad)?;
    if pad == 0 || pad > 16 || out[body..].iter().any(|&b| usize::from(b) != pad) {
        return None;
    }
    out.truncate(body);
    Some(out)
}

fn aes(call: &mut Call<'_, '_, '_, '_, '_>) -> Value_ {
    let Some(data) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    let Some(key) = call.string(1)? else {
        return Ok(EvalValue::Null);
    };
    if call.args.len() > 2 {
        call.value(2)?;
        call.warn(1618, "<IV> option ignored".into());
    }
    if key.bytes.len() != 16 {
        call.warn(
            3237,
            "AES key size should be 16 bytes length or secure KDF methods hkdf or pbkdf2_hmac \
             should be used, please provide exact AES key size or use KDF methods for better \
             security."
                .into(),
        );
    }
    if call.name.eq_ignore_ascii_case("AES_ENCRYPT") {
        if call.too_large(data.bytes.len() as u128 + 16) {
            return Ok(EvalValue::Null);
        }
        return Ok(string_value(true, encrypt(&data.bytes, &key.bytes)));
    }
    Ok(decrypt(&data.bytes, &key.bytes).map_or(EvalValue::Null, |out| string_value(true, out)))
}

// ---------------------------------------------------------------------------
// DEFLATE
// ---------------------------------------------------------------------------

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    // The sums do not overflow over this many bytes.
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    b << 16 | a
}

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    pending: u32,
    count: u8,
}

impl BitWriter {
    /// Writes `n` bits, the lowest first.
    fn bits(&mut self, value: u32, n: u8) {
        self.pending |= value << self.count;
        self.count += n;
        while self.count >= 8 {
            self.out.push(self.pending as u8);
            self.pending >>= 8;
            self.count -= 8;
        }
    }

    /// Writes a Huffman code, which goes in from its highest bit.
    fn code(&mut self, code: u32, n: u8) {
        self.bits(code.reverse_bits() >> (32 - u32::from(n)), n);
    }

    /// A literal or length symbol in the fixed code.
    fn symbol(&mut self, s: u32) {
        match s {
            0..=143 => self.code(0x30 + s, 8),
            144..=255 => self.code(0x190 + s - 144, 9),
            256..=279 => self.code(s - 256, 7),
            _ => self.code(0xc0 + s - 280, 8),
        }
    }
}

/// The positions of each hash of three bytes, the newest first.
struct Matches<'d> {
    data: &'d [u8],
    head: Vec<usize>,
    prev: Vec<usize>,
}

const WINDOW: usize = 32_768;

impl Matches<'_> {
    /// Records position `i`. Returns the newest one with the same hash.
    fn record(&mut self, i: usize) -> usize {
        let Some(&[a, b, c]) = self.data.get(i..).and_then(|rest| rest.first_chunk()) else {
            return usize::MAX;
        };
        let h =
            (usize::from(a) << 10 ^ usize::from(b) << 5 ^ usize::from(c)) & (self.head.len() - 1);
        let newest = std::mem::replace(&mut self.head[h], i);
        self.prev[i % WINDOW] = newest;
        newest
    }

    /// The length and distance of the longest earlier match at `i`, which is then recorded.
    /// As in zlib, a match never starts at the first byte.
    fn at(&mut self, i: usize) -> (usize, usize) {
        let mut at = self.record(i);
        let (mut best, mut distance) = (0, 0);
        let here = &self.data[i..];
        let here = &here[..here.len().min(258)];
        for _ in 0..128 {
            if at == 0 || at == usize::MAX || i - at > WINDOW - 262 {
                break;
            }
            let there = &self.data[at..];
            // Another one has to be longer than the best.
            if there[best] == here[best] {
                let n = here.iter().zip(there).take_while(|(a, b)| a == b).count();
                if n > best {
                    (best, distance) = (n, i - at);
                    if n == here.len() {
                        break;
                    }
                }
            }
            let next = self.prev[at % WINDOW];
            if next >= at {
                break;
            }
            at = next;
        }
        // A short match far back costs more than its bytes.
        if best < 3 || (best == 3 && distance > 4096) {
            return (0, 0);
        }
        (best, distance)
    }
}

/// One block in the fixed Huffman code. A match gives way to a longer one at the next byte, as
/// in zlib, so that short strings compress to the bytes MySQL gives.
fn deflate(data: &[u8], out: Vec<u8>) -> Vec<u8> {
    let mut w = BitWriter {
        out,
        ..BitWriter::default()
    };
    w.bits(0b011, 3);
    let mut matches = Matches {
        data,
        // No larger than short data needs: most values are short.
        head: vec![usize::MAX; data.len().next_power_of_two().clamp(256, 1 << 15)],
        prev: vec![usize::MAX; data.len().min(WINDOW)],
    };
    let mut i = 0;
    let mut here = if data.is_empty() {
        (0, 0)
    } else {
        matches.at(0)
    };
    while i < data.len() {
        let (length, distance) = here;
        let next = if i + 1 < data.len() {
            matches.at(i + 1)
        } else {
            (0, 0)
        };
        if length == 0 || next.0 > length {
            w.symbol(u32::from(data[i]));
            i += 1;
            here = next;
            continue;
        }
        let code = LENGTH_BASE.partition_point(|&b| usize::from(b) <= length) - 1;
        w.symbol(257 + code as u32);
        w.bits(
            (length - usize::from(LENGTH_BASE[code])) as u32,
            LENGTH_EXTRA[code],
        );
        let code = DISTANCE_BASE.partition_point(|&b| usize::from(b) <= distance) - 1;
        w.code(code as u32, 5);
        w.bits(
            (distance - usize::from(DISTANCE_BASE[code])) as u32,
            DISTANCE_EXTRA[code],
        );
        for k in i + 2..i + length {
            matches.record(k);
        }
        i += length;
        here = if i < data.len() {
            matches.at(i)
        } else {
            (0, 0)
        };
    }
    w.symbol(256);
    w.bits(0, 7);
    w.out
}

struct BitReader<'d> {
    data: &'d [u8],
    at: usize,
}

impl BitReader<'_> {
    fn bit(&mut self) -> Option<u32> {
        let byte = self.data.get(self.at / 8)?;
        let bit = byte >> (self.at % 8) & 1;
        self.at += 1;
        Some(u32::from(bit))
    }

    fn bits(&mut self, n: u8) -> Option<u32> {
        (0..n).try_fold(0, |acc, i| Some(acc | self.bit()? << i))
    }
}

/// A canonical Huffman code: how many codes each length has, and the symbols in code order.
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Self {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[usize::from(l)] += 1;
        }
        counts[0] = 0;
        let mut symbols = Vec::with_capacity(lengths.len());
        for length in 1..16 {
            symbols.extend(
                (0..lengths.len())
                    .filter(|&s| lengths[s] == length)
                    .map(|s| s as u16),
            );
        }
        Self { counts, symbols }
    }

    fn read(&self, r: &mut BitReader<'_>) -> Option<u16> {
        let (mut code, mut first, mut index) = (0u32, 0u32, 0u32);
        for length in 1..16 {
            code |= r.bit()?;
            let count = u32::from(self.counts[length]);
            if code < first + count {
                return self.symbols.get((index + code - first) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

fn dynamic_codes(r: &mut BitReader<'_>) -> Option<(Huffman, Huffman)> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let literals = r.bits(5)? as usize + 257;
    let distances = r.bits(5)? as usize + 1;
    let meta = r.bits(4)? as usize + 4;
    let mut lengths = [0u8; 19];
    for &i in &ORDER[..meta] {
        lengths[i] = r.bits(3)? as u8;
    }
    let meta = Huffman::new(&lengths);
    let mut all = Vec::with_capacity(literals + distances);
    while all.len() < literals + distances {
        let (value, times) = match meta.read(r)? {
            s @ 0..=15 => (s as u8, 1),
            16 => (*all.last()?, 3 + r.bits(2)?),
            17 => (0, 3 + r.bits(3)?),
            _ => (0, 11 + r.bits(7)?),
        };
        all.extend(std::iter::repeat_n(value, times as usize));
    }
    (all.len() == literals + distances).then(|| {
        (
            Huffman::new(&all[..literals]),
            Huffman::new(&all[literals..]),
        )
    })
}

/// The data of a DEFLATE stream and the bytes the stream takes, `None` if it is broken or gives
/// more than `limit` bytes.
fn inflate(data: &[u8], limit: usize) -> Option<(Vec<u8>, usize)> {
    let mut r = BitReader { data, at: 0 };
    let mut out = Vec::new();
    loop {
        let last = r.bit()? == 1;
        match r.bits(2)? {
            0 => {
                let at = r.at.div_ceil(8);
                let header = data.get(at..at + 4)?;
                let n = usize::from(u16::from_le_bytes([header[0], header[1]]));
                if u16::from_le_bytes([header[2], header[3]]) != !(n as u16) {
                    return None;
                }
                out.extend_from_slice(data.get(at + 4..at + 4 + n)?);
                r.at = (at + 4 + n) * 8;
            }
            kind @ (1 | 2) => {
                let (literals, distances) = if kind == 1 {
                    let mut lengths = [8u8; 288];
                    lengths[144..256].fill(9);
                    lengths[256..280].fill(7);
                    (Huffman::new(&lengths), Huffman::new(&[5; 30]))
                } else {
                    dynamic_codes(&mut r)?
                };
                loop {
                    match usize::from(literals.read(&mut r)?) {
                        s @ 0..=255 => out.push(s as u8),
                        256 => break,
                        s => {
                            let code = s - 257;
                            let length = usize::from(*LENGTH_BASE.get(code)?)
                                + r.bits(LENGTH_EXTRA[code])? as usize;
                            let code = usize::from(distances.read(&mut r)?);
                            let distance = usize::from(*DISTANCE_BASE.get(code)?)
                                + r.bits(DISTANCE_EXTRA[code])? as usize;
                            let from = out.len().checked_sub(distance)?;
                            for i in 0..length {
                                out.push(out[from + i]);
                            }
                        }
                    }
                    if out.len() > limit {
                        return None;
                    }
                }
            }
            _ => return None,
        }
        if out.len() > limit {
            return None;
        }
        if last {
            return Some((out, r.at.div_ceil(8)));
        }
    }
}

/// Appends `data` to `out` as a zlib stream.
pub(crate) fn zlib_pack(data: &[u8], mut out: Vec<u8>) -> Vec<u8> {
    out.extend([0x78, 0x9c]);
    let mut out = deflate(data, out);
    out.extend(adler32(data).to_be_bytes());
    out
}

/// The data of a zlib stream, `None` if it is broken or gives more than `limit` bytes.
pub(crate) fn zlib_unpack(stream: &[u8], limit: usize) -> Option<Vec<u8>> {
    let header = stream.first_chunk::<2>()?;
    if header[0] & 0x0f != 8 || u16::from_be_bytes(*header) % 31 != 0 || header[1] & 0x20 != 0 {
        return None;
    }
    let (out, used) = inflate(&stream[2..], limit)?;
    let sum = stream[2 + used..].first_chunk::<4>()?;
    (*sum == adler32(&out).to_be_bytes()).then_some(out)
}

/// What `COMPRESS` gives: the length in four bytes, a zlib stream, and `.` after a final space
/// (which a `CHAR` column would strip).
fn compress(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut out = zlib_pack(data, (data.len() as u32).to_le_bytes().to_vec());
    if out.last() == Some(&b' ') {
        out.push(b'.');
    }
    out
}

fn compress_call(call: &mut Call<'_, '_, '_, '_, '_>) -> Value_ {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    if call.too_large(s.bytes.len() as u128) {
        return Ok(EvalValue::Null);
    }
    Ok(string_value(true, compress(&s.bytes)))
}

/// The declared length of compressed data, `None` with a warning if it is too short to have one.
fn declared(call: &mut Call<'_, '_, '_, '_, '_>, data: &[u8]) -> Option<u32> {
    let header = data.first_chunk::<4>().filter(|_| data.len() > 4);
    let Some(header) = header else {
        call.warn(1259, "ZLIB: Input data corrupted".into());
        return None;
    };
    // The two highest bits are not part of the length.
    Some(u32::from_le_bytes(*header) & 0x3fff_ffff)
}

fn uncompressed_length(call: &mut Call<'_, '_, '_, '_, '_>) -> Value_ {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    if s.bytes.is_empty() {
        return Ok(EvalValue::Int(0));
    }
    Ok(EvalValue::Int(
        declared(call, &s.bytes).map_or(0, i128::from),
    ))
}

fn uncompress(call: &mut Call<'_, '_, '_, '_, '_>) -> Value_ {
    let Some(s) = call.string(0)? else {
        return Ok(EvalValue::Null);
    };
    if s.bytes.is_empty() {
        return Ok(string_value(true, Vec::new()));
    }
    let Some(length) = declared(call, &s.bytes) else {
        return Ok(EvalValue::Null);
    };
    let max = call.ctx.config.max_packet_bytes;
    if u64::from(length) > max as u64 {
        call.warn(
            1256,
            format!(
                "Uncompressed data size too large; the maximum size is {max} (probably, length \
                 of uncompressed data was corrupted)"
            ),
        );
        return Ok(EvalValue::Null);
    }
    let Some(out) = zlib_unpack(&s.bytes[4..], max) else {
        call.warn(1259, "ZLIB: Input data corrupted".into());
        return Ok(EvalValue::Null);
    };
    if out.len() > length as usize {
        call.warn(
            1258,
            "ZLIB: Not enough room in the output buffer (probably, length of uncompressed data \
             was corrupted)"
                .into(),
        );
        return Ok(EvalValue::Null);
    }
    Ok(string_value(true, out))
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

fn long_blob() -> ResultType {
    let mut t = ResultType::new(ColumnType::Blob, false).len(16_777_216);
    t.mysql_type = Some(251);
    t
}

const CODEC: Function = Function {
    min_args: 1,
    max_args: 1,
    collation: CollationRule::Text(|_| false),
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["AES_ENCRYPT", "AES_DECRYPT"],
        min_args: 2,
        max_args: 3,
        result: |args| {
            let n = u64::from(args[0].chars()) * 4;
            Ok(text_result(true, (n / 16 + 1) * 16, false))
        },
        eval: aes,
        ..CODEC
    },
    Function {
        names: &["COMPRESS"],
        result: |args| {
            let n = u64::from(args[0].chars()) * 4;
            Ok(text_result(true, n + n / 8 + 16, false))
        },
        eval: compress_call,
        ..CODEC
    },
    Function {
        names: &["UNCOMPRESS"],
        result: |_| Ok(long_blob()),
        eval: uncompress,
        ..CODEC
    },
    Function {
        names: &["UNCOMPRESSED_LENGTH"],
        collation: CollationRule::Numeric,
        result: |_| Ok(ResultType::int(10, false)),
        eval: uncompressed_length,
        ..CODEC
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_matches_fips_197() {
        let key: Vec<u8> = (0..16).collect();
        let mut block: Block = std::array::from_fn(|i| (i * 0x11) as u8);
        let plain = block;
        encrypt_block(&mut block, &expand(&key));
        let expected = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        assert_eq!(block, expected);
        decrypt_block(&mut block, &expand(&key));
        assert_eq!(block, plain);
    }

    #[test]
    fn deflate_round_trips() {
        let mut seed = 1u32;
        for n in [1usize, 2, 3, 100, 5000, 100_000] {
            for alphabet in [1u32, 4, 256] {
                let data: Vec<u8> = (0..n)
                    .map(|_| {
                        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                        ((seed >> 16) % alphabet) as u8
                    })
                    .collect();
                let packed = deflate(&data, Vec::new());
                let (out, used) = inflate(&packed, n).expect("a valid stream");
                assert_eq!((out, used), (data, packed.len()));
            }
        }
    }
}
