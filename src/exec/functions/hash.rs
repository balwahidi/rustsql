//! Hashes and random bytes. There is no compression or encryption function: no dependency
//! offers them.

use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

use super::string::{string_value, text_result};
use super::*;

/// Pads `data` as MD5 and SHA-1 do: a one bit, zeros, and the length in bits.
fn pad(data: &[u8], length: fn(u64) -> [u8; 8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.push(0x80);
    while out.len() % 64 != 56 {
        out.push(0);
    }
    out.extend(length((data.len() as u64).wrapping_mul(8)));
    out
}

fn md5(data: &[u8]) -> [u8; 16] {
    const SHIFTS: [[u32; 4]; 4] = [
        [7, 12, 17, 22],
        [5, 9, 14, 20],
        [4, 11, 16, 23],
        [6, 10, 15, 21],
    ];
    // Entry `i` is the integer part of `abs(sin(i + 1)) * 2^32`.
    let table: [u32; 64] =
        std::array::from_fn(|i| (((i + 1) as f64).sin().abs() * 4_294_967_296.0) as u32);
    let mut state: [u32; 4] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];
    for block in pad(data, u64::to_le_bytes).as_chunks::<64>().0 {
        let word = |i: usize| {
            let at = i * 4;
            u32::from_le_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]])
        };
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a
                .wrapping_add(f)
                .wrapping_add(table[i])
                .wrapping_add(word(g));
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(SHIFTS[i / 16][i % 4]));
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0u8; 16];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_le_bytes();
    }
    out
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    for block in pad(data, u64::to_be_bytes).as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i / 20 {
                0 => ((b & c) | (!b & d), 0x5A82_7999),
                1 => (b ^ c ^ d, 0x6ED9_EBA1),
                2 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
            *s = s.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    out
}

/// A digest as MySQL shows it: hexadecimal text.
fn hex(digest: &[u8]) -> EvalValue<'static> {
    let text: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    string_value(false, text.into_bytes())
}

fn sha2(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let s = call.string(0)?;
    let bits = call.int_arg(1)?;
    let (Some(s), Some(bits)) = (s, bits) else {
        return Ok(EvalValue::Null);
    };
    let data = &s.bytes;
    Ok(match bits {
        0 | 256 => hex(&Sha256::digest(data)),
        224 => hex(&Sha224::digest(data)),
        384 => hex(&Sha384::digest(data)),
        512 => hex(&Sha512::digest(data)),
        _ => {
            call.warn(
                1583,
                "Incorrect parameters in the call to native function 'sha2'".to_owned(),
            );
            EvalValue::Null
        }
    })
}

fn random_bytes(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let Some(n) = call.int_arg(0)? else {
        return Ok(EvalValue::Null);
    };
    if !(1..=1024).contains(&n) {
        return Err(SqlError::unsigned_out_of_range(
            "length value is out of range in 'random_bytes'",
            Some(call.span),
        ));
    }
    let mut out = vec![0u8; n as usize];
    getrandom::getrandom(&mut out)
        .map_err(|_| SqlError::unsupported("No random number source", Some(call.span)))?;
    Ok(EvalValue::Bytes(Cow::Owned(out)))
}

fn digest_type(args: &[ArgType<'_, '_>], chars: u64) -> Result<ResultType, SqlError> {
    let not_null = args.iter().all(|a| a.not_null);
    Ok(text_result(false, chars, not_null))
}

const DIGEST: Function = Function {
    min_args: 1,
    max_args: 1,
    collation: CollationRule::Text(|_| false),
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["MD5"],
        result: |args| digest_type(args, 32),
        eval: |call| {
            Ok(match call.string(0)? {
                Some(s) => hex(&md5(&s.bytes)),
                None => EvalValue::Null,
            })
        },
        ..DIGEST
    },
    Function {
        names: &["SHA1", "SHA"],
        result: |args| digest_type(args, 40),
        eval: |call| {
            Ok(match call.string(0)? {
                Some(s) => hex(&sha1(&s.bytes)),
                None => EvalValue::Null,
            })
        },
        ..DIGEST
    },
    Function {
        names: &["SHA2"],
        min_args: 2,
        max_args: 2,
        result: |args| {
            let chars = match args[1].expr.kind {
                ExprKind::IntLit(224) => 56,
                ExprKind::IntLit(384) => 96,
                ExprKind::IntLit(512) => 128,
                _ => 64,
            };
            Ok(text_result(false, chars, false))
        },
        eval: sha2,
        ..DIGEST
    },
    Function {
        names: &["RANDOM_BYTES"],
        min_args: 1,
        max_args: 1,
        volatile: |_| true,
        check_ok: false,
        result: |_| Ok(text_result(true, 1024, false)),
        eval: random_bytes,
        ..DIGEST
    },
];
