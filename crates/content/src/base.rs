//! Byte encodings used by CIDs: unsigned varints, base32 (RFC 4648,
//! lowercase, unpadded) and base58btc. Decoders are strict: they refuse
//! anything that a canonical encoder would not produce, so one CID has one
//! spelling.

/// The longest unsigned varint multiformats allows (9 bytes, 63 bits).
const MAX_VARINT_BYTES: usize = 9;

/// Reads a multiformats unsigned varint at `*i`, advancing `*i`. Refuses
/// non-minimal encodings and anything longer than nine bytes.
pub(crate) fn read_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for n in 0..MAX_VARINT_BYTES {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= u64::from(byte & 0x7f) << (7 * n);
        if byte & 0x80 == 0 {
            // A final zero byte after the first is a padded (non-minimal) encoding.
            if n > 0 && byte == 0 {
                return None;
            }
            return Some(v);
        }
    }
    None
}

pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub(crate) fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub(crate) fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    for c in s.bytes() {
        let v = match c {
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    // Leftover bits must be fewer than five and zero (canonical padding).
    if bits >= 5 || acc != 0 {
        return None;
    }
    Some(out)
}

const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

pub(crate) fn base58_encode(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    // Little-endian base-58 digits.
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 138 / 100 + 1);
    for &b in &bytes[zeros..] {
        let mut carry = u32::from(b);
        for d in digits.iter_mut() {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(digits.iter().rev().map(|d| BASE58[*d as usize] as char));
    out
}

pub(crate) fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let zeros = s.bytes().take_while(|c| *c == b'1').count();
    // Little-endian base-256 bytes.
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.bytes().skip(zeros) {
        let mut carry = BASE58.iter().position(|a| *a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += u32::from(*b) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_are_minimal() {
        for v in [
            0u64,
            1,
            127,
            128,
            300,
            16_384,
            u64::from(u32::MAX),
            (1 << 63) - 1,
        ] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            let mut i = 0;
            assert_eq!(read_varint(&b, &mut i), Some(v));
            assert_eq!(i, b.len());
        }
        // 0x80 0x00 is a padded zero; ten bytes is too long; truncated input.
        assert_eq!(read_varint(&[0x80, 0x00], &mut 0), None);
        assert_eq!(read_varint(&[0xff; 10], &mut 0), None);
        assert_eq!(read_varint(&[0x80], &mut 0), None);
    }

    #[test]
    fn base32_round_trips_and_is_strict() {
        for len in 0..40 {
            let b: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(base32_decode(&base32_encode(&b)).as_deref(), Some(&b[..]));
        }
        assert_eq!(base32_encode(b"foobar"), "mzxw6ytboi");
        assert_eq!(
            base32_decode("MZXW6"),
            None,
            "uppercase is another spelling"
        );
        assert_eq!(base32_decode("mzxw7"), None, "non-zero trailing bits");
        assert_eq!(base32_decode("m"), None, "a dangling character");
    }

    #[test]
    fn base58_round_trips() {
        for len in 0..40 {
            let mut b: Vec<u8> = (0..len).map(|i| (i * 53 + 3) as u8).collect();
            if len > 2 {
                b[0] = 0;
                b[1] = 0;
            }
            assert_eq!(base58_decode(&base58_encode(&b)).as_deref(), Some(&b[..]));
        }
        assert_eq!(base58_encode(b"hello world"), "StV1DL6CwTryKyV");
        assert_eq!(base58_decode("0OIl"), None);
    }
}
