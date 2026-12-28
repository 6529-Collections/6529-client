//! Recovery codes for encrypted history backups (P35 8.3: a 256-bit code
//! shown once), byte for byte the web's `lib/e2ee/backup/recovery-code.ts`:
//! 32 random bytes in Crockford base32 (52 characters) plus a 4-character
//! checksum (20 bits of SHA-256 of the secret), shown as 14 groups of 4. The
//! checksum catches typos before any request; it says nothing about whether
//! the code opens a particular backup.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const SECRET_BYTES: usize = 32;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const DATA_CHARS: usize = 52;
const CHECK_CHARS: usize = 4;
const GROUP: usize = 4;

/// Big-endian bit stream to base32; the final character is zero padded.
fn to_base32(bytes: &[u8], chars: usize) -> String {
    let mut out = String::with_capacity(chars);
    let (mut buffer, mut bits, mut index) = (0u32, 0u32, 0usize);
    while out.len() < chars {
        if bits < 5 {
            buffer = (buffer << 8) | u32::from(bytes.get(index).copied().unwrap_or(0));
            index += 1;
            bits += 8;
        }
        out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
        bits -= 5;
        buffer &= (1 << bits) - 1;
    }
    out
}

/// Inverse of `to_base32`; `None` for an invalid character or set padding.
fn from_base32(text: &str, len: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0u8; len]);
    let (mut buffer, mut bits, mut index) = (0u32, 0u32, 0usize);
    for c in text.bytes() {
        let value = ALPHABET.iter().position(|a| *a == c)? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            let byte = ((buffer >> bits) & 0xff) as u8;
            if index < len {
                out[index] = byte;
            } else if byte != 0 {
                return None;
            }
            index += 1;
            buffer &= (1 << bits) - 1;
        }
    }
    (index >= len && buffer == 0).then_some(out)
}

fn checksum(secret: &[u8]) -> String {
    to_base32(&Sha256::digest(secret), CHECK_CHARS)
}

/// Uppercases, drops spaces and dashes, maps O to 0 and I and L to 1.
pub fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect()
}

/// A new code. The display form is shown once and never stored.
#[derive(Clone)]
pub struct RecoveryCode {
    pub code: Zeroizing<String>,
    pub secret: Zeroizing<[u8; SECRET_BYTES]>,
}

impl std::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

pub fn generate_recovery_code() -> RecoveryCode {
    let mut secret = Zeroizing::new([0u8; SECRET_BYTES]);
    getrandom::fill(secret.as_mut()).expect("OS randomness");
    from_secret(&secret)
}

fn from_secret(secret: &Zeroizing<[u8; SECRET_BYTES]>) -> RecoveryCode {
    let raw = format!(
        "{}{}",
        to_base32(secret.as_ref(), DATA_CHARS),
        checksum(secret.as_ref())
    );
    let groups: Vec<&str> = (0..raw.len())
        .step_by(GROUP)
        .map(|i| &raw[i..(i + GROUP).min(raw.len())])
        .collect();
    RecoveryCode {
        code: Zeroizing::new(groups.join("-")),
        secret: secret.clone(),
    }
}

/// The secret of a typed code, or `None` when it is malformed or mistyped.
pub fn parse_recovery_code(input: &str) -> Option<Zeroizing<[u8; SECRET_BYTES]>> {
    let n = normalize_recovery_code(input);
    if n.len() != DATA_CHARS + CHECK_CHARS || !n.is_ascii() {
        return None;
    }
    let bytes = from_base32(&n[..DATA_CHARS], SECRET_BYTES)?;
    if checksum(&bytes) != n[DATA_CHARS..] {
        return None;
    }
    let mut out = Zeroizing::new([0u8; SECRET_BYTES]);
    out.copy_from_slice(&bytes);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_round_trip_in_14_groups() {
        let c = generate_recovery_code();
        assert_eq!(c.code.len(), 56 + 13);
        assert_eq!(c.code.split('-').count(), 14);
        assert_eq!(*parse_recovery_code(&c.code).unwrap(), *c.secret);
        // Typing variations a person makes.
        let typed = c
            .code
            .to_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        assert_eq!(*parse_recovery_code(&typed).unwrap(), *c.secret);
    }

    #[test]
    fn typos_fail_before_any_request() {
        let c = generate_recovery_code();
        let mut chars: Vec<char> = c.code.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        assert!(parse_recovery_code(&chars.into_iter().collect::<String>()).is_none());
        assert!(parse_recovery_code("ABCD").is_none());
        assert!(parse_recovery_code(&format!("{}U", &c.code[..c.code.len() - 1])).is_none());
    }

    /// The all-zero secret in the web's encoding: 52 zeros and the checksum
    /// of SHA-256(32 zero bytes) = 66687aad...
    #[test]
    fn the_encoding_is_the_webs() {
        let zero = Zeroizing::new([0u8; 32]);
        let c = from_secret(&zero);
        assert!(c.code.starts_with("0000-0000-"));
        // 0x66 0x68 0x7a: 01100 11001 10100 00111 -> 12, 25, 20, 7.
        assert!(c.code.ends_with("CSM7"));
        assert_eq!(*parse_recovery_code(&c.code).unwrap(), [0u8; 32]);
    }
}
