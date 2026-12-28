//! `6529-e2ee-blob-v1`: the web's encrypted media format (frontend
//! `lib/e2ee/media.ts`), byte for byte (R17 §7).
//!
//! - A fresh 256-bit key `K_o` and a 12-byte base nonce per object.
//! - AES-256-GCM per chunk. Chunk `i` of `n` uses nonce `base XOR (0^8 ‖
//!   u32be(i))` and AAD `"6529-e2ee-blob-v1" ‖ u32be(i) ‖ u32be(n)`, so
//!   reordered, dropped or added chunks fail to open.
//! - Plaintext chunks of 1 MiB − 16 bytes, so every ciphertext chunk is at
//!   most 1 MiB, and in the R17 CID shape each one is exactly one raw IPFS
//!   block.
//! - At most 25 MiB of ciphertext.
//!
//! Decrypted media is a [`Plaintext`], never a `VerifiedBytes`: the cache
//! accepts only the latter, so plaintext cannot be stored at rest (C48).
//! Keys and plaintext are zeroized on drop.

use crate::ContentError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

pub const BLOB_FORMAT: &str = "6529-e2ee-blob-v1";
/// Largest ciphertext chunk (the server's chunk limit).
pub const CHUNK_BYTES: usize = 1024 * 1024;
const TAG_BYTES: usize = 16;
pub const PLAINTEXT_CHUNK_BYTES: usize = CHUNK_BYTES - TAG_BYTES;
/// Largest ciphertext of one object.
pub const MAX_BLOB_BYTES: usize = 25 * 1024 * 1024;

/// Errors, with the web's codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobError {
    BadKey,
    BadNonce,
    TooLarge,
    /// A chunk failed to open: wrong key, tampered, reordered or truncated.
    Decrypt,
    /// The plaintext is not the size, or the hash, its reference states.
    Size,
    Hash,
    Random,
}

impl BlobError {
    /// The web's error code.
    pub fn code(self) -> &'static str {
        match self {
            BlobError::BadKey => "E2EE_MEDIA_BAD_KEY",
            BlobError::BadNonce => "E2EE_MEDIA_BAD_NONCE",
            BlobError::TooLarge => "E2EE_TOO_LARGE",
            BlobError::Decrypt => "E2EE_MEDIA_DECRYPT",
            BlobError::Size => "E2EE_MEDIA_SIZE",
            BlobError::Hash => "E2EE_MEDIA_HASH",
            BlobError::Random => "E2EE_MEDIA_RANDOM",
        }
    }
}

impl std::fmt::Display for BlobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for BlobError {}

impl From<BlobError> for ContentError {
    fn from(e: BlobError) -> ContentError {
        ContentError::Blob(e.code())
    }
}

/// An object key `K_o`.
#[derive(Clone)]
pub struct BlobKey(Zeroizing<[u8; 32]>);

impl BlobKey {
    pub fn from_bytes(b: &[u8]) -> Result<BlobKey, BlobError> {
        let k: [u8; 32] = b.try_into().map_err(|_| BlobError::BadKey)?;
        Ok(BlobKey(Zeroizing::new(k)))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BlobKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BlobKey(..)")
    }
}

/// Decrypted media: in memory only, zeroized on drop, never cached.
pub struct Plaintext(Zeroizing<Vec<u8>>);

impl Plaintext {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Plaintext({} bytes)", self.0.len())
    }
}

/// An encrypted object: its key, base nonce and ciphertext chunks.
#[derive(Debug)]
pub struct SealedBlob {
    pub key: BlobKey,
    pub nonce: [u8; 12],
    pub chunks: Vec<Vec<u8>>,
}

impl SealedBlob {
    /// The ciphertext as stored: the chunks concatenated.
    pub fn ciphertext(&self) -> Vec<u8> {
        self.chunks.concat()
    }
}

/// Ciphertext bytes for a plaintext of `plaintext_bytes`.
pub fn ciphertext_size(plaintext_bytes: usize) -> usize {
    let chunks = plaintext_bytes.div_ceil(PLAINTEXT_CHUNK_BYTES).max(1);
    plaintext_bytes + chunks * TAG_BYTES
}

/// The nonce of chunk `index`: the base with its last four bytes XORed with
/// `u32be(index)`.
pub fn chunk_nonce(base: &[u8; 12], index: u32) -> [u8; 12] {
    let mut n = *base;
    for (b, c) in n[8..].iter_mut().zip(index.to_be_bytes()) {
        *b ^= c;
    }
    n
}

/// `"6529-e2ee-blob-v1" ‖ u32be(index) ‖ u32be(count)`.
pub fn chunk_aad(index: u32, count: u32) -> Vec<u8> {
    let mut aad = BLOB_FORMAT.as_bytes().to_vec();
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&count.to_be_bytes());
    aad
}

/// Encrypts with a fresh random key and nonce.
pub fn encrypt(plaintext: &[u8]) -> Result<SealedBlob, BlobError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    getrandom::fill(key.as_mut()).map_err(|_| BlobError::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| BlobError::Random)?;
    let key = BlobKey(key);
    let chunks = encrypt_with(plaintext, &key, &nonce)?;
    Ok(SealedBlob { key, nonce, chunks })
}

/// Encrypts with a given key and nonce. A key and nonce pair must never be
/// used twice; this exists for vectors and for callers that derive them.
pub fn encrypt_with(
    plaintext: &[u8],
    key: &BlobKey,
    nonce: &[u8; 12],
) -> Result<Vec<Vec<u8>>, BlobError> {
    if ciphertext_size(plaintext.len()) > MAX_BLOB_BYTES {
        return Err(BlobError::TooLarge);
    }
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| BlobError::BadKey)?;
    let count = plaintext.len().div_ceil(PLAINTEXT_CHUNK_BYTES).max(1);
    let count32 = u32::try_from(count).map_err(|_| BlobError::TooLarge)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count32 {
        let start = i as usize * PLAINTEXT_CHUNK_BYTES;
        let part = &plaintext
            [start.min(plaintext.len())..(start + PLAINTEXT_CHUNK_BYTES).min(plaintext.len())];
        let n = chunk_nonce(nonce, i);
        let sealed = cipher
            .encrypt(
                &Nonce::from(n),
                Payload {
                    msg: part,
                    aad: &chunk_aad(i, count32),
                },
            )
            .map_err(|_| BlobError::Decrypt)?;
        out.push(sealed);
    }
    Ok(out)
}

/// Opens every chunk in order. At least one chunk, each at most 1 MiB, and
/// at most 25 MiB in all; any failure fails the whole object.
pub fn decrypt(
    chunks: &[impl AsRef<[u8]>],
    key: &BlobKey,
    nonce: &[u8],
) -> Result<Plaintext, BlobError> {
    let nonce: &[u8; 12] = nonce.try_into().map_err(|_| BlobError::BadNonce)?;
    if chunks.is_empty() {
        return Err(BlobError::Decrypt);
    }
    let total: usize = chunks.iter().map(|c| c.as_ref().len()).sum();
    if total > MAX_BLOB_BYTES {
        return Err(BlobError::TooLarge);
    }
    let count = u32::try_from(chunks.len()).map_err(|_| BlobError::TooLarge)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes()).map_err(|_| BlobError::BadKey)?;
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    for (i, c) in (0..count).zip(chunks) {
        let c = c.as_ref();
        if c.len() > CHUNK_BYTES || c.len() < TAG_BYTES {
            return Err(BlobError::Decrypt);
        }
        let opened = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(chunk_nonce(nonce, i)),
                    Payload {
                        msg: c,
                        aad: &chunk_aad(i, count),
                    },
                )
                .map_err(|_| BlobError::Decrypt)?,
        );
        out.extend_from_slice(&opened);
    }
    Ok(Plaintext(out))
}

/// Splits stored ciphertext back into its chunks (every chunk but the last
/// is exactly 1 MiB).
pub fn split_ciphertext(ciphertext: &[u8]) -> Vec<&[u8]> {
    if ciphertext.is_empty() {
        return Vec::new();
    }
    ciphertext.chunks(CHUNK_BYTES).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonce_and_aad_match_the_web() {
        // __tests__/lib/e2ee/media.test.ts
        let base = [0xff; 12];
        assert_eq!(chunk_nonce(&base, 0), [0xff; 12]);
        let one = chunk_nonce(&base, 0x0102_0304);
        assert_eq!(&one[..8], &[0xff; 8]);
        assert_eq!(&one[8..], &[0xfe, 0xfd, 0xfc, 0xfb]);
        let aad = chunk_aad(2, 5);
        assert_eq!(&aad[..17], b"6529-e2ee-blob-v1");
        assert_eq!(&aad[17..], &[0, 0, 0, 2, 0, 0, 0, 5]);
    }

    #[test]
    fn round_trips_and_detects_tampering() {
        let pt: Vec<u8> = (0..PLAINTEXT_CHUNK_BYTES * 2 + 1234)
            .map(|i| (i % 251) as u8)
            .collect();
        let sealed = encrypt(&pt).unwrap();
        assert_eq!(sealed.chunks.len(), 3);
        assert!(sealed.chunks.iter().all(|c| c.len() <= CHUNK_BYTES));
        assert_eq!(sealed.ciphertext().len(), ciphertext_size(pt.len()));
        let opened = decrypt(&sealed.chunks, &sealed.key, &sealed.nonce).unwrap();
        assert_eq!(opened.as_bytes(), &pt[..]);
        let ct = sealed.ciphertext();
        assert_eq!(
            split_ciphertext(&ct),
            sealed.chunks.iter().map(|c| &c[..]).collect::<Vec<_>>()
        );

        let swapped = [
            sealed.chunks[1].clone(),
            sealed.chunks[0].clone(),
            sealed.chunks[2].clone(),
        ];
        assert_eq!(
            decrypt(&swapped, &sealed.key, &sealed.nonce).unwrap_err(),
            BlobError::Decrypt
        );
        assert_eq!(
            decrypt(&sealed.chunks[..2], &sealed.key, &sealed.nonce).unwrap_err(),
            BlobError::Decrypt,
            "a dropped last chunk changes every AAD"
        );
        let mut bad = sealed.chunks.clone();
        bad[0][5] ^= 1;
        assert_eq!(
            decrypt(&bad, &sealed.key, &sealed.nonce).unwrap_err(),
            BlobError::Decrypt
        );
        // Another object's random key (no fixed key values in tests).
        let other = encrypt(b"other").unwrap().key;
        assert_eq!(
            decrypt(&sealed.chunks, &other, &sealed.nonce).unwrap_err(),
            BlobError::Decrypt
        );
        assert_eq!(
            decrypt(&sealed.chunks, &sealed.key, &sealed.nonce[..11]).unwrap_err(),
            BlobError::BadNonce
        );
        assert_eq!(
            BlobKey::from_bytes(&[0; 31]).unwrap_err(),
            BlobError::BadKey
        );
    }

    #[test]
    fn empty_is_one_chunk_and_size_is_capped() {
        let sealed = encrypt(&[]).unwrap();
        assert_eq!(sealed.chunks.len(), 1);
        assert!(
            decrypt(&sealed.chunks, &sealed.key, &sealed.nonce)
                .unwrap()
                .is_empty()
        );
        let none: [Vec<u8>; 0] = [];
        assert_eq!(
            decrypt(&none, &sealed.key, &sealed.nonce).unwrap_err(),
            BlobError::Decrypt
        );
        assert_eq!(
            encrypt(&vec![0; MAX_BLOB_BYTES]).unwrap_err(),
            BlobError::TooLarge
        );
        assert!(
            format!("{:?}", sealed.key).contains(".."),
            "keys never print"
        );
    }
}
