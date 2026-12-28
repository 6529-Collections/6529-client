//! Encrypted attachments (contract 6, the web's `lib/e2ee/media.ts`), in
//! the content crate's `6529-e2ee-blob-v1` format and `EncryptedMediaRef`.
//!
//! - **Sending.** The bytes are sealed under a fresh key and base nonce, the
//!   ciphertext goes to the 6529.io blob store in chunks of at most 1 MiB
//!   (`POST e2ee/blobs`, `PUT` each chunk, `complete`), and the message
//!   carries the reference: the web's fields (`blob`, `k`, `n`, `chunks`,
//!   `mime`, `size`, `name`, `w`, `h`) plus R17's `ct` (the ciphertext's
//!   CID and SHA-256) and `pt_sha256`. The web keeps its own fields and
//!   ignores the rest.
//! - **Receiving.** The reference is read by the web's rules
//!   (`EncryptedMediaRef::from_json`); the chunks come from the blob store,
//!   and `EncryptedMediaRef::open` checks the ciphertext against `ct` when
//!   present, the chunk count, every GCM tag, the size and, when present,
//!   `pt_sha256`. Web attachments carry no `ct` or `pt_sha256`; GCM and the
//!   size still bind them.
//! - Decrypted bytes are a `Plaintext` in memory, zeroized on drop, and are
//!   never stored (C48).
//! - **Names.** The sender chooses an attachment's name, and the payload
//!   allows 255 characters of anything. [`safe_attachment_name`] is the
//!   web's `safeAttachmentName`; every name a host shows or saves as goes
//!   through it first.

use crate::api::{BlobChunk, CreateBlobRequest};
use crate::engine::Engine;
use crate::error::{E2eeError, Result};
use crate::payload::PayloadAttachment;
use client_content::blob::{self, CHUNK_BYTES, MAX_BLOB_BYTES, Plaintext};
use client_content::refs::EncryptedMediaRef;
use client_mls::codec::{b64, unb64};
use sha2::{Digest, Sha256};

/// The most chunks an object of at most 25 MiB of ciphertext can have.
const MAX_CHUNKS: u64 = (MAX_BLOB_BYTES / CHUNK_BYTES) as u64;

/// Longest name shown, saved as, or written (the web's `MAX_NAME_CHARS`).
const MAX_NAME_CHARS: usize = 120;
/// Extensions longer than this are not kept when a name is shortened.
const MAX_EXTENSION_CHARS: usize = 16;

/// C0 and C1 controls, bidirectional marks and overrides, and invisible
/// separators, which can disguise a name (`evil<RLO>gnp.exe`).
fn is_unsafe_name_char(c: char) -> bool {
    matches!(
        u32::from(c),
        0..=0x1f
            | 0x7f..=0x9f
            | 0x061c
            | 0x200b
            | 0x200e
            | 0x200f
            | 0x202a..=0x202e
            | 0x2066..=0x2069
            | 0xfeff
    )
}

/// JavaScript's `\s` (WhiteSpace and LineTerminator), not Rust's
/// `is_whitespace`: they differ on U+0085, U+180E and U+FEFF.
fn is_js_space(c: char) -> bool {
    matches!(
        u32::from(c),
        0x09..=0x0d
            | 0x20
            | 0xa0
            | 0x1680
            | 0x2000..=0x200a
            | 0x2028
            | 0x2029
            | 0x202f
            | 0x205f
            | 0x3000
            | 0xfeff
    )
}

/// A plain file name (the web's `safeAttachmentName`): NFC; no path
/// separators (they become `_`), controls, bidirectional or invisible
/// characters; any whitespace becomes one space, and runs of `_` or spaces
/// collapse; no leading or trailing dots or spaces; at most 120 characters,
/// keeping an extension of up to 16; `fallback` when nothing is left.
/// Lengths count code points, as the web's `[...name]` does.
pub fn safe_attachment_name(raw: &str, fallback: &str) -> String {
    let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc().normalize(raw);
    // One linear pass: drop unsafe characters and collapse the runs they
    // map to.
    let mut chars: Vec<char> = Vec::new();
    for c in nfc.chars() {
        if is_unsafe_name_char(c) {
            continue;
        }
        let mapped = match c {
            '/' | '\\' => '_',
            c if is_js_space(c) => ' ',
            c => c,
        };
        let run = (mapped == '_' || mapped == ' ') && chars.last() == Some(&mapped);
        if !run {
            chars.push(mapped);
        }
    }
    let edge = |c: &char| *c == '.' || *c == ' ';
    let start = chars.iter().position(|c| !edge(c)).unwrap_or(chars.len());
    let end = chars
        .iter()
        .rposition(|c| !edge(c))
        .map_or(start, |i| i + 1);
    let name = &chars[start..end.max(start)];
    if name.is_empty() {
        return fallback.to_string();
    }
    if name.len() <= MAX_NAME_CHARS {
        return name.iter().collect();
    }
    let extension: &[char] = match name.iter().rposition(|c| *c == '.') {
        Some(dot) if dot > 0 && name.len() - dot <= MAX_EXTENSION_CHARS => &name[dot..],
        _ => &[],
    };
    name[..MAX_NAME_CHARS - extension.len()]
        .iter()
        .chain(extension)
        .collect()
}

/// A file to attach.
#[derive(Clone, PartialEq, Eq)]
pub struct Media {
    pub bytes: Vec<u8>,
    /// Empty for `application/octet-stream`.
    pub mime: String,
    /// Empty for `file`.
    pub name: String,
    pub width: Option<u64>,
    pub height: Option<u64>,
}

impl std::fmt::Debug for Media {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Media")
            .field("bytes", &self.bytes.len())
            .field("mime", &self.mime)
            .finish_non_exhaustive()
    }
}

fn content(e: client_content::ContentError) -> E2eeError {
    match e {
        client_content::ContentError::Blob(code) => E2eeError::code(code),
        _ => E2eeError::code("E2EE_MEDIA_DECRYPT"),
    }
}

impl Engine {
    /// Seals `media` and uploads it to the blob store for group `g`; the
    /// attachment to put in a message.
    pub(crate) fn upload_media(&mut self, g: &str, media: &Media) -> Result<PayloadAttachment> {
        if !self.attachments_enabled {
            return Err(E2eeError::code("E2EE_ATTACHMENTS_DISABLED"));
        }
        let sealed = blob::encrypt(&media.bytes).map_err(|e| E2eeError::code(e.code()))?;
        let own = self.own_key()?;
        let created = self.api.create_blob(&CreateBlobRequest {
            group: g.to_string(),
            uploader_device_key: own,
            size: sealed.chunks.iter().map(|c| c.len() as u64).sum(),
            chunk_count: sealed.chunks.len() as u64,
        })?;
        for (index, chunk) in sealed.chunks.iter().enumerate() {
            self.api.put_blob_chunk(
                &created.blob_id,
                index as u64,
                &BlobChunk { data: b64(chunk) },
            )?;
        }
        self.api.complete_blob(&created.blob_id)?;
        let mime = if media.mime.is_empty() {
            "application/octet-stream"
        } else {
            &media.mime
        };
        let name = if media.name.is_empty() {
            "file"
        } else {
            &media.name
        };
        let mut r = EncryptedMediaRef::for_sealed(
            &sealed,
            &media.bytes,
            &created.blob_id.to_ascii_lowercase(),
            mime,
            name,
        );
        r.w = media.width;
        r.h = media.height;
        serde_json::from_value(r.to_json()).map_err(|_| E2eeError::code("E2EE_INVALID_INPUT"))
    }

    /// Queues a message with attachments and sends it (the web's `send`
    /// with `files`). Every file is uploaded first; nothing is sent if one
    /// fails.
    pub fn send_media(
        &mut self,
        g: &str,
        text: &str,
        mentions: &[String],
        reply: Option<&str>,
        media: &[Media],
    ) -> Result<String> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        self.require_active_group(&g)?;
        let mut att = Vec::with_capacity(media.len());
        for m in media {
            att.push(self.upload_media(&g, m)?);
        }
        self.send_with(&g, text, mentions, reply, att)
    }

    /// Downloads and opens one attachment of message `id` (the web's
    /// `getAttachment`).
    pub fn get_attachment(&mut self, g: &str, id: &str, blob_id: &str) -> Result<Plaintext> {
        self.require_ready()?;
        let g = g.to_ascii_lowercase();
        let message = self.own_message(&g, id)?;
        let attachment = message
            .attachments
            .iter()
            .find(|a| a.blob.eq_ignore_ascii_case(blob_id))
            .ok_or(E2eeError::code("E2EE_NO_ATTACHMENT"))?;
        let value =
            serde_json::to_value(attachment).map_err(|_| E2eeError::code("E2EE_NO_ATTACHMENT"))?;
        let r = EncryptedMediaRef::from_json(&value).map_err(content)?;
        // The sender chose the count: never fetch more than an object can
        // hold.
        if r.chunks > MAX_CHUNKS {
            return Err(E2eeError::code("E2EE_TOO_LARGE"));
        }
        let own = self.own_key()?;
        let mut chunks: Vec<Vec<u8>> = Vec::new();
        let mut total = 0usize;
        for index in 0..r.chunks {
            let chunk = self.api.get_blob_chunk(&r.blob, index, &own)?;
            let bytes =
                unb64(&chunk.data, "chunk").map_err(|_| E2eeError::code("E2EE_MEDIA_DECRYPT"))?;
            total += bytes.len();
            if bytes.len() > CHUNK_BYTES || total > MAX_BLOB_BYTES {
                return Err(E2eeError::code("E2EE_TOO_LARGE"));
            }
            chunks.push(bytes);
        }
        open_attachment(&r, chunks)
    }
}

/// Opens an attachment's stored chunks, in order.
pub(crate) fn open_attachment(r: &EncryptedMediaRef, chunks: Vec<Vec<u8>>) -> Result<Plaintext> {
    if r.ct.is_some() {
        // R17's shape: the ciphertext is checked against its CID and SHA-256
        // before any key is used.
        return r.open(chunks.concat()).map_err(content);
    }
    // The web's shape: each stored chunk opens on its own, so the split size
    // is the uploader's (`media.ts`).
    let pt = blob::decrypt(
        &chunks,
        &r.key().map_err(content)?,
        &r.nonce().map_err(content)?,
    )
    .map_err(|e| E2eeError::code(e.code()))?;
    if pt.len() as u64 != r.size {
        return Err(E2eeError::code("E2EE_MEDIA_SIZE"));
    }
    if let Some(want) = &r.pt_sha256
        && Sha256::digest(pt.as_bytes()).as_slice() != want
    {
        return Err(E2eeError::code("E2EE_MEDIA_HASH"));
    }
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    fn random(n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        getrandom::fill(&mut b).unwrap();
        b
    }

    /// Seals `parts` as the web would with its own split: chunk i under
    /// nonce `base XOR i` and AAD `"6529-e2ee-blob-v1" || i || n`.
    fn web_sealed(parts: &[&[u8]]) -> (EncryptedMediaRef, Vec<Vec<u8>>) {
        let key = random(32);
        let nonce: [u8; 12] = random(12).try_into().unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let n = parts.len() as u32;
        let chunks: Vec<Vec<u8>> = (0..n)
            .zip(parts)
            .map(|(i, p)| {
                cipher
                    .encrypt(
                        &Nonce::from(blob::chunk_nonce(&nonce, i)),
                        Payload {
                            msg: p,
                            aad: &blob::chunk_aad(i, n),
                        },
                    )
                    .unwrap()
            })
            .collect();
        let size: usize = parts.iter().map(|p| p.len()).sum();
        let r = EncryptedMediaRef::from_json(&serde_json::json!({
            "blob": "0x0123456789abcdef0123456789abcdef",
            "k": b64(&key),
            "n": b64(&nonce),
            "chunks": n,
            "mime": "image/png",
            "size": size,
            "name": "web.png",
        }))
        .unwrap();
        (r, chunks)
    }

    #[test]
    fn web_attachments_open_with_the_uploaders_split() {
        let (a, b, c) = (random(1000), random(7), random(4096));
        let (r, chunks) = web_sealed(&[&a, &b, &c]);
        let pt = open_attachment(&r, chunks.clone()).unwrap();
        assert_eq!(pt.as_bytes(), [a, b, c].concat());
        // Reordered, dropped or tampered chunks fail.
        let mut swapped = chunks.clone();
        swapped.swap(0, 1);
        let mut tampered = chunks.clone();
        tampered[2][5] ^= 1;
        for bad in [swapped, chunks[..2].to_vec(), tampered] {
            assert_eq!(
                open_attachment(&r, bad).unwrap_err().message(),
                "E2EE_MEDIA_DECRYPT"
            );
        }
        // The size and, when stated, the plaintext hash bind it too.
        let mut wrong = r.clone();
        wrong.size += 1;
        assert_eq!(
            open_attachment(&wrong, chunks.clone())
                .unwrap_err()
                .message(),
            "E2EE_MEDIA_SIZE"
        );
        let mut hashed = r.clone();
        hashed.pt_sha256 = Some([7u8; 32]);
        assert_eq!(
            open_attachment(&hashed, chunks).unwrap_err().message(),
            "E2EE_MEDIA_HASH"
        );
    }

    /// The web's own `safeAttachmentName` over tricky names
    /// (tests/vectors/attachment-names.json, from attachment-names.mjs).
    #[test]
    fn names_are_cleaned_exactly_as_the_web_cleans_them() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../tests/vectors/attachment-names.json")).unwrap();
        let vectors = v["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 40);
        for t in vectors {
            let (raw, fallback, want) = (
                t["raw"].as_str().unwrap(),
                t["fallback"].as_str().unwrap(),
                t["safe"].as_str().unwrap(),
            );
            assert_eq!(safe_attachment_name(raw, fallback), want, "{raw:?}");
        }
        // The web's test: a 255-character name capped at 120, extension kept.
        let long = safe_attachment_name(&format!("{}.pdf", "a".repeat(251)), "file");
        assert_eq!((long.chars().count(), long.ends_with(".pdf")), (120, true));
    }

    #[test]
    fn native_attachments_check_the_ciphertext_first() {
        let pt = random(blob::PLAINTEXT_CHUNK_BYTES + 10);
        let sealed = blob::encrypt(&pt).unwrap();
        let r = EncryptedMediaRef::for_sealed(
            &sealed,
            &pt,
            "0x0123456789abcdef0123456789abcdef",
            "image/png",
            "native.png",
        );
        assert!(r.ct.is_some() && r.pt_sha256.is_some());
        let opened = open_attachment(&r, sealed.chunks.clone()).unwrap();
        assert_eq!(opened.as_bytes(), &pt[..]);
        // A different object under the same reference is refused.
        let other = blob::encrypt(&pt).unwrap();
        assert!(open_attachment(&r, other.chunks).is_err());
    }
}
