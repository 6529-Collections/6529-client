//! Publishing (R17 §3, §6, §10): content goes out content-addressed, with
//! its CID computed here first.
//!
//! [`publish_ipfs`] builds the R17 DAG locally (CIDv1, raw leaves, 1 MiB
//! chunks) and its CAR. It then asks each pinner to keep it and accepts a
//! pinner only if the pinner names the same CID. A file of 1 MiB or less is
//! one raw block, so its CID is its sha256. The [`MediaRef`] it returns is
//! what a message carries: CID, sha256 and size.
//!
//! Encrypted media (R17 §7) is sealed first ([`seal`]: `6529-e2ee-blob-v1`,
//! unchanged), and only the ciphertext is published. Each 1 MiB ciphertext
//! chunk is one raw block of the ciphertext's CID. The ciphertext is private:
//! a pinner keeps it only when it is set to (it must never be announced), and
//! Arweave takes it only on the local emulator (R17 §5). [`fetch_and_open`]
//! fetches it back by CID or transaction id through the verified fetch path
//! and opens it with [`EncryptedMediaRef::open`].

use crate::ContentError;
use crate::arweave::ArweaveTxId;
use crate::arweave_publish::{ArweaveGateway, ArweaveSigner, PublishedArweave, publish_arweave};
use crate::blob::{Plaintext, SealedBlob};
use crate::build::{DagParams, build_with_blocks};
use crate::car::write_car;
use crate::fetch::{ContentUri, Fetcher};
use crate::pin::{PinItem, PinReceipt, Pinner};
use crate::refs::{EncryptedMediaRef, MediaRef};
use std::time::Instant;

/// What was published, and who keeps it.
#[derive(Debug)]
pub struct Published {
    pub media: MediaRef,
    /// The CAR that was built (size in bytes) and its block count.
    pub car_bytes: u64,
    pub blocks: usize,
    pub receipts: Vec<PinReceipt>,
    pub build_ms: u64,
    pub pin_ms: u64,
}

/// Builds the DAG and CAR for `bytes` in the R17 shape.
pub fn prepare(bytes: &[u8]) -> (MediaRef, Vec<u8>, usize) {
    let built = build_with_blocks(bytes, DagParams::R17);
    let car = write_car(&[built.root], &built.blocks);
    let media = MediaRef {
        cid: built.root,
        sha256: Some(crate::cid::sha256(bytes)),
        size: bytes.len() as u64,
    };
    (media, car, built.blocks.len())
}

/// Publishes `bytes` to every pinner. Each must answer with the CID computed
/// here; the first that does not fails the publish. With `private`, pinners
/// refuse unless they are set to keep private content (encrypted media
/// must never be announced).
///
/// A failing pinner cleans up after itself (Kubo unpins the CID it made; a
/// pinning service request is deleted). Pinners before it keep their pins:
/// a pin is not owned by one publisher, so unpinning could remove a pin
/// someone else made, and pins are idempotent, so a retry converges.
pub fn publish_ipfs(
    bytes: &[u8],
    pinners: &[&dyn Pinner],
    name: Option<&str>,
    private: bool,
) -> Result<Published, ContentError> {
    if pinners.is_empty() {
        return Err(ContentError::Unsupported(
            "publishing needs at least one pinner",
        ));
    }
    let t = Instant::now();
    let (media, car, blocks) = prepare(bytes);
    let build_ms = t.elapsed().as_millis() as u64;
    let item = PinItem {
        root: media.cid,
        file: bytes,
        car: &car,
        params: DagParams::R17,
        name,
        private,
    };
    let t = Instant::now();
    let mut receipts = Vec::with_capacity(pinners.len());
    for p in pinners {
        receipts.push(p.pin(&item)?);
    }
    Ok(Published {
        media,
        car_bytes: car.len() as u64,
        blocks,
        receipts,
        build_ms,
        pin_ms: t.elapsed().as_millis() as u64,
    })
}

/// Encrypted media ready to publish: the sealed object, the ciphertext's
/// reference and the plaintext's sha256.
#[derive(Debug)]
pub struct SealedMedia {
    pub sealed: SealedBlob,
    /// The ciphertext as stored: the chunks concatenated.
    pub ciphertext: Vec<u8>,
    /// CID (R17 shape), sha256 and size of the ciphertext.
    pub ct: MediaRef,
    pub pt_sha256: [u8; 32],
    pub size: u64,
}

/// Encrypts `plaintext` (`6529-e2ee-blob-v1`, fresh key and nonce) and
/// computes the ciphertext's reference.
pub fn seal(plaintext: &[u8]) -> Result<SealedMedia, ContentError> {
    let sealed = crate::blob::encrypt(plaintext)?;
    let ciphertext = sealed.ciphertext();
    Ok(SealedMedia {
        ct: MediaRef::of(&ciphertext),
        ciphertext,
        sealed,
        pt_sha256: crate::cid::sha256(plaintext),
        size: plaintext.len() as u64,
    })
}

impl SealedMedia {
    /// The attachment reference. `blob` is the 6529 blob-store id the
    /// ciphertext is also uploaded under (the web needs it until R17 C6); `ct`
    /// and `pt_sha256` are set. It carries the object key: it travels only
    /// inside an MLS message and is never printed or stored in plaintext.
    pub fn attachment(
        &self,
        plaintext: &[u8],
        blob: &str,
        mime: &str,
        name: &str,
    ) -> EncryptedMediaRef {
        EncryptedMediaRef::for_sealed(&self.sealed, plaintext, blob, mime, name)
    }
}

/// Publishes the ciphertext to IPFS pinners as private content: each must be
/// set to keep private content, and each must name the ciphertext's CID.
pub fn publish_ciphertext(
    sealed: &SealedMedia,
    pinners: &[&dyn Pinner],
) -> Result<Published, ContentError> {
    let p = publish_ipfs(&sealed.ciphertext, pinners, None, true)?;
    if p.media.cid != sealed.ct.cid {
        return Err(ContentError::HashMismatch {
            expected: sealed.ct.cid.to_string(),
            got: p.media.cid.to_string(),
        });
    }
    Ok(p)
}

/// Publishes the ciphertext to Arweave: refused on every network but the
/// local emulator (private content is never permanent and public).
pub fn publish_ciphertext_arweave(
    sealed: &SealedMedia,
    network: &str,
    signer: &dyn ArweaveSigner,
    gateway: &ArweaveGateway,
) -> Result<PublishedArweave, ContentError> {
    publish_arweave(
        &sealed.ciphertext,
        &[("Content-Type", "application/octet-stream")],
        network,
        signer,
        gateway,
        true,
    )
}

/// Where published ciphertext is fetched from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Located {
    /// By the ciphertext's CID (`ct.cid`), from the fetcher's IPFS sources.
    Ipfs,
    /// By an Arweave transaction id, from the fetcher's Arweave gateways.
    Arweave(ArweaveTxId),
}

/// Fetches published ciphertext through the verified fetch path and opens
/// it. The ciphertext is checked twice: by its CID or transaction while it
/// is fetched, then against `ct` before the key is used, then every GCM tag,
/// the size and `pt_sha256` (`EncryptedMediaRef::open`).
pub fn fetch_and_open(
    att: &EncryptedMediaRef,
    fetcher: &Fetcher,
    from: Located,
) -> Result<Plaintext, ContentError> {
    let ct = att.ct.as_ref().ok_or(ContentError::Unsupported(
        "the attachment has no ciphertext CID (ct)",
    ))?;
    let uri = match from {
        Located::Ipfs => ContentUri::Ipfs {
            cid: ct.cid,
            path: String::new(),
        },
        Located::Arweave(id) => ContentUri::Arweave(id),
    };
    let got = fetcher
        .fetch(&uri)
        .map_err(|e| ContentError::Io(e.to_string()))?;
    att.open(got.bytes.into_bytes())
}
