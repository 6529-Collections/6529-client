//! CARv1 reader (the trustless gateway's `?format=car` response).
//!
//! Each block is hashed against its CID as soon as its section has been
//! read, before the next section is read and before anything decodes it. A
//! tampered block therefore stops the read with
//! [`ContentError::HashMismatch`]; no part of it reaches the dag-pb decoder.
//! CARv2 (an index wrapper) is refused: gateways serve v1.

use crate::ContentError;
use crate::base::read_varint;
use crate::cid::Cid;
use crate::verify::{BlockGet, VerifiedBlock};
use std::collections::BTreeMap;
use std::io::Read;

/// The largest section accepted: a 2 MiB block (the bitswap limit) plus its
/// CID.
pub const MAX_SECTION: u64 = 2 * 1024 * 1024 + 64;
/// The largest CAR header accepted.
const MAX_HEADER: u64 = 4096;

/// Verified blocks, looked up by content: a CIDv0 and the CIDv1 of the same
/// dag-pb node find the same block.
#[derive(Clone, Debug, Default)]
pub struct BlockSet {
    blocks: BTreeMap<Cid, VerifiedBlock>,
    bytes: u64,
}

impl BlockSet {
    pub fn new() -> BlockSet {
        BlockSet::default()
    }

    pub fn insert(&mut self, block: VerifiedBlock) {
        let key = block.cid().to_v1();
        if !self.blocks.contains_key(&key) {
            self.bytes += block.data().len() as u64;
            self.blocks.insert(key, block);
        }
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Total bytes of the distinct blocks held.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn iter(&self) -> impl Iterator<Item = &VerifiedBlock> {
        self.blocks.values()
    }
}

impl BlockGet for BlockSet {
    fn get_block(&self, cid: &Cid) -> Option<&VerifiedBlock> {
        self.blocks.get(&cid.to_v1())
    }
}

/// A read CAR: its roots and its verified blocks.
#[derive(Clone, Debug)]
pub struct Car {
    pub roots: Vec<Cid>,
    pub blocks: BlockSet,
}

/// Reads one varint from a stream; `Ok(None)` on a clean end of stream.
fn read_varint_from(r: &mut impl Read) -> Result<Option<u64>, ContentError> {
    let mut buf = Vec::with_capacity(9);
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) if buf.is_empty() => return Ok(None),
            Ok(0) => return Err(ContentError::Malformed("CAR: truncated varint")),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ContentError::Io(e.to_string())),
        }
        buf.push(byte[0]);
        if byte[0] & 0x80 == 0 || buf.len() >= 9 {
            break;
        }
    }
    let mut i = 0;
    read_varint(&buf, &mut i)
        .map(Some)
        .ok_or(ContentError::Malformed("CAR: bad varint"))
}

fn read_exact(r: &mut impl Read, len: u64) -> Result<Vec<u8>, ContentError> {
    let mut buf = Vec::new();
    r.take(len)
        .read_to_end(&mut buf)
        .map_err(|e| ContentError::Io(e.to_string()))?;
    if buf.len() as u64 != len {
        return Err(ContentError::Malformed("CAR: truncated section"));
    }
    Ok(buf)
}

/// Reads and verifies a CARv1 stream, holding at most `max_bytes` of
/// blocks. Stops at the first block that does not match its CID.
pub fn read_car(mut r: impl Read, max_bytes: u64) -> Result<Car, ContentError> {
    let hlen = read_varint_from(&mut r)?.ok_or(ContentError::Malformed("CAR: empty"))?;
    if hlen == 0 || hlen > MAX_HEADER {
        return Err(ContentError::Malformed("CAR: header length"));
    }
    let roots = parse_header(&read_exact(&mut r, hlen)?)?;
    let mut blocks = BlockSet::new();
    let mut read = 0u64;
    while let Some(len) = read_varint_from(&mut r)? {
        if len == 0 || len > MAX_SECTION {
            return Err(ContentError::Malformed("CAR: section length"));
        }
        read += len;
        if read > max_bytes.saturating_add(MAX_SECTION) {
            return Err(ContentError::TooLarge(read));
        }
        let mut section = read_exact(&mut r, len)?;
        let (cid, used) = Cid::from_bytes(&section)?;
        let data = section.split_off(used);
        // The hash check, before anything else sees the bytes.
        blocks.insert(VerifiedBlock::check(cid, data)?);
        if blocks.bytes() > max_bytes {
            return Err(ContentError::TooLarge(blocks.bytes()));
        }
    }
    Ok(Car { roots, blocks })
}

/// Writes a CARv1 (`{"roots": [...], "version": 1}`, then each block).
pub fn write_car(roots: &[Cid], blocks: &[(Cid, Vec<u8>)]) -> Vec<u8> {
    use crate::base::put_varint;
    assert!(roots.len() < 24, "a CAR header holds a few roots");
    let mut h = vec![0xa2, 0x65];
    h.extend_from_slice(b"roots");
    h.push(0x80 | roots.len() as u8);
    for r in roots {
        let c = r.to_bytes();
        h.extend_from_slice(&[0xd8, 0x2a, 0x58, (c.len() + 1) as u8, 0x00]);
        h.extend_from_slice(&c);
    }
    h.push(0x67);
    h.extend_from_slice(b"version");
    h.push(0x01);
    let mut out = Vec::new();
    put_varint(&mut out, h.len() as u64);
    out.extend_from_slice(&h);
    for (cid, data) in blocks {
        let c = cid.to_bytes();
        put_varint(&mut out, (c.len() + data.len()) as u64);
        out.extend_from_slice(&c);
        out.extend_from_slice(data);
    }
    out
}

/// The DAG-CBOR header `{"roots": [CID…], "version": 1}`: a fixed shape, so
/// a small reader rather than a CBOR library.
fn parse_header(h: &[u8]) -> Result<Vec<Cid>, ContentError> {
    const BAD: ContentError = ContentError::Malformed("CAR: header");
    let mut i = 0;
    // (major type, argument); no indefinite lengths.
    let item = |i: &mut usize| -> Result<(u8, u64), ContentError> {
        let first = *h.get(*i).ok_or(BAD)?;
        *i += 1;
        let (major, info) = (first >> 5, first & 31);
        let n = match info {
            0..=23 => return Ok((major, u64::from(info))),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return Err(BAD),
        };
        let bytes = h.get(*i..*i + n).ok_or(BAD)?;
        *i += n;
        Ok((
            major,
            bytes.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b)),
        ))
    };
    let (major, entries) = item(&mut i)?;
    if major != 5 || entries > 8 {
        return Err(BAD);
    }
    let (mut roots, mut version) = (None, None);
    for _ in 0..entries {
        let (major, klen) = item(&mut i)?;
        if major != 3 || klen > 16 {
            return Err(BAD);
        }
        let key = h.get(i..i + klen as usize).ok_or(BAD)?;
        i += klen as usize;
        match key {
            b"version" if version.is_none() => {
                let (major, v) = item(&mut i)?;
                if major != 0 {
                    return Err(BAD);
                }
                version = Some(v);
            }
            b"roots" if roots.is_none() => {
                let (major, n) = item(&mut i)?;
                if major != 4 || n > 16 {
                    return Err(BAD);
                }
                let mut list = Vec::new();
                for _ in 0..n {
                    // tag 42, then bytes 0x00 ‖ binary CID.
                    if item(&mut i)? != (6, 42) {
                        return Err(BAD);
                    }
                    let (major, blen) = item(&mut i)?;
                    if major != 2 || !(2..=128).contains(&blen) {
                        return Err(BAD);
                    }
                    let b = h.get(i..i + blen as usize).ok_or(BAD)?;
                    i += blen as usize;
                    if b[0] != 0 {
                        return Err(BAD);
                    }
                    let (cid, used) = Cid::from_bytes(&b[1..])?;
                    if used != b.len() - 1 {
                        return Err(BAD);
                    }
                    list.push(cid);
                }
                roots = Some(list);
            }
            _ => return Err(BAD),
        }
    }
    if i != h.len() {
        return Err(BAD);
    }
    match version {
        Some(1) => roots.ok_or(BAD),
        Some(_) => Err(ContentError::Unsupported("CAR version other than 1")),
        None => Err(BAD),
    }
}
