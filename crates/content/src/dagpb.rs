//! dag-pb nodes and the UnixFS data inside them: a strict decoder for
//! verified blocks and the canonical encoder Kubo uses.
//!
//! The decoder takes only a [`VerifiedBlock`], so no byte reaches it before
//! its hash has matched the CID that names it. It follows the DAG-PB spec's
//! strict rules (links before data, each field at most once, nothing
//! unknown) and bounds every length by the block it came from.

use crate::ContentError;
use crate::base::{put_varint, read_varint};
use crate::cid::Cid;
use crate::verify::VerifiedBlock;

/// A link in a dag-pb node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PbLink {
    pub cid: Cid,
    pub name: Option<String>,
    pub tsize: Option<u64>,
}

/// A decoded dag-pb node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PbNode {
    pub links: Vec<PbLink>,
    pub data: Option<Vec<u8>>,
}

/// UnixFS node types (`unixfs.proto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixFsType {
    Raw,
    Directory,
    File,
    Metadata,
    Symlink,
    HamtShard,
}

/// The UnixFS `Data` message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixFs {
    pub kind: UnixFsType,
    pub data: Option<Vec<u8>>,
    pub filesize: Option<u64>,
    pub blocksizes: Vec<u64>,
}

const MALFORMED: ContentError = ContentError::Malformed("dag-pb");

/// Reads a protobuf key: (field number, wire type).
fn key(b: &[u8], i: &mut usize) -> Result<(u64, u8), ContentError> {
    let k = read_varint(b, i).ok_or(MALFORMED)?;
    Ok((k >> 3, (k & 7) as u8))
}

/// Reads a length-delimited field body, bounded by `b`.
fn bytes<'a>(b: &'a [u8], i: &mut usize) -> Result<&'a [u8], ContentError> {
    let len = read_varint(b, i).ok_or(MALFORMED)?;
    let len = usize::try_from(len).map_err(|_| MALFORMED)?;
    let end = i.checked_add(len).ok_or(MALFORMED)?;
    let out = b.get(*i..end).ok_or(MALFORMED)?;
    *i = end;
    Ok(out)
}

/// Decodes a verified dag-pb block.
pub fn decode_node(block: &VerifiedBlock) -> Result<PbNode, ContentError> {
    if block.cid().codec() != crate::cid::DAG_PB {
        return Err(ContentError::Unsupported("not a dag-pb block"));
    }
    let b = block.data();
    let (mut i, mut links, mut data) = (0, Vec::new(), None);
    while i < b.len() {
        match key(b, &mut i)? {
            // Links come first; a link after Data is out of order.
            (2, 2) if data.is_none() => links.push(decode_link(bytes(b, &mut i)?)?),
            (1, 2) if data.is_none() => data = Some(bytes(b, &mut i)?.to_vec()),
            _ => return Err(MALFORMED),
        }
    }
    Ok(PbNode { links, data })
}

fn decode_link(b: &[u8]) -> Result<PbLink, ContentError> {
    let mut i = 0;
    let mut last = 0;
    let (mut cid, mut name, mut tsize) = (None, None, None);
    while i < b.len() {
        let (field, wire) = key(b, &mut i)?;
        // Fields strictly in order, each at most once.
        if field <= last {
            return Err(MALFORMED);
        }
        last = field;
        match (field, wire) {
            (1, 2) => {
                let raw = bytes(b, &mut i)?;
                let (c, used) = Cid::from_bytes(raw)?;
                if used != raw.len() {
                    return Err(MALFORMED);
                }
                cid = Some(c);
            }
            (2, 2) => {
                let raw = bytes(b, &mut i)?;
                name = Some(String::from_utf8(raw.to_vec()).map_err(|_| MALFORMED)?);
            }
            (3, 0) => tsize = Some(read_varint(b, &mut i).ok_or(MALFORMED)?),
            _ => return Err(MALFORMED),
        }
    }
    Ok(PbLink {
        cid: cid.ok_or(MALFORMED)?,
        name,
        tsize,
    })
}

/// Decodes the UnixFS message in a dag-pb node's `Data`.
pub fn decode_unixfs(b: &[u8]) -> Result<UnixFs, ContentError> {
    const BAD: ContentError = ContentError::Malformed("unixfs");
    let mut i = 0;
    let (mut kind, mut data, mut filesize) = (None, None, None);
    let mut blocksizes = Vec::new();
    let mut seen = [false; 9];
    while i < b.len() {
        let (field, wire) = key(b, &mut i).map_err(|_| BAD)?;
        // Singular fields at most once; `blocksizes` (4) repeats.
        if let Some(s) = usize::try_from(field).ok().and_then(|f| seen.get_mut(f)) {
            if *s && field != 4 {
                return Err(BAD);
            }
            *s = true;
        }
        match (field, wire) {
            (1, 0) => {
                kind = Some(match read_varint(b, &mut i).ok_or(BAD)? {
                    0 => UnixFsType::Raw,
                    1 => UnixFsType::Directory,
                    2 => UnixFsType::File,
                    3 => UnixFsType::Metadata,
                    4 => UnixFsType::Symlink,
                    5 => UnixFsType::HamtShard,
                    _ => return Err(BAD),
                })
            }
            (2, 2) => data = Some(bytes(b, &mut i).map_err(|_| BAD)?.to_vec()),
            (3, 0) => filesize = Some(read_varint(b, &mut i).ok_or(BAD)?),
            (4, 0) => blocksizes.push(read_varint(b, &mut i).ok_or(BAD)?),
            // Packed blocksizes, which some writers use.
            (4, 2) => {
                let packed = bytes(b, &mut i).map_err(|_| BAD)?;
                let mut j = 0;
                while j < packed.len() {
                    blocksizes.push(read_varint(packed, &mut j).ok_or(BAD)?);
                }
            }
            // hashType, fanout, mode: read and ignored (HAMT and permissions).
            (5..=7, 0) => {
                read_varint(b, &mut i).ok_or(BAD)?;
            }
            // mtime: a nested message, ignored.
            (8, 2) => {
                bytes(b, &mut i).map_err(|_| BAD)?;
            }
            _ => return Err(BAD),
        }
    }
    Ok(UnixFs {
        kind: kind.ok_or(BAD)?,
        data,
        filesize,
        blocksizes,
    })
}

/// The canonical dag-pb encoding: links (each with Hash, an empty Name and
/// Tsize, as Kubo writes them), then Data.
pub fn encode_node(links: &[(Cid, u64)], data: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for (cid, tsize) in links {
        let c = cid.to_bytes();
        let mut link = vec![0x0a];
        put_varint(&mut link, c.len() as u64);
        link.extend_from_slice(&c);
        link.extend_from_slice(&[0x12, 0x00]);
        link.push(0x18);
        put_varint(&mut link, *tsize);
        out.push(0x12);
        put_varint(&mut out, link.len() as u64);
        out.extend_from_slice(&link);
    }
    if let Some(d) = data {
        out.push(0x0a);
        put_varint(&mut out, d.len() as u64);
        out.extend_from_slice(d);
    }
    out
}

/// A UnixFS `File` message as Kubo writes it: Type, Data (when there is
/// any), filesize, then each blocksize unpacked.
pub fn encode_unixfs_file(data: &[u8], filesize: u64, blocksizes: &[u64]) -> Vec<u8> {
    let mut out = vec![0x08, 0x02];
    if !data.is_empty() {
        out.push(0x12);
        put_varint(&mut out, data.len() as u64);
        out.extend_from_slice(data);
    }
    out.push(0x18);
    put_varint(&mut out, filesize);
    for bs in blocksizes {
        out.push(0x20);
        put_varint(&mut out, *bs);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cid::{DAG_PB, RAW};

    fn block(data: Vec<u8>) -> VerifiedBlock {
        let cid = Cid::v1(DAG_PB, crate::cid::sha256(&data));
        VerifiedBlock::check(cid, data).unwrap()
    }

    #[test]
    fn round_trips_a_file_node() {
        let leaf = Cid::raw_of(b"x");
        let fs = encode_unixfs_file(&[], 3, &[1, 2]);
        let node = decode_node(&block(encode_node(&[(leaf, 1), (leaf, 2)], Some(&fs)))).unwrap();
        assert_eq!(node.links.len(), 2);
        assert_eq!(node.links[0].cid, leaf);
        assert_eq!(node.links[0].name.as_deref(), Some(""));
        assert_eq!(node.links[1].tsize, Some(2));
        let u = decode_unixfs(node.data.as_deref().unwrap()).unwrap();
        assert_eq!(u.kind, UnixFsType::File);
        assert_eq!((u.filesize, u.blocksizes), (Some(3), vec![1, 2]));
        assert_eq!(u.data, None);
    }

    #[test]
    fn refuses_non_canonical_and_malformed_nodes() {
        let leaf = Cid::raw_of(b"x");
        let fs = encode_unixfs_file(b"ab", 2, &[]);
        let good = encode_node(&[(leaf, 1)], Some(&fs));
        // Data before a link.
        let mut swapped = encode_node(&[], Some(&fs));
        swapped.extend_from_slice(&encode_node(&[(leaf, 1)], None));
        // Truncated, an unknown field, a length past the end, twice Data.
        let mut twice = good.clone();
        twice.extend_from_slice(&encode_node(&[], Some(&fs)));
        for bad in [
            swapped,
            good[..good.len() - 1].to_vec(),
            [good.clone(), vec![0x1a, 0x00]].concat(),
            vec![0x0a, 0x7f, 0x00],
            twice,
        ] {
            assert!(decode_node(&block(bad)).is_err());
        }
        // A link whose fields are out of order (Tsize before Hash).
        let mut link = vec![0x18, 0x01, 0x0a, 0x24];
        link.extend_from_slice(&leaf.to_bytes());
        let mut node = vec![0x12, link.len() as u8];
        node.extend_from_slice(&link);
        assert!(decode_node(&block(node)).is_err());
        // A raw block is not a dag-pb node.
        let raw = VerifiedBlock::check(Cid::raw_of(&good), good.clone()).unwrap();
        assert!(matches!(
            decode_node(&raw),
            Err(ContentError::Unsupported(_))
        ));
        assert_eq!(raw.cid().codec(), RAW);
    }

    #[test]
    fn unixfs_is_strict() {
        assert!(decode_unixfs(&[0x08, 0x09]).is_err(), "unknown type");
        assert!(decode_unixfs(&[0x18, 0x01]).is_err(), "no type");
        assert!(
            decode_unixfs(&[0x08, 0x02, 0x08, 0x02]).is_err(),
            "type twice"
        );
        assert!(
            decode_unixfs(&[0x08, 0x02, 0x48, 0x01]).is_err(),
            "unknown field"
        );
        // Packed blocksizes decode like unpacked ones.
        let u = decode_unixfs(&[0x08, 0x02, 0x18, 0x03, 0x22, 0x02, 0x01, 0x02]).unwrap();
        assert_eq!(u.blocksizes, vec![1, 2]);
    }
}
