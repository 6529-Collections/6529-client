//! The CID builder: chunks a file and lays out a UnixFS DAG exactly as Kubo's
//! `ipfs add` does (fixed-size chunker, balanced layout, 174 links per node),
//! so `c6529 cid` prints the CID Kubo would.
//!
//! R17 §3 makes one shape the standard for new uploads: CIDv1, raw leaves,
//! 1 MiB chunks ([`DagParams::R17`]). A file of 1 MiB or less is then one
//! raw block whose CID is its sha256 (`bafkrei…`). Kubo's own defaults are
//! here too, to rebuild and so verify the CIDs already in use.

use crate::cid::{Cid, DAG_PB, RAW, sha256};
use crate::dagpb::{encode_node, encode_unixfs_file};
use std::io::Read;

/// The parameters that decide a file's CID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DagParams {
    pub cid_version: u8,
    pub raw_leaves: bool,
    pub chunk_size: usize,
    /// Kubo's `DefaultLinksPerBlock`.
    pub max_links: usize,
}

impl DagParams {
    /// R17 §3: `--cid-version=1 --raw-leaves --chunker=size-1048576`.
    pub const R17: DagParams = DagParams {
        cid_version: 1,
        raw_leaves: true,
        chunk_size: 1024 * 1024,
        max_links: 174,
    };
    /// `ipfs add` with no options: CIDv0, dag-pb leaves, 256 KiB chunks.
    pub const KUBO_V0: DagParams = DagParams {
        cid_version: 0,
        raw_leaves: false,
        chunk_size: 256 * 1024,
        max_links: 174,
    };
    /// `ipfs add --cid-version=1`: raw leaves, 256 KiB chunks.
    pub const KUBO_V1: DagParams = DagParams {
        cid_version: 1,
        raw_leaves: true,
        chunk_size: 256 * 1024,
        max_links: 174,
    };

    /// The shapes a fetched file is rebuilt with when only whole bytes are
    /// available (a CDN that serves files, not blocks).
    pub const KNOWN: [DagParams; 3] = [DagParams::R17, DagParams::KUBO_V0, DagParams::KUBO_V1];

    /// The equivalent `ipfs add` flags.
    pub fn kubo_flags(&self) -> String {
        format!(
            "--cid-version={} --raw-leaves={} --chunker=size-{}",
            self.cid_version, self.raw_leaves, self.chunk_size
        )
    }
}

/// A built DAG: the root, the file size and, when asked for, every block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub root: Cid,
    pub size: u64,
    pub blocks: Vec<(Cid, Vec<u8>)>,
}

#[derive(Clone, Copy, Debug)]
struct Node {
    cid: Cid,
    /// Encoded bytes of this node and everything under it (link Tsize).
    tsize: u64,
    /// File bytes under this node (UnixFS blocksize).
    filesize: u64,
}

/// Builds a DAG one chunk at a time, keeping only leaf metadata, so a file
/// of any size can be hashed in bounded memory.
#[derive(Debug)]
pub struct DagBuilder {
    params: DagParams,
    keep_blocks: bool,
    leaves: Vec<Node>,
    blocks: Vec<(Cid, Vec<u8>)>,
    size: u64,
}

impl DagBuilder {
    pub fn new(params: DagParams, keep_blocks: bool) -> DagBuilder {
        assert!(params.chunk_size > 0 && params.max_links > 1);
        DagBuilder {
            params,
            keep_blocks,
            leaves: Vec::new(),
            blocks: Vec::new(),
            size: 0,
        }
    }

    fn cid_of_node(&self, encoded: &[u8]) -> Cid {
        let d = sha256(encoded);
        if self.params.cid_version == 0 {
            Cid::v0(d)
        } else {
            Cid::v1(DAG_PB, d)
        }
    }

    fn keep(&mut self, cid: Cid, bytes: Vec<u8>) {
        if self.keep_blocks {
            self.blocks.push((cid, bytes));
        }
    }

    /// Adds the next chunk: exactly `chunk_size` bytes, except the last.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        let len = chunk.len() as u64;
        self.size += len;
        let meta = if self.params.raw_leaves {
            let cid = Cid::v1(RAW, sha256(chunk));
            self.keep(cid, chunk.to_vec());
            Node {
                cid,
                tsize: len,
                filesize: len,
            }
        } else {
            let node = encode_node(&[], Some(&encode_unixfs_file(chunk, len, &[])));
            let cid = self.cid_of_node(&node);
            let tsize = node.len() as u64;
            self.keep(cid, node);
            Node {
                cid,
                tsize,
                filesize: len,
            }
        };
        self.leaves.push(meta);
    }

    fn internal(&mut self, children: &[Node]) -> Node {
        let blocksizes: Vec<u64> = children.iter().map(|c| c.filesize).collect();
        let filesize = blocksizes.iter().sum();
        let links: Vec<(Cid, u64)> = children.iter().map(|c| (c.cid, c.tsize)).collect();
        let node = encode_node(
            &links,
            Some(&encode_unixfs_file(&[], filesize, &blocksizes)),
        );
        let cid = self.cid_of_node(&node);
        let tsize = node.len() as u64 + children.iter().map(|c| c.tsize).sum::<u64>();
        self.keep(cid, node);
        Node {
            cid,
            tsize,
            filesize,
        }
    }

    /// A subtree of exactly `height` over `leaves`, filled left to right
    /// (Kubo's `fillNodeRec`: a partial last subtree keeps its full height).
    fn subtree(&mut self, leaves: &[Node], height: u32) -> Node {
        if height == 0 {
            return leaves[0];
        }
        let per = self.params.max_links.saturating_pow(height - 1);
        let children: Vec<Node> = leaves
            .chunks(per)
            .map(|c| self.subtree(c, height - 1))
            .collect();
        self.internal(&children)
    }

    pub fn finish(mut self) -> Built {
        if self.leaves.is_empty() {
            // An empty file is one empty leaf.
            self.push_chunk(&[]);
        }
        let leaves = std::mem::take(&mut self.leaves);
        let mut height = 0u32;
        let mut cap = 1usize;
        while cap < leaves.len() {
            height += 1;
            cap = cap.saturating_mul(self.params.max_links);
        }
        let root = self.subtree(&leaves, height);
        Built {
            root: root.cid,
            size: self.size,
            blocks: self.blocks,
        }
    }
}

/// Builds the DAG of in-memory bytes.
pub fn build(bytes: &[u8], params: DagParams) -> Built {
    let mut b = DagBuilder::new(params, false);
    for chunk in bytes.chunks(params.chunk_size) {
        b.push_chunk(chunk);
    }
    b.finish()
}

/// Builds the DAG of in-memory bytes, keeping every block (for tests and
/// for making CARs).
pub fn build_with_blocks(bytes: &[u8], params: DagParams) -> Built {
    let mut b = DagBuilder::new(params, true);
    for chunk in bytes.chunks(params.chunk_size) {
        b.push_chunk(chunk);
    }
    b.finish()
}

/// Builds the DAG of a stream in bounded memory (one chunk at a time).
pub fn build_reader(mut r: impl Read, params: DagParams) -> std::io::Result<Built> {
    let mut b = DagBuilder::new(params, false);
    let mut buf = vec![0u8; params.chunk_size];
    loop {
        let mut filled = 0;
        while filled < buf.len() {
            match r.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if filled > 0 {
            b.push_chunk(&buf[..filled]);
        }
        if filled < buf.len() {
            return Ok(b.finish());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_files_are_one_raw_block() {
        for len in [0usize, 1, 1000, 1024 * 1024] {
            let data = vec![7u8; len];
            assert_eq!(build(&data, DagParams::R17).root, Cid::raw_of(&data));
        }
        let over = vec![7u8; 1024 * 1024 + 1];
        assert_eq!(build(&over, DagParams::R17).root.codec(), DAG_PB);
    }

    #[test]
    fn reader_and_slice_agree() {
        let p = DagParams {
            chunk_size: 100,
            max_links: 3,
            ..DagParams::KUBO_V0
        };
        for len in [0usize, 99, 100, 101, 300, 301, 900, 901, 2700, 2701] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let a = build(&data, p);
            let b = build_reader(&data[..], p).unwrap();
            assert_eq!((a.root, a.size), (b.root, b.size), "{len}");
        }
    }
}
