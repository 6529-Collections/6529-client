//! CAR and UnixFS walks over Kubo's own CARs, and the refusals: a tampered
//! block is rejected by its hash before any decoder sees it.

use client_content::cid::{DAG_PB, RAW};
use client_content::dagpb::{encode_node, encode_unixfs_file};
use client_content::{
    BlockSet, Cid, ContentError, DagParams, Limits, VerifiedBlock, VerifiedBy, build_with_blocks,
    read_car, resolve_path, walk_file, write_car,
};
use std::io::Read;

const MAX: u64 = 64 * 1024 * 1024;

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

fn car(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/vectors/kubo/car/{name}.car",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn sha(b: &[u8]) -> [u8; 32] {
    *Cid::raw_of(b).digest()
}

/// (offset of the length prefix, end of the section) for each block section.
fn sections(car: &[u8]) -> Vec<(usize, usize)> {
    fn varint(b: &[u8], i: &mut usize) -> usize {
        let (mut v, mut shift) = (0usize, 0);
        loop {
            let byte = b[*i];
            *i += 1;
            v |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return v;
            }
            shift += 7;
        }
    }
    let mut i = 0;
    let h = varint(car, &mut i);
    i += h;
    let mut out = Vec::new();
    while i < car.len() {
        let prefix = i;
        let len = varint(car, &mut i);
        out.push((prefix, i + len));
        i += len;
    }
    out
}

#[test]
fn walks_kubo_cars() {
    for (name, root, data) in [
        (
            "hello-v0",
            "QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o",
            b"hello world\n".to_vec(),
        ),
        (
            "small3-v1raw-1k",
            "bafybeie473exmbhes6fhwuzmy5ug6pdcvwxgvshwst3vwdpb6glauyrlhq",
            pattern(2500),
        ),
        (
            "deep-v1raw-256",
            "bafybeiaxrcsrfzpanhkamdrv67hsu4pmbrj4svefv2ouaajoafpr4oiraq",
            pattern(51_300),
        ),
        (
            "deep-v0-256",
            "QmSx49zCMc7mv59c2V61JaBVgFXYps6VeDkE1pQz57zcPm",
            pattern(51_300),
        ),
    ] {
        let root = Cid::parse(root).unwrap();
        let c = read_car(&car(name)[..], MAX).unwrap();
        assert_eq!(c.roots, vec![root], "{name}");
        let v = walk_file(&root, &c.blocks, Limits::default()).unwrap();
        assert_eq!(v.as_bytes(), &data[..], "{name}");
        assert_eq!(v.verified_by(), VerifiedBy::DagWalk);
        // The CIDv1 of a v0 root finds the same blocks.
        let v1 = walk_file(&root.to_v1(), &c.blocks, Limits::default()).unwrap();
        assert_eq!(v1.as_bytes(), &data[..]);
    }
}

#[test]
fn resolves_paths_in_a_directory() {
    let root = Cid::parse("bafybeidhbql6bm6igxtq4tk233axpngwgtdjyg2l6yp7g76f2g4nwmlgmy").unwrap();
    let c = read_car(&car("dir-v1raw-1k")[..], MAX).unwrap();
    let a = resolve_path(&root, "a.txt", &c.blocks).unwrap();
    assert_eq!(a, Cid::raw_of(b"hello world\n"));
    let b = resolve_path(&root, "/sub/b.bin", &c.blocks).unwrap();
    let file = walk_file(&b, &c.blocks, Limits::default()).unwrap();
    assert_eq!(file.as_bytes(), &pattern(2500)[..]);
    assert!(matches!(
        resolve_path(&root, "nope", &c.blocks),
        Err(ContentError::MissingBlock(_))
    ));
    // A directory is not a file, and a file is not a directory.
    assert!(walk_file(&root, &c.blocks, Limits::default()).is_err());
    assert!(resolve_path(&root, "sub/b.bin/x", &c.blocks).is_err());
}

/// A reader that records how far it was read.
struct Counting<'a> {
    inner: &'a [u8],
    pos: usize,
}

impl Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (&self.inner[self.pos..]).read(buf)?;
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn a_tampered_block_is_rejected_by_its_hash_before_any_decode() {
    let original = car("deep-v1raw-256");
    let secs = sections(&original);
    assert_eq!(
        secs.len(),
        1 + 2 + 201,
        "root, two internal nodes, 201 leaves"
    );
    for (which, (_, end)) in [("root node", secs[0]), ("leaf", secs[100])] {
        let mut bad = original.clone();
        // Overwrite the block's last bytes: in the root these are protobuf
        // framing, so a decoder would see garbage; the hash check fires first.
        bad[end - 1] ^= 0xff;
        bad[end - 2] = 0xff;
        let mut r = Counting {
            inner: &bad,
            pos: 0,
        };
        let err = read_car(&mut r, MAX).unwrap_err();
        assert!(
            matches!(err, ContentError::HashMismatch { .. }),
            "{which}: {err}"
        );
        // Nothing after the tampered section was even read.
        assert!(r.pos <= end, "{which}: read on to {} past {end}", r.pos);
    }
}

#[test]
fn refuses_missing_blocks_size_lies_and_non_cars() {
    let original = car("small3-v1raw-1k");
    let root = Cid::parse("bafybeie473exmbhes6fhwuzmy5ug6pdcvwxgvshwst3vwdpb6glauyrlhq").unwrap();
    // Drop the last leaf's section.
    let (prefix, end) = *sections(&original).last().unwrap();
    assert_eq!(end, original.len());
    let c = read_car(&original[..prefix], MAX).unwrap();
    assert!(matches!(
        walk_file(&root, &c.blocks, Limits::default()),
        Err(ContentError::MissingBlock(_))
    ));

    // A node whose blocksizes lie about a child.
    let leaf = VerifiedBlock::check(Cid::raw_of(b"abc"), b"abc".to_vec()).unwrap();
    let node = encode_node(&[(*leaf.cid(), 3)], Some(&encode_unixfs_file(&[], 4, &[4])));
    let lie = Cid::v1(DAG_PB, sha(&node));
    let mut set = BlockSet::new();
    set.insert(leaf);
    set.insert(VerifiedBlock::check(lie, node).unwrap());
    assert!(matches!(
        walk_file(&lie, &set, Limits::default()),
        Err(ContentError::SizeMismatch { .. })
    ));

    // What a CDN that ignores `format=car` returns: the file, not a CAR.
    assert!(read_car(&b"hello world\n"[..], MAX).is_err());
    // A CARv2 pragma.
    let v2 = [
        0x0a, 0xa1, 0x67, b'v', b'e', b'r', b's', b'i', b'o', b'n', 0x02,
    ];
    assert!(matches!(
        read_car(&v2[..], MAX),
        Err(ContentError::Unsupported(_))
    ));
}

#[test]
fn bounds_dag_bombs() {
    // One leaf linked 174 times per level, three levels: five million
    // visits from four blocks.
    let leaf = VerifiedBlock::check(Cid::raw_of(b"x"), b"x".to_vec()).unwrap();
    let mut set = BlockSet::new();
    let (mut child, mut size) = (*leaf.cid(), 1u64);
    set.insert(leaf);
    for _ in 0..3 {
        let links = vec![(child, size); 174];
        let node = encode_node(
            &links,
            Some(&encode_unixfs_file(&[], size * 174, &[size; 174])),
        );
        child = Cid::v1(DAG_PB, sha(&node));
        size *= 174;
        set.insert(VerifiedBlock::check(child, node).unwrap());
    }
    let tight = Limits {
        max_bytes: 1 << 20,
        max_visits: 100_000,
        max_depth: 32,
    };
    let err = walk_file(&child, &set, tight).unwrap_err();
    assert!(
        matches!(err, ContentError::Limit(_) | ContentError::TooLarge(_)),
        "{err}"
    );
}

#[test]
fn r17_files_round_trip_through_a_car() {
    let data = pattern(5 * 1024 * 1024);
    let built = build_with_blocks(&data, DagParams::R17);
    assert_eq!(
        built.blocks.len(),
        5 + 1,
        "five 1 MiB raw leaves and a root"
    );
    let bytes = write_car(&[built.root], &built.blocks);
    let c = read_car(&bytes[..], MAX).unwrap();
    let v = walk_file(&built.root, &c.blocks, Limits::default()).unwrap();
    assert_eq!(v.as_bytes(), &data[..]);
    // Each leaf is one raw block whose CID is its sha256.
    let leaves: Vec<_> = c.blocks.iter().filter(|b| b.cid().codec() == RAW).collect();
    assert_eq!(leaves.len(), 5);
    assert!(leaves.iter().all(|b| b.data().len() == 1024 * 1024));
}
