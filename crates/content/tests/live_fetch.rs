//! Live fetches from public gateways (6529's IPFS CDN and origin, Arweave).
//! Ignored by default: they need the network and read public content only.
//!
//! ```sh
//! cargo test -p client-content --test live_fetch -- --ignored
//! ```

use client_content::fetch::{ContentUri, Fetcher, Source, SourceKind};
use client_content::{ContentId, VerifiedBy};

fn fetcher() -> Fetcher {
    Fetcher::new("6529-client tests (content fetch)")
}

#[test]
#[ignore = "network"]
fn raw_cid_from_the_cdn() {
    let uri =
        ContentUri::parse("ipfs://bafkreifjjcie6lypi6ny7amxnfftagclbuxndqonfipmb64f2km2devei4")
            .unwrap();
    let got = fetcher().fetch(&uri).unwrap();
    assert_eq!(got.bytes.as_bytes(), b"hello world\n");
    assert_eq!(got.bytes.verified_by(), VerifiedBy::RawBlock);
}

#[test]
#[ignore = "network"]
fn unixfs_file_by_car_from_the_origin() {
    let mut f = fetcher();
    f.ipfs = vec![Source {
        kind: SourceKind::Car,
        base: "https://ipfs-origin.6529.io".into(),
    }];
    let uri = ContentUri::parse("ipfs://QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o").unwrap();
    let got = f.fetch(&uri).unwrap();
    assert_eq!(got.bytes.as_bytes(), b"hello world\n");
    assert_eq!(got.bytes.verified_by(), VerifiedBy::DagWalk);
}

#[test]
#[ignore = "network"]
fn a_tdh_csv_from_arweave() {
    let id = "Cy5CIiS9WV-EUczDmY8OeizfAucNyKRfhoi2MW7Eb5A";
    let got = fetcher()
        .fetch(&ContentUri::parse(&format!("ar://{id}")).unwrap())
        .unwrap();
    assert_eq!(got.bytes.len(), 46_475_603);
    assert!(matches!(got.bytes.content_id(), ContentId::Arweave(_)));
    assert!(got.bytes.as_bytes().starts_with(b"wallet,block,date,"));
}
