//! R17 §11 conformance: the CID builder equals Kubo on every vector, and a
//! whole file fetched by path is verified by rebuilding it.

use client_content::{Cid, DagParams, VerifiedBy, build, build_reader, verify_whole};
use serde_json::Value;

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/kubo/cids.json")).unwrap()
}

fn cid(v: &Value) -> Cid {
    Cid::parse(v.as_str().unwrap()).unwrap()
}

#[test]
fn builder_equals_kubo_on_every_vector() {
    let v = vectors();
    let mut checked = 0;
    for case in v["vectors"].as_array().unwrap() {
        let data = pattern(case["size"].as_u64().unwrap() as usize);
        for (col, p) in [
            ("r17", DagParams::R17),
            ("kubo_v0", DagParams::KUBO_V0),
            ("kubo_v1", DagParams::KUBO_V1),
        ] {
            let want = cid(&case[col]);
            assert_eq!(build(&data, p).root, want, "{} bytes, {col}", data.len());
            assert_eq!(
                build(&data, p).root.to_string(),
                case[col].as_str().unwrap()
            );
            assert_eq!(build_reader(&data[..], p).unwrap().root, want);
            checked += 1;
        }
    }
    for case in v["deep"].as_array().unwrap() {
        let data = pattern(case["size"].as_u64().unwrap() as usize);
        let chunk_size = case["chunk_size"].as_u64().unwrap() as usize;
        let v1 = DagParams {
            chunk_size,
            ..DagParams::KUBO_V1
        };
        let v0 = DagParams {
            chunk_size,
            ..DagParams::KUBO_V0
        };
        assert_eq!(build(&data, v1).root, cid(&case["v1_raw"]), "{case}");
        assert_eq!(build(&data, v0).root, cid(&case["v0"]), "{case}");
        checked += 2;
    }
    assert_eq!(checked, 13 * 3 + 6 * 2);
}

#[test]
fn files_up_to_one_mib_are_their_sha256() {
    for case in vectors()["vectors"].as_array().unwrap() {
        let n = case["size"].as_u64().unwrap();
        let r17 = cid(&case["r17"]);
        if n <= 1024 * 1024 {
            assert_eq!(r17, Cid::raw_of(&pattern(n as usize)), "{n}");
        } else {
            assert_eq!(r17.codec(), client_content::cid::DAG_PB, "{n}");
        }
    }
}

#[test]
fn whole_files_verify_by_rebuilding_and_refuse_one_changed_byte() {
    for case in vectors()["vectors"].as_array().unwrap() {
        let data = pattern(case["size"].as_u64().unwrap() as usize);
        for col in ["r17", "kubo_v0", "kubo_v1"] {
            let want = cid(&case[col]);
            let ok = verify_whole(&want, data.clone(), &DagParams::KNOWN).unwrap();
            assert_eq!(ok.as_bytes(), &data[..]);
            if want.codec() == client_content::cid::RAW {
                assert_eq!(ok.verified_by(), VerifiedBy::RawBlock);
            } else {
                assert!(matches!(ok.verified_by(), VerifiedBy::Rebuilt(_)));
            }
            if !data.is_empty() {
                let mut bad = data.clone();
                let mid = bad.len() / 2;
                bad[mid] ^= 1;
                assert!(verify_whole(&want, bad, &DagParams::KNOWN).is_err());
            }
        }
    }
}
