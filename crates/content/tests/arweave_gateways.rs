//! Arweave fetching against local gateways: one that sends damaged data does
//! not hide a good copy elsewhere.

use client_content::arweave::ArweaveTxId;
use client_content::fetch::{ContentUri, Fetcher};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

const SIZE: usize = 70_000;

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) % 251) as u8).collect()
}

fn header() -> Value {
    let v: Value = serde_json::from_str(include_str!("vectors/arweave/arweave-js.json")).unwrap();
    v["transactions"][0]["header"].clone()
}

fn with_inline(data: &[u8]) -> Vec<u8> {
    let mut h = header();
    h["data"] = client_codec::arweave::b64url_encode(data).into();
    h.to_string().into_bytes()
}

/// Serves fixed answers by path; anything else is a 404.
fn gateway(answers: BTreeMap<String, Vec<u8>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() || line.is_empty() {
                continue;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).is_err() || h.trim_end().is_empty() {
                    break;
                }
            }
            let (status, body) = match answers.get(&path) {
                Some(b) => ("200 OK", b.as_slice()),
                None => ("404 Not Found", &b""[..]),
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
    });
    base
}

fn fetcher(gateways: Vec<String>) -> (Fetcher, ContentUri) {
    let mut f = Fetcher::new("6529-client tests (gateways)");
    f.arweave = gateways;
    let id = ArweaveTxId::parse(header()["id"].as_str().unwrap()).unwrap();
    (f, ContentUri::Arweave(id))
}

fn damaged() -> Vec<u8> {
    let mut bad = pattern(SIZE);
    bad[SIZE / 2] ^= 1;
    bad
}

fn id() -> String {
    header()["id"].as_str().unwrap().to_string()
}

#[test]
fn good_inline_data_is_used() {
    let gw = gateway(BTreeMap::from([(
        format!("/tx/{}", id()),
        with_inline(&pattern(SIZE)),
    )]));
    let (f, uri) = fetcher(vec![gw]);
    assert_eq!(f.fetch(&uri).unwrap().bytes.as_bytes(), pattern(SIZE));
}

#[test]
fn damaged_inline_data_falls_back_to_the_same_gateways_raw_copy() {
    let gw = gateway(BTreeMap::from([
        (format!("/tx/{}", id()), with_inline(&damaged())),
        (format!("/raw/{}", id()), pattern(SIZE)),
    ]));
    let (f, uri) = fetcher(vec![gw]);
    assert_eq!(f.fetch(&uri).unwrap().bytes.as_bytes(), pattern(SIZE));
}

#[test]
fn damaged_inline_data_falls_back_to_the_next_gateway() {
    let first = gateway(BTreeMap::from([(
        format!("/tx/{}", id()),
        with_inline(&damaged()),
    )]));
    let second = gateway(BTreeMap::from([(format!("/raw/{}", id()), pattern(SIZE))]));
    let (f, uri) = fetcher(vec![first, second]);
    assert_eq!(f.fetch(&uri).unwrap().bytes.as_bytes(), pattern(SIZE));
}

#[test]
fn damaged_data_everywhere_is_refused_and_each_try_is_named() {
    let gw = gateway(BTreeMap::from([
        (format!("/tx/{}", id()), with_inline(&damaged())),
        (format!("/raw/{}", id()), damaged()),
    ]));
    let (f, uri) = fetcher(vec![gw]);
    let e = f.fetch(&uri).unwrap_err().to_string();
    assert!(e.contains("inline data"), "{e}");
    assert!(e.contains("/raw/"), "{e}");
}
