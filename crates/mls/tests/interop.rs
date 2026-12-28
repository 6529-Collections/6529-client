//! Native MLS against the web's WebAssembly builds, both ways.
//!
//! The web side runs `tools/mls-interop/peer.mjs` (Node) over one of two
//! builds, each byte for byte the frontend's:
//! - `vendor/mls-wasm-web`: the build the web ships today, 0x004F only;
//! - `vendor/mls-wasm-web-next`: the multi-suite build (0x004F and 0x004E),
//!   made from the same source as the native device.
//!
//! The native side is `vendor/mls-wasm` compiled for this machine. Both talk
//! through one in-memory delivery service that applies the server's checks
//! (epoch, entry hash, padding bucket, K_n signature), so every byte one
//! side produces is consumed by the other: Welcomes, commits, application
//! messages, and the exported device state itself. Each flow runs on the
//! shipped build at 0x004F (old web, new native) and on the multi-suite
//! build at 0x004F and at 0x004E (new and new).
//!
//! Needs `node` on PATH. Without it the tests print a notice and pass,
//! unless `MLS_INTEROP_REQUIRED=1` (CI sets it), when they fail.

use client_mls::codec::{self, ENTRY_BUCKETS, MESSAGE_BUCKETS};
use client_mls::{CIPHERSUITE, CIPHERSUITE_AES256, Device, supported_ciphersuite};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

fn parse(s: &str) -> Value {
    serde_json::from_str(s).expect("json")
}

fn b64(bytes: &[u8]) -> String {
    codec::b64(bytes)
}

/// One MLS device, whichever side it runs on.
trait Peer {
    fn device_key(&mut self) -> String;
    fn set_credential(&mut self, identity: &str);
    fn key_package(&mut self, suite: u16) -> String;
    fn create_group(&mut self, g: &str, metadata: &str, suite: u16) -> Value;
    fn create_commit(&mut self, g: &str, ops: &Value) -> Value;
    /// Err with the module's error text.
    fn create_commit_raw(&mut self, g: &str, ops: &Value) -> Result<Value, String>;
    fn process_entry(&mut self, g: &str, item: &Value) -> Value;
    fn accept_staged(&mut self, g: &str);
    fn join_welcome(&mut self, g: &str, welcome_b64: &str) -> Value;
    fn accept_welcome(&mut self, g: &str) -> Value;
    fn encrypt(&mut self, g: &str, body: &[u8]) -> Value;
    /// Err with the module's error text (for example OWN_MESSAGE).
    fn decrypt(&mut self, g: &str, item: &Value) -> Result<Value, String>;
    fn summary(&mut self, g: &str) -> Value;
    fn export_state(&mut self) -> Vec<u8>;
}

struct Native(Device);

impl Peer for Native {
    fn device_key(&mut self) -> String {
        self.0.device_key()
    }
    fn set_credential(&mut self, identity: &str) {
        self.0.set_credential(identity).unwrap();
    }
    fn key_package(&mut self, suite: u16) -> String {
        let suite = supported_ciphersuite(suite).unwrap();
        parse(
            &self
                .0
                .create_key_packages_for(suite, 1, false, 30 * 86_400)
                .unwrap(),
        )[0]["data"]
            .as_str()
            .unwrap()
            .to_string()
    }
    fn create_group(&mut self, g: &str, metadata: &str, suite: u16) -> Value {
        let suite = supported_ciphersuite(suite).unwrap();
        parse(&self.0.create_group_for(suite, g, metadata).unwrap())
    }
    fn create_commit(&mut self, g: &str, ops: &Value) -> Value {
        parse(&self.0.create_commit(g, &ops.to_string()).unwrap())
    }
    fn create_commit_raw(&mut self, g: &str, ops: &Value) -> Result<Value, String> {
        self.0
            .create_commit(g, &ops.to_string())
            .map(|s| parse(&s))
            .map_err(|e| e.to_string())
    }
    fn process_entry(&mut self, g: &str, item: &Value) -> Value {
        parse(&self.0.process_entry(g, &item.to_string()).unwrap())
    }
    fn accept_staged(&mut self, g: &str) {
        self.0.accept_staged(g).unwrap();
    }
    fn join_welcome(&mut self, g: &str, welcome_b64: &str) -> Value {
        let w = codec::unb64(welcome_b64, "welcome").unwrap();
        parse(&self.0.join_welcome(g, &w, None).unwrap())
    }
    fn accept_welcome(&mut self, g: &str) -> Value {
        parse(&self.0.accept_welcome(g).unwrap())
    }
    fn encrypt(&mut self, g: &str, body: &[u8]) -> Value {
        parse(&self.0.encrypt_message(g, body).unwrap())
    }
    fn decrypt(&mut self, g: &str, item: &Value) -> Result<Value, String> {
        self.0
            .decrypt_message(g, &item.to_string())
            .map(|s| parse(&s))
            .map_err(|e| e.to_string())
    }
    fn summary(&mut self, g: &str) -> Value {
        parse(&self.0.group_summary(g).unwrap())
    }
    fn export_state(&mut self) -> Vec<u8> {
        self.0.export_state().unwrap()
    }
}

/// The Node process hosting the web build; devices are indices in it.
struct Node {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
    info: Value,
}

/// The web's shipped build (0x004F only).
const SHIPPED: &str = "vendor/mls-wasm-web";
/// The web's multi-suite build (0x004F and 0x004E).
const NEXT: &str = "vendor/mls-wasm-web-next";

impl Node {
    fn start(build: &str) -> Option<Node> {
        let root = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tools/mls-interop/peer.mjs"
        );
        let mut child = Command::new("node")
            .arg(root)
            .env("MLS_WEB_BUILD", build)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .ok()?;
        let stdin = child.stdin.take()?;
        let mut stdout = BufReader::new(child.stdout.take()?);
        let mut line = String::new();
        stdout.read_line(&mut line).ok()?;
        let ready = parse(&line);
        Some(Node {
            _child: child,
            stdin,
            stdout,
            next: 1,
            info: ready["info"].clone(),
        })
    }

    fn req(&mut self, mut req: Value) -> Result<Value, String> {
        req["id"] = self.next.into();
        self.next += 1;
        writeln!(self.stdin, "{req}").unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let resp = parse(&line);
        if resp["ok"] == true {
            Ok(resp["result"].clone())
        } else {
            Err(resp["error"].as_str().unwrap_or("").into())
        }
    }
}

fn node_or_skip(build: &str) -> Option<Node> {
    match Node::start(build) {
        Some(n) => Some(n),
        None if std::env::var("MLS_INTEROP_REQUIRED").as_deref() == Ok("1") => {
            panic!("node is required for the MLS interop tests")
        }
        None => {
            eprintln!("MLS interop skipped: node is not on PATH");
            None
        }
    }
}

struct Web {
    node: std::rc::Rc<std::cell::RefCell<Node>>,
    d: u64,
}

impl Web {
    fn new(node: &std::rc::Rc<std::cell::RefCell<Node>>) -> Web {
        let d = node
            .borrow_mut()
            .req(json!({"op": "create"}))
            .unwrap()
            .as_u64()
            .unwrap();
        Web {
            node: node.clone(),
            d,
        }
    }

    fn load(node: &std::rc::Rc<std::cell::RefCell<Node>>, state: &[u8]) -> Web {
        let d = node
            .borrow_mut()
            .req(json!({"op": "load", "state": {"$b64": b64(state)}}))
            .unwrap();
        Web {
            node: node.clone(),
            d: d.as_u64().unwrap(),
        }
    }

    fn call(&mut self, method: &str, args: Value) -> Result<Value, String> {
        self.node
            .borrow_mut()
            .req(json!({"op": "call", "d": self.d, "method": method, "args": args}))
    }

    fn call_json(&mut self, method: &str, args: Value) -> Value {
        parse(
            self.call(method, args)
                .unwrap_or_else(|e| panic!("web {method}: {e}"))
                .as_str()
                .unwrap(),
        )
    }
}

impl Peer for Web {
    fn device_key(&mut self) -> String {
        self.call("deviceKey", json!([]))
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    }
    fn set_credential(&mut self, identity: &str) {
        self.call("setCredential", json!([identity])).unwrap();
    }
    // The suite is the optional last argument of the multi-suite build;
    // the shipped build ignores it (and makes 0x004F, all it can).
    fn key_package(&mut self, suite: u16) -> String {
        self.call_json("createKeyPackages", json!([1, false, 30 * 86_400, suite]))[0]["data"]
            .as_str()
            .unwrap()
            .to_string()
    }
    fn create_group(&mut self, g: &str, metadata: &str, suite: u16) -> Value {
        self.call_json("createGroup", json!([g, metadata, suite]))
    }
    fn create_commit(&mut self, g: &str, ops: &Value) -> Value {
        self.call_json("createCommit", json!([g, ops.to_string()]))
    }
    fn create_commit_raw(&mut self, g: &str, ops: &Value) -> Result<Value, String> {
        self.call("createCommit", json!([g, ops.to_string()]))
            .map(|v| parse(v.as_str().unwrap()))
    }
    fn process_entry(&mut self, g: &str, item: &Value) -> Value {
        self.call_json("processEntry", json!([g, item.to_string()]))
    }
    fn accept_staged(&mut self, g: &str) {
        self.call("acceptStaged", json!([g])).unwrap();
    }
    fn join_welcome(&mut self, g: &str, welcome_b64: &str) -> Value {
        self.call_json("joinWelcome", json!([g, {"$b64": welcome_b64}, null]))
    }
    fn accept_welcome(&mut self, g: &str) -> Value {
        self.call_json("acceptWelcome", json!([g]))
    }
    fn encrypt(&mut self, g: &str, body: &[u8]) -> Value {
        self.call_json("encryptMessage", json!([g, {"$b64": b64(body)}]))
    }
    fn decrypt(&mut self, g: &str, item: &Value) -> Result<Value, String> {
        self.call("decryptMessage", json!([g, item.to_string()]))
            .map(|v| parse(v.as_str().unwrap()))
    }
    fn summary(&mut self, g: &str) -> Value {
        self.call_json("groupSummary", json!([g]))
    }
    fn export_state(&mut self) -> Vec<u8> {
        let v = self.call("exportState", json!([])).unwrap();
        codec::unb64(v["$b64"].as_str().unwrap(), "state").unwrap()
    }
}

/// The delivery service: the server checks of contract 3.2 and 7.
#[derive(Default)]
struct Ds {
    groups: HashMap<String, (u64, [u8; 32], Vec<Value>)>,
}

impl Ds {
    fn create(&mut self, g: &str, commit_key: &str) {
        let key = codec::parse_hex_n::<32>(commit_key, "commit key").unwrap();
        self.groups.insert(g.into(), (0, key, Vec::new()));
    }

    fn submit_entry(&mut self, g: &str, entry: &Value) -> u64 {
        let gb = codec::parse_g(g).unwrap();
        let (epoch, key, items) = self.groups.get_mut(g).unwrap();
        assert_eq!(entry["epoch"].as_u64().unwrap(), *epoch, "epoch");
        let data = codec::unb64(entry["data"].as_str().unwrap(), "data").unwrap();
        let hash = codec::parse_hex_n::<32>(entry["entry_hash"].as_str().unwrap(), "h").unwrap();
        assert_eq!(codec::keccak256(&data), hash, "entry hash");
        assert!(ENTRY_BUCKETS.contains(&data.len()), "entry bucket");
        let ec =
            codec::parse_hex_n::<32>(entry["epoch_commitment"].as_str().unwrap(), "ec").unwrap();
        let nk =
            codec::parse_hex_n::<32>(entry["next_commit_key"].as_str().unwrap(), "nk").unwrap();
        let sig = codec::parse_hex_n::<64>(entry["signature"].as_str().unwrap(), "sig").unwrap();
        let kind = entry["kind"].as_str().unwrap();
        let kind_n = if kind == "commit" {
            codec::KIND_COMMIT
        } else {
            codec::KIND_PROPOSAL
        };
        let digest = codec::entry_digest(&gb, *epoch, kind_n, &hash, &ec, &nk, data.len() as u64);
        assert!(codec::verify32(key, &digest, &sig), "K_n signature");
        let seq = items.len() as u64 + 1;
        items.push(json!({
            "seq": seq, "type": "entry", "epoch": *epoch, "kind": kind, "data": entry["data"],
            "entry_hash": entry["entry_hash"], "epoch_commitment": entry["epoch_commitment"],
            "next_commit_key": entry["next_commit_key"], "signature": entry["signature"],
            "roster_add": [], "roster_remove": [], "epoch_fp": null, "created_at": 0
        }));
        if kind == "commit" {
            *epoch += 1;
            *key = nk;
        }
        seq
    }

    fn send(&mut self, g: &str, msg: &Value) {
        let (epoch, _, items) = self.groups.get_mut(g).unwrap();
        assert_eq!(msg["epoch"].as_u64().unwrap(), *epoch, "message epoch");
        let data = codec::unb64(msg["data"].as_str().unwrap(), "data").unwrap();
        assert!(MESSAGE_BUCKETS.contains(&data.len()), "message bucket");
        let seq = items.len() as u64 + 1;
        items.push(json!({
            "seq": seq, "type": "message", "epoch": *epoch, "kind": null, "data": msg["data"],
            "entry_hash": null, "epoch_commitment": null, "next_commit_key": null, "signature": null,
            "roster_add": [], "roster_remove": [], "epoch_fp": msg["epoch_fp"], "created_at": 0
        }));
    }

    fn len(&self, g: &str) -> usize {
        self.groups[g].2.len()
    }
}

/// A participant: a peer and its read cursor per group.
struct Member {
    name: &'static str,
    peer: Box<dyn Peer>,
    cursor: HashMap<String, usize>,
}

impl Member {
    fn new(name: &'static str, mut peer: Box<dyn Peer>) -> Member {
        let wallet = format!(
            "0x{}",
            &client_codec::hex::encode(&codec::keccak256(name.as_bytes()))[..40]
        );
        let grant = codec::hex0x(&codec::keccak256(format!("grant-{name}").as_bytes()));
        peer.set_credential(&format!("6529-e2ee-v1:{wallet}:{grant}"));
        Member {
            name,
            peer,
            cursor: HashMap::new(),
        }
    }

    fn create_group(&mut self, ds: &mut Ds, g: &str, suite: u16) {
        let meta = json!({"v": 1, "g": g, "kind": "group", "name": "interop", "admins": ["p-alice"],
                          "created_by": "p-alice", "history": "from_join"});
        let s = self.peer.create_group(g, &meta.to_string(), suite);
        assert_eq!(s["epoch"], 0);
        // The shipped build's summaries carry no suite: theirs is 0x004F.
        assert_eq!(
            s["ciphersuite"].as_u64().unwrap_or(0x004f),
            u64::from(suite)
        );
        ds.create(g, s["commit_key"].as_str().unwrap());
        self.cursor.insert(g.into(), 0);
    }

    fn commit(&mut self, ds: &mut Ds, g: &str, ops: Value) -> Value {
        self.sync(ds, g);
        let res = self.peer.create_commit(g, &ops);
        ds.submit_entry(g, &res["entry"]);
        let own = self.sync(ds, g);
        assert_eq!(own[0]["kind"], "own", "{} merges its own commit", self.name);
        res
    }

    fn join(&mut self, ds: &Ds, g: &str, welcome_b64: &str) {
        let staged = self.peer.join_welcome(g, welcome_b64);
        let s = self.peer.accept_welcome(g);
        assert_eq!(staged["commit_key"], s["commit_key"]);
        self.cursor.insert(g.into(), ds.len(g));
    }

    fn send(&mut self, ds: &mut Ds, g: &str, text: &str) {
        self.sync(ds, g);
        let body = json!({"v": 1, "t": "msg", "id": "00", "ts": 1, "text": text}).to_string();
        let out = self.peer.encrypt(g, body.as_bytes());
        ds.send(g, &out);
    }

    /// Processes the log; returns commit results and decrypted texts.
    fn sync(&mut self, ds: &Ds, g: &str) -> Vec<Value> {
        let start = *self.cursor.get(g).unwrap_or(&0);
        let items: Vec<Value> = ds.groups[g].2[start..].to_vec();
        let mut out = Vec::new();
        for item in items {
            if item["type"] == "entry" {
                let r = self.peer.process_entry(g, &item);
                if r["kind"] == "commit" {
                    assert!(
                        r["self_removed"] == true || r["declared_ok"] == true,
                        "{} declared values",
                        self.name
                    );
                    self.peer.accept_staged(g);
                }
                out.push(r);
            } else {
                match self.peer.decrypt(g, &item) {
                    Ok(m) => {
                        let body = codec::unb64(m["body"].as_str().unwrap(), "body").unwrap();
                        out.push(
                            json!({"text": parse(std::str::from_utf8(&body).unwrap())["text"]}),
                        );
                    }
                    Err(e) if e.contains("OWN_MESSAGE") => {}
                    Err(e) => panic!("{} decrypt: {e}", self.name),
                }
            }
            self.cursor
                .insert(g.into(), item["seq"].as_u64().unwrap() as usize);
            if self.peer.summary(g)["active"] == false {
                break;
            }
        }
        out
    }

    fn texts(&mut self, ds: &Ds, g: &str) -> Vec<String> {
        self.sync(ds, g)
            .iter()
            .filter_map(|v| v["text"].as_str().map(str::to_string))
            .collect()
    }
}

fn g(seed: u8) -> String {
    format!("0x{}", client_codec::hex::encode(&[seed; 32]))
}

#[test]
fn same_module_facts_and_digests() {
    let native = client_mls::module_info();
    assert_eq!(native["ciphersuite"], u64::from(CIPHERSUITE));
    // The multi-suite build is the native device's own source: every fact
    // matches. The shipped build predates the suite list and matches in
    // everything else.
    let Some(next) = node_or_skip(NEXT) else {
        return;
    };
    assert_eq!(
        next.info, native,
        "the multi-suite build reports the same facts"
    );
    let Some(mut node) = node_or_skip(SHIPPED) else {
        return;
    };
    let mut without_list = native.clone();
    without_list.as_object_mut().unwrap().remove("ciphersuites");
    assert_eq!(
        node.info, without_list,
        "the shipped build reports the same facts but the suite list"
    );
    for name in [
        "6529.MlsEpoch.v1",
        "6529.MlsMessageSig.v1",
        "6529.MlsDeviceRevoke.v1",
    ] {
        let web = node
            .req(json!({"op": "fn", "name": "hTag", "args": [name]}))
            .unwrap();
        assert_eq!(
            web.as_str().unwrap(),
            codec::hex0x(&codec::keccak256(name.as_bytes()))
        );
    }
}

/// Every flow, on every pairing: the shipped web build with the new native
/// device on 0x004F, and the multi-suite build on 0x004F and on 0x004E.
const PAIRINGS: [(&str, u16); 3] = [
    (SHIPPED, CIPHERSUITE),
    (NEXT, CIPHERSUITE),
    (NEXT, CIPHERSUITE_AES256),
];

#[test]
fn web_creates_native_joins_and_both_talk() {
    for (i, (build, suite)) in PAIRINGS.into_iter().enumerate() {
        web_creates_native_joins_on(build, suite, 0x41 + i as u8);
    }
}

fn web_creates_native_joins_on(build: &str, suite: u16, seed: u8) {
    let Some(node) = node_or_skip(build) else {
        return;
    };
    let node = std::rc::Rc::new(std::cell::RefCell::new(node));
    let mut ds = Ds::default();
    let mut alice = Member::new("alice", Box::new(Web::new(&node)));
    let mut bob = Member::new("bob", Box::new(Native(Device::create().unwrap())));
    let mut carol = Member::new("carol", Box::new(Web::new(&node)));
    let gid = g(seed);

    alice.create_group(&mut ds, &gid, suite);
    let kp = bob.peer.key_package(suite);
    let res = alice.commit(&mut ds, &gid, json!({"add_key_packages": [kp]}));
    bob.join(&ds, &gid, res["welcome"].as_str().unwrap());
    assert_eq!(bob.peer.summary(&gid)["epoch"], 1);
    assert_eq!(bob.peer.summary(&gid)["ciphersuite"], u64::from(suite));

    alice.send(&mut ds, &gid, "gm from the web (X-Wing)");
    assert_eq!(bob.texts(&ds, &gid), vec!["gm from the web (X-Wing)"]);
    bob.send(&mut ds, &gid, "gm from native");
    assert_eq!(alice.texts(&ds, &gid), vec!["gm from native"]);

    // Native commits: it adds a web device and updates its own leaf.
    let kp = carol.peer.key_package(suite);
    let res = bob.commit(&mut ds, &gid, json!({"add_key_packages": [kp]}));
    carol.join(&ds, &gid, res["welcome"].as_str().unwrap());
    alice.sync(&ds, &gid);
    bob.commit(&mut ds, &gid, json!({"self_update": true}));
    carol.send(&mut ds, &gid, "a third device");
    assert_eq!(bob.texts(&ds, &gid), vec!["a third device"]);
    assert_eq!(alice.texts(&ds, &gid), vec!["a third device"]);

    // The web removes the native device; native sees itself removed.
    let bob_key = bob.peer.device_key();
    alice.commit(&mut ds, &gid, json!({"remove_device_keys": [bob_key]}));
    let r = bob.sync(&ds, &gid);
    assert_eq!(r.last().unwrap()["self_removed"], true);
    carol.sync(&ds, &gid);
    for m in [&mut alice, &mut carol] {
        // Epochs: 1 add bob, 2 add carol, 3 bob self-update, 4 remove bob.
        assert_eq!(m.peer.summary(&gid)["epoch"], 4);
    }
}

#[test]
fn device_state_moves_between_web_and_native() {
    for (i, (build, suite)) in PAIRINGS.into_iter().enumerate() {
        device_state_moves_on(build, suite, 0x51 + i as u8);
    }
}

fn device_state_moves_on(build: &str, suite: u16, seed: u8) {
    let Some(node) = node_or_skip(build) else {
        return;
    };
    let node = std::rc::Rc::new(std::cell::RefCell::new(node));
    let mut ds = Ds::default();
    let mut alice = Member::new("alice", Box::new(Native(Device::create().unwrap())));
    let mut bob = Member::new("bob", Box::new(Web::new(&node)));
    let gid = g(seed);
    alice.create_group(&mut ds, &gid, suite);
    let kp = bob.peer.key_package(suite);
    let res = alice.commit(&mut ds, &gid, json!({"add_key_packages": [kp]}));
    bob.join(&ds, &gid, res["welcome"].as_str().unwrap());

    // The web device's exported state (format 6529MLS1) loads natively and
    // keeps reading the group, and back again.
    let state = bob.peer.export_state();
    let mut bob_native = Member {
        name: "bob-native",
        peer: Box::new(Native(Device::load(&state).unwrap())),
        cursor: bob.cursor.clone(),
    };
    alice.send(&mut ds, &gid, "after the move");
    assert_eq!(bob_native.texts(&ds, &gid), vec!["after the move"]);
    let state = bob_native.peer.export_state();
    let mut bob_web = Member {
        name: "bob-web",
        peer: Box::new(Web::load(&node, &state)),
        cursor: bob_native.cursor.clone(),
    };
    alice.send(&mut ds, &gid, "and back");
    assert_eq!(bob_web.texts(&ds, &gid), vec!["and back"]);
    bob_web.send(&mut ds, &gid, "reply from the reloaded web device");
    assert_eq!(
        alice.texts(&ds, &gid),
        vec!["reply from the reloaded web device"]
    );
}

/// One native device in groups of both suites with web devices, through an
/// export and load of its state; a group never takes another suite's
/// KeyPackage, on either side.
#[test]
fn one_device_holds_both_suites_and_a_group_keeps_its_own() {
    let Some(node) = node_or_skip(NEXT) else {
        return;
    };
    let node = std::rc::Rc::new(std::cell::RefCell::new(node));
    let mut ds = Ds::default();
    let mut alice = Member::new("alice", Box::new(Native(Device::create().unwrap())));
    let mut bob = Member::new("bob", Box::new(Web::new(&node)));
    let (old, new) = (g(0x61), g(0x62));
    alice.create_group(&mut ds, &old, CIPHERSUITE);
    alice.create_group(&mut ds, &new, CIPHERSUITE_AES256);
    for (gid, suite) in [(&old, CIPHERSUITE), (&new, CIPHERSUITE_AES256)] {
        let kp = bob.peer.key_package(suite);
        let res = alice.commit(&mut ds, gid, json!({"add_key_packages": [kp]}));
        bob.join(&ds, gid, res["welcome"].as_str().unwrap());
    }
    // A KeyPackage of the other suite is refused, natively and on the web.
    let wrong = bob.peer.key_package(CIPHERSUITE);
    let mut native = Native(Device::create().unwrap());
    native.set_credential("6529-e2ee-v1:0x0000000000000000000000000000000000000001:0x01");
    let m = json!({"v": 1, "g": g(0x63), "kind": "group", "name": "x", "admins": ["p"],
                   "created_by": "p", "history": "from_join"});
    native.create_group(&g(0x63), &m.to_string(), CIPHERSUITE_AES256);
    let refused = native
        .0
        .create_commit(&g(0x63), &json!({"add_key_packages": [wrong]}).to_string())
        .unwrap_err();
    assert!(refused.to_string().contains("ciphersuite"), "{refused}");
    let refused = bob.peer.create_commit_raw(
        &new,
        &json!({"add_key_packages": [bob_kp_native(CIPHERSUITE)]}),
    );
    assert!(refused.unwrap_err().contains("ciphersuite"));

    // Both groups survive the native device's export and load.
    let state = alice.peer.export_state();
    let mut reloaded = Member {
        name: "alice-reloaded",
        peer: Box::new(Native(Device::load(&state).unwrap())),
        cursor: alice.cursor.clone(),
    };
    for (gid, suite) in [(&old, CIPHERSUITE), (&new, CIPHERSUITE_AES256)] {
        assert_eq!(reloaded.peer.summary(gid)["ciphersuite"], u64::from(suite));
        bob.send(&mut ds, gid, "to both suites");
        assert_eq!(reloaded.texts(&ds, gid), vec!["to both suites"]);
        reloaded.send(&mut ds, gid, "back from the reloaded device");
        assert_eq!(bob.texts(&ds, gid), vec!["back from the reloaded device"]);
    }
}

/// A native KeyPackage on `suite`, for a web group to try.
fn bob_kp_native(suite: u16) -> String {
    let mut d = Native(Device::create().unwrap());
    d.set_credential("6529-e2ee-v1:0x0000000000000000000000000000000000000002:0x02");
    d.key_package(suite)
}
