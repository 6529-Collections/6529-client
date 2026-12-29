//! The signer: request handling and the stdio session.

use crate::arweave::ArweaveKey;
use crate::decode::{self, Context, EventRequest, Policy, Refused};
use crate::keys::Keys;
use crate::keystore::KeyStore;
use crate::state::{GrantRecord, SanctionsRecord, StateFile};
use client_codec::ipc::{self, Direction, Hello, Refusal, Request, Response, Sealed};
use client_codec::sanctions::{List, TrustRoot, sha256, signing_bytes, verify_release};
use client_codec::time::parse_iso_utc_ms;
use client_codec::{eth, hex};
use std::io::{self, Read, Write};

/// A clock in Unix milliseconds (a parameter so tests can fix it).
pub type Clock = Box<dyn Fn() -> i64 + Send>;

/// The system clock.
pub fn system_clock() -> Clock {
    Box::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    })
}

/// The signer process's state.
pub struct Signer {
    store: Box<dyn KeyStore>,
    keys: Option<Keys>,
    state: StateFile,
    policy: Policy,
    trust_root: Option<TrustRoot>,
    sanctions: Option<List>,
    /// Unix ms of the loaded release's `published_at`.
    sanctions_published_ms: Option<i64>,
    /// The held release could not be written to the state file yet.
    sanctions_unsaved: bool,
    clock: Clock,
    /// The Arweave key for this run, if any (never from the keystore yet).
    arweave: Option<ArweaveKey>,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

fn refused(r: Refused) -> Response {
    Response::Refused {
        reason: r.reason,
        summary: r.summary,
        detail: r.detail,
    }
}

fn simple(reason: Refusal, detail: &str) -> Response {
    Response::Refused {
        reason,
        summary: None,
        detail: detail.into(),
    }
}

impl Signer {
    /// A signer over `store`, loading keys if they exist. A sanctions
    /// release kept in `state` is verified again against `trust_root`.
    pub fn new(
        store: Box<dyn KeyStore>,
        state: StateFile,
        policy: Policy,
        trust_root: Option<TrustRoot>,
        clock: Clock,
    ) -> Result<Signer, crate::keystore::KeystoreError> {
        let keys = Keys::load(store.as_ref())?;
        let mut s = Signer {
            store,
            keys,
            state,
            policy,
            trust_root,
            sanctions: None,
            sanctions_published_ms: None,
            sanctions_unsaved: false,
            clock,
            arweave: None,
        };
        if let (Some(root), Some(rec)) = (&s.trust_root, &s.state.state.sanctions) {
            let now = (s.clock)();
            if let Ok(v) = verify_release(&rec.release, rec.payload.as_bytes(), root, None, now) {
                s.sanctions_published_ms = parse_iso_utc_ms(&v.published_at);
                s.sanctions = Some(v.list);
            }
        }
        Ok(s)
    }

    fn context<'a>(&'a self, keys: &'a Keys) -> Context<'a> {
        Context {
            policy: &self.policy,
            wallet: keys.wallet.address(),
            device_key: keys.device.public(),
            now_ms: (self.clock)(),
            grants: &self.state.state.grants,
            last_claimed_time: self.state.state.last_claimed_time,
            sanctions: self.sanctions.as_ref(),
            sanctions_published_ms: self.sanctions_published_ms,
        }
    }

    /// Handles one request. Never panics on input.
    pub fn handle(&mut self, req: Request) -> Response {
        match req {
            Request::Identity => Response::Identity {
                wallet: self
                    .keys
                    .as_ref()
                    .map(|k| eth::checksum(&k.wallet.address())),
                device_key: self
                    .keys
                    .as_ref()
                    .map(|k| hex::encode_0x(&k.device.public())),
            },
            Request::InitKeys => match Keys::load_or_create(self.store.as_ref()) {
                Ok(k) => {
                    self.keys = Some(k);
                    self.handle(Request::Identity)
                }
                Err(e) => simple(Refusal::Keystore, &e.to_string()),
            },
            Request::SignMessage { message } => {
                let Some(keys) = &self.keys else {
                    return simple(Refusal::NoKeys, "no keys yet");
                };
                match decode::decode_message(&message, &self.context(keys)) {
                    Ok(summary) => Response::Signed {
                        summary,
                        signature: hex::encode_0x(&keys.wallet.sign_personal(message.as_bytes())),
                        signed: serde_json::Value::String(message),
                    },
                    Err(r) => refused(r),
                }
            }
            Request::SignAppGrant {
                scopes,
                mls_device_key,
                mls_ciphersuites,
            } => self.sign_app_grant(
                &scopes,
                mls_device_key.as_deref(),
                mls_ciphersuites.as_deref(),
            ),
            Request::SignGrantRevocation {
                grant_id,
                seq_cutoff,
                revoked_at_ms,
            } => self.sign_grant_revocation(&grant_id, seq_cutoff, revoked_at_ms),
            Request::SignEvent {
                kind,
                wave,
                auth_ref,
                refs,
                anchor,
                claimed_time,
                body,
            } => self.sign_event(EventRequest {
                kind,
                wave,
                auth_ref,
                refs,
                anchor,
                claimed_time,
                body,
            }),
            Request::SignDigest { .. } => refused(decode::refuse_blind("a raw digest")),
            Request::SignTypedData { .. } => {
                refused(decode::refuse_blind("typed data of an unknown type"))
            }
            Request::SignTransaction { .. } => refused(decode::refuse_blind(
                "a transaction (no contract is allowlisted for this signer yet)",
            )),
            Request::SignArweave { network, tx } => self.sign_arweave(&network, &tx),
            Request::ArweaveIdentity => match &self.arweave {
                Some(k) => Response::ArweaveIdentity {
                    owner: client_codec::arweave::b64url_encode(k.owner()),
                    address: k.address(),
                },
                None => simple(Refusal::NoKeys, "no Arweave key"),
            },
            Request::LoadSanctions { release, payload } => self.load_sanctions(release, payload),
            Request::Shutdown => Response::Done,
        }
    }

    /// Gives this signer an Arweave key for this run, allowed for `network`
    /// only (`main.rs`: a throwaway test key for arlocal).
    pub fn set_arweave_key(&mut self, key: ArweaveKey, network: &str) {
        self.arweave = Some(key);
        if !self.policy.arweave_networks.iter().any(|n| n == network) {
            self.policy.arweave_networks.push(network.to_string());
        }
    }

    fn sign_arweave(&mut self, network: &str, tx: &str) -> Response {
        let Some(key) = &self.arweave else {
            return simple(Refusal::NoKeys, "no Arweave key");
        };
        match decode::decode_arweave(&self.policy, key.owner(), network, tx) {
            Ok((summary, tx)) => match key.sign(&tx.signature_data()) {
                Ok(sig) => Response::Signed {
                    summary,
                    signature: hex::encode_0x(&sig),
                    signed: tx.to_json(),
                },
                Err(e) => simple(Refusal::Keystore, &e.to_string()),
            },
            Err(r) => refused(r),
        }
    }

    fn sign_app_grant(
        &mut self,
        scopes: &[String],
        mls_device_key: Option<&str>,
        mls_ciphersuites: Option<&[u16]>,
    ) -> Response {
        let Some(keys) = &self.keys else {
            return simple(Refusal::NoKeys, "no keys yet");
        };
        let (summary, grant) = match decode::decode_app_grant(
            scopes,
            mls_device_key,
            mls_ciphersuites,
            &self.context(keys),
        ) {
            Ok(x) => x,
            Err(r) => return refused(r),
        };
        let digest = grant.digest();
        let signature = keys.wallet.sign_prehash(&digest);
        let id = hex::encode_0x(&digest);
        if !self.state.state.grants.iter().any(|g| g.id == id) {
            self.state.state.grants.push(GrantRecord {
                id: id.clone(),
                scopes: grant.scopes.clone(),
                expires_at_seconds: grant.expires_at_seconds,
                wallet: Some(hex::encode_0x(&keys.wallet.address())),
                device_key: Some(hex::encode_0x(&keys.device.public())),
            });
            if let Err(e) = self.state.save() {
                // Not kept in memory either: a retry must save it again
                // before anything is signed under it.
                self.state.state.grants.retain(|g| g.id != id);
                return simple(
                    Refusal::Keystore,
                    &format!("could not record the grant: {e}"),
                );
            }
        }
        Response::Signed {
            summary,
            signature: hex::encode_0x(&signature),
            signed: serde_json::json!({ "id": id, "message": grant.message_text() }),
        }
    }

    fn sign_grant_revocation(
        &mut self,
        grant_id: &str,
        seq_cutoff: u64,
        revoked_at_ms: u64,
    ) -> Response {
        let Some(keys) = &self.keys else {
            return simple(Refusal::NoKeys, "no keys yet");
        };
        let issued: Vec<(String, String)> = self
            .state
            .state
            .grants
            .iter()
            .filter_map(|g| g.wallet.clone().map(|w| (g.id.clone(), w)))
            .collect();
        let (summary, r) = match decode::decode_grant_revocation(
            grant_id,
            seq_cutoff,
            revoked_at_ms,
            &issued,
            &self.context(keys),
        ) {
            Ok(x) => x,
            Err(e) => return refused(e),
        };
        let digest = r.digest();
        let signature = keys.wallet.sign_prehash(&digest);
        Response::Signed {
            summary,
            signature: hex::encode_0x(&signature),
            signed: serde_json::json!({
                "grant_id": hex::encode_0x(&r.grant_id),
                "seq_cutoff": r.seq_cutoff,
                "revoked_at": r.revoked_at_ms,
                "digest": hex::encode_0x(&digest),
            }),
        }
    }

    fn sign_event(&mut self, r: EventRequest) -> Response {
        let Some(keys) = &self.keys else {
            return simple(Refusal::NoKeys, "no keys yet");
        };
        let ctx = self.context(keys);
        let now = ctx.now_ms;
        let (summary, mut fields) = match decode::decode_event(&r, &ctx) {
            Ok(x) => x,
            Err(r) => return refused(r),
        };
        // P33 section 3.3: persist the sequence before signing.
        let seq = match self
            .state
            .reserve_seq(u64::try_from(now).unwrap_or(0), fields.claimed_time)
        {
            Ok(s) => s,
            Err(e) => {
                return simple(
                    Refusal::SequenceReuse,
                    &format!("could not persist the sequence: {e}"),
                );
            }
        };
        fields.seq = seq;
        let Some(keys) = &self.keys else {
            return simple(Refusal::NoKeys, "no keys yet");
        };
        let id = fields.event_id();
        let signature = keys.device.sign_event_id(&id);
        Response::Signed {
            summary,
            signature: hex::encode_0x(&signature),
            signed: serde_json::json!({
                "id": hex::encode_0x(&id),
                "kind": fields.kind,
                "kind_version": fields.kind_version,
                "wave": fields.wave,
                "author": eth::lower(&fields.author),
                "key_type": fields.key_type,
                "device_key": hex::encode_0x(&fields.device_key),
                "auth_ref": hex::encode_0x(&fields.auth_ref),
                "seq": fields.seq,
                "anchor": fields.anchor,
                "claimed_time": fields.claimed_time,
                "refs": fields.refs,
                "body_hash": hex::encode_0x(&fields.body_hash),
                "body_size": fields.body_size,
            }),
        }
    }

    fn load_sanctions(&mut self, release: String, payload: String) -> Response {
        let Some(root) = &self.trust_root else {
            return simple(
                Refusal::NotAllowed,
                "this build pins no sanctions trust root",
            );
        };
        // The release already held, offered again (after a restart, or a
        // second run on the same data directory), is the same signed
        // statement, so its equal sequence is not a rollback: it is verified
        // again in full and kept as it is. An equal sequence with any other
        // content is still refused as a rollback.
        let held = self.state.state.sanctions.as_ref();
        let reload = held.is_some_and(|h| same_signed(&h.release, &release));
        let held = held.filter(|_| !reload).map(|s| s.sequence);
        match verify_release(&release, payload.as_bytes(), root, held, (self.clock)()) {
            Ok(v) => {
                let (sequence, expired) = (v.sequence, v.expired);
                self.sanctions_published_ms = parse_iso_utc_ms(&v.published_at);
                self.sanctions = Some(v.list);
                if reload && !self.sanctions_unsaved {
                    return Response::SanctionsLoaded { sequence, expired };
                }
                if !reload {
                    self.state.state.sanctions = Some(SanctionsRecord {
                        sequence,
                        release,
                        payload,
                    });
                }
                // A newer list stays in force even if it cannot be saved. A
                // retry must save it before it is reported as loaded.
                let saved = self.state.save();
                self.sanctions_unsaved = saved.is_err();
                if let Err(e) = saved {
                    return simple(
                        Refusal::Keystore,
                        &format!("could not keep the release: {e}"),
                    );
                }
                Response::SanctionsLoaded { sequence, expired }
            }
            // The last verified list stays in force (ruling R3).
            Err(e) => simple(
                Refusal::Invalid,
                &format!("sanctions release not accepted: {e:?}"),
            ),
        }
    }
}

/// Whether two release envelopes carry the same signed statement: equal
/// hashes of their canonical `signed` bytes, which hold the sequence, the
/// dates and the payload's sha256 and CID. Signatures may differ.
fn same_signed(a: &str, b: &str) -> bool {
    match (signing_bytes(a), signing_bytes(b)) {
        (Ok(a), Ok(b)) => sha256(a.as_bytes()) == sha256(b.as_bytes()),
        _ => false,
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Runs one session: the hello, then sealed requests until shutdown or end
/// of input. Any authentication failure ends the session.
pub fn serve<R: Read, W: Write>(
    signer: &mut Signer,
    mut input: R,
    mut output: W,
) -> io::Result<()> {
    let hello_bytes = ipc::read_frame(&mut input)?.ok_or_else(|| invalid("no hello"))?;
    let hello: Hello = serde_json::from_slice(&hello_bytes).map_err(|_| invalid("bad hello"))?;
    let key = hex::decode_fixed::<32>(&hello.session_key).filter(|_| hello.v == ipc::VERSION);
    let key = key.ok_or_else(|| invalid("bad hello"))?;
    let send = |out: &mut W, seq: u64, resp: &Response| -> io::Result<()> {
        let body = serde_json::to_string(resp).map_err(io::Error::other)?;
        let frame = Sealed::seal(&key, Direction::Response, seq, body);
        ipc::write_frame(out, &serde_json::to_vec(&frame).map_err(io::Error::other)?)
    };
    send(
        &mut output,
        0,
        &Response::Ready {
            version: crate::VERSION.to_string(),
            protocol: ipc::VERSION,
        },
    )?;
    let mut seq = 1u64;
    while let Some(bytes) = ipc::read_frame(&mut input)? {
        let frame: Sealed = serde_json::from_slice(&bytes).map_err(|_| invalid("bad frame"))?;
        let body = frame
            .open(&key, Direction::Request, seq)
            .ok_or_else(|| invalid("frame failed authentication"))?;
        let response = match serde_json::from_str::<Request>(body) {
            Ok(Request::Shutdown) => {
                send(&mut output, seq, &Response::Done)?;
                return Ok(());
            }
            Ok(req) => {
                // From the parsed variant, never from the text: a request can
                // put its message before its type.
                let kind = req.kind();
                let resp = signer.handle(req);
                match &resp {
                    Response::Refused { reason, .. } => {
                        eprintln!("client-signer: refused {kind}: {reason:?}")
                    }
                    Response::Signed { .. } => eprintln!("client-signer: signed {kind}"),
                    _ => {}
                }
                resp
            }
            Err(_) => simple(Refusal::BlindSigning, "the request could not be decoded"),
        };
        send(&mut output, seq, &response)?;
        seq += 1;
    }
    Ok(())
}
