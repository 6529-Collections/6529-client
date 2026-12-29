//! Publishing to Arweave L1 (R17 §5): a format-2 data transaction, signed by
//! the signer process, checked here with the same verifier readers use, then
//! posted.
//!
//! - Arweave is for **permanent public** artifacts only (finished art, CMS
//!   packages, TDH CSVs). Private ciphertext never goes there: it cannot be
//!   deleted, and today's encryption may not hold forever (R17 §5, P37 §2.1).
//!   [`publish_arweave`] refuses `private` content on every network but the
//!   local emulator, where tests show the path works.
//! - Signing happens only in the signer process, which decodes the
//!   transaction into words and allows it by policy ([`ArweaveSigner`]).
//! - No real network is allowed yet: who publishes and pays (a funded
//!   wallet, MG8) is the owner's decision.
//! - Bundled data items (ANS-104) are not built: R17 recommends L1 for these
//!   artifacts, and bundles need a bundler service.

use crate::ContentError;
use crate::arweave::{ArweaveTxId, DataTx, TxHeader, data_root, verify_header};
use crate::http::{Agents, check_base, is_loopback_http};
use client_codec::arweave::b64url_decode;
use std::time::Duration;

/// The local emulator: the only network private content may be posted to
/// (tests only).
pub const ARLOCAL: &str = "arlocal";
/// Data posted inline in the transaction (no chunk upload yet).
pub const MAX_INLINE_BYTES: usize = 10 * 1024 * 1024;

/// Signs a format-2 data transaction. The real implementation asks the
/// signer process (`SignArweave`); the signer recomputes the signature data
/// from the fields and signs only what it decoded and allowed.
pub trait ArweaveSigner {
    /// The key's modulus (the transaction's `owner`).
    fn owner(&self) -> Result<Vec<u8>, ContentError>;
    /// The 512-byte RSA-PSS signature of `tx` for `network`.
    fn sign(&self, network: &str, tx: &DataTx) -> Result<Vec<u8>, ContentError>;
}

/// An Arweave node or gateway's HTTP API.
#[derive(Debug, Clone)]
pub struct ArweaveGateway {
    base: String,
    agents: Agents,
}

fn io(e: impl std::fmt::Display) -> ContentError {
    ContentError::Io(e.to_string())
}

/// Why a post failed.
enum PostError {
    /// The node answered that it does not take the transaction.
    Refused(ContentError),
    /// No answer, or one that does not tell whether the node took it.
    Unknown(ContentError),
}

impl ArweaveGateway {
    pub fn new(base: &str) -> Result<ArweaveGateway, ContentError> {
        Ok(ArweaveGateway {
            base: check_base(base)?,
            agents: Agents::new("6529-client (arweave)", Duration::from_secs(120)),
        })
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    fn get_text(&self, path: &str) -> Result<String, ContentError> {
        let url = format!("{}{path}", self.base);
        let mut r = self.agents.for_url(&url).get(&url).call().map_err(io)?;
        r.body_mut()
            .with_config()
            .limit(1024 * 1024)
            .read_to_string()
            .map_err(io)
    }

    /// A recent anchor for `last_tx` (`GET /tx_anchor`).
    pub fn tx_anchor(&self) -> Result<Vec<u8>, ContentError> {
        let t = self.get_text("/tx_anchor")?;
        b64url_decode(t.trim()).ok_or(ContentError::Malformed("tx_anchor"))
    }

    /// The fee for `bytes` of data, in winston (`GET /price/{bytes}`).
    pub fn price(&self, bytes: u64) -> Result<String, ContentError> {
        let t = self.get_text(&format!("/price/{bytes}"))?;
        let t = t.trim();
        if !client_codec::arweave::is_decimal(t) {
            return Err(ContentError::Malformed("price"));
        }
        Ok(t.to_string())
    }

    /// Posts a signed transaction (`POST /tx`). Only 200 (accepted) and 208
    /// (already received) count; any other answer, a redirect included, is
    /// an error with the node's reason.
    pub fn post_tx(&self, tx: &serde_json::Value) -> Result<(), ContentError> {
        self.try_post(tx).map_err(|e| match e {
            PostError::Refused(e) | PostError::Unknown(e) => e,
        })
    }

    /// Posts `tx`, whose id is `id`. When it is unknown whether the node took
    /// it, posts the same transaction once more, then asks for its status: a
    /// second one, signed anew, could be a second permanent copy and fee.
    fn post_settled(&self, id: &ArweaveTxId, tx: &serde_json::Value) -> Result<(), ContentError> {
        match self.try_post(tx) {
            Ok(()) => return Ok(()),
            Err(PostError::Refused(e)) => return Err(e),
            Err(PostError::Unknown(_)) => {}
        }
        // A refusal now does not mean the first post failed: a node may
        // refuse a transaction that is already in a block.
        let Err(PostError::Refused(e) | PostError::Unknown(e)) = self.try_post(tx) else {
            return Ok(());
        };
        match self.confirmations(id) {
            Ok(Some(_)) => Ok(()),
            _ => Err(ContentError::PostUnsettled {
                id: id.to_string(),
                reason: e.to_string(),
            }),
        }
    }

    fn try_post(&self, tx: &serde_json::Value) -> Result<(), PostError> {
        let url = format!("{}/tx", self.base);
        let mut resp = self
            .agents
            .for_url(&url)
            .post(&url)
            .config()
            .http_status_as_error(false)
            .build()
            .header("Content-Type", "application/json")
            .send(tx.to_string().as_bytes())
            .map_err(|e| PostError::Unknown(io(e)))?;
        let status = resp.status().as_u16();
        if status == 200 || status == 208 {
            return Ok(());
        }
        let reason = resp
            .body_mut()
            .with_config()
            .limit(4096)
            .read_to_string()
            .unwrap_or_default();
        let e = ContentError::Io(format!("POST /tx refused with {status}: {}", reason.trim()));
        // A gateway's own failure (a 504, say) does not tell what the node
        // behind it did.
        Err(if status >= 500 {
            PostError::Unknown(e)
        } else {
            PostError::Refused(e)
        })
    }

    /// Confirmations of a transaction (`GET /tx/{id}/status`): `Some(n)`
    /// once it is in a block, `None` while it is pending (202) or not known
    /// to this gateway (404). A transport failure or a malformed answer is
    /// an error, never taken for "pending".
    pub fn confirmations(&self, id: &ArweaveTxId) -> Result<Option<u64>, ContentError> {
        let url = format!("{}/tx/{id}/status", self.base);
        let mut resp = self
            .agents
            .for_url(&url)
            .get(&url)
            .config()
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(io)?;
        match resp.status().as_u16() {
            200 => {
                let text = resp
                    .body_mut()
                    .with_config()
                    .limit(64 * 1024)
                    .read_to_string()
                    .map_err(io)?;
                let v: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|_| ContentError::Malformed("tx status"))?;
                v["number_of_confirmations"]
                    .as_u64()
                    .map(Some)
                    .ok_or(ContentError::Malformed(
                        "tx status: number_of_confirmations",
                    ))
            }
            202 | 404 => Ok(None),
            other => Err(ContentError::Io(format!("tx status: HTTP {other}"))),
        }
    }

    fn arlocal_only(&self) -> Result<(), ContentError> {
        if is_loopback_http(&self.base) {
            Ok(())
        } else {
            Err(ContentError::Unsupported(
                "arlocal is this machine only: http on 127.0.0.1 or [::1]",
            ))
        }
    }

    /// arlocal: credits `winston` to `address` (test balance).
    pub fn arlocal_mint(&self, address: &str, winston: &str) -> Result<(), ContentError> {
        self.arlocal_only()?;
        self.get_text(&format!("/mint/{address}/{winston}"))
            .map(|_| ())
    }

    /// arlocal: mines the pending transactions into a block.
    pub fn arlocal_mine(&self) -> Result<(), ContentError> {
        self.arlocal_only()?;
        self.get_text("/mine").map(|_| ())
    }
}

/// What was posted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedArweave {
    pub id: ArweaveTxId,
    pub size: u64,
    pub data_root: Vec<u8>,
    /// The fee, in winston.
    pub reward: String,
    pub owner_address: String,
    pub network: String,
}

/// Builds a data transaction for `data`, has `signer` sign it, verifies the
/// signed transaction here (id, RSA-PSS, `data_root`) and posts it to
/// `gateway` with the data inline. `private` content is refused except on
/// arlocal, which requires a loopback gateway. After
/// [`ContentError::PostUnsettled`], look up the transaction before publishing again.
pub fn publish_arweave(
    data: &[u8],
    tags: &[(&str, &str)],
    network: &str,
    signer: &dyn ArweaveSigner,
    gateway: &ArweaveGateway,
    private: bool,
) -> Result<PublishedArweave, ContentError> {
    if private && network != ARLOCAL {
        return Err(ContentError::Unsupported(
            "private content never goes to Arweave: it is permanent and public (R17 section 5)",
        ));
    }
    if network == ARLOCAL {
        gateway.arlocal_only()?;
    }
    if data.len() > MAX_INLINE_BYTES {
        return Err(ContentError::TooLarge(data.len() as u64));
    }
    let owner = signer.owner()?;
    let tx = DataTx {
        owner,
        target: Vec::new(),
        quantity: "0".into(),
        reward: gateway.price(data.len() as u64)?,
        last_tx: gateway.tx_anchor()?,
        tags: tags
            .iter()
            .map(|(n, v)| (n.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect(),
        data_size: data.len().to_string(),
        data_root: if data.is_empty() {
            Vec::new()
        } else {
            data_root(data).to_vec()
        },
    };
    let signature = signer.sign(network, &tx)?;
    let signed = tx.signed_json(&signature, Some(data));
    // Check what will be posted with the readers' own verifier first.
    let mut header = TxHeader::from_json(&signed)?;
    let id = header.id;
    let inline = header.inline_data.take();
    let verified = verify_header(&id, header, None)?;
    crate::arweave::verify_data(&verified, inline.unwrap_or_default())?;
    gateway.post_settled(&id, &signed)?;
    Ok(PublishedArweave {
        id,
        size: data.len() as u64,
        data_root: tx.data_root.clone(),
        reward: tx.reward.clone(),
        owner_address: tx.owner_address(),
        network: network.to_string(),
    })
}
