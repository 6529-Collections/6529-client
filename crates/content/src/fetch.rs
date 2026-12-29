//! Hash-verified fetch over HTTP (R17 §4): any gateway is untrusted, and
//! nothing is returned until it has been verified.
//!
//! | Source | Request | Verification |
//! | --- | --- | --- |
//! | `path` (a CDN or path gateway) | `GET {base}/ipfs/{cid}` | raw CID: sha256; dag-pb CID: the file is rebuilt with known parameters and must reproduce the CID |
//! | `car` (a trustless gateway) | `GET {base}/ipfs/{cid}[/path]?format=car&dag-scope=entity` | every block hashed as it streams in, then the UnixFS walk |
//! | Arweave gateway | `GET {base}/tx/{id}`, then the header's inline data, `GET {base}/raw/{id}` or `GET {base}/{id}` | id, RSA-PSS and `data_root` |
//!
//! Sources are tried in order; every failure is kept in the report. Remote
//! sources are HTTPS only; plain HTTP is allowed on loopback (a local Kubo
//! node, arlocal) without redirects ([`crate::http`]). Bodies are bounded and
//! the User-Agent is generic.

use crate::ContentError;
use crate::arweave::{ArweaveTxId, TxHeader, verify_data, verify_header};
use crate::build::DagParams;
use crate::car::read_car;
use crate::cid::{Cid, RAW};
use crate::http::Agents;
use crate::verify::{Limits, VerifiedBytes, resolve_path, verify_whole, walk_file};
use std::time::{Duration, Instant};

/// What to fetch: `ipfs://<cid>[/path]` or `ar://<id>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContentUri {
    Ipfs { cid: Cid, path: String },
    Arweave(ArweaveTxId),
}

impl ContentUri {
    /// Parses `ipfs://…`, `ar://…`, or a gateway URL (`…/ipfs/<cid>/…`,
    /// `https://arweave.net/<id>`), which is then fetched from the
    /// configured sources, not from that host.
    pub fn parse(s: &str) -> Result<ContentUri, ContentError> {
        let s = s.trim();
        let ipfs = s
            .strip_prefix("ipfs://")
            .or_else(|| s.split_once("/ipfs/").map(|(_, r)| r));
        if let Some(rest) = ipfs {
            let rest = rest.split(['?', '#']).next().unwrap_or("");
            let (cid, path) = rest.split_once('/').unwrap_or((rest, ""));
            return Ok(ContentUri::Ipfs {
                cid: Cid::parse(cid)?,
                path: path.trim_matches('/').to_string(),
            });
        }
        let ar = s.strip_prefix("ar://").or_else(|| {
            ["https://arweave.net/", "https://ardrive.net/"]
                .iter()
                .find_map(|p| s.strip_prefix(p))
        });
        if let Some(id) = ar {
            let id = id.split(['/', '?', '#']).next().unwrap_or("");
            return Ok(ContentUri::Arweave(ArweaveTxId::parse(id)?));
        }
        Err(ContentError::Unsupported(
            "not an ipfs:// or ar:// reference",
        ))
    }
}

impl std::fmt::Display for ContentUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContentUri::Ipfs { cid, path } if path.is_empty() => write!(f, "ipfs://{cid}"),
            ContentUri::Ipfs { cid, path } => write!(f, "ipfs://{cid}/{path}"),
            ContentUri::Arweave(id) => write!(f, "ar://{id}"),
        }
    }
}

/// How an IPFS source is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    /// Whole files by path (a CDN or path gateway).
    Path,
    /// CAR responses (a trustless gateway).
    Car,
}

/// One IPFS source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub base: String,
}

impl Source {
    /// `path:https://host` or `car:https://host`.
    pub fn parse(s: &str) -> Result<Source, ContentError> {
        let (kind, base) = s.split_once(':').ok_or(ContentError::Unsupported(
            "a source is path:<url> or car:<url>",
        ))?;
        let kind = match kind {
            "path" => SourceKind::Path,
            "car" => SourceKind::Car,
            _ => return Err(ContentError::Unsupported("a source kind is path or car")),
        };
        Ok(Source {
            kind,
            base: crate::http::check_base(base)?,
        })
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let k = match self.kind {
            SourceKind::Path => "path",
            SourceKind::Car => "car",
        };
        write!(f, "{k}:{}", self.base)
    }
}

/// One try at one source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub source: String,
    pub ms: u64,
    pub error: Option<String>,
}

/// A verified fetch and how it went.
#[derive(Debug)]
pub struct Fetched {
    pub bytes: VerifiedBytes,
    pub source: String,
    /// `raw`, `rebuilt`, `car` or `arweave`.
    pub method: &'static str,
    /// Network time of the successful source (for a CAR, verification
    /// happens while it streams and is included).
    pub fetch_ms: u64,
    pub verify_ms: u64,
    pub attempts: Vec<Attempt>,
}

/// Every source failed.
#[derive(Debug)]
pub struct FetchFailure {
    pub attempts: Vec<Attempt>,
}

impl std::fmt::Display for FetchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no source verified the content:")?;
        for a in &self.attempts {
            write!(
                f,
                " [{} {} ms: {}]",
                a.source,
                a.ms,
                a.error.as_deref().unwrap_or("ok")
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for FetchFailure {}

/// The fetcher: sources in order, bounds, HTTPS agents (plain HTTP on loopback only).
#[derive(Debug, Clone)]
pub struct Fetcher {
    agents: Agents,
    pub ipfs: Vec<Source>,
    pub arweave: Vec<String>,
    pub limits: Limits,
    /// When set, an Arweave transaction must be signed by this address.
    pub arweave_owner: Option<String>,
}

/// The default sources: 6529's public CDN for whole files, then 6529's
/// gateway origin for CARs; Arweave through arweave.net and ar.io.
pub fn default_ipfs_sources() -> Vec<Source> {
    vec![
        Source {
            kind: SourceKind::Path,
            base: "https://ipfs.6529.io".into(),
        },
        Source {
            kind: SourceKind::Car,
            base: "https://ipfs-origin.6529.io".into(),
        },
    ]
}

pub fn default_arweave_gateways() -> Vec<String> {
    vec!["https://arweave.net".into(), "https://ardrive.net".into()]
}

fn ms(since: Instant) -> u64 {
    since.elapsed().as_millis() as u64
}

type Got = (VerifiedBytes, &'static str, u64, u64);

/// Records one try; on success, the finished fetch with every attempt.
fn record(
    attempts: &mut Vec<Attempt>,
    source: String,
    t: Instant,
    r: Result<Got, String>,
) -> Option<Fetched> {
    match r {
        Ok((bytes, method, fetch_ms, verify_ms)) => {
            attempts.push(Attempt {
                source: source.clone(),
                ms: ms(t),
                error: None,
            });
            Some(Fetched {
                bytes,
                source,
                method,
                fetch_ms,
                verify_ms,
                attempts: std::mem::take(attempts),
            })
        }
        Err(e) => {
            attempts.push(Attempt {
                source,
                ms: ms(t),
                error: Some(e),
            });
            None
        }
    }
}

impl Fetcher {
    pub fn new(user_agent: &str) -> Fetcher {
        Fetcher::with_timeout(user_agent, Duration::from_secs(180))
    }

    /// A fetcher whose every request ends within `timeout`.
    pub fn with_timeout(user_agent: &str, timeout: Duration) -> Fetcher {
        Fetcher {
            agents: Agents::new(user_agent, timeout),
            ipfs: default_ipfs_sources(),
            arweave: default_arweave_gateways(),
            limits: Limits::default(),
            arweave_owner: None,
        }
    }

    fn get(&self, url: &str, accept: Option<&str>, limit: u64) -> Result<Vec<u8>, String> {
        let mut req = self.agents.for_url(url).get(url);
        if let Some(a) = accept {
            req = req.header("Accept", a);
        }
        let mut resp = req.call().map_err(|e| e.to_string())?;
        resp.body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|e| e.to_string())
    }

    /// Fetches and verifies, trying each source in order.
    pub fn fetch(&self, uri: &ContentUri) -> Result<Fetched, FetchFailure> {
        let mut attempts = Vec::new();
        match uri {
            ContentUri::Ipfs { cid, path } => {
                for s in &self.ipfs {
                    let t = Instant::now();
                    let r = match s.kind {
                        SourceKind::Path => self.ipfs_path(&s.base, cid, path),
                        SourceKind::Car => self.ipfs_car(&s.base, cid, path),
                    };
                    if let Some(done) = record(&mut attempts, s.to_string(), t, r) {
                        return Ok(done);
                    }
                }
            }
            ContentUri::Arweave(id) => {
                let t = Instant::now();
                let source = format!("arweave:{}", self.arweave.join(","));
                if let Some(done) = record(&mut attempts, source, t, self.arweave(id)) {
                    return Ok(done);
                }
            }
        }
        Err(FetchFailure { attempts })
    }

    fn ipfs_path(&self, base: &str, cid: &Cid, path: &str) -> Result<Got, String> {
        if !path.is_empty() {
            return Err("a path inside a directory needs a CAR source".into());
        }
        let t = Instant::now();
        let body = self.get(&format!("{base}/ipfs/{cid}"), None, self.limits.max_bytes)?;
        let fetch_ms = ms(t);
        let t = Instant::now();
        let method = if cid.codec() == RAW { "raw" } else { "rebuilt" };
        let v = verify_whole(cid, body, &DagParams::KNOWN).map_err(|e| e.to_string())?;
        Ok((v, method, fetch_ms, ms(t)))
    }

    fn ipfs_car(&self, base: &str, cid: &Cid, path: &str) -> Result<Got, String> {
        let t = Instant::now();
        let url = if path.is_empty() {
            format!("{base}/ipfs/{cid}?format=car&dag-scope=entity")
        } else {
            format!("{base}/ipfs/{cid}/{path}?format=car&dag-scope=entity")
        };
        let mut resp = self
            .agents
            .for_url(&url)
            .get(&url)
            .header("Accept", "application/vnd.ipld.car")
            .call()
            .map_err(|e| e.to_string())?;
        let reader = resp
            .body_mut()
            .with_config()
            .limit(self.limits.max_bytes.saturating_mul(2))
            .reader();
        // Each block is hashed as it arrives; a bad block stops the download.
        let car = read_car(reader, self.limits.max_bytes).map_err(|e| e.to_string())?;
        let fetch_ms = ms(t);
        let t = Instant::now();
        let target = resolve_path(cid, path, &car.blocks).map_err(|e| e.to_string())?;
        let v = walk_file(&target, &car.blocks, self.limits).map_err(|e| e.to_string())?;
        Ok((v, "car", fetch_ms, ms(t)))
    }

    fn arweave(&self, id: &ArweaveTxId) -> Result<Got, String> {
        let t = Instant::now();
        let mut errors = Vec::new();
        let mut header = None;
        for gw in &self.arweave {
            // arweave.net may inline the data in the header, so the header
            // read is bounded like the data.
            match self
                .get(
                    &format!("{gw}/tx/{id}"),
                    Some("application/json"),
                    self.limits.max_bytes * 2,
                )
                .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()))
                .and_then(|v| TxHeader::from_json(&v).map_err(|e| e.to_string()))
            {
                Ok(mut h) => {
                    let inline = h.inline_data.take();
                    match verify_header(id, h, self.arweave_owner.as_deref()) {
                        Ok(v) => {
                            header = Some((v, inline, gw.clone()));
                            break;
                        }
                        Err(e) => errors.push(format!("{gw} header: {e}")),
                    }
                }
                Err(e) => errors.push(format!("{gw} header: {e}")),
            }
        }
        let Some((h, inline, hgw)) = header else {
            return Err(errors.join("; "));
        };
        if let Some(data) = inline {
            let fetch_ms = ms(t);
            let v = Instant::now();
            match verify_data(&h, data) {
                Ok(b) => return Ok((b, "arweave", fetch_ms, ms(v))),
                // The header is verified, so the data can come from elsewhere.
                Err(e) => errors.push(format!("{hgw} inline data: {e}")),
            }
        }
        // `/raw/{id}` on ar.io gateways; `/{id}` elsewhere (arlocal, nodes).
        for url in self
            .arweave
            .iter()
            .flat_map(|gw| [format!("{gw}/raw/{id}"), format!("{gw}/{id}")])
        {
            match self.get(&url, None, self.limits.max_bytes) {
                Ok(data) => {
                    let fetch_ms = ms(t);
                    let v = Instant::now();
                    match verify_data(&h, data) {
                        Ok(b) => return Ok((b, "arweave", fetch_ms, ms(v))),
                        Err(e) => errors.push(format!("{url}: {e}")),
                    }
                }
                Err(e) => errors.push(format!("{url}: {e}")),
            }
        }
        Err(errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_references() {
        let hello = "QmT78zSuBmuS4z925WZfrqQ1qHaJ56DQaTfyMUF7F8ff5o";
        assert_eq!(
            ContentUri::parse(&format!("ipfs://{hello}"))
                .unwrap()
                .to_string(),
            format!("ipfs://{hello}")
        );
        let u = ContentUri::parse(&format!("https://ipfs.io/ipfs/{hello}/a/b.png?x=1")).unwrap();
        assert_eq!(u.to_string(), format!("ipfs://{hello}/a/b.png"));
        let ar = "Cy5CIiS9WV-EUczDmY8OeizfAucNyKRfhoi2MW7Eb5A";
        assert_eq!(
            ContentUri::parse(&format!("https://arweave.net/{ar}")).unwrap(),
            ContentUri::parse(&format!("ar://{ar}")).unwrap()
        );
        assert!(ContentUri::parse("https://example.com/x.png").is_err());
        assert!(ContentUri::parse("ipfs://notacid").is_err());
        assert!(Source::parse("path:http://insecure").is_err());
        assert_eq!(
            Source::parse("car:http://127.0.0.1:8080/")
                .unwrap()
                .to_string(),
            "car:http://127.0.0.1:8080"
        );
        assert_eq!(
            Source::parse("car:https://g.example/").unwrap().to_string(),
            "car:https://g.example"
        );
    }
}
