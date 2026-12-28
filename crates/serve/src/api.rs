//! The version 1 API: the gate, then three read-only endpoints.

use crate::auth::{Bound, Token, gate};
use crate::http::{Request, Response};
use serde_json::json;
use std::path::PathBuf;
use std::time::Instant;

/// The API version in paths (`/v1/...`) and bodies (`v`).
pub const API_VERSION: u32 = 1;

/// What the engine reports about its own build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    /// The engine's version (the workspace version).
    pub version: &'static str,
    /// The full commit the build recorded, if any.
    pub commit: Option<&'static str>,
}

impl BuildInfo {
    /// `commit` is kept only if it is 7 to 40 lower-case hex digits, as a
    /// build sets it in `C6529_BUILD_COMMIT`.
    pub fn new(version: &'static str, commit: Option<&'static str>) -> BuildInfo {
        let commit = commit.filter(|c| {
            (7..=40).contains(&c.len()) && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
        BuildInfo { version, commit }
    }

    /// `0.1.0`, or `0.1.0+g<12 hex>` with a commit: the `--version` text
    /// after the program name.
    pub fn display_version(&self) -> String {
        match self.commit {
            Some(c) => format!("{}+g{}", self.version, &c[..c.len().min(12)]),
            None => self.version.to_string(),
        }
    }
}

/// Everything a request may see. Built once at start-up; nothing in it comes
/// from a request.
#[derive(Debug)]
pub struct Context {
    pub bound: Bound,
    pub token: Token,
    pub started: Instant,
    /// The profile's store file. Only its existence is ever reported.
    pub store_path: PathBuf,
    pub build: BuildInfo,
}

/// The three endpoints. The label is what the log may show.
const ROUTES: [&str; 3] = ["/v1/health", "/v1/version", "/v1/status"];

/// Answers one parsed request, with a label safe to log (a known path, or a
/// fixed word: never request text).
pub fn handle(ctx: &Context, req: &Request) -> (Response, &'static str) {
    if let Err(refusal) = gate(req, ctx.bound, &ctx.token) {
        let label = match refusal.status() {
            403 => "forbidden",
            _ => "unauthorized",
        };
        return (Response::empty(refusal.status()), label);
    }
    let Some(route) = ROUTES.iter().copied().find(|r| *r == req.target) else {
        return (Response::empty(404), "unknown");
    };
    if req.method != "GET" {
        return (
            Response {
                allow: Some("GET"),
                ..Response::empty(405)
            },
            route,
        );
    }
    let body = match route {
        "/v1/health" => json!({ "v": API_VERSION, "ok": true }),
        "/v1/version" => json!({
            "v": API_VERSION,
            "engine": ctx.build.version,
            "api": API_VERSION,
            "commit": ctx.build.commit,
        }),
        _ => json!({
            "v": API_VERSION,
            "uptime_s": ctx.started.elapsed().as_secs(),
            "profile_store": ctx.store_path.is_file(),
        }),
    };
    (Response::json(&body), route)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::parse_head;
    use serde_json::Value;

    fn ctx(store_path: PathBuf) -> Context {
        Context {
            bound: Bound {
                port: 50000,
                v6: false,
            },
            token: Token::from_bytes([7u8; 32]),
            started: Instant::now(),
            store_path,
            build: BuildInfo::new("0.1.0", Some("62aa12e5f0c1d2b3a4958677685a4b3c2d1e0f90")),
        }
    }

    fn call(ctx: &Context, method: &str, path: &str) -> (Response, &'static str) {
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:50000\r\nAuthorization: Bearer {}\r\n\r\n",
            ctx.token.to_hex()
        );
        handle(ctx, &parse_head(head.as_bytes()).unwrap())
    }

    fn body(r: &Response) -> Value {
        assert_eq!(r.status, 200);
        serde_json::from_str(r.body.as_deref().unwrap()).unwrap()
    }

    fn missing_store() -> PathBuf {
        std::env::temp_dir()
            .join("client-serve-no-such-dir-7f3a")
            .join("store.db")
    }

    #[test]
    fn health_has_its_exact_shape() {
        let (r, label) = call(&ctx(missing_store()), "GET", "/v1/health");
        assert_eq!(body(&r), json!({"v": 1, "ok": true}));
        assert_eq!(label, "/v1/health");
    }

    #[test]
    fn version_has_its_exact_shape() {
        let (r, _) = call(&ctx(missing_store()), "GET", "/v1/version");
        assert_eq!(
            body(&r),
            json!({"v": 1, "engine": "0.1.0", "api": 1, "commit": "62aa12e5f0c1d2b3a4958677685a4b3c2d1e0f90"})
        );
        let mut c = ctx(missing_store());
        c.build = BuildInfo::new("0.1.0", None);
        let (r, _) = call(&c, "GET", "/v1/version");
        assert_eq!(
            body(&r),
            json!({"v": 1, "engine": "0.1.0", "api": 1, "commit": null})
        );
    }

    #[test]
    fn status_reports_only_uptime_and_a_boolean() {
        let (r, _) = call(&ctx(missing_store()), "GET", "/v1/status");
        let v = body(&r);
        assert_eq!(v["v"], 1);
        assert_eq!(v["profile_store"], false);
        assert!(v["uptime_s"].is_u64());
        assert_eq!(v.as_object().unwrap().len(), 3);

        let dir = std::env::temp_dir().join(format!("client-serve-status-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("store.db");
        std::fs::write(&store, b"").unwrap();
        let (r, _) = call(&ctx(store.clone()), "GET", "/v1/status");
        let text = r.body.clone().unwrap();
        assert_eq!(body(&r)["profile_store"], true);
        // No path, not even the directory's name.
        assert!(!text.contains("store.db") && !text.contains("client-serve-status"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anything_else_is_404_or_405_without_detail() {
        let c = ctx(missing_store());
        for path in [
            "/",
            "/v1",
            "/v1/",
            "/v1/health/",
            "/v1/health?x=1",
            "/v1/HEALTH",
            "/v2/health",
            "/v1/../v1/health",
            "/v1/keys",
        ] {
            let (r, label) = call(&c, "GET", path);
            assert_eq!((r.status, r.body.as_deref()), (404, None), "{path}");
            assert_eq!(label, "unknown");
        }
        for method in ["POST", "PUT", "DELETE", "HEAD", "OPTIONS"] {
            let (r, _) = call(&c, method, "/v1/health");
            assert_eq!(
                (r.status, r.body.as_deref(), r.allow),
                (405, None, Some("GET"))
            );
        }
    }

    #[test]
    fn routing_happens_only_after_the_gate() {
        let c = ctx(missing_store());
        // An unknown path without a token is 401, so a caller without the
        // token learns nothing about what exists.
        let head = "POST /v1/keys HTTP/1.1\r\nHost: 127.0.0.1:50000\r\n\r\n";
        let (r, label) = handle(&c, &parse_head(head.as_bytes()).unwrap());
        assert_eq!((r.status, r.body, label), (401, None, "unauthorized"));
        let head = format!(
            "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:50000\r\nOrigin: null\r\nAuthorization: Bearer {}\r\n\r\n",
            c.token.to_hex()
        );
        let (r, label) = handle(&c, &parse_head(head.as_bytes()).unwrap());
        assert_eq!((r.status, r.body, label), (403, None, "forbidden"));
    }

    #[test]
    fn build_info_keeps_only_a_plain_commit() {
        assert_eq!(BuildInfo::new("0.1.0", None).display_version(), "0.1.0");
        let b = BuildInfo::new("0.1.0", Some("62aa12e5f0c1d2b3a4958677685a4b3c2d1e0f90"));
        assert_eq!(b.display_version(), "0.1.0+g62aa12e5f0c1");
        assert_eq!(
            BuildInfo::new("0.1.0", Some("62aa12e")).display_version(),
            "0.1.0+g62aa12e"
        );
        let long: &'static str = "a".repeat(41).leak();
        for bad in ["", "62aa12", "62AA12E", "62aa12e-dirty", "g62aa12e", long] {
            assert_eq!(BuildInfo::new("0.1.0", Some(bad)).commit, None, "{bad}");
        }
    }
}
