//! Where private keys live: the OS keystore, never a file. [`os_keystore`]
//! picks the one for this platform.
//!
//! - Windows: Credential Manager generic credentials (DPAPI-protected per
//!   user), through `CredWriteW`, `CredReadW` and `CredDeleteW`.
//! - macOS: the login Keychain (generic passwords), through
//!   `/usr/bin/security`.
//! - Linux: the freedesktop Secret Service on the D-Bus session bus (GNOME
//!   Keyring, KWallet, KeePassXC...), through libsecret's `secret-tool`.
//!   A machine with no Secret Service (a headless server) gets a clear
//!   error, never a weaker fallback.
//! - Tests: [`MemoryKeyStore`].
//!
//! The macOS and Linux stores keep secrets as hex text, passed to the tool
//! on stdin and read back from its stdout: never in an argument list.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// A keystore failure. Never carries secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeystoreError(pub String);

impl fmt::Display for KeystoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "keystore: {}", self.0)
    }
}

impl std::error::Error for KeystoreError {}

/// Secret storage by name.
pub trait KeyStore: Send + Sync {
    /// The secret, or `None` when absent.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError>;
    /// Stores or replaces the secret.
    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeystoreError>;
    /// Removes the secret; absent is not an error.
    fn delete(&self, name: &str) -> Result<(), KeystoreError>;
}

/// In-memory keystore for tests.
#[derive(Default)]
pub struct MemoryKeyStore {
    items: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
}

impl fmt::Debug for MemoryKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKeyStore").finish_non_exhaustive()
    }
}

impl KeyStore for MemoryKeyStore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
        let items = self
            .items
            .lock()
            .map_err(|_| KeystoreError("poisoned".into()))?;
        Ok(items.get(name).cloned())
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeystoreError> {
        let mut items = self
            .items
            .lock()
            .map_err(|_| KeystoreError("poisoned".into()))?;
        items.insert(name.to_string(), Zeroizing::new(secret.to_vec()));
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), KeystoreError> {
        let mut items = self
            .items
            .lock()
            .map_err(|_| KeystoreError("poisoned".into()))?;
        items.remove(name);
        Ok(())
    }
}

#[cfg(windows)]
pub use windows::CredentialManager;

/// Decodes a key stored as `0x` hex text, as UTF-16LE (how .NET and
/// PowerShell write credentials) or UTF-8. The text never leaves this function.
pub fn decode_hex_key_text(blob: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let utf16 = blob.len().is_multiple_of(2) && blob.iter().skip(1).step_by(2).all(|b| *b == 0);
    // Every intermediate copy of the text is wiped too: the UTF-16 units
    // and the decoded string. UTF-8 is read from the borrowed blob, so its
    // only copy is the wiped string.
    let text: Zeroizing<String> = Zeroizing::new(if utf16 {
        let units: Zeroizing<Vec<u16>> = Zeroizing::new(
            blob.chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect(),
        );
        String::from_utf16(&units).ok()?
    } else {
        std::str::from_utf8(blob).ok()?.to_string()
    });
    let t = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    let h = t.strip_prefix("0x").unwrap_or(t);
    if h.len() != 64 {
        return None;
    }
    let bytes = Zeroizing::new(client_codec::hex::decode(h)?);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    Some(out)
}

/// A store whose wallet entry is an existing credential that holds the key
/// as hex text, read only (a staging test wallet other tooling owns). Every
/// other entry goes to `base`.
pub struct ExternalWallet {
    pub base: Box<dyn KeyStore>,
    pub credentials: Box<dyn KeyStore>,
    pub target: String,
}

impl fmt::Debug for ExternalWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalWallet")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl KeyStore for ExternalWallet {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
        if name != crate::keys::WALLET_ENTRY {
            return self.base.get(name);
        }
        match self.credentials.get(&self.target)? {
            None => Ok(None),
            // Credential Manager returns the stored text; the macOS and
            // Linux stores decode their hex text and return the raw key.
            Some(blob) if blob.len() == 32 => Ok(Some(blob)),
            Some(blob) => decode_hex_key_text(&blob)
                .map(|k| Some(Zeroizing::new(k.to_vec())))
                .ok_or_else(|| {
                    KeystoreError("the wallet credential is not a 32-byte hex key".into())
                }),
        }
    }

    fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeystoreError> {
        if name == crate::keys::WALLET_ENTRY {
            return Err(KeystoreError("the wallet credential is read-only".into()));
        }
        self.base.put(name, secret)
    }

    fn delete(&self, name: &str) -> Result<(), KeystoreError> {
        if name == crate::keys::WALLET_ENTRY {
            return Err(KeystoreError("the wallet credential is read-only".into()));
        }
        self.base.delete(name)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows {
    //! Windows Credential Manager. Each FFI call is in its own `unsafe`
    //! block with the invariants it relies on.

    use super::{KeyStore, KeystoreError};
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
    use windows_sys::Win32::Security::Credentials::{
        CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree,
        CredReadW, CredWriteW,
    };
    use zeroize::Zeroizing;

    /// Generic credentials named `{prefix}/{name}`.
    #[derive(Debug, Clone)]
    pub struct CredentialManager {
        prefix: String,
    }

    /// The largest blob Credential Manager stores (CRED_MAX_CREDENTIAL_BLOB_SIZE).
    const MAX_BLOB: usize = 5 * 512;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    impl CredentialManager {
        /// `prefix` namespaces every credential, e.g. `6529-client/default`.
        pub fn new(prefix: &str) -> CredentialManager {
            CredentialManager {
                prefix: prefix.to_string(),
            }
        }

        /// Credentials named exactly as given, with no prefix.
        pub fn exact() -> CredentialManager {
            CredentialManager {
                prefix: String::new(),
            }
        }

        fn target(&self, name: &str) -> Vec<u16> {
            if self.prefix.is_empty() {
                wide(name)
            } else {
                wide(&format!("{}/{}", self.prefix, name))
            }
        }
    }

    impl KeyStore for CredentialManager {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
            let target = self.target(name);
            let mut cred: *mut CREDENTIALW = ptr::null_mut();
            // SAFETY: `target` is a NUL-terminated UTF-16 string that outlives
            // the call; `cred` is a valid out-pointer.
            let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred) };
            if ok == 0 {
                // SAFETY: reads the calling thread's last-error value.
                let err = unsafe { GetLastError() };
                return if err == ERROR_NOT_FOUND {
                    Ok(None)
                } else {
                    Err(KeystoreError(format!("CredReadW failed ({err})")))
                };
            }
            // SAFETY: on success `cred` points to a CREDENTIALW allocated by
            // the system whose blob is `CredentialBlobSize` bytes at
            // `CredentialBlob` (or null when empty). We copy it out, then free
            // the allocation exactly once.
            let secret = unsafe {
                let c = &*cred;
                let len = c.CredentialBlobSize as usize;
                let bytes = if c.CredentialBlob.is_null() || len == 0 {
                    Vec::new()
                } else {
                    std::slice::from_raw_parts(c.CredentialBlob, len).to_vec()
                };
                // Wipe the system's copy before freeing it.
                if !c.CredentialBlob.is_null() {
                    std::ptr::write_bytes(c.CredentialBlob, 0, len);
                }
                CredFree(cred.cast());
                Zeroizing::new(bytes)
            };
            Ok(Some(secret))
        }

        fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeystoreError> {
            if secret.len() > MAX_BLOB {
                return Err(KeystoreError("secret too large".into()));
            }
            let target = self.target(name);
            let user = wide("6529-client");
            let mut blob = Zeroizing::new(secret.to_vec());
            // SAFETY: all-zero is a valid CREDENTIALW (null pointers, zero sizes).
            let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
            cred.Type = CRED_TYPE_GENERIC;
            cred.TargetName = target.as_ptr().cast_mut();
            cred.UserName = user.as_ptr().cast_mut();
            cred.CredentialBlobSize = blob.len() as u32;
            cred.CredentialBlob = blob.as_mut_ptr();
            cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
            // SAFETY: every pointer in `cred` refers to a live buffer
            // (`target`, `user`, `blob`) that outlives the call; the system
            // copies them.
            let ok = unsafe { CredWriteW(&cred, 0) };
            if ok == 0 {
                // SAFETY: reads the calling thread's last-error value.
                let err = unsafe { GetLastError() };
                return Err(KeystoreError(format!("CredWriteW failed ({err})")));
            }
            Ok(())
        }

        fn delete(&self, name: &str) -> Result<(), KeystoreError> {
            let target = self.target(name);
            // SAFETY: `target` is a NUL-terminated UTF-16 string that outlives the call.
            let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
            if ok == 0 {
                // SAFETY: reads the calling thread's last-error value.
                let err = unsafe { GetLastError() };
                if err != ERROR_NOT_FOUND {
                    return Err(KeystoreError(format!("CredDeleteW failed ({err})")));
                }
            }
            Ok(())
        }
    }
}

/// The OS keystore for entries under `prefix` (for example
/// `6529-client/default`): Credential Manager on Windows, the login
/// Keychain on macOS, the Secret Service on Linux. On Linux the Secret
/// Service is checked first, so a machine without one (a headless server)
/// gets a clear error here rather than at the first key.
pub fn os_keystore(prefix: &str) -> Result<Box<dyn KeyStore>, KeystoreError> {
    #[cfg(windows)]
    {
        Ok(Box::new(CredentialManager::new(prefix)))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(Keychain::new(prefix)?))
    }
    #[cfg(target_os = "linux")]
    {
        let s = SecretService::new(prefix)?;
        s.check_available()?;
        Ok(Box::new(s))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = prefix;
        Err(KeystoreError(
            "no OS keystore adapter on this platform; use --keystore memory for tests".into(),
        ))
    }
}

/// The OS credential store with entries named exactly, no prefix: where a
/// tool outside this client keeps a credential, such as the staging probe
/// wallet (`--wallet-credential`). Windows: Credential Manager target =
/// name. macOS: Keychain service = name, account `6529-client`. Linux:
/// Secret Service attributes application `6529-client`, service = name,
/// account `6529-client`.
pub fn os_credentials() -> Result<Box<dyn KeyStore>, KeystoreError> {
    #[cfg(windows)]
    {
        Ok(Box::new(CredentialManager::exact()))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(Keychain::exact()))
    }
    #[cfg(target_os = "linux")]
    {
        let s = SecretService::exact()?;
        s.check_available()?;
        Ok(Box::new(s))
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        Err(KeystoreError(
            "no OS credential store on this platform".into(),
        ))
    }
}

/// The account of exactly named entries on macOS and Linux.
#[cfg(any(target_os = "macos", target_os = "linux"))]
const EXACT_ACCOUNT: &str = "6529-client";

/// Names the command-line keystores accept: letters, digits and `._/-`, so
/// no name can be read as an option or a second argument.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn plain_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
}

/// The command-line keystores keep text: secrets go in as lower-case hex.
#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn secret_to_hex(secret: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(secret.len() * 2));
    for b in secret {
        out.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    out
}

#[cfg(any(target_os = "macos", target_os = "linux", test))]
fn secret_from_hex(text: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let t: &[u8] = text.trim_ascii();
    // An operator may store a key as 0x-prefixed hex text.
    let t = t
        .strip_prefix(b"0x")
        .or_else(|| t.strip_prefix(b"0X"))
        .unwrap_or(t);
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    if !t.len().is_multiple_of(2) {
        return Err(KeystoreError("a stored secret is not hex text".into()));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(t.len() / 2));
    for pair in t.chunks_exact(2) {
        match (digit(pair[0]), digit(pair[1])) {
            (Some(h), Some(l)) => out.push(h << 4 | l),
            _ => return Err(KeystoreError("a stored secret is not hex text".into())),
        }
    }
    Ok(out)
}

/// Runs a keystore command: the secret, if any, on its stdin; returns its
/// exit code and stdout. stderr is returned for the caller to classify; it
/// never holds the secret.
#[cfg(any(target_os = "macos", target_os = "linux"))]
type ToolOutput = (Option<i32>, Zeroizing<Vec<u8>>, String);

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_tool(
    program: &str,
    args: &[&str],
    input: Option<&[u8]>,
    env: &[(&str, &str)],
) -> Result<ToolOutput, KeystoreError> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| KeystoreError(format!("{program}: {e}")))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| KeystoreError(format!("{program}: no stdin")))?;
        if let Some(bytes) = input {
            stdin
                .write_all(bytes)
                .map_err(|e| KeystoreError(format!("{program}: {e}")))?;
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| KeystoreError(format!("{program}: {e}")))?;
    Ok((
        out.status.code(),
        Zeroizing::new(out.stdout),
        String::from_utf8_lossy(&out.stderr).trim().to_string(),
    ))
}

#[cfg(target_os = "macos")]
pub use macos::Keychain;

#[cfg(target_os = "macos")]
mod macos {
    //! The macOS login Keychain, through `/usr/bin/security` (generic
    //! passwords: service = the prefix, account = the entry name). The
    //! secret never appears in an argument list: it is written on stdin to
    //! `security -i`, and read back from `find-generic-password -w`'s stdout.

    use super::{
        EXACT_ACCOUNT, KeyStore, KeystoreError, plain_name, run_tool, secret_from_hex,
        secret_to_hex,
    };
    use zeroize::Zeroizing;

    const SECURITY: &str = "/usr/bin/security";
    /// `security`'s exit code for "the specified item could not be found".
    const NOT_FOUND: i32 = 44;

    /// Generic passwords whose service is the prefix.
    #[derive(Debug, Clone)]
    pub struct Keychain {
        /// `None`: entries named exactly (service = name).
        service: Option<String>,
    }

    impl Keychain {
        pub fn new(prefix: &str) -> Result<Keychain, KeystoreError> {
            if !plain_name(prefix) {
                return Err(KeystoreError("keychain service name is not plain".into()));
            }
            Ok(Keychain {
                service: Some(prefix.to_string()),
            })
        }

        /// Entries named exactly: service = name, account `6529-client`.
        pub fn exact() -> Keychain {
            Keychain { service: None }
        }

        /// The (service, account) of an entry.
        fn item<'a>(&'a self, name: &'a str) -> Result<(&'a str, &'a str), KeystoreError> {
            if !plain_name(name) {
                return Err(KeystoreError("keychain entry name is not plain".into()));
            }
            Ok(match &self.service {
                Some(service) => (service.as_str(), name),
                None => (name, EXACT_ACCOUNT),
            })
        }
    }

    impl KeyStore for Keychain {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
            let (service, account) = self.item(name)?;
            let (code, out, err) = run_tool(
                SECURITY,
                &["find-generic-password", "-s", service, "-a", account, "-w"],
                None,
                &[],
            )?;
            match code {
                Some(0) => secret_from_hex(&out).map(Some),
                Some(NOT_FOUND) => Ok(None),
                _ => Err(KeystoreError(format!("Keychain read failed: {err}"))),
            }
        }

        fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeystoreError> {
            let (service, account) = self.item(name)?;
            let hex = secret_to_hex(secret);
            // One interactive command on stdin; -U replaces an existing item.
            let mut line = Zeroizing::new(String::new());
            line.push_str("add-generic-password -U -l 6529-client -s ");
            line.push_str(service);
            line.push_str(" -a ");
            line.push_str(account);
            line.push_str(" -w ");
            line.push_str(&hex);
            line.push('\n');
            let (code, _, err) = run_tool(SECURITY, &["-i"], Some(line.as_bytes()), &[])?;
            if code == Some(0) && err.is_empty() {
                Ok(())
            } else {
                Err(KeystoreError(format!("Keychain write failed: {err}")))
            }
        }

        fn delete(&self, name: &str) -> Result<(), KeystoreError> {
            let (service, account) = self.item(name)?;
            let (code, _, err) = run_tool(
                SECURITY,
                &["delete-generic-password", "-s", service, "-a", account],
                None,
                &[],
            )?;
            match code {
                Some(0) | Some(NOT_FOUND) => Ok(()),
                _ => Err(KeystoreError(format!("Keychain delete failed: {err}"))),
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::SecretService;

#[cfg(target_os = "linux")]
mod linux {
    //! The freedesktop Secret Service (GNOME Keyring, KWallet, KeePassXC...)
    //! on the D-Bus session bus, through libsecret's `secret-tool`. Items carry
    //! the attributes application = 6529-client, service = the prefix,
    //! account = the entry name. The secret is written on stdin to `store`
    //! and read back from `lookup`'s stdout, never in an argument list.

    use super::{
        EXACT_ACCOUNT, KeyStore, KeystoreError, plain_name, run_tool, secret_from_hex,
        secret_to_hex,
    };
    use zeroize::Zeroizing;

    const APP: &str = "6529-client";
    /// Where distributions install `secret-tool` (package libsecret-tools or
    /// libsecret). Fixed paths, never a PATH lookup.
    const TOOLS: [&str; 2] = ["/usr/bin/secret-tool", "/usr/local/bin/secret-tool"];

    /// Secret Service items for one prefix.
    #[derive(Debug, Clone)]
    pub struct SecretService {
        /// `None`: entries named exactly (service = name).
        service: Option<String>,
        tool: &'static str,
        /// Environment for secret-tool (tests point it at a missing bus).
        env: Vec<(String, String)>,
    }

    /// Why the Secret Service cannot be used, in words a person can act on.
    fn unavailable(detail: &str) -> KeystoreError {
        KeystoreError(format!(
            "no Linux Secret Service is available ({detail}). Run inside a desktop session with \
             GNOME Keyring, KWallet or another Secret Service provider, or for tests start one \
             with dbus-run-session and gnome-keyring-daemon, or use --keystore memory"
        ))
    }

    impl SecretService {
        pub fn new(prefix: &str) -> Result<SecretService, KeystoreError> {
            if !plain_name(prefix) {
                return Err(KeystoreError("secret service name is not plain".into()));
            }
            Self::with_service(Some(prefix.to_string()))
        }

        /// Entries named exactly: service = name, account `6529-client`.
        pub fn exact() -> Result<SecretService, KeystoreError> {
            Self::with_service(None)
        }

        fn with_service(service: Option<String>) -> Result<SecretService, KeystoreError> {
            let tool = TOOLS
                .into_iter()
                .find(|p| std::path::Path::new(p).is_file())
                .ok_or_else(|| {
                    unavailable("secret-tool is not installed: install libsecret-tools")
                })?;
            Ok(SecretService {
                service,
                tool,
                env: Vec::new(),
            })
        }

        /// Tests: secret-tool talks to `bus` only, with no fallback.
        #[cfg(test)]
        pub(super) fn with_bus(mut self, bus: &str, runtime_dir: &str) -> SecretService {
            self.env = vec![
                ("DBUS_SESSION_BUS_ADDRESS".into(), bus.into()),
                ("XDG_RUNTIME_DIR".into(), runtime_dir.into()),
            ];
            self
        }

        /// Tests: `tool` stands in for secret-tool.
        #[cfg(test)]
        pub(super) fn with_tool(tool: &'static str) -> SecretService {
            SecretService {
                service: Some("6529-client-test".into()),
                tool,
                env: Vec::new(),
            }
        }

        /// A provider that answers on the session bus: a lookup of an entry
        /// that does not exist must come back clean. libsecret finds the bus
        /// itself (DBUS_SESSION_BUS_ADDRESS, or the systemd user bus), so
        /// there is no guessing from the environment here.
        pub fn check_available(&self) -> Result<(), KeystoreError> {
            self.get(".availability-check").map(|_| ())
        }

        fn attrs<'a>(&'a self, name: &'a str) -> Result<[&'a str; 6], KeystoreError> {
            if !plain_name(name) {
                return Err(KeystoreError("secret entry name is not plain".into()));
            }
            let (service, account) = match &self.service {
                Some(service) => (service.as_str(), name),
                None => (name, EXACT_ACCOUNT),
            };
            Ok(["application", APP, "service", service, "account", account])
        }

        fn run(
            &self,
            args: &[&str],
            input: Option<&[u8]>,
        ) -> Result<super::ToolOutput, KeystoreError> {
            let env: Vec<(&str, &str)> = self
                .env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            run_tool(self.tool, args, input, &env)
        }

        /// `None` only if the service holds no such item. A lookup answers a
        /// dismissed unlock prompt as it answers a missing item, and a caller
        /// that took a locked key for a missing one would replace it. A
        /// search lists locked items too, and never prompts.
        fn absent(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
            let mut args = vec!["search"];
            args.extend(self.attrs(name)?);
            let (code, out, err) = self.run(&args, None)?;
            match code {
                Some(0 | 1) if out.trim_ascii().is_empty() && err.is_empty() => Ok(None),
                Some(0) if !out.trim_ascii().is_empty() => Err(KeystoreError(
                    "the keyring is locked: unlock it and try again. The stored key was not changed"
                        .into(),
                )),
                _ => Err(Self::failed("search", &err)),
            }
        }

        fn failed(what: &str, err: &str) -> KeystoreError {
            if err.contains("org.freedesktop.secrets")
                || err.contains("D-Bus")
                || err.contains("DBus")
                || err.contains("dbus")
                || err.contains("Could not connect")
                || err.contains("Cannot autolaunch")
            {
                unavailable(err)
            } else {
                KeystoreError(format!("Secret Service {what} failed: {err}"))
            }
        }
    }

    impl KeyStore for SecretService {
        fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeystoreError> {
            let mut args = vec!["lookup"];
            args.extend(self.attrs(name)?);
            let (code, out, err) = self.run(&args, None)?;
            match code {
                // An empty answer is no item too: nothing here stores empty secrets.
                Some(0) if out.trim_ascii().is_empty() => self.absent(name),
                Some(0) => secret_from_hex(&out).map(Some),
                // No item, or one the user did not unlock: both exit 1 with
                // nothing on stderr.
                Some(1) if err.is_empty() => self.absent(name),
                _ => Err(Self::failed("read", &err)),
            }
        }

        fn put(&self, name: &str, secret: &[u8]) -> Result<(), KeystoreError> {
            let label = match &self.service {
                Some(service) => format!("{APP} {service}/{name}"),
                None => format!("{APP} {name}"),
            };
            let mut args = vec!["store", "--label", label.as_str()];
            args.extend(self.attrs(name)?);
            let hex = secret_to_hex(secret);
            let (code, _, err) = self.run(&args, Some(hex.as_bytes()))?;
            if code == Some(0) {
                Ok(())
            } else {
                Err(Self::failed("write", &err))
            }
        }

        fn delete(&self, name: &str) -> Result<(), KeystoreError> {
            let mut args = vec!["clear"];
            args.extend(self.attrs(name)?);
            let (code, _, err) = self.run(&args, None)?;
            match code {
                Some(0) => Ok(()),
                Some(1) if err.is_empty() => Ok(()),
                _ => Err(Self::failed("delete", &err)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_round_trip() {
        let ks = MemoryKeyStore::default();
        assert_eq!(ks.get("a").unwrap(), None);
        ks.put("a", b"secret").unwrap();
        assert_eq!(
            ks.get("a").unwrap().as_deref().map(Vec::as_slice),
            Some(&b"secret"[..])
        );
        ks.delete("a").unwrap();
        ks.delete("a").unwrap();
        assert_eq!(ks.get("a").unwrap(), None);
    }

    #[test]
    fn external_wallet_is_read_only_hex_text() {
        let creds = MemoryKeyStore::default();
        // A public test key (Hardhat account 0), stored as .NET writes it: UTF-16LE text.
        let text = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
        let utf16: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        creds.put("probe-wallet", &utf16).unwrap();
        let ks = ExternalWallet {
            base: Box::new(MemoryKeyStore::default()),
            credentials: Box::new(creds),
            target: "probe-wallet".into(),
        };
        let keys = crate::keys::Keys::load_or_create(&ks).unwrap();
        assert_eq!(
            client_codec::eth::lower(&keys.wallet.address()),
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
        assert!(ks.put(crate::keys::WALLET_ENTRY, &[1; 32]).is_err());
        assert!(ks.delete(crate::keys::WALLET_ENTRY).is_err());
        assert!(decode_hex_key_text(b"0x1234").is_none());
        // A store that returns the raw 32-byte key works too.
        let raw = MemoryKeyStore::default();
        raw.put(
            "probe-wallet",
            &decode_hex_key_text(text.as_bytes()).unwrap()[..],
        )
        .unwrap();
        let ks2 = ExternalWallet {
            base: Box::new(MemoryKeyStore::default()),
            credentials: Box::new(raw),
            target: "probe-wallet".into(),
        };
        assert_eq!(
            crate::keys::Keys::load_or_create(&ks2)
                .unwrap()
                .wallet
                .address(),
            keys.wallet.address()
        );
        assert!(decode_hex_key_text(text.as_bytes()).is_some(), "UTF-8 too");
    }

    /// Writes, reads and deletes one throwaway credential in the real
    /// Credential Manager of the user running the tests.
    #[cfg(windows)]
    #[test]
    fn credential_manager_round_trip() {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let ks = CredentialManager::new(&format!(
            "6529-client-test/{}",
            client_codec::hex::encode(&nonce)
        ));
        assert_eq!(ks.get("k").unwrap(), None);
        ks.put("k", &[1, 2, 3, 0, 255]).unwrap();
        assert_eq!(
            ks.get("k").unwrap().as_deref().map(Vec::as_slice),
            Some(&[1u8, 2, 3, 0, 255][..])
        );
        ks.delete("k").unwrap();
        assert_eq!(ks.get("k").unwrap(), None);
    }
    #[test]
    fn command_line_names_and_hex() {
        for ok in [
            "6529-client/default",
            "wallet-secp256k1",
            "a.b_c",
            ".availability-check",
        ] {
            assert!(plain_name(ok), "{ok}");
        }
        for bad in ["", "-w", "a b", "a;b", "a\nb", "a\"b", "\u{e9}"] {
            assert!(!plain_name(bad), "{bad:?}");
        }
        let secret = [0u8, 1, 0x7f, 0x80, 0xff];
        let hex = secret_to_hex(&secret);
        assert_eq!(hex.as_str(), "00017f80ff");
        assert_eq!(secret_from_hex(b"00017F80ff\n").unwrap().as_slice(), secret);
        assert_eq!(secret_from_hex(b"0x00017f80ff").unwrap().as_slice(), secret);
        assert!(secret_from_hex(b"abc").is_err());
        assert!(secret_from_hex(b"zz").is_err());
    }

    /// The real Secret Service, when one runs on the session bus (inside
    /// dbus-run-session with gnome-keyring-daemon, as scripts/
    /// with-secret-service.sh starts it). SECRET_SERVICE_REQUIRED=1 makes a
    /// missing one a failure instead of a skip.
    #[cfg(target_os = "linux")]
    #[test]
    fn secret_service_round_trip() {
        let _turn = crate::one_at_a_time();
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let prefix = format!("6529-client-test/{}", client_codec::hex::encode(&nonce));
        let ks = match os_keystore(&prefix) {
            Ok(ks) => ks,
            Err(e) if std::env::var("SECRET_SERVICE_REQUIRED").as_deref() != Ok("1") => {
                eprintln!("Secret Service test skipped: {e}");
                return;
            }
            Err(e) => panic!("{e}"),
        };
        assert_eq!(ks.get("k").unwrap(), None);
        ks.put("k", &[1, 2, 3, 0, 255]).unwrap();
        assert_eq!(
            ks.get("k").unwrap().as_deref().map(Vec::as_slice),
            Some(&[1u8, 2, 3, 0, 255][..])
        );
        ks.put("k", &[9; 32]).unwrap();
        assert_eq!(
            ks.get("k").unwrap().as_deref().map(Vec::as_slice),
            Some(&[9u8; 32][..])
        );
        ks.delete("k").unwrap();
        ks.delete("k").unwrap();
        assert_eq!(ks.get("k").unwrap(), None);
    }

    /// A dismissed unlock prompt must not read as "no key", or the next step
    /// would create a new wallet over the locked one. The script answers as
    /// secret-tool 0.21.4 does with GNOME Keyring 46.1.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_locked_key_is_an_error_and_is_never_replaced() {
        let _turn = crate::one_at_a_time();
        use std::os::unix::fs::PermissionsExt;
        for locked in [true, false] {
            let dir = std::env::temp_dir().join(format!(
                "client-signer-locked-{}-{locked}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let found = if locked {
                "echo '[/1]'; echo 'secret-tool: Cannot get secret of a locked object' >&2"
            } else {
                ":"
            };
            let tool = dir.join("secret-tool");
            std::fs::write(
                &tool,
                format!(
                    "#!/bin/sh\ncase $1 in\nlookup) exit 1;;\nsearch) {found};;\n\
                     store) cat > /dev/null; echo x >> '{}/stored';;\nesac\n",
                    dir.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
            let ks = SecretService::with_tool(tool.to_str().unwrap().to_string().leak());
            let created = crate::keys::Keys::load_or_create(&ks)
                .unwrap_err()
                .to_string();
            let stored = dir.join("stored").exists();
            if locked {
                assert!(!stored, "a new key was stored over the locked one");
                assert!(created.contains("locked"), "{created}");
                assert!(ks.get("wallet").is_err());
            } else {
                assert!(stored, "a missing key is created");
                assert_eq!(ks.get("wallet").unwrap(), None);
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// With no bus to reach, the Secret Service is refused with a clear error.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_session_bus_is_a_clear_error() {
        let _turn = crate::one_at_a_time();
        let Ok(s) = SecretService::new("6529-client-test/none") else {
            return; // secret-tool is not installed: that error is covered by new()
        };
        let s = s.with_bus(
            "unix:path=/nonexistent/6529-client-test/bus",
            "/nonexistent/6529-client-test",
        );
        let e = s.check_available().unwrap_err().to_string();
        assert!(e.contains("no Linux Secret Service"), "{e}");
    }

    /// Exactly named credentials (the staging probe wallet's path) in the
    /// real Secret Service, read through ExternalWallet as the signer does.
    #[cfg(target_os = "linux")]
    #[test]
    fn exact_credentials_feed_an_external_wallet() {
        let _turn = crate::one_at_a_time();
        let creds = match os_credentials() {
            Ok(c) => c,
            Err(e) if std::env::var("SECRET_SERVICE_REQUIRED").as_deref() != Ok("1") => {
                eprintln!("Secret Service test skipped: {e}");
                return;
            }
            Err(e) => panic!("{e}"),
        };
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let target = format!(
            "6529-client-test-wallet-{}",
            client_codec::hex::encode(&nonce)
        );
        // Hardhat's public test account 0, never a real key.
        let key = client_codec::hex::decode(
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        )
        .unwrap();
        creds.put(&target, &key).unwrap();
        let ks = ExternalWallet {
            base: Box::new(MemoryKeyStore::default()),
            credentials: os_credentials().unwrap(),
            target: target.clone(),
        };
        let keys = crate::keys::Keys::load_or_create(&ks).unwrap();
        assert_eq!(
            client_codec::eth::lower(&keys.wallet.address()),
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
        creds.delete(&target).unwrap();
    }

    /// The real login Keychain of the user running the tests (macOS only).
    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_round_trip() {
        let _turn = crate::one_at_a_time();
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let ks = os_keystore(&format!(
            "6529-client-test/{}",
            client_codec::hex::encode(&nonce)
        ))
        .unwrap();
        assert_eq!(ks.get("k").unwrap(), None);
        ks.put("k", &[1, 2, 3, 0, 255]).unwrap();
        assert_eq!(
            ks.get("k").unwrap().as_deref().map(Vec::as_slice),
            Some(&[1u8, 2, 3, 0, 255][..])
        );
        ks.put("k", &[9; 32]).unwrap();
        assert_eq!(
            ks.get("k").unwrap().as_deref().map(Vec::as_slice),
            Some(&[9u8; 32][..])
        );
        ks.delete("k").unwrap();
        ks.delete("k").unwrap();
        assert_eq!(ks.get("k").unwrap(), None);
    }
}
