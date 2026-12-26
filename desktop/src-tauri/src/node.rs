//! Fixed native CLI delegation. Raw provider/CLI output never crosses the UI boundary.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    path::{Component, Path, PathBuf},
    process::Stdio,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, ChildStdin, Command},
    sync::{Mutex, Notify},
};

const COORDINATOR: &str = "https://network.scarlett.ai";
const VERIFIER: &str = "verifier.scarlett.ai:7047";
const CLI_VERSION: &str = "codex-cli 0.159.2";
const OUTPUT_LIMIT: usize = 65536;
// X writes verify the new session and any unknown legacy identities under one
// 30-second CLI budget. Leave time for private storage and the acknowledgement.
const X_ACCOUNT_WRITE_TIMEOUT: u64 = 45;
/// The node's durable keyed-relay halt marker (worker.RelayHaltFile). It exists
/// from the moment the node catches its verifier misusing an X session until
/// `scarlett-node relay-resume` removes it. A node from 0.1.20 on also removes
/// one written by 0.1.19 or earlier when it starts: those never proved misuse.
const RELAY_HALT_FILE: &str = "relay-halt";
/// The text 0.1.19 and earlier wrote in every relay-halt marker
/// (worker.legacyRelayMisuseMarker). The node no longer halts on it, so the
/// app shows no halt for it either, even before the node has removed it.
const LEGACY_RELAY_HALT: &str = "verifier misused this node's X session";

#[derive(Clone)]
struct Endpoints {
    coordinator: String,
    verifier: String,
    verifier_ca: Option<PathBuf>,
    coordinator_ca: Option<PathBuf>,
}
impl Default for Endpoints {
    fn default() -> Self {
        Self {
            coordinator: COORDINATOR.into(),
            verifier: VERIFIER.into(),
            verifier_ca: None,
            coordinator_ca: None,
        }
    }
}
impl Endpoints {
    fn resolve(
        debug: bool,
        coordinator: Option<&str>,
        verifier: Option<&str>,
        ca: Option<&Path>,
        coordinator_ca: Option<&Path>,
    ) -> Result<Self> {
        if !debug {
            return Ok(Self::default());
        }
        let mut out = Self::default();
        if let Some(raw) = coordinator {
            let url = tauri::Url::parse(raw).map_err(|_| Error::InvalidInput)?;
            let loopback = url.host_str().is_some_and(|h| {
                h == "localhost"
                    || h.trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if !loopback
                || url.scheme() != "https"
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
                || url.port().is_none_or(|p| p < 1024)
            {
                return Err(Error::InvalidInput);
            }
            let ca = coordinator_ca.ok_or(Error::InvalidInput)?;
            if !ca.is_absolute() || !regular(ca) {
                return Err(Error::InvalidInput);
            }
            out.coordinator_ca = Some(ca.to_path_buf());
            out.coordinator = raw.trim_end_matches('/').to_owned();
        } else if coordinator_ca.is_some() {
            return Err(Error::InvalidInput);
        }
        if let Some(raw) = verifier {
            let address: std::net::SocketAddr = raw.parse().map_err(|_| Error::InvalidInput)?;
            if !address.ip().is_loopback() || address.port() < 1024 {
                return Err(Error::InvalidInput);
            }
            out.verifier = raw.into();
            // Local verifier still needs an explicitly trusted TLS CA; no plaintext flag.
            let ca = ca.ok_or(Error::InvalidInput)?;
            if !ca.is_absolute() || !regular(ca) {
                return Err(Error::InvalidInput);
            }
            out.verifier_ca = Some(ca.to_path_buf());
        } else if ca.is_some() {
            return Err(Error::InvalidInput);
        }
        Ok(out)
    }
}

#[path = "connections.rs"]
pub mod connections;

#[derive(Clone, Serialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    InvalidInput,
    RuntimeUnavailable,
    AccountsUnavailable,
    AccountLimit,
    DuplicateAccount,
    IdentityMismatch,
    CliUnavailable,
    CommandFailed,
    CommandTimeout,
    AlreadyRunning,
    NotPaired,
    LoginBusy,
    LoginFailed,
    ClaudeUnavailable,
    ClaudeLoginFailed,
    ApiUnavailable,
    ApiNotReady,
    ApiPortInUse,
    ApiProcessExited,
    ModeConflict,
    AutostartUnavailable,
    PrivateStorageUnavailable,
    BrowserProtected,
    BrowserBusy,
    BrowserInvalid,
    BrowserNoXSession,
    BrowserAmbiguous,
    BrowserUnsupported,
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct BrowserProfile {
    pub id: String,
    pub browser: String,
    pub label: String,
}

fn browser_profile_id(id: &str) -> bool {
    ["chrome_", "firefox_", "safari_"].iter().any(|prefix| {
        id.strip_prefix(prefix).is_some_and(|hash| {
            hash.len() == 32
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    })
}

fn browser_import_error(raw: &[u8]) -> Error {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Failure {
        status: String,
        code: String,
    }
    let Ok(failure) = serde_json::from_slice::<Failure>(raw) else {
        return Error::CommandFailed;
    };
    if failure.status != "error" {
        return Error::CommandFailed;
    }
    match failure.code.as_str() {
        "duplicate_account" => Error::DuplicateAccount,
        "identity_mismatch" => Error::IdentityMismatch,
        "browser_protected" => Error::BrowserProtected,
        "browser_busy" => Error::BrowserBusy,
        "browser_invalid" => Error::BrowserInvalid,
        "browser_no_x_session" => Error::BrowserNoXSession,
        "browser_ambiguous" => Error::BrowserAmbiguous,
        "browser_unsupported" => Error::BrowserUnsupported,
        _ => Error::CommandFailed,
    }
}

fn browser_profile_projection(raw: &[u8]) -> Result<Vec<BrowserProfile>> {
    let profiles: Vec<BrowserProfile> =
        serde_json::from_slice(raw).map_err(|_| Error::CommandFailed)?;
    if profiles.len() > 48
        || profiles.iter().any(|p| {
            !browser_profile_id(&p.id)
                || !matches!(p.browser.as_str(), "chrome" | "firefox" | "safari")
                || !p.id.starts_with(&format!("{}_", p.browser))
                || p.label.is_empty()
                || p.label.len() > 100
                || p.label.chars().any(char::is_control)
        })
    {
        return Err(Error::CommandFailed);
    }
    Ok(profiles)
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Account {
    pub id: String,
    pub service: String,
    pub concurrency: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}
#[derive(Clone, Serialize, Default)]
pub struct Snapshot {
    pub local_api: crate::local_api::Snapshot,
    pub runtime_available: bool,
    pub accounts_available: bool,
    pub helper_available: bool,
    pub codex_login_available: bool,
    pub paired: bool,
    pub supervised: bool,
    pub login_pending: bool,
    pub login_error: Option<Error>,
    pub observation: Option<Value>,
    pub accounts: Vec<Account>,
    /// Whether the saved relay halt is still on disk. With the status's
    /// `relay_halted`, this tells a pending resume (marker gone, node not yet
    /// caught up) from a halt nobody has resumed.
    pub relay_halt_marker: bool,
    /// The saved "Serve web pages" setting. Web needs no provider account, so
    /// with it on the node may start with none.
    pub web_enabled: bool,
    /// The running node was started with the other web setting; it changes
    /// on the next Stop and Start.
    pub web_restart_pending: bool,
    /// Whether a node this app starts with web runs the hidden browser tier,
    /// so a stopped node's dashboard can say so.
    pub web_browser: bool,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct XLoginStatus {
    pub status: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub challenge_id: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub retry_after: i64,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct RedditLoginStatus {
    pub status: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub challenge_id: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub retry_after: i64,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct RedditBatchAccount {
    pub id: String,
    pub state: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub error_code: String,
    #[serde(default)]
    pub challenge_id: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub expires_at: String,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct RedditBatchResponse {
    pub status: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub current_id: String,
    #[serde(default)]
    pub accounts: Vec<RedditBatchAccount>,
}
struct XLogin {
    reddit: bool,
    child: Child,
    id: String,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RedditLoginMode {
    Single,
    Batch,
}
struct RedditLoginSlot {
    mode: RedditLoginMode,
    in_flight: bool,
    child: Option<XLogin>,
}
/// Clears a parked Reddit sign-in whose helper has exited, killed or crashed.
/// Its reddit-login.lock went with the process, so the slot must not go on
/// holding updates and later sign-ins. An in-flight slot is left alone: its
/// exchange owns the child and clears the slot when the read fails.
fn reap_exited_reddit_login(slot: &mut Option<RedditLoginSlot>) {
    let exited = slot.as_mut().is_some_and(|s| {
        !s.in_flight
            && s.child.as_mut().is_some_and(|p| matches!(p.child.try_wait(), Ok(Some(_))))
    });
    if exited {
        *slot = None;
    }
}
fn reddit_login_projection(raw: &[u8]) -> Result<RedditLoginStatus> {
    let result: RedditLoginStatus =
        serde_json::from_slice(raw).map_err(|_| Error::CommandFailed)?;
    if !matches!(
        result.status.as_str(),
        "pending" | "updated" | "cancelled" | "error"
    ) || (!result.id.is_empty() && !valid_id(&result.id))
        || (!result.username.is_empty() && !reddit_username(&result.username))
        || result.challenge_id.len() > 256
        || result.method.len() > 120
        || result.expires_at.len() > 40
        || result.retry_after < 0
        || result.retry_after > 86400
        || [
            &result.challenge_id,
            &result.method,
            &result.expires_at,
            &result.code,
        ]
        .iter()
        .any(|s| s.chars().any(char::is_control))
    {
        return Err(Error::CommandFailed);
    }
    Ok(result)
}
fn reddit_batch_projection(raw: &[u8]) -> Result<RedditBatchResponse> {
    let result: RedditBatchResponse =
        serde_json::from_slice(raw).map_err(|_| Error::CommandFailed)?;
    if !matches!(
        result.status.as_str(),
        "idle" | "active" | "challenge" | "completed" | "cancelled" | "error"
    ) || (!result.current_id.is_empty() && !valid_id(&result.current_id))
        || result.accounts.len() > 100
    {
        return Err(Error::CommandFailed);
    }
    for a in &result.accounts {
        if !valid_id(&a.id)
            || !matches!(
                a.state.as_str(),
                "pending" | "challenge" | "success" | "failed"
            )
            || (!a.username.is_empty() && !reddit_username(&a.username))
            || a.challenge_id.len() > 256
            || a.method.len() > 120
            || a.expires_at.len() > 40
        {
            return Err(Error::CommandFailed);
        }
    }
    Ok(result)
}
fn x_login_projection(raw: &[u8]) -> Result<XLoginStatus> {
    let result: XLoginStatus = serde_json::from_slice(raw).map_err(|_| Error::CommandFailed)?;
    if !matches!(
        result.status.as_str(),
        "pending" | "updated" | "cancelled" | "error"
    ) || (!result.id.is_empty() && !valid_id(&result.id))
        || result.challenge_id.len() > 256
        || result.method.len() > 120
        || result.destination.len() > 120
        || result.expires_at.len() > 40
        || result.retry_after < 0
        || result.retry_after > 86400
        || [
            &result.challenge_id,
            &result.method,
            &result.destination,
            &result.expires_at,
        ]
        .iter()
        .any(|s| s.chars().any(char::is_control))
        || (!result.code.is_empty()
            && !matches!(
                result.code.as_str(),
                "restart_login"
                    | "invalid_input"
                    | "login_busy"
                    | "private_storage_unavailable"
                    | "accounts_unavailable"
                    | "route_unavailable"
                    | "route_conflict"
                    | "full"
                    | "login_failed"
                    | "cooldown"
                    | "verification_failed"
                    | "account_changed"
                    | "duplicate_account"
                    | "identity_mismatch"
                    | "runtime_unavailable"
            ))
    {
        return Err(Error::CommandFailed);
    }
    Ok(result)
}
struct Login {
    child: Child,
    id: String,
    concurrency: u8,
    home: PathBuf,
    started: Instant,
}
/// A line the app writes on the supervised node's owner pipe: the device is
/// about to sleep, or has woken. The node ignores lines it does not know;
/// only the pipe's EOF asks it to drain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerCommand {
    Sleep,
    Wake,
}
impl OwnerCommand {
    fn line(self) -> &'static [u8] {
        match self {
            Self::Sleep => b"sleep\n",
            Self::Wake => b"wake\n",
        }
    }
}
/// The longest an owner line may take to reach the node.
const OWNER_LINE_TIMEOUT: Duration = Duration::from_millis(250);
pub struct Node {
    pub state: PathBuf,
    endpoints: Endpoints,
    binary: PathBuf,
    helper: PathBuf,
    codex_binary: PathBuf,
    running: Mutex<Option<Child>>,
    /// The supervised node's owner pipe, its stdin. It is kept apart from
    /// the child so a sleep or wake line never waits behind a stop that is
    /// waiting for accepted work. Its EOF asks the node to drain.
    owner: Mutex<Option<ChildStdin>>,
    login: Mutex<Option<Login>>,
    login_error: Mutex<Option<Error>>,
    mutation: Mutex<()>,
    x_login: Mutex<Option<XLogin>>,
    x_login_cancel: Notify,
    x_login_cancelled: AtomicBool,
    reddit_login: Mutex<Option<RedditLoginSlot>>,
    reddit_login_cancel: Notify,
    reddit_login_cancelled: AtomicBool,
    x_concurrency: std::sync::atomic::AtomicU8,
    x_login_resources: PathBuf,
    x_login_browser: Option<PathBuf>,
    /// Serve web pages as well: the saved device setting, on by default. Like
    /// X concurrency it applies to the next child process.
    web: AtomicBool,
    /// The web setting the supervised child was started with.
    web_running: AtomicBool,
    /// Web pages at once for the next child: 0 is Auto, the node's adaptive
    /// limit.
    web_concurrency: std::sync::atomic::AtomicU8,
    /// Browser pages at once for the next child: 0 is Auto, the node's own
    /// choice from its memory.
    web_browser_concurrency: std::sync::atomic::AtomicU8,
    /// An explicit SCARLETT_WEB_BROWSER ("on" or "off") from the same trusted
    /// environment, passed on only with web. Unset, the node's platform
    /// default applies (on for macOS, off for Windows in this release).
    web_browser: Option<&'static str>,
    /// Where the supervised node's stderr goes (see node_log). Without it, or
    /// when it cannot be opened privately, stderr is discarded as before.
    log_dir: Option<PathBuf>,
    /// Keeps the running node's log bounded; replaced on each start.
    log_bound: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// SCARLETT_WEB_CONCURRENCY for a Web pages at once setting. Auto (0) asks
/// the node for its adaptive limit, which starts at 4 and moves between 2 and
/// 16 with how its pages go; a number is a fixed limit.
fn web_concurrency_env(setting: u8) -> String {
    if setting == 0 {
        "auto".into()
    } else {
        setting.to_string()
    }
}

/// SCARLETT_WEB_BROWSER_CONCURRENCY for a Browser pages at once setting and
/// the Web pages at once setting beside it. Auto (0) passes nothing, so the
/// node picks 1 or 2 from its memory. A number is passed on, at most a fixed
/// web limit: the node refuses to start with more browser pages than web
/// pages (internal/config). Auto web's ceiling, 16, is above every choice.
fn web_browser_concurrency_env(browser: u8, web: u8) -> Option<String> {
    match (browser, web) {
        (0, _) => None,
        (pages, 0) => Some(pages.to_string()),
        (pages, web) => Some(pages.min(web).to_string()),
    }
}

fn read_health(value: &Value) -> Value {
    let mut reads = serde_json::Map::new();
    if let Some(until) = value["search_rest_until"]
        .as_u64()
        .filter(|n| (1..=253402300799).contains(n))
    {
        reads.insert("search_rest_until".into(), until.into());
    }
    if let Some(stage) = value["warmup_stage"].as_str().filter(|s| {
        matches!(
            *s,
            "cooloff" | "light_reads" | "graduated_search" | "seasoned"
        )
    }) {
        reads.insert("warmup_stage".into(), Value::String(stage.into()));
    }
    if let Some(day) = value["warmup_day"]
        .as_u64()
        .filter(|n| (1..=30).contains(n))
    {
        reads.insert("warmup_day".into(), day.into());
    }
    if let Some(day_reads) = value["day_reads"].as_u64().filter(|n| *n <= 10_000) {
        reads.insert("day_reads".into(), day_reads.into());
    }
    if let Some(day_limit) = value["day_limit"].as_u64().filter(|n| *n <= 10_000) {
        reads.insert("day_limit".into(), day_limit.into());
    }
    for op in [
        "search",
        "profile",
        "post",
        "thread",
        "subreddit_search",
        "subreddit_listing",
        "post_info",
        "post_comments",
    ] {
        let Some(r) = value.get(op) else { continue };
        let (Some(http), Some(at), Some(served)) =
            (r["http"].as_u64(), r["at"].as_u64(), r["served"].as_bool())
        else {
            continue;
        };
        if http > 599 || !(1..=253402300799).contains(&at) {
            continue;
        }
        let code = r["code"].as_u64().filter(|n| matches!(*n, 64 | 326));
        reads.insert(
            op.into(),
            json!({"http":http,"at":at,"served":served,"code":code,"gate":r["gate"]==true}),
        );
    }
    Value::Object(reads)
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id != "legacy"
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
/// One X cookie value as the node's session validation accepts it.
fn x_cookie(v: &str, max: usize) -> bool {
    !v.is_empty()
        && v.len() <= max
        && v.bytes()
            .all(|b| (33..=126).contains(&b) && !b";=\\\"".contains(&b))
}
fn reddit_session_input(session: &str) -> Result<Vec<u8>> {
    if session.is_empty() || session.len() > 65536 {
        return Err(Error::InvalidInput);
    }
    let value: Value = serde_json::from_str(session).map_err(|_| Error::InvalidInput)?;
    let object = value.as_object().ok_or(Error::InvalidInput)?;
    if object
        .get("token")
        .and_then(Value::as_str)
        .is_none_or(|token| token.is_empty())
        || object.get("cookies").is_some_and(|v| !v.is_object())
        || object.get("proxy").is_some_and(|v| !v.is_string())
        || object.get("username").is_some_and(|v| !v.is_string())
    {
        return Err(Error::InvalidInput);
    }
    Ok(session.as_bytes().to_vec())
}
fn valid_selection(service: &str, id: &str, concurrency: u8) -> Result<()> {
    if (service != "codex" && service != "x_read" && service != "reddit_read")
        || !valid_id(id)
        || !(1..=32).contains(&concurrency)
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
/// Codex and X each accept 32 accounts; Reddit accepts 100 accounts.
const MAX_ACCOUNT_RECORDS: usize = 164;
/// Codex accounts the desktop app-owned login flow accepts separately.
const MAX_CODEX_ACCOUNTS: usize = 8;
const CODEX_PROFILE_NAMES: u32 = 10_000;
// Reserve a new app-owned profile atomically, including after cancelled logins.
// Existing directories, files and links must never be reused for another login.
fn new_codex_profile(
    profiles: &Path,
    accounts: &[Account],
    helper: &Path,
    names: u32,
) -> Result<(String, PathBuf)> {
    if accounts.iter().filter(|a| a.service == "codex").count() >= MAX_CODEX_ACCOUNTS {
        return Err(Error::AccountLimit);
    }
    for number in 1..=names {
        let id = format!("codex-{number}");
        if accounts.iter().any(|a| a.service == "codex" && a.id == id) {
            continue;
        }
        let home = profiles.join(&id);
        if reserve_private_dir(&home, helper)? {
            return Ok((id, home));
        }
    }
    Err(Error::AccountLimit)
}
/// Exclusively creates one new private directory. `Ok(false)` means the name is
/// already held by any entry, including a file, a link or an older directory.
fn reserve_private_dir(path: &Path, helper: &Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let _ = helper;
        match std::fs::DirBuilder::new()
            .recursive(false)
            .mode(0o700)
            .create(path)
        {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(_) => Err(Error::PrivateStorageUnavailable),
        }
    }
    #[cfg(windows)]
    {
        // std::fs::DirBuilder calls CreateDirectoryW(path, NULL): the directory
        // only inherits ACEs and the node's private-dir check rejects it. The
        // node helper applies its protected DACL in the create itself.
        if std::fs::symlink_metadata(path).is_ok() {
            // Cheap skip only; the helper's exclusive create stays authoritative.
            return Ok(false);
        }
        let response = private_helper(helper, "private-dir-new", path)?;
        match response.get("status").and_then(Value::as_str) {
            Some("created") => Ok(true),
            Some("exists") => Ok(false),
            _ => Err(Error::PrivateStorageUnavailable),
        }
    }
}
// The node renews only Codex profiles directly under this root: the app's own
// completed logins. The node and the local API never run together, so the node
// is the only writer while it renews. The node rejects a root that is not a clean
// absolute path; such a state path leaves renewal off rather than stopping it.
fn managed_codex_root(state: &Path) -> Option<PathBuf> {
    let root = state.join("codex-logins");
    let normal: PathBuf = root.components().collect();
    let text = root.to_str()?;
    (root.is_absolute()
        && normal.as_os_str() == root.as_os_str()
        && !root
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        && !text.contains(['\0', '\r', '\n']))
    .then_some(root)
}
#[cfg(unix)]
fn private_dir(path: &Path) -> Result<()> {
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        match std::fs::symlink_metadata(path) {
            Ok(meta)
                if meta.is_dir()
                    && !meta.file_type().is_symlink()
                    && meta.mode() & 0o077 == 0
                    && meta.uid() == unsafe { libc::geteuid() } =>
            {
                Ok(())
            }
            Ok(_) => Err(Error::PrivateStorageUnavailable),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::DirBuilder::new()
                .mode(0o700)
                .create(path)
                .map_err(|_| Error::PrivateStorageUnavailable),
            Err(_) => Err(Error::PrivateStorageUnavailable),
        }
    }
}
pub(crate) fn private_dir_with_helper(path: &Path, helper: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let _ = helper;
        private_dir(path)
    }
    #[cfg(windows)]
    {
        let response = private_helper(helper, "private-dir", path)?;
        if response.get("ok").and_then(Value::as_bool) != Some(true) {
            return Err(Error::PrivateStorageUnavailable);
        }
        Ok(())
    }
}
/// The largest reply `private_helper` reads. The longest is the device
/// preferences (185 bytes with every field at its widest, newline included).
pub(crate) const PRIVATE_HELPER_REPLY_LIMIT: usize = 256;
pub(crate) fn private_helper(binary: &Path, action: &str, path: &Path) -> Result<Value> {
    if !path.is_absolute() || !regular(binary) {
        return Err(Error::PrivateStorageUnavailable);
    }
    let mut command = std::process::Command::new(binary);
    command
        .args([
            std::ffi::OsStr::new("desktop"),
            std::ffi::OsStr::new(action),
            path.as_os_str(),
        ])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for name in ["SystemRoot", "WINDIR"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command
        .spawn()
        .map_err(|_| Error::PrivateStorageUnavailable)?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::PrivateStorageUnavailable);
            }
        }
    };
    use std::io::Read;
    let mut output = Vec::new();
    child
        .stdout
        .take()
        .ok_or(Error::PrivateStorageUnavailable)?
        .take(PRIVATE_HELPER_REPLY_LIMIT as u64 + 1)
        .read_to_end(&mut output)
        .map_err(|_| Error::PrivateStorageUnavailable)?;
    if !status.success() || output.len() > PRIVATE_HELPER_REPLY_LIMIT {
        return Err(Error::PrivateStorageUnavailable);
    }
    serde_json::from_slice(&output).map_err(|_| Error::PrivateStorageUnavailable)
}
pub(crate) fn regular(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
}
/// The node's fixed `{"status":"updated"}` acknowledgement of an account write.
fn updated(raw: &[u8]) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Updated {
        status: String,
    }
    if serde_json::from_slice::<Updated>(raw)
        .map_err(|_| Error::CommandFailed)?
        .status
        != "updated"
    {
        return Err(Error::CommandFailed);
    }
    Ok(())
}
fn account_projection(raw: &[u8]) -> Result<Vec<Account>> {
    let records: Vec<Value> = serde_json::from_slice(raw).map_err(|_| Error::CommandFailed)?;
    if records.len() > MAX_ACCOUNT_RECORDS {
        return Err(Error::CommandFailed);
    }
    records
        .into_iter()
        .map(|v| {
            let a: Account = serde_json::from_value(v).map_err(|_| Error::CommandFailed)?;
            valid_selection(&a.service, &a.id, a.concurrency).map_err(|_| Error::CommandFailed)?;
            if a.username.as_deref().is_some_and(|name| {
                (a.service == "x_read" && !x_username(name))
                    || (a.service == "reddit_read" && !reddit_username(name))
            }) {
                return Err(Error::CommandFailed);
            }
            Ok(a)
        })
        .collect()
}
fn x_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn reddit_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn observation_projection(raw: &[u8]) -> Result<Value> {
    let v: Value = serde_json::from_slice(raw).map_err(|_| Error::CommandFailed)?;
    let source = v.as_object().ok_or(Error::CommandFailed)?;
    let mut out = serde_json::Map::new();
    for key in [
        "version",
        "state",
        "updated_at",
        "last_heartbeat_at",
        // When the coordinator last answered a heartbeat.
        "last_heartbeat_ok_at",
        // Read only when dispatch_health lacks it.
        "missed_streak",
        "in_flight",
        "unresolved_attempts",
        "drain_requested",
        "relay_halted",
        "relay_rest_until",
        "journal_full",
        "release",
        "latest_release",
        "update_available",
        "update_required",
    ] {
        if let Some(value) = source.get(key)
            && (value.is_string() || value.is_boolean() || value.is_number())
        {
            out.insert(key.into(), value.clone());
        }
    }
    for (key, allowed) in [
        (
            "services",
            &[
                "kind",
                "state",
                "capacity",
                "in_flight",
                "last_error_code",
                "proof_modes",
                "egress",
                "browser",
            ][..],
        ),
        (
            "accounts",
            &[
                "id",
                "service",
                "state",
                "capacity",
                "in_flight",
                "last_error_code",
                "rest_until",
                "reads",
                "username",
            ][..],
        ),
    ] {
        let items = source
            .get(key)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .take(MAX_ACCOUNT_RECORDS)
                    .filter_map(|item| {
                        let obj = item.as_object()?;
                        let mut safe = serde_json::Map::new();
                        for field in allowed {
                            let Some(value) = obj.get(*field) else {
                                continue;
                            };
                            if *field == "reads" {
                                safe.insert("reads".into(), read_health(value));
                            } else if *field == "username" {
                                let service =
                                    obj.get("service").and_then(Value::as_str).unwrap_or("");
                                if let Some(name) = value.as_str().filter(|name| {
                                    (service == "x_read" && x_username(name))
                                        || (service == "reddit_read" && reddit_username(name))
                                }) {
                                    safe.insert((*field).into(), Value::String(name.into()));
                                }
                            } else if *field == "proof_modes" {
                                if let Some(modes) = proof_modes(value) {
                                    safe.insert((*field).into(), modes);
                                }
                            } else if *field == "browser" {
                                if let Some(browser) = browser_health(value) {
                                    safe.insert((*field).into(), browser);
                                }
                            } else if value.is_string() || value.is_number() || value.is_null() {
                                safe.insert((*field).into(), value.clone());
                            }
                        }
                        Some(Value::Object(safe))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        out.insert(key.into(), Value::Array(items));
    }
    if let Some(health) = source.get("dispatch_health").and_then(dispatch_health) {
        out.insert("dispatch_health".into(), health);
    }
    Ok(Value::Object(out))
}
/// The coordinator's dispatch health for this node, from its last heartbeat
/// reply: offers it missed in a row and, while the coordinator sends it fewer
/// jobs, until when (RFC 3339, null when it does not).
fn dispatch_health(value: &Value) -> Option<Value> {
    let source = value.as_object()?;
    let mut out = serde_json::Map::new();
    if let Some(streak) = source
        .get("missed_streak")
        .and_then(Value::as_u64)
        .filter(|n| *n <= 1_000_000)
    {
        out.insert("missed_streak".into(), streak.into());
    }
    match source.get("suspect_until") {
        Some(Value::Null) => {
            out.insert("suspect_until".into(), Value::Null);
        }
        Some(Value::String(at)) if at.len() <= 40 && !at.chars().any(char::is_control) => {
            out.insert("suspect_until".into(), Value::String(at.clone()));
        }
        _ => {}
    }
    Some(Value::Object(out))
}
/// Proof modes a service advertises, reduced to the ones this app can name.
/// Absent means MPC-TLS only, as for every node before the field existed.
fn proof_modes(value: &Value) -> Option<Value> {
    let modes = value
        .as_array()?
        .iter()
        .take(8)
        .filter_map(Value::as_str)
        .filter(|mode| matches!(*mode, "mpc" | "relay"))
        .map(|mode| Value::String(mode.into()))
        .collect::<Vec<_>>();
    Some(Value::Array(modes))
}
/// Only the two documented values of SCARLETT_WEB_BROWSER are passed on.
fn web_browser_setting(value: Option<&str>) -> Option<&'static str> {
    match value {
        Some("on") => Some("on"),
        Some("off") => Some("off"),
        _ => None,
    }
}
/// The browser tier a node this app starts with web runs with. The child's
/// environment is cleared, so this is the setting passed on, else the node's
/// platform default (internal/config WebBrowserDefault: off on Windows).
fn web_browser_on(setting: Option<&str>) -> bool {
    setting.map_or(!cfg!(windows), |value| value == "on")
}
/// The web entry's browser tier readiness, reduced to its known scalar fields.
fn browser_health(value: &Value) -> Option<Value> {
    let source = value.as_object()?;
    let mut out = serde_json::Map::new();
    for field in ["state", "reason", "capacity", "in_flight", "version"] {
        if let Some(value) = source.get(field)
            && (value.is_string() || value.is_number())
        {
            out.insert(field.into(), value.clone());
        }
    }
    Some(Value::Object(out))
}
// This override comes only from trusted local process configuration.
fn browser_override(path: Option<&Path>) -> Result<Option<PathBuf>> {
    match path {
        None => Ok(None),
        Some(path) if path.is_absolute() && regular(path) => Ok(Some(path.to_path_buf())),
        _ => Err(Error::InvalidInput),
    }
}
impl Node {
    pub fn new(state: PathBuf, binary: PathBuf, helper: PathBuf) -> Self {
        let codex_binary = binary
            .parent()
            .unwrap_or(Path::new("."))
            .join(if cfg!(windows) { "codex.exe" } else { "codex" });
        Self {
            state,
            endpoints: Endpoints::default(),
            binary,
            helper,
            codex_binary,
            running: Mutex::new(None),
            owner: Mutex::new(None),
            login: Mutex::new(None),
            login_error: Mutex::new(None),
            mutation: Mutex::new(()),
            x_login: Mutex::new(None),
            x_login_cancel: Notify::new(),
            x_login_cancelled: AtomicBool::new(false),
            reddit_login: Mutex::new(None),
            reddit_login_cancel: Notify::new(),
            reddit_login_cancelled: AtomicBool::new(false),
            x_concurrency: std::sync::atomic::AtomicU8::new(
                crate::preferences::default_x_concurrency(),
            ),
            x_login_resources: PathBuf::new(),
            x_login_browser: None,
            web: AtomicBool::new(crate::preferences::default_serve_web()),
            web_running: AtomicBool::new(false),
            web_concurrency: std::sync::atomic::AtomicU8::new(0),
            web_browser_concurrency: std::sync::atomic::AtomicU8::new(0),
            web_browser: None,
            log_dir: None,
            log_bound: std::sync::Mutex::new(None),
        }
    }
    pub fn with_log_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.log_dir = dir;
        self
    }
    pub fn with_provider_runtime(mut self, resource_root: &Path) -> Self {
        self.x_login_resources = resource_root.join("runtime");
        self.codex_binary = resource_root
            .join("runtime")
            .join("codex")
            .join("bin")
            .join(if cfg!(windows) { "codex.exe" } else { "codex" });
        self
    }
    pub fn from_environment(state: PathBuf, binary: PathBuf, helper: PathBuf) -> Result<Self> {
        let mut node = Self::new(state, binary, helper);
        node.web_browser =
            web_browser_setting(std::env::var("SCARLETT_WEB_BROWSER").ok().as_deref());
        let browser = std::env::var_os("SCARLETT_X_LOGIN_BROWSER").map(PathBuf::from);
        node.x_login_browser = browser_override(browser.as_deref())?;
        let coordinator = std::env::var("SCARLETT_DESKTOP_LOCAL_COORDINATOR").ok();
        let verifier = std::env::var("SCARLETT_DESKTOP_LOCAL_VERIFIER").ok();
        let ca = std::env::var_os("SCARLETT_DESKTOP_LOCAL_VERIFIER_CA").map(PathBuf::from);
        let coordinator_ca =
            std::env::var_os("SCARLETT_DESKTOP_LOCAL_COORDINATOR_CA").map(PathBuf::from);
        node.endpoints = Endpoints::resolve(
            cfg!(debug_assertions),
            coordinator.as_deref(),
            verifier.as_deref(),
            ca.as_deref(),
            coordinator_ca.as_deref(),
        )?;
        Ok(node)
    }
    /// Device setting for the next child process. A running node keeps its
    /// accepted account leases and is never restarted by a preferences write.
    pub fn set_x_concurrency(&self, concurrency: u8) -> Result<()> {
        if !(1..=crate::preferences::MAX_X_CONCURRENCY).contains(&concurrency) {
            return Err(Error::InvalidInput);
        }
        self.x_concurrency.store(concurrency, Ordering::SeqCst);
        Ok(())
    }
    /// Device setting for the next child process. A running node keeps
    /// serving as it was started until the operator stops and starts it.
    pub fn set_web(&self, enabled: bool) {
        self.web.store(enabled, Ordering::SeqCst);
    }
    /// Web pages at once for the next child process: 0 is Auto. Like X
    /// concurrency, a running node keeps the value it was started with.
    pub fn set_web_concurrency(&self, concurrency: u8) -> Result<()> {
        if concurrency > crate::preferences::MAX_WEB_CONCURRENCY {
            return Err(Error::InvalidInput);
        }
        self.web_concurrency.store(concurrency, Ordering::SeqCst);
        Ok(())
    }
    /// Browser pages at once for the next child process: 0 is Auto. Like Web
    /// pages at once, a running node keeps the value it was started with.
    pub fn set_web_browser_concurrency(&self, concurrency: u8) -> Result<()> {
        if concurrency > crate::preferences::MAX_WEB_BROWSER_CONCURRENCY {
            return Err(Error::InvalidInput);
        }
        self.web_browser_concurrency
            .store(concurrency, Ordering::SeqCst);
        Ok(())
    }
    pub fn network_url(&self, destination: &str) -> Result<String> {
        let path = match destination {
            "setup" => "/setup/",
            "dashboard" => "/dashboard/",
            "settings" => "/settings/",
            "update" => "/setup/install/#desktop-heading",
            _ => return Err(Error::InvalidInput),
        };
        Ok(format!("{}{path}", self.endpoints.coordinator))
    }
    fn prepare(&self) -> Result<()> {
        private_dir_with_helper(&self.state, &self.binary)?;
        Ok(())
    }
    pub(crate) fn command(&self, args: &[&str]) -> Result<Command> {
        self.command_with_web(args, self.web.load(Ordering::SeqCst))
    }
    fn command_with_web(&self, args: &[&str], web: bool) -> Result<Command> {
        self.prepare()?;
        if !regular(&self.binary) {
            return Err(Error::RuntimeUnavailable);
        }
        let mut cmd = Command::new(&self.binary);
        cmd.args(args).env_clear();
        for name in [
            "HOME",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
            "TMPDIR",
            "LANG",
        ] {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        if let Some(browser) = &self.x_login_browser {
            cmd.env("SCARLETT_X_LOGIN_BROWSER", browser);
        }
        cmd.env("SCARLETT_X_LOGIN_RESOURCE_DIR", &self.x_login_resources)
            .env("SCARLETT_STATE_DIR", &self.state)
            .env("SCARLETT_ACCOUNTS_FILE", self.state.join("accounts.json"))
            .env("SCARLETT_COORDINATOR", &self.endpoints.coordinator)
            .env("SCARLETT_VERIFIER", &self.endpoints.verifier)
            .env("SCARLETT_EXECUTOR", "services")
            .env(
                "SCARLETT_SERVICES",
                if web {
                    "codex,x_read,reddit_read,web"
                } else {
                    "codex,x_read,reddit_read"
                },
            )
            .env(
                "SCARLETT_X_CONCURRENCY",
                self.x_concurrency.load(Ordering::SeqCst).to_string(),
            )
            .env(
                "SCARLETT_REDDIT_CONCURRENCY",
                self.x_concurrency.load(Ordering::SeqCst).to_string(),
            )
            .env("SCARLETT_X_ACCOUNT_CONCURRENCY", "1")
            .env("SCARLETT_PROFILE", "standard")
            .env("SCARLETT_PROVER", &self.helper)
            .env(
                "SCARLETT_CODEX_HOME",
                self.state.join("unused-legacy-codex"),
            )
            .env(
                "SCARLETT_X_SESSION",
                self.state.join("unused-legacy-x.json"),
            )
            .env(
                "SCARLETT_REDDIT_SESSION",
                self.state.join("unused-legacy-reddit.json"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x08000000);
        if web {
            let concurrency = self.web_concurrency.load(Ordering::SeqCst);
            cmd.env("SCARLETT_WEB_CONCURRENCY", web_concurrency_env(concurrency));
            if let Some(browser) = self.web_browser {
                cmd.env("SCARLETT_WEB_BROWSER", browser);
            }
            // Only a node whose browser runs is told how many pages it renders.
            if web_browser_on(self.web_browser)
                && let Some(pages) = web_browser_concurrency_env(
                    self.web_browser_concurrency.load(Ordering::SeqCst),
                    concurrency,
                )
            {
                cmd.env("SCARLETT_WEB_BROWSER_CONCURRENCY", pages);
            }
        }
        if let Some(root) = managed_codex_root(&self.state) {
            cmd.env("SCARLETT_CODEX_MANAGED_ROOT", root);
        }
        if let Some(ca) = &self.endpoints.verifier_ca {
            cmd.env("SCARLETT_VERIFIER_CA_FILE", ca);
        }
        if let Some(ca) = &self.endpoints.coordinator_ca {
            cmd.env("SCARLETT_COORDINATOR_CA_FILE", ca);
        }
        // Updater rehearsals: honoured only by debug apps, and only by a node
        // built with the rehearsal tag (never a release).
        if cfg!(debug_assertions) {
            for name in [
                "SCARLETT_SIGNING_REHEARSAL",
                "SCARLETT_UPDATER_REHEARSAL_TRUST",
            ] {
                if let Some(value) = std::env::var_os(name) {
                    cmd.env(name, value);
                }
            }
        }
        Ok(cmd)
    }
    /// One bounded helper call for the updater.
    pub(crate) async fn helper_call(
        &self,
        args: &[&str],
        input: Option<Vec<u8>>,
        seconds: u64,
        limit: usize,
    ) -> Result<Vec<u8>> {
        self.call_bounded(args, input, seconds, limit).await
    }
    /// The bundled node binary, which the updater copies to run its guard.
    pub(crate) fn binary(&self) -> &Path {
        &self.binary
    }
    /// A provider login is in progress; an update waits for it. That covers
    /// Reddit's password and batch sign-ins, which hold the Reddit slot while
    /// parked as well as in flight. Each lock is released before the next.
    pub(crate) async fn login_in_progress(&self) -> bool {
        if self.login.lock().await.is_some() {
            return true;
        }
        if self.x_login.lock().await.is_some() {
            return true;
        }
        let mut slot = self.reddit_login.lock().await;
        reap_exited_reddit_login(&mut slot);
        slot.is_some()
    }
    /// Whether the operator's pause (the node's drain marker) is set.
    pub(crate) fn drain_marker(&self) -> bool {
        regular(&self.state.join("drain"))
    }
    async fn call(&self, args: &[&str], input: Option<Vec<u8>>, seconds: u64) -> Result<Vec<u8>> {
        self.call_bounded(args, input, seconds, OUTPUT_LIMIT).await
    }
    async fn call_bounded(
        &self,
        args: &[&str],
        input: Option<Vec<u8>>,
        seconds: u64,
        output_limit: usize,
    ) -> Result<Vec<u8>> {
        let mut child = self
            .command(args)?
            .spawn()
            .map_err(|_| Error::RuntimeUnavailable)?;
        let stdout = child.stdout.take().ok_or(Error::CommandFailed)?;
        let result = tokio::time::timeout(Duration::from_secs(seconds), async {
            if let Some(input) = input {
                if input.len() > 65536 {
                    return Err(Error::InvalidInput);
                }
                let mut pipe = child.stdin.take().ok_or(Error::CommandFailed)?;
                pipe.write_all(&input)
                    .await
                    .map_err(|_| Error::CommandFailed)?;
                pipe.shutdown().await.map_err(|_| Error::CommandFailed)?;
            }
            drop(child.stdin.take());
            let mut reader = stdout.take((output_limit + 1) as u64);
            let mut output = Vec::new();
            reader
                .read_to_end(&mut output)
                .await
                .map_err(|_| Error::CommandFailed)?;
            if output.len() > output_limit {
                return Err(Error::CommandFailed);
            }
            if !child
                .wait()
                .await
                .map_err(|_| Error::CommandFailed)?
                .success()
            {
                if args.first() == Some(&"accounts")
                    && matches!(
                        args.get(1),
                        Some(&"connect" | &"reconnect" | &"import-x" | &"reimport-x")
                    )
                {
                    return Err(browser_import_error(&output));
                }
                return Err(Error::CommandFailed);
            }
            Ok(output)
        })
        .await
        .map_err(|_| Error::CommandTimeout)?;
        // kill_on_drop also covers timeout, malformed output and early pipe errors.
        result
    }
    pub async fn diagnostics(&self) -> crate::diagnostics::Diagnostics {
        let Ok(raw) = self
            .call_bounded(&["diagnostics"], None, 5, crate::diagnostics::OUTPUT_LIMIT)
            .await
        else {
            return crate::diagnostics::Diagnostics::default();
        };
        let snapshot = crate::diagnostics::project(&raw);
        crate::diagnostics::Diagnostics {
            available: snapshot.is_some(),
            snapshot,
        }
    }
    pub async fn accounts(&self) -> Result<Vec<Account>> {
        let raw = self
            .call(&["accounts", "list"], None, 5)
            .await
            .map_err(|e| {
                if e == Error::CommandFailed {
                    Error::AccountsUnavailable
                } else {
                    e
                }
            })?;
        account_projection(&raw)
    }
    pub async fn pair(&self, code: String) -> Result<()> {
        let _guard = self.mutation.lock().await;
        if code.len() != 64
            || !code
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::InvalidInput);
        }
        if regular(&self.state.join("identity.json")) {
            return Err(Error::CommandFailed);
        }
        // One invocation only. A timeout is ambiguous; never retry automatically.
        self.call(&["pair"], Some(format!("{code}\n").into_bytes()), 15)
            .await?;
        Ok(())
    }
    pub async fn connect_x(
        &self,
        id: String,
        concurrency: u8,
        auth_token: String,
        ct0: String,
        aged: Option<bool>,
    ) -> Result<()> {
        let _guard = self.mutation.lock().await;
        valid_selection("x_read", &id, concurrency)?;
        if !x_cookie(&auth_token, 64) || !x_cookie(&ct0, 160) {
            return Err(Error::InvalidInput);
        }
        self.accounts().await?;
        let input = serde_json::to_vec(&json!({"auth_token":auth_token,"ct0":ct0}))
            .map_err(|_| Error::InvalidInput)?;
        let concurrency_str = concurrency.to_string();
        let mut args = vec!["accounts", "connect", "x_read", &id, &concurrency_str];
        if aged == Some(true) {
            args.push("--aged");
        }
        self.call(&args, Some(input), X_ACCOUNT_WRITE_TIMEOUT)
            .await?;
        Ok(())
    }
    pub async fn connect_reddit(&self, id: String, concurrency: u8, session: String) -> Result<()> {
        let _guard = self.mutation.lock().await;
        valid_selection("reddit_read", &id, concurrency)?;
        let input = reddit_session_input(&session)?;
        self.accounts().await?;
        self.call(
            &[
                "accounts",
                "connect",
                "reddit_read",
                &id,
                &concurrency.to_string(),
            ],
            Some(input),
            X_ACCOUNT_WRITE_TIMEOUT,
        )
        .await?;
        Ok(())
    }
    /// One app-owned private pipe keeps the browser operation alive across UI submissions.
    pub async fn start_x_login(
        &self,
        id: String,
        concurrency: u8,
        reconnect: bool,
        username: String,
        password: String,
        aged: Option<bool>,
    ) -> Result<XLoginStatus> {
        valid_selection("x_read", &id, concurrency)?;
        if username.is_empty()
            || username.len() > 64
            || password.is_empty()
            || password.len() > 1024
        {
            return Err(Error::InvalidInput);
        }
        let mut login = self.x_login.lock().await;
        if login.is_some() {
            return Err(Error::LoginBusy);
        }
        self.x_login_cancelled.store(false, Ordering::SeqCst);
        let mut command = self.command(&["desktop", "x-login"])?;
        let child = command.spawn().map_err(|_| Error::RuntimeUnavailable)?;
        *login = Some(XLogin {
            reddit: false,
            child,
            id: id.clone(),
        });
        let mut payload = json!({"action":"start","id":id,"concurrency":concurrency,"reconnect":reconnect,"username":username,"password":password});
        if !reconnect && aged == Some(true) {
            payload["aged"] = json!(true);
        }
        self.x_login_exchange(&mut login, payload).await
    }
    pub async fn continue_x_login(
        &self,
        id: String,
        challenge_id: String,
        code: String,
    ) -> Result<XLoginStatus> {
        if !valid_id(&id)
            || challenge_id.is_empty()
            || challenge_id.len() > 256
            || code.trim().is_empty()
            || code.len() > 128
        {
            return Err(Error::InvalidInput);
        }
        let mut login = self.x_login.lock().await;
        if login.as_ref().is_none_or(|p| p.reddit || p.id != id) {
            return Err(Error::InvalidInput);
        }
        self.x_login_exchange(
            &mut login,
            json!({"action":"continue","id":id,"challenge_id":challenge_id,"code":code}),
        )
        .await
    }
    async fn x_login_exchange(
        &self,
        login: &mut Option<XLogin>,
        message: Value,
    ) -> Result<XLoginStatus> {
        let cancelled = self.x_login_cancel.notified();
        tokio::pin!(cancelled);
        cancelled.as_mut().enable();
        let result = {
            let request = async {
                let pending = login.as_mut().ok_or(Error::LoginFailed)?;
                let mut raw = serde_json::to_vec(&message).map_err(|_| Error::InvalidInput)?;
                raw.push(b'\n');
                pending
                    .child
                    .stdin
                    .as_mut()
                    .ok_or(Error::LoginFailed)?
                    .write_all(&raw)
                    .await
                    .map_err(|_| Error::LoginFailed)?;
                raw.fill(0);
                let stdout = pending.child.stdout.as_mut().ok_or(Error::LoginFailed)?;
                let mut output = Vec::new();
                loop {
                    let byte = stdout.read_u8().await.map_err(|_| Error::LoginFailed)?;
                    if byte == b'\n' {
                        break;
                    }
                    if output.len() >= 2048 {
                        return Err(Error::CommandFailed);
                    }
                    output.push(byte);
                }
                x_login_projection(&output)
            };
            if self.x_login_cancelled.load(Ordering::SeqCst) {
                Err(Error::LoginFailed)
            } else {
                tokio::select! {
                    _ = cancelled => Err(Error::LoginFailed),
                    result = tokio::time::timeout(Duration::from_secs(250),request) => result.map_err(|_|Error::CommandTimeout).and_then(|r|r),
                }
            }
        };
        if result.as_ref().map_or(true, |r| r.status != "pending") {
            Self::close_x_login(login).await;
        }
        result
    }
    async fn close_x_login(login: &mut Option<XLogin>) {
        if let Some(mut pending) = login.take() {
            // EOF tells the helper to cancel and dispose the browser hold first.
            drop(pending.child.stdin.take());
            if tokio::time::timeout(Duration::from_secs(15), pending.child.wait())
                .await
                .is_err()
            {
                let _ = pending.child.kill().await;
                let _ = pending.child.wait().await;
            }
        }
    }
    pub async fn cancel_x_login(&self) -> Result<()> {
        self.x_login_cancelled.store(true, Ordering::SeqCst);
        self.x_login_cancel.notify_waiters();
        let mut login = self.x_login.lock().await;
        Self::close_x_login(&mut login).await;
        Ok(())
    }
    pub async fn start_reddit_login(
        &self,
        id: String,
        reconnect: bool,
        username: String,
        password: String,
    ) -> Result<RedditLoginStatus> {
        valid_selection("reddit_read", &id, 1)?;
        if username.is_empty()
            || username.len() > 64
            || password.is_empty()
            || password.len() > 1024
        {
            return Err(Error::InvalidInput);
        }
        let mut child = {
            let mut slot = self.reddit_login.lock().await;
            reap_exited_reddit_login(&mut slot);
            if slot.is_some() {
                return Err(Error::LoginBusy);
            }
            self.reddit_login_cancelled.store(false, Ordering::SeqCst);
            let mut command = self.command(&["accounts", "login-reddit"])?;
            let child = command.spawn().map_err(|_| Error::RuntimeUnavailable)?;
            *slot = Some(RedditLoginSlot {
                mode: RedditLoginMode::Single,
                in_flight: true,
                child: None,
            });
            Some(XLogin {
                reddit: true,
                child,
                id: id.clone(),
            })
        };
        let payload = json!({"action":"start","id":id,"reconnect":reconnect,"username":username,"password":password});
        self.reddit_login_exchange(&mut child, payload).await
    }
    pub async fn continue_reddit_login(
        &self,
        id: String,
        challenge_id: String,
        code: String,
    ) -> Result<RedditLoginStatus> {
        if !valid_id(&id) || challenge_id.is_empty() || challenge_id.len() > 256 || code.len() > 128
        {
            return Err(Error::InvalidInput);
        }
        let mut child = {
            let mut slot = self.reddit_login.lock().await;
            let Some(active) = slot.as_mut() else {
                return Err(Error::InvalidInput);
            };
            if active.mode != RedditLoginMode::Single
                || active.in_flight
                || active.child.as_ref().is_none_or(|p| p.id != id)
            {
                return Err(Error::LoginBusy);
            }
            active.in_flight = true;
            active.child.take()
        };
        self.reddit_login_exchange(
            &mut child,
            json!({"action":"continue","id":id,"challenge_id":challenge_id,"code":code}),
        )
        .await
    }
    async fn reddit_login_exchange(
        &self,
        login: &mut Option<XLogin>,
        message: Value,
    ) -> Result<RedditLoginStatus> {
        let cancelled = self.reddit_login_cancel.notified();
        tokio::pin!(cancelled);
        cancelled.as_mut().enable();
        let result = {
            let request = async {
                let pending = login.as_mut().ok_or(Error::LoginFailed)?;
                let mut raw = serde_json::to_vec(&message).map_err(|_| Error::InvalidInput)?;
                raw.push(b'\n');
                pending
                    .child
                    .stdin
                    .as_mut()
                    .ok_or(Error::LoginFailed)?
                    .write_all(&raw)
                    .await
                    .map_err(|_| Error::LoginFailed)?;
                raw.fill(0);
                let stdout = pending.child.stdout.as_mut().ok_or(Error::LoginFailed)?;
                let mut output = Vec::new();
                loop {
                    let byte = stdout.read_u8().await.map_err(|_| Error::LoginFailed)?;
                    if byte == b'\n' {
                        break;
                    }
                    if output.len() >= 2048 {
                        return Err(Error::CommandFailed);
                    }
                    output.push(byte);
                }
                reddit_login_projection(&output)
            };
            if self.reddit_login_cancelled.load(Ordering::SeqCst) {
                Err(Error::LoginFailed)
            } else {
                tokio::select! {
                    _ = cancelled => Err(Error::LoginFailed),
                    result = tokio::time::timeout(Duration::from_secs(600), request) => result.map_err(|_| Error::CommandTimeout).and_then(|r| r),
                }
            }
        };
        let keep = result.as_ref().is_ok_and(|r| r.status == "pending")
            && !self.reddit_login_cancelled.load(Ordering::SeqCst);
        {
            let mut slot = self.reddit_login.lock().await;
            if keep {
                if let Some(active) = slot.as_mut() {
                    active.in_flight = false;
                    active.child = login.take();
                }
            } else {
                *slot = None;
            }
        }
        if login.is_some() {
            Self::close_x_login(login).await;
        }
        result
    }
    pub async fn cancel_reddit_login(&self) -> Result<()> {
        self.reddit_login_cancelled.store(true, Ordering::SeqCst);
        self.reddit_login_cancel.notify_waiters();
        let mut parked = {
            let mut slot = self.reddit_login.lock().await;
            if slot.as_ref().is_some_and(|s| !s.in_flight) {
                slot.take().and_then(|s| s.child)
            } else {
                None
            }
        };
        Self::close_x_login(&mut parked).await;
        Ok(())
    }
    pub async fn reddit_batch_status(&self) -> Result<RedditBatchResponse> {
        let raw = self
            .call(&["accounts", "login-reddit-batch", "status"], None, 5)
            .await?;
        reddit_batch_projection(&raw)
    }
    async fn reddit_batch_exchange(&self, message: Value) -> Result<RedditBatchResponse> {
        let mut child = {
            let mut slot = self.reddit_login.lock().await;
            reap_exited_reddit_login(&mut slot);
            match slot.as_mut() {
                Some(active) if active.mode != RedditLoginMode::Batch || active.in_flight => {
                    return Err(Error::LoginBusy);
                }
                Some(active) => {
                    self.reddit_login_cancelled.store(false, Ordering::SeqCst);
                    active.in_flight = true;
                    match active.child.take() {
                        Some(existing) => Some(existing),
                        None => {
                            let mut command = self.command(&["accounts", "login-reddit-batch"])?;
                            let spawned =
                                command.spawn().map_err(|_| Error::RuntimeUnavailable)?;
                            Some(XLogin {
                                reddit: true,
                                child: spawned,
                                id: String::new(),
                            })
                        }
                    }
                }
                None => {
                    self.reddit_login_cancelled.store(false, Ordering::SeqCst);
                    let mut command = self.command(&["accounts", "login-reddit-batch"])?;
                    let spawned = command.spawn().map_err(|_| Error::RuntimeUnavailable)?;
                    *slot = Some(RedditLoginSlot {
                        mode: RedditLoginMode::Batch,
                        in_flight: true,
                        child: None,
                    });
                    Some(XLogin {
                        reddit: true,
                        child: spawned,
                        id: String::new(),
                    })
                }
            }
        };
        let cancelled = self.reddit_login_cancel.notified();
        tokio::pin!(cancelled);
        cancelled.as_mut().enable();
        let result = {
            let request = async {
                let pending = child.as_mut().ok_or(Error::LoginFailed)?;
                let mut raw = serde_json::to_vec(&message).map_err(|_| Error::InvalidInput)?;
                raw.push(b'\n');
                pending
                    .child
                    .stdin
                    .as_mut()
                    .ok_or(Error::LoginFailed)?
                    .write_all(&raw)
                    .await
                    .map_err(|_| Error::LoginFailed)?;
                raw.fill(0);
                let stdout = pending.child.stdout.as_mut().ok_or(Error::LoginFailed)?;
                let mut output = Vec::new();
                loop {
                    let byte = stdout.read_u8().await.map_err(|_| Error::LoginFailed)?;
                    if byte == b'\n' {
                        break;
                    }
                    if output.len() >= OUTPUT_LIMIT {
                        return Err(Error::CommandFailed);
                    }
                    output.push(byte);
                }
                reddit_batch_projection(&output)
            };
            if self.reddit_login_cancelled.load(Ordering::SeqCst) {
                Err(Error::LoginFailed)
            } else {
                tokio::select! {
                    _ = cancelled => Err(Error::LoginFailed),
                    result = tokio::time::timeout(Duration::from_secs(600), request) => result.map_err(|_| Error::CommandTimeout).and_then(|r| r),
                }
            }
        };
        let keep = result
            .as_ref()
            .is_ok_and(|r| !matches!(r.status.as_str(), "completed" | "cancelled" | "idle"))
            && !self.reddit_login_cancelled.load(Ordering::SeqCst);
        {
            let mut slot = self.reddit_login.lock().await;
            if keep {
                if let Some(active) = slot.as_mut() {
                    active.in_flight = false;
                    active.child = child.take();
                }
            } else {
                *slot = None;
            }
        }
        if child.is_some() {
            Self::close_x_login(&mut child).await;
        }
        result
    }
    pub async fn reddit_batch_start(&self, ids: Vec<String>) -> Result<RedditBatchResponse> {
        if ids.is_empty() || ids.len() > 100 {
            return Err(Error::InvalidInput);
        }
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        for id in &ids {
            if !valid_id(id) || !seen.insert(id.clone()) {
                return Err(Error::InvalidInput);
            }
        }
        self.reddit_batch_exchange(json!({"action":"start","ids":ids}))
            .await
    }
    pub async fn reddit_batch_resume(&self) -> Result<RedditBatchResponse> {
        self.reddit_batch_exchange(json!({"action":"resume"})).await
    }
    pub async fn reddit_batch_step(
        &self,
        id: String,
        username: String,
        password: String,
    ) -> Result<RedditBatchResponse> {
        let normalized = username
            .trim()
            .strip_prefix("/u/")
            .or_else(|| username.trim().strip_prefix("/U/"))
            .or_else(|| username.trim().strip_prefix("u/"))
            .or_else(|| username.trim().strip_prefix("U/"))
            .unwrap_or_else(|| username.trim())
            .trim();
        if !valid_id(&id)
            || !reddit_username(normalized)
            || password.is_empty()
            || password.len() > 1024
        {
            return Err(Error::InvalidInput);
        }
        self.reddit_batch_exchange(
            json!({"action":"step","id":id,"username":normalized,"password":password}),
        )
        .await
    }
    pub async fn reddit_batch_continue(
        &self,
        id: String,
        challenge_id: String,
        code: String,
    ) -> Result<RedditBatchResponse> {
        if !valid_id(&id) || challenge_id.len() > 256 || code.len() > 128 {
            return Err(Error::InvalidInput);
        }
        self.reddit_batch_exchange(
            json!({"action":"continue","id":id,"challenge_id":challenge_id,"code":code}),
        )
        .await
    }
    pub async fn reddit_batch_cancel(&self) -> Result<RedditBatchResponse> {
        self.reddit_login_cancelled.store(true, Ordering::SeqCst);
        self.reddit_login_cancel.notify_waiters();
        let mut parked = {
            let mut slot = self.reddit_login.lock().await;
            if slot.as_ref().is_some_and(|s| !s.in_flight) {
                slot.take().and_then(|s| s.child)
            } else {
                None
            }
        };
        Self::close_x_login(&mut parked).await;
        let raw = self
            .call(&["accounts", "login-reddit-batch", "cancel"], None, 5)
            .await?;
        reddit_batch_projection(&raw)
    }
    pub async fn browser_profiles(&self) -> Result<Vec<BrowserProfile>> {
        let raw = self
            .call(&["accounts", "browser-profiles"], None, 5)
            .await?;
        browser_profile_projection(&raw)
    }
    pub async fn import_x(
        &self,
        profile: String,
        id: String,
        concurrency: u8,
        aged: Option<bool>,
    ) -> Result<()> {
        let _guard = self.mutation.lock().await;
        valid_selection("x_read", &id, concurrency)?;
        if !browser_profile_id(&profile) {
            return Err(Error::InvalidInput);
        }
        self.accounts().await?;
        let concurrency_str = concurrency.to_string();
        let mut args = vec!["accounts", "import-x", &profile, &id, &concurrency_str];
        if aged == Some(true) {
            args.push("--aged");
        }
        let raw = self.call(&args, None, X_ACCOUNT_WRITE_TIMEOUT).await?;
        updated(&raw)
    }
    /// A re-import only targets an X account the node already has.
    async fn registered_x(&self, id: &str) -> Result<()> {
        valid_selection("x_read", id, 1)?;
        if !self
            .accounts()
            .await?
            .iter()
            .any(|a| a.service == "x_read" && a.id == id)
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
    /// Re-import for an X account whose session X expired or revoked: the same
    /// local ID keeps its concurrency and only its saved session is replaced.
    pub async fn reconnect_x(&self, id: String, auth_token: String, ct0: String) -> Result<()> {
        let _guard = self.mutation.lock().await;
        if !x_cookie(&auth_token, 64) || !x_cookie(&ct0, 160) {
            return Err(Error::InvalidInput);
        }
        self.registered_x(&id).await?;
        let input = serde_json::to_vec(&json!({"auth_token":auth_token,"ct0":ct0}))
            .map_err(|_| Error::InvalidInput)?;
        self.call(
            &["accounts", "reconnect", "x_read", &id],
            Some(input),
            X_ACCOUNT_WRITE_TIMEOUT,
        )
        .await?;
        Ok(())
    }
    pub async fn reconnect_reddit(&self, id: String, session: String) -> Result<()> {
        let _guard = self.mutation.lock().await;
        valid_selection("reddit_read", &id, 1)?;
        if !self
            .accounts()
            .await?
            .iter()
            .any(|a| a.service == "reddit_read" && a.id == id)
        {
            return Err(Error::InvalidInput);
        }
        let input = reddit_session_input(&session)?;
        self.call(
            &["accounts", "reconnect", "reddit_read", &id],
            Some(input),
            X_ACCOUNT_WRITE_TIMEOUT,
        )
        .await?;
        Ok(())
    }
    pub async fn reimport_x(&self, profile: String, id: String) -> Result<()> {
        let _guard = self.mutation.lock().await;
        if !browser_profile_id(&profile) {
            return Err(Error::InvalidInput);
        }
        self.registered_x(&id).await?;
        let raw = self
            .call(
                &["accounts", "reimport-x", &profile, &id],
                None,
                X_ACCOUNT_WRITE_TIMEOUT,
            )
            .await?;
        updated(&raw)
    }
    /// Clears a saved keyed-relay halt with the bundled node's `relay-resume`,
    /// which only removes `<state>/relay-halt` and syncs the directory. It is
    /// safe while the supervised node runs, so this never drains, stops or
    /// restarts it: that would drop every warm X client and interrupt accepted
    /// work. A running node keeps relay paused until it picks the change up.
    pub async fn resume_relay(&self) -> Result<()> {
        self.call(&["relay-resume"], None, 5).await?;
        if self.relay_halt_marker() {
            return Err(Error::CommandFailed);
        }
        Ok(())
    }
    fn relay_halt_marker(&self) -> bool {
        let path = self.state.join(RELAY_HALT_FILE);
        match std::fs::symlink_metadata(&path) {
            Err(_) => false,
            // Only a small regular file is read; anything else is a halt.
            Ok(meta) if meta.is_file() && meta.len() <= 4096 => {
                std::fs::read(&path).map_or(true, |raw| {
                    std::str::from_utf8(&raw).map_or(true, |text| text.trim() != LEGACY_RELAY_HALT)
                })
            }
            Ok(_) => true,
        }
    }
    pub async fn remove(&self, service: String, id: String) -> Result<()> {
        let _guard = self.mutation.lock().await;
        valid_selection(&service, &id, 1)?;
        // Removal is idempotent from the desktop's point of view. An earlier
        // timed-out command may already have committed the registration change.
        if !self
            .accounts()
            .await?
            .iter()
            .any(|a| a.service == service && a.id == id)
        {
            return Ok(());
        }
        let result = self
            .call(&["accounts", "remove", &service, &id], None, 5)
            .await;
        match result {
            Ok(raw) => {
                updated(&raw)?;
                if self
                    .accounts()
                    .await?
                    .iter()
                    .any(|a| a.service == service && a.id == id)
                {
                    return Err(Error::CommandFailed);
                }
                Ok(())
            }
            Err(Error::CommandTimeout) => {
                // Never repeat an ambiguous mutation. Read the registry through
                // the same bounded command to establish whether it committed.
                match self.accounts().await {
                    Ok(accounts)
                        if !accounts.iter().any(|a| a.service == service && a.id == id) =>
                    {
                        Ok(())
                    }
                    _ => Err(Error::CommandTimeout),
                }
            }
            Err(error) => Err(error),
        }
    }
    pub async fn start(&self) -> Result<()> {
        let _guard = self.mutation.lock().await;
        let mut running = self.running.lock().await;
        if running
            .as_mut()
            .is_some_and(|p| p.try_wait().ok().flatten().is_none())
        {
            return Err(Error::AlreadyRunning);
        }
        if !regular(&self.state.join("identity.json")) {
            return Err(Error::NotPaired);
        }
        if !regular(&self.helper) {
            return Err(Error::RuntimeUnavailable);
        }
        // Web serves pages without any provider account.
        let web = self.web.load(Ordering::SeqCst);
        if self.accounts().await?.is_empty() && !web {
            return Err(Error::AccountsUnavailable);
        }
        let mut cmd = self.command_with_web(&["desktop", "run"], web)?;
        // The node's stderr goes to its private local log; a log that cannot
        // be opened never stops the node from starting.
        let log = self
            .log_dir
            .as_deref()
            .and_then(|dir| crate::node_log::open(dir, &self.binary).ok());
        let logging = log.is_some();
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(log.map_or_else(Stdio::null, Stdio::from));
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|_| Error::RuntimeUnavailable)?;
        *self.owner.lock().await = child.stdin.take();
        *running = Some(child);
        self.web_running.store(web, Ordering::SeqCst);
        let bound = self
            .log_dir
            .clone()
            .filter(|_| logging)
            .map(|dir| tokio::spawn(crate::node_log::keep_bounded(dir)));
        self.stop_log_bound(bound);
        Ok(())
    }
    /// Ends the previous node's log rotation, starting `next` in its place.
    fn stop_log_bound(&self, next: Option<tokio::task::JoinHandle<()>>) {
        let mut bound = self.log_bound.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = std::mem::replace(&mut *bound, next) {
            previous.abort();
        }
    }
    pub async fn control(&self, action: &str) -> Result<()> {
        match action {
            "start" => self.start().await,
            "pause" => {
                self.call(&["drain"], None, 5).await?;
                Ok(())
            }
            "resume" => {
                self.call(&["resume"], None, 5).await?;
                Ok(())
            }
            "stop" => self.stop().await,
            _ => Err(Error::InvalidInput),
        }
    }
    pub async fn stop(&self) -> Result<()> {
        let _guard = self.mutation.lock().await;
        self.cancel_login().await?;
        self.cancel_x_login().await?;
        let mut running = self.running.lock().await;
        if let Some(child) = running.as_mut() {
            if child
                .try_wait()
                .map_err(|_| Error::CommandFailed)?
                .is_some()
            {
                *running = None;
                drop(self.owner.lock().await.take());
                self.stop_log_bound(None);
                return Ok(());
            }
            // EOF stops admission and drains accepted jobs in runWithOwner.
            // Only Pause should create a persistent marker across launches.
            drop(self.owner.lock().await.take());
            {
                // Node gives accepted work up to two minutes, within its lease.
                match tokio::time::timeout(Duration::from_secs(125), child.wait()).await {
                    Ok(result) => {
                        result.map_err(|_| Error::CommandFailed)?;
                    }
                    Err(_) => {
                        #[cfg(unix)]
                        {
                            if let Some(pid) = child.id() {
                                unsafe {
                                    libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                                }
                            }
                        }
                        child.kill().await.map_err(|_| Error::CommandFailed)?;
                        self.stop_log_bound(None);
                        return Err(Error::CommandTimeout);
                    }
                }
                *running = None;
                self.stop_log_bound(None);
            }
        }
        Ok(())
    }
    /// Writes one owner command to the supervised node: false when no node
    /// runs here or it did not take the line in time. The pipe stays open.
    pub async fn owner_command(&self, command: OwnerCommand) -> bool {
        tokio::time::timeout(OWNER_LINE_TIMEOUT, async {
            let mut owner = self.owner.lock().await;
            let pipe = owner.as_mut()?;
            pipe.write_all(command.line()).await.ok()?;
            pipe.flush().await.ok()
        })
        .await
        .ok()
        .flatten()
        .is_some()
    }
    pub async fn cancel_login(&self) -> Result<()> {
        if let Some(mut pending) = self.login.lock().await.take() {
            let _ = pending.child.kill().await;
            *self.login_error.lock().await = Some(Error::LoginFailed);
        }
        Ok(())
    }
    async fn codex_cli(&self) -> Option<PathBuf> {
        let candidates = [&self.codex_binary];
        for p in candidates {
            let Ok(p) = p.canonicalize() else { continue };
            if !regular(&p) {
                continue;
            }
            let mut cmd = Command::new(&p);
            cmd.arg("--version")
                .env_clear()
                .env("HOME", &self.state)
                .env("USERPROFILE", &self.state)
                .env("CODEX_HOME", self.state.join("runtime-probe"))
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            #[cfg(windows)]
            cmd.creation_flags(0x08000000);
            for name in ["SystemRoot", "WINDIR"] {
                if let Some(value) = std::env::var_os(name) {
                    cmd.env(name, value);
                }
            }
            let checked = tokio::time::timeout(Duration::from_secs(3), async {
                let mut child = cmd.spawn().ok()?;
                let stdout = child.stdout.take()?;
                let mut output = Vec::new();
                stdout.take(129).read_to_end(&mut output).await.ok()?;
                if output.len() > 128 {
                    return None;
                }
                let status = child.wait().await.ok()?;
                (status.success() && String::from_utf8_lossy(&output).trim() == CLI_VERSION)
                    .then_some(())
            })
            .await;
            if matches!(checked, Ok(Some(()))) {
                return Some(p);
            }
        }
        None
    }
    // Each login gets a fresh private CODEX_HOME that the node itself accepts.
    fn reserve_codex_login(&self, accounts: &[Account]) -> Result<(String, PathBuf)> {
        let profiles = self.state.join("codex-logins");
        private_dir_with_helper(&profiles, &self.binary)?;
        let (id, home) = new_codex_profile(&profiles, accounts, &self.binary, CODEX_PROFILE_NAMES)?;
        private_dir_with_helper(&home, &self.binary)?;
        Ok((id, home))
    }
    pub async fn connect_codex(&self, concurrency: u8) -> Result<()> {
        let _guard = self.mutation.lock().await;
        if !(1..=32).contains(&concurrency) {
            return Err(Error::InvalidInput);
        }
        let accounts = self.accounts().await?;
        let mut login = self.login.lock().await;
        if login.is_some() {
            return Err(Error::LoginBusy);
        }
        let cli = self.codex_cli().await.ok_or(Error::CliUnavailable)?;
        let (id, home) = self.reserve_codex_login(&accounts)?;
        let mut cmd = Command::new(cli);
        cmd.args(["-c", "cli_auth_credentials_store=\"file\"", "login"])
            .env_clear()
            .env("CODEX_HOME", &home)
            .current_dir(&home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x08000000);
        for name in [
            "HOME",
            "USERPROFILE",
            "SystemRoot",
            "WINDIR",
            "TEMP",
            "TMP",
            "TMPDIR",
            "PATH",
            "LANG",
        ] {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        let child = cmd.spawn().map_err(|_| Error::CliUnavailable)?;
        *login = Some(Login {
            child,
            id,
            concurrency,
            home,
            started: Instant::now(),
        });
        *self.login_error.lock().await = None;
        Ok(())
    }
    pub async fn finish_login(&self) {
        let _guard = self.mutation.lock().await;
        let mut login = self.login.lock().await;
        let Some(p) = login.as_mut() else { return };
        if p.started.elapsed() > Duration::from_secs(300) {
            let _ = p.child.kill().await;
            *self.login_error.lock().await = Some(Error::CommandTimeout);
            *login = None;
            return;
        }
        let Ok(Some(status)) = p.child.try_wait() else {
            return;
        };
        let p = login.take().unwrap();
        drop(login);
        if !status.success() || !regular(&p.home.join("auth.json")) {
            *self.login_error.lock().await = Some(Error::LoginFailed);
            return;
        }
        let Some(path) = p.home.to_str() else {
            *self.login_error.lock().await = Some(Error::LoginFailed);
            return;
        };
        if self
            .call(
                &[
                    "accounts",
                    "add",
                    "codex",
                    &p.id,
                    path,
                    &p.concurrency.to_string(),
                ],
                None,
                5,
            )
            .await
            .is_err()
        {
            *self.login_error.lock().await = Some(Error::LoginFailed);
        }
    }
    pub async fn save_preferences(&self, data: &crate::preferences::Data) -> Result<()> {
        let path = self.state.join("preferences.json");
        let raw = serde_json::to_vec(data).map_err(|_| Error::InvalidInput)?;
        let output = self
            .call(
                &[
                    "desktop",
                    "preferences-set",
                    path.to_str().ok_or(Error::InvalidInput)?,
                ],
                Some(raw),
                5,
            )
            .await?;
        let persisted: crate::preferences::Data =
            serde_json::from_slice(&output).map_err(|_| Error::PrivateStorageUnavailable)?;
        if &persisted != data {
            return Err(Error::PrivateStorageUnavailable);
        }
        Ok(())
    }
    pub async fn snapshot(&self) -> Snapshot {
        if self.prepare().is_err() {
            return Snapshot::default();
        }
        self.finish_login().await;
        let mut s = Snapshot {
            runtime_available: regular(&self.binary),
            helper_available: regular(&self.helper),
            paired: regular(&self.state.join("identity.json")),
            ..Default::default()
        };
        s.codex_login_available = self.codex_cli().await.is_some();
        if let Ok(accounts) = self.accounts().await {
            s.accounts_available = true;
            s.accounts = accounts;
        }
        if let Ok(raw) = self.call_bounded(&["status"], None, 5, 128 * 1024).await {
            s.observation = observation_projection(&raw).ok();
        }
        s.relay_halt_marker = self.relay_halt_marker();
        s.web_enabled = self.web.load(Ordering::SeqCst);
        s.web_browser = web_browser_on(self.web_browser);
        let mut run = self.running.lock().await;
        if let Some(p) = run.as_mut() {
            s.supervised = p.try_wait().ok().flatten().is_none();
            if !s.supervised {
                *run = None;
                drop(self.owner.lock().await.take());
            }
        }
        s.web_restart_pending =
            s.supervised && self.web_running.load(Ordering::SeqCst) != s.web_enabled;
        s.login_pending = self.login.lock().await.is_some();
        s.login_error = self.login_error.lock().await.clone();
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[tokio::test]
    async fn diagnostics_use_only_a_fixed_bounded_read_and_do_not_change_running_work() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(
            &binary,
            r##"#!/bin/sh
printf '%s\n' "$*" >> "$SCARLETT_STATE_DIR/calls"
case "$1" in
diagnostics) cat "$SCARLETT_STATE_DIR/diagnostics-fixture";;
*) exit 1;;
esac
"##,
        )
        .unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        node.prepare().unwrap();
        let child = Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        *node.running.lock().await = Some(child);
        let path = node.state.join("diagnostics-fixture");
        std::fs::write(
            &path,
            br#"{"version":1,"token":"SECRET","attempts":[],"summaries":[]}"#,
        )
        .unwrap();
        let safe = node.diagnostics().await;
        assert!(safe.available);
        assert!(!serde_json::to_string(&safe).unwrap().contains("SECRET"));
        for raw in [
            br#"{"version":1,"load_error":"SECRET","attempts":[],"summaries":[]}"#.as_slice(),
            b"older CLI: unknown command diagnostics",
        ] {
            std::fs::write(&path, raw).unwrap();
            let safe = node.diagnostics().await;
            assert!(!safe.available);
            assert!(safe.snapshot.is_none());
        }
        std::fs::write(&path, vec![b' '; crate::diagnostics::OUTPUT_LIMIT + 1]).unwrap();
        assert!(!node.diagnostics().await.available);
        assert!(
            node.running
                .lock()
                .await
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none()
        );
        let calls = std::fs::read_to_string(node.state.join("calls")).unwrap();
        assert_eq!(calls.lines().collect::<Vec<_>>(), vec!["diagnostics"; 4]);
    }
    #[tokio::test]
    async fn diagnostics_read_the_actual_node_with_an_empty_private_history() {
        let Some(binary) = test_node_helper() else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        let safe = node.diagnostics().await;
        assert!(
            safe.available,
            "actual node must support optional diagnostics"
        );
        let v = serde_json::to_value(safe.snapshot.unwrap()).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(v["attempts"], json!([]));
        assert_eq!(v["summaries"], json!([]));
    }
    #[test]
    fn all_provider_accounts_keep_bounded_read_metadata() {
        let accounts = vec![
            json!({"reads":{"search_rest_until":456,"post_comments":{"at":123,"http":403,"served":false,"body":"private"}}});
            MAX_ACCOUNT_RECORDS
        ];
        let raw = serde_json::to_vec(&json!({"accounts":accounts})).unwrap();
        let projected = observation_projection(&raw).unwrap();
        let reads = &projected["accounts"][MAX_ACCOUNT_RECORDS - 1]["reads"];
        assert_eq!(reads["search_rest_until"], 456);
        assert_eq!(reads["post_comments"]["http"], 403);
        assert!(!projected.to_string().contains("private"));
    }

    #[test]
    fn read_evidence_excludes_private_fields() {
        let raw = br#"{"accounts":[{"reads":{"search":{"at":123,"http":403,"code":64,"served":false,"body":"private"},"extra":"private"}}]}"#;
        let projected = observation_projection(raw).unwrap();
        assert_eq!(projected["accounts"][0]["reads"]["search"]["code"], 64);
        assert!(!projected.to_string().contains("private"));
    }

    #[test]
    fn browser_inventory_and_failures_never_project_paths_or_credentials() {
        let profile = json!({"id":"firefox_0123456789abcdef0123456789abcdef", "browser":"firefox", "label":"Firefox / Isolated"});
        let raw = serde_json::to_vec(&vec![profile.clone()]).unwrap();
        assert_eq!(browser_profile_projection(&raw).unwrap().len(), 1);
        for (key, value) in [
            ("path", "/private/browser"),
            ("auth_token", "synthetic-token"),
            ("browser", "chrome"),
            ("id", "../../escape"),
            ("label", "unsafe\nlabel"),
        ] {
            let mut invalid = profile.clone();
            invalid[key] = json!(value);
            assert!(
                browser_profile_projection(&serde_json::to_vec(&vec![invalid]).unwrap()).is_err()
            );
        }
        assert!(
            browser_profile_projection(&serde_json::to_vec(&vec![profile; 49]).unwrap()).is_err()
        );
        assert_eq!(
            browser_import_error(br#"{"status":"error","code":"browser_busy"}"#),
            Error::BrowserBusy
        );
        for raw in [
            br#"{"status":"error","code":"private-token"}"#.as_slice(),
            br#"{"status":"error","code":"browser_busy","auth_token":"private-token"}"#,
            br#"{"status":"updated","code":"browser_busy"}"#,
            b"private provider stderr",
        ] {
            assert_eq!(browser_import_error(raw), Error::CommandFailed);
        }
    }
    #[test]
    fn release_defaults_ignore_debug_endpoint_overrides() {
        let endpoints = Endpoints::resolve(
            false,
            Some("http://remote.example:18083"),
            Some("192.0.2.1:7047"),
            Some(Path::new("relative.pem")),
            Some(Path::new("ignored-coordinator.pem")),
        )
        .unwrap();
        assert_eq!(endpoints.coordinator, COORDINATOR);
        assert_eq!(endpoints.verifier, VERIFIER);
        assert!(endpoints.verifier_ca.is_none());
        assert!(endpoints.coordinator_ca.is_none());
    }
    #[test]
    fn debug_coordinator_requires_trusted_https_loopback_origin() {
        let temp = tempfile::tempdir().unwrap();
        let ca = temp.path().join("coordinator-ca.pem");
        std::fs::write(&ca, "synthetic CA fixture").unwrap();
        for origin in [
            "https://localhost:18443",
            "https://127.0.0.1:18443/",
            "https://[::1]:18443",
        ] {
            assert!(Endpoints::resolve(true, Some(origin), None, None, Some(&ca)).is_ok());
            assert!(Endpoints::resolve(true, Some(origin), None, None, None).is_err());
        }
        for origin in [
            "http://localhost:18083",
            "http://127.0.0.1:18083/",
            "https://network.scarlett.ai:18443",
            "https://192.0.2.1:18443",
            "https://localhost.evil.test:18443",
            "https://user:secret@localhost:18443",
            "https://localhost:18443/setup/",
            "https://localhost:18443/?next=evil",
            "https://localhost:18443/#evil",
            "https://localhost",
            "https://localhost:443",
            "ftp://localhost:18443",
        ] {
            assert!(Endpoints::resolve(true, Some(origin), None, None, Some(&ca)).is_err());
        }
        assert!(Endpoints::resolve(true, None, None, None, Some(&ca)).is_err());
        for invalid in [temp.path(), Path::new("relative.pem")] {
            assert!(
                Endpoints::resolve(
                    true,
                    Some("https://localhost:18443"),
                    None,
                    None,
                    Some(invalid)
                )
                .is_err()
            );
        }
    }
    #[cfg(unix)]
    #[test]
    fn local_verifier_requires_ca_and_never_enables_plaintext() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let ca = temp.path().join("local-ca.pem");
        std::fs::write(&ca, "synthetic CA fixture").unwrap();
        let link = temp.path().join("ca-link.pem");
        symlink(&ca, &link).unwrap();
        for verifier in ["127.0.0.1:17047", "[::1]:17047"] {
            assert!(Endpoints::resolve(true, None, Some(verifier), Some(&ca), None).is_ok());
        }
        assert!(Endpoints::resolve(true, None, Some("127.0.0.1:17047"), None, None).is_err());
        assert!(Endpoints::resolve(true, None, None, Some(&ca), None).is_err());
        for verifier in ["192.0.2.1:17047", "remote.example:17047", "127.0.0.1:443"] {
            assert!(Endpoints::resolve(true, None, Some(verifier), Some(&ca), None).is_err());
        }
        for invalid in [link.as_path(), temp.path(), Path::new("relative.pem")] {
            assert!(
                Endpoints::resolve(true, None, Some("127.0.0.1:17047"), Some(invalid), None)
                    .is_err()
            );
        }
        let binary = temp.path().join("node");
        std::fs::write(&binary, "synthetic node fixture").unwrap();
        let mut node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        node.endpoints = Endpoints::resolve(
            true,
            Some("https://localhost:18443"),
            Some("127.0.0.1:17047"),
            Some(&ca),
            Some(&ca),
        )
        .unwrap();
        let command = node.command(&["status"]).unwrap();
        let env = command
            .as_std()
            .get_envs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(
            env.get(std::ffi::OsStr::new("SCARLETT_VERIFIER_CA_FILE")),
            Some(&Some(ca.as_os_str()))
        );
        assert_eq!(
            env.get(std::ffi::OsStr::new("SCARLETT_COORDINATOR_CA_FILE")),
            Some(&Some(ca.as_os_str()))
        );
        assert!(!env.contains_key(std::ffi::OsStr::new("SCARLETT_VERIFIER_PLAINTEXT_FIXTURE")));
        assert!(!env.contains_key(std::ffi::OsStr::new("SCARLETT_LOCAL_FIXTURE")));
        // Renewal covers exactly the app-owned login profiles new_codex_profile makes.
        let managed = temp.path().join("state").join("codex-logins");
        assert_eq!(
            env.get(std::ffi::OsStr::new("SCARLETT_CODEX_MANAGED_ROOT")),
            Some(&Some(managed.as_os_str()))
        );
        let state = temp.path().join("state");
        let state_text = state.to_str().unwrap();
        for unusable in [
            PathBuf::from("relative-state"),
            PathBuf::from(format!("{state_text}{0}{0}x", std::path::MAIN_SEPARATOR)),
            state.join(".").join("x"),
            state.join("..").join("x"),
            PathBuf::from(format!("{state_text}\nx")),
        ] {
            assert_eq!(managed_codex_root(&unusable), None, "{unusable:?}");
        }
        assert_eq!(
            node.network_url("setup").unwrap(),
            "https://localhost:18443/setup/"
        );
        assert_eq!(
            node.network_url("https://evil.test"),
            Err(Error::InvalidInput)
        );
    }
    #[test]
    fn identities_cannot_be_paths_or_shell_args() {
        for id in ["../x", "x/y", "x;echo", "UPPER", "legacy", ""] {
            assert!(!valid_id(id));
        }
        assert!(valid_id("work-2"));
    }
    /// The real built node helper. Windows creates private directories only
    /// through it, so Windows runs must supply it (desktop-complete does).
    /// Unix runs use it when supplied to cross-check the node's own checks.
    fn test_node_helper() -> Option<PathBuf> {
        let helper = std::env::var_os("SCARLETT_TEST_NODE_BINARY").map(PathBuf::from);
        assert!(
            cfg!(unix) || helper.is_some(),
            "set SCARLETT_TEST_NODE_BINARY to the built scarlett-node.exe"
        );
        helper
    }
    /// A private profile root, as connect_codex prepares `codex-logins`.
    fn profile_root(temp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        let helper = test_node_helper().unwrap_or_else(|| temp.path().join("unused-helper"));
        let profiles = temp.path().join("codex-logins");
        private_dir_with_helper(&profiles, &helper).unwrap();
        (profiles, helper)
    }
    /// An unprotected directory: inherited-only ACL on Windows (as the earlier
    /// DirBuilder reservation left it), group/other access on Unix.
    fn unprotected_dir(path: &Path) {
        std::fs::create_dir(path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    #[test]
    fn automatic_codex_profiles_preserve_registered_and_abandoned_names() {
        let temp = tempfile::tempdir().unwrap();
        let (profiles, helper) = profile_root(&temp);
        unprotected_dir(&profiles.join("codex-1"));
        std::fs::write(profiles.join("codex-2"), "retained synthetic file").unwrap();
        let accounts = vec![Account {
            id: "codex-3".into(),
            service: "codex".into(),
            concurrency: 1,
            username: None,
        }];
        let (id, home) =
            new_codex_profile(&profiles, &accounts, &helper, CODEX_PROFILE_NAMES).unwrap();
        assert_eq!(id, "codex-4");
        assert_eq!(home, profiles.join("codex-4"));
        assert!(home.is_dir());
        assert_eq!(private_dir_with_helper(&home, &helper), Ok(()));
        assert_eq!(
            std::fs::read_to_string(profiles.join("codex-2")).unwrap(),
            "retained synthetic file"
        );
        // An older unprotected reservation is skipped, never adopted or repaired.
        assert_eq!(
            private_dir_with_helper(&profiles.join("codex-1"), &helper),
            Err(Error::PrivateStorageUnavailable)
        );
        // A cancelled, empty profile remains reserved for that login.
        assert_eq!(
            new_codex_profile(&profiles, &accounts, &helper, CODEX_PROFILE_NAMES)
                .unwrap()
                .0,
            "codex-5"
        );
    }
    #[test]
    fn automatic_codex_profiles_reserve_distinct_homes_concurrently() {
        let temp = tempfile::tempdir().unwrap();
        let (profiles, helper) = profile_root(&temp);
        let mut ids = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        new_codex_profile(&profiles, &[], &helper, CODEX_PROFILE_NAMES)
                            .unwrap()
                            .0
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 8);
        assert!(
            ids.iter()
                .all(|id| valid_id(id)
                    && private_dir_with_helper(&profiles.join(id), &helper).is_ok())
        );
    }
    #[test]
    fn automatic_codex_profiles_enforce_pool_and_storage_limits() {
        let temp = tempfile::tempdir().unwrap();
        let (profiles, helper) = profile_root(&temp);
        let accounts: Vec<_> = (0..MAX_CODEX_ACCOUNTS)
            .map(|i| Account {
                id: format!("old-{i}"),
                service: "codex".into(),
                concurrency: 1,
                username: None,
            })
            .collect();
        assert_eq!(
            new_codex_profile(&profiles, &accounts, &helper, CODEX_PROFILE_NAMES),
            Err(Error::AccountLimit)
        );
        assert_eq!(std::fs::read_dir(&profiles).unwrap().count(), 0);
        // X accounts never count toward the Codex limit.
        let mut mixed = accounts[1..].to_vec();
        mixed.push(Account {
            id: "x-one".into(),
            service: "x_read".into(),
            concurrency: 1,
            username: None,
        });
        assert_eq!(
            new_codex_profile(&profiles, &mixed, &helper, CODEX_PROFILE_NAMES)
                .unwrap()
                .0,
            "codex-1"
        );
        // Exhausted candidate names report the same limit, not missing support.
        std::fs::write(profiles.join("codex-2"), "retained synthetic file").unwrap();
        assert_eq!(
            new_codex_profile(&profiles, &[], &helper, 2),
            Err(Error::AccountLimit)
        );
        assert_eq!(
            serde_json::to_string(&Error::AccountLimit).unwrap(),
            "\"account_limit\""
        );
        assert_eq!(
            new_codex_profile(&profiles.join("missing"), &[], &helper, CODEX_PROFILE_NAMES),
            Err(Error::PrivateStorageUnavailable)
        );
        assert!(!profiles.join("missing").exists());
    }
    #[cfg(unix)]
    #[test]
    fn automatic_codex_profiles_skip_links_and_are_private() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let temp = tempfile::tempdir().unwrap();
        symlink(
            temp.path().join("missing-target"),
            temp.path().join("codex-1"),
        )
        .unwrap();
        let (id, home) =
            new_codex_profile(temp.path(), &[], Path::new("unused"), CODEX_PROFILE_NAMES).unwrap();
        assert_eq!(id, "codex-2");
        assert_eq!(
            std::fs::metadata(home).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(
            std::fs::symlink_metadata(temp.path().join("codex-1"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
    // Regression for Windows Connect Codex: the reserved CODEX_HOME must pass the
    // node's own private-dir check, not only this bridge's view of it.
    #[test]
    fn codex_login_reservation_passes_the_real_node_private_storage_check() {
        let Some(helper) = test_node_helper() else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let node = Node::new(
            temp.path().join("state"),
            helper.clone(),
            temp.path().join("prover"),
        );
        node.prepare().unwrap();
        let ok = json!({"ok": true});
        let (id, home) = node.reserve_codex_login(&[]).unwrap();
        assert_eq!(id, "codex-1");
        assert_eq!(home, node.state.join("codex-logins").join("codex-1"));
        assert_eq!(
            private_helper(&helper, "private-dir", &home),
            Ok(ok.clone())
        );
        let orphan = node.state.join("codex-logins").join("codex-2");
        unprotected_dir(&orphan);
        assert_eq!(
            private_helper(&helper, "private-dir", &orphan),
            Err(Error::PrivateStorageUnavailable)
        );
        let (id, home) = node.reserve_codex_login(&[]).unwrap();
        assert_eq!(id, "codex-3");
        assert_eq!(private_helper(&helper, "private-dir", &home), Ok(ok));
        assert_eq!(
            private_helper(&helper, "private-dir", &orphan),
            Err(Error::PrivateStorageUnavailable)
        );
        // The helper itself reports a taken name instead of failing.
        assert_eq!(
            private_helper(&helper, "private-dir-new", &home),
            Ok(json!({"status": "exists"}))
        );
    }
    #[test]
    fn projection_drops_secret_paths_and_unknown_fields() {
        let raw=br#"[{"id":"work","service":"codex","concurrency":1,"path":"SECRET_PATH","token":"SECRET"}]"#;
        let safe = serde_json::to_string(&account_projection(raw).unwrap()).unwrap();
        assert!(!safe.contains("SECRET"));
        let status=observation_projection(br#"{"state":"running","credential":"SECRET","services":[{"type":"x_read","state":"configured","token":"SECRET"}],"accounts":[{"id":"work","service":"codex","path":"SECRET"}]}"#).unwrap();
        assert!(!status.to_string().contains("SECRET"));
        // A full journal is shown plainly; its record counts stay local.
        let status = observation_projection(br#"{"state":"running","journal_full":true,"journal_capacity":{"records":1024,"available_records":0}}"#).unwrap();
        assert_eq!(status["journal_full"], json!(true));
        assert!(status.get("journal_capacity").is_none());
        // The coordinator's release notice reaches the update toast.
        let status = observation_projection(br#"{"state":"running","release":"0.1.10","latest_release":"0.1.11","update_available":true,"update_required":false}"#).unwrap();
        assert_eq!(status["latest_release"], json!("0.1.11"));
        assert_eq!(status["update_available"], json!(true));
        assert_eq!(status["update_required"], json!(false));
    }
    #[test]
    fn account_identity_projection_keeps_only_a_bounded_verified_handle() {
        let raw = br#"[{"id":"one","service":"x_read","concurrency":1,"username":"known_user","provider_user_id":"SECRET","path":"SECRET"}]"#;
        let safe = serde_json::to_string(&account_projection(raw).unwrap()).unwrap();
        assert!(safe.contains("known_user"));
        assert!(!safe.contains("SECRET"));
        for username in [
            "",
            "abcdefghijklmnop",
            "@known_user",
            "user\nname",
            "user/name",
        ] {
            let raw = serde_json::to_vec(
                &json!([{"id":"one","service":"x_read","concurrency":1,"username":username}]),
            )
            .unwrap();
            assert_eq!(account_projection(&raw).err(), Some(Error::CommandFailed));
        }
        let status = observation_projection(br#"{"accounts":[{"id":"one","service":"x_read","state":"duplicate_account","username":"known_user","provider_user_id":"SECRET"},{"id":"two","service":"x_read","username":"private/provider/SECRET"}]}"#).unwrap();
        assert_eq!(status["accounts"][0]["username"], json!("known_user"));
        assert_eq!(status["accounts"][0]["state"], json!("duplicate_account"));
        assert!(status["accounts"][1].get("username").is_none());
        assert!(!status.to_string().contains("SECRET"));
        assert_eq!(
            browser_import_error(br#"{"status":"error","code":"duplicate_account"}"#),
            Error::DuplicateAccount
        );
        assert!(x_login_projection(br#"{"status":"error","code":"duplicate_account"}"#).is_ok());
        assert_eq!(
            browser_import_error(br#"{"status":"error","code":"identity_mismatch"}"#),
            Error::IdentityMismatch
        );
        assert!(x_login_projection(br#"{"status":"error","code":"identity_mismatch"}"#).is_ok());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn x_account_writes_allow_verification_and_project_identity_errors() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        let script = r##"#!/bin/sh
case "$1 $2" in
'accounts list') printf '[{"id":"one","service":"x_read","concurrency":1}]';;
'accounts connect'|'accounts reconnect')
  cat >/dev/null
  if [ -e "$SCARLETT_STATE_DIR/error-code" ]; then
    printf '{"status":"error","code":"%s"}' "$(cat "$SCARLETT_STATE_DIR/error-code")"
    exit 1
  fi
  /bin/sleep 6
  printf '{"status":"updated"}';;
*) exit 1;;
esac
"##;
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        // Each command deliberately exceeds the previous five-second native
        // limit, while staying below the bounded verification budget.
        node.connect_x(
            "two".into(),
            1,
            "synthetic-auth".into(),
            "synthetic-csrf".into(),
            None,
        )
        .await
        .unwrap();
        node.reconnect_x(
            "one".into(),
            "synthetic-auth".into(),
            "synthetic-csrf".into(),
        )
        .await
        .unwrap();
        std::fs::write(node.state.join("error-code"), "duplicate_account").unwrap();
        assert_eq!(
            node.connect_x(
                "two".into(),
                1,
                "synthetic-auth".into(),
                "synthetic-csrf".into(),
                None,
            )
            .await,
            Err(Error::DuplicateAccount)
        );
        std::fs::write(node.state.join("error-code"), "identity_mismatch").unwrap();
        assert_eq!(
            node.reconnect_x(
                "one".into(),
                "synthetic-auth".into(),
                "synthetic-csrf".into()
            )
            .await,
            Err(Error::IdentityMismatch)
        );
    }
    #[cfg(unix)]
    fn removal_fixture(temp: &tempfile::TempDir) -> Node {
        use std::os::unix::fs::PermissionsExt;
        let binary = temp.path().join("node");
        let script = r##"#!/bin/sh
printf '%s\n' "$*" >> "$SCARLETT_STATE_DIR/calls"
case "$1 $2" in
'accounts list')
  if [ -e "$SCARLETT_STATE_DIR/bad-list" ]; then printf 'private-malformed-data';
  elif [ -e "$SCARLETT_STATE_DIR/removed" ]; then printf '[]';
  else printf '[{"id":"one","service":"x_read","concurrency":1}]'; fi;;
'accounts remove')
  case "$(cat "$SCARLETT_STATE_DIR/mode")" in
    malformed) touch "$SCARLETT_STATE_DIR/removed"; printf 'private-malformed-data';;
    retained) printf '{"status":"updated"}';;
    failed) printf 'private-provider-secret' >&2; exit 1;;
    timeout_removed) touch "$SCARLETT_STATE_DIR/removed"; exec /bin/sleep 10;;
    timeout_retained) exec /bin/sleep 10;;
    bad_readback) touch "$SCARLETT_STATE_DIR/bad-list"; printf '{"status":"updated"}';;
    *) touch "$SCARLETT_STATE_DIR/removed"; printf '{"status":"updated"}';;
  esac;;
'desktop run') cat >/dev/null;;
'drain ') ;;
*) exit 1;;
esac
"##;
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let helper = temp.path().join("helper");
        std::fs::write(&helper, "synthetic helper fixture").unwrap();
        let node = Node::new(temp.path().join("state"), binary, helper);
        node.prepare().unwrap();
        std::fs::write(node.state.join("identity.json"), "{}").unwrap();
        std::fs::write(node.state.join("mode"), "updated").unwrap();
        node
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn removal_confirms_absence_without_stopping_the_running_x_node() {
        let temp = tempfile::tempdir().unwrap();
        let node = removal_fixture(&temp);
        node.start().await.unwrap();
        let began = Instant::now();
        while !std::fs::read_to_string(node.state.join("calls"))
            .is_ok_and(|c| c.contains("desktop run"))
        {
            assert!(began.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        std::fs::write(node.state.join("calls"), "").unwrap();
        node.remove("x_read".into(), "one".into()).await.unwrap();
        assert!(
            node.running
                .lock()
                .await
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none()
        );
        assert_eq!(
            std::fs::read_to_string(node.state.join("calls")).unwrap(),
            "accounts list\naccounts remove x_read one\naccounts list\n"
        );
        // Repeat removal acknowledges the authoritative absent registry, with
        // no second mutation even if the previous action was uncertain.
        node.remove("x_read".into(), "one".into()).await.unwrap();
        let calls = std::fs::read_to_string(node.state.join("calls")).unwrap();
        assert_eq!(calls.matches("accounts remove").count(), 1);
        assert!(
            !calls
                .lines()
                .any(|call| call == "drain" || call == "desktop run")
        );
        node.stop().await.unwrap();
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn removal_requires_acknowledgement_and_readback_and_bounds_errors() {
        for mode in ["malformed", "retained", "failed", "bad_readback"] {
            let temp = tempfile::tempdir().unwrap();
            let node = removal_fixture(&temp);
            std::fs::write(node.state.join("mode"), mode).unwrap();
            assert_eq!(
                node.remove("x_read".into(), "one".into()).await,
                Err(Error::CommandFailed)
            );
            let calls = std::fs::read_to_string(node.state.join("calls")).unwrap();
            assert_eq!(calls.matches("accounts remove").count(), 1);
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn removal_timeout_reads_back_once_and_never_retries_the_mutation() {
        for (mode, expected) in [
            ("timeout_removed", Ok(())),
            ("timeout_retained", Err(Error::CommandTimeout)),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let node = removal_fixture(&temp);
            std::fs::write(node.state.join("mode"), mode).unwrap();
            assert_eq!(node.remove("x_read".into(), "one".into()).await, expected);
            assert_eq!(
                std::fs::read_to_string(node.state.join("calls")).unwrap(),
                "accounts list\naccounts remove x_read one\naccounts list\n"
            );
        }
    }
    #[test]
    fn projection_keeps_relay_state_and_only_known_proof_modes() {
        let status = observation_projection(
            br#"{"state":"running","relay_halted":true,"services":[{"kind":"x_read","state":"configured","capacity":1,"proof_modes":["mpc","relay","SECRET"],"models":["SECRET"]},{"kind":"codex","state":"ready","proof_modes":"SECRET"}],"accounts":[{"id":"one","service":"x_read","state":"auth_required","last_error_code":"auth_required","path":"SECRET"}]}"#,
        )
        .unwrap();
        assert!(!status.to_string().contains("SECRET"));
        assert_eq!(status["relay_halted"], json!(true));
        assert_eq!(status["services"][0]["kind"], json!("x_read"));
        assert_eq!(status["services"][0]["state"], json!("configured"));
        assert_eq!(
            status["services"][0]["proof_modes"],
            json!(["mpc", "relay"])
        );
        assert!(status["services"][1].get("proof_modes").is_none());
        assert_eq!(status["accounts"][0]["state"], json!("auth_required"));
        assert_eq!(
            status["accounts"][0]["last_error_code"],
            json!("auth_required")
        );
        let unhalted = observation_projection(br#"{"state":"running","services":[]}"#).unwrap();
        assert!(unhalted.get("relay_halted").is_none());
        let resting = observation_projection(
            br#"{"state":"running","relay_rest_until":"2026-10-28T18:00:00Z","services":[]}"#,
        )
        .unwrap();
        assert_eq!(resting["relay_rest_until"], json!("2026-10-28T18:00:00Z"));
    }
    #[test]
    fn projection_keeps_only_known_browser_fields() {
        let status = observation_projection(
            br#"{"state":"running","services":[{"kind":"web","state":"ready","capacity":4,"in_flight":1,"egress":"direct","browser":{"state":"ready","capacity":2,"in_flight":1,"version":"155.0.8059.39","path":"SECRET","cookies":["SECRET"],"nested":{"x":"SECRET"}}},{"kind":"x_read","state":"ready","browser":"SECRET"},{"kind":"codex","state":"ready","browser":{"state":"unavailable","reason":"browser_downloading","capacity":0,"in_flight":0}}]}"#,
        )
        .unwrap();
        assert!(!status.to_string().contains("SECRET"));
        assert_eq!(
            status["services"][0]["browser"],
            json!({"state":"ready","capacity":2,"in_flight":1,"version":"155.0.8059.39"})
        );
        assert!(status["services"][1].get("browser").is_none());
        assert_eq!(
            status["services"][2]["browser"]["reason"],
            json!("browser_downloading")
        );
    }
    #[test]
    fn projection_keeps_the_last_answered_heartbeat_and_dispatch_health() {
        let status = observation_projection(br#"{"state":"running","last_heartbeat_at":"2026-10-11T10:00:01Z","last_heartbeat_ok_at":"2026-10-11T10:00:00.123456789Z","heartbeat_error_class":"timeout","dispatch_health":{"missed_streak":3,"suspect_until":"2026-10-11T10:04:00Z","node_id":"SECRET"}}"#).unwrap();
        assert!(!status.to_string().contains("SECRET"));
        assert!(status.get("heartbeat_error_class").is_none());
        assert_eq!(
            status["last_heartbeat_ok_at"],
            json!("2026-10-11T10:00:00.123456789Z")
        );
        assert_eq!(
            status["dispatch_health"],
            json!({"missed_streak":3,"suspect_until":"2026-10-11T10:04:00Z"})
        );
        // Not suspect is null; a node without the fields has neither.
        let status = observation_projection(
            br#"{"state":"running","dispatch_health":{"missed_streak":0,"suspect_until":null}}"#,
        )
        .unwrap();
        assert_eq!(
            status["dispatch_health"],
            json!({"missed_streak":0,"suspect_until":null})
        );
        let older = observation_projection(
            br#"{"state":"running","last_heartbeat_at":"2026-10-11T10:00:00Z"}"#,
        )
        .unwrap();
        assert!(older.get("dispatch_health").is_none());
        assert!(older.get("last_heartbeat_ok_at").is_none());
        // Malformed values are dropped one field at a time.
        for health in [
            json!({"missed_streak":-1,"suspect_until":5}),
            json!({"missed_streak":1.5,"suspect_until":"2".repeat(41)}),
            json!({"missed_streak":"3","suspect_until":"2026-10-11\n"}),
            json!({"missed_streak":2_000_000,"suspect_until":["SECRET"]}),
        ] {
            let raw =
                serde_json::to_vec(&json!({"state":"running","dispatch_health":health})).unwrap();
            assert_eq!(
                observation_projection(&raw).unwrap()["dispatch_health"],
                json!({})
            );
        }
        for health in [json!("SECRET"), json!([1]), json!(null)] {
            let raw =
                serde_json::to_vec(&json!({"state":"running","dispatch_health":health})).unwrap();
            assert!(
                observation_projection(&raw)
                    .unwrap()
                    .get("dispatch_health")
                    .is_none()
            );
        }
        // A streak beside it passes as a number, like the other scalars.
        let status = observation_projection(
            br#"{"state":"running","missed_streak":2,"last_heartbeat_ok_at":null}"#,
        )
        .unwrap();
        assert_eq!(status["missed_streak"], json!(2));
        assert!(status.get("last_heartbeat_ok_at").is_none());
    }
    /// A fake bundled node that records each invocation and serves a halted,
    /// running status. `relay-resume` removes the marker unless told not to.
    #[cfg(unix)]
    fn relay_fixture(temp: &tempfile::TempDir) -> Node {
        use std::os::unix::fs::PermissionsExt;
        let binary = temp.path().join("node");
        let script = r##"#!/bin/sh
printf '%s\n' "$*" >> "$SCARLETT_STATE_DIR/calls"
case "$1 $2" in
'accounts list') printf '[{"id":"one","service":"x_read","concurrency":1}]';;
'desktop run') cat >/dev/null;;
'drain ') ;;
'status ') printf '{"state":"running","relay_halted":true,"services":[{"kind":"x_read","state":"ready","proof_modes":["mpc"]}]}';;
'relay-resume ') [ -e "$SCARLETT_STATE_DIR/keep-halt" ] || rm -f "$SCARLETT_STATE_DIR/relay-halt"; printf '{"state":"running"}';;
*) exit 1;;
esac
"##;
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let helper = temp.path().join("helper");
        std::fs::write(&helper, "synthetic helper fixture").unwrap();
        let node = Node::new(temp.path().join("state"), binary, helper);
        node.prepare().unwrap();
        std::fs::write(node.state.join("identity.json"), "{}").unwrap();
        node
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn relay_resume_runs_only_the_bundled_command_and_never_restarts_the_node() {
        let temp = tempfile::tempdir().unwrap();
        let node = relay_fixture(&temp);
        let marker = node.state.join(RELAY_HALT_FILE);
        std::fs::write(
            &marker,
            "verifier sealed a request this node did not authorize\n",
        )
        .unwrap();
        node.start().await.unwrap();
        let calls = node.state.join("calls");
        let began = Instant::now();
        while !std::fs::read_to_string(&calls).is_ok_and(|c| c.contains("desktop run")) {
            assert!(began.elapsed() < Duration::from_secs(5));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let halted = node.snapshot().await;
        assert!(halted.supervised && halted.relay_halt_marker);
        assert_eq!(halted.observation.unwrap()["relay_halted"], json!(true));
        // The fixed bundled binary with a cleared environment: never PATH.
        let command = node.command(&["relay-resume"]).unwrap();
        assert_eq!(command.as_std().get_program(), node.binary.as_os_str());
        assert!(
            !command
                .as_std()
                .get_envs()
                .any(|(name, _)| name == std::ffi::OsStr::new("PATH"))
        );
        std::fs::write(node.state.join("calls"), "").unwrap();
        node.resume_relay().await.unwrap();
        assert!(!marker.exists());
        assert_eq!(
            std::fs::read_to_string(node.state.join("calls")).unwrap(),
            "relay-resume\n"
        );
        // The supervised node keeps running; it picks the change up itself, so
        // the status may still say halted while the saved halt is gone.
        let pending = node.snapshot().await;
        assert!(pending.supervised);
        assert!(!pending.relay_halt_marker);
        assert_eq!(pending.observation.unwrap()["relay_halted"], json!(true));
        assert!(
            !std::fs::read_to_string(node.state.join("calls"))
                .unwrap()
                .lines()
                .any(|call| call == "drain" || call.starts_with("desktop"))
        );
        // A marker the command did not remove is reported, not assumed gone.
        std::fs::write(
            &marker,
            "verifier sealed a request this node did not authorize\n",
        )
        .unwrap();
        std::fs::write(node.state.join("keep-halt"), "").unwrap();
        assert_eq!(node.resume_relay().await, Err(Error::CommandFailed));
        assert!(node.snapshot().await.relay_halt_marker);
        node.stop().await.unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn a_marker_from_an_earlier_release_raises_no_relay_halt() {
        let temp = tempfile::tempdir().unwrap();
        let node = relay_fixture(&temp);
        let marker = node.state.join(RELAY_HALT_FILE);
        assert!(!node.relay_halt_marker());
        std::fs::write(&marker, format!("{LEGACY_RELAY_HALT}\n")).unwrap();
        assert!(!node.relay_halt_marker());
        std::fs::write(
            &marker,
            "verifier sealed a request this node did not authorize\n",
        )
        .unwrap();
        assert!(node.relay_halt_marker());
        // Anything the app cannot read as the legacy text stays a halt.
        for content in [&b"\xff\xfe"[..], &[b' '; 5000][..], &b""[..]] {
            std::fs::write(&marker, content).unwrap();
            assert!(node.relay_halt_marker());
        }
        std::fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink(temp.path().join("helper"), &marker).unwrap();
        assert!(node.relay_halt_marker());
    }
    #[tokio::test]
    async fn relay_resume_clears_the_real_node_marker_and_is_repeatable() {
        let Some(binary) = test_node_helper() else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("prover"),
        );
        node.prepare().unwrap();
        let marker = node.state.join(RELAY_HALT_FILE);
        std::fs::write(
            &marker,
            "verifier sealed a request this node did not authorize\n",
        )
        .unwrap();
        assert!(node.snapshot().await.relay_halt_marker);
        node.resume_relay().await.unwrap();
        assert!(!marker.exists());
        assert!(!node.snapshot().await.relay_halt_marker);
        node.resume_relay().await.unwrap();
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn x_reimport_replaces_only_a_registered_account_through_fixed_commands() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        let script = r##"#!/bin/sh
case "$1 $2" in
'accounts list') printf '[{"id":"one","service":"x_read","concurrency":2},{"id":"work","service":"codex","concurrency":1}]';;
'accounts reconnect') cat > "$SCARLETT_STATE_DIR/captured.json"; printf '%s\n' "$@" > "$SCARLETT_STATE_DIR/args"; printf '{"status":"updated"}';;
'accounts reimport-x') printf '%s\n' "$@" > "$SCARLETT_STATE_DIR/args"; printf 'synthetic-private-provider-error' >&2; printf '{"status":"error","code":"browser_busy"}'; exit 1;;
*) exit 1;;
esac
"##;
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        node.reconnect_x(
            "one".into(),
            "synthetic_token".into(),
            "synthetic_ct0".into(),
        )
        .await
        .unwrap();
        let args = std::fs::read_to_string(node.state.join("args")).unwrap();
        assert_eq!(args, "accounts\nreconnect\nx_read\none\n");
        let input: Value =
            serde_json::from_slice(&std::fs::read(node.state.join("captured.json")).unwrap())
                .unwrap();
        assert_eq!(
            input,
            json!({"auth_token":"synthetic_token","ct0":"synthetic_ct0"})
        );
        std::fs::remove_file(node.state.join("args")).unwrap();
        // Unknown, Codex and malformed IDs never reach the node's write path.
        for id in ["missing", "work", "../one"] {
            assert_eq!(
                node.reconnect_x(id.into(), "token".into(), "csrf".into())
                    .await,
                Err(Error::InvalidInput)
            );
        }
        assert_eq!(
            node.reconnect_x("one".into(), "bad;token".into(), "csrf".into())
                .await,
            Err(Error::InvalidInput)
        );
        assert!(!node.state.join("args").exists());
        let profile = "firefox_0123456789abcdef0123456789abcdef";
        assert_eq!(
            node.reimport_x(profile.into(), "one".into()).await,
            Err(Error::BrowserBusy)
        );
        assert_eq!(
            std::fs::read_to_string(node.state.join("args")).unwrap(),
            format!("accounts\nreimport-x\n{profile}\none\n")
        );
        assert_eq!(
            node.reimport_x("/private/arbitrary-path".into(), "one".into())
                .await,
            Err(Error::InvalidInput)
        );
        assert_eq!(
            node.reimport_x(profile.into(), "missing".into()).await,
            Err(Error::InvalidInput)
        );
    }
    #[tokio::test]
    async fn x_removal_uses_the_real_node_registry_and_retains_private_credentials() {
        let Some(binary) = test_node_helper() else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary.clone(),
            temp.path().join("prover"),
        );
        node.prepare().unwrap();
        let homes = node.state.join("accounts");
        private_dir_with_helper(&homes, &binary).unwrap();
        let home = homes.join("x_read-one");
        private_dir_with_helper(&home, &binary).unwrap();
        let session = home.join("session.json");
        let registry = node.state.join("accounts.json");
        // Reuse the actual helper to create protected private files on both
        // platforms. Overwriting the synthetic bytes preserves each file ACL.
        // No authentication command or provider connection is involved.
        let session_seed = home.join("bearer");
        let registry_seed = node.state.join("bearer");
        private_helper(&binary, "bearer", &session_seed).unwrap();
        private_helper(&binary, "bearer", &registry_seed).unwrap();
        std::fs::rename(session_seed, &session).unwrap();
        std::fs::rename(registry_seed, &registry).unwrap();
        let synthetic_session =
            br#"{"auth_token":"synthetic-retained-auth","ct0":"synthetic-retained-csrf"}"#;
        std::fs::write(&session, synthetic_session).unwrap();
        std::fs::write(
            &registry,
            serde_json::to_vec(&json!({"version":1,"accounts":[{"id":"one","service":"x_read","path":session,"concurrency":2}]})).unwrap(),
        ).unwrap();
        let before = node.accounts().await.unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].id, "one");
        assert_eq!(before[0].concurrency, 2);
        node.remove("x_read".into(), "one".into()).await.unwrap();
        assert!(node.accounts().await.unwrap().is_empty());
        assert_eq!(std::fs::read(&session).unwrap(), synthetic_session);
        // The actual CLI acknowledgement and desktop absence read-back support
        // an idempotent second action without touching retained credentials.
        node.remove("x_read".into(), "one".into()).await.unwrap();
        assert_eq!(std::fs::read(&session).unwrap(), synthetic_session);
        let stored: Value = serde_json::from_slice(&std::fs::read(&registry).unwrap()).unwrap();
        assert_eq!(stored["accounts"], json!([]));
    }
    #[test]
    fn x_and_reddit_account_projections_accept_thirty_two_each() {
        let mut accounts = Vec::new();
        let mut health = Vec::new();
        for i in 1..=32 {
            for service in ["x_read", "reddit_read"] {
                let id = format!("account-{i}");
                accounts.push(json!({"id":id,"service":service,"concurrency":1}));
                health.push(json!({"id":id,"service":service,"state":"ready"}));
            }
        }
        assert_eq!(
            account_projection(&serde_json::to_vec(&accounts).unwrap())
                .unwrap()
                .len(),
            64
        );
        let status =
            observation_projection(&serde_json::to_vec(&json!({"accounts":health})).unwrap())
                .unwrap();
        assert_eq!(status["accounts"].as_array().unwrap().len(), 64);
    }
    #[test]
    fn unrecognized_registry_is_not_mocked_ready() {
        assert!(account_projection(br#"{"status":"updated"}"#).is_err());
        assert!(
            account_projection(br#"[{"id":"../x","service":"codex","concurrency":1}]"#).is_err()
        );
    }
    #[cfg(unix)]
    #[test]
    fn private_storage_refuses_links_and_shared_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = tempfile::tempdir().unwrap();
        let p = root.path().join("state");
        private_dir(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(private_dir(&p), Err(Error::PrivateStorageUnavailable));
        let q = root.path().join("link");
        symlink(&p, &q).unwrap();
        assert_eq!(private_dir(&q), Err(Error::PrivateStorageUnavailable));
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn codex_connect_assigns_profiles_and_cancellation_never_reuses_them() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(
            &binary,
            "#!/bin/sh\n[ \"$1 $2\" = 'accounts list' ] || exit 1\nprintf '[]'\n",
        )
        .unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let resources = temp.path().join("resources");
        let cli = resources.join("runtime/codex/bin/codex");
        std::fs::create_dir_all(cli.parent().unwrap()).unwrap();
        std::fs::write(&cli, "#!/bin/sh\nif [ \"$1\" = '--version' ]; then printf 'codex-cli 0.159.2\\n'; exit 0; fi\n[ \"$1\" = '-c' ] && [ \"$2\" = 'cli_auth_credentials_store=\"file\"' ] && [ \"$3\" = 'login' ] || exit 1\nexec /bin/sleep 30\n").unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        )
        .with_provider_runtime(&resources);
        node.connect_codex(1).await.unwrap();
        {
            let login = node.login.lock().await;
            let pending = login.as_ref().unwrap();
            assert_eq!(pending.id, "codex-1");
            assert_eq!(pending.concurrency, 1);
            assert_eq!(pending.home, node.state.join("codex-logins/codex-1"));
        }
        assert_eq!(node.connect_codex(1).await, Err(Error::LoginBusy));
        assert!(!node.state.join("codex-logins/codex-2").exists());
        node.cancel_login().await.unwrap();
        node.connect_codex(1).await.unwrap();
        assert_eq!(node.login.lock().await.as_ref().unwrap().id, "codex-2");
        node.cancel_login().await.unwrap();
        assert!(node.state.join("codex-logins/codex-1").is_dir());
        assert!(node.state.join("codex-logins/codex-2").is_dir());
        assert!(node.login.lock().await.is_none());
        assert!(node.accounts().await.unwrap().is_empty());
    }
    #[tokio::test]
    async fn reddit_password_and_batch_sign_ins_hold_updates() {
        let temp = tempfile::tempdir().unwrap();
        let node = Node::new(
            temp.path().join("state"),
            temp.path().join("node"),
            temp.path().join("helper"),
        );
        assert!(!node.login_in_progress().await);
        for mode in [RedditLoginMode::Single, RedditLoginMode::Batch] {
            for in_flight in [true, false] {
                *node.reddit_login.lock().await = Some(RedditLoginSlot {
                    mode,
                    in_flight,
                    child: None,
                });
                assert!(node.login_in_progress().await);
                *node.reddit_login.lock().await = None;
                assert!(!node.login_in_progress().await);
            }
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn a_killed_parked_reddit_sign_in_holds_neither_updates_nor_sign_ins() {
        let temp = tempfile::tempdir().unwrap();
        let node = Node::new(
            temp.path().join("state"),
            temp.path().join("node"),
            temp.path().join("helper"),
        );
        for mode in [RedditLoginMode::Single, RedditLoginMode::Batch] {
            let child = Command::new("/bin/sleep")
                .arg("30")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let pid = child.id().unwrap().to_string();
            *node.reddit_login.lock().await = Some(RedditLoginSlot {
                mode,
                in_flight: false,
                child: Some(XLogin {
                    reddit: true,
                    child,
                    id: "r01".into(),
                }),
            });
            // A live parked sign-in still holds updates.
            assert!(node.login_in_progress().await);
            let killed = std::process::Command::new("kill")
                .args(["-KILL", &pid])
                .status()
                .unwrap();
            assert!(killed.success());
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while node.login_in_progress().await {
                assert!(
                    std::time::Instant::now() < deadline,
                    "killed sign-in still holds updates"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(node.reddit_login.lock().await.is_none());
        }
        // An in-flight slot is the exchange's to clear, whatever its child does.
        *node.reddit_login.lock().await = Some(RedditLoginSlot {
            mode: RedditLoginMode::Single,
            in_flight: true,
            child: None,
        });
        assert!(node.login_in_progress().await);
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn codex_login_uses_only_the_fixed_bundled_native_runtime() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let bundled = temp.path().join("resources/runtime/codex/bin/codex");
        std::fs::create_dir_all(bundled.parent().unwrap()).unwrap();
        // Even a compatible sibling outside the fixed resource layout is ignored.
        let sibling = temp.path().join("codex");
        std::fs::write(&sibling, "#!/bin/sh\nprintf 'codex-cli 0.159.2\\n'\n").unwrap();
        std::fs::set_permissions(&sibling, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            temp.path().join("node"),
            temp.path().join("helper"),
        )
        .with_provider_runtime(&temp.path().join("resources"));
        assert!(node.codex_cli().await.is_none());
        std::fs::write(&bundled, "#!/bin/sh\nprintf 'codex-cli 0.154.0\\n'\n").unwrap();
        std::fs::set_permissions(&bundled, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(node.codex_cli().await.is_none());
        std::fs::write(&bundled, "#!/bin/sh\n[ \"$CODEX_HOME\" = \"$HOME/runtime-probe\" ] || exit 1\nprintf 'codex-cli 0.159.2\\n'\n").unwrap();
        assert_eq!(
            node.codex_cli().await,
            Some(bundled.canonicalize().unwrap())
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn secrets_use_stdin_and_account_support_is_real() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let binary = tmp.path().join("node");
        let script = "#!/bin/sh\ncase \"$1 $2\" in\n'accounts list') printf '[]';;\n'accounts connect') cat > \"$SCARLETT_STATE_DIR/captured.json\"; printf '%s\n' \"$@\" > \"$SCARLETT_STATE_DIR/args\"; printf '{\"status\":\"updated\"}';;\n*) exit 1;;\nesac\n";
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(tmp.path().join("state"), binary, tmp.path().join("helper"));
        node.connect_x(
            "one".into(),
            1,
            "synthetic_token".into(),
            "synthetic_ct0".into(),
            None,
        )
        .await
        .unwrap();
        let args = std::fs::read_to_string(node.state.join("args")).unwrap();
        assert_eq!(args, "accounts\nconnect\nx_read\none\n1\n");
        assert!(!args.contains("synthetic"));
        let input: Value =
            serde_json::from_slice(&std::fs::read(node.state.join("captured.json")).unwrap())
                .unwrap();
        assert_eq!(
            input,
            json!({"auth_token":"synthetic_token","ct0":"synthetic_ct0"})
        );
        assert_eq!(
            node.connect_x("../x".into(), 1, "token".into(), "csrf".into(), None)
                .await,
            Err(Error::InvalidInput)
        );
    }
    #[test]
    fn reddit_session_requires_a_nonempty_string_token() {
        for input in ["{}", r#"{"token":null}"#, r#"{"token":1}"#, r#"{"token":""}"#] {
            assert_eq!(reddit_session_input(input), Err(Error::InvalidInput));
        }
        assert!(reddit_session_input(r#"{"token":"fixture"}"#).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reddit_session_json_uses_fixed_connect_and_reconnect_commands() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let binary = tmp.path().join("node");
        let script = "#!/bin/sh\ncase \"$1 $2\" in\n'accounts list') printf '[{\"id\":\"r01\",\"service\":\"reddit_read\",\"concurrency\":1,\"username\":\"RedditUser01\"}]';;\n'accounts connect'|'accounts reconnect') cat > \"$SCARLETT_STATE_DIR/captured.json\"; printf '%s\\n' \"$@\" > \"$SCARLETT_STATE_DIR/args\"; printf '{\"status\":\"updated\"}';;\n*) exit 1;;\nesac\n";
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(tmp.path().join("state"), binary, tmp.path().join("helper"));
        let session = r#"{"username":"RedditUser01","token":"secret-token","cookies":{"token_v2":"secret-token","reddit_session":"secret-session","csrf_token":"secret-csrf"},"proxy":"socks5://user:pass@p.webshare.io:1080"}"#;
        node.connect_reddit("r01".into(), 1, session.into())
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(node.state.join("args")).unwrap(),
            "accounts\nconnect\nreddit_read\nr01\n1\n"
        );
        let input: Value =
            serde_json::from_slice(&std::fs::read(node.state.join("captured.json")).unwrap())
                .unwrap();
        assert_eq!(input, serde_json::from_str::<Value>(session).unwrap());
        node.reconnect_reddit("r01".into(), session.into())
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(node.state.join("args")).unwrap(),
            "accounts\nreconnect\nreddit_read\nr01\n"
        );
        assert_eq!(
            node.connect_reddit("../r".into(), 1, session.into()).await,
            Err(Error::InvalidInput)
        );
        assert_eq!(
            node.reconnect_reddit("r01".into(), "not json".into()).await,
            Err(Error::InvalidInput)
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn browser_import_delegates_only_ids_and_projects_fixed_nonzero_failure() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        let script = r##"#!/bin/sh
case "$1 $2" in
'accounts list') printf '[]';;
'accounts browser-profiles') printf '[{"id":"firefox_0123456789abcdef0123456789abcdef","browser":"firefox","label":"Firefox / Isolated"}]';;
'accounts import-x') printf '%s\n' "$@" > "$SCARLETT_STATE_DIR/args"; printf 'synthetic-private-provider-error' >&2; printf '{"status":"error","code":"browser_busy"}'; exit 1;;
*) exit 1;;
esac
"##;
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        let profiles = node.browser_profiles().await.unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(
            node.import_x(profiles[0].id.clone(), "browser-one".into(), 2, None)
                .await,
            Err(Error::BrowserBusy)
        );
        let args = std::fs::read_to_string(node.state.join("args")).unwrap();
        assert_eq!(
            args,
            "accounts\nimport-x\nfirefox_0123456789abcdef0123456789abcdef\nbrowser-one\n2\n"
        );
        assert_eq!(
            node.import_x("/private/arbitrary-path".into(), "one".into(), 1, None)
                .await,
            Err(Error::InvalidInput)
        );
        assert_eq!(
            std::fs::read_to_string(node.state.join("args")).unwrap(),
            args
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn failed_pairing_is_not_retried_or_returned_raw() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(&binary, "#!/bin/sh\ncat > \"$SCARLETT_STATE_DIR/pair-input\"\nprintf 'attempt\\n' >> \"$SCARLETT_STATE_DIR/attempts\"\nprintf 'SECRET_RAW_PROVIDER_OUTPUT'\nexit 1\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        let code = "a".repeat(64);
        assert_eq!(node.pair(code.clone()).await, Err(Error::CommandFailed));
        assert_eq!(
            std::fs::read_to_string(node.state.join("attempts")).unwrap(),
            "attempt\n"
        );
        assert_eq!(
            std::fs::read_to_string(node.state.join("pair-input")).unwrap(),
            format!("{code}\n")
        );
        assert_eq!(
            serde_json::to_string(&Error::CommandFailed).unwrap(),
            "\"command_failed\""
        );
    }
    #[cfg(unix)]
    #[test]
    fn launcher_sets_bounded_x_capacity_without_inheriting_environment() {
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(&binary, "synthetic node").unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        let assert_env = |expected: &str| {
            let command = node.command(&["desktop", "run"]).unwrap();
            let env: std::collections::HashMap<_, _> = command.as_std().get_envs().collect();
            assert_eq!(
                env.get(std::ffi::OsStr::new("SCARLETT_X_CONCURRENCY"))
                    .unwrap()
                    .unwrap(),
                std::ffi::OsStr::new(expected)
            );
            assert_eq!(
                env.get(std::ffi::OsStr::new("SCARLETT_X_ACCOUNT_CONCURRENCY"))
                    .unwrap()
                    .unwrap(),
                std::ffi::OsStr::new("1")
            );
            assert!(!env.contains_key(std::ffi::OsStr::new("SCARLETT_CREDENTIAL")));
        };
        assert_env("2");
        node.set_x_concurrency(12).unwrap();
        assert_env("12");
        for invalid in [0, crate::preferences::MAX_X_CONCURRENCY + 1, u8::MAX] {
            assert_eq!(node.set_x_concurrency(invalid), Err(Error::InvalidInput));
        }
        assert_env("12");
    }
    #[cfg(unix)]
    #[test]
    fn launcher_serves_web_by_default_and_follows_the_setting() {
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(&binary, "synthetic node").unwrap();
        let mut node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        let env = |node: &Node| -> std::collections::HashMap<String, Option<String>> {
            node.command(&["desktop", "run"])
                .unwrap()
                .as_std()
                .get_envs()
                .map(|(k, v)| {
                    (
                        k.to_string_lossy().into_owned(),
                        v.map(|v| v.to_string_lossy().into_owned()),
                    )
                })
                .collect()
        };
        // No saved setting: web is on, with Auto, the node's adaptive limit.
        let web = env(&node);
        assert_eq!(
            web["SCARLETT_SERVICES"].as_deref(),
            Some("codex,x_read,reddit_read,web")
        );
        assert_eq!(web["SCARLETT_WEB_CONCURRENCY"].as_deref(), Some("auto"));
        assert!(!web.contains_key("SCARLETT_WEB_EGRESS_PROXY"));
        // Web pages at once: Auto passes `auto`, a fixed number passes
        // through, and anything above the desktop ceiling is refused without
        // changing the saved value.
        node.set_web_concurrency(12).unwrap();
        assert_eq!(
            env(&node)["SCARLETT_WEB_CONCURRENCY"].as_deref(),
            Some("12")
        );
        for invalid in [crate::preferences::MAX_WEB_CONCURRENCY + 1, u8::MAX] {
            assert_eq!(node.set_web_concurrency(invalid), Err(Error::InvalidInput));
        }
        assert_eq!(
            env(&node)["SCARLETT_WEB_CONCURRENCY"].as_deref(),
            Some("12")
        );
        node.set_web_concurrency(0).unwrap();
        assert_eq!(
            env(&node)["SCARLETT_WEB_CONCURRENCY"].as_deref(),
            Some("auto")
        );
        // The node's platform default applies unless the trusted environment
        // set the browser tier explicitly; it is passed on only with web.
        assert!(!web.contains_key("SCARLETT_WEB_BROWSER"));
        node.set_web(false);
        let plain = env(&node);
        assert_eq!(
            plain["SCARLETT_SERVICES"].as_deref(),
            Some("codex,x_read,reddit_read")
        );
        assert!(!plain.contains_key("SCARLETT_WEB_CONCURRENCY"));
        node.web_browser = web_browser_setting(Some("on"));
        assert!(!env(&node).contains_key("SCARLETT_WEB_BROWSER"));
        node.set_web(true);
        assert_eq!(env(&node)["SCARLETT_WEB_BROWSER"].as_deref(), Some("on"));
        for (value, want) in [
            (Some("off"), Some("off")),
            (Some("on"), Some("on")),
            (Some("ON"), None),
            (Some("1"), None),
            (Some("on; rm"), None),
            (None, None),
        ] {
            assert_eq!(web_browser_setting(value), want, "{value:?}");
        }
        // The dashboard's stopped-node browser tile follows the same rule,
        // with the node's own platform default when nothing is passed on.
        assert!(web_browser_on(Some("on")));
        assert!(!web_browser_on(Some("off")));
        assert_eq!(web_browser_on(None), !cfg!(windows));
        assert!(
            include_str!("../../../internal/config/config.go").contains(
                r#"func WebBrowserDefault(goos string) bool { return goos != "windows" }"#
            )
        );
    }
    #[cfg(unix)]
    #[test]
    fn launcher_passes_browser_pages_at_once_within_the_web_limit() {
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(&binary, "synthetic node").unwrap();
        let mut node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        let pages = |node: &Node| -> Option<String> {
            node.command(&["desktop", "run"])
                .unwrap()
                .as_std()
                .get_envs()
                .find(|(k, _)| *k == "SCARLETT_WEB_BROWSER_CONCURRENCY")
                .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
        };
        node.web_browser = web_browser_setting(Some("on"));
        // Auto passes nothing, so the node picks from its memory.
        assert_eq!(pages(&node), None);
        // A number passes through with Auto web, whose ceiling is above it.
        for n in 1..=crate::preferences::MAX_WEB_BROWSER_CONCURRENCY {
            node.set_web_browser_concurrency(n).unwrap();
            assert_eq!(pages(&node), Some(n.to_string()));
        }
        // Above the node's own ceiling is refused, keeping the saved value.
        for invalid in [crate::preferences::MAX_WEB_BROWSER_CONCURRENCY + 1, u8::MAX] {
            assert_eq!(
                node.set_web_browser_concurrency(invalid),
                Err(Error::InvalidInput)
            );
        }
        assert_eq!(pages(&node).as_deref(), Some("4"));
        // A fixed Web pages at once below it caps what the node is told, so
        // the node still starts; the saved choice applies again above it.
        for (web, want) in [(1, "1"), (2, "2"), (4, "4"), (16, "4"), (0, "4")] {
            node.set_web_concurrency(web).unwrap();
            assert_eq!(pages(&node).as_deref(), Some(want), "web {web}");
        }
        node.set_web_browser_concurrency(1).unwrap();
        node.set_web_concurrency(2).unwrap();
        assert_eq!(pages(&node).as_deref(), Some("1"));
        // Only with web, and only when the browser runs.
        node.set_web(false);
        assert_eq!(pages(&node), None);
        node.set_web(true);
        node.web_browser = web_browser_setting(Some("off"));
        assert_eq!(pages(&node), None);
        node.web_browser = None;
        assert_eq!(pages(&node).is_some(), !cfg!(windows));
        node.set_web_browser_concurrency(0).unwrap();
        assert_eq!(pages(&node), None);
        // The node's rules this mirrors: the desktop's 1-4 sits inside the
        // node's 1-16, never above web, and Auto web's ceiling of 16.
        let config = include_str!("../../../internal/config/config.go");
        for rule in [
            r#"return errors.New("invalid SCARLETT_WEB_BROWSER_CONCURRENCY; use 1-16")"#,
            "const MaxWebBrowserConcurrency = 16",
            "c.WebBrowser && c.WebBrowserConcurrency > c.WebConcurrency",
            "c.WebConcurrencyAuto, c.WebConcurrency = true, WebAutoMax",
            "WebAutoMax   = 16",
        ] {
            assert!(config.contains(rule), "{rule}");
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn web_node_starts_without_accounts_and_applies_changes_on_restart() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        let helper = temp.path().join("helper");
        std::fs::write(&binary, "#!/bin/sh\ncase \"$1 $2\" in\n'accounts list') printf '[]';;\n'desktop run') cat >/dev/null;;\n'drain ') exit 0;;\n'status ') printf '{\"state\":\"running\",\"services\":[{\"kind\":\"web\",\"state\":\"configured\",\"capacity\":4,\"egress\":\"direct\",\"max_input_bytes\":32768}]}';;\n*) exit 1;;\nesac\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&helper, "synthetic helper fixture").unwrap();
        let node = Node::new(temp.path().join("state"), binary, helper);
        node.prepare().unwrap();
        std::fs::write(node.state.join("identity.json"), "{}").unwrap();
        node.set_web(false);
        assert_eq!(node.start().await, Err(Error::AccountsUnavailable));
        assert!(!node.snapshot().await.web_enabled);
        node.set_web(true);
        node.start().await.unwrap();
        let snapshot = node.snapshot().await;
        assert!(snapshot.web_enabled && snapshot.supervised && !snapshot.web_restart_pending);
        assert_eq!(snapshot.web_browser, !cfg!(windows));
        let service = &snapshot.observation.unwrap()["services"][0];
        assert_eq!(service["kind"], "web");
        assert_eq!(service["egress"], "direct");
        assert!(service.get("max_input_bytes").is_none());
        // Turning web off while it runs never restarts accepted work: the
        // running node keeps its services until the next Stop and Start.
        node.set_web(false);
        let snapshot = node.snapshot().await;
        assert!(!snapshot.web_enabled && snapshot.supervised && snapshot.web_restart_pending);
        node.set_web(true);
        assert!(!node.snapshot().await.web_restart_pending);
        node.set_web(false);
        node.stop().await.unwrap();
        let snapshot = node.snapshot().await;
        assert!(!snapshot.supervised && !snapshot.web_restart_pending);
        assert_eq!(node.start().await, Err(Error::AccountsUnavailable));
    }
    /// The saved setting reaches the node helper and back, through the real
    /// helper when one is supplied (desktop-complete builds it).
    #[tokio::test]
    async fn web_setting_persists_off_through_the_node_helper() {
        let Some(helper) = std::env::var_os("SCARLETT_TEST_NODE_BINARY").map(PathBuf::from) else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().join("state");
        let node = Node::new(state.clone(), helper.clone(), temp.path().join("prover"));
        node.prepare().unwrap();
        let saved = crate::preferences::Preferences::load(&state, &helper)
            .unwrap()
            .snapshot()
            .unwrap();
        assert!(saved.serve_web);
        let mut off = saved.clone();
        off.serve_web = false;
        node.save_preferences(&off).await.unwrap();
        let reopened = crate::preferences::Preferences::load(&state, &helper)
            .unwrap()
            .snapshot()
            .unwrap();
        assert_eq!(reopened, off);
        assert!(state.join("web-preferences-v1.json").is_file());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn stop_drains_through_eof_without_turning_stop_into_pause() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        let helper = temp.path().join("helper");
        std::fs::write(&binary, "#!/bin/sh\ncase \"$1 $2\" in\n'accounts list') printf '[{\"id\":\"work\",\"service\":\"codex\",\"concurrency\":1}]';;\n'desktop run') cat >/dev/null; printf 'drained' > \"$SCARLETT_STATE_DIR/drain-observed\";;\n'drain ') printf 'paused' > \"$SCARLETT_STATE_DIR/drain\";;\n*) exit 1;;\nesac\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(temp.path().join("state"), binary, helper.clone());
        assert_eq!(node.start().await, Err(Error::NotPaired));
        node.prepare().unwrap();
        std::fs::write(node.state.join("identity.json"), "{}").unwrap();
        assert_eq!(node.start().await, Err(Error::RuntimeUnavailable));
        std::fs::write(&helper, "synthetic helper fixture").unwrap();
        node.start().await.unwrap();
        assert_eq!(node.start().await, Err(Error::AlreadyRunning));
        let began = Instant::now();
        node.stop().await.unwrap();
        assert!(began.elapsed() < Duration::from_secs(5));
        assert!(node.running.lock().await.is_none());
        assert_eq!(
            std::fs::read_to_string(node.state.join("drain-observed")).unwrap(),
            "drained"
        );
        assert!(!node.drain_marker());
        node.start().await.unwrap();
        node.control("pause").await.unwrap();
        node.stop().await.unwrap();
        assert!(node.drain_marker());
        assert_eq!(
            node.control("shell-command").await,
            Err(Error::InvalidInput)
        );
    }
    /// The supervised node's stderr lands in its private log, including what
    /// it writes while draining after the owner pipe closes, and across
    /// restarts. Other commands' stderr is still discarded, and a log that
    /// cannot be private never keeps the node from starting.
    #[cfg(unix)]
    #[tokio::test]
    async fn supervised_node_stderr_goes_to_its_private_log() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        let helper = temp.path().join("helper");
        std::fs::write(&binary, "#!/bin/sh\ncase \"$1 $2\" in\n'accounts list') echo 'accounts stderr' >&2; printf '[]';;\n'desktop run') echo 'heartbeat: synthetic' >&2; cat >/dev/null; echo 'drained' >&2;;\n'drain ') ;;\n*) exit 1;;\nesac\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(&helper, "synthetic helper fixture").unwrap();
        let logs = temp.path().join("Logs").join("Scarlett Node");
        let log = logs.join(crate::node_log::FILE);
        let node = Node::new(temp.path().join("state"), binary.clone(), helper.clone())
            .with_log_dir(Some(logs.clone()));
        node.prepare().unwrap();
        std::fs::write(node.state.join("identity.json"), "{}").unwrap();
        for run in 1..=2 {
            node.start().await.unwrap();
            let began = Instant::now();
            while std::fs::read_to_string(&log)
                .unwrap_or_default()
                .matches("heartbeat")
                .count()
                < run
            {
                assert!(began.elapsed() < Duration::from_secs(5));
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            node.stop().await.unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "heartbeat: synthetic\ndrained\n".repeat(2)
        );
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&logs), mode(&log)), (0o700, 0o600));
        // A log directory others can read is refused, and the node runs
        // with its stderr discarded.
        let shared = temp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
        let node = Node::new(temp.path().join("state2"), binary, helper)
            .with_log_dir(Some(shared.clone()));
        node.prepare().unwrap();
        std::fs::write(node.state.join("identity.json"), "{}").unwrap();
        node.start().await.unwrap();
        assert!(node.snapshot().await.supervised);
        node.stop().await.unwrap();
        assert_eq!(std::fs::read_dir(&shared).unwrap().count(), 0);
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_and_oversized_stdout_are_bounded() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(&binary, "#!/bin/sh\ncase \"$1\" in slow) exec sleep 10;; large) head -c 70000 /dev/zero;; esac\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        let start = Instant::now();
        assert_eq!(
            node.call(&["slow"], None, 1).await,
            Err(Error::CommandTimeout)
        );
        assert!(start.elapsed() < Duration::from_secs(3));
        assert_eq!(
            node.call(&["large"], None, 2).await,
            Err(Error::CommandFailed)
        );
    }
    #[test]
    fn x_login_projection_rejects_unknown_secrets_and_provider_errors() {
        assert!(
            x_login_projection(br#"{"status":"pending","id":"one","password":"secret"}"#).is_err()
        );
        assert!(x_login_projection(br#"{"status":"error","code":"raw-provider-detail"}"#).is_err());
        assert!(x_login_projection(br#"{"status":"pending","id":"one","challenge_id":"challenge","method":"email","destination":"f***@example.test","expires_at":"2026-10-05T23:00:00Z"}"#).is_ok());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn interactive_x_login_owns_one_pipe_and_rejects_wrong_account() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(&binary,r##"#!/bin/sh
[ "$1" = desktop ] && [ "$2" = x-login ] && [ "$#" = 2 ] || exit 9
read -r start
printf '%s\n' '{"status":"pending","id":"one","challenge_id":"challenge","method":"email","destination":"f***@example.test","expires_at":"2026-10-05T23:00:00Z"}'
read -r continuation
printf '%s\n' '{"status":"updated","id":"one"}'
"##).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        let result = node
            .start_x_login(
                "one".into(),
                1,
                false,
                "fixture".into(),
                "synthetic-password".into(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(result.status, "pending");
        assert!(matches!(
            node.continue_x_login("other".into(), "challenge".into(), "123456".into())
                .await,
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            node.start_x_login(
                "two".into(),
                1,
                false,
                "fixture".into(),
                "password".into(),
                None,
            )
            .await,
            Err(Error::LoginBusy)
        ));
        assert_eq!(
            node.continue_x_login("one".into(), "challenge".into(), "123456".into())
                .await
                .unwrap()
                .status,
            "updated"
        );
        assert!(node.x_login.lock().await.is_none());
        assert!(
            node.continue_x_login("one".into(), "challenge".into(), "123456".into())
                .await
                .is_err()
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn interactive_x_cancel_interrupts_in_flight_login() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(&binary, "#!/bin/sh\nread -r start\nread -r owner\n").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = std::sync::Arc::new(Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        ));
        let worker = node.clone();
        let started = tokio::spawn(async move {
            worker
                .start_x_login(
                    "one".into(),
                    1,
                    false,
                    "fixture".into(),
                    "password".into(),
                    None,
                )
                .await
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        tokio::time::timeout(Duration::from_secs(2), node.cancel_x_login())
            .await
            .unwrap()
            .unwrap();
        assert!(started.await.unwrap().is_err());
        assert!(node.x_login.lock().await.is_none());
    }
    #[test]
    fn x_browser_override_is_local_absolute_and_forwarded_only_by_native() {
        let temp = tempfile::tempdir().unwrap();
        let browser = temp.path().join("chrome");
        std::fs::write(&browser, "fixture").unwrap();
        assert!(browser_override(Some(Path::new("relative-chrome"))).is_err());
        assert!(browser_override(Some(temp.path())).is_err());
        assert_eq!(
            browser_override(Some(&browser)).unwrap(),
            Some(browser.clone())
        );
        let binary = test_node_helper().unwrap_or_else(|| {
            let binary = temp.path().join("node");
            std::fs::write(&binary, "fixture").unwrap();
            binary
        });
        let mut node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        node.x_login_browser = Some(browser.clone());
        let command = node.command(&["desktop", "x-login"]).unwrap();
        assert!(
            command
                .as_std()
                .get_envs()
                .any(|(key, value)| key == "SCARLETT_X_LOGIN_BROWSER"
                    && value == Some(browser.as_os_str()))
        );
    }
    #[test]
    fn read_health_projects_allowlisted_warmup_fields_and_drops_invalid_values() {
        for stage in ["cooloff", "light_reads", "graduated_search", "seasoned"] {
            let projected = read_health(&json!({
                "warmup_stage": stage,
                "warmup_day": 14,
                "day_reads": 0,
                "day_limit": 10_000,
                "secret": "private"
            }));
            assert_eq!(projected["warmup_stage"], json!(stage));
            assert_eq!(projected["warmup_day"], json!(14));
            assert_eq!(projected["day_reads"], json!(0));
            assert_eq!(projected["day_limit"], json!(10_000));
            assert!(projected.get("secret").is_none());
        }
        // Boundary values: warmup_day 1 and 30, day_reads/day_limit 0 and 10_000.
        let low = read_health(&json!({"warmup_day": 1, "day_reads": 0, "day_limit": 0}));
        assert_eq!(low["warmup_day"], json!(1));
        assert_eq!(low["day_reads"], json!(0));
        assert_eq!(low["day_limit"], json!(0));
        let high = read_health(&json!({"warmup_day": 30, "day_reads": 10_000, "day_limit": 10_000}));
        assert_eq!(high["warmup_day"], json!(30));
        assert_eq!(high["day_reads"], json!(10_000));
        assert_eq!(high["day_limit"], json!(10_000));
        // Invalid or unallowlisted values are dropped individually.
        for bad in [
            json!({"warmup_stage": "unknown", "warmup_day": 0, "day_reads": -1, "day_limit": 10_001}),
            json!({"warmup_stage": 123, "warmup_day": 31, "day_reads": 10_001, "day_limit": -5}),
            json!({"warmup_stage": "COOLOFF", "warmup_day": 1.5, "day_reads": "5", "day_limit": true}),
            json!({"warmup_stage": "cooloff\n", "warmup_day": -1, "day_reads": null, "day_limit": {}}),
        ] {
            assert_eq!(read_health(&bad), json!({}), "{bad}");
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn x_account_commands_forward_aged_flag_only_when_explicitly_requested() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let binary = tmp.path().join("node");
        let script = r##"#!/bin/sh
case "$1 $2" in
'accounts list') printf '[]';;
'accounts connect') cat >/dev/null; printf '%s\n' "$@" > "$SCARLETT_STATE_DIR/args"; printf '{"status":"updated"}';;
'accounts import-x') printf '%s\n' "$@" > "$SCARLETT_STATE_DIR/args"; printf '{"status":"updated"}';;
'desktop x-login')
  read -r start
  printf '%s\n' "$start" > "$SCARLETT_STATE_DIR/login-start.json"
  printf '%s\n' '{"status":"updated","id":"one"}'
  ;;
*) exit 1;;
esac
"##;
        std::fs::write(&binary, script).unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(tmp.path().join("state"), binary, tmp.path().join("helper"));

        // connect_x: aged=Some(true) appends --aged; None / Some(false) omit it.
        node.connect_x(
            "one".into(),
            1,
            "synthetic_token".into(),
            "synthetic_ct0".into(),
            Some(true),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(node.state.join("args")).unwrap(),
            "accounts\nconnect\nx_read\none\n1\n--aged\n"
        );
        node.connect_x(
            "one".into(),
            1,
            "synthetic_token".into(),
            "synthetic_ct0".into(),
            Some(false),
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(node.state.join("args")).unwrap(),
            "accounts\nconnect\nx_read\none\n1\n"
        );

        // import_x: aged=Some(true) appends --aged; None / Some(false) omit it.
        let profile = "firefox_0123456789abcdef0123456789abcdef";
        node.import_x(profile.into(), "one".into(), 1, Some(true))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(node.state.join("args")).unwrap(),
            format!("accounts\nimport-x\n{profile}\none\n1\n--aged\n")
        );
        node.import_x(profile.into(), "one".into(), 1, Some(false))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(node.state.join("args")).unwrap(),
            format!("accounts\nimport-x\n{profile}\none\n1\n")
        );

        // start_x_login: !reconnect && aged==Some(true) includes "aged": true.
        node.start_x_login(
            "one".into(),
            1,
            false,
            "fixture".into(),
            "synthetic-password".into(),
            Some(true),
        )
        .await
        .unwrap();
        let payload: Value =
            serde_json::from_slice(&std::fs::read(node.state.join("login-start.json")).unwrap())
                .unwrap();
        assert_eq!(payload["aged"], json!(true));

        // start_x_login: reconnect=true never forwards "aged", even if Some(true).
        node.start_x_login(
            "one".into(),
            1,
            true,
            "fixture".into(),
            "synthetic-password".into(),
            Some(true),
        )
        .await
        .unwrap();
        let payload: Value =
            serde_json::from_slice(&std::fs::read(node.state.join("login-start.json")).unwrap())
                .unwrap();
        assert!(payload.get("aged").is_none());

        // start_x_login: aged=None/Some(false) omits "aged".
        node.start_x_login(
            "one".into(),
            1,
            false,
            "fixture".into(),
            "synthetic-password".into(),
            Some(false),
        )
        .await
        .unwrap();
        let payload: Value =
            serde_json::from_slice(&std::fs::read(node.state.join("login-start.json")).unwrap())
                .unwrap();
        assert!(payload.get("aged").is_none());
    }

    #[test]
    fn reddit_login_and_batch_projections_enforce_safe_bounds() {
        let ok = reddit_login_projection(
            br#"{"status":"pending","id":"r01","challenge_id":"ch-1","method":"browser_challenge"}"#,
        )
        .unwrap();
        assert_eq!(ok.status, "pending");
        assert_eq!(ok.id, "r01");
        assert!(
            reddit_login_projection(
                br#"{"status":"updated","id":"r01","cookies":{"token_v2":"secret"}}"#
            )
            .is_err()
        );
        let batch = reddit_batch_projection(
            br#"{"status":"challenge","current_id":"r01","accounts":[{"id":"r01","state":"challenge","challenge_id":"ch-1"},{"id":"r02","state":"pending"}]}"#,
        )
        .unwrap();
        assert_eq!(batch.accounts.len(), 2);
        assert_eq!(batch.current_id, "r01");
        assert!(
            reddit_batch_projection(
                br#"{"status":"active","current_id":"r01","accounts":[{"id":"r01","state":"unknown"}]}"#
            )
            .is_err()
        );
    }
}
