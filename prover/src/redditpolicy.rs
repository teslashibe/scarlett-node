//! What a verifier accepts for a Reddit read: one public GET to www.reddit.com
//! or oauth.reddit.com whose host, operation and exact request target are pinned
//! by the job. Only Reddit's session cookies and OAuth bearer values are hidden.
//! Listing pages after the first must use the cursor recorded from their source.

use std::{collections::BTreeMap, ops::Range, str};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    policy::find,
    xpolicy::{self, Exchange, ProofMode},
};

pub const WWW_HOST: &str = "www.reddit.com";
pub const OAUTH_HOST: &str = "oauth.reddit.com";
pub const MAX_RECV: usize = 5 << 20;
// Count serialized bytes too. Control characters and quotes can make the
// durable representation much larger than a decoded response.
const MAX_ENCODED_EXCHANGE: usize = 6 << 20;

/// Reserve space for the payload, at most MAX_EXCHANGES fulfilled 200 bodies,
/// any extra unfulfilled attempts (whose non-200 bodies are cleared), and the
/// bounded receipt envelope.
#[cfg(unix)]
pub fn receipt_bound(payload_bytes: usize, attempts: usize) -> u64 {
    let fulfilled = attempts.min(MAX_EXCHANGES);
    let unfulfilled = attempts.saturating_sub(fulfilled);
    (payload_bytes + fulfilled * MAX_ENCODED_EXCHANGE + unfulfilled * 1024 + (64 << 10)) as u64
}
const MAX_RECV_BODY: usize = MAX_RECV;
const MAX_EXCHANGES: usize = 10;
const MAX_ATTEMPTS: usize = 30;
const MAX_SECRET: usize = 4096;
const SECRET_COOKIES: [(&str, usize); 6] = [("token_v2", MAX_SECRET), ("reddit_session", MAX_SECRET), ("csrf_token", MAX_SECRET), ("loid", MAX_SECRET), ("session", MAX_SECRET), ("session_tracker", MAX_SECRET)];
const FORBIDDEN_HEADERS: &[&str] = &["content-length", "transfer-encoding", "te", "trailer", "expect", "upgrade", "x-http-method-override", "x-http-method", "x-method-override", "x-original-url", "x-rewrite-url"];
const SEARCH: &str = "search";
const SUBREDDIT_SEARCH: &str = "subreddit_search";
const SUBREDDIT_LISTING: &str = "subreddit_listing";
const POST_INFO: &str = "post_info";
const POST_COMMENTS: &str = "post_comments";
const PAGED: &[&str] = &[SEARCH, SUBREDDIT_SEARCH, SUBREDDIT_LISTING];

/// One read the job pays for. `target` is the exact origin-form request target,
/// including its encoded query. `cursor_from: k` replaces nothing in `target`:
/// the request must add the `after` cursor returned by exchange k.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub operation: String,
    pub host: String,
    pub target: String,
    #[serde(default)]
    pub cursor_from: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    #[serde(rename = "type")]
    kind: String,
    exchanges: Vec<Spec>,
    #[serde(default)]
    max_attempts: Option<usize>,
    #[serde(default)]
    proof_mode: ProofMode,
    #[serde(default)]
    proof_policy: Option<String>,
}

pub fn proof_mode(job: &Value) -> Result<ProofMode> {
    let job: Job = serde_json::from_value(job.clone()).context("invalid reddit.read job")?;
    match (job.proof_mode, job.proof_policy.as_deref()) {
        (ProofMode::Mpc, None) => Ok(ProofMode::Mpc),
        (ProofMode::Relay, Some(crate::relay::REDDIT_POLICY)) => Ok(ProofMode::Relay),
        _ => bail!("Reddit proof mode and policy do not match"),
    }
}

pub fn validate_job(job: &Value) -> Result<(Vec<Spec>, usize)> {
    let job: Job = serde_json::from_value(job.clone()).context("invalid reddit.read job")?;
    if job.kind != "reddit.read" {
        bail!("job payload must be a reddit.read");
    }
    let n = job.exchanges.len();
    if !(1..=MAX_EXCHANGES).contains(&n) {
        bail!("reddit.read needs 1-{MAX_EXCHANGES} exchanges");
    }
    let host = job.exchanges[0].host.as_str();
    if !valid_host(host) {
        bail!("exchange 0: invalid Reddit host");
    }
    for (i, spec) in job.exchanges.iter().enumerate() {
        let at = |what: &str| format!("exchange {i}: {what}");
        if job.exchanges[..i].contains(spec) {
            bail!(at("duplicate requested read"));
        }
        if spec.host != host || operation_for_target(&spec.host, &spec.target).as_deref() != Some(spec.operation.as_str()) {
            bail!(at("operation, host and target do not name the same public Reddit read"));
        }
        if let Some(k) = spec.cursor_from {
            if k >= i {
                bail!(at("cursor_from must name an earlier exchange"));
            }
            if !PAGED.contains(&spec.operation.as_str()) {
                bail!(at("this operation has no cursor chain"));
            }
            let (path, _) = spec.target.split_once('?').unwrap_or((spec.target.as_str(), ""));
            if spec.host == WWW_HOST && !path.ends_with(".json") {
                bail!(at("a cursor chain starts from its pinned JSON read"));
            }
            if cursor_parameter(&spec.target)?.is_some() {
                bail!(at("target must not carry a cursor when cursor_from is set"));
            }
            let source = &job.exchanges[k];
            let (source_base, _) = strip_cursor(&source.target)?;
            if source.operation != spec.operation || source.host != spec.host || source_base != spec.target {
                bail!(at("cursor_from must name the same read with the same target"));
            }
        }
    }
    // Each logical page has one JSON attempt and, after a 403, one exact HTML
    // fallback attempt. Successful first reads leave the other attempt unused.
    let max = job.max_attempts.unwrap_or(2 * n);
    if !(n..=MAX_ATTEMPTS).contains(&max) {
        bail!("max_attempts must be between the number of exchanges and {MAX_ATTEMPTS}");
    }
    Ok((job.exchanges, max))
}

/// All reads in one job use one TLS server name, so a relay session can be
/// authorized before the request's public bytes arrive.
pub fn specs_host(specs: &[Spec]) -> Result<&str> {
    let first = specs.first().context("reddit.read has no exchanges")?;
    if !valid_host(&first.host) || specs.iter().any(|s| s.host != first.host) {
        bail!("reddit.read exchanges must share one valid host");
    }
    Ok(&first.host)
}

pub fn valid_host(host: &str) -> bool {
    host == WWW_HOST || host == OAUTH_HOST
}

/// The read a request asks for, before a response exists.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadRequest {
    pub operation: String,
    pub host: String,
    pub target: String,
}

fn exchange_for(request: ReadRequest, http_status: u16, body: String) -> Exchange {
    Exchange {
        operation: request.operation,
        // Reddit receipts reuse the durable X exchange envelope. The empty
        // query_id distinguishes no GraphQL operation; target and host carry
        // the exact public request binding instead.
        query_id: String::new(),
        variables: json!({"target": request.target}),
        features: Some(json!({"host": request.host})),
        field_toggles: None,
        http_status,
        body,
    }
}

fn request_of(exchange: &Exchange) -> Result<ReadRequest> {
    if !exchange.query_id.is_empty() || exchange.field_toggles.is_some() {
        bail!("invalid Reddit receipt request");
    }
    let target = exchange.variables.get("target").and_then(Value::as_str).filter(|_| exchange.variables.as_object().is_some_and(|v| v.len() == 1));
    let host = exchange.features.as_ref().and_then(|v| v.get("host")).and_then(Value::as_str).filter(|_| exchange.features.as_ref().and_then(Value::as_object).is_some_and(|v| v.len() == 1));
    let (Some(target), Some(host)) = (target, host) else { bail!("invalid Reddit receipt request") };
    Ok(ReadRequest { operation: exchange.operation.clone(), host: host.to_owned(), target: target.to_owned() })
}

/// Whether a response fulfils its read, and the listing cursor a later page
/// may use. Empty search/listing pages are valid completed public reads.
pub fn outcome(exchange: &Exchange) -> (bool, Vec<String>) {
    if exchange.http_status != 200 {
        return (false, Vec::new());
    }
    let Ok(request) = request_of(exchange) else {
        return (false, Vec::new());
    };
    if operation_for_target(&request.host, &request.target).as_deref() != Some(request.operation.as_str()) {
        return (false, Vec::new());
    }
    let (path, _) = request.target.split_once('?').unwrap_or((request.target.as_str(), ""));
    let html_search = request.host == WWW_HOST && (path == "/search/" || path == "/svc/shreddit/search" || subreddit_endpoint(path).is_some_and(|(_, endpoint)| endpoint == "search/"));
    let html_listing = request.host == WWW_HOST && (subreddit_endpoint(path).is_some_and(|(_, endpoint)| matches!(endpoint, "hot/" | "new/" | "top/" | "rising/")) || path.starts_with("/svc/shreddit/community-more-posts/"));
    let html = html_search || html_listing || valid_comments_html_path(path);
    if html {
        if exchange.body.is_empty() || exchange.body.contains("<title>Reddit - Prove your humanity</title>") || exchange.body.contains("js_challenge") {
            return (false, Vec::new());
        }
        let cursors = if html_search {
            html_cursor(&exchange.body, true)
        } else if html_listing {
            html_cursor(&exchange.body, false)
        } else {
            None
        };
        return (true, cursors.into_iter().collect());
    }
    let Ok(value) = serde_json::from_str::<Value>(&exchange.body) else {
        return (false, Vec::new());
    };
    if request.operation == POST_COMMENTS {
        let valid = if request.target.starts_with("/api/morechildren.json?") { value.get("json").and_then(|json| json.get("data")).and_then(|data| data.get("things")).is_some_and(Value::is_array) } else { value.as_array().is_some_and(|parts| parts.len() == 2 && listing(&parts[0]).is_some() && listing(&parts[1]).is_some()) };
        return (valid, Vec::new());
    }
    let Some(data) = listing(&value) else {
        return (false, Vec::new());
    };
    let cursors = if PAGED.contains(&request.operation.as_str()) { data.get("after").and_then(Value::as_str).filter(|after| !after.is_empty()).map(|after| vec![after.to_owned()]).unwrap_or_default() } else { Vec::new() };
    (true, cursors)
}

fn listing(value: &Value) -> Option<&Value> {
    if value.get("kind").and_then(Value::as_str) != Some("Listing") {
        return None;
    }
    let data = value.get("data")?.as_object()?;
    if !data.get("children").is_some_and(Value::is_array) {
        return None;
    }
    value.get("data")
}

/// The cursor in a faceplate-partial's src, at the same HTML attribute and
/// query locations reddit-go reads. Other HTML-looking strings are not cursors.
fn html_cursor(body: &str, search: bool) -> Option<String> {
    let mut rest = body;
    while let Some(start) = rest.find("<faceplate-partial") {
        rest = &rest[start..];
        let end = rest.find('>')?;
        let tag = &rest[..=end];
        rest = &rest[end + 1..];
        let Some(src) = tag.split("src=\"").nth(1).and_then(|src| src.split('"').next()).map(|src| src.replace("&amp;", "&")) else {
            continue;
        };
        if search && !src.contains("/search") || !search && !src.contains("/svc/shreddit/community-more-posts/") {
            continue;
        }
        let name = if search { "cursor" } else { "after" };
        let value = required_param(&src, name)?;
        if search {
            return Some(value);
        }
        if let Ok(decoded) = STANDARD.decode(&value)
            && let Ok(decoded) = String::from_utf8(decoded)
            && decoded.starts_with("t3_")
        {
            return Some(decoded);
        }
        return Some(value);
    }
    None
}

pub fn assign(job: &[Spec], fulfilled: &[(usize, &Exchange, &[String])], got: &Exchange) -> Result<usize> {
    let got_request = request_of(got)?;
    if fulfilled.iter().any(|(_, old, _)| request_of(old).is_ok_and(|old| old == got_request)) {
        bail!("request already fulfilled");
    }
    let cursors_of = |i: usize| fulfilled.iter().find(|(k, _, _)| *k == i).map(|(_, _, c)| *c);
    for (i, spec) in job.iter().enumerate() {
        if cursors_of(i).is_some() {
            continue;
        }
        let cursors = match spec.cursor_from {
            Some(k) => match cursors_of(k) {
                Some(cursors) => Some(cursors),
                None => continue,
            },
            None => None,
        };
        if matches(spec, cursors, &got_request)? {
            return Ok(i);
        }
    }
    bail!("{} {} matches no pending Reddit exchange", got_request.operation, got_request.target)
}

pub fn assign_request(job: &[Spec], fulfilled: &[(usize, &Exchange, &[String])], read: ReadRequest) -> Result<usize> {
    assign(job, fulfilled, &exchange_for(read, 0, String::new()))
}

fn matches(spec: &Spec, cursors: Option<&[String]>, got: &ReadRequest) -> Result<bool> {
    if spec.host != got.host {
        return Ok(false);
    }
    let alternatives = html_alternatives(spec)?;
    let comment_redirect = canonical_comment_html_matches(spec, &got.target)?;
    if spec.operation != got.operation && !(spec.operation == POST_INFO && got.operation == POST_COMMENTS && (alternatives.contains(&got.target) || comment_redirect)) {
        return Ok(false);
    }
    if spec.target == got.target || comment_redirect {
        return Ok(true);
    }
    let Some(cursors) = cursors else {
        return Ok(alternatives.contains(&got.target));
    };
    let (base, cursor) = strip_cursor(&got.target)?;
    Ok((base == spec.target || alternatives.contains(&base)) && cursor.is_some_and(|cursor| cursors.iter().any(|known| known == &cursor)))
}

fn canonical_comment_html_matches(spec: &Spec, got_target: &str) -> Result<bool> {
    if spec.host != WWW_HOST || spec.cursor_from.is_some() {
        return Ok(false);
    }
    let (spec_path, _) = spec.target.split_once('?').unwrap_or((spec.target.as_str(), ""));
    let (want_post, want_query) = match spec.operation.as_str() {
        POST_INFO if spec_path == "/api/info" => {
            let id = required_param(&spec.target, "id").context("post_info has no id")?;
            (id.trim_start_matches("t3_").to_owned(), BTreeMap::new())
        }
        POST_COMMENTS if valid_comments_path(spec_path) && !spec_path.contains("/_/") => {
            let post = spec_path.strip_prefix("/comments/").and_then(|rest| rest.strip_suffix(".json")).expect("comments JSON path");
            let mut q = query_map(&spec.target)?;
            q.remove("raw_json");
            (post.to_owned(), q)
        }
        _ => return Ok(false),
    };
    let (got_path, _) = got_target.split_once('?').unwrap_or((got_target, ""));
    let Some(post) = canonical_post_permalink_id(got_path) else {
        return Ok(false);
    };
    if post != want_post {
        return Ok(false);
    }
    Ok(format_target(got_path, &want_query) == got_target)
}

fn canonical_post_permalink_id(path: &str) -> Option<&str> {
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        ["", "r", sub, "comments", post, ""] if valid_path_segment(sub) && valid_id(post) => Some(post),
        ["", "r", sub, "comments", post, slug, ""] if valid_path_segment(sub) && valid_id(post) && slug != &"comment" && valid_path_segment(slug) => Some(post),
        _ => None,
    }
}

/// Exact HTML fallbacks reddit-go derives from a pinned JSON read. A listing's
/// initial HTML URL and its cursor URL are both derived here; no other HTML
/// endpoint can fulfil the JSON exchange.
fn html_alternatives(spec: &Spec) -> Result<Vec<String>> {
    if spec.host != WWW_HOST {
        return Ok(Vec::new());
    }
    let (path, _) = spec.target.split_once('?').unwrap_or((spec.target.as_str(), ""));
    match spec.operation.as_str() {
        SEARCH | SUBREDDIT_SEARCH if path == "/search.json" || subreddit_endpoint(path).is_some_and(|(_, endpoint)| endpoint == "search.json") => {
            let mut query = query_map(&spec.target)?;
            let after = query.remove("after");
            query.remove("count");
            query.remove("limit");
            query.remove("raw_json");
            if let Some(after) = after {
                query.insert("cursor".into(), after);
            }
            query.insert("type".into(), "posts".into());
            let html_path = format!("{}/", path.strip_suffix(".json").expect("JSON search path"));
            Ok(vec![format_target(&html_path, &query)])
        }
        SUBREDDIT_LISTING if subreddit_endpoint(path).is_some_and(|(_, endpoint)| matches!(endpoint, "hot.json" | "new.json" | "top.json" | "rising.json")) => {
            let (subreddit, endpoint) = subreddit_endpoint(path).expect("listing path");
            let sort = endpoint.strip_suffix(".json").expect("listing sort");
            let (_, cursor) = strip_cursor(&spec.target)?;
            let mut more = BTreeMap::from([("feedLength".into(), "0".into()), ("name".into(), form_decode(subreddit)?), ("t".into(), "DAY".into())]);
            if let Some(cursor) = cursor {
                more.insert("after".into(), STANDARD.encode(cursor));
            }
            Ok(vec![format!("/r/{subreddit}/{sort}/"), format_target(&format!("/svc/shreddit/community-more-posts/{sort}/"), &more)])
        }
        POST_INFO if path == "/api/info" => {
            let id = required_param(&spec.target, "id").context("post_info has no id")?;
            Ok(vec![format!("/comments/{}/", id.trim_start_matches("t3_"))])
        }
        POST_COMMENTS if valid_comments_path(path) && !path.contains("/_/") => {
            let post = path.strip_prefix("/comments/").and_then(|rest| rest.strip_suffix(".json")).expect("comments JSON path");
            let mut query = query_map(&spec.target)?;
            query.remove("raw_json");
            Ok(vec![format_target(&format!("/comments/{post}/"), &query)])
        }
        _ => Ok(Vec::new()),
    }
}

fn query_map(target: &str) -> Result<BTreeMap<String, String>> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(BTreeMap::new());
    };
    let mut map = BTreeMap::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').context("query parameter without a value")?;
        let key = form_decode(key)?;
        let value = form_decode(value)?;
        if map.insert(key, value).is_some() {
            bail!("duplicate query parameter in HTML fallback");
        }
    }
    Ok(map)
}

fn format_target(path: &str, query: &BTreeMap<String, String>) -> String {
    if query.is_empty() {
        return path.to_owned();
    }
    let encoded = query.iter().map(|(key, value)| format!("{}={}", form_encode(key), form_encode(value))).collect::<Vec<_>>().join("&");
    format!("{path}?{encoded}")
}

/// Go's url.QueryEscape, used by reddit-go for every derived HTML target.
fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for &b in value.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn check(server_name: &str, sent: &[u8], sent_hidden: &[Range<usize>], received: &[u8], received_hidden: &[Range<usize>]) -> Result<Exchange> {
    let request = check_request(sent, sent_hidden)?;
    if server_name != request.host {
        bail!("proof is for {server_name}, not {}", request.host);
    }
    if !received_hidden.is_empty() {
        bail!("part of Reddit's response was hidden");
    }
    if received.len() > MAX_RECV {
        bail!("Reddit response is too large");
    }
    // Persist only the decoded body. Response headers can carry session cookies.
    // Non-200 responses (such as 301 permalink redirects or 403 refusals before
    // HTML fallback) never contribute fulfilled data or cursors, so omit their
    // HTML bodies from the durable receipt.
    let (status, mut body) = xpolicy::response_body_limit(received, MAX_RECV_BODY)?;
    if status != 200 {
        body.clear();
    }
    let exchange = exchange_for(request, status, body);
    if serde_json::to_vec(&exchange)?.len() > MAX_ENCODED_EXCHANGE {
        bail!("Reddit exchange exceeds its receipt budget");
    }
    Ok(exchange)
}

/// The request half of `check`, also used before a relay authorizes a read.
pub fn check_request(sent: &[u8], sent_hidden: &[Range<usize>]) -> Result<ReadRequest> {
    let head_end = find(sent, b"\r\n\r\n").context("no request header terminator")?;
    if sent.len() != head_end + 4 {
        bail!("request carries a body or a second request");
    }
    let secrets = secret_spans(sent, head_end)?;
    for hidden in sent_hidden {
        if !secrets.iter().any(|s| s.start <= hidden.start && hidden.end <= s.end) {
            bail!("supplier hid request bytes {hidden:?} outside Reddit session values");
        }
    }
    let request_line_end = find(sent, b"\r\n").context("no request line")?;
    let target = str::from_utf8(&sent[..request_line_end]).ok().and_then(|line| line.strip_prefix("GET ")).and_then(|line| line.strip_suffix(" HTTP/1.1")).context("request is not an HTTP/1.1 GET")?;
    let mut hosts = Vec::new();
    for (name, value) in header_lines(sent, request_line_end + 2, head_end, sent_hidden)? {
        if FORBIDDEN_HEADERS.contains(&name.as_str()) {
            bail!("request carries a {name} header");
        }
        if name == "host" {
            hosts.push(value);
        }
        if name == "authorization" && !value.starts_with(b"Bearer ") {
            bail!("Reddit authorization must be a bearer value");
        }
    }
    let host = match hosts.as_slice() {
        [host] => str::from_utf8(host).ok().filter(|host| valid_host(host)).context("request must carry exactly one Reddit Host header")?,
        _ => bail!("request must carry exactly one Reddit Host header"),
    };
    let operation = operation_for_target(host, target).context("request is not an allowed public Reddit read")?;
    Ok(ReadRequest { operation, host: host.to_owned(), target: target.to_owned() })
}

/// Validate a raw supplier request and return the host to dial.
pub fn request_host(sent: &[u8]) -> Result<String> {
    check_request(sent, &[]).map(|request| request.host)
}

fn operation_for_target(host: &str, target: &str) -> Option<String> {
    if !valid_host(host) || !target.starts_with('/') || !target.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return None;
    }
    let (path, _) = target.split_once('?').unwrap_or((target, ""));
    let html_search = host == WWW_HOST && (path == "/search/" || subreddit_endpoint(path).is_some_and(|(_, endpoint)| endpoint == "search/"));
    let html_listing = host == WWW_HOST && (subreddit_endpoint(path).is_some_and(|(_, endpoint)| matches!(endpoint, "hot/" | "new/" | "top/" | "rising/")) || path.strip_prefix("/svc/shreddit/community-more-posts/").is_some_and(|sort| matches!(sort, "hot/" | "new/" | "top/" | "rising/")));
    let operation = if path == "/search.json" || path == "/search/" || (path == "/svc/shreddit/search" && host == WWW_HOST) {
        SEARCH
    } else if html_search && subreddit_endpoint(path).is_some() {
        SUBREDDIT_SEARCH
    } else if html_search {
        SEARCH
    } else if path == "/api/info" {
        POST_INFO
    } else if path == "/api/morechildren.json" || valid_comments_path(path) || valid_comments_html_path(path) {
        POST_COMMENTS
    } else if html_listing {
        SUBREDDIT_LISTING
    } else if let Some((_, endpoint)) = subreddit_endpoint(path) {
        match endpoint {
            "search.json" => SUBREDDIT_SEARCH,
            "hot.json" | "new.json" | "top.json" | "rising.json" => SUBREDDIT_LISTING,
            _ => return None,
        }
    } else {
        return None;
    };
    let valid_query = match operation {
        SEARCH if path == "/svc/shreddit/search" => required_param(target, "q").is_some_and(|q| !q.is_empty()),
        SEARCH | SUBREDDIT_SEARCH if html_search => required_param(target, "q").is_some_and(|q| !q.is_empty()) && required_param(target, "type") == Some("posts".into()) && (operation == SEARCH || required_param(target, "restrict_sr") == Some("on".into())),
        SEARCH => required_param(target, "q").is_some_and(|q| !q.is_empty()) && required_param(target, "raw_json") == Some("1".into()),
        SUBREDDIT_SEARCH => required_param(target, "q").is_some_and(|q| !q.is_empty()) && required_param(target, "restrict_sr") == Some("on".into()) && required_param(target, "raw_json") == Some("1".into()),
        POST_INFO => required_param(target, "raw_json") == Some("1".into()) && required_param(target, "id").is_some_and(|id| id.starts_with("t3_") && valid_id(&id[3..])),
        POST_COMMENTS if valid_comments_html_path(path) => true,
        POST_COMMENTS | SUBREDDIT_LISTING if !html_listing => required_param(target, "raw_json") == Some("1".into()),
        SUBREDDIT_LISTING if path.starts_with("/svc/shreddit/community-more-posts/") => required_param(target, "after").is_some_and(|after| !after.is_empty()) && required_param(target, "name").is_some_and(|name| !name.is_empty()) && required_param(target, "feedLength") == Some("0".into()) && required_param(target, "t") == Some("DAY".into()),
        SUBREDDIT_LISTING => true,
        _ => false,
    };
    valid_query.then(|| operation.to_owned())
}

fn subreddit_endpoint(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/r/")?;
    let (subreddit, endpoint) = rest.split_once('/')?;
    valid_path_segment(subreddit).then_some((subreddit, endpoint))
}

fn valid_comments_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/comments/").and_then(|rest| rest.strip_suffix(".json")) else {
        return false;
    };
    let mut parts = rest.split('/');
    let Some(post) = parts.next() else {
        return false;
    };
    match (parts.next(), parts.next(), parts.next()) {
        (None, None, None) => valid_id(post),
        (Some("_"), Some(comment), None) => valid_id(post) && valid_id(comment),
        _ => false,
    }
}

fn valid_comments_html_path(path: &str) -> bool {
    if let Some(post) = path.strip_prefix("/comments/").and_then(|rest| rest.strip_suffix('/')) {
        return valid_id(post);
    }
    if canonical_post_permalink_id(path).is_some() {
        return true;
    }
    // A comment continuation keeps the post id and ends in /comment/<id>/.
    let parts: Vec<&str> = path.split('/').collect();
    let comments = parts.iter().position(|part| *part == "comments");
    let comment = parts.iter().position(|part| *part == "comment");
    match (comments, comment, parts.last()) {
        (Some(post_at), Some(comment_at), Some(&"")) => parts.get(post_at + 1).is_some_and(|post| valid_id(post)) && comment_at > post_at + 1 && parts.get(comment_at + 1).is_some_and(|id| valid_id(id)) && comment_at + 2 == parts.len() - 1,
        _ => false,
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// url.PathEscape may leave a subreddit name's escaped slash in this segment.
fn valid_path_segment(segment: &str) -> bool {
    if segment.is_empty() || segment.len() > 128 {
        return false;
    }
    let bytes = segment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() || !bytes[i + 1..i + 3].iter().all(u8::is_ascii_hexdigit) {
                return false;
            }
            i += 3;
        } else {
            if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-') {
                return false;
            }
            i += 1;
        }
    }
    true
}

fn required_param(target: &str, wanted: &str) -> Option<String> {
    let (_, query) = target.split_once('?')?;
    let mut found = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key == wanted {
            if found.is_some() {
                return None;
            }
            found = Some(form_decode(value).ok()?);
        }
    }
    found
}

fn cursor_parameter(target: &str) -> Result<Option<&str>> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(None);
    };
    let (path, _) = target.split_once('?').unwrap_or((target, ""));
    let name = if path == "/search/" || path == "/svc/shreddit/search" || subreddit_endpoint(path).is_some_and(|(_, endpoint)| endpoint == "search/") { "cursor" } else { "after" };
    let mut found = None;
    for pair in query.split('&') {
        let Some((key, _)) = pair.split_once('=') else {
            continue;
        };
        if key == name {
            if found.is_some() {
                bail!("request has more than one cursor");
            }
            found = Some(pair);
        }
    }
    Ok(found)
}

/// The target without its cursor, and its decoded cursor value. Parameter
/// order and every other encoded byte stay exact for binding.
fn strip_cursor(target: &str) -> Result<(String, Option<String>)> {
    let Some(cursor_pair) = cursor_parameter(target)? else {
        return Ok((target.to_owned(), None));
    };
    let Some((path, query)) = target.split_once('?') else { unreachable!("a cursor requires a query") };
    let mut kept = Vec::new();
    let mut cursor = None;
    for pair in query.split('&') {
        if pair == cursor_pair {
            let (_, value) = pair.split_once('=').context("cursor without a value")?;
            let value = form_decode(value)?;
            let value = if path.starts_with("/svc/shreddit/community-more-posts/") { String::from_utf8(STANDARD.decode(value).context("HTML listing cursor is not base64")?)? } else { value };
            if value.is_empty() {
                bail!("empty Reddit cursor");
            }
            cursor = Some(value);
        } else {
            kept.push(pair);
        }
    }
    let base = if kept.is_empty() { path.to_owned() } else { format!("{path}?{}", kept.join("&")) };
    Ok((base, cursor))
}

fn form_decode(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(bytes.len()), 0);
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes.get(i + 1..i + 3).and_then(|h| str::from_utf8(h).ok()).context("truncated escape")?;
                if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    bail!("invalid escape %{hex}");
                }
                out.push(u8::from_str_radix(hex, 16)?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    Ok(String::from_utf8(out)?)
}

fn header_lines<'a>(sent: &'a [u8], mut start: usize, head_end: usize, hidden: &[Range<usize>]) -> Result<Vec<(String, &'a [u8])>> {
    let is_hidden = |i: usize| hidden.iter().any(|r| r.contains(&i));
    let mut lines = Vec::new();
    while start < head_end {
        let line_end = start + find(&sent[start..head_end + 2], b"\r\n").context("bad header line")?;
        let line = &sent[start..line_end];
        let colon = line.iter().position(|&b| b == b':').context("header line without a colon")?;
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b)) {
            bail!("malformed header name");
        }
        for (i, &b) in line.iter().enumerate().skip(colon + 1) {
            if !(is_hidden(start + i) || b == b'\t' || (0x20..0x7f).contains(&b)) {
                bail!("header {} has a control or non-ASCII byte", String::from_utf8_lossy(name));
            }
        }
        let value = &line[colon + 1..];
        let trim = |v: &'a [u8]| {
            let v = &v[v.iter().take_while(|&&b| b == b' ' || b == b'\t').count()..];
            &v[..v.len() - v.iter().rev().take_while(|&&b| b == b' ' || b == b'\t').count()]
        };
        lines.push((String::from_utf8_lossy(name).to_ascii_lowercase(), trim(value)));
        start = line_end + 2;
    }
    Ok(lines)
}

/// Byte ranges hidden from the verifier: Reddit session cookie values and the
/// token after an Authorization header's revealed `Bearer `.
pub fn secret_spans(sent: &[u8], head_end: usize) -> Result<Vec<Range<usize>>> {
    let (mut spans, mut seen) = (Vec::new(), Vec::new());
    let mut once = |name: &str| {
        if seen.iter().any(|s| s == name) {
            bail!("more than one {name}");
        }
        seen.push(name.to_owned());
        Ok(())
    };
    let mut start = find(sent, b"\r\n").context("no request line")? + 2;
    while start < head_end {
        let line_end = start + find(&sent[start..head_end + 2], b"\r\n").context("bad header line")?;
        let line = &sent[start..line_end];
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase();
            let value = start + colon + 1 + line[colon + 1..].iter().take_while(|&&b| b == b' ').count();
            if name == "authorization" {
                once(&name)?;
                let bearer = sent[value..line_end].strip_prefix(b"Bearer ").context("Reddit authorization must be a bearer value")?;
                if bearer.len() > MAX_SECRET {
                    bail!("authorization bearer is longer than {MAX_SECRET} bytes");
                }
                spans.push(value + 7..line_end);
            } else if name == "cookie" {
                once(&name)?;
                let mut at = value;
                for pair in sent[value..line_end].split(|&b| b == b';') {
                    let lead = pair.iter().take_while(|&&b| b == b' ').count();
                    if let Some(eq) = pair.iter().position(|&b| b == b'=') {
                        let cookie = String::from_utf8_lossy(&pair[lead.min(eq)..eq]).into_owned();
                        if let Some((_, max)) = SECRET_COOKIES.iter().find(|(n, _)| *n == cookie) {
                            once(&cookie)?;
                            if pair.len() - eq - 1 > *max {
                                bail!("{cookie} cookie is longer than {max} bytes");
                            }
                            spans.push(at + eq + 1..at + pair.len());
                        }
                    }
                    at += pair.len() + 1;
                }
            }
        }
        start = line_end + 2;
    }
    Ok(spans)
}

#[cfg(test)]
mod tests {
    use super::*;

    const COOKIE: &str = "token_v2=TOKEN; edgebucket=PUBLIC; reddit_session=SESSION; csrf_token=CSRF; loid=LOID; session=LEGACY; session_tracker=TRACKER";

    fn raw(host: &str, target: &str) -> Vec<u8> {
        format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer SECRET\r\nCookie: {COOKIE}\r\nConnection: close\r\n\r\n").into_bytes()
    }

    fn spec(host: &str, target: &str, cursor_from: Option<usize>) -> Spec {
        let operation = operation_for_target(host, target).unwrap();
        Spec { operation, host: host.into(), target: target.into(), cursor_from }
    }

    fn response(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn accepts_public_reads_and_hides_only_session_values() {
        let cases = [
            (OAUTH_HOST, "/search.json?limit=2&q=rust&raw_json=1", SEARCH),
            (OAUTH_HOST, "/r/rust/search.json?limit=2&q=proof&raw_json=1&restrict_sr=on", SUBREDDIT_SEARCH),
            (OAUTH_HOST, "/r/rust/new.json?limit=2&raw_json=1", SUBREDDIT_LISTING),
            (OAUTH_HOST, "/api/info?id=t3_abc123&raw_json=1", POST_INFO),
            (OAUTH_HOST, "/comments/abc123.json?limit=10&raw_json=1", POST_COMMENTS),
            (WWW_HOST, "/svc/shreddit/search?q=rust&type=link", SEARCH),
            (WWW_HOST, "/search.json?q=rust&raw_json=1", SEARCH),
            (WWW_HOST, "/search/?q=rust&type=posts", SEARCH),
            (WWW_HOST, "/r/rust/search/?q=rust&restrict_sr=on&type=posts", SUBREDDIT_SEARCH),
            (WWW_HOST, "/r/rust/hot/", SUBREDDIT_LISTING),
            (WWW_HOST, "/svc/shreddit/community-more-posts/hot/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=rust&t=DAY", SUBREDDIT_LISTING),
            (WWW_HOST, "/comments/post/", POST_COMMENTS),
            (WWW_HOST, "/r/rust/comments/post/comment/root/?depth=4&limit=2&sort=old", POST_COMMENTS),
        ];
        for (host, target, operation) in cases {
            let sent = raw(host, target);
            let read = check_request(&sent, &[]).unwrap();
            assert_eq!(read.operation, operation);
            assert_eq!(read.host, host);
            assert_eq!(read.target, target);
            let head = sent.len() - 4;
            let hidden = secret_spans(&sent, head).unwrap();
            assert_eq!(hidden.len(), 7);
            let mut public = sent.clone();
            for range in &hidden {
                public[range.clone()].fill(0);
            }
            let checked = check_request(&public, &hidden).unwrap();
            assert_eq!(checked, read);
            let shown = String::from_utf8_lossy(&public);
            assert!(!shown.contains("TOKEN") && !shown.contains("SESSION") && !shown.contains("SECRET") && !shown.contains("CSRF") && !shown.contains("LOID") && !shown.contains("LEGACY") && !shown.contains("TRACKER"));
            assert!(shown.contains("edgebucket=PUBLIC") && shown.contains("Bearer "));
        }
    }

    #[test]
    fn rejects_other_hosts_writes_and_private_endpoints() {
        for (host, target) in [("reddit.com", "/search.json?q=x&raw_json=1"), ("oauth.reddit.com", "/r/rust/about.json?raw_json=1"), ("oauth.reddit.com", "/api/info?id=t1_abc&raw_json=1"), (WWW_HOST, "/api/info?id=t3_one,t3_two&raw_json=1"), ("oauth.reddit.com", "/search.json?q=x"), ("oauth.reddit.com", "/r/rust/search.json?q=x&raw_json=1"), ("www.reddit.com", "/svc/shreddit/search?type=link")] {
            assert!(check_request(&raw(host, target), &[]).is_err(), "{host}{target}");
        }
        let post = String::from_utf8(raw(OAUTH_HOST, "/search.json?q=x&raw_json=1")).unwrap().replace("GET ", "POST ");
        assert!(check_request(post.as_bytes(), &[]).is_err());
        let other = String::from_utf8(raw(OAUTH_HOST, "/search.json?q=x&raw_json=1")).unwrap().replace("Host: oauth.reddit.com", "Host: example.com");
        assert!(check_request(other.as_bytes(), &[]).is_err());
    }

    #[test]
    fn rejects_hiding_public_bytes_or_extra_credentials() {
        let sent = raw(OAUTH_HOST, "/search.json?q=x&raw_json=1");
        assert!(check_request(&sent, &[10..11]).is_err());
        let basic = String::from_utf8(sent).unwrap().replace("Bearer SECRET", "Basic SECRET");
        assert!(check_request(basic.as_bytes(), &[]).is_err());
        let long = format!("GET /search.json?q=x&raw_json=1 HTTP/1.1\r\nHost: oauth.reddit.com\r\nCookie: token_v2={}\r\n\r\n", "a".repeat(MAX_SECRET + 1));
        assert!(check_request(long.as_bytes(), &[]).is_err());
    }

    #[test]
    fn validates_jobs_and_binds_cursor_pages() {
        let first = spec(OAUTH_HOST, "/search.json?limit=2&q=rust&raw_json=1", None);
        let second = spec(OAUTH_HOST, &first.target, Some(0));
        let job = json!({"type":"reddit.read","exchanges":[first.clone(), second.clone()],"max_attempts":2});
        let (specs, max) = validate_job(&job).unwrap();
        assert_eq!(max, 2);
        let initial = exchange_for(check_request(&raw(OAUTH_HOST, &first.target), &[]).unwrap(), 200, json!({"kind":"Listing","data":{"after":"t3_next","children":[]}}).to_string());
        let cursors = outcome(&initial).1;
        assert_eq!(cursors, ["t3_next"]);
        let done = [(0, &initial, cursors.as_slice())];
        assert_eq!(assign(&specs, &[], &initial).unwrap(), 0);
        let next_target = first.target.replace("limit=2", "after=t3_next&limit=2");
        assert_eq!(strip_cursor(&next_target).unwrap(), (first.target.clone(), Some("t3_next".into())));
        let next = exchange_for(check_request(&raw(OAUTH_HOST, &next_target), &[]).unwrap(), 200, json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string());
        assert_eq!(assign(&specs, &done, &next).unwrap(), 1);
        let wrong_cursor = exchange_for(check_request(&raw(OAUTH_HOST, &first.target.replace("limit=2", "after=t3_wrong&limit=2")), &[]).unwrap(), 200, String::new());
        assert!(assign(&specs, &done, &wrong_cursor).is_err());
        let repeated = [(0, &initial, cursors.as_slice()), (1, &next, [].as_slice())];
        assert!(assign(&specs, &repeated, &next).is_err());
    }

    #[test]
    fn rejects_bad_cursor_chains_and_multi_page_post_reads() {
        let first = spec(OAUTH_HOST, "/search.json?q=x&raw_json=1", None);
        for (target, cursor_from) in [(first.target.replace("q=x", "q=y"), Some(0)), (first.target.clone(), Some(1)), (first.target.clone() + "&after=t3_next", Some(0))] {
            let second = spec(OAUTH_HOST, &target, cursor_from);
            let job = json!({"type":"reddit.read","exchanges":[first.clone(), second],"max_attempts":2});
            assert!(validate_job(&job).is_err(), "{job}");
        }
        let post = spec(OAUTH_HOST, "/comments/abc.json?raw_json=1", None);
        let chained = spec(OAUTH_HOST, &post.target, Some(0));
        assert!(validate_job(&json!({"type":"reddit.read","exchanges":[post,chained],"max_attempts":2})).is_err());
    }

    #[test]
    fn html_fallbacks_stay_bound_to_the_json_read_and_its_cursor() {
        let first = spec(WWW_HOST, "/search.json?limit=2&q=rust&raw_json=1", None);
        let second = spec(WWW_HOST, &first.target, Some(0));
        let specs = vec![first.clone(), second];
        let initial = exchange_for(check_request(&raw(WWW_HOST, "/search/?q=rust&type=posts"), &[]).unwrap(), 200, r#"<faceplate-partial src="/search/?cursor=t3_next&amp;q=rust&amp;type=posts">"#.into());
        let cursors = outcome(&initial).1;
        assert_eq!(cursors, ["t3_next"]);
        let done = [(0, &initial, cursors.as_slice())];
        let html_next = exchange_for(check_request(&raw(WWW_HOST, "/search/?cursor=t3_next&q=rust&type=posts"), &[]).unwrap(), 200, "<html>results</html>".into());
        assert_eq!(assign(&specs, &done, &html_next).unwrap(), 1);
        let wrong = exchange_for(check_request(&raw(WWW_HOST, "/search/?cursor=t3_wrong&q=rust&type=posts"), &[]).unwrap(), 200, String::new());
        assert!(assign(&specs, &done, &wrong).is_err());

        let post = spec(WWW_HOST, "/api/info?id=t3_post&raw_json=1", None);
        let html_post = exchange_for(check_request(&raw(WWW_HOST, "/comments/post/"), &[]).unwrap(), 200, "<shreddit-post id=\"t3_post\">".into());
        assert_eq!(assign(&[post.clone()], &[], &html_post).unwrap(), 0);
        let canonical_post = exchange_for(check_request(&raw(WWW_HOST, "/r/ChatGPT/comments/post/some_slug/"), &[]).unwrap(), 200, "<shreddit-post id=\"t3_post\">".into());
        assert_eq!(assign(&[post], &[], &canonical_post).unwrap(), 0);
        let comments = spec(WWW_HOST, "/comments/post.json?limit=2&raw_json=1&sort=old", None);
        let html_comments = exchange_for(check_request(&raw(WWW_HOST, "/comments/post/?limit=2&sort=old"), &[]).unwrap(), 200, "<html>comments</html>".into());
        assert_eq!(assign(&[comments.clone()], &[], &html_comments).unwrap(), 0);
        let canonical_comments = exchange_for(check_request(&raw(WWW_HOST, "/r/ChatGPT/comments/post/some_slug/?limit=2&sort=old"), &[]).unwrap(), 200, "<html>comments</html>".into());
        assert_eq!(assign(&[comments], &[], &canonical_comments).unwrap(), 0);

        let listing = spec(WWW_HOST, "/r/rust/hot.json?limit=2&raw_json=1", None);
        let chained = spec(WWW_HOST, &listing.target, Some(0));
        let specs = vec![listing.clone(), chained];
        let listing_first = exchange_for(check_request(&raw(WWW_HOST, "/r/rust/hot/"), &[]).unwrap(), 200, r#"<faceplate-partial src="/svc/shreddit/community-more-posts/hot/?after=dDNfbmV4dA%3D%3D&amp;name=rust">"#.into());
        let cursors = outcome(&listing_first).1;
        assert_eq!(cursors, ["t3_next"]);
        let done = [(0, &listing_first, cursors.as_slice())];
        let html_listing = exchange_for(check_request(&raw(WWW_HOST, "/svc/shreddit/community-more-posts/hot/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=rust&t=DAY"), &[]).unwrap(), 200, "<html>posts</html>".into());
        assert_eq!(assign(&specs, &done, &html_listing).unwrap(), 1);
    }

    #[test]
    fn checks_response_shapes_and_extracts_listing_cursors() {
        let search = spec(OAUTH_HOST, "/search.json?q=x&raw_json=1", None);
        for (body, complete, cursors) in [(json!({"kind":"Listing","data":{"after":"t3_next","children":[]}}).to_string(), true, vec!["t3_next"]), (json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string(), true, vec![]), (json!({"kind":"Listing","data":{"children":{}}}).to_string(), false, vec![]), ("not json".into(), false, vec![])] {
            let read = check_request(&raw(OAUTH_HOST, &search.target), &[]).unwrap();
            let got = check(OAUTH_HOST, &raw(OAUTH_HOST, &search.target), &[], &response(&body), &[]).unwrap();
            let expected: Vec<String> = cursors.into_iter().map(String::from).collect();
            assert_eq!(outcome(&got), (complete, expected), "{body}");
            let _ = read;
        }
        let info_target = "/api/info?id=t3_abc&raw_json=1";
        let info = check(OAUTH_HOST, &raw(OAUTH_HOST, info_target), &[], &response(&json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string()), &[]).unwrap();
        assert!(outcome(&info).0, "an empty post_info listing is still a completed public read");
        let comments_target = "/comments/abc.json?raw_json=1";
        let comments_body = json!([{"kind":"Listing","data":{"children":[{"kind":"t3","data":{}}]}},{"kind":"Listing","data":{"children":[]}}]).to_string();
        let comments = check(OAUTH_HOST, &raw(OAUTH_HOST, comments_target), &[], &response(&comments_body), &[]).unwrap();
        assert!(outcome(&comments).0);
        let web_target = "/svc/shreddit/search?q=x";
        let web_response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5\r\n\r\n<html";
        let web = check(WWW_HOST, &raw(WWW_HOST, web_target), &[], web_response.as_bytes(), &[]).unwrap();
        assert!(outcome(&web).0);
    }

    #[test]
    fn bounds_wire_bytes_and_escaped_exchange_bytes() {
        let sent = raw(WWW_HOST, "/search.json?q=x&raw_json=1");
        assert!(check(WWW_HOST, &sent, &[], &response(&"x".repeat(MAX_RECV)), &[]).is_err());
        let escaped = response(&"\x01".repeat(1200 << 10));
        assert!(escaped.len() < MAX_RECV);
        assert!(check(WWW_HOST, &sent, &[], &escaped, &[]).is_err());
        assert!(check(WWW_HOST, &sent, &[], &response(&"x".repeat(MAX_RECV - 256)), &[]).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn reddit_worst_case_fits_durable_store() {
        assert!(receipt_bound(1 << 20, MAX_ATTEMPTS) < crate::verifier_store::MAX_RECORD_BYTES);
    }

    #[test]
    fn rejects_wrong_proof_mode_and_duplicate_specs() {
        let spec = spec(OAUTH_HOST, "/search.json?q=x&raw_json=1", None);
        let mut job = json!({"type":"reddit.read","exchanges":[spec.clone()],"proof_mode":"relay","proof_policy":"reddit-relay-v1"});
        assert_eq!(proof_mode(&job).unwrap(), ProofMode::Relay);
        job["proof_policy"] = "x-relay-v1".into();
        assert!(proof_mode(&job).is_err());
        assert!(validate_job(&json!({"type":"reddit.read","exchanges":[spec.clone(),spec],"max_attempts":2})).is_err());
    }
}
