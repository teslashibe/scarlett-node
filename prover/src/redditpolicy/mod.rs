mod redirect;
#[cfg(test)]
mod tests;

use std::{ops::Range, str};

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
const MAX_ENCODED_EXCHANGE: usize = 6 << 20;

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

pub fn is_paged(operation: &str) -> bool {
    PAGED.contains(&operation)
}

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
    let max = job.max_attempts.unwrap_or(2 * n);
    if !(n..=MAX_ATTEMPTS).contains(&max) {
        bail!("max_attempts must be between the number of exchanges and {MAX_ATTEMPTS}");
    }
    Ok((job.exchanges, max))
}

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

#[derive(Debug, Clone, PartialEq)]
pub struct ReadRequest {
    pub operation: String,
    pub host: String,
    pub target: String,
}

fn exchange_for(request: ReadRequest, http_status: u16, body: String) -> Exchange {
    Exchange {
        operation: request.operation,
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
    let alternatives = redirect::html_alternatives(spec)?;
    let comment_redirect = redirect::canonical_comment_html_matches(spec, &got.target)?;
    if spec.operation != got.operation && !(spec.operation == POST_INFO && got.operation == POST_COMMENTS && (alternatives.contains(&got.target) || comment_redirect)) {
        return Ok(false);
    }
    if spec.target == got.target || comment_redirect {
        return Ok(true);
    }
    if redirect::canonical_subreddit_matches(spec, cursors, got)? {
        return Ok(true);
    }
    let Some(cursors) = cursors else {
        return Ok(alternatives.contains(&got.target));
    };
    let (base, cursor) = strip_cursor(&got.target)?;
    Ok((base == spec.target || alternatives.contains(&base)) && cursor.is_some_and(|cursor| cursors.iter().any(|known| known == &cursor)))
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
    if redirect::canonical_post_permalink_id(path).is_some() {
        return true;
    }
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
            found = Some(redirect::form_decode(value).ok()?);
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
            let value = redirect::form_decode(value)?;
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
