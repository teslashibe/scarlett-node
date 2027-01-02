use std::{collections::BTreeMap, str};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};

use super::{
    POST_COMMENTS, POST_INFO, ReadRequest, SEARCH, SUBREDDIT_LISTING, SUBREDDIT_SEARCH, Spec,
    WWW_HOST, valid_comments_path, valid_id,
};

pub(super) fn subreddit_endpoint(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/r/")?;
    let (subreddit, endpoint) = rest.split_once('/')?;
    valid_path_segment(subreddit).then_some((subreddit, endpoint))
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

pub(super) fn required_param(target: &str, wanted: &str) -> Option<String> {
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

pub(super) fn cursor_parameter(target: &str) -> Result<Option<&str>> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(None);
    };
    let (path, _) = target.split_once('?').unwrap_or((target, ""));
    let name = if path == "/search/" || path == "/svc/shreddit/search" || subreddit_endpoint(path).is_some_and(|(_, endpoint)| endpoint == "search/") {
        "cursor"
    } else {
        "after"
    };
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

pub(super) fn strip_cursor(target: &str) -> Result<(String, Option<String>)> {
    let Some(cursor_pair) = cursor_parameter(target)? else {
        return Ok((target.to_owned(), None));
    };
    let Some((path, query)) = target.split_once('?') else {
        unreachable!("a cursor requires a query")
    };
    let mut kept = Vec::new();
    let mut cursor = None;
    for pair in query.split('&') {
        if pair == cursor_pair {
            let (_, value) = pair.split_once('=').context("cursor without a value")?;
            let value = form_decode(value)?;
            let value = if path.starts_with("/svc/shreddit/community-more-posts/") {
                String::from_utf8(STANDARD.decode(value).context("HTML listing cursor is not base64")?)?
            } else {
                value
            };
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

pub(super) fn form_decode(value: &str) -> Result<String> {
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

pub(super) fn canonical_comment_html_matches(spec: &Spec, got_target: &str) -> Result<bool> {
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

pub(super) fn canonical_post_permalink_id(path: &str) -> Option<&str> {
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        ["", "r", sub, "comments", post, ""] if valid_path_segment(sub) && valid_id(post) => Some(post),
        ["", "r", sub, "comments", post, slug, ""] if valid_path_segment(sub) && valid_id(post) && slug != &"comment" && valid_path_segment(slug) => Some(post),
        _ => None,
    }
}

pub(super) fn same_subreddit_case_only(got: &str, want: &str) -> bool {
    if got == want || got.len() != want.len() || !valid_path_segment(got) || !valid_path_segment(want) {
        return false;
    }
    let (gb, wb) = (got.as_bytes(), want.as_bytes());
    let mut i = 0;
    while i < wb.len() {
        if wb[i] == b'%' {
            if i + 2 >= wb.len() || gb[i..i + 3] != wb[i..i + 3] {
                return false;
            }
            i += 3;
            continue;
        }
        if !gb[i].eq_ignore_ascii_case(&wb[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn same_more_posts_query_case_only(want_query: &str, got_query: &str) -> bool {
    let want_pairs: Vec<&str> = if want_query.is_empty() { Vec::new() } else { want_query.split('&').collect() };
    let got_pairs: Vec<&str> = if got_query.is_empty() { Vec::new() } else { got_query.split('&').collect() };
    if want_pairs.len() != got_pairs.len() {
        return false;
    }
    let mut saw_name = false;
    for (want_pair, got_pair) in want_pairs.iter().zip(got_pairs.iter()) {
        if want_pair == got_pair {
            continue;
        }
        let (Some(want_name), Some(got_name)) = (want_pair.strip_prefix("name="), got_pair.strip_prefix("name=")) else {
            return false;
        };
        let (Ok(want_sub), Ok(got_sub)) = (form_decode(want_name), form_decode(got_name)) else {
            return false;
        };
        if saw_name || !same_subreddit_case_only(&got_sub, &want_sub) {
            return false;
        }
        saw_name = true;
    }
    saw_name
}

fn same_subreddit_target_case_only(want: &str, got: &str) -> bool {
    let (want_path, want_query) = want.split_once('?').map_or((want, None), |(path, query)| (path, Some(query)));
    let (got_path, got_query) = got.split_once('?').map_or((got, None), |(path, query)| (path, Some(query)));
    if let (Some((want_sub, want_rest)), Some((got_sub, got_rest))) = (subreddit_endpoint(want_path), subreddit_endpoint(got_path)) {
        return want_rest == got_rest && want_query == got_query && same_subreddit_case_only(got_sub, want_sub);
    }
    if want_path == got_path && want_path.starts_with("/svc/shreddit/community-more-posts/") {
        return match (want_query, got_query) {
            (Some(wq), Some(gq)) => same_more_posts_query_case_only(wq, gq),
            _ => false,
        };
    }
    false
}

pub(super) fn canonical_subreddit_matches(spec: &Spec, cursors: Option<&[String]>, got: &ReadRequest) -> Result<bool> {
    if spec.host != WWW_HOST || got.host != WWW_HOST || spec.operation != got.operation || !matches!(spec.operation.as_str(), SUBREDDIT_LISTING | SUBREDDIT_SEARCH) {
        return Ok(false);
    }
    let mut candidates = vec![spec.target.clone()];
    candidates.extend(html_alternatives(spec)?);
    let want_base = match cursors {
        Some(known) => {
            let (base, cursor) = strip_cursor(&got.target)?;
            let Some(cursor) = cursor else {
                return Ok(false);
            };
            if !known.iter().any(|c| c == &cursor) {
                return Ok(false);
            }
            base
        }
        None => got.target.clone(),
    };
    Ok(candidates.iter().any(|candidate| same_subreddit_target_case_only(candidate, &want_base)))
}

pub(super) fn html_alternatives(spec: &Spec) -> Result<Vec<String>> {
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
                return Ok(vec![format_target(&format!("/svc/shreddit/community-more-posts/{sort}/"), &more)]);
            }
            let more_posts = format_target(&format!("/svc/shreddit/community-more-posts/{sort}/"), &more);
            if spec.cursor_from.is_some() {
                return Ok(vec![more_posts]);
            }
            Ok(vec![format!("/r/{subreddit}/{sort}/"), more_posts])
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
