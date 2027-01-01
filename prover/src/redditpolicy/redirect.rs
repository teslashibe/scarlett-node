use std::{collections::BTreeMap, str};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};

use super::{
    POST_COMMENTS, POST_INFO, ReadRequest, SEARCH, SUBREDDIT_LISTING, SUBREDDIT_SEARCH, Spec,
    WWW_HOST, valid_host,
};

pub(super) fn canonical_subreddit_matches(
    spec: &Spec,
    cursors: Option<&[String]>,
    got: &ReadRequest,
) -> Result<bool> {
    if spec.host != WWW_HOST
        || got.host != WWW_HOST
        || spec.operation != got.operation
        || !matches!(spec.operation.as_str(), SUBREDDIT_LISTING | SUBREDDIT_SEARCH)
    {
        return Ok(false);
    }
    let alternatives = html_alternatives(spec)?;
    let matches_any = |target: &str| -> Result<bool> {
        if same_except_subreddit_case(&spec.target, target)? {
            return Ok(true);
        }
        for alt in &alternatives {
            if same_except_subreddit_case(alt, target)? {
                return Ok(true);
            }
        }
        Ok(false)
    };
    match cursors {
        None => matches_any(&got.target),
        Some(cursors) => {
            let (base, cursor) = strip_cursor(&got.target)?;
            if !cursor.is_some_and(|cursor| cursors.iter().any(|known| known == &cursor)) {
                return Ok(false);
            }
            matches_any(&base)
        }
    }
}

fn valid_subreddit_case_fold(want: &str, got: &str) -> bool {
    got != want
        && got.eq_ignore_ascii_case(want)
        && got
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn same_except_subreddit_case(want: &str, got: &str) -> Result<bool> {
    let (want_path, want_query) = want.split_once('?').unwrap_or((want, ""));
    let (got_path, got_query) = got.split_once('?').unwrap_or((got, ""));
    if let (Some((want_sub, want_rest)), Some((got_sub, got_rest))) =
        (subreddit_endpoint(want_path), subreddit_endpoint(got_path))
    {
        return Ok(want_rest == got_rest
            && want_query == got_query
            && want.contains('?') == got.contains('?')
            && valid_subreddit_case_fold(want_sub, got_sub));
    }
    if want_path == got_path && want_path.starts_with("/svc/shreddit/community-more-posts/") {
        if !want.contains('?') || !got.contains('?') {
            return Ok(false);
        }
        let want_map = query_map(want)?;
        let got_map = query_map(got)?;
        if want_map.len() != got_map.len() || format_target(got_path, &got_map) != got {
            return Ok(false);
        }
        let Some(want_name) = want_map.get("name") else {
            return Ok(false);
        };
        let Some(got_name) = got_map.get("name") else {
            return Ok(false);
        };
        if !valid_subreddit_case_fold(want_name, got_name) {
            return Ok(false);
        }
        return Ok(want_map
            .iter()
            .all(|(k, v)| k == "name" || got_map.get(k) == Some(v)));
    }
    Ok(false)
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
            let post = spec_path
                .strip_prefix("/comments/")
                .and_then(|rest| rest.strip_suffix(".json"))
                .expect("comments JSON path");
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
        ["", "r", sub, "comments", post, ""] if valid_path_segment(sub) && valid_id(post) => {
            Some(post)
        }
        ["", "r", sub, "comments", post, slug, ""]
            if valid_path_segment(sub) && valid_id(post) && slug != &"comment" && valid_path_segment(slug) =>
        {
            Some(post)
        }
        _ => None,
    }
}

pub(super) fn html_alternatives(spec: &Spec) -> Result<Vec<String>> {
    if spec.host != WWW_HOST {
        return Ok(Vec::new());
    }
    let (path, _) = spec.target.split_once('?').unwrap_or((spec.target.as_str(), ""));
    match spec.operation.as_str() {
        SEARCH | SUBREDDIT_SEARCH
            if path == "/search.json"
                || subreddit_endpoint(path).is_some_and(|(_, endpoint)| endpoint == "search.json") =>
        {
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
        SUBREDDIT_LISTING
            if subreddit_endpoint(path)
                .is_some_and(|(_, endpoint)| matches!(endpoint, "hot.json" | "new.json" | "top.json" | "rising.json")) =>
        {
            let (subreddit, endpoint) = subreddit_endpoint(path).expect("listing path");
            let sort = endpoint.strip_suffix(".json").expect("listing sort");
            let (_, cursor) = strip_cursor(&spec.target)?;
            match cursor {
                Some(cursor) => {
                    let more = BTreeMap::from([
                        ("after".into(), STANDARD.encode(cursor)),
                        ("feedLength".into(), "0".into()),
                        ("name".into(), form_decode(subreddit)?),
                        ("t".into(), "DAY".into()),
                    ]);
                    Ok(vec![format_target(
                        &format!("/svc/shreddit/community-more-posts/{sort}/"),
                        &more,
                    )])
                }
                None => {
                    let more = BTreeMap::from([
                        ("feedLength".into(), "0".into()),
                        ("name".into(), form_decode(subreddit)?),
                        ("t".into(), "DAY".into()),
                    ]);
                    Ok(vec![
                        format!("/r/{subreddit}/{sort}/"),
                        format_target(
                            &format!("/svc/shreddit/community-more-posts/{sort}/"),
                            &more,
                        ),
                    ])
                }
            }
        }
        POST_INFO if path == "/api/info" => {
            let id = required_param(&spec.target, "id").context("post_info has no id")?;
            Ok(vec![format!("/comments/{}/", id.trim_start_matches("t3_"))])
        }
        POST_COMMENTS if valid_comments_path(path) && !path.contains("/_/") => {
            let post = path
                .strip_prefix("/comments/")
                .and_then(|rest| rest.strip_suffix(".json"))
                .expect("comments JSON path");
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
    let encoded = query
        .iter()
        .map(|(key, value)| format!("{}={}", form_encode(key), form_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    format!("{path}?{encoded}")
}

fn form_encode(value: &str) -> String {
    let mut out = String::new();
    for &b in value.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub(super) fn form_decode(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(bytes.len()), 0);
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| str::from_utf8(h).ok())
                    .context("truncated escape")?;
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

pub(super) fn operation_for_target(host: &str, target: &str) -> Option<String> {
    if !valid_host(host) || !target.starts_with('/') || !target.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return None;
    }
    let (path, _) = target.split_once('?').unwrap_or((target, ""));
    let html_search = host == WWW_HOST
        && (path == "/search/" || subreddit_endpoint(path).is_some_and(|(_, endpoint)| endpoint == "search/"));
    let html_listing = host == WWW_HOST
        && (subreddit_endpoint(path).is_some_and(|(_, endpoint)| matches!(endpoint, "hot/" | "new/" | "top/" | "rising/"))
            || path
                .strip_prefix("/svc/shreddit/community-more-posts/")
                .is_some_and(|sort| matches!(sort, "hot/" | "new/" | "top/" | "rising/")));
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
        SEARCH | SUBREDDIT_SEARCH if html_search => {
            required_param(target, "q").is_some_and(|q| !q.is_empty())
                && required_param(target, "type") == Some("posts".into())
                && (operation == SEARCH || required_param(target, "restrict_sr") == Some("on".into()))
        }
        SEARCH => required_param(target, "q").is_some_and(|q| !q.is_empty()) && required_param(target, "raw_json") == Some("1".into()),
        SUBREDDIT_SEARCH => {
            required_param(target, "q").is_some_and(|q| !q.is_empty())
                && required_param(target, "restrict_sr") == Some("on".into())
                && required_param(target, "raw_json") == Some("1".into())
        }
        POST_INFO => required_param(target, "raw_json") == Some("1".into()) && required_param(target, "id").is_some_and(|id| id.starts_with("t3_") && valid_id(&id[3..])),
        POST_COMMENTS if valid_comments_html_path(path) => true,
        POST_COMMENTS | SUBREDDIT_LISTING if !html_listing => required_param(target, "raw_json") == Some("1".into()),
        SUBREDDIT_LISTING if path.starts_with("/svc/shreddit/community-more-posts/") => {
            required_param(target, "after").is_some_and(|after| !after.is_empty())
                && required_param(target, "name").is_some_and(|name| !name.is_empty())
                && required_param(target, "feedLength") == Some("0".into())
                && required_param(target, "t") == Some("DAY".into())
        }
        SUBREDDIT_LISTING => true,
        _ => false,
    };
    valid_query.then(|| operation.to_owned())
}

pub(super) fn subreddit_endpoint(path: &str) -> Option<(&str, &str)> {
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

pub(super) fn valid_comments_html_path(path: &str) -> bool {
    if let Some(post) = path.strip_prefix("/comments/").and_then(|rest| rest.strip_suffix('/')) {
        return valid_id(post);
    }
    if canonical_post_permalink_id(path).is_some() {
        return true;
    }
    let parts: Vec<&str> = path.split('/').collect();
    let comments = parts.iter().position(|part| *part == "comments");
    let comment = parts.iter().position(|part| *part == "comment");
    match (comments, comment, parts.last()) {
        (Some(post_at), Some(comment_at), Some(&"")) => {
            parts.get(post_at + 1).is_some_and(|post| valid_id(post))
                && comment_at > post_at + 1
                && parts.get(comment_at + 1).is_some_and(|id| valid_id(id))
                && comment_at + 2 == parts.len() - 1
        }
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
