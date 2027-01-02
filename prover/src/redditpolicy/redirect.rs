use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};

use super::{
    POST_COMMENTS, POST_INFO, ReadRequest, SEARCH, SUBREDDIT_LISTING, SUBREDDIT_SEARCH, Spec,
    WWW_HOST, required_param, strip_cursor, subreddit_endpoint, valid_comments_path, valid_id,
    valid_path_segment,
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
    let (candidate, cursor) = match cursors {
        Some(_) => strip_cursor(&got.target)?,
        None => (got.target.clone(), None),
    };
    if let Some(cursors) = cursors
        && !cursor.is_some_and(|c| cursors.iter().any(|known| known == &c))
    {
        return Ok(false);
    }
    if same_target_case_folded_subreddit(&candidate, &spec.target) {
        return Ok(true);
    }
    Ok(alternatives.iter().any(|alt| {
        same_target_case_folded_subreddit(&candidate, alt)
            || ((cursors.is_some() || alt.contains("?after=") || alt.contains("&after="))
                && same_more_posts_case_folded_name(&candidate, alt))
    }))
}

fn valid_subreddit_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 128
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn split_subreddit_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/r/")?;
    let (sub, suffix) = rest.split_once('/')?;
    if !valid_subreddit_segment(sub) {
        return None;
    }
    matches!(
        suffix,
        "search.json"
            | "hot.json"
            | "new.json"
            | "top.json"
            | "rising.json"
            | "search/"
            | "hot/"
            | "new/"
            | "top/"
            | "rising/"
    )
    .then_some((sub, suffix))
}

fn same_target_case_folded_subreddit(got: &str, want: &str) -> bool {
    let (got_path, got_query) = match got.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (got, None),
    };
    let (want_path, want_query) = match want.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (want, None),
    };
    if got_query != want_query {
        return false;
    }
    let (Some((got_sub, got_suffix)), Some((want_sub, want_suffix))) =
        (split_subreddit_path(got_path), split_subreddit_path(want_path))
    else {
        return false;
    };
    got_suffix == want_suffix && got_sub != want_sub && got_sub.eq_ignore_ascii_case(want_sub)
}

fn same_more_posts_case_folded_name(got: &str, want: &str) -> bool {
    let (Some((got_path, got_query)), Some((want_path, want_query))) =
        (got.split_once('?'), want.split_once('?'))
    else {
        return false;
    };
    if got_path != want_path || !got_path.starts_with("/svc/shreddit/community-more-posts/") {
        return false;
    }
    let got_pairs: Vec<&str> = got_query.split('&').collect();
    let want_pairs: Vec<&str> = want_query.split('&').collect();
    if got_pairs.len() != want_pairs.len() {
        return false;
    }
    let mut matched_name = false;
    for (got_pair, want_pair) in got_pairs.iter().zip(&want_pairs) {
        if got_pair == want_pair {
            continue;
        }
        let (Some(got_name), Some(want_name)) =
            (got_pair.strip_prefix("name="), want_pair.strip_prefix("name="))
        else {
            return false;
        };
        if matched_name
            || !valid_subreddit_segment(got_name)
            || !valid_subreddit_segment(want_name)
            || got_name == want_name
            || !got_name.eq_ignore_ascii_case(want_name)
        {
            return false;
        }
        matched_name = true;
    }
    matched_name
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

pub(super) fn canonical_post_permalink_id(path: &str) -> Option<&str> {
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
            if subreddit_endpoint(path).is_some_and(|(_, endpoint)| {
                matches!(endpoint, "hot.json" | "new.json" | "top.json" | "rising.json")
            }) =>
        {
            let (subreddit, endpoint) = subreddit_endpoint(path).expect("listing path");
            let sort = endpoint.strip_suffix(".json").expect("listing sort");
            let (_, cursor) = strip_cursor(&spec.target)?;
            let mut more = BTreeMap::from([
                ("feedLength".into(), "0".into()),
                ("name".into(), form_decode(subreddit)?),
                ("t".into(), "DAY".into()),
            ]);
            if let Some(cursor) = cursor {
                more.insert("after".into(), STANDARD.encode(cursor));
                Ok(vec![format_target(
                    &format!("/svc/shreddit/community-more-posts/{sort}/"),
                    &more,
                )])
            } else if spec.cursor_from.is_some() {
                Ok(vec![format_target(
                    &format!("/svc/shreddit/community-more-posts/{sort}/"),
                    &more,
                )])
            } else {
                Ok(vec![format!("/r/{subreddit}/{sort}/")])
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
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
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
