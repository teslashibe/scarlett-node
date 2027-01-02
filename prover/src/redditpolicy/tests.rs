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
    for (host, target) in [
        ("reddit.com", "/search.json?q=x&raw_json=1"),
        ("oauth.reddit.com", "/r/rust/about.json?raw_json=1"),
        ("oauth.reddit.com", "/api/info?id=t1_abc&raw_json=1"),
        (WWW_HOST, "/api/info?id=t3_one,t3_two&raw_json=1"),
        ("oauth.reddit.com", "/search.json?q=x"),
        ("oauth.reddit.com", "/r/rust/search.json?q=x&raw_json=1"),
        ("www.reddit.com", "/svc/shreddit/search?type=link"),
    ] {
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
    for (body, complete, cursors) in [
        (json!({"kind":"Listing","data":{"after":"t3_next","children":[]}}).to_string(), true, vec!["t3_next"]),
        (json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string(), true, vec![]),
        (json!({"kind":"Listing","data":{"children":{}}}).to_string(), false, vec![]),
        ("not json".into(), false, vec![]),
    ] {
        let read = check_request(&raw(OAUTH_HOST, &search.target), &[]).unwrap();
        let got = check(OAUTH_HOST, &raw(OAUTH_HOST, &search.target), &[], &response(&body), &[]).unwrap();
        let expected: Vec<String> = cursors.into_iter().map(String::from).collect();
        assert_eq!(outcome(&got), (complete, expected), "{body}");
        let _ = read;
    }
    let info_target = "/api/info?id=t3_abc&raw_json=1";
    let info = check(OAUTH_HOST, &raw(OAUTH_HOST, info_target), &[], &response(&json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string()), &[]).unwrap();
    assert!(outcome(&info).0);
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

#[test]
fn accepts_case_only_subreddit_redirect_and_rejects_other_redirects() {
    let listing0 = spec(WWW_HOST, "/r/femfraglab/new.json?limit=25&raw_json=1", None);
    let listing1 = spec(WWW_HOST, &listing0.target, Some(0));
    let specs = vec![listing0.clone(), listing1];

    let html_canonical = exchange_for(check_request(&raw(WWW_HOST, "/r/FemFragLab/new/"), &[]).unwrap(), 200, r#"<faceplate-partial src="/svc/shreddit/community-more-posts/new/?after=dDNfcDE%3D&amp;name=FemFragLab">"#.into());
    assert_eq!(assign(&specs, &[], &html_canonical).unwrap(), 0);
    let json_canonical = exchange_for(check_request(&raw(WWW_HOST, "/r/FemFragLab/new.json?limit=25&raw_json=1"), &[]).unwrap(), 200, json!({"kind":"Listing","data":{"after":"t3_p1","children":[]}}).to_string());
    assert_eq!(assign(&specs, &[], &json_canonical).unwrap(), 0);

    let cursors = outcome(&html_canonical).1;
    assert_eq!(cursors, ["t3_p1"]);
    let done = [(0, &html_canonical, cursors.as_slice())];

    let page1_json = exchange_for(check_request(&raw(WWW_HOST, "/r/FemFragLab/new.json?after=t3_p1&limit=25&raw_json=1"), &[]).unwrap(), 200, json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string());
    assert_eq!(assign(&specs, &done, &page1_json).unwrap(), 1);
    let page1_html_canonical = exchange_for(check_request(&raw(WWW_HOST, "/svc/shreddit/community-more-posts/new/?after=dDNfcDE%3D&feedLength=0&name=FemFragLab&t=DAY"), &[]).unwrap(), 200, "<html>posts</html>".into());
    assert_eq!(assign(&specs, &done, &page1_html_canonical).unwrap(), 1);
    let page1_html_lower = exchange_for(check_request(&raw(WWW_HOST, "/svc/shreddit/community-more-posts/new/?after=dDNfcDE%3D&feedLength=0&name=femfraglab&t=DAY"), &[]).unwrap(), 200, "<html>posts</html>".into());
    assert_eq!(assign(&specs, &done, &page1_html_lower).unwrap(), 1);

    for bad in [
        "/r/other/new/",
        "/r/FemFragLab/hot/",
        "/r/FemFragLab/new/?extra=1",
        "/r/FemFragLab/new/?",
        "/r/FemFragLab/new.json?limit=10&raw_json=1",
        "/r/FemFragLab/new.json?raw_json=1&limit=25",
    ] {
        let req = ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: bad.into() };
        assert!(assign_request(&specs, &[], req).is_err(), "{bad}");
    }
    for bad in [
        "/svc/shreddit/community-more-posts/new/?after=dDNfcDE%3D&feedLength=0&name=other&t=DAY",
        "/svc/shreddit/community-more-posts/new/?after=dDNfd3Jvbmc%3D&feedLength=0&name=FemFragLab&t=DAY",
        "/svc/shreddit/community-more-posts/new/?after=dDNfcDE%3D&feedLength=0&name=FemFragLab&t=WEEK",
        "/r/FemFragLab/new.json?after=t3_wrong&limit=25&raw_json=1",
    ] {
        let req = ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: bad.into() };
        assert!(assign_request(&specs, &done, req).is_err(), "{bad}");
    }
    assert!(assign_request(&specs, &done, ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/r/FemFragLab/new/".into() }).is_err());

    let oauth_listing = spec(OAUTH_HOST, "/r/femfraglab/new.json?limit=25&raw_json=1", None);
    assert!(assign_request(&[oauth_listing], &[], ReadRequest { operation: SUBREDDIT_LISTING.into(), host: OAUTH_HOST.into(), target: "/r/FemFragLab/new.json?limit=25&raw_json=1".into() }).is_err());

    let search_spec = spec(WWW_HOST, "/r/femfraglab/search.json?after=t3_seed0&limit=10&q=vanilla&raw_json=1&restrict_sr=on&sort=new&t=week", None);
    let search_base = spec(WWW_HOST, "/r/femfraglab/search.json?limit=10&q=vanilla&raw_json=1&restrict_sr=on&sort=new&t=week", Some(0));
    let (search_specs, _) = validate_job(&json!({"type":"reddit.read","exchanges":[search_spec, search_base],"max_attempts":4})).unwrap();
    assert_eq!(assign_request(&search_specs, &[], ReadRequest { operation: SUBREDDIT_SEARCH.into(), host: WWW_HOST.into(), target: "/r/FemFragLab/search.json?after=t3_seed0&limit=10&q=vanilla&raw_json=1&restrict_sr=on&sort=new&t=week".into() }).unwrap(), 0);
    assert_eq!(assign_request(&search_specs, &[], ReadRequest { operation: SUBREDDIT_SEARCH.into(), host: WWW_HOST.into(), target: "/r/FemFragLab/search/?cursor=t3_seed0&q=vanilla&restrict_sr=on&sort=new&t=week&type=posts".into() }).unwrap(), 0);

    let seeded0 = spec(WWW_HOST, "/r/femfraglab/new.json?after=t3_seed0&limit=25&raw_json=1", None);
    assert!(assign_request(&[seeded0.clone()], &[], ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/r/femfraglab/new/".into() }).is_err());
    assert_eq!(assign_request(&[seeded0], &[], ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/svc/shreddit/community-more-posts/new/?after=dDNfc2VlZDA%3D&feedLength=0&name=FemFragLab&t=DAY".into() }).unwrap(), 0);

    let bad_sub = format!("/r/{}/new/", "femfrag\u{017f}ab");
    assert!(assign_request(&specs, &[], ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: bad_sub }).is_err());
    assert!(assign_request(&specs, &[], ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/login/".into() }).is_err());
    assert!(assign_request(&specs, &[], ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/r/FemFragLab/about/quarantine/".into() }).is_err());
}

#[test]
fn rejects_uncursored_base_target_and_listing_html_page_on_cursor_from_exchanges() {
    let listing_base = "/r/femfraglab/new.json?limit=25&raw_json=1";
    let listing0 = spec(WWW_HOST, listing_base, None);
    let listing1 = spec(WWW_HOST, listing_base, Some(0));
    let listing_specs = vec![listing0, listing1.clone()];

    let html_page0 = exchange_for(
        check_request(&raw(WWW_HOST, "/r/femfraglab/new/"), &[]).unwrap(),
        200,
        r#"<faceplate-partial src="/svc/shreddit/community-more-posts/new/?after=dDNfcDE%3D&amp;name=femfraglab">"#.into(),
    );
    let cursors = outcome(&html_page0).1;
    let empty: &[String] = &[];
    let done_with_cursor = [(0, &html_page0, cursors.as_slice())];
    let done_empty = [(0, &html_page0, empty)];

    for done in [done_with_cursor.as_slice(), done_empty.as_slice()] {
        assert!(assign_request(&listing_specs, done, ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: listing_base.into() }).is_err());
    }

    for bad in [
        "/r/femfraglab/new/?after=t3_p1",
        "/r/FemFragLab/new/?after=t3_p1",
        "/r/femfraglab/new/",
        "/r/FemFragLab/new/",
    ] {
        assert!(
            assign_request(&listing_specs, &done_with_cursor, ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: bad.into() }).is_err(),
            "{bad}"
        );
    }

    let search_seeded = spec(WWW_HOST, "/r/femfraglab/search.json?after=t3_seed0&limit=10&q=vanilla&raw_json=1&restrict_sr=on&sort=new&t=week", None);
    let search_base = "/r/femfraglab/search.json?limit=10&q=vanilla&raw_json=1&restrict_sr=on&sort=new&t=week";
    let search1 = spec(WWW_HOST, search_base, Some(0));
    let search_specs = vec![search_seeded.clone(), search1];
    let search_page0 = exchange_for(
        check_request(&raw(WWW_HOST, &search_seeded.target), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string(),
    );
    let search_done_empty = [(0, &search_page0, empty)];
    assert!(assign_request(&search_specs, &search_done_empty, ReadRequest { operation: SUBREDDIT_SEARCH.into(), host: WWW_HOST.into(), target: search_base.into() }).is_err());

    let page0_alts = redirect::html_alternatives(&listing_specs[0]).unwrap();
    assert_eq!(page0_alts, vec!["/r/femfraglab/new/"]);
    let page1_alts = redirect::html_alternatives(&listing1).unwrap();
    assert_eq!(page1_alts, vec!["/svc/shreddit/community-more-posts/new/?feedLength=0&name=femfraglab&t=DAY"]);
}
