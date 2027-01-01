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
    for (target, cursor_from) in [
        (first.target.replace("q=x", "q=y"), Some(0)),
        (first.target.clone(), Some(1)),
        (first.target.clone() + "&after=t3_next", Some(0)),
    ] {
        let second = spec(OAUTH_HOST, &target, cursor_from);
        let job = json!({"type":"reddit.read","exchanges":[first.clone(), second],"max_attempts":2});
        assert!(validate_job(&job).is_err(), "{job}");
    }
    let post = spec(OAUTH_HOST, "/comments/abc.json?raw_json=1", None);
    let chained = spec(OAUTH_HOST, &post.target, Some(0));
    assert!(validate_job(&json!({"type":"reddit.read","exchanges":[post, chained],"max_attempts":2})).is_err());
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
fn accepts_case_only_subreddit_redirect_and_rejects_other_redirects() {
    let listing = spec(WWW_HOST, "/r/femfraglab/new.json?limit=25&raw_json=1", None);
    let listing_next = spec(WWW_HOST, &listing.target, Some(0));
    let specs = vec![listing.clone(), listing_next];

    let json_redirect = exchange_for(
        check_request(&raw(WWW_HOST, "/r/FemFragLab/new.json?limit=25&raw_json=1"), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":"t3_next","children":[]}}).to_string(),
    );
    assert_eq!(assign(&specs, &[], &json_redirect).unwrap(), 0);

    let html_redirect = exchange_for(
        check_request(&raw(WWW_HOST, "/r/FemFragLab/new/"), &[]).unwrap(),
        200,
        r#"<faceplate-partial src="/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&amp;name=FemFragLab">"#.into(),
    );
    assert_eq!(assign(&specs, &[], &html_redirect).unwrap(), 0);

    let cursors = outcome(&html_redirect).1;
    assert_eq!(cursors, ["t3_next"]);
    let done = [(0, &html_redirect, cursors.as_slice())];

    let page2_json = exchange_for(
        check_request(&raw(WWW_HOST, "/r/FemFragLab/new.json?after=t3_next&limit=25&raw_json=1"), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string(),
    );
    assert_eq!(assign(&specs, &done, &page2_json).unwrap(), 1);

    let page2_html_canon = exchange_for(
        check_request(&raw(WWW_HOST, "/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=FemFragLab&t=DAY"), &[]).unwrap(),
        200,
        "<html>posts</html>".into(),
    );
    assert_eq!(assign(&specs, &done, &page2_html_canon).unwrap(), 1);

    let page2_html_lower = exchange_for(
        check_request(&raw(WWW_HOST, "/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=femfraglab&t=DAY"), &[]).unwrap(),
        200,
        "<html>posts</html>".into(),
    );
    assert_eq!(assign(&specs, &done, &page2_html_lower).unwrap(), 1);

    for bad_target in [
        "/r/other/new.json?limit=25&raw_json=1",
        "/r/FemFragLab/hot.json?limit=25&raw_json=1",
        "/r/FemFragLab/new.json?limit=50&raw_json=1",
        "/r/FemFragLab/new/?extra=1",
    ] {
        let bad = exchange_for(ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: bad_target.into() }, 200, String::new());
        assert!(assign(&specs, &[], &bad).is_err(), "{bad_target}");
    }
    let bad_host = exchange_for(ReadRequest { operation: SUBREDDIT_LISTING.into(), host: OAUTH_HOST.into(), target: "/r/FemFragLab/new.json?limit=25&raw_json=1".into() }, 200, String::new());
    assert!(assign(&specs, &[], &bad_host).is_err());
    let login = exchange_for(ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/login/".into() }, 200, String::new());
    assert!(assign(&specs, &[], &login).is_err());
    let bad_more = exchange_for(ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&feedLength=0&name=other&t=DAY".into() }, 200, String::new());
    assert!(assign(&specs, &done, &bad_more).is_err());
    let bad_more_cursor = exchange_for(ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/svc/shreddit/community-more-posts/new/?after=dDNfd3Jvbmc%3D&feedLength=0&name=FemFragLab&t=DAY".into() }, 200, String::new());
    assert!(assign(&specs, &done, &bad_more_cursor).is_err());

    let sub_search = spec(WWW_HOST, "/r/femfraglab/search.json?limit=25&q=vanilla&raw_json=1&restrict_sr=on&sort=new&t=week", None);
    let sub_search_html = exchange_for(
        check_request(&raw(WWW_HOST, "/r/FemFragLab/search/?q=vanilla&restrict_sr=on&sort=new&t=week&type=posts"), &[]).unwrap(),
        200,
        "<html>search</html>".into(),
    );
    assert_eq!(assign(&[sub_search], &[], &sub_search_html).unwrap(), 0);

    let seeded_listing = spec(WWW_HOST, "/r/femfraglab/new.json?after=t3_xyz0&limit=25&raw_json=1", None);
    let seeded_more = exchange_for(
        check_request(&raw(WWW_HOST, "/svc/shreddit/community-more-posts/new/?after=dDNfeHl6MA%3D%3D&feedLength=0&name=femfraglab&t=DAY"), &[]).unwrap(),
        200,
        "<html>posts</html>".into(),
    );
    assert_eq!(assign(&[seeded_listing.clone()], &[], &seeded_more).unwrap(), 0);
    let seeded_more_canon = exchange_for(
        check_request(&raw(WWW_HOST, "/svc/shreddit/community-more-posts/new/?after=dDNfeHl6MA%3D%3D&feedLength=0&name=FemFragLab&t=DAY"), &[]).unwrap(),
        200,
        "<html>posts</html>".into(),
    );
    assert_eq!(assign(&[seeded_listing.clone()], &[], &seeded_more_canon).unwrap(), 0);
    for bad_seeded in ["/r/femfraglab/new/", "/r/FemFragLab/new/"] {
        let bad = exchange_for(check_request(&raw(WWW_HOST, bad_seeded), &[]).unwrap(), 200, "<html>posts</html>".into());
        assert!(assign(&[seeded_listing.clone()], &[], &bad).is_err(), "{bad_seeded}");
    }
    let seeded_empty_query = exchange_for(ReadRequest { operation: SUBREDDIT_LISTING.into(), host: WWW_HOST.into(), target: "/r/FemFragLab/new/?".into() }, 200, String::new());
    assert!(assign(&specs, &[], &seeded_empty_query).is_err());

    let cursorless_listing = exchange_for(
        check_request(&raw(WWW_HOST, "/r/femfraglab/new.json?limit=25&raw_json=1"), &[]).unwrap(),
        200,
        String::new(),
    );
    let canon_p0 = exchange_for(
        check_request(&raw(WWW_HOST, "/r/FemFragLab/new.json?limit=25&raw_json=1"), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":"t3_next","children":[]}}).to_string(),
    );
    let canon_p0_cursors = outcome(&canon_p0).1;
    assert!(assign(&specs, &[(0, &canon_p0, canon_p0_cursors.as_slice())], &cursorless_listing).is_err());
    let canon_p0_empty = exchange_for(
        check_request(&raw(WWW_HOST, "/r/FemFragLab/new.json?limit=25&raw_json=1"), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string(),
    );
    assert!(assign(&specs, &[(0, &canon_p0_empty, [].as_slice())], &cursorless_listing).is_err());
    assert!(assign(&specs, &done, &cursorless_listing).is_err());
    let html_p0 = exchange_for(
        check_request(&raw(WWW_HOST, "/r/femfraglab/new/"), &[]).unwrap(),
        200,
        r#"<faceplate-partial src="/svc/shreddit/community-more-posts/new/?after=dDNfbmV4dA%3D%3D&amp;name=femfraglab">"#.into(),
    );
    let html_p0_cursors = outcome(&html_p0).1;
    assert!(assign(&specs, &[(0, &html_p0, html_p0_cursors.as_slice())], &cursorless_listing).is_err());
}

#[test]
fn binds_multipage_cursor_chain_from_initial_after_and_rejects_cursorless_next_page() {
    let listing_base = "/r/femfraglab/new.json?limit=25&raw_json=1";
    let listing_seeded = "/r/femfraglab/new.json?after=t3_seed1&limit=25&raw_json=1";
    let listing_job = json!({
        "type": "reddit.read",
        "exchanges": [
            {"operation": SUBREDDIT_LISTING, "host": WWW_HOST, "target": listing_seeded},
            {"operation": SUBREDDIT_LISTING, "host": WWW_HOST, "target": listing_base, "cursor_from": 0},
            {"operation": SUBREDDIT_LISTING, "host": WWW_HOST, "target": listing_base, "cursor_from": 1}
        ],
        "max_attempts": 6
    });
    let (listing_specs, _) = validate_job(&listing_job).unwrap();

    let p0 = exchange_for(
        check_request(&raw(WWW_HOST, listing_seeded), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":"t3_p1","children":[]}}).to_string(),
    );
    let c0 = outcome(&p0).1;
    assert_eq!(c0, ["t3_p1"]);
    assert_eq!(assign(&listing_specs, &[], &p0).unwrap(), 0);

    let cursorless = exchange_for(
        check_request(&raw(WWW_HOST, listing_base), &[]).unwrap(),
        200,
        String::new(),
    );
    assert!(assign(&listing_specs, &[(0, &p0, c0.as_slice())], &cursorless).is_err());

    let p0_empty = exchange_for(
        check_request(&raw(WWW_HOST, listing_seeded), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string(),
    );
    assert!(assign(&listing_specs, &[(0, &p0_empty, [].as_slice())], &cursorless).is_err());

    let p1 = exchange_for(
        check_request(&raw(WWW_HOST, "/r/femfraglab/new.json?after=t3_p1&limit=25&raw_json=1"), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":"t3_p2","children":[]}}).to_string(),
    );
    let c1 = outcome(&p1).1;
    assert_eq!(c1, ["t3_p2"]);
    assert_eq!(assign(&listing_specs, &[(0, &p0, c0.as_slice())], &p1).unwrap(), 1);
    let done01 = [(0, &p0, c0.as_slice()), (1, &p1, c1.as_slice())];
    assert!(assign(&listing_specs, &done01, &cursorless).is_err());

    let p2 = exchange_for(
        check_request(&raw(WWW_HOST, "/r/FemFragLab/new.json?after=t3_p2&limit=25&raw_json=1"), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string(),
    );
    assert_eq!(assign(&listing_specs, &done01, &p2).unwrap(), 2);

    let search_base = "/search.json?limit=25&q=bitcoin&raw_json=1&sort=new&t=week";
    let search_seeded = "/search.json?after=t3_seed1&limit=25&q=bitcoin&raw_json=1&sort=new&t=week";
    let search_job = json!({
        "type": "reddit.read",
        "exchanges": [
            {"operation": SEARCH, "host": WWW_HOST, "target": search_seeded},
            {"operation": SEARCH, "host": WWW_HOST, "target": search_base, "cursor_from": 0}
        ],
        "max_attempts": 4
    });
    let (search_specs, _) = validate_job(&search_job).unwrap();
    let s0 = exchange_for(
        check_request(&raw(WWW_HOST, search_seeded), &[]).unwrap(),
        200,
        json!({"kind":"Listing","data":{"after":"t3_s1","children":[]}}).to_string(),
    );
    let sc0 = outcome(&s0).1;
    let search_cursorless = exchange_for(
        check_request(&raw(WWW_HOST, search_base), &[]).unwrap(),
        200,
        String::new(),
    );
    assert!(assign(&search_specs, &[(0, &s0, sc0.as_slice())], &search_cursorless).is_err());
    let s1 = exchange_for(
        check_request(&raw(WWW_HOST, "/search/?cursor=t3_s1&q=bitcoin&sort=new&t=week&type=posts"), &[]).unwrap(),
        200,
        "<html>results</html>".into(),
    );
    assert_eq!(assign(&search_specs, &[(0, &s0, sc0.as_slice())], &s1).unwrap(), 1);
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
    assert!(validate_job(&json!({"type":"reddit.read","exchanges":[spec.clone(), spec],"max_attempts":2})).is_err());
}
