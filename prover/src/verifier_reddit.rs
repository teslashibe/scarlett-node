use crate::redditpolicy;
use crate::xpolicy::Exchange;

fn clear_dependents(specs: &[redditpolicy::Spec], pending: &mut Vec<usize>, fulfilled_index: usize) {
    let mut removed = vec![fulfilled_index];
    let mut cursor = 0;
    while cursor < removed.len() {
        let current = removed[cursor];
        cursor += 1;
        for (idx, spec) in specs.iter().enumerate() {
            if spec.cursor_from == Some(current) && !removed.contains(&idx) {
                removed.push(idx);
            }
        }
    }
    pending.retain(|i| !removed.contains(i));
}

pub(super) fn clear_fulfilled(
    specs: &[redditpolicy::Spec],
    pending: &mut Vec<usize>,
    index: usize,
    cursors: &[String],
) {
    if cursors.is_empty() && specs.get(index).is_some_and(|spec| redditpolicy::is_paged(&spec.operation)) {
        clear_dependents(specs, pending, index);
    } else {
        pending.retain(|&i| i != index);
    }
}

pub(super) fn expected_pending(
    specs: &[redditpolicy::Spec],
    done: &[(usize, &Exchange, &[String])],
) -> Vec<usize> {
    let mut pending: Vec<usize> = (0..specs.len()).collect();
    for &(index, _, cursors) in done {
        clear_fulfilled(specs, &mut pending, index, cursors);
    }
    pending
}

#[cfg(test)]
mod tests {
    use super::{clear_fulfilled, expected_pending};
    use super::super::{
        Config, CreateRequest, HeaderMap, Json, Kind, ReadSpecs, Sessions, Shared, State, Status,
        StatusCode, Store, XRecord, create, job_key, now_ms, redditpolicy, verifier_store,
    };
    use serde_json::json;
    use std::{
        env, fs,
        os::unix::fs::DirBuilderExt,
        path::{Path, PathBuf},
        sync::{Arc, Mutex},
        time::Duration,
    };

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Self {
            let p = env::temp_dir().join(format!("scarlett-verifier-reddit-{}", rand::random::<u128>()));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn shared(dir: &Path) -> Shared {
        let (store, records) = Store::open(dir).unwrap();
        let tls = crate::relay::verifier::tls_config(rustls::RootCertStore::empty()).unwrap();
        let config = Config::new(
            "synthetic-fixture-key-never-used-remotely".into(),
            "127.0.0.1:1".into(),
            Duration::from_secs(30),
            verifier_store::Limits::default(),
            64,
            48,
            tls,
        );
        Arc::new((config, Mutex::new(Sessions::restore(store, records).unwrap())))
    }

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", "Bearer synthetic-fixture-key-never-used-remotely".parse().unwrap());
        h
    }

    #[tokio::test]
    async fn marks_remaining_cursor_pages_exhausted_when_page_has_no_cursor() {
        let dir = Temp::new();
        let s = shared(&dir.0);
        let target = "/r/smallsub/new.json?limit=2&raw_json=1";
        let payload = json!({
            "type": "reddit.read",
            "exchanges": [
                {"operation": "subreddit_listing", "host": "www.reddit.com", "target": target},
                {"operation": "subreddit_listing", "host": "www.reddit.com", "target": target, "cursor_from": 0},
                {"operation": "subreddit_listing", "host": "www.reddit.com", "target": target, "cursor_from": 1}
            ],
            "max_attempts": 6
        });
        let r = CreateRequest {
            job_id: "synthetic".into(),
            attempt: "1".into(),
            fence: Some("f1".into()),
            expires_at_ms: Some(now_ms() + 30_000),
            ttl_seconds: None,
            payload,
        };
        assert_eq!(create(State(s.clone()), headers(), Json(r)).await.0, StatusCode::CREATED);
        let sent = format!("GET {target} HTTP/1.1\r\nHost: www.reddit.com\r\nConnection: close\r\n\r\n");
        let body = json!({"kind": "Listing", "data": {"after": null, "children": []}}).to_string();
        let received = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let exchange = redditpolicy::check("www.reddit.com", sent.as_bytes(), &[], received.as_bytes(), &[]).unwrap();
        let (fulfilled, cursors) = redditpolicy::outcome(&exchange);
        assert!(fulfilled && cursors.is_empty());
        {
            let mut sessions = s.1.lock().unwrap();
            let key = job_key("synthetic", "1");
            let e = sessions.by_job.get_mut(&key).unwrap();
            let Kind::X(ReadSpecs::Reddit(specs, _), _) = &e.kind else {
                panic!("expected reddit job");
            };
            let specs = Arc::clone(specs);
            if let Status::XRead { remaining_attempts, complete, pending, exchanges, rejections } = &mut e.status {
                *remaining_attempts -= 1;
                clear_fulfilled(specs.as_slice(), pending, 0, &cursors);
                exchanges.push(XRecord { index: 0, fulfilled, exchange, cursors, sent_bytes: 100, received_bytes: 100, duration_ms: 1 });
                if pending.is_empty() {
                    *complete = true;
                }
                assert!(rejections.is_empty());
                assert!(pending.is_empty(), "pending was {pending:?}");
                assert!(*complete);
            }
            sessions.commit(&key).unwrap();
        }
        drop(s);
        let s = shared(&dir.0);
        let sessions = s.1.lock().unwrap();
        let entry = &sessions.by_job[&job_key("synthetic", "1")];
        if let Status::XRead { complete, pending, rejections, .. } = &entry.status {
            assert!(*complete && pending.is_empty() && rejections.is_empty());
        } else {
            panic!("lost exhausted reddit receipt");
        }
    }

    #[test]
    fn middle_page_and_non_paged_cursor_exhaustion() {
        let paged = vec![
            redditpolicy::Spec { operation: "subreddit_listing".into(), host: "www.reddit.com".into(), target: "/r/smallsub/new.json?limit=2&raw_json=1".into(), cursor_from: None },
            redditpolicy::Spec { operation: "subreddit_listing".into(), host: "www.reddit.com".into(), target: "/r/smallsub/new.json?limit=2&raw_json=1".into(), cursor_from: Some(0) },
            redditpolicy::Spec { operation: "subreddit_listing".into(), host: "www.reddit.com".into(), target: "/r/smallsub/new.json?limit=2&raw_json=1".into(), cursor_from: Some(1) },
        ];
        let dummy = crate::xpolicy::Exchange { operation: "subreddit_listing".into(), query_id: String::new(), variables: json!({}), features: None, field_toggles: None, http_status: 200, body: String::new() };
        let p1 = vec!["t3_p1".to_owned()];
        let done_partial = [(0, &dummy, p1.as_slice())];
        assert_eq!(expected_pending(&paged, &done_partial), vec![1, 2]);
        let done_exhausted = [(0, &dummy, p1.as_slice()), (1, &dummy, [].as_slice())];
        assert!(expected_pending(&paged, &done_exhausted).is_empty());

        let comments = vec![
            redditpolicy::Spec { operation: "post_comments".into(), host: "www.reddit.com".into(), target: "/comments/abc.json?raw_json=1".into(), cursor_from: None },
            redditpolicy::Spec { operation: "post_comments".into(), host: "www.reddit.com".into(), target: "/api/morechildren.json?api_type=json&children=c1&limit_children=false&link_id=t3_abc&raw_json=1&sort=top".into(), cursor_from: None },
        ];
        let mut pending = vec![0, 1];
        clear_fulfilled(&comments, &mut pending, 0, &[]);
        assert_eq!(pending, vec![1]);
    }
}
