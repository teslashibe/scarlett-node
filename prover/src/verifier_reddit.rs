use crate::{redditpolicy, xpolicy::Exchange};

fn exhausted_chain(specs: &[redditpolicy::Spec], mut exhausted: Vec<usize>) -> Vec<usize> {
    loop {
        let mut added = false;
        for (i, spec) in specs.iter().enumerate() {
            if let Some(from) = spec.cursor_from
                && exhausted.contains(&from)
                && !exhausted.contains(&i)
            {
                exhausted.push(i);
                added = true;
            }
        }
        if !added {
            return exhausted;
        }
    }
}

pub(super) fn expected_pending(
    specs: &[redditpolicy::Spec],
    done: &[(usize, &Exchange, &[String])],
) -> Vec<usize> {
    let roots = done
        .iter()
        .filter(|(idx, _, cursors)| cursors.is_empty() && redditpolicy::is_paged(&specs[*idx].operation))
        .map(|(idx, _, _)| *idx)
        .collect();
    let exhausted = exhausted_chain(specs, roots);
    (0..specs.len())
        .filter(|i| !done.iter().any(|(k, _, _)| k == i) && !exhausted.contains(i))
        .collect()
}

pub(super) fn clear_fulfilled(
    specs: &[redditpolicy::Spec],
    pending: &mut Vec<usize>,
    index: usize,
    cursors: &[String],
) {
    pending.retain(|&i| i != index);
    if !cursors.is_empty() || !redditpolicy::is_paged(&specs[index].operation) {
        return;
    }
    let exhausted = exhausted_chain(specs, vec![index]);
    pending.retain(|i| !exhausted.contains(i));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::{
        Config, CreateRequest, Kind, ProofMode, ReadSpecs, Sessions, Status, Store, XRecord,
        create, job_key, now_ms, validate_receipt,
    };
    use axum::{Json, extract::State, http::{HeaderMap, StatusCode}};
    use serde_json::json;
    use std::{env, fs, os::unix::fs::DirBuilderExt, path::PathBuf, sync::{Arc, Mutex}, time::Duration};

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

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("authorization", "Bearer synthetic-fixture-key-never-used-remotely".parse().unwrap());
        h
    }

    fn shared(dir: &std::path::Path) -> crate::verifier::Shared {
        let (store, records) = Store::open(dir).unwrap();
        Arc::new((
            Config::new(
                "synthetic-fixture-key-never-used-remotely".into(),
                "127.0.0.1:1".into(),
                Duration::from_secs(30),
                crate::verifier_store::Limits::default(),
                64,
                48,
                crate::relay::verifier::tls_config(rustls::RootCertStore::empty()).unwrap(),
            ),
            Mutex::new(Sessions::restore(store, records).unwrap()),
        ))
    }

    #[tokio::test]
    async fn marks_remaining_cursor_pages_exhausted_when_page_has_no_cursor() {
        let target = "/r/femfraglab/new.json?limit=25&raw_json=1";
        let payload = json!({
            "type": "reddit.read",
            "exchanges": [
                {"operation": "subreddit_listing", "host": "www.reddit.com", "target": target},
                {"operation": "subreddit_listing", "host": "www.reddit.com", "target": target, "cursor_from": 0},
                {"operation": "subreddit_listing", "host": "www.reddit.com", "target": target, "cursor_from": 1}
            ],
            "max_attempts": 6,
            "proof_mode": "relay",
            "proof_policy": "reddit-relay-v1"
        });
        let (specs, max) = redditpolicy::validate_job(&payload).unwrap();
        let kind = Kind::X(ReadSpecs::Reddit(Arc::new(specs.clone()), max), ProofMode::Relay);

        let sent = format!("GET {target} HTTP/1.1\r\nHost: www.reddit.com\r\nConnection: close\r\n\r\n");
        let body = json!({"kind": "Listing", "data": {"after": null, "children": []}}).to_string();
        let received = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let exchange = redditpolicy::check("www.reddit.com", sent.as_bytes(), &[], received.as_bytes(), &[]).unwrap();
        let (fulfilled, cursors) = redditpolicy::outcome(&exchange);
        assert!(fulfilled && cursors.is_empty());

        let mut pending = vec![0, 1, 2];
        clear_fulfilled(&specs, &mut pending, 0, &cursors);
        assert!(pending.is_empty());

        let record = XRecord {
            index: 0,
            fulfilled: true,
            exchange: exchange.clone(),
            cursors: cursors.clone(),
            sent_bytes: sent.len(),
            received_bytes: received.len(),
            duration_ms: 1,
        };
        let status_ok = Status::XRead {
            remaining_attempts: 5,
            complete: true,
            pending: vec![],
            exchanges: vec![record.clone()],
            rejections: vec![],
        };
        assert!(validate_receipt(&kind, &status_ok, 0).is_ok());

        let status_bad = Status::XRead {
            remaining_attempts: 5,
            complete: false,
            pending: vec![1, 2],
            exchanges: vec![record.clone()],
            rejections: vec![],
        };
        assert!(validate_receipt(&kind, &status_bad, 0).is_err());

        let dir = Temp::new();
        let s = shared(&dir.0);
        let req = CreateRequest {
            job_id: "synthetic".into(),
            attempt: "1".into(),
            fence: Some("f1".into()),
            expires_at_ms: Some(now_ms() + 30_000),
            ttl_seconds: None,
            payload,
        };
        assert_eq!(create(State(s.clone()), headers(), Json(req)).await.0, StatusCode::CREATED);
        let key = job_key("synthetic", "1");
        {
            let mut sessions = s.1.lock().unwrap();
            let entry = sessions.by_job.get_mut(&key).unwrap();
            if let Status::XRead { remaining_attempts, complete, pending, exchanges, .. } = &mut entry.status {
                *remaining_attempts -= 1;
                clear_fulfilled(&specs, pending, 0, &cursors);
                exchanges.push(record);
                if pending.is_empty() {
                    *complete = true;
                }
            }
            sessions.by_token.retain(|_, k| *k != key);
            sessions.commit(&key).unwrap();
        }
        drop(s);
        let s = shared(&dir.0);
        let sessions = s.1.lock().unwrap();
        let entry = &sessions.by_job[&key];
        assert!(sessions.by_token.is_empty());
        if let Status::XRead { complete, pending, rejections, .. } = &entry.status {
            assert!(*complete && pending.is_empty() && rejections.is_empty());
        } else {
            panic!("unexpected restored status");
        }

        let comments_payload = json!({
            "type": "reddit.read",
            "exchanges": [
                {"operation": "post_comments", "host": "www.reddit.com", "target": "/comments/abc.json?limit=2&raw_json=1&sort=old"},
                {"operation": "post_comments", "host": "www.reddit.com", "target": "/api/morechildren.json?api_type=json&children=c1&limit_children=false&link_id=t3_abc&raw_json=1&sort=old"}
            ],
            "max_attempts": 4
        });
        let (comment_specs, _) = redditpolicy::validate_job(&comments_payload).unwrap();
        let mut comment_pending = vec![0, 1];
        clear_fulfilled(&comment_specs, &mut comment_pending, 0, &[]);
        assert_eq!(comment_pending, vec![1]);
    }
}
