use std::collections::BTreeSet;

use crate::{redditpolicy, xpolicy::Exchange};

pub(super) fn prune_exhausted(
    specs: &[redditpolicy::Spec],
    pending: &mut Vec<usize>,
    fulfilled_index: usize,
    cursors: &[String],
) {
    if !cursors.is_empty()
        || !specs
            .get(fulfilled_index)
            .is_some_and(|spec| redditpolicy::is_paged(&spec.operation))
    {
        return;
    }
    let mut exhausted = BTreeSet::from([fulfilled_index]);
    loop {
        let mut added = false;
        for (idx, spec) in specs.iter().enumerate() {
            if !exhausted.contains(&idx)
                && spec.cursor_from.is_some_and(|from| exhausted.contains(&from))
            {
                exhausted.insert(idx);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    pending.retain(|i| !exhausted.contains(i));
}

pub(super) fn expected_pending(
    specs: &[redditpolicy::Spec],
    done: &[(usize, &Exchange, &[String])],
) -> Vec<usize> {
    let mut pending: Vec<usize> = (0..specs.len())
        .filter(|i| !done.iter().any(|(k, _, _)| k == i))
        .collect();
    for (idx, _, cursors) in done {
        prune_exhausted(specs, &mut pending, *idx, cursors);
    }
    pending
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::{Kind, ReadSpecs, Status, XRecord, kind, validate_receipt};
    use super::*;

    fn reddit_exchange(target: &str, body: &str) -> Exchange {
        let sent = format!("GET {target} HTTP/1.1\r\nHost: www.reddit.com\r\nConnection: close\r\n\r\n");
        let received = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        redditpolicy::check("www.reddit.com", sent.as_bytes(), &[], received.as_bytes(), &[]).unwrap()
    }

    #[test]
    fn marks_remaining_cursor_pages_exhausted_when_page_has_no_cursor() {
        let target = "/r/golang/new.json?limit=2&raw_json=1";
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

        let (parsed_kind, status) = kind(&payload, true).unwrap();
        let Kind::X(ReadSpecs::Reddit(reddit_specs, _), _) = &parsed_kind else {
            panic!("expected reddit kind");
        };
        let Status::XRead { mut remaining_attempts, mut complete, mut pending, mut exchanges, rejections } = status else {
            panic!("expected XRead status");
        };

        let exchange0 = reddit_exchange(target, &json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string());
        let (fulfilled0, cursors0) = redditpolicy::outcome(&exchange0);
        assert!(fulfilled0 && cursors0.is_empty());

        let unpruned = Status::XRead {
            remaining_attempts: remaining_attempts - 1,
            complete: false,
            pending: vec![1, 2],
            exchanges: vec![XRecord {
                index: 0,
                fulfilled: fulfilled0,
                exchange: exchange0.clone(),
                cursors: cursors0.clone(),
                sent_bytes: 100,
                received_bytes: 100,
                duration_ms: 1,
            }],
            rejections: Vec::new(),
        };
        assert!(validate_receipt(&parsed_kind, &unpruned, 0).is_err());

        remaining_attempts -= 1;
        pending.retain(|&i| i != 0);
        prune_exhausted(reddit_specs, &mut pending, 0, &cursors0);
        exchanges.push(XRecord {
            index: 0,
            fulfilled: fulfilled0,
            exchange: exchange0,
            cursors: cursors0,
            sent_bytes: 100,
            received_bytes: 100,
            duration_ms: 1,
        });
        if pending.is_empty() {
            complete = true;
        }
        assert!(pending.is_empty());
        assert!(complete);
        assert!(rejections.is_empty());
        let final_status = Status::XRead { remaining_attempts, complete, pending, exchanges, rejections };
        assert!(validate_receipt(&parsed_kind, &final_status, 0).is_ok());

        let (_, status2) = kind(&payload, true).unwrap();
        let Status::XRead { mut remaining_attempts, mut complete, mut pending, mut exchanges, rejections } = status2 else {
            panic!("expected XRead status");
        };
        let p0 = reddit_exchange(target, &json!({"kind":"Listing","data":{"after":"t3_p1","children":[]}}).to_string());
        let (f0, c0) = redditpolicy::outcome(&p0);
        remaining_attempts -= 1;
        pending.retain(|&i| i != 0);
        prune_exhausted(reddit_specs, &mut pending, 0, &c0);
        exchanges.push(XRecord { index: 0, fulfilled: f0, exchange: p0, cursors: c0, sent_bytes: 100, received_bytes: 100, duration_ms: 1 });
        assert_eq!(pending, vec![1, 2]);
        assert!(!complete);

        let p1 = reddit_exchange("/r/golang/new.json?after=t3_p1&limit=2&raw_json=1", &json!({"kind":"Listing","data":{"after":"","children":[]}}).to_string());
        let (f1, c1) = redditpolicy::outcome(&p1);
        assert!(f1 && c1.is_empty());
        remaining_attempts -= 1;
        pending.retain(|&i| i != 1);
        prune_exhausted(reddit_specs, &mut pending, 1, &c1);
        exchanges.push(XRecord { index: 1, fulfilled: f1, exchange: p1, cursors: c1, sent_bytes: 100, received_bytes: 100, duration_ms: 1 });
        if pending.is_empty() {
            complete = true;
        }
        assert!(pending.is_empty());
        assert!(complete);
        assert!(rejections.is_empty());
        let middle_status = Status::XRead { remaining_attempts, complete, pending, exchanges, rejections };
        assert!(validate_receipt(&parsed_kind, &middle_status, 0).is_ok());

        let comments_specs = vec![
            redditpolicy::Spec { operation: "post_comments".into(), host: "www.reddit.com".into(), target: "/comments/abc.json?limit=2&raw_json=1&sort=old".into(), cursor_from: None },
            redditpolicy::Spec { operation: "post_comments".into(), host: "www.reddit.com".into(), target: "/api/morechildren.json?api_type=json&children=c1&limit_children=false&link_id=t3_abc&raw_json=1&sort=old".into(), cursor_from: None },
        ];
        let mut comments_pending = vec![1];
        prune_exhausted(&comments_specs, &mut comments_pending, 0, &[]);
        assert_eq!(comments_pending, vec![1]);
    }
}
