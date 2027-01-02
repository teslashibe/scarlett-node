use crate::{redditpolicy, xpolicy::Exchange};

pub fn clear_fulfilled(
    specs: &[redditpolicy::Spec],
    pending: &mut Vec<usize>,
    idx: usize,
    cursors: &[String],
) {
    pending.retain(|&i| i != idx);
    if !cursors.is_empty()
        || !specs
            .get(idx)
            .is_some_and(|spec| redditpolicy::is_paged(&spec.operation))
    {
        return;
    }
    let mut exhausted = vec![idx];
    let mut changed = true;
    while changed {
        changed = false;
        for (i, spec) in specs.iter().enumerate() {
            if !exhausted.contains(&i)
                && spec.cursor_from.is_some_and(|k| exhausted.contains(&k))
            {
                exhausted.push(i);
                changed = true;
            }
        }
    }
    pending.retain(|i| !exhausted.contains(i));
}

pub fn expected_pending(
    specs: &[redditpolicy::Spec],
    done: &[(usize, &Exchange, &[String])],
) -> Vec<usize> {
    let mut pending: Vec<usize> = (0..specs.len()).collect();
    for &(idx, _, cursors) in done {
        clear_fulfilled(specs, &mut pending, idx, cursors);
    }
    pending
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn marks_remaining_cursor_pages_exhausted_when_page_has_no_cursor() {
        let specs = vec![
            redditpolicy::Spec {
                operation: "subreddit_listing".into(),
                host: redditpolicy::WWW_HOST.into(),
                target: "/r/femfraglab/new.json?limit=25&raw_json=1".into(),
                cursor_from: None,
            },
            redditpolicy::Spec {
                operation: "subreddit_listing".into(),
                host: redditpolicy::WWW_HOST.into(),
                target: "/r/femfraglab/new.json?limit=25&raw_json=1".into(),
                cursor_from: Some(0),
            },
            redditpolicy::Spec {
                operation: "subreddit_listing".into(),
                host: redditpolicy::WWW_HOST.into(),
                target: "/r/femfraglab/new.json?limit=25&raw_json=1".into(),
                cursor_from: Some(1),
            },
        ];

        let mut pending = vec![0, 1, 2];
        clear_fulfilled(&specs, &mut pending, 0, &["t3_p1".into()]);
        assert_eq!(pending, vec![1, 2]);
        clear_fulfilled(&specs, &mut pending, 1, &[]);
        assert!(pending.is_empty());

        let ex = Exchange {
            operation: "subreddit_listing".into(),
            query_id: String::new(),
            variables: json!({"target": specs[0].target}),
            features: Some(json!({"host": specs[0].host})),
            field_toggles: None,
            http_status: 200,
            body: json!({"kind":"Listing","data":{"after":null,"children":[]}}).to_string(),
        };
        let done = [(0, &ex, [].as_slice())];
        assert!(expected_pending(&specs, &done).is_empty());
    }
}
