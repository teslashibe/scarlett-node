//! Fixed desktop operations. The webview cannot nominate a filesystem path.
//! The picker retains paths and preview stamps natively. An import consumes
//! exactly one reviewed row, even if the helper times out.
use super::{Error, Node, Result, valid_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Routes,
    RedditStart {
        id: String,
        reconnect: bool,
    },
    RedditFinish {
        id: String,
    },
    Preview {
        service: String,
        endpoint: String,
        #[serde(default)]
        second: String,
        #[serde(default)]
        keep: String,
        #[serde(default, rename = "keepSecond")]
        keep_second: String,
        direct: bool,
        uk: bool,
    },
    Save {
        service: String,
        endpoint: String,
        #[serde(default)]
        second: String,
        #[serde(default)]
        keep: String,
        #[serde(default, rename = "keepSecond")]
        keep_second: String,
        direct: bool,
        uk: bool,
    },
    Pick,
    PlanRepair,
    Repair {
        batch: u64,
        index: usize,
    },
    Import {
        batch: u64,
        index: usize,
    },
    Discard {
        batch: u64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    service: String,
    id: String,
    kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    second: String,
    number: u32,
    uk: bool,
    saved: bool,
    #[serde(rename = "override")]
    own: bool,
    conflict: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    // Only the selected basename is displayed. Paths stay in the picker store.
    #[serde(skip_deserializing)]
    name: String,
    index: usize,
    route: Route,
    result: String,
    #[serde(skip_serializing)]
    stamp: String,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    #[serde(default)]
    routes: Vec<Route>,
    #[serde(default)]
    files: Vec<Row>,
    result: String,
    changed: usize,
    #[serde(skip_serializing)]
    stamp: String,
    #[serde(skip_deserializing)]
    batch: u64,
}
fn code(value: &str) -> bool {
    matches!(
        value,
        "ok" | "invalid"
            | "changed"
            | "conflict"
            | "running"
            | "failed"
            | "connected"
            | "repaired"
            | "duplicate"
            | "full"
            | "eligible"
            | "unreadable"
            | "taken"
            | "check"
    )
}
impl Route {
    fn valid(&self) -> bool {
        matches!(self.service.as_str(), "" | "x_read" | "reddit_read" | "web")
            && (self.id.is_empty() || valid_id(&self.id))
            && matches!(
                self.kind.as_str(),
                "" | "direct" | "custom" | "webshare" | "decodo" | "unknown"
            )
            && (self.second.is_empty()
                || (self.id.is_empty()
                    && !self.service.is_empty()
                    && matches!(
                        (self.kind.as_str(), self.second.as_str()),
                        ("decodo", "webshare") | ("webshare", "decodo")
                    )))
            && (self.conflict.is_empty()
                || self.conflict == "web/pages"
                || self
                    .conflict
                    .split_once('/')
                    .is_some_and(|(s, id)| matches!(s, "x_read" | "reddit_read") && valid_id(id)))
    }
}
fn project(raw: &[u8]) -> Result<Report> {
    let r: Report = serde_json::from_slice(raw).map_err(|_| Error::CommandFailed)?;
    if !code(&r.result)
        // web + two service bases + (enumerated + saved) per service:
        // Reddit 100 + 100, X 32 + 32 (accounts.go ceilings).
        || r.routes.len() > 267
        || r.files.len() > 99
        // changed counts one service's saved routes without an override:
        // up to 100 for Reddit.
        || r.changed > 100
        || !r.routes.iter().all(Route::valid)
        || !r
            .files
            .iter()
            .enumerate()
            .all(|(i, f)| i == f.index && code(&f.result) && f.route.valid())
    {
        return Err(Error::CommandFailed);
    }
    Ok(r)
}
struct Entry {
    path: Option<PathBuf>,
    id: String,
    stamp: String,
}
#[derive(Default)]
pub struct Store(Mutex<Session>);
#[derive(Default)]
struct Session {
    batch: u64,
    rows: Vec<Option<Entry>>,
    preview: Option<String>,
    expires: Option<Instant>,
}
impl Session {
    fn take(&mut self, batch: u64, index: usize) -> Result<Entry> {
        if self.batch != batch || self.expires.is_none_or(|end| Instant::now() >= end) {
            return Err(Error::InvalidInput);
        }
        self.rows
            .get_mut(index)
            .and_then(Option::take)
            .ok_or(Error::InvalidInput)
    }
}
async fn pick(window: &tauri::WebviewWindow) -> Result<Vec<PathBuf>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    window
        .run_on_main_thread(move || {
            let paths = rfd::FileDialog::new()
                .set_title("Choose up to 64 private X or Reddit session files")
                .add_filter("JSON sessions", &["json"])
                .pick_files()
                .unwrap_or_default();
            let _ = tx.send(paths);
        })
        .map_err(|_| Error::CommandFailed)?;
    let paths = rx.await.map_err(|_| Error::CommandFailed)?;
    if paths.len() > 64
        || paths
            .iter()
            .any(|p| !p.is_absolute() || p.to_str().is_none())
    {
        return Err(Error::InvalidInput);
    }
    Ok(paths)
}
impl Node {
    async fn run_connections(&self, q: Value, seconds: u64) -> Result<Report> {
        let input = serde_json::to_vec(&q).map_err(|_| Error::InvalidInput)?;
        if input.len() > 65536 {
            return Err(Error::InvalidInput);
        }
        project(
            &self
                .helper_call(&["desktop", "connections"], Some(input), seconds, 65536)
                .await?,
        )
    }
    // Share the app-owned login pipe and cancellation path with X. No
    // credentials or browser paths are accepted from the webview.
    async fn reddit_login(&self, id: String, reconnect: Option<bool>) -> Result<Report> {
        if !valid_id(&id) {
            return Err(Error::InvalidInput);
        }
        let mut login = self.x_login.lock().await;
        let payload = if let Some(reconnect) = reconnect {
            if login.is_some() {
                return Err(Error::LoginBusy);
            }
            self.x_login_cancelled
                .store(false, std::sync::atomic::Ordering::SeqCst);
            let child = self
                .command(&["desktop", "reddit-login"])?
                .spawn()
                .map_err(|_| Error::RuntimeUnavailable)?;
            *login = Some(super::XLogin {
                child,
                id: id.clone(),
                reddit: true,
            });
            json!({"action":"start", "id":id, "reconnect":reconnect})
        } else {
            if login.as_ref().is_none_or(|p| !p.reddit || p.id != id) {
                return Err(Error::InvalidInput);
            }
            json!({"action":"finish", "id":id})
        };
        let response = self.x_login_exchange(&mut login, payload).await?;
        Ok(Report {
            result: if response.status == "error" {
                response.code
            } else {
                response.status
            },
            ..Report::default()
        })
    }
    pub async fn connections(
        &self,
        window: &tauri::WebviewWindow,
        store: &Store,
        action: Action,
    ) -> Result<Report> {
        if matches!(action, Action::Routes) {
            return self.run_connections(json!({"op":"routes"}), 8).await;
        }
        let mut session = store.0.try_lock().map_err(|_| Error::LoginBusy)?;
        let save = matches!(action, Action::Save { .. });
        let repair = matches!(action, Action::Repair { .. });
        match action {
            Action::Routes => unreachable!(),
            Action::RedditStart { id, reconnect } => self.reddit_login(id, Some(reconnect)).await,
            Action::RedditFinish { id } => self.reddit_login(id, None).await,
            Action::Preview {
                service,
                endpoint,
                second,
                keep,
                keep_second,
                direct,
                uk,
            }
            | Action::Save {
                service,
                endpoint,
                second,
                keep,
                keep_second,
                direct,
                uk,
            } => {
                if !matches!(service.as_str(), "x_read" | "reddit_read" | "web")
                    || endpoint.len() > 4096
                    || second.len() > 4031
                    || !matches!(keep.as_str(), "" | "webshare" | "decodo")
                    || !matches!(keep_second.as_str(), "" | "webshare" | "decodo")
                    || (direct
                        && (uk
                            || !endpoint.is_empty()
                            || !second.is_empty()
                            || !keep.is_empty()
                            || !keep_second.is_empty()))
                    || (!direct && endpoint.is_empty() == keep.is_empty())
                    || (!second.is_empty() && !keep_second.is_empty())
                {
                    return Err(Error::InvalidInput);
                }
                let _guard = self.mutation.lock().await;
                let login = self.x_login.try_lock().map_err(|_| Error::LoginBusy)?;
                if login.is_some() {
                    return Err(Error::LoginBusy);
                }
                // A password or batch Reddit sign-in holds its route until it saves.
                let reddit = self.reddit_login.try_lock().map_err(|_| Error::LoginBusy)?;
                if reddit.is_some() {
                    return Err(Error::LoginBusy);
                }
                if save
                    && self
                        .running
                        .lock()
                        .await
                        .as_mut()
                        .is_some_and(|child| child.try_wait().ok().flatten().is_none())
                {
                    return Err(Error::AlreadyRunning);
                }
                let stamp = if save {
                    session.preview.take().ok_or(Error::InvalidInput)?
                } else {
                    String::new()
                };
                let op = if save { "save" } else { "preview" };
                let mut reply = self
                    .run_connections(
                        json!({
                            "op": op, "service": service, "direct": direct, "uk": uk,
                            "endpoint": endpoint, "stamp": stamp, "second":second,
                            "keep":keep, "keepSecond":keep_second
                        }),
                        10,
                    )
                    .await?;
                if !save && reply.result == "ok" {
                    session.preview = Some(std::mem::take(&mut reply.stamp))
                }
                Ok(reply)
            }
            Action::Pick => {
                let paths = pick(window).await?;
                if paths.is_empty() {
                    return Ok(Report {
                        result: "cancelled".into(),
                        ..Default::default()
                    });
                }
                let mut report = self
                    .run_connections(json!({"op":"stage","paths":paths}), 15)
                    .await?;
                if report.files.len() != paths.len() {
                    return Err(Error::CommandFailed);
                }
                session.batch = session.batch.wrapping_add(1);
                report.batch = session.batch;
                session.expires = Some(Instant::now() + Duration::from_secs(3600));
                session.rows = paths
                    .into_iter()
                    .zip(&mut report.files)
                    .map(|(path, row)| {
                        row.name = path
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or_default()
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(128)
                            .collect();
                        (row.result == "eligible").then(|| Entry {
                            path: Some(path),
                            id: row.route.id.clone(),
                            stamp: std::mem::take(&mut row.stamp),
                        })
                    })
                    .collect();
                Ok(report)
            }
            Action::PlanRepair => {
                let mut report = self
                    .run_connections(json!({"op":"plan_repair"}), 10)
                    .await?;
                if report.files.len() > 99
                    || report.files.iter().any(|row| {
                        row.route.service != "reddit_read"
                            || row.route.kind != "webshare"
                            || row.route.number == 0
                            || row.route.id.is_empty()
                            || !row.route.conflict.is_empty()
                            || row.stamp.len() != 64
                            || row.result != "eligible"
                    })
                {
                    return Err(Error::CommandFailed);
                }
                session.batch = session.batch.wrapping_add(1);
                report.batch = session.batch;
                session.expires = Some(Instant::now() + Duration::from_secs(900));
                session.rows = report
                    .files
                    .iter_mut()
                    .map(|row| {
                        Some(Entry {
                            path: None,
                            id: row.route.id.clone(),
                            stamp: std::mem::take(&mut row.stamp),
                        })
                    })
                    .collect();
                Ok(report)
            }
            Action::Repair { batch, index } | Action::Import { batch, index } => {
                let _guard = self.mutation.lock().await;
                let login = self.x_login.try_lock().map_err(|_| Error::LoginBusy)?;
                if login.is_some() {
                    return Err(Error::LoginBusy);
                }
                // A password or batch Reddit sign-in holds its route until it saves.
                let reddit = self.reddit_login.try_lock().map_err(|_| Error::LoginBusy)?;
                if reddit.is_some() {
                    return Err(Error::LoginBusy);
                }
                if repair
                    && self
                        .running
                        .lock()
                        .await
                        .as_mut()
                        .is_some_and(|child| child.try_wait().ok().flatten().is_none())
                {
                    return Err(Error::AlreadyRunning);
                }
                let row = session.take(batch, index)?;
                let request = match (repair, row.path) {
                    (true, None) => json!({"op":"repair","stamp":row.stamp,"id":row.id}),
                    (false, Some(path)) => {
                        json!({"op":"import","paths":[path],"stamp":row.stamp,"id":row.id})
                    }
                    _ => return Err(Error::InvalidInput),
                };
                self.run_connections(request, super::X_ACCOUNT_WRITE_TIMEOUT)
                    .await
            }
            Action::Discard { batch } => {
                if session.batch == batch {
                    session.rows.clear();
                    session.expires = None
                }
                Ok(Report {
                    result: "ok".into(),
                    ..Default::default()
                })
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[tokio::test]
    async fn reddit_pipe_binds_service_and_id_and_rejects_webview_secrets() {
        use std::os::unix::fs::PermissionsExt;
        assert!(
            serde_json::from_value::<Action>(
                json!({"action":"reddit_start","id":"r01","reconnect":true,"proxy":"other"})
            )
            .is_err()
        );
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("node");
        std::fs::write(
            &binary,
            r##"#!/bin/sh
[ "$1" = desktop ] && [ "$2" = reddit-login ] && [ "$#" = 2 ] || exit 9
read -r start
case "$start" in *'"reconnect":true'*) ;; *) exit 8;; esac
printf '%s\n' '{"status":"pending","code":""}'
read -r finish || exit 0
case "$finish" in *'"action":"finish"'*) ;; *) exit 7;; esac
printf '%s\n' '{"status":"updated","code":""}'
"##,
        )
        .unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o700)).unwrap();
        let node = Node::new(
            temp.path().join("state"),
            binary,
            temp.path().join("helper"),
        );
        assert_eq!(
            node.reddit_login("r01".into(), Some(true))
                .await
                .unwrap()
                .result,
            "pending"
        );
        assert!(matches!(
            node.reddit_login("r02".into(), None).await,
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            node.continue_x_login("r01".into(), "challenge".into(), "code".into())
                .await,
            Err(Error::InvalidInput)
        ));
        assert_eq!(
            node.reddit_login("r01".into(), None).await.unwrap().result,
            "updated"
        );
        assert!(node.x_login.lock().await.is_none());
        node.reddit_login("r01".into(), Some(true)).await.unwrap();
        node.cancel_x_login().await.unwrap();
        assert!(node.x_login.lock().await.is_none());
    }

    #[test]
    fn provider_names_are_bounded_on_every_source() {
        let route = json!({"service":"web","id":"","kind":"decodo","number":0,"uk":false,"saved":false,"override":false,"conflict":""});
        let mut result = json!({"result":"ok","changed":0,"stamp":"","routes":[route]});
        assert!(project(&serde_json::to_vec(&result).unwrap()).is_ok());
        result["routes"][0]["service"] = "x_read".into();
        result["routes"][0]["second"] = "webshare".into();
        assert!(project(&serde_json::to_vec(&result).unwrap()).is_ok());
        result["routes"][0]["id"] = "x01".into();
        assert!(project(&serde_json::to_vec(&result).unwrap()).is_err());
        result["routes"][0]["id"] = "".into();
        result["routes"][0]["second"] = "decodo".into();
        assert!(project(&serde_json::to_vec(&result).unwrap()).is_err());
        result["routes"][0]["second"] = "private".into();
        assert!(project(&serde_json::to_vec(&result).unwrap()).is_err());
    }
    #[test]
    fn custom_paths_and_unknown_fields_never_cross_bridge() {
        assert!(
            serde_json::from_value::<Action>(
                json!({"action":"import","paths":["private"],"batch":1,"index":0})
            )
            .is_err()
        );
        assert!(
            project(br#"{"result":"ok","changed":0,"stamp":"","credential":"secret"}"#).is_err()
        );
        assert!(project(br#"{"result":"ok","changed":100,"stamp":""}"#).is_ok());
        assert!(project(br#"{"result":"ok","changed":101,"stamp":""}"#).is_err());
        let report = project(br#"{"result":"ok","changed":1,"stamp":"native-only"}"#).unwrap();
        assert!(
            !serde_json::to_string(&report)
                .unwrap()
                .contains("native-only")
        );
    }
    #[test]
    fn repairs_never_accept_an_endpoint_or_account_from_the_webview() {
        for key in ["id", "endpoint", "stamp", "path"] {
            let mut action = json!({"action":"repair","batch":4,"index":0});
            action[key] = json!("arbitrary");
            assert!(serde_json::from_value::<Action>(action).is_err());
        }
        let report = project(br#"{"result":"repaired","changed":0,"stamp":"private"}"#).unwrap();
        assert!(!serde_json::to_string(&report).unwrap().contains("private"));
    }
    #[test]
    fn batch_bound_to_selection_and_once_only() {
        let mut s = Session {
            batch: 2,
            rows: vec![Some(Entry {
                path: Some("x.json".into()),
                id: "x01".into(),
                stamp: String::new(),
            })],
            expires: Some(Instant::now() + Duration::from_secs(1)),
            ..Default::default()
        };
        assert!(s.take(1, 0).is_err());
        assert!(s.take(2, 1).is_err());
        assert!(s.take(2, 0).is_ok());
        assert!(s.take(2, 0).is_err());
    }
}
