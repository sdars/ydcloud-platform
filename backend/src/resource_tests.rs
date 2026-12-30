use super::*;
use std::fs;
use uuid::Uuid;

struct Fixture {
    root: PathBuf,
    state: AppState,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("ydcloud-test-{}", Uuid::new_v4()));
        let db = Db::open(&root).unwrap();
        let script = root.join("bridge.sh");
        fs::write(&script, r#"
cd "$(dirname "$0")" || exit 1
echo $$ >> starts
[ "$1" = --worker ] || exit 2
while IFS= read -r line; do
    printf '%s\n' "$line" >> requests
    if [ -f reply ]; then cat reply; continue; fi
    case "$line" in
        *bad-reply*) echo invalid; continue ;;
        *crash-now*) exit 3 ;;
        *block-here*) read -r unused; exit ;;
    esac
    printf '{"ok":true,"data":{"action":"heartbeat","control_ok":true,"request":%s},"message":""}\n' "$line"
done
echo $$ >> exits
"#).unwrap();
        let bridge = ProtocolBridge::new("/bin/sh", script, root.join("unused"), root.join("logs"));
        let state = AppState {
            db, bridge, admin_username: String::new(), index_path: root.join("index.html"),
            wake_scheduler: Arc::new(Notify::new()),
            schedule: Arc::new(Mutex::new(HashMap::new())),
        };
        Self { root, state }
    }

    fn lines(&self, name: &str) -> Vec<String> {
        fs::read_to_string(self.root.join(name)).unwrap_or_default().lines().map(str::to_owned).collect()
    }

    fn account(&self) -> CloudAccount {
        let user = self.state.db.register_tenant("test", "test", "test").unwrap();
        let a = self.state.db.create_cloud_account(&user.id, "fixture", "user", "password",
            "persistent", 30, None).unwrap();
        let dir = self.state.db.account_runtime_dir(&a.id).join("accounts");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(format!("{}.json", a.id)), "{}").unwrap();
        self.state.db.update_cloud_account(&a.id, None, None, None, Some(true), None,
            Some("machine"), None, None, None, None, None, None, None, None).unwrap()
    }

    fn recovery_fixture(&self, reply: &str) -> CloudAccount {
        let a = self.account();
        fs::write(self.root.join("recovery"), format!("{reply}\n")).unwrap();
        // Record only the commands. Neither the invocation nor the regular
        // heartbeat may contain the simulated login secret.
        fs::write(self.root.join("bridge.sh"), r#"
cd "$(dirname "$0")" || exit 1
case "$*" in *fixture-input*) exit 2 ;; esac
echo $$ >> starts
[ "$1" = --worker ] || exit 2
while IFS= read -r line; do
    case "$line" in
        *recover-login*fixture-input*)
            echo recover-login >> requests
            [ -s recovery ] || exit 3
            cat recovery
            touch confirmed ;;
        *fixture-input*) exit 4 ;;
        *keepalive-tick*)
            echo keepalive-tick >> requests
            if [ -f confirmed ]; then
                echo '{"ok":true,"data":{"action":"heartbeat","control_ok":true}}'
            else
                echo '{"ok":false,"data":{"action":"auth_required","password_recovery":true}}'
            fi ;;
        *) exit 5 ;;
    esac
done
"#).unwrap();
        self.state.db.update_cloud_account(&a.id, None, None, None, None, Some("fixture-input"),
            None, None, None, None, None, None, None, None, None).unwrap()
    }

    async fn wait_for_lines(&self, file: &str, count: usize) {
        tokio::time::timeout(Duration::from_secs(3), async {
            while self.lines(file).len() < count {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.expect("worker did not reach the expected state");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn rolling_console_session_requires_opt_in_and_obeys_absolute_expiry_and_revocation() {
    let f = Fixture::new();
    let a = f.account();
    let db = &f.state.db;
    let now = Utc::now();
    let day = |n| now + chrono::Duration::days(n);
    for (days, rolling) in [(1, false), (1, true), (30, false)] {
        let fixed = db.create_session(&a.tenant_id, days, rolling).unwrap();
        assert!(db.renew_console_session(&fixed, day(2)).unwrap().is_none());
    }
    let expired = db.create_session(&a.tenant_id, 30, true).unwrap();
    assert_eq!(db.renew_console_session(&expired, day(31)).unwrap(), None);
    let id = db.create_session(&a.tenant_id, 30, true).unwrap();
    assert_eq!(db.renew_console_session(&id, day(0)).unwrap(), None);
    for n in [8, 30, 52] {
        assert_eq!(db.renew_console_session(&id, day(n)).unwrap(), Some(30 * 86400));
        assert_eq!(db.renew_console_session(&id, day(n)).unwrap(), None);
    }
    assert_eq!(db.renew_console_session(&id, day(75)).unwrap(), Some(15 * 86400));
    assert_eq!(db.renew_console_session(&id, day(91)).unwrap(), None);
    db.delete_session(&id).unwrap();
    assert!(db.renew_console_session(&id, day(3)).unwrap().is_none());
    assert!(db.get_session_tenant(&id).unwrap().is_none());
    let other = db.create_session(&a.tenant_id, 30, true).unwrap();
    db.set_tenant_status(&a.tenant_id, "disabled").unwrap();
    assert!(db.create_session(&a.tenant_id, 30, true).is_err());
    db.set_tenant_status(&a.tenant_id, "active").unwrap();
    assert!(db.renew_console_session(&other, day(2)).unwrap().is_none());
    assert!(db.get_session_tenant(&other).unwrap().is_none());
    assert!(f.lines("requests").is_empty());
}

#[test]
fn foreground_hint_cannot_be_triggered_by_health_probes_or_api_tokens() {
    let mut h = HeaderMap::new();
    h.insert(header::COOKIE, "yd_session=fixture".parse().unwrap());
    assert!(activity_cookie("/dashboard", &h).is_none());
    h.insert("x-yd-activity", "foreground".parse().unwrap());
    for path in ["/health", "/ready", "/auth/login", "/auth/logout"] {
        assert!(activity_cookie(path, &h).is_none());
    }
    for path in ["/auth/me", "/accounts", "/accounts/fixture", "/dashboard", "/logs"] {
        assert_eq!(activity_cookie(path, &h).as_deref(), Some("fixture"));
    }
    for (name, value) in [("sec-fetch-site", "cross-site"), ("authorization", "Bearer sample"),
                          ("x-session-token", "sample")] {
        let mut copy = h.clone();
        copy.insert(name, value.parse().unwrap());
        assert!(activity_cookie("/auth/me", &copy).is_none());
    }
}

#[tokio::test]
async fn nested_console_route_refreshes_browser_cookie_only_on_foreground_read() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let token = s.db.create_session(&a.tenant_id, 30, true).unwrap();
    // Only the in-test SQLite fixture: model the passage of five days.
    let conn = rusqlite::Connection::open(f.root.join("platform.db")).unwrap();
    conn.execute("UPDATE sessions SET expires_at=?1", [(Utc::now() + chrono::Duration::days(25)).to_rfc3339()]).unwrap();
    drop(conn);
    let api = Router::new().route("/auth/me", get(api_me))
        .layer(middleware::from_fn_with_state(s.clone(), console_session));
    let app = Router::new().nest("/api", api).with_state(s.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap(); });
    let mut observations = vec![];
    for active in [false, true, true] {
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let hint = if active { "X-YD-Activity: foreground\r\nSec-Fetch-Site: same-origin\r\n" } else { "" };
        let request = format!("GET /api/auth/me HTTP/1.1\r\nHost: localhost\r\nCookie: yd_session={token}\r\n{hint}Connection: close\r\n\r\n");
        sock.write_all(request.as_bytes()).await.unwrap();
        let mut buf = String::new();
        tokio::time::timeout(Duration::from_secs(3), sock.read_to_string(&mut buf)).await.unwrap().unwrap();
        let response = buf.to_ascii_lowercase();
        observations.push((response.starts_with("http/1.1 200"), response.contains("cache-control: private, no-store"),
                           response.contains("set-cookie: yd_session=")));
    }
    server.abort();
    let _ = server.await;
    assert_eq!(observations, [(true,true,false), (true,true,true), (true,true,false)]);
    assert!(f.lines("requests").is_empty());
}

#[tokio::test]
async fn console_login_sets_http_only_cookie_and_logout_is_final() {
    let f = Fixture::new();
    let _a = f.account();
    let s = &f.state;
    let req = LoginReq { username: "test".into(), password: "test".into(), remember: Some(true), renew_on_use: true };
    let res = api_login(State(s.clone()), Json(req)).await;
    assert_eq!(res.status(), StatusCode::OK);
    let cookie = res.headers()[header::SET_COOKIE].to_str().unwrap().to_owned();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax") && cookie.contains("Max-Age=2592000"));
    let body = axum::body::to_bytes(res.into_body(), 8192).await.unwrap();
    let data: Value = serde_json::from_slice(&body).unwrap();
    assert!(data["data"].get("token").is_none());
    let mut h = HeaderMap::new();
    h.insert(header::COOKIE, cookie.split(';').next().unwrap().parse().unwrap());
    assert_eq!(api_me(State(s.clone()), h.clone()).await.status(), StatusCode::OK);
    assert_eq!(api_logout(State(s.clone()), h.clone()).await.status(), StatusCode::OK);
    let denied = api_me(State(s.clone()), h).await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(denied.into_body(), 4096).await.unwrap();
    let data: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(data["code"], "session_invalid");
    assert!(f.lines("requests").is_empty());
}

#[tokio::test]
async fn manual_login_outage_preserves_state_and_next_deadline() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut schedule = s.schedule.lock().await;
    let deadline = Instant::now() + Duration::from_secs(10000);
    schedule.insert(a.id.clone(), NextRun { at: deadline, failures: 2 });
    for action in ["password_login", "sms_login", "trust_device", "two_factor"] {
        let failure = bridge_result(false, json!({"action":"login_unconfirmed","control_ok":false}));
        let result = finish_login(s, &a, action, failure).await;
        assert_eq!(login_reply(s, &mut schedule, result, false).status(), StatusCode::BAD_GATEWAY);
        assert_eq!(schedule[&a.id].at, deadline);
        assert_eq!(schedule[&a.id].failures, 2);
        assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, a.status);
    }
    let waiting = sync_discovery(s, &a, &bridge_result(false, pending_exchange())).unwrap();
    assert_eq!(waiting.status, "ticket_pending");
    schedule_exchange(s, &mut schedule, &waiting, 7200);
    assert_eq!(schedule[&a.id].at, deadline);
    assert!(f.lines("requests").is_empty());
}

#[tokio::test]
async fn scheduled_and_manual_ticks_share_one_deadline_and_one_worker() {
    let f = Fixture::new();
    let s = &f.state;
    assert!(run_due_accounts(s).await.unwrap().is_none());
    assert!(f.lines("starts").is_empty());
    let a = f.account();
    let first = run_due_accounts(s).await.unwrap().unwrap();
    assert!(first > Instant::now() + Duration::from_secs(25));
    {
        let mut schedule = s.schedule.lock().await;
        run_and_schedule(s, &a, &mut schedule).await.unwrap();
    }
    let after = run_due_accounts(s).await.unwrap().unwrap();
    assert!(after >= first);
    assert_eq!(f.lines("starts").len(), 1);
    let requests = f.lines("requests");
    assert_eq!(requests.len(), 2);
    for line in requests {
        let request: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["command"], "keepalive-tick");
        assert_eq!(request["settings"]["machine_id"], "machine");
        assert_eq!(request["settings"]["interval_seconds"], 30);
    }
    s.db.delete_cloud_account(&a.id).unwrap();
    assert!(run_due_accounts(s).await.unwrap().is_none());
    s.bridge.shutdown().await;
    assert_eq!(f.lines("exits"), f.lines("starts"));
}

#[tokio::test]
async fn concurrent_status_requests_stay_separate_and_idle_worker_exits() {
    let mut f = Fixture::new();
    f.state.bridge.idle_timeout = Duration::from_millis(150);
    let mut tasks = tokio::task::JoinSet::new();
    for index in 0..32 {
        let bridge = f.state.bridge.clone();
        let root = f.root.clone();
        tasks.spawn(async move {
            let name = format!("test-{index}");
            let result = bridge.status(&root, &name).await.unwrap();
            assert_eq!(result.data["request"]["account_id"], name);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    f.wait_for_lines("exits", 1).await;
    assert_eq!(f.lines("starts").len(), 1);
    assert_eq!(f.lines("exits"), f.lines("starts"));
    f.state.bridge.status(&f.root, "new").await.unwrap();
    f.state.bridge.shutdown().await;
    assert_eq!(f.lines("starts").len(), 2);
    assert_eq!(f.lines("starts"), f.lines("exits"));
}

#[tokio::test]
async fn cancellation_invalid_reply_and_eof_do_not_replay_or_cross_requests() {
    let f = Fixture::new();
    let bridge = f.state.bridge.clone();
    let root = f.root.clone();
    let task = tokio::spawn(async move { bridge.status(&root, "block-here").await });
    f.wait_for_lines("requests", 1).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let bridge = &f.state.bridge;
    assert!(bridge.status(&f.root, "bad-reply").await.is_err());
    assert!(bridge.status(&f.root, "crash-now").await.is_err());
    let response = bridge.status(&f.root, "ok").await.unwrap();
    assert_eq!(response.data["request"]["account_id"], "ok");
    bridge.shutdown().await;
    assert_eq!(f.lines("starts").len(), 4);
    assert_eq!(f.lines("requests").len(), 4);
}

#[test]
fn failures_respect_interval_recovery_and_bounded_backoff() {
    let now = Instant::now();
    assert!(next_run(0, 0, None).at >= now + Duration::from_secs(5));
    assert!(next_run(30, 1, Some(3)).at >= now + Duration::from_secs(30));
    assert!(next_run(5, 2, Some(180)).at >= now + Duration::from_secs(180));
    let capped = next_run(5, u32::MAX, None).at;
    assert!(capped >= now + Duration::from_secs(600));
    assert!(capped <= Instant::now() + Duration::from_secs(600));
}

#[test]
fn only_consecutive_healthy_heartbeats_are_aggregated() {
    let f = Fixture::new();
    let db = &f.state.db;
    let heartbeat = || json!({"action":"heartbeat","control_ok":true,"connect_id":"test"});
    let log = |ok, data| db.add_job_log("test", "sample", "keepalive", ok, "tick", data).unwrap();
    log(true, heartbeat());
    log(true, heartbeat());
    log(false, json!({"action":"error"}));
    log(true, heartbeat());
    log(true, json!({"action":"heartbeat","control_ok":false}));
    log(true, heartbeat());
    let rows = db.list_job_logs(None, Some("sample"), 20).unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[4].detail["heartbeat_count"], 2);
    assert!(!rows[3].ok);
    assert_eq!(rows[1].detail["control_ok"], false);
    assert_eq!(rows[0].detail["heartbeat_count"], 1);
}

#[test]
fn deferred_exchange_is_not_folded_into_ordinary_heartbeats() {
    let f = Fixture::new();
    let db = &f.state.db;
    for exchanged in [false, true, false, false] {
        let mut detail = json!({"action":"heartbeat","control_ok":true,"connect_id":"test"});
        if exchanged {
            detail["ticket_result"] = json!("renewed");
            detail["ticket_rotation"] = json!("rotated");
        }
        db.add_job_log("test", "sample", "keepalive", true, "tick", detail).unwrap();
    }
    let rows = db.list_job_logs(None, Some("sample"), 20).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].detail["heartbeat_count"], 2);
    assert_eq!(rows[1].detail["ticket_rotation"], "rotated");
    assert_eq!(rows[2].detail["heartbeat_count"], 1);
}

fn bridge_result(ok: bool, data: Value) -> BridgeResult {
    BridgeResult { ok, data, message: "test".into() }
}

#[test]
fn a_new_verification_cannot_succeed_from_an_old_token_or_an_empty_success() {
    for action in ["trust_device", "password_login", "sms_login", "two_factor"] {
        assert_ne!(login_status(&bridge_result(false, json!({"has_token":true})), action), "logged_in");
        assert_ne!(login_status(&bridge_result(true, json!({})), action), "logged_in");
        assert_eq!(login_status(&bridge_result(true, json!({"has_token":true})), action), "logged_in");
    }
    let challenge = bridge_result(true, json!({"has_token":true,"need_trust":true}));
    assert_eq!(login_status(&challenge, "password_login"), "need_trust");
    assert_eq!(tick_status(&bridge_result(true, json!({"action":"connect_hold","control_ok":true}))), "online");
    for action in ["connect_hold", "heartbeat", "login_heartbeat"] {
        assert_eq!(tick_status(&bridge_result(true, json!({"action":action}))), "control_error");
    }
    assert_eq!(tick_status(&bridge_result(true, json!({"action":"heartbeat","control_ok":false}))), "control_error");
}

#[tokio::test]
async fn stale_challenges_cannot_send_or_submit_after_a_successful_login() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut headers = HeaderMap::new();
    let session = s.db.create_session(&a.tenant_id, 1, false).unwrap();
    headers.insert("x-session-token", session.parse().unwrap());
    let step = finish_login(s, &a, "password_login", bridge_result(false, json!({"need_trust":true})))
        .await.unwrap().account;
    assert!(check_challenge(&step, "trust", Some(&step.updated_at)).is_ok());
    assert!(check_challenge(&step, "twoFactorAuth", None).is_err());
    let stale = api_trust_device(State(s.clone()), headers.clone(), Path(a.id.clone()),
        Json(TrustReq { code:"sample".into(), mobile:None, challenge_at:Some("previous".into()) })).await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let signed_in = finish_login(s, &step, "trust_device", bridge_result(true, json!({"has_token":true})))
        .await.unwrap().account;
    let before = s.db.list_job_logs(None, Some(&a.id), 10).unwrap().len();
    for kind in ["trust", "Trust_Device", "two-factor", "twoFactorAuth", "twoFactorsAuthentication"] {
        let sent = api_send_sms(State(s.clone()), headers.clone(), Path(a.id.clone()),
            Json(SmsReq { code_type:Some(kind.into()), mobile:None, challenge_at:None })).await;
        assert_eq!(sent.status(), StatusCode::CONFLICT);
    }
    let duplicate = api_trust_device(State(s.clone()), headers.clone(), Path(a.id.clone()),
        Json(TrustReq { code:"sample".into(), mobile:None, challenge_at:Some(step.updated_at) })).await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    let other = api_two_factor(State(s.clone()), headers, Path(a.id.clone()),
        Json(TwoFactorReq { code:"sample".into(), mobile:None, password:None, challenge_at:None })).await;
    assert_eq!(other.status(), StatusCode::CONFLICT);
    assert!(check_challenge(&signed_in, "login", None).is_ok());
    assert!(check_challenge(&CloudAccount {status: "need_sms".into(), ..a.clone()}, "twoFactorAuth", None).is_ok());
    assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, "logged_in");
    assert_eq!(s.db.list_job_logs(None, Some(&a.id), 10).unwrap().len(), before);
    assert!(f.lines("starts").is_empty());
}

#[test]
fn trust_history_never_confuses_prior_attempts_or_another_account_with_a_login() {
    let f = Fixture::new();
    let a = f.account();
    let db = &f.state.db;
    let success = json!({"has_token": true});
    db.add_job_log(&a.tenant_id, &a.id, "trust_device", true, "", json!({"has_token": false})).unwrap();
    db.add_job_log(&a.tenant_id, &a.id, "trust_device", false, "", success.clone()).unwrap();
    db.add_job_log(&a.tenant_id, &a.id, "password_login", true, "", success.clone()).unwrap();
    db.add_job_log(&a.tenant_id, "other", "trust_device", true, "", success.clone()).unwrap();
    db.add_job_log("other", &a.id, "trust_device", true, "", success.clone()).unwrap();
    assert_eq!(db.last_trust_login_at(&a).unwrap(), None);
    db.add_job_log(&a.tenant_id, &a.id, "trust_device", true, "", success).unwrap();
    let at = db.last_trust_login_at(&a).unwrap().unwrap();
    db.add_job_log(&a.tenant_id, &a.id, "recover_login", false, "", json!({"need_trust":true})).unwrap();
    assert_eq!(db.last_trust_login_at(&a).unwrap(), Some(at));
}

#[tokio::test]
async fn a_missing_marker_does_not_trigger_first_use_or_automatic_login() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let file = s.db.account_runtime_dir(&a.id).join("accounts").join(format!("{}.json", a.id));
    fs::remove_file(&file).unwrap();
    let reply = json!({"ok":false, "data":{"action":"auth_required", "auth_reason":"runtime_incomplete",
        "password_recovery":false, "power_state":"unknown"}});
    fs::write(f.root.join("reply"), format!("{reply}\n")).unwrap();
    for _ in 0..3 { assert!(run_due_accounts(s).await.unwrap().is_none()); }
    let requests = f.lines("requests");
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("keepalive-tick"));
    assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, "auth_required");
    assert!(!file.exists());
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn denied_account_sleeps_through_scheduler_wakes_until_login() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    fs::write(f.root.join("reply"), "{\"ok\":false,\"data\":{\"action\":\"auth_required\"}}\n").unwrap();
    for _ in 0..4 {
        assert!(run_due_accounts(s).await.unwrap().is_none());
    }
    let paused = s.db.get_cloud_account(&a.id).unwrap().unwrap();
    assert_eq!(paused.status, "auth_required");
    assert_eq!(s.db.dashboard_stats(None).unwrap()["error_accounts"], 1);
    assert!(!s.db.desktops_ready().unwrap());
    assert_eq!(f.lines("requests").len(), 1);
    fs::remove_file(f.root.join("reply")).unwrap();
    let challenge = bridge_result(false, json!({"need_trust": true}));
    finish_login(s, &paused, "password_login", challenge).await.unwrap();
    assert!(run_due_accounts(s).await.unwrap().is_none());
    assert_eq!(f.lines("starts").len(), 1); // no SMS child
    let login = bridge_result(true, json!({"has_token": true}));
    let updated = finish_login(s, &paused, "trust_device", login).await.unwrap();
    assert!(!updated.account.awaiting_login());
    {
        let mut schedule = s.schedule.lock().await;
        wake_account(s, &mut schedule, &a.id);
    }
    assert!(run_due_accounts(s).await.unwrap().is_some());
    assert_eq!(f.lines("requests").len(), 2);
    assert_eq!(s.db.dashboard_stats(None).unwrap()["online_accounts"], 1);
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn control_plane_errors_do_not_reset_backoff_just_because_the_holder_is_live() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut schedule = s.schedule.lock().await;
    let warning = json!({"ok":true, "data":{"action":"heartbeat","control_ok":false}});
    fs::write(f.root.join("reply"), format!("{warning}\n")).unwrap();
    for failures in 1..=5 {
        let row = run_and_schedule(s, &a, &mut schedule).await.unwrap();
        assert_eq!(row.status, "control_error");
        assert!(row.last_ok_at.is_none());
        assert!(!s.db.list_job_logs(None, Some(&a.id), 1).unwrap()[0].ok);
        assert_eq!(schedule[&a.id].failures, failures);
    }
    assert!(schedule[&a.id].at > Instant::now() + Duration::from_secs(75));
    fs::remove_file(f.root.join("reply")).unwrap();
    run_and_schedule(s, &a, &mut schedule).await.unwrap();
    assert_eq!(schedule[&a.id].failures, 0);
    assert_eq!(f.lines("starts").len(), 1);
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn gateway_outage_keeps_diagnostics_and_deadline_after_account_only_actions() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut headers = HeaderMap::new();
    let session = s.db.create_session(&a.tenant_id, 1, false).unwrap();
    headers.insert("x-session-token", session.parse().unwrap());
    let outage = json!({"ok":false, "message":"gateway offline", "data":{
        "action":"gateway_unavailable", "retry_after":300, "power_state":"unknown", "control_ok":false
    }});
    fs::write(f.root.join("reply"), format!("{outage}\n")).unwrap();
    let now = Instant::now();
    let deadline = run_due_accounts(s).await.unwrap().unwrap();
    assert!(deadline >= now + Duration::from_secs(300));
    assert_eq!(s.db.dashboard_stats(None).unwrap()["error_accounts"], 1);
    assert!(!s.db.desktops_ready().unwrap());
    assert_eq!(f.lines("requests").len(), 1);
    for confirmed in [false, true] {
        let reply = json!({"ok":true,"data":{"action":"session_refreshed", "control_ok":confirmed,"has_token":true}});
        fs::write(f.root.join("reply"), format!("{reply}\n")).unwrap();
        let r = api_refresh_session(State(s.clone()), headers.clone(), Path(a.id.clone())).await;
        assert_eq!(r.status(), if confirmed { StatusCode::OK } else { StatusCode::BAD_GATEWAY });
        let row = s.db.get_cloud_account(&a.id).unwrap().unwrap();
        assert_eq!(row.status, "gateway_unavailable");
        assert_eq!(row.last_error.as_deref(), Some("gateway offline"));
        assert!(row.last_ok_at.is_none());
        assert_eq!(run_due_accounts(s).await.unwrap(), Some(deadline));
    }
    assert_eq!(f.lines("requests").len(), 3);
    assert_eq!(f.lines("starts").len(), 1);
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn boot_and_settle_do_not_inherit_past_failure_streaks() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut schedule = s.schedule.lock().await;
    for (action, delay) in [("power_starting", 30), ("settling", 150), ("powered_off", 300)] {
        schedule.insert(a.id.clone(), next_run(30, 42, None));
        let reply = json!({"ok":false,"data":{"action":action, "retry_after":delay}});
        fs::write(f.root.join("reply"), format!("{reply}\n")).unwrap();
        let now = Instant::now();
        run_and_schedule(s, &a, &mut schedule).await.unwrap_err();
        let next = &schedule[&a.id];
        assert_eq!(next.failures, 0);
        assert!(next.at >= now + Duration::from_secs(delay));
        assert!(next.at <= Instant::now() + Duration::from_secs(delay));
        assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, action);
    }
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn power_permission_is_a_per_binding_opt_in_not_a_mode_or_cached_setting() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    assert!(!a.auto_power_on);
    assert!(s.db.set_auto_power_on(&a.id, "wrong", true).is_err());
    let grant = s.db.set_auto_power_on(&a.id, "machine", true).unwrap();
    assert!(grant.auto_power_on);
    assert!(s.db.list_cloud_accounts(Some(&a.tenant_id)).unwrap()[0].auto_power_on);
    let runtime = s.db.account_runtime_dir(&a.id);
    for (account, allowed) in [
        (a.clone(), false), (grant.clone(), true),
        (CloudAccount { mode: "periodic".into(), ..grant.clone() }, true),
        (CloudAccount { enabled: false, ..grant.clone() }, false),
        (CloudAccount { status: "need_trust".into(), ..grant.clone() }, false),
        (CloudAccount { resource_pool_uid: Some("pool".into()), ..grant.clone() }, false),
    ] {
        s.bridge.keepalive_tick(&runtime, &account).await.unwrap();
        let req: Value = serde_json::from_str(f.lines("requests").last().unwrap()).unwrap();
        assert_eq!(req["settings"]["auto_power_on"], allowed);
    }
    assert_eq!(f.lines("starts").len(), 1);
    s.db.set_tenant_status(&a.tenant_id, "disabled").unwrap();
    assert!(!s.db.get_cloud_account(&a.id).unwrap().unwrap().auto_power_on);
    assert!(s.db.set_auto_power_on(&a.id, "machine", true).is_err());
    s.db.set_tenant_status(&a.tenant_id, "active").unwrap();
    for target in ["changed", "machine"] {
        let switched = s.db.update_cloud_account(&a.id, None, None, None, None, None,
            Some(target), None, None, None, None, None, None, None, None).unwrap();
        assert!(!switched.auto_power_on);
    }
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn manual_shutdown_disarms_boot_before_a_lost_reply() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut headers = HeaderMap::new();
    let session = s.db.create_session(&a.tenant_id, 1, false).unwrap();
    headers.insert("x-session-token", session.parse().unwrap());
    for (machine, status) in [("old", StatusCode::CONFLICT), ("machine", StatusCode::OK)] {
        let req = serde_json::from_value(json!({"machine_id":machine,"enabled":true})).unwrap();
        let r = api_auto_power_on(State(s.clone()), headers.clone(), Path(a.id.clone()), Json(req)).await;
        assert_eq!(r.status(), status);
    }
    assert!(s.db.get_cloud_account(&a.id).unwrap().unwrap().auto_power_on);
    for op in ["shutdown", "powerOff", "power-off", "power_off", "关机"] { assert!(manual_shutdown(op)); }
    for op in ["available", "restart", "reload", "checkDetail"] { assert!(!manual_shutdown(op)); }
    let req = OperateReq { operate: "shutdown".into(), target: None };
    // The worker consumed the command but its reply was lost. Do not replay it.
    fs::write(f.root.join("reply"), "invalid\n").unwrap();
    let r = api_operate(State(s.clone()), headers, Path(a.id.clone()), Json(req)).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert!(!s.db.get_cloud_account(&a.id).unwrap().unwrap().auto_power_on);
    assert_eq!(f.lines("requests").len(), 1);
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn stale_power_confirmation_cannot_authorize_or_operate_a_new_target() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut headers = HeaderMap::new();
    let session = s.db.create_session(&a.tenant_id, 1, false).unwrap();
    headers.insert("x-session-token", session.parse().unwrap());
    let mut snapshot = json!({"machine_id":"machine","instance_id":"","resource_pool_uid":""});
    let updated = s.db.update_cloud_account(&a.id, None, None, None, None, None,
        None, None, Some("new"), None, None, None, None, None, None).unwrap();
    let mut stale = snapshot.clone();
    stale["enabled"] = json!(true);
    let req = serde_json::from_value(stale).unwrap();
    let response = api_auto_power_on(State(s.clone()), headers.clone(), Path(a.id.clone()), Json(req)).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert!(!s.db.get_cloud_account(&a.id).unwrap().unwrap().auto_power_on);
    s.db.set_auto_power_on(&a.id, "machine", true).unwrap();
    for op in ["available", "shutdown", "restart", "reload"] {
        let req = serde_json::from_value(json!({"operate":op,"target":snapshot})).unwrap();
        let response = api_operate(State(s.clone()), headers.clone(), Path(a.id.clone()), Json(req)).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }
    assert!(s.db.get_cloud_account(&a.id).unwrap().unwrap().auto_power_on);
    assert!(f.lines("requests").is_empty());
    snapshot["instance_id"] = json!("new");
    let req = serde_json::from_value(json!({"operate":"available","target":snapshot})).unwrap();
    let response = api_operate(State(s.clone()), headers, Path(a.id.clone()), Json(req)).await;
    assert_eq!(response.status(), StatusCode::OK);
    s.bridge.keepalive_tick(&s.db.account_runtime_dir(&a.id), &updated).await.unwrap();
    assert_eq!(f.lines("starts").len(), 1);
    let requests = f.lines("requests");
    assert_eq!(requests.len(), 2);
    let request: Value = serde_json::from_str(&requests[0]).unwrap();
    assert_eq!(request["command"], "operate");
    assert_eq!(request["operate"], "available");
    assert_eq!(request["settings"]["instance_id"], "new");
    assert_eq!(request["settings"]["auto_power_on"], false);
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn boot_request_is_not_online_and_the_scheduler_reuses_its_existing_worker() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    s.db.set_auto_power_on(&a.id, "machine", true).unwrap();
    let mut headers = HeaderMap::new();
    let session = s.db.create_session(&a.tenant_id, 1, false).unwrap();
    headers.insert("x-session-token", session.parse().unwrap());
    let boot = json!({"ok":false,"data":{"action":"power_starting","auto_power_on":"accepted","retry_after":30}});
    fs::write(f.root.join("reply"), format!("{boot}\n")).unwrap();
    let start = Instant::now();
    let r = api_connect_now(State(s.clone()), headers, Path(a.id.clone())).await;
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    assert!(run_due_accounts(s).await.unwrap().unwrap() >= start + Duration::from_secs(30));
    assert_eq!(f.lines("requests").len(), 1);
    assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, "power_starting");
    assert!(!s.db.desktops_ready().unwrap());
    let held = json!({"ok":false,"data":{"action":"power_unconfirmed","retry_after":300}});
    fs::write(f.root.join("reply"), format!("{held}\n")).unwrap();
    s.schedule.lock().await.clear();
    assert!(run_due_accounts(s).await.unwrap().unwrap() >= start + Duration::from_secs(300));
    assert_eq!(s.db.dashboard_stats(None).unwrap()["error_accounts"], 1);
    assert_eq!(f.lines("starts").len(), 1);
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn readiness_requires_live_fresh_status_for_every_enabled_account() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    run_due_accounts(s).await.unwrap();
    assert!(!s.db.desktops_ready().unwrap()); // online row, absent holder
    assert_eq!(readiness(State(s.clone())).await.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(health(State(s.clone())).await.into_response().status(), StatusCode::OK);
    let dir = s.db.account_runtime_dir(&a.id).join("desktop_holder");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("status.json");
    let mut status = json!({"updated_at": Utc::now().timestamp(), "status": {
        "connected":true, "auth_stage":"holding", "main_linked":true, "ticket_ok":true,
        "main_init_seen":true, "agent_logon_state":1, "channels_list_seen":true
    }});
    fs::write(&file, status.to_string()).unwrap();
    assert!(s.db.desktops_ready().unwrap());
    assert_eq!(readiness(State(s.clone())).await.status(), StatusCode::OK);
    assert_eq!(f.lines("requests").len(), 1); // neither probe wakes the worker
    status["updated_at"] = 1.into();
    fs::write(&file, status.to_string()).unwrap();
    assert!(!s.db.desktops_ready().unwrap());
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn expired_login_is_recovered_once_without_replaying_a_tick_or_reporting_online() {
    let f = Fixture::new();
    let a = f.recovery_fixture(r#"{"ok":true,"data":{"has_token":true}}"#);
    let s = &f.state;
    let denial = bridge_result(false, json!({"action":"auth_required","password_recovery":true}));
    let expired = sync_discovery(s, &a, &denial).unwrap();
    assert_eq!(expired.status, "auth_expired");
    assert_eq!(s.db.dashboard_stats(None).unwrap()["error_accounts"], 1);
    let next = run_due_accounts(s).await.unwrap().unwrap();
    assert!(next >= Instant::now() + Duration::from_secs(25));
    let updated = s.db.get_cloud_account(&a.id).unwrap().unwrap();
    assert_eq!(updated.status, "logged_in");
    assert!(updated.last_ok_at.is_none());
    assert!(!s.db.desktops_ready().unwrap());
    assert_eq!(run_due_accounts(s).await.unwrap(), Some(next));
    assert_eq!(f.lines("requests"), ["keepalive-tick", "recover-login"]);
    s.schedule.lock().await.clear();
    assert!(run_due_accounts(s).await.unwrap().is_some());
    assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, "online");
    assert_eq!(f.lines("starts").len(), 1);
    assert_eq!(f.lines("requests"), ["keepalive-tick", "recover-login", "keepalive-tick"]);
    let logs = s.db.list_job_logs(None, Some(&a.id), 10).unwrap();
    assert!(!serde_json::to_string(&logs).unwrap().contains("fixture-input"));
    s.bridge.shutdown().await;
}

fn pending_exchange() -> Value {
    json!({"action":"ticket_pending", "control_ok":false, "password_recovery":false,
           "need_trust":false, "need_sms":false, "has_ticket":true, "has_token":false,
           "ticket_result":"rate_limited", "retry_after":7200})
}

#[test]
fn only_confirmed_issuance_can_request_a_deferred_exchange() {
    let valid = bridge_result(false, pending_exchange());
    assert_eq!(pending_exchange_delay(&valid), Some(7200));
    assert_eq!(login_status(&valid, "sms_login"), "ticket_pending");
    assert_eq!(tick_status(&valid), "ticket_pending");
    for (key, bad) in [("has_ticket", json!(false)), ("has_token", json!(true)),
                       ("need_sms", json!(true)), ("need_trust", json!(true)),
                       ("needs_login", json!(true)), ("password_recovery", json!(true)),
                       ("control_ok", json!(true)), ("retry_after", json!(0)),
                       ("ticket_result", json!("unauthorized")), ("retry_after", json!("30")),
                       ("need_trust", Value::Null)] {
        let mut data = pending_exchange();
        data[key] = bad;
        let invalid = bridge_result(false, data);
        assert_eq!(pending_exchange_delay(&invalid), None);
        assert!(matches!(login_status(&invalid, "password_login"), "need_sms" | "need_trust" | "auth_required"));
        assert_eq!(tick_status(&invalid), "auth_required");
    }
    let contradictory = bridge_result(true, pending_exchange());
    assert_eq!(login_status(&contradictory, "trust_device"), "auth_required");
    assert_eq!(tick_status(&contradictory), "auth_required");
}

#[tokio::test]
async fn verified_login_returns_accepted_and_only_enabled_accounts_are_scheduled() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut headers = HeaderMap::new();
    let session = s.db.create_session(&a.tenant_id, 1, false).unwrap();
    headers.insert("x-session-token", session.parse().unwrap());
    for enabled in [true, false] {
        let r = api_enable(State(s.clone()), headers.clone(), Path(a.id.clone()), Json(json!({"enabled":enabled}))).await;
        assert_eq!(r.status(), StatusCode::OK);
        let current = s.db.get_cloud_account(&a.id).unwrap().unwrap();
        if !enabled { assert_eq!(current.status, "ticket_pending"); }
        let start = Instant::now();
        let mut schedule = s.schedule.lock().await;
        let login = finish_login(s, &current, "trust_device", bridge_result(false, pending_exchange())).await;
        let reply = login_reply(s, &mut schedule, login, false);
        assert_eq!(reply.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(reply.into_body(), 8192).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["data"]["status"], "ticket_pending");
        assert_eq!(body["data"]["enabled"], enabled);
        assert!(body["data"]["last_ok_at"].is_null());
        assert_eq!(schedule.contains_key(&a.id), enabled);
        if enabled {
            assert!(schedule[&a.id].at >= start + Duration::from_secs(7200));
            assert!(schedule[&a.id].at <= Instant::now() + Duration::from_secs(7200));
        }
        drop(schedule);
        assert_eq!(run_due_accounts(s).await.unwrap().is_some(), enabled);
        assert!(!s.db.desktops_ready().unwrap());
        assert_eq!(s.db.dashboard_stats(None).unwrap()["online_accounts"], 0);
        assert!(f.lines("starts").is_empty());
    }
    let waiting = s.db.get_cloud_account(&a.id).unwrap().unwrap();
    let found = bridge_result(true, json!({"selected":{"machine_id":"machine"}}));
    assert_eq!(sync_discovery(s, &waiting, &found).unwrap().status, "ready");
}

#[tokio::test]
async fn verified_recovery_waits_for_exchange_without_repeating_the_login() {
    let f = Fixture::new();
    let reply = json!({"ok":false, "data":pending_exchange()});
    let a = f.recovery_fixture(&reply.to_string());
    let s = &f.state;
    let start = Instant::now();
    let next = run_due_accounts(s).await.unwrap().unwrap();
    assert!(next >= start + Duration::from_secs(7200));
    assert!(next <= Instant::now() + Duration::from_secs(7200));
    let waiting = s.db.get_cloud_account(&a.id).unwrap().unwrap();
    assert_eq!(waiting.status, "ticket_pending");
    assert!(!waiting.awaiting_login());
    assert!(waiting.last_ok_at.is_none());
    assert!(s.db.recovery_password(&a.id).unwrap().is_none());
    assert!(!password_recovery_requested(&waiting, &bridge_result(false, json!({
        "action":"auth_required","password_recovery":true,"needs_login":true
    }))));
    assert_eq!(run_due_accounts(s).await.unwrap(), Some(next));
    assert_eq!(f.lines("requests"), ["keepalive-tick", "recover-login"]);
    s.schedule.lock().await.clear();
    assert!(run_due_accounts(s).await.unwrap().is_some());
    assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, "online");
    assert_eq!(f.lines("requests"), ["keepalive-tick", "recover-login", "keepalive-tick"]);
    assert_eq!(f.lines("starts").len(), 1);
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn manual_tick_reports_a_wait_not_a_connection_and_stops_on_rejection() {
    let f = Fixture::new();
    let a = f.account();
    let s = &f.state;
    let mut headers = HeaderMap::new();
    let session = s.db.create_session(&a.tenant_id, 1, false).unwrap();
    headers.insert("x-session-token", session.parse().unwrap());
    let reply = json!({"ok":false, "data":pending_exchange()});
    fs::write(f.root.join("reply"), format!("{reply}\n")).unwrap();
    let start = Instant::now();
    let r = api_connect_now(State(s.clone()), headers, Path(a.id.clone())).await;
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    assert!(run_due_accounts(s).await.unwrap().unwrap() >= start + Duration::from_secs(7200));
    assert_eq!(f.lines("requests").len(), 1);
    let denied = json!({"ok":false, "data":{"action":"auth_required","password_recovery":false}});
    fs::write(f.root.join("reply"), format!("{denied}\n")).unwrap();
    s.schedule.lock().await.clear();
    assert!(run_due_accounts(s).await.unwrap().is_none());
    assert!(run_due_accounts(s).await.unwrap().is_none());
    assert_eq!(f.lines("requests").len(), 2);
    assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, "auth_required");
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn failed_recovery_challenge_and_lost_reply_park_until_interactive_login() {
    for (reply, status) in [
        (r#"{"ok":false,"data":{"need_trust":true,"need_sms":true}}"#, "need_trust"),
        (r#"{"ok":false,"data":{"need_sms":true}}"#, "need_sms"),
        (r#"{"ok":false,"data":{}}"#, "login_failed"),
        ("", "login_failed"),
    ] {
        let f = Fixture::new();
        let a = f.recovery_fixture(reply);
        if reply.is_empty() { fs::remove_file(f.root.join("recovery")).unwrap(); }
        let s = &f.state;
        assert!(run_due_accounts(s).await.unwrap().is_none());
        assert_eq!(s.db.get_cloud_account(&a.id).unwrap().unwrap().status, status);
        assert!(s.db.recovery_password(&a.id).unwrap().is_none());
        s.bridge.shutdown().await;
        for _ in 0..3 {
            s.schedule.lock().await.clear();
            assert!(run_due_accounts(s).await.unwrap().is_none());
        }
        assert_eq!(f.lines("requests"), ["keepalive-tick", "recover-login"]);
        assert_eq!(f.lines("starts").len(), 1);
    }
}

#[tokio::test]
async fn saved_login_never_applies_to_ineligible_accounts_or_ambiguous_denials() {
    let f = Fixture::new();
    let a = f.recovery_fixture(r#"{"ok":true,"data":{"has_token":true}}"#);
    let s = &f.state;
    let rejected = bridge_result(false, json!({"action":"auth_required","password_recovery":true}));
    for ineligible in [CloudAccount { enabled: false, ..a.clone() },
                       CloudAccount { has_password: false, ..a.clone() },
                       CloudAccount { machine_id: None, ..a.clone() },
                       CloudAccount { auth_type: "sms".into(), ..a.clone() },
                       CloudAccount { status: "need_trust".into(), ..a.clone() }] {
        assert!(!password_recovery_requested(&ineligible, &rejected));
    }
    for data in [json!({"action":"auth_required","password_recovery":true,"need_sms":true}),
                 json!({"action":"control_error","needs_login":true}), json!({"action":"auth_required"})] {
        assert!(!password_recovery_requested(&a, &bridge_result(false, data)));
    }
    s.db.set_tenant_status(&a.tenant_id, "disabled").unwrap();
    assert!(s.db.recovery_password(&a.id).unwrap().is_none());
    assert!(run_due_accounts(s).await.unwrap().is_none());
    assert_eq!(f.lines("requests"), ["keepalive-tick"]);
    s.bridge.shutdown().await;
}

#[tokio::test]
async fn verification_secrets_are_not_process_arguments_or_environment() {
    let f = Fixture::new();
    let script = f.root.join("bridge.sh");
    fs::write(&script, r#"
case "$*:$YD_PW" in *fixture-code*|*fixture-input*) exit 2 ;; esac
case "$(cat)" in *fixture-code*fixture-input*) echo '{"ok":true,"data":{}}' ;; esac
"#).unwrap();
    let r = f.state.bridge.two_factor(&f.root, "test", "fixture-code", "fixture-input", None).await.unwrap();
    assert!(r.ok);
}

#[test]
fn login_only_mode_readiness_log_collapsing_and_recovery_eligibility() {
    let f = Fixture::new();
    let db = &f.state.db;
    let user = db.register_tenant("loginonly", "pass", "LoginOnly").unwrap();
    let a = db.create_cloud_account(&user.id, "Login Keepalive", "13800001111", "password",
        "login_only", 60, Some("secret")).unwrap();
    let now = Utc::now().to_rfc3339();
    let updated = db.update_cloud_account(&a.id, None, None, None, Some(true), None, None, None, None, None,
        Some("login_online"), Some(None), Some(Some(now.as_str())), Some(Some(now.as_str())), None).unwrap();

    // Without state file containing access_token, login_only is not ready.
    assert!(!db.desktops_ready().unwrap());

    // Stored credentials alone do not prove a recent successful status report.
    let state_dir = db.account_runtime_dir(&a.id).join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let path = state_dir.join(format!("{}.json", a.id));
    let timestamp = Utc::now().timestamp();
    for (stamp, pending) in [(0, false), (timestamp - 121, false), (timestamp + 60, false), (timestamp, true)] {
        fs::write(&path, json!({"access_token":"tok-live", "auth_required":false,
            "last_login_heartbeat_at":stamp,"auth_refresh_pending":pending}).to_string()).unwrap();
        assert!(!db.desktops_ready().unwrap());
    }
    fs::write(&path, json!({"access_token":"tok-live","auth_required":false,
        "last_login_heartbeat_at":timestamp}).to_string()).unwrap();
    assert!(db.desktops_ready().unwrap());

    // If auth_required flips true, readiness becomes false immediately.
    fs::write(&path, json!({"access_token":"tok-live","auth_required":true,
        "last_login_heartbeat_at":timestamp}).to_string()).unwrap();
    assert!(!db.desktops_ready().unwrap());

    // tick_status maps login_heartbeat -> login_online.
    assert_eq!(tick_status(&bridge_result(true, json!({"action":"login_heartbeat","control_ok":true}))), "login_online");

    // Consecutive healthy login_heartbeat logs collapse within 5 minutes.
    for _ in 0..3 {
        db.add_job_log(&user.id, &a.id, "keepalive", true, "login_online",
            json!({"action":"login_heartbeat","control_ok":true,"connect_id":null})).unwrap();
    }
    let logs = db.list_job_logs(Some(&user.id), Some(&a.id), 10).unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].detail["heartbeat_count"], 3);

    // password_recovery_requested allows login_only accounts without a bound machine_id.
    let rejected = bridge_result(false, json!({"action":"auth_required","password_recovery":true}));
    assert!(password_recovery_requested(&updated, &rejected));

    // dashboard_stats counts login_online as online.
    let stats = db.dashboard_stats(Some(&user.id)).unwrap();
    assert_eq!(stats["online_accounts"], 1);
}
