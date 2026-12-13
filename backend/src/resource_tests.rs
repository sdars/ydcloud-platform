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
