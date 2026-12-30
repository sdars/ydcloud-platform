use anyhow::{anyhow, Context, Result};
use crate::db::CloudAccount;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

const MAX_REPLY: u64 = 4 * 1024 * 1024;

struct IdleWorker {
    child: Child,
    expires: Instant,
    timer: JoinHandle<()>,
}

async fn stop_worker(mut child: Child) {
    drop(child.stdin.take());
    if timeout(Duration::from_secs(2), child.wait()).await.is_err() {
        let _ = child.kill().await;
    }
}

fn bridge_timeout() -> Duration {
    Duration::from_secs(std::env::var("YD_BRIDGE_TIMEOUT_SECS")
        .ok().and_then(|v| v.parse().ok()).unwrap_or(180).max(30))
}

#[derive(Clone)]
pub struct ProtocolBridge {
    python_bin: String,
    bridge_script: PathBuf,
    secrets_path: PathBuf,
    log_root: PathBuf,
    worker: Arc<Mutex<Option<IdleWorker>>>,
    pub(crate) idle_timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct BridgeResult {
    pub ok: bool,
    pub data: Value,
    pub message: String,
}

impl ProtocolBridge {
    pub fn new(python_bin: impl Into<String>, bridge_script: impl Into<PathBuf>, secrets_path: impl Into<PathBuf>, log_root: impl Into<PathBuf>) -> Self {
        Self {
            python_bin: python_bin.into(),
            bridge_script: bridge_script.into(),
            secrets_path: secrets_path.into(),
            log_root: log_root.into(),
            worker: Arc::new(Mutex::new(None)),
            idle_timeout: Duration::from_secs(90),
        }
    }

    pub async fn shutdown(&self) {
        if let Some(idle) = self.worker.lock().await.take() {
            idle.timer.abort();
            stop_worker(idle.child).await;
        }
    }

    // One in-flight request per interpreter. Take it out of the pool before
    // writing so cancellation drops the child and can never leave a response
    // for a different account. Never replay a partially executed operation.
    async fn request(&self, request: Value) -> Result<BridgeResult> {
        let mut input = serde_json::to_vec(&request)?;
        input.push(b'\n');
        let mut slot = self.worker.lock().await;
        let existing = match slot.take() {
            Some(mut idle) => {
                idle.timer.abort();
                if idle.child.try_wait()?.is_none() { Some(idle.child) } else { None }
            }
            None => None,
        };
        let mut child = match existing {
            Some(child) => child,
            None => Command::new(&self.python_bin)
                .arg(&self.bridge_script).arg("--worker").arg(&self.secrets_path)
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
                .kill_on_drop(true).spawn().context("start protocol worker")?,
        };
        let reply = timeout(bridge_timeout(), async {
            child.stdin.as_mut().context("worker stdin")?.write_all(&input).await?;
            let stdout = child.stdout.as_mut().context("worker stdout")?;
            let mut line = String::new();
            BufReader::new(stdout.take(MAX_REPLY)).read_line(&mut line).await?;
            if !line.ends_with('\n') {
                return Err(anyhow!("incomplete protocol worker response"));
            }
            Self::parse(&line, "")
        }).await.unwrap_or_else(|_| Err(anyhow!("protocol worker timeout")));
        if reply.is_err() {
            let _ = child.kill().await;
            return reply;
        }

        let pool = Arc::downgrade(&self.worker);
        let expires = Instant::now() + self.idle_timeout;
        let timer = tokio::spawn(async move {
            tokio::time::sleep_until(expires).await;
            if let Some(pool) = pool.upgrade() {
                let mut slot = pool.lock().await;
                if slot.as_ref().is_some_and(|idle| idle.expires == expires) {
                    if let Some(idle) = slot.take() {
                        stop_worker(idle.child).await;
                    }
                }
            }
        });
        *slot = Some(IdleWorker { child, expires, timer });
        reply
    }

    pub async fn run(
        &self,
        runtime_dir: &Path,
        account_id: &str,
        command: &str,
        args: &[&str],
        auth: Option<Value>,
    ) -> Result<BridgeResult> {
        std::fs::create_dir_all(runtime_dir)?;
        let day = chrono::Local::now().format("%Y-%m-%d").to_string();
        let log_dir = self.log_root.join(&day).join(account_id);
        std::fs::create_dir_all(&log_dir)?;

        let mut cmd = Command::new(&self.python_bin);
        cmd.arg(&self.bridge_script)
            .arg("--runtime")
            .arg(runtime_dir)
            .arg("--secrets")
            .arg(&self.secrets_path)
            .arg("--log-dir")
            .arg(&log_dir)
            .arg(command);
        for a in args {
            cmd.arg(a);
        }
        cmd.stdin(if auth.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let budget = bridge_timeout();
        let output = timeout(budget, async {
            let mut child = cmd.spawn()?;
            if let Some(data) = auth {
                let mut pipe = child.stdin.take().context("missing login stdin")?;
                pipe.write_all(&serde_json::to_vec(&data)?).await?;
                pipe.shutdown().await?;
            }
            Ok::<_, anyhow::Error>(child.wait_with_output().await?)
        })
            .await
            .map_err(|_| anyhow!("protocol bridge timeout after {}s", budget.as_secs()))?
            .context("run protocol bridge")?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stdout.is_empty() {
            return Err(anyhow!("protocol bridge empty stdout: {}", stderr));
        }
        // take last non-empty line as JSON
        let line = stdout.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(&stdout);
        Self::parse(line, &stderr)
    }

    fn parse(line: &str, stderr: &str) -> Result<BridgeResult> {
        let mut parsed: Value = serde_json::from_str(line).context("parse bridge response")?;
        let ok = parsed.get("ok").and_then(Value::as_bool).context("missing bridge status")?;
        let data = parsed["data"].take();
        let message = parsed
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok(BridgeResult {
            ok,
            data,
            message: if message.is_empty() { stderr.to_owned() } else { message },
        })
    }

    pub async fn init_account(
        &self,
        runtime_dir: &Path,
        account_id: &str,
        username: &str,
        auth_type: &str,
        mode: &str,
        interval: i64,
        machine_id: Option<&str>,
        machine_name: Option<&str>,
        instance_id: Option<&str>,
        resource_pool_uid: Option<&str>,
    ) -> Result<BridgeResult> {
        let interval_s = interval.to_string();
        let mut owned = vec![
            account_id.to_string(),
            username.to_string(),
            "--auth-type".into(),
            auth_type.to_string(),
            "--mode".into(),
            mode.to_string(),
            "--interval".into(),
            interval_s,
        ];
        if let Some(v) = machine_id.filter(|s| !s.is_empty()) {
            owned.push("--machine-id".into());
            owned.push(v.to_string());
        }
        if let Some(v) = machine_name.filter(|s| !s.is_empty()) {
            owned.push("--machine-name".into());
            owned.push(v.to_string());
        }
        if let Some(v) = instance_id.filter(|s| !s.is_empty()) {
            owned.push("--instance-id".into());
            owned.push(v.to_string());
        }
        if let Some(v) = resource_pool_uid.filter(|s| !s.is_empty()) {
            owned.push("--resource-pool-uid".into());
            owned.push(v.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "init-account", &refs, None).await
    }

    pub async fn password_login_direct(&self, runtime_dir: &Path, account_id: &str, password: &str) -> Result<BridgeResult> {
        self.run(runtime_dir, account_id, "password-login", &[account_id], Some(json!({"password": password}))).await
    }

    pub async fn send_sms(&self, runtime_dir: &Path, account_id: &str, code_type: &str, mobile: Option<&str>) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string(), "--code-type".into(), code_type.to_string()];
        if let Some(m) = mobile {
            owned.push("--mobile".into());
            owned.push(m.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "send-sms", &refs, None).await
    }

    pub async fn sms_login(&self, runtime_dir: &Path, account_id: &str, code: &str, mobile: Option<&str>) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string()];
        if let Some(m) = mobile {
            owned.push("--mobile".into());
            owned.push(m.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "sms-login", &refs, Some(json!({"code": code}))).await
    }

    pub async fn trust_device(&self, runtime_dir: &Path, account_id: &str, code: &str, mobile: Option<&str>) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string()];
        if let Some(m) = mobile {
            owned.push("--mobile".into());
            owned.push(m.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "trust-device", &refs, Some(json!({"code": code}))).await
    }

    pub async fn two_factor(&self, runtime_dir: &Path, account_id: &str, code: &str, password: &str, mobile: Option<&str>) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string()];
        if let Some(m) = mobile {
            owned.push("--mobile".into());
            owned.push(m.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "two-factor", &refs, Some(json!({"code": code, "password": password}))).await
    }

    pub async fn discover(&self, runtime_dir: &Path, account_id: &str, save_first: bool) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string()];
        if save_first {
            owned.push("--save-first".into());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "discover", &refs, None).await
    }

    pub async fn select_machine(
        &self,
        runtime_dir: &Path,
        account_id: &str,
        machine_id: &str,
        machine_name: &str,
        instance_id: &str,
        resource_pool_uid: &str,
    ) -> Result<BridgeResult> {
        let owned = vec![
            account_id.to_string(),
            "--machine-id".into(),
            machine_id.to_string(),
            "--machine-name".into(),
            machine_name.to_string(),
            "--instance-id".into(),
            instance_id.to_string(),
            "--resource-pool-uid".into(),
            resource_pool_uid.to_string(),
        ];
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "select-machine", &refs, None).await
    }

    pub async fn operate(&self, runtime_dir: &Path, account: &CloudAccount, operate: &str) -> Result<BridgeResult> {
        self.account_request("operate", runtime_dir, account, Some(operate)).await
    }

    pub async fn status(&self, runtime_dir: &Path, account_id: &str) -> Result<BridgeResult> {
        self.request(json!({
            "command": "status", "runtime": runtime_dir, "account_id": account_id
        })).await
    }

    pub async fn update_account(&self, runtime_dir: &Path, account: &CloudAccount) -> Result<BridgeResult> {
        self.account_request("update-account", runtime_dir, account, None).await
    }

    pub async fn stop_session(&self, runtime_dir: &Path, account_id: &str) -> Result<BridgeResult> {
        self.run(runtime_dir, account_id, "stop-session", &[account_id], None).await
    }

    // Keep routine ticks credential-free. Only a one-shot recovery request
    // uses the existing worker pipe, never argv, the environment or logs.
    pub async fn recover_login(&self, runtime_dir: &Path, id: &str, password: &str) -> Result<BridgeResult> {
        let day = chrono::Local::now().format("%Y-%m-%d").to_string();
        self.request(json!({
            "command": "recover-login", "runtime": runtime_dir, "account_id": id,
            "log_dir": self.log_root.join(day).join(id), "password": password,
        })).await
    }

    pub async fn keepalive_tick(&self, runtime_dir: &Path, account: &CloudAccount) -> Result<BridgeResult> {
        self.account_request("keepalive-tick", runtime_dir, account, None).await
    }

    pub async fn refresh_session(&self, runtime_dir: &Path, account: &CloudAccount) -> Result<BridgeResult> {
        self.account_request("refresh-session", runtime_dir, account, None).await
    }

    pub async fn trust_devices(&self, runtime_dir: &Path, account: &CloudAccount) -> Result<BridgeResult> {
        self.account_request("trust-devices", runtime_dir, account, None).await
    }

    pub async fn trust_device_delete(
        &self,
        runtime_dir: &Path,
        account: &CloudAccount,
        device_uid: &str,
        allow_current: bool,
    ) -> Result<BridgeResult> {
        let day = chrono::Local::now().format("%Y-%m-%d").to_string();
        self.request(json!({
            "command": "trust-device-delete", "runtime": runtime_dir, "account_id": account.id,
            "log_dir": self.log_root.join(day).join(&account.id),
            "device_uid": device_uid, "allow_current": allow_current,
            "settings": {
                "mode": account.mode, "interval_seconds": account.interval_seconds,
                "auto_power_on": false,
                "machine_id": account.machine_id, "machine_name": account.machine_name,
                "instance_id": account.instance_id, "resource_pool_uid": account.resource_pool_uid
            }
        })).await
    }

    async fn account_request(&self, command: &str, runtime_dir: &Path, account: &CloudAccount, operate: Option<&str>) -> Result<BridgeResult> {
        let day = chrono::Local::now().format("%Y-%m-%d").to_string();
        let mut request = json!({
            "command": command, "runtime": runtime_dir, "account_id": account.id,
            "log_dir": self.log_root.join(day).join(&account.id),
            "settings": {
                "mode": account.mode, "interval_seconds": account.interval_seconds,
                // Send the current grant only on enabled ticks, never via cached runtime config.
                "auto_power_on": command == "keepalive-tick" && account.enabled && account.auto_power_on
                    && !account.awaiting_login() && account.machine_id.as_deref().is_some_and(|id| !id.trim().is_empty())
                    && account.resource_pool_uid.as_deref().unwrap_or("").is_empty(),
                "machine_id": account.machine_id, "machine_name": account.machine_name,
                "instance_id": account.instance_id, "resource_pool_uid": account.resource_pool_uid
            }
        });
        if let Some(op) = operate { request["operate"] = json!(op); }
        self.request(request).await
    }

    pub async fn logout(&self, runtime_dir: &Path, account_id: &str) -> Result<BridgeResult> {
        self.run(runtime_dir, account_id, "logout", &[account_id], None).await
    }
}
