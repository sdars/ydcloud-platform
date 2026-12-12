use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

#[derive(Clone)]
pub struct ProtocolBridge {
    python_bin: String,
    bridge_script: PathBuf,
    secrets_path: PathBuf,
    log_root: PathBuf,
}

#[derive(Debug, Clone)]
pub struct BridgeResult {
    pub ok: bool,
    pub data: Value,
    pub message: String,
    pub raw: String,
}

impl ProtocolBridge {
    pub fn new(python_bin: impl Into<String>, bridge_script: impl Into<PathBuf>, secrets_path: impl Into<PathBuf>, log_root: impl Into<PathBuf>) -> Self {
        Self {
            python_bin: python_bin.into(),
            bridge_script: bridge_script.into(),
            secrets_path: secrets_path.into(),
            log_root: log_root.into(),
        }
    }

    pub async fn run(
        &self,
        runtime_dir: &Path,
        account_id: &str,
        command: &str,
        args: &[&str],
        env_vars: HashMap<String, String>,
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
        cmd.envs(env_vars)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let timeout_secs = std::env::var("YD_BRIDGE_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(180)
            .max(30);
        let output = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
            .await
            .map_err(|_| anyhow!("protocol bridge timeout after {}s", timeout_secs))?
            .context("run protocol bridge")?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stdout.is_empty() {
            return Err(anyhow!("protocol bridge empty stdout: {}", stderr));
        }
        // take last non-empty line as JSON
        let line = stdout.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or(&stdout);
        let parsed: Value = serde_json::from_str(line).with_context(|| format!("parse bridge json: {} | stderr={}", line, stderr))?;
        let ok = parsed.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let data = parsed.get("data").cloned().unwrap_or(Value::Null);
        let message = parsed
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok(BridgeResult {
            ok,
            data,
            message: if message.is_empty() { stderr } else { message },
            raw: stdout,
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
        self.run(runtime_dir, account_id, "init-account", &refs, HashMap::new()).await
    }

    pub async fn password_login_direct(&self, runtime_dir: &Path, account_id: &str, password: &str) -> Result<BridgeResult> {
        let mut env = HashMap::new();
        env.insert("YD_PW".into(), password.to_string());
        self.run(runtime_dir, account_id, "password-login", &[account_id], env).await
    }

    pub async fn send_sms(&self, runtime_dir: &Path, account_id: &str, code_type: &str, mobile: Option<&str>) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string(), "--code-type".into(), code_type.to_string()];
        if let Some(m) = mobile {
            owned.push("--mobile".into());
            owned.push(m.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "send-sms", &refs, HashMap::new()).await
    }

    pub async fn sms_login(&self, runtime_dir: &Path, account_id: &str, code: &str, mobile: Option<&str>) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string(), "--code".into(), code.to_string()];
        if let Some(m) = mobile {
            owned.push("--mobile".into());
            owned.push(m.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "sms-login", &refs, HashMap::new()).await
    }

    pub async fn trust_device(&self, runtime_dir: &Path, account_id: &str, code: &str, mobile: Option<&str>) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string(), "--code".into(), code.to_string()];
        if let Some(m) = mobile {
            owned.push("--mobile".into());
            owned.push(m.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "trust-device", &refs, HashMap::new()).await
    }

    pub async fn two_factor(&self, runtime_dir: &Path, account_id: &str, code: &str, password: &str, mobile: Option<&str>) -> Result<BridgeResult> {
        let mut env = HashMap::new();
        env.insert("YD_PW".into(), password.to_string());
        let mut owned = vec![account_id.to_string(), "--code".into(), code.to_string()];
        if let Some(m) = mobile {
            owned.push("--mobile".into());
            owned.push(m.to_string());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "two-factor", &refs, env).await
    }

    pub async fn discover(&self, runtime_dir: &Path, account_id: &str, save_first: bool) -> Result<BridgeResult> {
        let mut owned = vec![account_id.to_string()];
        if save_first {
            owned.push("--save-first".into());
        }
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "discover", &refs, HashMap::new()).await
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
        self.run(runtime_dir, account_id, "select-machine", &refs, HashMap::new()).await
    }

    pub async fn operate(&self, runtime_dir: &Path, account_id: &str, operate: &str) -> Result<BridgeResult> {
        let owned = vec![account_id.to_string(), "--operate".into(), operate.to_string()];
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "operate", &refs, HashMap::new()).await
    }

    pub async fn status(&self, runtime_dir: &Path, account_id: &str) -> Result<BridgeResult> {
        self.run(runtime_dir, account_id, "status", &[account_id], HashMap::new()).await
    }

    pub async fn update_account(&self, runtime_dir: &Path, account_id: &str, mode: &str, interval: i64) -> Result<BridgeResult> {
        let interval_s = interval.to_string();
        let owned = vec![
            account_id.to_string(),
            "--mode".into(),
            mode.to_string(),
            "--interval".into(),
            interval_s,
        ];
        let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.run(runtime_dir, account_id, "update-account", &refs, HashMap::new()).await
    }

    pub async fn ensure_connected(&self, runtime_dir: &Path, account_id: &str) -> Result<BridgeResult> {
        self.run(runtime_dir, account_id, "ensure-connected", &[account_id], HashMap::new()).await
    }

    pub async fn stop_session(&self, runtime_dir: &Path, account_id: &str) -> Result<BridgeResult> {
        self.run(runtime_dir, account_id, "stop-session", &[account_id], HashMap::new()).await
    }

    pub async fn keepalive_tick(&self, runtime_dir: &Path, account_id: &str) -> Result<BridgeResult> {
        self.run(runtime_dir, account_id, "keepalive-tick", &[account_id], HashMap::new()).await
    }

    pub async fn logout(&self, runtime_dir: &Path, account_id: &str) -> Result<BridgeResult> {
        self.run(runtime_dir, account_id, "logout", &[account_id], HashMap::new()).await
    }
}
