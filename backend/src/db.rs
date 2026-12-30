use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

pub const REMEMBER_DAYS: i64 = 30;
const ABSOLUTE_DAYS: i64 = 90;

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
    data_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tenant {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudAccount {
    pub id: String,
    pub tenant_id: String,
    pub label: String,
    pub username: String,
    pub auth_type: String,
    pub mode: String,
    pub interval_seconds: i64,
    pub enabled: bool,
    pub auto_power_on: bool,
    pub machine_id: Option<String>,
    pub machine_name: Option<String>,
    pub instance_id: Option<String>,
    pub resource_pool_uid: Option<String>,
    pub status: String,
    pub last_error: Option<String>,
    pub last_ok_at: Option<String>,
    pub last_run_at: Option<String>,
    pub connect_id: Option<String>,
    pub has_password: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl CloudAccount {
    pub fn awaiting_login(&self) -> bool {
        matches!(self.status.as_str(), "auth_required" | "need_trust" | "need_sms" | "login_failed" | "trusted_no_token")
    }

    pub fn login_incomplete(&self) -> bool {
        self.awaiting_login() || self.status == "ticket_pending"
    }

    fn needs_attention(&self) -> bool {
        self.login_incomplete() || matches!(self.status.as_str(),
            "error" | "auth_expired" | "control_error" | "gateway_unavailable" | "powered_off" | "power_stopping"
            | "power_unconfirmed" | "machine_missing")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobLog {
    pub id: String,
    pub tenant_id: String,
    pub account_id: String,
    pub action: String,
    pub ok: bool,
    pub message: String,
    pub detail: Value,
    pub created_at: String,
}

fn hash_password(password: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b"::");
    hasher.update(password.as_bytes());
    hex::encode(hasher.finalize())
}

fn new_salt() -> String {
    hex::encode(Uuid::new_v4().as_bytes())
}

// Existing accounts have no power grant. A grant names the exact desktop,
// never a tenant, resource pool or whatever machine might be selected later.
const ACCOUNT_SELECT: &str = "SELECT a.id, a.tenant_id, a.label, a.username, a.auth_type, a.mode,
    a.interval_seconds, a.enabled, coalesce(length(a.password_enc),0)>0, a.machine_id, a.machine_name,
    a.instance_id, a.resource_pool_uid, a.status, a.last_error, a.last_ok_at, a.last_run_at,
    a.connect_id, a.created_at, a.updated_at,
    EXISTS(SELECT 1 FROM settings s JOIN tenants t ON t.id=a.tenant_id
        WHERE s.key='auto_power_on:' || a.id AND s.value=a.machine_id AND length(trim(s.value))>0
          AND t.status='active' AND coalesce(a.resource_pool_uid,'')='')
    FROM cloud_accounts a";

impl Db {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self> {
        let data_dir = data_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(data_dir.join("runtimes"))?;
        std::fs::create_dir_all(data_dir.join("logs"))?;
        let db_path = data_dir.join("platform.db");
        let conn = Connection::open(&db_path).with_context(|| format!("open db {}", db_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for file in ["platform.db", "platform.db-shm", "platform.db-wal"] {
                let path = data_dir.join(file);
                if path.is_file() {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
                }
            }
        }
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS tenants (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                role TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS cloud_accounts (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                label TEXT NOT NULL,
                username TEXT NOT NULL,
                auth_type TEXT NOT NULL,
                mode TEXT NOT NULL,
                interval_seconds INTEGER NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 0,
                password_enc TEXT,
                machine_id TEXT,
                machine_name TEXT,
                instance_id TEXT,
                resource_pool_uid TEXT,
                status TEXT NOT NULL,
                last_error TEXT,
                last_ok_at TEXT,
                last_run_at TEXT,
                connect_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS job_logs (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                action TEXT NOT NULL,
                ok INTEGER NOT NULL,
                message TEXT NOT NULL,
                detail TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS job_logs_recent ON job_logs(created_at DESC);
            CREATE INDEX IF NOT EXISTS job_logs_account ON job_logs(account_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS job_logs_tenant ON job_logs(tenant_id, created_at DESC);
            CREATE INDEX IF NOT EXISTS job_logs_trust_success ON job_logs(account_id, tenant_id, created_at DESC)
                WHERE action='trust_device' AND ok=1;
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            "#,
        )?;
        // A NULL cap keeps all pre-upgrade sessions on their original fixed
        // expiry. This additive migration is readable by the rollback image.
        let has_cap: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('sessions') WHERE name='renew_until')",
            [], |row| row.get(0),
        )?;
        if !has_cap { conn.execute("ALTER TABLE sessions ADD COLUMN renew_until TEXT", [])?; }
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            data_dir,
        };
        Ok(db)
    }

    pub fn ensure_admin(&self, username: &str, password: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let exists: Option<String> = conn
            .query_row(
                "SELECT id FROM tenants WHERE username=?1",
                params![username],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Ok(());
        }
        let now = Utc::now().to_rfc3339();
        let salt = new_salt();
        let hash = hash_password(password, &salt);
        conn.execute(
            "INSERT INTO tenants(id, username, display_name, password_hash, password_salt, role, status, created_at, updated_at)
             VALUES(?1,?2,?3,?4,?5,'admin','active',?6,?6)",
            params![Uuid::new_v4().to_string(), username, "系统管理员", hash, salt, now],
        )?;
        Ok(())
    }

    pub fn register_tenant(&self, username: &str, password: &str, display_name: &str) -> Result<Tenant> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let now = Utc::now().to_rfc3339();
        let id = Uuid::new_v4().to_string();
        let salt = new_salt();
        let hash = hash_password(password, &salt);
        conn.execute(
            "INSERT INTO tenants(id, username, display_name, password_hash, password_salt, role, status, created_at, updated_at)
             VALUES(?1,?2,?3,?4,?5,'tenant','active',?6,?6)",
            params![id, username, display_name, hash, salt, now],
        )?;
        Ok(Tenant {
            id,
            username: username.to_string(),
            display_name: display_name.to_string(),
            role: "tenant".into(),
            status: "active".into(),
            created_at: now.clone(),
            updated_at: now,
        })
    }

    pub fn authenticate(&self, username: &str, password: &str) -> Result<Option<Tenant>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let row = conn
            .query_row(
                "SELECT id, username, display_name, password_hash, password_salt, role, status, created_at, updated_at
                 FROM tenants WHERE username=?1",
                params![username],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, username, display_name, hash, salt, role, status, created_at, updated_at)) = row else {
            return Ok(None);
        };
        if status != "active" {
            return Ok(None);
        }
        if hash_password(password, &salt) != hash {
            return Ok(None);
        }
        Ok(Some(Tenant {
            id,
            username,
            display_name,
            role,
            status,
            created_at,
            updated_at,
        }))
    }

    pub fn create_session(&self, tenant_id: &str, days: i64, renew_on_use: bool) -> Result<String> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let token = Uuid::new_v4().to_string();
        let now = Utc::now();
        let exp = now + chrono::Duration::days(days.max(1));
        let cap = (renew_on_use && days == REMEMBER_DAYS)
            .then(|| (now + chrono::Duration::days(ABSOLUTE_DAYS)).to_rfc3339());
        let count = conn.execute(
            "INSERT INTO sessions(token, tenant_id, created_at, expires_at, renew_until)
             SELECT ?1,id,?3,?4,?5 FROM tenants WHERE id=?2 AND status='active'",
            params![token, tenant_id, now.to_rfc3339(), exp.to_rfc3339(), cap],
        )?;
        if count != 1 { return Err(anyhow!("租户未启用")); }
        Ok(token)
    }

    /// First-party console only. Renew at most once per day of activity;
    /// never resurrect a revoked/expired session or move its hard limit.
    pub fn renew_console_session(&self, token: &str, now: chrono::DateTime<Utc>) -> Result<Option<i64>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let row: Option<(String, String)> = conn.query_row(
            "SELECT s.expires_at,s.renew_until FROM sessions s JOIN tenants t ON t.id=s.tenant_id
             WHERE s.token=?1 AND t.status='active' AND s.renew_until IS NOT NULL",
            params![token], |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        let Some((expires, cap)) = row else { return Ok(None) };
        let previous = chrono::DateTime::parse_from_rfc3339(&expires)?.with_timezone(&Utc);
        let limit = chrono::DateTime::parse_from_rfc3339(&cap)?.with_timezone(&Utc);
        if now >= previous || now >= limit { return Ok(None); }
        let next = (now + chrono::Duration::days(REMEMBER_DAYS)).min(limit);
        if next - previous < chrono::Duration::days(1) { return Ok(None); }
        let updated = conn.execute(
            "UPDATE sessions SET expires_at=?1 WHERE token=?2 AND expires_at=?3 AND renew_until=?4
             AND EXISTS (SELECT 1 FROM tenants t WHERE t.id=sessions.tenant_id AND t.status='active')",
            params![next.to_rfc3339(), token, expires, cap],
        )?;
        Ok((updated == 1).then_some((next - now).num_seconds()))
    }

    pub fn get_session_tenant(&self, token: &str) -> Result<Option<Tenant>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let now = Utc::now().to_rfc3339();
        let row = conn
            .query_row(
                "SELECT t.id, t.username, t.display_name, t.role, t.status, t.created_at, t.updated_at
                 FROM sessions s JOIN tenants t ON t.id=s.tenant_id
                 WHERE s.token=?1 AND julianday(s.expires_at)>julianday(?2) AND t.status='active'
                   AND (s.renew_until IS NULL OR julianday(s.renew_until)>julianday(?2))",
                params![token, now],
                |r| {
                    Ok(Tenant {
                        id: r.get(0)?,
                        username: r.get(1)?,
                        display_name: r.get(2)?,
                        role: r.get(3)?,
                        status: r.get(4)?,
                        created_at: r.get(5)?,
                        updated_at: r.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn delete_session(&self, token: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        conn.execute("DELETE FROM sessions WHERE token=?1", params![token])?;
        Ok(())
    }

    pub fn list_tenants(&self) -> Result<Vec<Tenant>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let mut stmt = conn.prepare(
            "SELECT id, username, display_name, role, status, created_at, updated_at FROM tenants ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Tenant {
                id: r.get(0)?,
                username: r.get(1)?,
                display_name: r.get(2)?,
                role: r.get(3)?,
                status: r.get(4)?,
                created_at: r.get(5)?,
                updated_at: r.get(6)?,
            })
        })?;
        Ok(rows.filter_map(|x| x.ok()).collect())
    }

    pub fn set_tenant_status(&self, tenant_id: &str, status: &str) -> Result<()> {
        let mut guard = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let conn = guard.transaction()?;
        conn.execute(
            "UPDATE tenants SET status=?1, updated_at=?2 WHERE id=?3",
            params![status, Utc::now().to_rfc3339(), tenant_id],
        )?;
        if status == "disabled" {
            conn.execute("DELETE FROM sessions WHERE tenant_id=?1", params![tenant_id])?;
        }
        conn.commit()?;
        Ok(())
    }

    pub fn account_runtime_dir(&self, account_id: &str) -> PathBuf {
        self.data_dir.join("runtimes").join(account_id)
    }

    pub fn create_cloud_account(
        &self,
        tenant_id: &str,
        label: &str,
        username: &str,
        auth_type: &str,
        mode: &str,
        interval_seconds: i64,
        password: Option<&str>,
    ) -> Result<CloudAccount> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO cloud_accounts(
                id, tenant_id, label, username, auth_type, mode, interval_seconds, enabled,
                password_enc, machine_id, machine_name, instance_id, resource_pool_uid,
                status, last_error, last_ok_at, last_run_at, connect_id, created_at, updated_at
             ) VALUES(?1,?2,?3,?4,?5,?6,?7,0,?8,NULL,NULL,NULL,NULL,'created',NULL,NULL,NULL,NULL,?9,?9)",
            params![
                id,
                tenant_id,
                label,
                username,
                auth_type,
                mode,
                interval_seconds.max(5),
                password,
                now
            ],
        )?;
        drop(conn);
        self.get_cloud_account(&id)?.ok_or_else(|| anyhow!("create failed"))
    }

    pub fn get_cloud_account(&self, id: &str) -> Result<Option<CloudAccount>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let row = conn.query_row(&format!("{ACCOUNT_SELECT} WHERE a.id=?1"), params![id], map_account).optional()?;
        Ok(row)
    }

    pub fn set_auto_power_on(&self, id: &str, machine: &str, enabled: bool) -> Result<CloudAccount> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        if enabled {
            let changed = conn.execute(
                "INSERT OR REPLACE INTO settings(key,value)
                 SELECT 'auto_power_on:' || a.id, a.machine_id FROM cloud_accounts a JOIN tenants t ON a.tenant_id=t.id
                 WHERE a.id=?1 AND a.machine_id=?2 AND length(trim(a.machine_id))>0
                   AND coalesce(a.resource_pool_uid,'')='' AND t.status='active'",
                params![id, machine],
            )?;
            if changed != 1 { return Err(anyhow!("需要活跃租户和当前独立绑定的桌面")); }
        } else {
            conn.execute("DELETE FROM settings WHERE key='auto_power_on:' || ?1", params![id])?;
        }
        drop(conn);
        self.get_cloud_account(id)?.ok_or_else(|| anyhow!("account not found"))
    }

    pub fn get_account_password(&self, id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let pw: Option<Option<String>> = conn
            .query_row(
                "SELECT password_enc FROM cloud_accounts WHERE id=?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(pw.flatten())
    }

    pub fn recovery_password(&self, id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        Ok(conn.query_row(
            "SELECT a.password_enc FROM cloud_accounts a JOIN tenants t ON t.id=a.tenant_id
             WHERE a.id=?1 AND a.enabled=1 AND t.status='active' AND a.auth_type='password'
               AND a.status NOT IN ('auth_required','need_trust','need_sms','login_failed','trusted_no_token','ticket_pending')
               AND length(a.password_enc)>0",
            params![id], |row| row.get(0),
        ).optional()?)
    }

    pub fn list_cloud_accounts(&self, tenant_id: Option<&str>) -> Result<Vec<CloudAccount>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let mut stmt = conn.prepare(&format!(
            "{ACCOUNT_SELECT} WHERE (?1 IS NULL OR a.tenant_id=?1) ORDER BY a.created_at DESC"
        ))?;
        let rows = stmt.query_map(params![tenant_id], map_account)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn enabled_account_ids(&self) -> Result<std::collections::BTreeSet<String>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let mut stmt = conn.prepare_cached("SELECT id FROM cloud_accounts WHERE enabled=1")?;
        let ids = stmt.query_map([], |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    pub fn update_cloud_account(
        &self,
        id: &str,
        label: Option<&str>,
        mode: Option<&str>,
        interval_seconds: Option<i64>,
        enabled: Option<bool>,
        password: Option<&str>,
        machine_id: Option<&str>,
        machine_name: Option<&str>,
        instance_id: Option<&str>,
        resource_pool_uid: Option<&str>,
        status: Option<&str>,
        last_error: Option<Option<&str>>,
        last_ok_at: Option<Option<&str>>,
        last_run_at: Option<Option<&str>>,
        connect_id: Option<Option<&str>>,
    ) -> Result<CloudAccount> {
        let mut guard = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let conn = guard.transaction()?;
        let now = Utc::now().to_rfc3339();
        if let Some(v) = label {
            conn.execute("UPDATE cloud_accounts SET label=?1, updated_at=?2 WHERE id=?3", params![v, now, id])?;
        }
        if let Some(v) = mode {
            conn.execute("UPDATE cloud_accounts SET mode=?1, updated_at=?2 WHERE id=?3", params![v, now, id])?;
        }
        if let Some(v) = interval_seconds {
            conn.execute(
                "UPDATE cloud_accounts SET interval_seconds=?1, updated_at=?2 WHERE id=?3",
                params![v.max(5), now, id],
            )?;
        }
        if let Some(v) = enabled {
            conn.execute(
                "UPDATE cloud_accounts SET enabled=?1, updated_at=?2 WHERE id=?3",
                params![if v { 1 } else { 0 }, now, id],
            )?;
        }
        if let Some(v) = password {
            conn.execute(
                "UPDATE cloud_accounts SET password_enc=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        // Rebinding must revoke the grant even if the old machine is later reselected.
        if machine_id.is_some() || instance_id.is_some() || resource_pool_uid.is_some() {
            conn.execute(
                "DELETE FROM settings WHERE key='auto_power_on:' || ?1 AND EXISTS (
                    SELECT 1 FROM cloud_accounts WHERE id=?1 AND (
                       (?2 IS NOT NULL AND ?2<>coalesce(machine_id,'')) OR
                       (?3 IS NOT NULL AND ?3<>coalesce(instance_id,'')) OR
                       (?4 IS NOT NULL AND ?4<>coalesce(resource_pool_uid,''))))",
                params![id, machine_id, instance_id, resource_pool_uid],
            )?;
        }
        if let Some(v) = machine_id {
            conn.execute(
                "UPDATE cloud_accounts SET machine_id=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        if let Some(v) = machine_name {
            conn.execute(
                "UPDATE cloud_accounts SET machine_name=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        if let Some(v) = instance_id {
            conn.execute(
                "UPDATE cloud_accounts SET instance_id=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        if let Some(v) = resource_pool_uid {
            conn.execute(
                "UPDATE cloud_accounts SET resource_pool_uid=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        if let Some(v) = status {
            conn.execute("UPDATE cloud_accounts SET status=?1, updated_at=?2 WHERE id=?3", params![v, now, id])?;
        }
        if let Some(v) = last_error {
            conn.execute(
                "UPDATE cloud_accounts SET last_error=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        if let Some(v) = last_ok_at {
            conn.execute(
                "UPDATE cloud_accounts SET last_ok_at=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        if let Some(v) = last_run_at {
            conn.execute(
                "UPDATE cloud_accounts SET last_run_at=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        if let Some(v) = connect_id {
            conn.execute(
                "UPDATE cloud_accounts SET connect_id=?1, updated_at=?2 WHERE id=?3",
                params![v, now, id],
            )?;
        }
        conn.commit()?;
        drop(guard);
        self.get_cloud_account(id)?.ok_or_else(|| anyhow!("account not found"))
    }

    pub fn delete_cloud_account(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        conn.execute("DELETE FROM settings WHERE key='auto_power_on:' || ?1", params![id])?;
        conn.execute("DELETE FROM cloud_accounts WHERE id=?1", params![id])?;
        Ok(())
    }

    // Historical evidence only. Never use it to authorize a login. Some
    // legacy builds marked a verification successful even without a token.
    pub fn last_trust_login_at(&self, account: &CloudAccount) -> Result<Option<String>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        Ok(conn.query_row(
            "SELECT created_at FROM job_logs WHERE account_id=?1 AND tenant_id=?2
             AND action='trust_device' AND ok=1
             AND CASE WHEN json_valid(detail) THEN json_type(detail,'$.has_token')='true' END
             ORDER BY created_at DESC LIMIT 1",
            params![account.id, account.tenant_id], |row| row.get(0),
        ).optional()?)
    }

    pub fn add_job_log(
        &self,
        tenant_id: &str,
        account_id: &str,
        action: &str,
        ok: bool,
        message: &str,
        mut detail: Value,
    ) -> Result<()> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let now = Utc::now();
        // Collapse only uninterrupted successes for one account in the same
        // five-minute window. A deferred credential exchange can finish on
        // a healthy heartbeat; preserve that transition as a separate event.
        if ok && action == "keepalive"
            && matches!(detail["action"].as_str(), Some("heartbeat" | "login_heartbeat"))
            && detail.get("ticket_result").is_none()
            && detail["control_ok"] == true && detail["warning"].as_str().unwrap_or("").is_empty()
        {
            detail["heartbeat_started_at"] = now.timestamp().into();
            detail["heartbeat_count"] = 1.into();
            let previous: Option<(String, String)> = conn.query_row(
                "SELECT id, detail FROM job_logs WHERE account_id=?1 AND tenant_id=?2
                 ORDER BY created_at DESC LIMIT 1",
                params![account_id, tenant_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()?;
            if let Some((id, value)) = previous {
                if let Ok(last) = serde_json::from_str::<Value>(&value) {
                    let start = last["heartbeat_started_at"].as_i64().unwrap_or(0);
                    if (0..300).contains(&now.timestamp().saturating_sub(start))
                        && last["connect_id"] == detail["connect_id"]
                        && last.get("ticket_result").is_none()
                        && last["control_ok"] == true && last["action"] == detail["action"]
                    {
                        detail["heartbeat_started_at"] = start.into();
                        let count = last["heartbeat_count"].as_u64().unwrap_or(1).saturating_add(1);
                        detail["heartbeat_count"] = count.into();
                        conn.execute(
                            "UPDATE job_logs SET detail=?1, message=?2, created_at=?3 WHERE id=?4",
                            params![detail.to_string(), format!("{} ×{}", message, count), now.to_rfc3339(), id],
                        )?;
                        return Ok(());
                    }
                }
            }
        }
        conn.execute(
            "INSERT INTO job_logs(id, tenant_id, account_id, action, ok, message, detail, created_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                Uuid::new_v4().to_string(),
                tenant_id,
                account_id,
                action,
                if ok { 1 } else { 0 },
                message,
                detail.to_string(),
                now.to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn list_job_logs(&self, tenant_id: Option<&str>, account_id: Option<&str>, limit: i64) -> Result<Vec<JobLog>> {
        let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
        let mut sql = String::from(
            "SELECT id, tenant_id, account_id, action, ok, message, detail, created_at FROM job_logs WHERE 1=1",
        );
        if tenant_id.is_some() {
            sql.push_str(" AND tenant_id=?1");
        }
        if account_id.is_some() {
            sql.push_str(if tenant_id.is_some() {
                " AND account_id=?2"
            } else {
                " AND account_id=?1"
            });
        }
        sql.push_str(" ORDER BY created_at DESC LIMIT ");
        sql.push_str(&limit.max(1).min(500).to_string());

        let mut out = Vec::new();
        match (tenant_id, account_id) {
            (Some(t), Some(a)) => {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(params![t, a], map_log)?;
                for r in rows {
                    out.push(r?);
                }
            }
            (Some(t), None) => {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(params![t], map_log)?;
                for r in rows {
                    out.push(r?);
                }
            }
            (None, Some(a)) => {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(params![a], map_log)?;
                for r in rows {
                    out.push(r?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map([], map_log)?;
                for r in rows {
                    out.push(r?);
                }
            }
        }
        Ok(out)
    }

    // Readiness never launches a worker or asks the cloud provider. Only
    // enabled accounts are considered; do not hold the DB lock during I/O.
    pub fn desktops_ready(&self) -> Result<bool> {
        let accounts = {
            let conn = self.conn.lock().map_err(|_| anyhow!("db lock"))?;
            let mut stmt = conn.prepare_cached(
                "SELECT id, status, mode, interval_seconds, last_ok_at FROM cloud_accounts WHERE enabled=1",
            )?;
            let rows = stmt.query_map([], |row| Ok((
                row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?, row.get::<_, Option<String>>(4)?,
            )))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let now = Utc::now().timestamp();
        Ok(!accounts.is_empty() && accounts.iter().all(|(id, status, mode, interval, last_ok)| {
            let max_age = interval.saturating_mul(2).max(60);
            let last = last_ok.as_deref().and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok());
            if !last.is_some_and(|t| (0..=max_age).contains(&(now - t.timestamp()))) {
                return false;
            }
            if mode == "login_only" {
                if status != "login_online" {
                    return false;
                }
                let state_file = self.account_runtime_dir(id).join("state").join(format!("{}.json", id));
                let Some(state) = std::fs::read(state_file).ok().and_then(|v| serde_json::from_slice::<Value>(&v).ok()) else {
                    return false;
                };
                return state["auth_required"] != true && state["auth_refresh_pending"] != true
                    && state["last_login_heartbeat_at"].as_f64().is_some_and(|t|
                        t > 0.0 && (-1.0..=max_age as f64).contains(&(now as f64 - t)))
                    && state["access_token"].as_str().is_some_and(|t| !t.trim().is_empty());
            }
            if !matches!(status.as_str(), "online" | "connected" | "heartbeat_ok") {
                return false;
            }
            let file = self.account_runtime_dir(id).join("desktop_holder/status.json");
            let Some(meta) = std::fs::read(file).ok().and_then(|v| serde_json::from_slice::<Value>(&v).ok()) else {
                return false;
            };
            let s = &meta["status"];
            let age = now as f64 - meta["updated_at"].as_f64().unwrap_or_default();
            (-1.0..=10.0).contains(&age) && s["connected"] == true && s["auth_stage"] == "holding"
                && s["main_linked"] == true && s["ticket_ok"] == true && s["main_init_seen"] == true
                && s["agent_logon_state"] == 1 && s["channels_list_seen"] == true && s["tls_stream_desync"] != true
                && s["close_reason"].as_str().unwrap_or("").is_empty()
                && (s["session_uptime_sec"].as_f64().unwrap_or_default() < 60.0 || s["hold_heartbeats"].as_u64().unwrap_or_default() > 0)
        }))
    }

    pub fn dashboard_stats(&self, tenant_id: Option<&str>) -> Result<Value> {
        let accounts = self.list_cloud_accounts(tenant_id)?;
        let total = accounts.len();
        let enabled = accounts.iter().filter(|a| a.enabled).count();
        let online = accounts
            .iter()
            .filter(|a| a.enabled && matches!(a.status.as_str(), "online" | "connected" | "heartbeat_ok" | "login_online"))
            .count();
        let error = accounts.iter().filter(|a| a.needs_attention()).count();
        Ok(serde_json::json!({
            "total_accounts": total,
            "enabled_accounts": enabled,
            "online_accounts": online,
            "error_accounts": error,
        }))
    }
}

fn map_account(r: &rusqlite::Row<'_>) -> rusqlite::Result<CloudAccount> {
    Ok(CloudAccount {
        id: r.get(0)?,
        tenant_id: r.get(1)?,
        label: r.get(2)?,
        username: r.get(3)?,
        auth_type: r.get(4)?,
        mode: r.get(5)?,
        interval_seconds: r.get(6)?,
        enabled: r.get::<_, i64>(7)? != 0,
        machine_id: r.get(9)?,
        machine_name: r.get(10)?,
        instance_id: r.get(11)?,
        resource_pool_uid: r.get(12)?,
        status: r.get(13)?,
        last_error: r.get(14)?,
        last_ok_at: r.get(15)?,
        last_run_at: r.get(16)?,
        connect_id: r.get(17)?,
        has_password: r.get(8)?,
        auto_power_on: r.get(20)?,
        created_at: r.get(18)?,
        updated_at: r.get(19)?,
    })
}

fn map_log(r: &rusqlite::Row<'_>) -> rusqlite::Result<JobLog> {
    let detail_raw: String = r.get(6)?;
    let detail = serde_json::from_str(&detail_raw).unwrap_or(Value::String(detail_raw));
    Ok(JobLog {
        id: r.get(0)?,
        tenant_id: r.get(1)?,
        account_id: r.get(2)?,
        action: r.get(3)?,
        ok: r.get::<_, i64>(4)? != 0,
        message: r.get(5)?,
        detail,
        created_at: r.get(7)?,
    })
}
