mod db;
mod protocol;
#[cfg(test)]
mod resource_tests;

use axum::{
    extract::{Path, Query, Request, State},
    middleware::{self, Next},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use anyhow::Context;
use chrono::Utc;
use db::{CloudAccount, Db, Tenant};
use protocol::{BridgeResult, ProtocolBridge};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    env,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, Notify};
use tokio::time::Instant;
use tower_http::{
    cors::{Any, CorsLayer},
    services::ServeDir,
    trace::TraceLayer,
};
use tracing::{error, info, warn};

#[derive(Clone)]
struct AppState {
    db: Db,
    bridge: ProtocolBridge,
    admin_username: String,
    index_path: PathBuf,
    wake_scheduler: Arc<Notify>,
    schedule: Arc<Mutex<HashMap<String, NextRun>>>,
}

#[derive(Serialize)]
struct ApiOk<T: Serialize> {
    ok: bool,
    data: T,
    message: String,
}

fn ok<T: Serialize>(data: T) -> Json<ApiOk<T>> {
    Json(ApiOk {
        ok: true,
        data,
        message: String::new(),
    })
}

fn ok_msg<T: Serialize>(data: T, message: impl Into<String>) -> Json<ApiOk<T>> {
    Json(ApiOk {
        ok: true,
        data,
        message: message.into(),
    })
}

fn err(status: StatusCode, message: impl Into<String>) -> Response {
    let body = json!({"ok": false, "data": null, "message": message.into()});
    (status, Json(body)).into_response()
}

fn get_token(headers: &HeaderMap) -> Option<String> {
    if let Some(v) = headers.get("x-session-token").and_then(|v| v.to_str().ok()) {
        if !v.is_empty() {
            return Some(v.to_string());
        }
    }
    if let Some(v) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if let Some(rest) = v.strip_prefix("Bearer ") {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    if let Some(cookie) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie.split(';') {
            let part = part.trim();
            if let Some(v) = part.strip_prefix("yd_session=") {
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn invalid_session(message: &str) -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({
        "ok": false, "data": null, "code": "session_invalid", "message": message
    }))).into_response()
}

fn set_session_cookie(res: &mut Response, token: &str, seconds: i64) {
    if let Ok(mut value) = HeaderValue::from_str(&format!(
        "yd_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={seconds}"
    )) {
        value.set_sensitive(true);
        res.headers_mut().insert(header::SET_COOKIE, value);
    }
}

fn activity_cookie(path: &str, headers: &HeaderMap) -> Option<String> {
    if !matches!(path, "/auth/me" | "/dashboard" | "/accounts" | "/logs" | "/tenants")
        && !path.starts_with("/accounts/") { return None; }
    if headers.contains_key(header::AUTHORIZATION) || headers.contains_key("x-session-token")
        || headers.get("x-yd-activity")?.as_bytes() != b"foreground"
        || headers.get("sec-fetch-site").is_some_and(|s| s != "same-origin") { return None; }
    get_token(headers)
}

async fn console_session(State(state): State<AppState>, request: Request, next: Next) -> Response {
    // Piggyback only on successful foreground reads. Nothing runs on a timer
    // or when a cloud account, holder, health check or API token is active.
    let token = if request.method() == axum::http::Method::GET {
        activity_cookie(request.uri().path(), request.headers())
    } else { None };
    let mut res = next.run(request).await;
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    if let Some(token) = token.filter(|_| res.status() == StatusCode::OK) {
        match state.db.renew_console_session(&token, Utc::now()) {
            Ok(Some(seconds)) => set_session_cookie(&mut res, &token, seconds),
            Ok(None) => {},
            Err(_) => warn!("console session renewal unavailable; original expiry retained"),
        }
    }
    res
}

async fn current_user(state: &AppState, headers: &HeaderMap) -> Result<Tenant, Response> {
    let token = get_token(headers).ok_or_else(|| invalid_session("未登录"))?;
    state
        .db
        .get_session_tenant(&token)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| invalid_session("会话已失效"))
}

fn ensure_account_access(user: &Tenant, account: &CloudAccount) -> Result<(), Response> {
    if user.role == "admin" || account.tenant_id == user.id {
        Ok(())
    } else {
        Err(err(StatusCode::FORBIDDEN, "无权访问该账号"))
    }
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
    remember: Option<bool>,
    #[serde(default)]
    renew_on_use: bool,
}

#[derive(Deserialize)]
struct RegisterReq {
    username: String,
    password: String,
    display_name: Option<String>,
}

#[derive(Deserialize)]
struct CreateAccountReq {
    label: String,
    username: String,
    auth_type: Option<String>,
    mode: Option<String>,
    interval_seconds: Option<i64>,
    password: Option<String>,
    auto_login: Option<bool>,
}

#[derive(Deserialize)]
struct UpdateAccountReq {
    label: Option<String>,
    mode: Option<String>,
    interval_seconds: Option<i64>,
    enabled: Option<bool>,
    password: Option<String>,
    machine_id: Option<String>,
    machine_name: Option<String>,
    instance_id: Option<String>,
    resource_pool_uid: Option<String>,
}

#[derive(Deserialize)]
struct PasswordLoginReq {
    password: Option<String>,
}

#[derive(Deserialize)]
struct SmsReq {
    code_type: Option<String>,
    mobile: Option<String>,
    challenge_at: Option<String>,
}

#[derive(Deserialize)]
struct SmsLoginReq {
    code: String,
    mobile: Option<String>,
}

#[derive(Deserialize)]
struct TrustDeleteReq {
    device_uid: String,
    #[serde(default)]
    allow_current: bool,
}

#[derive(Deserialize)]
struct TrustReq {
    code: String,
    mobile: Option<String>,
    challenge_at: Option<String>,
}

#[derive(Deserialize)]
struct TwoFactorReq {
    code: String,
    password: Option<String>,
    mobile: Option<String>,
    challenge_at: Option<String>,
}

#[derive(Deserialize)]
struct SelectMachineReq {
    machine_id: String,
    machine_name: Option<String>,
    instance_id: Option<String>,
    resource_pool_uid: Option<String>,
}

#[derive(Deserialize)]
struct TargetSnapshot {
    machine_id: String,
    instance_id: Option<String>,
    resource_pool_uid: Option<String>,
}

impl TargetSnapshot {
    // The UI captures these values when the confirmation opens. A snapshot
    // is a precondition only; never use client-supplied IDs for dispatch.
    fn matches(&self, account: &CloudAccount) -> bool {
        !self.machine_id.trim().is_empty() && account.machine_id.as_deref() == Some(self.machine_id.as_str())
            && self.instance_id.as_deref().is_none_or(|v| v == account.instance_id.as_deref().unwrap_or_default())
            && self.resource_pool_uid.as_deref().is_none_or(|v| v == account.resource_pool_uid.as_deref().unwrap_or_default())
    }
}

#[derive(Deserialize)]
struct AutoPowerReq {
    #[serde(flatten)]
    target: TargetSnapshot,
    enabled: bool,
}

#[derive(Deserialize)]
struct OperateReq {
    operate: String,
    target: Option<TargetSnapshot>,
}

#[derive(Deserialize)]
struct LogsQuery {
    account_id: Option<String>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct TenantStatusReq {
    status: String,
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    // Liveness remains independent of provider outages or a powered-off VM.
    ok(json!({"service": "ydcloud-platform", "time": Utc::now().to_rfc3339(),
              "desktops_ready": state.db.desktops_ready().unwrap_or(false)}))
}

async fn readiness(State(state): State<AppState>) -> Response {
    if state.db.desktops_ready().unwrap_or(false) {
        ok(json!({"desktops_ready": true})).into_response()
    } else {
        err(StatusCode::SERVICE_UNAVAILABLE, "云桌面未就绪，请查看控制台")
    }
}

async fn api_not_found() -> Response {
    err(StatusCode::NOT_FOUND, "接口不存在")
}

async fn spa_index(State(state): State<AppState>) -> Response {
    match tokio::fs::read(&state.index_path).await {
        Ok(body) => (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            body,
        )
            .into_response(),
        Err(error) => err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("前端入口读取失败: {error}"),
        ),
    }
}

async fn api_register(State(state): State<AppState>, Json(req): Json<RegisterReq>) -> Response {
    if req.username.trim().len() < 3 || req.password.len() < 6 {
        return err(StatusCode::BAD_REQUEST, "用户名至少3位，密码至少6位");
    }
    if req.username.trim() == state.admin_username {
        return err(StatusCode::BAD_REQUEST, "该用户名不可注册");
    }
    let display = req
        .display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| req.username.clone());
    match state.db.register_tenant(req.username.trim(), &req.password, display.trim()) {
        Ok(tenant) => ok(tenant).into_response(),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("UNIQUE") {
                err(StatusCode::CONFLICT, "用户名已存在")
            } else {
                err(StatusCode::INTERNAL_SERVER_ERROR, msg)
            }
        }
    }
}

async fn api_login(State(state): State<AppState>, Json(req): Json<LoginReq>) -> Response {
    match state.db.authenticate(req.username.trim(), &req.password) {
        Ok(Some(tenant)) => {
            let days = if req.remember.unwrap_or(true) { db::REMEMBER_DAYS } else { 1 };
            let rolling = req.remember == Some(true) && req.renew_on_use;
            match state.db.create_session(&tenant.id, days, rolling) {
                Ok(token) => {
                    let mut data = json!({"tenant": tenant});
                    if !rolling { data["token"] = json!(token); }
                    let mut res = ok_msg(data, "登录成功").into_response();
                    set_session_cookie(&mut res, &token, days * 86400);
                    res
                }
                Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
        }
        Ok(None) => err(StatusCode::UNAUTHORIZED, "用户名或密码错误"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = get_token(&headers) {
        if state.db.delete_session(&token).is_err() {
            return err(StatusCode::SERVICE_UNAVAILABLE, "退出未确认，请重试");
        }
    }
    let mut res = ok(json!({"logged_out": true})).into_response();
    set_session_cookie(&mut res, "", 0);
    res
}

async fn api_me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match current_user(&state, &headers).await {
        Ok(u) => ok(u).into_response(),
        Err(e) => e,
    }
}

async fn api_dashboard(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let tenant_filter = if user.role == "admin" { None } else { Some(user.id.as_str()) };
    match state.db.dashboard_stats(tenant_filter) {
        Ok(stats) => {
            let accounts = state.db.list_cloud_accounts(tenant_filter).unwrap_or_default();
            let logs = state
                .db
                .list_job_logs(tenant_filter, None, 20)
                .unwrap_or_default();
            ok(json!({
                "stats": stats,
                "accounts": accounts,
                "recent_logs": logs,
                "role": user.role,
            }))
            .into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_list_accounts(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let tenant_filter = if user.role == "admin" { None } else { Some(user.id.as_str()) };
    match state.db.list_cloud_accounts(tenant_filter) {
        Ok(list) => ok(list).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// Only an explicit account creation may initialize a new runtime. A missing
// file on an existing account can mean that the data mount is incomplete.
async fn initialize_new_runtime(state: &AppState, account: &CloudAccount) -> Result<(), String> {
    let runtime = state.db.account_runtime_dir(&account.id);
    let res = state
        .bridge
        .init_account(
            &runtime,
            &account.id,
            &account.username,
            &account.auth_type,
            &account.mode,
            account.interval_seconds,
            account.machine_id.as_deref(),
            account.machine_name.as_deref(),
            account.instance_id.as_deref(),
            account.resource_pool_uid.as_deref(),
        )
        .await
        .map_err(|e| e.to_string())?;
    if !res.ok {
        return Err(res.message);
    }
    Ok(())
}

async fn api_create_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateAccountReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    if req.label.trim().is_empty() || req.username.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "名称与账号不能为空");
    }
    let auth_type = req.auth_type.unwrap_or_else(|| "password".into());
    let mode = req.mode.unwrap_or_else(|| "periodic".into());
    if !matches!(mode.as_str(), "periodic" | "persistent" | "login_only") {
        return err(StatusCode::BAD_REQUEST, "无效的运行模式");
    }
    let interval = req.interval_seconds.unwrap_or(30).max(5);
    let account = match state.db.create_cloud_account(
        &user.id,
        req.label.trim(),
        req.username.trim(),
        &auth_type,
        &mode,
        interval,
        req.password.as_deref(),
    ) {
        Ok(a) => a,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if let Err(e) = initialize_new_runtime(&state, &account).await {
        let _ = state.db.add_job_log(&user.id, &account.id, "init", false, &e, json!({}));
        return err(StatusCode::BAD_GATEWAY, format!("初始化协议运行时失败: {}", e));
    }

    let mut account = account;
    if req.auto_login.unwrap_or(false) && auth_type == "password" {
        if let Some(pw) = req.password.clone() {
            match login_password_flow(&state, &account, &pw).await {
                Ok(login) => account = login.account,
                Err(e) => {
                    let _ = state.db.add_job_log(&user.id, &account.id, "password_login", false, &e, json!({}));
                }
            }
        }
    }

    let _ = state.db.add_job_log(&user.id, &account.id, "create", true, "账号已创建", json!({}));
    ok(account).into_response()
}

// Only the bridge may attest to a deferred initial/renewal exchange.
// Never infer it from a cached ticket or an unfinished verification challenge.
fn pending_exchange_delay(result: &BridgeResult) -> Option<i64> {
    let data = &result.data;
    if result.ok || data["action"] != "ticket_pending" || data["has_ticket"] != true
        || data["has_token"] != false || data["need_sms"] != false || data["need_trust"] != false
        || data["password_recovery"] != false || data["needs_login"] == true || data["control_ok"] != false
        || !matches!(data["ticket_result"].as_str(), Some("rate_limited" | "provider_error" | "unconfirmed" | "backoff")) {
        return None;
    }
    data["retry_after"].as_i64().filter(|delay| *delay > 0)
}

struct LoginOutcome {
    account: CloudAccount,
    retry_after: Option<i64>,
}

fn login_status(result: &BridgeResult, action: &str) -> &'static str {
    if result.data["need_trust"] == true {
        "need_trust"
    } else if result.data["need_sms"] == true {
        "need_sms"
    } else if pending_exchange_delay(result).is_some() {
        "ticket_pending"
    } else if matches!(result.data["action"].as_str(), Some("auth_required" | "ticket_pending")) {
        "auth_required"
    } else if result.ok && result.data["has_token"] == true {
        "logged_in"
    } else {
        match action {
            "trust_device" => "need_trust",
            "two_factor" => "need_sms",
            _ => "login_failed",
        }
    }
}

fn wake_account(state: &AppState, schedule: &mut HashMap<String, NextRun>, id: &str) {
    schedule.remove(id);
    state.wake_scheduler.notify_one();
}

fn password_recovery_requested(account: &CloudAccount, res: &BridgeResult) -> bool {
    let ticket_invalid = res.data["auth_reason"] == "ticket_invalid";
    account.enabled && account.has_password && account.auth_type == "password"
        && !account.login_incomplete()
        && !res.ok && res.data["action"] == "auth_required"
        && res.data["need_sms"] != true && res.data["need_trust"] != true
        && (res.data["needs_login"] == true || res.data["password_recovery"] == true
            || (ticket_invalid && res.data["password_recovery"] != false))
        && (account.mode == "login_only" || ticket_invalid
            || account.machine_id.as_deref().is_some_and(|id| !id.is_empty()))
}

fn sync_discovery(state: &AppState, account: &CloudAccount, result: &BridgeResult) -> anyhow::Result<CloudAccount> {
    let sel = &result.data["selected"];
    let machine = sel["machine_id"].as_str().filter(|v| !v.is_empty());
    let bound = account.machine_id.as_deref().filter(|v| !v.is_empty());
    let select = result.ok && machine.is_some() && (bound.is_none() || bound == machine);
    let denied = !result.ok && result.data["action"] == "auth_required";
    let renewed = !result.ok && result.data["action"] == "auth_renewed";
    let pending = pending_exchange_delay(result).is_some();
    let confirmed_without_target = result.ok && account.status == "ticket_pending" && !select;
    if account.awaiting_login() || (!select && !denied && !renewed && !pending && !confirmed_without_target) {
        return Ok(account.clone());
    }
    let status = if denied && password_recovery_requested(account, result) { Some("auth_expired") }
        else if denied { Some("auth_required") }
        else if pending { Some("ticket_pending") }
        else if renewed { Some("auth_renewed") }
        else if confirmed_without_target { Some("machine_missing") }
        else if bound.is_none() || matches!(account.status.as_str(), "logged_in" | "ticket_pending" | "machine_missing") { Some("ready") }
        else { None };
    state.db.update_cloud_account(
        &account.id, None, None, None, None, None,
        machine.filter(|_| select),
        sel["machine_name"].as_str().filter(|_| select),
        sel["instance_id"].as_str().filter(|_| select),
        sel["resource_pool_uid"].as_str().filter(|_| select),
        status, status.map(|_| denied.then_some(result.message.as_str())), None, None, None,
    )
}

async fn finish_login(
    state: &AppState, account: &CloudAccount, action: &str, res: BridgeResult,
) -> Result<LoginOutcome, String> {
    if action != "recover_login" && !res.ok && res.data["action"] == "login_unconfirmed"
        && res.data["need_sms"] != true && res.data["need_trust"] != true {
        // Record the unsuccessful attempt, but keep the previous session,
        // verification gate and scheduler deadline exactly as they were.
        let _ = state.db.add_job_log(&account.tenant_id, &account.id, action, false, &res.message, res.data);
        return Err(res.message);
    }
    let status = login_status(&res, action);
    let success = status == "logged_in";
    let retry_after = pending_exchange_delay(&res);
    let now = Utc::now().to_rfc3339();
    // A one-off override must not replace the configured password.
    let updated = state.db.update_cloud_account(
        &account.id, None, None, None, None, None, None, None, None, None,
        Some(status), Some((!success).then_some(res.message.as_str())),
        (success && action != "recover_login").then_some(Some(now.as_str())), Some(Some(now.as_str())), None,
    ).map_err(|e| e.to_string())?;
    let _ = state.db.add_job_log(&account.tenant_id, &account.id, action, success, &res.message, res.data);
    // A bound machine is checked by the next scheduled tick. Interactive
    // verification is completed by the operator, not the scheduler.
    if success && updated.mode != "login_only" && updated.machine_id.as_deref().unwrap_or("").is_empty() {
        let runtime = state.db.account_runtime_dir(&account.id);
        if let Ok(discovery) = state.bridge.discover(&runtime, &account.id, true).await {
            let account = sync_discovery(state, &updated, &discovery).map_err(|e| e.to_string())?;
            return Ok(LoginOutcome { account, retry_after: None });
        }
    }
    Ok(LoginOutcome { account: updated, retry_after })
}

async fn login_password_flow(state: &AppState, account: &CloudAccount, password: &str) -> Result<LoginOutcome, String> {
    let runtime = state.db.account_runtime_dir(&account.id);
    let res = state.bridge.password_login_direct(&runtime, &account.id, password).await
        .map_err(|e| e.to_string())?;
    finish_login(state, account, "password_login", res).await
}

fn schedule_exchange(state: &AppState, schedule: &mut HashMap<String, NextRun>, account: &CloudAccount, delay: i64) {
    if account.enabled {
        let mut next = next_run(account.interval_seconds, 0, Some(delay));
        if let Some(previous) = schedule.get(&account.id) { next.at = next.at.max(previous.at); }
        schedule.insert(account.id.clone(), next);
        state.wake_scheduler.notify_one();
    } else {
        schedule.remove(&account.id);
    }
}

fn login_reply(state: &AppState, schedule: &mut HashMap<String, NextRun>,
               result: Result<LoginOutcome, String>, password_flow: bool) -> Response {
    match result {
        Ok(LoginOutcome { account: a, retry_after }) => {
            if let Some(delay) = retry_after {
                schedule_exchange(state, schedule, &a, delay);
                return (StatusCode::ACCEPTED, ok(a)).into_response();
            }
            wake_account(state, schedule, &a.id);
            if a.awaiting_login() && !password_flow {
                return err(StatusCode::BAD_GATEWAY, a.last_error.as_deref().unwrap_or("请完成账号验证"));
            }
            ok(a).into_response()
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e),
    }
}

async fn api_get_account(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let runtime = state.db.account_runtime_dir(&id);
    let proto = state.bridge.status(&runtime, &id).await.ok();
    let last_trust_login_at = if account.status == "need_trust" {
        state.db.last_trust_login_at(&account).unwrap_or_default()
    } else { None };
    ok(json!({
        "account": account,
        "last_trust_login_at": last_trust_login_at,
        "protocol": proto.map(|p| json!({"ok": p.ok, "data": p.data, "message": p.message})),
    }))
    .into_response()
}

fn check_switch(state: &AppState, account: &CloudAccount, machine: &str) -> Result<(), &'static str> {
    if account.machine_id.as_deref() != Some(machine) && (account.connect_id.is_some() ||
        state.db.account_runtime_dir(&account.id).join("desktop_holder/holder.pid").exists()) {
        return Err("请先停止当前桌面连接再切换目标");
    }
    Ok(())
}

async fn api_update_account(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateAccountReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    if let Some(mode) = req.mode.as_deref() {
        if !matches!(mode, "periodic" | "persistent" | "login_only") {
            return err(StatusCode::BAD_REQUEST, "无效的运行模式");
        }
    }
    if let Some(machine) = &req.machine_id {
        if let Err(message) = check_switch(&state, &account, machine) {
            return err(StatusCode::CONFLICT, message);
        }
    }
    let switching_to_login_only = req.mode.as_deref() == Some("login_only") && account.mode != "login_only";
    let updated = match state.db.update_cloud_account(
        &id,
        req.label.as_deref(),
        req.mode.as_deref(),
        req.interval_seconds,
        req.enabled,
        req.password.as_deref(),
        req.machine_id.as_deref(),
        req.machine_name.as_deref(),
        req.instance_id.as_deref(),
        req.resource_pool_uid.as_deref(),
        (req.enabled == Some(false) && !account.login_incomplete()).then_some("disabled"),
        None,
        None,
        None,
        (req.enabled == Some(false) || switching_to_login_only).then_some(None),
    ) {
        Ok(a) => a,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if updated.enabled != account.enabled || updated.mode != account.mode ||
        updated.interval_seconds != account.interval_seconds {
        schedule.remove(&id);
        state.wake_scheduler.notify_one();
    }
    if req.enabled == Some(false) || switching_to_login_only {
        if let Err(e) = stop_disabled_account(&state, &account).await {
            return err(StatusCode::BAD_GATEWAY, e);
        }
    }
    let runtime = state.db.account_runtime_dir(&id);
    if updated.mode != account.mode || updated.interval_seconds != account.interval_seconds ||
        updated.machine_id != account.machine_id || updated.machine_name != account.machine_name ||
        updated.instance_id != account.instance_id || updated.resource_pool_uid != account.resource_pool_uid
    {
        match state.bridge.update_account(&runtime, &updated).await {
            Ok(result) if result.ok => {}
            Ok(result) => return err(StatusCode::BAD_GATEWAY, result.message),
            Err(e) => return err(StatusCode::BAD_GATEWAY, e.to_string()),
        }
    }
    ok(updated).into_response()
}

async fn api_delete_account(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let runtime = state.db.account_runtime_dir(&id);
    let _ = state.bridge.logout(&runtime, &id).await;
    if let Err(e) = state.db.delete_cloud_account(&id) {
        return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    schedule.remove(&id);
    state.wake_scheduler.notify_one();
    let _ = std::fs::remove_dir_all(runtime);
    ok(json!({"deleted": true})).into_response()
}

async fn api_password_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PasswordLoginReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let password = match req.password.or_else(|| state.db.get_account_password(&id).ok().flatten()) {
        Some(p) if !p.is_empty() => p,
        _ => return err(StatusCode::BAD_REQUEST, "缺少密码"),
    };
    let result = login_password_flow(&state, &account, &password).await;
    login_reply(&state, &mut schedule, result, true)
}

// Called under the schedule lock after re-reading the account. A delayed
// form must not replace a successful login or a newer verification prompt.
fn check_challenge(account: &CloudAccount, kind: &str, observed: Option<&str>) -> Result<(), Response> {
    let normalized = kind.trim().replace(['-', '_'], "").to_ascii_lowercase();
    let required = match normalized.as_str() {
        "trust" | "trustdevice" => "need_trust",
        "twofactor" | "twofactorauth" | "twofactorsauthentication" => "need_sms",
        _ => return Ok(()),
    };
    if account.status != required || observed.is_some_and(|at| at != account.updated_at) {
        return Err(err(StatusCode::CONFLICT, "验证步骤已变更或已完成，请刷新账号状态，不要重复提交"));
    }
    Ok(())
}

async fn api_send_sms(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SmsReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let _guard = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let code_type = req.code_type.unwrap_or_else(|| "login".into());
    if let Err(e) = check_challenge(&account, &code_type, req.challenge_at.as_deref()) {
        return e;
    }
    let runtime = state.db.account_runtime_dir(&id);
    match state
        .bridge
        .send_sms(&runtime, &id, &code_type, req.mobile.as_deref())
        .await
    {
        Ok(res) => {
            let _ = state.db.add_job_log(
                &account.tenant_id,
                &id,
                "send_sms",
                res.ok,
                if res.message.is_empty() { "ok" } else { &res.message },
                res.data.clone(),
            );
            if res.ok {
                ok_msg(res.data, "验证码已发送").into_response()
            } else {
                err(StatusCode::BAD_GATEWAY, res.message)
            }
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_sms_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SmsLoginReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let runtime = state.db.account_runtime_dir(&id);
    match state
        .bridge
        .sms_login(&runtime, &id, &req.code, req.mobile.as_deref())
        .await
    {
        Ok(res) => {
            let result = finish_login(&state, &account, "sms_login", res).await;
            login_reply(&state, &mut schedule, result, false)
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_trust_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<TrustReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    if let Err(e) = check_challenge(&account, "trust", req.challenge_at.as_deref()) {
        return e;
    }
    let runtime = state.db.account_runtime_dir(&id);
    match state
        .bridge
        .trust_device(&runtime, &id, &req.code, req.mobile.as_deref())
        .await
    {
        Ok(res) => {
            let result = finish_login(&state, &account, "trust_device", res).await;
            login_reply(&state, &mut schedule, result, false)
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_two_factor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<TwoFactorReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    if let Err(e) = check_challenge(&account, "twoFactorAuth", req.challenge_at.as_deref()) {
        return e;
    }
    let password = match req.password.or_else(|| state.db.get_account_password(&id).ok().flatten()) {
        Some(p) if !p.is_empty() => p,
        _ => return err(StatusCode::BAD_REQUEST, "缺少密码"),
    };
    let runtime = state.db.account_runtime_dir(&id);
    match state
        .bridge
        .two_factor(&runtime, &id, &req.code, &password, req.mobile.as_deref())
        .await
    {
        Ok(res) => {
            let result = finish_login(&state, &account, "two_factor", res).await;
            login_reply(&state, &mut schedule, result, false)
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_discover(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let runtime = state.db.account_runtime_dir(&id);
    match state.bridge.discover(&runtime, &id, true).await {
        Ok(res) => {
            match sync_discovery(&state, &account, &res) {
                Ok(a) if a.status == "ticket_pending" => {
                    if let Some(delay) = pending_exchange_delay(&res) {
                        schedule_exchange(&state, &mut schedule, &a, delay);
                    }
                }
                Ok(a) if a.status != account.status => wake_account(&state, &mut schedule, &id),
                Ok(_) => {}
                Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            }
            let _ = state.db.add_job_log(&account.tenant_id, &id, "discover", res.ok, &res.message, res.data.clone());
            if res.ok {
                ok(res.data).into_response()
            } else {
                err(StatusCode::BAD_GATEWAY, res.message)
            }
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_select_machine(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SelectMachineReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    if req.machine_id.trim().is_empty() || account.login_incomplete() {
        return err(StatusCode::BAD_REQUEST, "请先登录并选择有效的云桌面");
    }
    if let Err(message) = check_switch(&state, &account, &req.machine_id) {
        return err(StatusCode::CONFLICT, message);
    }
    let runtime = state.db.account_runtime_dir(&id);
    let machine_name = req.machine_name.unwrap_or_default();
    let instance_id = req.instance_id.unwrap_or_default();
    let pool = req.resource_pool_uid.unwrap_or_default();
    match state
        .bridge
        .select_machine(&runtime, &id, &req.machine_id, &machine_name, &instance_id, &pool)
        .await
    {
        Ok(res) if !res.ok => err(StatusCode::BAD_GATEWAY, res.message),
        Ok(res) => {
            if let Err(e) = state.db.update_cloud_account(
                &id,
                None, None, None, None, None,
                Some(req.machine_id.as_str()),
                Some(machine_name.as_str()),
                Some(instance_id.as_str()),
                Some(pool.as_str()),
                Some("ready"),
                Some(None),
                None, None, None,
            ) {
                return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            wake_account(&state, &mut schedule, &id);
            ok(res.data).into_response()
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_auto_power_on(
    State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(req): Json<AutoPowerReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) { return e; }
    if !req.target.matches(&account) {
        return err(StatusCode::CONFLICT, "绑定桌面已变化，请刷新后确认目标");
    }
    let updated = match state.db.set_auto_power_on(&id, &req.target.machine_id, req.enabled) {
        Ok(a) => a,
        Err(e) => return err(StatusCode::CONFLICT, e.to_string()),
    };
    let message = if req.enabled { "已允许守护在确认关机时开机" } else { "已关闭自动开机" };
    let _ = state.db.add_job_log(&account.tenant_id, &id, "auto_power_on", true, message, json!({"enabled":req.enabled}));
    if !account.auto_power_on && req.enabled && updated.enabled && account.status == "powered_off" {
        wake_account(&state, &mut schedule, &id);
    }
    ok(updated).into_response()
}

fn manual_shutdown(operation: &str) -> bool {
    matches!(operation.trim().to_ascii_lowercase().replace(['-', '_'], "").as_str(), "shutdown" | "poweroff" | "关机")
}

async fn api_operate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<OperateReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    if account.status == "ticket_pending" {
        return err(StatusCode::CONFLICT, "登录尚未完成，请等待守护重试或稍后重新发现云桌面");
    }
    if req.target.as_ref().is_some_and(|target| !target.matches(&account)) {
        return err(StatusCode::CONFLICT, "绑定桌面已变化，请刷新后确认目标");
    }
    // Persist the operator’s intent before sending: even a lost shutdown
    // acknowledgement must not cause the scheduler to boot the machine.
    if manual_shutdown(&req.operate) {
        if let Err(e) = state.db.set_auto_power_on(&id, "", false) {
            return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        if account.auto_power_on {
            let _ = state.db.add_job_log(&account.tenant_id, &id, "auto_power_on", true,
                "手动关机已取消自动开机", json!({"enabled":false}));
        }
    }
    let runtime = state.db.account_runtime_dir(&id);
    match state.bridge.operate(&runtime, &account, &req.operate).await {
        Ok(res) => {
            let _ = state.db.add_job_log(&account.tenant_id, &id, "operate", res.ok, &res.message, res.data.clone());
            if let Some(delay) = pending_exchange_delay(&res) {
                match sync_discovery(&state, &account, &res) {
                    Ok(a) if a.status == "ticket_pending" => schedule_exchange(&state, &mut schedule, &a, delay),
                    Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
                    _ => {},
                }
            } else if !res.ok && matches!(res.data["action"].as_str(), Some("auth_required" | "auth_renewed")) {
                if let Err(e) = sync_discovery(&state, &account, &res) {
                    return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
                }
                wake_account(&state, &mut schedule, &id);
            }
            if res.ok {
                if res.data["operate"] == "available" && matches!(account.status.as_str(), "powered_off" | "power_stopping" | "power_unconfirmed") {
                    wake_account(&state, &mut schedule, &id);
                }
                ok(res.data).into_response()
            } else {
                err(StatusCode::BAD_GATEWAY, res.message)
            }
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_refresh_session(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let runtime = state.db.account_runtime_dir(&id);
    match state.bridge.refresh_session(&runtime, &account).await {
        Ok(res) => {
            let now = Utc::now().to_rfc3339();
            let confirmed = res.ok && res.data["control_ok"] == true && res.data["has_token"] == true;
            let _ = state.db.add_job_log(&account.tenant_id, &account.id, "refresh_session", confirmed, &res.message, res.data.clone());
            if confirmed {
                let next_status = if account.mode == "login_only" {
                    Some("login_online")
                } else if matches!(account.status.as_str(), "ticket_pending" | "auth_renewed") {
                    Some("logged_in")
                } else {
                    None
                };
                match state.db.update_cloud_account(
                    &account.id, None, None, None, None, None, None, None, None, None,
                    // An account-only confirmation cannot repair a gateway error
                    // or move the desktop's last successful tick forward.
                    next_status, next_status.map(|_| None),
                    (account.mode == "login_only").then_some(Some(now.as_str())), Some(Some(now.as_str())), None,
                ) {
                    Ok(updated) => {
                        if next_status.is_some() && !schedule.contains_key(&updated.id) {
                            wake_account(&state, &mut schedule, &updated.id);
                        }
                        ok_msg(json!({"account": updated, "result": res.data}), res.message).into_response()
                    }
                    Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
                }
            } else if let Some(delay) = pending_exchange_delay(&res) {
                if let Ok(updated) = state.db.update_cloud_account(
                    &account.id, None, None, None, None, None, None, None, None, None,
                    Some("ticket_pending"), Some(Some(res.message.as_str())), None, Some(Some(now.as_str())), None,
                ) {
                    schedule_exchange(&state, &mut schedule, &updated, delay);
                    return (StatusCode::ACCEPTED, ok(updated)).into_response();
                }
                err(StatusCode::BAD_GATEWAY, res.message)
            } else {
                if res.data["action"] == "auth_required" {
                    let _ = state.db.update_cloud_account(
                        &account.id, None, None, None, None, None, None, None, None, None,
                        Some("auth_required"), Some(Some(res.message.as_str())), None, Some(Some(now.as_str())), None,
                    );
                    schedule.remove(&account.id);
                } else if (res.ok || res.data["action"] == "control_error") && !account.awaiting_login()
                    && (account.mode == "login_only" || matches!(account.status.as_str(), "online" | "connected" | "heartbeat_ok")) {
                    // Do not wake the scheduler or overwrite last_ok_at on a partial result.
                    let _ = state.db.update_cloud_account(
                        &account.id, None, None, None, None, None, None, None, None, None,
                        Some("control_error"), Some(Some(res.message.as_str())), None, Some(Some(now.as_str())), None,
                    );
                }
                err(StatusCode::BAD_GATEWAY, res.message)
            }
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_trust_devices(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let _schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let runtime = state.db.account_runtime_dir(&id);
    match state.bridge.trust_devices(&runtime, &account).await {
        Ok(res) => {
            let _ = state.db.add_job_log(
                &account.tenant_id, &account.id, "trust_devices", res.ok,
                &res.message, res.data.clone(),
            );
            if res.ok { ok(res.data).into_response() }
            else { err(StatusCode::BAD_GATEWAY, res.message) }
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_trust_device_delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<TrustDeleteReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let _schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let device_uid = req.device_uid.trim();
    if device_uid.is_empty() || device_uid.len() > 128 {
        return err(StatusCode::BAD_REQUEST, "缺少有效的 deviceUid");
    }
    let runtime = state.db.account_runtime_dir(&id);
    match state.bridge.trust_device_delete(&runtime, &account, device_uid, req.allow_current).await {
        Ok(res) => {
            let _ = state.db.add_job_log(
                &account.tenant_id, &account.id, "trust_device_delete", res.ok,
                &res.message, res.data.clone(),
            );
            if res.ok {
                ok(res.data).into_response()
            } else {
                err(StatusCode::BAD_GATEWAY, res.message)
            }
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_connect_now(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let result = run_and_schedule(&state, &account, &mut schedule).await;
    state.wake_scheduler.notify_one();
    match result {
        Ok(a) => ok(a).into_response(),
        Err(e) if !e.paused && e.retry_after.is_some() => {
            // The schedule lock is still held: read the result of this tick,
            // not a later login. Other desktop backoffs remain failures.
            match state.db.get_cloud_account(&id) {
                Ok(Some(a)) if matches!(a.status.as_str(), "ticket_pending" | "power_starting") => {
                    (StatusCode::ACCEPTED, ok(a)).into_response()
                }
                _ => err(StatusCode::BAD_GATEWAY, e.message),
            }
        }
        Err(e) => err(StatusCode::BAD_GATEWAY, e.message),
    }
}

async fn stop_disabled_account(state: &AppState, account: &CloudAccount) -> Result<(), String> {
    let runtime = state.db.account_runtime_dir(&account.id);
    if account.connect_id.is_some() || runtime.join("desktop_holder/holder.pid").exists() {
        let res = state.bridge.stop_session(&runtime, &account.id).await.map_err(|e| e.to_string())?;
        if !res.ok {
            return Err(res.message);
        }
    }
    Ok(())
}

async fn api_enable(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<Value>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let mut schedule = state.schedule.lock().await;
    let account = match state.db.get_cloud_account(&id) {
        Ok(Some(a)) => a,
        Ok(None) => return err(StatusCode::NOT_FOUND, "账号不存在"),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = ensure_account_access(&user, &account) {
        return e;
    }
    let enabled = req.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
    match state.db.update_cloud_account(
        &id,
        None, None, None, Some(enabled), None, None, None, None, None,
        (enabled != account.enabled && !account.login_incomplete()).then_some(if enabled { "enabled" } else { "disabled" }),
        (enabled != account.enabled && !account.login_incomplete()).then_some(None),
        None, None, (!enabled).then_some(None),
    ) {
        Ok(a) => {
            if enabled != account.enabled {
                schedule.remove(&id);
                state.wake_scheduler.notify_one();
            }
            if !enabled {
                if let Err(e) = stop_disabled_account(&state, &account).await {
                    return err(StatusCode::BAD_GATEWAY, e);
                }
            }
            ok(a).into_response()
        }
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_logs(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<LogsQuery>) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    let tenant_filter = if user.role == "admin" { None } else { Some(user.id.as_str()) };
    match state
        .db
        .list_job_logs(tenant_filter, q.account_id.as_deref(), q.limit.unwrap_or(100))
    {
        Ok(logs) => ok(logs).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_list_tenants(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    if user.role != "admin" {
        return err(StatusCode::FORBIDDEN, "仅管理员可查看租户");
    }
    match state.db.list_tenants() {
        Ok(list) => ok(list).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn api_set_tenant_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<TenantStatusReq>,
) -> Response {
    let user = match current_user(&state, &headers).await {
        Ok(u) => u,
        Err(e) => return e,
    };
    if user.role != "admin" {
        return err(StatusCode::FORBIDDEN, "仅管理员可操作");
    }
    if !matches!(req.status.as_str(), "active" | "disabled") {
        return err(StatusCode::BAD_REQUEST, "status 仅支持 active/disabled");
    }
    // Serialize tenant changes with the check-and-use of a saved login.
    let _schedule = state.schedule.lock().await;
    match state.db.set_tenant_status(&id, &req.status) {
        Ok(_) => ok(json!({"id": id, "status": req.status})).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Debug)]
struct KeepaliveFailure {
    message: String,
    paused: bool,
    retry_after: Option<i64>,
}

impl From<String> for KeepaliveFailure {
    fn from(message: String) -> Self {
        Self {
            message,
            paused: false,
            retry_after: None,
        }
    }
}

fn tick_status(res: &BridgeResult) -> &'static str {
    let action = res.data["action"].as_str().unwrap_or("");
    match (res.ok, action) {
        (false, "ticket_pending") if pending_exchange_delay(res).is_some() => "ticket_pending",
        (_, "ticket_pending" | "auth_required") => "auth_required",
        (true, "heartbeat" | "connect_hold" | "login_heartbeat") if res.data["control_ok"] != true => "control_error",
        (true, _) if res.data["control_ok"] == false => "control_error",
        (true, "login_heartbeat") => "login_online",
        (true, "heartbeat" | "connect_hold") => "online",
        (true, "connect") => "connected",
        (true, "connect_disconnect") => "periodic_ok",
        (true, _) => "ok",
        (false, "auth_renewed") => "auth_renewed",
        (false, "powered_off") => "powered_off",
        (false, "power_starting") => "power_starting",
        (false, "power_stopping") => "power_stopping",
        (false, "power_unconfirmed") => "power_unconfirmed",
        (false, "gateway_unavailable") => "gateway_unavailable",
        (false, "settling") => "settling",
        (false, "control_error") => "control_error",
        (false, "machine_missing") => "machine_missing",
        _ => "error",
    }
}

async fn run_keepalive_once(
    state: &AppState,
    account: &CloudAccount,
) -> Result<CloudAccount, KeepaliveFailure> {
    let runtime = state.db.account_runtime_dir(&account.id);
    let res = state.bridge.keepalive_tick(&runtime, account).await.map_err(|e| e.to_string())?;
    // Recovery is a separate operation, never a replay of the interrupted tick.
    // The worker persists the attempt before the request. A challenge, failure
    // or lost reply parks the account until an explicit operator sign-in.
    if password_recovery_requested(account, &res) {
        if let Some(password) = state.db.recovery_password(&account.id).map_err(|e| e.to_string())? {
            let _ = state.db.add_job_log(&account.tenant_id, &account.id, "keepalive", false,
                &format!("{}；尝试一次已配置的密码登录", res.message), res.data);
            let login = state.bridge.recover_login(&runtime, &account.id, &password).await
                .unwrap_or_else(|_| BridgeResult {
                    ok: false, data: json!({}), message: "登录结果未确认，请在控制台手动登录".into(),
                });
            let LoginOutcome { account: updated, retry_after } = finish_login(state, account, "recover_login", login).await?;
            if updated.awaiting_login() || retry_after.is_some() {
                return Err(KeepaliveFailure {
                    paused: updated.awaiting_login(), retry_after,
                    message: updated.last_error.unwrap_or(updated.status),
                });
            }
            return Ok(updated); // confirm desktop on the next scheduled tick
        }
    }
    let connect_id = res
        .data
        .get("connect_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let status = tick_status(&res);
    let ok = res.ok && status != "auth_required";
    let reason = res
        .data
        .pointer("/desktop_start/reason")
        .and_then(|v| v.as_str())
        .or_else(|| {
            res.data
                .pointer("/desktop/last_error")
                .and_then(|v| v.as_str())
        })
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let display_message = if ok && status == "control_error" {
        res.data["warning"].as_str().or_else(|| res.data["control_message"].as_str())
            .filter(|s| !s.is_empty()).unwrap_or("桌面已连接，但状态上报异常").to_string()
    } else if ok {
        res.message.clone()
    } else if res.message == "desktop session not ready" {
        match reason {
            Some(reason) => format!("{}: {}", res.message, reason),
            None => res.message.clone(),
        }
    } else {
        res.message.clone()
    };
    // The protocol bridge persists a recovery deadline and returns a precise
    // retry hint.  Honour it so a guest data-plane outage cannot cause a
    // machineConnect/TLS churn every three seconds while waiting for a reboot.
    let retry_after = pending_exchange_delay(&res).or_else(|| {
        res.data["retry_after"].as_i64().map(|v| v.clamp(3, 3600))
    });
    let now = Utc::now().to_rfc3339();
    let updated = state
        .db
        .update_cloud_account(
            &account.id,
            None, None, None, None, None, None, None, None, None,
            Some(status),
            Some((!ok || status == "control_error").then_some(display_message.as_str())),
            (ok && status != "control_error").then_some(Some(now.as_str())),
            Some(Some(now.as_str())),
            res.data.get("connect_id").map(|_| connect_id.as_deref()),
        )
        .map_err(|e| e.to_string())?;
    let _ = state.db.add_job_log(
        &account.tenant_id,
        &account.id,
        "keepalive",
        ok && status != "control_error",
        if display_message.is_empty() { status } else { &display_message },
        res.data,
    );
    if ok {
        Ok(updated)
    } else {
        Err(KeepaliveFailure {
            message: if display_message.is_empty() {
                status.to_string()
            } else {
                display_message
            },
            paused: updated.awaiting_login(),
            retry_after,
        })
    }
}

struct NextRun {
    at: Instant,
    failures: u32,
}

fn next_run(interval: i64, failures: u32, retry_after: Option<i64>) -> NextRun {
    let interval = interval.max(5);
    // A failing account cannot make the scheduler run faster than its
    // configured cadence. Respect longer protocol recovery deadlines.
    let backoff = if failures == 0 { 0 } else {
        (5_i64 << (failures - 1).min(7)).min(600)
    };
    let seconds = interval.max(backoff).max(retry_after.unwrap_or(0));
    let now = Instant::now();
    let at = now.checked_add(Duration::from_secs(seconds as u64))
        .unwrap_or_else(|| now + Duration::from_secs(86400 * 365));
    NextRun { at, failures }
}

// The schedule lock serializes manual and automatic runs, including their
// completion-based deadlines. A disable/delete can never race a stale tick.
async fn run_and_schedule(
    state: &AppState,
    account: &CloudAccount,
    schedule: &mut HashMap<String, NextRun>,
) -> Result<CloudAccount, KeepaliveFailure> {
    if account.awaiting_login() {
        schedule.remove(&account.id);
        return Err(KeepaliveFailure {
            message: "请完成云账号登录或验证".into(), paused: true, retry_after: None,
        });
    }
    let result = run_keepalive_once(state, account).await;
    if account.enabled {
        let previous = schedule.get(&account.id).map_or(0, |item| item.failures);
        let (failures, hint) = match &result {
            // A healthy holder may outlive a control-plane outage. Keep its
            // registration, but do not reset the backoff on failed reports.
            Ok(a) if a.status == "control_error" => (previous.saturating_add(1), None),
            Ok(_) => (0, None),
            Err(e) if e.paused => {
                schedule.remove(&account.id);
                return result;
            }
            // The bridge owns desktop backoff and explicit power/settle waits.
            // Only unclassified failures need a second exponential counter.
            Err(e) if e.retry_after.is_some() => (0, e.retry_after),
            Err(_) => (previous.saturating_add(1), None),
        };
        schedule.insert(account.id.clone(), next_run(account.interval_seconds, failures, hint));
    }
    result
}

async fn run_due_accounts(state: &AppState) -> anyhow::Result<Option<Instant>> {
    let ids = {
        let mut schedule = state.schedule.lock().await;
        let ids = state.db.enabled_account_ids()?;
        schedule.retain(|id, _| ids.contains(id));
        ids
    };
    for id in ids {
        let mut schedule = state.schedule.lock().await;
        if schedule.get(&id).is_some_and(|next| next.at > Instant::now()) {
            continue;
        }
        let Some(account) = state.db.get_cloud_account(&id)?.filter(|a| a.enabled) else {
            schedule.remove(&id);
            continue;
        };
        if account.awaiting_login() {
            schedule.remove(&id);
            continue;
        }
        if let Err(e) = run_and_schedule(state, &account, &mut schedule).await {
            if e.paused {
                warn!("keepalive paused: cloud login requires operator verification");
            } else {
                warn!("keepalive failed {}: {}", account.id, e.message);
            }
        }
    }
    let schedule = state.schedule.lock().await;
    Ok(schedule.values().map(|item| item.at).min())
}

async fn scheduler_loop(state: AppState) {
    loop {
        let deadline = match run_due_accounts(&state).await {
            Ok(deadline) => deadline,
            Err(e) => {
                error!("scheduler database error: {}", e);
                Some(Instant::now() + Duration::from_secs(30))
            }
        };
        if let Some(at) = deadline {
            tokio::select! {
                _ = tokio::time::sleep_until(at) => {},
                _ = state.wake_scheduler.notified() => {},
            }
        } else {
            state.wake_scheduler.notified().await;
        }
    }
}

async fn shutdown_desktop_sessions(state: &AppState) {
    // A container stop must not SIGKILL a live holder.  The guest SPICE
    // listener can otherwise remain wedged and reject every later TLS
    // ClientHello before ServerHello until the whole cloud PC is restarted.
    // ``stop-session`` sends CMSS DISCONNECT_VM, waits for the holder to exit,
    // and releases the CEM connectId while keeping the login token.
    let accounts = match state.db.list_cloud_accounts(None) {
        Ok(accounts) => accounts,
        Err(err) => {
            warn!("shutdown: list accounts failed: {}", err);
            return;
        }
    };
    let _operation_guard = state.schedule.lock().await;
    let mut tasks = tokio::task::JoinSet::new();
    for account in accounts {
        let bridge = state.bridge.clone();
        let runtime = state.db.account_runtime_dir(&account.id);
        if account.connect_id.is_none() && !runtime.join("desktop_holder/holder.pid").exists() {
            continue;
        }
        let account_id = account.id.clone();
        tasks.spawn(async move {
            let stop_timeout = std::env::var("YD_SHUTDOWN_STOP_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(55)
                .max(30);
            let result = tokio::time::timeout(
                Duration::from_secs(stop_timeout),
                bridge.stop_session(&runtime, &account_id),
            )
            .await;
            (account_id, result)
        });
    }
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((account_id, Ok(Ok(res)))) if res.ok => {
                info!("shutdown: desktop session stopped account={}", account_id);
            }
            Ok((account_id, Ok(Ok(res)))) => {
                warn!("shutdown: desktop stop failed account={}: {}", account_id, res.message);
            }
            Ok((account_id, Ok(Err(err)))) => {
                warn!("shutdown: desktop bridge error account={}: {}", account_id, err);
            }
            Ok((account_id, Err(_))) => {
                warn!("shutdown: desktop stop timed out account={}", account_id);
            }
            Err(err) => {
                warn!("shutdown: desktop task failed: {}", err);
            }
        }
    }
}

fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        return healthcheck();
    }
    run_server()
}

fn healthcheck() -> anyhow::Result<()> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    let port = env::var("PORT").ok().and_then(|s| s.parse::<u16>().ok()).unwrap_or(55088);
    let limit = Duration::from_secs(2);
    let mut socket = TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), limit)?;
    socket.set_read_timeout(Some(limit))?;
    socket.set_write_timeout(Some(limit))?;
    socket.write_all(b"GET /api/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut line = String::new();
    BufReader::new(socket.take(1024)).read_line(&mut line)?;
    anyhow::ensure!(line.starts_with("HTTP/1.1 200 "), "health endpoint unavailable");
    Ok(())
}

#[tokio::main]
async fn run_server() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();

    let data_dir = PathBuf::from(env::var("DATA_DIR").unwrap_or_else(|_| "/data".into()));
    let public_dir = PathBuf::from(env::var("PUBLIC_DIR").unwrap_or_else(|_| "/app/public".into()));
    let index_path = public_dir.join("index.html");
    let protocol_root = PathBuf::from(env::var("PROTOCOL_ROOT").unwrap_or_else(|_| "/app/protocol".into()));
    let secrets_path = PathBuf::from(
        env::var("CEM_SECRETS_PATH").unwrap_or_else(|_| protocol_root.join("secrets/cem_env.json").display().to_string()),
    );
    let bridge_script = protocol_root.join("bridge/protocol_bridge.py");
    let python_bin = env::var("PYTHON_BIN").unwrap_or_else(|_| "python3".into());
    let admin_username = env::var("ADMIN_USERNAME").unwrap_or_else(|_| "admin".into());
    let admin_password = env::var("ADMIN_PASSWORD")
        .context("ADMIN_PASSWORD is required; set ADMIN_USERNAME and ADMIN_PASSWORD in data/proxy.env")?;
    if admin_password.len() < 12 {
        warn!("ADMIN_PASSWORD is shorter than 12 characters; use a longer generated password");
    }
    let port: u16 = env::var("PORT").ok().and_then(|s| s.parse().ok()).unwrap_or(55088);
    let bind = format!("0.0.0.0:{}", port);

    // Never ship credentials inside the image.  The operator must mount a
    // real CEM environment at CEM_SECRETS_PATH.
    if !secrets_path.exists() {
        warn!(
            "CEM secrets are missing at {}; login and data-plane operations will fail until CEM_SECRETS_PATH is configured",
            secrets_path.display()
        );
    }

    let db = Db::open(&data_dir)?;
    db.ensure_admin(&admin_username, &admin_password)?;

    let bridge = ProtocolBridge::new(
        python_bin,
        bridge_script,
        secrets_path,
        data_dir.join("protocol_logs"),
    );

    let state = AppState {
        db,
        bridge,
        admin_username,
        index_path,
        wake_scheduler: Arc::new(Notify::new()),
        schedule: Arc::new(Mutex::new(HashMap::new())),
    };

    let api = Router::new()
        .route("/health", get(health))
        .route("/ready", get(readiness))
        .route("/auth/register", post(api_register))
        .route("/auth/login", post(api_login))
        .route("/auth/logout", post(api_logout))
        .route("/auth/me", get(api_me))
        .route("/dashboard", get(api_dashboard))
        .route("/accounts", get(api_list_accounts).post(api_create_account))
        .route("/accounts/:id", get(api_get_account).put(api_update_account).delete(api_delete_account))
        .route("/accounts/:id/password-login", post(api_password_login))
        .route("/accounts/:id/send-sms", post(api_send_sms))
        .route("/accounts/:id/sms-login", post(api_sms_login))
        .route("/accounts/:id/trust-device", post(api_trust_device))
        .route("/accounts/:id/two-factor", post(api_two_factor))
        .route("/accounts/:id/discover", post(api_discover))
        .route("/accounts/:id/select-machine", post(api_select_machine))
        .route("/accounts/:id/auto-power-on", post(api_auto_power_on))
        .route("/accounts/:id/operate", post(api_operate))
        .route("/accounts/:id/connect-now", post(api_connect_now))
        .route("/accounts/:id/refresh-session", post(api_refresh_session))
        .route("/accounts/:id/trust-devices", get(api_trust_devices))
        .route("/accounts/:id/trust-devices/delete", post(api_trust_device_delete))
        .route("/accounts/:id/enable", post(api_enable))
        .route("/logs", get(api_logs))
        .route("/tenants", get(api_list_tenants))
        .route("/tenants/:id/status", post(api_set_tenant_status))
        .fallback(api_not_found)
        .layer(middleware::from_fn_with_state(state.clone(), console_session));

    let static_files = ServeDir::new(&public_dir)
        .fallback(get(spa_index).with_state(state.clone()));

    let app = Router::new()
        .nest("/api", api)
        .fallback_service(static_files)
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .layer(TraceLayer::new_for_http())
        .with_state(state.clone());

    let scheduler = tokio::spawn(scheduler_loop(state.clone()));

    let addr: SocketAddr = bind.parse()?;
    info!("ydcloud-platform listening on {}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let shutdown = async move {
        tokio::select! {
            _ = sigterm.recv() => info!("SIGTERM received"),
            _ = sigint.recv() => info!("SIGINT received"),
        }
    };
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await?;
    scheduler.abort();
    let _ = scheduler.await;
    info!("HTTP stopped; closing desktop holders gracefully");
    state.bridge.shutdown().await;
    shutdown_desktop_sessions(&state).await;
    info!("desktop holders closed");
    Ok(())
}
