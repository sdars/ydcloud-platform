#!/usr/bin/env python3
"""JSON-line protocol bridge used by the Rust control plane."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from ipaddress import ip_address
import dataclasses
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

from requests.exceptions import RequestException

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ydcloudpc.builders import (
    LOGIN_STATUS_LOGOUT,
    LOGIN_STATUS_ONLINE,
    UPDATE_SESSION_STATUS_PATH,
    connect_item,
    normalize_machine_operate,
    session_status_payload,
)
from ydcloudpc.config_store import ConfigStore, IncompleteRuntime
from ydcloudpc.csap import extract_csap_targets, fetch_connect_str
from ydcloudpc.desktop_session import (
    _read_reconnect_marker,
    _reconnect_settle_seconds,
    desktop_status_live,
    desktop_session_status,
    extract_session_params_from_csap_summary,
    start_desktop_session,
    stop_desktop_session,
)
from ydcloudpc.double_stream import DoubleStreamClient
from ydcloudpc.env_config import CemEnvironment
from ydcloudpc.json_safe import dumps as json_dumps
from ydcloudpc.models import AccountConfig, DeviceProfile, SessionState
from ydcloudpc.redaction import redact
from ydcloudpc.real_transport import CemHttpTransport
from ydcloudpc.recovery import (
    TLS_RECORD_AUTH_FAILED,
    TLS_STREAM_DESYNC,
    backoff_seconds,
    classify_desktop_failure,
    local_gateway_listening,
)
from ydcloudpc.scheduler import CloudPcRunner
from ydcloudpc.service import (
    AuthenticationRequired, CloudPcProtocolClient, DesktopUnavailable, ProtocolError,
    credential_components, credential_fingerprint, credential_shape,
    acknowledged, check_desktop_ready, confirmed_off, is_ok, power_response_ok, require_authorized,
    response_body, response_error_code, response_message, selected_machine,
)


def out(ok: bool, data: Any = None, message: str = "") -> None:
    # Bridge commands handle protocol frames as well as ordinary JSON values.
    # Always project the response through the boundary serializer so a raw
    # bytes field cannot turn a successful protocol operation into an empty
    # stdout / Rust parse error.
    try:
        line = json_dumps({"ok": ok, "data": data, "message": message})
    except Exception as exc:
        line = json_dumps(
            {
                "ok": False,
                "data": None,
                "message": f"bridge serialization failed: {type(exc).__name__}: {exc}",
            }
        )
    print(line, flush=True)


def load_env(secrets_path: Path) -> CemEnvironment:
    data = json.loads(Path(secrets_path).read_text(encoding="utf-8"))
    return CemEnvironment.from_json(data)


def build_client(args: argparse.Namespace):
    runtime = Path(args.runtime)
    store = ConfigStore(runtime, create=False)
    account, device, state = store.load_runtime(args.account_id)
    env = load_env(Path(args.secrets))
    log_dir = Path(args.log_dir) if args.log_dir else None
    transport = CemHttpTransport(env, log_dir=log_dir, timeout=float(args.timeout), retries=2)
    if getattr(args, "cleanup", None) is not None:
        args.cleanup.callback(transport.session.close)
    client = CloudPcProtocolClient(transport, account, device, state)
    return store, client, account, device, state, transport


def save_all(store: ConfigStore, account_id: str, account: AccountConfig, device: DeviceProfile, state: SessionState) -> None:
    # Only account creation owns the device file. Round-tripping it on every
    # tick would discard fields unknown to this version of the platform.
    store.save_device(account_id, device)
    save_progress(store, account_id, account, state)


def save_progress(store: ConfigStore, account_id: str, account: AccountConfig, state: SessionState) -> None:
    store.save_account(account)
    store.save_state(account_id, state)


def _runtime_unavailable(exc: IncompleteRuntime) -> None:
    out(False, {"action": "auth_required", "auth_reason": "runtime_incomplete",
                "control_ok": False, "password_recovery": False, "power_state": "unknown"}, str(exc))


def _public_status_dict(st: dict[str, Any]) -> dict[str, Any]:
    """Project a holder status onto the operator-safe fields only."""
    safe_keys = {
        "connected",
        "auth_stage",
        "step2_code",
        "tls",
        "tls_server_hello_seen",
        "tls_error_kind",
        "tls_handshake_ms",
        "tls_key_updates_in",
        "tls_key_updates_out",
        "tls_app_records_rx",
        "tls_app_records_tx",
        "tls_last_record_seq",
        "tls_last_record_len",
        "tls_last_record_inner_type",
        "tls_recent_records",
        "tls_post_handshake_types",
        "tls_hs_buf_len",
        "tls_server_app_seq_now",
        "tls_stream_desync",
        "tls_partial_record_timeouts",
        "tls_next_key_seq0_decrypts",
        "tls_same_key_prev_seq_decrypts",
        "tls_same_key_next_seq_decrypts",
        "ice_sent",
        "datapath_unavailable",
        "session_uptime_sec",
        "hold_heartbeats",
        "hold_last_tx_age_sec",
        "close_reason",
        "close_at",
        "server_disconnect_sent",
        "proxy_mode",
        "main_linked",
        "ticket_ok",
        "main_init_seen",
        "agent_logon_sent",
        "agent_logon_state",
        "channels_list_seen",
        "auth_complete",
        "display_mode",
        "display_frames",
        "display_video_bytes",
        "display_video_packets",
        "cursor",
        "input_modifiers",
        "mouse_motion_acks",
        "audio_mode",
        "audio_start",
        "audio_packets",
        "audio_bytes",
        "audio_payload_len",
        "audio_volume",
        "audio_mute",
        "audio_latency_ms",
        "record_start",
        "record_packets",
        "file_xfer_tasks",
        "file_xfer_statuses",
        "file_xfer_incoming",
        "file_xfer_bytes_out",
        "file_xfer_bytes_in",
        "clipboard_text_len",
        "clipboard_png_len",
        "clipboard_offer_text_len",
        "clipboard_offer_png_len",
        "remote_clipboard_types",
        "clipboard_requests",
        "clipboard_grab_count",
        "agent_caps_words",
        "channel_rx_counts",
        "logon_type",
        "last_error",
    }
    out = {k: st.get(k) for k in safe_keys if k in st}
    if "last_error" in out:
        out["last_error"] = str(redact(str(out.get("last_error") or "")))[:500]
    out["secondary_channels"] = [
        {k: ch.get(k) for k in ("type", "seq", "ok", "error_code") if k in ch}
        for ch in (st.get("secondary_channels") or [])
    ]
    return out


def public_desktop_status(account_id: str) -> dict[str, Any]:
    return _public_status_dict(desktop_session_status(account_id))


def public_start_result(result: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(result, dict):
        return {}
    status = _public_status_dict(result.get("status") or {})
    ok = bool(result.get("ok") and desktop_status_live(status))
    reason = ""
    if not ok:
        reason = str(status.get("close_reason") or result.get("message") or result.get("last_error") or "")
        reason = str(redact(" ".join(reason.split())))[:300]
    return {
        "ok": ok,
        "reused": bool(result.get("reused")),
        "starting": bool(result.get("starting")),
        "status": status,
        "message": "" if ok else "desktop session not ready",
        "reason": reason,
    }


PASSWORD_RECOVERY_COOLDOWN = 3600


def _password_recovery_due(state: SessionState) -> bool:
    previous = float(state.last_password_recovery_at or 0)
    return not previous or time.time() - previous >= PASSWORD_RECOVERY_COOLDOWN


def _credential_metadata(state: SessionState) -> dict[str, Any]:
    """Project non-secret credential shape; raw token/ticket never leave state.

    Legacy state files predate the persisted metadata fields. Compute the same
    non-secret projection on the fly for those sessions without writing to
    disk (``status`` must stay a read).
    """
    meta: dict[str, Any] = {}
    scheme = str(getattr(state, "token_scheme", "") or "")
    uid = str(getattr(state, "token_uid", "") or "")
    token_fp = str(getattr(state, "token_fingerprint", "") or "")
    ticket_fp = str(getattr(state, "ticket_fingerprint", "") or "")
    if state.access_token and not (scheme and token_fp):
        scheme, uid, _ = credential_shape(state.access_token)
        token_fp = token_fp or credential_fingerprint(state.access_token)
    if state.access_ticket and not ticket_fp:
        ticket_fp = credential_fingerprint(state.access_ticket)
    for key, value in (("token_scheme", scheme), ("token_uid", uid),
                       ("token_fingerprint", token_fp), ("ticket_fingerprint", ticket_fp)):
        if value:
            meta[key] = value
    if getattr(state, "token_issued_at", 0):
        meta["token_issued_at"] = float(state.token_issued_at)
    claims = getattr(state, "token_claims", {}) or {}
    if not claims and state.access_token:
        claims = credential_components(state.access_token)
    if isinstance(claims, dict) and claims:
        # JWT claims are provider metadata, not a credential. Keep a fixed
        # projection so a future provider field cannot leak through verbatim.
        allowed_claims = ("iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope",
                          "client_id", "token_type", "uid", "userId", "tenantId",
                          "userName", "mobile", "lifetime_sec")
        safe_claims = {}
        for key in allowed_claims:
            if key in claims and claims[key] not in (None, "", [], {}):
                value = claims[key]
                safe_claims[key] = redact(value) if isinstance(value, str) else value
        if safe_claims:
            meta["token_claims"] = safe_claims
    ticket_claims = getattr(state, "ticket_claims", {}) or {}
    if not ticket_claims and state.access_ticket:
        ticket_claims = credential_components(state.access_ticket)
    if isinstance(ticket_claims, dict) and ticket_claims:
        allowed_ticket = ("iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope",
                          "client_id", "token_type", "uid", "userId", "tenantId",
                          "userName", "mobile", "lifetime_sec")
        safe_ticket = {}
        for key in allowed_ticket:
            if key in ticket_claims and ticket_claims[key] not in (None, "", [], {}):
                value = ticket_claims[key]
                safe_ticket[key] = redact(value) if isinstance(value, str) else value
        if safe_ticket:
            meta["ticket_claims"] = safe_ticket
    auth_meta = getattr(state, "auth_meta", {}) or {}
    if isinstance(auth_meta, dict) and auth_meta:
        # Whitelisted provider fields only: never echo arbitrary response data.
        allowed = ("userName", "mobile", "ip", "isChangePassword", "autoLoginMaxDays",
                   "clientUserName", "userNameAndTentNameList", "isCurrentDeviceTrustBeforeLogin",
                   "userId", "userStatus", "realNameStatus", "whiteTenant",
                   "tenantId", "tenantName", "loginTime", "lastLoginTime", "accountType",
                   "orgId", "orgName", "deviceLimit", "trustDeviceLimit")
        safe = {}
        for key in allowed:
            if key in auth_meta and auth_meta[key] not in (None, "", [], {}):
                safe[key] = redact(auth_meta[key]) if isinstance(auth_meta[key], str) else auth_meta[key]
        if safe:
            meta["auth_meta"] = safe
    return meta


def _trust_metadata(state: SessionState) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for key in ("trust_checked_at", "trust_device_count", "trust_current_device_seen",
                "trust_last_error", "ticket_invalid_at", "ticket_recovery_at",
                "ticket_recovery_count"):
        value = getattr(state, key, None)
        if value not in (None, "", 0, 0.0, False):
            meta[key] = value
    return meta


def _credential_ages(state: SessionState) -> dict[str, int]:
    """Age since receipt is evidence, not an expiry estimate. Omit unknowns."""
    now = int(time.time())
    return {key: now - at for key, at in (("token_age_sec", state.token_received_at),
                                          ("ticket_age_sec", state.ticket_received_at))
            if type(at) is int and 0 < at <= now}


def _auth_rejected(client, cause: AuthenticationRequired) -> tuple[str, str]:
    """Keep the original denial and the result of any exchange distinct."""
    state = client.state
    eligible = cause.allow_exchange and not state.auth_refresh_pending and not state.auth_required
    may_exchange = (eligible and state.access_token and state.access_ticket
                    and cause.reason != "ticket_invalid" and not client.ticket_result)
    state.password_recovery_allowed = False
    state.access_token = None
    state.token_received_at = 0
    state.ticket_rotation = ""
    state.last_login_response = None
    if may_exchange:
        try:
            client.require_session()
        except AuthenticationRequired as exc:
            eligible = exc.allow_exchange
        except (RequestException, TimeoutError, ConnectionError, ProtocolError):
            # A timeout or a provider outage is not a rejected ticket. Retain
            # it for the next scheduled attempt, never repeat the failed action.
            return "control_error", "换票暂未成功，保留登录票据并等待退避重试"
        else:
            state.auth_refresh_pending = True
            if state.ticket_rotation == "rotated":
                return "auth_renewed", "已取得访问凭据和新登录票据，等待下次状态确认"
            return "auth_renewed", "已取得访问凭据，未收到新登录票据，等待下次状态确认"
    elif state.auth_refresh_pending and client.ticket_result in {"", "renewed"}:
        client.ticket_result = "unconfirmed_rejected"
    elif not client.ticket_result:
        client.ticket_result = "missing_ticket" if eligible and not state.access_ticket else "skipped"
    ticket_invalid = client.ticket_result == "ticket_invalid" or cause.reason == "ticket_invalid"
    prior_ticket_invalid_at = float(getattr(state, "ticket_invalid_at", 0) or 0)
    state.clear_credentials()
    state.auth_refresh_pending = False
    state.auth_required = True
    # A ticket-invalid incident is recoverable by exactly one password login.
    # Arm it without consuming the cooldown; the worker request consumes that
    # timestamp immediately before its network call. An ordinary 401 retains
    # the pre-existing eligibility rule.
    state.password_recovery_allowed = bool(eligible and _password_recovery_due(state))
    if client.ticket_result in {"trust", "sms", "blocked"} or cause.reason in {"trust", "sms", "blocked"}:
        message = "云端要求人工验证或拒绝访问，请在控制台确认登录"
    elif client.ticket_result == "unconfirmed_rejected":
        message = "新凭据在首次确认前被拒绝，已暂停自动登录"
    elif client.ticket_result == "ticket_invalid" or cause.reason == "ticket_invalid":
        message = "云端明确返回登录票据失效，需要重新登录"
    elif client.ticket_result in {"unauthorized", "rejected", "token_invalid", "login_invalid"}:
        message = "云端拒绝换票，需要重新登录"
    elif client.ticket_result == "missing_token":
        message = "换票未返回有效访问凭据，请手动确认登录"
    else:
        message = "当前登录凭据不可用，请重新登录"
    # A ticket the provider declared invalid cannot be renewed by
    # verifyAccessTicket. Extra state lets the caller run one bounded
    # password login without inventing a new ticket-lifetime rule.
    if ticket_invalid:
        state.ticket_invalid_at = prior_ticket_invalid_at or float(time.time())
    else:
        state.ticket_invalid_at = 0.0
    return "auth_required", message


def _close_evidence(runtime: str) -> dict[str, Any]:
    """Report transport facts only. A TLS close is not a power event."""
    path = Path(runtime) / "desktop_holder" / "last_close.json"
    try:
        event = json.loads(path.read_text(encoding="utf-8"))
        status = event.get("status") or {}
        reason = str(status.get("close_reason") or status.get("last_error") or "")
        if not reason:
            return {}
        return {
            "last_close_kind": "peer_closed" if "TLS peer closed" in reason else "transport_closed",
            "last_close_at": int(float(status.get("close_at") or event.get("updated_at") or 0)),
            "last_close_heartbeats": int(status.get("hold_heartbeats") or 0),
        }
    except (OSError, AttributeError, TypeError, ValueError, OverflowError):
        return {}


def _rotation_evidence(state: SessionState) -> dict[str, str]:
    # Never project arbitrary persisted strings or the ticket value itself.
    if (not state.auth_required and state.access_token and state.access_ticket
            and state.ticket_rotation in ("rotated", "unchanged", "not_returned")):
        return {"ticket_rotation": state.ticket_rotation}
    return {}


def _ticket_evidence(client) -> dict[str, Any]:
    if not client.ticket_result:
        return {}
    info = {"ticket_result": client.ticket_result}
    if client.ticket_result == "renewed":
        info.update(_rotation_evidence(client.state))
    delay = math.ceil(client.state.ticket_retry_at - time.time())
    if delay > 0:
        info["retry_after"] = delay
    return info


def _auth_failure(store, client, args, cause: AuthenticationRequired) -> None:
    state = client.state
    ages = _credential_ages(state)
    if state.auth_required:
        action, message = "auth_required", "请先完成登录或验证"
    else:
        action, message = _auth_rejected(client, cause)
    store.save_state(args.account_id, state)
    if action == "control_error" and _deferred_exchange(client, evidence={"auth_reason": cause.reason, **ages}):
        return
    ticket_invalid = bool(state.ticket_invalid_at and cause.reason == "ticket_invalid")
    if ticket_invalid:
        # This is an explicit "must sign in again" verdict, not an inferred
        # TTL. Arm one password attempt only when not already awaiting a
        # persisted exchange and the cooldown permits it. Rust still requires
        # has_password before it sends the separate worker request.
        state.password_recovery_allowed = _password_recovery_due(state) and not state.auth_refresh_pending
        store.save_state(args.account_id, state)
    out(False, {"action": action, "control_ok": False, "connect_id": state.last_connect_id,
                "auth_reason": cause.reason, **_ticket_evidence(client), **ages,
                "password_recovery": state.password_recovery_allowed, "power_state": "unknown",
                "ticket_invalid_at": state.ticket_invalid_at if ticket_invalid else 0.0,
                **_close_evidence(args.runtime)}, message)


def _post_session_status_with_retry(transport, payload: dict[str, Any], attempts: int = 3):
    """Retry CEM's transient 5xx/EXCEPTION acknowledgements.

    The desktop CAG session can be healthy while the separate CEM session
    status endpoint temporarily returns ``业务异常``.  Do not turn a successful
    CAG hold into a failed keepalive just because that reporting call is
    briefly unavailable.
    """
    response = None
    for index in range(max(1, attempts)):
        rr = transport.post(UPDATE_SESSION_STATUS_PATH, payload)
        response = rr.response
        require_authorized(response)
        http = int(getattr(rr, "status_code", 200) or 0)
        if acknowledged(response) and 200 <= http < 300:
            return response, http
        code = response_error_code(response)
        state = str((response or {}).get("state") if isinstance(response, dict) else "").upper()
        # A business EXCEPTION can also represent throttling or a permanent
        # rejection. Only retry unambiguous transient server errors here.
        transient = http != 429 and code != "429" and (
            500 <= http < 600 or code in {"500", "502", "503", "504"}
            or (state == "EXCEPTION" and not code)
        )
        if not transient or index + 1 >= max(1, attempts):
            return (response if 200 <= http < 300 else None), http
        time.sleep(0.75 * (index + 1))
    return response, 0


class HolderDisconnectedDuringReport(RuntimeError):
    """Keep the old ID so recovery can release it before registering again."""


def _report_active_session(
    transport,
    state: SessionState,
    connect_id: str,
    *,
    holder_account: str | None = None,
    device: DeviceProfile | None = None,
):
    """A failed status POST does not invalidate a confirmed connection."""
    payload = session_status_payload(
        connect_status_items=[connect_item(connect_id, True)],
        login_status=LOGIN_STATUS_ONLINE,
        login_uid=state.server_login_uid,
        state=state,
        device=device,
    )
    try:
        response, status = _post_session_status_with_retry(transport, payload)
        require_authorized(response)
        if holder_account is not None and not desktop_status_live(public_desktop_status(holder_account)):
            raise HolderDisconnectedDuringReport("状态上报期间桌面连接已断开")
        control_ok, warning = _report_outcome(response)
        if control_ok:
            state.auth_refresh_pending = False
            state.last_login_heartbeat_at = time.time()
        return control_ok, status, warning
    except (RequestException, TimeoutError, ConnectionError) as exc:
        # The holder can exit while a read is blocked. Let the existing
        # desktop recovery path handle an actual disconnect.
        if holder_account is not None and not desktop_status_live(public_desktop_status(holder_account)):
            raise HolderDisconnectedDuringReport("状态上报期间桌面连接已断开") from exc
        # Never include a signed URL or the raw exception in job history.
        return False, 0, f"CEM 状态上报暂不可用 ({type(exc).__name__})"


def _report_outcome(response: Any) -> tuple[bool, str]:
    # Provider errors can contain a full request or signed URL.
    if acknowledged(response):
        return True, ""
    if is_ok(response):
        return False, "状态上报外层成功，但业务结果明确失败"
    return False, "云端未确认状态上报"


def _release_control_session(
    transport,
    state: SessionState,
    connect_id: str | None,
    *,
    device: DeviceProfile | None = None,
):
    """Tell CEM that the local desktop connection is no longer alive."""
    if not connect_id:
        return None, 0
    response, http_status = _post_session_status_with_retry(
        transport,
        session_status_payload(
            connect_status_items=[connect_item(connect_id, False)],
            # A lost desktop is not a logout. Match CloudPcRunner.disconnect_once.
            login_status=LOGIN_STATUS_ONLINE,
            login_uid=state.server_login_uid,
            state=state,
            device=device,
        ),
    )
    return response, http_status


def _double_stream_enabled(transport) -> bool:
    flag = os.environ.get("YD_DOUBLE_STREAM_ENABLED", "1").strip().lower()
    if flag in {"0", "false", "no", "off"}:
        return False
    env = getattr(transport, "env", None)
    return isinstance(env, CemEnvironment) and bool(env.public_pem and env.private_pem)


def _pulse_double_stream(
    transport,
    state: SessionState,
    device: DeviceProfile,
    *,
    client: CloudPcProtocolClient | None = None,
) -> dict[str, Any] | None:
    """Run one bounded DoubleStream auth+heartbeat check without spawning extra processes."""
    if not _double_stream_enabled(transport) or not state.access_ticket:
        return None
    timeout = float(_env_int("YD_DOUBLE_STREAM_TIMEOUT_SECS", 4, low=1, high=10))
    res = DoubleStreamClient.from_env(transport.env, timeout=timeout).pulse(
        state.access_ticket,
        device.device_uid,
    )
    state.double_stream_ok = bool(res.ok)
    state.double_stream_last_event = str(res.event or "")
    if res.ok:
        state.double_stream_last_ok_at = time.time()
    if res.ticket_invalid:
        # The push code is an explicit provider verdict. Persist it before
        # raising so a crash cannot lose the one bounded recovery window;
        # actual re-authentication stays in the Rust-issued recover-login job.
        state.ticket_invalid_at = float(time.time())
        state.auth_refresh_pending = False
        raise AuthenticationRequired(
            "云端双向流推送登录票据已失效，请重新登录",
            allow_exchange=False,
            reason="ticket_invalid",
        )
    if res.account_update and client is not None and state.ticket_retry_at <= time.time():
        try:
            client.verify_access_ticket()
        except (ProtocolError, RequestException, TimeoutError, ConnectionError):
            pass
    return {
        "ok": bool(res.ok),
        "event": str(res.event or ""),
        "port": int(res.port or 0),
    }


def _disconnect_double_stream(transport, state: SessionState, device: DeviceProfile) -> None:
    if not _double_stream_enabled(transport) or not state.access_ticket:
        return
    timeout = float(_env_int("YD_DOUBLE_STREAM_TIMEOUT_SECS", 3, low=1, high=10))
    try:
        DoubleStreamClient.from_env(transport.env, timeout=timeout).disconnect(
            state.access_ticket,
            device.device_uid,
        )
    except Exception:
        pass


def _env_int(name: str, default: int, *, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(low, min(high, value))


def _require_env_int(name: str, default: int, *, low: int, high: int) -> int:
    """Like _env_int, but a configured value outside the safe range is rejected.

    For a hard protocol deadline, silently clamping a typo (for example 3600)
    to the maximum would look healthy while always refreshing after expiry.
    """
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer") from None
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


def _desktop_failure_reason(desktop: Any, status: dict[str, Any] | None) -> str:
    reason = ""
    if isinstance(desktop, dict):
        reason = str(desktop.get("reason") or desktop.get("message") or "")
    if not reason and isinstance(status, dict):
        reason = str(status.get("last_error") or status.get("message") or "")
    return str(redact(" ".join(reason.split())))[:300]


def _mark_desktop_success(state: SessionState, machine_id: str | None, desktop: dict, control_ok: bool) -> None:
    # A registration can outlive the guest. Only a confirmed report on a
    # fully initialized desktop may arm another automatic power operation.
    if (state.power_result and machine_id and state.power_target == machine_id and state.last_connect_id
            and control_ok and desktop.get("auth_stage") == "holding" and desktop.get("agent_logon_state") == 1
            and all(desktop.get(k) is True for k in ("connected", "main_linked", "ticket_ok",
                                                    "main_init_seen", "channels_list_seen"))
            and not (desktop.get("tls_stream_desync") or desktop.get("close_reason"))):
        state.power_result = ""
    state.desktop_fail_streak = 0
    state.desktop_retry_at = 0.0
    state.desktop_last_failure_kind = ""
    state.desktop_last_error = ""


def _settle_delay(args: argparse.Namespace, now: float) -> int:
    if not (Path(args.runtime) / "desktop_holder" / "reconnect_marker.json").is_file():
        return 0
    return math.ceil(_reconnect_settle_seconds(_read_reconnect_marker(args.account_id), now))


GATEWAY_ERRORS = {
    "gateway_config_invalid": "桌面网关配置无效，请检查地址和端口是否成对设置且未指向本机控制台。已暂停连接和自动开机。",
    "gateway_not_listening": "本机桌面网关端口未监听，请检查网关服务和端口配置。已暂停连接和自动开机。",
    "gateway_request_failed": "桌面网关请求未完成，等待退避后重试。",
}


class GatewayUnavailable(RuntimeError):
    def __init__(self, kind: str):
        self.kind = kind
        super().__init__(GATEWAY_ERRORS[kind])


def _desktop_gateway_override() -> tuple[str, int] | None:
    """Resolve the optional override once, before any registration or power action."""
    host = os.environ.get("YD_CAG_HOST", "").strip()
    port = os.environ.get("YD_CAG_PORT", "").strip()
    if not host and not port:
        return None
    if not host or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise GatewayUnavailable("gateway_config_invalid")

    if host.startswith("[") and host.endswith("]") and ":" in host:
        host = host[1:-1]
    if "%" in host:
        raise GatewayUnavailable("gateway_config_invalid")
    try:
        addr = ip_address(host)
    except ValueError:
        # Accept a bare DNS name, not a URL, userinfo or inline port.
        name = host.removesuffix(".").lower()
        if (len(name) > 253 or re.fullmatch(r"[0-9.]+", name) or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in name.split("."))):
            raise GatewayUnavailable("gateway_config_invalid") from None
        local = name == "localhost" or name.endswith(".localhost")
    else:
        addr = getattr(addr, "ipv4_mapped", None) or addr
        if addr.is_unspecified or addr.is_multicast:
            raise GatewayUnavailable("gateway_config_invalid")
        host = str(addr)
        local = addr.is_loopback
    number = int(port)
    if local and number == _env_int("PORT", 55088, low=1, high=65535):
        raise GatewayUnavailable("gateway_config_invalid")
    return host, number


def _gateway_wait(mode: str, state: SessionState, args, client, delay: int) -> None:
    kind = state.desktop_last_failure_kind
    out(False, {"mode": mode, "action": "gateway_unavailable", "failure_kind": kind,
                "control_ok": False, "password_recovery": False, "power_state": "unknown",
                "fail_streak": state.desktop_fail_streak, "retry_after": delay,
                "connect_id": state.last_connect_id, **_ticket_evidence(client),
                **_close_evidence(args.runtime)}, GATEWAY_ERRORS[kind])


def _record_desktop_failure(
    state: SessionState,
    desktop: Any,
    status: dict[str, Any] | None,
    fallback: str,
    now: float,
    *,
    args: argparse.Namespace | None = None,
    kind: str = "",
) -> dict[str, Any]:
    effective_status = status if isinstance(status, dict) and status else {}
    if not effective_status and isinstance(desktop, dict) and isinstance(desktop.get("status"), dict):
        effective_status = desktop["status"]
    reason = _desktop_failure_reason(desktop, effective_status) or str(redact(fallback))[:300]
    kind = kind or classify_desktop_failure(effective_status, reason)
    streak = int(getattr(state, "desktop_fail_streak", 0) or 0) + 1
    base_delay = _env_int("YD_DATAPLANE_BACKOFF_BASE", 30, low=5, high=300)
    if kind in (TLS_RECORD_AUTH_FAILED, TLS_STREAM_DESYNC):
        base_delay = _env_int("YD_TLS_AUTH_BACKOFF_BASE", 120, low=30, high=900)
    delay = backoff_seconds(
        streak,
        base=base_delay,
        cap=_env_int("YD_DATAPLANE_BACKOFF_MAX", 600, low=30, high=3600),
    )
    if kind in {"gateway_not_listening", "gateway_config_invalid"}:
        # At most one passive recheck per five minutes, even across restarts.
        delay = max(delay, 300)
    # A failed holder normally writes its teardown marker before returning.
    # Do not wake a fresh worker just to learn the guest is still settling.
    if args is not None:
        delay = max(delay, _settle_delay(args, now))
    state.desktop_fail_streak = streak
    state.desktop_retry_at = float(now + delay)
    state.desktop_last_failure_at = float(now)
    state.desktop_last_failure_kind = kind
    state.desktop_last_error = reason
    return {
        "kind": kind,
        "fail_streak": streak,
        "retry_after": delay,
        "reason": reason,
    }


def cmd_init_account(args: argparse.Namespace) -> None:
    runtime = Path(args.runtime)
    store = ConfigStore(runtime)
    store.assert_new_runtime(args.account_id)
    device = DeviceProfile.stable_for_account(args.account_id)
    if args.device_uid:
        device.device_uid = args.device_uid
    if args.device_name:
        device.device_name = args.device_name
    if args.mac_address:
        device.mac_address = args.mac_address
    account = AccountConfig(
        account_id=args.account_id,
        username=args.username,
        auth_type=args.auth_type,
        interval_seconds=int(args.interval),
        mode=args.mode,
        machine_id=args.machine_id or None,
        machine_name=args.machine_name or None,
        instance_id=args.instance_id or None,
        resource_pool_uid=args.resource_pool_uid or None,
    )
    state = SessionState()
    save_all(store, args.account_id, account, device, state)
    out(True, {"account": account.__dict__, "device": device.to_json()})


TRANSIENT_EXCHANGE = {"rate_limited", "provider_error", "unconfirmed"}

# Measured on this deployment: every successful verifyAccessTicket is followed
# by a token_invalid 401 at 30.8-31.5 minutes (347 observed rejections over
# 30 days, no expiresIn field in the issuer response).  Renew five minutes
# early on the existing keepalive tick so a live desktop never has to absorb
# a failing request just to discover the expiry.
DEFAULT_TOKEN_REFRESH_AFTER_SECS = 1500


def _waiting_for_exchange(state: SessionState) -> bool:
    """Both initial and subsequent exchanges have the same durable deadline."""
    return bool(not state.auth_required and state.access_ticket and not state.access_token
                and state.ticket_retry_at > 0 and (state.auth_refresh_pending or state.ticket_fail_streak > 0))


def _token_refresh_after_secs() -> int:
    # A token rejected at 30.8 minutes cannot be refreshed at or beyond that
    # deadline, so cap the configured value below the measured minimum.
    return _require_env_int("YD_TOKEN_REFRESH_AFTER_SECS", DEFAULT_TOKEN_REFRESH_AFTER_SECS, low=300, high=1740)


def _proactive_refresh_due(state: SessionState, now: float | None = None) -> bool:
    """Return whether the current access token is old enough to renew early.

    ``token_received_at`` is a local receipt time, not a provider TTL.  It is
    only used after this deployment has observed a consistent rejection
    interval.  Unknown legacy timestamps and an outstanding exchange deadline
    are deliberately left to the reactive 401/backoff path.
    """
    current = time.time() if now is None else now
    received = state.token_received_at
    if type(received) is not int or received <= 0 or received > int(current) + 60:
        return False
    age = max(0.0, current - received)
    if age < _token_refresh_after_secs():
        return False
    return bool(
        state.access_token
        and state.access_ticket
        and not state.auth_required
        and not state.auth_refresh_pending
        and state.ticket_retry_at <= current
    )


def _proactive_refresh(store: ConfigStore, client, args: argparse.Namespace, *, now: float | None = None) -> dict[str, Any] | None:
    """Exchange the ticket early on an existing timer tick; create no new loop.

    A transient failure keeps the still-valid access token and persists the
    same backoff as the reactive path, so the heartbeat below may still work.
    An explicit rejection is raised for the caller's normal auth-failure path
    instead of continuing with an empty credential.
    """
    current = time.time() if now is None else now
    try:
        due = _proactive_refresh_due(client.state, current)
    except ValueError:
        # A misconfigured refresh deadline is a local config error. Do not
        # exchange on a guess; report it without failing the heartbeat.
        return {"ok": False, "result": "config_invalid"}
    if not due:
        return None
    try:
        client.verify_access_ticket()
    except AuthenticationRequired:
        store.save_state(args.account_id, client.state)
        raise
    except (ProtocolError, RequestException, TimeoutError, ConnectionError):
        store.save_state(args.account_id, client.state)
        return _refresh_evidence(client, client.ticket_result or "deferred")
    result = str(client.ticket_result or "unconfirmed")
    if result != "renewed":
        store.save_state(args.account_id, client.state)
        if result in TRANSIENT_EXCHANGE | {"backoff"}:
            return _refresh_evidence(client, result)
        raise AuthenticationRequired("换票被拒绝，请手动确认登录", allow_exchange=False, reason=result)
    # The new token is confirmed by the next authenticated call on this same
    # tick; until then no second automatic exchange may replace it.
    client.state.auth_refresh_pending = True
    store.save_state(args.account_id, client.state)
    return {"ok": True, "result": result}


def _refresh_evidence(client, result: str) -> dict[str, Any]:
    evidence: dict[str, Any] = {"ok": False, "result": result}
    delay = math.ceil(client.state.ticket_retry_at - time.time())
    if delay > 0:
        evidence["retry_after"] = delay
    return evidence


def _deferred_exchange(client, *, wait: int = 0, evidence: dict | None = None) -> bool:
    state = client.state
    if not _waiting_for_exchange(state) or client.ticket_result not in TRANSIENT_EXCHANGE | {"backoff"}:
        return False
    # An elapsed deadline is still a scheduled retry, never an in-place replay.
    delay = max(1, wait, math.ceil(state.ticket_retry_at - time.time()))
    out(False, {**(evidence or {}), "action": "ticket_pending", "ticket_result": client.ticket_result,
                "retry_after": delay, "has_ticket": True, "has_token": False,
                "need_sms": False, "need_trust": False, "password_recovery": False,
                "control_ok": False, "connect_id": state.last_connect_id},
        "云端已签发登录票据，暂未取得访问凭据。无需重复登录或填写验证码。")
    return True


def _login_unconfirmed() -> None:
    out(False, {"action": "login_unconfirmed", "control_ok": False},
        "登录服务暂不可用，本次登录未确认。未更改原有登录状态。")


def _trust_evidence(result) -> dict[str, str]:
    # A prompt is not proof of a new device, a revoked device, or an expired
    # registration. Project only the class of evidence, never raw fields.
    if not result.need_trust:
        return {}
    rows = [obj for obj in (result.raw, response_body(result.raw)) if isinstance(obj, dict)]
    if any(str(obj.get(k, "")).strip() == "30002009" for obj in rows for k in ("errorCode", "code")):
        return {"trust_source": "code_30002009"}
    if any(obj.get("needTrust") is True for obj in rows):
        return {"trust_source": "provider_flag"}
    if any(obj.get("isCurrentDeviceTrustBeforeLogin") is False for obj in rows):
        return {"trust_source": "prior_status"}
    return {"trust_source": "message"}


def _complete_login(store, client, args, result, *, automated=False) -> None:
    if result.temporary and not automated:
        _login_unconfirmed()
        return
    state = client.state
    state.password_recovery_allowed = False
    state.auth_refresh_pending = False
    message = str(redact(result.message))[:200]
    ok = False
    accepted = result.ok and not (result.need_trust or result.need_sms)
    issued_ticket = bool(accepted and state.access_ticket and not state.access_token)
    trust_bind_ok: bool | None = None
    if accepted:
        if result.needs_trust_selection and state.access_ticket:
            try:
                trust_resp = client.trust_or_temporary_device(is_temporary=0)
                require_authorized(trust_resp)
                trust_bind_ok = acknowledged(trust_resp)
            except AuthenticationRequired as exc:
                trust_bind_ok = False
                message = str(exc)
                accepted = False
                state.clear_credentials()
            except (ProtocolError, RequestException, TimeoutError, ConnectionError):
                # Do not discard a newly issued accessTicket on a transient
                # trust-selection error; still attempt verifyAccessTicket.
                trust_bind_ok = False
        if accepted:
            try:
                client.require_session()
            except AuthenticationRequired as exc:
                message = str(exc)
                if exc.reason in {"trust", "sms"}:
                    message = "换票时云端要求重新验证，请手动登录"
            except (ProtocolError, RequestException, TimeoutError, ConnectionError):
                message = "登录凭据换取暂不可用，请稍后手动确认"
            else:
                ok = bool(state.access_token)
    # The initial authentication and issuance of an access token are separate
    # operations. Preserve the existing deadline only for an accepted login
    # with an actual ticket and a temporary failure in the second operation.
    pending = bool(issued_ticket and not ok and state.access_ticket and not state.access_token
                   and state.ticket_retry_at > 0 and client.ticket_result in TRANSIENT_EXCHANGE)
    state.auth_refresh_pending = ok or pending
    state.auth_required = not (ok or pending)
    if ok:
        _cleanup_login_transients(state)
    store.save_state(args.account_id, state)
    if pending and _deferred_exchange(client):
        return
    if not ok and not (result.need_trust or result.need_sms):
        message = message if message and message not in {"OK", "成功", "success"} else "未获取新的登录凭据"
    evidence = _trust_evidence(result)
    if result.need_trust:
        message = {
            "code_30002009": "云端要求本次登录完成可信设备验证（30002009）",
            "provider_flag": "云端要求本次登录完成可信设备验证",
            "prior_status": "登录前设备未标记为可信，本次登录需人工确认",
            "message": "云端提示需要可信设备验证，请人工确认",
        }[evidence["trust_source"]]
    elif result.need_sms:
        message = "云端要求短信验证，请在控制台完成验证"
    elif not ok and automated and not client.ticket_result:
        message = "自动登录未完成，请在控制台检查账号并手动登录"
    out(ok, {"need_sms": result.need_sms, "need_trust": result.need_trust, **evidence,
             **({"action": "auth_required"} if issued_ticket and not ok else {}),
             **({"trust_bind_ok": trust_bind_ok} if trust_bind_ok is not None else {}),
             "device_trusted": bool(state.device_trusted),
             **_ticket_evidence(client),
             "has_token": ok, "has_ticket": bool(ok and state.access_ticket)},
        "登录成功" if ok else message or "未完成登录验证")


def _already_waiting(client, *, wait: int = 0) -> bool:
    """A duplicate submission or an early wake must not reset a verified login."""
    if not _waiting_for_exchange(client.state) or (not wait and client.state.ticket_retry_at <= time.time()):
        return False
    client.ticket_result = "backoff"
    return _deferred_exchange(client, wait=wait)


def cmd_password_login(args: argparse.Namespace) -> None:
    store, client, *_ = build_client(args)
    if _already_waiting(client):
        return
    if not args.password:
        out(False, message="缺少密码")
        return
    if client.state.password_recovery_allowed:
        # If the user takes over, even a lost reply must not trigger a second attempt.
        client.state.password_recovery_allowed = False
        store.save_state(args.account_id, client.state)
    _complete_login(store, client, args, client.password_login(args.password))


def cmd_recover_login(args: argparse.Namespace) -> None:
    """Worker-only, one sign-in per incident. No SMS and no automatic replay."""
    store, client, account, _, state, _ = build_client(args)
    initial = not (state.auth_required or state.code or state.refresh_code or state.last_password_recovery_at)
    expired = state.auth_required and state.password_recovery_allowed
    if (not args.password or account.auth_type != "password" or not (initial or expired)
            or state.access_token or state.access_ticket or state.auth_refresh_pending or not _password_recovery_due(state)):
        out(False, {}, "自动登录不可用，请在控制台完成登录")
        return
    # Consume before network I/O, including timeout, cancellation or process death.
    state.auth_required = True
    state.password_recovery_allowed = False
    state.last_password_recovery_at = time.time()
    if state.ticket_invalid_at:
        state.ticket_recovery_at = state.last_password_recovery_at
        state.ticket_recovery_count = int(state.ticket_recovery_count or 0) + 1
    store.save_state(args.account_id, state)
    try:
        result = client.password_login(args.password)
    except (RequestException, TimeoutError, ConnectionError):
        out(False, {}, "登录响应未确认，已停止自动尝试，请手动确认")
        return
    _complete_login(store, client, args, result, automated=True)


def cmd_send_sms(args: argparse.Namespace) -> None:
    _, client, *_ = build_client(args)
    if args.code_type in {"login", "trust", "twoFactorAuth"} and _already_waiting(client):
        return
    resp = client.send_sms(args.code_type, args.mobile)
    out(acknowledged(resp), {}, str(redact(response_message(resp)))[:200])


def cmd_sms_login(args: argparse.Namespace) -> None:
    store, client, *_ = build_client(args)
    if _already_waiting(client):
        return
    _complete_login(store, client, args, client.sms_login(args.code, args.mobile))


def cmd_trust_device(args: argparse.Namespace) -> None:
    store, client, *_ = build_client(args)
    if _already_waiting(client):
        return
    _complete_login(store, client, args, client.trust_device(args.code, args.mobile))


def cmd_two_factor(args: argparse.Namespace) -> None:
    store, client, *_ = build_client(args)
    if _already_waiting(client):
        return
    _complete_login(store, client, args, client.verify_two_factor_sms(args.code, args.password, args.mobile))


def _require_session(store, client, args) -> None:
    """A new ticket exchange must be confirmed, including on manual operations."""
    state = client.state
    if state.auth_required:
        raise AuthenticationRequired()
    if not state.access_token:
        try:
            client.require_session()
        except Exception:
            store.save_state(args.account_id, state)
            raise
        state.auth_refresh_pending = True
        store.save_state(args.account_id, state)


def cmd_discover(args: argparse.Namespace) -> None:
    store, client, account, _, state, _ = build_client(args)
    try:
        _require_session(store, client, args)
        machines = client.discover_machines()
    except AuthenticationRequired as exc:
        _auth_failure(store, client, args, exc)
        return
    state.auth_refresh_pending = False  # authenticated discovery completed
    m = selected_machine(machines, account.machine_id)
    if args.save_first and m:
        account.machine_id = str(m["machineId"])
        account.machine_name = str(m.get("machineName") or "") or account.machine_name
        account.instance_id = str(m.get("instanceId") or "") or account.instance_id
        account.resource_pool_uid = str(m.get("resourcePoolUid") or "") or account.resource_pool_uid
    save_progress(store, args.account_id, account, state)
    out(True, {**_ticket_evidence(client), "machines": machines, "selected": {
        "machine_id": account.machine_id,
        "machine_name": account.machine_name,
        "instance_id": account.instance_id,
        "resource_pool_uid": account.resource_pool_uid,
    } if m and account.machine_id else None})


def cmd_select_machine(args: argparse.Namespace) -> None:
    store = ConfigStore(args.runtime, create=False)
    account, _, _ = store.load_runtime(args.account_id)
    if args.machine_id:
        # The control plane sends a complete replacement, including empty
        # strings. Never carry an old pool or instance over to a new target.
        account.machine_id = args.machine_id
        account.machine_name = args.machine_name or None
        account.instance_id = args.instance_id or None
        account.resource_pool_uid = args.resource_pool_uid or None
    store.save_account(account)
    out(True, {"machine_id": account.machine_id, "machine_name": account.machine_name,
               "instance_id": account.instance_id, "resource_pool_uid": account.resource_pool_uid})


def _cleanup_login_transients(state: SessionState) -> None:
    """Drop one-off stale artifacts after a new password login succeeds.

    A re-authentication invalidates the old ticket-invalid recovery window and
    old trusted-device observations. It must not leave a stale failure flag
    that would make the next ordinary scheduler tick look like another incident.
    """
    state.ticket_invalid_at = 0.0
    state.ticket_recovery_at = 0.0
    state.password_recovery_allowed = False
    state.ticket_retry_at = 0.0
    state.ticket_fail_streak = 0
    state.trust_last_error = ""


BOOT_WAIT = 180
BOOT_COOLDOWN = 900


def _begin_boot(store, account: AccountConfig, state: SessionState) -> None:
    # Consume before I/O. Unknown outcome includes a crash between send and save.
    state.power_target = account.machine_id
    state.power_attempt_at = time.time()
    state.power_result = "unconfirmed"
    store.save_state(account.account_id, state)


def _auto_boot(store, client, device_info) -> tuple[str, int, str, str]:
    """Called only after a fresh, authenticated powered_off verdict; never on transport failure."""
    state, account = client.state, client.account
    if not confirmed_off(device_info, account):
        return "power_unconfirmed", 300, "ambiguous", "电源信息或绑定目标不一致，未自动开机"
    if state.power_target == account.machine_id:
        age = time.time() - state.power_attempt_at
        if state.power_result:
            if state.power_result == "accepted" and age < BOOT_WAIT:
                return "power_starting", 30, "waiting", "云端已受理开机，等待桌面就绪"
            return "power_unconfirmed", 300, "held", "当前已关机，上次开机尝试后未确认桌面连接，不重复下发"
        if age < BOOT_COOLDOWN:
            return "powered_off", min(BOOT_COOLDOWN, math.ceil(BOOT_COOLDOWN - age)), "cooldown", "开机冷却中，到期后重新核对电源状态"
    _begin_boot(store, account, state)
    try:
        response = client.resource_operate("available")
        require_authorized(response)
    except (ProtocolError, RequestException, TimeoutError, ConnectionError, ValueError, OSError):
        return "power_unconfirmed", 300, "unconfirmed", "开机结果未确认，仅复查状态，不重复下发"
    if not power_response_ok(response):
        state.power_result = "refused"
        return "power_unconfirmed", 300, "refused", "云端未确认受理开机，请检查资源权限或状态"
    state.power_result = "accepted"
    return "power_starting", 30, "accepted", "已向绑定桌面发送开机请求，等待云端就绪"


def cmd_operate(args: argparse.Namespace) -> None:
    store, client, account, device, state, _ = build_client(args)
    apply_settings(account, args)
    op = normalize_machine_operate(args.operate)
    if not op or not (account.machine_id or account.resource_pool_uid):
        out(False, {"operate": op}, "请先确认操作和目标桌面")
        return
    try:
        _require_session(store, client, args)
        if op == "available" and account.machine_id:
            if (state.power_target == account.machine_id and state.power_result
                    and time.time() - state.power_attempt_at < BOOT_WAIT):
                out(False, {"operate": op}, "已有开机请求，等待云端确认，请勿重复提交")
                return
            _begin_boot(store, account, state)
        resp = client.resource_operate(op)
        require_authorized(resp)
        accepted = power_response_ok(resp)
        if op == "available" and account.machine_id:
            state.power_result = "accepted" if accepted else "refused"
    except AuthenticationRequired as exc:
        _auth_failure(store, client, args, exc)
        return
    if accepted:
        state.auth_refresh_pending = False
    store.save_state(args.account_id, state)
    message = str(redact(response_message(resp)))[:200] if accepted else "云端未确认受理设备操作"
    out(accepted, {"operate": op, **_ticket_evidence(client)}, message)


def cmd_status(args: argparse.Namespace) -> None:
    # A dashboard refresh must never perform a network operation or rewrite
    # account state. Login and tick commands already own state transitions.
    store = ConfigStore(args.runtime, create=False)
    account, device, state = store.load_runtime(args.account_id)
    info = {
        "account": account.__dict__ if hasattr(account, "__dict__") else account,
        "device": device.to_json(),
        "state": {
            "has_token": bool(state.access_token and not state.auth_required),
            "auth_required": state.auth_required,
            "login_pending": bool(state.auth_refresh_pending and not state.auth_required),
            **_credential_ages(state),
            **_rotation_evidence(state),
            **({"ticket_retry_at": state.ticket_retry_at} if _waiting_for_exchange(state) else {}),
            "has_ticket": bool(state.access_ticket and not state.auth_required),
            "device_trusted": bool(state.device_trusted),
            "session_interval_sec": int(state.session_interval_sec or 0),
            "last_login_heartbeat_at": float(state.last_login_heartbeat_at or 0.0),
            "last_token_refresh_at": float(state.last_token_refresh_at or 0.0),
            "double_stream_ok": bool(state.double_stream_ok),
            "double_stream_last_ok_at": float(state.double_stream_last_ok_at or 0.0),
            "double_stream_last_event": str(state.double_stream_last_event or ""),
            # Next renewal time from persisted receipt time only; no network I/O.
            **({"proactive_refresh_at": state.token_received_at + _token_refresh_after_secs()}
               if state.access_token and state.access_ticket and state.token_received_at > 0 else {}),
            "mobile": state.mobile,
            "server_login_uid": state.server_login_uid,
            "last_connect_id": state.last_connect_id,
            "client_login_uid": state.client_login_uid,
            **_credential_metadata(state),
            **_trust_metadata(state),
        },
        "desktop": (public_desktop_status(args.account_id)
                    if (Path(args.runtime) / "desktop_holder" / "status.json").is_file()
                    else {"connected": False}),
    }
    if not info["desktop"].get("connected"):
        info["desktop"].update(_close_evidence(args.runtime))
    # dataclasses may not serialize cleanly
    if hasattr(account, "account_id"):
        info["account"] = {
            "account_id": account.account_id,
            "username": account.username,
            "auth_type": account.auth_type,
            "interval_seconds": account.interval_seconds,
            "mode": account.mode,
            "machine_id": account.machine_id,
            "machine_name": account.machine_name,
            "instance_id": account.instance_id,
            "resource_pool_uid": account.resource_pool_uid,
        }
    out(True, info)


def _fetch_csap(client: CloudPcProtocolClient, account: AccountConfig, log_dir: str | None = None, *,
                device_info=None, gateway: tuple[str, int] | None = None):
    if device_info is None:
        device_info = client.get_device_info()
        check_desktop_ready(device_info, account.machine_id)
    targets = [t for t in extract_csap_targets(device_info) if t.machine_id == str(account.machine_id)]
    if not targets:
        raise RuntimeError("未从 getDeviceInfo/customLoginParams 发现可用 CAG/CSAP 目标")
    # The account can expose several CAG generations.  The interactive CMSS
    # proxy path used by this connector is the cag2 variant; the first entry
    # may be a control-only gateway that accepts TLS but never emits REDQ or
    # the main SPICE init sequence.
    target = next((t for t in targets if "cag2" in (getattr(t, "cag_name", "") or "")), targets[0])
    # Both stages must use the same validated override, or neither.
    fetch_target = dataclasses.replace(target, cag_addr=gateway[0], cag_port=gateway[1]) if gateway else target
    # The scheduler owns the retry deadline; don't block the shared worker.
    result = fetch_connect_str(fetch_target, log_dir=log_dir, timeout=20.0, retries=0)
    # Use RAW native/parsed options (not redacted summary) for desktop session.
    raw_opts = {}
    for parsed in (result.native_parsed_args, result.parsed_args):
        if isinstance(parsed, dict):
            opts = parsed.get("options") or {}
            if isinstance(opts, dict):
                raw_opts.update(opts)
            for item in parsed.get("pairs") or []:
                if isinstance(item, dict) and item.get("option") is not None:
                    raw_opts.setdefault(str(item.get("option")), item.get("value"))
    def _as_int(v, default=0):
        try:
            return int(v)
        except Exception:
            return default
    session_params = {
        "ag_ip": gateway[0] if gateway else str(raw_opts.get("--ag-ip") or target.cag_addr or ""),
        "ag_port": gateway[1] if gateway else _as_int(raw_opts.get("--ag-port") or target.cag_port or 8899, 8899),
        "spice_key": str(raw_opts.get("-k") or ""),
        "ice_port": _as_int(raw_opts.get("--proxy-sport") or 0, 0),
        "dest_host": str(raw_opts.get("-h") or raw_opts.get("--hv6") or ""),
        "dest_port": _as_int(raw_opts.get("-p") or 5100, 5100),
        "vmid": str(raw_opts.get("--vmid") or target.machine_id or ""),
        "guest_user": target.ad_user or "",
        "guest_password": target.ad_password or "",
        "logon_type": int(getattr(target, "logon_type", None) or 1),
        "has_guest": bool(target.ad_user),
        "mobile": str(getattr(client.state, "mobile", "") or account.username or ""),
        "client_profile": str(getattr(client.device, "client_profile", "android") or "android"),
    }
    return {"session_params": session_params}


def cmd_ensure_connected(args: argparse.Namespace) -> None:
    # A control-plane registration alone is not a connected desktop.
    cmd_keepalive_tick(args)


def cmd_stop_session(args: argparse.Namespace) -> None:
    """Gracefully close a held desktop without clearing the login session.

    Container shutdown must use this path: killing the holder with SIGKILL
    can leave the guest SPICE listener stuck and make every later TLS handshake
    fail before ServerHello.  ``stop_desktop_session`` sends the CMSS
    disconnect-vm record before SIGTERM; the CEM connectId is then released.
    """
    stop_result = {"ok": False}
    try:
        stop_result = stop_desktop_session(args.account_id)
    except Exception as exc:
        stop_result = {"ok": False, "message": f"{type(exc).__name__}: {exc}"}
    # Even if the mount is damaged we must still stop the local holder.
    store, _, _, device, state, transport = build_client(args)
    release_ok = not state.last_connect_id
    release_http_status = 0
    if state.last_connect_id and state.access_token and not state.auth_required:
        try:
            response, release_http_status = _release_control_session(
                transport, state, state.last_connect_id, device=device,
            )
            release_ok = acknowledged(response)
        except (AuthenticationRequired, RequestException, TimeoutError, ConnectionError):
            # Keep the pending release until a valid login and the next tick.
            pass
    if release_ok:
        state.last_connect_id = None
        state.client_connect_id = None
    store.save_state(args.account_id, state)
    out(bool(stop_result.get("ok")), {
        "stopped": bool(stop_result.get("ok")),
        "holder_stopped": bool(stop_result.get("stopped")),
        "forced_kill": bool(stop_result.get("forced_kill")),
        "release_ok": release_ok,
        "release_http_status": release_http_status,
    }, "")


def apply_settings(account: AccountConfig, args: argparse.Namespace) -> None:
    # Apply the control plane's current settings in the same invocation.
    # Standalone CLI callers continue to use their saved configuration.
    settings = getattr(args, "settings", None)
    if settings:
        account.mode = settings["mode"]
        account.interval_seconds = max(5, int(settings["interval_seconds"]))
        if "machine_id" in settings:
            for key in ("machine_id", "machine_name", "instance_id", "resource_pool_uid"):
                if key in settings:
                    setattr(account, key, settings[key] or None)


def cmd_keepalive_tick(args: argparse.Namespace) -> None:
    store, client, account, device, state, transport = build_client(args)
    apply_settings(account, args)
    mode = (account.mode or "periodic").lower()
    desktop = {}
    device_info = None
    gateway = None

    if mode == "login_only":
        _keepalive_login_only(store, client, account, device, state, transport, args, now=time.time())
        return

    def pre_connect():
        nonlocal desktop
        if live_before:
            desktop = {"ok": True, "reused": True, "status": ds}
        else:
            try:
                csap = _fetch_csap(client, account, args.log_dir or None, device_info=device_info, gateway=gateway)
            except (RequestException, TimeoutError, ConnectionError) as exc:
                raise GatewayUnavailable("gateway_request_failed") from exc
            desktop = public_start_result(start_desktop_session(args.account_id, csap["session_params"]))
        return {"desktopSession": desktop}

    runner = CloudPcRunner(transport, account, client.state, device, pre_connect=pre_connect, require_connect_id=True)
    try:
        now = time.time()
        ds = public_desktop_status(args.account_id)
        live_before = desktop_status_live(ds)

        # A failed guest data plane must not be hammered every scheduler tick.
        # The retry deadline is persisted in SessionState so it survives bridge
        # process restarts and is honoured even when the Rust scheduler wakes us
        # early.
        retry_at = float(getattr(state, "desktop_retry_at", 0.0) or 0.0)
        settle = 0 if live_before else _settle_delay(args, now)
        # A live holder can fail between ticks, outside the startup error
        # handler. Charge that close once, using the actual close time so
        # reading the same snapshot cannot keep extending the deadline.
        closed = ds.get("close_at")
        if (not live_before and state.last_connect_id and isinstance(closed, (int, float))
                and state.desktop_last_failure_at < closed <= now
                and classify_desktop_failure(ds) in (TLS_RECORD_AUTH_FAILED, TLS_STREAM_DESYNC)):
            _record_desktop_failure(state, {}, ds, "TLS transport failed", closed)
            retry_at = max(retry_at, state.desktop_retry_at, now + settle if settle else 0)
            state.desktop_retry_at = retry_at
            store.save_state(args.account_id, state)
        # Recovery deadlines are protocol safety state, not a mode preference.
        # Periodic tenants must obey them too; otherwise an interval of a few
        # seconds can recreate the same CAG/TLS reconnect storm that persistent
        # mode is explicitly protected from.
        if not live_before and retry_at > now:
            retry_after = max(1, min(3600, math.ceil(retry_at - now)), settle)
            if _already_waiting(client, wait=retry_after):
                return
            if state.desktop_last_failure_kind in GATEWAY_ERRORS and not state.auth_required:
                _gateway_wait(mode, state, args, client, retry_after)
                return
            out(False, {
                "mode": mode,
                "action": "recovery_backoff",
                "desktop": ds,
                "failure_kind": str(getattr(state, "desktop_last_failure_kind", "") or ""),
                "fail_streak": int(getattr(state, "desktop_fail_streak", 0) or 0),
                "last_error": str(getattr(state, "desktop_last_error", "") or ""),
                "retry_after": retry_after,
            }, f"desktop recovery backoff: retry in {retry_after}s")
            return

        if settle > 0:
            if _already_waiting(client, wait=settle):
                return
            out(False, {"action": "settling", "retry_after": settle, "connect_id": state.last_connect_id,
                        **_close_evidence(args.runtime)},
                f"上次连接正在释放，{settle} 秒后重试")
            return

        # Never probe a live holder, change the configured route, or infer
        # an account/power failure from an absent local forwarding service.
        if not live_before and account.machine_id and not state.auth_required:
            if _already_waiting(client):
                return
            gateway = _desktop_gateway_override()
            if gateway and local_gateway_listening(gateway[0], str(gateway[1])) is False:
                raise GatewayUnavailable("gateway_not_listening")

        if state.auth_required or not (state.access_token or state.access_ticket):
            save_progress(store, args.account_id, account, state)
            ticket_invalid = bool(state.ticket_invalid_at)
            out(False, {"action": "auth_required", "needs_login": not state.auth_required,
                        "password_recovery": state.password_recovery_allowed, "power_state": "unknown",
                        "auth_reason": "ticket_invalid" if ticket_invalid else "",
                        "ticket_invalid_at": state.ticket_invalid_at if ticket_invalid else 0.0,
                        "connect_id": state.last_connect_id, **_close_evidence(args.runtime)}, "请完成云账号登录")
            return

        _require_session(store, client, args)
        if not account.machine_id and not (live_before and state.last_connect_id):
            # The deferred path has no interactive discovery step. Never
            # register an empty target or select a different desktop on its own.
            raise DesktopUnavailable("machine_missing", "请先发现并选择云桌面")
        # Exchange before the first authenticated request: an aged token must
        # not make getDeviceInfo absorb the 401.  Transient failures keep the
        # old token and do not block this tick.
        proactive = _proactive_refresh(store, client, args, now=now)
        release_info: dict[str, Any] = {}
        if not live_before and account.machine_id:
            # Check authorization before changing any prior registration. Reuse
            # this one response for power classification and desktop discovery.
            device_info = client.get_device_info()
            try:
                check_desktop_ready(device_info, account.machine_id)
                # An authenticated resource query confirms the cloud login.
                # Later desktop connection failures are a separate lifecycle.
                state.auth_refresh_pending = False
            except DesktopUnavailable as exc:
                # Only the control plane can opt this exact binding into boot.
                # Never infer authorization from a CLI mode or cached machine.
                settings = getattr(args, "settings", None) or {}
                if (exc.action != "powered_off" or settings.get("auto_power_on") is not True
                        or settings.get("machine_id") != account.machine_id):
                    raise
                state.auth_refresh_pending = False
                action, delay, outcome, message = _auto_boot(store, client, device_info)
                save_progress(store, args.account_id, account, state)
                out(False, {"mode": mode, "action": action, "power_state": "powered_off",
                            **_ticket_evidence(client),
                            "auto_power_on": outcome, "retry_after": delay,
                            "connect_id": state.last_connect_id, **_close_evidence(args.runtime)}, message)
                return

        # 持续模式：已有连接只做 CEM 心跳，不重复拉 CSAP、不抢 holder。
        # 周期模式：为避免云电脑停在登录认证，同样保持连接/桌面会话。
        if client.state.last_connect_id:
            if live_before:
                control_ok, control_http_status, warning = _report_active_session(
                    transport,
                    client.state,
                    client.state.last_connect_id,
                    holder_account=args.account_id,
                    device=device,
                )
                # Piggyback a bounded DoubleStream pulse on existing desktop heartbeats
                # when due (no extra polling timer or child process).
                ds_info = None
                ds_cadence = max(60, int(client.state.session_interval_sec or 120))
                if (control_ok and client.state.access_ticket
                        and (now - float(client.state.double_stream_last_ok_at or 0.0) >= ds_cadence)):
                    ds_info = _pulse_double_stream(transport, client.state, device, client=client)
                # The live CAG holder is authoritative.  A CEM reporting
                # outage must not tear down a healthy desktop.
                _mark_desktop_success(client.state, account.machine_id, ds, control_ok)
                save_progress(store, args.account_id, account, client.state)
                out(True, {
                    "mode": mode,
                    "action": "heartbeat",
                    **({"proactive_refresh": proactive} if proactive else {}),
                    **_ticket_evidence(client),
                    **({"double_stream": ds_info} if ds_info else {}),
                    "connect_id": client.state.last_connect_id,
                    "desktop": ds,
                    "control_ok": control_ok,
                    "control_http_status": control_http_status,
                    "warning": str(redact(warning))[:300],
                }, "")
                return

            # The CEM session is stale.  Release it before creating a new
            # machineConnect entry, then continue in this same tick instead of
            # returning and allocating another 30-second retry cycle.
            release_resp, release_http_status = _release_control_session(
                transport, client.state, client.state.last_connect_id, device=device,
            )
            if not acknowledged(release_resp):
                raise ProtocolError("旧连接释放未确认，保留登记并等待退避重试")
            release_info = {"ok": True, "http_status": release_http_status}
            client.state.last_connect_id = None
            client.state.client_connect_id = None
            save_progress(store, args.account_id, account, client.state)

        result = runner.connect_once()
        ds = public_desktop_status(args.account_id)
        desktop_ok = desktop_status_live(ds)
        control_ok = True
        control_message = ""
        control_http_status = 0

        if result.connected and result.connect_id and desktop_ok:
            control_ok, control_http_status, control_message = _report_active_session(
                transport,
                client.state,
                result.connect_id,
                holder_account=args.account_id,
                device=device,
            )
            _mark_desktop_success(client.state, account.machine_id, ds, control_ok)
            save_progress(store, args.account_id, account, client.state)
            out(True, {
                "mode": mode,
                "action": "connect_hold",
                **({"proactive_refresh": proactive} if proactive else {}),
                **_ticket_evidence(client),
                "connect_id": result.connect_id,
                "desktop": ds,
                "desktop_start": desktop,
                "preconnect": result.preconnect,
                "control_ok": control_ok,
                "control_http_status": control_http_status,
                "control_message": str(redact(control_message))[:300],
            }, "")
            return

        # The CAG holder or CEM session did not become usable.  Always release
        # any connectId obtained above so the next attempt starts clean.
        if result.connected and result.connect_id:
            release_resp, release_http_status = _release_control_session(
                transport, client.state, result.connect_id, device=device,
            )
            if not acknowledged(release_resp):
                raise ProtocolError("连接释放未确认，等待退避重试")
            release_info = {"ok": True, "http_status": release_http_status}
        client.state.last_connect_id = None
        client.state.client_connect_id = None

        failure_status = (
            desktop.get("status")
            if isinstance(desktop, dict) and isinstance(desktop.get("status"), dict) and desktop.get("status")
            else (ds if isinstance(ds, dict) else {})
        )
        # The handshake can take over a minute.  A deadline based on the
        # timestamp captured before connect() can already be in the past by
        # the time the failure is recorded, defeating recovery backoff and
        # hammering CAG on every scheduler tick.
        failure = _record_desktop_failure(
            client.state,
            desktop,
            failure_status,
            "desktop session not ready",
            time.time(),
            args=args,
        )
        if desktop_ok:
            # Extremely defensive: if the holder became live between the two
            # reads but machineConnect did not return a usable connectId, keep
            # the desktop and retry only the CEM session next tick.
            failure["kind"] = "cem_session_failed"

        save_progress(store, args.account_id, account, client.state)
        retry_after = max(1, min(3600, math.ceil(float(client.state.desktop_retry_at or 0.0) - time.time())))
        message = failure.get("reason") or "desktop session not ready"
        out(False, {
            "mode": mode,
            "action": "connect_failed",
            **_ticket_evidence(client),
            # This connectId was released above; never persist it as active.
            "connect_id": None,
            "desktop": ds,
            "desktop_start": desktop,
            "preconnect": result.preconnect,
            "release": release_info,
            "failure": failure,
            "retry_after": retry_after,
        }, message)
    except GatewayUnavailable as exc:
        if exc.kind == "gateway_request_failed" and not state.last_connect_id:
            state.client_connect_id = None
        failure = _record_desktop_failure(state, {}, None, str(exc), time.time(), args=args, kind=exc.kind)
        store.save_state(args.account_id, state)
        _gateway_wait(mode, state, args, client, failure["retry_after"])
    except AuthenticationRequired as exc:
        _auth_failure(store, client, args, exc)
    except DesktopUnavailable as exc:
        # No binding is not evidence that the provider accepted a new token.
        if device_info is not None:
            state.auth_refresh_pending = False
        save_progress(store, args.account_id, account, state)
        out(False, {"mode": mode, "action": exc.action, "connect_id": state.last_connect_id,
                    **_ticket_evidence(client),
                    **_close_evidence(args.runtime),
                    "retry_after": 300 if exc.action in {"powered_off", "machine_missing"} else 30}, str(exc))
    except (ProtocolError, RequestException, TimeoutError, ConnectionError) as exc:
        # A control-plane error does not imply a dead holder or lost registration.
        save_progress(store, args.account_id, account, state)
        if _deferred_exchange(client):
            return
        out(False, {"mode": mode, "action": "control_error", "control_ok": False,
                    **_ticket_evidence(client),
                    "connect_id": state.last_connect_id}, _safe_error(exc))
    except Exception as exc:
        if not state.last_connect_id:
            state.client_connect_id = None
        status = public_desktop_status(args.account_id)
        failure = _record_desktop_failure(
            client.state,
            desktop,
            desktop.get("status") or status,
            _safe_error(exc),
            time.time(),
            args=args,
        )
        save_progress(store, args.account_id, account, client.state)
        retry_after = max(1, min(3600, math.ceil(float(client.state.desktop_retry_at or 0.0) - time.time())))
        out(False, {
            "mode": mode,
            "action": "connect_failed" if desktop and not desktop.get("ok") else "error",
            **_ticket_evidence(client),
            "desktop": status,
            "desktop_start": desktop,
            "connect_id": state.last_connect_id,
            "failure": failure,
            "retry_after": retry_after,
        }, failure["reason"])


def _keepalive_login_only(
    store: ConfigStore,
    client: CloudPcProtocolClient,
    account: AccountConfig,
    device: DeviceProfile,
    state: SessionState,
    transport,
    args: argparse.Namespace,
    *,
    now: float | None = None,
) -> None:
    """Maintain CEM login session and DoubleStream ticket channel without connecting a cloud desktop."""
    try:
        if _already_waiting(client):
            return
        if state.auth_required or not (state.access_token or state.access_ticket):
            ticket_invalid = bool(state.ticket_invalid_at)
            save_progress(store, args.account_id, account, state)
            out(False, {
                "mode": "login_only",
                "action": "auth_required",
                "needs_login": not state.auth_required,
                "password_recovery": state.password_recovery_allowed,
                "auth_reason": "ticket_invalid" if ticket_invalid else "",
                "ticket_invalid_at": state.ticket_invalid_at if ticket_invalid else 0.0,
                "control_ok": False,
                "connect_id": None,
            }, "请完成云账号登录")
            return

        _require_session(store, client, args)
        # Renew before the measured expiry on this same tick, before the
        # first authenticated request of the cycle.
        proactive = _proactive_refresh(store, client, args, now=now)
        if not state.server_login_uid:
            client.record_device_info()

        payload = session_status_payload(
            connect_status_items=[],
            login_status=LOGIN_STATUS_ONLINE,
            login_uid=state.server_login_uid,
            state=state,
            device=device,
        )
        resp, http_status = _post_session_status_with_retry(transport, payload)
        require_authorized(resp)
        control_ok, warning = _report_outcome(resp)
        if control_ok:
            state.auth_refresh_pending = False
            state.last_login_heartbeat_at = time.time()

        ds_info = _pulse_double_stream(transport, state, device, client=client) if control_ok else None
        save_progress(store, args.account_id, account, state)
        out(control_ok, {
            "mode": "login_only",
            "action": "login_heartbeat" if control_ok else "control_error",
            "control_ok": control_ok,
            "control_http_status": http_status,
            "connect_id": None,
            "device_trusted": bool(state.device_trusted),
            "session_interval_sec": int(state.session_interval_sec or 0),
            **({"double_stream": ds_info} if ds_info else {}),
            **({"proactive_refresh": proactive} if proactive else {}),
            **_ticket_evidence(client),
            **_credential_ages(state),
            **({"warning": warning} if warning else {}),
        }, "" if control_ok else warning)
    except AuthenticationRequired as exc:
        _auth_failure(store, client, args, exc)
    except (ProtocolError, RequestException, TimeoutError, ConnectionError) as exc:
        save_progress(store, args.account_id, account, state)
        if _deferred_exchange(client):
            return
        out(False, {
            "mode": "login_only",
            "action": "control_error",
            "control_ok": False,
            **_ticket_evidence(client),
            "connect_id": None,
        }, _safe_error(exc))


def cmd_refresh_session(args: argparse.Namespace) -> None:
    """Explicitly renew accessToken via verifyAccessTicket and confirm login session."""
    store, client, account, device, state, transport = build_client(args)
    apply_settings(account, args)
    try:
        if state.auth_required:
            raise AuthenticationRequired()
        if _already_waiting(client):
            return
        if not state.access_ticket:
            raise AuthenticationRequired("没有可用的登录票据", allow_exchange=False, reason="missing_ticket")

        resp = client.verify_access_ticket()
        require_authorized(resp)
        if client.ticket_result == "rejected":
            raise AuthenticationRequired("换票被拒绝，请手动确认登录", allow_exchange=False, reason=client.ticket_result)
        if not is_ok(resp):
            raise ProtocolError("登录票据换取暂不可用")

        state.auth_refresh_pending = True
        if not state.server_login_uid:
            client.record_device_info()

        live_desktop = desktop_status_live(public_desktop_status(args.account_id))
        connect_items = (
            [connect_item(state.last_connect_id, True)]
            if live_desktop and state.last_connect_id
            else []
        )
        status_resp, http_status = _post_session_status_with_retry(
            transport,
            session_status_payload(
                connect_status_items=connect_items,
                login_status=LOGIN_STATUS_ONLINE,
                login_uid=state.server_login_uid,
                state=state,
                device=device,
            ),
        )
        require_authorized(status_resp)
        control_ok = acknowledged(status_resp)
        if control_ok:
            state.auth_refresh_pending = False
            state.last_login_heartbeat_at = time.time()

        ds_info = _pulse_double_stream(transport, state, device, client=client) if control_ok else None
        save_progress(store, args.account_id, account, state)
        out(control_ok, {
            "action": "session_refreshed" if control_ok else "control_error",
            "control_ok": control_ok,
            "control_http_status": http_status,
            "has_token": bool(state.access_token),
            "has_ticket": bool(state.access_ticket),
            "device_trusted": bool(state.device_trusted),
            "session_interval_sec": int(state.session_interval_sec or 0),
            **({"double_stream": ds_info} if ds_info else {}),
            **_ticket_evidence(client),
            **_credential_ages(state),
        }, "访问凭据已刷新并确认登录态" if control_ok else "访问凭据已刷新，会话状态上报待确认")
    except AuthenticationRequired as exc:
        _auth_failure(store, client, args, exc)
    except (ProtocolError, RequestException, TimeoutError, ConnectionError) as exc:
        save_progress(store, args.account_id, account, state)
        if _deferred_exchange(client):
            return
        out(False, {
            "action": "control_error",
            "control_ok": False,
            **_ticket_evidence(client),
            "connect_id": state.last_connect_id,
        }, _safe_error(exc))


def _trust_device_fields(item: dict[str, Any]) -> dict[str, Any]:
    """Project one getTrustDeviceList row, keeping the provider's real keys."""
    return {
        "device_name": str(redact(str(item.get("deviceName") or "")))[:80],
        "device_type": str(item.get("deviceType") or item.get("clientType") or "")[:40],
        "device_type_translate": str(item.get("deviceTypeTranslate") or "")[:40],
        "device_system": str(item.get("deviceSystem") or item.get("operatingSystem") or "")[:60],
        "device_model": str(item.get("deviceModel") or "")[:60],
        "client_version": str(item.get("clientVersion") or "")[:40],
        "recent_login_time": item.get("recentLoginTime") or item.get("loginTime")
        or item.get("lastLoginTime") or item.get("createTime") or None,
    }


def cmd_trust_devices(args: argparse.Namespace) -> None:
    """Query CEM trusted device list and report whether current deviceUid is bound."""
    store, client, account, device, state, _ = build_client(args)
    try:
        _require_session(store, client, args)
        resp = client.get_trust_device_list()
        require_authorized(resp)
        if not is_ok(resp):
            raise ProtocolError("查询可信设备列表失败")
        body = response_body(resp)
        raw_list = body if isinstance(body, list) else (
            body.get("deviceList") or body.get("list") or body.get("trustDeviceList") or []
            if isinstance(body, dict) else []
        )
        devices: list[dict[str, Any]] = []
        current_uid = (device.device_uid or "").strip().lower()
        current_trusted = False
        for item in raw_list:
            if not isinstance(item, dict):
                continue
            uid = str(item.get("deviceUid") or item.get("deviceId") or "").strip().lower()
            is_current = bool(current_uid and uid == current_uid)
            if is_current:
                current_trusted = True
            devices.append({"device_uid": str(item.get("deviceUid") or item.get("deviceId") or "")[:80],
                            **_trust_device_fields(item), "is_current_device": is_current})
        state.trust_checked_at = time.time()
        state.trust_device_count = len(devices)
        state.trust_current_device_seen = current_trusted
        state.trust_last_error = ""
        if current_trusted:
            state.device_trusted = True
        state.auth_refresh_pending = False
        save_progress(store, args.account_id, account, state)
        out(True, {
            "current_device_trusted": current_trusted,
            "device_count": len(devices),
            "devices": devices,
            **_ticket_evidence(client),
        }, "")
    except AuthenticationRequired as exc:
        state.trust_last_error = "auth_required"
        _auth_failure(store, client, args, exc)
    except (ProtocolError, RequestException, TimeoutError, ConnectionError) as exc:
        state.trust_last_error = _safe_error(exc)
        save_progress(store, args.account_id, account, state)
        if _deferred_exchange(client):
            return
        out(False, {"action": "control_error", "control_ok": False, **_ticket_evidence(client)}, _safe_error(exc))


def cmd_trust_device_delete(args: argparse.Namespace) -> None:
    """Delete one trusted device, with an explicit guard for the current one."""
    device_uid = str(getattr(args, "device_uid", "") or "").strip()
    if not device_uid or len(device_uid) > 128:
        out(False, {}, "缺少有效的 deviceUid")
        return
    store, client, account, device, state, _ = build_client(args)
    try:
        _require_session(store, client, args)
        if device_uid.lower() == (device.device_uid or "").strip().lower() and not getattr(args, "allow_current", False):
            out(False, {"deleted": False, "current_device": True},
                "拒绝删除当前正在使用的可信设备；如确需删除，请显式确认")
            return
        resp = client.delete_trust_device(device_uid)
        require_authorized(resp)
        deleted = acknowledged(resp)
        if not deleted:
            raise ProtocolError("云端未确认删除可信设备")
        # Re-read the list so the caller sees provider truth, not a local guess.
        listed = client.get_trust_device_list()
        require_authorized(listed)
        body = response_body(listed)
        raw_list = body if isinstance(body, list) else (
            body.get("deviceList") or body.get("list") or body.get("trustDeviceList") or []
            if isinstance(body, dict) else []
        )
        remaining = [str(item.get("deviceUid") or item.get("deviceId") or "")
                     for item in raw_list if isinstance(item, dict)]
        present = device_uid.lower() in {uid.strip().lower() for uid in remaining}
        state.trust_checked_at = time.time()
        state.trust_device_count = len(remaining)
        state.trust_current_device_seen = any(
            uid.strip().lower() == (device.device_uid or "").strip().lower() for uid in remaining)
        state.trust_last_error = ""
        if not state.trust_current_device_seen:
            state.device_trusted = False
        save_progress(store, args.account_id, account, state)
        out(not present, {
            "deleted": not present,
            "current_device": device_uid.lower() == (device.device_uid or "").strip().lower(),
            "device_count": len(remaining),
            "current_device_trusted": state.trust_current_device_seen,
            **_ticket_evidence(client),
        }, "" if not present else "云端仍返回该可信设备")
    except AuthenticationRequired as exc:
        state.trust_last_error = "auth_required"
        _auth_failure(store, client, args, exc)
    except (ProtocolError, RequestException, TimeoutError, ConnectionError) as exc:
        state.trust_last_error = _safe_error(exc)
        save_progress(store, args.account_id, account, state)
        if _deferred_exchange(client):
            return
        out(False, {"action": "control_error", "control_ok": False, **_ticket_evidence(client)}, _safe_error(exc))


def cmd_update_account(args: argparse.Namespace) -> None:
    store = ConfigStore(args.runtime, create=False)
    account, _, _ = store.load_runtime(args.account_id)
    if getattr(args, "settings", None):
        apply_settings(account, args)
    elif args.mode:
        account.mode = args.mode
    if getattr(args, "interval", None):
        account.interval_seconds = int(args.interval)
    if getattr(args, "auth_type", None):
        account.auth_type = args.auth_type
    store.save_account(account)
    out(True, {"mode": account.mode, "interval_seconds": account.interval_seconds, "auth_type": account.auth_type})


def cmd_logout(args: argparse.Namespace) -> None:
    try:
        stop_desktop_session(args.account_id)
    except Exception:
        pass
    store, client, account, device, state, transport = build_client(args)
    _disconnect_double_stream(transport, state, device)
    try:
        client.logout()
    except Exception:
        pass
    client.state.clear_credentials()
    client.state.ticket_retry_at = client.state.ticket_fail_streak = 0
    client.state.last_connect_id = None
    client.state.client_connect_id = None
    client.state.server_login_uid = None
    client.state.code = client.state.refresh_code = None
    client.state.auth_required = True
    client.state.password_recovery_allowed = False
    client.state.auth_refresh_pending = False
    save_progress(store, args.account_id, account, client.state)
    out(True, {"logged_out": True})


def worker_request(line: str, secrets: str) -> None:
    # Only these fixed operations can use the shared interpreter. Each
    # request reloads its own account, transport and log destination.
    request = json.loads(line)
    command = {
        "status": cmd_status,
        "keepalive-tick": cmd_keepalive_tick,
        "refresh-session": cmd_refresh_session,
        "trust-devices": cmd_trust_devices,
        "trust-device-delete": cmd_trust_device_delete,
        "operate": cmd_operate,
        "recover-login": cmd_recover_login,
        "update-account": cmd_update_account,
    }[request["command"]]
    if command is cmd_operate:
        binding = request.get("settings") or {}
        if not all(k in binding for k in ("machine_id", "machine_name", "instance_id", "resource_pool_uid")):
            raise ValueError("missing operation binding")
    response = StringIO()
    with redirect_stdout(response), ExitStack() as cleanup:
        args = argparse.Namespace(
            account_id=request["account_id"], runtime=request["runtime"], secrets=secrets,
            log_dir=request.get("log_dir"), timeout=25, settings=request.get("settings"),
            operate=request.get("operate") or "",
            device_uid=request.get("device_uid") or "",
            allow_current=request.get("allow_current") is True,
            cleanup=cleanup, password=request.pop("password", "") if command is cmd_recover_login else "",
        )
        try:
            command(args)
        except IncompleteRuntime as exc:
            _runtime_unavailable(exc)
    # Commit exactly one reply only after request-specific cleanup succeeds.
    lines = response.getvalue().split("\n")
    if len(lines) != 2 or lines[1] or not lines[0]:
        raise ValueError("expected one bridge response")
    print(lines[0], flush=True)


def _safe_error(exc: Exception) -> str:
    if isinstance(exc, (RequestException, TimeoutError, ConnectionError)):
        return f"云端请求未完成 ({type(exc).__name__})"
    return str(redact(str(exc)))[:300] or type(exc).__name__


def run_worker(secrets: str) -> int:
    import signal

    # Detached desktop holders can exit while we are blocked on stdin.
    # Let the kernel reap them even if there is no subsequent request.
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    for line in sys.stdin:
        try:
            worker_request(line, secrets)
        except Exception as exc:
            out(False, message=_safe_error(exc))
        finally:
            del line  # do not retain a one-off sign-in while blocked on stdin
    return 0


def main() -> int:
    if sys.argv[1:2] == ["--worker"]:
        return run_worker(sys.argv[2])
    parser = argparse.ArgumentParser()
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--secrets", required=True)
    parser.add_argument("--log-dir", default="")
    parser.add_argument("--timeout", default="25")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init-account")
    p.add_argument("account_id")
    p.add_argument("username")
    p.add_argument("--auth-type", default="password")
    p.add_argument("--mode", default="periodic")
    p.add_argument("--interval", default="30")
    p.add_argument("--machine-id", default="")
    p.add_argument("--machine-name", default="")
    p.add_argument("--instance-id", default="")
    p.add_argument("--resource-pool-uid", default="")
    p.add_argument("--device-uid", default="")
    p.add_argument("--device-name", default="")
    p.add_argument("--mac-address", default="")

    p = sub.add_parser("password-login")
    p.add_argument("account_id")

    p = sub.add_parser("send-sms")
    p.add_argument("account_id")
    p.add_argument("--code-type", default="login")
    p.add_argument("--mobile", default=None)

    p = sub.add_parser("sms-login")
    p.add_argument("account_id")
    p.add_argument("--mobile", default=None)

    p = sub.add_parser("trust-device")
    p.add_argument("account_id")
    p.add_argument("--mobile", default=None)

    p = sub.add_parser("two-factor")
    p.add_argument("account_id")
    p.add_argument("--mobile", default=None)

    p = sub.add_parser("discover")
    p.add_argument("account_id")
    p.add_argument("--save-first", action="store_true")

    p = sub.add_parser("select-machine")
    p.add_argument("account_id")
    p.add_argument("--machine-id", default="")
    p.add_argument("--machine-name", default="")
    p.add_argument("--instance-id", default="")
    p.add_argument("--resource-pool-uid", default="")

    p = sub.add_parser("operate")
    p.add_argument("account_id")
    p.add_argument("--operate", required=True)

    p = sub.add_parser("status")
    p.add_argument("account_id")

    p = sub.add_parser("ensure-connected")
    p.add_argument("account_id")

    p = sub.add_parser("stop-session")
    p.add_argument("account_id")

    p = sub.add_parser("keepalive-tick")
    p.add_argument("account_id")

    p = sub.add_parser("refresh-session")
    p.add_argument("account_id")

    p = sub.add_parser("trust-devices")
    p.add_argument("account_id")

    p = sub.add_parser("trust-device-delete")
    p.add_argument("account_id")
    p.add_argument("--device-uid", required=True)
    p.add_argument("--allow-current", action="store_true")

    p = sub.add_parser("update-account")
    p.add_argument("account_id")
    p.add_argument("--mode", default="")
    p.add_argument("--interval", default="")
    p.add_argument("--auth-type", default="")

    p = sub.add_parser("logout")
    p.add_argument("account_id")

    args = parser.parse_args()
    try:
        if args.cmd in {"password-login", "sms-login", "trust-device", "two-factor"}:
            auth = json.load(sys.stdin)
            args.password = auth.get("password", "")
            args.code = auth.get("code", "")
            if args.cmd != "password-login" and not args.code:
                out(False, message="缺少验证码")
                return 1
        {
            "init-account": cmd_init_account,
            "password-login": cmd_password_login,
            "send-sms": cmd_send_sms,
            "sms-login": cmd_sms_login,
            "trust-device": cmd_trust_device,
            "two-factor": cmd_two_factor,
            "discover": cmd_discover,
            "select-machine": cmd_select_machine,
            "operate": cmd_operate,
            "status": cmd_status,
            "ensure-connected": cmd_ensure_connected,
            "stop-session": cmd_stop_session,
            "keepalive-tick": cmd_keepalive_tick,
            "refresh-session": cmd_refresh_session,
            "trust-devices": cmd_trust_devices,
            "trust-device-delete": cmd_trust_device_delete,
            "update-account": cmd_update_account,
            "logout": cmd_logout,
        }[args.cmd](args)
        return 0
    except IncompleteRuntime as exc:
        _runtime_unavailable(exc)
        return 1
    except (RequestException, TimeoutError, ConnectionError) as exc:
        if args.cmd in {"password-login", "sms-login", "trust-device", "two-factor"}:
            _login_unconfirmed()
        else:
            out(False, message=_safe_error(exc))
        return 1
    except Exception as exc:
        out(False, message=_safe_error(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
