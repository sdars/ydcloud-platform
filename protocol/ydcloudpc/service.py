from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .builders import (
    check_transfer_resource_payload,
    check_user_password_payload,
    check_verification_code_payload,
    delete_trust_device_payload,
    DELETE_TRUST_DEVICE_PATH,
    get_trust_device_list_payload,
    GET_TRUST_DEVICE_LIST_PATH,
    LOGIN_STATUS_LOGOUT,
    LOGIN_STATUS_ONLINE,
    LOGIN_VERIFY_PATH,
    logout_payload,
    MACHINE_CONNECT_PATH,
    merge_common_params,
    RECORD_DEVICE_INFO_PATH,
    TRUST_OR_TEMPORARY_DEVICE_PATH,
    UPDATE_SESSION_STATUS_PATH,
    connect_item,
    machine_connect_payload,
    record_device_info_payload,
    resource_operate_payload,
    SEND_VERIFY_SMS_PATH,
    TRUST_DEVICE_PATH,
    VERIFY_SMS_PATH,
    VERIFY_TWO_FACTOR_SMS_PATH,
    password_login_payload,
    session_status_payload,
    send_verify_sms_payload,
    sms_login_payload,
    set_shutdown_time_payload,
    transfer_pool_list_payload,
    transfer_resource_payload,
    trust_or_temporary_device_payload,
    verify_access_ticket_payload,
    verify_two_factor_sms_payload,
)
from .models import AccountConfig, DeviceProfile, SessionState

GET_DESKTOP_STATUS_PATH = "/api/cem/gateway/outer/cem-webapi/user/getDesktopStatus"
GET_USER_DEVICE_POLICY_V2_PATH = "/api/cem/gateway/outer/cem-webapi/user/getUserDevicePolicy/v2"
OCCUPIED_RESOURCE_POOL_PATH = "/api/cem/gateway/outer/cem-webapi/resource/occupiedResourcePool"
GET_LOGIN_USER_INFO_PATH = "/api/cem/gateway/outer/cem-webapi/user/getLoginUserInfo"
GET_DEVICE_INFO_PATH = "/api/cem/gateway/outer/cem-webapi/user/getDeviceInfo"
VERIFY_ACCESS_TICKET_PATH = "/api/cem/gateway/outer/cem-webapi/login/verifyAccessTicket"
LOGOUT_PATH = "/api/cem/gateway/outer/cem-webapi/login/logout"
RESOURCE_OPERATE_PATH = "/api/cem/gateway/outer/cem-webapi/resource/operate"
CHECK_USER_PASSWORD_PATH = "/api/cem/gateway/outer/cem-webapi/user/checkUserPassword"
CHECK_VERIFICATION_CODE_PATH = "/api/cem/gateway/outer/cem-webapi/user/checkVerificationCode"
CHECK_TRANSFER_RESOURCE_PATH = "/api/cem/gateway/outer/cem-webapi/resource/checkTransferResource"
GET_TRANSFER_POOL_LIST_PATH = "/api/cem/gateway/outer/cem-webapi/resource/getTransferPoolList"
TRANSFER_RESOURCE_PATH = "/api/cem/gateway/outer/cem-webapi/resource/transferResource"
SET_SHUTDOWN_TIME_PATH = "/api/cem/gateway/outer/cem-webapi/user/setShutDownTime"


class AuthenticationRequired(RuntimeError):
    """The provider explicitly rejected the current authentication."""

    def __init__(self, message="请重新登录", *, allow_exchange=False, reason="login_required"):
        super().__init__(message)
        self.allow_exchange = allow_exchange
        self.reason = reason


def _temporary_code(code: str) -> bool:
    return code in {"408", "429"} or (len(code) == 3 and code.isdigit() and code.startswith("5"))


def auth_reason(response: Any) -> str:
    """Return only a fixed reason code; never copy provider text into diagnostics."""
    if not isinstance(response, Mapping):
        return ""
    body = response_body(response)
    body = body if isinstance(body, Mapping) else {}
    codes = {str(obj.get(k) or "").strip() for obj in (response, body) for k in ("errorCode", "code")}
    message = response_message(response)
    if body is not response:
        message += " " + response_message(body)
    message = message.lower().replace(" ", "")
    issued = bool(_credential(body, "accessToken", "token", "accessTicket", "ticket")) and acknowledged(response)
    # An explicit challenge overrides expiry, even in an HTTP 401. A historical
    # before-login flag alone does not revoke a successful issuance.
    if ("30002009" in codes or any(obj.get("needTrust") is True for obj in (response, body))
            or (not issued and any(k in message for k in ("可信认证", "可信设备验证")))):
        return "trust"
    if "403" in codes or any(k in message for k in (
        "异地登录", "其他设备登录", "强制下线", "禁止登录", "禁止访问", "账号锁定", "账号冻结",
        "账号停用", "账号已锁定", "账号已冻结", "账号已停用", "forbidden", "accessdenied",
    )):
        return "blocked"
    # A historical flag or a challenge-shaped body on a throttled/outage
    # response cannot establish a new challenge. Explicit denials still win.
    if (_temporary_code(response_error_code(response)) and "401" not in codes
            and not any(obj.get("needSms") is True for obj in (response, body))):
        return ""
    if not issued and body.get("isCurrentDeviceTrustBeforeLogin") is False:
        return "trust"
    if (any(obj.get("needSms") is True for obj in (response, body))
            or (not issued and body.get("code") and body.get("refreshCode"))
            or (not issued and any(k in message for k in ("二次验证", "双因子", "短信验证", "验证码登录", "mfa", "two-factor")))):
        return "sms"
    if "401" in codes and codes - {"", "0", "200", "401", "success"}:
        return "blocked"
    if any(code == "429" or (len(code) == 3 and code.startswith("5")) for code in codes):
        return ""  # transient failure, not evidence that a credential was revoked
    for key in ("ticket", "token"):
        if any(key + suffix in message for suffix in ("失效", "已失效", "过期", "已过期", "无效", "expired")):
            return key + "_invalid"
    if any(k in message for k in ("登录已过期", "登录已失效", "登录状态失效", "登录状态已失效")):
        return "login_invalid"
    if "401" in codes:
        # A bare business 401 is a denial, not proof of a time limit.
        return "blocked" if message else "unauthorized"
    return ""


def credential_shape(value: str) -> tuple[str, str, str]:
    """Return (scheme, issuer_uid, suffix) without persisting the secret."""
    text = str(value or "").strip()
    if not text:
        return "", "", ""
    parts = text.split(":")
    scheme = parts[0] if len(parts) >= 3 else "opaque"
    issuer = parts[1] if len(parts) >= 3 and parts[1].isdigit() else ""
    # Do not echo a visible substring of the bearer value. A short non-
    # reversible reference is enough to distinguish two issuances in the UI.
    suffix = credential_fingerprint(text)[-8:]
    return scheme[:16], issuer[:32], suffix


def credential_fingerprint(value: str) -> str:
    """Short hash, enough to compare two credentials without revealing them."""
    text = str(value or "")
    if not text:
        return ""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def credential_components(value: str) -> dict[str, Any]:
    """Decode the non-secret claims of a JWT-shaped CEM accessToken.

    The mobile client treats accessToken as an opaque bearer value. For
    diagnostics we may inspect its public claims, but the signature, raw
    token and issuer-specific private material are never persisted.
    """
    text = str(value or "").strip()
    out: dict[str, Any] = {}
    parts = text.split(".")
    if len(parts) != 3 or not all(parts):
        return out
    try:
        import base64

        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (ValueError, UnicodeError, json.JSONDecodeError):
        return out
    if not isinstance(claims, dict):
        return out
    for key in ("iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "client_id",
                "token_type", "uid", "userId", "tenantId", "userName", "mobile"):
        item = claims.get(key)
        if isinstance(item, str):
            out[key] = item[:120]
        elif isinstance(item, (int, float, bool)):
            out[key] = item
        elif isinstance(item, list) and len(str(item)) <= 200:
            out[key] = item
    if isinstance(out.get("exp"), (int, float)) and isinstance(out.get("iat"), (int, float)):
        out["lifetime_sec"] = int(out["exp"] - out["iat"])
    return out


def _credential(body: Mapping[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = body.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def auth_denied(response: Any) -> bool:
    return bool(auth_reason(response))


def require_authorized(response: Any) -> None:
    decision = auth_reason(response)
    if decision in {"token_invalid", "ticket_invalid", "login_invalid", "unauthorized"}:
        raise AuthenticationRequired("云端拒绝当前登录凭据", allow_exchange=True, reason=decision)
    if decision:
        raise AuthenticationRequired("云端要求人工验证或拒绝访问，请检查账号权限", reason=decision)


class DesktopUnavailable(RuntimeError):
    def __init__(self, action: str, message: str):
        super().__init__(message)
        self.action = action


POWER_OFF = {"shutdown", "stopped", "poweredoff", "已关机"}


def _power_flags(rows):
    return {str(m[key]).strip().lower().replace("_", "").replace("-", "") for m in rows
            for key in ("resourceStatus", "resourceStatusCn", "machineStatus") if str(m[key]).strip()}


def acknowledged(response: Any) -> bool:
    """An outer success cannot override an explicit negative result."""
    if not is_ok(response):
        return False
    for envelope in (response, response_body(response)):
        if envelope is False:
            return False
        if not isinstance(envelope, Mapping):
            continue
        if str(envelope.get("success", "")).strip().lower() in {"false", "0"}:
            return False
        if str(envelope.get("state", "")).strip().lower() in {"error", "exception", "failed", "false"}:
            return False
    return True


def power_response_ok(response: Any) -> bool:
    return acknowledged(response) and not auth_denied(response)


def confirmed_off(response: Any, account: AccountConfig) -> bool:
    """Display hints may be permissive. Power changes require explicit, consistent evidence."""
    if not account.machine_id or account.resource_pool_uid or not power_response_ok(response):
        return False
    rows = [m for m in extract_machine_candidates(response, explicit_power=True)
            if str(m["machineId"]) == str(account.machine_id)]
    if len(rows) != 1 or rows[0]["resourcePoolUid"]:
        return False
    if account.instance_id and str(rows[0]["instanceId"]) != str(account.instance_id):
        return False
    flags = _power_flags(rows)
    return bool(flags) and flags.issubset(POWER_OFF)


def check_desktop_ready(response: Any, machine_id: str | None) -> None:
    """Use the bound machine only. A transitional resource overrides available."""
    require_authorized(response)
    if not acknowledged(response):
        raise ProtocolError("云桌面状态查询失败")
    if not machine_id:
        raise DesktopUnavailable("machine_missing", "尚未选择云桌面")
    rows = [m for m in extract_machine_candidates(response) if str(m["machineId"]) == str(machine_id)]
    if not rows:
        raise DesktopUnavailable("machine_missing", "未找到绑定的云桌面，请检查资源绑定")
    flags = _power_flags(rows)
    if flags & {"onavailable", "onrestart", "starting", "restarting", "开机中", "重启中"}:
        raise DesktopUnavailable("power_starting", "云桌面正在启动，等待就绪")
    if flags & {"onshutdown", "stopping", "shuttingdown", "关机中"}:
        raise DesktopUnavailable("power_stopping", "云桌面正在关机")
    if flags & POWER_OFF:
        raise DesktopUnavailable("powered_off", "云桌面已关机，请确认后手动开机")


def selected_machine(machines: list[dict[str, Any]], machine_id: str | None):
    return next((m for m in machines if m.get("machineId") and
                 (not machine_id or str(m["machineId"]) == str(machine_id))), None)


class ProtocolError(RuntimeError):
    def __init__(self, message: str, response: Any | None = None):
        super().__init__(message)
        self.response = response


@dataclass
class LoginResult:
    ok: bool
    state: SessionState
    raw: Any
    need_sms: bool = False
    need_trust: bool = False
    needs_trust_selection: bool = False
    message: str = ""
    temporary: bool = False


class CloudPcProtocolClient:
    def __init__(self, transport, account: AccountConfig, device: DeviceProfile, state: SessionState):
        self.transport = transport
        self.account = account
        self.device = device
        self.state = state
        # Request-scoped: a fresh client is built for every bridge operation.
        self.ticket_result = ""

    def _cem_post(self, path: str, payload: Mapping[str, Any]):
        return self.transport.post(path, merge_common_params(dict(payload), self.device))

    def _login_response(
        self,
        resp: Any,
        *,
        verification: bool = False,
        always_trust_selection: bool = False,
    ) -> LoginResult:
        # Evaluate this attempt in isolation. A previous token cannot prove
        # that a new challenge or a failed verification succeeded.
        body = response_body(resp)
        body = body if isinstance(body, Mapping) else {}
        message = response_message(resp)
        decision = auth_reason(resp)
        code = response_error_code(resp)
        # A failed transport or throttled login does not revoke an earlier
        # session. Do not install anything from the response, reuse the old
        # token as proof of success, or replay this interactive login.
        if not decision and _temporary_code(code):
            return LoginResult(False, self.state, None, message="登录服务暂不可用", temporary=True)
        # Password authentication may still require trust before a ticket can be used.
        trust = decision == "trust" or (
            not decision and not verification and body.get("isCurrentDeviceTrustBeforeLogin") is False
            and not (body.get("accessToken") or body.get("token"))
        )
        sms = decision == "sms"
        accepted = acknowledged(resp) and not (trust or decision)
        self._reset_ticket_retry()
        if accepted:
            self._accept_credentials(body)
        else:
            self.state.clear_credentials()
        if trust or sms or accepted:
            self.state.code = self.state.refresh_code = None
            self._update_state_from_response(resp, login=True)
        success = accepted and bool(self.state.access_token or self.state.access_ticket)
        prior_trusted = body.get("isCurrentDeviceTrustBeforeLogin")
        if success and prior_trusted is True:
            self.state.device_trusted = True
        needs_trust_selection = bool(
            success
            and self.state.access_ticket
            and not self.state.access_token
            and (prior_trusted is False or (always_trust_selection and prior_trusted is not True))
        )
        return LoginResult(
            ok=success,
            state=self.state,
            raw=resp,
            need_sms=trust or sms,
            need_trust=trust,
            needs_trust_selection=needs_trust_selection,
            message=message,
        )

    def password_login(self, password: str) -> LoginResult:
        payload = password_login_payload(self.account.username, password, self.device)
        resp = self._cem_post(LOGIN_VERIFY_PATH, payload).response
        return self._login_response(resp)

    def send_sms(self, code_type: str = "login", mobile: str | None = None) -> Any:
        payload = send_verify_sms_payload(code_type, mobile or self.state.mobile or self.account.username, self.state)
        return self._cem_post(SEND_VERIFY_SMS_PATH, payload).response

    def sms_login(self, code: str, mobile: str | None = None) -> LoginResult:
        payload = sms_login_payload(mobile or self.account.username, code, self.device)
        resp = self._cem_post(VERIFY_SMS_PATH, payload).response
        return self._login_response(resp, verification=True)

    def verify_two_factor_sms(self, code: str, password: str, mobile: str | None = None) -> LoginResult:
        payload = verify_two_factor_sms_payload(
            code=self.state.code or "",
            mobile=mobile or self.state.mobile or self.account.username,
            password=password,
            refresh_code=self.state.refresh_code or "",
            username=self.account.username,
            verification_code=code,
            device=self.device,
        )
        resp = self._cem_post(VERIFY_TWO_FACTOR_SMS_PATH, payload).response
        return self._login_response(resp, verification=True)

    def trust_device(self, verification_code: str, mobile: str | None = None) -> LoginResult:
        payload = {
            "accessToken": self.state.access_token or "",
            "mobile": mobile or self.state.mobile or self.account.username,
            "verificationCode": verification_code,
            "clientType": self.device.client_type,
            "deviceUid": self.device.device_uid,
            "deviceName": self.device.device_name,
            "code": self.state.code or "",
            "refreshCode": self.state.refresh_code or "",
            "loginUserName": self.account.username,
            "isNeedTemporaryDeviceSelection": True,
        }
        resp = self._cem_post(TRUST_DEVICE_PATH, payload).response
        return self._login_response(resp, verification=True, always_trust_selection=True)

    def trust_or_temporary_device(self, *, is_temporary: int = 0) -> Any:
        """Register current device as permanent trusted (0) or temporary (1) on CEM.

        Both official Android V3.5.8.v2 and Desktop UOS V3.7.6 call this step
        after trustDevice / verifySms returns an accessTicket with
        isCurrentDeviceTrustBeforeLogin=false and before verifyAccessTicket.
        """
        if not self.state.access_ticket:
            raise AuthenticationRequired("没有可用的登录票据", reason="missing_ticket")
        payload = trust_or_temporary_device_payload(
            self.state.access_ticket,
            self.device,
            is_temporary=is_temporary,
        )
        resp = self.transport.post(TRUST_OR_TEMPORARY_DEVICE_PATH, payload).response
        if acknowledged(resp) and not auth_denied(resp) and int(is_temporary) == 0:
            self.state.device_trusted = True
        return resp

    def _accept_credentials(self, body: Mapping[str, Any], *, exchange: bool = False) -> None:
        """Apply one accepted issuance. An echo is not evidence of a new ticket."""
        now = int(time.time())
        token = _credential(body, "accessToken", "token")
        ticket = _credential(body, "accessTicket", "ticket")
        # Never persist the raw credential in metadata. Keep only a stable
        # shape/fingerprint so operators can compare issuance without a dump.
        if token:
            self.state.token_scheme, self.state.token_uid, _ = credential_shape(token)
            self.state.token_fingerprint = credential_fingerprint(token)
            self.state.token_issued_at = float(now)
            self.state.token_claims = credential_components(token)
        if ticket:
            self.state.ticket_fingerprint = credential_fingerprint(ticket)
            self.state.ticket_claims = credential_components(ticket)
        self.state.last_login_response = None
        self.state.access_token = token
        self.state.token_received_at = now if token else 0
        self.state.ticket_rotation = ""
        if exchange:
            if not ticket:
                self.state.ticket_rotation = "not_returned"
            elif ticket == self.state.access_ticket:
                self.state.ticket_rotation = "unchanged"
            else:
                self.state.ticket_rotation = "rotated"
        # A separate login cannot inherit an omitted ticket. A successful
        # token-only exchange, on the other hand, keeps the original receipt.
        if ticket is None and not exchange:
            self.state.access_ticket = None
            self.state.ticket_received_at = 0
            self.state.ticket_fingerprint = ""
            self.state.ticket_claims = {}
        elif ticket and ticket != self.state.access_ticket:
            self.state.access_ticket = ticket
            self.state.ticket_received_at = now

    def _reset_ticket_retry(self) -> None:
        self.state.ticket_retry_at = 0.0
        self.state.ticket_fail_streak = 0

    def _defer_ticket(self, response=None) -> None:
        """Persist a deadline, never sleep inside the shared interpreter."""
        self.state.ticket_fail_streak = min(6, self.state.ticket_fail_streak + 1)
        delay = min(600, 30 << (self.state.ticket_fail_streak - 1))
        now = time.time()
        headers = getattr(response, "headers", None)
        hint = ""
        if isinstance(headers, Mapping):
            hint = next((str(v).strip() for k, v in headers.items() if k.lower() == "retry-after"), "")
        if hint.isdecimal() and len(hint) <= 9:
            delay = max(delay, int(hint))
        elif hint:
            from email.utils import parsedate_to_datetime
            try:
                delay = max(delay, parsedate_to_datetime(hint).timestamp() - now)
            except (ValueError, TypeError, OverflowError, OSError):
                pass
        self.state.ticket_retry_at = now + max(delay, self.account.interval_seconds)

    def verify_access_ticket(self) -> Any:
        if not self.state.access_ticket:
            self.ticket_result = "missing_ticket"
            raise AuthenticationRequired("没有可用的登录票据", reason=self.ticket_result)
        if self.state.ticket_retry_at > time.time():
            self.ticket_result = "backoff"
            raise ProtocolError("登录换票正在退避，等待后续调度")
        self.ticket_result = "unconfirmed"
        try:
            reply = self.transport.post(
                VERIFY_ACCESS_TICKET_PATH,
                verify_access_ticket_payload(self.state.access_ticket, self.device),
            )
        except (OSError, ValueError, ProtocolError) as exc:
            self._defer_ticket()
            raise ProtocolError("换票响应未确认，等待退避重试") from exc
        resp = reply.response
        reason = auth_reason(resp)
        if reason:
            self._reset_ticket_retry()
            self.ticket_result = reason
            self.state.clear_credentials()
        elif acknowledged(resp):
            self._reset_ticket_retry()
            body = response_body(resp)
            if not isinstance(body, Mapping) or not _credential(body, "accessToken", "token"):
                self.state.clear_credentials()
                self.ticket_result = "missing_token"
                raise AuthenticationRequired("换票响应缺少有效访问凭据，请手动确认登录", reason=self.ticket_result)
            self._accept_credentials(body, exchange=True)
            self.state.last_token_refresh_at = time.time()
            self._update_state_from_response(resp, login=True)
            # Backwards-compatible exchange result, not a ticket rotation claim.
            self.ticket_result = "renewed"
        else:
            code = response_error_code(resp)
            if code == "429":
                self.ticket_result = "rate_limited"
            elif (not code and not is_ok(resp)) or (len(code) == 3 and code.startswith("5")) or code == "408":
                self.ticket_result = "provider_error"
            else:
                self.ticket_result = "rejected"
                self.state.clear_credentials()
                self._reset_ticket_retry()
            if self.ticket_result in {"rate_limited", "provider_error"}:
                self._defer_ticket(reply)
        return resp

    def require_session(self) -> None:
        if self.state.access_token:
            return
        resp = self.verify_access_ticket()
        require_authorized(resp)
        if self.ticket_result == "rejected":
            raise AuthenticationRequired("换票被拒绝，请手动确认登录", reason=self.ticket_result)
        if not is_ok(resp):
            raise ProtocolError("登录票据换取暂不可用")

    def record_device_info(self) -> Any:
        payload = record_device_info_payload(self.state, self.device)
        resp = self.transport.post(RECORD_DEVICE_INFO_PATH, payload).response
        require_authorized(resp)
        if not acknowledged(resp):
            raise ProtocolError("设备登记失败")
        self._update_state_from_response(resp)
        login_uid = find_nested_value(resp, "loginUid")
        if login_uid not in (None, ""):
            self.state.server_login_uid = str(login_uid)
        interval_time = find_nested_value(resp, "intervalTime")
        if interval_time not in (None, ""):
            try:
                parsed = int(interval_time)
                if parsed > 0:
                    self.state.session_interval_sec = max(30, min(3600, parsed))
            except (TypeError, ValueError):
                pass
        return resp

    def update_session_status(
        self,
        *,
        login_status: str = LOGIN_STATUS_ONLINE,
        connect_status_items: Iterable[dict[str, Any]] | None = None,
        login_uid: str | None = None,
    ) -> Any:
        payload = session_status_payload(
            connect_status_items=connect_status_items or [],
            login_status=login_status,
            login_uid=login_uid or self.state.server_login_uid or "",
            state=self.state,
            device=self.device,
        )
        resp = self.transport.post(UPDATE_SESSION_STATUS_PATH, payload).response
        if login_status == LOGIN_STATUS_ONLINE and acknowledged(resp) and not auth_denied(resp):
            self.state.last_login_heartbeat_at = time.time()
        return resp

    def keepalive_login_session(
        self,
        *,
        ensure_record: bool = False,
        connect_status_items: Iterable[dict[str, Any]] | None = None,
    ) -> Any:
        """Non-cloud-desktop CEM login keepalive: recordDeviceInfo + updateSessionStatus(loginStatus='0')."""
        self.require_session()
        if ensure_record or not self.state.server_login_uid:
            self.record_device_info()
        resp = self.update_session_status(
            login_status=LOGIN_STATUS_ONLINE,
            connect_status_items=connect_status_items or [],
        )
        require_authorized(resp)
        if not acknowledged(resp):
            raise ProtocolError("云端未确认登录态保活上报")
        self.state.auth_refresh_pending = False
        return resp

    def refresh_access_token(self) -> Any:
        """Explicitly exchange accessTicket for a fresh accessToken via verifyAccessTicket."""
        resp = self.verify_access_ticket()
        require_authorized(resp)
        if self.ticket_result == "rejected":
            raise AuthenticationRequired("换票被拒绝，请手动确认登录", reason=self.ticket_result)
        if not is_ok(resp):
            raise ProtocolError("登录票据换取暂不可用")
        return resp

    def logout(self) -> Any:
        """Report CEM logout status ('1') and invoke /login/logout."""
        if self.state.last_connect_id or self.state.server_login_uid:
            items = [connect_item(self.state.last_connect_id, False)] if self.state.last_connect_id else []
            try:
                self.update_session_status(
                    login_status=LOGIN_STATUS_LOGOUT,
                    connect_status_items=items,
                )
            except Exception:
                pass
        if not self.state.access_token:
            return None
        return self.transport.post(LOGOUT_PATH, logout_payload(self.state, self.device)).response

    def get_trust_device_list(self) -> Any:
        return self.transport.post(
            GET_TRUST_DEVICE_LIST_PATH,
            get_trust_device_list_payload(self.state, self.device),
        ).response

    def delete_trust_device(self, device_uid: str) -> Any:
        return self.transport.post(
            DELETE_TRUST_DEVICE_PATH,
            delete_trust_device_payload(device_uid, self.state, self.device),
        ).response

    def machine_connect(self, status: str = "success", *, error_code: str | None = None, error_msg: str | None = None) -> Any:
        payload = machine_connect_payload(
            machine_id=self.account.machine_id or "",
            machine_name=self.account.machine_name or "",
            status=status,
            state=self.state,
            device=self.device,
            error_code=error_code,
            error_msg=error_msg,
        )
        resp = self.transport.post(MACHINE_CONNECT_PATH, payload).response
        require_authorized(resp)
        if not acknowledged(resp):
            raise ProtocolError("云桌面登记失败")
        connect_id = find_nested_value(resp, "connectId")
        if connect_id not in (None, ""):
            self.state.last_connect_id = str(connect_id)
        return resp

    def login_user_info(self) -> Any:
        payload = {"accessToken": self.state.access_token or "", "deviceUid": self.device.device_uid}
        resp = self._cem_post(GET_LOGIN_USER_INFO_PATH, payload).response
        if acknowledged(resp):
            self._update_state_from_response(resp)
        return resp

    def get_desktop_status(self, *, instance_ids: Iterable[str] | None = None, resource_pool_uids: Iterable[str] | None = None) -> Any:
        payload = {
            "accessToken": self.state.access_token or "",
            "instanceIdList": list(instance_ids) if instance_ids else None,
            "resourcePoolUidList": list(resource_pool_uids) if resource_pool_uids else None,
        }
        return self._cem_post(GET_DESKTOP_STATUS_PATH, payload).response

    def get_device_info(self, all_company: bool = True, version: str = "1.0.0") -> Any:
        payload = {"accessToken": self.state.access_token or "", "allCompany": all_company, "version": version}
        return self._cem_post(GET_DEVICE_INFO_PATH, payload).response

    def get_user_device_policy_v2(self, *, machine_ids: Iterable[str] | None = None, resource_pool_uids: Iterable[str] | None = None) -> Any:
        payload = {
            "accessToken": self.state.access_token or "",
            "machineIds": list(machine_ids) if machine_ids else None,
            "resourcePoolUidList": list(resource_pool_uids) if resource_pool_uids else None,
        }
        return self._cem_post(GET_USER_DEVICE_POLICY_V2_PATH, payload).response

    def occupied_resource_pool(self, resource_pool_uid: str) -> Any:
        payload = {"accessToken": self.state.access_token or "", "resourcePoolUid": resource_pool_uid}
        return self._cem_post(OCCUPIED_RESOURCE_POOL_PATH, payload).response

    def resource_operate(self, operate: str, *, sdk_version: str = "3.5.4") -> Any:
        payload = resource_operate_payload(
            operate=operate,
            machine_id=self.account.machine_id or "",
            machine_name=self.account.machine_name or "",
            state=self.state,
            device=self.device,
            sdk_version=sdk_version,
            resource_pool_uid=self.account.resource_pool_uid,
        )
        return self._cem_post(RESOURCE_OPERATE_PATH, payload).response

    def check_user_password(self, password: str) -> Any:
        """重装/敏感操作前的密码二次认证。"""
        payload = check_user_password_payload(password, self.state)
        return self._cem_post(CHECK_USER_PASSWORD_PATH, payload).response

    def check_verification_code(self, code: str, code_type: str, mobile: str | None = None) -> Any:
        """重装/迁移等敏感操作前的短信二次认证。"""
        payload = check_verification_code_payload(
            code=code,
            code_type=code_type,
            mobile=mobile or self.state.mobile or self.account.username,
            state=self.state,
        )
        return self._cem_post(CHECK_VERIFICATION_CODE_PATH, payload).response

    def check_transfer_resource(self, instance_id: str | None = None) -> Any:
        payload = check_transfer_resource_payload(self._require_instance_id(instance_id), self.state)
        return self._cem_post(CHECK_TRANSFER_RESOURCE_PATH, payload).response

    def get_transfer_pool_list(self, instance_id: str | None = None) -> Any:
        payload = transfer_pool_list_payload(self._require_instance_id(instance_id), self.state)
        return self._cem_post(GET_TRANSFER_POOL_LIST_PATH, payload).response

    def transfer_resource(self, region: str, instance_id: str | None = None) -> Any:
        payload = transfer_resource_payload(self._require_instance_id(instance_id), region, self.state, self.device)
        return self._cem_post(TRANSFER_RESOURCE_PATH, payload).response

    def set_shutdown_time(self, shutdown_time: int, instance_id: str | None = None) -> Any:
        payload = set_shutdown_time_payload(self._require_instance_id(instance_id), shutdown_time, self.state)
        return self._cem_post(SET_SHUTDOWN_TIME_PATH, payload).response

    def _require_instance_id(self, instance_id: str | None = None) -> str:
        resolved = instance_id or self.account.instance_id or self.account.machine_id
        if not resolved:
            raise ValueError("缺少 instanceId：请先 select-machine --instance-id 或在命令中传 --instance-id")
        return resolved

    def discover_machines(self) -> list[dict[str, Any]]:
        """Best-effort machine extraction from account/session responses and desktop status API."""
        candidates: list[dict[str, Any]] = []
        received = False
        # Only current provider data may determine the selected desktop.
        for fetch in (self.get_device_info, self.get_desktop_status, self.login_user_info):
            resp = fetch()
            require_authorized(resp)
            if acknowledged(resp):
                received = True
                candidates.extend(extract_machine_candidates(resp))
        if not received:
            raise ProtocolError("云桌面资源查询失败")
        # Preserve order while de-duplicating by machineId/instanceId/resourcePoolUid.
        seen: set[tuple[str, str, str]] = set()
        out: list[dict[str, Any]] = []
        for item in candidates:
            key = (str(item.get("machineId") or ""), str(item.get("instanceId") or ""), str(item.get("resourcePoolUid") or ""))
            if key in seen or not any(key):
                continue
            seen.add(key)
            out.append(item)
        return out

    def _update_state_from_response(self, resp: Any, *, login: bool = False) -> None:
        body = response_body(resp)
        if not isinstance(body, dict):
            return
        # A resource or profile response can contain unrelated fields named
        # token, ticket or code. They must never overwrite login material.
        if login:
            self.state.last_login_response = None  # do not persist an extra copy of the response
            if body.get("code") and body.get("refreshCode"):
                self.state.code = str(body["code"])
                self.state.refresh_code = str(body["refreshCode"])
            # Preserve the provider's non-secret account/issuance fields so the
            # console can show the full token context without persisting raw
            # credentials. Whitelist keeps arbitrary response data out of state.
            meta = dict(self.state.auth_meta or {})
            for key in ("userName", "mobile", "ip", "isChangePassword", "autoLoginMaxDays",
                        "clientUserName", "userNameAndTentNameList",
                        "isCurrentDeviceTrustBeforeLogin", "userId", "userStatus",
                        "realNameStatus", "whiteTenant", "tenantId", "tenantName",
                        "loginTime", "lastLoginTime", "accountType", "orgId", "orgName",
                        "deviceLimit", "trustDeviceLimit"):
                if key in body:
                    value = body[key]
                    if isinstance(value, str):
                        value = value[:120]
                    elif isinstance(value, (list, dict)):
                        value = value if len(str(value)) <= 400 else None
                    if value is not None:
                        meta[key] = value
            self.state.auth_meta = meta
        for attr, keys in {
            "mobile": ("mobile", "phone"),
            "server_login_uid": ("loginUid",),
        }.items():
            val = first_present(body, keys)
            if val not in (None, ""):
                setattr(self.state, attr, str(val))


def response_body(resp: Any) -> Any:
    if isinstance(resp, str):
        try:
            return json.loads(resp)
        except Exception:
            return resp
    if isinstance(resp, Mapping):
        for key in ("body", "data", "result"):
            if key in resp:
                val = resp[key]
                if isinstance(val, str):
                    try:
                        return json.loads(val)
                    except Exception:
                        return val
                return val
    return resp


def first_present(data: Mapping[str, Any], keys: Iterable[str]) -> Any:
    for k in keys:
        if k in data:
            return data[k]
    return None


def find_nested_value(obj: Any, key: str) -> Any:
    if isinstance(obj, str):
        try:
            return find_nested_value(json.loads(obj), key)
        except Exception:
            return None
    if isinstance(obj, Mapping):
        if key in obj:
            return obj[key]
        for v in obj.values():
            found = find_nested_value(v, key)
            if found not in (None, ""):
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = find_nested_value(v, key)
            if found not in (None, ""):
                return found
    return None


_OK_CODES = {"0", "200", "success"}


def response_error_code(resp: Any) -> str:
    """Outer success must not hide an explicit error in a CEM envelope."""
    if not isinstance(resp, Mapping):
        return ""
    for key in ("errorCode", "code"):
        code = str(resp.get(key, "")).strip().lower()
        if code and code not in _OK_CODES:
            return code
    body = response_body(resp)
    if body is not resp and isinstance(body, Mapping):
        code = str(body.get("errorCode") or "").strip().lower()
        if code and code not in _OK_CODES:
            return code
        # A nested code can also be a login challenge. Never treat it as
        # an arbitrary error string or print it.
        code = str(body.get("code") or "").strip()
        if code in {"401", "403", "408", "429", "500", "502", "503", "504", "30002009"}:
            return code
    return ""


def is_ok(resp: Any) -> bool:
    if not isinstance(resp, Mapping) or response_error_code(resp):
        return False
    state = str(resp.get("state", "")).lower()
    if state in {"error", "exception", "failed", "false"}:
        return False
    return state in {"ok", "success", "true", "200"} or any(
        str(resp.get(key, "")).lower() in _OK_CODES for key in ("errorCode", "code")
    )


def response_message(resp: Any) -> str:
    if isinstance(resp, Mapping):
        return str(resp.get("errorMessage") or resp.get("message") or resp.get("msg") or "")
    return ""


def extract_machine_candidates(obj: Any, *, explicit_power: bool = False) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def walk(x: Any) -> None:
        if isinstance(x, str):
            try:
                walk(json.loads(x))
            except Exception:
                return
        elif isinstance(x, list):
            for i in x:
                walk(i)
        elif isinstance(x, dict):
            if any(k in x for k in ("machineId", "machineName", "instanceId", "resourcePoolUid")):
                out.append({
                    "machineId": x.get("machineId") or (None if explicit_power else x.get("id")) or "",
                    "machineName": x.get("machineName") or x.get("name") or x.get("desktopName") or "",
                    "instanceId": x.get("instanceId") or "",
                    "resourcePoolUid": x.get("resourcePoolUid") or x.get("resourcePoolId") or "",
                    "resourceStatus": x.get("resourceStatus") or (None if explicit_power else x.get("status")) or "",
                    "machineStatus": x.get("machineStatus") or "",
                    "resourceStatusCn": x.get("resourceStatusCn") or "",
                })
            for v in x.values():
                walk(v)

    walk(obj)
    return out
