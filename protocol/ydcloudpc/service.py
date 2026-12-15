from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from .builders import (
    check_transfer_resource_payload,
    check_user_password_payload,
    check_verification_code_payload,
    LOGIN_VERIFY_PATH,
    MACHINE_CONNECT_PATH,
    RECORD_DEVICE_INFO_PATH,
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

    def __init__(self, message="请重新登录", *, allow_exchange=False):
        super().__init__(message)
        self.allow_exchange = allow_exchange


def auth_denied(response: Any) -> bool:
    if not isinstance(response, Mapping):
        return False
    if any(str(response.get(key, '')).strip() in ('401', '30002009') for key in ('errorCode', 'code')):
        return True
    message = response_message(response).lower().replace(' ', '')
    return any(x in message for x in ('token失效', 'ticket失效', 'token已失效', 'ticket已失效',
                                       'token过期', 'ticket过期', 'token已过期', 'ticket已过期',
                                       '登录已过期', '登录已失效', '登录状态失效', '登录状态已失效'))


def require_authorized(response: Any) -> None:
    if auth_denied(response):
        challenge = any(str(response.get(key, "")).strip() == "30002009" for key in ("errorCode", "code"))
        raise AuthenticationRequired("云账号登录已失效，请重新登录", allow_exchange=not challenge)


class DesktopUnavailable(RuntimeError):
    def __init__(self, action: str, message: str):
        super().__init__(message)
        self.action = action


def check_desktop_ready(response: Any, machine_id: str | None) -> None:
    """Use the bound machine only. A transitional resource overrides available."""
    require_authorized(response)
    if not is_ok(response):
        raise ProtocolError("云桌面状态查询失败")
    if not machine_id:
        raise DesktopUnavailable("machine_missing", "尚未选择云桌面")
    rows = [m for m in extract_machine_candidates(response) if str(m["machineId"]) == str(machine_id)]
    if not rows:
        raise DesktopUnavailable("machine_missing", "未找到绑定的云桌面，请检查资源绑定")
    flags = {str(m[key]).strip().lower() for m in rows
             for key in ("resourceStatus", "resourceStatusCn", "machineStatus")}
    if flags & {"onavailable", "onrestart", "starting", "restarting", "开机中", "重启中"}:
        raise DesktopUnavailable("power_starting", "云桌面正在启动，等待就绪")
    if flags & {"onshutdown", "stopping", "shuttingdown", "关机中"}:
        raise DesktopUnavailable("power_stopping", "云桌面正在关机")
    if flags & {"shutdown", "stopped", "poweredoff", "已关机"}:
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
    message: str = ""


class CloudPcProtocolClient:
    def __init__(self, transport, account: AccountConfig, device: DeviceProfile, state: SessionState):
        self.transport = transport
        self.account = account
        self.device = device
        self.state = state

    def _login_response(self, resp: Any, *, verification: bool = False) -> LoginResult:
        # Evaluate this attempt in isolation. A previous token cannot prove
        # that a new challenge or a failed verification succeeded.
        body = response_body(resp)
        body = body if isinstance(body, Mapping) else {}
        message = response_message(resp)
        code = str(resp.get("errorCode", "")) if isinstance(resp, Mapping) else ""
        issued = any(body.get(k) for k in ("accessToken", "token", "accessTicket", "ticket"))
        completed = verification and is_ok(resp) and issued
        trust = code == "30002009" or (not completed and (
            body.get("isCurrentDeviceTrustBeforeLogin") is False or "可信认证" in message))
        sms = bool(body.get("code") and body.get("refreshCode") and not issued)
        self.state.access_token = self.state.access_ticket = None
        self.state.last_login_response = None
        if trust or sms or is_ok(resp):
            self.state.code = self.state.refresh_code = None
            self._update_state_from_response(resp)
        if trust or sms:
            self.state.access_token = self.state.access_ticket = None
            self.state.last_login_response = None
        success = is_ok(resp) and not (trust or sms) and bool(self.state.access_token or self.state.access_ticket)
        return LoginResult(ok=success, state=self.state, raw=resp, need_sms=trust or sms,
                           need_trust=trust, message=message)

    def password_login(self, password: str) -> LoginResult:
        payload = password_login_payload(self.account.username, password, self.device)
        resp = self.transport.post(LOGIN_VERIFY_PATH, payload).response
        return self._login_response(resp)

    def send_sms(self, code_type: str = "login", mobile: str | None = None) -> Any:
        payload = send_verify_sms_payload(code_type, mobile or self.state.mobile or self.account.username, self.state)
        return self.transport.post(SEND_VERIFY_SMS_PATH, payload).response

    def sms_login(self, code: str, mobile: str | None = None) -> LoginResult:
        payload = sms_login_payload(mobile or self.account.username, code, self.device)
        resp = self.transport.post(VERIFY_SMS_PATH, payload).response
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
        resp = self.transport.post(VERIFY_TWO_FACTOR_SMS_PATH, payload).response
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
        resp = self.transport.post(TRUST_DEVICE_PATH, payload).response
        return self._login_response(resp, verification=True)

    def verify_access_ticket(self) -> Any:
        payload = {"accessTicket": self.state.access_ticket or ""}
        resp = self.transport.post(VERIFY_ACCESS_TICKET_PATH, payload).response
        if auth_denied(resp):
            self.state.access_token = self.state.access_ticket = None
            self.state.last_login_response = None
        elif is_ok(resp):
            self.state.access_token = None
            self._update_state_from_response(resp)
        return resp

    def require_session(self) -> None:
        if self.state.access_token:
            return
        if not self.state.access_ticket:
            raise AuthenticationRequired("请先完成云账号登录")
        resp = self.verify_access_ticket()
        require_authorized(resp)
        if not is_ok(resp):
            code = str(resp.get("errorCode") or resp.get("code") or "") if isinstance(resp, Mapping) else ""
            if code and not code.startswith("5") and code != "429":
                self.state.access_ticket = None
                raise AuthenticationRequired("凭据无效，请重新登录")
            raise ProtocolError("登录凭据换取失败")
        if not self.state.access_token:
            raise AuthenticationRequired("未获取有效登录凭据，请重新登录")

    def record_device_info(self) -> Any:
        payload = record_device_info_payload(self.state, self.device)
        resp = self.transport.post(RECORD_DEVICE_INFO_PATH, payload).response
        require_authorized(resp)
        if not is_ok(resp):
            raise ProtocolError("设备登记失败")
        self._update_state_from_response(resp)
        login_uid = find_nested_value(resp, "loginUid")
        if login_uid not in (None, ""):
            self.state.server_login_uid = str(login_uid)
        return resp

    def update_session_status(
        self,
        *,
        login_status: str = "1",
        connect_status_items: Iterable[dict[str, Any]] | None = None,
        login_uid: str | None = None,
    ) -> Any:
        payload = session_status_payload(
            connect_status_items=connect_status_items or [],
            login_status=login_status,
            login_uid=login_uid or self.state.server_login_uid or "",
            state=self.state,
        )
        return self.transport.post(UPDATE_SESSION_STATUS_PATH, payload).response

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
        if not is_ok(resp):
            raise ProtocolError("云桌面登记失败")
        connect_id = find_nested_value(resp, "connectId")
        if connect_id not in (None, ""):
            self.state.last_connect_id = str(connect_id)
        return resp

    def login_user_info(self) -> Any:
        payload = {"accessToken": self.state.access_token or "", "deviceUid": self.device.device_uid}
        resp = self.transport.post(GET_LOGIN_USER_INFO_PATH, payload).response
        if is_ok(resp):
            self._update_state_from_response(resp)
        return resp

    def get_desktop_status(self, *, instance_ids: Iterable[str] | None = None, resource_pool_uids: Iterable[str] | None = None) -> Any:
        payload = {
            "accessToken": self.state.access_token or "",
            "instanceIdList": list(instance_ids) if instance_ids else None,
            "resourcePoolUidList": list(resource_pool_uids) if resource_pool_uids else None,
        }
        return self.transport.post(GET_DESKTOP_STATUS_PATH, payload).response

    def get_device_info(self, all_company: bool = True, version: str = "1.0.0") -> Any:
        payload = {"accessToken": self.state.access_token or "", "allCompany": all_company, "version": version}
        return self.transport.post(GET_DEVICE_INFO_PATH, payload).response

    def get_user_device_policy_v2(self, *, machine_ids: Iterable[str] | None = None, resource_pool_uids: Iterable[str] | None = None) -> Any:
        payload = {
            "accessToken": self.state.access_token or "",
            "machineIds": list(machine_ids) if machine_ids else None,
            "resourcePoolUidList": list(resource_pool_uids) if resource_pool_uids else None,
        }
        return self.transport.post(GET_USER_DEVICE_POLICY_V2_PATH, payload).response

    def occupied_resource_pool(self, resource_pool_uid: str) -> Any:
        payload = {"accessToken": self.state.access_token or "", "resourcePoolUid": resource_pool_uid}
        return self.transport.post(OCCUPIED_RESOURCE_POOL_PATH, payload).response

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
        return self.transport.post(RESOURCE_OPERATE_PATH, payload).response

    def check_user_password(self, password: str) -> Any:
        """重装/敏感操作前的密码二次认证。"""
        payload = check_user_password_payload(password, self.state)
        return self.transport.post(CHECK_USER_PASSWORD_PATH, payload).response

    def check_verification_code(self, code: str, code_type: str, mobile: str | None = None) -> Any:
        """重装/迁移等敏感操作前的短信二次认证。"""
        payload = check_verification_code_payload(
            code=code,
            code_type=code_type,
            mobile=mobile or self.state.mobile or self.account.username,
            state=self.state,
        )
        return self.transport.post(CHECK_VERIFICATION_CODE_PATH, payload).response

    def check_transfer_resource(self, instance_id: str | None = None) -> Any:
        payload = check_transfer_resource_payload(self._require_instance_id(instance_id), self.state)
        return self.transport.post(CHECK_TRANSFER_RESOURCE_PATH, payload).response

    def get_transfer_pool_list(self, instance_id: str | None = None) -> Any:
        payload = transfer_pool_list_payload(self._require_instance_id(instance_id), self.state)
        return self.transport.post(GET_TRANSFER_POOL_LIST_PATH, payload).response

    def transfer_resource(self, region: str, instance_id: str | None = None) -> Any:
        payload = transfer_resource_payload(self._require_instance_id(instance_id), region, self.state, self.device)
        return self.transport.post(TRANSFER_RESOURCE_PATH, payload).response

    def set_shutdown_time(self, shutdown_time: int, instance_id: str | None = None) -> Any:
        payload = set_shutdown_time_payload(self._require_instance_id(instance_id), shutdown_time, self.state)
        return self.transport.post(SET_SHUTDOWN_TIME_PATH, payload).response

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
            if is_ok(resp):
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

    def _update_state_from_response(self, resp: Any) -> None:
        body = response_body(resp)
        if not isinstance(body, dict):
            return
        self.state.last_login_response = resp if any(k in body for k in ("accessToken", "accessTicket", "mobile", "code", "refreshCode")) else self.state.last_login_response
        for attr, keys in {
            "access_token": ("accessToken", "token"),
            "access_ticket": ("accessTicket", "ticket"),
            "code": ("code",),
            "refresh_code": ("refreshCode",),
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


def is_ok(resp: Any) -> bool:
    if not isinstance(resp, Mapping):
        return False
    error_code = str(resp.get("errorCode", "")).lower()
    code = str(resp.get("code", "")).lower()
    # CEM often keeps state=OK for business errors; an explicit non-success errorCode wins.
    if error_code and error_code not in {"0", "200", "success"}:
        return False
    if code and code not in {"0", "200", "success"}:
        return False
    state = str(resp.get("state", "")).lower()
    return state in {"ok", "success", "true", "200"} or error_code in {"0", "200", "success"} or code in {"0", "200", "success"}


def response_message(resp: Any) -> str:
    if isinstance(resp, Mapping):
        return str(resp.get("errorMessage") or resp.get("message") or resp.get("msg") or "")
    return ""


def extract_machine_candidates(obj: Any) -> list[dict[str, Any]]:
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
                    "machineId": x.get("machineId") or x.get("id") or "",
                    "machineName": x.get("machineName") or x.get("name") or x.get("desktopName") or "",
                    "instanceId": x.get("instanceId") or "",
                    "resourcePoolUid": x.get("resourcePoolUid") or x.get("resourcePoolId") or "",
                    "resourceStatus": x.get("resourceStatus") or x.get("status") or "",
                    "machineStatus": x.get("machineStatus") or "",
                    "resourceStatusCn": x.get("resourceStatusCn") or "",
                })
            for v in x.values():
                walk(v)

    walk(obj)
    return out
