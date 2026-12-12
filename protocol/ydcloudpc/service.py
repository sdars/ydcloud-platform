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

    def password_login(self, password: str) -> LoginResult:
        payload = password_login_payload(self.account.username, password, self.device)
        resp = self.transport.post(LOGIN_VERIFY_PATH, payload).response
        self._update_state_from_response(resp)
        body = response_body(resp)
        err_msg = response_message(resp)
        err_code = str(resp.get("errorCode", "")) if isinstance(resp, Mapping) else ""
        need_trust = bool((body or {}).get("isCurrentDeviceTrustBeforeLogin") is False or err_code == "30002009" or "可信认证" in err_msg)
        need_sms = bool(need_trust or ((body or {}).get("code") and (body or {}).get("refreshCode") and not self.state.access_token))
        return LoginResult(ok=is_ok(resp), state=self.state, raw=resp, need_sms=need_sms, need_trust=need_trust, message=response_message(resp))

    def send_sms(self, code_type: str = "login", mobile: str | None = None) -> Any:
        payload = send_verify_sms_payload(code_type, mobile or self.state.mobile or self.account.username, self.state)
        return self.transport.post(SEND_VERIFY_SMS_PATH, payload).response

    def sms_login(self, code: str, mobile: str | None = None) -> LoginResult:
        payload = sms_login_payload(mobile or self.account.username, code, self.device)
        resp = self.transport.post(VERIFY_SMS_PATH, payload).response
        self._update_state_from_response(resp)
        return LoginResult(ok=is_ok(resp), state=self.state, raw=resp, message=response_message(resp))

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
        self._update_state_from_response(resp)
        return LoginResult(ok=is_ok(resp), state=self.state, raw=resp, message=response_message(resp))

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
        self._update_state_from_response(resp)
        return LoginResult(ok=is_ok(resp), state=self.state, raw=resp, message=response_message(resp))

    def verify_access_ticket(self) -> Any:
        payload = {"accessTicket": self.state.access_ticket or ""}
        resp = self.transport.post(VERIFY_ACCESS_TICKET_PATH, payload).response
        self._update_state_from_response(resp)
        return resp

    def record_device_info(self) -> Any:
        payload = record_device_info_payload(self.state, self.device)
        resp = self.transport.post(RECORD_DEVICE_INFO_PATH, payload).response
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
        connect_id = find_nested_value(resp, "connectId")
        if connect_id not in (None, ""):
            self.state.last_connect_id = str(connect_id)
        return resp

    def login_user_info(self) -> Any:
        payload = {"accessToken": self.state.access_token or "", "deviceUid": self.device.device_uid}
        resp = self.transport.post(GET_LOGIN_USER_INFO_PATH, payload).response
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
        for resp in [self.state.last_login_response, self.login_user_info(), self.get_device_info(), self.get_desktop_status()]:
            candidates.extend(extract_machine_candidates(resp))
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
                })
            for v in x.values():
                walk(v)

    walk(obj)
    return out
