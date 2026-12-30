from __future__ import annotations

import time
import uuid
import json
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from .builders import (
    LOGIN_STATUS_ONLINE,
    MACHINE_CONNECT_PATH,
    RECORD_DEVICE_INFO_PATH,
    UPDATE_SESSION_STATUS_PATH,
    connect_item,
    machine_connect_payload,
    record_device_info_payload,
    session_status_payload,
)
from .models import AccountConfig, DeviceProfile, SessionState
from .redaction import redact
from .service import AuthenticationRequired, ProtocolError, acknowledged, require_authorized


class Transport(Protocol):
    def post(self, path: str, data: dict): ...


@dataclass
class RunnerResult:
    connected: bool
    connect_id: str | None
    preconnect: Any | None = None


class RunnerProtocolError(RuntimeError):
    def __init__(self, message: str, response: Any | None = None):
        super().__init__(message)
        self.response = response


def _check_report(response: Any) -> None:
    require_authorized(response)
    if not acknowledged(response):
        raise ProtocolError("云端未确认会话上报")


class CloudPcRunner:
    def __init__(
        self,
        transport: Transport,
        account: AccountConfig,
        state: SessionState,
        device: DeviceProfile | None = None,
        *,
        pre_connect: Callable[[], Any] | None = None,
        require_connect_id: bool = True,
    ):
        self.transport = transport
        self.account = account
        self.state = state
        self.device = device
        self.pre_connect = pre_connect
        self.require_connect_id = require_connect_id
        self.last_preconnect: Any | None = None

    def connect_once(self) -> RunnerResult:
        # APK generates a fresh Uuid.v4 for every recordMachineConnectInfo call.
        self.state.client_connect_id = str(uuid.uuid4())
        if self.device is not None:
            record_resp = self.transport.post(RECORD_DEVICE_INFO_PATH, record_device_info_payload(self.state, self.device)).response
            require_authorized(record_resp)
            if not acknowledged(record_resp):
                raise RunnerProtocolError("设备信息登记失败")
            login_uid = _find_nested_value(record_resp, "loginUid")
            if login_uid not in (None, ""):
                self.state.server_login_uid = str(login_uid)
            interval_time = _find_nested_value(record_resp, "intervalTime")
            if interval_time not in (None, ""):
                try:
                    parsed = int(interval_time)
                    if parsed > 0:
                        self.state.session_interval_sec = max(30, min(3600, parsed))
                except (TypeError, ValueError):
                    pass
            reported = self.transport.post(
                UPDATE_SESSION_STATUS_PATH,
                session_status_payload(
                    connect_status_items=[],
                    login_status=LOGIN_STATUS_ONLINE,
                    login_uid=self.state.server_login_uid,
                    state=self.state,
                    device=self.device,
                ),
            )
            _check_report(reported.response)
            self.state.last_login_heartbeat_at = time.time()
        self.last_preconnect = self.pre_connect() if self.pre_connect else None
        if isinstance(self.last_preconnect, dict):
            result = self.last_preconnect.get("desktopSession") or {}
            if self.last_preconnect.get("error") or result.get("ok") is False:
                reason = result.get("reason") or self.last_preconnect.get("error") or "desktop session not ready"
                raise RunnerProtocolError(str(redact(reason))[:300])
        req = machine_connect_payload(
            machine_id=self.account.machine_id or "",
            machine_name=self.account.machine_name or "",
            status="success",
            state=self.state,
            device=self.device,
        )
        resp = self.transport.post(MACHINE_CONNECT_PATH, req).response
        require_authorized(resp)
        if not acknowledged(resp):
            raise RunnerProtocolError(_response_message(resp) or "machineConnect 失败")
        body = _response_body(resp)
        connect_id = (((body or {}).get("data") or {}).get("connectId") if isinstance(body, dict) else None)
        if not connect_id and isinstance(body, dict):
            connect_id = ((body.get("body") or {}).get("connectId") if isinstance(body.get("body"), dict) else body.get("connectId"))
        self.state.last_connect_id = connect_id
        if self.require_connect_id and not connect_id:
            msg = _response_message(resp) or "machineConnect 未返回 connectId"
            raise RunnerProtocolError(msg, resp)
        return RunnerResult(connected=bool(connect_id), connect_id=connect_id, preconnect=self.last_preconnect)

    def disconnect_once(self) -> None:
        if not self.state.last_connect_id:
            return
        req = session_status_payload(
            connect_status_items=[connect_item(self.state.last_connect_id, False)],
            login_status=LOGIN_STATUS_ONLINE,
            login_uid=self.state.server_login_uid,
            state=self.state,
            device=self.device,
        )
        _check_report(self.transport.post(UPDATE_SESSION_STATUS_PATH, req).response)
        self.state.last_connect_id = None
        self.state.client_connect_id = None

    def login_heartbeat_once(self) -> Any:
        """Non-desktop login session keepalive: recordDeviceInfo (once) + updateSessionStatus(loginStatus='0', connectList=[])."""
        if self.device is not None and not self.state.server_login_uid:
            record_resp = self.transport.post(
                RECORD_DEVICE_INFO_PATH,
                record_device_info_payload(self.state, self.device),
            ).response
            require_authorized(record_resp)
            if not acknowledged(record_resp):
                raise RunnerProtocolError("设备信息登记失败")
            login_uid = _find_nested_value(record_resp, "loginUid")
            if login_uid not in (None, ""):
                self.state.server_login_uid = str(login_uid)
            interval_time = _find_nested_value(record_resp, "intervalTime")
            if interval_time not in (None, ""):
                try:
                    parsed = int(interval_time)
                    if parsed > 0:
                        self.state.session_interval_sec = max(30, min(3600, parsed))
                except (TypeError, ValueError):
                    pass
        req = session_status_payload(
            connect_status_items=[],
            login_status=LOGIN_STATUS_ONLINE,
            login_uid=self.state.server_login_uid,
            state=self.state,
            device=self.device,
        )
        resp = self.transport.post(UPDATE_SESSION_STATUS_PATH, req).response
        _check_report(resp)
        self.state.last_login_heartbeat_at = time.time()
        return resp

    def login_only(self, loops: int = 1) -> None:
        i = 0
        failures = 0
        while loops == 0 or i < loops:
            try:
                self.login_heartbeat_once()
            except AuthenticationRequired:
                raise
            except Exception:
                failures = min(8, failures + 1)
            else:
                failures = 0
            finally:
                i += 1
            if loops == 0 or i < loops:
                backoff = min(600, 5 << (failures - 1)) if failures else 0
                cadence = max(5, self.account.interval_seconds, self.state.session_interval_sec or 0)
                time.sleep(max(cadence, backoff))

    def periodic(self, loops: int = 1) -> None:
        i = 0
        while loops == 0 or i < loops:
            try:
                if self.state.last_connect_id:
                    self.disconnect_once()  # a previous release was not acknowledged
                self.connect_once()
                self.disconnect_once()
            finally:
                i += 1
            if loops == 0 or i < loops:
                time.sleep(max(5, self.account.interval_seconds))

    def persistent(self, loops: int = 1) -> None:
        i = 0
        failures = 0
        while loops == 0 or i < loops:
            try:
                if self.state.last_connect_id:
                    # 已有活动连接时不重新 machineConnect，只按配置间隔上报保活。
                    req = session_status_payload(
                        connect_status_items=[connect_item(self.state.last_connect_id, True)],
                        login_status=LOGIN_STATUS_ONLINE,
                        login_uid=self.state.server_login_uid,
                        state=self.state,
                        device=self.device,
                    )
                    _check_report(self.transport.post(UPDATE_SESSION_STATUS_PATH, req).response)
                    self.state.last_login_heartbeat_at = time.time()
                else:
                    result = self.connect_once()
                    if result.connected:
                        req = session_status_payload(
                            connect_status_items=[connect_item(result.connect_id or "", True)],
                            login_status=LOGIN_STATUS_ONLINE,
                            login_uid=self.state.server_login_uid,
                            state=self.state,
                            device=self.device,
                        )
                        _check_report(self.transport.post(UPDATE_SESSION_STATUS_PATH, req).response)
                        self.state.last_login_heartbeat_at = time.time()
            except AuthenticationRequired:
                # End the CLI loop until the user completes a fresh login.
                raise
            except Exception as exc:
                # Network errors on an established status report do not
                # invalidate the registration. Keep pacing both failure paths.
                if not (self.state.last_connect_id and isinstance(exc, (OSError, ProtocolError))):
                    self.state.last_connect_id = None
                    self.state.client_connect_id = None
                failures = min(8, failures + 1)
            else:
                failures = 0
            finally:
                i += 1
            if loops == 0 or i < loops:
                backoff = min(600, 5 << (failures - 1)) if failures else 0
                time.sleep(max(5, self.account.interval_seconds, backoff))


def _response_body(resp):
    if isinstance(resp, str):
        try:
            return json.loads(resp)
        except Exception:
            return resp
    if isinstance(resp, dict):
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


def _find_nested_value(obj: Any, key: str) -> Any:
    if isinstance(obj, str):
        try:
            return _find_nested_value(json.loads(obj), key)
        except Exception:
            return None
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            found = _find_nested_value(v, key)
            if found not in (None, ""):
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = _find_nested_value(v, key)
            if found not in (None, ""):
                return found
    return None


def _response_message(resp: Any) -> str:
    if isinstance(resp, dict):
        raw = str(resp.get("errorMessage") or resp.get("message") or resp.get("msg") or "")
        # CEM may append the full request DTO to errorMessage; keep only the human reason.
        raw = raw.split("MachineConnectReqDto", 1)[0].strip()
        return str(redact(raw))
    return ""
