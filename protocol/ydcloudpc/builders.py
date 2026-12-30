from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from .crypto import get_utc8_time
from .models import DeviceProfile, SessionState


LOGIN_VERIFY_PATH = "/api/cem/gateway/outer/cem-webapi/login/verify"
VERIFY_SMS_PATH = "/api/cem/gateway/outer/cem-webapi/login/verifySms"
SEND_VERIFY_SMS_PATH = "/api/cem/gateway/outer/cem-webapi/login/sendVerifySms"
VERIFY_TWO_FACTOR_SMS_PATH = "/api/cem/gateway/outer/cem-webapi/login/verifyTwoFactorAuthSms"
TRUST_DEVICE_PATH = "/api/cem/gateway/outer/cem-webapi/login/trustDevice"
TRUST_OR_TEMPORARY_DEVICE_PATH = "/api/cem/gateway/outer/cem-webapi/login/trustOrTemporaryDevice"
GET_TRUST_DEVICE_LIST_PATH = "/api/cem/gateway/outer/cem-webapi/user/getTrustDeviceList"
DELETE_TRUST_DEVICE_PATH = "/api/cem/gateway/outer/cem-webapi/user/deleteTrustDevice"
RECORD_DEVICE_INFO_PATH = "/api/cem/gateway/outer/cem-webapi/login/recordDeviceInfo"
MACHINE_CONNECT_PATH = "/api/cem/gateway/outer/cem-webapi/session/machineConnect"
UPDATE_SESSION_STATUS_PATH = "/api/cem/gateway/outer/cem-webapi/session/updateSessionStatus"
BATCH_PUSH_LOGIN_QKK_PATH = "/api/cem/gateway/outer/cem-webapi/login/batchPushLoginQkk"
PUSH_CONNECT_EVENT_DATA_PATH = "/api/cem/gateway/outer/cem-webapi/machine/pushConnectEventData"

# Official CEM LoginStatusType wire values (verified in both Android V3.5.8.v2
# LoginStatusType.toString() and Linux Desktop UOS V3.7.6 loginUploadStatus):
#   "0" = logged in / online
#   "1" = logged out
#   "3" = silent / background
LOGIN_STATUS_ONLINE = "0"
LOGIN_STATUS_LOGOUT = "1"
LOGIN_STATUS_SILENT = "3"


def merge_common_params(payload: dict[str, Any], device: DeviceProfile | None) -> dict[str, Any]:
    """Mirror CemHttpClient.cemPost / EcloudHttpUtil.post by merging device context.

    Explicit fields in ``payload`` take precedence over ``device.common_params()``.
    """
    if device is None:
        return dict(payload)
    merged = device.common_params()
    merged.update(payload)
    return merged


MACHINE_OPERATE_ALIASES = {
    "shutdown": "shutdown",
    "poweroff": "shutdown",
    "power-off": "shutdown",
    "关机": "shutdown",
    "available": "available",
    "poweron": "available",
    "power-on": "available",
    "开机": "available",
    "restart": "restart",
    "reboot": "restart",
    "重启": "restart",
    "reload": "reload",
    "reinstall": "reload",
    "systemreload": "reload",
    "system-reload": "reload",
    "重装": "reload",
    "系统重装": "reload",
    "connect": "connect",
    "连接": "connect",
    "checkdetail": "checkDetail",
    "check-detail": "checkDetail",
    "详情": "checkDetail",
    "practicalfunction": "practicalFunction",
    "practical-function": "practicalFunction",
    "实用功能": "practicalFunction",
}


CODE_TYPE_ALIASES = {
    "active": "active",
    "login": "login",
    "forget": "forget",
    "trust": "trust",
    "trustdevice": "trust",
    "trust-device": "trust",
    "changecheck": "changeCheck",
    "change-check": "changeCheck",
    "change": "change",
    "unbind": "unbind",
    "reload": "reload",
    "twofactorauth": "twoFactorAuth",
    "two-factor-auth": "twoFactorAuth",
    "twofactor": "twoFactorAuth",
    "two-factor": "twoFactorAuth",
    "twofactorsauthentication": "twoFactorAuth",
    "transfer": "transfer",
}


def normalize_code_type(code_type: str) -> str:
    """Map APK enum names / CLI aliases to the wire value used by sendVerifySms."""
    raw = (code_type or "login").strip()
    key = raw.replace("_", "-").lower()
    compact = key.replace("-", "")
    return CODE_TYPE_ALIASES.get(key) or CODE_TYPE_ALIASES.get(compact) or raw


def normalize_machine_operate(operate: str) -> str:
    """Map Chinese/CLI aliases to APK MachineOperate wire values."""
    raw = (operate or "").strip()
    key = raw.replace("_", "-").lower()
    compact = key.replace("-", "")
    return MACHINE_OPERATE_ALIASES.get(raw) or MACHINE_OPERATE_ALIASES.get(key) or MACHINE_OPERATE_ALIASES.get(compact) or raw


def password_login_payload(username: str, password: str, device: DeviceProfile, now: datetime | None = None) -> dict[str, Any]:
    return {
        "username": username,
        "password": password,
        "deviceName": device.device_name,
        "timestamp": get_utc8_time(now),
        "clientType": device.client_type,
        "deviceUid": device.device_uid,
        "clientVersion": device.client_version,
        "deviceSystem": device.device_system or f"{device.operating_system}_{device.operating_version}",
        "companyCode": "ECloud",
        "deviceType": device.device_type,
        "deviceModel": device.device_model,
        "clientNeedTwoFactor": True,
    }


def sms_login_payload(mobile: str, verification_code: str, device: DeviceProfile) -> dict[str, Any]:
    return {
        "mobile": mobile,
        "verificationCode": verification_code,
        "clientType": device.client_type,
        "deviceUid": device.device_uid,
        "deviceName": device.device_name,
        "deviceSystem": device.device_system or f"{device.operating_system}_{device.operating_version}",
        "clientVersion": device.client_version,
        "deviceModel": device.device_model,
        "isNeedTemporaryDeviceSelection": True,
    }


def send_verify_sms_payload(code_type: str, mobile: str, state: SessionState) -> dict[str, Any]:
    normalized = normalize_code_type(code_type)
    # Flutter keeps a global accessToken static. On the login screen it is empty.
    # Reusing a stale logged-in token for a fresh SMS login makes CEM return
    # token失效, so login/trust/twoFactorAuth SMS requests intentionally do not
    # inherit persisted session tokens. Token-bound post-login flows can still
    # add it here if a newly observed endpoint requires it.
    access_token = "" if normalized in {"login", "trust", "twoFactorAuth"} else (state.access_token or "")
    return {
        "mobile": mobile,
        "codeType": normalized,
        "accessToken": access_token,
    }


def verify_two_factor_sms_payload(
    code: str,
    mobile: str,
    password: str,
    refresh_code: str,
    username: str,
    verification_code: str,
    device: DeviceProfile,
) -> dict[str, Any]:
    return {
        "mobile": mobile,
        "userName": username,
        "verificationCode": verification_code,
        "password": password,
        "deviceSystem": device.device_system or f"{device.operating_system}_{device.operating_version}",
        "source": None,
        "code": code,
        "refreshCode": refresh_code,
    }


def check_user_password_payload(password: str, state: SessionState) -> dict[str, Any]:
    return {
        "accessToken": state.access_token or "",
        "password": password,
    }


def check_verification_code_payload(code: str, code_type: str, mobile: str, state: SessionState) -> dict[str, Any]:
    return {
        "mobile": mobile,
        "accessToken": state.access_token or "",
        "verificationCode": code,
        "codeType": normalize_code_type(code_type),
    }


def record_device_info_payload(state: SessionState, device: DeviceProfile) -> dict[str, Any]:
    """Payload used by APK DataReport.recordDeviceInfo before session status reporting."""
    return {
        "accessToken": state.access_token or "",
        "deviceUid": device.device_uid,
        "clientType": device.client_type,
        "deviceSystem": device.device_system or f"{device.operating_system}_{device.operating_version}",
        "clientVersion": device.client_version,
        "deviceModel": device.device_model,
        "ipAddress": device.ip_address,
        "macAddress": device.mac_address,
        "deviceCompany": device.device_company,
        "processor": device.processor,
        "ram": device.ram,
        "diskUsed": device.disk_used,
        "diskTotal": device.disk_total,
        "operatingSystem": device.operating_system,
        "operatingVersion": device.operating_version,
        "deviceType": device.device_type,
        "companyCode": device.company_code,
        "deviceName": device.device_name,
        "clientLoginUid": state.client_login_uid,
    }


def machine_connect_payload(
    *,
    machine_id: str,
    machine_name: str,
    status: str,
    state: SessionState,
    device: DeviceProfile | None = None,
    error_code: str | None = None,
    error_msg: str | None = None,
) -> dict[str, Any]:
    payload = {
        "ticket": state.access_ticket or "",
        "accessToken": state.access_token or "",
        "machineId": machine_id,
        "machineName": machine_name,
        "status": status,  # APK enum: success / fail / ""
        "flag": True,
        "errorCode": error_code,
        "errorMsg": error_msg,
        "clientConnectId": state.client_connect_id or "",
        "clientLoginUid": state.client_login_uid,
    }
    # The Dart call site only constructs the explicit fields above, but the CEM
    # HTTP stack/server-side BaseClientContext expects common device parameters
    # on machineConnect as well; without them it returns “设备信息为空”.
    if device is not None:
        payload.update(device.common_params())
        payload["deviceSystem"] = device.device_system or f"{device.operating_system}_{device.operating_version}"
    return payload


def resource_operate_payload(
    *,
    operate: str,
    machine_id: str,
    machine_name: str,
    state: SessionState,
    device: DeviceProfile,
    sdk_version: str = "3.5.4",
    resource_pool_uid: str | None = None,
) -> dict[str, Any]:
    operate = normalize_machine_operate(operate)
    payload = {
        "accessToken": state.access_token or "",
        "operate": operate,
        "machineName": machine_name or "",
        "deviceUid": device.device_uid,
        "sdkType": "2",
        "sdkVersion": sdk_version,
    }
    if resource_pool_uid:
        payload["resourcePoolUid"] = resource_pool_uid
    else:
        payload["machineId"] = machine_id or ""
    return payload


def check_transfer_resource_payload(instance_id: str, state: SessionState) -> dict[str, Any]:
    return {
        "accessToken": state.access_token or "",
        "instanceId": instance_id,
    }


def transfer_pool_list_payload(instance_id: str, state: SessionState) -> dict[str, Any]:
    return {
        "accessToken": state.access_token or "",
        "instanceId": instance_id,
    }


def transfer_resource_payload(instance_id: str, region: str, state: SessionState, device: DeviceProfile) -> dict[str, Any]:
    return {
        "accessToken": state.access_token or "",
        "instanceId": instance_id,
        "deviceUid": device.device_uid,
        "region": region,
    }


def set_shutdown_time_payload(instance_id: str, shutdown_time: int, state: SessionState) -> dict[str, Any]:
    return {
        "accessToken": state.access_token or "",
        "instanceId": instance_id,
        "shutdownTime": int(shutdown_time),
    }


def trust_or_temporary_device_payload(
    access_ticket: str,
    device: DeviceProfile,
    *,
    is_temporary: int = 0,
) -> dict[str, Any]:
    """Bind current device as permanent trusted (0) or temporary (1) before verifyAccessTicket."""
    return merge_common_params(
        {
            "accessTicket": access_ticket,
            "isTemporary": 1 if int(is_temporary) else 0,
        },
        device,
    )


def verify_access_ticket_payload(access_ticket: str, device: DeviceProfile | None = None) -> dict[str, Any]:
    return merge_common_params({"accessTicket": access_ticket}, device)


def logout_payload(state: SessionState, device: DeviceProfile | None = None) -> dict[str, Any]:
    return merge_common_params(
        {
            "accessToken": state.access_token or "",
            "companyCode": (device.company_code if device else "ECloud") or "ECloud",
        },
        device,
    )


def get_trust_device_list_payload(state: SessionState, device: DeviceProfile | None = None) -> dict[str, Any]:
    return merge_common_params({"accessToken": state.access_token or ""}, device)


def delete_trust_device_payload(
    device_uid: str,
    state: SessionState,
    device: DeviceProfile | None = None,
) -> dict[str, Any]:
    return merge_common_params(
        {
            "accessToken": state.access_token or "",
            "deviceUid": device_uid,
        },
        device,
    )


def session_status_payload(
    *,
    connect_status_items: Iterable[dict[str, Any]],
    login_status: str = LOGIN_STATUS_ONLINE,
    login_uid: str | None,
    state: SessionState,
    device: DeviceProfile | None = None,
) -> dict[str, Any]:
    return merge_common_params(
        {
            "accessToken": state.access_token or "",
            "loginUid": login_uid or "",
            "loginStatus": login_status,  # CEM wire enum: "0"=login, "1"=logout, "3"=silent
            "connectList": list(connect_status_items),
        },
        device,
    )


def connect_item(connect_id: str, connect_status: bool | str) -> dict[str, Any]:
    # APK stores CloudPcConnectInfoModel.isConnected as a boolean and serializes
    # that value directly in SessionStatusConnectInfoModel.toJson.
    return {"connectId": connect_id, "connectStatus": connect_status}
