from __future__ import annotations

import re
from typing import Any

_PHONE_RE = re.compile(r"(?<!\d)(1\d{10})(?!\d)")
_IPV4_RE = re.compile(r"(?<!\d)((?:\d{1,3}\.){3}\d{1,3})(?!\d)")
_IPV6_RE = re.compile(r"(?i)\b(?:[0-9a-f]{1,4}:){2,}[0-9a-f:]{1,}\b")
_URL_SECRET_PARAM_RE = re.compile(r"(?i)([?&](?:AccessKey|Signature|SignatureNonce)=)([^&#]+)")
_FREE_TEXT_FIELD_RE = re.compile(r"(?i)\b(accessToken|ticket|deviceUid|machineId|clientConnectId|clientLoginUid|sessionId|macAddress|refreshCode|verificationCode|password)=([^,\s)]+)")
_UUID_RE = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_MAC_RE = re.compile(r"(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b")
_SECRET_KEYWORDS = (
    "password",
    "passwd",
    "pwd",
    "token",
    "ticket",
    "secret",
    "signature",
    "params",
    "param",
    "connectstr",
    "connectstring",
    "cookie",
    "session",
    "verificationcode",
    "verifycode",
    "refreshcode",
)
_EXACT_SECRET_KEYS = {"code"}
_SAFE_CODE_KEYS = {
    "errorcode",
    "state",
    "status",
    "connectstatus",
    "loginstatus",
    "clienttype",
    "hasguestuser",
    "hasguestpassword",
    "has_guest_user",
    "has_guest_password",
}


def mask_phone(value: str) -> str:
    def repl(m: re.Match[str]) -> str:
        s = m.group(1)
        return f"{s[:3]}****{s[-4:]}"

    return _PHONE_RE.sub(repl, value)


def mask_network(value: str) -> str:
    def repl4(m: re.Match[str]) -> str:
        parts = m.group(1).split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.***.***"
        return "***"

    value = _IPV4_RE.sub(repl4, value)
    value = _IPV6_RE.sub(lambda m: (m.group(0).split(":", 1)[0] + ":***") if m.group(0) else "***", value)
    return value


def mask_identity(value: str) -> str:
    value = mask_phone(value)
    if "@" in value:
        name, _, domain = value.partition("@")
        if len(name) <= 2:
            return f"{name[:1]}***@{domain}"
        return f"{name[:2]}***@{domain}"
    if len(value) <= 4:
        return "****"
    return f"{value[:2]}***{value[-2:]}"


def mask_free_text(value: str) -> str:
    value = _FREE_TEXT_FIELD_RE.sub(lambda m: f"{m.group(1)}=不回显", value)
    value = _UUID_RE.sub(lambda m: f"***{m.group(0)[-6:]}", value)
    value = _MAC_RE.sub("**:**:**:**:**:**", value)
    return value


def mask_url_secrets(value: str) -> str:
    return _URL_SECRET_PARAM_RE.sub(lambda m: m.group(1) + "***", value)


def is_secret_key(key: str) -> bool:
    k = key.lower()
    if k in _SAFE_CODE_KEYS:
        return False
    if k in _EXACT_SECRET_KEYS:
        return True
    return any(word in k for word in _SECRET_KEYWORDS)


def redact(obj: Any, *, parent_key: str = "") -> Any:
    if isinstance(obj, (bytes, bytearray, memoryview)):
        # Diagnostic records can contain raw protocol frames.  Never pass them
        # to json.dumps (which raises) and never expose their contents in a
        # normal operator log.
        return f"<binary:{len(obj)} bytes>"
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            lk = ks.lower()
            if is_secret_key(ks):
                out[ks] = "不回显" if v not in (None, "") else v
            elif lk in {"mobile", "phone", "username", "user", "aduser", "guestuser", "account", "clientid"} and not isinstance(v, (dict, list, tuple)):
                out[ks] = mask_identity(mask_network(str(v))) if v not in (None, "") else v
            elif lk.endswith("id") or lk in {"machineid", "deviceuid", "loginuid", "connectid", "clientconnectid", "clientloginuid"}:
                sv = str(v) if v is not None else ""
                out[ks] = (f"***{sv[-6:]}" if len(sv) > 6 else "***") if sv else v
            else:
                out[ks] = mask_network(str(v)) if lk in {"ip", "ipaddress", "addr", "address", "cag_addr", "csap_host", "csap_ipv6", "url"} and not isinstance(v, (dict, list, tuple)) else redact(v, parent_key=ks)
        return out
    if isinstance(obj, list):
        return [redact(x, parent_key=parent_key) for x in obj]
    if isinstance(obj, tuple):
        return tuple(redact(x, parent_key=parent_key) for x in obj)
    if isinstance(obj, str):
        if is_secret_key(parent_key):
            return "不回显" if obj else obj
        return mask_url_secrets(mask_free_text(mask_network(mask_phone(obj))))
    return obj
