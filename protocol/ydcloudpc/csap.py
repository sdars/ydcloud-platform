from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

import requests
import urllib3
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .redaction import redact

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

CSAP_PATH = "/cs/cs_suOperDesktop.action"
CSAP_INNER_KEY = b"SuYan@@Zte" + b"\0" * 6
CSAP_CONNECT_STR_KEY = b"3fec8a54-7e49-48"

SENSITIVE_CONNECT_OPTIONS = {
    "-k",
    "--accessToken",
    "--guest-passwd",
    "--guest-usr",
    "--http-tun-auth",
    "--hv6",
    "--pv6",
    "--vmcip",
    "--vmid",
    "--session-id",
    "--user-id",
}
_IP_OR_HOSTLIKE_RE = re.compile(r"(?i)^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{8,}|[\w.-]+:\d+)$")


class CsapError(RuntimeError):
    def __init__(self, message: str, response: Any | None = None):
        super().__init__(message)
        self.response = response


@dataclass
class CsapTarget:
    machine_id: str
    machine_name: str = ""
    instance_id: str = ""
    cag_addr: str = ""
    cag_port: int = 8899
    csap_host: str = ""
    csap_ipv6: str = ""
    encry: int | None = None
    logon_type: int | None = None
    cag_name: str = ""
    ad_user: str = ""
    ad_password: str = ""

    def to_json(self, *, include_secrets: bool = False) -> dict[str, Any]:
        data = asdict(self)
        if not include_secrets:
            data.pop("ad_user", None)
            data.pop("ad_password", None)
            data["has_guest_user"] = bool(self.ad_user)
            data["has_guest_password"] = bool(self.ad_password)
        return data


@dataclass
class CsapConnectResult:
    target: CsapTarget
    url: str
    status_code: int
    response: Any
    connect_str_hex: str
    decoded: str
    parsed_args: dict[str, Any]
    native_decoded: str | None = None
    native_parsed_args: dict[str, Any] | None = None
    guest_auth: dict[str, Any] | None = None
    native_params: dict[str, Any] | None = None

    def summary(self) -> dict[str, Any]:
        native_parsed = self.native_parsed_args or self.parsed_args
        return {
            "target": self.target.to_json(),
            "url": self.url,
            "statusCode": self.status_code,
            "result": (self.response or {}).get("result") if isinstance(self.response, Mapping) else None,
            "connectStr": self.connect_str_hex,
            "decodedLength": len(self.decoded),
            "parsedArgs": redact_connect_args(self.parsed_args),
            "nativeDecodedLength": len(self.native_decoded or self.decoded),
            "nativeParsedArgs": redact_connect_args(native_parsed),
            "guestAuth": self.guest_auth or {},
            "nativeRouting": self.native_params or {},
        }


def _json_compact(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _cipher(key: bytes):
    return Cipher(algorithms.AES(key), modes.ECB())


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad = block_size - (len(data) % block_size)
    return data + bytes([pad]) * pad


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data:
        raise CsapError("PKCS#7 数据为空")
    pad = data[-1]
    if pad <= 0 or pad > block_size or data[-pad:] != bytes([pad]) * pad:
        raise CsapError("PKCS#7 padding 不合法")
    return data[:-pad]


def aes_ecb_encrypt(data: bytes, key: bytes) -> bytes:
    enc = _cipher(key).encryptor()
    return enc.update(data) + enc.finalize()


def aes_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    dec = _cipher(key).decryptor()
    return dec.update(data) + dec.finalize()


def csap_encrypt_inner(inner: Mapping[str, Any] | str) -> str:
    plain = inner if isinstance(inner, str) else _json_compact(inner)
    ct = aes_ecb_encrypt(pkcs7_pad(plain.encode("utf-8")), CSAP_INNER_KEY)
    return base64.b64encode(ct).decode("ascii")


def decode_connect_str(connect_str_hex: str) -> str:
    try:
        ct = bytes.fromhex(connect_str_hex)
    except ValueError as exc:
        raise CsapError("connectStr 不是合法 hex") from exc
    plain = pkcs7_unpad(aes_ecb_decrypt(ct, CSAP_CONNECT_STR_KEY))
    return plain.decode("utf-8", errors="replace")


def parse_connect_args(decoded: str) -> dict[str, Any]:
    """Parse native spice/vdp argument string while preserving duplicate options."""
    argv = shlex.split(decoded)
    pairs: list[dict[str, Any]] = []
    options: dict[str, Any] = {}
    positionals: list[str] = []
    i = 0
    while i < len(argv):
        token = argv[i]
        if token.startswith("-"):
            if i + 1 < len(argv) and not argv[i + 1].startswith("-"):
                value: Any = argv[i + 1]
                i += 2
            else:
                value = True
                i += 1
            pairs.append({"option": token, "value": value})
            if token in options:
                if not isinstance(options[token], list):
                    options[token] = [options[token]]
                options[token].append(value)
            else:
                options[token] = value
        else:
            positionals.append(token)
            pairs.append({"option": "", "value": token})
            i += 1
    return {"argv": argv, "pairs": pairs, "options": options, "positionals": positionals}


def native_url_encode(value: str) -> str:
    """Match libVdconnSdk UrlEncode: only ASCII letters/digits are left as-is."""
    out: list[str] = []
    for b in value.encode("utf-8"):
        if (0x30 <= b <= 0x39) or (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A):
            out.append(chr(b))
        else:
            out.append(f"%{b:02X}")
    return "".join(out)


def _native_session_key(key: str) -> int:
    # Linux libspice calc_key MD5_Update length is fixed 8 bytes (session-key / -k).
    # Current -k is 8B so full-string and 8-byte window match; keep 8B for spice parity.
    raw = (key or "").encode("utf-8")[:8]
    md5_hex = hashlib.md5(raw).hexdigest()
    if not md5_hex:
        return 0
    # Native calc_session_key / spice calc_key:
    # MD5(key) -> lowercase hex string, then sequential XOR of EVERY hex char
    # (not pairwise overwrite). Final key = fold ^ 0x05; zero falls back to fold ^ 0x0F
    # in Vdconn EncryptWithKey (spice uses 0x0A, only differs when zero).
    last = ord(md5_hex[0])
    for ch in md5_hex[1:]:
        last ^= ord(ch)
    k = last ^ 0x05
    if k == 0:
        k = last ^ 0x0F
    return k & 0xFF


def _spice_agent_xor_key(key: str) -> int:
    """Match libspice calc_session_key zero-fallback (0x0A).

    Linux libspice-client-glib-elink calc_session_key:
      fold sequential XOR of MD5 hex chars; result ^= 0x05; if 0 then ^= 0x0A.
    Vdconn EncryptWithKey uses 0x0F on the zero branch. For agent 0x13 body XOR
    we must follow spice, not Vdconn.
    """
    raw = (key or "").encode("utf-8")[:8]
    md5_hex = hashlib.md5(raw).hexdigest()
    if not md5_hex:
        return 0
    last = ord(md5_hex[0])
    for ch in md5_hex[1:]:
        last ^= ord(ch)
    k = (last ^ 0x05) & 0xFF
    if k == 0:
        k = 0x0A
    return k


def native_encrypt_with_key(value: str, key: str) -> str:
    """Match libVdconnSdk EncryptWithKey used for --guest-usr/--guest-passwd."""
    k = _native_session_key(key)
    return "".join(f"{(b ^ k) & 0xFF:02X}" for b in value.encode("utf-8"))


def extract_spice_key(decoded: str) -> str:
    """Extract the -k value the same way AddSuOperPwdAndNameParm locates it."""
    marker = "-k "
    pos = decoded.find(marker)
    if pos < 0:
        parsed = parse_connect_args(decoded)
        key = (parsed.get("options") or {}).get("-k")
        if isinstance(key, str) and key:
            return key
        raise CsapError("connectStr 缺少 -k，无法生成 guest 登录认证参数")
    start = pos + len(marker)
    end = decoded.find(" ", start)
    if end < 0:
        end = len(decoded)
    key = decoded[start:end]
    if not key:
        raise CsapError("connectStr 的 -k 为空，无法生成 guest 登录认证参数")
    return key


def build_guest_auth_params(decoded: str, *, ad_user: str = "", ad_password: str = "") -> tuple[str, dict[str, Any]]:
    """Append native guest auth args produced by AddSuOperPwdAndNameParm."""
    if not ad_user:
        return decoded, {
            "enabled": False,
            "reason": "getDeviceInfo 未返回 adUser",
            "hasGuestUser": False,
            "hasGuestPassword": bool(ad_password),
        }
    key = extract_spice_key(decoded)
    guest_user = native_encrypt_with_key(native_url_encode(ad_user), key).upper()
    has_pwd = bool(ad_password)
    # libVdconnSdk prepends the generated login parameters before the CSAP
    # connect string.  When both values are present, the observed native order is
    # "--guest-passwd <enc> --guest-usr <enc> <original connect string>".
    prefix: list[str] = []
    if has_pwd:
        guest_pwd = native_encrypt_with_key(native_url_encode(ad_password), key).upper()
        prefix.extend(["--guest-passwd", guest_pwd])
    prefix.extend(["--guest-usr", guest_user])
    native_decoded = " ".join(prefix + [decoded.strip()])
    return native_decoded, {
        "enabled": True,
        "source": "getDeviceInfo.adUser/adPassword",
        "hasGuestUser": True,
        "hasGuestPassword": has_pwd,
        "addedOptions": ["--guest-usr"] + (["--guest-passwd"] if has_pwd else []),
    }


def _split_host_port(value: str) -> tuple[str, str]:
    """Split customLoginParams csapip host:port while tolerating IPv6 forms."""
    s = (value or "").strip()
    if not s:
        return "", ""
    if s.startswith("["):
        end = s.find("]")
        if end >= 0:
            host = s[1:end]
            rest = s[end + 1 :]
            return host, rest[1:] if rest.startswith(":") else ""
    if s.count(":") == 1:
        host, port = s.rsplit(":", 1)
        return host, port
    # Unbracketed IPv6 without port, or a bare host.
    return s, ""


def build_native_connection_params(decoded: str, target: CsapTarget) -> tuple[str, dict[str, Any]]:
    """Append native AddSuOperCagParm/AddSuOperVmipAndPortParam arguments.

    CSAP returns the base spice/ice parameters.  The Android native wrapper adds
    CAG and VMC routing parameters from customLoginParams before it starts the
    SPICE client:

      --ag-ip/--ag-port/--internal
      --vmcip/--vmcport

    Keeping these in nativeDecoded makes the protocol output match the APK-side
    StartSuOperSpiceProcess connect string and avoids missing auth/routing state
    when the string is consumed by an external native runner.
    """
    parsed = parse_connect_args(decoded)
    existing = parsed.get("options") or {}
    parts: list[str] = [decoded.strip()]
    added: list[str] = []

    def add(opt: str, value: Any) -> None:
        if opt in existing or value in (None, ""):
            return
        parts.extend([opt, str(value)])
        added.append(opt)

    add("--ag-ip", target.cag_addr)
    add("--ag-port", int(target.cag_port or 8899))
    add("--internal", 0)

    vmc_host, vmc_port = _split_host_port(target.csap_host)
    add("--vmcip", vmc_host)
    add("--vmcport", vmc_port)

    return " ".join(parts), {
        "enabled": bool(added),
        "source": "customLoginParams.cagList/csapip",
        "addedOptions": added,
        "hasAg": bool(target.cag_addr),
        "hasVmc": bool(vmc_host),
    }


def _mask_value(value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, list):
        return [_mask_value(v) for v in value]
    s = str(value)
    if not s:
        return s
    if len(s) <= 8:
        return "***"
    return f"{s[:3]}***{s[-3:]}"


def _redact_connect_value(option: str, value: Any) -> Any:
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, list):
        return [_redact_connect_value(option, v) for v in value]
    s = str(value)
    if option in SENSITIVE_CONNECT_OPTIONS or _IP_OR_HOSTLIKE_RE.match(s) or len(s) > 96:
        return _mask_value(s)
    return redact(s, parent_key=option)


def redact_connect_args(parsed: dict[str, Any]) -> dict[str, Any]:
    red_pairs = []
    for item in parsed.get("pairs") or []:
        option = str(item.get("option") or "")
        red_pairs.append({"option": option, "value": _redact_connect_value(option, item.get("value"))})
    red_options = {
        str(k): _redact_connect_value(str(k), v)
        for k, v in (parsed.get("options") or {}).items()
    }
    return {
        "argc": len(parsed.get("argv") or []),
        "pairs": red_pairs,
        "options": red_options,
        "positionals": [_mask_value(v) for v in parsed.get("positionals") or []],
    }


def _host_for_url(host: str) -> str:
    h = (host or "").strip()
    if ":" in h and not h.startswith("[") and h.count(":") > 1:
        return f"[{h}]"
    return h


def build_csap_request(machine_id: str, *, timestamp_ms: str | None = None, op_type: int = 3, net_type: int | None = 1, support_async: int = 1) -> tuple[dict[str, Any], dict[str, Any]]:
    ts = timestamp_ms or str(int(time.time() * 1000))
    inner = {"vmid": machine_id, "timestamp": ts, "opType": op_type}
    outer: dict[str, Any] = {
        "language": "zh",
        "param": csap_encrypt_inner(inner),
        "timestamp": ts,
        "encrypt": 7,
    }
    if net_type is not None:
        outer["netType"] = net_type
        outer["supportAsync"] = support_async
    return inner, outer


def fetch_connect_str(
    target: CsapTarget,
    *,
    timeout: float = 20.0,
    retries: int = 1,
    log_dir: str | Path | None = None,
    session: requests.Session | None = None,
    verify_tls: bool = False,
    net_type: int | None = 1,
    op_type: int = 3,
) -> CsapConnectResult:
    if not target.machine_id:
        raise CsapError("缺少 machine_id，无法请求 CSAP connectStr")
    if not target.cag_addr:
        raise CsapError("缺少 CAG 地址，无法请求 CSAP connectStr")
    if not target.csap_host:
        raise CsapError("缺少 csap_host，无法请求 CSAP connectStr")

    url = f"https://{_host_for_url(target.cag_addr)}:{int(target.cag_port or 8899)}{CSAP_PATH}"
    headers = {"Content-Type": "application/xml", "X-Ap-sHost": target.csap_host}
    sess = session or requests.Session()
    log_path = Path(log_dir) if log_dir else None
    if log_path:
        log_path.mkdir(parents=True, exist_ok=True)

    last_exc: Exception | None = None
    status_code = 0
    parsed: Any = None
    text = ""
    inner: dict[str, Any] = {}
    outer: dict[str, Any] = {}
    for attempt in range(max(0, retries) + 1):
        inner, outer = build_csap_request(target.machine_id, op_type=op_type, net_type=net_type)
        body = _json_compact(outer).encode("utf-8")
        try:
            resp = sess.post(url, data=body, headers=headers, timeout=timeout, verify=verify_tls)
            status_code = resp.status_code
            text = resp.text
            try:
                parsed = resp.json()
            except Exception:
                parsed = {"rawText": text}
            break
        except requests.RequestException as exc:
            last_exc = exc
            if attempt >= max(0, retries):
                _write_csap_log(log_path, target, url, headers, inner, outer, status_code, parsed, text, error=exc)
                raise
            time.sleep(attempt + 1)

    if parsed is None and last_exc is not None:
        raise last_exc

    connect_str = ""
    if isinstance(parsed, Mapping):
        connect_str = str(parsed.get("connectStr") or "")
    _write_csap_log(log_path, target, url, headers, inner, outer, status_code, parsed, text)

    if status_code < 200 or status_code >= 300:
        raise CsapError(f"CSAP HTTP 状态异常：{status_code}", parsed)
    if not isinstance(parsed, Mapping) or str(parsed.get("result")) != "0" or not connect_str:
        raise CsapError("CSAP 未返回可用 connectStr", parsed)

    decoded = decode_connect_str(connect_str)
    parsed_args = parse_connect_args(decoded)
    with_native_conn, native_params = build_native_connection_params(decoded, target)
    native_decoded, guest_auth = build_guest_auth_params(
        with_native_conn,
        ad_user=target.ad_user,
        ad_password=target.ad_password,
    )
    native_parsed_args = parse_connect_args(native_decoded)
    result = CsapConnectResult(
        target=target,
        url=url,
        status_code=status_code,
        response=parsed,
        connect_str_hex=connect_str,
        decoded=decoded,
        parsed_args=parsed_args,
        native_decoded=native_decoded,
        native_parsed_args=native_parsed_args,
        guest_auth=guest_auth,
        native_params=native_params,
    )
    _write_connect_summary(log_path, result)
    return result


def _write_csap_log(log_dir: Path | None, target: CsapTarget, url: str, headers: Mapping[str, str], inner: Mapping[str, Any], outer: Mapping[str, Any], status_code: int, parsed: Any, text: str, *, error: Exception | None = None) -> None:
    if not log_dir:
        return
    record: dict[str, Any] = {
        "time": datetime.utcnow().isoformat() + "Z",
        "target": target.to_json(),
        "url": url,
        "headers": dict(headers),
        "inner": dict(inner),
        "outer": dict(outer),
        "statusCode": status_code,
        "response": parsed,
    }
    if error is not None:
        record["error"] = {"type": type(error).__name__, "message": str(error)}
    elif not isinstance(parsed, Mapping):
        record["rawText"] = text[:2000]
    name = _safe_log_name("csap", suffix="error" if error else None)
    (log_dir / name).write_text(json.dumps(redact(record), ensure_ascii=False, indent=2), encoding="utf-8")


def _write_connect_summary(log_dir: Path | None, result: CsapConnectResult) -> None:
    if not log_dir:
        return
    record = {
        "time": datetime.utcnow().isoformat() + "Z",
        "summary": result.summary(),
    }
    (log_dir / _safe_log_name("csap_connect_args")).write_text(json.dumps(redact(record), ensure_ascii=False, indent=2), encoding="utf-8")


def _safe_log_name(stem: str, suffix: str | None = None) -> str:
    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%S%fZ")
    s = stem if suffix is None else f"{stem}_{suffix}"
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in s)
    return f"{ts}_{os.getpid()}_{safe}.json"


def _unwrap_response(obj: Any) -> Any:
    if isinstance(obj, str):
        try:
            return json.loads(obj)
        except Exception:
            return obj
    if isinstance(obj, Mapping):
        for key in ("body", "data", "result"):
            if key in obj:
                val = obj[key]
                if isinstance(val, str):
                    try:
                        return json.loads(val)
                    except Exception:
                        return val
                return val
    return obj


def _parse_custom_login_params(value: Any) -> dict[str, Any] | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:
            return None
    return dict(value) if isinstance(value, Mapping) else None


def extract_csap_targets(device_info_response: Any, *, preferred_machine_id: str | None = None) -> list[CsapTarget]:
    body = _unwrap_response(device_info_response)
    targets: list[CsapTarget] = []

    def walk(x: Any) -> None:
        if isinstance(x, str):
            try:
                walk(json.loads(x))
            except Exception:
                return
        elif isinstance(x, list):
            for item in x:
                walk(item)
        elif isinstance(x, Mapping):
            cl = _parse_custom_login_params(x.get("customLoginParams")) if "customLoginParams" in x else None
            if cl:
                machine_id = str(x.get("machineId") or x.get("id") or preferred_machine_id or "")
                machine_name = str(x.get("machineName") or x.get("name") or x.get("desktopName") or "")
                instance_id = str(x.get("instanceId") or "")
                csap_host = str(cl.get("csapip") or "")
                csap_ipv6 = str(cl.get("csapipv6") or "")
                for cag in cl.get("cagList") or []:
                    if not isinstance(cag, Mapping):
                        continue
                    try:
                        cag_port = int(cag.get("port") or 8899)
                    except Exception:
                        cag_port = 8899
                    targets.append(CsapTarget(
                        machine_id=machine_id,
                        machine_name=machine_name,
                        instance_id=instance_id,
                        cag_addr=str(cag.get("addr") or ""),
                        cag_port=cag_port,
                        csap_host=csap_host,
                        csap_ipv6=csap_ipv6,
                        encry=int(cl["encry"]) if "encry" in cl and cl.get("encry") is not None else None,
                        logon_type=int(cl["logonType"]) if "logonType" in cl and cl.get("logonType") is not None else None,
                        cag_name=str(cag.get("name") or ""),
                        ad_user=str(x.get("adUser") or ""),
                        ad_password=str(x.get("adPassword") or ""),
                    ))
            for v in x.values():
                walk(v)

    walk(body)
    # De-duplicate while preserving order.
    seen: set[tuple[str, str, int, str]] = set()
    out: list[CsapTarget] = []
    for t in targets:
        key = (t.machine_id, t.cag_addr, t.cag_port, t.csap_host)
        if key in seen or not (t.machine_id and t.cag_addr and t.csap_host):
            continue
        seen.add(key)
        out.append(t)
    if preferred_machine_id:
        out.sort(key=lambda t: 0 if t.machine_id == preferred_machine_id else 1)
    return out
