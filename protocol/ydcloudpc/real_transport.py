from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import requests

from .builders import (LOGIN_STATUS_LOGOUT, LOGIN_VERIFY_PATH, MACHINE_CONNECT_PATH, SEND_VERIFY_SMS_PATH,
                       TRUST_DEVICE_PATH, TRUST_OR_TEMPORARY_DEVICE_PATH, UPDATE_SESSION_STATUS_PATH,
                       VERIFY_SMS_PATH, VERIFY_TWO_FACTOR_SMS_PATH)
from .crypto import build_encrypted_post_body, build_signed_path, decode_encrypted_response
from .env_config import CemEnvironment
from .redaction import redact
from .service import (CHECK_USER_PASSWORD_PATH, CHECK_VERIFICATION_CODE_PATH, DELETE_TRUST_DEVICE_PATH,
                      GET_TRUST_DEVICE_LIST_PATH, LOGOUT_PATH, RESOURCE_OPERATE_PATH,
                      SET_SHUTDOWN_TIME_PATH, TRANSFER_RESOURCE_PATH, VERIFY_ACCESS_TICKET_PATH, acknowledged, auth_reason, is_ok,
                      response_error_code)


_AUTH_PATHS = {LOGIN_VERIFY_PATH, SEND_VERIFY_SMS_PATH, TRUST_DEVICE_PATH, TRUST_OR_TEMPORARY_DEVICE_PATH,
               VERIFY_SMS_PATH, VERIFY_TWO_FACTOR_SMS_PATH, VERIFY_ACCESS_TICKET_PATH, LOGOUT_PATH,
               CHECK_USER_PASSWORD_PATH, CHECK_VERIFICATION_CODE_PATH}
_NO_REPLAY = _AUTH_PATHS | {RESOURCE_OPERATE_PATH, SET_SHUTDOWN_TIME_PATH, TRANSFER_RESOURCE_PATH,
                            MACHINE_CONNECT_PATH, DELETE_TRUST_DEVICE_PATH}
# A read-only trust list has no mutation to duplicate; leave GET_TRUST_DEVICE_LIST_PATH
# on the ordinary retry path so an operator action can confirm provider truth.


@dataclass
class RealResponse:
    path: str
    signed_path: str
    status_code: int
    request: Mapping[str, Any]
    response: Any
    headers: Mapping[str, str]


class CemHttpTransport:
    def __init__(
        self,
        env: CemEnvironment,
        *,
        log_dir: str | Path | None = None,
        timeout: float = 20.0,
        retries: int = 2,
        retry_backoff: float = 1.0,
        session: requests.Session | None = None,
    ):
        env.require_signing()
        self.env = env
        self.session = session or requests.Session()
        self.timeout = timeout
        self.retries = max(0, retries)
        self.retry_backoff = max(0.0, retry_backoff)
        self.log_dir = Path(log_dir) if log_dir else None
        self.seq = 0
        if self.log_dir:
            self.log_dir.mkdir(parents=True, exist_ok=True)

    def post(
        self,
        path: str,
        data: Mapping[str, Any],
        *,
        encrypt: bool = True,
        decrypt: bool = True,
        headers: Mapping[str, str] | None = None,
    ) -> RealResponse:
        req_headers = {
            "Content-Type": "application/json;charset=uTF-8",
            "Accept": "application/json, text/plain, */*",
            "User-Agent": "okhttp/4.12.0 ydcloudpc-protocol/V3.5.8.v2",
        }
        if headers:
            req_headers.update(headers)

        last_exc: Exception | None = None
        signed_path = ""
        req_body: Mapping[str, Any] = build_encrypted_post_body(data, self.env.key_pair()) if encrypt else data
        # The scheduler will send the next heartbeat. Replaying a timed-out
        # report here can block the shared worker for several intervals.
        heartbeat = path == UPDATE_SESSION_STATUS_PATH and any(
            isinstance(item, Mapping) and item.get("connectStatus") is True
            for item in data.get("connectList") or ()
        )
        retries = 0 if heartbeat or path in _NO_REPLAY else self.retries
        for attempt in range(retries + 1):
            signed_path = build_signed_path("POST", path, access_key=self.env.access_key, signature_secret=self.env.signature_secret)
            url = self.env.base_url.rstrip("/") + signed_path
            try:
                resp = self.session.post(url, data=json.dumps(req_body, ensure_ascii=False).encode("utf-8"), headers=req_headers, timeout=self.timeout)
                break
            except requests.RequestException as exc:
                last_exc = exc
                if attempt >= retries:
                    self._write_error_log(path, exc)
                    raise
                time.sleep(self.retry_backoff * (attempt + 1))
        else:  # pragma: no cover - loop either breaks or raises.
            assert last_exc is not None
            raise last_exc

        parsed: Any
        try:
            parsed = resp.json()
        except Exception:
            parsed = {"rawText": resp.text}
        # HTTP failure cannot be turned into either a successful issuance or
        # a credential rejection by a generic gateway body.
        if not 200 <= resp.status_code < 300 and resp.status_code not in (401, 403):
            parsed = {"errorCode": resp.status_code, "errorMessage": "云端请求未成功"}
        elif decrypt and isinstance(parsed, dict) and "params" in parsed:
            try:
                parsed = decode_encrypted_response(parsed, self.env.key_pair())
            except Exception:
                if resp.status_code not in (401, 403):
                    raise
                parsed = None
        if resp.status_code in (401, 403):
            # Never promote an HTML gateway denial to a renewable expiry.
            # Retain provider challenge fields for interactive verification.
            if not isinstance(parsed, dict) or "rawText" in parsed:
                parsed = {"errorCode": resp.status_code, "errorMessage": "访问被拒绝，请手动确认登录"}
            elif resp.status_code == 403 or auth_reason(parsed) in ("", "unauthorized") or is_ok(parsed):
                parsed = {**parsed, "errorCode": resp.status_code}
                if not any(parsed.get(k) for k in ("message", "errorMessage", "msg")):
                    parsed["errorMessage"] = "访问被拒绝，请手动确认登录"
        rr = RealResponse(path=path, signed_path=signed_path, status_code=resp.status_code, request=data, response=parsed, headers=dict(resp.headers))
        self._write_log(rr)
        return rr

    def _write_log(self, rr: RealResponse) -> None:
        if not self.log_dir:
            return
        reason = auth_reason(rr.response)
        status_update = rr.path == UPDATE_SESSION_STATUS_PATH
        release = status_update and any(
            isinstance(item, Mapping) and item.get("connectStatus") is False
            for item in rr.request.get("connectList") or ()
        )
        accepted = acknowledged(rr.response)
        ok = 200 <= rr.status_code < 300 and accepted and not reason
        # No new files for normal heartbeats. A disconnect/logout is a rare
        # state transition; keep only non-identifying evidence of its meaning.
        if status_update and ok and not release and rr.request.get("loginStatus") != LOGIN_STATUS_LOGOUT:
            return
        self.seq += 1
        record = {
            "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "path": rr.path,
            "statusCode": rr.status_code,
        }
        if rr.path in _AUTH_PATHS or status_update or rr.status_code in (401, 403) or reason:
            record["ok"] = ok
            code = response_error_code(rr.response)
            if not code and ok and isinstance(rr.response, Mapping):
                code = str(rr.response.get("errorCode", rr.response.get("code", "")))
            if code in {"200", "400", "401", "403", "408", "429", "500", "502", "503", "504", "30002009"}:
                record["errorCode"] = int(code)
            if reason:
                record["authReason"] = reason
            if status_update:
                if not accepted and is_ok(rr.response):
                    record["ackRejected"] = True
                record["event"] = "logout" if rr.request.get("loginStatus") == LOGIN_STATUS_LOGOUT else (
                    "disconnect" if release else "status")
        else:
            record["request"] = redact(dict(rr.request))
            record["response"] = redact(rr.response)
        (self.log_dir / self._log_name(rr.path)).write_text(
            json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def _write_error_log(self, path: str, exc: Exception) -> None:
        if not self.log_dir:
            return
        self.seq += 1
        record = {
            "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "path": path,
            "error": {"type": type(exc).__name__},
        }
        (self.log_dir / self._log_name(path, suffix="error")).write_text(
            json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def _log_name(self, path: str, suffix: str | None = None) -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        stem = Path(path).name or "request"
        if suffix:
            stem = f"{stem}_{suffix}"
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in stem)
        return f"{ts}_{os.getpid()}_{self.seq:04d}_{safe}.json"
