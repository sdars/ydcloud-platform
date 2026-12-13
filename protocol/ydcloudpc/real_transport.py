from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import requests

from .builders import UPDATE_SESSION_STATUS_PATH
from .crypto import build_encrypted_post_body, build_signed_path, decode_encrypted_response
from .env_config import CemEnvironment
from .redaction import redact
from .service import is_ok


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
        retries = 0 if heartbeat else self.retries
        for attempt in range(retries + 1):
            signed_path = build_signed_path("POST", path, access_key=self.env.access_key, signature_secret=self.env.signature_secret)
            url = self.env.base_url.rstrip("/") + signed_path
            try:
                resp = self.session.post(url, data=json.dumps(req_body, ensure_ascii=False).encode("utf-8"), headers=req_headers, timeout=self.timeout)
                break
            except requests.RequestException as exc:
                last_exc = exc
                if attempt >= retries:
                    self._write_error_log(path, signed_path, data, exc)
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
        if decrypt and isinstance(parsed, dict) and "params" in parsed:
            parsed = decode_encrypted_response(parsed, self.env.key_pair())
        rr = RealResponse(path=path, signed_path=signed_path, status_code=resp.status_code, request=data, response=parsed, headers=dict(resp.headers))
        self._write_log(rr)
        return rr

    def _write_log(self, rr: RealResponse) -> None:
        if not self.log_dir:
            return
        # The scheduler already records success. Keep all failures, but avoid
        # a new file for every routine acknowledgement.
        if rr.path == UPDATE_SESSION_STATUS_PATH and rr.status_code == 200 and is_ok(rr.response):
            return
        self.seq += 1
        record = {
            "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "path": rr.path,
            "signedPath": redact(rr.signed_path),
            "statusCode": rr.status_code,
            "request": redact(dict(rr.request)),
            "response": redact(rr.response),
            "headers": redact(dict(rr.headers)),
        }
        (self.log_dir / self._log_name(rr.path)).write_text(
            json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8"
        )

    def _write_error_log(self, path: str, signed_path: str, request: Mapping[str, Any], exc: Exception) -> None:
        if not self.log_dir:
            return
        self.seq += 1
        record = {
            "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "path": path,
            "signedPath": redact(signed_path),
            "request": redact(dict(request)),
            "error": {"type": type(exc).__name__, "message": redact(str(exc))},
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
