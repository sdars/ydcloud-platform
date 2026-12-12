from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from .redaction import redact


@dataclass
class DryRunResponse:
    path: str
    request: Mapping[str, Any]
    response: Mapping[str, Any]


class DryRunTransport:
    """不访问网络，只把协议请求写入 fixture，便于逆向验证与回放。"""

    def __init__(self, out_dir: str | Path):
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.seq = 0

    def post(self, path: str, data: Mapping[str, Any]) -> DryRunResponse:
        self.seq += 1
        response: dict[str, Any]
        if path.endswith("/login/recordDeviceInfo"):
            response = {"errorCode": "200", "body": {"loginUid": f"dry-login-{self.seq:04d}"}}
        elif path.endswith("/session/machineConnect"):
            response = {"errorCode": "200", "data": {"connectId": f"dry-{self.seq:04d}"}}
        elif path.endswith("/session/updateSessionStatus"):
            response = {"errorCode": "200", "data": None}
        else:
            response = {"errorCode": "DRY_RUN", "data": None}
        record = {
            "time": datetime.utcnow().isoformat() + "Z",
            "path": path,
            "request": data,
            "response": response,
        }
        (self.out_dir / f"{self.seq:04d}.json").write_text(
            json.dumps(redact(record), ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return DryRunResponse(path=path, request=data, response=response)
