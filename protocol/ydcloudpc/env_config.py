from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from .crypto import CemRsaKeyPair


DEFAULT_DOUBLE_STREAM_HOST = "Cloud-computer-h3-admin01-dongguan.cmecloud.cn"
DEFAULT_DOUBLE_STREAM_PORT = 8090
LEGACY_DOUBLE_STREAM_PORT = 16180


@dataclass
class CemEnvironment:
    base_url: str = "https://ecloud.10086.cn"
    access_key: str = ""
    signature_secret: str = ""
    signature_extra: str = ""
    public_pem: str = ""
    private_pem: str = ""
    double_stream_host: str = DEFAULT_DOUBLE_STREAM_HOST
    double_stream_port: int = DEFAULT_DOUBLE_STREAM_PORT

    def resolved_double_stream_endpoint(self) -> tuple[str, int]:
        """Return effective DoubleStream (host, port), upgrading legacy default port 16180 -> 8090."""
        host = os.getenv("YD_DOUBLE_STREAM_HOST", "").strip() or self.double_stream_host or DEFAULT_DOUBLE_STREAM_HOST
        port_env = os.getenv("YD_DOUBLE_STREAM_PORT", "").strip()
        if port_env:
            try:
                port = int(port_env)
            except ValueError:
                port = DEFAULT_DOUBLE_STREAM_PORT
        else:
            port = int(self.double_stream_port or 0)
            if host == DEFAULT_DOUBLE_STREAM_HOST and port in (0, LEGACY_DOUBLE_STREAM_PORT):
                port = DEFAULT_DOUBLE_STREAM_PORT
            elif port <= 0:
                port = DEFAULT_DOUBLE_STREAM_PORT
        return host, port

    def key_pair(self) -> CemRsaKeyPair:
        if not self.public_pem:
            raise ValueError("CEM public key missing; run init-env-from-reverse or set env vars")
        return CemRsaKeyPair(public_pem=self.public_pem, private_pem=self.private_pem or None)

    def require_signing(self) -> None:
        if not self.access_key or not self.signature_secret:
            raise ValueError("CEM signing keys missing; run init-env-from-reverse or set env vars")

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_json(data: dict[str, Any]) -> "CemEnvironment":
        return CemEnvironment(**data)


_FIELD_MAP = {
    "0x162c": "access_key",
    "0x1630": "signature_secret",
    "0x1634": "signature_extra",
    "0x1638": "private_pem",
    "0x163c": "public_pem",
    "0x1644": "base_url",
    "0x1648": "double_stream_host",
    "0x164c": "double_stream_port",
}

_ASSIGN_RE = re.compile(r'//\s+0x[0-9a-f]+:\s+(r\d+|x\d+)\s+=\s+(.+)$')
_STORE_RE = re.compile(r"StoreStaticField\((0x[0-9a-f]+),\s*(r\d+|x\d+)\)")


def _parse_literal(raw: str) -> Any:
    raw = raw.strip()
    if raw.startswith('"'):
        # comment line contains a Dart-like quoted string with Python-compatible escapes.
        return ast.literal_eval(raw)
    if raw.startswith("true"):
        return True
    if raw.startswith("false"):
        return False
    m = re.match(r"(\d+)", raw)
    if m:
        return int(m.group(1))
    if raw.startswith("0x"):
        return int(raw.split()[0], 16)
    return raw.split()[0]


def extract_env_from_asm(path: str | Path) -> CemEnvironment:
    registers: dict[str, Any] = {}
    values: dict[str, Any] = {}
    for line in Path(path).read_text(encoding="utf-8", errors="ignore").splitlines():
        m = _ASSIGN_RE.search(line)
        if m:
            reg, raw = m.groups()
            try:
                registers[reg] = _parse_literal(raw)
            except Exception:
                continue
            continue
        m = _STORE_RE.search(line)
        if not m:
            continue
        field, reg = m.groups()
        key = _FIELD_MAP.get(field)
        if not key or reg not in registers:
            continue
        values[key] = registers[reg]
    env = CemEnvironment()
    for k, v in values.items():
        setattr(env, k, v)
    if isinstance(env.double_stream_port, str):
        env.double_stream_port = int(env.double_stream_port)
    return env


def default_reverse_asm_path(root: str | Path = ".") -> Path:
    return Path(root) / "tmp" / "逆向" / "2026-07-07" / "blutter_out" / "asm" / "pcas_app" / "provider" / "app_env_info_provider.dart"


def env_path(runtime_root: str | Path) -> Path:
    return Path(runtime_root) / "secrets" / "cem_env.json"


def save_env(env: CemEnvironment, runtime_root: str | Path) -> Path:
    p = env_path(runtime_root)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(env.to_json(), ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def load_env(runtime_root: str | Path = "protocol_client/runtime", *, project_root: str | Path | None = None) -> CemEnvironment:
    p = env_path(runtime_root)
    if p.exists():
        return CemEnvironment.from_json(json.loads(p.read_text(encoding="utf-8")))

    env = CemEnvironment(
        base_url=os.getenv("YDCLOUDPC_BASE_URL", "https://ecloud.10086.cn"),
        access_key=os.getenv("YDCLOUDPC_ACCESS_KEY", ""),
        signature_secret=os.getenv("YDCLOUDPC_SIGNATURE_SECRET", ""),
        signature_extra=os.getenv("YDCLOUDPC_SIGNATURE_EXTRA", ""),
        public_pem=os.getenv("YDCLOUDPC_PUBLIC_PEM", ""),
        private_pem=os.getenv("YDCLOUDPC_PRIVATE_PEM", ""),
        double_stream_host=os.getenv("YDCLOUDPC_DOUBLE_STREAM_HOST", DEFAULT_DOUBLE_STREAM_HOST),
        double_stream_port=int(os.getenv("YDCLOUDPC_DOUBLE_STREAM_PORT", str(DEFAULT_DOUBLE_STREAM_PORT))),
    )
    if env.access_key and env.signature_secret and env.public_pem:
        return env

    # Development convenience: when reverse artifacts are present, derive constants without duplicating them in source.
    if project_root is not None:
        asm = default_reverse_asm_path(project_root)
        if asm.exists():
            return extract_env_from_asm(asm)
    return env
