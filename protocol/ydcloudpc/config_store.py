from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .models import AccountConfig, DeviceProfile, SessionState


class IncompleteRuntime(RuntimeError):
    """An existing account must never be silently initialized from defaults."""


class ConfigStore:
    def __init__(self, root: str | Path, *, readonly: bool = False, create: bool = True):
        self.root = Path(root)
        self.accounts_dir = self.root / "accounts"
        self.devices_dir = self.root / "devices"
        self.state_dir = self.root / "state"
        self.secrets_dir = self.root / "secrets"
        self.readonly = readonly
        if readonly or not create:
            return
        for d in (self.accounts_dir, self.devices_dir, self.state_dir, self.secrets_dir):
            if not d.is_dir():
                d.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                if d.stat().st_mode & 0o777 != 0o700:
                    d.chmod(0o700)
            except OSError:
                pass

    def _write_private(self, path: Path, data: dict[str, Any]) -> None:
        if self.readonly:
            raise PermissionError("read-only configuration")
        encoded = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        try:
            if path.read_bytes() == encoded:
                if path.stat().st_mode & 0o777 != 0o600:
                    path.chmod(0o600)
                return
        except FileNotFoundError:
            pass
        # Concurrent updates must never share a .tmp file.
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(encoded)
            os.replace(tmp, path)
        finally:
            Path(tmp).unlink(missing_ok=True)

    def _json_path(self, folder: Path, account_id: str) -> Path:
        safe = "".join(c for c in account_id if c.isalnum() or c in "._-") or "account"
        return folder / f"{safe}.json"

    def save_account(self, cfg: AccountConfig) -> None:
        self._write_private(self._json_path(self.accounts_dir, cfg.account_id), cfg.__dict__)

    def load_account(self, account_id: str) -> AccountConfig:
        return AccountConfig(**json.loads(self._json_path(self.accounts_dir, account_id).read_text(encoding="utf-8")))

    def assert_new_runtime(self, account_id: str) -> None:
        for folder in (self.accounts_dir, self.devices_dir, self.state_dir):
            if self._json_path(folder, account_id).exists():
                raise IncompleteRuntime("账号已有本地数据，拒绝重复初始化")

    def load_runtime(self, account_id: str) -> tuple[AccountConfig, DeviceProfile, SessionState]:
        # The platform creates all three files together. A partial restore is
        # not a first login. Do not use the standalone CLI's lazy defaults:
        # those can fabricate a new profile or reset a persisted login gate.
        try:
            account = self.load_account(account_id)
            device = json.loads(self._json_path(self.devices_dir, account_id).read_text(encoding="utf-8"))
            state = json.loads(self._json_path(self.state_dir, account_id).read_text(encoding="utf-8"))
            if account.account_id != account_id or not isinstance(device, dict) or not isinstance(state, dict):
                raise ValueError
            for value in (device.get("device_uid"), state.get("client_login_uid")):
                if not isinstance(value, str) or not value.strip():
                    raise ValueError
            if "access_token" not in state or "access_ticket" not in state:
                raise ValueError
            return account, DeviceProfile.from_json(device), SessionState.from_json(state)
        except (OSError, TypeError, ValueError):
            raise IncompleteRuntime("本地账号、设备或登录状态文件缺失或无效，请检查数据挂载和完整性") from None

    def save_device(self, account_id: str, device: DeviceProfile) -> None:
        p = self._json_path(self.devices_dir, account_id)
        self._write_private(p, device.to_json())

    def load_device(self, account_id: str) -> DeviceProfile:
        return self.load_or_create_device(account_id)

    def load_or_create_device(self, account_id: str) -> DeviceProfile:
        p = self._json_path(self.devices_dir, account_id)
        if p.exists():
            return DeviceProfile.from_json(json.loads(p.read_text(encoding="utf-8")))
        dev = DeviceProfile.stable_for_account(account_id)
        if not self.readonly:
            self._write_private(p, dev.to_json())
        return dev

    def load_state(self, account_id: str) -> SessionState:
        p = self._json_path(self.state_dir, account_id)
        if p.exists():
            return SessionState.from_json(json.loads(p.read_text(encoding="utf-8")))
        st = SessionState()
        if not self.readonly:
            self.save_state(account_id, st)
        return st

    def save_state(self, account_id: str, state: SessionState) -> None:
        self._write_private(self._json_path(self.state_dir, account_id), state.to_json())

    def list_accounts(self) -> list[str]:
        return sorted(p.stem for p in self.accounts_dir.glob("*.json"))

    def save_account_secret(self, account_id: str, key: str, value: str) -> None:
        p = self._json_path(self.secrets_dir, account_id)
        data = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        data[key] = value
        self._write_private(p, data)

    def load_account_secret(self, account_id: str, key: str) -> str | None:
        p = self._json_path(self.secrets_dir, account_id)
        if not p.exists():
            return None
        return json.loads(p.read_text(encoding="utf-8")).get(key)
