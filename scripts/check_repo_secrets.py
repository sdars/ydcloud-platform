#!/usr/bin/env python3
"""Fail when local credentials appear in files selected for publication."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "data", "tmp", "target", "node_modules", ".nuxt", ".output", "__pycache__"}
SKIP_FILES = {
    (ROOT / "protocol/secrets_seed/cem_env.json").resolve(),
    (ROOT / "data/secrets/cem_env.json").resolve(),
    (ROOT / "data/proxy.env").resolve(),
}


def _secret_values() -> dict[str, str]:
    values: dict[str, str] = {}
    proxy = ROOT / "data/proxy.env"
    if proxy.exists():
        for line in proxy.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue
            key, value = line.split("=", 1)
            if key.upper() in {"ADMIN_PASSWORD", "HTTP_PROXY", "HTTPS_PROXY"} or any(
                token in key.upper() for token in ("PASSWORD", "TOKEN", "SECRET")
            ):
                values[f"proxy.env:{key}"] = value.strip()
    for rel in ("data/secrets/cem_env.json", "protocol/secrets_seed/cem_env.json"):
        path = ROOT / rel
        if not path.exists():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        for key, value in payload.items():
            if isinstance(value, str) and key in {
                "access_key",
                "signature_secret",
                "signature_extra",
                "private_pem",
            }:
                values[f"{rel}:{key}"] = value
    return {key: value for key, value in values.items() if len(value) >= 8}


def _candidate_files() -> list[Path]:
    try:
        output = subprocess.check_output(
            ["git", "ls-files", "-z"], cwd=ROOT, stderr=subprocess.DEVNULL
        )
        return [ROOT / value for value in output.decode("utf-8").split("\0") if value]
    except Exception:
        files: list[Path] = []
        for base, dirs, names in os.walk(ROOT):
            dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
            for name in names:
                files.append(Path(base) / name)
        return files


def main() -> int:
    secrets = _secret_values()
    findings: list[tuple[str, Path]] = []
    for path in _candidate_files():
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.resolve() in SKIP_FILES:
            continue
        try:
            if path.stat().st_size > 5_000_000:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        for label, value in secrets.items():
            if value and value in text:
                findings.append((label, path.relative_to(ROOT)))
    if findings:
        for label, path in findings:
            print(f"SECRET_LEAK {label} -> {path}")
        return 1
    print(f"secret-scan: OK ({len(secrets)} local values checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
