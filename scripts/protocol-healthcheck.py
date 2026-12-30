#!/usr/bin/env python3
"""Credential-free health check for the running desktop protocol holder."""

from __future__ import annotations

import argparse
from contextlib import closing
import json
import math
import os
import sqlite3
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


def _load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _checks(
    account_dir: Path,
    *,
    mode: str = "persistent",
    min_uptime: int,
    max_status_age: int,
    interval_seconds: int = 30,
) -> tuple[dict[str, Any], list[str]]:
    holder_dir = account_dir / "desktop_holder"
    status_file = holder_dir / "status.json"
    state_file = account_dir / "state" / (account_dir.name + ".json")
    metadata = _load_json(status_file)
    status = metadata.get("status") if isinstance(metadata.get("status"), dict) else {}
    state = _load_json(state_file)
    if mode == "login_only":
        hb_at = state.get("last_login_heartbeat_at")
        now = time.time()
        hb_age = (now - hb_at if type(hb_at) in (int, float) and math.isfinite(hb_at) and hb_at > 0 else None)
        token = state.get("access_token")
        report = {
            "mode": "login_only",
            "has_token": bool(isinstance(token, str) and token.strip() and not state.get("auth_required")),
            "has_ticket": bool(state.get("access_ticket") and not state.get("auth_required")),
            "device_trusted": bool(state.get("device_trusted")),
            "double_stream_ok": bool(state.get("double_stream_ok")),
            "double_stream_last_event": str(state.get("double_stream_last_event") or ""),
            "login_heartbeat_age_sec": round(hb_age, 1) if hb_age is not None else None,
        }
        failures: list[str] = []
        if not report["has_token"]:
            failures.append("login required or unavailable")
        if state.get("auth_refresh_pending"):
            failures.append("login confirmation pending")
        if hb_age is None:
            failures.append("no confirmed login heartbeat recorded")
        elif not -1 <= hb_age <= max(60, interval_seconds * 2):
            failures.append("login heartbeat is stale or in the future")
        return report, failures
    now = time.time()
    updated_at = float(metadata.get("updated_at") or 0.0)
    age = max(0.0, now - updated_at) if updated_at else None
    uptime = int(status.get("session_uptime_sec") or 0)
    heartbeats = int(status.get("hold_heartbeats") or 0)
    report = {
        "connected": bool(status.get("connected")),
        "auth_stage": str(status.get("auth_stage") or ""),
        "session_uptime_sec": uptime,
        "hold_heartbeats": heartbeats,
        "status_age_sec": round(age, 1) if age is not None else None,
        "main_linked": bool(status.get("main_linked")),
        "ticket_ok": bool(status.get("ticket_ok")),
        "main_init_seen": bool(status.get("main_init_seen")),
        "agent_logon_state": status.get("agent_logon_state"),
        "channels_list_seen": bool(status.get("channels_list_seen")),
        "tls_stream_desync": bool(status.get("tls_stream_desync")),
        "close_reason": str(status.get("close_reason") or "")[:160],
        "desktop_fail_streak": int(state.get("desktop_fail_streak") or 0),
        "desktop_retry_at": float(state.get("desktop_retry_at") or 0.0),
        "desktop_last_failure_kind": str(state.get("desktop_last_failure_kind") or ""),
        "remote_restart_count": int(state.get("desktop_restart_count") or 0),
    }
    failures: list[str] = []
    if state.get("auth_required") or not state.get("access_token"):
        failures.append("login required or unavailable")
    if not state.get("last_connect_id"):
        failures.append("no registered desktop connection")
    if age is None:
        failures.append("holder status is missing or invalid")
        if not report["connected"]:
            failures.append("desktop is not connected")
        return report, failures
    if updated_at > now + 1 or age > max_status_age:
        failures.append(f"status is stale ({age:.0f}s)")
    if not report["connected"]:
        failures.append("desktop is not connected")
    if report["auth_stage"] != "holding":
        failures.append("holder is not in holding state")
    if not all((report["main_linked"], report["ticket_ok"], report["main_init_seen"])):
        failures.append("main link/ticket/MAIN_INIT is incomplete")
    if report["agent_logon_state"] != 1:
        failures.append("agent logon state is not 1")
    if not report["channels_list_seen"]:
        failures.append("secondary channel list was not observed")
    if report["tls_stream_desync"]:
        failures.append("TLS stream desync is set")
    if report["close_reason"]:
        failures.append("close_reason is non-empty")
    if uptime >= 60 and heartbeats == 0:
        failures.append("no heartbeat after 60s of uptime")
    if uptime < min_uptime:
        failures.append(f"uptime below requested floor ({uptime}s < {min_uptime}s)")
    return report, failures


def _enabled_accounts(data_dir: Path):
    uri = (data_dir / "platform.db").resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
        return db.execute(
            "SELECT id, status FROM cloud_accounts WHERE enabled=1 ORDER BY id"
        ).fetchall()


def _enabled_account_settings(data_dir: Path) -> dict[str, tuple[str, int]]:
    uri = (data_dir / "platform.db").resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db:
        cols = {row[1] for row in db.execute("PRAGMA table_info(cloud_accounts)").fetchall()}
        if "mode" not in cols:
            return {}
        query = ("SELECT id, mode, interval_seconds FROM cloud_accounts WHERE enabled=1"
                 if "interval_seconds" in cols else "SELECT id, mode, 30 FROM cloud_accounts WHERE enabled=1")
        return {
            str(row[0]): (str(row[1] or "persistent"), row[2] if isinstance(row[2], int) else 30)
            for row in db.execute(query)
        }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=os.environ.get("YD_HEALTH_URL", "http://127.0.0.1:55088/api/health"))
    parser.add_argument("--data-dir", default=os.environ.get("DATA_DIR", "./data"))
    parser.add_argument("--min-uptime", type=int, default=0)
    parser.add_argument("--max-status-age", type=int, default=10)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    result: dict[str, Any] = {"ok": True, "api": False, "accounts": [], "failures": []}
    try:
        with urllib.request.urlopen(args.url, timeout=5) as response:
            body = json.loads(response.read().decode("utf-8"))
            result["api"] = response.status == 200 and bool(body.get("ok"))
            if (body.get("data") or {}).get("desktops_ready") is False:
                result["failures"].append("enabled desktops are not ready")
    except (urllib.error.URLError, TimeoutError, ValueError):
        result["api"] = False
    if not result["api"]:
        result["failures"].append("health endpoint is unavailable")

    data_dir = Path(args.data_dir)
    try:
        accounts = _enabled_accounts(data_dir)
        settings = _enabled_account_settings(data_dir)
    except sqlite3.Error:
        accounts = []
        settings = {}
        result["failures"].append("cannot read enabled accounts")
    active = len(accounts)
    for index, (account_id, account_status) in enumerate(accounts, 1):
        account_mode, interval = settings.get(account_id, ("persistent", 30))
        root = data_dir / "runtimes" / account_id
        try:
            report, failures = _checks(root, mode=account_mode, min_uptime=args.min_uptime,
                                       max_status_age=args.max_status_age, interval_seconds=interval)
        except (ValueError, TypeError, OverflowError):
            report, failures = {}, ["invalid holder metadata"]
        report["account_status"] = account_status
        if account_status == "gateway_unavailable":
            if report.get("desktop_last_failure_kind") == "gateway_config_invalid":
                failures.append("invalid desktop gateway override; check the host and port pair")
            elif report.get("desktop_last_failure_kind") == "gateway_not_listening":
                failures.append("configured local desktop gateway was not listening at the last check")
            else:
                failures.append("desktop gateway request not confirmed")
        expected_statuses = {"login_online"} if account_mode == "login_only" else {"online", "connected", "heartbeat_ok"}
        if account_status not in expected_statuses:
            failures.append(f"account status: {account_status}")
        report["account"] = f"runtime-{index}"
        report["ok"] = not failures
        report["failures"] = failures
        result["accounts"].append(report)
        result["failures"].extend(f"runtime-{index}: {item}" for item in failures)
    if active == 0:
        result["failures"].append("no enabled accounts")
    result["ok"] = not result["failures"]

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(f"api={'ok' if result['api'] else 'failed'} accounts={active} ok={str(result['ok']).lower()}")
        for item in result["accounts"]:
            print(
                f"{item['account']}: {item['account_status']} connected={item.get('connected')} "
                f"uptime={item.get('session_uptime_sec', 0)}s heartbeats={item.get('hold_heartbeats', 0)} "
                f"desync={item.get('tls_stream_desync')} fail_streak={item.get('desktop_fail_streak', 0)}"
            )
        for failure in result["failures"]:
            print(f"FAIL: {failure}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
