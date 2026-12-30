#!/usr/bin/env python3
"""One-shot desktop CAG holder; the bridge owns durable recovery backoff."""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ydcloudpc.desktop_session import DesktopSession, desktop_status_live, process_start_ticks  # noqa: E402
from ydcloudpc.json_safe import dumps as json_dumps  # noqa: E402


STATUS_INTERVAL_SECONDS = 5.0


def status_due(connected: bool, now: float, next_write: float) -> bool:
    return not connected or now >= next_write


def write_status(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        text = json_dumps(payload)
    except Exception as exc:
        # A status serialization failure must never kill the holder.  Keep a
        # minimal recovery record so the scheduler can observe the failure and
        # restart/reconnect deliberately instead of seeing a stale "starting"
        # record with no live process.
        text = json.dumps(
            {
                "ok": False,
                "starting": False,
                "pid": os.getpid(),
                "account_id": payload.get("account_id"),
                "message": f"status serialization failed: {type(exc).__name__}: {exc}",
                "updated_at": time.time(),
            },
            ensure_ascii=False,
            default=str,
        )
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def append_session_event(path: Path, event: str, **fields) -> None:
    """Append a bounded, credential-free lifecycle event for diagnosis."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {"at": time.time(), "event": str(event), **fields}
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json_dumps(record) + "\n")
        try:
            path.chmod(0o600)
        except OSError:
            pass
    except Exception:
        # Diagnostics must never take down the holder.
        pass


def write_reconnect_marker(status_path: Path, status: dict) -> None:
    """Persist the teardown boundary for the next holder start."""
    path = status_path.with_name("reconnect_marker.json")
    reason = str(status.get("close_reason") or status.get("last_error") or "").lower()
    clean = bool(status.get("server_disconnect_sent")) and not reason and not status.get("tls_stream_desync")
    payload = {
        "at": time.time(),
        # A DISCONNECT_VM sent on an already-corrupt TLS stream cannot be
        # treated as a graceful guest teardown.
        "server_disconnect_sent": bool(status.get("server_disconnect_sent")) if clean else False,
        "forced_kill": False,
        "clean_teardown": clean,
    }
    try:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json_dumps(payload), encoding="utf-8")
        tmp.replace(path)
        path.chmod(0o600)
    except Exception:
        pass


def main() -> int:
    # A pooled parent reaps holders automatically. Restore normal child
    # handling here for any decoder subprocess owned by the holder.
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    ap = argparse.ArgumentParser()
    ap.add_argument("--account-id", required=True)
    ap.add_argument("--params-file", required=True)
    ap.add_argument("--status-file", required=True)
    ap.add_argument("--pid-file", required=True)
    ap.add_argument("--reconnect-delay", type=float, default=5.0)
    ap.add_argument("--max-fail-reconnects", type=int, default=1)
    args = ap.parse_args()

    params = json.loads(Path(args.params_file).read_text(encoding="utf-8"))
    status_path = Path(args.status_file)
    event_path = status_path.with_name("session_events.jsonl")
    pid_path = Path(args.pid_file)
    pid_path.parent.mkdir(parents=True, exist_ok=True)
    pid_path.write_text(str(os.getpid()), encoding="utf-8")
    pid_start_ticks = process_start_ticks(os.getpid())
    try:
        pid_path.chmod(0o600)
    except OSError:
        pass

    stop = {"flag": False}

    def _stop(*_a):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    reconnects = 0
    fail_streak = 0
    base_delay = max(2.0, float(args.reconnect_delay))
    try:
        connect_timeout = float(os.environ.get("YD_DESKTOP_CONNECT_TIMEOUT", "45"))
    except (TypeError, ValueError):
        connect_timeout = 45.0
    # The old implicit 12-second handshake ceiling aborted valid CAG/TLS
    # negotiations after TLS ServerHello but before MAIN_INIT/main-link, then
    # reported only "auth not established".  A cold guest legitimately needs
    # longer; keep the bound below the outer holder readiness budget.
    connect_timeout = max(15.0, min(90.0, connect_timeout))
    while not stop["flag"]:
        # reload params each loop so external CSAP refresh can take effect
        try:
            params = json.loads(Path(args.params_file).read_text(encoding="utf-8"))
        except Exception:
            pass
        sess = DesktopSession(
            ag_ip=str(params.get("ag_ip") or ""),
            ag_port=int(params.get("ag_port") or 8899),
            profile_name=str(params.get("client_profile") or params.get("profile") or "android"),
            spice_key=str(params.get("spice_key") or ""),
            ice_port=int(params.get("ice_port") or 0),
            guest_user=str(params.get("guest_user") or ""),
            guest_password=str(params.get("guest_password") or ""),
            logon_type=int(params.get("logon_type") or 1),
            vmid=str(params.get("vmid") or ""),
            dest_host=str(params.get("dest_host") or ""),
            dest_port=int(params.get("dest_port") or 5100),
            mobile=str(params.get("mobile") or ""),
        )
        connected_once = False
        tls_seen = False
        try:
            # Publish a liveness record before the potentially slow CAG/TLS
            # handshake.  The scheduler can then distinguish "starting" from
            # a dead holder and must not kill it on the next tick.
            write_status(
                status_path,
                {
                    "ok": False,
                    "starting": True,
                    "pid": os.getpid(),
                    "pid_start_ticks": pid_start_ticks,
                    "account_id": args.account_id,
                    "reconnects": reconnects,
                    "fail_streak": fail_streak,
                    "status": sess.status(),
                    "updated_at": time.time(),
                },
            )
            started = time.monotonic()
            result = sess.connect(timeout=connect_timeout)
            elapsed_ms = int(1000 * (time.monotonic() - started))
            tls_seen = bool(tls_seen or result.get("tls") or sess.tls_server_hello_seen)
            write_status(
                status_path,
                {
                    "ok": bool(result.get("ok")),
                    "pid": os.getpid(),
                    "pid_start_ticks": pid_start_ticks,
                    "account_id": args.account_id,
                    "reconnects": reconnects,
                    "fail_streak": fail_streak,
                    "connect_ms": elapsed_ms,
                    # Only booleans and lengths, never handshake payloads.
                    "result": {
                        k: result.get(k)
                        for k in (
                            "ok",
                            "step1_reply_len",
                            "step2_reply_len",
                            "tls",
                        )
                    },
                    "status": sess.status(),
                    "updated_at": time.time(),
                },
            )
            if not result.get("ok"):
                fail_streak += 1
                failure_status = sess.status()
                failure_snapshot = {
                    "ok": False,
                    "starting": False,
                    "pid": os.getpid(),
                    "pid_start_ticks": pid_start_ticks,
                    "account_id": args.account_id,
                    "reconnects": reconnects,
                    "fail_streak": fail_streak,
                    "message": str((result or {}).get("message") or "desktop connect failed"),
                    "connect_ms": elapsed_ms,
                    "status": failure_status,
                    "updated_at": time.time(),
                }
                write_status(status_path.with_name("last_failure.json"), failure_snapshot)
                if sess.upstream_data_plane_unavailable():
                    # Retrying the same CAG/TLS handshake cannot repair a guest
                    # whose SPICE listener is not answering.  Exit immediately
                    # so the control plane can apply observation-only backoff
                    # instead of allocating/releasing a CEM session every few
                    # seconds.  The bridge has no automatic guest restart.
                    sess.close()
                    write_status(
                        status_path,
                        {
                            "ok": False,
                            "starting": False,
                            "fast_fail": True,
                            "pid": os.getpid(),
                            "pid_start_ticks": pid_start_ticks,
                            "account_id": args.account_id,
                            "reconnects": reconnects,
                            "fail_streak": fail_streak,
                            "message": "upstream data plane unavailable; waiting for control-plane recovery",
                            "status": failure_status,
                            "updated_at": time.time(),
                        },
                    )
                    return 2
                sess.close()
                # Exit after repeated connect failures so outer scheduler can refresh CSAP -k.
                if fail_streak >= max(1, int(args.max_fail_reconnects)):
                    write_status(
                        status_path,
                        {
                            "ok": False,
                            "pid": os.getpid(),
                            "pid_start_ticks": pid_start_ticks,
                            "account_id": args.account_id,
                            "reconnects": reconnects,
                            "fail_streak": fail_streak,
                            "message": f"exit after {fail_streak} connect failures; need CSAP refresh",
                            "status": failure_status,
                            "updated_at": time.time(),
                        },
                    )
                    return 2
                delay = min(120.0, base_delay * (2 ** max(0, fail_streak - 1)))
                time.sleep(delay)
                reconnects += 1
                continue

            connected_once = True
            fail_streak = 0
            append_session_event(
                event_path,
                "connected",
                session_uptime_sec=0,
                tls_app_rx=int(sess.tls_app_rx),
                tls_app_tx=int(sess.tls_app_tx),
            )
            next_write = 0.0
            while not stop["flag"]:
                now = time.monotonic()
                if not status_due(sess.connected, now, next_write):
                    time.sleep(1.0)
                    continue
                next_write = now + STATUS_INTERVAL_SECONDS
                st = sess.status()
                write_status(
                    status_path,
                    {
                        "ok": desktop_status_live(st),
                        "pid": os.getpid(),
                        "pid_start_ticks": pid_start_ticks,
                        "account_id": args.account_id,
                        "reconnects": reconnects,
                        "fail_streak": fail_streak,
                        "status": st,
                        "updated_at": time.time(),
                    },
                )
                if not desktop_status_live(st):
                    write_status(
                        status_path.with_name("last_close.json"),
                        {
                            "ok": False,
                            "starting": False,
                            "pid": os.getpid(),
                            "pid_start_ticks": pid_start_ticks,
                            "account_id": args.account_id,
                            "reconnects": reconnects,
                            "message": st.get("close_reason") or st.get("last_error") or "desktop session closed",
                            "status": st,
                            "updated_at": time.time(),
                        },
                    )
                    append_session_event(
                        event_path,
                        "closed",
                        close_reason=str(st.get("close_reason") or st.get("last_error") or "")[:300],
                        session_uptime_sec=int(st.get("session_uptime_sec") or 0),
                        hold_ticks=int(st.get("hold_ticks") or 0),
                        hold_heartbeats=int(st.get("hold_heartbeats") or 0),
                        tls_app_rx=int(st.get("tls_app_rx") or 0),
                        tls_app_tx=int(st.get("tls_app_tx") or 0),
                    )
                    # One holder owns exactly one live protocol session.  A
                    # dropped TLS/CAG stream must return to the bridge, whose
                    # persisted exponential backoff is shared with every other
                    # worker.  Looping here re-created sessions every few
                    # seconds and amplified transient TLS failures.
                    return 2
                time.sleep(1.0)
        except Exception as exc:
            fail_streak += 1
            tls_seen = bool(tls_seen or sess.tls_server_hello_seen)
            upstream_unavailable = sess.upstream_data_plane_unavailable()
            failure_status = sess.status()
            failure_snapshot = {
                "ok": False,
                "starting": False,
                "fast_fail": bool(upstream_unavailable),
                "pid": os.getpid(),
                "pid_start_ticks": pid_start_ticks,
                "account_id": args.account_id,
                "reconnects": reconnects,
                "fail_streak": fail_streak,
                "message": str(exc),
                "status": failure_status,
                "updated_at": time.time(),
            }
            write_status(status_path.with_name("last_failure.json"), failure_snapshot)
            write_status(
                status_path,
                {
                    "ok": False,
                    "starting": False,
                    "fast_fail": bool(upstream_unavailable),
                    "pid": os.getpid(),
                    "pid_start_ticks": pid_start_ticks,
                    "account_id": args.account_id,
                    "reconnects": reconnects,
                    "fail_streak": fail_streak,
                    "message": (
                        "upstream data plane unavailable; waiting for control-plane recovery"
                        if upstream_unavailable
                        else str(exc)
                    ),
                    "status": failure_status,
                    "updated_at": time.time(),
                },
            )
            if upstream_unavailable:
                return 2
            # Hard TLS/protocol failures should not hammer CAG every 2s.
            if fail_streak >= max(1, int(args.max_fail_reconnects)):
                return 2
            delay = min(120.0, base_delay * (2 ** max(0, fail_streak - 1)))
            time.sleep(delay)
        finally:
            try:
                sess.close()
            except Exception:
                pass
            st = sess.status()
            write_status(
                status_path,
                {
                    "ok": False,
                    "starting": False,
                    "stopped": bool(stop["flag"]),
                    "pid": os.getpid(),
                    "pid_start_ticks": pid_start_ticks,
                    "account_id": args.account_id,
                    "reconnects": reconnects,
                    "fail_streak": fail_streak,
                    "status": st,
                    "updated_at": time.time(),
                },
            )
            if connected_once or tls_seen:
                write_reconnect_marker(status_path, st)
            if stop["flag"]:
                append_session_event(
                    event_path,
                    "holder_stopped",
                    server_disconnect_sent=bool(st.get("server_disconnect_sent")),
                    close_reason=str(st.get("close_reason") or st.get("last_error") or "")[:300],
                    tls_app_tx=int(st.get("tls_app_tx") or 0),
                )

        if stop["flag"]:
            break
        reconnects += 1
        # After a previously successful session drops, wait a bit before reusing same -k.
        time.sleep(base_delay if connected_once else min(120.0, base_delay * (2 ** max(0, fail_streak - 1))))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
