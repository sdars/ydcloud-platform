from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "bridge")]

import protocol_bridge as bridge
from ydcloudpc.config_store import ConfigStore
from ydcloudpc.desktop_holder import STATUS_INTERVAL_SECONDS, status_due
from ydcloudpc.desktop_session import DesktopSession
from ydcloudpc.models import AccountConfig, DeviceProfile, SessionState
from ydcloudpc.real_transport import CemHttpTransport, RealResponse
from ydcloudpc.scheduler import CloudPcRunner


class WorkerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.secrets = self.root / "offline.json"
        self.secrets.write_text(json.dumps({"access_key": "test", "signature_secret": "test"}))
        self.runtime = self.root / "runtimes" / "sample"
        self.store = ConfigStore(self.runtime)
        self.account = AccountConfig(account_id="sample", username="demo")
        bridge.save_all(self.store, "sample", self.account,
                        DeviceProfile.stable_for_account("sample"), SessionState())

    def run_request(self, command, **fields):
        request = {"command": command, "runtime": str(self.runtime), "account_id": "sample", **fields}
        output = io.StringIO()
        with redirect_stdout(output):
            bridge.worker_request(json.dumps(request), str(self.secrets))
        return json.loads(output.getvalue())

    def test_repeated_status_needs_no_secrets_transport_or_writes(self):
        self.secrets.unlink()
        before = {p: p.stat().st_mtime_ns for p in self.runtime.rglob("*")}
        for _ in range(10):
            self.assertTrue(self.run_request("status")["ok"])
        self.assertEqual(before, {p: p.stat().st_mtime_ns for p in self.runtime.rglob("*")})

    def test_worker_round_trips_many_requests_and_exits_on_eof(self):
        command = {"account_id": "sample", "runtime": str(self.runtime), "command": "status"}
        payload = "bad json\n" + (json.dumps(command) + "\n") * 100
        result = subprocess.run(
            [sys.executable, str(ROOT / "bridge/protocol_bridge.py"), "--worker", "unused"],
            input=payload, capture_output=True, text=True, timeout=15, check=True,
        )
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(len(replies), 101)
        self.assertFalse(replies[0]["ok"])
        self.assertTrue(all(reply["ok"] for reply in replies[1:]))

    def test_tick_applies_configuration_once_and_closes_transport(self):
        settings = {"machine_id": "machine", "mode": "persistent", "interval_seconds": 40}
        with patch("requests.Session.close", autospec=True) as close, patch(
            "requests.Session.post", side_effect=AssertionError("unexpected network call")
        ):
            response = self.run_request("keepalive-tick", settings=settings)
            self.assertTrue(response["data"]["needs_login"])
            cfg = self.store.load_account("sample")
            self.assertEqual((cfg.mode, cfg.interval_seconds, cfg.machine_id), ("persistent", 40, "machine"))
            with patch("ydcloudpc.config_store.os.replace", side_effect=AssertionError("redundant write")):
                self.run_request("keepalive-tick", settings=settings)
            self.assertEqual(close.call_count, 2)

    def test_worker_error_closes_transport(self):
        with patch("requests.Session.close", autospec=True) as close, self.assertRaises(FileNotFoundError):
            self.run_request("keepalive-tick", account_id="missing")
        close.assert_called_once()

    def test_settings_are_synced_in_one_local_request(self):
        self.secrets.unlink()
        settings = {"mode": "persistent", "interval_seconds": 35, "machine_id": "machine"}
        self.assertTrue(self.run_request("update-account", settings=settings)["ok"])
        account = self.store.load_account("sample")
        self.assertEqual((account.mode, account.interval_seconds, account.machine_id),
                         ("persistent", 35, "machine"))

    def test_success_does_not_generate_a_protocol_file_but_failure_does(self):
        logs = self.root / "logs"
        transport = CemHttpTransport(bridge.load_env(self.secrets), log_dir=logs)
        self.addCleanup(transport.session.close)
        response = RealResponse(bridge.UPDATE_SESSION_STATUS_PATH, "", 200, {}, {"code": 200}, {})
        transport._write_log(response)
        self.assertEqual(list(logs.iterdir()), [])
        response.response = {"errorCode": "500"}
        transport._write_log(response)
        self.assertEqual(len(list(logs.iterdir())), 1)

    def test_unchanged_config_retains_private_permissions(self):
        path = self.store.accounts_dir / "sample.json"
        path.chmod(0o644)
        inode = path.stat().st_ino
        self.store.save_account(self.account)
        self.assertEqual(path.stat().st_ino, inode)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_fast_failures_cannot_busy_loop(self):
        runner = CloudPcRunner(None, self.account, SessionState())
        self.account.interval_seconds = 1
        with patch.object(runner, "connect_once", side_effect=OSError), patch(
            "ydcloudpc.scheduler.time.sleep"
        ) as sleep:
            runner.persistent(loops=5)
        self.assertEqual([call.args[0] for call in sleep.call_args_list], [5, 10, 20, 40])

    def test_holder_snapshot_interval_and_immediate_disconnect(self):
        self.assertEqual(STATUS_INTERVAL_SECONDS, 5)
        self.assertFalse(status_due(True, 4.9, 5))
        self.assertTrue(status_due(True, 5, 5))
        self.assertTrue(status_due(False, 1, 5))

    def test_close_joins_reader(self):
        session = DesktopSession(ag_ip="127.0.0.1")
        thread = threading.Thread(target=session._stop.wait, args=(5,))
        session._thread = thread
        thread.start()
        session.close()
        self.assertFalse(thread.is_alive())
        self.assertIsNone(session._thread)
