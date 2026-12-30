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
from unittest.mock import Mock, patch

from requests.exceptions import ReadTimeout

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "bridge")]

import protocol_bridge as bridge
from ydcloudpc.config_store import ConfigStore
from ydcloudpc.desktop_holder import STATUS_INTERVAL_SECONDS, status_due
from ydcloudpc.desktop_session import DesktopSession
from ydcloudpc.models import AccountConfig, DeviceProfile, SessionState
from ydcloudpc.real_transport import CemHttpTransport, RealResponse
from ydcloudpc.scheduler import CloudPcRunner
from ydcloudpc.service import VERIFY_ACCESS_TICKET_PATH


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

    def test_manual_operation_uses_the_latest_binding_not_a_stale_pool(self):
        self.account.machine_id = "previous"
        self.account.instance_id = "old-instance"
        self.account.resource_pool_uid = "old-pool"
        self.store.save_account(self.account)
        self.store.save_state("sample", SessionState(access_token="sample"))
        settings = {"machine_id": "chosen", "instance_id": "new", "machine_name": "desktop",
                    "resource_pool_uid": None, "mode": "periodic", "interval_seconds": 30}
        with patch("requests.Session.close", autospec=True) as close, patch.object(
            CemHttpTransport, "post", return_value=Mock(response={"code": 200})
        ) as post:
            with self.assertRaisesRegex(ValueError, "missing operation binding"):
                self.run_request("operate", operate="available")
            self.assertFalse(self.run_request("operate", operate="available", settings={**settings, "machine_id": None})["ok"])
            self.assertTrue(self.run_request("operate", operate="available", settings=settings)["ok"])
            post.assert_called_once()
            payload = post.call_args.args[1]
            self.assertEqual(payload["machineId"], "chosen")
            self.assertNotIn("resourcePoolUid", payload)
            self.assertEqual(close.call_count, 2)
            self.assertEqual(self.store.load_state("sample").power_target, "chosen")

        args = bridge.argparse.Namespace(runtime=self.runtime, account_id="sample", machine_id="new",
                                         machine_name="", instance_id="", resource_pool_uid="")
        with redirect_stdout(io.StringIO()):
            bridge.cmd_select_machine(args)
        cfg = self.store.load_account("sample")
        self.assertEqual((cfg.machine_id, cfg.instance_id, cfg.resource_pool_uid), ("new", None, None))

    def test_worker_recovery_reloads_state_never_retries_sms_or_retains_user_input(self):
        self.store.save_state("sample", SessionState(auth_required=True, password_recovery_allowed=True))
        with patch("requests.Session.close", autospec=True) as close, patch.object(
            CemHttpTransport, "post", return_value=Mock(response={"errorCode": "30002009"})
        ) as post:
            first = self.run_request("recover-login", password="sample-entry")
            self.assertFalse(first["ok"])
            self.assertTrue(first["data"]["need_trust"])
            self.assertNotIn("sample-entry", str(first))
            self.assertFalse(self.run_request("recover-login", password="sample-entry")["ok"])
            self.assertEqual(post.call_count, 1)
            self.assertEqual(close.call_count, 2)
        self.assertTrue(self.run_request("status")["data"]["state"]["auth_required"])

    def test_worker_error_closes_transport(self):
        with patch("requests.Session.close", autospec=True) as close, patch.object(
            bridge, "public_desktop_status", side_effect=RuntimeError("fixture")
        ), self.assertRaises(RuntimeError):
            self.run_request("keepalive-tick")
        close.assert_called_once()

    def test_partial_runtime_does_not_regenerate_or_start_transport_even_after_restart(self):
        self._registered()
        for folder in ("accounts", "devices", "state"):
            target = self.runtime / folder / "sample.json"
            original = target.read_bytes()
            for damaged in (None, b"{}", b"{", b'[]'):
                with self.subTest(folder=folder, damaged=damaged):
                    if damaged is None:
                        target.unlink()
                    else:
                        target.write_bytes(damaged)
                    before = {p: p.read_bytes() for p in self.runtime.rglob("*.json")}
                    with patch.object(bridge, "CemHttpTransport") as transport, patch.object(
                        DeviceProfile, "stable_for_account", side_effect=AssertionError("new profile")
                    ):
                        for cmd in ("status", "keepalive-tick", "recover-login", "keepalive-tick"):
                            result = self.run_request(cmd)
                            self.assertFalse(result["ok"])
                            self.assertEqual(result["data"]["auth_reason"], "runtime_incomplete")
                            self.assertFalse(result["data"]["password_recovery"])
                            self.assertNotIn(str(self.runtime), str(result))
                        transport.assert_not_called()
                        with self.assertRaises(bridge.IncompleteRuntime):
                            bridge.cmd_init_account(bridge.argparse.Namespace(runtime=self.runtime, account_id="sample"))
                    self.assertEqual(before, {p: p.read_bytes() for p in self.runtime.rglob("*.json")})
                    target.write_bytes(original)
            self.assertTrue(self.run_request("status")["data"]["state"]["has_token"])

    def test_tick_does_not_rewrite_the_saved_profile_or_drop_unknown_fields(self):
        profile = self.runtime / "devices" / "sample.json"
        obj = json.loads(profile.read_text())
        obj["future_schema_field"] = "preserve this on downgrade"
        profile.write_text(json.dumps(obj))
        before = profile.read_bytes()
        with patch.object(ConfigStore, "save_device", side_effect=AssertionError("device write")):
            self.run_request("keepalive-tick")
            self.run_request("status")
        self.assertEqual(before, profile.read_bytes())

    def test_damaged_runtime_does_not_block_local_holder_shutdown(self):
        (self.runtime / "devices" / "sample.json").unlink()
        args = bridge.argparse.Namespace(runtime=self.runtime, account_id="sample")
        for command in (bridge.cmd_stop_session, bridge.cmd_logout):
            with patch.object(bridge, "stop_desktop_session") as stop, self.assertRaises(bridge.IncompleteRuntime):
                command(args)
            stop.assert_called_once_with("sample")

    def _registered(self):
        self.account.mode = "persistent"
        self.account.machine_id = "machine"
        self.store.save_account(self.account)
        self.store.save_state("sample", SessionState(
            access_token="sample", last_connect_id="confirmed", client_connect_id="local"
        ))

    def test_status_timeout_keeps_live_registration_and_does_not_reconnect(self):
        self._registered()
        live = {"connected": True, "main_linked": True}
        with patch.object(bridge, "public_desktop_status", return_value=live), patch.object(
            bridge, "_post_session_status_with_retry",
            side_effect=[ReadTimeout("private diagnostic"), ({"code": 200}, 200)],
        ) as report, patch.object(CloudPcRunner, "connect_once") as connect:
            first = self.run_request("keepalive-tick")
            self.assertTrue(first["ok"])
            self.assertEqual(first["data"]["action"], "heartbeat")
            self.assertFalse(first["data"]["control_ok"])
            self.assertEqual(first["data"]["control_http_status"], 0)
            self.assertIn("ReadTimeout", first["data"]["warning"])
            self.assertNotIn("private diagnostic", str(first))
            state = self.store.load_state("sample")
            self.assertEqual((state.last_connect_id, state.client_connect_id), ("confirmed", "local"))
            self.assertEqual(state.desktop_fail_streak, 0)
            second = self.run_request("keepalive-tick")
            self.assertTrue(second["data"]["control_ok"])
            self.assertEqual(second["data"]["connect_id"], "confirmed")
            self.assertEqual(report.call_count, 2)
            connect.assert_not_called()

    def test_timeout_after_successful_registration_keeps_new_id(self):
        self._registered()
        self.store.save_state("sample", SessionState(access_token="sample"))
        def connect(runner):
            runner.state.last_connect_id = "new-id"
            return Mock(connected=True, connect_id="new-id", preconnect=None)
        with patch.object(bridge, "public_desktop_status", return_value={"connected": True, "auth_complete": True}), patch.object(
            CloudPcRunner, "connect_once", autospec=True, side_effect=connect
        ) as start, patch.object(bridge, "_post_session_status_with_retry", side_effect=TimeoutError):
            first = self.run_request("keepalive-tick")
            self.assertTrue(first["ok"])
            self.assertFalse(first["data"]["control_ok"])
            self.assertEqual(first["data"]["action"], "connect_hold")
            second = self.run_request("keepalive-tick")
            self.assertEqual(second["data"]["action"], "heartbeat")
            self.assertEqual(second["data"]["connect_id"], "new-id")
            start.assert_called_once()

    def test_holder_disconnect_during_report_still_triggers_recovery(self):
        self._registered()
        live = {"connected": True, "main_linked": True}
        dead = {"connected": False, "main_linked": True}
        with patch.object(bridge, "public_desktop_status", side_effect=[live, dead, dead, dead]), patch.object(
            bridge, "_post_session_status_with_retry", side_effect=ReadTimeout("timeout")
        ):
            response = self.run_request("keepalive-tick")
        self.assertFalse(response["ok"])
        self.assertGreater(response["data"]["retry_after"], 0)
        state = self.store.load_state("sample")
        self.assertEqual(state.desktop_fail_streak, 1)
        self.assertEqual(state.last_connect_id, "confirmed")
        with patch.object(bridge, "public_desktop_status", return_value=dead), patch.object(
            bridge.CloudPcProtocolClient, "get_device_info", return_value={"code": 200, "body": {"machineId": "machine"}}
        ), patch.object(
            bridge, "_release_control_session", return_value=({"code": 200}, 200)
        ) as release, patch.object(CloudPcRunner, "connect_once", side_effect=TimeoutError) as connect:
            deferred = self.run_request("keepalive-tick")
            self.assertEqual(deferred["data"]["action"], "recovery_backoff")
            release.assert_not_called()
            connect.assert_not_called()
            state.desktop_retry_at = 0
            self.store.save_state("sample", state)
            self.run_request("keepalive-tick")
            release.assert_called_once()
            self.assertEqual(release.call_args.args[2], "confirmed")
            connect.assert_called_once()

    def test_live_report_has_one_network_attempt_but_release_retains_retry_budget(self):
        transport = CemHttpTransport(bridge.load_env(self.secrets), retries=2, retry_backoff=0)
        self.addCleanup(transport.session.close)
        with patch.object(transport.session, "post", side_effect=ReadTimeout) as post:
            for connected, expected in [(True, 1), (False, 3)]:
                post.reset_mock()
                payload = {"connectList": [bridge.connect_item("id", connected)]}
                with self.assertRaises(ReadTimeout):
                    transport.post(bridge.UPDATE_SESSION_STATUS_PATH, payload, encrypt=False)
                self.assertEqual(post.call_count, expected)

    def test_standalone_status_timeout_preserves_id_and_backoff(self):
        state = SessionState(last_connect_id="existing", client_connect_id="client")
        self.account.interval_seconds = 1
        transport = Mock()
        transport.post.side_effect = ReadTimeout
        runner = CloudPcRunner(transport, self.account, state)
        with patch.object(runner, "connect_once") as connect, patch("ydcloudpc.scheduler.time.sleep") as wait:
            runner.persistent(loops=3)
        connect.assert_not_called()
        self.assertEqual(transport.post.call_count, 3)
        self.assertEqual([call.args[0] for call in wait.call_args_list], [5, 10])
        self.assertEqual((state.last_connect_id, state.client_connect_id), ("existing", "client"))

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

    def test_rare_disconnect_logout_and_ticket_refusal_keep_only_safe_evidence(self):
        logs = self.root / "logs"
        tr = CemHttpTransport(bridge.load_env(self.secrets), log_dir=logs)
        self.addCleanup(tr.session.close)
        for login in ("0", "1"):
            req = {"loginStatus": login, "connectList": [bridge.connect_item("private", False)]}
            tr._write_log(RealResponse(bridge.UPDATE_SESSION_STATUS_PATH, "", 200, req,
                                        {"code": 200, "message": "private"}, {}))
        tr._write_log(RealResponse(VERIFY_ACCESS_TICKET_PATH, "", 200, {"accessTicket": "private"},
                                    {"errorCode": 401, "message": "ticket失效 private"}, {}))
        rows = [json.loads(p.read_text()) for p in logs.glob("*.json")]
        self.assertEqual({r.get("event") for r in rows}, {"disconnect", "logout", None})
        by_event = {r.get("event"): r for r in rows}
        self.assertIn("disconnect", by_event)
        self.assertIn("logout", by_event)
        self.assertIn("ticket_invalid", {r.get("authReason") for r in rows})
        self.assertNotIn("private", str(rows))

    def test_negative_issuance_ack_does_not_log_success_or_credentials(self):
        logs = self.root / "logs"
        tr = CemHttpTransport(bridge.load_env(self.secrets), log_dir=logs)
        self.addCleanup(tr.session.close)
        tr._write_log(RealResponse(VERIFY_ACCESS_TICKET_PATH, "", 200, {"accessTicket": "private"},
            {"code": 200, "body": {"accessToken": "private", "accessTicket": "private", "success": False}}, {}))
        record = json.loads(next(logs.glob("*.json")).read_text())
        self.assertIs(record["ok"], False)
        self.assertNotIn("private", str(record))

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
