from __future__ import annotations

import io
import json
import runpy
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from requests.exceptions import ReadTimeout

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "bridge")]

import protocol_bridge as bridge
from ydcloudpc import builders, service
from ydcloudpc.models import AccountConfig, DeviceProfile, SessionState
from ydcloudpc.real_transport import CemHttpTransport
from ydcloudpc.scheduler import CloudPcRunner, RunnerProtocolError

DENIED = {"state": "EXCEPTION", "errorCode": "401"}
OK = {"state": "OK", "errorCode": 200}
LIVE = {"connected": True, "auth_complete": True}


def reply(data):
    return SimpleNamespace(status_code=200, response=data)


class AuthBoundaries(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.account = AccountConfig("fixture", "demo", machine_id="bound", mode="persistent")
        self.args = SimpleNamespace(runtime=str(self.root), account_id="fixture", log_dir=None,
                                    code="sample-code", password="sample-entry", mobile=None, save_first=True)
        self.state = SessionState(access_token="old", access_ticket="ticket")
        self.transport = Mock()
        self.device = DeviceProfile.stable_for_account("fixture")
        self.client = service.CloudPcProtocolClient(self.transport, self.account, self.device, self.state)
        self.store = bridge.ConfigStore(self.root)
        self.ctx = (self.store, self.client, self.account, self.device, self.state, self.transport)

    def run_cmd(self, command=bridge.cmd_keepalive_tick, *, desktop=None):
        output = io.StringIO()
        with redirect_stdout(output), patch.object(bridge, "build_client", return_value=self.ctx), patch.object(
            bridge, "public_desktop_status", return_value=desktop or {"connected": False}
        ):
            command(self.args)
        return json.loads(output.getvalue())

    @property
    def paths(self):
        return [call.args[0] for call in self.transport.post.call_args_list]

    def test_device_info_and_ticket_denied_pause_without_registration_or_password_login(self):
        self.transport.post.side_effect = [reply(DENIED), reply(DENIED)]
        for _ in range(3):
            result = self.run_cmd()
            self.assertFalse(result["ok"])
            self.assertFalse(result["data"].get("needs_login"))
            self.assertEqual(result["data"]["action"], "auth_required")
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, service.VERIFY_ACCESS_TICKET_PATH])
        saved = self.store.load_state("fixture")
        self.assertTrue(saved.auth_required)
        self.assertFalse(saved.access_ticket or saved.access_token or saved.desktop_fail_streak)

    def test_ordinary_expiry_can_sign_in_once_then_confirm_only_on_next_heartbeat(self):
        self.state.last_connect_id = "bound-id"
        self.transport.post.side_effect = [reply({**DENIED, "errorMessage": "token失效"}), reply(DENIED),
            reply({**OK, "body": {"accessToken": "new", "isCurrentDeviceTrustBeforeLogin": False}}), reply(OK)]
        result = self.run_cmd(desktop=LIVE)
        self.assertTrue(result["data"]["password_recovery"])
        self.assertEqual(result["data"]["power_state"], "unknown")
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH, service.VERIFY_ACCESS_TICKET_PATH])
        self.assertTrue(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertTrue(self.state.auth_refresh_pending)
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths[-1], builders.LOGIN_VERIFY_PATH)
        self.assertTrue(self.run_cmd(desktop=LIVE)["ok"])
        self.assertFalse(self.state.auth_refresh_pending)
        self.assertEqual(self.state.last_connect_id, "bound-id")
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH, service.VERIFY_ACCESS_TICKET_PATH,
                                      builders.LOGIN_VERIFY_PATH, builders.UPDATE_SESSION_STATUS_PATH])
        self.transport.post.side_effect = [reply(DENIED)]
        self.assertFalse(self.run_cmd(desktop=LIVE)["data"]["password_recovery"])  # cooldown
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths.count(builders.LOGIN_VERIFY_PATH), 1)

    def test_disconnect_then_expiry_and_trust_preserve_registration_without_sms_or_power_actions(self):
        self.state.last_connect_id = "old-id"
        challenge = {"code": "30002009", "body": {"code": "temporary", "refreshCode": "next"}}
        self.transport.post.side_effect = [reply(DENIED), reply(DENIED), reply(challenge)]
        self.assertTrue(self.run_cmd()["data"]["password_recovery"])
        result = self.run_cmd(bridge.cmd_recover_login)
        self.assertFalse(result["ok"])
        self.assertTrue(result["data"]["need_trust"])
        self.assertNotIn("temporary", str(result))
        self.assertFalse(self.run_cmd()["data"]["password_recovery"])
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, service.VERIFY_ACCESS_TICKET_PATH,
                                      builders.LOGIN_VERIFY_PATH])
        self.assertEqual(self.store.load_state("fixture").last_connect_id, "old-id")

    def test_ticket_challenge_blocks_password_and_no_rejection_is_replayed(self):
        self.transport.post.side_effect = [reply(DENIED), reply({**DENIED, "body": {"needSms": True}})]
        self.assertFalse(self.run_cmd()["data"]["password_recovery"])
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, service.VERIFY_ACCESS_TICKET_PATH])

    def test_ticket_only_manual_operation_cannot_exchange_twice_or_replay(self):
        self.state.access_token = None
        self.args.operate = "available"
        self.transport.post.side_effect = [reply({**OK, "body": {"accessToken": "fresh"}}), reply(DENIED)]
        self.assertFalse(self.run_cmd(bridge.cmd_operate)["data"]["password_recovery"])
        self.assertEqual(self.paths, [service.VERIFY_ACCESS_TICKET_PATH, service.RESOURCE_OPERATE_PATH])

    def test_recovery_attempt_consumed_on_disk_before_network_even_on_timeout(self):
        self.state.access_ticket = None
        self.transport.post.return_value = reply(DENIED)
        self.assertTrue(self.run_cmd()["data"]["password_recovery"])

        def lost(*args, **kwargs):
            saved = self.store.load_state("fixture")
            self.assertTrue(saved.auth_required and saved.last_password_recovery_at)
            self.assertFalse(saved.password_recovery_allowed)
            raise ReadTimeout("private")

        self.transport.post.side_effect = lost
        result = self.run_cmd(bridge.cmd_recover_login)
        self.assertFalse(result["ok"])
        self.assertNotIn("private", str(result))
        self.state = self.client.state = self.store.load_state("fixture")
        self.ctx = (*self.ctx[:4], self.state, self.transport)
        self.state.last_password_recovery_at -= 7200
        self.assertFalse(self.run_cmd()["data"]["password_recovery"])
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, builders.LOGIN_VERIFY_PATH])

    def test_manual_sign_in_cancels_recovery_even_if_response_is_lost(self):
        self.state.access_ticket = None
        self.transport.post.side_effect = [reply(DENIED), ReadTimeout("private")]
        self.assertTrue(self.run_cmd()["data"]["password_recovery"])
        with self.assertRaises(ReadTimeout):
            self.run_cmd(bridge.cmd_password_login)
        self.assertFalse(self.store.load_state("fixture").password_recovery_allowed)
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, builders.LOGIN_VERIFY_PATH])

    def test_transport_close_evidence_is_bounded_and_not_a_power_diagnosis(self):
        path = self.root / "desktop_holder"
        path.mkdir()
        file = path / "last_close.json"
        file.write_text(json.dumps({"updated_at": 4321, "status": {"hold_heartbeats": 3246,
            "close_reason": "TLS peer closed the connection private", "close_at": 1234.9}}))
        bridge.save_all(self.store, "fixture", self.account, self.device, self.state)
        status = self.run_cmd(bridge.cmd_status)["data"]["desktop"]
        self.assertEqual(status, {"connected": False, "last_close_kind": "peer_closed",
                                  "last_close_at": 1234, "last_close_heartbeats": 3246})
        file.write_text("{")
        self.assertEqual(bridge._close_evidence(self.args.runtime), {})
        self.transport.post.assert_not_called()

    def test_stale_release_keeps_login_and_fails_closed_on_unknown_ack(self):
        self.state.last_connect_id = "pending"
        authorized = reply({**OK, "body": [{"machineId": "bound", "resourceStatus": "available"}]})
        self.transport.post.side_effect = [authorized, reply({"errorCode": "400"}), authorized, reply(OK)]
        with patch.object(CloudPcRunner, "connect_once", side_effect=TimeoutError) as connect:
            self.assertEqual(self.run_cmd()["data"]["action"], "control_error")
            self.assertEqual(self.store.load_state("fixture").last_connect_id, "pending")
            connect.assert_not_called()
            self.assertEqual(self.run_cmd()["data"]["action"], "control_error")
            connect.assert_called_once()
        self.assertIsNone(self.store.load_state("fixture").last_connect_id)
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, builders.UPDATE_SESSION_STATUS_PATH] * 2)
        payload = self.transport.post.call_args.args[1]
        self.assertFalse(payload["connectList"][0]["connectStatus"])
        self.assertEqual(payload["loginStatus"], "1")

    def test_stopping_holder_preserves_login_only_explicit_logout_logs_out(self):
        self.transport.post.return_value = reply(OK)
        with patch.object(bridge, "stop_desktop_session", return_value={"ok": True}):
            for cmd, login in ((bridge.cmd_stop_session, "1"), (bridge.cmd_logout, "0")):
                self.state.last_connect_id = "bound-id"
                self.assertTrue(self.run_cmd(cmd)["ok"])
                self.assertEqual(self.transport.post.call_args.args[1]["loginStatus"], login)
        self.assertTrue(self.state.auth_required)
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH] * 2)

    def test_explicit_trust_challenge_must_not_attempt_ticket_exchange(self):
        self.transport.post.return_value = reply({"errorCode": "30002009"})
        self.assertEqual(self.run_cmd()["data"]["action"], "auth_required")
        self.assertFalse(self.state.password_recovery_allowed)
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH])

    def test_live_rejection_can_exchange_once_without_replaying_heartbeat(self):
        self.state.last_connect_id = "active"
        self.transport.post.side_effect = [reply(DENIED), reply({**OK, "body": {"accessToken": "renewed"}}), reply(DENIED)]
        self.assertEqual(self.run_cmd(desktop=LIVE)["data"]["action"], "auth_renewed")
        self.assertEqual(self.state.access_token, "renewed")
        self.assertTrue(self.store.load_state("fixture").auth_refresh_pending)
        self.assertEqual(self.run_cmd(desktop=LIVE)["data"]["action"], "auth_required")
        self.assertEqual(self.state.last_connect_id, "active")
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH, service.VERIFY_ACCESS_TICKET_PATH,
                                      builders.UPDATE_SESSION_STATUS_PATH])
        self.assertEqual(self.state.desktop_fail_streak, 0)

    def test_timeout_does_not_force_a_new_login_or_clear_registration(self):
        self.state.last_connect_id = "old-id"
        self.transport.post.side_effect = ReadTimeout("private")
        result = self.run_cmd()
        self.assertEqual(result["data"]["action"], "control_error")
        self.assertNotIn("private", str(result))
        self.assertEqual((self.state.last_connect_id, self.state.access_token), ("old-id", "old"))
        self.assertEqual(self.state.desktop_fail_streak, 0)

    def test_periodic_mode_reuses_holder_and_clears_pending_on_confirmation(self):
        self.account.mode = "periodic"
        self.state.auth_refresh_pending = True
        self.state.last_connect_id = "existing"
        self.transport.post.return_value = reply(OK)
        self.assertEqual(self.run_cmd(desktop=LIVE)["data"]["action"], "heartbeat")
        self.assertFalse(self.state.auth_refresh_pending)
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH])

    def test_power_transition_and_shutdown_never_create_holder_or_machine_record(self):
        with patch.object(bridge, "start_desktop_session") as start:
            for flag, cn, action in [("onAvailable", "", "power_starting"), ("available", "开机中", "power_starting"),
                                     ("onShutdown", "", "power_stopping"), ("shutdown", "已关机", "powered_off")]:
                row = {"machineId": "bound", "machineStatus": "available", "resourceStatus": flag, "resourceStatusCn": cn}
                self.transport.post.return_value = reply({**OK, "body": [{"machineId": "other"}, row]})
                result = self.run_cmd()
                self.assertEqual(result["data"]["action"], action)
                self.assertGreaterEqual(result["data"]["retry_after"], 30)
            start.assert_not_called()
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH] * 4)
        self.assertEqual(self.state.desktop_fail_streak, 0)

    def test_discovery_cannot_replace_binding_or_use_cached_response(self):
        self.state.last_login_response = {**OK, "body": {"machineId": "cached"}}
        self.transport.post.return_value = reply({**OK, "body": {"machineId": "other"}})
        result = self.run_cmd(bridge.cmd_discover)
        self.assertIsNone(result["data"]["selected"])
        self.assertEqual(self.account.machine_id, "bound")
        self.assertNotIn("cached", str(result))
        self.assertEqual(self.run_cmd()["data"]["action"], "machine_missing")

    def test_challenge_cannot_be_satisfied_by_an_old_token(self):
        self.transport.post.return_value = reply({"errorCode": "30002009", "body": {"code": "step", "refreshCode": "next"}})
        result = self.run_cmd(bridge.cmd_password_login)
        self.assertFalse(result["ok"])
        self.assertTrue(result["data"]["need_trust"])
        self.assertFalse(result["data"]["has_token"])
        self.assertEqual(self.state.code, "step")
        self.assertNotIn("step", str(result))
        self.assertEqual(self.paths, [builders.LOGIN_VERIFY_PATH])

    def test_success_requires_this_attempt_and_new_ticket_exchange(self):
        for cmd in (bridge.cmd_trust_device, bridge.cmd_sms_login, bridge.cmd_two_factor, bridge.cmd_password_login):
            self.state.access_token = "stale"
            self.transport.post.side_effect = [reply({**OK, "body": {"accessTicket": "new-ticket"}}),
                                               reply({**OK, "body": {"accessToken": "new-token"}})]
            result = self.run_cmd(cmd)
            self.assertTrue(result["ok"])
            self.assertTrue(result["data"]["has_token"])
            self.assertNotIn("new-token", str(result))
            self.assertNotIn("new-ticket", str(result))
            self.assertEqual(self.state.access_token, "new-token")
            self.assertEqual(self.transport.post.call_args.args[1]["accessTicket"], "new-ticket")

    def test_failed_trust_and_failed_ticket_exchange_are_not_success(self):
        self.transport.post.side_effect = [reply({"errorCode": "400"}),
            reply({**OK, "body": {"accessTicket": "new", "isCurrentDeviceTrustBeforeLogin": False}}), reply(DENIED)]
        for _ in range(2):
            result = self.run_cmd(bridge.cmd_trust_device)
            self.assertFalse(result["ok"] or result["data"]["has_token"])
        self.assertEqual(self.paths[-1], service.VERIFY_ACCESS_TICKET_PATH)
        self.assertTrue(self.state.auth_required)

    def test_device_registration_heartbeat_and_machine_denials_stop_immediately(self):
        for index in (0, 1, 2):
            self.transport.reset_mock()
            self.transport.post.side_effect = [reply(OK)] * index + [reply(DENIED)]
            runner = CloudPcRunner(self.transport, self.account, self.state, self.device)
            with self.assertRaises(service.AuthenticationRequired):
                runner.connect_once()
            self.assertEqual(len(self.paths), index + 1)

    def test_failed_preconnect_preserves_reason_and_cannot_register(self):
        self.transport.post.return_value = reply(OK)
        for pre in ({"error": "offline"}, {"desktopSession": {"ok": False, "reason": "offline"}}):
            runner = CloudPcRunner(self.transport, self.account, self.state, self.device, pre_connect=lambda: pre)
            with self.assertRaisesRegex(RunnerProtocolError, "offline"):
                runner.connect_once()
        self.assertNotIn(builders.MACHINE_CONNECT_PATH, self.paths)

    def test_real_holder_failure_sets_backoff_not_registration(self):
        self.transport.post.side_effect = [reply({**OK, "body": [{"machineId": "bound"}]}), reply(OK), reply(OK)]
        with patch.object(bridge, "_fetch_csap", return_value={"session_params": {}}), patch.object(
            bridge, "start_desktop_session", return_value={"ok": False, "message": "desktop auth not established"}
        ):
            result = self.run_cmd()
        self.assertIn("desktop auth not established", result["message"])
        self.assertEqual(result["data"]["action"], "connect_failed")
        self.assertEqual(self.state.desktop_fail_streak, 1)
        self.assertEqual(self.run_cmd()["data"]["action"], "recovery_backoff")
        self.assertNotIn(builders.MACHINE_CONNECT_PATH, self.paths)

    def test_settle_marker_defers_without_network_or_blocking_worker(self):
        self.assert_settling()

    def assert_settling(self):
        path = self.root / "desktop_holder"
        path.mkdir()
        (path / "reconnect_marker.json").touch()
        with patch.object(bridge, "_read_reconnect_marker", return_value={"at": time.time(), "forced_kill": True}):
            result = self.run_cmd()
        self.assertEqual(result["data"]["action"], "settling")
        self.assertGreaterEqual(result["data"]["retry_after"], 149)
        self.transport.post.assert_not_called()
        self.assertEqual(self.state.desktop_fail_streak, 0)

    def test_expired_credentials_cannot_skip_settling_or_recovery_deadlines(self):
        self.state.access_token = self.state.access_ticket = None
        self.state.auth_required = self.state.password_recovery_allowed = True
        self.state.desktop_retry_at = time.time() + 90
        self.assertEqual(self.run_cmd()["data"]["action"], "recovery_backoff")
        self.state.desktop_retry_at = 0
        self.assert_settling()

    def test_http_denial_cannot_mask_interactive_auth_or_convert_it_to_expiry(self):
        env = bridge.CemEnvironment.from_json({"access_key": "fixture", "signature_secret": "fixture"})
        http = CemHttpTransport(env, retries=0)
        self.addCleanup(http.session.close)
        for status, data in [(401, {"errorCode": 30002009}), (401, {"errorCode": 401, "message": "二次验证"}),
                             (403, {**DENIED, "message": "token失效"}), (401, {"body": {"code": "30002009"}})]:
            denied = Mock(status_code=status, headers={})
            denied.json.return_value = data
            with patch.object(http.session, "post", return_value=denied):
                response = http.post(service.GET_DEVICE_INFO_PATH, {}, encrypt=False).response
            self.assertFalse(service.is_ok(response))
            with self.assertRaises(service.AuthenticationRequired) as denied_auth:
                service.require_authorized(response)
            self.assertFalse(denied_auth.exception.allow_exchange)

    def test_http_401_plain_text_and_no_replay_or_auth_secrets_in_logs(self):
        env = bridge.CemEnvironment.from_json({"access_key": "fixture", "signature_secret": "fixture"})
        logs = self.root / "logs"
        http = CemHttpTransport(env, log_dir=logs, retries=2, retry_backoff=0)
        self.addCleanup(http.session.close)
        denied = Mock(status_code=401, headers={}, text="private-response")
        denied.json.side_effect = ValueError
        with patch.object(http.session, "post", return_value=denied):
            response = http.post(builders.TRUST_DEVICE_PATH, {"code": "private-request"}, encrypt=False)
            self.assertTrue(service.auth_denied(response.response))
        with patch.object(http.session, "post", side_effect=ReadTimeout("private-error")) as post:
            for path in (builders.LOGIN_VERIFY_PATH, builders.SEND_VERIFY_SMS_PATH, service.RESOURCE_OPERATE_PATH,
                         builders.MACHINE_CONNECT_PATH, service.VERIFY_ACCESS_TICKET_PATH):
                post.reset_mock()
                with self.assertRaises(ReadTimeout):
                    http.post(path, {}, encrypt=False)
                self.assertEqual(post.call_count, 1)
        for path in logs.glob("*.json"):
            self.assertNotIn("private-", path.read_text())

    def test_health_counts_missing_enabled_but_not_disabled_stale_runtime(self):
        script = runpy.run_path(str(ROOT.parent / "scripts/protocol-healthcheck.py"))
        db = sqlite3.connect(self.root / "platform.db")
        self.addCleanup(db.close)
        with db:
            db.executescript("""CREATE TABLE cloud_accounts(id TEXT, status TEXT, enabled INTEGER);
                INSERT INTO cloud_accounts VALUES ("active", "auth_required", 1), ("disabled", "error", 0);""")
        self.assertEqual(script["_enabled_accounts"](self.root), [("active", "auth_required")])
        _, failures = script["_checks"](self.root / "missing", min_uptime=0, max_status_age=10)
        self.assertIn("desktop is not connected", failures)
        self.assertIn("login required or unavailable", failures)
        self.assertIn("holder status is missing or invalid", failures)
        self.assertNotIn("999999", str(failures))
