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
from ydcloudpc.csap import CsapTarget
from ydcloudpc.models import AccountConfig, DeviceProfile, SessionState
from ydcloudpc.real_transport import CemHttpTransport
from ydcloudpc.scheduler import CloudPcRunner, RunnerProtocolError

DENIED = {"state": "EXCEPTION", "errorCode": "401"}
OK = {"state": "OK", "errorCode": 200}
LIVE = {"connected": True, "auth_complete": True}
READY = {**LIVE, "auth_stage": "holding", "agent_logon_state": 1, "main_linked": True,
         "ticket_ok": True, "main_init_seen": True, "channels_list_seen": True}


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
        bridge.save_all(self.store, "fixture", self.account, self.device, self.state)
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

    def test_each_auth_denial_is_identified_without_inventing_an_expiry(self):
        self.state.token_received_at = 101
        self.state.ticket_received_at = 1
        self.transport.post.side_effect = [reply({**DENIED, "message": "token失效 private"}),
                                           reply({**DENIED, "message": "ticket失效 private"})]
        # Isolate the reactive 401 path from the proactive age heuristic.
        with patch.object(bridge.time, "time", return_value=100001), \
                patch.object(bridge, "_proactive_refresh_due", return_value=False):
            result = self.run_cmd()
        data = result["data"]
        self.assertEqual((data["auth_reason"], data["ticket_result"]), ("token_invalid", "ticket_invalid"))
        self.assertEqual((data["token_age_sec"], data["ticket_age_sec"]), (99900, 100000))
        self.assertNotIn("private", str(result))
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, service.VERIFY_ACCESS_TICKET_PATH])
        self.assertEqual(service.auth_reason(DENIED), "unauthorized")
        self.assertEqual(bridge._credential_ages(SessionState()), {})

    def test_explicitly_invalid_ticket_is_not_submitted_for_exchange(self):
        self.transport.post.return_value = reply({**DENIED, "message": "ticket失效"})
        result = self.run_cmd()
        self.assertEqual(result["data"]["auth_reason"], "ticket_invalid")
        self.assertEqual(result["data"]["ticket_result"], "skipped")
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH])
        self.assertFalse(self.state.access_token or self.state.access_ticket)

    def test_transient_exchange_outage_retains_ticket_and_recovers_on_next_tick(self):
        self.state.last_connect_id = "active"
        self.transport.post.side_effect = [reply(DENIED), reply({"errorCode": 429, "state": "EXCEPTION"}),
            reply({**OK, "body": {"accessToken": "fresh"}}), reply(OK)]
        first = self.run_cmd(desktop=LIVE)["data"]
        self.assertEqual(first["action"], "ticket_pending")
        self.assertEqual(first["auth_reason"], "unauthorized")
        self.assertEqual(first["ticket_result"], "rate_limited")
        self.assertFalse(first["password_recovery"])
        self.assertEqual(self.store.load_state("fixture").access_ticket, "ticket")
        self.assertFalse(self.state.auth_required)
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH, service.VERIFY_ACCESS_TICKET_PATH])
        self.assertIn(first["retry_after"], (29, 30))
        self.assertEqual(self.run_cmd(desktop=LIVE)["data"]["ticket_result"], "backoff")
        self.assertEqual(self.transport.post.call_count, 2)
        with patch.object(bridge.time, "time", return_value=self.state.ticket_retry_at + 1):
            self.assertTrue(self.run_cmd(desktop=LIVE)["ok"])
        self.assertEqual(self.state.ticket_fail_streak, 0)
        self.assertEqual(self.state.access_token, "fresh")
        self.assertEqual(self.state.last_connect_id, "active")
        self.assertEqual(self.paths[2:], [service.VERIFY_ACCESS_TICKET_PATH, builders.UPDATE_SESSION_STATUS_PATH])

    def test_ticket_retry_after_survives_restart_manual_wakes_and_transport_timeouts(self):
        throttled = reply({"errorCode": 429})
        throttled.headers = {"Retry-After": "180"}
        self.transport.post.side_effect = [reply(DENIED), throttled, ReadTimeout("private"),
                                           reply({"errorCode": 503}), reply(DENIED)]
        with patch.object(bridge.time, "time", return_value=1000):
            self.assertEqual(self.run_cmd()["data"]["retry_after"], 180)
        self.state = self.store.load_state("fixture")
        self.client = service.CloudPcProtocolClient(self.transport, self.account, self.device, self.state)
        self.ctx = (self.store, self.client, self.account, self.device, self.state, self.transport)
        with patch.object(bridge.time, "time", return_value=1170):
            self.assertEqual(self.run_cmd()["data"]["retry_after"], 10)
            with self.assertRaises(service.ProtocolError):
                self.run_cmd(bridge.cmd_discover)
        self.assertEqual(self.transport.post.call_count, 2)
        for now, reason, delay in [(1180, "unconfirmed", 60), (1240, "provider_error", 120)]:
            with patch.object(bridge.time, "time", return_value=now):
                result = self.run_cmd()
            self.assertEqual(result["data"]["ticket_result"], reason)
            self.assertEqual(result["data"]["retry_after"], delay)
            self.assertNotIn("private", str(result))
            self.assertFalse(self.state.password_recovery_allowed)
            self.assertFalse(self.state.auth_required)
        with patch.object(bridge.time, "time", return_value=1360):
            self.assertEqual(self.run_cmd()["data"]["action"], "auth_required")
        self.assertEqual(self.state.ticket_retry_at, 0)
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH] + [service.VERIFY_ACCESS_TICKET_PATH] * 4)

    def test_negative_status_ack_never_confirms_login_or_marks_report_healthy(self):
        self.state.last_connect_id = "active"
        self.state.auth_refresh_pending = True
        self.state.power_target = "bound"
        self.state.power_result = "accepted"
        self.state.last_login_heartbeat_at = 123
        for negative in ({"success": False}, {"body": {"success": False}},
                         {"body": False}, {"body": {"state": "FAILED"}}):
            with self.subTest(negative=negative):
                self.transport.reset_mock()
                self.transport.post.return_value = reply({**OK, **negative, "message": "private"})
                result = self.run_cmd(desktop=READY)
                self.assertTrue(result["ok"])  # holder only; the report failed
                self.assertFalse(result["data"]["control_ok"])
                self.assertTrue(self.store.load_state("fixture").auth_refresh_pending)
                self.assertEqual(self.state.last_login_heartbeat_at, 123)
                self.assertEqual(self.state.power_result, "accepted")
                self.assertNotIn("private", result["data"]["warning"])
                self.assertEqual(self.state.last_connect_id, "active")
                self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH])
        self.transport.post.return_value = reply(OK)
        self.assertTrue(self.run_cmd(desktop=READY)["data"]["control_ok"])
        self.assertFalse(self.state.auth_refresh_pending)
        self.assertGreater(self.state.last_login_heartbeat_at, 123)
        self.assertEqual(self.state.power_result, "")

    def test_registration_and_resource_discovery_reject_negative_payloads(self):
        self.transport.post.return_value = reply({**OK, "body": {"success": False, "machineId": "bound",
                                                "loginUid": "fake", "connectId": "fake"}})
        for operation in (self.client.record_device_info, self.client.machine_connect, self.client.discover_machines):
            with self.assertRaises(service.ProtocolError):
                operation()
        self.assertFalse(self.state.server_login_uid or self.state.last_connect_id)
        self.state.auth_refresh_pending = True
        with patch.object(CloudPcRunner, "connect_once") as start:
            self.assertEqual(self.run_cmd()["data"]["action"], "control_error")
            start.assert_not_called()
        self.assertTrue(self.store.load_state("fixture").auth_refresh_pending)

    def test_negative_status_ack_is_logged_without_the_payload(self):
        env = bridge.CemEnvironment.from_json({"access_key": "fixture", "signature_secret": "fixture"})
        logs = self.root / "reports"
        http = CemHttpTransport(env, log_dir=logs, retries=0)
        self.addCleanup(http.session.close)
        call = Mock(status_code=200, headers={})
        call.json.side_effect = [OK, {**OK, "body": {"success": False, "message": "private"}}]
        with patch.object(http.session, "post", return_value=call):
            for _ in range(2):
                http.post(builders.UPDATE_SESSION_STATUS_PATH, {"sample": "private"}, encrypt=False)
        records = [json.loads(p.read_text()) for p in logs.glob("*.json")]
        self.assertEqual(len(records), 1)
        self.assertFalse(records[0]["ok"])
        self.assertTrue(records[0]["ackRejected"])
        self.assertNotIn("private", str(records))

    def test_negative_release_ack_cannot_be_mistaken_for_a_clean_release(self):
        self.state.last_connect_id = "pending"
        self.transport.post.return_value = reply({**OK, "body": {"success": False}})
        with patch.object(bridge, "stop_desktop_session", return_value={"ok": True}):
            result = self.run_cmd(bridge.cmd_stop_session)
        self.assertFalse(result["data"]["release_ok"])
        self.assertEqual(self.store.load_state("fixture").last_connect_id, "pending")
        runner = CloudPcRunner(self.transport, self.account, self.state, self.device)
        with self.assertRaises(service.ProtocolError):
            runner.disconnect_once()
        self.assertEqual(self.state.last_connect_id, "pending")
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH] * 2)

    def test_ack_throttling_does_not_retry_in_worker_or_release_live_registration(self):
        self.state.last_connect_id = "active"
        self.transport.post.return_value = reply({"state": "EXCEPTION", "code": 429})
        with patch.object(bridge.time, "sleep") as wait:
            result = self.run_cmd(desktop=LIVE)
        wait.assert_not_called()
        self.assertTrue(result["ok"])
        self.assertFalse(result["data"]["control_ok"])
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH])
        self.assertEqual((self.state.last_connect_id, self.state.access_token), ("active", "old"))

    def test_exchange_needs_a_real_credential_and_does_not_claim_renewal_on_empty_success(self):
        self.transport.post.side_effect = [reply(DENIED), reply({**OK, "body": {"accessToken": {"nested": "private"}}})]
        result = self.run_cmd()
        self.assertEqual(result["data"]["action"], "auth_required")
        self.assertEqual(result["data"]["ticket_result"], "missing_token")
        self.assertFalse(result["data"]["password_recovery"])
        self.assertNotIn("private", str(result))
        self.assertFalse(self.state.access_token)

    def test_only_issuance_can_rotate_credentials_and_a_new_token_does_not_reset_ticket_age(self):
        self.state.ticket_received_at = 10
        self.transport.post.side_effect = [
            reply({**OK, "body": {"accessToken": "first"}}),
            reply({**OK, "body": {"token": "other", "ticket": "unrelated", "code": 200}}),
            reply({**OK, "body": {"accessToken": "second", "accessTicket": "rotated"}}),
        ]
        self.client.verify_access_ticket()
        self.client.login_user_info()
        self.assertEqual((self.state.access_token, self.state.access_ticket), ("first", "ticket"))
        self.assertEqual(self.state.ticket_received_at, 10)
        self.assertGreater(self.state.token_received_at, 10)
        self.client.verify_access_ticket()
        self.assertEqual((self.state.access_token, self.state.access_ticket), ("second", "rotated"))
        self.assertGreater(self.state.ticket_received_at, 10)
        self.assertIsNone(self.state.last_login_response)

    def test_exchange_rotation_is_persisted_without_guessing_from_token_success(self):
        for ticket, expected in [(None, "not_returned"), ("unchanged-fixture", "unchanged"),
                                 ("replacement-fixture", "rotated")]:
            with self.subTest(expected=expected):
                self.transport.reset_mock()
                state = SessionState(access_token="old", access_ticket="unchanged-fixture", ticket_received_at=100)
                bridge.save_all(self.store, "fixture", self.account, self.device, state)
                self.reload_login()
                body = {"accessToken": "access-fixture"}
                if ticket:
                    body["accessTicket"] = ticket
                self.transport.post.side_effect = [reply(DENIED), reply({**OK, "body": body})]
                with patch.object(bridge.time, "time", return_value=1000):
                    result = self.run_cmd()
                self.assertEqual(result["data"]["action"], "auth_renewed")
                self.reload_login()
                self.assertEqual(self.state.access_ticket, ticket or "unchanged-fixture")
                self.assertEqual(self.state.ticket_received_at, 1000 if expected == "rotated" else 100)
                with patch.object(bridge.time, "time", return_value=1020):
                    status = self.run_cmd(bridge.cmd_status)["data"]["state"]
                self.assertEqual(status["ticket_age_sec"], 20 if expected == "rotated" else 920)
                self.assertEqual(status["token_age_sec"], 20)
                self.assertEqual(status.get("ticket_rotation"), expected)
                self.assertEqual(result["data"].get("ticket_rotation"), expected)
                self.assertNotIn("-fixture", str((result, status)))
                self.assertEqual(self.transport.post.call_count, 2)

    def test_rotation_after_backoff_is_reported_once_and_does_not_retry_login(self):
        self.state.last_connect_id = "existing"
        bridge.save_all(self.store, "fixture", self.account, self.device, self.state)
        # Isolate reactive backoff/rotation from the proactive age heuristic.
        proactive_off = patch.object(bridge, "_proactive_refresh_due", return_value=False)
        proactive_off.start()
        self.addCleanup(proactive_off.stop)
        self.transport.post.side_effect = [reply(DENIED), reply({"errorCode": 429}),
            reply({**OK, "body": {"accessToken": "access-fixture", "accessTicket": "replacement-fixture"}}),
            reply(OK), reply(OK)]
        with patch.object(bridge.time, "time", return_value=1000):
            first = self.run_cmd(desktop=LIVE)["data"]
        self.assertEqual(first["action"], "ticket_pending")
        self.assertNotIn("ticket_rotation", first)
        self.reload_login()
        with patch.object(bridge.time, "time", return_value=1031):
            result = self.run_cmd(desktop=LIVE)["data"]
        self.reload_login()
        self.assertEqual(self.state.access_ticket, "replacement-fixture")
        self.assertEqual(self.state.ticket_received_at, 1031)
        self.assertEqual(result.get("ticket_rotation"), "rotated")
        self.assertNotIn("-fixture", str(result))
        self.assertNotIn("ticket_rotation", self.run_cmd(desktop=LIVE)["data"])
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH, service.VERIFY_ACCESS_TICKET_PATH,
                         service.VERIFY_ACCESS_TICKET_PATH, builders.UPDATE_SESSION_STATUS_PATH,
                         builders.UPDATE_SESSION_STATUS_PATH])

    def test_rotation_rejects_a_negative_ack_inside_a_success_envelope(self):
        for negative in ({"success": False}, {"state": "FAILED"}):
            with self.subTest(negative=negative):
                self.state = SessionState(access_ticket="old")
                self.store.save_state("fixture", self.state)
                self.reload_login()
                self.transport.post.return_value = reply({**OK, "body": {**negative,
                    "accessToken": "invalid-fixture", "accessTicket": "invalid-fixture"}})
                with self.assertRaises(service.AuthenticationRequired):
                    self.client.require_session()
                self.assertFalse(self.state.access_token or self.state.access_ticket)
                self.assertEqual(self.client.ticket_result, "rejected")

    def test_rotation_echo_at_interactive_login_does_not_reset_receipt_age(self):
        self.state.ticket_received_at = 100
        bridge.save_all(self.store, "fixture", self.account, self.device, self.state)
        self.transport.post.return_value = reply({**OK, "body": {"accessToken": "access-fixture",
                                                                "accessTicket": "ticket"}})
        with patch.object(bridge.time, "time", return_value=1000):
            self.assertTrue(self.run_cmd(bridge.cmd_sms_login)["ok"])
        self.reload_login()
        self.assertEqual(self.state.ticket_received_at, 100)
        self.assertNotIn("ticket_rotation", self.run_cmd(bridge.cmd_status)["data"]["state"])

    def test_rotation_is_not_reused_across_login_logout_and_revocation(self):
        self.state.ticket_rotation = "rotated"
        self.state.ticket_received_at = 100
        bridge.save_all(self.store, "fixture", self.account, self.device, self.state)
        self.transport.post.return_value = reply({**OK, "body": {"accessToken": "access-fixture"}})
        self.assertTrue(self.run_cmd(bridge.cmd_sms_login)["ok"])
        self.reload_login()
        self.assertFalse(self.state.access_ticket or self.state.ticket_received_at or self.state.ticket_rotation)
        self.assertNotIn("ticket_rotation", self.run_cmd(bridge.cmd_status)["data"]["state"])
        self.state.access_ticket = "new-fixture"
        self.state.ticket_received_at = 200
        self.state.ticket_rotation = "rotated"
        self.transport.post.return_value = reply({**DENIED, "message": "ticket失效"})
        self.assertEqual(self.run_cmd()["data"]["action"], "auth_required")
        self.reload_login()
        self.assertFalse(self.state.ticket_rotation or self.state.access_ticket or self.state.ticket_received_at)
        self.state.ticket_rotation = "rotated"
        with patch.object(bridge, "stop_desktop_session"):
            self.run_cmd(bridge.cmd_logout)
        self.assertFalse(self.store.load_state("fixture").ticket_rotation)

    def test_unknown_rotation_value_is_not_shown_or_inferred(self):
        for value in ("", "private-fixture", {"ticket": "private-fixture"}):
            self.state.ticket_rotation = value
            bridge.save_all(self.store, "fixture", self.account, self.device, self.state)
            self.assertNotIn("ticket_rotation", self.run_cmd(bridge.cmd_status)["data"]["state"])
        self.transport.post.assert_not_called()

    def test_successful_discovery_confirms_fresh_login_before_desktop_is_connected(self):
        self.state.auth_refresh_pending = True
        self.transport.post.return_value = reply({**OK, "body": {"machineId": "bound"}})
        self.assertTrue(self.run_cmd(bridge.cmd_discover)["ok"])
        self.assertFalse(self.store.load_state("fixture").auth_refresh_pending)
        self.transport.post.side_effect = [reply(DENIED), reply({**OK, "body": {"accessToken": "fresh"}})]
        self.assertEqual(self.run_cmd()["data"]["action"], "auth_renewed")
        self.assertEqual(self.paths.count(service.VERIFY_ACCESS_TICKET_PATH), 1)

    def test_nested_throttle_beats_success_envelope_and_new_credential_fields(self):
        throttled = reply({**OK, "body": {"errorCode": 429, "accessToken": "unexpected"}})
        throttled.headers = {"retry-after": "180"}
        self.transport.post.side_effect = [reply(DENIED), throttled]
        data = self.run_cmd()["data"]
        self.assertEqual(data["action"], "ticket_pending")
        self.assertEqual(data["ticket_result"], "rate_limited")
        self.assertIn(data["retry_after"], (179, 180))
        self.assertEqual(self.state.access_ticket, "ticket")
        self.assertIsNone(self.state.access_token)

    def test_http_outage_cannot_issue_or_invalidate_credentials(self):
        env = bridge.CemEnvironment.from_json({"access_key": "fixture", "signature_secret": "fixture"})
        http = CemHttpTransport(env, retries=0)
        self.addCleanup(http.session.close)
        for status in (408, 429, 500, 502, 503):
            for body in ({**OK, "body": {"accessToken": "unexpected"}}, {**DENIED, "message": "ticket失效"}):
                error = Mock(status_code=status, headers={})
                error.json.return_value = body
                with patch.object(http.session, "post", return_value=error):
                    response = http.post(service.VERIFY_ACCESS_TICKET_PATH, {}, encrypt=False).response
                self.assertFalse(service.is_ok(response))
                self.assertFalse(service.auth_denied(response))
                self.assertEqual(response["errorCode"], status)

    def test_existing_exchange_backoff_blocks_duplicate_interactive_login_after_restart(self):
        bridge.save_all(self.store, "fixture", self.account, self.device, self.state)
        self.transport.post.side_effect = [reply(DENIED), reply({"errorCode": 503})]
        with patch.object(bridge.time, "time", return_value=1000):
            self.assertEqual(self.run_cmd()["data"]["action"], "ticket_pending")
        self.reload_login()
        self.args.code_type = "login"
        with patch.object(bridge.time, "time", return_value=1010):
            status = self.run_cmd(bridge.cmd_status)["data"]["state"]
            self.assertEqual(status["ticket_retry_at"], 1030)
            self.assertTrue(status["has_ticket"])
            self.assertFalse(status["has_token"] or status["auth_required"])
            for command in [bridge.cmd_send_sms, bridge.cmd_sms_login, bridge.cmd_password_login,
                            bridge.cmd_trust_device, bridge.cmd_two_factor]:
                pending = self.run_cmd(command)["data"]
                self.assertEqual((pending["action"], pending["retry_after"]), ("ticket_pending", 20))
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, service.VERIFY_ACCESS_TICKET_PATH])

    def test_interactive_transient_errors_cannot_replace_or_clear_preexisting_login(self):
        self.state.last_connect_id = "registered"
        self.state.token_received_at, self.state.ticket_received_at = 1000, 900
        self.store.save_state("fixture", self.state)
        before = self.state.to_json()
        for cmd in [bridge.cmd_password_login, bridge.cmd_trust_device, bridge.cmd_sms_login, bridge.cmd_two_factor]:
            for code in (408, 429, 500, 502, 503, 504):
                self.transport.reset_mock()
                self.transport.post.return_value = reply({**OK, "body": {"errorCode":code,"accessToken":"untrusted"}})
                result = self.run_cmd(cmd)
                self.assertFalse(result["ok"])
                self.assertEqual(result["data"]["action"], "login_unconfirmed")
                self.assertNotIn("untrusted", str(result))
                self.assertEqual(self.transport.post.call_count, 1)
                self.assertEqual(self.state.to_json(), before)
                self.assertEqual(self.store.load_state("fixture").to_json(), before)

    def test_transient_login_with_historical_trust_fields_is_not_a_new_challenge(self):
        before = self.state.to_json()
        for code in (408, 429, 503):
            self.transport.post.return_value = reply({**OK, "body": {
                "errorCode": code, "isCurrentDeviceTrustBeforeLogin": False, "accessTicket": "not-issued",
            }})
            for cmd in (bridge.cmd_password_login, bridge.cmd_trust_device, bridge.cmd_two_factor):
                result = self.run_cmd(cmd)
                self.assertFalse(result["ok"])
                self.assertEqual(result["data"]["action"], "login_unconfirmed")
                self.assertEqual(self.state.to_json(), before)
                self.assertEqual(self.store.load_state("fixture").to_json(), before)
        self.assertEqual(self.transport.post.call_count, 9)

    def test_trust_prompt_sources_are_distinct_and_never_include_provider_data(self):
        for prompt, expected in [
            ({"errorCode": 30002009}, "code_30002009"),
            ({"errorCode": 503, "body": {"code": "30002009"}}, "code_30002009"),
            ({"errorCode": 429, "needTrust": True}, "provider_flag"),
            ({**OK, "body": {"isCurrentDeviceTrustBeforeLogin": False}}, "prior_status"),
            ({"errorCode": 401, "message": "请做可信设备验证 private"}, "message"),
        ]:
            self.transport.post.return_value = reply({**prompt, "extra": "private"})
            result = self.run_cmd(bridge.cmd_password_login)
            self.assertFalse(result["ok"])
            self.assertTrue(result["data"]["need_trust"])
            self.assertEqual(result["data"]["trust_source"], expected)
            self.assertNotIn("private", str(result))
            self.assertTrue(self.state.auth_required)
            self.assertFalse(self.state.password_recovery_allowed)
        self.assertEqual(self.paths, [builders.LOGIN_VERIFY_PATH] * 5)

    def test_explicit_denial_in_a_transient_envelope_must_still_pause(self):
        self.transport.post.return_value = reply({"errorCode": 503, "body": {"code": 401}})
        result = self.run_cmd(bridge.cmd_password_login)
        self.assertFalse(result["ok"])
        self.assertNotEqual(result["data"].get("action"), "login_unconfirmed")
        self.assertTrue(self.state.auth_required)
        self.assertFalse(self.state.access_token or self.state.access_ticket)

    def test_current_cloud_login_is_confirmed_independently_of_desktop_start(self):
        self.state.auth_refresh_pending = True
        self.state.token_received_at, self.state.ticket_received_at = 1000, 900
        self.transport.post.side_effect = [reply({**OK, "body": [{"machineId":"bound"}]}), reply(OK), reply(OK)]
        with patch.object(bridge, "_fetch_csap", return_value={"session_params": {}}), patch.object(
            bridge, "start_desktop_session", return_value={"ok": False, "message": "not ready"}
        ), patch.object(bridge.time, "time", return_value=1200):
            self.assertEqual(self.run_cmd()["data"]["action"], "connect_failed")
            self.reload_login()
            info = self.run_cmd(bridge.cmd_status)["data"]["state"]
        self.assertFalse(info["login_pending"] or info["auth_required"])
        self.assertTrue(info["has_token"] and info["has_ticket"])
        self.assertEqual((info["token_age_sec"],info["ticket_age_sec"]), (200, 300))
        self.assertNotIn("access_token", info)
        self.assertNotIn("access_ticket", info)
        self.assertNotIn(service.VERIFY_ACCESS_TICKET_PATH, self.paths)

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
        self.assertEqual(result["data"]["trust_source"], "code_30002009")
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
        self.assertEqual(payload["loginStatus"], "0")

    def test_stopping_holder_preserves_login_only_explicit_logout_logs_out(self):
        self.transport.post.return_value = reply(OK)
        with patch.object(bridge, "stop_desktop_session", return_value={"ok": True}):
            self.state.last_connect_id = "bound-id"
            self.assertTrue(self.run_cmd(bridge.cmd_stop_session)["ok"])
            self.assertEqual(self.transport.post.call_args.args[1]["loginStatus"], builders.LOGIN_STATUS_ONLINE)

            self.state.last_connect_id = "bound-id"
            self.state.access_token = "active-token"
            self.assertTrue(self.run_cmd(bridge.cmd_logout)["ok"])
            status_calls = [c for c in self.transport.post.call_args_list if c.args[0] == builders.UPDATE_SESSION_STATUS_PATH]
            self.assertEqual(status_calls[-1].args[1]["loginStatus"], builders.LOGIN_STATUS_LOGOUT)
            self.assertIn(service.LOGOUT_PATH, self.paths)
        self.assertTrue(self.state.auth_required)
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH,
                                      builders.UPDATE_SESSION_STATUS_PATH, service.LOGOUT_PATH])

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

    def set_boot_policy(self, enabled=True, **settings):
        self.args.settings = {"mode": "persistent", "interval_seconds": 30, "machine_id": "bound",
                              "instance_id": "one", "resource_pool_uid": None, "auto_power_on": enabled, **settings}
        return {"machineId": "bound", "instanceId": "one", "resourceStatus": "shutdown",
                "machineStatus": "shutdown", "resourceStatusCn": "已关机"}

    def test_gateway_is_optional_and_the_same_override_is_used_for_both_stages(self):
        target = CsapTarget("bound", cag_addr="gateway.invalid", cag_port=12001)
        result = SimpleNamespace(native_parsed_args=None, parsed_args={
            "options": {"--ag-ip": "desktop.invalid", "--ag-port": "12002"},
        })
        for host, port, expected_fetch, expected_desktop in (
            ("", "", ("gateway.invalid", 12001), ("desktop.invalid", 12002)),
            ("127.0.0.1", "19876", ("127.0.0.1", 19876), ("127.0.0.1", 19876)),
            ("[::1]", "19877", ("::1", 19877), ("::1", 19877)),
        ):
            with self.subTest(host=host), patch.dict("os.environ", {"YD_CAG_HOST": host, "YD_CAG_PORT": port}), patch.object(
                bridge, "local_gateway_listening", return_value=True
            ) as check, patch.object(bridge, "extract_csap_targets", return_value=[target]), patch.object(
                bridge, "fetch_connect_str", return_value=result
            ) as fetch, patch.object(bridge, "start_desktop_session", return_value={"ok": False}) as start:
                self.state.desktop_retry_at = 0
                self.transport.post.side_effect = [reply({**OK, "body": [{"machineId": "bound"}]}), reply(OK), reply(OK)]
                self.run_cmd()
                if host:
                    check.assert_called_once_with(expected_fetch[0], port)
                else:
                    check.assert_not_called()
                fetch.assert_called_once()
                self.assertEqual(fetch.call_args.kwargs["retries"], 0)
                self.assertNotIn("session", fetch.call_args.kwargs)
                remote = fetch.call_args.args[0]
                self.assertEqual((remote.cag_addr, remote.cag_port), expected_fetch)
                start.assert_called_once()
                params = start.call_args.args[1]
                self.assertEqual((params["ag_ip"], params["ag_port"]), expected_desktop)
                self.assertEqual((target.cag_addr, target.cag_port), ("gateway.invalid", 12001))

    def test_invalid_overrides_block_network_and_power_without_leaking_configuration(self):
        self.set_boot_policy()
        self.state.last_connect_id = "existing"
        self.state.auth_refresh_pending = True
        cases = [("", "18899"), ("localhost", ""), ("localhost", "0"), ("localhost", "65536"),
                 ("localhost", "1_234"), ("127.0.0.1", "55088"), ("[::1]", "55088"),
                 ("::ffff:127.0.0.1", "55088"), ("localhost.", "55088"), ("0.0.0.0", "18899"),
                 ("https://private.invalid", "1234"), ("private@localhost", "1234"), ("host:port", "1234")]
        for host, port in cases:
            with self.subTest(host=host, port=port), patch.dict("os.environ", {
                "YD_CAG_HOST": host, "YD_CAG_PORT": port, "PORT": "55088",
            }), patch.object(bridge, "local_gateway_listening") as check:
                self.state.desktop_retry_at = 0
                res = self.run_cmd()
                self.assertFalse(res["ok"])
                self.assertEqual(res["data"]["failure_kind"], "gateway_config_invalid")
                self.assertGreaterEqual(res["data"]["retry_after"], 300)
                self.assertNotIn("private", str(res))
                self.assertEqual(self.state.last_connect_id, "existing")
                self.assertTrue(self.state.auth_refresh_pending)
                self.assertFalse(self.state.power_result)
                check.assert_not_called()
        self.transport.post.assert_not_called()

    def test_missing_local_gateway_preserves_pending_release_and_boot_guard_across_restart(self):
        row = self.set_boot_policy()
        self.state.last_connect_id = "old-registration"
        self.state.power_target = "bound"
        self.state.power_result = "accepted"
        self.state.auth_refresh_pending = True
        self.state.device_trusted = True
        self.transport.post.return_value = reply({**OK, "body": [row]})
        with patch.dict("os.environ", {"YD_CAG_HOST": "127.0.0.1", "YD_CAG_PORT": "18899"}), patch.object(
            bridge, "local_gateway_listening", side_effect=[False, True]
        ) as check, patch.object(bridge, "start_desktop_session") as start:
            with patch.object(bridge.time, "time", return_value=1000):
                first = self.run_cmd()
            self.assertFalse(first["ok"])
            data = first["data"]
            self.assertEqual((data["action"], data["failure_kind"]), ("gateway_unavailable", "gateway_not_listening"))
            self.assertEqual((data["power_state"], data["retry_after"]), ("unknown", 300))
            self.assertFalse(data["password_recovery"])
            self.reload_login()
            self.assertEqual((self.state.access_token, self.state.access_ticket), ("old", "ticket"))
            self.assertTrue(self.state.auth_refresh_pending and self.state.device_trusted)
            self.assertEqual(self.state.power_result, "accepted")
            self.assertEqual(self.state.last_connect_id, "old-registration")
            self.args.settings["mode"] = "periodic"
            with patch.object(bridge.time, "time", return_value=1100):
                early = self.run_cmd()["data"]
            self.assertEqual((early["action"], early["retry_after"], early["fail_streak"]), ("gateway_unavailable", 200, 1))
            check.assert_called_once_with("127.0.0.1", "18899")
            self.transport.post.assert_not_called()
            with patch.object(bridge.time, "time", return_value=1300):
                later = self.run_cmd()["data"]
            self.assertEqual((later["action"], later["auto_power_on"]), ("power_unconfirmed", "held"))
            self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH])
            start.assert_not_called()

    def test_gateway_check_does_not_run_on_healthy_ticks_or_before_deadlines(self):
        self.transport.post.return_value = reply(OK)
        with patch.object(bridge, "_desktop_gateway_override") as check:
            self.state.auth_required = True
            self.assertEqual(self.run_cmd()["data"]["action"], "auth_required")
            self.state.auth_required = False
            with patch.object(bridge, "_settle_delay", return_value=75):
                self.assertEqual(self.run_cmd()["data"]["action"], "settling")
            self.state.desktop_retry_at = time.time() + 100
            self.assertEqual(self.run_cmd()["data"]["action"], "recovery_backoff")
            self.state.desktop_retry_at = 0
            self.state.access_token = None
            self.state.ticket_retry_at = time.time() + 200
            self.state.ticket_fail_streak = 1
            self.assertEqual(self.run_cmd()["data"]["action"], "ticket_pending")
            self.transport.post.assert_not_called()
            self.state.access_token = "old"
            self.state.last_connect_id = "registered"
            self.assertEqual(self.run_cmd(desktop=READY)["data"]["action"], "heartbeat")
            self.account.mode = "login_only"
            self.state.server_login_uid = "existing"
            self.assertEqual(self.run_cmd()["data"]["action"], "login_heartbeat")
            check.assert_not_called()
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH] * 2)

    def test_gateway_request_failure_is_not_a_login_or_power_verdict(self):
        self.set_boot_policy(mode="periodic")
        self.transport.post.side_effect = [reply({**OK, "body": [{"machineId": "bound"}]}), reply(OK), reply(OK)]
        with patch.object(bridge, "local_gateway_listening", return_value=None), patch.object(
            bridge, "_fetch_csap", side_effect=ReadTimeout("private request")
        ) as fetch, patch.object(bridge, "start_desktop_session") as start:
            first = self.run_cmd()
            data = first["data"]
            self.assertEqual((data["action"], data["failure_kind"]), ("gateway_unavailable", "gateway_request_failed"))
            self.assertGreater(data["retry_after"], 0)
            self.assertEqual(data["power_state"], "unknown")
            self.assertFalse(self.state.auth_required or self.state.client_connect_id or self.state.power_result)
            self.assertNotIn("private", str(first))
            self.assertNotIn("private", self.store.load_state("fixture").desktop_last_error)
            self.assertEqual(self.run_cmd()["data"]["action"], "gateway_unavailable")
            fetch.assert_called_once()
            start.assert_not_called()
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, builders.RECORD_DEVICE_INFO_PATH,
                                      builders.UPDATE_SESSION_STATUS_PATH])

    def test_explicit_off_boots_once_then_waits_and_never_registers_early(self):
        row = self.set_boot_policy()
        off = reply({**OK, "body": [{"machineId": "other", "resourceStatus": "available"}, row]})
        starting = reply({**OK, "body": [{**row, "resourceStatus": "onAvailable"}]})
        self.state.last_connect_id = "existing"
        self.transport.post.side_effect = [off, reply(OK), off, starting, off]
        with patch.object(CloudPcRunner, "connect_once") as connect, patch.object(bridge, "start_desktop_session") as start:
            with patch.object(bridge.time, "time", return_value=1000):
                first = self.run_cmd()
            self.assertFalse(first["ok"])
            data = first["data"]
            self.assertEqual((data["action"], data["auto_power_on"], data["retry_after"]), ("power_starting", "accepted", 30))
            payload = self.transport.post.call_args.args[1]
            self.assertEqual((payload["machineId"], payload["operate"]), ("bound", "available"))
            self.assertNotIn("resourcePoolUid", payload)
            self.reload_login()
            with patch.object(bridge.time, "time", return_value=1030):
                self.assertEqual(self.run_cmd()["data"]["auto_power_on"], "waiting")
                self.args.operate = "available"
                self.assertFalse(self.run_cmd(bridge.cmd_operate)["ok"])
                self.assertEqual(self.run_cmd()["data"]["action"], "power_starting")
            with patch.object(bridge.time, "time", return_value=3700):
                result = self.run_cmd()["data"]
                self.assertEqual((result["action"], result["retry_after"]), ("power_unconfirmed", 300))
            connect.assert_not_called()
            start.assert_not_called()
        self.assertEqual(self.paths, [service.GET_DEVICE_INFO_PATH, service.RESOURCE_OPERATE_PATH] + [service.GET_DEVICE_INFO_PATH]*3)
        self.assertEqual((self.state.last_connect_id, self.state.desktop_fail_streak), ("existing", 0))

    def test_no_power_command_from_ambiguous_denied_transitional_or_unbound_data(self):
        row = self.set_boot_policy()
        for body in [[row, row], [{**row, "instanceId": "different"}], [{**row, "machineId": "other"}],
                     [{**row, "resourcePoolUid": "new-pool"}], [{**row, "resourcePoolId": "new-pool"}],
                     [{**row, "machineStatus": "available"}], [{**row, "resourceStatus": "onShutdown"}],
                     [{**row, "resourceStatus": "onRestart"}],
                     [{"machineId": "bound", "instanceId": "one", "status": "shutdown"}],
                     [{"id": "bound", "instanceId": "one", "resourceStatus": "shutdown"}]]:
            with self.subTest(body=body):
                self.transport.post.return_value = reply({**OK, "body": body})
                self.assertFalse(self.run_cmd()["ok"])
        for enabled in (False, None, 1, "true"):
            self.set_boot_policy(enabled)
            self.transport.post.return_value = reply({**OK, "body": [row]})
            self.assertEqual(self.run_cmd()["data"]["action"], "powered_off")
        self.set_boot_policy(resource_pool_uid="shared")
        self.assertEqual(self.run_cmd()["data"]["action"], "power_unconfirmed")
        self.set_boot_policy()
        for problem in ({**OK, "success": False}, {"errorCode": 503}, {"errorCode": 429}, {"errorCode": 403}):
            self.transport.post.return_value = reply({**problem, "body": [row]})
            self.assertFalse(self.run_cmd()["ok"])
        self.assertEqual(set(self.paths), {service.GET_DEVICE_INFO_PATH})
        self.assertFalse(self.state.power_result)

    def test_unconfirmed_boot_is_consumed_before_io_and_not_replayed_in_either_mode(self):
        for mode, problem in (("persistent", ReadTimeout("private")), ("periodic", reply({"errorCode": 503})),
                              ("persistent", reply({"errorCode": 429})), ("periodic", reply({"errorCode": 403}))):
            with self.subTest(mode=mode, problem=type(problem).__name__):
                self.transport.reset_mock()
                self.store.save_state("fixture", SessionState(access_token="sample"))
                self.reload_login()
                row = self.set_boot_policy(mode=mode)
                def send(path, payload):
                    if path == service.GET_DEVICE_INFO_PATH:
                        return reply({**OK, "body": [row]})
                    self.assertEqual(path, service.RESOURCE_OPERATE_PATH)
                    self.assertEqual(payload["operate"], "available")
                    self.assertEqual(self.store.load_state("fixture").power_result, "unconfirmed")
                    if isinstance(problem, Exception):
                        raise problem
                    return problem
                self.transport.post.side_effect = send
                first = self.run_cmd()
                self.assertFalse(first["ok"])
                self.assertNotIn("private", str(first))
                self.assertIn(first["data"]["action"], {"power_unconfirmed", "auth_required"})
                self.reload_login()
                with patch.object(bridge.time, "time", return_value=time.time() + 86400):
                    self.assertFalse(self.run_cmd()["ok"])
                self.assertEqual(self.paths.count(service.RESOURCE_OPERATE_PATH), 1)
                self.assertEqual(self.state.desktop_restart_count, 0)

    def test_power_rejection_inside_success_envelope_is_not_an_acknowledgement(self):
        row = self.set_boot_policy()
        for body in (False, {"success": False}, {"success": "false"}, {"state": "FAILED"}):
            with self.subTest(body=body):
                self.state.power_result = ""
                self.state.power_attempt_at = 0
                self.transport.post.side_effect = [reply({**OK, "body": [row]}), reply({**OK, "body": body})]
                result = self.run_cmd()
                self.assertEqual(result["data"]["auto_power_on"], "refused")
                self.assertEqual(self.store.load_state("fixture").power_result, "refused")
                self.args.operate = "available"
                self.state.power_attempt_at = 0
                self.transport.post.side_effect = [reply({**OK, "body": body})]
                self.assertFalse(self.run_cmd(bridge.cmd_operate)["ok"])
                self.assertEqual(self.store.load_state("fixture").power_result, "refused")

    def test_partial_guest_or_unconfirmed_report_does_not_rearm_power(self):
        self.state.power_target = "bound"
        self.state.power_result = "accepted"
        self.state.last_connect_id = "existing"
        for flag in ("connected", "main_linked", "ticket_ok", "main_init_seen", "agent_logon_state", "channels_list_seen"):
            bridge._mark_desktop_success(self.state, "bound", {**READY, flag: False}, True)
            self.assertEqual(self.state.power_result, "accepted")
        bridge._mark_desktop_success(self.state, "bound", READY, False)
        bridge._mark_desktop_success(self.state, "other", READY, True)
        self.assertEqual(self.state.power_result, "accepted")
        bridge._mark_desktop_success(self.state, "bound", READY, True)
        self.assertEqual(self.state.power_result, "")

    def test_only_live_registration_rearms_boot_and_cooldown_limits_flapping(self):
        row = self.set_boot_policy(mode="periodic")
        off = reply({**OK, "body": [row]})
        self.transport.post.side_effect = [off, reply(OK), reply(OK), off, off, reply(OK)]
        with patch.object(bridge.time, "time", return_value=1000):
            self.assertEqual(self.run_cmd()["data"]["auto_power_on"], "accepted")
        self.state.last_connect_id = "existing"
        with patch.object(bridge.time, "time", return_value=1060):
            self.assertTrue(self.run_cmd(desktop=READY)["ok"])
        self.reload_login()
        with patch.object(bridge.time, "time", return_value=1120):
            data = self.run_cmd()["data"]
            self.assertEqual((data["auto_power_on"], data["retry_after"]), ("cooldown", bridge.BOOT_COOLDOWN-120))
        with patch.object(bridge.time, "time", return_value=1000+bridge.BOOT_COOLDOWN):
            self.assertEqual(self.run_cmd()["data"]["auto_power_on"], "accepted")
        self.assertEqual(self.paths.count(service.RESOURCE_OPERATE_PATH), 2)

    def test_manual_boot_latches_automatic_start_and_existing_backoffs_win(self):
        row = self.set_boot_policy()
        self.state.desktop_retry_at = time.time() + 300
        self.assertEqual(self.run_cmd()["data"]["action"], "recovery_backoff")
        self.transport.post.assert_not_called()
        self.state.desktop_retry_at = 0
        self.args.operate = "available"
        self.transport.post.side_effect = [reply(OK), reply({**OK, "body": [row]})]
        self.assertTrue(self.run_cmd(bridge.cmd_operate)["ok"])
        self.reload_login()
        self.assertEqual(self.run_cmd()["data"]["auto_power_on"], "waiting")
        self.assertEqual(self.paths, [service.RESOURCE_OPERATE_PATH, service.GET_DEVICE_INFO_PATH])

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
            if cmd is bridge.cmd_trust_device:
                self.transport.post.side_effect = [reply({**OK, "body": {"accessTicket": "new-ticket"}}),
                                                   reply(OK),
                                                   reply({**OK, "body": {"accessToken": "new-token"}})]
            else:
                self.transport.post.side_effect = [reply({**OK, "body": {"accessTicket": "new-ticket"}}),
                                                   reply({**OK, "body": {"accessToken": "new-token"}})]
            result = self.run_cmd(cmd)
            self.assertTrue(result["ok"])
            self.assertTrue(result["data"]["has_token"])
            self.assertNotIn("new-token", str(result))
            self.assertNotIn("new-ticket", str(result))
            self.assertEqual(self.state.access_token, "new-token")
            self.assertEqual(self.transport.post.call_args.args[1]["accessTicket"], "new-ticket")

    def reload_login(self):
        self.state = self.store.load_state("fixture")
        self.client = service.CloudPcProtocolClient(self.transport, self.account, self.device, self.state)
        self.ctx = (self.store, self.client, self.account, self.device, self.state, self.transport)

    def test_verified_logins_resume_only_the_exchange_after_a_temporary_failure(self):
        throttled = reply({"errorCode": 429})
        throttled.headers = {"Retry-After": "180"}
        cases = [(bridge.cmd_password_login, builders.LOGIN_VERIFY_PATH, throttled, 180),
                 (bridge.cmd_sms_login, builders.VERIFY_SMS_PATH, ReadTimeout("private"), 30),
                 (bridge.cmd_trust_device, builders.TRUST_DEVICE_PATH, reply({"errorCode": 503}), 30),
                 (bridge.cmd_two_factor, builders.VERIFY_TWO_FACTOR_SMS_PATH, throttled, 180),
                 (bridge.cmd_recover_login, builders.LOGIN_VERIFY_PATH, ReadTimeout("private"), 30)]
        for command, login_path, failure, delay in cases:
            with self.subTest(command=command.__name__):
                self.transport.reset_mock()
                self.state = SessionState(last_connect_id="existing", auth_required=True,
                                          password_recovery_allowed=command == bridge.cmd_recover_login)
                bridge.save_all(self.store, "fixture", self.account, self.device, self.state)
                self.reload_login()
                trust_step = [reply(OK)] if command is bridge.cmd_trust_device else []
                trust_paths = [builders.TRUST_OR_TEMPORARY_DEVICE_PATH] if command is bridge.cmd_trust_device else []
                self.transport.post.side_effect = [reply({**OK, "body": {"accessTicket": "private-ticket"}}),
                    *trust_step, failure, reply({**OK, "body": {"accessToken": "private-token"}}), reply(OK)]
                with patch.object(bridge.time, "time", return_value=1000), patch.object(bridge.time, "sleep") as sleep:
                    result = self.run_cmd(command)
                sleep.assert_not_called()
                self.assertFalse(result["ok"])
                self.assertNotIn("private", str(result))
                data = result["data"]
                self.assertEqual((data["action"], data["retry_after"]), ("ticket_pending", delay))
                self.assertTrue(data["has_ticket"])
                self.assertFalse(any(data[k] for k in ("need_trust", "need_sms", "has_token", "password_recovery")))
                self.reload_login()
                self.assertTrue(self.state.auth_refresh_pending)
                self.assertFalse(self.state.auth_required or self.state.password_recovery_allowed)
                with patch.object(bridge.time, "time", return_value=1000 + delay - 1):
                    status = self.run_cmd(bridge.cmd_status)["data"]["state"]
                    self.assertEqual(status["ticket_retry_at"], 1000 + delay)
                    self.assertFalse(status["has_token"])
                    self.assertNotIn("private", str(status))
                    self.assertEqual(self.run_cmd(desktop=LIVE)["data"]["retry_after"], 1)
                    self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
                    self.args.code_type = "trust"
                    for duplicate in (bridge.cmd_send_sms, bridge.cmd_trust_device, bridge.cmd_password_login,
                                      bridge.cmd_sms_login, bridge.cmd_two_factor):
                        self.assertEqual(self.run_cmd(duplicate)["data"]["action"], "ticket_pending")
                self.assertEqual(self.paths, [login_path, *trust_paths, service.VERIFY_ACCESS_TICKET_PATH])
                self.reload_login()
                with patch.object(bridge.time, "time", return_value=1000 + delay):
                    confirmed = self.run_cmd(desktop=LIVE)
                self.assertTrue(confirmed["ok"])
                self.assertEqual(confirmed["data"]["action"], "heartbeat")
                self.assertEqual(self.paths, [login_path, *trust_paths, service.VERIFY_ACCESS_TICKET_PATH,
                                              service.VERIFY_ACCESS_TICKET_PATH, builders.UPDATE_SESSION_STATUS_PATH])
                self.reload_login()
                self.assertFalse(self.state.auth_refresh_pending or self.state.ticket_retry_at)
                self.assertEqual(self.state.last_connect_id, "existing")
                self.assertNotIn("ticket_retry_at", self.run_cmd(bridge.cmd_status)["data"]["state"])

    def test_ticket_denial_after_verification_never_queues_a_new_login(self):
        for response, reason in [(DENIED, "unauthorized"), ({"errorCode": 403}, "blocked"),
                                 ({"errorCode": 30002009}, "trust"), ({"needSms": True}, "sms"),
                                 ({**OK, "body": {"accessToken": " "}}, "missing_token")]:
            with self.subTest(reason=reason):
                self.transport.reset_mock()
                self.transport.post.side_effect = [reply({**OK, "body": {"accessTicket": "ticket"}}),
                                                   reply(OK), reply(response)]
                result = self.run_cmd(bridge.cmd_trust_device)
                self.assertEqual(result["data"]["action"], "auth_required")
                self.assertEqual(result["data"]["ticket_result"], reason)
                self.assertNotIn("retry_after", result["data"])
                self.reload_login()
                self.assertTrue(self.state.auth_required)
                self.assertFalse(self.state.auth_refresh_pending or self.state.ticket_retry_at)
                self.assertFalse(self.run_cmd()["data"]["password_recovery"])
                self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
                self.assertEqual(self.paths, [builders.TRUST_DEVICE_PATH,
                                              builders.TRUST_OR_TEMPORARY_DEVICE_PATH,
                                              service.VERIFY_ACCESS_TICKET_PATH])

    def test_fresh_ticket_backoff_and_then_rejection_stop_without_replaying_verification(self):
        self.transport.post.side_effect = [reply({**OK, "body": {"accessTicket": "fresh"}}),
            reply(OK), reply({"errorCode": 503}), ReadTimeout("private"), reply(DENIED)]
        with patch.object(bridge.time, "time", return_value=1000):
            self.assertEqual(self.run_cmd(bridge.cmd_trust_device)["data"]["retry_after"], 30)
        self.reload_login()
        self.state.desktop_retry_at = 1060
        with patch.object(bridge.time, "time", return_value=1010):
            waiting = self.run_cmd()["data"]
            self.assertEqual((waiting["action"], waiting["retry_after"]), ("ticket_pending", 50))
        with patch.object(bridge.time, "time", return_value=1060):
            again = self.run_cmd()["data"]
            self.assertEqual((again["action"], again["retry_after"]), ("ticket_pending", 60))
        self.reload_login()
        with patch.object(bridge.time, "time", return_value=1120):
            data = self.run_cmd()["data"]
            self.assertEqual((data["action"], data["ticket_result"]), ("auth_required", "unauthorized"))
        self.assertFalse(data["password_recovery"])
        self.assertFalse(self.run_cmd(bridge.cmd_recover_login)["ok"])
        self.assertEqual(self.paths, [builders.TRUST_DEVICE_PATH, builders.TRUST_OR_TEMPORARY_DEVICE_PATH]
                         + [service.VERIFY_ACCESS_TICKET_PATH] * 3)

    def test_delayed_exchange_cannot_register_or_select_an_unbound_desktop(self):
        self.account.machine_id = None
        self.transport.post.side_effect = [reply({**OK, "body": {"accessTicket": "fresh"}}),
            reply({"errorCode": 503}), reply({**OK, "body": {"accessToken": "fresh"}})]
        self.assertFalse(self.run_cmd(bridge.cmd_sms_login)["ok"])
        with patch.object(bridge.time, "time", return_value=self.state.ticket_retry_at), patch.object(
            CloudPcRunner, "connect_once"
        ) as register:
            self.assertEqual(self.run_cmd()["data"]["action"], "machine_missing")
            self.state.last_connect_id = "stale"
            self.assertEqual(self.run_cmd()["data"]["action"], "machine_missing")
        register.assert_not_called()
        self.assertTrue(self.store.load_state("fixture").auth_refresh_pending)
        self.assertEqual(self.paths, [builders.VERIFY_SMS_PATH] + [service.VERIFY_ACCESS_TICKET_PATH] * 2)

    def test_failed_trust_and_failed_ticket_exchange_are_not_success(self):
        self.transport.post.side_effect = [reply({"errorCode": "400"}),
            reply({**OK, "body": {"accessTicket": "new", "isCurrentDeviceTrustBeforeLogin": False}}),
            reply(OK), reply(DENIED)]
        for _ in range(2):
            result = self.run_cmd(bridge.cmd_trust_device)
            self.assertFalse(result["ok"] or result["data"]["has_token"])
        self.assertEqual(self.paths[-2:], [builders.TRUST_OR_TEMPORARY_DEVICE_PATH, service.VERIFY_ACCESS_TICKET_PATH])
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

    def test_desync_after_handshake_cannot_register_or_trigger_login(self):
        broken = {**READY, "tls_stream_desync": True}
        self.transport.post.side_effect = [reply({**OK, "body": [{"machineId": "bound"}]}), reply(OK), reply(OK)]
        with patch.object(bridge, "_fetch_csap", return_value={"session_params": {}}), patch.object(
            bridge, "start_desktop_session", return_value={"ok": True, "status": broken}
        ):
            result = self.run_cmd()["data"]
        self.assertEqual(result["action"], "connect_failed")
        self.assertEqual(result["failure"]["kind"], "tls_stream_desync")
        self.assertGreaterEqual(result["retry_after"], 120)
        self.assertNotIn(builders.MACHINE_CONNECT_PATH, self.paths)
        self.assertFalse(self.state.auth_required)
        self.assertEqual(self.state.access_token, "old")

    def test_live_tls_failure_is_charged_once_even_across_workers(self):
        self.state.last_connect_id = "registered"
        stale = {**READY, "tls_stream_desync": True, "close_at": 1000,
                 "close_reason": "TLS record authentication failed"}
        self.assertFalse(bridge.desktop_status_live(stale))
        self.assertFalse(bridge.desktop_status_live({**READY, "close_reason": "closed"}))
        self.store.save_account(self.account)
        with patch.object(bridge.time, "time", return_value=1010), patch.object(bridge, "_settle_delay", return_value=140):
            first = self.run_cmd(desktop=stale)["data"]
        self.assertEqual((first["action"], first["retry_after"]), ("recovery_backoff", 140))
        self.assertEqual(first["failure_kind"], "tls_stream_desync")
        self.reload_login()
        with patch.object(bridge.time, "time", return_value=1040):
            later = self.run_cmd(desktop=stale)["data"]
        self.assertEqual((later["fail_streak"], later["retry_after"]), (1, 110))
        self.assertEqual(self.state.desktop_retry_at, 1150)
        self.assertEqual(self.state.last_connect_id, "registered")
        self.assertEqual((self.state.access_token, self.state.access_ticket), ("old", "ticket"))
        self.transport.post.assert_not_called()

    def test_failed_cold_start_schedules_the_later_of_backoff_and_holder_release(self):
        path = self.root / "desktop_holder"
        path.mkdir()
        marker = path / "reconnect_marker.json"

        def fail(*_args):
            marker.touch()
            return {"ok": False, "message": "桌面主通道建立出错"}

        for mode, streak, delay in [("periodic", 0, 150), ("persistent", 3, 240)]:
            with self.subTest(mode=mode):
                marker.unlink(missing_ok=True)
                self.set_boot_policy(mode=mode)
                self.state.desktop_fail_streak = streak
                self.state.desktop_retry_at = 0
                self.transport.reset_mock()
                self.transport.post.side_effect = [reply({**OK, "body": [{"machineId": "bound"}]}), reply(OK), reply(OK)]
                with patch.object(bridge, "_fetch_csap", return_value={"session_params": {}}), patch.object(
                    bridge, "start_desktop_session", side_effect=fail
                ), patch.object(bridge.time, "time", return_value=1000), patch.object(
                    bridge, "_read_reconnect_marker", return_value={"at": 1000, "forced_kill": True}
                ):
                    result = self.run_cmd()["data"]
                    self.assertEqual(result["action"], "connect_failed")
                    self.assertEqual(result["retry_after"], delay)
                    self.assertEqual(result["failure"]["retry_after"], delay)
                    self.reload_login()
                    self.assertEqual(self.state.desktop_retry_at, 1000 + delay)
                    self.assertEqual(self.run_cmd()["data"]["retry_after"], delay)
                    self.assertEqual(len(self.paths), 3)
                    self.assertNotIn(service.RESOURCE_OPERATE_PATH, self.paths)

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

    def test_login_health_requires_a_recent_confirmed_heartbeat(self):
        script = runpy.run_path(str(ROOT.parent / "scripts/protocol-healthcheck.py"))
        root = self.root / "fixture"
        store = bridge.ConfigStore(root)
        with patch.object(time, "time", return_value=1000):
            for stamp, pending, expected in [(0, False, False), (1002, False, False), (879, False, False),
                                             (950, True, False), (900, False, True)]:
                self.state.auth_refresh_pending = pending
                self.state.last_login_heartbeat_at = stamp
                store.save_state("fixture", self.state)
                _, failures = script["_checks"](root, mode="login_only", min_uptime=0, max_status_age=10,
                                                interval_seconds=60)
                self.assertEqual(not failures, expected, (stamp, pending))

    def test_health_counts_missing_enabled_but_not_disabled_stale_runtime(self):
        script = runpy.run_path(str(ROOT.parent / "scripts/protocol-healthcheck.py"))
        db = sqlite3.connect(self.root / "platform.db")
        self.addCleanup(db.close)
        with db:
            db.executescript("""CREATE TABLE cloud_accounts(id TEXT, status TEXT, enabled INTEGER);
                INSERT INTO cloud_accounts VALUES ("active", "auth_required", 1), ("disabled", "error", 0);""")
        self.assertEqual(script["_enabled_accounts"](self.root), [("active", "auth_required")])
        self.assertEqual(script["_enabled_account_settings"](self.root), {})
        with db:
            db.execute("ALTER TABLE cloud_accounts ADD COLUMN mode TEXT DEFAULT 'login_only'")
        self.assertEqual(script["_enabled_account_settings"](self.root), {"active": ("login_only", 30)})
        _, failures = script["_checks"](self.root / "missing", min_uptime=0, max_status_age=10)
        self.assertIn("desktop is not connected", failures)
        self.assertIn("login required or unavailable", failures)
        self.assertIn("holder status is missing or invalid", failures)
        self.assertNotIn("999999", str(failures))
