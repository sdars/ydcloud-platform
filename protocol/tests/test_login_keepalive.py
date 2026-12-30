from __future__ import annotations

import argparse
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from requests import ReadTimeout

PROTOCOL_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = PROTOCOL_ROOT / "bridge"
for p in (PROTOCOL_ROOT, BRIDGE_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import protocol_bridge as bridge
from ydcloudpc import builders, service
from ydcloudpc.config_store import ConfigStore
from ydcloudpc.crypto import CemRsaKeyPair
from ydcloudpc.double_stream import (
    CMD_ACCESS_TICKET_INVALID,
    CMD_ACCOUNT_UPDATE,
    CMD_CONNECT_ACK,
    CMD_CONNECT_REQ,
    CMD_DISCONNECT_REQ,
    CMD_HEARTBEAT_ACK,
    CMD_HEARTBEAT_REQ,
    DOUBLE_STREAM_MAGIC,
    DoubleStreamClient,
    DoubleStreamProtocolError,
    decode_frame,
    encode_frame,
    read_frame,
)
from ydcloudpc.env_config import CemEnvironment, DEFAULT_DOUBLE_STREAM_HOST, DEFAULT_DOUBLE_STREAM_PORT, LEGACY_DOUBLE_STREAM_PORT
from ydcloudpc.models import AccountConfig, DeviceProfile, SessionState
from ydcloudpc.scheduler import CloudPcRunner

OK = {"errorCode": "200", "state": "OK"}
DENIED = {"errorCode": "401", "state": "EXCEPTION"}


def _generate_test_keys() -> CemRsaKeyPair:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return CemRsaKeyPair(public_pem=pub_pem, private_pem=priv_pem)


def _reply(body: dict, status: int = 200) -> SimpleNamespace:
    return SimpleNamespace(response=body, status_code=status, headers={})


class _MockDoubleStreamServer:
    """In-process local TCP mock DoubleStream server using ephemeral RSA test keys."""

    def __init__(self, keys: CemRsaKeyPair, handler):
        self.keys = keys
        self.handler = handler
        self.received: list[tuple[int, object]] = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(4)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self) -> "_MockDoubleStreamServer":
        self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            with conn:
                conn.settimeout(2.0)
                try:
                    self.handler(conn, self.keys, self.received)
                except (EOFError, OSError):
                    pass


class DoubleStreamProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.keys = _generate_test_keys()

    def test_frame_encode_decode_roundtrip_and_magic_validation(self) -> None:
        frame = encode_frame(CMD_CONNECT_REQ, {"command": "3", "ticket": "t-1", "deviceId": "d-1"}, self.keys)
        magic, ver, ser, cmd, length = struct.unpack(">IBBII", frame[:14])
        self.assertEqual((magic, ver, ser, cmd, length), (DOUBLE_STREAM_MAGIC, 1, 1, CMD_CONNECT_REQ, len(frame) - 14))
        decoded = decode_frame(frame[:14], frame[14:], self.keys)
        self.assertEqual(decoded.command, CMD_CONNECT_REQ)
        self.assertEqual(decoded.payload["ticket"], "t-1")
        self.assertEqual(decoded.payload["deviceId"], "d-1")

        bad_header = struct.pack(">IBBII", 0x2468ACF0, 1, 1, CMD_CONNECT_REQ, len(frame) - 14)
        with self.assertRaises(DoubleStreamProtocolError):
            decode_frame(bad_header, frame[14:], self.keys)

    def test_env_upgrades_legacy_default_port_16180_to_8090(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("YD_DOUBLE_STREAM_HOST", None)
            os.environ.pop("YD_DOUBLE_STREAM_PORT", None)
            legacy = CemEnvironment(double_stream_host=DEFAULT_DOUBLE_STREAM_HOST, double_stream_port=LEGACY_DOUBLE_STREAM_PORT)
            self.assertEqual(legacy.resolved_double_stream_endpoint(), (DEFAULT_DOUBLE_STREAM_HOST, DEFAULT_DOUBLE_STREAM_PORT))
            local = CemEnvironment(double_stream_host="127.0.0.1", double_stream_port=19999)
            self.assertEqual(local.resolved_double_stream_endpoint(), ("127.0.0.1", 19999))

    def test_pulse_connect_heartbeat_and_no_disconnect_frame(self) -> None:
        def handler(conn, keys, received):
            for _ in range(2):
                f = read_frame(conn, keys)
                received.append((f.command, f.payload))
                if f.command == CMD_CONNECT_REQ:
                    conn.sendall(encode_frame(CMD_CONNECT_ACK, {"success": True, "reason": None}, keys))
                elif f.command == CMD_HEARTBEAT_REQ:
                    conn.sendall(encode_frame(CMD_HEARTBEAT_ACK, {"timeStamp": 0}, keys))

        with _MockDoubleStreamServer(self.keys, handler) as srv:
            client = DoubleStreamClient(self.keys, "127.0.0.1", srv.port, timeout=2.0)
            res = client.pulse("ticket-abc", "dev-uid-1", drain_timeout=0.05)
        self.assertTrue(res.ok)
        self.assertTrue(res.connected and res.heartbeat_ok)
        self.assertEqual(res.event, "connected")
        self.assertEqual([cmd for cmd, _ in srv.received], [CMD_CONNECT_REQ, CMD_HEARTBEAT_REQ])
        self.assertNotIn(CMD_DISCONNECT_REQ, [cmd for cmd, _ in srv.received])

    def test_pulse_detects_access_ticket_invalid_push(self) -> None:
        def handler(conn, keys, received):
            f = read_frame(conn, keys)
            received.append((f.command, f.payload))
            conn.sendall(encode_frame(CMD_ACCESS_TICKET_INVALID, {
                "accessTicket": "ticket-abc", "success": False, "expireReaseon": "expired",
            }, keys))

        with _MockDoubleStreamServer(self.keys, handler) as srv:
            client = DoubleStreamClient(self.keys, "127.0.0.1", srv.port, timeout=2.0)
            res = client.pulse("ticket-abc", "dev-uid-1", drain_timeout=0.05)
        self.assertFalse(res.ok)
        self.assertTrue(res.ticket_invalid)
        self.assertEqual(res.event, "ticket_invalid")

    def test_pulse_detects_account_update_push(self) -> None:
        def handler(conn, keys, received):
            f1 = read_frame(conn, keys)
            received.append((f1.command, f1.payload))
            conn.sendall(encode_frame(CMD_CONNECT_ACK, {"success": True, "reason": None}, keys))
            f2 = read_frame(conn, keys)
            received.append((f2.command, f2.payload))
            conn.sendall(encode_frame(CMD_HEARTBEAT_ACK, {"timeStamp": 0}, keys))
            conn.sendall(encode_frame(CMD_ACCOUNT_UPDATE, {"notice": "refresh"}, keys))

        with _MockDoubleStreamServer(self.keys, handler) as srv:
            client = DoubleStreamClient(self.keys, "127.0.0.1", srv.port, timeout=2.0)
            res = client.pulse("ticket-abc", "dev-uid-1", drain_timeout=0.15)
        self.assertTrue(res.ok)
        self.assertTrue(res.account_update)
        self.assertEqual(res.event, "account_update")

    def test_disconnect_sends_cmd_13_and_run_session_loops(self) -> None:
        def disc_handler(conn, keys, received):
            f = read_frame(conn, keys)
            received.append((f.command, f.payload))

        with _MockDoubleStreamServer(self.keys, disc_handler) as srv:
            ok = DoubleStreamClient(self.keys, "127.0.0.1", srv.port, timeout=2.0).disconnect("ticket-abc", "dev-uid-1")
            # The server thread records the frame after accept/read; do not
            # turn that scheduling gap into a flaky assertion.
            for _ in range(100):
                if srv.received:
                    break
                time.sleep(0.01)
        self.assertTrue(ok)
        self.assertEqual([cmd for cmd, _ in srv.received], [CMD_DISCONNECT_REQ])


class LoginKeepaliveAndTrustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.keys = _generate_test_keys()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = ConfigStore(self.root)
        self.account = AccountConfig("acct1", "13800138000", auth_type="password", mode="login_only", interval_seconds=60)
        self.device = DeviceProfile.stable_for_account("acct1")
        self.state = SessionState(access_token="tok-1", access_ticket="tkt-1")
        bridge.save_all(self.store, "acct1", self.account, self.device, self.state)
        self.transport = MagicMock()
        self.transport.env = None
        self.client = service.CloudPcProtocolClient(self.transport, self.account, self.device, self.state)
        self.args = argparse.Namespace(
            account_id="acct1",
            runtime=str(self.root),
            secrets=str(self.root / "secrets.json"),
            log_dir="",
            timeout=10,
            password="pw",
            code="123456",
            mobile="13800138000",
            code_type="login",
            settings=None,
            operate="",
            save_first=False,
        )

    @property
    def paths(self) -> list[str]:
        return [call.args[0] for call in self.transport.post.call_args_list]

    def run_cmd(self, fn=bridge.cmd_keepalive_tick) -> dict:
        ctx = (self.store, self.client, self.account, self.device, self.state, self.transport)
        buf = StringIO()
        with patch.object(bridge, "build_client", return_value=ctx), redirect_stdout(buf):
            fn(self.args)
        return json.loads(buf.getvalue().strip())

    def test_sms_login_untrusted_device_binds_permanent_trust_before_verify_ticket(self) -> None:
        self.transport.post.side_effect = [
            _reply({**OK, "body": {"accessTicket": "new-tkt", "isCurrentDeviceTrustBeforeLogin": False}}),
            _reply(OK),
            _reply({**OK, "body": {"accessToken": "new-tok"}}),
        ]
        res = self.run_cmd(bridge.cmd_sms_login)
        self.assertTrue(res["ok"])
        self.assertTrue(res["data"]["trust_bind_ok"])
        self.assertTrue(res["data"]["device_trusted"])
        self.assertEqual(self.paths, [
            builders.VERIFY_SMS_PATH,
            builders.TRUST_OR_TEMPORARY_DEVICE_PATH,
            service.VERIFY_ACCESS_TICKET_PATH,
        ])
        trust_payload = self.transport.post.call_args_list[1].args[1]
        self.assertEqual(trust_payload["accessTicket"], "new-tkt")
        self.assertEqual(trust_payload["isTemporary"], 0)
        self.assertEqual(trust_payload["deviceUid"], self.device.device_uid)
        self.assertEqual(trust_payload["clientType"], self.device.client_type)

        verify_payload = self.transport.post.call_args_list[2].args[1]
        self.assertEqual(verify_payload["accessTicket"], "new-tkt")
        self.assertEqual(verify_payload["deviceUid"], self.device.device_uid)

    def test_sms_login_already_trusted_skips_trust_selection_and_marks_device_trusted(self) -> None:
        self.transport.post.side_effect = [
            _reply({**OK, "body": {"accessTicket": "new-tkt", "isCurrentDeviceTrustBeforeLogin": True}}),
            _reply({**OK, "body": {"accessToken": "new-tok"}}),
        ]
        res = self.run_cmd(bridge.cmd_sms_login)
        self.assertTrue(res["ok"])
        self.assertTrue(res["data"]["device_trusted"])
        self.assertNotIn("trust_bind_ok", res["data"])
        self.assertEqual(self.paths, [builders.VERIFY_SMS_PATH, service.VERIFY_ACCESS_TICKET_PATH])

    def test_transient_trust_selection_error_does_not_discard_valid_ticket(self) -> None:
        self.transport.post.side_effect = [
            _reply({**OK, "body": {"accessTicket": "new-tkt", "isCurrentDeviceTrustBeforeLogin": False}}),
            ReadTimeout("transient"),
            _reply({**OK, "body": {"accessToken": "new-tok"}}),
        ]
        res = self.run_cmd(bridge.cmd_trust_device)
        self.assertTrue(res["ok"])
        self.assertFalse(res["data"]["trust_bind_ok"])
        self.assertEqual(self.state.access_token, "new-tok")

    def test_login_only_keepalive_uses_official_login_status_0_and_no_desktop_holder(self) -> None:
        self.transport.post.side_effect = [
            _reply({**OK, "body": {"loginUid": "srv-login-99", "intervalTime": 300}}),
            _reply(OK),
            _reply(OK),
        ]
        with patch.object(bridge, "start_desktop_session") as start_desktop:
            first = self.run_cmd()
            self.assertTrue(first["ok"])
            self.assertEqual(first["data"]["action"], "login_heartbeat")
            self.assertEqual(first["data"]["session_interval_sec"], 300)
            self.assertEqual(self.state.server_login_uid, "srv-login-99")

            # Second tick reuses server_login_uid without re-calling recordDeviceInfo.
            second = self.run_cmd()
            self.assertTrue(second["ok"])
            self.assertEqual(second["data"]["action"], "login_heartbeat")
            start_desktop.assert_not_called()

        self.assertEqual(self.paths, [
            builders.RECORD_DEVICE_INFO_PATH,
            builders.UPDATE_SESSION_STATUS_PATH,
            builders.UPDATE_SESSION_STATUS_PATH,
        ])
        status_payload = self.transport.post.call_args_list[1].args[1]
        self.assertEqual(status_payload["loginStatus"], builders.LOGIN_STATUS_ONLINE)
        self.assertEqual(status_payload["loginUid"], "srv-login-99")
        self.assertEqual(status_payload["connectList"], [])
        self.assertEqual(status_payload["deviceUid"], self.device.device_uid)

    def test_login_only_keepalive_with_live_double_stream_and_ticket_invalid_push(self) -> None:
        def ok_handler(conn, keys, received):
            for _ in range(2):
                f = read_frame(conn, keys)
                received.append((f.command, f.payload))
                if f.command == CMD_CONNECT_REQ:
                    conn.sendall(encode_frame(CMD_CONNECT_ACK, {"success": True, "reason": None}, keys))
                elif f.command == CMD_HEARTBEAT_REQ:
                    conn.sendall(encode_frame(CMD_HEARTBEAT_ACK, {"timeStamp": 0}, keys))

        self.state.server_login_uid = "srv-1"
        self.transport.post.return_value = _reply(OK)
        with _MockDoubleStreamServer(self.keys, ok_handler) as srv:
            self.transport.env = CemEnvironment(
                public_pem=self.keys.public_pem,
                private_pem=self.keys.private_pem,
                double_stream_host="127.0.0.1",
                double_stream_port=srv.port,
            )
            res = self.run_cmd()
        self.assertTrue(res["ok"])
        self.assertTrue(res["data"]["double_stream"]["ok"])
        self.assertTrue(self.state.double_stream_ok)

        def invalid_handler(conn, keys, received):
            f = read_frame(conn, keys)
            received.append((f.command, f.payload))
            conn.sendall(encode_frame(CMD_ACCESS_TICKET_INVALID, {
                "accessTicket": "tkt-1", "success": False, "expireReaseon": "kicked",
            }, keys))

        with _MockDoubleStreamServer(self.keys, invalid_handler) as srv:
            self.transport.env = CemEnvironment(
                public_pem=self.keys.public_pem,
                private_pem=self.keys.private_pem,
                double_stream_host="127.0.0.1",
                double_stream_port=srv.port,
            )
            kicked = self.run_cmd()
        self.assertFalse(kicked["ok"])
        self.assertEqual(kicked["data"]["action"], "auth_required")
        self.assertEqual(kicked["data"]["auth_reason"], "ticket_invalid")
        self.assertTrue(self.state.auth_required)

    def test_login_only_401_renews_access_token_once_and_confirms_next_tick(self) -> None:
        self.state.server_login_uid = "srv-1"
        self.transport.post.side_effect = [
            _reply(DENIED),
            _reply({**OK, "body": {"accessToken": "fresh-tok", "accessTicket": "rotated-tkt"}}),
            _reply(OK),
        ]
        renewed = self.run_cmd()
        self.assertFalse(renewed["ok"])
        self.assertEqual(renewed["data"]["action"], "auth_renewed")
        self.assertEqual(renewed["data"]["ticket_rotation"], "rotated")
        self.assertEqual(self.state.access_token, "fresh-tok")
        self.assertEqual(self.state.access_ticket, "rotated-tkt")
        self.assertTrue(self.state.auth_refresh_pending)

        confirmed = self.run_cmd()
        self.assertTrue(confirmed["ok"])
        self.assertEqual(confirmed["data"]["action"], "login_heartbeat")
        self.assertFalse(self.state.auth_refresh_pending)

    def test_aged_access_token_is_renewed_proactively_on_the_existing_tick(self) -> None:
        self.state.server_login_uid = "srv-1"
        self.state.token_received_at = int(time.time()) - bridge.DEFAULT_TOKEN_REFRESH_AFTER_SECS - 1
        self.transport.post.side_effect = [
            _reply({**OK, "body": {"accessToken": "fresh-tok", "accessTicket": "rotated-tkt"}}),
            _reply(OK),
        ]
        renewed = self.run_cmd()
        self.assertTrue(renewed["ok"])
        self.assertEqual(renewed["data"]["action"], "login_heartbeat")
        self.assertEqual(renewed["data"]["proactive_refresh"], {"ok": True, "result": "renewed"})
        self.assertEqual(self.state.access_token, "fresh-tok")
        self.assertEqual(self.state.access_ticket, "rotated-tkt")
        self.assertFalse(self.state.auth_refresh_pending)
        self.assertEqual(self.paths, [service.VERIFY_ACCESS_TICKET_PATH, builders.UPDATE_SESSION_STATUS_PATH])

    def test_proactive_rejection_reaches_the_normal_auth_failure_path(self) -> None:
        self.state.server_login_uid = "srv-1"
        self.state.token_received_at = int(time.time()) - bridge.DEFAULT_TOKEN_REFRESH_AFTER_SECS - 1
        self.transport.post.side_effect = [
            _reply({**DENIED, "message": "ticket失效 private"}),
            _reply({**DENIED, "message": "token失效 private"}),
        ]
        rejected = self.run_cmd()
        self.assertFalse(rejected["ok"])
        self.assertEqual(rejected["data"]["action"], "auth_required")
        self.assertEqual(rejected["data"]["ticket_result"], "ticket_invalid")
        self.assertNotIn("private", str(rejected))
        self.assertTrue(self.state.auth_required)
        self.assertFalse(self.state.access_token or self.state.access_ticket)
        self.assertEqual(self.paths, [service.VERIFY_ACCESS_TICKET_PATH])

    def test_proactive_deadline_rejects_unsafe_configuration(self) -> None:
        self.state.token_received_at = int(time.time()) - bridge.DEFAULT_TOKEN_REFRESH_AFTER_SECS - 1
        for invalid in ("3600", "not-a-number"):
            with self.subTest(value=invalid), patch.dict(os.environ, {"YD_TOKEN_REFRESH_AFTER_SECS": invalid}):
                with self.assertRaises(ValueError):
                    bridge._proactive_refresh_due(self.state)
                self.state.server_login_uid = "srv-1"
                self.transport.post.return_value = _reply(OK)
                result = self.run_cmd()
                self.assertTrue(result["ok"])
                self.assertEqual(result["data"]["proactive_refresh"]["result"], "config_invalid")
                self.assertNotIn(service.VERIFY_ACCESS_TICKET_PATH, self.paths)
                self.transport.post.reset_mock()
        with patch.dict(os.environ, {"YD_TOKEN_REFRESH_AFTER_SECS": "1200"}):
            self.assertTrue(bridge._proactive_refresh_due(self.state))

    def test_proactive_exchange_outage_keeps_old_token_and_heartbeat(self) -> None:
        self.state.server_login_uid = "srv-1"
        self.state.token_received_at = int(time.time()) - bridge.DEFAULT_TOKEN_REFRESH_AFTER_SECS - 1
        self.transport.post.side_effect = [
            _reply({"errorCode": "429"}),
            _reply(OK),
        ]
        renewed = self.run_cmd()
        self.assertTrue(renewed["ok"])
        self.assertEqual(renewed["data"]["proactive_refresh"]["ok"], False)
        self.assertEqual(renewed["data"]["proactive_refresh"]["result"], "rate_limited")
        self.assertGreater(self.state.ticket_retry_at, 0)
        self.assertEqual(self.state.access_token, "tok-1")
        self.assertEqual(self.paths, [service.VERIFY_ACCESS_TICKET_PATH, builders.UPDATE_SESSION_STATUS_PATH])

    def test_status_exposes_next_renewal_without_network_io(self) -> None:
        self.state.token_received_at = int(time.time()) - 60
        self.store.save_state("acct1", self.state)
        status = self.run_cmd(bridge.cmd_status)["data"]["state"]
        self.assertEqual(status["proactive_refresh_at"],
                         self.state.token_received_at + bridge.DEFAULT_TOKEN_REFRESH_AFTER_SECS)
        self.transport.post.assert_not_called()
        self.assertEqual(self.store.load_state("acct1").token_received_at, self.state.token_received_at)

    def test_negative_login_report_keeps_the_old_timestamp_and_pending_confirmation(self) -> None:
        self.state.server_login_uid = "fixture"
        self.state.auth_refresh_pending = True
        self.state.last_login_heartbeat_at = 123
        self.transport.post.return_value = _reply({**OK, "body": {"success": False}, "message": "private"})
        with patch.object(bridge, "_pulse_double_stream") as pulse:
            res = self.run_cmd()
            self.assertFalse(res["ok"] or res["data"]["control_ok"])
            self.assertEqual(res["data"]["action"], "control_error")
            self.assertNotIn("private", str(res))
            pulse.assert_not_called()
        with self.assertRaises(service.ProtocolError):
            self.client.keepalive_login_session()
        runner = CloudPcRunner(self.transport, self.account, self.state, self.device)
        with self.assertRaises(service.ProtocolError):
            runner.login_heartbeat_once()
        self.assertTrue(self.state.auth_refresh_pending)
        self.assertEqual(self.state.last_login_heartbeat_at, 123)
        self.assertEqual(self.paths, [builders.UPDATE_SESSION_STATUS_PATH] * 3)

    def test_partial_refresh_is_not_a_successful_confirmation(self) -> None:
        self.state.server_login_uid = "fixture"
        self.state.last_login_heartbeat_at = 123
        self.transport.post.side_effect = [
            _reply({**OK, "body": {"accessToken": "fixture-token"}}),
            _reply({**OK, "body": False, "message": "private"}),
        ]
        with patch.object(bridge, "public_desktop_status", return_value={}), patch.object(
            bridge, "_pulse_double_stream"
        ) as pulse:
            res = self.run_cmd(bridge.cmd_refresh_session)
            pulse.assert_not_called()
        self.assertFalse(res["ok"] or res["data"]["control_ok"])
        self.assertEqual(res["data"]["action"], "control_error")
        self.assertNotIn("private", str(res))
        saved = self.store.load_state("acct1")
        self.assertTrue(saved.auth_refresh_pending)
        self.assertEqual(saved.last_login_heartbeat_at, 123)
        self.assertEqual(self.paths, [service.VERIFY_ACCESS_TICKET_PATH, builders.UPDATE_SESSION_STATUS_PATH])

    def test_refresh_session_and_trust_devices_commands(self) -> None:
        self.transport.post.side_effect = [
            _reply({**OK, "body": {"accessToken": "refreshed-tok"}}),
            _reply({**OK, "body": {"loginUid": "srv-2", "intervalTime": 300}}),
            _reply(OK),
        ]
        refreshed = self.run_cmd(bridge.cmd_refresh_session)
        self.assertTrue(refreshed["ok"])
        self.assertEqual(refreshed["data"]["action"], "session_refreshed")
        self.assertEqual(refreshed["data"]["ticket_rotation"], "not_returned")
        self.assertEqual(self.state.access_token, "refreshed-tok")
        self.assertGreater(self.state.last_token_refresh_at, 0)

        self.transport.post.reset_mock()
        self.transport.post.side_effect = None
        self.transport.post.return_value = _reply({
            **OK,
            "body": {"trustDeviceList": [
                {"deviceUid": self.device.device_uid, "deviceName": "MyPhone", "deviceType": "mobile",
                 "deviceTypeTranslate": "手机", "deviceSystem": "Android_14",
                 "recentLoginTime": 1797465337000, "deviceModel": "M2011K2C",
                 "clientVersion": "V3.5.8.v2"},
                {"deviceUid": "other-uid", "deviceName": "OtherPC", "deviceType": "desktop",
                 "deviceTypeTranslate": "电脑", "deviceSystem": "Linux", "recentLoginTime": 1797465000000},
            ]},
        })
        listed = self.run_cmd(bridge.cmd_trust_devices)
        self.assertTrue(listed["ok"])
        self.assertTrue(listed["data"]["current_device_trusted"])
        self.assertEqual(listed["data"]["device_count"], 2)
        self.assertEqual(listed["data"]["devices"][0]["device_type"], "mobile")
        self.assertEqual(listed["data"]["devices"][0]["device_type_translate"], "手机")
        self.assertEqual(listed["data"]["devices"][0]["recent_login_time"], 1797465337000)
        self.assertTrue(self.state.device_trusted)
        self.assertEqual(self.state.trust_device_count, 2)
        self.assertTrue(self.state.trust_current_device_seen)

    def test_trust_device_delete_protects_current_and_confirms_provider_truth(self) -> None:
        self.transport.post.side_effect = [
            _reply(OK),
            _reply({**OK, "body": {"trustDeviceList": [
                {"deviceUid": self.device.device_uid, "deviceName": "MyPhone", "deviceType": "mobile"},
            ]}}),
        ]
        self.args.device_uid = self.device.device_uid
        guarded = self.run_cmd(bridge.cmd_trust_device_delete)
        self.assertFalse(guarded["ok"])
        self.assertTrue(guarded["data"]["current_device"])
        self.assertEqual(self.transport.post.call_count, 0)

        self.args.device_uid = "other-uid"
        removed = self.run_cmd(bridge.cmd_trust_device_delete)
        self.assertTrue(removed["ok"])
        self.assertTrue(removed["data"]["deleted"])
        self.assertEqual(self.paths, [builders.DELETE_TRUST_DEVICE_PATH, builders.GET_TRUST_DEVICE_LIST_PATH])
        self.assertEqual(self.state.trust_device_count, 1)
        self.assertTrue(self.state.trust_current_device_seen)

    def test_status_projects_legacy_credential_metadata_without_rewriting(self) -> None:
        self.state.access_token = "token:987654321:abcdef0123456789"
        self.state.access_ticket = "ticket:987654321:zyxwvu9876543210"
        self.store.save_state("acct1", self.state)
        before = (self.root / "state" / "acct1.json").read_text()
        status = self.run_cmd(bridge.cmd_status)["data"]["state"]
        self.assertEqual(status["token_scheme"], "token")
        self.assertEqual(status["token_uid"], "987654321")
        self.assertEqual(status["token_fingerprint"], service.credential_fingerprint(self.state.access_token))
        self.assertEqual(status["ticket_fingerprint"], service.credential_fingerprint(self.state.access_ticket))
        self.assertNotIn(self.state.access_token, str(status))
        self.assertNotIn(self.state.access_ticket, str(status))
        self.assertEqual((self.root / "state" / "acct1.json").read_text(), before)

    def test_status_projects_token_metadata_without_raw_credentials(self) -> None:
        header = {"alg": "none", "typ": "JWT"}
        payload = {"iss": "cem", "uid": "u-1", "iat": 1000, "exp": 2800, "mobile": "13800138000"}
        import base64, json as _json
        enc = lambda o: base64.urlsafe_b64encode(_json.dumps(o).encode()).decode().rstrip("=")
        token = ".".join((enc(header), enc(payload), "sig"))
        self.state.access_token = token
        self.state.token_received_at = int(time.time())
        self.state.token_claims = service.credential_components(token)
        self.state.token_scheme, self.state.token_uid, _ = service.credential_shape(token)
        self.state.token_fingerprint = service.credential_fingerprint(token)
        self.store.save_state("acct1", self.state)
        status = self.run_cmd(bridge.cmd_status)["data"]["state"]
        self.assertEqual(status["token_fingerprint"], self.state.token_fingerprint)
        self.assertNotIn("accessToken", str(status))
        self.assertNotIn(token, str(status))
        self.assertEqual(status["token_claims"]["lifetime_sec"], 1800)
        self.assertEqual(status["token_claims"]["uid"], "u-1")

    def test_standalone_runner_login_only_uses_online_status_0(self) -> None:
        state = SessionState(access_token="tok-1")
        transport = MagicMock()
        transport.post.side_effect = [
            _reply({**OK, "body": {"loginUid": "srv-1", "intervalTime": 300}}),
            _reply(OK),
        ]
        runner = CloudPcRunner(transport, self.account, state, self.device)
        runner.login_only(loops=1)
        self.assertEqual(state.server_login_uid, "srv-1")
        self.assertEqual(state.session_interval_sec, 300)
        self.assertEqual(transport.post.call_args_list[1].args[1]["loginStatus"], "0")


if __name__ == "__main__":
    unittest.main()
