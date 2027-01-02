from __future__ import annotations

import struct
import inspect
import sys
import json
import tempfile
import threading
import time
import unittest
from ipaddress import ip_address
from pathlib import Path
from unittest.mock import Mock, patch

from requests.exceptions import ReadTimeout

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ydcloudpc.desktop_session import (  # noqa: E402
    DesktopSession,
    build_proxy_heartbeat_frame,
    proxy_heartbeat_due,
    _reconnect_settle_seconds,
    _marker_covers_status,
    _status_has_desktop_tls,
)
from ydcloudpc.models import SessionState  # noqa: E402
from ydcloudpc import csap  # noqa: E402
from ydcloudpc.desktop_holder import write_reconnect_marker  # noqa: E402
from ydcloudpc.real_transport import CemHttpTransport  # noqa: E402
from ydcloudpc.recovery import (  # noqa: E402
    CAG_AUTH_FAILED,
    DATAPLANE_UNREACHABLE,
    TLS_RECORD_AUTH_FAILED,
    TLS_STREAM_DESYNC,
    backoff_seconds,
    classify_desktop_failure,
    local_gateway_listening,
)
from ydcloudpc.tls13_client import (  # noqa: E402
    TLS13Client,
    TLS13Error,
    _KeyState,
    _RecordReader,
    _hkdf_expand_label,
)


class GatewayTests(unittest.TestCase):
    def test_loopback_lookup_matches_family_address_port_and_listen_state(self):
        def row(ip, port=18899, state="0A"):
            packed = ip_address(ip).packed
            words = struct.unpack(f"={len(packed) // 4}I", packed)
            address = "".join(f"{word:08X}" for word in words)
            return f" 0: {address}:{port:04X} 00000000:0000 {state}\n"

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            v4, v6 = root / "tcp", root / "tcp6"
            header = " sl local_address rem_address st\n"
            check = lambda host="127.0.0.1", port="18899": local_gateway_listening(host, port, proc_net=root)
            self.assertIsNone(check())
            v4.write_text(header + row("127.0.0.2") + row("127.0.0.1", 18898) + row("127.0.0.1", state="01"))
            self.assertIsNone(check())  # no IPv6 table: dual-stack unknown
            v6.write_text(header)
            self.assertIs(check("localhost"), False)
            v6.write_text(header + row("::1"))
            self.assertIs(check("LOCALHOST."), True)
            self.assertIs(check(), False)
            self.assertIs(check("::1"), True)
            self.assertIs(check("127.0.0.2"), True)
            self.assertIsNone(check("example.invalid"))
            self.assertIsNone(check("192.0.2.1"))
            self.assertIsNone(check(port=""))
            self.assertIsNone(check(port="65536"))
            v6.write_text(header + row("::"))
            self.assertIsNone(check())
            v6.write_text(header + row("::ffff:127.0.0.1"))
            self.assertIs(check(), True)
            v4.write_text(header + row("0.0.0.0"))
            self.assertIs(check(), True)
            v4.write_text(header + "unreadable\n")
            self.assertIsNone(check())

    def test_gateway_timeout_closes_only_owned_pools_and_never_logs_payloads(self):
        target = csap.CsapTarget("private-machine", cag_addr="private.invalid", csap_host="private-host")
        with tempfile.TemporaryDirectory() as directory, patch.object(csap.requests, "Session") as factory, patch.object(
            csap, "build_csap_request", return_value=({}, {"private": True})
        ):
            owned = factory.return_value
            owned.trust_env = True
            owned.post.side_effect = ReadTimeout("private-url")
            with self.assertRaises(ReadTimeout):
                csap.fetch_connect_str(target, retries=0, log_dir=directory)
            self.assertIs(owned.trust_env, False)
            owned.close.assert_called_once()
            owned.post.assert_called_once()
            external = Mock()
            external.trust_env = True
            external.post.return_value.status_code = 503
            external.post.return_value.json.return_value = {"error": "private response"}
            with self.assertRaises(csap.CsapError):
                csap.fetch_connect_str(target, session=external, log_dir=directory)
            self.assertIs(external.trust_env, True)
            external.close.assert_not_called()
            records = [json.loads(p.read_text()) for p in Path(directory).glob("*.json")]
            self.assertCountEqual([r["statusCode"] for r in records], [0, 503])
            self.assertNotIn("private", str(records))

    def test_csap_default_session_is_direct_while_cem_keeps_proxy_policy(self):
        with patch.dict("os.environ", {"HTTPS_PROXY": "http://proxy.invalid:8080", "NO_PROXY": ""}):
            direct = csap._direct_csap_session()
            try:
                self.assertIs(direct.trust_env, False)
            finally:
                direct.close()

            env = Mock()
            env.require_signing.return_value = None
            transport = CemHttpTransport(env)
            try:
                self.assertIs(transport.session.trust_env, True)
            finally:
                transport.session.close()


class RecoveryClassificationTests(unittest.TestCase):
    def test_authenticated_cag_without_server_hello_is_upstream(self) -> None:
        status = {
            "step2_code": 200,
            "ice_sent": True,
            "tls": False,
            "tls_server_hello_seen": False,
            "tls_error_kind": "peer_closed_before_server_hello",
        }
        self.assertEqual(classify_desktop_failure(status), DATAPLANE_UNREACHABLE)

    def test_step2_rejection_is_not_restarted_as_guest_fault(self) -> None:
        self.assertEqual(classify_desktop_failure({"step2_code": 401}), CAG_AUTH_FAILED)

    def test_tls_record_auth_failure_gets_a_long_protocol_backoff(self) -> None:
        status = {
            "tls": True,
            "main_linked": True,
            "close_reason": "TLS record authentication failed seq=45",
        }
        self.assertEqual(classify_desktop_failure(status), TLS_RECORD_AUTH_FAILED)
        bridge_dir = ROOT / "bridge"
        if str(bridge_dir) not in sys.path:
            sys.path.insert(0, str(bridge_dir))
        import protocol_bridge  # noqa: E402

        state = SessionState()
        with patch.dict("os.environ", {"YD_TLS_AUTH_BACKOFF_BASE": "120"}, clear=False):
            failure = protocol_bridge._record_desktop_failure(
                state, {}, status, "desktop session closed", time.time()
            )
        self.assertEqual(failure["kind"], TLS_RECORD_AUTH_FAILED)
        self.assertGreaterEqual(failure["retry_after"], 120)
        self.assertEqual(state.desktop_fail_streak, 1)

    def test_tls_stream_desync_is_classified_and_fails_fast(self) -> None:
        status = {"close_reason": "TLS record stream desynchronized type=109 version=0x8b5d len=16732"}
        self.assertEqual(classify_desktop_failure(status), TLS_STREAM_DESYNC)

        client = TLS13Client.__new__(TLS13Client)
        client._server_app = _KeyState(b"k" * 16, b"i" * 12)
        client._server_app_seq = 60
        client._hs_buf = bytearray()
        client.key_updates_received = 0
        client.key_updates_sent = 0
        client.telemetry = {}

        sock = Mock()
        sock.recv.return_value = b"\x6d\x8b\x5d\x38\x8a"
        client._reader = _RecordReader(sock, client.telemetry)
        with self.assertRaises(TLS13Error):
            client._read_app_record()
        sock.recv.assert_called_once_with(5)
        self.assertTrue(client.telemetry["stream_desync"])
        self.assertEqual(client.telemetry["desync_record_type"], 109)

    def test_completed_negotiation_cannot_override_tls_failure(self):
        session = DesktopSession(ag_ip="127.0.0.1", proxy_mode=True, connected=True, ice_sent=True,
                                 main_linked=True, ticket_ok=True, main_init_seen=True)
        session._ssl = Mock(spec=["close", "telemetry"], telemetry={"stream_desync": True, "partial_record_timeouts": 2})
        with patch.object(threading, "Thread") as thread:
            self.assertFalse(session._start_hold_if_ready({}))
            thread.assert_not_called()
        st = session.status()
        self.assertFalse(st["connected"] or st["auth_complete"])
        self.assertEqual(st["tls_partial_record_timeouts"], 2)
        self.assertEqual(st["auth_stage"], "closed")
        self.assertEqual(classify_desktop_failure(st), TLS_STREAM_DESYNC)
        session.close()
        self.assertTrue(session.status()["tls_stream_desync"])

    def test_holder_does_not_reconnect_in_process_after_live_drop(self) -> None:
        source = (ROOT / "ydcloudpc" / "desktop_holder.py").read_text(encoding="utf-8")
        self.assertIn('"--max-fail-reconnects", type=int, default=1', source)
        self.assertNotIn("connect_with_retry", source)
        self.assertIn("YD_DESKTOP_CONNECT_TIMEOUT", source)
        self.assertIn("sess.connect(timeout=connect_timeout)", source)
        closed_start = source.index('"closed",')
        close_block = source[closed_start : source.index("time.sleep(1.0)", closed_start)]
        self.assertIn("return 2", close_block)

    def test_reconnect_waits_for_guest_teardown(self) -> None:
        marker = {"at": 100.0, "server_disconnect_sent": True, "forced_kill": False}
        with patch.dict(
            "os.environ",
            {"YD_RECONNECT_SETTLE_SECS": "120", "YD_FORCED_RECONNECT_SETTLE_SECS": "150"},
            clear=False,
        ):
            self.assertEqual(_reconnect_settle_seconds(marker, now=100.0), 120.0)
            self.assertEqual(_reconnect_settle_seconds(marker, now=190.0), 30.0)
            self.assertEqual(_reconnect_settle_seconds(marker, now=221.0), 0.0)
            forced = {"at": 100.0, "server_disconnect_sent": False, "forced_kill": False}
            self.assertEqual(_reconnect_settle_seconds(forced, now=100.0), 150.0)
            killed = {"at": 100.0, "server_disconnect_sent": True, "forced_kill": True}
            self.assertEqual(_reconnect_settle_seconds(killed, now=100.0), 150.0)
            desynced = {"at": 100.0, "server_disconnect_sent": True, "clean_teardown": False}
            self.assertEqual(_reconnect_settle_seconds(desynced, now=100.0), 150.0)

    def test_faulted_tls_cannot_claim_clean_teardown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            status_path = Path(tmp) / "status.json"
            write_reconnect_marker(
                status_path,
                {
                    "server_disconnect_sent": True,
                    "close_reason": "socket read error: TLS13Error: TLS record authentication failed seq=57",
                },
            )
            marker = json.loads((Path(tmp) / "reconnect_marker.json").read_text(encoding="utf-8"))
            self.assertFalse(marker["server_disconnect_sent"])
            self.assertFalse(marker["clean_teardown"])

            write_reconnect_marker(status_path, {"server_disconnect_sent": True, "tls_stream_desync": True})
            marker = json.loads((Path(tmp) / "reconnect_marker.json").read_text(encoding="utf-8"))
            self.assertFalse(marker["clean_teardown"])

            write_reconnect_marker(status_path, {"server_disconnect_sent": True})
            marker = json.loads((Path(tmp) / "reconnect_marker.json").read_text(encoding="utf-8"))
            self.assertTrue(marker["server_disconnect_sent"])
            self.assertTrue(marker["clean_teardown"])

    def test_backoff_is_bounded(self) -> None:
        self.assertEqual(backoff_seconds(1, base=30, cap=600), 30)
        self.assertEqual(backoff_seconds(2, base=30, cap=600), 60)
        self.assertEqual(backoff_seconds(20, base=30, cap=600), 600)

    def test_orphaned_tls_status_requires_forced_settle_only_once(self) -> None:
        stale_status = {
            "updated_at": 100.0,
            "status": {"connected": True, "tls_server_hello_seen": True, "tls_app_records_rx": 12},
        }
        self.assertTrue(_status_has_desktop_tls(stale_status))
        self.assertFalse(_marker_covers_status({}, stale_status))
        self.assertFalse(_marker_covers_status({"at": 90.0}, stale_status))
        self.assertTrue(_marker_covers_status({"at": 101.0}, stale_status))
        self.assertFalse(_status_has_desktop_tls({"updated_at": 100.0, "status": {"starting": True}}))

    def test_session_state_accepts_old_and_new_files(self) -> None:
        old = SessionState.from_json({"access_token": "t"})
        self.assertEqual(old.access_token, "t")
        self.assertEqual(old.desktop_fail_streak, 0)
        new = SessionState.from_json({"access_token": "t", "desktop_fail_streak": 2, "future": 1})
        self.assertEqual(new.desktop_fail_streak, 2)

    def test_failed_main_link_does_not_start_a_hold_thread_or_report_holding(self) -> None:
        for info, hint in [({}, "未收到"), ({"main_rx_len": 1}, "不完整"),
                           ({"main_parsed": {"error_code": 7}}, "拒绝"),
                           ({"main_tunnel_error": "private"}, "出错")]:
            session = DesktopSession(ag_ip="127.0.0.1", proxy_mode=True, connected=True, tls_app_rx=2384)
            with patch.object(threading, "Thread") as thread:
                self.assertFalse(session._start_hold_if_ready(info))
                thread.assert_not_called()
            self.assertEqual(session.auth_stage, "main_link_failed")
            self.assertIn(hint, session.last_error)
            self.assertNotIn("private", session.last_error)
            self.assertEqual(session.status()["session_uptime_sec"], 0)

    def test_closed_session_retains_final_uptime_and_stops_counting(self) -> None:
        session = DesktopSession(ag_ip="127.0.0.1", proxy_mode=True, connected=True, main_linked=True,
                                 main_init_seen=True, ticket_ok=True)
        with patch.object(threading, "Thread") as thread, patch.object(time, "time", return_value=1000):
            self.assertTrue(session._start_hold_if_ready({}))
            thread.return_value.start.assert_called_once()
        with patch.object(time, "time", return_value=4600):
            session._mark_close("closed")
        self.assertFalse(session.status()["connected"])
        self.assertEqual(session.status()["session_uptime_sec"], 3600)

    def test_desktop_session_exposes_upstream_failure(self) -> None:
        session = DesktopSession(ag_ip="127.0.0.1")
        session.step2_code = 200
        session.ice_sent = True
        session._ssl = None
        session.tls_server_hello_seen = False
        session.tls_error_kind = "timeout_before_server_hello"
        self.assertTrue(session.upstream_data_plane_unavailable())
        session.tls_server_hello_seen = True
        self.assertFalse(session.upstream_data_plane_unavailable())

    def test_tls_telemetry_marks_peer_close_before_hello(self) -> None:
        class ClosedSocket:
            def __init__(self) -> None:
                self.sent = bytearray()

            def settimeout(self, _timeout) -> None:
                pass

            def sendall(self, data: bytes) -> None:
                self.sent.extend(data)

            def recv(self, _n: int) -> bytes:
                return b""

        telemetry: dict = {}
        with self.assertRaises(TLS13Error):
            TLS13Client(ClosedSocket(), timeout=1.0, telemetry=telemetry)  # type: ignore[arg-type]
        self.assertFalse(telemetry["server_hello_seen"])
        self.assertEqual(telemetry["error_kind"], "peer_closed_before_server_hello")


class ProxyHeartbeatTests(unittest.TestCase):
    def test_native_heartbeat_is_exactly_four_byte_empty_0a(self) -> None:
        # libspice-client-glib-elink deal_outband_proxy_fd_session_heartbeat
        # writes type=0x0A, seq=0, u16le(length)=0 and no body.
        self.assertEqual(build_proxy_heartbeat_frame(), b"\x0a\x00\x00\x00")

    def test_heartbeat_only_after_thirty_seconds_of_write_idle(self) -> None:
        self.assertFalse(proxy_heartbeat_due(100.0, 129.9, 30.0))
        # Native ``deal_outband_proxy_fd_session_heartbeat`` uses ``jbe`` at
        # exactly 30000 ms, so equality must not trigger a frame.
        self.assertFalse(proxy_heartbeat_due(100.0, 130.0, 30.0))
        self.assertTrue(proxy_heartbeat_due(100.0, 130.001, 30.0))

    def test_hold_loop_sends_only_the_native_empty_0a_heartbeat(self) -> None:
        sent: list[bytes] = []
        stop = threading.Event()

        class FakeSocket:
            def settimeout(self, _value) -> None:
                pass

            def sendall(self, data: bytes) -> None:
                sent.append(bytes(data))
                stop.set()

        session = DesktopSession(ag_ip="127.0.0.1")
        session._ssl = FakeSocket()  # type: ignore[assignment]
        session.proxy_mode = True
        session.connected = True
        session._stop = stop
        session.hold_last_tx_at = time.time() - 31.0
        with patch("ydcloudpc.desktop_session.select.select", return_value=([], [], [])), patch.dict(
            "os.environ", {"YD_HOLD_HEARTBEAT_IDLE": "5"}, clear=False
        ):
            session._hold_loop()
        self.assertEqual(sent, [b"\x0a\x00\x00\x00"])
        self.assertNotIn(b"\x1a", sent[0][:1])

    def test_heartbeat_cannot_be_configured_below_native_floor(self) -> None:
        source = inspect.getsource(DesktopSession._hold_loop)
        self.assertIn("max(PROXY_HEARTBEAT_IDLE_SECONDS, min(300.0, heartbeat_idle))", source)

    def test_bridge_has_no_automatic_guest_restart_path(self) -> None:
        bridge_dir = ROOT / "bridge"
        if str(bridge_dir) not in sys.path:
            sys.path.insert(0, str(bridge_dir))
        import protocol_bridge  # noqa: E402

        self.assertFalse(hasattr(protocol_bridge, "_maybe_restart_dataplane"))
        # The only automated power path may boot, never reboot/shutdown/reload.
        boot = inspect.getsource(protocol_bridge._auto_boot)
        self.assertEqual(boot.count("resource_operate("), 1)
        self.assertIn('resource_operate("available")', boot)
        for func in (
            protocol_bridge._record_desktop_failure,
            protocol_bridge.cmd_keepalive_tick,
        ):
            source = inspect.getsource(func)
            self.assertNotIn("resource_operate", source)
            self.assertNotIn("normalize_machine_operate", source)
            self.assertNotIn("AUTO_RESTART", source)
        for name in ("desktop_holder.py", "desktop_session.py"):
            source = (ROOT / "ydcloudpc" / name).read_text(encoding="utf-8")
            self.assertNotIn("resourceOperate", source)
            self.assertNotIn("resource_operate(", source)

    def test_backoff_is_honoured_in_every_scheduler_mode(self) -> None:
        bridge_dir = ROOT / "bridge"
        if str(bridge_dir) not in sys.path:
            sys.path.insert(0, str(bridge_dir))
        import protocol_bridge  # noqa: E402

        source = inspect.getsource(protocol_bridge.cmd_keepalive_tick)
        self.assertIn("if not live_before and retry_at > now:", source)
        self.assertNotIn('if mode == "persistent" and not live_before and retry_at > now:', source)

    def test_start_failure_preserves_holder_protocol_reason(self) -> None:
        source = inspect.getsource(__import__("ydcloudpc.desktop_session", fromlist=["_start_desktop_session_unlocked"])._start_desktop_session_unlocked)
        self.assertIn("last_failure.json", source)
        self.assertIn("failure_message", source)
        self.assertLess(source.index("failure_message"), source.index("st.get(\"last_error\")"))

    def test_failure_deadline_uses_record_time_not_stale_tick_time(self) -> None:
        bridge_dir = ROOT / "bridge"
        if str(bridge_dir) not in sys.path:
            sys.path.insert(0, str(bridge_dir))
        import protocol_bridge  # noqa: E402

        source = inspect.getsource(protocol_bridge.cmd_keepalive_tick)
        self.assertIn('"desktop session not ready",\n            time.time(),', source)

    def test_hold_loop_cannot_reintroduce_link_request_as_heartbeat(self) -> None:
        source = inspect.getsource(DesktopSession._hold_loop)
        self.assertIn("build_proxy_heartbeat_frame", source)
        self.assertIn("proxy_heartbeat_due", source)
        self.assertNotIn("build_tls_proxy_1a", source)
        self.assertNotIn("f540", source)
        self.assertNotIn("0x1A", source)
        self.assertNotIn("0x1a", source)

    def test_close_sends_disconnect_vm_before_closing_transport(self) -> None:
        closed: list[bool] = []

        class FakeSocket:
            def __init__(self) -> None:
                self.sent = bytearray()

            def gettimeout(self):
                return 5.0

            def settimeout(self, _value) -> None:
                pass

            def sendall(self, data: bytes) -> None:
                self.sent.extend(data)

            def close(self) -> None:
                closed.append(True)

        sock = FakeSocket()
        session = DesktopSession(ag_ip="127.0.0.1")
        session._ssl = sock  # type: ignore[assignment]
        session.main_linked = True
        session.close()
        self.assertTrue(session.server_disconnect_sent)
        self.assertTrue(closed)
        self.assertEqual(sock.sent[:2], b"\x0a\x01")
        # SPICE main channel type 117 is CMSS MAIN_CS_MSG[DISCONNECT_VM].
        self.assertEqual(struct.unpack_from("<H", sock.sent, 4 + 8)[0], 117)


class TlsKeyUpdateWireTests(unittest.TestCase):
    @staticmethod
    def _state(secret: bytes) -> _KeyState:
        return _KeyState(
            _hkdf_expand_label(secret, "key", b"", 16, "sha256"),
            _hkdf_expand_label(secret, "iv", b"", 12, "sha256"),
        )

    @staticmethod
    def _records(*records: bytes):
        queue = list(records)

        class Reader:
            def read_record(self):
                record = queue.pop(0)
                return record[0], struct.unpack(">H", record[1:3])[0], record[:5], record[5:]

        return Reader()

    def _client(self, *records: bytes, request_update: int = 0):
        client = TLS13Client.__new__(TLS13Client)
        client._cipher_id = 0x1301
        client._hash_name = "sha256"
        client._hash_len = 32
        client._server_app_secret = b"s" * 32
        client._client_app_secret = b"c" * 32
        client._server_app = self._state(client._server_app_secret)
        client._client_app = self._state(client._client_app_secret)
        client._server_app_seq = 0
        client._client_app_seq = 0
        client._hs_buf = bytearray()
        client._app_buf = bytearray()
        client.key_updates_received = 0
        client.key_updates_sent = 0
        client.telemetry = {}
        client._sent = []

        class Sock:
            def sendall(self, data):
                client._sent.append(bytes(data))

        client._sock = Sock()
        client._reader = self._records(*records)
        return client

    def test_read_timeout_never_advances_record_sequence(self) -> None:
        client = self._client()
        first = client._encrypt_record(b"first", 23, client._server_app, 0)
        second = client._encrypt_record(b"second", 23, client._server_app, 1)
        sock = Mock()
        sock.recv.side_effect = [first[:5], first[5:8], TimeoutError(), first[8:], second[:5], second[5:]]
        client._reader = _RecordReader(sock, client.telemetry)
        with self.assertRaises(TimeoutError):
            client.recv(1024)
        self.assertEqual(client._server_app_seq, 0)
        self.assertEqual(client.recv(2), b"fi")
        self.assertEqual(client.recv(1024), b"rst")
        self.assertEqual(client.recv(1024), b"second")
        self.assertEqual(client._server_app_seq, 2)
        self.assertEqual(client.telemetry["app_records_rx"], 2)
        self.assertEqual(client.telemetry["partial_record_timeouts"], 1)

    def test_write_timeout_during_recv_is_not_a_read_deadline(self) -> None:
        client = self._client()
        with patch.object(client._sock, "sendall", side_effect=TimeoutError()):
            with self.assertRaisesRegex(TLS13Error, "write timed out"):
                client._send_key_update(0)
        self.assertEqual(client.key_updates_sent, 0)

    def test_key_update_not_requested_changes_receive_key(self) -> None:
        probe = self._client()
        old_server = self._state(probe._server_app_secret)
        key_update = probe._encrypt_record(b"\x18\x00\x00\x01\x00", 22, old_server, 0)
        next_secret = _hkdf_expand_label(probe._server_app_secret, "traffic upd", b"", 32, "sha256")
        new_server = self._state(next_secret)
        app = probe._encrypt_record(b"hello", 23, new_server, 0)
        client = self._client(key_update, app)
        self.assertEqual(client._read_app_record(), b"hello")
        self.assertEqual(client.key_updates_received, 1)
        self.assertEqual(client._server_app_seq, 1)

    def test_key_update_requested_sends_client_update_with_old_key(self) -> None:
        probe = self._client()
        old_server = self._state(probe._server_app_secret)
        old_client = self._state(probe._client_app_secret)
        key_update = probe._encrypt_record(b"\x18\x00\x00\x01\x01", 22, old_server, 0)
        next_secret = _hkdf_expand_label(probe._server_app_secret, "traffic upd", b"", 32, "sha256")
        app = probe._encrypt_record(b"world", 23, self._state(next_secret), 0)
        client = self._client(key_update, app)
        self.assertEqual(client._read_app_record(), b"world")
        self.assertEqual(client.key_updates_sent, 1)
        self.assertEqual(len(client._sent), 1)
        sent = client._sent[0]
        plain = client._decrypt_record(sent[5:], sent[:5], old_client, 0)
        self.assertEqual(plain, b"\x18\x00\x00\x01\x00\x16")

    def test_decrypt_failure_probe_distinguishes_missing_key_update_from_sequence_skew(self) -> None:
        probe = self._client()
        next_secret = _hkdf_expand_label(probe._server_app_secret, "traffic upd", b"", 32, "sha256")
        next_state = self._state(next_secret)
        record = probe._encrypt_record(b"after-rekey", 23, next_state, 0)
        result = probe._probe_rekey_or_sequence_mismatch(record[5:], record[:5], 45)
        self.assertTrue(result["next_key_seq0_decrypts"])
        self.assertFalse(result["same_key_prev_seq_decrypts"])
        self.assertFalse(result["same_key_next_seq_decrypts"])

        shifted = probe._encrypt_record(b"next-record", 23, probe._server_app, 46)
        result = probe._probe_rekey_or_sequence_mismatch(shifted[5:], shifted[:5], 45)
        self.assertTrue(result["same_key_next_seq_decrypts"])
        self.assertFalse(result["next_key_seq0_decrypts"])


if __name__ == "__main__":
    unittest.main()
