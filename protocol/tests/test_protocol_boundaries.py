from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ydcloudpc.desktop_holder import write_status  # noqa: E402
from ydcloudpc.desktop_session import holder_process_alive, process_start_ticks  # noqa: E402
from ydcloudpc.json_safe import dumps, to_jsonable  # noqa: E402
from ydcloudpc.redaction import redact  # noqa: E402
from ydcloudpc.tls13_client import TLS13Client, _KeyState  # noqa: E402
from ydcloudpc.models import SessionState  # noqa: E402


class JsonBoundaryTests(unittest.TestCase):
    def test_binary_and_nonfinite_values_are_json_safe(self) -> None:
        payload = {
            "frame": memoryview(b"\x00\x01\x02"),
            "spice": {"pub_der": b"\x30\x82"},
            "latency": float("nan"),
        }
        encoded = dumps(payload)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["frame"], "<binary:3 bytes>")
        self.assertEqual(decoded["spice"]["pub_der"], "<binary:2 bytes>")
        self.assertEqual(decoded["latency"], "nan")

    def test_holder_status_write_never_crashes_on_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "desktop_holder" / "status.json"
            write_status(
                path,
                {
                    "ok": False,
                    "starting": True,
                    "account_id": "test-account",
                    "result": {"spice_link": {"agent_pub_der": b"\x01\x02"}},
                    "status": {"connected": True},
                },
            )
            parsed = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["result"]["spice_link"]["agent_pub_der"], "<binary:2 bytes>")
            self.assertTrue(parsed["starting"])

    def test_redaction_handles_binary_diagnostics(self) -> None:
        self.assertEqual(redact({"raw": b"abc"})["raw"], "<binary:3 bytes>")

    def test_bridge_output_is_json_even_with_binary_payload(self) -> None:
        bridge_dir = ROOT / "bridge"
        if str(bridge_dir) not in sys.path:
            sys.path.insert(0, str(bridge_dir))
        import protocol_bridge  # noqa: E402

        stream = io.StringIO()
        with redirect_stdout(stream):
            protocol_bridge.out(True, {"desktop": {"raw": b"\x00"}}, "ok")
        parsed = json.loads(stream.getvalue().strip())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["data"]["desktop"]["raw"], "<binary:1 bytes>")

    def test_transient_status_report_retries_before_success(self) -> None:
        bridge_dir = ROOT / "bridge"
        if str(bridge_dir) not in sys.path:
            sys.path.insert(0, str(bridge_dir))
        import protocol_bridge  # noqa: E402

        class FakeTransport:
            def __init__(self) -> None:
                self.calls = 0

            def post(self, _path, _payload):
                self.calls += 1
                if self.calls == 1:
                    return SimpleNamespace(response={"errorCode": "500", "state": "EXCEPTION"}, status_code=500)
                return SimpleNamespace(response={"errorCode": "200", "state": "OK"}, status_code=200)

        transport = FakeTransport()
        response, status = protocol_bridge._post_session_status_with_retry(transport, {})
        self.assertEqual(transport.calls, 2)
        self.assertEqual(status, 200)
        self.assertEqual(response["state"], "OK")

    def test_stale_session_release_disconnects_without_logging_out(self) -> None:
        bridge_dir = ROOT / "bridge"
        if str(bridge_dir) not in sys.path:
            sys.path.insert(0, str(bridge_dir))
        import protocol_bridge  # noqa: E402

        class FakeTransport:
            def __init__(self) -> None:
                self.payload = None

            def post(self, _path, payload):
                self.payload = payload
                return SimpleNamespace(response={"errorCode": "200", "state": "OK"}, status_code=200)

        transport = FakeTransport()
        response, status = protocol_bridge._release_control_session(
            transport, SessionState(access_token="token"), "connect-1"
        )
        self.assertEqual(status, 200)
        self.assertEqual(response["state"], "OK")
        self.assertFalse(transport.payload["connectList"][0]["connectStatus"])
        self.assertEqual(transport.payload["loginStatus"], "0")


class HolderIdentityTests(unittest.TestCase):
    def test_start_ticks_available_for_current_process(self) -> None:
        ticks = process_start_ticks(__import__("os").getpid())
        self.assertIsInstance(ticks, int)

    def test_non_holder_process_is_rejected(self) -> None:
        self.assertFalse(holder_process_alive(__import__("os").getpid()))

    def test_reused_or_missing_pid_is_rejected(self) -> None:
        self.assertFalse(holder_process_alive(999_999_999))


class TlsKeyUpdateTests(unittest.TestCase):
    def test_peer_key_update_refreshes_only_receive_direction(self) -> None:
        client = TLS13Client.__new__(TLS13Client)
        client._cipher_id = 0x1301
        client._hash_name = "sha256"
        client._hash_len = 32
        client._server_app_secret = b"s" * 32
        client._client_app_secret = b"c" * 32
        client._server_app = _KeyState(b"k" * 16, b"i" * 12)
        client._client_app = _KeyState(b"j" * 16, b"v" * 12)
        client._server_app_seq = 62
        client._client_app_seq = 7
        old_server_secret = client._server_app_secret
        old_client_secret = client._client_app_secret
        client._update_app_server_key()
        self.assertNotEqual(client._server_app_secret, old_server_secret)
        self.assertEqual(client._client_app_secret, old_client_secret)
        self.assertEqual(client._server_app_seq, 0)
        self.assertEqual(client._client_app_seq, 7)
        client._update_app_client_key()
        self.assertNotEqual(client._client_app_secret, old_client_secret)
        self.assertEqual(client._client_app_seq, 0)


if __name__ == "__main__":
    unittest.main()
