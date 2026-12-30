"""Timeouts inside the record header or payload must not move the record boundary."""
import socket
import struct
import unittest
from unittest.mock import Mock

from ydcloudpc.desktop_session import DesktopSession, _TeeRecvSocket, desktop_status_live
from ydcloudpc.tls13_client import TLS13Error, _RecordReader


class FragmentSocket:
    def __init__(self, *events):
        self.events = list(events)

    def recv(self, size):
        event = self.events.pop(0)
        if event is None:
            raise socket.timeout("read deadline")
        if len(event) > size:
            self.events.insert(0, event[size:])
        return event[:size]


class RecordBoundaryTests(unittest.TestCase):
    def test_every_split_resumes_once_and_preserves_the_next_header(self):
        body = b"fragment"
        head = struct.pack(">BHH", 23, 0x0303, len(body))
        record = head + body
        other = struct.pack(">BHH", 23, 0x0303, 1) + b"x"
        for cut in range(len(record)):
            with self.subTest(cut=cut):
                events = [record[:cut]] if cut else []
                sock = FragmentSocket(*events, None, None, record[cut:] + other)
                telemetry = {}
                reader = _RecordReader(sock, telemetry)
                for _ in range(2):
                    with self.assertRaises(socket.timeout):
                        reader.read_record()
                self.assertEqual(reader.read_record(), (23, 0x0303, head, body))
                self.assertEqual(reader.read_record(), (23, 0x0303, other[:5], b"x"))
                self.assertFalse(sock.events)
                self.assertEqual(telemetry.get("partial_record_timeouts", 0), 2 if cut else 0)
                self.assertFalse(telemetry.get("stream_desync"))

    def test_eof_is_not_a_read_timeout(self):
        for incomplete in (b"", b"\x17\x03", b"\x17\x03\x03\x00\x02x"):
            with self.subTest(incomplete=incomplete):
                reader = _RecordReader(FragmentSocket(incomplete, b""))
                with self.assertRaisesRegex(TLS13Error, "peer closed"):
                    reader.read_record()

    def test_bad_header_rejected_before_reading_a_body(self):
        for fields in ((0, 0x0303, 12), (23, 0x8888, 12), (23, 0x0303, 0),
                       (22, 0x0303, 16385), (23, 0x0303, 16641), (23, 0x0303, 65535)):
            with self.subTest(fields=fields):
                sock = FragmentSocket(struct.pack(">BHH", *fields), b"not consumed")
                reader = _RecordReader(sock)
                with self.assertRaises(TLS13Error):
                    reader.read_record()
                self.assertEqual(sock.events, [b"not consumed"])

    def test_max_record_can_pause_in_both_header_and_body(self):
        body = bytes(16640)
        header = struct.pack(">BHH", 23, 0x0303, len(body))
        sock = FragmentSocket(header[:3], None, header[3:], None, body[:10], None, body[10:])
        reader = _RecordReader(sock)
        for _ in range(3):
            with self.assertRaises(socket.timeout):
                reader.read_record()
        self.assertEqual(reader.read_record(), (23, 0x0303, header, body))

    def test_optional_reads_cannot_reuse_a_broken_stream(self):
        sock = Mock(spec=["recv", "sendall", "close", "telemetry"], telemetry={})
        sock.recv.side_effect = [socket.timeout(), b"ok", TLS13Error("TLS record authentication failed private")]
        sink = Mock()
        wrapped = _TeeRecvSocket(sock, sink)
        with self.assertRaises(socket.timeout):
            wrapped.recv(10)
        self.assertEqual(wrapped.recv(10), b"ok")
        with self.assertRaises(TLS13Error):
            wrapped.recv(10)
        with self.assertRaises(ConnectionError):
            wrapped.recv(10)
        with self.assertRaises(ConnectionError):
            wrapped.sendall(b"ignored")
        self.assertEqual(wrapped.failure, "TLS record authentication failed")
        sock.close.assert_called_once()
        self.assertEqual(sock.recv.call_count, 3)
        sock.sendall.assert_not_called()
        sink.assert_called_once_with(b"ok")
        session = DesktopSession(ag_ip="127.0.0.1", connected=True, main_linked=True, ice_sent=True)
        session._ssl = wrapped
        self.assertFalse(session.status()["auth_complete"])
        self.assertFalse(desktop_status_live(session.status()))
        self.assertFalse(session.send_server_disconnect_vm())

    def test_eof_and_write_timeout_are_terminal(self):
        for op in ("recv", "sendall"):
            with self.subTest(op=op):
                sock = Mock()
                sock.recv.return_value = b""
                sock.sendall.side_effect = socket.timeout()
                wrapped = _TeeRecvSocket(sock, Mock())
                with self.assertRaises(OSError):
                    getattr(wrapped, op)(10 if op == "recv" else b"x")
                self.assertTrue(wrapped.failure)
                sock.close.assert_called_once()
