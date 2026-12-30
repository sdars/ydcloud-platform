from __future__ import annotations

import json
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from .crypto import CemRsaKeyPair, cem_rsa_decode, cem_rsa_encode
from .env_config import CemEnvironment

# Verified DoubleStream binary framing constants (identical in Android V3.5.8.v2
# DoubleStreamEncoder/Decoder and Linux UOS V3.7.6 bt.send/bt.receive):
#   [0:4]   uint32 BE  magic     = 0x12345678 (305419896)
#   [4]     uint8      version   = 1
#   [5]     uint8      serialize = 1 (RSA-1024 PKCS#1 v1.5 chunked Base64 JSON)
#   [6:10]  uint32 BE  command
#   [10:14] uint32 BE  payload_len
#   [14:]   bytes      UTF-8 Base64 ciphertext
DOUBLE_STREAM_MAGIC = 0x12345678
DOUBLE_STREAM_VERSION = 1
DOUBLE_STREAM_SERIALIZE = 1
HEADER_STRUCT = struct.Struct(">IBBII")
HEADER_SIZE = HEADER_STRUCT.size
MAX_FRAME_PAYLOAD = 1024 * 1024  # 1 MiB safety cap

# Client -> Server commands
CMD_HEARTBEAT_REQ = 1
CMD_CONNECT_REQ = 3
CMD_DISCONNECT_REQ = 13

# Server -> Client commands
CMD_HEARTBEAT_ACK = 2
CMD_CONNECT_ACK = 4
CMD_MACHINE_STATUS = 5
CMD_MACHINE_EXPIRE = 9
CMD_MACHINE_UNSUBSCRIBE = 10
CMD_MACHINE_REFRESH = 12
CMD_MACHINE_DISCONNECT = 14
CMD_ACCESS_TICKET_INVALID = 18
CMD_MACHINE_OPERATE = 19
CMD_ACCOUNT_UPDATE = 29


class DoubleStreamProtocolError(RuntimeError):
    """Raised when a DoubleStream frame fails structural or cryptographic checks."""


@dataclass(frozen=True)
class DoubleStreamFrame:
    command: int
    payload: Any
    version: int = DOUBLE_STREAM_VERSION
    serialize: int = DOUBLE_STREAM_SERIALIZE


@dataclass
class DoubleStreamPulseResult:
    ok: bool
    connected: bool = False
    heartbeat_ok: bool = False
    ticket_invalid: bool = False
    account_update: bool = False
    event: str = ""
    host: str = ""
    port: int = 0
    commands_seen: list[int] = field(default_factory=list)
    pushed_events: list[DoubleStreamFrame] = field(default_factory=list)


def encode_frame(command: int, payload: Mapping[str, Any], keys: CemRsaKeyPair) -> bytes:
    """Encode a DoubleStream binary frame using CEM RSA PKCS#1 v1.5 chunked Base64."""
    body = cem_rsa_encode(payload, keys).encode("ascii")
    if len(body) > MAX_FRAME_PAYLOAD:
        raise DoubleStreamProtocolError(f"payload too large: {len(body)}")
    header = HEADER_STRUCT.pack(
        DOUBLE_STREAM_MAGIC,
        DOUBLE_STREAM_VERSION,
        DOUBLE_STREAM_SERIALIZE,
        int(command),
        len(body),
    )
    return header + body


def parse_header(header: bytes) -> tuple[int, int, int, int]:
    """Parse and validate a 14-byte DoubleStream header -> (version, serialize, command, length)."""
    if len(header) != HEADER_SIZE:
        raise DoubleStreamProtocolError(f"short header: {len(header)}")
    magic, version, serialize, command, length = HEADER_STRUCT.unpack(header)
    if magic != DOUBLE_STREAM_MAGIC:
        raise DoubleStreamProtocolError(f"invalid DoubleStream magic: 0x{magic:08x}")
    if length > MAX_FRAME_PAYLOAD:
        raise DoubleStreamProtocolError(f"frame payload exceeds limit: {length}")
    return version, serialize, command, length


def decode_frame(header: bytes, body: bytes, keys: CemRsaKeyPair) -> DoubleStreamFrame:
    """Validate header, RSA-decrypt body, and parse JSON payload."""
    version, serialize, command, length = parse_header(header)
    if len(body) != length:
        raise DoubleStreamProtocolError(f"payload length mismatch: expected {length}, got {len(body)}")
    if not body:
        return DoubleStreamFrame(command=command, payload={}, version=version, serialize=serialize)
    raw = cem_rsa_decode(body.decode("ascii"), keys)
    try:
        parsed: Any = json.loads(raw)
    except ValueError:
        parsed = {"raw": raw}
    return DoubleStreamFrame(command=command, payload=parsed, version=version, serialize=serialize)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"DoubleStream EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def read_frame(sock: socket.socket, keys: CemRsaKeyPair) -> DoubleStreamFrame:
    header = _recv_exact(sock, HEADER_SIZE)
    _, _, _, length = parse_header(header)
    body = _recv_exact(sock, length) if length else b""
    return decode_frame(header, body, keys)


def connect_payload(ticket: str, device_uid: str) -> dict[str, Any]:
    return {"command": str(CMD_CONNECT_REQ), "ticket": ticket, "deviceId": device_uid}


def heartbeat_payload(now_ms: int | None = None) -> dict[str, Any]:
    return {"command": str(CMD_HEARTBEAT_REQ), "timeStamp": int(now_ms if now_ms is not None else time.time() * 1000)}


def disconnect_payload(ticket: str, device_uid: str) -> dict[str, Any]:
    return {"command": str(CMD_DISCONNECT_REQ), "ticket": ticket, "deviceId": device_uid}


class DoubleStreamClient:
    """Pure-protocol client for Ecloud CEM DoubleStream TCP channel."""

    def __init__(
        self,
        keys: CemRsaKeyPair,
        host: str,
        port: int,
        *,
        timeout: float = 4.0,
    ):
        self.keys = keys
        self.host = host
        self.port = int(port)
        self.timeout = max(0.5, float(timeout))

    @classmethod
    def from_env(cls, env: CemEnvironment, *, timeout: float = 4.0) -> "DoubleStreamClient":
        host, port = env.resolved_double_stream_endpoint()
        return cls(env.key_pair(), host, port, timeout=timeout)

    def _classify_push(self, frame: DoubleStreamFrame, result: DoubleStreamPulseResult) -> None:
        result.commands_seen.append(frame.command)
        if frame.command == CMD_ACCESS_TICKET_INVALID:
            result.ticket_invalid = True
            result.ok = False
            result.event = "ticket_invalid"
            result.pushed_events.append(frame)
        elif frame.command == CMD_ACCOUNT_UPDATE:
            result.account_update = True
            result.pushed_events.append(frame)
        elif frame.command not in (CMD_CONNECT_ACK, CMD_HEARTBEAT_ACK):
            result.pushed_events.append(frame)

    def pulse(
        self,
        ticket: str,
        device_uid: str,
        *,
        drain_timeout: float = 0.12,
    ) -> DoubleStreamPulseResult:
        """Perform one bounded auth (cmd=3) + heartbeat (cmd=1) exchange.

        Closes the socket cleanly without sending cmd=13 (which signals explicit
        logout/disconnect) so the server keeps the ticket active while any
        queued server pushes (such as cmd=18 AccessTicketInvalid or cmd=29
        AccountUpdate) are observed immediately.
        """
        result = DoubleStreamPulseResult(ok=False, host=self.host, port=self.port)
        if not ticket or not device_uid:
            result.event = "missing_credentials"
            return result
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.settimeout(self.timeout)
            sock.sendall(encode_frame(CMD_CONNECT_REQ, connect_payload(ticket, device_uid), self.keys))

            # Wait for cmd=4 (ConnectionRequest ack) while handling any interleaved pushes.
            for _ in range(4):
                frame = read_frame(sock, self.keys)
                self._classify_push(frame, result)
                if frame.command == CMD_ACCESS_TICKET_INVALID:
                    return result
                if frame.command == CMD_CONNECT_ACK:
                    ack_ok = isinstance(frame.payload, Mapping) and bool(frame.payload.get("success"))
                    result.connected = ack_ok
                    if not ack_ok:
                        result.event = "rejected"
                        return result
                    break
            if not result.connected:
                result.event = "no_connect_ack"
                return result

            # Send heartbeat (cmd=1) and expect cmd=2 ack.
            sock.sendall(encode_frame(CMD_HEARTBEAT_REQ, heartbeat_payload(), self.keys))
            for _ in range(4):
                frame = read_frame(sock, self.keys)
                self._classify_push(frame, result)
                if frame.command == CMD_ACCESS_TICKET_INVALID:
                    return result
                if frame.command == CMD_HEARTBEAT_ACK:
                    result.heartbeat_ok = True
                    break

            # Brief non-blocking drain for immediate post-handshake server pushes.
            if drain_timeout > 0:
                sock.settimeout(min(drain_timeout, self.timeout))
                try:
                    for _ in range(3):
                        frame = read_frame(sock, self.keys)
                        self._classify_push(frame, result)
                        if frame.command == CMD_ACCESS_TICKET_INVALID:
                            return result
                except (socket.timeout, TimeoutError, EOFError):
                    pass

            result.ok = result.connected and result.heartbeat_ok and not result.ticket_invalid
            if not result.event:
                if result.account_update:
                    result.event = "account_update"
                elif result.ok:
                    result.event = "connected"
                else:
                    result.event = "no_heartbeat_ack"
            return result
        except (OSError, EOFError):
            result.event = "unreachable"
            return result
        except (DoubleStreamProtocolError, ValueError):
            result.event = "protocol_error"
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def disconnect(self, ticket: str, device_uid: str) -> bool:
        """Send cmd=13 clean disconnect (used on explicit logout)."""
        if not ticket or not device_uid:
            return False
        sock: socket.socket | None = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.settimeout(self.timeout)
            sock.sendall(encode_frame(CMD_DISCONNECT_REQ, disconnect_payload(ticket, device_uid), self.keys))
            return True
        except (OSError, ValueError, DoubleStreamProtocolError):
            return False
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def run_session(
        self,
        ticket: str,
        device_uid: str,
        *,
        heartbeat_interval: float = 5.0,
        max_heartbeats: int = 0,
        on_frame: Callable[[DoubleStreamFrame], None] | None = None,
        stop_check: Callable[[], bool] | None = None,
    ) -> DoubleStreamPulseResult:
        """Hold a persistent DoubleStream TCP connection with periodic cmd=1 heartbeats.

        Intended for standalone CLI foreground keepalive loops; stops cleanly on
        ``cmd=18`` (AccessTicketInvalid), ``max_heartbeats`` reached, or ``stop_check()``.
        """
        result = DoubleStreamPulseResult(ok=False, host=self.host, port=self.port)
        sock: socket.socket | None = None
        sent_heartbeats = 0
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            sock.settimeout(self.timeout)
            sock.sendall(encode_frame(CMD_CONNECT_REQ, connect_payload(ticket, device_uid), self.keys))
            while True:
                frame = read_frame(sock, self.keys)
                self._classify_push(frame, result)
                if on_frame:
                    on_frame(frame)
                if frame.command == CMD_ACCESS_TICKET_INVALID:
                    return result
                if frame.command == CMD_CONNECT_ACK:
                    result.connected = isinstance(frame.payload, Mapping) and bool(frame.payload.get("success"))
                    if not result.connected:
                        result.event = "rejected"
                        return result
                    break

            interval = max(1.0, float(heartbeat_interval))
            next_hb = 0.0
            while not (stop_check and stop_check()):
                now = time.monotonic()
                if now >= next_hb:
                    if max_heartbeats > 0 and sent_heartbeats >= max_heartbeats:
                        break
                    sock.sendall(encode_frame(CMD_HEARTBEAT_REQ, heartbeat_payload(), self.keys))
                    sent_heartbeats += 1
                    next_hb = now + interval
                wait = max(0.05, min(self.timeout, next_hb - time.monotonic()))
                sock.settimeout(wait)
                try:
                    frame = read_frame(sock, self.keys)
                except (socket.timeout, TimeoutError):
                    continue
                self._classify_push(frame, result)
                if on_frame:
                    on_frame(frame)
                if frame.command == CMD_HEARTBEAT_ACK:
                    result.heartbeat_ok = True
                elif frame.command == CMD_ACCESS_TICKET_INVALID:
                    return result
            result.ok = result.connected and not result.ticket_invalid
            result.event = result.event or ("connected" if result.ok else "closed")
            return result
        except (OSError, EOFError):
            result.event = result.event or "unreachable"
            return result
        except (DoubleStreamProtocolError, ValueError):
            result.event = "protocol_error"
            return result
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
