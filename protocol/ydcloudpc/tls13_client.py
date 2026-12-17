"""Small, dependency-light TLS 1.3 client with a native-like ClientHello.

The CAG data-plane listener is an embedded TLS endpoint.  Its acceptance is
noticeably sensitive to the ClientHello shape produced by modern OpenSSL
(especially post-quantum key shares).  Python's ``ssl`` module does not expose
enough of ``SSL_CTX`` to reproduce the compact native handshake, so this module
implements the TLS 1.3 handshake records needed by the protocol client.  It is
not a general-purpose TLS stack: certificate verification is deliberately
disabled because the CAG endpoint has historically used a private certificate
chain, and the caller is already inside the authenticated CAG/CMSS session.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import struct
import time
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class TLS13Error(ConnectionError):
    pass


class TLS13Alert(TLS13Error):
    def __init__(self, level: int, description: int):
        self.level = level
        self.description = description
        super().__init__(f"TLS alert level={level} description={description}")


def _classify_handshake_error(exc: BaseException, server_hello_seen: bool) -> str:
    suffix = "after_server_hello" if server_hello_seen else "before_server_hello"
    if isinstance(exc, TLS13Alert):
        return f"tls_alert_{suffix}"
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in str(exc).lower():
        return f"timeout_{suffix}"
    text = str(exc).lower()
    if "peer closed" in text or "unexpected eof" in text or "eof" in text:
        return f"peer_closed_{suffix}"
    return f"tls_error_{suffix}"


_CIPHER_SUITES = bytes.fromhex(
    "1302 1303 1301 c02c c030 009f cca9 cca8 ccaa c02b c02f 009e "
    "c024 c028 006b c023 c027 0067 c00a c014 0039 c009 c013 0033 "
    "009d 009c 003d 003c 0035 002f 00ff"
)

_SIGNATURE_ALGORITHMS = bytes.fromhex(
    "002e 0403 0503 0603 0807 0808 0809 080a 080b 0804 0805 0806 "
    "0401 0501 0601 0303 0203 0301 0201 0302 0202 0402 0502 0602"
)

_GROUPS = bytes.fromhex("000a 001d 0017 001e 0019 0018")


def _u16(value: int) -> bytes:
    return struct.pack(">H", value & 0xFFFF)


def _u24(value: int) -> bytes:
    return struct.pack(">I", value & 0xFFFFFF)[1:]


def _hkdf_expand(prk: bytes, info: bytes, length: int, hash_name: str) -> bytes:
    digest = getattr(hashlib, hash_name)
    out = bytearray()
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), digest).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def _hkdf_expand_label(secret: bytes, label: str, context: bytes, length: int, hash_name: str) -> bytes:
    full_label = b"tls13 " + label.encode("ascii")
    info = _u16(length) + bytes([len(full_label)]) + full_label + bytes([len(context)]) + context
    return _hkdf_expand(secret, info, length, hash_name)


def _hkdf_extract(salt: bytes, ikm: bytes, hash_name: str) -> bytes:
    digest = getattr(hashlib, hash_name)
    return hmac.new(salt, ikm, digest).digest()


def _hash(data: bytes, hash_name: str) -> bytes:
    return getattr(hashlib, hash_name)(data).digest()


def _derive_secret(secret: bytes, label: str, transcript: bytes, length: int, hash_name: str) -> bytes:
    return _hkdf_expand_label(secret, label, _hash(transcript, hash_name), length, hash_name)


@dataclass
class _KeyState:
    key: bytes
    iv: bytes


class _RecordReader:
    """Keep at most one incomplete record across caller-owned read deadlines."""

    def __init__(self, sock: socket.socket, telemetry: dict | None = None):
        self.sock = sock
        self._pending = bytearray()
        self._telemetry = telemetry if telemetry is not None else {}

    def _fill(self, size: int) -> None:
        while len(self._pending) < size:
            try:
                chunk = self.sock.recv(size - len(self._pending))
            except TimeoutError:
                if self._pending:
                    t = self._telemetry
                    t["partial_record_timeouts"] = t.get("partial_record_timeouts", 0) + 1
                raise
            if not chunk:
                raise TLS13Error("TLS peer closed the connection")
            self._pending.extend(chunk)

    def read_record(self) -> tuple[int, int, bytes, bytes]:
        # Commit the header and payload together. A timeout after byte five
        # must not make the next recv interpret ciphertext as a new header.
        self._fill(5)
        header = bytes(self._pending[:5])
        rec_type, legacy_version, length = struct.unpack(">BHH", header)
        limit = 16384 + (256 if rec_type == 23 else 0)  # RFC 8446 §5.1–5.2
        if rec_type not in (20, 21, 22, 23) or legacy_version != 0x0303 or not 0 < length <= limit:
            self._telemetry.update({
                "stream_desync": True,
                "desync_record_type": rec_type,
                "desync_legacy_version": legacy_version,
                "desync_record_len": length,
            })
            raise TLS13Error(
                "TLS record stream desynchronized "
                f"type={rec_type} version={legacy_version:#06x} len={length}"
            )
        self._fill(5 + length)
        payload = bytes(self._pending[5:])
        self._pending.clear()
        return rec_type, legacy_version, header, payload


class TLS13Client:
    """TLS 1.3 client exposing the small socket surface used by DesktopSession."""

    def __init__(
        self,
        sock: socket.socket,
        *,
        timeout: float | None = None,
        telemetry: dict[str, Any] | None = None,
    ):
        self._sock = sock
        self.telemetry: dict[str, Any] = telemetry if telemetry is not None else {}
        self.telemetry.update({
            "server_hello_seen": False,
            "handshake_complete": False,
            "error_kind": "",
            "app_records_rx": 0,
            "app_records_tx": 0,
            "key_updates_received": 0,
            "key_updates_sent": 0,
        })
        if timeout is not None:
            self._sock.settimeout(timeout)
        self._reader = _RecordReader(sock, self.telemetry)
        self._closed = False
        self._app_buf = bytearray()
        self._hs_buf = bytearray()
        self._server_hs: _KeyState | None = None
        self._client_hs: _KeyState | None = None
        self._server_app: _KeyState | None = None
        self._client_app: _KeyState | None = None
        self._server_seq = 0
        self._client_seq = 0
        self._server_app_seq = 0
        self._client_app_seq = 0
        self.key_updates_received = 0
        self.key_updates_sent = 0
        self._hash_name = "sha256"
        self._hash_len = 32
        self._cipher_id = 0
        self._transcript = bytearray()
        self._handshake_complete = False
        self._client_app_secret = b""
        self._server_app_secret = b""
        self.telemetry.setdefault("recent_records", [])
        self.telemetry.setdefault("post_handshake_types", [])
        try:
            self._do_handshake()
        except Exception as exc:
            self.telemetry["error_kind"] = _classify_handshake_error(
                exc, bool(self.telemetry.get("server_hello_seen"))
            )
            self.telemetry["handshake_error"] = f"{type(exc).__name__}: {exc}"
            raise

    def _build_client_hello(self) -> tuple[bytes, bytes]:
        private_key = X25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes_raw()
        self._ephemeral_private = private_key
        random_bytes = os.urandom(32)
        session_id = os.urandom(32)
        exts: list[bytes] = []

        def add_ext(ext_type: int, data: bytes) -> None:
            exts.append(_u16(ext_type) + _u16(len(data)) + data)

        # Match the extension order and content of the native CMSS client.
        add_ext(0x000B, bytes.fromhex("03000102"))
        add_ext(0x000A, _u16(len(_GROUPS) - 2) + _GROUPS[2:])
        add_ext(0x0023, b"")
        add_ext(0x0016, b"")
        add_ext(0x0017, b"")
        add_ext(0x000D, _SIGNATURE_ALGORITHMS)
        add_ext(0x002B, bytes.fromhex("0403040303"))
        add_ext(0x002D, bytes.fromhex("0101"))
        share_data = _u16(36) + _u16(29) + _u16(32) + public_key
        add_ext(0x0033, share_data)

        ext_block = b"".join(exts)
        body = (
            b"\x03\x03"
            + random_bytes
            + bytes([len(session_id)])
            + session_id
            + _u16(len(_CIPHER_SUITES))
            + _CIPHER_SUITES
            + b"\x01\x00"
            + _u16(len(ext_block))
            + ext_block
        )
        hs = b"\x01" + _u24(len(body)) + body
        record = b"\x16\x03\x01" + _u16(len(hs)) + hs
        return record, hs

    def _do_handshake(self) -> None:
        record, client_hello = self._build_client_hello()
        self._transcript.extend(client_hello)
        self._sock.sendall(record)

        server_hello = self._read_plain_handshake()
        self.telemetry["server_hello_seen"] = True
        self.telemetry["server_hello_at"] = time.time()
        self._transcript.extend(server_hello)
        selected_cipher, server_public = self._parse_server_hello(server_hello)
        self._cipher_id = selected_cipher
        self.telemetry["cipher_suite"] = f"0x{selected_cipher:04x}"
        self._setup_handshake_keys(server_public)

        while True:
            rec_type, _legacy_version, header, payload = self._reader.read_record()
            if rec_type == 20:  # ChangeCipherSpec
                continue
            if rec_type == 21:
                self._raise_alert(payload)
            if rec_type != 23:
                if rec_type == 22:
                    content = payload
                    inner_type = 22
                else:
                    continue
            else:
                assert self._server_hs is not None
                plain = self._decrypt_record(payload, header, self._server_hs, self._server_seq)
                self._server_seq += 1
                inner_type = plain[-1]
                content = plain[:-1]
            if inner_type == 21:
                self._raise_alert(content)
            if inner_type != 22:
                continue
            self._hs_buf.extend(content)
            while True:
                msg = self._next_handshake()
                if msg is None:
                    break
                msg_type = msg[0]
                if msg_type == 20:  # Finished
                    verify_len = self._hash_len
                    if len(msg) != 4 + verify_len:
                        raise TLS13Error(f"bad Finished length {len(msg)}")
                    transcript_before = bytes(self._transcript)
                    finished_key = _hkdf_expand_label(
                        self._server_hs_secret, "finished", b"", verify_len, self._hash_name
                    )
                    expected = hmac.new(
                        finished_key, _hash(transcript_before, self._hash_name), getattr(hashlib, self._hash_name)
                    ).digest()
                    if not hmac.compare_digest(msg[4:], expected):
                        raise TLS13Error("server Finished verification failed")
                    self._transcript.extend(msg)
                    self._finish_handshake()
                    self.telemetry["handshake_complete"] = True
                    self.telemetry["handshake_completed_at"] = time.time()
                    return
                self._transcript.extend(msg)

    def _read_plain_handshake(self) -> bytes:
        while True:
            rec_type, _legacy_version, _header, payload = self._reader.read_record()
            if rec_type == 20:
                continue
            if rec_type == 21:
                self._raise_alert(payload)
            if rec_type != 22:
                continue
            self._hs_buf.extend(payload)
            msg = self._next_handshake()
            if msg is None:
                continue
            if msg[0] != 2:
                raise TLS13Error(f"expected ServerHello, got handshake type {msg[0]}")
            return msg

    def _next_handshake(self) -> bytes | None:
        if len(self._hs_buf) < 4:
            return None
        length = int.from_bytes(self._hs_buf[1:4], "big")
        if len(self._hs_buf) < 4 + length:
            return None
        msg = bytes(self._hs_buf[: 4 + length])
        del self._hs_buf[: 4 + length]
        return msg

    def _parse_server_hello(self, msg: bytes) -> tuple[int, bytes]:
        if msg[0] != 2 or len(msg) < 4 + 2 + 32 + 1:
            raise TLS13Error("invalid ServerHello")
        body = msg[4:]
        if body[:2] != b"\x03\x03":
            raise TLS13Error("unexpected ServerHello legacy version")
        p = 34
        sid_len = body[p]
        p += 1 + sid_len
        if p + 3 > len(body):
            raise TLS13Error("truncated ServerHello")
        cipher = struct.unpack_from(">H", body, p)[0]
        p += 2
        if body[p] != 0:
            raise TLS13Error("unsupported ServerHello compression")
        p += 1
        if p + 2 > len(body):
            return cipher, b""
        ext_len = struct.unpack_from(">H", body, p)[0]
        p += 2
        end = min(len(body), p + ext_len)
        server_public = b""
        selected_group = 0
        supported_versions: list[int] = []
        while p + 4 <= end:
            ext_type, data_len = struct.unpack_from(">HH", body, p)
            p += 4
            data = body[p : p + data_len]
            p += data_len
            if ext_type == 0x0033 and len(data) >= 4:
                selected_group = struct.unpack_from(">H", data, 0)[0]
                key_len = struct.unpack_from(">H", data, 2)[0]
                server_public = data[4 : 4 + key_len]
            elif ext_type == 0x002B and len(data) >= 2:
                # ServerHello carries the selected version directly; the
                # ClientHello form has a two-byte vector length prefix.
                if len(data) == 2:
                    supported_versions.append(struct.unpack_from(">H", data, 0)[0])
                else:
                    n = struct.unpack_from(">H", data, 0)[0]
                    for i in range(0, min(n, len(data) - 2), 2):
                        supported_versions.append(struct.unpack_from(">H", data, 2 + i)[0])
        if 0x0304 not in supported_versions or selected_group != 29 or len(server_public) != 32:
            raise TLS13Error(
                f"unsupported TLS 1.3 key exchange group={selected_group} ver={supported_versions}"
            )
        return cipher, server_public

    def _setup_handshake_keys(self, server_public: bytes) -> None:
        if self._cipher_id == 0x1302:
            self._hash_name, self._hash_len = "sha384", 48
        elif self._cipher_id in (0x1301, 0x1303):
            self._hash_name, self._hash_len = "sha256", 32
        else:
            raise TLS13Error(f"unsupported TLS 1.3 cipher suite {self._cipher_id:#x}")
        shared = self._ephemeral_private.exchange(X25519PublicKey.from_public_bytes(server_public))
        zeros = b"\x00" * self._hash_len
        early_secret = _hkdf_extract(zeros, zeros, self._hash_name)
        derived = _hkdf_expand_label(early_secret, "derived", _hash(b"", self._hash_name), self._hash_len, self._hash_name)
        handshake_secret = _hkdf_extract(derived, shared, self._hash_name)
        self._handshake_secret = handshake_secret
        th = _hash(bytes(self._transcript), self._hash_name)
        self._client_hs_secret = _hkdf_expand_label(handshake_secret, "c hs traffic", th, self._hash_len, self._hash_name)
        self._server_hs_secret = _hkdf_expand_label(handshake_secret, "s hs traffic", th, self._hash_len, self._hash_name)
        key_len = 32 if self._cipher_id == 0x1302 else 16
        self._client_hs = _KeyState(
            _hkdf_expand_label(self._client_hs_secret, "key", b"", key_len, self._hash_name),
            _hkdf_expand_label(self._client_hs_secret, "iv", b"", 12, self._hash_name),
        )
        self._server_hs = _KeyState(
            _hkdf_expand_label(self._server_hs_secret, "key", b"", key_len, self._hash_name),
            _hkdf_expand_label(self._server_hs_secret, "iv", b"", 12, self._hash_name),
        )

    def _finish_handshake(self) -> None:
        assert self._client_hs is not None and self._client_hs_secret is not None
        transcript_before = bytes(self._transcript)
        finished_key = _hkdf_expand_label(
            self._client_hs_secret, "finished", b"", self._hash_len, self._hash_name
        )
        verify_data = hmac.new(
            finished_key, _hash(transcript_before, self._hash_name), getattr(hashlib, self._hash_name)
        ).digest()
        finished_msg = b"\x14" + _u24(len(verify_data)) + verify_data
        transcript_server_finished = bytes(self._transcript)
        self._transcript.extend(finished_msg)
        self._sock.sendall(b"\x14\x03\x03\x00\x01\x01")
        self._sock.sendall(self._encrypt_record(finished_msg, 22, self._client_hs, self._client_seq))
        self._client_seq += 1

        zeros = b"\x00" * self._hash_len
        derived = _hkdf_expand_label(
            self._handshake_secret, "derived", _hash(b"", self._hash_name), self._hash_len, self._hash_name
        )
        master_secret = _hkdf_extract(derived, zeros, self._hash_name)
        th = _hash(transcript_server_finished, self._hash_name)
        self._server_app_secret = _hkdf_expand_label(master_secret, "s ap traffic", th, self._hash_len, self._hash_name)
        self._client_app_secret = _hkdf_expand_label(master_secret, "c ap traffic", th, self._hash_len, self._hash_name)
        key_len = 32 if self._cipher_id == 0x1302 else 16
        self._server_app = _KeyState(
            _hkdf_expand_label(self._server_app_secret, "key", b"", key_len, self._hash_name),
            _hkdf_expand_label(self._server_app_secret, "iv", b"", 12, self._hash_name),
        )
        self._client_app = _KeyState(
            _hkdf_expand_label(self._client_app_secret, "key", b"", key_len, self._hash_name),
            _hkdf_expand_label(self._client_app_secret, "iv", b"", 12, self._hash_name),
        )
        self._handshake_complete = True

    @staticmethod
    def _raise_alert(payload: bytes) -> None:
        if len(payload) >= 2:
            raise TLS13Alert(payload[0], payload[1])
        raise TLS13Error("truncated TLS alert")

    @staticmethod
    def _nonce(iv: bytes, sequence: int) -> bytes:
        pad = sequence.to_bytes(len(iv), "big")
        return bytes(a ^ b for a, b in zip(iv, pad))

    def _encrypt_record(self, content: bytes, content_type: int, state: _KeyState, sequence: int) -> bytes:
        plain = content + bytes([content_type])
        header = b"\x17\x03\x03" + _u16(len(plain) + 16)
        nonce = self._nonce(state.iv, sequence)
        ciphertext = AESGCM(state.key).encrypt(nonce, plain, header)
        return header + ciphertext

    def _decrypt_record(self, payload: bytes, header: bytes, state: _KeyState, sequence: int) -> bytes:
        nonce = self._nonce(state.iv, sequence)
        try:
            plain = AESGCM(state.key).decrypt(nonce, payload, header)
        except Exception as exc:
            raise TLS13Error(
                f"TLS record authentication failed seq={sequence} len={len(payload)} header={header.hex()}"
            ) from exc
        # TLSInnerPlaintext = content || type || zero padding.
        end = len(plain)
        while end > 0 and plain[end - 1] == 0:
            end -= 1
        if end <= 0:
            raise TLS13Error("empty TLSInnerPlaintext")
        return plain[:end]

    def sendall(self, data: bytes, flags: int = 0) -> None:
        if not self._handshake_complete or self._client_app is None:
            raise TLS13Error("TLS handshake not complete")
        view = memoryview(data)
        while view:
            chunk = bytes(view[:16384])
            view = view[len(chunk) :]
            self._sock.sendall(self._encrypt_record(chunk, 23, self._client_app, self._client_app_seq))
            self._client_app_seq += 1
            self.telemetry["app_records_tx"] = int(self.telemetry.get("app_records_tx", 0)) + 1

    def send(self, data: bytes, flags: int = 0) -> int:
        self.sendall(data)
        return len(data)

    def _read_app_record(self) -> bytes:
        while True:
            rec_type, _legacy_version, header, payload = self._reader.read_record()
            recent = self.telemetry.setdefault("recent_records", [])
            recent.append([int(rec_type), len(payload), int(self._server_app_seq), id(self)])
            if len(recent) > 64:
                del recent[:-48]
            if rec_type == 20:
                continue
            if rec_type == 21:
                self._raise_alert(payload)
            if rec_type != 23:
                continue
            assert self._server_app is not None
            record_seq = self._server_app_seq
            try:
                plain = self._decrypt_record(payload, header, self._server_app, record_seq)
            except Exception:
                probe = self._probe_rekey_or_sequence_mismatch(payload, header, record_seq)
                self.telemetry.update({
                    "last_record_seq": record_seq,
                    "last_record_len": len(payload),
                    "last_record_header": header.hex(),
                    "key_updates_received": self.key_updates_received,
                    "key_updates_sent": self.key_updates_sent,
                    "hs_buf_len": len(self._hs_buf),
                    **probe,
                })
                raise
            self._server_app_seq += 1
            self.telemetry["server_app_seq_now"] = int(self._server_app_seq)
            self.telemetry.update({
                "app_records_rx": int(self.telemetry.get("app_records_rx", 0)) + 1,
                "last_record_seq": record_seq,
                "last_record_len": len(payload),
                "last_record_inner_type": plain[-1],
            })
            inner_type = plain[-1]
            content = plain[:-1]
            if inner_type == 21:
                self._raise_alert(content)
            if inner_type == 22:
                # NewSessionTicket / KeyUpdate are post-handshake messages.
                self._hs_buf.extend(content)
                while True:
                    msg = self._next_handshake()
                    if msg is None:
                        break
                    types = self.telemetry.setdefault("post_handshake_types", [])
                    types.append([int(msg[0]), len(msg)])
                    if len(types) > 64:
                        del types[:-48]
                    if msg[0] == 24 and len(msg) >= 5:
                        # A KeyUpdate always changes the sender's write key and
                        # therefore our receive key.  The old implementation
                        # only handled request_update=1 and left the receive
                        # key stale for request_update=0, causing the next
                        # record to fail AES-GCM authentication.
                        self.key_updates_received += 1
                        self.telemetry["key_updates_received"] = self.key_updates_received
                        self._update_app_server_key()
                        if msg[4] == 1:
                            self._send_key_update(0)
                            self._update_app_client_key()
                continue
            if inner_type == 23:
                if content:
                    return content
                continue

    def _probe_rekey_or_sequence_mismatch(self, payload: bytes, header: bytes, sequence: int) -> dict[str, bool]:
        """Classify a failed record decrypt without changing live key state.

        This is diagnostic-only: the connection still fails.  It distinguishes
        a missed peer KeyUpdate (next traffic secret + seq 0) from an internal
        record-sequence off-by-one, which have different fixes.
        """
        result = {
            "next_key_seq0_decrypts": False,
            "same_key_prev_seq_decrypts": False,
            "same_key_next_seq_decrypts": False,
        }
        if self._server_app is None:
            return result
        key_len = 32 if self._cipher_id == 0x1302 else 16
        for candidate_seq, label in ((sequence - 1, "same_key_prev_seq_decrypts"), (sequence + 1, "same_key_next_seq_decrypts")):
            if candidate_seq < 0:
                continue
            try:
                self._decrypt_record(payload, header, self._server_app, candidate_seq)
                result[label] = True
            except Exception:
                pass
        try:
            next_secret = _hkdf_expand_label(
                self._server_app_secret, "traffic upd", b"", self._hash_len, self._hash_name
            )
            next_state = _KeyState(
                _hkdf_expand_label(next_secret, "key", b"", key_len, self._hash_name),
                _hkdf_expand_label(next_secret, "iv", b"", 12, self._hash_name),
            )
            self._decrypt_record(payload, header, next_state, 0)
            result["next_key_seq0_decrypts"] = True
        except Exception:
            pass
        return result

    def _update_app_server_key(self) -> None:
        """Update the receive direction after a peer KeyUpdate."""
        if self._server_app is None:
            return
        self._server_app_secret = _hkdf_expand_label(
            self._server_app_secret, "traffic upd", b"", self._hash_len, self._hash_name
        )
        key_len = 32 if self._cipher_id == 0x1302 else 16
        self._server_app = _KeyState(
            _hkdf_expand_label(self._server_app_secret, "key", b"", key_len, self._hash_name),
            _hkdf_expand_label(self._server_app_secret, "iv", b"", 12, self._hash_name),
        )
        self._server_app_seq = 0

    def _update_app_client_key(self) -> None:
        """Update the send direction after we send a KeyUpdate."""
        if self._client_app is None:
            return
        self._client_app_secret = _hkdf_expand_label(
            self._client_app_secret, "traffic upd", b"", self._hash_len, self._hash_name
        )
        key_len = 32 if self._cipher_id == 0x1302 else 16
        self._client_app = _KeyState(
            _hkdf_expand_label(self._client_app_secret, "key", b"", key_len, self._hash_name),
            _hkdf_expand_label(self._client_app_secret, "iv", b"", 12, self._hash_name),
        )
        self._client_app_seq = 0

    def _send_key_update(self, request_update: int) -> None:
        assert self._client_app is not None
        msg = b"\x18\x00\x00\x01" + bytes([1 if request_update else 0])
        try:
            self._sock.sendall(self._encrypt_record(msg, 22, self._client_app, self._client_app_seq))
        except TimeoutError as exc:
            # This write is nested inside recv(), not a resumable read.
            raise TLS13Error("TLS key update write timed out") from exc
        self._client_app_seq += 1
        self.key_updates_sent += 1
        self.telemetry["key_updates_sent"] = self.key_updates_sent

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        if bufsize <= 0:
            return b""
        if self._app_buf:
            out = bytes(self._app_buf[:bufsize])
            del self._app_buf[: len(out)]
            return out
        data = self._read_app_record()
        if len(data) > bufsize:
            self._app_buf.extend(data[bufsize:])
            return data[:bufsize]
        return data

    def settimeout(self, value: float | None) -> None:
        self._sock.settimeout(value)

    def gettimeout(self):
        return self._sock.gettimeout()

    def fileno(self) -> int:
        return self._sock.fileno()

    def version(self) -> str:
        return "TLSv1.3"

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._sock.close()
        except Exception:
            pass

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)

