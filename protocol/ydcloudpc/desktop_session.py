"""CAG/desktop session connector for guest login auth hold.

Rebuilt from libspice.so:
- deal_tcp_fd_session_init (step1/step2/ssl)
- cag_get_step_1_msg / cag_deal_replay_1
- tn_deal_aes_code
- send_proxy_ice_server_port
"""
from __future__ import annotations

import json
import logging
import os
import random
import secrets
import select
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from . import cmss_protocol as cmss
from .profiles import ClientProfile, resolve_profile

logger = logging.getLogger(__name__)


def _recv_exact(sock: socket.socket, n: int, timeout: float = 15.0) -> bytes:
    sock.settimeout(timeout)
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"socket closed while reading {n} bytes, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def _recv_some(sock: socket.socket, max_n: int = 4096, timeout: float = 2.0) -> bytes:
    sock.settimeout(timeout)
    try:
        return sock.recv(max_n)
    except Exception:
        return b""


def build_cag_step1(client_key: int, session_token16: bytes | None = None, msg_type: int = 1) -> bytes:
    """50-byte ZTEC frame from cag_get_step_1_msg / deal_tcp_fd_session_init."""
    token = session_token16 if session_token16 and len(session_token16) >= 16 else os.urandom(16)
    body = bytearray(44)
    struct.pack_into("<I", body, 0, (msg_type + 0x64) & 0xFFFFFFFF)
    struct.pack_into("<I", body, 4, client_key & 0xFFFFFFFF)
    size_field = 0xDC if msg_type == 1 else 0x7E
    struct.pack_into("<I", body, 8, size_field)
    body[12:28] = token[:16]
    struct.pack_into("<I", body, 28, 3)
    header = b"ZTEC" + struct.pack("<H", 0x2C)
    return bytes(header + body)


def parse_cag_step1_reply(data: bytes) -> dict[str, int]:
    if len(data) < 38:
        raise ValueError(f"step1 reply too short: {len(data)}")
    if data[:4] != b"ZTEC":
        raise ValueError(f"step1 reply missing ZTEC: {data[:8]!r}")
    body_len = struct.unpack_from("<H", data, 4)[0]
    if body_len != 0x2C:
        raise ValueError(f"unexpected step1 body_len={body_len:#x}")
    server_key = struct.unpack_from("<I", data, 10)[0]
    flag_word = struct.unpack_from("<I", data, 34)[0]
    aes_flag = 1 + (1 if (flag_word & 1) else 0)
    aes_flag |= (flag_word << 7) & 0x100
    return {"server_key": server_key, "aes_flag": aes_flag, "raw_flag": flag_word}


def _aes_bits(aes_flag: int) -> int:
    if aes_flag == 0:
        return 128
    return (aes_flag & 0xFF) << 7


def _build_aes_key_iv(client_key: int, server_key: int, aes_flag: int) -> tuple[bytes, bytes, int]:
    ck = client_key & 0xFFFFFFFF
    sk = server_key & 0xFFFFFFFF
    mix = sk | 0x98979798
    c_b0 = ck & 0xAB
    c_b1 = 0xAC & ((ck >> 8) & 0xFF)
    c_b2 = 0xAC & ((ck >> 16) & 0xFF)
    c_b3 = 0xAB & ((ck >> 24) & 0xFF)
    m_b0 = mix & 0xFF
    m_b1 = (mix >> 8) & 0xFF
    m_b2 = (mix >> 16) & 0xFF
    m_b3 = (mix >> 24) & 0xFF

    bits = _aes_bits(aes_flag)
    if aes_flag & 0x100:
        key_str = (
            f"{ck:08x}{sk:08x}"
            f"{m_b0:02x}{m_b3:02x}{m_b2:02x}{m_b1:02x}"
            f"{c_b3:02x}{c_b1:02x}{c_b0:02x}{c_b2:02x}"
        )
    else:
        key_str = f"{ck:08x}{sk:08x}"
    key = key_str.encode("ascii")
    need = max(16, bits // 8)
    if len(key) < need:
        key = key.ljust(need, b"\\0")
    else:
        key = key[:need]

    iv_str = f"{c_b2:02x}{c_b0:02x}{c_b1:02x}{c_b3:02x}{m_b2:02x}{m_b0:02x}{m_b1:02x}{m_b3:02x}"
    iv = iv_str.encode("ascii")[:16].ljust(16, b"0")
    return key, iv, bits


def tn_deal_aes_encrypt(
    plaintext: bytes,
    client_key: int,
    server_key: int,
    aes_flag: int = 0,
    length: int = 64,
) -> bytes:
    """Encrypt like tn_deal_aes_code(..., enc=0, in_len=length)."""
    buf = bytearray(length)
    src = plaintext or b""
    buf[: min(len(src), length)] = src[:length]
    if length < 16:
        return bytes(length)

    key, iv, bits = _build_aes_key_iv(client_key, server_key, aes_flag)
    use_cbc = bool(aes_flag & 0x100)
    out = bytearray(length)
    offset = 0
    if use_cbc:
        cur_iv = bytearray(iv)
        while True:
            encryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(cur_iv))).encryptor()
            block = encryptor.update(bytes(buf[offset : offset + 16])) + encryptor.finalize()
            out[offset : offset + 16] = block
            cur_iv[:] = block
            next_check = offset + 0x20
            offset += 16
            if next_check > length:
                break
        return bytes(out)

    while True:
        encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        block = encryptor.update(bytes(buf[offset : offset + 16])) + encryptor.finalize()
        out[offset : offset + 16] = block
        next_check = offset + 0x20
        offset += 16
        if next_check > length:
            break
    return bytes(out)


def xor_with_key(data: bytes, key: int = 0x63) -> bytes:
    # This APK build exports xor_with_key as a single ret (no-op).
    return data


def build_cag_step2_passwd(
    *,
    client_key: int,
    server_key: int,
    aes_flag: int,
    spice_key: str,
    guest_user: str,
    guest_password: str,
    dest_host: str,
    dest_port: int,
    vmid: str = "",
    token_field: str = "",
) -> bytes:
    """0xDC body from deal_tcp_fd_session_init passwd path (no ZTEC header).

    Real device layout confirmed by cag_full.pcap (2026-07-15):
    - +0  u16 dest_port
    - +4  16B dest host (IPv6 or IPv4 left-aligned)
    - +0x14  up to 0x28B token/vmid string (NOT CSAP -k)
    - +0x3C AES guest user (0x40)
    - +0x7C AES guest password (0x40)
    - +188 u16 flags (bit0=IPv6)
    """
    body = bytearray(0xDC)
    struct.pack_into("<H", body, 0, int(dest_port or 0) & 0xFFFF)

    host = (dest_host or "").strip()
    is_v6 = False
    if host:
        try:
            packed = socket.inet_pton(socket.AF_INET6, host)
            body[4:20] = packed
            is_v6 = True
        except OSError:
            try:
                packed = socket.inet_pton(socket.AF_INET, host)
                body[4:8] = packed
            except OSError:
                pass

    # Real APK/pcap places VMID (uuid) at +0x14, not CSAP -k.
    token = (token_field or vmid or spice_key or "").strip()
    tk = token.encode("utf-8")[:0x28]
    body[0x14 : 0x14 + len(tk)] = tk

    flags = 1 if is_v6 else 0
    struct.pack_into("<H", body, 188, flags & 0xFFFF)

    user_plain = (guest_user or "").encode("utf-8")
    user_enc = tn_deal_aes_encrypt(user_plain, client_key, server_key, aes_flag=aes_flag, length=0x40)
    body[0x3C : 0x3C + 0x40] = user_enc

    pw_plain = xor_with_key((guest_password or "").encode("utf-8"), 0x63)
    pw_enc = tn_deal_aes_encrypt(pw_plain, client_key, server_key, aes_flag=aes_flag, length=0x40)
    body[0x7C : 0x7C + 0x40] = pw_enc
    return bytes(body)



def build_tls_proxy_1a(seq: int = 1, serial: bytes | None = None, body: bytes | None = None) -> bytes:
    """0x1A/0x68 control frame (108B). Seen on aux plaintext and size-matches first TLS app (~125B record)."""
    msg = bytearray(108)
    msg[0] = 0x1A
    msg[1] = int(seq) & 0xFF
    struct.pack_into("<H", msg, 2, 0x68)
    if body is None:
        body = bytearray(104)
        # realtime aux body head: ae 0c 09 00 01 00 00 7f
        body[0:8] = bytes.fromhex("ae0c09000100007f")
    msg[4:4 + min(104, len(body))] = body[:104]
    if serial:
        msg[0x1C:0x1C + min(16, len(serial))] = serial[:16]
    return bytes(msg)


def build_ice_port_msg(ice_port: int) -> bytes:
    """0x74 pre-TLS control frame from send_proxy_ice_server_port / realtime pcap.

    Wire format (little-endian):
      +0  u32 = 1
      +8  u32 = proxy-sport / ice port
      +12 u32 = 2
    Remaining bytes zero. MUST be sent after step2 success and BEFORE TLS.
    """
    msg = bytearray(0x74)
    struct.pack_into("<I", msg, 0, 1)
    struct.pack_into("<I", msg, 8, int(ice_port) & 0xFFFFFFFF)
    struct.pack_into("<I", msg, 12, 2)
    return bytes(msg)




def build_spice_link_mess(
    *,
    connection_id: int = 0,
    channel_type: int = 1,
    channel_id: int = 0,
    common_caps: list[int] | None = None,
    channel_caps: list[int] | None = None,
    serial: bytes | None = None,
    password_token: bytes | None = None,
    vmid: str = "",
    spice_key: str = "",
    client_type: int = 1,
    display_bandwidth: int = 0,
    user_mode: int = 0,
) -> bytes:
    """CMSS-extended, packed 143-byte SpiceLinkMess.

    Verified against libspice-client-glib-elink-2.0.so.8.5.0 debug types and
    a native-process capture.  The old 0x2C1-byte base was a misread: the
    native link message is 0x8F bytes plus 4 bytes per advertised cap.
    """
    import hashlib

    common_caps = list(common_caps if common_caps is not None else [])
    channel_caps = list(channel_caps if channel_caps is not None else [])
    n_common = len(common_caps)
    n_channel = len(channel_caps)
    caps_offset = 0x8F
    base_size = 0x8F
    size = base_size + 4 * (n_common + n_channel)
    body = bytearray(size)
    struct.pack_into("<I", body, 0, int(connection_id) & 0xFFFFFFFF)
    body[4] = int(channel_type) & 0xFF
    body[5] = int(channel_id) & 0xFF
    struct.pack_into("<I", body, 6, n_common)
    struct.pack_into("<I", body, 10, n_channel)
    struct.pack_into("<I", body, 14, caps_offset)

    # Packed wire fields: auto_adjust_jpeg, three bandwidth/fps u32s,
    # client flags, 8-byte session key, 37-byte vm id, 16-byte serial id.
    body[18] = 0
    body[31] = int(client_type) & 0xFF
    body[32] = 1
    body[33] = 0
    struct.pack_into("<I", body, 19, int(display_bandwidth) & 0xFFFFFFFF)
    struct.pack_into("<I", body, 23, int(user_mode) & 0xFFFFFFFF)
    struct.pack_into("<I", body, 27, 0x14)

    # session-key = first 8 bytes of CSAP -k at +0x22
    tok = (password_token if password_token is not None else (spice_key or "").encode("utf-8"))[:8]
    body[0x22 : 0x22 + len(tok)] = tok

    # vm-id string at +0x2A (0x25 incl NUL)
    if vmid:
        vb = vmid.encode("utf-8")[:0x24]
        body[0x2A : 0x2A + len(vb)] = vb
        body[0x2A + len(vb)] = 0

    # Native main-link capture has a zero serial_uuid.  Keep the argument only
    # for secondary-channel experiments; default remains identically zero.
    ser = serial or b""
    body[0x4F : 0x4F + min(16, len(ser))] = ser[:16]
    # Native capture always sets extend[0] = 1 on main and secondary links.
    struct.pack_into("<I", body, 0x5F, 1)

    # caps words start at 0x2C1
    caps_pos = caps_offset
    for c in common_caps:
        if caps_pos + 4 > len(body):
            break
        struct.pack_into("<I", body, caps_pos, int(c) & 0xFFFFFFFF)
        caps_pos += 4
    for c in channel_caps:
        if caps_pos + 4 > len(body):
            break
        struct.pack_into("<I", body, caps_pos, int(c) & 0xFFFFFFFF)
        caps_pos += 4
    header = struct.pack("<IIII", 0x51444552, 2, 2, size)
    return header + bytes(body)


def build_min_spice_link_mess(
    *,
    connection_id: int = 0,
    channel_type: int = 1,
    channel_id: int = 0,
    common_caps: list[int] | None = None,
    channel_caps: list[int] | None = None,
) -> bytes:
    common_caps = list(common_caps if common_caps is not None else [0x0B, 0x800])
    channel_caps = list(channel_caps if channel_caps is not None else [])
    mess = bytearray()
    mess += struct.pack("<I", int(connection_id) & 0xFFFFFFFF)
    mess += struct.pack("BB", int(channel_type) & 0xFF, int(channel_id) & 0xFF)
    mess += struct.pack("<I", len(common_caps))
    mess += struct.pack("<I", len(channel_caps))
    mess += struct.pack("<I", 18)
    for c in common_caps:
        mess += struct.pack("<I", int(c) & 0xFFFFFFFF)
    for c in channel_caps:
        mess += struct.pack("<I", int(c) & 0xFFFFFFFF)
    header = struct.pack("<IIII", 0x51444552, 2, 2, len(mess))
    return header + bytes(mess)


def build_proxy_u16_frame(msg_type: int, seq: int, payload: bytes) -> bytes:
    """Proxy tunnel data/control frame: type | seq | u16le(len) | payload."""
    out = bytearray(4 + len(payload))
    out[0] = int(msg_type) & 0xFF
    out[1] = int(seq) & 0xFF
    struct.pack_into("<H", out, 2, len(payload) & 0xFFFF)
    out[4:] = payload
    return bytes(out)


PROXY_HEARTBEAT_IDLE_SECONDS = 30.0


def build_proxy_heartbeat_frame() -> bytes:
    """Native outband proxy heartbeat: exactly ``0a 00 00 00``.

    ``libspice-client-glib-elink`` sends a four-byte empty 0x0A frame when the
    outband proxy session has been write-idle for 30 seconds (see
    ``deal_outband_proxy_fd_session_heartbeat``).  A 0x1A frame is a link
    request and must never be used as a heartbeat.
    """
    return b"\x0a\x00\x00\x00"


def proxy_heartbeat_due(
    last_tx_at: float,
    now: float,
    idle_seconds: float = PROXY_HEARTBEAT_IDLE_SECONDS,
) -> bool:
    if last_tx_at <= 0:
        return True
    # The native implementation compares the elapsed milliseconds with
    # 0x7530 using an unsigned ``jbe``: the heartbeat is sent only when the
    # idle interval is strictly greater than 30 seconds.
    return (float(now) - float(last_tx_at)) > max(1.0, float(idle_seconds))




def build_spice_data_header(msg_type: int, payload: bytes = b"", serial: int = 1, with_sub_list: bool = False) -> bytes:
    """Packed 19-byte CMSS SpiceDataHeader.

    GDB type: uint64 serial; uint16 type; uint32 size; uint32 sub_list;
    uint8 is_encrypted.  Native writes 19 + size bytes on every channel.
    """
    return struct.pack(
        "<QHIIB",
        int(serial) & 0xFFFFFFFFFFFFFFFF,
        int(msg_type) & 0xFFFF,
        len(payload),
        0,
        0,
    ) + payload


def build_vdagent_message(msg_type: int, data: bytes = b"", protocol: int = 1, opaque: int = 0) -> bytes:
    # VDIAgentMessage: protocol(u32) + type(u32) + opaque(u64) + size(u32) + data
    return struct.pack("<IIQI", int(protocol), int(msg_type) & 0xFFFFFFFF, int(opaque) & 0xFFFFFFFFFFFFFFFF, len(data)) + data


def build_client_userinfo_string(user_name: str = "", mobile: str = "") -> str:
    """Match Linux concatenateUserInfo output used by send_server_water_mark_info."""
    u = (user_name or "").strip()
    m = (mobile or "").strip()
    if not u and not m:
        return ""
    if u and m:
        return chr(34) + u + chr(34) + chr(34) + m + chr(34)
    if u:
        return chr(34) + u + chr(34)
    return chr(34) + m + chr(34)


def build_watermark_info_payload(user_info: str = "", water_text: str = "") -> bytes:
    """SpiceMsgcMainWatermarkInfo flat payload: u16 len + bytes (NUL) twice."""
    b1 = (user_info or "").encode("utf-8", "ignore") + bytes([0])
    b2 = (water_text or "").encode("utf-8", "ignore") + bytes([0])
    return struct.pack("<H", len(b1) & 0xFFFF) + b1 + struct.pack("<H", len(b2) & 0xFFFF) + b2


def scan_proxy_spice_frames(buf: bytes) -> tuple[list[dict[str, Any]], int]:
    """Parse CMSS proxy 0x0A frames carrying SpiceDataHeader.

    Returns (messages, max_serial_seen). Native CMSS uses the packed 19-byte
    SpiceDataHeader.  Keep 18B/14B fallbacks for older captures.
    Also accepts mini-header frames (u16 type + u32 size) when full-header type looks implausible.
    """
    msgs: list[dict[str, Any]] = []
    i = 0
    max_ser = 0
    while i + 4 <= len(buf):
        if buf[i] != 0x0A:
            i += 1
            continue
        if i + 4 > len(buf):
            break
        ln = struct.unpack_from("<H", buf, i + 2)[0]
        if ln <= 0 or ln >= 100000:
            i += 1
            continue
        if i + 4 + ln > len(buf):
            break
        body = buf[i + 4 : i + 4 + ln]
        if len(body) < 6:
            i += 4 + ln
            continue
        # Prefer the packed 19-byte CMSS header.
        used = None
        if len(body) >= 19:
            ser, typ, size, sub, encrypted = struct.unpack_from("<QHIIB", body, 0)
            if 0 < typ < 512 and size <= len(body) - 19:
                payload = body[19 : 19 + size]
                if ser > max_ser:
                    max_ser = int(ser)
                msgs.append({
                    "ser": int(ser),
                    "typ": int(typ),
                    "size": int(size),
                    "sub_list": int(sub),
                    "encrypted": int(encrypted),
                    "payload": payload,
                    "hdr": 19,
                })
                used = True
        # Legacy 18-byte fallback for older captures.
        if len(body) >= 14:
            ser, typ, size = struct.unpack_from("<QHI", body, 0)
            hdr = 14
            if len(body) >= 18:
                sub = struct.unpack_from("<I", body, 14)[0]
                if sub == 0 or typ in (0x67, 103, 4, 101, 104, 105, 109, 110, 111, 112, 116):
                    hdr = 18
            if typ in (0x67, 103) and len(body) >= 18 and struct.unpack_from("<I", body, 14)[0] == 0:
                hdr = 18
            # Plausible spice types: common 1..20 and main 100..200-ish, plus CMSS extensions.
            if not used and 0 < typ < 512 and size <= max(0, len(body) - 6):
                payload = body[hdr : hdr + size] if size <= max(0, len(body) - hdr) else body[hdr:]
                if ser > max_ser:
                    max_ser = int(ser)
                msgs.append({"ser": int(ser), "typ": int(typ), "size": int(size), "payload": payload, "hdr": hdr})
                used = True
        if not used and len(body) >= 6:
            typ_m, size_m = struct.unpack_from("<HI", body, 0)
            if 0 < typ_m < 512 and size_m <= max(0, len(body) - 6):
                payload = body[6 : 6 + size_m] if size_m <= max(0, len(body) - 6) else body[6:]
                msgs.append({"ser": 0, "typ": int(typ_m), "size": int(size_m), "payload": payload, "hdr": 6, "mini": True})
                used = True
        if not used and len(body) >= 14:
            # fallback keep previous full parse even if type odd
            ser, typ, size = struct.unpack_from("<QHI", body, 0)
            payload = body[14 : 14 + size] if size <= max(0, len(body) - 14) else body[14:]
            if ser > max_ser:
                max_ser = int(ser)
            msgs.append({"ser": int(ser), "typ": int(typ), "size": int(size), "payload": payload, "hdr": 14, "fallback": True})
        i += 4 + ln
    return msgs, max_ser


def _hex_to_bytes_maybe(value: str | bytes) -> bytes:
    """Decode native EncryptWithKey hex strings; pass through plain text."""
    if isinstance(value, bytes):
        return value
    s = (value or "").strip()
    if not s:
        return b""
    hs = "".join(ch for ch in s if ch.isalnum())
    if len(hs) >= 2 and len(hs) % 2 == 0:
        try:
            return bytes.fromhex(hs)
        except Exception:
            pass
    return s.encode("utf-8")


def _xor_bytes(data: bytes, key: int) -> bytes:
    k = int(key) & 0xFF
    if not data:
        return b""
    return bytes((b ^ k) & 0xFF for b in data)


def calc_agent_xor_key(session_key: str) -> int:
    """Match libspice calc_key(session-key) -> single byte used for logon blob XOR."""
    try:
        from ydcloudpc.csap import _spice_agent_xor_key
    except Exception:
        from .csap import _spice_agent_xor_key  # type: ignore
    return int(_spice_agent_xor_key(session_key or "")) & 0xFF


def build_agent_user_logon_plaintext(
    user_bin: bytes | str,
    pass_bin: bytes | str,
    domain: str = ".",
    *,
    session_key: str = "",
) -> bytes:
    """Build VD_AGENT user logon body (type 0x13).

    Linux libspice spice_main_send_agent_user_logon_info (UOS x86 V3.7.6 @0x78c75):

      BE lengths: ulen, plen, dlen, slen  (each includes a trailing byte)
      field order on wire: guest-usr | guest-passwd | guest-domain | session-md5hex

      1. calc_key(session-key): MD5(first 8B) -> 32-char hex; fold hex for 1B xor key
         (zero-fallback 0x0A)
      2. binary2string(guest-usr / guest-passwd)
      3. default domain is encrypt_send_data pre-xor when guest-domain unset
      4. memset body 0; write BE lengths; copy session md5-hex + NUL into its slot
      5. XOR entire body with xor key
      6. AFTER xor, memcpy (len-1) of usr/passwd/domain; trailing byte stays (0^key)

      Wire body remains XOR-encoded; guest agent re-XORs to recover fields.
    """
    import hashlib
    import struct as _st

    xk = calc_agent_xor_key(session_key)

    def _as_enc_bytes(val: bytes | str) -> bytes:
        """EncryptWithKey binary (plain XOR key) or raw bytes."""
        if val is None:
            return b""
        if isinstance(val, (bytes, bytearray)):
            return bytes(val)
        s = str(val)
        hs = "".join(ch for ch in s if ch.isalnum())
        if len(hs) >= 2 and len(hs) % 2 == 0:
            try:
                return bytes.fromhex(hs)
            except Exception:
                pass
        return _xor_bytes(s.encode("utf-8"), xk)

    ub = _as_enc_bytes(user_bin if user_bin not in ("", None) else "Admin")
    pb = _as_enc_bytes(pass_bin) if pass_bin not in ("", None) else b""

    ulen = len(ub) + 1
    plen = (len(pb) + 1) if pb else 1

    # session slot = MD5(session-key[:8]).hexdigest() + NUL (calc_key output buffer)
    sk_raw = (session_key or "").encode("utf-8")[:8]
    sk_hex = hashlib.md5(sk_raw).hexdigest().encode("ascii")
    sk_field = sk_hex + bytes([0])
    slen = len(sk_field)  # 33

    # default domain: encrypt_send_data(". + NUL", key) before whole-buffer xor
    # custom domain: binary2string then post-xor copy of (len-1)
    dom = domain if domain not in ("", None) else "."
    if dom == ".":
        d_content = _xor_bytes(b"." + bytes([0]), xk)  # 2 bytes pre-xor
        dlen = 2
    else:
        db = _as_enc_bytes(dom)
        d_content = db  # content only
        dlen = len(db) + 1

    total = ulen + plen + dlen + slen + 16
    body = bytearray(total)
    body[0:4] = _st.pack(">I", ulen)
    body[4:8] = _st.pack(">I", plen)
    body[8:12] = _st.pack(">I", dlen)
    body[12:16] = _st.pack(">I", slen)

    off_sk = 16 + ulen + plen + dlen
    body[off_sk:off_sk + slen] = sk_field

    # whole-buffer XOR (lengths + zeros + session)
    for i in range(total):
        body[i] ^= xk

    # AFTER xor: copy (len-1) field bodies; trailing stays xk
    if ulen > 1:
        body[16:16 + len(ub)] = ub
    if plen > 1:
        body[16 + ulen:16 + ulen + len(pb)] = pb
    off_d = 16 + ulen + plen
    if dlen > 1:
        n = dlen - 1
        body[off_d:off_d + n] = d_content[:n]

    return bytes(body)


def rsa_oaep_encrypt_logon(pub_der: bytes, plaintext: bytes) -> bytes:
    """Match deal_rsa2048_encrypt: RSA_public_encrypt with RSA_PKCS1_OAEP_PADDING."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding as _padding
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    pub = load_der_public_key(pub_der)
    return pub.encrypt(
        plaintext,
        _padding.OAEP(
            mgf=_padding.MGF1(algorithm=hashes.SHA1()),
            algorithm=hashes.SHA1(),
            label=None,
        ),
    )


def build_agent_user_logon_payload(
    user_enc: str,
    pass_enc: str,
    domain: str = ".",
    *,
    session_key: str = "",
    pub_der: bytes | None = None,
) -> bytes:
    """Build VD_AGENT type 0x13 body.

    Native spice_main_send_agent_user_logon_info:
    - if channel rsa flag set and 2048-bit agent key present -> RSA-OAEP
    - otherwise send XOR plaintext body directly
    Spice ticket pubkey is 1024-bit and is NOT this agent key; do not use it.
    """
    plain = build_agent_user_logon_plaintext(user_enc, pass_enc, domain, session_key=session_key)
    if not pub_der:
        return plain
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        pub = load_der_public_key(pub_der)
        bits = pub.public_numbers().n.bit_length()
        # Only real agent RSA2048 key (native passes key_len=0x126)
        if bits >= 2000 and len(pub_der) >= 250:
            return rsa_oaep_encrypt_logon(pub_der, plain)
        logger.info("skip rsa logon encrypt: pubkey bits=%s der_len=%s (need 2048)", bits, len(pub_der))
    except Exception as exc:
        logger.warning("rsa logon encrypt probe failed: %s", exc)
    return plain


def encode_guest_auth_for_agent(spice_key: str, guest_user: str, guest_password: str) -> dict[str, str]:
    """Prepare guest-usr/guest-passwd for agent logon.

    Native AddSuOperPwdAndNameParm always does:
      EncryptWithKey(UrlEncode(adUser/adPassword), -k)
    even when adPassword already looks like hex. The spice side later
    binary2string()s those hex tokens into (plain XOR key) bytes.
    """
    try:
        from ydcloudpc.csap import native_encrypt_with_key, native_url_encode
    except Exception:
        from .csap import native_encrypt_with_key, native_url_encode  # type: ignore

    key = spice_key or ""
    user = guest_user or "Admin"
    pw = guest_password or ""
    user_enc = native_encrypt_with_key(native_url_encode(user), key).upper() if user else ""
    pass_enc = native_encrypt_with_key(native_url_encode(pw), key).upper() if pw else ""
    return {"guest_usr": user_enc, "guest_passwd": pass_enc, "domain": ".", "session_key": key}


def build_tunnel_add_link(
    *,
    dest_host: str,
    dest_port: int,
    proxy_port: int | None = None,
    serial: bytes | None = None,
    channel_type: int = 1,
    channel_id: int = 0,
    frame_seq: int = 1,
) -> bytes:
    """CAG main-channel tunnel add-link (0x1A/0x9A).

    The native client's 0x6A frame is its local-proxy command; the CAG-facing
    capture uses this 0x9A layout.  Keep the CAG layout here.
    """
    import hashlib
    import ipaddress

    body = bytearray(0x9A)
    struct.pack_into("<H", body, 0, int(dest_port) & 0xFFFF)
    body[2] = int(channel_type) & 0xFF
    body[3] = int(channel_id) & 0xFF
    host = (dest_host or "").strip()
    try:
        ip = ipaddress.ip_address(host)
    except Exception:
        ip = None
    if ip is not None and ip.version == 6:
        body[8:24] = ip.packed
    elif ip is not None and ip.version == 4:
        struct.pack_into("<I", body, 4, int(ip))
    ser = serial
    if not ser:
        ser = hashlib.md5((host or str(dest_port) or "serial").encode("utf-8")).digest()
    body[0x18 : 0x18 + min(16, len(ser))] = ser[:16]
    return build_proxy_u16_frame(0x1A, frame_seq, body)


def extract_der_public_key(buf: bytes) -> bytes | None:
    """Extract first ASN.1 DER SEQUENCE from buffer."""
    if not buf:
        return None
    # find SEQUENCE tag
    off = buf.find(bytes([0x30]))
    if off < 0:
        return None
    der = buf[off:]
    if len(der) < 2:
        return None
    if der[1] & 0x80:
        n = der[1] & 0x7F
        if len(der) < 2 + n:
            return None
        ln = int.from_bytes(der[2 : 2 + n], "big")
        total = 2 + n + ln
    else:
        total = 2 + der[1]
    if total <= 0 or total > len(der):
        return None
    return der[:total]


def build_spice_ticket(
    password: str,
    pub_n: bytes | None = None,
    pub_e: int = 65537,
    *,
    pub_der: bytes | None = None,
) -> bytes:
    """Encrypt Spice ticket with server public key.

    Server link-reply provides RSA public key as DER (SubjectPublicKeyInfo),
    not bare modulus. Prefer pub_der when available.
    """
    pw = (password or "").encode("utf-8")[:60]
    try:
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        from cryptography.hazmat.primitives.serialization import load_der_public_key

        pub = None
        if pub_der:
            pub = load_der_public_key(pub_der)
        elif pub_n:
            # bare modulus path (legacy)
            if pub_n[:1] == bytes([0x30]):
                pub = load_der_public_key(extract_der_public_key(pub_n) or pub_n)
            else:
                n = int.from_bytes(pub_n, "big")
                e = int(pub_e or 65537)
                pub = rsa.RSAPublicNumbers(e, n).public_key()
        if pub is not None:
            return pub.encrypt(pw, padding.PKCS1v15())
    except Exception:
        pass
    buf = bytearray(128)
    buf[: len(pw)] = pw
    return bytes(buf)


def parse_spice_link_reply(data: bytes) -> dict[str, Any]:
    if len(data) < 16:
        return {"ok": False, "reason": "short", "raw_len": len(data), "raw_hex": data[:32].hex()}
    magic, major, minor, size = struct.unpack_from("<IIII", data, 0)
    if magic != 0x51444552:
        return {"ok": False, "reason": f"magic={magic:#x}", "raw_len": len(data), "raw_hex": data[:32].hex()}
    body = data[16 : 16 + size]
    out: dict[str, Any] = {
        "ok": True,
        "major": major,
        "minor": minor,
        "size": size,
        "body_len": len(body),
        "raw_len": len(data),
    }
    if len(body) >= 4:
        out["error_code"] = struct.unpack_from("<I", body, 0)[0]
    out["body_hex_head"] = body[:64].hex()
    if len(body) > 4:
        der = extract_der_public_key(body[4:])
        if der:
            out["pub_der"] = der
            out["pub_der_len"] = len(der)
            try:
                from cryptography.hazmat.primitives.serialization import load_der_public_key

                out["pub_bits"] = load_der_public_key(der).public_numbers().n.bit_length()
            except Exception as exc:
                out["pub_bits_error"] = str(exc)
        # Native spice_channel_link_area: if size >= 0x13A, copy 0x126 bytes from
        # reply+4 into channel agent RSA2048 key buffer and set the rsa flag.
        out["size_ge_13a"] = size >= 0x13A
        if size >= 0x13A and len(body) >= 4 + 0x126:
            raw294 = bytes(body[4 : 4 + 0x126])
            out["agent_key_raw_len"] = len(raw294)
            agent_der = extract_der_public_key(raw294)
            if not agent_der and raw294[:1] == b"0" and len(raw294) >= 250:
                agent_der = raw294
            if agent_der:
                out["agent_pub_der"] = agent_der
                out["agent_pub_der_len"] = len(agent_der)
                # Prefer 2048-bit key for ticket + agent when present.
                if not out.get("pub_der") or int(out.get("pub_bits") or 0) < 2000:
                    out["pub_der"] = agent_der
                    out["pub_der_len"] = len(agent_der)
                    out["pub_bits"] = 2048
    return out


def parse_cag_step2_reply(data: bytes) -> dict[str, Any]:
    if not data:
        return {"ok": False, "code": None, "raw_len": 0, "raw_hex": ""}
    # Server may interleave 6-byte zero padding before the 36B/4B status reply.
    # Scan for first non-zero u32, prefer 0xC8.
    best = None
    for off in range(0, max(0, len(data) - 3)):
        code = struct.unpack_from("<I", data, off)[0]
        if code == 0:
            continue
        cand = {
            "ok": code == 0xC8,
            "code": code,
            "raw_len": len(data),
            "raw_hex": data[off : off + 16].hex(),
            "offset": off,
        }
        if code == 0xC8:
            return cand
        if best is None:
            best = cand
    if best is not None:
        return best
    return {
        "ok": False,
        "code": 0,
        "raw_len": len(data),
        "raw_hex": data[:16].hex(),
        "offset": 0,
    }


def _recv_step2_reply(sock: socket.socket, timeout: float = 8.0) -> bytes:
    """Collect step2 reply bytes, skipping zero padding until status word appears."""
    sock.settimeout(timeout)
    buf = bytearray()
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            chunk = sock.recv(256)
        except socket.timeout:
            break
        except Exception:
            break
        if not chunk:
            break
        buf.extend(chunk)
        parsed = parse_cag_step2_reply(bytes(buf))
        if parsed.get("code") not in (None, 0) or len(buf) >= 64:
            break
        # keep reading a bit if only zeros so far
        if any(b != 0 for b in buf):
            # got non-zero but maybe incomplete; short extra wait
            sock.settimeout(0.3)
            try:
                more = sock.recv(256)
                if more:
                    buf.extend(more)
            except Exception:
                pass
            break
    return bytes(buf)


def parse_display_stream_create(body: bytes) -> dict[str, Any] | None:
    """Parse the packed CMSS SpiceMsgDisplayStreamCreate (type 122).

    The vendor header is 51 bytes when ``clip_type == NONE``.  Rectangles are
    serialized as top, left, bottom, right (SPICE's historical order), not as
    x/y/width/height.
    """
    if len(body) < 51:
        return None
    surface_id, stream_id = struct.unpack_from("<II", body, 0)
    flags, flags2 = int(body[8]), int(body[9])
    stamp = struct.unpack_from("<Q", body, 10)[0]
    src_w, src_h, stream_w, stream_h = struct.unpack_from("<IIII", body, 18)
    top, left, bottom, right = struct.unpack_from("<iiii", body, 34)
    clip_type = int(body[50])
    return {
        "surface_id": int(surface_id),
        "stream_id": int(stream_id),
        "flags": int(flags),
        "flags2": int(flags2),
        "stamp": int(stamp),
        "source_width": int(src_w),
        "source_height": int(src_h),
        "width": int(stream_w),
        "height": int(stream_h),
        "top": int(top),
        "left": int(left),
        "bottom": int(bottom),
        "right": int(right),
        "clip_type": int(clip_type),
    }


def parse_display_stream_data(body: bytes) -> dict[str, Any] | None:
    """Parse CMSS type-127 stream data with its one-or-more rect clip list."""
    if len(body) < 13:
        return None
    stream_id, flags = struct.unpack_from("<II", body, 0)
    clip_type = int(body[8])
    cursor = 9
    clips: list[tuple[int, int, int, int]] = []
    if clip_type == 1:
        if cursor + 4 > len(body):
            return None
        clip_count = struct.unpack_from("<I", body, cursor)[0]
        cursor += 4
        if clip_count > 4096 or cursor + clip_count * 16 > len(body):
            return None
        for _ in range(clip_count):
            clips.append(struct.unpack_from("<iiii", body, cursor))
            cursor += 16
    if cursor + 4 > len(body):
        return None
    data_size = struct.unpack_from("<I", body, cursor)[0]
    cursor += 4
    if data_size > len(body) - cursor:
        return None
    return {
        "stream_id": int(stream_id),
        "flags": int(flags),
        "clip_type": int(clip_type),
        "clips": clips,
        "data_size": int(data_size),
        "data": bytes(body[cursor : cursor + data_size]),
        "wire_size": len(body),
    }


class _TeeRecvSocket:
    """Transparent socket proxy that keeps a copy of TLS application data."""

    __slots__ = ("_sock", "_sink", "failure")

    def __init__(self, sock, sink):
        self._sock = sock
        self._sink = sink
        self.failure = ""

    def _fail(self, reason: str) -> None:
        # Optional negotiation reads may catch an exception. Latch the first
        # fatal error and never issue another read or write on that stream.
        if not self.failure:
            self.failure = reason
            try:
                self._sock.close()
            except OSError:
                pass

    def recv(self, *args, **kwargs):
        if self.failure:
            raise ConnectionError(self.failure)
        try:
            data = self._sock.recv(*args, **kwargs)
        except (TimeoutError, ssl.SSLWantReadError):
            raise
        except OSError as exc:
            # Retain the failure category, not arbitrary exception details.
            kinds = ("TLS record stream desynchronized", "TLS record authentication failed", "TLS peer closed")
            self._fail(next((k for k in kinds if str(exc).startswith(k)), f"TLS read failed: {type(exc).__name__}"))
            raise
        if not data:
            self._fail("TLS peer closed the connection")
            raise ConnectionError(self.failure)
        self._sink(data)
        return data

    def sendall(self, *args, **kwargs):
        if self.failure:
            raise ConnectionError(self.failure)
        try:
            return self._sock.sendall(*args, **kwargs)
        except OSError as exc:
            # Unlike a read timeout, sendall cannot report partial progress.
            self._fail(f"TLS write failed: {type(exc).__name__}")
            raise

    def __getattr__(self, name):
        return getattr(self._sock, name)


@dataclass
class DesktopSession:
    ag_ip: str
    ag_port: int = 8899
    profile_name: str = "android"
    profile: ClientProfile = field(init=False, repr=False)
    spice_key: str = ""
    ice_port: int = 0
    guest_user: str = ""
    guest_password: str = ""
    logon_type: int = 1
    vmid: str = ""
    dest_host: str = ""
    dest_port: int = 5100
    connected: bool = False
    auth_stage: str = "init"
    last_error: str = ""
    client_key: int = 0
    server_key: int = 0
    aes_flag: int = 0
    step2_code: int | None = None
    ice_sent: bool = False
    tls_app_rx: int = 0
    tls_app_tx: int = 0
    tls_server_hello_seen: bool = False
    tls_error_kind: str = ""
    tls_handshake_ms: int = 0
    _tls_telemetry: dict = field(default_factory=dict, repr=False)
    hold_ticks: int = 0
    hold_heartbeats: int = 0
    hold_last_tx_at: float = 0.0
    session_connected_at: float = 0.0
    close_reason: str = ""
    close_at: float = 0.0
    aux_connected: bool = False
    proxy_mode: bool = False
    proxy_seq: int = 7
    main_linked: bool = False
    ticket_ok: bool = False
    main_init_seen: bool = False
    agent_logon_sent: bool = False
    agent_logon_body_len: int | None = None
    agent_logon_rsa: bool = False
    agent_logon_sent_types: list[int] | None = None
    agent_logon_state: int | None = None
    agent_logon_resends: int = 0
    agent_rx_types: list[int] = field(default_factory=list)
    agent_rx_vtypes: list[int] = field(default_factory=list)
    agent_clipboard_packets: list[dict] = field(default_factory=list, repr=False)
    agent_tx_packets: list[dict] = field(default_factory=list, repr=False)
    mobile: str = ""
    started_at: float = 0.0
    _sock: socket.socket | None = field(default=None, repr=False)
    _aux_sock: socket.socket | None = field(default=None, repr=False)
    _ssl: ssl.SSLSocket | None = field(default=None, repr=False)
    _stop: threading.Event = field(default_factory=threading.Event, repr=False)
    _thread: threading.Thread | None = field(default=None, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _agent_msgs: list | None = field(default=None, repr=False)
    _spice_serial: int = field(default=1, repr=False)
    _hold_rx: bytearray = field(default_factory=bytearray, repr=False)
    _wire_plaintext: bytearray = field(default_factory=bytearray, repr=False)
    _hold_pending: dict[int, list[bytes]] = field(default_factory=dict, repr=False)
    _hold_seen_keys: set = field(default_factory=set, repr=False)
    _channel_stream: dict = field(default_factory=dict, repr=False)
    display_width: int = 0
    display_height: int = 0
    display_bits: int = 0
    display_frames: int = 0
    display_video_bytes: int = 0
    display_streams: dict = field(default_factory=dict, repr=False)
    channels_list: list = field(default_factory=list, repr=False)
    display_video_packets: list = field(default_factory=list, repr=False)
    cursor_x: int = 0
    cursor_y: int = 0
    cursor_visible: bool = False
    cursor_width: int = 0
    cursor_height: int = 0
    cursor_type: int = 0
    cursor_hot_x: int = 0
    cursor_hot_y: int = 0
    cursor_image: bytes | None = None
    input_modifiers: int = 0
    mouse_motion_acks: int = 0
    audio_bytes: int = 0
    audio_mode: dict = field(default_factory=dict, repr=False)
    audio_packets: int = 0
    audio_start: dict = field(default_factory=dict, repr=False)
    audio_payload: bytearray = field(default_factory=bytearray, repr=False)
    audio_records: list = field(default_factory=list, repr=False)
    audio_volume: list[int] = field(default_factory=list)
    audio_mute: bool = False
    audio_latency_ms: int = 0
    record_packets: int = 0
    record_start: dict = field(default_factory=dict, repr=False)
    file_xfer_tasks: dict = field(default_factory=dict, repr=False)
    file_xfer_statuses: list = field(default_factory=list, repr=False)
    file_xfer_incoming: dict = field(default_factory=dict, repr=False)
    file_xfer_incoming_meta: dict = field(default_factory=dict, repr=False)
    file_xfer_bytes_out: int = 0
    file_xfer_bytes_in: int = 0
    # A guest VD-agent keeps its task hash table across CAG reconnects.  A
    # fresh client that restarts the id sequence at 1 after an interrupted
    # transfer is rejected as a duplicate.  Zero means allocate a random
    # non-zero 31-bit starting id on first use.
    file_xfer_next_id: int = 0
    max_incoming_file_bytes: int = 64 * 1024 * 1024
    clipboard_text: str = ""
    clipboard_png: bytes | None = None
    clipboard_tiff: bytes | None = None
    clipboard_bmp: bytes | None = None
    android_clipboard: bytes | None = None
    remote_clipboard_formats: list = field(default_factory=list, repr=False)
    clipboard_offer_text: str | None = None
    clipboard_offer_png: bytes | None = None
    clipboard_offer_files: dict = field(default_factory=dict, repr=False)
    remote_clipboard_types: list[int] = field(default_factory=list)
    clipboard_requests: list[int] = field(default_factory=list)
    clipboard_grabs: list[list[int]] = field(default_factory=list, repr=False)
    agent_caps_words: list[int] = field(default_factory=list)
    agent_message_counts: dict = field(default_factory=dict, repr=False)
    agent_last_message: dict = field(default_factory=dict, repr=False)
    server_monitors: list = field(default_factory=list, repr=False)
    display_monitor_config: dict = field(default_factory=dict, repr=False)
    display_config: dict = field(default_factory=dict, repr=False)
    display_num: int = 0
    dynamic_screen_on: int = -1
    display_quality: int = 0
    display_quality_level: int = 0
    display_fps: int = 0
    server_display_quality: int = -1
    server_display_mode: int = -1
    server_display_fps: int = 0
    display_pings: list = field(default_factory=list, repr=False)
    dpi_scaling: dict = field(default_factory=dict, repr=False)
    terminal_info: dict = field(default_factory=dict, repr=False)
    common_info: dict = field(default_factory=dict, repr=False)
    alarm_info: dict = field(default_factory=dict, repr=False)
    client_online_info: dict = field(default_factory=dict, repr=False)
    input_redirect_state: int = -1
    usb_redirect_state: int = -1
    vm_locked: int = -1
    network_status: int = -1
    launch_app_results: list = field(default_factory=list, repr=False)
    redirect_state: dict = field(default_factory=dict, repr=False)
    watch_mode_state: int = -1
    watch_mode_acks: list = field(default_factory=list, repr=False)
    watch_mode_peer_state: int = -1
    watch_mode_events: list = field(default_factory=list, repr=False)
    roaming_info: dict = field(default_factory=dict, repr=False)
    migration_stage: str = "idle"
    migration_info: dict = field(default_factory=dict, repr=False)
    migration_events: list = field(default_factory=list, repr=False)
    clipboard_file_list: dict = field(default_factory=dict, repr=False)
    standard_draw_messages: int = 0
    standard_draw_errors: list = field(default_factory=list, repr=False)
    smartcard_rx: list = field(default_factory=list, repr=False)
    port_channels: dict = field(default_factory=dict, repr=False)
    port_rx_bytes: int = 0
    ice_protocol_info: dict = field(default_factory=dict, repr=False)
    agent_replies: list = field(default_factory=list, repr=False)
    server_heartbeat_requests: int = 0
    server_disconnect_sent: bool = False
    channel_rx_counts: dict = field(default_factory=dict, repr=False)
    _channel_serial: dict = field(default_factory=dict, repr=False)
    _last_agent_resend: float = field(default=0.0, repr=False)

    def __post_init__(self) -> None:
        self.profile = resolve_profile(self.profile_name)

    def _transport_failure(self) -> str:
        sock = self._ssl
        telemetry = getattr(sock, "telemetry", None)
        if (isinstance(telemetry, dict) and telemetry.get("stream_desync")) or self._tls_telemetry.get("stream_desync"):
            return "TLS record stream desynchronized"
        return sock.failure if isinstance(sock, _TeeRecvSocket) else ""

    def status(self) -> dict[str, Any]:
        end_at = time.time() if self.connected else self.close_at
        uptime = max(0, int(end_at - self.session_connected_at)) if self.session_connected_at else 0
        tls_telemetry: dict[str, Any] = {}
        if isinstance(self._tls_telemetry, dict):
            tls_telemetry.update(self._tls_telemetry)
        live_telemetry = getattr(self._ssl, "telemetry", None) if self._ssl is not None else None
        if isinstance(live_telemetry, dict):
            tls_telemetry.update(live_telemetry)
            self._tls_telemetry = dict(tls_telemetry)
        connected = self.connected and not self._transport_failure()
        return {
            "connected": connected,
            "auth_stage": self.auth_stage,
            "ag": f"{self.ag_ip}:{self.ag_port}",
            "vmid": self.vmid,
            "ice_port": self.ice_port,
            "dest_host": self.dest_host,
            "dest_port": self.dest_port,
            "has_guest_user": bool(self.guest_user),
            "has_guest_password": bool(self.guest_password),
            "uptime_sec": int(time.time() - self.started_at) if self.started_at else 0,
            "last_error": self.last_error,
            "client_key": self.client_key,
            "server_key": self.server_key,
            "aes_flag": self.aes_flag,
            "step2_code": self.step2_code,
            "tls": bool(self._ssl),
            "ice_sent": self.ice_sent,
            "tls_app_rx": self.tls_app_rx,
            "tls_app_tx": self.tls_app_tx,
            "tls_key_updates_in": int(getattr(self._ssl, "key_updates_received", 0) or 0),
            "tls_key_updates_out": int(getattr(self._ssl, "key_updates_sent", 0) or 0),
            "tls_app_records_rx": int(tls_telemetry.get("app_records_rx", 0) or 0),
            "tls_app_records_tx": int(tls_telemetry.get("app_records_tx", 0) or 0),
            "tls_last_record_seq": int(tls_telemetry.get("last_record_seq", 0) or 0),
            "tls_last_record_len": int(tls_telemetry.get("last_record_len", 0) or 0),
            "tls_last_record_inner_type": int(tls_telemetry.get("last_record_inner_type", -1) or -1),
            "tls_recent_records": list(tls_telemetry.get("recent_records", []))[-32:],
            "tls_post_handshake_types": list(tls_telemetry.get("post_handshake_types", []))[-32:],
            "tls_hs_buf_len": int(tls_telemetry.get("hs_buf_len", 0) or 0),
            "tls_server_app_seq_now": int(tls_telemetry.get("server_app_seq_now", 0) or 0),
            "tls_stream_desync": bool(tls_telemetry.get("stream_desync", False)),
            "tls_partial_record_timeouts": int(tls_telemetry.get("partial_record_timeouts", 0)),
            "tls_next_key_seq0_decrypts": bool(tls_telemetry.get("next_key_seq0_decrypts", False)),
            "tls_same_key_prev_seq_decrypts": bool(tls_telemetry.get("same_key_prev_seq_decrypts", False)),
            "tls_same_key_next_seq_decrypts": bool(tls_telemetry.get("same_key_next_seq_decrypts", False)),
            "tls_server_hello_seen": bool(self.tls_server_hello_seen),
            "tls_error_kind": str(self.tls_error_kind or ""),
            "tls_handshake_ms": int(self.tls_handshake_ms or 0),
            "datapath_unavailable": bool(self.upstream_data_plane_unavailable()),
            "hold_ticks": self.hold_ticks,
            "hold_heartbeats": self.hold_heartbeats,
            "hold_last_tx_age_sec": int(max(0.0, time.time() - self.hold_last_tx_at)) if self.hold_last_tx_at else 0,
            "session_uptime_sec": uptime,
            "close_reason": str(self.close_reason or ""),
            "close_at": float(self.close_at or 0.0),
            "server_disconnect_sent": bool(getattr(self, "server_disconnect_sent", False)),
            "aux_connected": self.aux_connected,
            "proxy_mode": self.proxy_mode,
            "main_linked": bool(getattr(self, "main_linked", False)),
            "ticket_ok": bool(getattr(self, "ticket_ok", False)),
            "main_init_seen": bool(getattr(self, "main_init_seen", False)),
            "agent_logon_sent": bool(getattr(self, "agent_logon_sent", False)),
            "agent_logon_body_len": getattr(self, "agent_logon_body_len", None),
            "agent_logon_rsa": bool(getattr(self, "agent_logon_rsa", False)),
            "agent_logon_sent_types": list(getattr(self, "agent_logon_sent_types", None) or []),
            "agent_logon_state": getattr(self, "agent_logon_state", None),
            "agent_logon_resends": int(getattr(self, "agent_logon_resends", 0) or 0),
            "agent_rx_types": list(getattr(self, "agent_rx_types", None) or [])[-20:],
            "agent_rx_vtypes": list(getattr(self, "agent_rx_vtypes", None) or [])[-40:],
            "channels_list_seen": bool(getattr(self, "channels_list_seen", False)),
            "display_mode": {
                "width": int(getattr(self, "display_width", 0) or 0),
                "height": int(getattr(self, "display_height", 0) or 0),
                "bits": int(getattr(self, "display_bits", 0) or 0),
            },
            "display_frames": int(getattr(self, "display_frames", 0) or 0),
            "display_video_bytes": int(getattr(self, "display_video_bytes", 0) or 0),
            "display_streams": list((getattr(self, "display_streams", {}) or {}).values()),
            "display_video_packets": len(getattr(self, "display_video_packets", []) or []),
            "cursor": {
                "x": int(getattr(self, "cursor_x", 0) or 0),
                "y": int(getattr(self, "cursor_y", 0) or 0),
                "visible": bool(getattr(self, "cursor_visible", False)),
                "width": int(getattr(self, "cursor_width", 0) or 0),
                "height": int(getattr(self, "cursor_height", 0) or 0),
                "type": int(getattr(self, "cursor_type", 0) or 0),
                "hot_x": int(getattr(self, "cursor_hot_x", 0) or 0),
                "hot_y": int(getattr(self, "cursor_hot_y", 0) or 0),
                "image_len": len(getattr(self, "cursor_image", b"") or b"") if getattr(self, "cursor_image", None) else 0,
            },
            "input_modifiers": int(getattr(self, "input_modifiers", 0) or 0),
            "mouse_motion_acks": int(getattr(self, "mouse_motion_acks", 0) or 0),
            "audio_bytes": int(getattr(self, "audio_bytes", 0) or 0),
            "audio_packets": int(getattr(self, "audio_packets", 0) or 0),
            "audio_mode": dict(getattr(self, "audio_mode", {}) or {}),
            "audio_start": dict(getattr(self, "audio_start", {}) or {}),
            "audio_payload_len": len(getattr(self, "audio_payload", b"") or b""),
            "audio_volume": list(getattr(self, "audio_volume", []) or []),
            "audio_mute": bool(getattr(self, "audio_mute", False)),
            "audio_latency_ms": int(getattr(self, "audio_latency_ms", 0) or 0),
            "record_packets": int(getattr(self, "record_packets", 0) or 0),
            "record_start": dict(getattr(self, "record_start", {}) or {}),
            "file_xfer_tasks": len(getattr(self, "file_xfer_tasks", {}) or {}),
            "file_xfer_statuses": list(getattr(self, "file_xfer_statuses", []) or [])[-16:],
            "file_xfer_incoming": [
                {"id": int(k), "size": int((v or {}).get("size") or 0), "received": len((v or {}).get("data") or b"")}
                for k, v in (getattr(self, "file_xfer_incoming", {}) or {}).items()
            ],
            "file_xfer_bytes_out": int(getattr(self, "file_xfer_bytes_out", 0) or 0),
            "file_xfer_bytes_in": int(getattr(self, "file_xfer_bytes_in", 0) or 0),
            "clipboard_text_len": len(getattr(self, "clipboard_text", "") or ""),
            "clipboard_png_len": len(getattr(self, "clipboard_png", b"") or b"") if getattr(self, "clipboard_png", None) else 0,
            "clipboard_tiff_len": len(getattr(self, "clipboard_tiff", b"") or b"") if getattr(self, "clipboard_tiff", None) else 0,
            "clipboard_bmp_len": len(getattr(self, "clipboard_bmp", b"") or b"") if getattr(self, "clipboard_bmp", None) else 0,
            "remoteClipboardFormats": list(getattr(self, "remote_clipboard_formats", []) or []),
            "clipboard_offer_text_len": len(getattr(self, "clipboard_offer_text", "") or ""),
            "clipboard_offer_png_len": len(getattr(self, "clipboard_offer_png", b"") or b"") if getattr(self, "clipboard_offer_png", None) else 0,
            "remote_clipboard_types": list(getattr(self, "remote_clipboard_types", []) or []),
            "clipboard_requests": list(getattr(self, "clipboard_requests", []) or []),
            "clipboard_grab_count": len(getattr(self, "clipboard_grabs", []) or []),
            "agent_caps_words": list(getattr(self, "agent_caps_words", []) or []),
            "agent_message_counts": dict(getattr(self, "agent_message_counts", {}) or {}),
            "agent_last_message": dict(getattr(self, "agent_last_message", {}) or {}),
            "agent_replies": list(getattr(self, "agent_replies", []) or [])[-16:],
            "profile": self.profile.key,
            "profileClientType": self.profile.client_type,
            "profileClientVersion": self.profile.client_version,
            "serverMonitors": list(getattr(self, "server_monitors", []) or []),
            "displayMonitorConfig": dict(getattr(self, "display_monitor_config", {}) or {}),
            "displayConfig": dict(getattr(self, "display_config", {}) or {}),
            "displayNum": int(getattr(self, "display_num", 0) or 0),
            "dynamicScreenOn": int(getattr(self, "dynamic_screen_on", -1)),
            "displayQuality": int(getattr(self, "display_quality", 0) or 0),
            "displayQualityLevel": int(getattr(self, "display_quality_level", 0) or 0),
            "displayFps": int(getattr(self, "display_fps", 0) or 0),
            "serverDisplayQuality": int(getattr(self, "server_display_quality", -1)),
            "serverDisplayMode": int(getattr(self, "server_display_mode", -1)),
            "serverDisplayFps": int(getattr(self, "server_display_fps", 0) or 0),
            "displayPingCount": len(getattr(self, "display_pings", []) or []),
            "displayPings": list(getattr(self, "display_pings", []) or [])[-8:],
            "dpiScaling": dict(getattr(self, "dpi_scaling", {}) or {}),
            "terminalInfo": dict(getattr(self, "terminal_info", {}) or {}),
            "commonInfo": dict(getattr(self, "common_info", {}) or {}),
            "alarmInfo": dict(getattr(self, "alarm_info", {}) or {}),
            "inputRedirectState": int(getattr(self, "input_redirect_state", -1)),
            "usbRedirectState": int(getattr(self, "usb_redirect_state", -1)),
            "vmLocked": int(getattr(self, "vm_locked", -1)),
            "networkStatus": int(getattr(self, "network_status", -1)),
            "redirectState": dict(getattr(self, "redirect_state", {}) or {}),
            "watchModeState": int(getattr(self, "watch_mode_state", -1)),
            "watchModeAcks": list(getattr(self, "watch_mode_acks", []) or [])[-8:],
            "watchModePeerState": int(getattr(self, "watch_mode_peer_state", -1)),
            "watchModeEvents": list(getattr(self, "watch_mode_events", []) or [])[-8:],
            "roamingInfo": {
                k: (v.hex() if isinstance(v, (bytes, bytearray)) else v)
                for k, v in (getattr(self, "roaming_info", {}) or {}).items()
                if k != "fields"
            },
            "migrationStage": str(getattr(self, "migration_stage", "idle")),
            "migrationInfo": dict(getattr(self, "migration_info", {}) or {}),
            "migrationEvents": list(getattr(self, "migration_events", []) or [])[-16:],
            "clipboardFileList": dict(getattr(self, "clipboard_file_list", {}) or {}),
            "standardDrawMessages": int(getattr(self, "standard_draw_messages", 0) or 0),
            "standardDrawErrors": list(getattr(self, "standard_draw_errors", []) or [])[-8:],
            "smartcardMessages": len(getattr(self, "smartcard_rx", []) or []),
            "smartcardLast": dict((getattr(self, "smartcard_rx", []) or [{}])[-1]),
            "portChannels": dict(getattr(self, "port_channels", {}) or {}),
            "portRxBytes": int(getattr(self, "port_rx_bytes", 0) or 0),
            "iceProtocolInfo": {
                k: (v.hex() if isinstance(v, (bytes, bytearray)) else v)
                for k, v in (getattr(self, "ice_protocol_info", {}) or {}).items()
            },
            "serverHeartbeatRequests": int(getattr(self, "server_heartbeat_requests", 0) or 0),
            "serverDisconnectSent": bool(getattr(self, "server_disconnect_sent", False)),
            "channel_rx_counts": dict(getattr(self, "channel_rx_counts", {}) or {}),
            "mouse_mode_sent": getattr(self, "mouse_mode_sent", None),
            "client_uuid_sent": bool(getattr(self, "client_uuid_sent", False)),
            "secondary_channels": list(getattr(self, "secondary_channels", None) or [])[:6],
            "channelsList": list(getattr(self, "channels_list", None) or []),
            # Preserve 0: password path sends 0x52 body=0; "or 1" would hide it.
            "logon_type": int(getattr(self, "logon_type", 1) if getattr(self, "logon_type", None) is not None else 1),
            "auth_complete": bool(
                connected
                and self.ice_sent
                and self._ssl
                and (
                    getattr(self, "main_init_seen", False)
                    or getattr(self, "ticket_ok", False)
                    or getattr(self, "main_linked", False)
                )
            ),
        }

    def upstream_data_plane_unavailable(self) -> bool:
        """True only when CAG auth succeeded but the guest sent no TLS hello.

        ``step2=200`` and ``ice_sent`` prove the local protocol reached the
        correct CAG data-plane stage.  A TLS EOF/timeout before ServerHello is
        therefore an upstream guest/CAG-to-guest fault, not a local cipher or
        record-layer fault.
        """
        if int(self.step2_code or 0) != 200 or not self.ice_sent:
            return False
        if self._ssl is not None or self.tls_server_hello_seen or self._tls_telemetry.get("stream_desync"):
            return False
        kind = str(self.tls_error_kind or "")
        return kind.endswith("_before_server_hello") or kind in {"peer_closed", "timeout", "tls_timeout"}

    def connect(self, timeout: float = 12.0) -> dict[str, Any]:
        with self._lock:
            self.close_unlocked()
            self._stop.clear()
            self.auth_stage = "preprobe"
            if os.environ.get("YD_ENABLE_PREPROBE", "1") == "1":
                try:
                    self._preprobe = preprobe_cag_session(
                        self.ag_ip,
                        int(self.ag_port),
                        dest_host=self.dest_host,
                        dest_port=int(self.dest_port or 5100),
                        spice_key=self.spice_key,
                        guest_user=self.guest_user,
                        guest_password=self.guest_password,
                        vmid=self.vmid,
                        timeout=min(8.0, timeout),
                    )
                except Exception as exc:
                    self._preprobe = {"ok": False, "error": str(exc)}
            self.auth_stage = "tcp"
            self.client_key = random.randint(1, 0x7FFFFFFF)
            self.step2_code = None
            self.ice_sent = False
            self.proxy_mode = False
            self.proxy_seq = 7
            self.main_linked = False
            self.ticket_ok = False
            self.main_init_seen = False
            self.agent_logon_sent = False
            self.server_disconnect_sent = False
            self.tls_app_rx = 0
            self.tls_app_tx = 0
            self.tls_server_hello_seen = False
            self.tls_error_kind = ""
            self.tls_handshake_ms = 0
            self._tls_telemetry = {}
            self._wire_plaintext = bytearray()
            self.hold_ticks = 0
            self.hold_heartbeats = 0
            self.hold_last_tx_at = 0.0
            self.session_connected_at = 0.0
            self.close_reason = ""
            self.close_at = 0.0
            raw = socket.create_connection((self.ag_ip, int(self.ag_port)), timeout=timeout)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._sock = raw

            self.auth_stage = "step1"
            step1 = build_cag_step1(self.client_key, msg_type=1)
            raw.sendall(step1)
            reply = _recv_exact(raw, 50, timeout=timeout)
            info = parse_cag_step1_reply(reply)
            self.server_key = info["server_key"]
            self.aes_flag = info["aes_flag"]

            self.auth_stage = "step2"
            step2 = build_cag_step2_passwd(
                client_key=self.client_key,
                server_key=self.server_key,
                aes_flag=self.aes_flag,
                spice_key=self.spice_key,
                guest_user=self.guest_user,
                guest_password=self.guest_password,
                dest_host=self.dest_host or "0.0.0.0",
                dest_port=int(self.dest_port or 5100),
                vmid=self.vmid,
            )
            if len(step2) != 0xDC:
                raise RuntimeError(f"step2 length {len(step2)} != 0xDC")
            raw.sendall(step2)
            step2_reply = _recv_step2_reply(raw, timeout=max(5.0, timeout / 2))
            s2 = parse_cag_step2_reply(step2_reply or b"")
            self.step2_code = s2.get("code")
            if not s2.get("ok"):
                self.last_error = f"step2 reply not ok: {s2}"
                if not step2_reply:
                    raise ConnectionError(f"step2 no reply after connect info, info={info}")
                # keep going only if we at least got a reply; TLS/ICE without 200 is useless
                raise ConnectionError(self.last_error)

            # Real device order from cag_full.pcap main session (46352):
            #   step2 200 -> 116B ice/proxy control -> TLS ClientHello -> APP data
            self.auth_stage = "ice_port"
            ice = int(self.ice_port or 0)
            ice_err = ""
            if ice:
                try:
                    raw.sendall(build_ice_port_msg(ice))
                    self.ice_sent = True
                except Exception as exc:
                    ice_err = str(exc)
                    self.last_error = f"ice pre-tls send failed: {exc}"
                    raise ConnectionError(self.last_error) from exc
            else:
                # still mark stage; some paths may not need ice, but real ice type requires it
                ice_err = "ice_port missing"

            self.auth_stage = "tls"
            # Real device ClientHello has no SNI/ALPN. Real pcap uses TLS1.3 (suites 0x1301/02/03 + key_share).
            # Prefer TLS auto (1.3 capable). Avoid forcing TLS1.2-only — that drops 0x13xx and gets EOF.
            tls_ok = False
            tls_err = ""
            ssock = None
            last_exc = None
            tls_started = time.monotonic()
            tls_telemetry: dict[str, Any] = {}
            try:
                tls_mode = (os.environ.get("YD_TLS_MODE") or "raw").strip().lower()
                if tls_mode in {"raw", "native_raw", "native_clienthello", "tls13_native"}:
                    from .tls13_client import TLS13Client

                    raw.settimeout(timeout)
                    ssock = TLS13Client(raw, timeout=timeout, telemetry=tls_telemetry)
                    self._tls_profile = "native:TLSv1.3"
                else:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    if tls_mode in {"tls12", "tls1_2", "legacy"}:
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                    elif tls_mode in {"minimal", "native", "native_like", "tls13_x25519"}:
                        # CAG's embedded TLS listener is happiest with the native
                        # client's compact TLS 1.3/X25519 ClientHello. OpenSSL 3.x
                        # otherwise advertises a very large post-quantum key share.
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
                        try:
                            ctx.set_ecdh_curve("X25519")
                        except Exception:
                            pass
                    else:
                        try:
                            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                        except Exception:
                            pass
                    # Match libspice cipher preference string when possible.
                    for ciph in (
                        "ALL:!aNULL:!ADH:!eNULL:!LOW:!EXP:!RC4+RSA:!MEDIUM:+HIGH:!RC4",
                        "DEFAULT:@SECLEVEL=0",
                    ):
                        try:
                            ctx.set_ciphers(ciph)
                            break
                        except Exception:
                            continue
                    raw.settimeout(timeout)
                    ssock = ctx.wrap_socket(raw, server_hostname=None, do_handshake_on_connect=True)
                    self._tls_profile = f"auto:{getattr(ssock, 'version', lambda: '')()}"
                def _tap(data: bytes) -> None:
                    self._wire_plaintext.extend(data)
                    if len(self._wire_plaintext) > 64 * 1024 * 1024:
                        del self._wire_plaintext[:32 * 1024 * 1024]
                ssock = _TeeRecvSocket(ssock, _tap)
                self._ssl = ssock
                self.tls_server_hello_seen = bool(tls_telemetry.get("server_hello_seen", True))
                self.tls_error_kind = ""
                self.tls_handshake_ms = int((time.monotonic() - tls_started) * 1000)
                self._tls_telemetry = dict(tls_telemetry)
                tls_ok = True
            except Exception as exc:
                last_exc = exc
                tls_err = str(exc)
                self._ssl = None
                self.tls_server_hello_seen = bool(tls_telemetry.get("server_hello_seen", False))
                self.tls_error_kind = str(tls_telemetry.get("error_kind") or "")
                self.tls_handshake_ms = int((time.monotonic() - tls_started) * 1000)
                self._tls_telemetry = dict(tls_telemetry)
                if self.upstream_data_plane_unavailable():
                    self.auth_stage = "datapath_unavailable"
                    self.last_error = (
                        "云电脑数据面不可达: CAG 认证已通过，但目标未返回 TLS ServerHello "
                        f"({self.tls_error_kind or 'no_server_hello'})"
                    )
                else:
                    self.last_error = f"tls failed after step2/ice: {tls_err}"
                raise ConnectionError(self.last_error) from last_exc

            # After TLS, real client sends Spice link then ticket; server replies with APP data.
            self.auth_stage = "spice_link"
            spice_err = ""
            spice_link_info: dict[str, Any] = {}
            ticket_sent = False
            try:
                ssock.settimeout(timeout)
                try:
                    ssock.settimeout(0.15)
                    early = ssock.recv(8192)
                    if early:
                        self.tls_app_rx += len(early)
                except Exception:
                    pass
                ssock.settimeout(timeout)

                force = (os.environ.get("YD_SPICE_LINK_VARIANT") or "auto").strip().lower()
                # auto: try realistic link variants; wrong ones close peer, so rotate quickly.
                serial_seed = (self.vmid or self.spice_key or "serial").encode("utf-8")
                import hashlib
                serial_bytes = hashlib.md5(serial_seed).digest()
                variants = {
                    "min": build_min_spice_link_mess(
                        connection_id=0, channel_type=1, channel_id=0, common_caps=[0x0B, 0x800], channel_caps=[]
                    ),
                    "min_caps": build_min_spice_link_mess(
                        connection_id=0, channel_type=1, channel_id=0, common_caps=[0x0B, 0x09], channel_caps=[0x0F]
                    ),
                    "cmss": build_spice_link_mess(
                        connection_id=0,
                        channel_type=1,
                        channel_id=0,
                        common_caps=[0x0B, 0x800],
                        channel_caps=[],
                        spice_key=self.spice_key,
                        vmid=self.vmid,
                        password_token=(self.spice_key or "").encode("utf-8"),
                        serial=serial_bytes,
                        client_type=1,
                    ),
                    "cmss_caps": build_spice_link_mess(
                        connection_id=0,
                        channel_type=1,
                        channel_id=0,
                        common_caps=[0x0B, 0x09],
                        channel_caps=[0x0F],
                        spice_key=self.spice_key,
                        vmid=self.vmid,
                        password_token=(self.spice_key or "").encode("utf-8"),
                        serial=serial_bytes,
                        client_type=1,
                    ),
                }
                def _frame(payload: bytes, flag: int = 0) -> bytes:
                    out = bytearray(4 + len(payload))
                    out[0] = 0x0A
                    out[1] = flag & 0xFF
                    struct.pack_into("<H", out, 2, len(payload) & 0xFFFF)
                    out[4:] = payload
                    return bytes(out)

                if force in ("", "none", "0", "off", "hold"):
                    order = []
                elif force in ("auto", "try", "1", "on"):
                    # Prefer CMSS framed path from spice_channel_flush_wire when priv+1388 != 0.
                    order = ["proxy_bootstrap", "1a_serial", "1a", "framed_cmss", "cmss"]
                else:
                    order = [force]

                variants["1a"] = build_tls_proxy_1a(seq=1, serial=None)
                variants["1a_serial"] = build_tls_proxy_1a(seq=1, serial=serial_bytes)
                variants["1a_seq7"] = build_tls_proxy_1a(seq=7, serial=serial_bytes)
                spice_link_info = {"ok": False, "variant": force or "hold", "attempts": []}
                for link_name in order:
                    try:
                        if link_name == "proxy_bootstrap":
                            # Main TLS may reuse the same 1a/0a control plane as aux (pcap 48842).
                            frames = []
                            frames.append(build_tls_proxy_1a(seq=7, serial=serial_bytes))
                            f540 = bytearray(540)
                            f540[0] = 0x0A
                            f540[1] = 7
                            struct.pack_into("<I", f540, 2, 536)
                            struct.pack_into("<I", f540, 12, 0x14)
                            f540[532] = 1
                            frames.append(bytes(f540))
                            mobile = getattr(self, "mobile", "") or os.environ.get("YD_MOBILE") or ""
                            if mobile:
                                frames.append(build_tls_proxy_1a(seq=8, serial=serial_bytes))
                                f2 = bytearray(1692)
                                f2[0] = 0x0A
                                f2[1] = 8
                                struct.pack_into("<I", f2, 2, 1688)
                                struct.pack_into("<I", f2, 12, 0x12)
                                mb = mobile.encode("utf-8")[:32]
                                f2[20:20 + len(mb)] = mb
                                f2[532] = 1
                                f2[542] = 1
                                frames.append(bytes(f2))
                            tx = 0
                            ssock.settimeout(timeout)
                            for fr in frames:
                                ssock.sendall(fr)
                                tx += len(fr)
                                self.tls_app_tx += len(fr)
                                time.sleep(0.03)
                            # continue control plane like realtime aux after phone frame
                            for seq, kind in ((9, 0x12), (10, 0x14), (11, 0x32)):
                                fr1 = build_tls_proxy_1a(seq=seq, serial=serial_bytes)
                                ssock.sendall(fr1); tx += len(fr1); self.tls_app_tx += len(fr1)
                                if kind == 0x12:
                                    f2 = bytearray(1692)
                                    f2[0]=0x0A; f2[1]=seq & 0xFF
                                    struct.pack_into("<I", f2, 2, 1688)
                                    struct.pack_into("<I", f2, 12, 0x12)
                                    f2[532]=1; f2[542]=1
                                    ssock.sendall(bytes(f2)); tx += len(f2); self.tls_app_tx += len(f2)
                                elif kind == 0x14:
                                    f540=bytearray(540); f540[0]=0x0A; f540[1]=seq & 0xFF
                                    struct.pack_into("<I", f540, 2, 536); struct.pack_into("<I", f540, 12, 0x14); f540[532]=1
                                    ssock.sendall(bytes(f540)); tx += len(f540); self.tls_app_tx += len(f540)
                                else:
                                    f3=bytearray(532); f3[0]=0x0A; f3[1]=seq & 0xFF
                                    struct.pack_into("<I", f3, 2, 0x000210); # loose
                                    struct.pack_into("<I", f3, 2, 528)
                                    struct.pack_into("<I", f3, 12, 0x32)
                                    mobile = getattr(self, "mobile", "") or os.environ.get("YD_MOBILE") or ""
                                    mb=(mobile or "").encode()[:32]
                                    f3[20:20+len(mb)] = mb
                                    ssock.sendall(bytes(f3)); tx += len(f3); self.tls_app_tx += len(f3)
                                time.sleep(0.03)
                            self.proxy_seq = 11
                            reply_buf = bytearray()
                            ssock.settimeout(2.5)
                            deadline = time.time() + 2.5
                            while time.time() < deadline:
                                try:
                                    chunk = ssock.recv(16384)
                                except socket.timeout:
                                    break
                                except Exception:
                                    break
                                if not chunk:
                                    break
                                reply_buf.extend(chunk)
                                self.tls_app_rx += len(chunk)
                                # keep reading while data flows
                                ssock.settimeout(0.4)
                            attempt = {
                                "variant": link_name,
                                "tx_len": tx,
                                "rx_len": len(reply_buf),
                                "rx_head": bytes(reply_buf[:32]).hex(),
                            }
                            spice_link_info["attempts"].append(attempt)
                            if reply_buf:
                                self.proxy_mode = True
                                self.proxy_seq = max(12, int(self.proxy_seq or 11))
                                spice_link_info = {
                                    "ok": True,
                                    "variant": "proxy_bootstrap",
                                    "tx_len": tx,
                                    "rx_len": len(reply_buf),
                                    "rx_head": bytes(reply_buf[:32]).hex(),
                                    "attempts": spice_link_info.get("attempts", []),
                                }
                                # Continue to main-channel tunnel add-link + REDQ/ticket.
                                try:
                                    self.auth_stage = "main_tunnel"
                                    add_pkt = build_tunnel_add_link(
                                        dest_host=self.dest_host,
                                        dest_port=int(self.dest_port or 5100),
                                        proxy_port=int(self.ice_port or 0),
                                        serial=serial_bytes,
                                        channel_type=1,
                                        channel_id=0,
                                        frame_seq=1,
                                    )
                                    ssock.sendall(add_pkt)
                                    self.tls_app_tx += len(add_pkt)
                                    time.sleep(0.05)
                                    # drain optional ack
                                    try:
                                        ssock.settimeout(0.4)
                                        drain = ssock.recv(8192)
                                        if drain:
                                            self.tls_app_rx += len(drain)
                                    except Exception:
                                        pass

                                    # Native main link: zero common caps and one channel cap 0x3e900.
                                    # Env YD_LINK_CAPS overrides the channel-cap list.
                                    _caps_default = ",".join(hex(int(x)) for x in self.profile.link_caps)
                                    _caps_env = os.environ.get("YD_LINK_CAPS", _caps_default).strip()
                                    try:
                                        link_caps = [int(x, 0) for x in _caps_env.split(",") if x.strip()]
                                    except Exception:
                                        link_caps = [0x3E900]
                                    main_link = build_spice_link_mess(
                                        connection_id=0,
                                        channel_type=1,
                                        channel_id=0,
                                        common_caps=[],
                                        channel_caps=link_caps,
                                        spice_key=self.spice_key,
                                        vmid=self.vmid,
                                        password_token=(self.spice_key or "").encode("utf-8"),
                                        serial=serial_bytes,
                                        client_type=0,
                                    )
                                    redq_pkt = build_proxy_u16_frame(0x0A, 1, main_link)
                                    ssock.settimeout(timeout)
                                    ssock.sendall(redq_pkt)
                                    self.tls_app_tx += len(redq_pkt)

                                    reply2 = bytearray()
                                    ssock.settimeout(2.8)
                                    deadline2 = time.time() + 2.8
                                    while time.time() < deadline2:
                                        try:
                                            chunk = ssock.recv(16384)
                                        except socket.timeout:
                                            break
                                        except Exception:
                                            break
                                        if not chunk:
                                            break
                                        reply2.extend(chunk)
                                        self.tls_app_rx += len(chunk)
                                        ssock.settimeout(0.45)
                                        if b"REDQ" in reply2 and len(reply2) >= 32:
                                            # RSA2048 reply is ~342B framed; drain a few more slices.
                                            for _ in range(4):
                                                ssock.settimeout(0.35)
                                                try:
                                                    more = ssock.recv(16384)
                                                    if not more:
                                                        break
                                                    reply2.extend(more)
                                                    self.tls_app_rx += len(more)
                                                except Exception:
                                                    break
                                            break

                                    spice_link_info["main_add_tx"] = len(add_pkt)
                                    spice_link_info["main_redq_tx"] = len(redq_pkt)
                                    spice_link_info["main_rx_len"] = len(reply2)
                                    spice_link_info["main_rx_head"] = bytes(reply2[:48]).hex()

                                    redq_off = bytes(reply2).find(b"REDQ")
                                    main_parsed = {"ok": False, "reason": "no REDQ"}
                                    link_payload = b""
                                    if redq_off >= 0:
                                        # framed as 0a|seq|u16len|REDQ...
                                        if redq_off >= 4:
                                            ln = struct.unpack_from("<H", reply2, redq_off - 2)[0]
                                            link_payload = bytes(reply2[redq_off : redq_off + ln]) if ln else bytes(reply2[redq_off:])
                                        else:
                                            link_payload = bytes(reply2[redq_off:])
                                        main_parsed = parse_spice_link_reply(link_payload)
                                    spice_link_info["main_parsed"] = {
                                        k: v
                                        for k, v in main_parsed.items()
                                        if k not in ("pub_der", "agent_pub_der")
                                    }
                                    if main_parsed.get("ok") and main_parsed.get("error_code") == 0:
                                        # If server returned only 1024-bit key, retry once with explicit multi-word RSA2048 caps.
                                        # IMPORTANT: same-tunnel REDQ retry often kills the working main link
                                        # (ticket_ok/main_init lost). Only enable when explicitly requested.
                                        if (
                                            os.environ.get("YD_RSA_RETRY", "0") == "1"
                                            and int(main_parsed.get("pub_bits") or 0) < 2000
                                            and not main_parsed.get("size_ge_13a")
                                        ):
                                            try:
                                                spice_link_info["rsa_retry_attempts"] = []
                                                for rcaps in (
                                                    [0x0B, 0x800],
                                                    [0x0B, 0x800, 0x2000],
                                                    [0x0B, 0x800, 0x2000, 0x4000],
                                                    [0x0B, 0x09, 0x800],
                                                ):
                                                    cmss_rsa = build_spice_link_mess(
                                                        connection_id=0,
                                                        channel_type=1,
                                                        channel_id=0,
                                                        common_caps=rcaps,
                                                        channel_caps=[],
                                                        spice_key=self.spice_key,
                                                        vmid=self.vmid,
                                                        password_token=(self.spice_key or "").encode("utf-8"),
                                                        serial=serial_bytes,
                                                        client_type=1,
                                                    )
                                                    redq2 = build_proxy_u16_frame(0x0A, 1, cmss_rsa)
                                                    ssock.sendall(redq2)
                                                    self.tls_app_tx += len(redq2)
                                                    reply_rsa = bytearray()
                                                    ssock.settimeout(2.0)
                                                    end_rsa = time.time() + 2.0
                                                    while time.time() < end_rsa:
                                                        try:
                                                            chunk = ssock.recv(16384)
                                                        except socket.timeout:
                                                            break
                                                        except Exception:
                                                            break
                                                        if not chunk:
                                                            break
                                                        reply_rsa.extend(chunk)
                                                        self.tls_app_rx += len(chunk)
                                                        ssock.settimeout(0.35)
                                                        if b"REDQ" in reply_rsa and len(reply_rsa) >= 32:
                                                            for _ in range(3):
                                                                try:
                                                                    more = ssock.recv(16384)
                                                                    if not more:
                                                                        break
                                                                    reply_rsa.extend(more)
                                                                    self.tls_app_rx += len(more)
                                                                except Exception:
                                                                    break
                                                            break
                                                    roff = bytes(reply_rsa).find(b"REDQ")
                                                    rparsed = {}
                                                    rpayload = b""
                                                    if roff >= 4:
                                                        rln = struct.unpack_from("<H", reply_rsa, roff - 2)[0]
                                                        rpayload = bytes(reply_rsa[roff:roff + rln]) if rln else bytes(reply_rsa[roff:])
                                                        rparsed = parse_spice_link_reply(rpayload)
                                                    att = {
                                                        "caps": rcaps,
                                                        "rx_len": len(reply_rsa),
                                                        **{k: rparsed.get(k) for k in ("ok", "size", "error_code", "pub_bits", "size_ge_13a", "agent_pub_der_len")},
                                                    }
                                                    spice_link_info["rsa_retry_attempts"].append(att)
                                                    spice_link_info["rsa_retry"] = att
                                                    if rparsed.get("ok") and rparsed.get("error_code") == 0 and (int(rparsed.get("pub_bits") or 0) >= 2000 or rparsed.get("size_ge_13a")):
                                                        main_parsed = rparsed
                                                        link_payload = rpayload
                                                        reply2 = reply_rsa
                                                        break
                                            except Exception as _rsa_exc:
                                                spice_link_info["rsa_retry_error"] = str(_rsa_exc)
                                        self.main_linked = True
                                        spice_link_info["variant"] = "proxy_main_tunnel"
                                        spice_link_info["ok"] = True
                                        pub_der = main_parsed.get("pub_der")
                                        agent_pub_der = main_parsed.get("agent_pub_der") or None
                                        if not pub_der and link_payload:
                                            body = link_payload[16 : 16 + int(main_parsed.get("size") or 0)]
                                            pub_der = extract_der_public_key(body[4:] if len(body) > 4 else b"")
                                        if not agent_pub_der and link_payload:
                                            body = link_payload[16 : 16 + int(main_parsed.get("size") or 0)]
                                            if int(main_parsed.get("size") or 0) >= 0x13A and len(body) >= 4 + 0x126:
                                                raw294 = bytes(body[4:4 + 0x126])
                                                agent_pub_der = extract_der_public_key(raw294) or (
                                                    raw294 if raw294[:1] == b"0" else None
                                                )
                                        spice_link_info["pub_bits"] = main_parsed.get("pub_bits")
                                        spice_link_info["size_ge_13a"] = bool(main_parsed.get("size_ge_13a"))
                                        spice_link_info["agent_pub_der_len"] = len(agent_pub_der) if agent_pub_der else 0
                                        if os.environ.get("YD_TICKET_MODE", "zero128").lower() in ("rsa", "encrypt"):
                                            ticket = build_spice_ticket(self.spice_key or "", pub_der=pub_der)
                                        else:
                                            # Native CMSS proxy capture uses a 128-byte placeholder
                                            # ticket.  CAG auth already came from step2.
                                            ticket = bytes(128)
                                        ticket_pkt = build_proxy_u16_frame(0x0A, 1, ticket)
                                        try:
                                            ssock.sendall(ticket_pkt)
                                            self.tls_app_tx += len(ticket_pkt)
                                            ticket_sent = True
                                            spice_link_info["ticket_tx"] = len(ticket_pkt)
                                            ssock.settimeout(2.5)
                                            tbuf = bytearray()
                                            t_end = time.time() + 4.0
                                            saw_main_init = False
                                            while time.time() < t_end:
                                                try:
                                                    chunk = ssock.recv(16384)
                                                except socket.timeout:
                                                    if saw_main_init:
                                                        break
                                                    continue
                                                except Exception:
                                                    break
                                                if not chunk:
                                                    if saw_main_init:
                                                        break
                                                    continue
                                                tbuf.extend(chunk)
                                                self.tls_app_rx += len(chunk)
                                                # detect MAIN_INIT early
                                                i = 0
                                                tb = bytes(tbuf)
                                                while i + 14 <= len(tb):
                                                    if tb[i] == 0x0A:
                                                        ln = struct.unpack_from("<H", tb, i + 2)[0]
                                                        body = tb[i + 4 : i + 4 + ln]
                                                        if 0 < ln < 100000 and len(body) >= 14:
                                                            typ = struct.unpack_from("<H", body, 8)[0]
                                                            if typ in (0x67, 103):
                                                                saw_main_init = True
                                                                self.main_init_seen = True
                                                            i += 4 + ln
                                                            continue
                                                    i += 1
                                                ssock.settimeout(0.45 if not saw_main_init else 0.35)
                                            spice_link_info["ticket_rx"] = len(tbuf)
                                            spice_link_info["ticket_rx_head"] = bytes(tbuf[:48]).hex()
                                            # SPICE_MSG_MAIN_INIT type=0x67 appears after successful ticket
                                                                                        # robust scan for spice mini-header type 0x0067
                                            i = 0
                                            tb = bytes(tbuf)
                                            while i + 14 <= len(tb):
                                                if tb[i] == 0x0A:
                                                    ln = struct.unpack_from("<H", tb, i + 2)[0]
                                                    body = tb[i + 4 : i + 4 + ln]
                                                    if len(body) >= 14:
                                                        typ = struct.unpack_from("<H", body, 8)[0]
                                                        if typ == 0x67:
                                                            self.main_init_seen = True
                                                            break
                                                    i += 4 + ln if 0 < ln < 10000 else 1
                                                else:
                                                    i += 1
                                            if len(tbuf) > 0:
                                                self.ticket_ok = True
                                                spice_link_info["ticket_ok"] = True
                                            if self.main_init_seen:
                                                spice_link_info["main_init"] = True
                                            # Guest/agent logon after MAIN_INIT.
                                            # MAIN_INIT already carries agent_connected + agent_tokens.
                                            # Each SPICE_MSGC_MAIN_AGENT_DATA consumes 1 token; server
                                            # replenishes via SPICE_MSG_MAIN_AGENT_TOKEN (110).
                                            try:
                                                auth = encode_guest_auth_for_agent(self.spice_key, self.guest_user, self.guest_password)
                                                use_agent_pub = agent_pub_der if isinstance(agent_pub_der, (bytes, bytearray)) else None
                                                if not use_agent_pub and isinstance(pub_der, (bytes, bytearray)) and len(pub_der) >= 250:
                                                    use_agent_pub = bytes(pub_der)
                                                self._agent_pub_der = use_agent_pub

                                                def _scan_proxy_spice(buf: bytes):
                                                    return scan_proxy_spice_frames(buf)

                                                def _parse_main_init(payload: bytes) -> dict[str, int]:
                                                    """Parse SpiceMsgMainInit from payload.

                                                    CMSS server MAIN_INIT often has an 8-byte prefix (sub_list/pad)
                                                    before the classic 8 x u32le fields. Choose the best alignment.
                                                    """
                                                    keys = [
                                                        "session_id",
                                                        "display_channels_hint",
                                                        "supported_mouse_modes",
                                                        "current_mouse_mode",
                                                        "agent_connected",
                                                        "agent_tokens",
                                                        "multi_media_time",
                                                        "ram_hint",
                                                    ]
                                                    best = {k: 0 for k in keys}
                                                    best_score = -10**9
                                                    best_off = 0
                                                    for off in (0, 1, 2, 4, 8, 12):
                                                        if len(payload) < off + 32:
                                                            continue
                                                        vals = struct.unpack_from("<8I", payload, off)
                                                        cand = {k: int(vals[i]) for i, k in enumerate(keys)}
                                                        score = 0
                                                        # agent_connected should be 0/1
                                                        if cand["agent_connected"] in (0, 1):
                                                            score += 5
                                                        else:
                                                            score -= 5
                                                        # mouse modes small bitmasks
                                                        if 0 < cand["supported_mouse_modes"] <= 7:
                                                            score += 3
                                                        if 0 < cand["current_mouse_mode"] <= 7:
                                                            score += 3
                                                        # Prefer exact classic signature modes=3,current=2
                                                        if cand["supported_mouse_modes"] == 3 and cand["current_mouse_mode"] == 2:
                                                            score += 6
                                                        # tokens: CMSS often reports 600; also accept paced small values
                                                        if 1 <= cand["agent_tokens"] <= 64:
                                                            score += 4
                                                        elif 64 < cand["agent_tokens"] <= 4096:
                                                            score += 5
                                                        elif cand["agent_tokens"] == 0:
                                                            score += 1
                                                        else:
                                                            score -= 4
                                                        # display channel hint usually small
                                                        if cand["display_channels_hint"] <= 16:
                                                            score += 2
                                                        # CMSS 1-byte pad before classic fields is very common
                                                        if off == 1:
                                                            score += 2
                                                        if score > best_score:
                                                            best_score = score
                                                            best = cand
                                                            best_off = off
                                                    best["_parse_off"] = best_off
                                                    best["_parse_score"] = best_score
                                                    return best

                                                head = bytes(tbuf)
                                                msgs, max_ser = _scan_proxy_spice(head)
                                                # Client and server keep independent SpiceDataHeader serials.
                                                # Deriving the client serial from server messages shifts every
                                                # outbound MAIN message and makes CMSS silently ignore them.
                                                cser = int(os.environ.get("YD_CLIENT_SERIAL_START", "1") or 1)
                                                main_init = {}
                                                for m in msgs:
                                                    if m["typ"] in (0x67, 103):  # SPICE_MSG_MAIN_INIT
                                                        main_init = _parse_main_init(m["payload"])
                                                        spice_link_info["main_init_payload_head"] = m["payload"][:64].hex()
                                                        spice_link_info["main_init_payload_len"] = len(m["payload"])
                                                # CMSS MAIN_INIT alignment: prefer parse where tokens in 1..16 and mouse modes small.
                                                # Fallback: scan payload for pattern modes=3, current=2, connected=1, tokens=N
                                                # MAIN_INIT parse: scan raw buffer for classic field signature.
                                                # Observed CMSS wire: ... 03 00 00 00  02 00 00 00  01 00 00 00  <tokens u32>
                                                # i.e. mouse_modes=3, current=2, agent_connected=1, agent_tokens=N
                                                agent_connected = False
                                                agent_tokens = 1
                                                main_init = dict(main_init or {})
                                                raw_all = bytes(head)
                                                # Classic MAIN_INIT field run: modes=3,current=2,connected=0/1,tokens=N
                                                # CMSS payload is often 1-byte padded, so search unaligned.
                                                sig_bytes = struct.pack("<3I", 3, 2, 1)
                                                sig = None
                                                blobs = [raw_all]
                                                for m2 in msgs:
                                                    if m2.get("typ") in (0x67, 103):
                                                        pl = m2.get("payload") or b""
                                                        blobs.insert(0, pl)
                                                        for pad in range(1, 4):
                                                            if len(pl) > pad:
                                                                blobs.insert(0, pl[pad:])
                                                for blob in blobs:
                                                    if len(blob) < 16:
                                                        continue
                                                    idx = blob.find(sig_bytes)
                                                    if idx >= 0 and idx + 16 <= len(blob):
                                                        a, b, c, d = struct.unpack_from("<4I", blob, idx)
                                                        if a == 3 and b == 2 and c in (0, 1) and 1 <= int(d) <= 100000:
                                                            agent_connected = bool(c)
                                                            # Full logon needs >=5 AGENT_DATA credits.
                                                            agent_tokens = max(8, min(int(d), 64))
                                                            main_init.update({
                                                                "supported_mouse_modes": a,
                                                                "current_mouse_mode": b,
                                                                "agent_connected": c,
                                                                "agent_tokens": int(d),
                                                                "agent_tokens_paced": agent_tokens,
                                                                "_sig_off": idx,
                                                                "_sig_hex": blob[idx:idx + 16].hex(),
                                                            })
                                                            sig = (idx, a, b, c, d)
                                                            break
                                                    if sig:
                                                        break
                                                    for off in range(0, len(blob) - 15):
                                                        a, b, c, d = struct.unpack_from("<4I", blob, off)
                                                        if a == 3 and b == 2 and c in (0, 1) and 1 <= int(d) <= 100000:
                                                            agent_connected = bool(c)
                                                            agent_tokens = max(8, min(int(d), 64))
                                                            main_init.update({
                                                                "supported_mouse_modes": a,
                                                                "current_mouse_mode": b,
                                                                "agent_connected": c,
                                                                "agent_tokens": int(d),
                                                                "agent_tokens_paced": agent_tokens,
                                                                "_sig_off": off,
                                                                "_sig_hex": blob[max(0, off - 8):off + 16].hex(),
                                                            })
                                                            sig = (off, a, b, c, d)
                                                            break
                                                    if sig:
                                                        break
                                                if not sig:
                                                    # fallback: any (modes<=7, cur<=7, conn 0/1, tokens 1..32)
                                                    for blob in blobs:
                                                        for off in range(0, max(0, len(blob) - 15), 4):
                                                            a, b, c, d = struct.unpack_from("<4I", blob, off)
                                                            if a in (1, 2, 3, 7) and b in (1, 2, 3, 7) and c in (0, 1) and 1 <= d <= 32:
                                                                agent_connected = bool(c)
                                                                agent_tokens = int(d)
                                                                main_init.update({
                                                                    "supported_mouse_modes": a,
                                                                    "current_mouse_mode": b,
                                                                    "agent_connected": c,
                                                                    "agent_tokens": d,
                                                                    "_sig_off": off,
                                                                })
                                                                sig = (off, a, b, c, d)
                                                                break
                                                        if sig:
                                                            break
                                                if not sig:
                                                    agent_connected = True
                                                    agent_tokens = 1
                                                # Recover/correct session_id from MAIN_INIT.
                                                # Classic: [session_id][display_hint][modes=3][current=2][connected][tokens]...
                                                # CMSS often inserts 1-byte pad before that run.
                                                try:
                                                    mph = bytes.fromhex(str(spice_link_info.get("main_init_payload_head") or ""))
                                                    derived = 0
                                                    derived_meta = None
                                                    # Highest confidence: payload head with 1-byte pad + classic signature.
                                                    if len(mph) >= 25 and mph[0] == 0:
                                                        sid, hint, modes, cur, conn, tokens = struct.unpack_from("<IIIIII", mph, 1)
                                                        if modes == 3 and cur == 2 and conn in (0, 1) and sid > 0x1000 and hint <= 64:
                                                            derived = int(sid)
                                                            derived_meta = (1, "payload_head_pad1", int(hint), int(tokens))
                                                    if not derived and len(mph) >= 24:
                                                        sid, hint, modes, cur, conn, tokens = struct.unpack_from("<IIIIII", mph, 0)
                                                        if modes == 3 and cur == 2 and conn in (0, 1) and sid > 0x1000 and hint <= 64:
                                                            derived = int(sid)
                                                            derived_meta = (0, "payload_head0", int(hint), int(tokens))
                                                    # Next: trust _parse_main_init if it already aligned on pad/classic fields.
                                                    if not derived:
                                                        po = int(main_init.get("_parse_off") or -1)
                                                        sid = int(main_init.get("session_id") or 0)
                                                        modes = int(main_init.get("supported_mouse_modes") or 0)
                                                        cur = int(main_init.get("current_mouse_mode") or 0)
                                                        conn = int(main_init.get("agent_connected") or 0)
                                                        hint = int(main_init.get("display_channels_hint") or 0)
                                                        if po in (0, 1) and modes == 3 and cur == 2 and conn in (0, 1) and sid > 0x1000 and hint <= 64:
                                                            derived = sid
                                                            derived_meta = (po, f"parse_off_{po}", hint, int(main_init.get("agent_tokens") or 0))
                                                    # Last resort: signature offset on original MAIN_INIT payload only.
                                                    if not derived:
                                                        for m2 in msgs:
                                                            if m2.get("typ") not in (0x67, 103):
                                                                continue
                                                            pl = m2.get("payload") or b""
                                                            sig = pl.find(struct.pack("<3I", 3, 2, 1))
                                                            if sig >= 8:
                                                                sid, hint = struct.unpack_from("<II", pl, sig - 8)
                                                                if sid > 0x1000 and hint <= 64:
                                                                    derived = int(sid)
                                                                    derived_meta = (sig - 8, "sig-8", int(hint), 0)
                                                                    break
                                                            if sig >= 7:
                                                                # 1-byte pad before session_id relative to signature is uncommon; skip
                                                                pass
                                                    if derived:
                                                        main_init["session_id"] = derived
                                                        if derived_meta:
                                                            main_init["_session_id_off"] = derived_meta[0]
                                                            main_init["_session_id_delta"] = derived_meta[1]
                                                            main_init["display_channels_hint"] = derived_meta[2]
                                                            if derived_meta[3]:
                                                                main_init["agent_tokens"] = derived_meta[3]
                                                except Exception:
                                                    pass
                                                spice_link_info["main_init_fields"] = main_init
                                                spice_link_info["agent_connected"] = bool(agent_connected)
                                                spice_link_info["agent_tokens_init"] = int(agent_tokens)
                                                if agent_tokens > 64:
                                                    agent_tokens = 64
                                                if agent_tokens < 5:
                                                    agent_tokens = 8

                                                # Native main_handle_init consumes MAIN_INIT first and
                                                # answers PING after the complete init/attach sequence.
                                                # PONG is deferred until ATTACH_CHANNELS is sent.

                                                use_18 = os.environ.get("YD_AGENT_HDR18", "0") not in ("0", "false", "False", "")
                                                # Linux main_handle_init @0x6d96a starts with set_mouse_mode ->
                                                # spice_main_send_server_mouse_mode (MSGC 0x69 / 105, u16 mode).
                                                # Current_mouse_mode from MAIN_INIT is typically 2 (client).
                                                if os.environ.get("YD_SEND_MOUSE_MODE", "0") not in ("0", "false", "False", ""):
                                                    try:
                                                        mm = int(main_init.get("current_mouse_mode") or 2) & 0xFFFF
                                                    except Exception:
                                                        mm = 2
                                                    if mm <= 0:
                                                        mm = 2
                                                    sm = build_spice_data_header(0x69, struct.pack("<H", mm), serial=cser, with_sub_list=use_18)
                                                    ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                    self.tls_app_tx += 4 + len(sm)
                                                    cser += 1
                                                    spice_link_info["mouse_mode_sent"] = mm

                                                # Linux main_handle_init order (libspice @0x6d96a):
                                                #   1) agent_start (MSGC 106, tokens=0xFFFFFFFF)  -- NO ATTACH yet
                                                #   2) caps + user logon agent data
                                                #   3) ATTACH_CHANNELS (MSGC 104) at end of main_handle_init
                                                # Native agent_start does NOT send MSGC_AGENT_TOKEN(108).
                                                if os.environ.get("YD_SEND_WATERMARK", "0") not in ("0", "false", "False", ""):
                                                    try:
                                                        ui = build_client_userinfo_string(
                                                            user_name=str(self.guest_user or "Admin"),
                                                            mobile=str(getattr(self, "mobile", "") or ""),
                                                        )
                                                        w_text = os.environ.get("YD_WATERMARK_TEXT", "")
                                                        if ui or w_text:
                                                            wpayload = build_watermark_info_payload(ui, w_text)
                                                            sm = build_spice_data_header(0x7d, wpayload, serial=cser, with_sub_list=use_18)
                                                            ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                            self.tls_app_tx += 4 + len(sm)
                                                            cser += 1
                                                            spice_link_info["watermark_sent"] = True
                                                            spice_link_info["watermark_userinfo"] = ui[:80]
                                                            spice_link_info["watermark_len"] = len(wpayload)
                                                    except Exception as _wexc:
                                                        spice_link_info["watermark_error"] = str(_wexc)
                                                for mtype, pl in (
                                                    # Linux agent_start @0x6bacc marshalls num_tokens = 0xFFFFFFFF
                                                    (106, struct.pack("<I", 0xFFFFFFFF)),  # AGENT_START
                                                ):
                                                    # CMSS wire uses 18B SpiceDataHeader (serial+type+size+sub_list=0).
                                                    sm = build_spice_data_header(mtype, pl, serial=cser, with_sub_list=use_18)
                                                    ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                    self.tls_app_tx += 4 + len(sm)
                                                    cser += 1
                                                    time.sleep(0.03)
                                                spice_link_info["agent_start_sent"] = True
                                                spice_link_info["attach_channels_deferred"] = True
                                                # Native agent_start never emits MSGC_AGENT_TOKEN(108). Keep off by default.
                                                if os.environ.get("YD_SEND_AGENT_TOKEN", "0") not in ("0", "false", "False", ""):
                                                    tok_n = int(os.environ.get("YD_AGENT_TOKEN_N", "64") or 64)
                                                    sm = build_spice_data_header(108, struct.pack("<I", tok_n & 0xFFFFFFFF), serial=cser, with_sub_list=use_18)
                                                    ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                    self.tls_app_tx += 4 + len(sm)
                                                    cser += 1
                                                    spice_link_info["agent_token_msg_sent"] = tok_n

                                                # If MAIN_INIT says agent not connected, wait briefly for
                                                # SPICE_MSG_MAIN_AGENT_CONNECTED / CONNECTED_TOKENS.
                                                rx_acc = bytearray(head)
                                                if not agent_connected:
                                                    ssock.settimeout(0.5)
                                                    end_wait = time.time() + 1.5
                                                    while time.time() < end_wait and not agent_connected:
                                                        try:
                                                            chunk = ssock.recv(16384)
                                                        except socket.timeout:
                                                            chunk = b""
                                                        except Exception:
                                                            break
                                                        if chunk:
                                                            rx_acc.extend(chunk)
                                                            self.tls_app_rx += len(chunk)
                                                        msgs2, max_ser2 = _scan_proxy_spice(bytes(rx_acc))
                                                        if max_ser2 >= cser and os.environ.get("YD_CLIENT_SERIAL_TRACK_SERVER", "0") not in ("0", "false", "False", ""):
                                                            cser = int(max_ser2) + 1
                                                        for m in msgs2:
                                                            if m["typ"] == 4:
                                                                pong = build_spice_data_header(3, m["payload"], serial=cser, with_sub_list=False)
                                                                ssock.sendall(build_proxy_u16_frame(0x0A, 1, pong))
                                                                self.tls_app_tx += 4 + len(pong)
                                                                cser += 1
                                                            # 107 AGENT_CONNECTED, 111 AGENT_CONNECTED_TOKENS
                                                            if m["typ"] == 107:
                                                                agent_connected = True
                                                            if m["typ"] == 111 and len(m["payload"]) >= 4:
                                                                agent_connected = True
                                                                agent_tokens = max(agent_tokens, struct.unpack_from("<I", m["payload"], 0)[0])
                                                            if m["typ"] == 110 and len(m["payload"]) >= 4:
                                                                agent_tokens += struct.unpack_from("<I", m["payload"], 0)[0]
                                                        if not chunk:
                                                            time.sleep(0.05)
                                                spice_link_info["agent_connected"] = bool(agent_connected)
                                                spice_link_info["agent_tokens_before_logon"] = int(agent_tokens)

                                                # Build logon payloads. Prefer RSA2048 when available.
                                                logon_body = build_agent_user_logon_payload(
                                                    auth.get("guest_usr") or self.guest_user or "Admin",
                                                    auth.get("guest_passwd") or "",
                                                    auth.get("domain") or ".",
                                                    session_key=self.spice_key or "",
                                                    pub_der=bytes(use_agent_pub) if use_agent_pub else None,
                                                )
                                                # Fallback: if adPassword already looks like EncryptWithKey hex
                                                # and primary body is short, also try pass-through (no re-encode)
                                                # only when RSA unavailable and password is hex-like.
                                                # VD_AGENT_ANNOUNCE_CAPABILITIES=1, request=0, caps include common bits
                                                # Then CMSS logon sequence: noAD/type/info/state
                                                # Linux agent_start + send_agent_user_logon_info + announce state:
                                                #   agent_announce_caps -> spice_main_send_agent_data(type=**0x06**)
                                                #     body size=0x14 (20): u32 request(1 first) + u32 caps + 12B zero pad
                                                #     native caps bits: 0x1|0x2|0x4|0x10|0x20|0x8000|0x02000000|0x08000000
                                                #       => 0x0A008037 (plus optional 0x800 when session flag set)
                                                #   noAD 0x55 (only if logon-noAD set && != "0")
                                                #   logon-type 0x52:
                                                #     * guest-passwd present => body 1B value **0** (not logonType!)
                                                #     * else uactoken => body 0x101: [1]+token
                                                #     * else agent_cap(0x18) => body 0x101: [logonType]+pad
                                                #     * else body 1B logonType
                                                #   logon-info 0x13
                                                #   ANNOUNCE_USR_LOGON_STATE type 0x10, u32=0
                                                # NOTE: type 0x54 is CLIENT_CLIPBOARD_STATE, not logon.
                                                # NOTE: standard spice ANNOUNCE_CAPABILITIES=1; CMSS fork sends type 6.
                                                caps_request = 1
                                                caps_default = int(self.profile.agent_caps_words[0]) if self.profile.agent_caps_words else 0x0A008037
                                                caps_bits = int(os.environ.get("YD_AGENT_CAPS", str(caps_default)), 0)
                                                # Native spice_malloc0(0x14): only first 8B filled, rest zero.
                                                announce_caps = bytearray(0x14)
                                                struct.pack_into("<I", announce_caps, 0, caps_request)
                                                struct.pack_into("<I", announce_caps, 4, caps_bits)
                                                announce_caps = bytes(announce_caps)
                                                # Linux spice_main_send_agent_user_logon_type @0x7646c:
                                                # when guest-passwd is non-empty, ALWAYS send type 0x52 body=0x00 size=1.
                                                # The session property logon-type is NOT used on the password path.
                                                has_guest_pass = bool(
                                                    (auth.get("guest_passwd") or "")
                                                    or (self.guest_password or "")
                                                )
                                                env_lt = os.environ.get("YD_AGENT_LOGON_TYPE")
                                                if env_lt is not None and str(env_lt).strip() != "":
                                                    logon_type_body = bytes([int(env_lt, 0) & 0xFF])
                                                    logon_type = int(env_lt, 0) & 0xFF
                                                elif has_guest_pass:
                                                    logon_type = 0
                                                    logon_type_body = bytes([0])
                                                else:
                                                    logon_type = int(getattr(self, "logon_type", 1) or 1) & 0xFF
                                                    logon_type_body = bytes([logon_type])
                                                # Exact CMSS main_handle_init sequence reconstructed from a
                                                # native SSL-plaintext capture (19-byte SpiceDataHeader):
                                                # 06,8f,8c,55,52,13,fa,72,25,5a,54,10,17,30,d1
                                                term_info = (os.environ.get("YD_AGENT_TERMINAL_INFO") or "serverType:sy|").encode("utf-8")
                                                if not term_info.endswith(b"|"):
                                                    term_info += b"|"
                                                term_total = len(term_info) + 5
                                                term_body = struct.pack("<I", term_total) + term_info + bytes([0])
                                                client_ip = os.environ.get("YD_AGENT_CLIENT_IP", "127.0.0.1")
                                                try:
                                                    import ipaddress as _ipaddress
                                                    ip_raw = _ipaddress.ip_address(client_ip).packed
                                                except Exception:
                                                    ip_raw = socket.inet_aton("127.0.0.1")
                                                mon_text = (
                                                    os.environ.get("YD_AGENT_MONITOR_INFO")
                                                    or ("operip:'" + client_ip + "',vmname:''")
                                                ).encode("utf-8") + b"\x00"
                                                monitor_body = bytes(8) + struct.pack("<I", len(mon_text)) + mon_text
                                                sid = int(main_init.get("session_id") or 0) & 0xFFFFFFFF
                                                skey8 = (self.spice_key or "").encode("utf-8")[:8].ljust(8, b"\x00")
                                                agent_req_ver = (
                                                    struct.pack("<I", 1)
                                                    + bytes(ip_raw[:4]).ljust(4, b"\x00")
                                                    + bytes(8)
                                                    + struct.pack("<III", 1, 1, sid)
                                                    + skey8
                                                    + bytes(4)
                                                )
                                                # Native sends noAD unconditionally in this CMSS build.
                                                send_noad = os.environ.get("YD_AGENT_NOAD", "1") not in ("0", "false", "False", "")
                                                # Default ON: match Linux main_handle_init post-logon extras.
                                                send_extras = os.environ.get("YD_AGENT_EXTRAS", "1") not in ("0", "false", "False", "")
                                                # Default ON: match native agent_start terminal path.
                                                send_term = os.environ.get("YD_AGENT_TERMINAL", "1") not in ("0", "false", "False", "")
                                                agent_msgs = [(0x06, announce_caps)]
                                                if send_term:
                                                    agent_msgs.append((0x8f, term_body))  # terminal info
                                                if os.environ.get("YD_AGENT_MONITOR", "1") not in ("0", "false", "False", ""):
                                                    agent_msgs.append((0x8C, monitor_body))  # monitoring alarm
                                                if send_noad:
                                                    agent_msgs.append((0x55, bytes([1])))  # LOGON_NOAD
                                                agent_msgs.extend([
                                                    (0x52, logon_type_body),               # CLIENT_LOGON_TYPE
                                                    (0x13, logon_body),                    # LOGON_INFO
                                                ])
                                                if send_extras:
                                                    if os.environ.get("YD_AGENT_RSA_PAD", "1") not in ("0", "false", "False", ""):
                                                        agent_msgs.append((0xFA, bytes(512)))
                                                    agent_msgs.extend([
                                                        (0x72, agent_req_ver),              # agent request version
                                                        (0x25, b""),                       # empty agent msg
                                                        (0x5A, struct.pack("<I", 1)),      # filetrans service
                                                        (0x54, struct.pack("<I", 15)),     # clipboard state
                                                        (0x10, struct.pack("<I", 0)),      # announce logon state
                                                        (0x17, struct.pack("<I", 1)),      # request version
                                                        (0x30, bytes(12)),                 # OLE clipboard audit
                                                        (0xD1, bytes(4)),                  # appv info
                                                    ])

                                                allow_pong = False
                                                ponged_serials: set[int] = set()

                                                def _send_pending_pongs() -> None:
                                                    nonlocal cser
                                                    if not allow_pong:
                                                        return
                                                    pending_msgs, _ = _scan_proxy_spice(bytes(rx_acc))
                                                    for pm in pending_msgs:
                                                        if pm.get("typ") != 4:
                                                            continue
                                                        pser = int(pm.get("ser") or 0)
                                                        if pser in ponged_serials:
                                                            continue
                                                        pong = build_spice_data_header(
                                                            3, pm.get("payload") or b"", serial=cser, with_sub_list=False
                                                        )
                                                        ssock.sendall(build_proxy_u16_frame(0x0A, 1, pong))
                                                        self.tls_app_tx += 4 + len(pong)
                                                        cser += 1
                                                        ponged_serials.add(pser)

                                                def _recv_and_account(timeout_s: float = 2.0) -> list[int]:
                                                    nonlocal agent_tokens, cser, rx_acc, agent_connected
                                                    types = []
                                                    ssock.settimeout(0.4)
                                                    end_t = time.time() + timeout_s
                                                    while time.time() < end_t:
                                                        try:
                                                            chunk = ssock.recv(16384)
                                                        except socket.timeout:
                                                            chunk = b""
                                                        except Exception:
                                                            break
                                                        if not chunk:
                                                            if types:
                                                                break
                                                            time.sleep(0.05)
                                                            continue
                                                        rx_acc.extend(chunk)
                                                        self.tls_app_rx += len(chunk)
                                                        _send_pending_pongs()
                                                        msgs3, max_ser3 = _scan_proxy_spice(bytes(rx_acc))
                                                        if max_ser3 >= cser and os.environ.get("YD_CLIENT_SERIAL_TRACK_SERVER", "0") not in ("0", "false", "False", ""):
                                                            cser = int(max_ser3) + 1
                                                        for m in msgs3[-24:]:
                                                            types.append(m["typ"])
                                                            if m["typ"] == 110 and len(m["payload"]) >= 4:
                                                                add = struct.unpack_from("<I", m["payload"], 0)[0]
                                                                agent_tokens += int(add)
                                                            if m["typ"] == 111 and len(m["payload"]) >= 4:
                                                                agent_connected = True
                                                                agent_tokens = max(agent_tokens, struct.unpack_from("<I", m["payload"], 0)[0])
                                                    return types

                                                # Drain after START before first AGENT_DATA; wait for agent traffic if any.
                                                # Native path often gets AGENT_CONNECTED_TOKENS / agent caps announce here.
                                                wait_s = float(os.environ.get("YD_WAIT_AGENT_CAPS_S", "4.0") or 4.0)
                                                wait_ag = time.time() + max(1.0, wait_s)
                                                got_agent_rx = False
                                                while time.time() < wait_ag:
                                                    types = _recv_and_account(0.5)
                                                    spice_link_info.setdefault("agent_rx_types", []).extend(types)
                                                    if any(tt in (109, 110, 111, 107) for tt in types):
                                                        got_agent_rx = True
                                                        break
                                                spice_link_info["agent_caps_waited"] = True
                                                spice_link_info["agent_pre_logon_rx"] = got_agent_rx

                                                # Ensure at least 1 token before first AGENT_DATA.
                                                if agent_tokens <= 0:
                                                    # announce tokens to server and wait
                                                    sm = build_spice_data_header(108, struct.pack("<I", 10), serial=cser, with_sub_list=False)
                                                    ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                    self.tls_app_tx += 4 + len(sm)
                                                    cser += 1
                                                    agent_tokens = max(agent_tokens, 1)
                                                    _recv_and_account(0.4)

                                                # Optionally defer agent logon until secondary channels are up.
                                                # Native main_handle_init sends agent before ATTACH, but CMSS may only
                                                # deliver to guest after display/inputs exist.
                                                defer_agent = os.environ.get("YD_DEFER_AGENT_LOGON", "0") not in ("0", "false", "False", "")
                                                sent_types = []
                                                if not defer_agent:
                                                    for atype, adata in agent_msgs:
                                                        # wait until we have a token
                                                        wait_token_end = time.time() + 1.0
                                                        while agent_tokens <= 0 and time.time() < wait_token_end:
                                                            _recv_and_account(0.3)
                                                        if agent_tokens <= 0:
                                                            # CMSS often does not emit AGENT_TOKEN (110); continue best-effort.
                                                            agent_tokens = 1
                                                        vd_payload = build_vdagent_message(atype, adata)
                                                        # Default 14B header: matches working PONG and observed server MAIN_INIT/PING.
                                                        # YD_AGENT_HDR18=1 restores the experimental 18B(sub_list=0) path.
                                                        use_18 = os.environ.get("YD_AGENT_HDR18", "0") not in ("0", "false", "False", "")
                                                        sm = build_spice_data_header(
                                                            107,
                                                            vd_payload,
                                                            serial=cser,
                                                            with_sub_list=use_18,
                                                        )
                                                        fr = build_proxy_u16_frame(0x0A, 1, sm)
                                                        if not spice_link_info.get("agent_tx_head"):
                                                            spice_link_info["agent_tx_head"] = fr[:48].hex()
                                                            spice_link_info["agent_tx_hdr"] = "18b" if use_18 else "14b"
                                                            spice_link_info["agent_tx_first_type"] = int(atype)
                                                            spice_link_info["agent_tx_first_vd_head"] = vd_payload[:24].hex()
                                                        ssock.sendall(fr)
                                                        self.tls_app_tx += len(fr)
                                                        cser += 1
                                                        agent_tokens = max(0, agent_tokens - 1)
                                                        sent_types.append(atype)
                                                        # After each AGENT_DATA, wait for SPICE_MSG_MAIN_AGENT_TOKEN replenish.
                                                        wait_end = time.time() + 2.0
                                                        got_token = agent_tokens > 0
                                                        while time.time() < wait_end and (not got_token or atype == 0x13):
                                                            rx_types = _recv_and_account(0.35)
                                                            spice_link_info.setdefault("agent_rx_types", [])
                                                            spice_link_info["agent_rx_types"].extend(rx_types)
                                                            if agent_tokens > 0:
                                                                got_token = True
                                                                if atype != 0x13:
                                                                    break
                                                            if atype == 0x13 and rx_types:
                                                                # for logon info, one drain pass is enough if no more data
                                                                if 110 in rx_types or 109 in rx_types or 107 in rx_types:
                                                                    break
                                                        time.sleep(0.03)
                                                    self.agent_logon_sent = True
                                                    self.agent_logon_body_len = len(logon_body)
                                                    self.agent_logon_rsa = bool(use_agent_pub) and len(logon_body) >= 200
                                                    self.agent_logon_sent_types = list(sent_types)
                                                else:
                                                    spice_link_info["agent_logon_deferred"] = True
                                                    # still stash for later / hold resend
                                                    self._agent_msgs = list(agent_msgs)
                                                    self.agent_logon_body_len = len(logon_body)
                                                    self.agent_logon_rsa = bool(use_agent_pub) and len(logon_body) >= 200
                                                    self.agent_logon_sent_types = [int(a) for a,_ in agent_msgs]
                                                    self.logon_type = int(logon_type)
                                                self.logon_type = int(logon_type)
                                                self._agent_msgs = list(agent_msgs)
                                                self._spice_serial = int(cser)
                                                self._hold_rx = bytearray()
                                                self._hold_seen_keys = set()
                                                self._last_agent_resend = time.time()
                                                self.agent_rx_types = list(spice_link_info.get("agent_rx_types") or [])
                                                spice_link_info["agent_logon_user"] = bool(auth.get("guest_usr"))
                                                spice_link_info["agent_logon_rsa"] = bool(use_agent_pub) and len(logon_body) >= 200
                                                spice_link_info["agent_logon_body_len"] = len(logon_body)
                                                spice_link_info["agent_logon_type_body"] = list(logon_type_body)
                                                spice_link_info["agent_announce_caps_len"] = len(announce_caps)
                                                spice_link_info["agent_tokens_after"] = int(agent_tokens)
                                                spice_link_info["agent_logon_after_connected"] = bool(agent_connected)
                                                if not defer_agent:
                                                    spice_link_info["agent_logon_sent"] = True
                                                    spice_link_info["agent_logon_sent_types"] = list(sent_types)
                                                    # final drain — allow guest agent time to apply logon
                                                    more_types = _recv_and_account(3.0)
                                                    spice_link_info.setdefault("agent_rx_types", []).extend(more_types)
                                                    spice_link_info["agent_logon_header"] = "18b" if use_18 else "14b"
                                                else:
                                                    spice_link_info["agent_logon_sent"] = False
                                                    spice_link_info["agent_logon_sent_types"] = [int(a) for a,_ in agent_msgs]
                                                    spice_link_info["agent_logon_header"] = "18b" if use_18 else "14b"
                                                # Linux main_handle_init ends with:
                                                #   send_server_request_version (MSGC 0x72)
                                                #   send_server_client_uuid (MSGC 0x7c)
                                                #   ATTACH_CHANNELS (MSGC 0x68 / 104)
                                                # Some CMSS builds also accept CLIENT_INFO(101) cache_size before attach.
                                                try:
                                                    use_18 = os.environ.get("YD_AGENT_HDR18", "0") not in ("0", "false", "False", "")
                                                    if os.environ.get("YD_SEND_SERVER_VERSION", "1") not in ("0", "false", "False", ""):
                                                        # native: reserve 8B, write both u32 with the same version arg (usually 1)
                                                        ver = int(os.environ.get("YD_SERVER_VERSION", "1") or 1) & 0xFFFFFFFF
                                                        sm = build_spice_data_header(0x72, struct.pack("<II", ver, ver), serial=cser, with_sub_list=use_18)
                                                        ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                        self.tls_app_tx += 4 + len(sm)
                                                        cser += 1
                                                        spice_link_info["server_request_version"] = ver
                                                    if os.environ.get("YD_SEND_CLIENT_UUID", "1") not in ("0", "false", "False", ""):
                                                        # native: MSGC 0x7c, payload 0x39 bytes, snprintf("%s", uuid)
                                                        import uuid as _uuid
                                                        cu = (os.environ.get("YD_CLIENT_UUID") or "").strip()
                                                        if not cu:
                                                            # stable-ish uuid from vmid/mobile so restarts don't thrash guest policy
                                                            seed = (self.vmid or self.guest_user or self.spice_key or "yd").encode("utf-8")
                                                            cu = str(_uuid.uuid5(_uuid.NAMESPACE_URL, "ydcloud:" + seed.hex()))
                                                        raw = (cu[:36]).encode("ascii", "ignore")
                                                        uuid_body = bytearray(0x39)
                                                        uuid_body[: min(0x38, len(raw))] = raw[:0x38]
                                                        sm = build_spice_data_header(0x7c, bytes(uuid_body), serial=cser, with_sub_list=use_18)
                                                        ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                        self.tls_app_tx += 4 + len(sm)
                                                        cser += 1
                                                        spice_link_info["client_uuid_sent"] = cu[:36]
                                                    # Native main_handle_init goes straight from UUID to ATTACH_CHANNELS.
                                                    # Keep CLIENT_INFO opt-in unless a future capture proves it is required.
                                                    if os.environ.get("YD_SEND_CLIENT_INFO", "0") not in ("0", "false", "False", ""):
                                                        # SpiceMsgcMainClientInfo: uint64 cache_size.
                                                        # Prefer MAIN_INIT.ram_hint (native often mirrors session cache), else env/0.
                                                        cache_sz = 0
                                                        try:
                                                            cache_sz = int(main_init.get("ram_hint") or 0)
                                                        except Exception:
                                                            cache_sz = 0
                                                        if cache_sz <= 0:
                                                            cache_sz = int(os.environ.get("YD_CLIENT_CACHE", "0") or 0)
                                                        client_info = struct.pack("<Q", int(cache_sz) & 0xFFFFFFFFFFFFFFFF)
                                                        sm = build_spice_data_header(101, client_info, serial=cser, with_sub_list=use_18)
                                                        ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                        self.tls_app_tx += 4 + len(sm)
                                                        cser += 1
                                                        spice_link_info["client_info_sent"] = True
                                                        spice_link_info["client_info_cache"] = int(cache_sz)
                                                    sm = build_spice_data_header(104, b"", serial=cser, with_sub_list=use_18)
                                                    ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                    self.tls_app_tx += 4 + len(sm)
                                                    cser += 1
                                                    # The holder runs after connect() returns and must continue from
                                                    # the real next client serial, not the pre-version/UUID value.
                                                    self._spice_serial = int(cser)
                                                    spice_link_info["attach_channels_sent"] = True
                                                    allow_pong = True
                                                    _send_pending_pongs()
                                                    self.mouse_mode_sent = spice_link_info.get("mouse_mode_sent")
                                                    self.client_uuid_sent = bool(spice_link_info.get("client_uuid_sent"))
                                                    # Drain CHANNELS_LIST / agent replies.
                                                    # SPICE_MSG_MAIN_CHANNELS_LIST = 104 (same numeric id as MSGC ATTACH_CHANNELS).
                                                    more_attach = _recv_and_account(2.0)
                                                    spice_link_info.setdefault("agent_rx_types", []).extend(more_attach)
                                                    # Native main_handle_channels_list opens display/cursor/inputs after CHANNELS_LIST.
                                                    more_cl = _recv_and_account(2.5)
                                                    spice_link_info.setdefault("agent_rx_types", []).extend(more_cl)
                                                    # Raw dump of post-ATTACH proxy frames for reverse diagnosis.
                                                    try:
                                                        raw_win = bytes(rx_acc[-4096:])
                                                        spice_link_info["post_attach_rx_len"] = len(rx_acc)
                                                        spice_link_info["post_attach_rx_tail"] = raw_win[-256:].hex()
                                                        msgs_raw, _ = scan_proxy_spice_frames(raw_win)
                                                        spice_link_info["post_attach_raw_types"] = [int(m.get("typ") or 0) for m in msgs_raw][-40:]
                                                        if os.environ.get("YD_DUMP_RAW", "1") not in ("0", "false", "False", ""):
                                                            open("/tmp/yd_post_attach_rx.bin", "wb").write(bytes(rx_acc))
                                                            spice_link_info["post_attach_dump"] = "/tmp/yd_post_attach_rx.bin"
                                                    except Exception as _dump_exc:
                                                        spice_link_info["post_attach_dump_error"] = str(_dump_exc)
                                                    rx_all = list(spice_link_info.get("agent_rx_types") or [])
                                                    spice_link_info["channels_list_seen"] = any(tt == 104 for tt in rx_all)
                                                    # Broader detection: any type in main-channel list range / mini
                                                    spice_link_info["rx_types_unique"] = sorted(set(int(x) for x in rx_all))
                                                    spice_link_info["rx_has_109"] = any(tt == 109 for tt in rx_all)
                                                    spice_link_info["rx_has_104_to_120"] = sorted({int(tt) for tt in rx_all if 100 <= int(tt) <= 130})
                                                    spice_link_info["channels_list_seen_105"] = any(tt == 105 for tt in rx_all)
                                                    self.channels_list_seen = bool(spice_link_info["channels_list_seen"])
                                                    self.agent_rx_types = list(dict.fromkeys(rx_all))[-40:]
                                                    # Recover session_id if missing: 8 bytes before modes signature.
                                                    sess_id = int(main_init.get("session_id") or 0)
                                                    if not sess_id:
                                                        try:
                                                            for m2 in msgs:
                                                                if m2.get("typ") not in (0x67, 103):
                                                                    continue
                                                                pl = m2.get("payload") or b""
                                                                sig_hex = str(main_init.get("_sig_hex") or "")
                                                                if not sig_hex:
                                                                    continue
                                                                sigb = bytes.fromhex(sig_hex[-32:] if len(sig_hex) >= 32 else sig_hex)
                                                                if len(sigb) >= 12:
                                                                    idx = pl.find(sigb[:12])
                                                                    if idx >= 8:
                                                                        sess_id = struct.unpack_from("<I", pl, idx - 8)[0]
                                                                        main_init["session_id"] = sess_id
                                                                        break
                                                            if not sess_id:
                                                                for blob_name in ("main_init_payload_head",):
                                                                    pass
                                                            # also try raw MAIN_INIT payload head hex stored earlier
                                                            mph = bytes.fromhex(str(spice_link_info.get("main_init_payload_head") or ""))
                                                            if not sess_id and len(mph) >= 33:
                                                                # CMSS often has 1-byte pad then session_id
                                                                a,b,c,d = struct.unpack_from("<4I", mph, 9)
                                                                if a == 3 and b == 2 and c in (0,1):
                                                                    sess_id = struct.unpack_from("<I", mph, 1)[0]
                                                                    main_init["session_id"] = sess_id
                                                        except Exception:
                                                            pass
                                                    spice_link_info["session_id"] = int(sess_id or 0)
                                                    if not spice_link_info.get("channels_list_seen") and os.environ.get("YD_REATTACH", "1") not in ("0", "false", "False", ""):
                                                        try:
                                                            time.sleep(0.4)
                                                            sm = build_spice_data_header(104, b"", serial=cser, with_sub_list=use_18)
                                                            ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                            self.tls_app_tx += 4 + len(sm)
                                                            cser += 1
                                                            self._spice_serial = int(cser)
                                                            spice_link_info["attach_channels_resent"] = True
                                                            more_re = _recv_and_account(2.5)
                                                            spice_link_info.setdefault("agent_rx_types", []).extend(more_re)
                                                            rx_all = list(spice_link_info.get("agent_rx_types") or [])
                                                            spice_link_info["channels_list_seen"] = any(tt == 104 for tt in rx_all)
                                                            self.channels_list_seen = bool(spice_link_info["channels_list_seen"])
                                                        except Exception as _re_exc:
                                                            spice_link_info["reattach_error"] = str(_re_exc)
                                                    _open_disp = os.environ.get("YD_OPEN_DISPLAY", "1") not in ("0", "false", "False", "")
                                                    _force_disp = os.environ.get("YD_OPEN_DISPLAY_FORCE", "0") not in ("0", "false", "False", "")
                                                    if _open_disp and (spice_link_info.get("channels_list_seen") or _force_disp):
                                                        try:
                                                            # Native caps from the live capture.  Channel serials are
                                                            # independent on each link, so each ticket/session starts fresh.
                                                            ch_caps = {
                                                                2: ([0x200], [0x11C10DEC]),  # display
                                                                # SPICE_INPUTS_CAP_SCANCODE tells the guest to
                                                                # interpret KEY_DOWN/UP payloads as PC scancodes.
                                                                3: ([], [0x1]),              # inputs
                                                                4: ([], []),                 # cursor
                                                                5: ([], [0xE]),              # playback
                                                                6: ([], [0x7]),              # record
                                                            }
                                                            # The server is authoritative about which channels are
                                                            # available for this VM.  The current resource publishes
                                                            # display/cursor/inputs/playback/record, but keeping the
                                                            # generic path makes port, smartcard and usbredir links work
                                                            # when a future resource announces them.
                                                            channel_entries: list[dict[str, int]] = []
                                                            try:
                                                                for main_msg in scan_proxy_spice_frames(bytes(rx_acc))[0]:
                                                                    if int(main_msg.get("typ") or 0) != cmss.MAIN_MSG["CHANNELS_LIST"]:
                                                                        continue
                                                                    parsed_channels = cmss.parse_channels_list(main_msg.get("payload") or b"")
                                                                    channel_entries = list(parsed_channels["channels"])
                                                                    spice_link_info["channels_list"] = parsed_channels
                                                                    break
                                                            except Exception as _channel_list_exc:
                                                                spice_link_info["channels_list_error"] = str(_channel_list_exc)
                                                            if not channel_entries:
                                                                channel_entries = [
                                                                    {"type": 4, "id": 0},
                                                                    {"type": 2, "id": 0},
                                                                    {"type": 3, "id": 0},
                                                                    {"type": 5, "id": 0},
                                                                    {"type": 6, "id": 0},
                                                                ]
                                                            standard_seq = {2: 2, 3: 3, 4: 4, 5: 5, 6: 6}
                                                            used_seq = {1}
                                                            open_channels: list[tuple[int, int, int]] = []
                                                            for _idx, _entry in enumerate(channel_entries):
                                                                _kind = int(_entry.get("type") or 0) & 0xFF
                                                                _cid = int(_entry.get("id") or 0) & 0xFF
                                                                if not _kind or _kind == cmss.CHANNEL_MAIN:
                                                                    continue
                                                                _seq = standard_seq.get(_kind) if _cid == 0 else None
                                                                if _seq is None or _seq in used_seq:
                                                                    _seq = 16 + _idx
                                                                    while _seq in used_seq or _seq > 0xFF:
                                                                        _seq += 1
                                                                used_seq.add(_seq)
                                                                open_channels.append((_kind, _cid, _seq))
                                                            spice_link_info["open_channels"] = [
                                                                {"type": k, "id": i, "seq": s}
                                                                for k, i, s in open_channels
                                                            ]
                                                            self.channels_list = list(channel_entries)
                                                            mux_buf = bytearray()
                                                            mux_pending: dict[int, list[bytes]] = {}
                                                            mux_stream: dict[int, bytearray] = {}

                                                            def _mux_parse() -> None:
                                                                nonlocal mux_buf
                                                                while len(mux_buf) >= 4:
                                                                    otyp = mux_buf[0]
                                                                    if otyp not in (0x0A, 0x1A, 0x26, 0x2A):
                                                                        del mux_buf[0]
                                                                        continue
                                                                    olen = struct.unpack_from("<H", mux_buf, 2)[0]
                                                                    if olen <= 0:
                                                                        del mux_buf[0]
                                                                        continue
                                                                    if len(mux_buf) < 4 + olen:
                                                                        break
                                                                    oseq = int(mux_buf[1])
                                                                    payload = bytes(mux_buf[4 : 4 + olen])
                                                                    del mux_buf[: 4 + olen]
                                                                    if otyp == 0x0A:
                                                                        if oseq == 1:
                                                                            # Main-channel frames can interleave secondary setup.
                                                                            rx_acc.extend(build_proxy_u16_frame(0x0A, 1, payload))
                                                                        elif payload.startswith(b"REDQ"):
                                                                            mux_pending.setdefault(oseq, []).append(payload)
                                                                        else:
                                                                            sb = mux_stream.setdefault(oseq, bytearray())
                                                                            sb.extend(payload)
                                                                            while len(sb) >= 19:
                                                                                m_ser, m_typ, m_sz, _m_sub, _m_enc = struct.unpack_from("<QHIIB", sb, 0)
                                                                                if not (0 < m_typ < 512) or m_sz > 4 * 1024 * 1024:
                                                                                    del sb[0]
                                                                                    continue
                                                                                if len(sb) < 19 + m_sz:
                                                                                    break
                                                                                msg = bytes(sb[: 19 + m_sz])
                                                                                del sb[: 19 + m_sz]
                                                                                mux_pending.setdefault(oseq, []).append(msg)

                                                            def _mux_poll(wait_s: float = 0.5) -> None:
                                                                ssock.settimeout(max(0.05, wait_s))
                                                                try:
                                                                    chunk = ssock.recv(65536)
                                                                except socket.timeout:
                                                                    return
                                                                if chunk:
                                                                    self.tls_app_rx += len(chunk)
                                                                    mux_buf.extend(chunk)
                                                                    _mux_parse()

                                                            def _mux_take(seq: int, wait_s: float, redq_only: bool | None = False) -> bytes | None:
                                                                end_t = time.time() + wait_s
                                                                while time.time() < end_t:
                                                                    vals = mux_pending.get(int(seq)) or []
                                                                    pick = None
                                                                    for pv in vals:
                                                                        is_redq = pv.startswith(b"REDQ")
                                                                        if (redq_only is True and not is_redq) or (redq_only is None and is_redq):
                                                                            continue
                                                                        else:
                                                                            pick = pv
                                                                            vals.remove(pv)
                                                                            break
                                                                    if pick is not None:
                                                                        return pick
                                                                    _mux_poll(min(0.45, max(0.05, end_t - time.time())))
                                                                return None

                                                            for ch_type, ch_id, ch_seq in open_channels:
                                                                add_ch = build_tunnel_add_link(
                                                                    dest_host=self.dest_host,
                                                                    dest_port=int(self.dest_port or 5100),
                                                                    proxy_port=int(self.ice_port or 0),
                                                                    serial=serial_bytes,
                                                                    channel_type=ch_type,
                                                                    channel_id=ch_id,
                                                                    frame_seq=ch_seq,
                                                                )
                                                                ssock.sendall(add_ch)
                                                                self.tls_app_tx += len(add_ch)
                                                                entry = {"type": ch_type, "id": ch_id, "seq": ch_seq}
                                                                ch_link = build_spice_link_mess(
                                                                    connection_id=int(sess_id or 0),
                                                                    channel_type=ch_type,
                                                                    channel_id=ch_id,
                                                                    common_caps=ch_caps.get(ch_type, ([], []))[0],
                                                                    channel_caps=ch_caps.get(ch_type, ([], []))[1],
                                                                    spice_key=self.spice_key,
                                                                    vmid=self.vmid,
                                                                    password_token=(self.spice_key or "").encode("utf-8"),
                                                                    serial=serial_bytes,
                                                                    client_type=0,
                                                                )
                                                                ssock.sendall(build_proxy_u16_frame(0x0A, ch_seq, ch_link))
                                                                self.tls_app_tx += 4 + len(ch_link)
                                                                lp = _mux_take(ch_seq, 6.0, redq_only=True)
                                                                if lp is not None:
                                                                    ch_parsed = parse_spice_link_reply(lp)
                                                                    entry.update({
                                                                        "pub_bits": ch_parsed.get("pub_bits"),
                                                                        "error_code": ch_parsed.get("error_code"),
                                                                        "ok": ch_parsed.get("ok"),
                                                                    })
                                                                    if ch_parsed.get("ok") and ch_parsed.get("error_code") == 0:
                                                                        if os.environ.get("YD_TICKET_MODE", "zero128").lower() in ("rsa", "encrypt"):
                                                                            ticket = build_spice_ticket(self.spice_key or "", pub_der=ch_parsed.get("pub_der"))
                                                                        else:
                                                                            ticket = bytes(128)
                                                                        ssock.sendall(build_proxy_u16_frame(0x0A, ch_seq, ticket))
                                                                        self.tls_app_tx += 4 + len(ticket)
                                                                        entry["ticket_sent"] = True
                                                                        if ch_type == 2:
                                                                            # SpiceMsgcDisplayInit, packed to 19 bytes (native capture).
                                                                            disp_init = (
                                                                                bytes([1])
                                                                                + struct.pack("<q", 20 * 1024 * 1024)
                                                                                + bytes([1])
                                                                                + struct.pack("<i", 3 * 1024 * 1024)
                                                                                + struct.pack("<I", 0)
                                                                                + bytes([3])
                                                                            )
                                                                            sm = build_spice_data_header(101, disp_init, serial=1)
                                                                            ssock.sendall(build_proxy_u16_frame(0x0A, ch_seq, sm))
                                                                            self.tls_app_tx += 4 + len(sm)
                                                                            entry["display_init_sent"] = True
                                                                            self._channel_serial[int(ch_seq)] = 2
                                                                    else:
                                                                        entry["error"] = ch_parsed.get("reason") or "link rejected"
                                                                else:
                                                                    entry["error"] = "no REDQ"
                                                                spice_link_info.setdefault("secondary_channels", []).append(entry)
                                                            # Drain link/channel init traffic and demux by sequence.
                                                            for _ in range(6):
                                                                _mux_poll(0.35)
                                                            sec_rx: dict[int, list[dict[str, Any]]] = {}
                                                            for seq, vals in list(mux_pending.items()):
                                                                parsed_list: list[dict[str, Any]] = []
                                                                for pv in vals:
                                                                    if len(pv) >= 19:
                                                                        s_ser, s_typ, s_sz, s_sub, s_enc = struct.unpack_from("<QHIIB", pv, 0)
                                                                        if 0 < s_typ < 512 and s_sz <= len(pv) - 19:
                                                                            item = {
                                                                                "ser": int(s_ser),
                                                                                "type": int(s_typ),
                                                                                "size": int(s_sz),
                                                                                "payload": pv[19 : 19 + s_sz],
                                                                            }
                                                                            parsed_list.append(item)
                                                                            if seq == 2 and s_typ == 101 and s_sz >= 12:
                                                                                dx, dy, dbits = struct.unpack_from("<III", pv, 19)
                                                                                spice_link_info["display_mode"] = {
                                                                                    "width": int(dx),
                                                                                    "height": int(dy),
                                                                                    "bits": int(dbits),
                                                                                }
                                                                            elif seq == 2 and s_typ == 314 and s_sz >= 20:
                                                                                _sid, dx, dy, dfmt, _flags = struct.unpack_from("<IIIII", pv, 19)
                                                                                self.display_width = int(dx)
                                                                                self.display_height = int(dy)
                                                                                self.display_bits = int(dfmt)
                                                                                spice_link_info["display_mode"] = {
                                                                                    "width": int(dx),
                                                                                    "height": int(dy),
                                                                                    "bits": int(dfmt),
                                                                                    "surface_id": int(_sid),
                                                                                }
                                                                            elif seq == 4 and s_typ == 101 and s_sz >= 28:
                                                                                cur = pv[19 : 19 + s_sz]
                                                                                self.cursor_x, self.cursor_y = struct.unpack_from("<hh", cur, 0)
                                                                                self.cursor_visible = bool(cur[8])
                                                                                cflags = struct.unpack_from("<H", cur, 9)[0]
                                                                                if not (cflags & 1):
                                                                                    self.cursor_type = int(cur[19])
                                                                                    self.cursor_width, self.cursor_height, self.cursor_hot_x, self.cursor_hot_y = struct.unpack_from("<HHHH", cur, 20)
                                                                                    self.cursor_image = bytes(cur[28:])
                                                                            elif seq == 3 and s_typ == 101 and s_sz >= 4:
                                                                                self.input_modifiers = int(struct.unpack_from("<I", pv, 19)[0])
                                                                sec_rx[int(seq)] = parsed_list
                                                            spice_link_info["secondary_rx"] = {
                                                                int(k): [{"ser": x["ser"], "type": x["type"], "size": x["size"]} for x in v]
                                                                for k, v in sec_rx.items()
                                                            }
                                                            # Process any main-channel frames diverted by the mux.
                                                            try:
                                                                msgs_main, _ = scan_proxy_spice_frames(bytes(rx_acc))
                                                                main_types = []
                                                                for mm in msgs_main:
                                                                    main_types.append(int(mm.get("typ") or 0))
                                                                    if mm.get("typ") == 109:
                                                                        pl = mm.get("payload") or b""
                                                                        if len(pl) >= 20:
                                                                            vtype = struct.unpack_from("<I", pl, 4)[0]
                                                                            vsize = struct.unpack_from("<I", pl, 16)[0]
                                                                            body = pl[20 : 20 + vsize]
                                                                            if vtype == 0x10 and len(body) >= 4:
                                                                                self.agent_logon_state = int(struct.unpack_from("<I", body, 0)[0])
                                                                                spice_link_info["agent_logon_state"] = self.agent_logon_state
                                                                if main_types:
                                                                    spice_link_info["agent_rx_types"] = list(dict.fromkeys(main_types))
                                                                    self.agent_rx_types = list(dict.fromkeys(main_types))[-64:]
                                                            except Exception as _main_scan_exc:
                                                                spice_link_info["secondary_main_scan_error"] = str(_main_scan_exc)
                                                            self._channel_stream = mux_stream
                                                            spice_link_info["display_link_sent"] = True
                                                            self.secondary_channels = list(spice_link_info.get("secondary_channels") or [])
                                                            # After secondary channels are up, send/resend agent logon.
                                                            # - YD_DEFER_AGENT_LOGON=1: first logon happens here
                                                            # - else YD_LOGON_AFTER_DISPLAY=1: resend full sequence
                                                            do_after = (
                                                                os.environ.get("YD_DEFER_AGENT_LOGON", "0") not in ("0", "false", "False", "")
                                                                or os.environ.get("YD_LOGON_AFTER_DISPLAY", "0") not in ("0", "false", "False", "")
                                                            )
                                                            if do_after:
                                                                try:
                                                                    msgs_ad = list(getattr(self, "_agent_msgs", None) or agent_msgs or [])
                                                                    use_18b = os.environ.get("YD_AGENT_HDR18", "0") not in ("0", "false", "False", "")
                                                                    sent_ad = []
                                                                    for atype, adata in msgs_ad:
                                                                        vd_payload = build_vdagent_message(atype, adata)
                                                                        sm = build_spice_data_header(107, vd_payload, serial=cser, with_sub_list=use_18b)
                                                                        fr = build_proxy_u16_frame(0x0A, 1, sm)
                                                                        if not spice_link_info.get("agent_tx_head"):
                                                                            spice_link_info["agent_tx_head"] = fr[:48].hex()
                                                                            spice_link_info["agent_tx_hdr"] = "18b" if use_18b else "14b"
                                                                            spice_link_info["agent_tx_first_type"] = int(atype)
                                                                            spice_link_info["agent_tx_first_vd_head"] = vd_payload[:24].hex()
                                                                        ssock.sendall(fr)
                                                                        self.tls_app_tx += len(fr)
                                                                        cser += 1
                                                                        sent_ad.append(int(atype))
                                                                        time.sleep(0.03)
                                                                    self.agent_logon_sent = True
                                                                    self.agent_logon_sent_types = list(sent_ad)
                                                                    self._agent_msgs = list(msgs_ad)
                                                                    spice_link_info["agent_logon_sent"] = True
                                                                    spice_link_info["agent_logon_sent_types"] = list(sent_ad)
                                                                    spice_link_info["agent_logon_after_display"] = True
                                                                    spice_link_info["agent_logon_resent_after_display"] = True
                                                                    more_ad = _recv_and_account(3.5)
                                                                    spice_link_info.setdefault("agent_rx_types", []).extend(more_ad)
                                                                    rx_all2 = list(spice_link_info.get("agent_rx_types") or [])
                                                                    spice_link_info["rx_types_unique"] = sorted(set(int(x) for x in rx_all2))
                                                                    spice_link_info["channels_list_seen"] = any(tt == 104 for tt in rx_all2)
                                                                    spice_link_info["rx_has_109"] = any(tt == 109 for tt in rx_all2)
                                                                    self.channels_list_seen = bool(spice_link_info["channels_list_seen"])
                                                                    self.agent_rx_types = list(dict.fromkeys(rx_all2))[-40:]
                                                                except Exception as _lad_exc:
                                                                    spice_link_info["agent_logon_after_display_error"] = str(_lad_exc)
                                                            else:
                                                                more_after = _recv_and_account(1.0)
                                                                spice_link_info.setdefault("agent_rx_types", []).extend(more_after)
                                                        except Exception as _dexc:
                                                            spice_link_info["display_link_error"] = str(_dexc)
                                                except Exception as _aexc:
                                                    spice_link_info["attach_channels_error"] = str(_aexc)
                                                # If guest agent announces logon state=0 (not logged on), resend logon once.
                                                # Native handle_agent_msg_announce_usr_logon_state re-calls user_logon_info on state==0.
                                                try:
                                                    state0_seen = False
                                                    for m in _scan_proxy_spice(bytes(rx_acc))[0]:
                                                        if m.get("typ") != 109:  # SPICE_MSG_MAIN_AGENT_DATA
                                                            continue
                                                        pl = m.get("payload") or b""
                                                        # vdagent header: protocol u32, type u32, opaque u64, size u32
                                                        if len(pl) >= 20:
                                                            vtype = struct.unpack_from("<I", pl, 4)[0]
                                                            vsize = struct.unpack_from("<I", pl, 16)[0]
                                                            body = pl[20:20+vsize]
                                                            if vtype == 0x10 and len(body) >= 4:
                                                                stv = struct.unpack_from("<I", body, 0)[0]
                                                                spice_link_info.setdefault("agent_logon_states", []).append(stv)
                                                                if stv == 0:
                                                                    state0_seen = True
                                                    if state0_seen and os.environ.get("YD_RESEND_LOGON", "0") not in ("0", "false", "False", ""):
                                                        for atype, adata in agent_msgs:
                                                            sm = build_spice_data_header(
                                                                107,
                                                                build_vdagent_message(atype, adata),
                                                                serial=cser,
                                                                with_sub_list=(os.environ.get("YD_AGENT_HDR18", "0") not in ("0", "false", "False", "")),
                                                            )
                                                            ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                            self.tls_app_tx += 4 + len(sm)
                                                            cser += 1
                                                            time.sleep(0.04)
                                                        more3 = _recv_and_account(2.5)
                                                        spice_link_info.setdefault("agent_rx_types", []).extend(more3)
                                                        spice_link_info["agent_logon_resent_state0"] = True
                                                        self._spice_serial = int(cser)
                                                except Exception as _exc:
                                                    spice_link_info["agent_logon_state0_error"] = str(_exc)

                                                # Native does not push a duplicate immediately; an early second
                                                # sequence can make CMSS discard the main-channel state.
                                                if (
                                                    os.environ.get("YD_RESEND_LOGON", "0") not in ("0", "false", "False", "")
                                                    and not any(t in (109, 110, 111, 107) for t in (spice_link_info.get("agent_rx_types") or []))
                                                ):
                                                    for atype, adata in agent_msgs:
                                                        sm = build_spice_data_header(
                                                            107,
                                                            build_vdagent_message(atype, adata),
                                                            serial=cser,
                                                            with_sub_list=(os.environ.get("YD_AGENT_HDR18", "0") not in ("0", "false", "False", "")),
                                                        )
                                                        ssock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
                                                        self.tls_app_tx += 4 + len(sm)
                                                        cser += 1
                                                        time.sleep(0.05)
                                                    more2 = _recv_and_account(2.5)
                                                    spice_link_info.setdefault("agent_rx_types", []).extend(more2)
                                                    spice_link_info["agent_logon_resent"] = True
                                                    self._spice_serial = int(cser)
                                                if rx_acc:
                                                    spice_link_info["agent_logon_rx"] = len(rx_acc) - len(head)
                                                    spice_link_info["agent_logon_rx_head"] = bytes(rx_acc[len(head):len(head)+64]).hex()
                                            except Exception as exc:
                                                spice_link_info["agent_logon_error"] = str(exc)

                                        except Exception as exc:
                                            spice_link_info["ticket_error"] = str(exc)
                                    else:
                                        spice_link_info["main_error"] = main_parsed
                                except Exception as exc:
                                    spice_link_info["main_tunnel_error"] = str(exc)
                                break
                            continue

                        framed = link_name.startswith("framed_") or link_name.startswith("frame_")
                        key = link_name.split("_", 1)[1] if framed else link_name
                        if key not in variants:
                            key = "cmss"
                        raw_link = variants[key]
                        link = _frame(raw_link) if framed else raw_link
                        ssock.settimeout(timeout)
                        ssock.sendall(link)
                        self.tls_app_tx += len(link)
                    except Exception as exc:
                        spice_link_info["attempts"].append({"variant": link_name, "error": f"send:{exc}"})
                        continue

                    reply_buf = bytearray()
                    ssock.settimeout(1.8)
                    deadline = time.time() + 1.8
                    while time.time() < deadline and len(reply_buf) < 16:
                        try:
                            chunk = ssock.recv(8192)
                        except socket.timeout:
                            break
                        except Exception:
                            break
                        if not chunk:
                            break
                        reply_buf.extend(chunk)
                        self.tls_app_rx += len(chunk)
                        if len(reply_buf) >= 16:
                            magic = struct.unpack_from("<I", reply_buf, 0)[0]
                            if magic == 0x51444552:
                                size = struct.unpack_from("<I", reply_buf, 12)[0]
                                need = 16 + size
                                while len(reply_buf) < need and time.time() < deadline:
                                    try:
                                        more = ssock.recv(8192)
                                    except Exception:
                                        break
                                    if not more:
                                        break
                                    reply_buf.extend(more)
                                    self.tls_app_rx += len(more)
                            break

                    parsed = (
                        parse_spice_link_reply(bytes(reply_buf))
                        if reply_buf
                        else {"ok": False, "reason": "no reply"}
                    )
                    attempt = {
                        "variant": link_name,
                        "tx_len": len(link),
                        "rx_len": len(reply_buf),
                        "rx_head": bytes(reply_buf[:24]).hex(),
                        "parsed": parsed,
                    }
                    spice_link_info["attempts"].append(attempt)
                    if reply_buf and reply_buf[0] == 0x2A:
                        spice_link_info = {
                            "ok": True,
                            "variant": link_name,
                            "tx_len": len(link),
                            "rx_len": len(reply_buf),
                            "rx_head": bytes(reply_buf[:24]).hex(),
                            "reason": "proxy 2a ack",
                            # mark
                            "attempts": spice_link_info.get("attempts", []),
                        }
                        # Follow with a small 0a capability frame used by realtime aux
                        try:
                            f540 = bytearray(540)
                            f540[0] = 0x0A
                            f540[1] = int(link[1] if link and link[0]==0x1A else 1) & 0xFF
                            struct.pack_into("<I", f540, 2, 536)
                            struct.pack_into("<I", f540, 12, 0x14)
                            f540[532] = 1
                            ssock.sendall(bytes(f540))
                            self.tls_app_tx += len(f540)
                            ssock.settimeout(1.2)
                            more = ssock.recv(16384)
                            if more:
                                self.tls_app_rx += len(more)
                                spice_link_info["rx_len"] = self.tls_app_rx
                                spice_link_info["follow_rx_head"] = more[:24].hex()
                        except Exception as exc:
                            spice_link_info["follow_error"] = str(exc)
                        break
                    if parsed.get("ok") and reply_buf:
                        spice_link_info = dict(parsed)
                        spice_link_info["variant"] = link_name
                        spice_link_info["tx_len"] = len(link)
                        spice_link_info["attempts"] = attempt and spice_link_info.get("attempts") or []
                        # keep attempts compact
                        spice_link_info["attempts"] = [attempt]
                        body = bytes(reply_buf[16:])
                        pub_n = None
                        if len(body) >= 132:
                            pub_n = body[4:132]
                            if all(b == 0 for b in pub_n):
                                pub_n = body[-128:]
                        ticket = build_spice_ticket(self.spice_key or "", pub_n=pub_n)
                        # ticket may be framed when compression/proxy path active
                        ticket_payloads = [ticket, _frame(ticket)]
                        for tp in ticket_payloads:
                            try:
                                ssock.sendall(tp)
                                self.tls_app_tx += len(tp)
                                ticket_sent = True
                                break
                            except Exception as exc:
                                spice_err = f"ticket send failed: {exc}"
                        ssock.settimeout(1.5)
                        try:
                            more = ssock.recv(16384)
                            if more:
                                self.tls_app_rx += len(more)
                        except Exception:
                            pass
                        break
                    # if peer closed after this variant, reopen is handled by holder reconnect
                    if not reply_buf:
                        # try next variant on same socket only if still open
                        try:
                            ssock.getpeername()
                        except Exception:
                            spice_err = f"peer closed after {link_name}"
                            break

                if not order:
                    spice_link_info = {"ok": True, "variant": "hold", "reason": "passive hold after step2/ice/tls"}
            except Exception as exc:
                spice_err = str(exc)

            self.connected = bool(s2.get("ok") and tls_ok and (self.ice_sent or not ice) and not self._transport_failure())
            self.aux_connected = False
            aux_err = ""
            try:
                mobile = getattr(self, "mobile", "") or os.environ.get("YD_MOBILE") or ""
                if self.connected and os.environ.get("YD_ENABLE_AUX_ICE", "0") == "1":
                    aux_sock, _meta = open_cag_base_socket(
                        self.ag_ip,
                        int(self.ag_port),
                        dest_host=self.dest_host,
                        dest_port=int(self.dest_port or 5100),
                        spice_key=self.spice_key,
                        guest_user=self.guest_user,
                        guest_password=self.guest_password,
                        vmid=self.vmid,
                        timeout=timeout,
                    )
                    for fr in build_aux_ice_bootstrap(mobile=mobile, seq0=7):
                        aux_sock.sendall(fr)
                    aux_sock.settimeout(1.0)
                    try:
                        _ = aux_sock.recv(8192)
                    except Exception:
                        pass
                    self._aux_sock = aux_sock
                    self.aux_connected = True
            except Exception as exc:
                aux_err = str(exc)
                self._aux_sock = None
            self.started_at = time.time()
            if isinstance(spice_link_info, dict) and str(spice_link_info.get("variant") or "").startswith("proxy"):
                self.proxy_mode = True
            if self.connected and (self.main_init_seen or self.ticket_ok):
                self.auth_stage = "holding"
                self.last_error = ""
            elif self.connected and (self.tls_app_rx > 0 or self.aux_connected):
                self.auth_stage = "holding" if self.tls_app_rx > 0 else "holding_aux"
                self.last_error = "" if self.tls_app_rx > 0 else (aux_err or spice_err or "")
            elif self.connected:
                self.auth_stage = "holding_no_app"
                self.last_error = spice_err or ice_err or aux_err or "tls up but no server app data yet"
            else:
                self.auth_stage = "step2_failed"
                self.last_error = tls_err or ice_err or spice_err or self.last_error

            # The initial surface/stream-create and first video packets are
            # normally consumed by the main-channel negotiation drains before
            # the hold thread starts.  Replay the already decrypted proxy
            # stream through the same demultiplexer so screenshots do not lose
            # the keyframe and tile layout.
            if "rx_acc" in locals() and self.connected and self.proxy_mode:
                try:
                    initial = bytes(getattr(self, "_wire_plaintext", b"") or b"")
                    if initial:
                        self._process_hold_spice(initial, ssock)
                except Exception as exc:
                    spice_link_info["initial_rx_observe_error"] = str(exc)

            auth_ok = self._start_hold_if_ready(spice_link_info)
            return {
                "ok": auth_ok,
                "step1_reply_len": len(reply),
                "step2_reply": s2,
                "step2_reply_len": len(step2_reply or b""),
                "tls": tls_ok,
                "tls_error": tls_err,
                "tls_profile": getattr(self, "_tls_profile", ""),
                "ice_error": ice_err,
                "ice_sent": self.ice_sent,
                "tls_app_rx": self.tls_app_rx,
                "tls_app_tx": self.tls_app_tx,
                "spice_link": spice_link_info if "spice_link_info" in locals() else {},
                "ticket_sent": ticket_sent if "ticket_sent" in locals() else False,
                "status": self.status(),
                "message": "" if auth_ok else (self.last_error or "desktop auth not established"),
            }

    def _start_hold_if_ready(self, link: dict[str, Any]) -> bool:
        # Use the existing connect result as the thread gate. A socket with
        # application data alone is not evidence of a usable proxy desktop.
        failure = self._transport_failure()
        if failure:
            self._mark_close(failure)
            return False
        if not self.connected:
            return False
        if self.proxy_mode and not (self.main_linked or self.ticket_ok or self.main_init_seen):
            self.auth_stage = "main_link_failed"
            # Do not persist exception text or raw negotiation frames.
            parsed = link.get("main_parsed") or {}
            if "main_tunnel_error" in link:
                self.last_error = "桌面主通道建立出错"
            elif parsed.get("error_code"):
                self.last_error = "云端拒绝建立桌面主通道"
            elif not link.get("main_rx_len"):
                self.last_error = "未收到桌面主通道应答"
            else:
                self.last_error = "桌面主通道应答不完整或无法识别"
            return False
        self.session_connected_at = time.time()
        self.hold_last_tx_at = self.session_connected_at
        self._thread = threading.Thread(
            target=self._hold_loop, name=f"desktop-session-{self.vmid[:8] or 'na'}", daemon=True
        )
        self._thread.start()
        return True

    def connect_with_retry(self, attempts: int = 3, timeout: float = 20.0, delay: float = 3.0) -> dict[str, Any]:
        """Retry when CAG drops the main REDQ reply during tunnel setup."""
        best: dict[str, Any] = {"ok": False, "message": "not attempted"}
        n = max(1, int(attempts))
        for idx in range(n):
            try:
                best = self.connect(timeout=timeout)
                sl = best.get("spice_link") or {}
                if best.get("ok") and (sl.get("main_linked") or self.main_linked):
                    return best
            except Exception as exc:
                best = {"ok": False, "message": str(exc)}
            self.close()
            if idx + 1 < n:
                time.sleep(max(0.0, float(delay)))
        return best

    def _hold_loop(self) -> None:
        sock = self._ssl or self._sock
        if not sock:
            return
        try:
            sock.settimeout(5.0)
        except Exception:
            pass
        if not self.hold_last_tx_at:
            self.hold_last_tx_at = time.time()
        try:
            heartbeat_idle = float(
                os.environ.get("YD_HOLD_HEARTBEAT_IDLE", str(PROXY_HEARTBEAT_IDLE_SECONDS))
            )
        except (TypeError, ValueError):
            heartbeat_idle = PROXY_HEARTBEAT_IDLE_SECONDS
        # 30 seconds is the native protocol floor, not merely a default.  A
        # diagnostic override may lengthen the timer, but must never make the
        # client churn proxy health frames faster than the real client.
        heartbeat_idle = max(PROXY_HEARTBEAT_IDLE_SECONDS, min(300.0, heartbeat_idle))
        while not self._stop.is_set():
            try:
                self.hold_ticks += 1
                socks = [sock]
                if getattr(self, "_aux_sock", None) is not None:
                    socks.append(self._aux_sock)
                r, _, x = select.select(socks, [], socks, 2.0)
                if self._stop.is_set():
                    break
                if x:
                    self._mark_close("socket exceptional")
                    break
                if r:
                    for s in list(r):
                        try:
                            data = s.recv(16384)
                        except (socket.timeout, TimeoutError, ssl.SSLWantReadError):
                            continue
                        except Exception as exc:
                            self._mark_close(f"socket read error: {type(exc).__name__}: {exc}")
                            return
                        if not data:
                            if s is sock:
                                self._mark_close("desktop session closed by peer")
                                return
                            try:
                                s.close()
                            except Exception:
                                pass
                            self._aux_sock = None
                            self.aux_connected = False
                            continue
                        if s is sock:
                            self.tls_app_rx += len(data)
                            if self.auth_stage in ("holding_no_app", "post_tls", "holding", "holding_aux"):
                                self.auth_stage = "holding"
                                if not self.last_error or "no server app data" in str(self.last_error):
                                    self.last_error = ""
                            if self.proxy_mode:
                                try:
                                    self._process_hold_spice(data, sock)
                                except Exception as exc:
                                    if not self.last_error:
                                        self.last_error = f"hold spice process: {exc}"
                else:
                    if self.proxy_mode:
                        try:
                            self._maybe_resend_agent_logon(sock, force=False)
                        except Exception:
                            pass
                if self.proxy_mode and proxy_heartbeat_due(
                    self.hold_last_tx_at, time.time(), heartbeat_idle
                ):
                    try:
                        heartbeat = build_proxy_heartbeat_frame()
                        sock.sendall(heartbeat)
                        self.tls_app_tx += len(heartbeat)
                        self.hold_heartbeats += 1
                        self.hold_last_tx_at = time.time()
                    except Exception as exc:
                        self._mark_close(f"proxy heartbeat failed: {type(exc).__name__}: {exc}")
                        break
            except Exception as exc:
                self._mark_close(f"hold loop error: {type(exc).__name__}: {exc}")
                break

    def _mark_close(self, reason: str) -> None:
        if self._stop.is_set():
            return
        self.last_error = str(reason or "desktop session closed")[:300]
        self.close_reason = self.last_error
        self.close_at = time.time()
        self.connected = False
        self.auth_stage = "closed"

    def send_channel_message(self, seq: int, msg_type: int, payload: bytes = b"") -> bool:
        """Send a client message on an established secondary proxy channel."""
        with self._lock:
            sock = self._ssl
            if sock is None:
                return False
            serial = int(self._channel_serial.get(int(seq), 1) or 1)
            sm = build_spice_data_header(int(msg_type), payload, serial=serial)
            frame = build_proxy_u16_frame(0x0A, int(seq) & 0xFF, sm)
            try:
                sock.sendall(frame)
            except Exception as exc:
                self.last_error = f"channel {seq} send failed: {exc}"
                return False
            self.tls_app_tx += len(frame)
            self.hold_last_tx_at = time.time()
            self._channel_serial[int(seq)] = serial + 1
            return True

    def send_agent_message(self, vd_type: int, data: bytes = b"") -> bool:
        """Send a VD-agent message on the main channel."""
        with self._lock:
            sock = self._ssl
            if sock is None:
                return False
            serial = int(getattr(self, "_spice_serial", 1) or 1)
            sm = build_spice_data_header(107, build_vdagent_message(int(vd_type), data), serial=serial)
            frame = build_proxy_u16_frame(0x0A, 1, sm)
            try:
                sock.sendall(frame)
            except Exception as exc:
                self.last_error = f"agent send failed: {exc}"
                return False
            self.tls_app_tx += len(frame)
            self.hold_last_tx_at = time.time()
            self.agent_tx_packets.append({"type": int(vd_type), "size": len(data), "hex": bytes(data[:96]).hex()})
            if len(self.agent_tx_packets) > 32:
                del self.agent_tx_packets[:16]
            self._spice_serial = serial + 1
            return True

    def send_monitors_config(
        self,
        monitors: list[dict[str, int] | tuple[int, ...]] | None = None,
        *,
        use_pos: bool = True,
        extended_tail: bytes | None = None,
    ) -> bool:
        """Send VDAgentMonitorsConfig (CMSS type 2).

        If ``monitors`` is omitted the current primary surface and any monitor
        reported by the display channel are used.  The configured list is kept
        for status/audit even when the transport send fails.
        """
        if monitors is None:
            monitors = list(getattr(self, "server_monitors", []) or [])
            if not monitors:
                monitors = [
                    {
                        "width": int(getattr(self, "display_width", 0) or 1920),
                        "height": int(getattr(self, "display_height", 0) or 1080),
                        "depth": int(getattr(self, "display_bits", 0) or 32),
                        "x": 0,
                        "y": 0,
                    }
                ]
        try:
            payload = cmss.build_monitors_config(monitors, use_pos=use_pos, extended_tail=extended_tail)
        except cmss.ProtocolError as exc:
            self.last_error = f"invalid monitor config: {exc}"
            return False
        ok = self.send_agent_message(cmss.VD_AGENT_MONITORS_CONFIG, payload)
        if ok:
            parsed = cmss.parse_monitors_config(payload)
            self.server_monitors = list(parsed["monitors"])
            self.display_num = len(self.server_monitors)
            self.redirect_state["monitors_config_sent"] = True
        return ok

    def set_display_num(self, display_num: int, *, flags: int = 0) -> bool:
        try:
            payload = cmss.build_set_display_num(display_num, flags=flags)
        except cmss.ProtocolError as exc:
            self.last_error = str(exc)
            return False
        ok = self.send_agent_message(cmss.VD_AGENT_SET_DISPLAY_NUM, payload)
        if ok:
            self.display_num = int(display_num)
        return ok

    def set_dynamic_screen(self, enabled: bool) -> bool:
        """Send the vendor dynamic-monitor enable/disable record."""
        payload = cmss.build_dynamic_screen(enabled)
        ok = self.send_agent_message(cmss.VD_AGENT_DYNAMIC_SCREEN, payload)
        if ok:
            self.dynamic_screen_on = int(bool(enabled))
            self.redirect_state["dynamic_screen_sent"] = bool(enabled)
        return ok

    def set_display_config(
        self,
        *,
        flags: int | None = None,
        color_depth: int = 32,
        disable_wallpaper: bool = False,
        disable_font_smooth: bool = False,
        disable_animation: bool = False,
        set_color_depth: bool = True,
    ) -> bool:
        if flags is None:
            flags, color_depth = cmss.display_quality_flags(
                disable_wallpaper=disable_wallpaper,
                disable_font_smooth=disable_font_smooth,
                disable_animation=disable_animation,
                color_depth=color_depth if set_color_depth else None,
            )
        payload = cmss.build_display_config(flags=flags, color_depth=color_depth)
        ok = self.send_agent_message(cmss.VD_AGENT_DISPLAY_CONFIG, payload)
        if ok:
            self.display_config = cmss.parse_display_config(payload)
        return ok

    def set_display_quality(self, quality: int | str) -> bool:
        if isinstance(quality, str):
            name = quality.strip().lower()
            mapping = {
                "auto": 0,
                "adaptive": 0,
                "fluency": 1,
                "smooth": 1,
                "standard": 2,
                "high": 4,
                "hd": 4,
                "ultra": 7,
                "uhd": 7,
                "lossless": 7,
                "极速": 1,
                "流畅": 1,
                "标准": 2,
                "高清": 4,
                "超清": 7,
                "超高清": 7,
                "自适应": 0,
                "无损": 7,
            }
            if name not in mapping:
                self.last_error = f"unknown display quality: {quality!r}"
                return False
            value = cmss.display_quality_wire(mapping[name])
        else:
            raw = int(quality)
            # Small numeric values are user quality levels.  Native callers
            # use packed values (quality in bits 0..2, display mode in bits
            # 4..7), so preserve values >= 16 as already encoded.
            value = raw if raw >= 16 else cmss.display_quality_wire(raw)
        payload = cmss.build_display_quality(value)
        ok = self.send_channel_message(cmss.CHANNEL_DISPLAY, cmss.DISPLAY_CS_MSG["PING"], payload)
        if ok:
            self.display_quality = value
            self.display_quality_level = cmss.display_quality_level(value)
        return ok

    def set_display_fps(self, fps: int) -> bool:
        value = max(1, min(240, int(fps)))
        payload = cmss.build_display_fps(value)
        ok = self.send_channel_message(cmss.CHANNEL_DISPLAY, cmss.DISPLAY_CS_MSG["PING"], payload)
        if ok:
            self.display_fps = value
        return ok

    def set_playback_volume(self, volume: int, *, time_ms: int = 0) -> bool:
        payload = cmss.build_playback_volumesync(volume, time_ms)
        ok = self.send_channel_message(cmss.CHANNEL_PLAYBACK, cmss.PLAYBACK_CS_MSG["VOLUMESYNC"], payload)
        if ok:
            self.audio_volume = [int(max(0, min(0xFFFF, int(volume))))]
        return ok

    def set_playback_mute(self, muted: bool, *, time_ms: int = 0) -> bool:
        payload = cmss.build_playback_volumestate(1 if muted else 0, time_ms)
        ok = self.send_channel_message(cmss.CHANNEL_PLAYBACK, cmss.PLAYBACK_CS_MSG["VOLUMESTATE"], payload)
        if ok:
            self.audio_mute = bool(muted)
        return ok

    def set_record_mode(self, mode: int, *, time_ms: int | None = None) -> bool:
        stamp = int(time.time() * 1000) if time_ms is None else int(time_ms)
        return self.send_channel_message(
            cmss.CHANNEL_RECORD,
            cmss.RECORD_CS_MSG["MODE"],
            cmss.build_record_mode(stamp, mode),
        )

    def send_record_start_mark(self, time_ms: int | None = None) -> bool:
        stamp = int(time.time() * 1000) if time_ms is None else int(time_ms)
        return self.send_channel_message(
            cmss.CHANNEL_RECORD,
            cmss.RECORD_CS_MSG["START_MARK"],
            cmss.build_record_start_mark(stamp),
        )

    def send_agent_heartbeat(self, value: Any = b"") -> bool:
        return self.send_agent_message(cmss.VD_AGENT_HEARTBEAT, cmss.build_agent_heartbeat(value))

    def send_terminal_info(self, value: Any) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_TERMINAL_INFO, cmss.build_terminal_info(value))

    def send_common_info(self, value: Any) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_COMMON_INFO, cmss.build_common_info(value))

    def send_alarm_info(self, value: Any, *, disable_policy: int = 0, client_connect_type: int = 0) -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_ALARM_INFO,
            cmss.build_alarm_info(disable_policy, client_connect_type, value),
        )

    def send_agent_reply(self, original_type: int, error: int = 0) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_REPLY, cmss.build_agent_reply(original_type, error))

    def request_dpi_list(self) -> bool:
        # Native spice_main_send_agent_get_dpi_list sends type 0x93 with an
        # empty body and requires capability bit 29.
        return self.send_agent_message(cmss.VD_AGENT_DPI_SCALING_INFO, b"")

    def set_dpi(self, display_id: int, dpi: int, *, extend_var: int = 0) -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_SET_DPI_COMMON,
            cmss.build_set_dpi(display_id, dpi, extend_var=extend_var),
        )

    def launch_third_party_app(self, app_name: str, params: Any = None, *, extend: list[int] | None = None) -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_LAUNCH_THIRD_PARTY_APP,
            cmss.build_launch_third_party_app(app_name, params, extend=extend),
        )

    def request_my_ip_address(self) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_MYIPADDRESS_REQUEST, b"")

    def request_version(self, cmd: int = 1) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_VERSION_REQ, cmss.build_version_req(cmd))

    def send_access_token(self, token: str | bytes) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_ACCESS_TOKEN, cmss.build_access_token(token))

    def send_vendor_token(self, token_type: int, token: bytes = b"") -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_TOKEN,
            cmss.build_vendor_token(token_type, token),
        )

    def send_pass_through(self, module_id: int, data: bytes = b"") -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_PASSTHROUGH_MESSAGE,
            cmss.build_pass_through(module_id, data),
        )

    def send_pass_through_new(self, data: bytes = b"") -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_PASSTHROUGH_MESSAGE_NEW,
            cmss.build_pass_through_new(data),
        )

    def request_third_party_app_info(self, app_name: str) -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_GET_THIRD_PARTY_APP_INFO,
            cmss.build_get_third_party_app_info(app_name),
        )

    def send_input_unicode(self, codepoint: int) -> bool:
        """Send the four-byte ``INPUT_UNICODE`` record used by the Linux client."""
        return self.send_agent_message(
            cmss.VD_AGENT_INPUT_UNICODE,
            struct.pack("<I", int(codepoint) & 0xFFFFFFFF),
        )

    def set_client_type(self, client_type: int) -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_CLIENT_TYPE,
            cmss.build_simple_u32_agent(client_type),
        )

    def set_screen_black(self, enabled: bool) -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_SCREEN_BLACK,
            cmss.build_simple_u32_agent(1 if enabled else 0),
        )

    def send_pro_assistance(self, flags: int, command: str | bytes = b"") -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_PRO_ASSISTANCE,
            cmss.build_pro_assistance(flags, command),
        )

    def send_vm_component_port(self, source_id: int, port: int) -> bool:
        return self.send_agent_message(
            cmss.VD_AGENT_VM_COMPONENT_PORT,
            cmss.build_vm_component_port(source_id, port),
        )

    def set_input_redirect(self, enabled: bool) -> bool:
        ok = self.send_agent_message(cmss.VD_AGENT_INPUT_REDIRECT, cmss.build_simple_u32_agent(1 if enabled else 0))
        if ok:
            self.input_redirect_state = 1 if enabled else 0
        return ok

    def send_touch_inject(
        self,
        operation: int,
        pt1_x: int,
        pt1_y: int,
        pt2_x: int = 0,
        pt2_y: int = 0,
        *,
        windows: bool = False,
    ) -> bool:
        """Inject one Android/Windows CMSS touch contact record."""
        msg_type = (
            cmss.VD_AGENT_TOUCH_INJECT_WIN if windows else cmss.VD_AGENT_TOUCH_INJECT
        )
        return self.send_agent_message(
            msg_type,
            cmss.build_touch_inject(operation, pt1_x, pt1_y, pt2_x, pt2_y),
        )

    def send_usb_redirect_check(self, state: int) -> bool:
        ok = self.send_agent_message(cmss.VD_AGENT_USB_REDIRECT_CHECK, cmss.build_simple_u32_agent(int(state)))
        if ok:
            self.usb_redirect_state = int(state)
        return ok

    def send_client_heartbeat(self, value: Any = 0) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_CLIENT_HEARTBEAT, cmss.build_agent_heartbeat(value))

    def send_client_clipboard_state(self, state: int) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_CLIENT_CLIPBOARD_STATE, cmss.build_client_clipboard_state(state))

    def send_ole_clipboard_audit_state(self, enabled: bool | int = False) -> bool:
        """Send the native OLE clipboard audit state (agent type 209)."""
        return self.send_agent_message(
            cmss.VD_AGENT_SET_OLE_CLIPBOARD_AUDIT_INFO,
            cmss.build_simple_u32_agent(1 if enabled else 0),
        )

    def set_hdr_enabled(self, enabled: bool) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_SET_HDR_FLAG, cmss.build_simple_u32_agent(1 if enabled else 0))

    def set_screen_refresh_rate(self, hz: int) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_SCREEN_REFRESH_RATE, cmss.build_simple_u32_agent(int(hz)))

    def set_vm_lock_idle_timeout(self, seconds: int) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_SET_VM_LOCK_IDELTIMEOUT, cmss.build_simple_u32_agent(int(seconds)))

    def set_network_status(self, status: int) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_NETWORK_STATUS, cmss.build_simple_u32_agent(int(status)))

    def set_delay_from_client(self, delay_ms: int) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_DELAY_FROM_CLIENT, cmss.build_simple_u32_agent(int(delay_ms)))

    def set_netprinter_language(self, language: bytes | str) -> bool:
        raw = language.encode("utf-8") if isinstance(language, str) else bytes(language or b"")
        return self.send_agent_message(cmss.VD_AGENT_SET_NETPRINTER_LANGUAGE, raw)

    def set_android_clipboard(self, value: bytes | str) -> bool:
        raw = value.encode("utf-8") if isinstance(value, str) else bytes(value or b"")
        return self.send_agent_message(cmss.VD_AGENT_SET_ANDROID_CLIPBOARD, raw)

    def get_android_clipboard(self) -> bool:
        return self.send_agent_message(cmss.VD_AGENT_GET_ANDROID_CLIPBOARD, b"")

    def send_ole_notify_connect(self, port: int, reconnect: bool = False) -> bool:
        """Register/refresh the local OLE clipboard bridge with the guest."""
        if not (0 < int(port) <= 65535):
            self.last_error = "OLE clipboard port is out of range"
            return False
        ok = self.send_agent_message(
            cmss.VD_AGENT_CB_OLE_RECONNECT,
            cmss.build_ole_notify_connect(port, reconnect),
        )
        if ok:
            self.redirect_state["ole_clipboard"] = {
                "port": int(port),
                "reconnect": bool(reconnect),
            }
        return ok

    def clipboard_set_file_list(self, action: str, paths: list[str]) -> bool:
        try:
            payload = cmss.build_clipboard_file_list(action, paths)
        except cmss.ProtocolError as exc:
            self.last_error = str(exc)
            return False
        ok = self.send_agent_message(cmss.VD_AGENT_CLIPBOARD, cmss.build_clipboard_data(cmss.CLIPBOARD_FILE_LIST, payload))
        if ok:
            self.clipboard_offer_text = None
            self.clipboard_offer_png = None
            self.clipboard_offer_files = {"action": action, "paths": list(paths)}
            self.clipboard_file_list = {"action": action, "paths": list(paths)}
        return ok

    def send_watch_mode_ack(self, state: int = 1) -> bool:
        """Complete SpiceMsgcMainLoginAckFromWatchClient on the main channel."""
        ok = self.send_channel_message(cmss.CHANNEL_MAIN, cmss.MAIN_CS_MSG["LOGIN_ACK_FROM_WATCH_CLIENT"], cmss.build_watch_mode_login_ack(state))
        if ok:
            self.watch_mode_state = int(state)
            self.watch_mode_acks.append(int(state))
            if len(self.watch_mode_acks) > 16:
                self.watch_mode_acks = self.watch_mode_acks[-8:]
        return ok

    def send_watch_mode_agent_ack(self, state: int = 1) -> bool:
        """Reply to the normal client through VD-agent watch message 218."""
        ok = self.send_agent_message(
            cmss.VD_AGENT_WATCH_MODE_LOGIN_ACK_REPLY_FROM_NORMAL_CLIENT,
            cmss.build_watch_mode_agent_ack(state),
        )
        if ok:
            self.watch_mode_peer_state = int(state)
            self.watch_mode_events.append({"direction": "tx", "state": int(state)})
        return ok

    def send_roaming_info(self, fields: list[str | bytes]) -> bool:
        try:
            payload = cmss.build_roaming_info(fields)
            parsed = cmss.parse_roaming_info(payload)
        except cmss.ProtocolError as exc:
            self.last_error = str(exc)
            return False
        ok = self.send_agent_message(cmss.VD_AGENT_CLIENT_APPDATA, payload)
        if ok:
            self.roaming_info = parsed
        return ok

    def send_main_message(self, msg_type: int, payload: bytes = b"") -> bool:
        return self.send_channel_message(cmss.CHANNEL_MAIN, int(msg_type), bytes(payload or b""))

    def send_server_disconnect_vm(self) -> bool:
        """Send native CMSS main-channel 0x75 disconnect-vm notification."""
        with self._lock:
            return self._send_server_disconnect_vm_unlocked()

    def _send_server_disconnect_vm_unlocked(self) -> bool:
        sock = self._ssl
        if sock is None or self._transport_failure() or not bool(getattr(self, "main_linked", False)):
            return False
        serial = int(getattr(self, "_spice_serial", 1) or 1)
        message = build_spice_data_header(
            cmss.MAIN_CS_MSG["DISCONNECT_VM"],
            struct.pack("<II", 0, 0),
            serial=serial,
        )
        frame = build_proxy_u16_frame(0x0A, 1, message)
        try:
            old_timeout = sock.gettimeout()
        except Exception:
            old_timeout = None
        try:
            try:
                sock.settimeout(1.0)
            except Exception:
                pass
            sock.sendall(frame)
            self.tls_app_tx += len(frame)
            self._spice_serial = serial + 1
            self.server_disconnect_sent = True
            # Give the CAG/agent time to observe the notification before FIN.
            time.sleep(0.25)
            return True
        except Exception as exc:
            self.last_error = f"disconnect-vm send failed: {exc}"
            return False
        finally:
            if old_timeout is not None:
                try:
                    sock.settimeout(old_timeout)
                except Exception:
                    pass

    def send_migrate_connected(self) -> bool:
        ok = self.send_main_message(cmss.MAIN_CS_MSG["MIGRATE_CONNECTED"])
        if ok:
            self.migration_stage = "connected"
            self._record_migration("client_migrate_connected")
        return ok

    def send_migrate_connect_error(self) -> bool:
        ok = self.send_main_message(cmss.MAIN_CS_MSG["MIGRATE_CONNECT_ERROR"])
        if ok:
            self.migration_stage = "connect_error"
            self._record_migration("client_migrate_connect_error")
        return ok

    def send_migrate_end(self) -> bool:
        ok = self.send_main_message(cmss.MAIN_CS_MSG["MIGRATE_END"])
        if ok:
            self.migration_stage = "end"
            self._record_migration("client_migrate_end")
        return ok

    def send_migrate_dst_do_seamless(self, src_version: int) -> bool:
        ok = self.send_main_message(
            cmss.MAIN_CS_MSG["MIGRATE_DST_DO_SEAMLESS"],
            cmss.build_main_migrate_dst_do_seamless(src_version),
        )
        if ok:
            self.migration_stage = "dst_do_seamless"
            self._record_migration("client_dst_do_seamless", {"src_mig_version": src_version})
        return ok

    def send_migrate_connected_seamless(self) -> bool:
        ok = self.send_main_message(cmss.MAIN_CS_MSG["MIGRATE_CONNECTED_SEAMLESS"])
        if ok:
            self.migration_stage = "connected_seamless"
            self._record_migration("client_migrate_connected_seamless")
        return ok

    def _record_migration(self, event: str, info: dict[str, Any] | None = None) -> None:
        data = dict(info or {})
        safe = {
            "event": str(event),
            "port": int(data.get("port") or 0),
            "sport": int(data.get("sport") or 0),
            "host_len": len(str(data.get("host") or "")),
            "cert_subject_len": len(str(data.get("cert_subject") or "")),
        }
        if "src_mig_version" in data:
            safe["src_mig_version"] = int(data["src_mig_version"])
        self.migration_events.append(safe)
        if len(self.migration_events) > 64:
            self.migration_events = self.migration_events[-32:]
        self.migration_info = safe

    def _process_main_control(self, msg_type: int, body: bytes) -> None:
        """Observe main-channel migration/roaming messages without leaking targets."""
        try:
            if msg_type == cmss.MAIN_MSG["MIGRATE_BEGIN"]:
                info = cmss.parse_main_migrate_begin(body)
                self.migration_stage = "begin"
                self._record_migration("migrate_begin", info)
            elif msg_type == cmss.MAIN_MSG["MIGRATE_CANCEL"]:
                self.migration_stage = "cancelled"
                self._record_migration("migrate_cancel")
            elif msg_type == cmss.MAIN_MSG["MIGRATE_SWITCH_HOST"]:
                info = cmss.parse_main_migration_dst_info(body, 0)[0]
                self.migration_stage = "switch_host"
                self._record_migration("switch_host", info)
            elif msg_type == cmss.MAIN_MSG["MIGRATE_END"]:
                self.migration_stage = "end"
                self._record_migration("migrate_end")
            elif msg_type == cmss.MAIN_MSG["MIGRATE_BEGIN_SEAMLESS"]:
                info = cmss.parse_main_migrate_begin_seamless(body)
                self.migration_stage = "seamless_begin"
                self._record_migration("migrate_begin_seamless", info)
            elif msg_type in (
                cmss.MAIN_MSG["MIGRATE_DST_SEAMLESS_ACK"],
                cmss.MAIN_MSG["MIGRATE_DST_SEAMLESS_NACK"],
            ):
                ack = msg_type == cmss.MAIN_MSG["MIGRATE_DST_SEAMLESS_ACK"]
                self.migration_stage = "seamless_ack" if ack else "seamless_nack"
                self._record_migration("seamless_ack" if ack else "seamless_nack")
            elif msg_type == cmss.MAIN_MSG.get("VM_REBOOT"):
                self._record_migration("vm_reboot")
            elif msg_type == cmss.MAIN_MSG["VM_SHUTDOWN"]:
                self._record_migration("vm_shutdown")
        except (cmss.ProtocolError, ValueError, struct.error) as exc:
            self.last_error = f"main migration decode failed: {exc}"

    def send_smartcard_vsc(self, wire: bytes) -> bool:
        return self.send_channel_message(cmss.CHANNEL_SMARTCARD, 101, bytes(wire or b""))

    def smartcard_reader_add(self, name: str, *, reader_id: int = 0, min_mbufs: int = 0) -> bool:
        from . import smartcard

        try:
            wire = smartcard.build_reader_add(name, reader_id=reader_id, min_mbufs=min_mbufs)
        except smartcard.SmartcardProtocolError as exc:
            self.last_error = str(exc)
            return False
        return self.send_smartcard_vsc(wire)

    def smartcard_apdu(self, apdu: bytes, *, reader_id: int = 0) -> bool:
        from . import smartcard

        try:
            wire = smartcard.build_apdu(apdu, reader_id=reader_id)
        except smartcard.SmartcardProtocolError as exc:
            self.last_error = str(exc)
            return False
        return self.send_smartcard_vsc(wire)

    def send_port_event(self, seq: int, event: int) -> bool:
        return self.send_channel_message(int(seq), cmss.PORT_CS_MSG["EVENT"], cmss.build_port_event(event))

    def send_port_data(self, seq: int, data: bytes) -> bool:
        return self.send_channel_message(int(seq), cmss.PORT_CS_MSG["DATA"], bytes(data or b""))

    def send_usb_from_client(self, usbipc_head: Mapping[str, Any] | bytes, payload: bytes = b"") -> bool:
        body = cmss.build_usb_from_client(usbipc_head, payload)
        ok = self.send_agent_message(cmss.VD_AGENT_USB_FROM_CLIENT, body)
        if ok:
            self.redirect_state["usb_last_send"] = int(time.time())
        return ok

    def send_redirect_control(self, feature: str, payload: bytes | None = None, **fields: Any) -> bool:
        """Send a typed redirection control packet on the VD-agent channel.

        This is the common control plane used by camera/disk/printer/TWAIN
        redirection.  Data-plane bytes remain the caller's responsibility; the
        method never substitutes a vendor DLL call.  ``payload`` may be raw
        bytes or omitted when ``fields`` describe a JSON control object.
        """
        feature_key = str(feature or "").strip().lower().replace("-", "_")
        types = {
            "usb": cmss.VD_AGENT_USB_FROM_CLIENT,
            "camera": cmss.VD_AGENT_CAMERA_REDIRECT,
            "disk": cmss.VD_AGENT_REDIRECT_DISK,
            "disk_del": cmss.VD_AGENT_REDIRECT_DISK_DEL,
            "directory": cmss.VD_AGENT_REDIRECT_DIR,
            "directory_del": cmss.VD_AGENT_REDIRECT_DEATH_DIR_DEL,
            "scanner": cmss.VD_AGENT_TWAIN_REDIRECT,
            "printer": cmss.VD_AGENT_SET_NETPRINTER_LANGUAGE,
            "file_transfer": cmss.VD_AGENT_DO_FILETRANS,
            "input": cmss.VD_AGENT_INPUT_REDIRECT,
            "usb_check": cmss.VD_AGENT_USB_REDIRECT_CHECK,
            "cancel": cmss.VD_AGENT_CANCEL_REDIRECT,
            "ole_reconnect": cmss.VD_AGENT_CB_OLE_RECONNECT,
            "android_clipboard": cmss.VD_AGENT_SET_ANDROID_CLIPBOARD,
        }
        if feature_key not in types:
            self.last_error = f"unknown redirect feature: {feature}"
            return False
        if payload is not None:
            body = bytes(payload)
        elif fields:
            body = json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        else:
            body = b""
        ok = self.send_agent_message(types[feature_key], body)
        if ok:
            self.redirect_state[feature_key] = {
                "last_send": int(time.time()),
                "bytes": len(body),
            }
        return ok

    def send_twain_redirect(
        self,
        *,
        enabled: bool,
        ip: str | int,
        port: int,
        user_name: str | bytes = b"",
        h_vdi_handle: int = 0,
    ) -> bool:
        """Send the native 408-byte TWAIN redirection control record."""
        from . import redirect_protocol

        try:
            payload = redirect_protocol.build_redirect_twain_msg(
                is_import=bool(enabled),
                is_linux_vm=self.profile.key.startswith("uos"),
                ip=ip,
                port=port,
                user_name=user_name,
                vmid=self.vmid,
                h_vdi_handle=h_vdi_handle,
            )
        except redirect_protocol.RedirectProtocolError as exc:
            self.last_error = str(exc)
            return False
        ok = self.send_agent_message(cmss.VD_AGENT_TWAIN_REDIRECT, payload)
        if ok:
            self.redirect_state["scanner"] = {
                "enabled": bool(enabled),
                "bytes": len(payload),
                "endpoint_port": int(port),
            }
        return ok

    def send_vdisk_redirect(
        self,
        *,
        operation: str | int,
        disk_type: str | int,
        disk_index: int,
        access: str | int,
        ip: str | int,
        port: int,
        local_path: str,
        session_id: int = 0,
        is_vm_ipv6: bool | None = None,
        label_name: str | bytes = b"",
        icon_type: int = 0,
    ) -> bool:
        """Send the native 2332-byte UOS vdisk redirection control record."""
        from . import redirect_protocol

        try:
            payload = redirect_protocol.build_redirect_vdisk_msg(
                operation=operation,
                is_linux_vm=self.profile.key.startswith("uos"),
                disk_type=disk_type,
                disk_index=disk_index,
                disk_access_type=access,
                ip=ip,
                port=port,
                local_path=local_path,
                vmid=self.vmid,
                session_id=session_id,
                is_vm_ipv6=is_vm_ipv6,
                label_name=label_name,
                icon_type=icon_type,
            )
        except redirect_protocol.RedirectProtocolError as exc:
            self.last_error = str(exc)
            return False
        ok = self.send_agent_message(cmss.VD_AGENT_REDIRECT_DISK, payload)
        if ok:
            self.redirect_state["disk"] = {
                "operation": operation,
                "disk_index": int(disk_index),
                "bytes": len(payload),
                "endpoint_port": int(port),
            }
        return ok

    def send_mouse_position(self, x: int, y: int, display_id: int = 0, buttons_state: int = 0) -> bool:
        return self.send_channel_message(
            # SpiceMsgcInputsMousePosition is packed: uint32 x, uint32 y,
            # uint16 buttons_state, uint8 display_id.  The vendor marshaller
            # adds each field at its natural size; padding here shifts the
            # display id and makes the guest ignore the event.
            3,
            112,
            struct.pack(
                "<IIHB",
                int(x) & 0xFFFFFFFF,
                int(y) & 0xFFFFFFFF,
                int(buttons_state) & 0xFFFF,
                int(display_id) & 0xFF,
            ),
        )

    def send_mouse_motion(self, dx: int, dy: int, buttons_state: int = 0) -> bool:
        # SpiceMsgcInputsMouseMotion: int32 dx, int32 dy, uint16 buttons_state.
        return self.send_channel_message(3, 111, struct.pack("<iiH", int(dx), int(dy), int(buttons_state) & 0xFFFF))

    def send_mouse_button(self, button: int, pressed: bool, buttons_state: int) -> bool:
        # SpiceMsgcInputsMousePress/Release: uint8 button, uint16 state.
        return self.send_channel_message(
            3,
            113 if pressed else 114,
            struct.pack("<BH", int(button) & 0xFF, int(buttons_state) & 0xFFFF),
        )

    def send_mouse_click(self, x: int, y: int, button: int = 1) -> bool:
        """Position, press and release a mouse button in one deterministic sequence."""
        ok = self.send_mouse_position(x, y, 0, 0)
        ok = self.send_mouse_button(button, True, 1 << max(0, int(button) - 1)) and ok
        ok = self.send_mouse_button(button, False, 0) and ok
        return ok

    def send_key_scancode(self, scancode: int, pressed: bool, extended: bool = False) -> bool:
        # Native H3C mapping (libspice-client-glib keycode_to_scancode):
        #   base = (scancode & 0x7f) | (0x80 if released else 0)
        #   if extended: swap low byte into bits 8..15, then OR 0xE0
        # E0-prefixed make/release therefore look like 0x5be0/0xdbe0 on the
        # wire (little endian e0 5b / e0 db), not the 0x100 marker used by
        # some upstream SPICE clients.
        code = (int(scancode) & 0x7F) | (0 if pressed else 0x80)
        if extended:
            code = ((code & 0xFF) << 8) | 0xE0
        return self.send_channel_message(3, 101 if pressed else 102, struct.pack("<I", code & 0xFFFFFFFF))

    _PC_SCANCODES = {
        "1": 0x02, "2": 0x03, "3": 0x04, "4": 0x05, "5": 0x06,
        "6": 0x07, "7": 0x08, "8": 0x09, "9": 0x0A, "0": 0x0B,
        "a": 0x1E, "b": 0x30, "c": 0x2E, "d": 0x20, "e": 0x12,
        "f": 0x21, "g": 0x22, "h": 0x23, "i": 0x17, "j": 0x24,
        "k": 0x25, "l": 0x26, "m": 0x32, "n": 0x31, "o": 0x18,
        "p": 0x19, "q": 0x10, "r": 0x13, "s": 0x1F, "t": 0x14,
        "u": 0x16, "v": 0x2F, "w": 0x11, "x": 0x2D, "y": 0x15,
        "z": 0x2C,
        "-": 0x0C, "=": 0x0D, "[": 0x1A, "]": 0x1B,
        ";": 0x27, "'": 0x28, "`": 0x29, "\\": 0x2B,
        ",": 0x33, ".": 0x34, "/": 0x35, " ": 0x39, "\n": 0x1C, "\r": 0x1C,
        "\t": 0x0F, "@": 0x1E, ":": 0x27, "_": 0x0C, "+": 0x0D,
        "escape": 0x01, "esc": 0x01, "backspace": 0x0E,
        "tab": 0x0F, "enter": 0x1C, "ctrl": 0x1D,
        "shift": 0x2A, "alt": 0x38,
    }
    _SHIFT_SCANCODES = set('~!@#$%^&*()_+{}|:"<>?')
    _EXTENDED_SCANCODES = {
        "insert": 0x52,
        "delete": 0x53,
        "home": 0x47,
        "end": 0x4F,
        "pageup": 0x49,
        "pagedown": 0x51,
        "left": 0x4B,
        "right": 0x4D,
        "up": 0x48,
        "down": 0x50,
        "win": 0x5B,
        "rwin": 0x5C,
        "menu": 0x5D,
        "rctrl": 0x1D,
        "ralt": 0x38,
        "printscreen": 0x37,
        "numlock": 0x45,
        "divide": 0x35,
    }

    def send_key(self, name: str, pressed: bool) -> bool:
        key = str(name or "").lower()
        if key in self._EXTENDED_SCANCODES:
            return self.send_key_scancode(self._EXTENDED_SCANCODES[key], pressed, extended=True)
        code = self._PC_SCANCODES.get(key)
        if code is None:
            return False
        return self.send_key_scancode(code, pressed)

    def send_combo(self, *keys: str, delay: float = 0.02) -> bool:
        """Press keys in order and release them in reverse order."""
        pressed: list[str] = []
        ok = True
        try:
            for key in keys:
                if not self.send_key(str(key), True):
                    ok = False
                    break
                pressed.append(str(key))
                if delay:
                    time.sleep(float(delay))
            time.sleep(max(float(delay), 0.03))
        finally:
            for key in reversed(pressed):
                ok = self.send_key(key, False) and ok
                if delay:
                    time.sleep(float(delay))
        return ok

    def send_text(self, text: str, delay: float = 0.015) -> bool:
        """Type ASCII text through SPICE scancode events (not UI automation)."""
        import time as _time

        ok = True
        for ch in str(text):
            shifted = ch.isupper() or ch in self._SHIFT_SCANCODES
            key = ch.lower() if ch.isalpha() else ch
            if shifted:
                key = {
                    "~": "`", "!": "1", "@": "2", "#": "3", "$": "4",
                    "%": "5", "^": "6", "&": "7", "*": "8", "(": "9",
                    ")": "0", "_": "-", "+": "=", "{": "[", "}": "]",
                    "|": "\\", ":": ";", '"': "'", "<": ",", ">": ".",
                    "?": "/",
                }.get(ch, key)
            code = self._PC_SCANCODES.get(key)
            if code is None:
                ok = False
                continue
            if shifted:
                ok = self.send_key_scancode(0x2A, True) and ok
            ok = self.send_key_scancode(code, True) and ok
            ok = self.send_key_scancode(code, False) and ok
            if shifted:
                ok = self.send_key_scancode(0x2A, False) and ok
            if delay:
                _time.sleep(float(delay))
        return ok

    def clipboard_grab_text(self) -> bool:
        # CMSS VD-agent enum is not upstream SPICE's enum.  In this build
        # capabilities are type 6, clipboard GRAB is type 7, REQUEST is 8,
        # RELEASE is 9 and CLIPBOARD data is type 4 (confirmed in the H3C
        # libspice main-channel switch).  The CMSS capability bits do not
        # enable CLIPBOARD_SELECTION, so no 4-byte selection prefix is used.
        return self.send_agent_message(7, struct.pack("<I", 1))

    @staticmethod
    def clipboard_state_value(
        *, client_to_vm: bool = True, vm_to_client: bool = True
    ) -> int:
        """Build the native two-pair ``CLIENT_CLIPBOARD_STATE`` bitfield.

        With both clipboard directions enabled the native Ecloud client sends
        state 15 over agent message type 84.  Missing this handshake is enough
        for the guest to receive a GRAB but never publish its own text grab.
        """
        bit = (1 if client_to_vm else 0) + (2 if vm_to_client else 0)
        return bit | (bit << 2)

    def initialize_clipboard(
        self,
        *,
        client_to_vm: bool = True,
        vm_to_client: bool = True,
        audit: bool = False,
    ) -> bool:
        """Send the native clipboard permission and OLE audit handshake."""
        state = self.clipboard_state_value(
            client_to_vm=client_to_vm, vm_to_client=vm_to_client
        )
        state_ok = self.send_client_clipboard_state(state)
        audit_ok = self.send_ole_clipboard_audit_state(1 if audit else 0)
        return bool(state_ok and audit_ok)

    def clipboard_grab_types(self, types: list[int] | tuple[int, ...]) -> bool:
        values = [int(t) for t in types if int(t) > 0]
        if not values:
            return False
        return self.send_agent_message(7, struct.pack("<" + "I" * len(values), *values))

    def clipboard_set_text(self, text: str) -> bool:
        """Offer local UTF-8 text to the guest clipboard.

        Clipboard data is request-driven in SPICE.  Sending an unsolicited
        VD_AGENT_CLIPBOARD packet is interpreted incorrectly by the guest, so
        publish a GRAB and remember the payload.  When the guest asks for text
        in ``VD_AGENT_CLIPBOARD_REQUEST`` we answer on the same main channel.
        """
        value = text or ""
        ok = self.clipboard_grab_text()
        if ok:
            self.clipboard_offer_text = value
            self.clipboard_offer_png = None
        return ok

    def clipboard_set_png(self, png: bytes) -> bool:
        payload = bytes(png or b"")
        if not payload.startswith(b"\x89PNG"):
            return False
        # Advertise only the format that can actually be served.  Native
        # guests ask for the first advertised compatible format and a grab
        # containing text plus PNG with no text payload leaves the guest
        # waiting for a TEXT response it can never receive.
        ok = self.clipboard_grab_types([cmss.CLIPBOARD_IMAGE_PNG])
        if ok:
            self.clipboard_offer_text = None
            self.clipboard_offer_png = payload
        return ok

    def clipboard_request_text(self) -> bool:
        return self.send_agent_message(8, struct.pack("<I", 1))

    def clipboard_request_png(self) -> bool:
        return self.send_agent_message(8, struct.pack("<I", 2))

    def clipboard_request_file_list(self) -> bool:
        return self.send_agent_message(8, struct.pack("<I", 6))

    def clipboard_request_format(self, clipboard_type: int, *, by_demand: bool = False) -> bool:
        """Request one guest format over the legacy or CB format protocol."""
        body = struct.pack("<I", int(clipboard_type) & 0xFFFFFFFF)
        wire_type = (
            cmss.VD_AGENT_CB_FORMAT_DATA_REQUEST
            if by_demand
            else cmss.VD_AGENT_CLIPBOARD_REQUEST
        )
        return self.send_agent_message(wire_type, body)

    def clipboard_release(self) -> bool:
        return self.send_agent_message(9, b"")

    def audio_payload_wav(self) -> bytes | None:
        """Return captured raw playback audio as a PCM WAV file.

        SPICE mode 1 is raw PCM; mode 3 is Opus and is decoded with libopus.
        Other legacy codecs remain retained but are not mislabelled as PCM.
        """
        start = dict(getattr(self, "audio_start", {}) or {})
        mode = int((getattr(self, "audio_mode", {}) or {}).get("mode", -1))
        channels = int(start.get("channels") or 0)
        frequency = int(start.get("frequency") or 0)
        audio_format = int(start.get("format") or 0)
        raw = bytes(getattr(self, "audio_payload", b"") or b"")
        if mode == 3:  # SPICE_AUDIO_DATA_MODE_OPUS
            records = list(getattr(self, "audio_records", []) or [])
            if not records or frequency <= 0 or channels <= 0:
                return None
            try:
                from .audio_decode import decode_packets

                raw = decode_packets(
                    (pkt for _stamp, pkt in records),
                    frequency,
                    channels,
                )
            except Exception as exc:
                self.last_error = f"audio opus decode failed: {exc}"
                return None
        if mode not in (1, 3) or audio_format != 1 or channels <= 0 or frequency <= 0 or not raw:
            return None
        try:
            import io
            import wave

            out = io.BytesIO()
            with wave.open(out, "wb") as wav:
                wav.setnchannels(channels)
                wav.setsampwidth(2)
                wav.setframerate(frequency)
                wav.writeframes(raw)
            return out.getvalue()
        except Exception as exc:
            self.last_error = f"audio wav encode failed: {exc}"
            return None

    def send_record_data(self, pcm: bytes) -> bool:
        """Send microphone PCM to the guest record channel (raw S16 mode)."""
        start = dict(getattr(self, "record_start", {}) or {})
        if not start or int(start.get("format") or 0) != 1:
            return False
        return self.send_channel_message(6, 101, struct.pack("<I", int(time.time() * 1000) & 0xFFFFFFFF) + bytes(pcm))

    def send_record_opus(
        self,
        pcm: bytes,
        *,
        frequency: int | None = None,
        channels: int | None = None,
        frame_size: int = 960,
        bitrate: int = 64000,
        time_ms: int | None = None,
    ) -> int:
        """Encode S16LE PCM with libopus and send RECORD_CS_MSG.DATA packets.

        Returns the number of packets accepted by the transport.  The native
        UOS path encodes 960 samples (20 ms at 48 kHz) per packet.  For the
        first data packet it also sends RECORD_MODE and RECORD_START_MARK when
        no session mode has been observed yet.
        """
        from .audio_encode import encode_pcm16

        start = dict(getattr(self, "record_start", {}) or {})
        rate = int(frequency or start.get("frequency") or 48000)
        nch = int(channels or start.get("channels") or 1)
        packets = encode_pcm16(pcm, rate, nch, frame_size=frame_size, bitrate=bitrate)
        if not packets:
            return 0
        base = int(time_ms if time_ms is not None else time.time() * 1000)
        if not start:
            self.set_record_mode(3, time_ms=base)
            self.send_record_start_mark(base)
        sent = 0
        packet_ms = max(1, int(frame_size * 1000 / rate))
        for index, packet in enumerate(packets):
            stamp = (base + index * packet_ms) & 0xFFFFFFFF
            if not self.send_channel_message(cmss.CHANNEL_RECORD, cmss.RECORD_CS_MSG["DATA"], cmss.build_record_data(stamp, packet)):
                break
            sent += 1
        return sent

    @staticmethod
    def _file_xfer_keyfile(name: str, size: int) -> bytes:
        safe = str(name or "file.bin").replace("\r", " ").replace("\n", " ")
        return (
            "[vdagent-file-xfer]\n"
            f"name={safe}\n"
            f"size={int(size)}\n"
        ).encode("utf-8") + b"\x00"

    def _allocate_file_xfer_task_id(self) -> int:
        """Allocate an id that is unique across fresh client processes.

        The guest agent is long-lived even when the CAG/TLS client restarts.
        A previously interrupted transfer can therefore keep id 1 reserved and
        make every later attempt fail immediately.  Native clients use a
        process-global counter; a random 31-bit range is safer for independent
        protocol clients and remains valid for the uint32 wire field.
        """
        candidate = int(getattr(self, "file_xfer_next_id", 0) or 0)
        if candidate <= 0:
            candidate = secrets.randbelow(0x7FFFFFFF - 1) + 1
            while candidate in self.file_xfer_tasks or candidate in self.file_xfer_incoming:
                candidate = secrets.randbelow(0x7FFFFFFF - 1) + 1
        self.file_xfer_next_id = (candidate + 1) & 0x7FFFFFFF or 1
        return candidate

    def send_file(
        self,
        name: str,
        data: bytes,
        *,
        chunk_size: int = 1900,
        task_id: int | None = None,
    ) -> int | None:
        """Start a host-to-guest file transfer through the VD agent.

        CMSS shifts the VD-agent enum by one after the clipboard block:
        FILE_XFER_START=10, FILE_XFER_STATUS=11, FILE_XFER_DATA=12.  The guest
        requests each chunk with status CAN_SEND_DATA; callers can inspect
        ``file_xfer_statuses`` and ``file_xfer_bytes_out`` for completion.
        """
        raw = bytes(data or b"")
        if task_id is None:
            task_id = self._allocate_file_xfer_task_id()
        else:
            task_id = int(task_id) & 0xFFFFFFFF
            if not task_id:
                self.last_error = "file transfer task id must be non-zero"
                return None
            self.file_xfer_next_id = (task_id + 1) & 0x7FFFFFFF or 1
        if task_id in self.file_xfer_tasks:
            self.last_error = f"file transfer task id already active: {task_id}"
            return None
        size = max(64, min(int(chunk_size), 1900))
        self.file_xfer_tasks[task_id] = {
            "name": str(name or "file.bin"),
            "data": raw,
            "offset": 0,
            "chunk_size": size,
            "direction": "to_guest",
            "status": "starting",
        }
        body = struct.pack("<I", task_id) + self._file_xfer_keyfile(name, len(raw))
        if not self.send_agent_message(10, body):
            self.file_xfer_tasks.pop(task_id, None)
            return None
        return task_id

    def _send_next_file_chunk(self, task_id: int) -> bool:
        task = self.file_xfer_tasks.get(int(task_id))
        if not isinstance(task, dict):
            return False
        raw = bytes(task.get("data") or b"")
        offset = int(task.get("offset") or 0)
        chunk_size = int(task.get("chunk_size") or 1900)
        if offset >= len(raw):
            if len(raw) == 0:
                body = struct.pack("<IQ", int(task_id), 0)
                return self.send_agent_message(12, body)
            task["status"] = "waiting_final_status"
            return True
        chunk = raw[offset : offset + chunk_size]
        body = struct.pack("<IQ", int(task_id), len(chunk)) + chunk
        if not self.send_agent_message(12, body):
            task["status"] = "send_failed"
            return False
        task["offset"] = offset + len(chunk)
        task["status"] = "sending"
        self.file_xfer_bytes_out += len(chunk)
        return True

    def cursor_png_bytes(self) -> bytes | None:
        """Encode the last ALPHA cursor as RGBA PNG (32-bit CMSS cursors)."""
        raw = getattr(self, "cursor_image", None) or b""
        w = int(getattr(self, "cursor_width", 0) or 0)
        h = int(getattr(self, "cursor_height", 0) or 0)
        if int(getattr(self, "cursor_type", -1)) != 0 or w <= 0 or h <= 0 or len(raw) != w * h * 4:
            return None
        try:
            import io
            from PIL import Image

            im = Image.frombytes("RGBA", (w, h), raw, "raw", "BGRA")
            out = io.BytesIO()
            im.save(out, format="PNG")
            return out.getvalue()
        except Exception:
            return None

    def display_png_bytes(self) -> bytes | None:
        """Decode all active CMSS ZIP/H.264 tiles into one PNG frame.

        CMSS changes the tile count when display quality changes: a 1280x1024
        desktop is four 320x1024 streams at one setting and sixteen 160x512
        streams at another.  The server destroys obsolete streams with type
        125, so the active stream map is authoritative.  Restricting decoding
        to a hard-coded four-tile tail leaves 3/4 of the 16-tile frame black.
        """
        streams = list((getattr(self, "display_streams", {}) or {}).values())
        if not streams:
            return None
        ids = {int(s.get("stream_id") or 0) for s in streams}
        packets = [
            p for p in (getattr(self, "display_video_packets", []) or [])
            if int(p.get("stream_id") or 0) in ids
        ]
        if not packets:
            return None
        width = max([int(s.get("right") or 0) for s in streams] + [int(self.display_width or 0), 1])
        height = max([int(s.get("bottom") or 0) for s in streams] + [int(self.display_height or 0), 1])
        try:
            from . import zip_video

            png, _tiles = zip_video.decode_frame(
                packets,
                {int(s["stream_id"]): s for s in streams},
                width=width,
                height=height,
            )
            return png
        except Exception as exc:
            self.last_error = f"display decode failed: {exc}"
            return None

    def display_standard_png_bytes(self) -> bytes | None:
        """Return the software-rendered standard-display surface, if present."""
        try:
            from . import spice_draw

            renderer = getattr(self, "_standard_renderer", None)
            if not isinstance(renderer, spice_draw.DisplayRenderer):
                return None
            return renderer.png_bytes()
        except Exception as exc:
            self.last_error = f"standard display encode failed: {exc}"
            return None

    def _apply_standard_display(self, typ: int, body: bytes) -> None:
        from . import spice_draw

        renderer = getattr(self, "_standard_renderer", None)
        if not isinstance(renderer, spice_draw.DisplayRenderer):
            renderer = spice_draw.DisplayRenderer()
            self._standard_renderer = renderer
        if typ == 101 and len(body) >= 12:
            width, height, bits = struct.unpack_from("<III", body, 0)
            renderer.surfaces.clear()
            surface_format = 16 if int(bits) == 16 else 32
            renderer.create_surface(0, int(width), int(height), fmt=surface_format)
            return
        if typ == 102:  # display mark: presentation pacing only, no pixel change
            return
        if typ == 103:  # display reset clears the primary canvas and palettes
            renderer.reset_display()
            return
        if typ == 314 and len(body) >= 20:
            sid, width, height, surface_format, _flags = struct.unpack_from(
                "<IIIII", body, 0
            )
            renderer.create_surface(
                int(sid), int(width), int(height), fmt=int(surface_format)
            )
            return
        if typ == 315 and len(body) >= 4:
            renderer.surfaces.pop(int(struct.unpack_from("<I", body, 0)[0]), None)
            return
        if 104 <= typ <= 108:
            renderer.apply_control(typ, body)
            return
        if 302 <= typ <= 313 or typ == 318:
            parsed = renderer.apply(typ, body)
            self.standard_draw_messages += 1
            if parsed.get("render_error"):
                self.standard_draw_errors.append(str(parsed["render_error"]))
                if len(self.standard_draw_errors) > 16:
                    self.standard_draw_errors = self.standard_draw_errors[-8:]

    def _process_secondary_message(self, seq: int, raw: bytes) -> None:
        if len(raw) < 19:
            return
        ser, typ, size, _sub, _enc = struct.unpack_from("<QHIIB", raw, 0)
        if not (0 < typ < 512) or size > len(raw) - 19:
            return
        body = raw[19 : 19 + size]
        key = (int(seq), int(ser), int(typ), int(size))
        if key in self._hold_seen_keys:
            return
        self._hold_seen_keys.add(key)
        if len(self._hold_seen_keys) > 4096:
            self._hold_seen_keys = set(list(self._hold_seen_keys)[-2048:])
        chan_stats = self.channel_rx_counts.setdefault(str(int(seq)), {})
        chan_stats[str(int(typ))] = int(chan_stats.get(str(int(typ)), 0)) + 1
        if seq == 2:
            if typ in (101, 102, 103, 314, 315) or 104 <= typ <= 108 or 302 <= typ <= 313 or typ == 318:
                self._apply_standard_display(int(typ), body)
            if typ == 101 and len(body) >= 12:
                self.display_width, self.display_height, self.display_bits = struct.unpack_from("<III", body, 0)
            elif typ == 314 and len(body) >= 20:
                _sid, self.display_width, self.display_height, self.display_bits, _flags = struct.unpack_from("<IIIII", body, 0)
            elif typ == 122:
                stream = parse_display_stream_create(body)
                if stream:
                    self.display_streams[int(stream["stream_id"])] = stream
            elif typ == 127:
                packet = parse_display_stream_data(body)
                if packet:
                    self.display_video_packets.append(packet)
                    if len(self.display_video_packets) > 4096:
                        del self.display_video_packets[:2048]
                self.display_frames += 1
                self.display_video_bytes += len(body)
            elif typ == cmss.DISPLAY_MSG["PING"] and len(body) >= 12:
                try:
                    ping = cmss.parse_display_ping(body)
                except cmss.ProtocolError as exc:
                    self.last_error = f"display ping decode failed: {exc}"
                else:
                    event = {k: ping.get(k) for k in ("id", "value", "kind", "quality", "application_mode", "fps") if ping.get(k) is not None}
                    self.display_pings.append(event)
                    if len(self.display_pings) > 32:
                        del self.display_pings[:16]
                    if int(ping.get("id") or 0) == cmss.DISPLAY_PING_SERVER_QUALITY:
                        value = int(ping.get("value") or 0)
                        self.server_display_quality = value & 0x7
                        self.server_display_mode = (value >> 4) & 0xF
                    elif int(ping.get("id") or 0) in (
                        cmss.DISPLAY_PING_SERVER_FRAME_RATE,
                        cmss.DISPLAY_PING_ADJUST_FPS,
                    ):
                        self.server_display_fps = int(ping.get("fps") or ping.get("value") or 0)
            elif typ == 125 and len(body) >= 4:
                stream_id = int(struct.unpack_from("<I", body, 0)[0])
                self.display_streams.pop(stream_id, None)
            elif typ == 317:
                try:
                    parsed_monitors = cmss.parse_display_monitors(body)
                    self.display_monitor_config = parsed_monitors
                    self.server_monitors = [
                        {
                            "width": int(h["width"]),
                            "height": int(h["height"]),
                            "depth": int(self.display_bits or 32),
                            "x": int(h["x"]),
                            "y": int(h["y"]),
                            "head_id": int(h["id"]),
                            "surface_id": int(h["surface_id"]),
                            "flags": int(h["flags"]),
                        }
                        for h in parsed_monitors["heads"]
                    ]
                except cmss.ProtocolError as exc:
                    self.last_error = f"display monitor decode failed: {exc}"
            elif typ in (123, 316) and len(body) >= 8:
                self.display_frames += 1
                self.display_video_bytes += len(body)
        elif seq == 3 and typ == 101 and len(body) >= 4:
            self.input_modifiers = int(struct.unpack_from("<I", body, 0)[0])
        elif seq == 3 and typ in (103, 111):
            # CMSS uses 103 for the native motion ACK.  Keep 111 as a
            # compatibility alias for older captures.
            self.mouse_motion_acks += 1
        elif seq == 4 and typ == 101 and len(body) >= 28:
            self.cursor_x, self.cursor_y = struct.unpack_from("<hh", body, 0)
            self.cursor_visible = bool(body[8])
            cflags = struct.unpack_from("<H", body, 9)[0]
            if not (cflags & 1):
                self.cursor_type = int(body[19])
                self.cursor_width, self.cursor_height, self.cursor_hot_x, self.cursor_hot_y = struct.unpack_from("<HHHH", body, 20)
                self.cursor_image = bytes(body[28:])
        elif seq == 5:
            if typ == 101:
                # SpiceMsgPlaybackPacket: uint32 time followed by codec bytes.
                if len(body) >= 4:
                    packet = bytes(body[4:])
                    self.audio_packets += 1
                    self.audio_bytes += len(packet)
                    if len(self.audio_payload) < 16 * 1024 * 1024:
                        self.audio_payload.extend(packet)
                    self.audio_records.append((int(struct.unpack_from("<I", body, 0)[0]), packet))
                    if len(self.audio_records) > 4096:
                        del self.audio_records[:2048]
            elif typ == 102 and len(body) >= 6:
                # SpiceMsgPlaybackMode: uint32 time, uint16 mode, codec extradata[].
                audio_time, audio_mode = struct.unpack_from("<IH", body, 0)
                self.audio_mode = {
                    "time": int(audio_time),
                    "mode": int(audio_mode),
                    "extra": bytes(body[6:]).hex(),
                }
            elif typ == 103 and len(body) >= 14:
                # SpiceMsgPlaybackStart: channels, format, frequency, time.
                channels, audio_format, frequency, audio_time = struct.unpack_from("<IHII", body, 0)
                self.audio_start = {
                    "channels": int(channels),
                    "format": int(audio_format),
                    "frequency": int(frequency),
                    "time": int(audio_time),
                }
            elif typ == 104:
                self.audio_start = {}
            elif typ == 105 and len(body) >= 1:
                n = min(int(body[0]), (len(body) - 1) // 2)
                self.audio_volume = list(struct.unpack_from("<" + "H" * n, body, 1))
            elif typ == 106 and len(body) >= 1:
                self.audio_mute = bool(body[0])
            elif typ == 107 and len(body) >= 4:
                self.audio_latency_ms = int(struct.unpack_from("<I", body, 0)[0])
            elif typ == 109 and len(body) >= 8:
                self.audio_volume = [int(cmss.parse_playback_volumesync(body)["volume"])]
            elif typ == 110 and len(body) >= 8:
                self.audio_mute = bool(cmss.parse_playback_volumestate(body)["muted"])
        elif seq == 6 and typ == 101:
            if len(body) >= 10:
                channels, audio_format, frequency = struct.unpack_from("<IHI", body, 0)
                self.record_start = {
                    "channels": int(channels),
                    "format": int(audio_format),
                    "frequency": int(frequency),
                }
            else:
                self.record_packets += 1
        elif seq == 6 and typ == 102:
            self.record_start = {}
        elif seq == 6 and typ == 103 and len(body) >= 1:
            # Server volume notifications use one byte per channel followed by
            # optional channel values; keep the raw count and values.
            n = min(int(body[0]), (len(body) - 1) // 2)
            self.audio_volume = list(struct.unpack_from("<" + "H" * n, body, 1))
        elif seq == 6 and typ == 104 and len(body) >= 1:
            self.audio_mute = bool(body[0])
        elif seq == cmss.CHANNEL_SMARTCARD and typ == 101:
            try:
                from . import smartcard

                parsed = smartcard.parse_vsc_messages(body)
            except smartcard.SmartcardProtocolError as exc:
                self.last_error = f"smartcard decode failed: {exc}"
            else:
                self.smartcard_rx.extend(parsed)
                if len(self.smartcard_rx) > 64:
                    self.smartcard_rx = self.smartcard_rx[-32:]
        elif seq not in (1, 2, 3, 4, 5, 6):
            if typ == cmss.PORT_MSG["INIT"]:
                try:
                    init = cmss.parse_port_init(body)
                except cmss.ProtocolError as exc:
                    self.last_error = f"port init decode failed: {exc}"
                else:
                    self.port_channels[str(int(seq))] = init
            elif typ == cmss.PORT_MSG["DATA"]:
                self.port_rx_bytes += len(body)
                item = self.port_channels.setdefault(str(int(seq)), {"name": "", "opened": True})
                item["last_rx_size"] = len(body)
                item["rx_bytes"] = int(item.get("rx_bytes", 0)) + len(body)
            elif typ == cmss.PORT_MSG["EVENT"] and len(body) >= 1:
                item = self.port_channels.setdefault(str(int(seq)), {"name": ""})
                item["event"] = int(body[0])
        elif seq == 1 and typ == cmss.MAIN_MSG["CHANNELS_LIST"]:
            try:
                parsed_channels = cmss.parse_channels_list(body)
            except cmss.ProtocolError as exc:
                self.last_error = f"channels list decode failed: {exc}"
            else:
                self.channels_list = list(parsed_channels["channels"])
        elif seq == 1 and typ == 109 and len(body) >= 20:
            self._process_agent_data(body)

    def _process_agent_data(self, body: bytes) -> None:
        """Decode one CMSS VD-agent message without duplicating channel logic."""
        try:
            msg = cmss.parse_agent_message(body)
        except cmss.ProtocolError as exc:
            self.last_error = f"agent decode failed: {exc}"
            return
        vtype = int(msg["type"])
        vbody = bytes(msg["body"])
        self.agent_rx_vtypes.append(vtype)
        if len(self.agent_rx_vtypes) > 128:
            self.agent_rx_vtypes = self.agent_rx_vtypes[-64:]
        key = str(vtype)
        self.agent_message_counts[key] = int(self.agent_message_counts.get(key, 0)) + 1
        self.agent_last_message = {
            "type": vtype,
            "name": cmss.agent_type_name(vtype),
            "size": len(vbody),
            "hex": vbody[:64].hex(),
        }
        try:
            self.agent_last_message["parsed"] = cmss.parse_agent_body(vtype, vbody)
        except Exception:
            # The raw observation above is still useful for vendor-only
            # messages whose schema was not present in this client build.
            pass
        if vtype in (4, 7, 8, 9):
            self.agent_clipboard_packets.append({"type": vtype, "size": len(vbody), "hex": bytes(vbody[:96]).hex()})
            if len(self.agent_clipboard_packets) > 32:
                del self.agent_clipboard_packets[:16]

        if vtype == cmss.VD_AGENT_ANNOUNCE_USR_LOGON_STATE and len(vbody) >= 4:
            self.agent_logon_state = int(struct.unpack_from("<I", vbody, 0)[0])
        elif vtype == cmss.VD_AGENT_ANNOUNCE_CAPABILITIES:
            try:
                parsed = cmss.parse_announce_capabilities(vbody)
                self.agent_caps_words = list(parsed["caps_words"])
            except cmss.ProtocolError as exc:
                self.last_error = f"capability decode failed: {exc}"
        elif vtype in (cmss.VD_AGENT_CLIPBOARD, cmss.VD_AGENT_CB_FORMAT_DATA_RESPONSE) and len(vbody) >= 4:
            try:
                parsed = cmss.parse_clipboard_data(vbody)
            except cmss.ProtocolError as exc:
                self.last_error = f"clipboard decode failed: {exc}"
            else:
                cb_type, cb_data = int(parsed["type"]), bytes(parsed["data"])
                if cb_type == cmss.CLIPBOARD_UTF8_TEXT:
                    self.clipboard_text = cb_data.decode("utf-8", "replace")
                elif cb_type == cmss.CLIPBOARD_IMAGE_PNG:
                    self.clipboard_png = cb_data
                elif cb_type == cmss.CLIPBOARD_IMAGE_TIFF:
                    self.clipboard_tiff = cb_data
                elif cb_type == cmss.CLIPBOARD_IMAGE_BMP:
                    self.clipboard_bmp = cb_data
                elif cb_type == cmss.CLIPBOARD_FILE_LIST:
                    try:
                        parsed_files = cmss.parse_clipboard_file_list(cb_data)
                    except cmss.ProtocolError as exc:
                        self.last_error = f"clipboard file list decode failed: {exc}"
                    else:
                        self.clipboard_file_list = {
                            "action": parsed_files["action"],
                            "paths": parsed_files["paths"],
                        }
        elif vtype in (cmss.VD_AGENT_CLIPBOARD_GRAB, cmss.VD_AGENT_CB_FORMAT_LIST) and len(vbody) >= 4:
            try:
                parsed = cmss.parse_clipboard_grab(vbody)
                self.remote_clipboard_types = list(parsed["types"])
                self.remote_clipboard_formats = [cmss.clipboard_type_name(x) for x in self.remote_clipboard_types]
                self.clipboard_grabs.append(self.remote_clipboard_types[-16:])
                if len(self.clipboard_grabs) > 64:
                    self.clipboard_grabs = self.clipboard_grabs[-32:]
            except cmss.ProtocolError as exc:
                self.last_error = f"clipboard grab decode failed: {exc}"
        elif vtype in (cmss.VD_AGENT_CLIPBOARD_REQUEST, cmss.VD_AGENT_CB_FORMAT_DATA_REQUEST) and len(vbody) >= 4:
            try:
                cb_type = int(cmss.parse_clipboard_request(vbody)["type"])
            except cmss.ProtocolError as exc:
                self.last_error = f"clipboard request decode failed: {exc}"
                return
            self.clipboard_requests.append(cb_type)
            if len(self.clipboard_requests) > 32:
                self.clipboard_requests = self.clipboard_requests[-16:]
            offer = None
            if cb_type == cmss.CLIPBOARD_UTF8_TEXT and self.clipboard_offer_text is not None:
                offer = cmss.build_clipboard_data(cb_type, self.clipboard_offer_text.encode("utf-8"))
            elif cb_type == cmss.CLIPBOARD_IMAGE_PNG and self.clipboard_offer_png is not None:
                offer = cmss.build_clipboard_data(cb_type, bytes(self.clipboard_offer_png))
            elif cb_type == cmss.CLIPBOARD_FILE_LIST and self.clipboard_offer_files:
                offer = cmss.build_clipboard_data(
                    cb_type,
                    cmss.build_clipboard_file_list(
                        str(self.clipboard_offer_files.get("action") or "copy"),
                        list(self.clipboard_offer_files.get("paths") or []),
                    ),
                )
            if offer is not None:
                # The legacy CLIPBOARD wire type (4) and the newer
                # CB_FORMAT_DATA_RESPONSE type (136) use the same u32 format +
                # payload shape, but the response must stay in the request's
                # protocol family.  A guest using format-list requests rejects
                # a type-4 response as an unsolicited clipboard update.
                response_type = (
                    cmss.VD_AGENT_CB_FORMAT_DATA_RESPONSE
                    if vtype == cmss.VD_AGENT_CB_FORMAT_DATA_REQUEST
                    else cmss.VD_AGENT_CLIPBOARD
                )
                self.send_agent_message(response_type, offer)
        elif vtype == cmss.VD_AGENT_CLIPBOARD_RELEASE:
            self.remote_clipboard_types = []
            self.remote_clipboard_formats = []
        elif vtype == cmss.VD_AGENT_SET_ANDROID_CLIPBOARD:
            self.android_clipboard = bytes(vbody)
        elif vtype == cmss.VD_AGENT_CB_OLE_RECONNECT and len(vbody) >= 8:
            try:
                parsed_ole = cmss.parse_ole_notify_connect(vbody)
            except cmss.ProtocolError as exc:
                self.last_error = f"OLE notify decode failed: {exc}"
            else:
                self.redirect_state["ole_clipboard"] = parsed_ole
        elif vtype == cmss.VD_AGENT_FILE_XFER_START and len(vbody) >= 5:
            task_id = int(struct.unpack_from("<I", vbody, 0)[0])
            meta = cmss.parse_file_xfer_keyfile(vbody[4:])
            expected = max(0, int(meta.get("size") or 0))
            if expected > int(getattr(self, "max_incoming_file_bytes", 64 * 1024 * 1024)):
                self.send_agent_message(cmss.VD_AGENT_FILE_XFER_STATUS, cmss.build_file_xfer_status(task_id, cmss.FILE_XFER_ERROR))
                return
            self.file_xfer_incoming[task_id] = {
                "name": str(meta.get("name") or "file.bin"),
                "size": expected,
                "data": bytearray(),
                "status": "receiving",
                "meta": str(meta.get("raw") or ""),
            }
            self.send_agent_message(cmss.VD_AGENT_FILE_XFER_STATUS, cmss.build_file_xfer_status(task_id, cmss.FILE_XFER_CAN_SEND_DATA))
        elif vtype == cmss.VD_AGENT_FILE_XFER_STATUS and len(vbody) >= 8:
            parsed = cmss.parse_file_xfer_status(vbody)
            task_id, result = int(parsed["id"]), int(parsed["result"])
            self.file_xfer_statuses.append((task_id, result))
            if len(self.file_xfer_statuses) > 128:
                del self.file_xfer_statuses[:64]
            task = self.file_xfer_tasks.get(task_id)
            if isinstance(task, dict):
                if result == cmss.FILE_XFER_CAN_SEND_DATA:
                    self._send_next_file_chunk(task_id)
                elif result in (cmss.FILE_XFER_CANCELLED, cmss.FILE_XFER_ERROR, cmss.FILE_XFER_SUCCESS, 4, 5, 6, 7):
                    task["status"] = "cancelled" if result == cmss.FILE_XFER_CANCELLED else "completed" if result == cmss.FILE_XFER_SUCCESS else "failed"
                    task["result"] = result
        elif vtype == cmss.VD_AGENT_FILE_XFER_DATA and len(vbody) >= 12:
            try:
                parsed = cmss.parse_file_xfer_data(vbody)
            except cmss.ProtocolError as exc:
                self.last_error = f"file data decode failed: {exc}"
                return
            task_id, chunk = int(parsed["id"]), bytes(parsed["data"])
            task = self.file_xfer_incoming.get(task_id)
            if isinstance(task, dict):
                buf = task.get("data")
                if not isinstance(buf, bytearray):
                    buf = task["data"] = bytearray()
                buf.extend(chunk)
                self.file_xfer_bytes_in += len(chunk)
                expected = int(task.get("size") or 0)
                if len(buf) > int(getattr(self, "max_incoming_file_bytes", 64 * 1024 * 1024)):
                    task["status"] = "too_large"
                    self.send_agent_message(cmss.VD_AGENT_FILE_XFER_STATUS, cmss.build_file_xfer_status(task_id, cmss.FILE_XFER_ERROR))
                elif expected and len(buf) > expected:
                    task["status"] = "invalid_size"
                    self.send_agent_message(cmss.VD_AGENT_FILE_XFER_STATUS, cmss.build_file_xfer_status(task_id, cmss.FILE_XFER_ERROR))
                elif expected and len(buf) >= expected:
                    task["status"] = "completed"
                    self.send_agent_message(cmss.VD_AGENT_FILE_XFER_STATUS, cmss.build_file_xfer_status(task_id, cmss.FILE_XFER_SUCCESS))
                else:
                    self.send_agent_message(cmss.VD_AGENT_FILE_XFER_STATUS, cmss.build_file_xfer_status(task_id, cmss.FILE_XFER_CAN_SEND_DATA))
        elif vtype == cmss.VD_AGENT_MONITORS_CONFIG:
            try:
                parsed = cmss.parse_monitors_config(vbody)
                self.server_monitors = list(parsed["monitors"])
                self.display_num = len(self.server_monitors)
            except cmss.ProtocolError as exc:
                self.last_error = f"monitor decode failed: {exc}"
        elif vtype == cmss.VD_AGENT_DISPLAY_CONFIG:
            try:
                self.display_config = cmss.parse_display_config(vbody)
            except cmss.ProtocolError as exc:
                self.last_error = f"display config decode failed: {exc}"
        elif vtype == cmss.VD_AGENT_SET_DISPLAY_NUM:
            try:
                self.display_num = int(cmss.parse_set_display_num(vbody)["display_num"])
            except cmss.ProtocolError as exc:
                self.last_error = f"display count decode failed: {exc}"
        elif vtype == cmss.VD_AGENT_DYNAMIC_SCREEN:
            try:
                self.dynamic_screen_on = int(cmss.parse_dynamic_screen(vbody)["state"])
            except cmss.ProtocolError as exc:
                self.last_error = f"dynamic screen decode failed: {exc}"
        elif vtype == cmss.VD_AGENT_WATCH_MODE_LOGIN_ACK_REPLY_FROM_NORMAL_CLIENT and len(vbody) >= 4:
            state = int(struct.unpack_from("<I", vbody, 0)[0])
            self.watch_mode_peer_state = state
            self.watch_mode_events.append({"direction": "rx", "state": state})
        elif vtype == cmss.VD_AGENT_END_WATCH_MODE:
            state = int(struct.unpack_from("<I", vbody, 0)[0]) if len(vbody) >= 4 else 0
            self.watch_mode_state = 0
            self.watch_mode_peer_state = state
            self.watch_mode_events.append({"direction": "rx", "state": state, "ended": True})
        elif vtype == cmss.VD_AGENT_REPLY and len(vbody) >= 8:
            reply_to, error = struct.unpack_from("<II", vbody, 0)
            self.agent_replies.append({"reply_to": int(reply_to), "error": int(error)})
            if len(self.agent_replies) > 32:
                self.agent_replies = self.agent_replies[-16:]
        elif vtype == cmss.VD_AGENT_DPI_SCALING_INFO:
            try:
                self.dpi_scaling = cmss.parse_dpi_scaling_info(vbody)
            except cmss.ProtocolError:
                self.dpi_scaling = {"raw": vbody.hex(), "size": len(vbody)}
        elif vtype == cmss.VD_AGENT_TERMINAL_INFO:
            self.terminal_info = cmss.parse_agent_body(vtype, vbody)
        elif vtype == cmss.VD_AGENT_COMMON_INFO:
            self.common_info = cmss.parse_agent_body(vtype, vbody)
        elif vtype == cmss.VD_AGENT_ALARM_INFO:
            self.alarm_info = cmss.parse_agent_body(vtype, vbody)
        elif vtype == cmss.VD_AGENT_LAUNCH_THIRD_PARTY_APP_RES and len(vbody) >= 548:
            result = cmss.parse_launch_third_party_app_result(vbody)
            self.launch_app_results.append(result)
            if len(self.launch_app_results) > 16:
                self.launch_app_results = self.launch_app_results[-8:]
        elif vtype == cmss.VD_AGENT_ICE_AVAILABLE:
            try:
                self.ice_protocol_info = cmss.parse_ice_protocol_info(vbody)
            except cmss.ProtocolError as exc:
                self.last_error = f"ICE info decode failed: {exc}"
        elif vtype == cmss.VD_AGENT_INPUT_REDIRECT and len(vbody) >= 4:
            self.input_redirect_state = int(struct.unpack_from("<I", vbody, 0)[0])
        elif vtype == cmss.VD_AGENT_USB_REDIRECT_CHECK and len(vbody) >= 4:
            self.usb_redirect_state = int(struct.unpack_from("<I", vbody, 0)[0])
        elif vtype == cmss.VD_AGENT_NETWORK_STATUS and len(vbody) >= 4:
            self.network_status = int(struct.unpack_from("<I", vbody, 0)[0])
        elif vtype == cmss.VD_AGENT_VM_IS_LOCKED and len(vbody) >= 4:
            self.vm_locked = int(struct.unpack_from("<I", vbody, 0)[0])
        elif vtype == cmss.VD_AGENT_CLIENT_ONLINE_INFO and len(vbody) >= 12:
            redirect, flash, window_client = struct.unpack_from("<III", vbody, 0)
            self.client_online_info = {"redirect": int(redirect), "install_flash": int(flash), "window_client": int(window_client)}
        elif vtype == cmss.VD_AGENT_HEARTBEAT:
            self.server_heartbeat_requests += 1
            self.send_agent_heartbeat(b"")
        elif vtype == cmss.VD_AGENT_SCREEN_MONITORS_CONFIG:
            # This vendor message is normally JSON; preserve it even when no
            # public schema is available, and expose typed monitor data when it
            # is byte-compatible with VDAgentMonitorsConfig.
            try:
                self.display_monitor_config = cmss.parse_monitors_config(vbody)
            except cmss.ProtocolError:
                self.display_monitor_config = {"raw": vbody.hex(), "size": len(vbody)}

    def _process_hold_spice(self, data: bytes, sock) -> None:
        """Demultiplex and observe all main/secondary channel frames."""
        if not data:
            return
        if not isinstance(getattr(self, "_hold_rx", None), bytearray):
            self._hold_rx = bytearray()
        self._hold_rx.extend(data)
        if len(self._hold_rx) > 2 * 1024 * 1024:
            del self._hold_rx[: len(self._hold_rx) - 1024 * 1024]
        if not isinstance(self._hold_seen_keys, set):
            self._hold_seen_keys = set()
        if not isinstance(self.agent_rx_types, list):
            self.agent_rx_types = []

        while len(self._hold_rx) >= 4:
            if self._hold_rx[0] not in (0x0A, 0x1A, 0x26, 0x2A):
                del self._hold_rx[0]
                continue
            otyp = int(self._hold_rx[0])
            oseq = int(self._hold_rx[1])
            olen = struct.unpack_from("<H", self._hold_rx, 2)[0]
            if olen <= 0:
                del self._hold_rx[0]
                continue
            if len(self._hold_rx) < 4 + olen:
                break
            payload = bytes(self._hold_rx[4 : 4 + olen])
            del self._hold_rx[: 4 + olen]
            if otyp != 0x0A:
                continue
            if oseq != 1:
                if payload and not payload.startswith(b"REDQ"):
                    sb = self._channel_stream.setdefault(oseq, bytearray())
                    sb.extend(payload)
                    while len(sb) >= 19:
                        m_ser, m_typ, m_sz, _m_sub, _m_enc = struct.unpack_from("<QHIIB", sb, 0)
                        if not (0 < m_typ < 512) or m_sz > 4 * 1024 * 1024:
                            del sb[0]
                            continue
                        if len(sb) < 19 + m_sz:
                            break
                        raw_msg = bytes(sb[: 19 + m_sz])
                        del sb[: 19 + m_sz]
                        self._process_secondary_message(oseq, raw_msg)
                continue
            if len(payload) < 19:
                continue
            ser, typ, size, _sub, _enc = struct.unpack_from("<QHIIB", payload, 0)
            if not (0 < typ < 512) or size > len(payload) - 19:
                continue
            body = payload[19 : 19 + size]
            key = (oseq, int(ser), int(typ), int(size))
            if key in self._hold_seen_keys:
                continue
            self._hold_seen_keys.add(key)
            if len(self._hold_seen_keys) > 4096:
                self._hold_seen_keys = set(list(self._hold_seen_keys)[-2048:])
            chan_stats = self.channel_rx_counts.setdefault(str(oseq), {})
            chan_stats[str(int(typ))] = int(chan_stats.get(str(int(typ)), 0)) + 1

            if oseq == 1:
                self.agent_rx_types.append(int(typ))
                if len(self.agent_rx_types) > 128:
                    self.agent_rx_types = self.agent_rx_types[-128:]
                if typ == 4:
                    cser = int(getattr(self, "_spice_serial", 1) or 1)
                    pong = build_spice_data_header(3, body, serial=cser)
                    sock.sendall(build_proxy_u16_frame(0x0A, 1, pong))
                    self.tls_app_tx += 4 + len(pong)
                    self.hold_last_tx_at = time.time()
                    self._spice_serial = cser + 1
                elif typ == 104:
                    self.channels_list_seen = True
                elif typ == 109 and len(body) >= 20:
                    self._process_agent_data(body)
                elif typ in {
                    cmss.MAIN_MSG["MIGRATE_BEGIN"],
                    cmss.MAIN_MSG["MIGRATE_CANCEL"],
                    cmss.MAIN_MSG["MIGRATE_SWITCH_HOST"],
                    cmss.MAIN_MSG["MIGRATE_END"],
                    cmss.MAIN_MSG["MIGRATE_BEGIN_SEAMLESS"],
                    cmss.MAIN_MSG["MIGRATE_DST_SEAMLESS_ACK"],
                    cmss.MAIN_MSG["MIGRATE_DST_SEAMLESS_NACK"],
                    cmss.MAIN_MSG.get("VM_REBOOT"),
                    cmss.MAIN_MSG["VM_SHUTDOWN"],
                }:
                    self._process_main_control(int(typ), body)
                continue


    def _maybe_resend_agent_logon(self, sock, force: bool = False) -> None:
        """Resend CMSS agent logon while guest stays on logon screen.

        Native handle_agent_msg_announce_usr_logon_state re-sends on state==0.
        Guest agent often becomes ready only after Windows settles.
        """
        if os.environ.get("YD_RESEND_LOGON", "0") in ("0", "false", "False", ""):
            return
        msgs = getattr(self, "_agent_msgs", None) or []
        if not msgs:
            return
        if self.agent_logon_state == 1:
            return
        now = time.time()
        last = float(getattr(self, "_last_agent_resend", 0.0) or 0.0)
        resends = int(getattr(self, "agent_logon_resends", 0) or 0)
        if resends >= 24:
            return
        if not force and (now - last) < 10.0:
            return
        cser = int(getattr(self, "_spice_serial", 1) or 1)
        for atype, adata in msgs:
            sm = build_spice_data_header(
                107,
                build_vdagent_message(atype, adata),
                serial=cser,
                with_sub_list=(os.environ.get("YD_AGENT_HDR18", "0") not in ("0", "false", "False", "")),
            )
            sock.sendall(build_proxy_u16_frame(0x0A, 1, sm))
            self.tls_app_tx += 4 + len(sm)
            self.hold_last_tx_at = time.time()
            cser += 1
            time.sleep(0.02)
        self._spice_serial = cser
        self._last_agent_resend = now
        self.agent_logon_resends = resends + 1

    def close(self) -> None:
        with self._lock:
            thread = self._thread
            self.close_unlocked()
        # The reader may need this lock while finishing. Join outside it.
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=6.0)
            if not thread.is_alive() and thread is self._thread:
                self._thread = None

    def close_unlocked(self) -> None:
        self._send_server_disconnect_vm_unlocked()
        self._stop.set()
        for s in (self._ssl, self._sock, getattr(self, "_aux_sock", None)):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        self._ssl = None
        self._sock = None
        self._aux_sock = None
        self.aux_connected = False
        self.connected = False



# ---------------- persistent holder process API ----------------
import json as _json
import fcntl as _fcntl
import subprocess as _subprocess
from contextlib import contextmanager as _contextmanager
from pathlib import Path as _Path



def preprobe_cag_session(
    ag_ip: str,
    ag_port: int,
    *,
    dest_host: str,
    dest_port: int,
    spice_key: str,
    guest_user: str,
    guest_password: str,
    vmid: str,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Realtime pcap short probe (port 46350): step1/step2 then 20 zero bytes, then close."""
    try:
        raw, meta = open_cag_base_socket(
            ag_ip,
            ag_port,
            dest_host=dest_host,
            dest_port=dest_port,
            spice_key=spice_key,
            guest_user=guest_user,
            guest_password=guest_password,
            vmid=vmid,
            timeout=timeout,
        )
        try:
            raw.sendall(b"\x00" * 20)
            try:
                raw.settimeout(0.3)
                _ = raw.recv(64)
            except Exception:
                pass
        finally:
            try:
                raw.close()
            except Exception:
                pass
        return {"ok": True, "step2": meta.get("step2")}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def open_cag_base_socket(
    ag_ip: str,
    ag_port: int,
    *,
    dest_host: str,
    dest_port: int,
    spice_key: str,
    guest_user: str,
    guest_password: str,
    vmid: str,
    timeout: float = 12.0,
):
    """TCP + step1 + step2 only. Used for main/aux dual-connection model."""
    client_key = random.randint(1, 0x7FFFFFFF)
    raw = socket.create_connection((ag_ip, int(ag_port)), timeout=timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    raw.sendall(build_cag_step1(client_key, msg_type=1))
    reply = _recv_exact(raw, 50, timeout=timeout)
    info = parse_cag_step1_reply(reply)
    step2 = build_cag_step2_passwd(
        client_key=client_key,
        server_key=info["server_key"],
        aes_flag=info["aes_flag"],
        spice_key=spice_key,
        guest_user=guest_user,
        guest_password=guest_password,
        dest_host=dest_host or "0.0.0.0",
        dest_port=int(dest_port or 5100),
        vmid=vmid,
    )
    raw.sendall(step2)
    step2_reply = _recv_step2_reply(raw, timeout=max(5.0, timeout / 2))
    s2 = parse_cag_step2_reply(step2_reply or b"")
    if not s2.get("ok"):
        raw.close()
        raise ConnectionError(f"aux/base step2 failed: {s2}")
    return raw, {
        "client_key": client_key,
        "server_key": info["server_key"],
        "aes_flag": info["aes_flag"],
        "step2": s2,
    }


def build_aux_ice_bootstrap(mobile: str = "", seq0: int = 7) -> list[bytes]:
    """Minimal non-TLS control frames cloned from realtime pcap flow 48842."""
    frames: list[bytes] = []
    h = bytearray(108)
    h[0] = 0x1A
    h[1] = seq0 & 0xFF
    h[2:11] = bytes.fromhex("6800ae0c090001007f")
    frames.append(bytes(h))
    f = bytearray(540)
    f[0] = 0x0A
    f[1] = seq0 & 0xFF
    struct.pack_into("<I", f, 2, 536)
    struct.pack_into("<I", f, 12, 0x14)
    f[532] = 1
    frames.append(bytes(f))
    if mobile:
        h2 = bytearray(108)
        h2[0] = 0x1A
        h2[1] = (seq0 + 1) & 0xFF
        h2[2:11] = bytes.fromhex("6800ae0c090001007f")
        frames.append(bytes(h2))
        f2 = bytearray(1692)
        f2[0] = 0x0A
        f2[1] = (seq0 + 1) & 0xFF
        struct.pack_into("<I", f2, 2, 1688)
        struct.pack_into("<I", f2, 12, 0x12)
        mb = mobile.encode("utf-8")[:32]
        f2[20 : 20 + len(mb)] = mb
        f2[532] = 1
        f2[542] = 1
        frames.append(bytes(f2))
    return frames


def _holder_dir(account_id: str) -> _Path:
    env = os.environ.get("DATA_DIR")
    candidates = []
    if env:
        candidates.append(_Path(env))
    candidates.append(_Path("/data"))
    # local checkout fallback: ydcloud-platform/data
    candidates.append(_Path(__file__).resolve().parents[2] / "data")
    base = next((c for c in candidates if c.exists() or c == candidates[0]), candidates[-1])
    try:
        base.mkdir(parents=True, exist_ok=True)
    except Exception:
        base = candidates[-1]
        base.mkdir(parents=True, exist_ok=True)
    d = base / "runtimes" / account_id / "desktop_holder"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _holder_paths(account_id: str) -> dict[str, _Path]:
    d = _holder_dir(account_id)
    return {
        "dir": d,
        "params": d / "params.json",
        "status": d / "status.json",
        "pid": d / "holder.pid",
        "log": d / "holder.log",
        "reconnect_marker": d / "reconnect_marker.json",
    }


def _reconnect_settle_seconds(marker: dict[str, Any], now: float | None = None) -> float:
    """Return the remaining mandatory quiet period after a desktop teardown."""
    at = float(marker.get("at") or 0.0) if isinstance(marker, dict) else 0.0
    if at <= 0:
        return 0.0
    current = time.time() if now is None else float(now)
    # Old markers only have ``server_disconnect_sent``.  New markers also carry
    # ``clean_teardown``: a DISCONNECT_VM written after the TLS byte stream has
    # already desynchronized is not a successful guest teardown.
    clean_flag = marker.get("clean_teardown", marker.get("server_disconnect_sent"))
    graceful = bool(clean_flag) and not bool(marker.get("forced_kill"))
    env_name = "YD_RECONNECT_SETTLE_SECS" if graceful else "YD_FORCED_RECONNECT_SETTLE_SECS"
    default = 120.0 if graceful else 150.0
    try:
        delay = float(os.environ.get(env_name, str(default)))
    except (TypeError, ValueError):
        delay = default
    delay = max(0.0, min(600.0, delay))
    return max(0.0, at + delay - current)


def _read_reconnect_marker(account_id: str) -> dict[str, Any]:
    path = _holder_paths(account_id)["reconnect_marker"]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _status_has_desktop_tls(status_data: dict[str, Any]) -> bool:
    """Whether a persisted holder status proves a prior TLS desktop session."""
    st = status_data.get("status") if isinstance(status_data, dict) else None
    if not isinstance(st, dict):
        return False
    try:
        app_records = int(st.get("tls_app_records_rx") or 0)
    except (TypeError, ValueError):
        app_records = 0
    return bool(
        st.get("connected")
        or st.get("tls")
        or st.get("tls_server_hello_seen")
        or app_records > 0
        or st.get("main_linked")
        or st.get("ticket_ok")
        or st.get("main_init_seen")
    )


def _marker_covers_status(marker: dict[str, Any], status_data: dict[str, Any]) -> bool:
    """Return true when the reconnect marker was written for this status file.

    A holder normally writes ``reconnect_marker.json`` in its ``finally`` block
    after the matching status update.  If a process dies abruptly (OOM/SIGKILL),
    it cannot write that marker.  Comparing timestamps lets the next start add
    the missing forced-teardown quiet period only for genuinely orphaned TLS
    sessions, without extending every ordinary retry by another 120 seconds.
    """
    try:
        marker_at = float(marker.get("at") or 0.0)
    except (TypeError, ValueError, AttributeError):
        marker_at = 0.0
    try:
        status_at = float(status_data.get("updated_at") or 0.0)
    except (TypeError, ValueError, AttributeError):
        status_at = 0.0
    if marker_at <= 0 or status_at <= 0:
        return False
    # Both writes use the same clock.  Allow for the status update immediately
    # preceding the holder's final marker write.
    return marker_at >= status_at - 2.0


def _write_reconnect_marker(
    account_id: str,
    *,
    server_disconnect_sent: bool,
    forced_kill: bool,
    clean_teardown: bool | None = None,
) -> None:
    path = _holder_paths(account_id)["reconnect_marker"]
    payload = {
        "at": time.time(),
        "server_disconnect_sent": bool(server_disconnect_sent),
        "forced_kill": bool(forced_kill),
        "clean_teardown": bool(server_disconnect_sent if clean_teardown is None else clean_teardown),
    }
    tmp = path.with_suffix(path.suffix + ".tmp")
    try:
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
        path.chmod(0o600)
    except Exception:
        pass


def _wait_reconnect_settle(account_id: str) -> None:
    remaining = _reconnect_settle_seconds(_read_reconnect_marker(account_id))
    if remaining <= 0:
        return
    logger.info("waiting %.1fs for desktop reconnect settle account=%s", remaining, account_id)
    time.sleep(remaining)


@_contextmanager
def _holder_lifecycle_lock(account_id: str):
    """Serialize holder start/stop across scheduler and API bridge processes."""
    paths = _holder_paths(account_id)
    lock_path = paths["dir"] / "lifecycle.lock"
    handle = open(lock_path, "a+", encoding="utf-8")
    try:
        try:
            os.chmod(lock_path, 0o600)
        except OSError:
            pass
        _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
        yield
    finally:
        try:
            _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)
        except OSError:
            pass
        handle.close()


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def process_start_ticks(pid: int) -> int | None:
    """Return the Linux process start tick used to defeat PID reuse."""
    if pid <= 0:
        return None
    try:
        stat = _Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        # The comm field may contain spaces and parentheses, so split after
        # the final ')' and index field 22 (index 19 in the remainder).
        rest = stat.rsplit(")", 1)[1].strip().split()
        return int(rest[19])
    except Exception:
        return None


def holder_process_alive(
    pid: int,
    account_id: str = "",
    expected_start_ticks: int | str | None = None,
) -> bool:
    """Validate a holder PID by process identity, not just ``kill -0``.

    Containers and long-running hosts reuse PIDs.  A stale status file must
    never cause the scheduler to signal an unrelated process (or report a
    dead holder as alive).  ``/proc`` is authoritative when available and the
    kill probe remains a portable fallback.
    """
    if not _pid_alive(pid):
        return False
    proc_dir = _Path(f"/proc/{pid}")
    if not proc_dir.exists():
        return True
    if expected_start_ticks not in (None, ""):
        try:
            expected = int(expected_start_ticks)
        except (TypeError, ValueError):
            return False
        actual = process_start_ticks(pid)
        if actual is None or actual != expected:
            return False
    try:
        cmdline = proc_dir.joinpath("cmdline").read_bytes().split(b"\0")
    except Exception:
        return False
    if not any(part.endswith(b"desktop_holder.py") for part in cmdline if part):
        return False
    if account_id and not any(part.decode("utf-8", "ignore") == account_id for part in cmdline if part):
        return False
    return True


def _read_holder_status(account_id: str) -> dict[str, Any]:
    paths = _holder_paths(account_id)
    if not paths["status"].exists():
        return {"connected": False}
    try:
        data = _json.loads(paths["status"].read_text(encoding="utf-8"))
    except Exception as exc:
        return {"connected": False, "last_error": f"status parse failed: {exc}"}
    st = data.get("status") if isinstance(data.get("status"), dict) else {}
    if data.get("starting"):
        st = dict(st)
        st["starting"] = True
    # If holder process died, mark disconnected.
    pid = int(data.get("pid") or 0)
    if pid and not holder_process_alive(pid, account_id, data.get("pid_start_ticks")):
        st = dict(st)
        st["connected"] = False
        if not st.get("last_error"):
            st["last_error"] = "holder process not running"
        st["auth_stage"] = st.get("auth_stage") or "closed"
        return st
    if st:
        return st
    return {
        "connected": bool(data.get("ok")),
        "last_error": data.get("message") or "",
        "auth_stage": "unknown",
    }


def desktop_status_live(status: dict[str, Any] | None) -> bool:
    """Return whether a holder status describes an active desktop session.

    ``main_linked`` / ``auth_complete`` are historical negotiation markers and
    can remain set after the peer closes the socket.  They must never make a
    disconnected holder look reusable; the socket itself has to be connected.
    """
    st = status if isinstance(status, dict) else {}
    return bool(st.get("connected") and not st.get("tls_stream_desync") and not st.get("close_reason")
                and (st.get("auth_complete") or st.get("main_linked")))


def _start_desktop_session_unlocked(account_id: str, params: dict[str, Any]) -> dict[str, Any]:
    paths = _holder_paths(account_id)
    # reuse if holder process is still alive for same target (even during brief reconnect)
    cur = _read_holder_status(account_id)
    pid = 0
    # A PID file without its matching status file is not trustworthy: it can
    # survive a crash and be reused by an unrelated process in the container.
    if paths["status"].exists() and paths["pid"].exists():
        try:
            pid = int(paths["pid"].read_text(encoding="utf-8").strip() or "0")
        except Exception:
            pid = 0
    status_data: dict[str, Any] = {}
    if paths["status"].exists():
        try:
            status_data = _json.loads(paths["status"].read_text(encoding="utf-8"))
        except Exception:
            status_data = {}
    same = (cur.get("ag") == f"{params.get('ag_ip')}:{int(params.get('ag_port') or 8899)}") and (
        str(cur.get("vmid") or "") == str(params.get("vmid") or "")
    )
    if pid and holder_process_alive(pid, account_id, status_data.get("pid_start_ticks")) and same:
        # Match the spawn-path startup budget.  A holder may be between
        # reconnect attempts with stale linked flags; the old 30s ceiling was
        # shorter than the holder's own handshake allowance, so the caller
        # could declare failure while a healthy connect was still in flight.
        ready_timeout = max(10.0, float(os.environ.get("YD_HOLDER_READY_TIMEOUT", "75")))
        deadline = time.time() + ready_timeout
        while time.time() < deadline:
            if desktop_status_live(cur):
                break
            if not holder_process_alive(pid, account_id, status_data.get("pid_start_ticks")):
                break
            time.sleep(0.5)
            cur = _read_holder_status(account_id)
        connected = desktop_status_live(cur)
        # Only treat as healthy reuse when holder is actually connected.
        # Old `connected or True` caused permanent false-OK during TLS thrash.
        return {
            "ok": connected,
            "reused": True,
            "pid": pid,
            "status": cur,
            "starting": bool(cur.get("starting")),
            "message": cur.get("last_error") or ("" if connected else "holder alive but not connected"),
        }

    # stop old holder first
    stop_result = _stop_desktop_session_unlocked(account_id)

    # A holder can disappear without running its ``finally`` block (OOM or an
    # external SIGKILL).  If its last status shows that TLS had been live, the
    # guest may still be tearing down.  Synthesize the same forced-teardown
    # marker used by our explicit SIGKILL path.  Do this only when no marker
    # covers that status, so a normal holder-authored marker is not reset.
    if (
        not bool(stop_result.get("stopped"))
        and _status_has_desktop_tls(status_data)
        and not _marker_covers_status(_read_reconnect_marker(account_id), status_data)
    ):
        _write_reconnect_marker(
            account_id,
            server_disconnect_sent=False,
            forced_kill=True,
            clean_teardown=False,
        )

    if not params.get("ag_ip"):
        return {"ok": False, "message": "missing ag_ip"}
    if not params.get("guest_user"):
        return {"ok": False, "message": "missing guest_user from getDeviceInfo.adUser"}

    # A fresh TLS/CAG session must not race the guest-side teardown of the
    # previous DISCONNECT_VM.  Rapid reconnects were observed to leave a
    # stream whose records no longer authenticate; keep this wait outside the
    # guest (no restart), and make it persisted so a container restart cannot
    # bypass it.
    _wait_reconnect_settle(account_id)

    paths["params"].write_text(_json.dumps(params, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(paths["params"], 0o600)
    except OSError:
        pass
    if paths["status"].exists():
        try:
            paths["status"].unlink()
        except Exception:
            pass

    holder_script = _Path(__file__).with_name("desktop_holder.py")
    with open(paths["log"], "ab", buffering=0) as logf:
        try:
            os.chmod(paths["log"], 0o600)
        except OSError:
            pass
        holder_started_at = time.time()
        proc = _subprocess.Popen(
            [
                os.environ.get("PYTHON_BIN") or "python3",
                str(holder_script),
                "--account-id",
                account_id,
                "--params-file",
                str(paths["params"]),
                "--status-file",
                str(paths["status"]),
                "--pid-file",
                str(paths["pid"]),
            ],
            stdin=_subprocess.DEVNULL,
            stdout=logf,
            stderr=logf,
            start_new_session=True,
            cwd=str(_Path(__file__).resolve().parents[1]),
            env=os.environ.copy(),
        )
    # wait for status
    ready_timeout = max(10.0, float(os.environ.get("YD_HOLDER_READY_TIMEOUT", "75")))
    deadline = time.time() + ready_timeout
    last = {}
    while time.time() < deadline:
        if paths["status"].exists():
            try:
                last = _json.loads(paths["status"].read_text(encoding="utf-8"))
            except Exception:
                last = {}
            if last:
                stv = last.get("status") if isinstance(last.get("status"), dict) else {}
                if desktop_status_live(stv):
                    break
        if proc.poll() is not None:
            break
        time.sleep(0.2)

    st = _read_holder_status(account_id)
    ok = desktop_status_live(st)
    msg = ""
    if not ok:
        # The holder's final status write intentionally has no top-level
        # message.  Reading it after exit would otherwise replace the real TLS
        # failure with the generic "holder process not running", hiding the
        # protocol fault an operator needs to diagnose.
        failure_message = ""
        try:
            failure_path = paths["status"].with_name("last_failure.json")
            if failure_path.exists() and failure_path.stat().st_mtime >= holder_started_at - 2.0:
                failure_data = _json.loads(failure_path.read_text(encoding="utf-8"))
                failure_message = str(failure_data.get("message") or "")
        except Exception:
            failure_message = ""
        msg = (
            failure_message
            or (last.get("message") if isinstance(last, dict) else "")
            or st.get("last_error")
            or "desktop holder failed"
        )
    return {
        "ok": ok,
        "reused": False,
        "pid": int(last.get("pid") or proc.pid or 0),
        "status": st,
        "result": last.get("result") if isinstance(last, dict) else {},
        "message": msg,
    }


def _stop_desktop_session_unlocked(account_id: str) -> dict[str, Any]:
    paths = _holder_paths(account_id)
    pid = 0
    # A PID is only meaningful when the matching status record exists.  PIDs
    # from a previous container namespace can be reused after restart and must
    # never be signalled blindly.
    status_data: dict[str, Any] = {}
    if paths["status"].exists() and paths["pid"].exists():
        try:
            pid = int(paths["pid"].read_text(encoding="utf-8").strip() or "0")
        except Exception:
            pid = 0
        try:
            status_data = _json.loads(paths["status"].read_text(encoding="utf-8"))
        except Exception:
            status_data = {}
    stopped = False
    forced_kill = False
    if pid and holder_process_alive(pid, account_id, status_data.get("pid_start_ticks")):
        try:
            os.kill(pid, 15)
            # The holder may be inside a 12-15 second CAG/TLS connect when a
            # deployment starts.  Killing it after three seconds leaves the
            # guest SPICE listener wedged.  Budget the full graceful window and
            # only SIGKILL after it expires.
            try:
                stop_grace = float(os.environ.get("YD_HOLDER_STOP_GRACE", "40"))
            except (TypeError, ValueError):
                stop_grace = 40.0
            stop_grace = max(5.0, min(60.0, stop_grace))
            deadline = time.time() + stop_grace
            while time.time() < deadline:
                if not _pid_alive(pid):
                    break
                time.sleep(0.2)
            if _pid_alive(pid):
                forced_kill = True
                os.kill(pid, 9)
            stopped = True
        except Exception:
            pass
    if stopped:
        final_status: dict[str, Any] = {}
        try:
            raw_status = json.loads(paths["status"].read_text(encoding="utf-8"))
            if isinstance(raw_status.get("status"), dict):
                final_status = raw_status["status"]
        except Exception:
            final_status = {}
        _write_reconnect_marker(
            account_id,
            server_disconnect_sent=bool(final_status.get("server_disconnect_sent")),
            forced_kill=forced_kill,
            clean_teardown=bool(final_status.get("server_disconnect_sent"))
            and not bool(final_status.get("close_reason") or final_status.get("last_error")),
        )
    for k in ("pid", "status"):
        try:
            if paths[k].exists():
                paths[k].unlink()
        except Exception:
            pass
    return {
        "ok": True,
        "stopped": stopped,
        "pid": pid,
        "forced_kill": forced_kill,
    }


def start_desktop_session(account_id: str, params: dict[str, Any]) -> dict[str, Any]:
    with _holder_lifecycle_lock(account_id):
        return _start_desktop_session_unlocked(account_id, params)


def stop_desktop_session(account_id: str) -> dict[str, Any]:
    with _holder_lifecycle_lock(account_id):
        return _stop_desktop_session_unlocked(account_id)


def desktop_session_status(account_id: str) -> dict[str, Any]:
    return _read_holder_status(account_id)

def extract_session_params_from_csap_summary(summary: dict[str, Any], target: dict[str, Any] | None = None) -> dict[str, Any]:
    target = target or (summary.get("target") if isinstance(summary, dict) else {}) or {}

    def target_value(name: str, default: Any = "") -> Any:
        """Accept both CsapTarget objects and the redacted summary mapping."""
        if isinstance(target, dict):
            return target.get(name, default)
        return getattr(target, name, default)

    npa = summary.get("nativeParsedArgs") or {}
    pairs = npa.get("pairs") if isinstance(npa, dict) else []
    opts: dict[str, Any] = {}
    if isinstance(pairs, list):
        for item in pairs:
            if isinstance(item, dict) and item.get("option"):
                opts[str(item["option"])] = item.get("value")
    if isinstance(npa, dict) and isinstance(npa.get("options"), dict):
        opts.update(npa["options"])

    def opt(*names, default=""):
        for n in names:
            if n in opts and opts[n] not in (None, ""):
                return opts[n]
        return default

    def as_int(v, d=0):
        try:
            return int(v)
        except Exception:
            return d

    return {
        "ag_ip": str(opt("--ag-ip") or target_value("cag_addr") or ""),
        "ag_port": as_int(opt("--ag-port") or target_value("cag_port") or 8899, 8899),
        "spice_key": str(opt("-k") or ""),
        "ice_port": as_int(opt("--proxy-sport") or 0, 0),
        "dest_host": str(opt("-h", "--hv6") or ""),
        "dest_port": as_int(opt("-p") or 5100, 5100),
        "vmid": str(opt("--vmid") or target_value("machine_id") or ""),
        "guest_user": str(target_value("ad_user") or ""),
        "guest_password": str(target_value("ad_password") or ""),
        "logon_type": int(target_value("logon_type") or 1),
    }


def extract_session_params_from_csap_result(result: Any) -> dict[str, Any]:
    """Extract live session fields without using the redacted audit summary.

    ``CsapConnectResult.summary()`` deliberately masks ``-k`` and routing
    fields for logs.  The in-memory ``native_parsed_args`` remains usable for
    the actual CAG/SPICE connection and must never be written to evidence.
    """
    target = getattr(result, "target", None)
    native = getattr(result, "native_parsed_args", None) or getattr(result, "parsed_args", None)
    summary = {"nativeParsedArgs": native or {}}
    return extract_session_params_from_csap_summary(summary, target)
