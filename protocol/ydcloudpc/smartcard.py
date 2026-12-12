"""SPICE smartcard virtual-channel framing (VSCARD message ABI)."""

from __future__ import annotations

import struct
from typing import Any, Iterable


VSC_MSG_INIT = 1
VSC_MSG_ERROR = 2
VSC_MSG_READER_ADD = 3
VSC_MSG_READER_REMOVE = 4
VSC_MSG_ATR = 5
VSC_MSG_CARD_REMOVE = 6
VSC_MSG_APDU = 7
VSC_MSG_FLUSH = 8
VSC_MSG_FLUSH_COMPLETE = 9

VSC_MSG_NAMES = {
    VSC_MSG_INIT: "init",
    VSC_MSG_ERROR: "error",
    VSC_MSG_READER_ADD: "reader_add",
    VSC_MSG_READER_REMOVE: "reader_remove",
    VSC_MSG_ATR: "atr",
    VSC_MSG_CARD_REMOVE: "card_remove",
    VSC_MSG_APDU: "apdu",
    VSC_MSG_FLUSH: "flush",
    VSC_MSG_FLUSH_COMPLETE: "flush_complete",
}


class SmartcardProtocolError(ValueError):
    pass


def build_vsc_message(message_type: int, data: bytes = b"", *, reader_id: int = 0) -> bytes:
    body = bytes(data or b"")
    return struct.pack("<III", int(message_type) & 0xFFFFFFFF, len(body), int(reader_id) & 0xFFFFFFFF) + body


def parse_vsc_messages(buffer: bytes) -> list[dict[str, Any]]:
    raw = bytes(buffer or b"")
    out: list[dict[str, Any]] = []
    pos = 0
    while pos + 12 <= len(raw):
        message_type, length, reader_id = struct.unpack_from("<III", raw, pos)
        if length > len(raw) - pos - 12:
            raise SmartcardProtocolError("VSCARD message truncated")
        data = bytes(raw[pos + 12 : pos + 12 + length])
        out.append(
            {
                "type": int(message_type),
                "type_name": VSC_MSG_NAMES.get(int(message_type), f"unknown:{int(message_type)}"),
                "length": int(length),
                "reader_id": int(reader_id),
                "data": data,
                "wire_size": 12 + int(length),
            }
        )
        pos += 12 + int(length)
    if pos != len(raw):
        raise SmartcardProtocolError("trailing VSCARD bytes")
    return out


def build_reader_add(name: str, *, reader_id: int = 0, min_mbufs: int = 0) -> bytes:
    encoded = str(name or "").encode("utf-8")
    if not encoded:
        raise SmartcardProtocolError("smartcard reader name is empty")
    # ReaderAdd carries a NUL-terminated UTF-8 name followed by an optional
    # 16-bit minimum receive-buffer count used by libcacard clients.
    data = encoded + b"\x00" + struct.pack("<H", max(0, int(min_mbufs)) & 0xFFFF)
    return build_vsc_message(VSC_MSG_READER_ADD, data, reader_id=reader_id)


def build_reader_remove(*, reader_id: int = 0) -> bytes:
    return build_vsc_message(VSC_MSG_READER_REMOVE, b"", reader_id=reader_id)


def build_atr(atr: bytes, *, reader_id: int = 0) -> bytes:
    return build_vsc_message(VSC_MSG_ATR, bytes(atr or b""), reader_id=reader_id)


def build_card_remove(*, reader_id: int = 0) -> bytes:
    return build_vsc_message(VSC_MSG_CARD_REMOVE, b"", reader_id=reader_id)


def build_apdu(apdu: bytes, *, reader_id: int = 0) -> bytes:
    data = bytes(apdu or b"")
    if not data:
        raise SmartcardProtocolError("APDU is empty")
    return build_vsc_message(VSC_MSG_APDU, data, reader_id=reader_id)


def build_flush(*, reader_id: int = 0) -> bytes:
    return build_vsc_message(VSC_MSG_FLUSH, b"", reader_id=reader_id)


def build_flush_complete(*, reader_id: int = 0) -> bytes:
    return build_vsc_message(VSC_MSG_FLUSH_COMPLETE, b"", reader_id=reader_id)


def build_error(error: int, *, reader_id: int = 0) -> bytes:
    return build_vsc_message(VSC_MSG_ERROR, struct.pack("<I", int(error) & 0xFFFFFFFF), reader_id=reader_id)


def build_smartcard_stream(messages: Iterable[bytes]) -> bytes:
    return b"".join(bytes(x) for x in messages)
