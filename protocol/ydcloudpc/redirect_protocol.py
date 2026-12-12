"""Typed H3C/CMSS peripheral-redirection control structures.

Field offsets and sizes were recovered from the DWARF type metadata of the
shipped UOS client.  These helpers only construct and parse control messages;
the device-specific socket payload is kept separate so callers cannot mistake
an endpoint hand-off for a completed printer/scanner/disk data transfer.
"""

from __future__ import annotations

import socket
import struct
from typing import Any


class RedirectProtocolError(ValueError):
    pass


REDIRECT_OPERATION = {
    # Recovered from diskOperation in the UOS libvdisk DWARF.
    "local_disk_redirect": 0,
    "local_disk_cancel_redirect": 1,
    "dir_redirect": 2,
    "dir_cancel_redirect": 3,
    # Compatibility aliases used by the CLI/older callers.
    "redirect": 0,
    "redirect_del": 1,
    "dir_redirect_del": 3,
    "clear_all": 1,
}
REDIRECT_PERMISSION = {
    "deny": 0,
    "read_only": 1,
    "write_only": 2,
    "full_control": 3,
}
REDIRECT_DISK_TYPE = {"fixed": 0, "usb": 1, "directory": 2}


def _enum_value(value: str | int, mapping: dict[str, int], field: str) -> int:
    if isinstance(value, int):
        return int(value)
    key = str(value).strip().lower().replace("-", "_")
    if key not in mapping:
        raise RedirectProtocolError(f"unknown {field}: {value!r}")
    return int(mapping[key])


def _ipv4(ip: str | int) -> bytes:
    if isinstance(ip, int):
        return struct.pack("!I", int(ip) & 0xFFFFFFFF)
    try:
        return socket.inet_aton(str(ip))
    except OSError as exc:
        raise RedirectProtocolError(f"invalid IPv4 address: {ip!r}") from exc


def _ip_text(ip: str | int) -> str:
    if isinstance(ip, int):
        return socket.inet_ntoa(struct.pack("!I", int(ip) & 0xFFFFFFFF))
    return str(ip).strip()


def _fixed(value: str | bytes, size: int, *, field: str) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else bytes(value or b"")
    if len(raw) >= size:
        raise RedirectProtocolError(f"{field} is too long for its {size}-byte field")
    return raw.ljust(size, b"\0")


def _text(raw: bytes) -> str:
    return bytes(raw).split(b"\0", 1)[0].decode("utf-8", "replace")


def build_redirect_msg(
    *,
    is_import: bool,
    usb_device_type: int,
    redirect_type: int,
    is_linux_vm: bool,
    port_id: str | bytes,
    ip: str | int,
    port: int,
    user_name: str | bytes = b"",
    vmid: str | bytes = b"",
    reserve: bytes = b"",
) -> bytes:
    """Build the native 440-byte ``redirectMsg``."""
    if len(reserve) > 256:
        raise RedirectProtocolError("redirectMsg reserve is larger than 256 bytes")
    return b"".join(
        (
            struct.pack(
                "<IIII",
                1 if is_import else 0,
                int(usb_device_type) & 0xFFFFFFFF,
                int(redirect_type) & 0xFFFFFFFF,
                1 if is_linux_vm else 0,
            ),
            _fixed(port_id, 32, field="portID"),
            _ipv4(ip),
            struct.pack("<H", int(port) & 0xFFFF),
            _fixed(user_name, 64, field="userName"),
            _fixed(vmid, 64, field="vmid"),
            bytes(reserve).ljust(256, b"\0"),
            b"\0\0",
        )
    )


def parse_redirect_msg(body: bytes) -> dict[str, Any]:
    if len(body) < 438:
        raise RedirectProtocolError("redirectMsg is truncated")
    is_import, usb_type, redirect_type, is_linux = struct.unpack_from("<IIII", body, 0)
    return {
        "is_import": bool(is_import),
        "usb_device_type": int(usb_type),
        "redirect_type": int(redirect_type),
        "is_linux_vm": bool(is_linux),
        "port_id": _text(body[16:48]),
        "ip": socket.inet_ntoa(body[48:52]),
        "port": int(struct.unpack_from("<H", body, 52)[0]),
        "user_name": _text(body[54:118]),
        "vmid": _text(body[118:182]),
        "reserve": bytes(body[182:438]),
    }


def build_redirect_vdisk_msg(
    *,
    operation: str | int,
    is_linux_vm: bool,
    disk_type: str | int,
    disk_index: int,
    disk_access_type: str | int,
    ip: str | int,
    port: int,
    local_path: str | bytes,
    user_name: str | bytes = b"",
    vmid: str | bytes = b"",
    session_id: int = 0,
    is_vm_ipv6: bool | None = None,
    label_name: str | bytes = b"",
    icon_type: int = 0,
    reserve: bytes = b"",
) -> bytes:
    """Build the native 2332-byte UOS ``redirectVDiskMsg``.

    The UOS V3.7.6 layout is materially different from the older Android
    record: after ``diskAccessType`` it carries a session id, a 128-byte IP
    string, and the label/icon metadata.  This follows the DWARF offsets from
    the shipped CMSS and ZTE libvdisk builds.
    """
    if len(reserve) > 764:
        raise RedirectProtocolError("redirectVDiskMsg reserve is larger than 764 bytes")
    ip_text = _ip_text(ip)
    if not ip_text:
        raise RedirectProtocolError("redirectVDiskMsg requires an IP address")
    ipv6 = (":" in ip_text) if is_vm_ipv6 is None else bool(is_vm_ipv6)
    return b"".join(
        (
            struct.pack(
                "<IIIIII",
                _enum_value(operation, REDIRECT_OPERATION, "redirect operation"),
                1 if is_linux_vm else 0,
                _enum_value(disk_type, REDIRECT_DISK_TYPE, "disk type"),
                int(disk_index) & 0xFFFFFFFF,
                _enum_value(disk_access_type, REDIRECT_PERMISSION, "disk permission"),
                int(session_id) & 0xFFFFFFFF,
            ),
            _fixed(ip_text, 128, field="ip"),
            struct.pack("<H", int(port) & 0xFFFF),
            _fixed(local_path, 1024, field="localPath"),
            _fixed(user_name, 64, field="userName"),
            _fixed(vmid, 64, field="vmid"),
            struct.pack("<H", 1 if ipv6 else 0),
            _fixed(label_name, 256, field="labelName"),
            struct.pack("<I", int(icon_type) & 0xFFFFFFFF),
            bytes(reserve).ljust(764, b"\0"),
        )
    )


def parse_redirect_vdisk_msg(body: bytes) -> dict[str, Any]:
    if len(body) < 1568:
        raise RedirectProtocolError("redirectVDiskMsg is truncated")
    op, is_linux, dtype, index, access, session_id = struct.unpack_from("<IIIIII", body, 0)
    return {
        "operation": int(op),
        "is_linux_vm": bool(is_linux),
        "disk_type": int(dtype),
        "disk_index": int(index),
        "disk_access_type": int(access),
        "session_id": int(session_id),
        "ip": _text(body[24:152]),
        "port": int(struct.unpack_from("<H", body, 152)[0]),
        "local_path": _text(body[154:1178]),
        "user_name": _text(body[1178:1242]),
        "vmid": _text(body[1242:1306]),
        "is_vm_ipv6": bool(struct.unpack_from("<H", body, 1306)[0]),
        "label_name": _text(body[1308:1564]),
        "icon_type": int(struct.unpack_from("<I", body, 1564)[0]),
        "reserve": bytes(body[1568:2332]),
    }


def build_redirect_twain_msg(
    *,
    is_import: bool,
    is_linux_vm: bool,
    ip: str | int,
    port: int,
    user_name: str | bytes = b"",
    vmid: str | bytes = b"",
    h_vdi_handle: int = 0,
    reserve: bytes = b"",
) -> bytes:
    """Build the native 408-byte ``redirectTwainMsg``."""
    if len(reserve) > 256:
        raise RedirectProtocolError("redirectTwainMsg reserve is larger than 256 bytes")
    return b"".join(
        (
            struct.pack(
                "<II",
                1 if is_import else 0,
                1 if is_linux_vm else 0,
            ),
            _ipv4(ip),
            struct.pack("<H", int(port) & 0xFFFF),
            _fixed(user_name, 64, field="username"),
            _fixed(vmid, 64, field="vmid"),
            b"\0\0",
            struct.pack("<Q", int(h_vdi_handle) & 0xFFFFFFFFFFFFFFFF),
            bytes(reserve).ljust(256, b"\0"),
        )
    )


def parse_redirect_twain_msg(body: bytes) -> dict[str, Any]:
    if len(body) < 152:
        raise RedirectProtocolError("redirectTwainMsg is truncated")
    is_import, is_linux, _ip_word, port = struct.unpack_from("<IIIH", body, 0)
    return {
        "is_import": bool(is_import),
        "is_linux_vm": bool(is_linux),
        "ip": socket.inet_ntoa(body[8:12]),
        "port": int(port),
        "username": _text(body[14:78]),
        "vmid": _text(body[78:142]),
        "h_vdi_handle": int(struct.unpack_from("<Q", body, 144)[0]),
    }


def build_redirect_printer_msg_ex(
    *,
    is_import: bool,
    redirect_type: int,
    printer_name: str | bytes,
    reserve: bytes = b"",
) -> bytes:
    """Build the native 520-byte ``RedirectPrinterMsgEx``."""
    if len(reserve) > 256:
        raise RedirectProtocolError("RedirectPrinterMsgEx reserve is larger than 256 bytes")
    return b"".join(
        (
            struct.pack("<II", 1 if is_import else 0, int(redirect_type) & 0xFFFFFFFF),
            _fixed(printer_name, 256, field="printerName"),
            bytes(reserve).ljust(256, b"\0"),
        )
    )


def parse_redirect_printer_msg_ex(body: bytes) -> dict[str, Any]:
    if len(body) < 264:
        raise RedirectProtocolError("RedirectPrinterMsgEx is truncated")
    is_import, redirect_type = struct.unpack_from("<II", body, 0)
    return {
        "is_import": bool(is_import),
        "redirect_type": int(redirect_type),
        "printer_name": _text(body[8:264]),
    }
