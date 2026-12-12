"""Pure-Python codec for the vendor ``libvdisk`` request/response frames.

Layouts are taken from the DWARF types in the UOS client's ``libvdisk.so``.
The transport header is 28 bytes; payload structures are packed without host
alignment (``<``).  UTF-16LE paths are used by the Windows guest unless the
caller explicitly asks for the UTF-8 SHFLSTRING variant.
"""

from __future__ import annotations

import struct
from typing import Any, Iterable, Mapping


class VDiskProtocolError(ValueError):
    pass


OP_MAPFOLDER = 1
OP_UNMAPFOLDER = 4
OP_CREATE = 5
OP_CLOSE = 6
OP_CLOSE_AND_REMOVE = 7
OP_REMOVE = 8
OP_RENAME = 9
OP_DIRINFO = 10
OP_SET_OBJ_INFO = 12
OP_QUERY_OBJ_INFO = 13
OP_QUERY_VOL_INFO = 14
OP_READ = 15
OP_WRITE = 16
OP_LOCK = 17
OP_FLUSH = 18
OP_HEARTBEAT = 19

OP_NAMES = {
    OP_MAPFOLDER: "map_folder",
    OP_UNMAPFOLDER: "unmap_folder",
    OP_CREATE: "create",
    OP_CLOSE: "close",
    OP_CLOSE_AND_REMOVE: "close_and_remove",
    OP_REMOVE: "remove",
    OP_RENAME: "rename",
    OP_DIRINFO: "dir_info",
    OP_SET_OBJ_INFO: "set_obj_info",
    OP_QUERY_OBJ_INFO: "query_obj_info",
    OP_QUERY_VOL_INFO: "query_vol_info",
    OP_READ: "read",
    OP_WRITE: "write",
    OP_LOCK: "lock",
    OP_FLUSH: "flush",
    OP_HEARTBEAT: "heartbeat",
}

HEADER = struct.Struct("<IQQiI")
HEADER_SIZE = HEADER.size


def build_shfl_string(value: str | bytes, *, utf8: bool = False) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) and utf8 else (
        value.encode("utf-16-le") if isinstance(value, str) else bytes(value)
    )
    if not utf8:
        if len(raw) % 2:
            raw += b"\x00"
        raw += b"\x00\x00"
        length = len(raw)
    else:
        raw += b"\x00"
        length = len(raw)
    size = 4 + length
    if size > 0xFFFF:
        raise VDiskProtocolError("SHFLSTRING exceeds u16 size")
    return struct.pack("<HH", size, length) + raw


def parse_shfl_string(data: bytes, offset: int = 0) -> tuple[dict[str, Any], int]:
    if offset < 0 or offset + 4 > len(data):
        raise VDiskProtocolError("SHFLSTRING header truncated")
    size, length = struct.unpack_from("<HH", data, offset)
    end = offset + size
    if size < 4 or end > len(data) or length > size - 4:
        raise VDiskProtocolError("SHFLSTRING bounds are invalid")
    raw = bytes(data[offset + 4 : offset + 4 + length])
    terminated = raw[:-2] if raw.endswith(b"\x00\x00") else raw[:-1] if raw.endswith(b"\x00") else raw
    try:
        text = terminated.decode("utf-16-le")
        encoding = "utf-16-le"
    except UnicodeDecodeError:
        text = terminated.decode("utf-8", "replace")
        encoding = "utf-8"
    return {"size": int(size), "length": int(length), "text": text, "encoding": encoding}, end


def build_message(
    opcode: int,
    payload: bytes = b"",
    *,
    seq: int = 0,
    session: int = 0,
    result: int = 0,
) -> bytes:
    body = bytes(payload or b"")
    return HEADER.pack(int(opcode) & 0xFFFFFFFF, int(seq) & 0xFFFFFFFFFFFFFFFF, int(session) & 0xFFFFFFFFFFFFFFFF, int(result), len(body)) + body


def parse_message(data: bytes) -> dict[str, Any]:
    raw = bytes(data or b"")
    if len(raw) < HEADER_SIZE:
        raise VDiskProtocolError("vdisk header truncated")
    opcode, seq, session, result, length = HEADER.unpack_from(raw, 0)
    if length > len(raw) - HEADER_SIZE:
        raise VDiskProtocolError("vdisk payload truncated")
    return {
        "opcode": int(opcode),
        "name": OP_NAMES.get(int(opcode), f"unknown:{int(opcode)}"),
        "seq": int(seq),
        "session": int(session),
        "result": int(result),
        "length": int(length),
        "payload": bytes(raw[HEADER_SIZE : HEADER_SIZE + length]),
        "trailing": bytes(raw[HEADER_SIZE + length :]),
    }


def build_map_folder(root: int, path: str | bytes, *, seq: int = 0, session: int = 0) -> bytes:
    return build_message(OP_MAPFOLDER, struct.pack("<I", int(root) & 0xFFFFFFFF) + build_shfl_string(path), seq=seq, session=session)


def build_unmap_folder(root: int, *, seq: int = 0, session: int = 0) -> bytes:
    return build_message(OP_UNMAPFOLDER, struct.pack("<I", int(root) & 0xFFFFFFFF), seq=seq, session=session)


def build_fs_obj_info(
    *,
    size: int = 0,
    allocated: int = 0,
    access_time: int = 0,
    modification_time: int = 0,
    change_time: int = 0,
    birth_time: int = 0,
    mode: int = 0,
    additional: int = 0,
    additional_data: bytes = b"",
) -> bytes:
    extra = bytes(additional_data or b"")
    if len(extra) > 36:
        raise VDiskProtocolError("SHFLFSOBJINFO additional data exceeds 36 bytes")
    extra = extra.ljust(36, b"\x00")
    return struct.pack(
        "<qqqqqqII",
        int(size),
        int(allocated),
        int(access_time),
        int(modification_time),
        int(change_time),
        int(birth_time),
        int(mode) & 0xFFFFFFFF,
        int(additional) & 0xFFFFFFFF,
    ) + extra


def parse_fs_obj_info(data: bytes, offset: int = 0) -> tuple[dict[str, Any], int]:
    if offset < 0 or offset + 92 > len(data):
        raise VDiskProtocolError("SHFLFSOBJINFO truncated")
    values = struct.unpack_from("<qqqqqqII", data, offset)
    names = ("size", "allocated", "access_time", "modification_time", "change_time", "birth_time", "mode", "additional")
    parsed = dict(zip(names, (int(x) for x in values)))
    parsed["additional_data"] = bytes(data[offset + 56 : offset + 92])
    return parsed, offset + 92


def build_create(
    root: int,
    path: str | bytes,
    *,
    handle: int = 0,
    create_result: int = 0,
    create_flags: int = 0,
    info: bytes | None = None,
    seq: int = 0,
    session: int = 0,
) -> bytes:
    info_wire = bytes(info) if info is not None else build_fs_obj_info()
    if len(info_wire) != 92:
        raise VDiskProtocolError("create info must be exactly 92 bytes")
    params = struct.pack("<QII", int(handle) & 0xFFFFFFFFFFFFFFFF, int(create_result) & 0xFFFFFFFF, int(create_flags) & 0xFFFFFFFF) + info_wire
    payload = struct.pack("<I", int(root) & 0xFFFFFFFF) + params + build_shfl_string(path)
    return build_message(OP_CREATE, payload, seq=seq, session=session)


def build_close(root: int, handle: int, *, seq: int = 0, session: int = 0) -> bytes:
    return build_message(OP_CLOSE, struct.pack("<IQ", int(root) & 0xFFFFFFFF, int(handle) & 0xFFFFFFFFFFFFFFFF), seq=seq, session=session)


def build_close_and_remove(root: int, handle: int, flags: int, path: str | bytes, *, seq: int = 0, session: int = 0) -> bytes:
    payload = struct.pack("<IQI", int(root) & 0xFFFFFFFF, int(handle) & 0xFFFFFFFFFFFFFFFF, int(flags) & 0xFFFFFFFF) + build_shfl_string(path)
    return build_message(OP_CLOSE_AND_REMOVE, payload, seq=seq, session=session)


def build_remove(root: int, flags: int, path: str | bytes, *, seq: int = 0, session: int = 0) -> bytes:
    payload = struct.pack("<II", int(root) & 0xFFFFFFFF, int(flags) & 0xFFFFFFFF) + build_shfl_string(path)
    return build_message(OP_REMOVE, payload, seq=seq, session=session)


def build_rename(root: int, flags: int, src: str | bytes, dst: str | bytes, *, seq: int = 0, session: int = 0) -> bytes:
    src_wire = build_shfl_string(src)
    dst_wire = build_shfl_string(dst)
    src_size, src_length = struct.unpack_from("<HH", src_wire, 0)
    dst_size, dst_length = struct.unpack_from("<HH", dst_wire, 0)
    payload = struct.pack(
        "<IIHHHH",
        int(root) & 0xFFFFFFFF,
        int(flags) & 0xFFFFFFFF,
        src_size,
        src_length,
        dst_size,
        dst_length,
    ) + src_wire + dst_wire
    return build_message(OP_RENAME, payload, seq=seq, session=session)


def build_obj_info_request(
    opcode: int,
    root: int,
    handle: int,
    flags: int = 0,
    info: bytes | None = None,
    *,
    seq: int = 0,
    session: int = 0,
) -> bytes:
    if opcode not in (OP_SET_OBJ_INFO, OP_QUERY_OBJ_INFO):
        raise VDiskProtocolError("invalid object-info opcode")
    info_wire = bytes(info) if info is not None else build_fs_obj_info()
    if len(info_wire) != 92:
        raise VDiskProtocolError("object info must be exactly 92 bytes")
    payload = struct.pack("<IQI", int(root) & 0xFFFFFFFF, int(handle) & 0xFFFFFFFFFFFFFFFF, int(flags) & 0xFFFFFFFF) + info_wire
    return build_message(opcode, payload, seq=seq, session=session)


def build_vol_info(
    *,
    total_allocation: int = 0,
    available_allocation: int = 0,
    bytes_per_allocation_unit: int = 4096,
    bytes_per_sector: int = 512,
    serial: int = 0,
    properties: bytes = b"\x00" * 12,
) -> bytes:
    prop = bytes(properties or b"")
    if len(prop) > 12:
        raise VDiskProtocolError("SHFLVOLINFO properties exceed 12 bytes")
    return struct.pack(
        "<qqIII",
        int(total_allocation),
        int(available_allocation),
        int(bytes_per_allocation_unit) & 0xFFFFFFFF,
        int(bytes_per_sector) & 0xFFFFFFFF,
        int(serial) & 0xFFFFFFFF,
    ) + prop.ljust(12, b"\x00")


def build_query_vol_info(
    root: int,
    handle: int,
    flags: int = 0,
    vol_info: bytes | None = None,
    *,
    seq: int = 0,
    session: int = 0,
) -> bytes:
    info = bytes(vol_info) if vol_info is not None else build_vol_info()
    if len(info) != 40:
        raise VDiskProtocolError("volume info must be exactly 40 bytes")
    payload = struct.pack("<IQI", int(root) & 0xFFFFFFFF, int(handle) & 0xFFFFFFFFFFFFFFFF, int(flags) & 0xFFFFFFFF) + info
    return build_message(OP_QUERY_VOL_INFO, payload, seq=seq, session=session)


def build_read(root: int, handle: int, offset: int, size: int, *, seq: int = 0, session: int = 0) -> bytes:
    payload = struct.pack("<IQqI", int(root) & 0xFFFFFFFF, int(handle) & 0xFFFFFFFFFFFFFFFF, int(offset), int(size) & 0xFFFFFFFF)
    return build_message(OP_READ, payload, seq=seq, session=session)


def build_write(root: int, handle: int, offset: int, data: bytes, *, seq: int = 0, session: int = 0) -> bytes:
    body = bytes(data or b"")
    payload = struct.pack("<IQqI", int(root) & 0xFFFFFFFF, int(handle) & 0xFFFFFFFFFFFFFFFF, int(offset), len(body)) + body
    return build_message(OP_WRITE, payload, seq=seq, session=session)


def build_flush(root: int, handle: int, *, seq: int = 0, session: int = 0) -> bytes:
    return build_message(OP_FLUSH, struct.pack("<IQ", int(root) & 0xFFFFFFFF, int(handle) & 0xFFFFFFFFFFFFFFFF), seq=seq, session=session)


def build_lock(root: int, handle: int, offset: int, length: int, flags: int, *, seq: int = 0, session: int = 0) -> bytes:
    payload = struct.pack(
        "<IQqqI",
        int(root) & 0xFFFFFFFF,
        int(handle) & 0xFFFFFFFFFFFFFFFF,
        int(offset),
        int(length),
        int(flags) & 0xFFFFFFFF,
    )
    return build_message(OP_LOCK, payload, seq=seq, session=session)


def build_heartbeat(value: int = 0, *, seq: int = 0, session: int = 0) -> bytes:
    return build_message(OP_HEARTBEAT, struct.pack("<I", int(value) & 0xFFFFFFFF), seq=seq, session=session)


def build_dir_info(
    root: int,
    path: str | bytes,
    *,
    handle: int = 0,
    flags: int = 0,
    index: int = 0,
    records: bytes = b"",
    seq: int = 0,
    session: int = 0,
) -> bytes:
    body = bytes(records or b"")
    payload = struct.pack(
        "<IQIIII",
        int(root) & 0xFFFFFFFF,
        int(handle) & 0xFFFFFFFFFFFFFFFF,
        int(flags) & 0xFFFFFFFF,
        int(index) & 0xFFFFFFFF,
        len(body),
        len(body),
    ) + body + build_shfl_string(path)
    return build_message(OP_DIRINFO, payload, seq=seq, session=session)


def parse_payload(message: Mapping[str, Any]) -> dict[str, Any]:
    """Decode the supported core payloads; unknown opcodes retain raw bytes."""
    opcode = int(message.get("opcode") or message.get("type") or 0)
    payload = bytes(message.get("payload") or b"")
    out: dict[str, Any] = dict(message)
    if opcode == OP_MAPFOLDER:
        if len(payload) < 4:
            raise VDiskProtocolError("map_folder root truncated")
        out["root"] = struct.unpack_from("<I", payload, 0)[0]
        info, end = parse_shfl_string(payload, 4)
        out["path"] = info
        out["wire_end"] = end
    elif opcode == OP_UNMAPFOLDER:
        if len(payload) < 4:
            raise VDiskProtocolError("unmap_folder root truncated")
        out["root"] = struct.unpack_from("<I", payload, 0)[0]
    elif opcode == OP_CREATE:
        if len(payload) < 112:
            raise VDiskProtocolError("create payload truncated")
        out["root"] = struct.unpack_from("<I", payload, 0)[0]
        out["handle"], out["create_result"], out["create_flags"] = struct.unpack_from("<QII", payload, 4)
        out["info"], _ = parse_fs_obj_info(payload, 20)
        path, end = parse_shfl_string(payload, 112)
        out["path"], out["wire_end"] = path, end
    elif opcode == OP_CLOSE:
        out["root"], out["handle"] = struct.unpack_from("<IQ", payload, 0)
    elif opcode in (OP_CLOSE_AND_REMOVE, OP_REMOVE):
        header_size = 16 if opcode == OP_CLOSE_AND_REMOVE else 8
        if len(payload) < header_size:
            raise VDiskProtocolError("remove payload truncated")
        out["root"] = struct.unpack_from("<I", payload, 0)[0]
        if opcode == OP_CLOSE_AND_REMOVE:
            out["handle"], out["flags"] = struct.unpack_from("<QI", payload, 4)
        else:
            out["flags"] = struct.unpack_from("<I", payload, 4)[0]
        path, end = parse_shfl_string(payload, header_size)
        out["path"], out["wire_end"] = path, end
    elif opcode == OP_RENAME:
        if len(payload) < 16:
            raise VDiskProtocolError("rename payload truncated")
        root, flags, src_size, src_length, dst_size, dst_length = struct.unpack_from("<IIHHHH", payload, 0)
        if src_size > len(payload) - 16 or src_size + dst_size > len(payload) - 16:
            raise VDiskProtocolError("rename path data truncated")
        src_info, src_end = parse_shfl_string(payload, 16)
        dst_info, dst_end = parse_shfl_string(payload, src_end)
        if src_info["size"] != src_size or src_info["length"] != src_length:
            raise VDiskProtocolError("rename source SHFLSTRING header mismatch")
        if dst_info["size"] != dst_size or dst_info["length"] != dst_length:
            raise VDiskProtocolError("rename destination SHFLSTRING header mismatch")
        out.update(
            root=int(root),
            flags=int(flags),
            src_size=int(src_size),
            src_length=int(src_length),
            dst_size=int(dst_size),
            dst_length=int(dst_length),
            src_path=src_info["text"],
            dst_path=dst_info["text"],
            wire_end=dst_end,
        )
    elif opcode in (OP_READ, OP_WRITE):
        if len(payload) < 24:
            raise VDiskProtocolError("disk I/O payload truncated")
        out["root"], out["handle"], out["offset"], length = struct.unpack_from("<IQqI", payload, 0)
        out["size"] = int(length)
        if opcode == OP_READ:
            out["data"] = b""
        else:
            if length > len(payload) - 24:
                raise VDiskProtocolError("disk I/O data truncated")
            out["data"] = bytes(payload[24 : 24 + length])
    elif opcode in (OP_FLUSH,):
        out["root"], out["handle"] = struct.unpack_from("<IQ", payload, 0)
    elif opcode == OP_LOCK:
        out["root"], out["handle"], out["offset"], out["length"], out["flags"] = struct.unpack_from("<IQqqI", payload, 0)
    elif opcode in (OP_SET_OBJ_INFO, OP_QUERY_OBJ_INFO):
        out["root"], out["handle"], out["flags"] = struct.unpack_from("<IQI", payload, 0)
        out["info"], _ = parse_fs_obj_info(payload, 16)
    elif opcode == OP_QUERY_VOL_INFO:
        if len(payload) < 56:
            raise VDiskProtocolError("query_vol_info payload truncated")
        out["root"], out["handle"], out["flags"] = struct.unpack_from("<IQI", payload, 0)
        out["vol_info"] = bytes(payload[16:56])
    elif opcode == OP_DIRINFO:
        if len(payload) < 28:
            raise VDiskProtocolError("dir_info payload truncated")
        root, handle, flags, index, cb_files, cb_buffer = struct.unpack_from("<IQIIII", payload, 0)
        if cb_buffer > len(payload) - 28:
            raise VDiskProtocolError("dir_info records truncated")
        path, end = parse_shfl_string(payload, 28 + cb_buffer)
        out.update(
            root=int(root),
            handle=int(handle),
            flags=int(flags),
            index=int(index),
            cb_files=int(cb_files),
            records=bytes(payload[28 : 28 + cb_buffer]),
            path=path,
            wire_end=end,
        )
    elif opcode == OP_HEARTBEAT and len(payload) >= 4:
        out["value"] = struct.unpack_from("<I", payload, 0)[0]
    elif opcode == OP_HEARTBEAT:
        out["value"] = 0
    return out
