"""Byte-exact CMSS/SPICE protocol helpers.

The names and numeric values in this module come from the DWARF metadata of
``libspice-client-glib-elink-2.0.so.8.5.0`` shipped with Ecloud UOS x86 3.7.6,
and the native marshaller functions in that library.  The companion Android
3.5.8.v2 build uses the same CMSS VD-agent enum (the library is compiled from
the same spice-common lineage).

This module deliberately contains no UI or vendor-SDK calls.  Builders return
wire bytes and parsers only read wire bytes, which makes every layout directly
testable without a live desktop.
"""

from __future__ import annotations

import json
import struct
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence


# Channel types (SpiceChannel enum).
CHANNEL_MAIN = 1
CHANNEL_DISPLAY = 2
CHANNEL_INPUTS = 3
CHANNEL_CURSOR = 4
CHANNEL_PLAYBACK = 5
CHANNEL_RECORD = 6
CHANNEL_TUNNEL = 7
CHANNEL_SMARTCARD = 8
CHANNEL_USBREDIR = 9
CHANNEL_PORT = 10


# CMSS VD-agent message types (not upstream spice-protocol numbering).
VD_AGENT_TYPE: dict[str, int] = {
    "START_MESSAGE": 0,
    "MOUSE_STATE": 1,
    "MONITORS_CONFIG": 2,
    "REPLY": 3,
    "CLIPBOARD": 4,
    "DISPLAY_CONFIG": 5,
    "ANNOUNCE_CAPABILITIES": 6,
    "CLIPBOARD_GRAB": 7,
    "CLIPBOARD_REQUEST": 8,
    "CLIPBOARD_RELEASE": 9,
    "FILE_XFER_START": 10,
    "FILE_XFER_STATUS": 11,
    "FILE_XFER_DATA": 12,
    "CLIENT_DISCONNECTED": 13,
    "REDIRECT_DISK": 14,
    "REDIRECT_DISK_DEL": 15,
    "ANNOUNCE_USR_LOGON_STATE": 16,
    "ANNOUNCE_DISK_REDIRECT_RET": 17,
    "SCREEN_MONITORS_CONFIG": 18,
    "LOGON_INFO": 19,
    "DEL_ALL_NET_DRIVER": 20,
    "CLIENT_MAC_INFO": 21,
    "CLIENT_PORT": 22,
    "VERSION_REQ": 23,
    "VERSION_RESP": 24,
    "USB_DIRECT_CTRL": 25,
    "TIMEZONE_INFO": 26,
    "MEDIA_REDIRECT_DISK": 27,
    "MPC_MEDIA_PLAYER_REQ": 28,
    "SCREEN_STATUS_NOTIFY": 29,
    "REDIRECT_DEL": 30,
    "REDIRECT_DIR": 31,
    "USBIPC_STARTED": 32,
    "REDIRECT_DIR_ACK": 33,
    "REDIRECT_DEATH_DIR_DEL": 34,
    "START_CLIENT_APP": 35,
    "VM_RUN_STATE": 36,
    "MYIPADDRESS_REQUEST": 37,
    "MYIPADDRESS_RESPONSE": 38,
    "PRIMARY_SURFACE_OK": 39,
    "REFRESH_DESKTOP": 40,
    "KILL_PROCESS_IN_VM": 41,
    "MEDIA_REDIRECT_CONNREQUEST": 42,
    "MUTICASE_MEDIA_CONNREQUEST": 43,
    "ONLINEVIDEO_INFO": 44,
    "ONLINEVIDEO_MOVE_INFO": 45,
    "ONLINEVIDEO_CLOSE_INFO": 46,
    "ONLINEVIDEO_ACK": 47,
    "CLIENT_ONLINE_INFO": 48,
    "VIDEO_DECODE_CAPABILITIES": 49,
    "HOST_ADDR_INFO": 50,
    "ICLASS_REDIRECT_CONNREQUEST": 51,
    "NOTIFY_AUTO_REDIRECT_DISK": 52,
    "CLIENT_VERSION_INFO": 53,
    "MEDIA_ONLINE_REDIRECT_CONNREQUEST": 54,
    "CURRENT_ACTIVE_WINDOW": 55,
    "FILE_SYNC_INSTALLED": 56,
    "INPUT_UNICODE": 57,
    "MOUSE_WHEEL": 58,
    "CURSOR_POSITION": 59,
    "CURSOR_POSITION_RSP": 60,
    "CLIENT_VT100_OPEN": 61,
    "VM_LOGOFF": 62,
    "CAMERA_REDIRECT": 63,
    "CLIENT_DOMAIN": 64,
    "CLIENT_SCROLL": 65,
    "CLIENT_ACTIVATE_COORDINATES": 66,
    "CLIENT_DEFAULT_INPUT": 67,
    "CLIENT_IS_STREAM_DESKTOP": 68,
    "CLIENT_LOCK_SCREEN": 69,
    "HEARTBEAT": 70,
    "SERVER_QUERY_INFO_ACK": 71,
    "CLIENT_CHK_NAT_ACK": 72,
    "CLIENT_CHK_NAT": 73,
    "TWAIN_REDIRECT": 74,
    "MERGE_SOCKET_PORT": 75,
    "CLIENT_NETDISKMAPPINT": 76,
    "CLIENT_NETDISKMAPPING_RESULT": 77,
    "CLIENT_ONLINESUPPORT_INFO": 78,
    "CLIENT_VM_IPADDRS_INFO": 79,
    "CLIENT_LOCK_VM": 80,
    "CLIENT_UNLOCK_VM": 81,
    "CLIENT_LOGON_TYPE": 82,
    "CLIENT_QXL_LOG_LEVEL": 83,
    "CLIENT_CLIPBOARD_STATE": 84,
    "LOGON_NOAD": 85,
    "MEETING": 86,
    "CLIENT_MEETING_START": 87,
    "CONF_MSG_ACK": 88,
    "VT100_CTL": 89,
    "DO_FILETRANS": 90,
    "FILETRANS_SERVER_STATE": 91,
    "TST_DETECT_VM_KEYBOARD": 92,
    "TST_VM_KEYBOARD_STATE": 93,
    "OOB_MEDIA_DATA": 94,
    "ICE_AVAILABLE": 95,
    "CLIENT_APPDATA": 96,
    "UPLOAD_LOG": 97,
    "UPLOAD_LOG_RESPONSE": 98,
    "SHUTDOWN_MESSAGE": 99,
    "GPU_DESKTOP": 100,
    "GPU_REQUEST": 101,
    "GPU_RELEASE": 102,
    "GPU_REQUEST_ACK": 103,
    "GPU_RELEASE_ACK": 104,
    "VIRTUAL_APP_REQ": 105,
    "VIRTUAL_APP_MESSAGE": 106,
    "SET_DISPLAY_NUM": 107,
    "CANCEL_REDIRECT": 108,
    "DYNAMIC_SCREEN": 109,
    "RAP_VM_PORT": 110,
    "VM_RESOLUTION_ADJUST": 111,
    "CLIPBOARD_GRAB_TRANSDATA": 112,
    "VM_RESOLUTION_ADJUST_FLAG": 113,
    "MEETING_SESSIONKEY": 114,
    "START_INTELLIGENTQA": 115,
    "INTELLIGENTQA_REPLY": 116,
    "VIRTUAL_APP_NAME": 117,
    "INPUT_REDIRECT": 118,
    "UDT_TCP_SWITCH_MESSAGE": 119,
    "CLIENT_LOCK_DISCONNECT_SETTINGS": 120,
    "CLIENT_LOCK_DISCONNECT": 121,
    "VM_SESSION_ID": 122,
    "PASSTHROUGH_MESSAGE": 123,
    "ACCESS_TOKEN": 124,
    "CLIENT_HEARTBEAT": 125,
    "USB_REDIRECT_CHECK": 126,
    "USER_MODE": 127,
    "PRO_ASSISTANCE": 128,
    "TOUCH_INJECT": 129,
    "SET_DPI": 130,
    "COMMON_INFO": 131,
    "VM_COMPONENT_PORT": 132,
    "CB_FORMAT_LIST": 133,
    "CB_FORMAT_LIST_RESPONSE": 134,
    "CB_FORMAT_DATA_REQUEST": 135,
    "CB_FORMAT_DATA_RESPONSE": 136,
    "CB_FILECONTENTS_REQUEST": 137,
    "CB_FILECONTENTS_RESPONSE": 138,
    "NETWORK_STATUS": 139,
    "ALARM_INFO": 140,
    "CB_OLE_RECONNECT": 141,
    "TOKEN": 142,
    "TERMINAL_INFO": 143,
    "SET_DPI_COMMON": 146,
    "DPI_SCALING_INFO": 147,
    "TP_MOD_SYNC": 148,
    "PASSTHROUGH_MESSAGE_NEW": 149,
    "LAUNCH_THIRD_PARTY_APP": 150,
    "LAUNCH_THIRD_PARTY_APP_RES": 151,
    "4K_SURFACE_SIZE": 152,
    "WEB_BCR_CAP": 153,
    "DISPLAYLINK_CONFIG": 154,
    "REMOVE_DISPLAYLINK": 155,
    "TIPS_MESSAGE_NOTIFY": 156,
    "TERMINAL_SIZE": 157,
    "GET_THIRD_PARTY_APP_INFO": 158,
    "GET_THIRD_PARTY_APP_INFO_RES": 159,
    "CB_FILE_DRAG_ENTERVM": 160,
    "CB_FILE_DRAG_LEAVEVM": 161,
    "CB_FILE_DRAG_LEAVE_RES": 162,
    "CB_FILE_DRAG_NUM": 163,
    "SFTP_USER_NEED_DOMAIN": 164,
    "TST_DETECT_VM_MOUSE": 165,
    "TST_VM_MOUSE_STATE": 166,
    "CLIENT_TYPE": 167,
    "SCREEN_BLACK": 168,
    "ENABLE_SOFT_KEYBOARD": 169,
    "NOTIFY_OPERATE_EVENT": 170,
    "VM_START_DURATION": 171,
    "VM_REFRESH_RATE": 173,
    "UOS_END_MESSAGE": 174,
    "DELAY_FROM_CLIENT": 200,
    "CAG_CONNECT_FROM_CLIENT": 201,
    "USB_FROM_CLIENT": 202,
    "SET_HDR_FLAG": 203,
    "SCREEN_REFRESH_RATE": 204,
    "SET_LANGUAGE": 206,
    "SET_NETPRINTER_LANGUAGE": 207,
    "SET_OLE_CLIENT_VM_INFO": 208,
    "SET_OLE_CLIPBOARD_AUDIT_INFO": 209,
    "SET_ANDROID_CLIPBOARD": 210,
    "GET_ANDROID_CLIPBOARD": 211,
    "REPORT_VM_RESOURCE_INFO": 212,
    "VM_IS_LOCKED": 213,
    "SET_VM_LOCK_IDELTIMEOUT": 214,
    "GET_COO_INFO": 215,
    "END_WATCH_MODE": 216,
    "LINK_NETWORK_PARAM": 217,
    "WATCH_MODE_LOGIN_ACK_REPLY_FROM_NORMAL_CLIENT": 218,
    "TOUCH_INJECT_WIN": 219,
    "SET_APPV_NAME_INFO": 250,
    "END_MESSAGE": 251,
}

for _name, _value in tuple(VD_AGENT_TYPE.items()):
    globals()[f"VD_AGENT_{_name}"] = _value


# VD-agent capability indexes.
VD_AGENT_CAP: dict[str, int] = {
    "MOUSE_STATE": 0,
    "MONITORS_CONFIG": 1,
    "REPLY": 2,
    "CLIPBOARD": 3,
    "DISPLAY_CONFIG": 4,
    "CLIPBOARD_BY_DEMAND": 5,
    "CLIPBOARD_SELECTION": 6,
    "SPARSE_MONITORS_CONFIG": 7,
    "GUEST_LINEEND_LF": 8,
    "GUEST_LINEEND_CRLF": 9,
    "REDIRECT_LOCAL_DISK": 10,
    "MEDIA_REDIRECT": 11,
    "VM_INTELLIGENTQA": 12,
    "PERSONALIZATION_ROAMING": 13,
    "FTP_COMPLEX_PASSWD": 14,
    "DETECT_VM_KEYBOARD_COUNT": 15,
    "CLIPBOARD_RTF": 16,
    "DETECT_VM_COMPILE_PRESENTATION": 17,
    "CLIENT_HEARTBEAT": 18,
    "INPUT_REDIRECT": 19,
    "USB_REDIRECT_CHECK": 20,
    "SET_DPI": 21,
    "TOUCH_INPUT": 22,
    "ICE_LINK_INTEGRATION": 23,
    "SUPPORT_MULTIPLE_LOGON_TYPE": 24,
    "NEW_ROAMING": 25,
    "CLIPBOARD_SLICE": 26,
    "IPV6_SUPPORT": 27,
    "GET_DPI_SCALING_INFO": 29,
    "MONITORS_POSITION_SUPPORT": 28,
    "PASS_THROUGH": 30,
    "SUPPORT_OLE_CLIP_STRATEGY": 31,
    "LAUNCH_THIRD_PARTY_APP": 32,
    "LAUNCH_PRINTER_SET_APP": 33,
    "SUPPORT_4K_RESOLUTION": 34,
    "SET_DPI_COMMON": 35,
    "SUPPORT_HANDWRITING_SCREEN_POSITION": 36,
    "SUPPORT_SFTP_FILE_TRANS": 37,
    "CLIP_LINK_INTEGRATION": 38,
    "MONITORS_CONFIG_PRIMARY": 39,
    "DRAG_FILE_ENTER_VM": 40,
    "TOUCH_SCREEN_INPUT": 41,
    "IPV6_SUPPORT_MEDIA_REDIRECT": 42,
    "AIASSISTANT_CFG": 43,
    "DETECT_VM_MOUSE_COUNT": 44,
    "SUPPORT_VAPP_SERIAL_NUM": 45,
    "VAPP_NEW_POSITION": 46,
    "DPI_CHANGED_SYNC": 47,
    "SOFT_KEYBOARD": 48,
    "REPORT_VM_START_DURATION": 49,
    "END_CAP": 50,
    "SUPPORT_OLE_CLIPBOARD_AUDIT": 100,
    "TOUCH_INPUT_NEW": 101,
    "ANDROID_CLIPBOARD": 102,
    "SUPPORT_VM_LOCK": 103,
}

for _name, _value in tuple(VD_AGENT_CAP.items()):
    globals()[f"VD_AGENT_CAP_{_name}"] = _value


# SpiceDataHeader / channel message numbers observed in the CMSS library.
MAIN_MSG = {
    "MIGRATE_BEGIN": 101,
    "MIGRATE_CANCEL": 102,
    "INIT": 103,
    "CHANNELS_LIST": 104,
    "MOUSE_MODE": 105,
    "AGENT_CONNECTED": 107,
    "AGENT_DATA": 109,
    "AGENT_TOKEN": 110,
    "MIGRATE_SWITCH_HOST": 111,
    "MIGRATE_END": 118,
    "VM_REBOOT": 112,
    "VM_SHUTDOWN": 126,
    "HEARTBEAT_REQ": 116,
    "AGENT_CONNECTED_TOKENS": 121,
    "MIGRATE_BEGIN_SEAMLESS": 122,
    "MIGRATE_DST_SEAMLESS_ACK": 123,
    "MIGRATE_DST_SEAMLESS_NACK": 124,
    "DYNAMIC_CMD": 125,
    "COO_INFO": 1543,
    "START_APPV_RESULT_INFO": 1600,
}

MAIN_CS_MSG = {
    "CLIENT_INFO": 101,
    "MIGRATE_CONNECTED": 102,
    "MIGRATE_CONNECT_ERROR": 103,
    "MOUSE_MODE_REQUEST": 105,
    "AGENT_START": 106,
    "AGENT_DATA": 107,
    "AGENT_TOKEN": 108,
    "MIGRATE_END": 118,
    "MIGRATE_DST_DO_SEAMLESS": 119,
    "MIGRATE_CONNECTED_SEAMLESS": 120,
    "REQUEST_VERSION": 114,
    "HEARTBEAT_ACK": 121,
    "CLIENT_QOE_INFO": 124,
    "SCREEN_RECORD_INFO": 128,
    "LOGIN_ACK_FROM_WATCH_CLIENT": 130,
    "CLIENT_UUID": 124,
    # Native spice_main_send_server_disconnect_vm: spice_msg_out_new(0x75),
    # payload is two uint32 zeros.  Sending this before closing the TLS socket
    # releases the CAG/agent session instead of leaving it pinned until timeout.
    "DISCONNECT_VM": 117,
}

DISPLAY_MSG = {
    "PING": 3,
    "MODE": 101,
    "SURFACE_CREATE": 314,
    "SURFACE_DESTROY": 315,
    "STREAM_CREATE": 122,
    "STREAM_DATA": 123,
    "STREAM_DATA_EX": 127,
    "STREAM_DESTROY": 125,
    "STREAM_DATA_SIZED": 316,
    "MONITORS_CONFIG": 317,
    "STREAM_ACTIVATE_REPORT": 319,
    "ENCODER_INFO": 320,
}

DISPLAY_CS_MSG = {"INIT": 101, "STREAM_REPORT": 102, "PING": 3}
INPUTS_MSG = {"INIT": 101, "KEY_MODIFIERS": 102, "MOUSE_MOTION_ACK": 111}
INPUTS_CS_MSG = {
    "KEY_DOWN": 101,
    "KEY_UP": 102,
    "KEY_MODIFIERS": 103,
    "MOUSE_MOTION": 111,
    "MOUSE_POSITION": 112,
    "MOUSE_PRESS": 113,
    "MOUSE_RELEASE": 114,
    "SERVER_SIMULATE_PASTE": 121,
}
PLAYBACK_MSG = {
    "DATA": 101,
    "MODE": 102,
    "START": 103,
    "STOP": 104,
    "VOLUME": 105,
    "MUTE": 106,
    "LATENCY": 107,
    "VOLUMESYNC": 109,
    "VOLUMESTATE": 110,
}
PLAYBACK_CS_MSG = {"VOLUMESYNC": 1, "VOLUMESTATE": 2}
RECORD_MSG = {"START": 101, "STOP": 102, "VOLUME": 103, "MUTE": 104}
RECORD_CS_MSG = {"DATA": 101, "MODE": 102, "START_MARK": 103}
PORT_MSG = {"INIT": 201, "EVENT": 202, "DATA": 101}
PORT_CS_MSG = {"EVENT": 201, "DATA": 101}


CLIPBOARD_NONE = 0
CLIPBOARD_UTF8_TEXT = 1
CLIPBOARD_IMAGE_PNG = 2
CLIPBOARD_IMAGE_TIFF = 3
CLIPBOARD_IMAGE_BMP = 4
CLIPBOARD_IMAGE_JPG = 5
CLIPBOARD_FILE_LIST = 6
CLIPBOARD_TYPES = {
    CLIPBOARD_NONE: "none",
    CLIPBOARD_UTF8_TEXT: "text/utf8",
    CLIPBOARD_IMAGE_PNG: "image/png",
    CLIPBOARD_IMAGE_TIFF: "image/tiff",
    CLIPBOARD_IMAGE_BMP: "image/bmp",
    CLIPBOARD_IMAGE_JPG: "image/jpeg",
    CLIPBOARD_FILE_LIST: "text/uri-list",
}

CLIPBOARD_FILE_ACTIONS = {"copy", "cut"}

FILE_XFER_CANCELLED = 1
FILE_XFER_ERROR = 2
FILE_XFER_SUCCESS = 3
FILE_XFER_CAN_SEND_DATA = 0
FILE_XFER_STATUS = {
    FILE_XFER_CAN_SEND_DATA: "can_send_data",
    FILE_XFER_CANCELLED: "cancelled",
    FILE_XFER_ERROR: "error",
    FILE_XFER_SUCCESS: "success",
}

DISPLAY_CONFIG_DISABLE_WALLPAPER = 1
DISPLAY_CONFIG_DISABLE_FONT_SMOOTH = 2
DISPLAY_CONFIG_DISABLE_ANIMATION = 4
DISPLAY_CONFIG_SET_COLOR_DEPTH = 8
MONITORS_FLAG_USE_POS = 1

DISPLAY_PING_QUALITY = 11
DISPLAY_PING_FPS = 24
DISPLAY_PING_ADJUST_QUALITY = 16
DISPLAY_PING_SERVER_QUALITY = 16
DISPLAY_PING_SERVER_FRAME_RATE = 31
DISPLAY_PING_ADJUST_FPS = 56
DISPLAY_PING_APPV_INFO = 57


class ProtocolError(ValueError):
    pass


def _as_u32(value: Any, default: int = 0) -> int:
    try:
        return int(value) & 0xFFFFFFFF
    except Exception:
        return default


def _as_u64(value: Any, default: int = 0) -> int:
    try:
        return int(value) & 0xFFFFFFFFFFFFFFFF
    except Exception:
        return default


def build_agent_message(type_id: int, data: bytes = b"", *, protocol: int = 1, opaque: int = 0) -> bytes:
    payload = bytes(data or b"")
    return struct.pack("<IIQI", _as_u32(protocol), _as_u32(type_id), _as_u64(opaque), len(payload)) + payload


def parse_agent_message(data: bytes) -> dict[str, Any]:
    if len(data) < 20:
        raise ProtocolError("VD-agent message shorter than 20-byte header")
    protocol, type_id, opaque, size = struct.unpack_from("<IIQI", data, 0)
    if size > len(data) - 20:
        raise ProtocolError(f"VD-agent truncated body: declared={size} available={len(data)-20}")
    return {
        "protocol": int(protocol),
        "type": int(type_id),
        "type_name": agent_type_name(type_id),
        "opaque": int(opaque),
        "size": int(size),
        "body": bytes(data[20 : 20 + size]),
        "trailing": bytes(data[20 + size :]),
        "wire_size": 20 + int(size),
    }


def build_spice_data_message(msg_type: int, payload: bytes = b"", *, serial: int = 1) -> bytes:
    body = bytes(payload or b"")
    return struct.pack("<QHIIB", int(serial) & 0xFFFFFFFFFFFFFFFF, int(msg_type) & 0xFFFF, len(body), 0, 0) + body


def parse_spice_data_message(data: bytes) -> dict[str, Any]:
    if len(data) < 19:
        raise ProtocolError("SPICE data message shorter than packed 19-byte header")
    serial, msg_type, size, sub_list, encrypted = struct.unpack_from("<QHIIB", data, 0)
    if size > len(data) - 19:
        raise ProtocolError(f"SPICE truncated body: declared={size} available={len(data)-19}")
    return {
        "serial": int(serial),
        "type": int(msg_type),
        "size": int(size),
        "sub_list": int(sub_list),
        "encrypted": int(encrypted),
        "body": bytes(data[19 : 19 + size]),
        "wire_size": 19 + int(size),
    }


def agent_type_name(type_id: int) -> str:
    value = int(type_id)
    for name, number in VD_AGENT_TYPE.items():
        if number == value:
            return name
    return f"UNKNOWN_{value}"


def build_announce_capabilities(caps_words: Iterable[int], *, request: int = 1) -> bytes:
    words = [int(x) & 0xFFFFFFFF for x in caps_words]
    return struct.pack("<I" + "I" * len(words), int(request) & 0xFFFFFFFF, *words)


def parse_announce_capabilities(body: bytes) -> dict[str, Any]:
    if len(body) < 4 or (len(body) - 4) % 4:
        raise ProtocolError("invalid VDAgentAnnounceCapabilities length")
    request = struct.unpack_from("<I", body, 0)[0]
    words = list(struct.unpack_from("<" + "I" * ((len(body) - 4) // 4), body, 4))
    return {"request": int(request), "caps_words": words, "trailing": b""}


def cap_is_set(words: Sequence[int], cap_index: int) -> bool:
    if cap_index < 0:
        return False
    word = cap_index // 32
    bit = cap_index % 32
    return word < len(words) and bool((int(words[word]) >> bit) & 1)


def _monitor_tuple(item: Any) -> tuple[int, int, int, int, int]:
    if isinstance(item, Mapping):
        width = int(item.get("width", 0))
        height = int(item.get("height", 0))
        depth = int(item.get("depth", 32))
        x = int(item.get("x", 0))
        y = int(item.get("y", 0))
    elif isinstance(item, (tuple, list)) and len(item) >= 2:
        width, height = int(item[0]), int(item[1])
        depth = int(item[2]) if len(item) > 2 else 32
        x = int(item[3]) if len(item) > 3 else 0
        y = int(item[4]) if len(item) > 4 else 0
    else:
        raise ProtocolError(f"invalid monitor entry: {item!r}")
    if width <= 0 or height <= 0:
        raise ProtocolError("monitor width and height must be positive")
    return height, width, depth, x, y


def build_monitors_config(
    monitors: Iterable[Any],
    *,
    use_pos: bool = True,
    extended_tail: bytes | None = None,
) -> bytes:
    entries = [_monitor_tuple(x) for x in monitors]
    flags = MONITORS_FLAG_USE_POS if use_pos else 0
    out = bytearray(struct.pack("<II", len(entries), flags))
    for height, width, depth, x, y in entries:
        if depth > 0xFFFFFFFF or not (-0x80000000 <= x <= 0x7FFFFFFF) or not (-0x80000000 <= y <= 0x7FFFFFFF):
            raise ProtocolError("monitor value out of range")
        out += struct.pack("<IIIii", height, width, depth, x, y)
    if extended_tail is not None:
        tail = bytes(extended_tail)
        if len(tail) not in (16, 64):
            raise ProtocolError("extended monitor tail must be the 16-byte serial or 64-byte VDAgentMonitorsConfigEx")
        out += tail
    return bytes(out)


def parse_monitors_config(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ProtocolError("monitors config shorter than 8 bytes")
    count, flags = struct.unpack_from("<II", body, 0)
    if count > 64:
        raise ProtocolError(f"unreasonable monitor count {count}")
    need = 8 + count * 20
    if len(body) < need:
        raise ProtocolError("truncated monitor list")
    monitors = []
    pos = 8
    for _ in range(count):
        height, width, depth, x, y = struct.unpack_from("<IIIii", body, pos)
        monitors.append({"height": height, "width": width, "depth": depth, "x": x, "y": y})
        pos += 20
    return {"count": int(count), "flags": int(flags), "use_pos": bool(flags & MONITORS_FLAG_USE_POS), "monitors": monitors, "extended_tail": bytes(body[pos:])}


def build_display_config(*, flags: int, color_depth: int = 32) -> bytes:
    return struct.pack("<II", int(flags) & 0xFFFFFFFF, int(color_depth) & 0xFFFFFFFF)


def parse_display_config(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ProtocolError("display config shorter than 8 bytes")
    flags, depth = struct.unpack_from("<II", body, 0)
    return {
        "flags": int(flags),
        "color_depth": int(depth),
        "disable_wallpaper": bool(flags & DISPLAY_CONFIG_DISABLE_WALLPAPER),
        "disable_font_smooth": bool(flags & DISPLAY_CONFIG_DISABLE_FONT_SMOOTH),
        "disable_animation": bool(flags & DISPLAY_CONFIG_DISABLE_ANIMATION),
        "set_color_depth": bool(flags & DISPLAY_CONFIG_SET_COLOR_DEPTH),
    }


def build_set_display_num(display_num: int, *, flags: int = 0) -> bytes:
    if not 0 < int(display_num) <= 64:
        raise ProtocolError("display_num must be in 1..64")
    return struct.pack("<II", int(flags) & 0xFFFFFFFF, int(display_num) & 0xFFFFFFFF)


def parse_set_display_num(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ProtocolError("set-display-num shorter than 8 bytes")
    flags, display_num = struct.unpack_from("<II", body, 0)
    return {"flags": int(flags), "display_num": int(display_num)}


def build_dynamic_screen(enabled: bool) -> bytes:
    """Build the vendor VD_AGENT_DYNAMIC_SCREEN state record.

    The native ``handle_agent_msg_dynamic_screen`` handler reads the first
    uint32 and treats non-zero as enabling dynamic monitor add/remove.
    """
    return struct.pack("<I", int(bool(enabled)))


def parse_dynamic_screen(body: bytes) -> dict[str, Any]:
    if len(body) < 4:
        raise ProtocolError("dynamic screen record shorter than 4 bytes")
    state = struct.unpack_from("<I", body, 0)[0]
    return {"state": int(state), "enabled": bool(state), "trailing": bytes(body[4:])}


def build_display_quality(value: int) -> bytes:
    """Display client PING id=11, followed by a native uint64 value.

    The value is already packed as the native ``quality | display_mode << 4``
    field.  Use :func:`display_quality_wire` for a user-facing quality level.
    """
    return struct.pack("<IQ", DISPLAY_PING_QUALITY, _as_u64(value))


def display_quality_wire(value: int, display_mode: int = 2) -> int:
    """Pack a user quality level like ``spice_gtk_set_display_quality``.

    Native Ecloud maps level 0 (auto) to zero.  Other levels are placed in the
    low three bits and the regular display mode (2) in bits 4..7.  Lossless is
    the native special case value 7.  Values at or above 16 are accepted as an
    already-packed wire value.
    """
    raw = _as_u64(value)
    if raw >= 16:
        return raw
    level = raw & 0x7
    if level == 0:
        return 0
    if level == 7:
        return 7
    return level | ((int(display_mode) & 0x7) << 4)


def display_quality_level(value: int) -> int:
    """Return the low three quality bits from a native quality value."""
    return int(value) & 0x7


def build_display_fps(value: int) -> bytes:
    """Display client PING id=24, followed by a native uint64 value."""
    return struct.pack("<IQ", DISPLAY_PING_FPS, _as_u64(value))


def parse_display_ping(body: bytes) -> dict[str, Any]:
    if len(body) < 12:
        raise ProtocolError("display ping shorter than 12 bytes")
    ping_id = struct.unpack_from("<I", body, 0)[0]
    value = struct.unpack_from("<Q", body, 4)[0]
    out: dict[str, Any] = {"id": int(ping_id), "value": int(value), "raw_tail": bytes(body[12:])}
    if ping_id == DISPLAY_PING_ADJUST_QUALITY:
        out["kind"] = "adjust_quality"
        out["quality"] = int(value) & 0x7
        out["application_mode"] = bool((int(value) >> 3) & 1)
    elif ping_id == DISPLAY_PING_ADJUST_FPS:
        out["kind"] = "adjust_fps"
        out["fps"] = int(value)
    elif ping_id == DISPLAY_PING_SERVER_FRAME_RATE:
        out["kind"] = "server_frame_rate"
        out["fps"] = int(value)
    elif ping_id == DISPLAY_PING_APPV_INFO:
        out["kind"] = "appv_info"
    else:
        out["kind"] = "unknown"
    return out


def build_set_dpi(display_id: int, dpi: int, *, extend_var: int = 0) -> bytes:
    return struct.pack("<III", int(display_id) & 0xFFFFFFFF, int(dpi) & 0xFFFFFFFF, int(extend_var) & 0xFFFFFFFF)


def parse_dpi_scaling_info(body: bytes) -> dict[str, Any]:
    if len(body) < 24:
        raise ProtocolError("DPI scaling info shorter than 24 bytes")
    display_id, result, minimum, maximum, current, recommended = struct.unpack_from("<IIIIII", body, 0)
    return {
        "display_id": int(display_id),
        "result": int(result),
        "minimum": int(minimum),
        "maximum": int(maximum),
        "current": int(current),
        "recommended": int(recommended),
    }


def build_agent_reply(original_type: int, error: int = 0) -> bytes:
    return struct.pack("<II", int(original_type) & 0xFFFFFFFF, int(error) & 0xFFFFFFFF)


def build_clipboard_grab(types: Iterable[int], *, selection: int | None = None) -> bytes:
    words = [int(x) & 0xFFFFFFFF for x in types]
    if not words:
        raise ProtocolError("clipboard grab needs at least one format")
    prefix = struct.pack("<I", int(selection) & 0xFFFFFFFF) if selection is not None else b""
    return prefix + struct.pack("<" + "I" * len(words), *words)


def parse_clipboard_grab(body: bytes, *, has_selection: bool = False) -> dict[str, Any]:
    if has_selection and len(body) < 4:
        raise ProtocolError("clipboard grab selection prefix missing")
    selection = struct.unpack_from("<I", body, 0)[0] if has_selection else None
    offset = 4 if has_selection else 0
    if (len(body) - offset) % 4:
        raise ProtocolError("clipboard grab tail is not u32-aligned")
    types = list(struct.unpack_from("<" + "I" * ((len(body) - offset) // 4), body, offset))
    return {"selection": selection, "types": [int(x) for x in types]}


def build_clipboard_request(clipboard_type: int, *, selection: int | None = None) -> bytes:
    prefix = struct.pack("<I", int(selection) & 0xFFFFFFFF) if selection is not None else b""
    return prefix + struct.pack("<I", int(clipboard_type) & 0xFFFFFFFF)


def parse_clipboard_request(body: bytes, *, has_selection: bool = False) -> dict[str, Any]:
    offset = 4 if has_selection else 0
    if len(body) < offset + 4:
        raise ProtocolError("clipboard request shorter than 4-byte format")
    selection = struct.unpack_from("<I", body, 0)[0] if has_selection else None
    return {"selection": selection, "type": int(struct.unpack_from("<I", body, offset)[0])}


def build_clipboard_data(clipboard_type: int, data: bytes, *, selection: int | None = None) -> bytes:
    prefix = struct.pack("<I", int(selection) & 0xFFFFFFFF) if selection is not None else b""
    return prefix + struct.pack("<I", int(clipboard_type) & 0xFFFFFFFF) + bytes(data or b"")


def parse_clipboard_data(body: bytes, *, has_selection: bool = False) -> dict[str, Any]:
    offset = 4 if has_selection else 0
    if len(body) < offset + 4:
        raise ProtocolError("clipboard data shorter than 4-byte format")
    selection = struct.unpack_from("<I", body, 0)[0] if has_selection else None
    clipboard_type = struct.unpack_from("<I", body, offset)[0]
    return {"selection": selection, "type": int(clipboard_type), "data": bytes(body[offset + 4 :]), "format": clipboard_type_name(clipboard_type)}


def clipboard_type_name(clipboard_type: int) -> str:
    return CLIPBOARD_TYPES.get(int(clipboard_type), f"unknown:{int(clipboard_type)}")


def guess_clipboard_type(data: bytes) -> int:
    raw = bytes(data or b"")
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return CLIPBOARD_IMAGE_PNG
    if raw.startswith((b"II*\x00", b"MM\x00*")):
        return CLIPBOARD_IMAGE_TIFF
    if raw.startswith(b"BM"):
        return CLIPBOARD_IMAGE_BMP
    return CLIPBOARD_UTF8_TEXT


def build_clipboard_file_list(action: str, paths: Iterable[str | bytes]) -> bytes:
    """Build the upstream VDAgent file-list payload.

    The file-list clipboard format is a NUL-separated UTF-8 sequence.  The
    first item is ``copy`` or ``cut``; subsequent items are absolute paths.
    Names are intentionally passed through unchanged because the guest uses
    them as path identifiers, not as shell fragments.
    """
    verb = str(action or "").strip().lower()
    if verb not in CLIPBOARD_FILE_ACTIONS:
        raise ProtocolError("clipboard file action must be copy or cut")
    out = bytearray(verb.encode("ascii") + b"\x00")
    count = 0
    for value in paths:
        raw = bytes(value) if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8")
        if not raw or b"\x00" in raw:
            raise ProtocolError("clipboard file path is empty or contains NUL")
        out += raw + b"\x00"
        count += 1
    if not count:
        raise ProtocolError("clipboard file list needs at least one path")
    return bytes(out)


def parse_clipboard_file_list(data: bytes) -> dict[str, Any]:
    raw = bytes(data or b"")
    items = raw.rstrip(b"\x00").split(b"\x00") if raw else []
    if len(items) < 2:
        raise ProtocolError("clipboard file list needs action and path items")
    try:
        action = items[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProtocolError("clipboard file action is not ASCII") from exc
    if action not in CLIPBOARD_FILE_ACTIONS:
        raise ProtocolError(f"unknown clipboard file action: {action!r}")
    return {
        "action": action,
        "paths": [x.decode("utf-8", "replace") for x in items[1:]],
        "raw": raw,
    }


def build_ole_notify_connect(port: int, reconnect: bool | int = 0) -> bytes:
    """Build the CMSS ``VDAgentOleNotfiyInfo`` (vendor spelling) record.

    The recovered wire layout is two little-endian uint32 fields: the local
    OLE clipboard server port and the reconnect flag.
    """
    return struct.pack("<II", int(port) & 0xFFFFFFFF, int(bool(reconnect)))


def parse_ole_notify_connect(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ProtocolError("OLE notify info is truncated")
    port, reconnect = struct.unpack_from("<II", body, 0)
    return {"port": int(port), "reconnect": bool(reconnect)}


def build_watch_mode_login_ack(state: int) -> bytes:
    """SpiceMsgcMainLoginAckFromWatchClient (main client message 0x82)."""
    return struct.pack("<I", int(state) & 0xFFFFFFFF)


def build_watch_mode_agent_ack(state: int) -> bytes:
    """Agent acknowledgement used by the watch/session-sharing handshake."""
    return struct.pack("<I", int(state) & 0xFFFFFFFF)


def build_roaming_info(fields: Iterable[str | bytes]) -> bytes:
    """Build CMSS VD_AGENT_CLIENT_APPDATA roaming data (type 96).

    Native ``spice_main_send_agent_data_roaming_info`` writes six big-endian
    uint32 lengths followed by the corresponding byte strings.  The first
    five slots are user, password, domain, an optional identity slot and the
    cached session-key digest; the sixth slot carries the serialized roaming
    data.  Empty slots still occupy a length word.
    """
    blobs: list[bytes] = []
    for value in fields:
        raw = bytes(value) if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8")
        if len(raw) > 0xFFFFFFFF:
            raise ProtocolError("roaming field too large")
        blobs.append(raw)
    if len(blobs) != 6:
        raise ProtocolError("roaming info requires exactly six fields")
    return b"".join(struct.pack(">I", len(x)) for x in blobs) + b"".join(blobs)


def parse_roaming_info(body: bytes) -> dict[str, Any]:
    if len(body) < 24:
        raise ProtocolError("roaming info shorter than six length words")
    lengths = struct.unpack_from(">6I", body, 0)
    pos = 24
    fields: list[bytes] = []
    for size in lengths:
        if size > len(body) - pos:
            raise ProtocolError("roaming info field truncated")
        fields.append(bytes(body[pos : pos + size]))
        pos += int(size)
    return {
        "lengths": [int(x) for x in lengths],
        "fields": fields,
        "user": fields[0].decode("utf-8", "replace"),
        "domain": fields[2].decode("utf-8", "replace"),
        "session_digest": fields[4].decode("ascii", "replace").rstrip("\x00"),
        "roaming_data": fields[5],
        "trailing": bytes(body[pos:]),
    }


def build_port_event(event: int) -> bytes:
    return struct.pack("<B", int(event) & 0xFF)


def parse_port_init(body: bytes) -> dict[str, Any]:
    if len(body) < 5:
        raise ProtocolError("port init shorter than name-size and opened flag")
    name_size = struct.unpack_from("<I", body, 0)[0]
    if name_size > len(body) - 5:
        raise ProtocolError("port init name truncated")
    raw_name = bytes(body[4 : 4 + name_size]).split(b"\x00", 1)[0]
    return {
        "name_size": int(name_size),
        "name": raw_name.decode("utf-8", "replace"),
        "opened": bool(body[4 + name_size]),
        "trailing": bytes(body[5 + name_size :]),
    }


def build_tunnel_socket_data(connection_id: int, data: bytes) -> bytes:
    return struct.pack("<H", int(connection_id) & 0xFFFF) + bytes(data or b"")


def build_tunnel_socket_open_ack(connection_id: int, tokens: int) -> bytes:
    return struct.pack("<HI", int(connection_id) & 0xFFFF, int(tokens) & 0xFFFFFFFF)


def build_tunnel_socket_tokens(connection_id: int, tokens: int) -> bytes:
    return struct.pack("<HI", int(connection_id) & 0xFFFF, int(tokens) & 0xFFFFFFFF)


def encode_file_xfer_keyfile(name: str, size: int) -> bytes:
    safe = str(name or "file.bin").replace("\r", " ").replace("\n", " ")
    return f"[vdagent-file-xfer]\nname={safe}\nsize={int(size)}\n".encode("utf-8") + b"\x00"


def parse_file_xfer_keyfile(raw: bytes) -> dict[str, Any]:
    text = bytes(raw or b"").split(b"\x00", 1)[0].decode("utf-8", "replace")
    out: dict[str, Any] = {"name": "file.bin", "size": 0, "raw": text}
    for line in text.splitlines():
        if line.startswith("name="):
            out["name"] = line[5:]
        elif line.startswith("size="):
            try:
                out["size"] = int(line[5:])
            except ValueError:
                out["size"] = 0
    return out


def build_file_xfer_start(task_id: int, name: str, size: int) -> bytes:
    return struct.pack("<I", int(task_id) & 0xFFFFFFFF) + encode_file_xfer_keyfile(name, size)


def build_file_xfer_status(task_id: int, result: int) -> bytes:
    return struct.pack("<II", int(task_id) & 0xFFFFFFFF, int(result) & 0xFFFFFFFF)


def build_file_xfer_data(task_id: int, data: bytes) -> bytes:
    raw = bytes(data or b"")
    return struct.pack("<IQ", int(task_id) & 0xFFFFFFFF, len(raw)) + raw


def parse_file_xfer_status(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ProtocolError("file-xfer status shorter than 8 bytes")
    task_id, result = struct.unpack_from("<II", body, 0)
    return {"id": int(task_id), "result": int(result), "status": FILE_XFER_STATUS.get(int(result), f"unknown:{int(result)}")}


def parse_file_xfer_data(body: bytes) -> dict[str, Any]:
    if len(body) < 12:
        raise ProtocolError("file-xfer data shorter than 12 bytes")
    task_id, size = struct.unpack_from("<IQ", body, 0)
    if size > len(body) - 12:
        raise ProtocolError("file-xfer data truncated")
    return {"id": int(task_id), "size": int(size), "data": bytes(body[12 : 12 + size])}


def build_client_clipboard_state(state: int) -> bytes:
    return struct.pack("<I", int(state) & 0xFFFFFFFF)


def build_agent_heartbeat(value: Any = 0) -> bytes:
    if value is None or value == "":
        return b""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, bool):
        return struct.pack("<I", int(value))
    if isinstance(value, int):
        return struct.pack("<I", value & 0xFFFFFFFF)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def build_terminal_info(value: Any) -> bytes:
    raw = value if isinstance(value, (bytes, bytearray)) else json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    raw = bytes(raw)
    return struct.pack("<I", len(raw)) + raw


def parse_terminal_info(body: bytes) -> dict[str, Any]:
    if len(body) < 4:
        raise ProtocolError("terminal info shorter than 4 bytes")
    size = struct.unpack_from("<I", body, 0)[0]
    if size > len(body) - 4:
        raise ProtocolError("terminal info truncated")
    raw = bytes(body[4 : 4 + size])
    text = raw.decode("utf-8", "replace")
    try:
        decoded: Any = json.loads(text) if text.strip() else None
    except Exception:
        decoded = None
    return {"size": int(size), "data": raw, "text": text, "json": decoded}


def build_common_info(value: Any) -> bytes:
    return build_terminal_info(value)


def build_alarm_info(disable_policy: int, client_connect_type: int, value: Any) -> bytes:
    raw = value if isinstance(value, (bytes, bytearray)) else json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    raw = bytes(raw)
    return struct.pack("<III", int(disable_policy) & 0xFFFFFFFF, int(client_connect_type) & 0xFFFFFFFF, len(raw)) + raw


def parse_alarm_info(body: bytes) -> dict[str, Any]:
    if len(body) < 12:
        raise ProtocolError("alarm info shorter than 12 bytes")
    disable_policy, client_connect_type, size = struct.unpack_from("<III", body, 0)
    if size > len(body) - 12:
        raise ProtocolError("alarm info truncated")
    raw = bytes(body[12 : 12 + size])
    return {"disable_policy": int(disable_policy), "client_connect_type": int(client_connect_type), "size": int(size), "data": raw, "text": raw.decode("utf-8", "replace")}


def build_launch_third_party_app(app_name: str, params: Any = None, *, extend: Sequence[int] | None = None) -> bytes:
    name = str(app_name or "").encode("utf-8", "replace")[:255]
    if isinstance(params, (bytes, bytearray)):
        raw_params = bytes(params)
    elif params is None:
        raw_params = b""
    elif isinstance(params, str):
        raw_params = params.encode("utf-8")
    else:
        raw_params = json.dumps(params, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ext = [int(x) & 0xFFFFFFFF for x in (extend or [])][:64]
    ext += [0] * (64 - len(ext))
    return name.ljust(256, b"\x00") + struct.pack("<64I", *ext) + struct.pack("<I", len(raw_params)) + raw_params


def parse_launch_third_party_app(body: bytes) -> dict[str, Any]:
    if len(body) < 256 + 256 + 4:
        raise ProtocolError("launch-app payload too short")
    name = bytes(body[:256]).split(b"\x00", 1)[0].decode("utf-8", "replace")
    ext = list(struct.unpack_from("<64I", body, 256))
    size = struct.unpack_from("<I", body, 512)[0]
    if size > len(body) - 516:
        raise ProtocolError("launch-app params truncated")
    return {"app_name": name, "extend": ext, "params_size": int(size), "params": bytes(body[516 : 516 + size])}


def parse_launch_third_party_app_result(body: bytes) -> dict[str, Any]:
    if len(body) < 256 + 4 + 32 + 256:
        raise ProtocolError("launch-app result too short")
    name = bytes(body[:256]).split(b"\x00", 1)[0].decode("utf-8", "replace")
    result = struct.unpack_from("<I", body, 256)[0]
    err_code = bytes(body[260:292]).split(b"\x00", 1)[0].decode("utf-8", "replace")
    ext = list(struct.unpack_from("<64I", body, 292))
    return {"app_name": name, "result": int(result), "err_code": err_code, "extend": ext}


def build_usbipc_head(
    *,
    is_register: bool,
    message_id: int,
    port: int,
    type_id: int,
    link_source: int,
    extend: bytes = b"",
) -> bytes:
    ext = bytes(extend or b"")[:99].ljust(99, b"\x00")
    return struct.pack("<iiiiB99s", int(is_register), int(message_id), int(port), int(type_id), int(link_source) & 0xFF, ext)


def parse_usbipc_head(body: bytes) -> dict[str, Any]:
    if len(body) < 116:
        raise ProtocolError("UsbipcProxyHead shorter than 116 bytes")
    is_register, message_id, port, type_id, link_source, extend = struct.unpack_from("<iiiiB99s", body, 0)
    return {
        "is_register": int(is_register),
        "message_id": int(message_id),
        "port": int(port),
        "type": int(type_id),
        "link_source": int(link_source),
        "extend": bytes(extend),
        "payload": bytes(body[116:]),
    }


def build_usb_from_client(head: Mapping[str, Any] | bytes, payload: bytes = b"") -> bytes:
    if isinstance(head, (bytes, bytearray)):
        prefix = bytes(head)
    else:
        prefix = build_usbipc_head(
            is_register=bool(head.get("is_register", 0)),
            message_id=int(head.get("message_id", 0)),
            port=int(head.get("port", 0)),
            type_id=int(head.get("type", 0)),
            link_source=int(head.get("link_source", 0)),
            extend=bytes(head.get("extend", b"") or b""),
        )
    if len(prefix) < 116:
        raise ProtocolError("USBIPC prefix shorter than 116 bytes")
    return prefix + bytes(payload or b"")


def parse_ice_protocol_info(body: bytes) -> dict[str, Any]:
    if len(body) < 142:
        raise ProtocolError("VDAgentIceProtocolInfo shorter than 142 bytes")
    usbipc_port, proxy_port, proxy_sport = struct.unpack_from("<HHH", body, 0)
    ip_raw = bytes(body[6:134]).split(b"\x00", 1)[0]
    session_key = bytes(body[134:142])
    return {
        "usbipc_port": int(usbipc_port),
        "proxy_port": int(proxy_port),
        "proxy_sport": int(proxy_sport),
        "ip_addr": ip_raw.decode("ascii", "replace"),
        "session_key": session_key,
    }


def parse_net_printer_info(body: bytes) -> dict[str, Any]:
    # NetPrinterConfInfo: u32 dstPort, i8 dstIp[128], char extendValue[256].
    if len(body) < 388:
        raise ProtocolError("NetPrinterConfInfo shorter than 388 bytes")
    dst_port = struct.unpack_from("<I", body, 0)[0]
    dst_ip = bytes(body[4:132]).split(b"\x00", 1)[0].decode("utf-8", "replace")
    extend = bytes(body[132:388]).split(b"\x00", 1)[0].decode("utf-8", "replace")
    return {"dst_port": int(dst_port), "dst_ip": dst_ip, "extend": extend}


def build_net_printer_info(dst_port: int, dst_ip: str, extend: str = "") -> bytes:
    ip = str(dst_ip or "").encode("utf-8")[:127]
    ext = str(extend or "").encode("utf-8")[:255]
    return struct.pack("<I", int(dst_port) & 0xFFFFFFFF) + ip.ljust(128, b"\x00") + ext.ljust(256, b"\x00")


def parse_net_printer_result(body: bytes) -> dict[str, Any]:
    if len(body) < 388:
        raise ProtocolError("NetPrinterConfRes shorter than 388 bytes")
    result = struct.unpack_from("<I", body, 0)[0]
    ip = bytes(body[4:132]).split(b"\x00", 1)[0].decode("utf-8", "replace")
    ext = bytes(body[132:388]).split(b"\x00", 1)[0].decode("utf-8", "replace")
    return {"result": int(result), "dst_ip": ip, "extend": ext}


def build_simple_u32_agent(value: int) -> bytes:
    return struct.pack("<I", int(value) & 0xFFFFFFFF)


def build_touch_inject(
    operation: int,
    pt1_x: int,
    pt1_y: int,
    pt2_x: int = 0,
    pt2_y: int = 0,
) -> bytes:
    """Build the CMSS five-field touch record.

    The native log formatter names exactly operation, pt1_x, pt1_y, pt2_x and
    pt2_y.  Coordinates are signed int32 so negative contact deltas survive a
    wire round trip.
    """
    return struct.pack(
        "<Iiiii",
        int(operation) & 0xFFFFFFFF,
        int(pt1_x),
        int(pt1_y),
        int(pt2_x),
        int(pt2_y),
    )


def parse_touch_inject(body: bytes) -> dict[str, int]:
    if len(body) < 20:
        raise ProtocolError("touch record shorter than 20 bytes")
    operation, pt1_x, pt1_y, pt2_x, pt2_y = struct.unpack_from("<Iiiii", body, 0)
    return {
        "operation": int(operation),
        "pt1_x": int(pt1_x),
        "pt1_y": int(pt1_y),
        "pt2_x": int(pt2_x),
        "pt2_y": int(pt2_y),
        "trailing": len(body) - 20,
    }


def build_record_mode(time_ms: int, mode: int) -> bytes:
    # Native spice_marshall_msgc_record_mode writes exactly u32 time + u16 mode;
    # the C pointer/codec-length fields are not on the wire.
    return struct.pack("<IH", int(time_ms) & 0xFFFFFFFF, int(mode) & 0xFFFF)


def build_record_start_mark(time_ms: int) -> bytes:
    return struct.pack("<I", int(time_ms) & 0xFFFFFFFF)


def build_record_data(time_ms: int, data: bytes) -> bytes:
    return struct.pack("<I", int(time_ms) & 0xFFFFFFFF) + bytes(data or b"")


def build_playback_volumesync(volume: int, time_ms: int = 0) -> bytes:
    return struct.pack("<II", int(volume) & 0xFFFFFFFF, int(time_ms) & 0xFFFFFFFF)


def build_playback_volumestate(state: int, time_ms: int = 0) -> bytes:
    return struct.pack("<II", int(state) & 0xFFFFFFFF, int(time_ms) & 0xFFFFFFFF)


def parse_playback_volumesync(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ProtocolError("playback volumesync shorter than 8 bytes")
    volume, timestamp = struct.unpack_from("<II", body, 0)
    return {"volume": int(volume), "time": int(timestamp)}


def parse_playback_volumestate(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ProtocolError("playback volumestate shorter than 8 bytes")
    state, timestamp = struct.unpack_from("<II", body, 0)
    return {"state": int(state), "muted": bool(state), "time": int(timestamp)}


def parse_record_start(body: bytes) -> dict[str, Any]:
    if len(body) < 12:
        raise ProtocolError("record start shorter than 12 bytes")
    channels, audio_format, frequency = struct.unpack_from("<III", body, 0)
    return {"channels": int(channels), "format": int(audio_format), "frequency": int(frequency)}


def parse_audio_volume(body: bytes) -> dict[str, Any]:
    if len(body) < 1:
        raise ProtocolError("audio volume is empty")
    count = min(int(body[0]), (len(body) - 1) // 2)
    volumes = list(struct.unpack_from("<" + "H" * count, body, 1))
    return {"count": count, "volumes": [int(x) for x in volumes]}


def parse_display_monitors(body: bytes) -> dict[str, Any]:
    if len(body) < 4:
        raise ProtocolError("display monitor config shorter than 4 bytes")
    count, max_allowed = struct.unpack_from("<HH", body, 0)
    if count > 64 or 4 + count * 28 > len(body):
        raise ProtocolError("invalid display monitor count/body")
    heads = []
    pos = 4
    for _ in range(count):
        head_id, surface_id, width, height, x, y, flags = struct.unpack_from("<IIIIIII", body, pos)
        heads.append(
            {
                "id": int(head_id),
                "surface_id": int(surface_id),
                "width": int(width),
                "height": int(height),
                "x": int(x),
                "y": int(y),
                "flags": int(flags),
            }
        )
        pos += 28
    return {"count": int(count), "max_allowed": int(max_allowed), "heads": heads, "trailing": bytes(body[pos:])}


def build_channels_list(channels: Iterable[tuple[int, int]]) -> bytes:
    """Build ``SpiceMsgChannels``: u32 count + packed (type, id) pairs."""
    entries = [(int(kind) & 0xFF, int(channel_id) & 0xFF) for kind, channel_id in channels]
    if len(entries) > 255:
        raise ProtocolError("too many SPICE channels")
    return struct.pack("<I", len(entries)) + b"".join(
        struct.pack("<BB", kind, channel_id) for kind, channel_id in entries
    )


def parse_channels_list(body: bytes) -> dict[str, Any]:
    """Parse the CHANNELS_LIST payload published by the CMSS main channel."""
    raw = bytes(body or b"")
    if len(raw) < 4:
        raise ProtocolError("channels list shorter than count")
    count = struct.unpack_from("<I", raw, 0)[0]
    if count > 255 or len(raw) < 4 + count * 2:
        raise ProtocolError("channels list is truncated")
    channels = []
    pos = 4
    for _ in range(int(count)):
        kind, channel_id = struct.unpack_from("<BB", raw, pos)
        channels.append({"type": int(kind), "id": int(channel_id)})
        pos += 2
    return {"count": int(count), "channels": channels, "trailing": bytes(raw[pos:])}


def _fixed_bytes(value: str | bytes, size: int, *, field: str) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else bytes(value or b"")
    if len(raw) >= size:
        raise ProtocolError(f"{field} must be shorter than {size} bytes")
    return raw.ljust(size, b"\x00")


def build_myipaddress_response(ip_address: str | bytes) -> bytes:
    """Build ``VDAgentMyIPAddressResp`` (u32 length including NUL + data)."""
    raw = ip_address.encode("ascii") if isinstance(ip_address, str) else bytes(ip_address or b"")
    if not raw or b"\x00" in raw:
        raise ProtocolError("IP address must be non-empty and contain no NUL")
    data = raw + b"\x00"
    return struct.pack("<I", len(data)) + data


def parse_myipaddress_response(body: bytes) -> dict[str, Any]:
    if len(body) < 4:
        raise ProtocolError("my-IP response shorter than length")
    size = struct.unpack_from("<I", body, 0)[0]
    if size == 0 or size > len(body) - 4:
        raise ProtocolError("my-IP response is truncated")
    raw = bytes(body[4 : 4 + size])
    text = raw.split(b"\x00", 1)[0].decode("ascii", "replace")
    return {"length": int(size), "ip_address": text, "raw": raw}


def build_version_req(cmd: int = 1) -> bytes:
    return struct.pack("<I", int(cmd) & 0xFFFFFFFF)


def parse_version_resp(body: bytes) -> dict[str, Any]:
    if len(body) < 8:
        raise ProtocolError("version response shorter than header")
    result, size = struct.unpack_from("<II", body, 0)
    if size > len(body) - 8:
        raise ProtocolError("version response description is truncated")
    raw = bytes(body[8 : 8 + size])
    return {
        "result": int(result),
        "length": int(size),
        "description": raw.split(b"\x00", 1)[0].decode("utf-8", "replace"),
        "raw": raw,
    }


def build_logon_type_ex(logon_type: int, data: bytes = b"") -> bytes:
    return bytes([int(logon_type) & 0xFF]) + bytes(data or b"")[:252].ljust(252, b"\x00")


def build_logon_type_token(logon_type: int, token: bytes = b"") -> bytes:
    return bytes([int(logon_type) & 0xFF]) + bytes(token or b"")[:256].ljust(256, b"\x00")


def build_logon_noad(no_ad: bool = True) -> bytes:
    return bytes([1 if no_ad else 0])


def build_logon_info(
    user_name: str | bytes = b"",
    password: str | bytes = b"",
    domain: str | bytes = b"",
    session_digest: str | bytes = b"",
) -> bytes:
    """Build the un-XORed ``VDAgentLogOnInfo`` field stream.

    The session key is XOR-encoded by the live agent path separately; this
    builder is useful for fixtures and for callers implementing their own
    session-key transform.
    """
    fields = [
        user_name.encode("utf-8") if isinstance(user_name, str) else bytes(user_name or b""),
        password.encode("utf-8") if isinstance(password, str) else bytes(password or b""),
        domain.encode("utf-8") if isinstance(domain, str) else bytes(domain or b""),
        session_digest.encode("ascii") if isinstance(session_digest, str) else bytes(session_digest or b""),
    ]
    lengths = [len(x) + 1 for x in fields]
    return struct.pack(">4I", *lengths) + b"".join(x + b"\x00" for x in fields)


def parse_logon_info(body: bytes) -> dict[str, Any]:
    if len(body) < 16:
        raise ProtocolError("logon info shorter than four lengths")
    lengths = list(struct.unpack_from(">4I", body, 0))
    pos = 16
    names = ("user_name", "password", "domain", "session_digest")
    out: dict[str, Any] = {}
    for name, size in zip(names, lengths):
        if size < 1 or pos + size > len(body):
            raise ProtocolError(f"logon info {name} is truncated")
        out[name] = bytes(body[pos : pos + size - 1])
        pos += size
    out["trailing"] = bytes(body[pos:])
    return out


def build_app_data(
    user: str | bytes = b"",
    password: str | bytes = b"",
    config_path: str | bytes = b"",
    data_path: str | bytes = b"",
    key: str | bytes = b"",
) -> bytes:
    fields = [
        x.encode("utf-8") if isinstance(x, str) else bytes(x or b"")
        for x in (user, password, config_path, data_path, key)
    ]
    return struct.pack("<5I", *(len(x) + 1 for x in fields)) + b"".join(x + b"\x00" for x in fields)


def build_app_data_ex(
    user: str | bytes = b"",
    password: str | bytes = b"",
    config_path: str | bytes = b"",
    data_path: str | bytes = b"",
    key: str | bytes = b"",
    roaming: str | bytes = b"",
) -> bytes:
    fields = [
        x.encode("utf-8") if isinstance(x, str) else bytes(x or b"")
        for x in (user, password, config_path, data_path, key, roaming)
    ]
    return struct.pack("<6I", *(len(x) + 1 for x in fields)) + b"".join(x + b"\x00" for x in fields)


def _virt_app_fields(fields: Iterable[str | bytes], *, extra: Sequence[int] = ()) -> bytes:
    values = [x.encode("utf-8") if isinstance(x, str) else bytes(x or b"") for x in fields]
    return struct.pack("<" + "I" * (len(values) + len(extra)), *(len(x) + 1 for x in values), *extra) + b"".join(
        x + b"\x00" for x in values
    )


def build_virt_app_name(
    app_name: str | bytes = b"",
    serial_number: str | bytes = b"",
    client_ip: str | bytes = b"",
    client_computer_name: str | bytes = b"",
    match_number: str | bytes = b"",
    extension: str | bytes = b"",
    extend_var: int = 0,
) -> bytes:
    return _virt_app_fields(
        (app_name, serial_number, client_ip, client_computer_name, match_number, extension),
        extra=(int(extend_var) & 0xFFFFFFFF,),
    )


def build_virt_app_req(
    app_id: str | bytes = b"",
    command: str | bytes = b"",
    host: str | bytes = b"",
    soft_param: str | bytes = b"",
    serial_number: str | bytes = b"",
    is_vip: bool = False,
    vip_work: bool = False,
) -> bytes:
    return _virt_app_fields(
        (app_id, command, host, soft_param, serial_number),
        extra=(int(bool(is_vip)), int(bool(vip_work))),
    )


def build_virt_app_message(message_type: int, serials_number: int, data: bytes = b"") -> bytes:
    raw = bytes(data or b"")
    return struct.pack("<III", int(message_type) & 0xFFFFFFFF, int(serials_number) & 0xFFFFFFFF, len(raw)) + raw


def build_pass_through(module_id: int, data: bytes = b"") -> bytes:
    raw = bytes(data or b"")
    return struct.pack("<II", int(module_id) & 0xFFFFFFFF, len(raw)) + raw


def build_pass_through_new(data: bytes = b"") -> bytes:
    raw = bytes(data or b"")
    return struct.pack("<I", len(raw)) + raw


def build_access_token(token: str | bytes = b"") -> bytes:
    raw = token.encode("utf-8") if isinstance(token, str) else bytes(token or b"")
    return raw[:512].ljust(512, b"\x00")


def parse_access_token(body: bytes) -> dict[str, Any]:
    raw = bytes(body or b"")[:512]
    return {"token": raw.split(b"\x00", 1)[0], "size": len(raw)}


def build_vendor_token(token_type: int, token: bytes = b"") -> bytes:
    raw = bytes(token or b"")
    return struct.pack("<HH", int(token_type) & 0xFFFF, len(raw)) + raw


def parse_vendor_token(body: bytes) -> dict[str, Any]:
    if len(body) < 4:
        raise ProtocolError("vendor token shorter than header")
    token_type, size = struct.unpack_from("<HH", body, 0)
    if size > len(body) - 4:
        raise ProtocolError("vendor token is truncated")
    return {"token_type": int(token_type), "size": int(size), "token": bytes(body[4 : 4 + size])}


def build_intelligentqa_start(port: int, ip: int, robot_id: int) -> bytes:
    return struct.pack("<III", int(port) & 0xFFFFFFFF, int(ip) & 0xFFFFFFFF, int(robot_id) & 0xFFFFFFFF)


def build_intelligentqa_reply(reply: int) -> bytes:
    return struct.pack("<I", int(reply) & 0xFFFFFFFF)


def build_pro_assistance(flags: int, command: str | bytes = b"") -> bytes:
    raw = command.encode("utf-8") if isinstance(command, str) else bytes(command or b"")
    return struct.pack("<II", int(flags) & 0xFFFFFFFF, len(raw)) + raw


def build_vm_component_port(source_id: int, port: int) -> bytes:
    return struct.pack("<II", int(source_id) & 0xFFFFFFFF, int(port) & 0xFFFFFFFF)


def build_dpi_common_response(display_id: int, result: int, current: int) -> bytes:
    return struct.pack("<III", int(display_id) & 0xFFFFFFFF, int(result) & 0xFFFFFFFF, int(current) & 0xFFFFFFFF)


def build_4k_surface_size(surface_size: int) -> bytes:
    return struct.pack("<I", int(surface_size) & 0xFFFFFFFF)


def build_notify_ui_tip(code: int, message: str | bytes = b"") -> bytes:
    raw = message.encode("utf-8") if isinstance(message, str) else bytes(message or b"")
    return struct.pack("<II", int(code) & 0xFFFFFFFF, len(raw)) + raw


def build_notify_vm_refresh(set_mode: int, refresh: int) -> bytes:
    return struct.pack("<BB3s", int(set_mode) & 0xFF, int(refresh) & 0xFF, b"\x00\x00\x00")


def build_notify_vm_refresh_res(result: int) -> bytes:
    return struct.pack("<I", int(result) & 0xFFFFFFFF)


def build_get_third_party_app_info(app_name: str | bytes, data: bytes = b"") -> bytes:
    ext = bytes(256)
    raw = bytes(data or b"")
    return _fixed_bytes(app_name, 256, field="app_name") + ext + struct.pack("<I", len(raw)) + raw


def parse_get_third_party_app_info(body: bytes) -> dict[str, Any]:
    if len(body) < 516:
        raise ProtocolError("get third-party app info is truncated")
    size = struct.unpack_from("<I", body, 512)[0]
    if size > len(body) - 516:
        raise ProtocolError("get third-party app info data is truncated")
    return {
        "app_name": bytes(body[:256]).split(b"\x00", 1)[0].decode("utf-8", "replace"),
        "extend": list(struct.unpack_from("<64I", body, 256)),
        "data_size": int(size),
        "data": bytes(body[516 : 516 + size]),
    }


def parse_get_third_party_app_info_res(body: bytes) -> dict[str, Any]:
    if len(body) < 520:
        raise ProtocolError("third-party app-info result is truncated")
    result = struct.unpack_from("<I", body, 256)[0]
    size = struct.unpack_from("<I", body, 516)[0]
    if size > len(body) - 520:
        raise ProtocolError("third-party app-info result data is truncated")
    return {
        "app_name": bytes(body[:256]).split(b"\x00", 1)[0].decode("utf-8", "replace"),
        "result": int(result),
        "extend": list(struct.unpack_from("<64I", body, 260)),
        "data_size": int(size),
        "data": bytes(body[520 : 520 + size]),
    }


def parse_main_init(body: bytes) -> dict[str, Any]:
    """Parse the native packed SpiceMsgMainInit followed by serial arrays."""
    if len(body) < 32:
        raise ProtocolError("main init shorter than eight u32 fields")
    names = (
        "session_id",
        "display_channels_hint",
        "supported_mouse_modes",
        "current_mouse_mode",
        "agent_connected",
        "agent_tokens",
        "multi_media_time",
        "ram_hint",
    )
    values = dict(zip(names, struct.unpack_from("<8I", body, 0)))
    serial = list(struct.unpack_from("<8H", body, 32)) if len(body) >= 48 else []
    parallel = list(struct.unpack_from("<8H", body, 48)) if len(body) >= 64 else []
    values.update({"serial_ports": serial, "parallel_ports": parallel, "trailing": bytes(body[64:])})
    return values


def build_main_migration_dst_info(
    *,
    port: int,
    sport: int = 0,
    host: str | bytes,
    cert_subject: str | bytes = b"",
) -> bytes:
    """Build the DstInfo prefix used by main-channel migration messages."""
    host_raw = host.encode("utf-8") if isinstance(host, str) else bytes(host or b"")
    cert_raw = (
        cert_subject.encode("utf-8")
        if isinstance(cert_subject, str)
        else bytes(cert_subject or b"")
    )
    if not host_raw or len(host_raw) > 65535:
        raise ProtocolError("migration host must contain 1..65535 bytes")
    if len(cert_raw) > 65535:
        raise ProtocolError("migration certificate subject is too large")
    return (
        struct.pack("<HHI", int(port) & 0xFFFF, int(sport) & 0xFFFF, len(host_raw) + 1)
        + host_raw
        + b"\0"
        + struct.pack("<I", len(cert_raw) + 1 if cert_raw else 0)
        + cert_raw
        + (b"\0" if cert_raw else b"")
    )


def parse_main_migration_dst_info(
    body: bytes, offset: int = 0
) -> tuple[dict[str, Any], int]:
    """Parse a serialized ``SpiceMigrationDstInfo`` and return its end offset.

    spice-common has shipped both inline ``@marshall`` strings and pointer
    offsets for this structure.  Accept both layouts and validate all bounds.
    """
    data = bytes(body or b"")
    pos = int(offset)
    if pos < 0 or pos + 12 > len(data):
        raise ProtocolError("migration DstInfo header is truncated")
    port, sport, host_size = struct.unpack_from("<HHI", data, pos)
    pos += 8
    if host_size > len(data) - pos:
        pointer = struct.unpack_from("<I", data, pos)[0]
        if pointer < 4 or pointer >= len(data):
            raise ProtocolError("migration host field is out of bounds")
        host_end = data.find(b"\0", pointer, min(len(data), pointer + host_size + 1))
        if host_end < 0:
            host_end = min(len(data), pointer + host_size)
        host = data[pointer:host_end]
        pos += 4
    else:
        host = data[pos : pos + max(0, host_size - 1)]
        pos += host_size
    if pos + 4 > len(data):
        raise ProtocolError("migration certificate length is truncated")
    cert_size = struct.unpack_from("<I", data, pos)[0]
    pos += 4
    cert = b""
    if cert_size:
        if cert_size <= len(data) - pos:
            cert = data[pos : pos + max(0, cert_size - 1)]
            pos += cert_size
        else:
            pointer = struct.unpack_from("<I", data, pos)[0]
            if pointer >= len(data):
                raise ProtocolError("migration certificate field is out of bounds")
            cert_end = data.find(b"\0", pointer, min(len(data), pointer + cert_size + 1))
            if cert_end < 0:
                cert_end = min(len(data), pointer + cert_size)
            cert = data[pointer:cert_end]
            pos += 4
    return (
        {
            "port": int(port),
            "sport": int(sport),
            "host": host.decode("utf-8", "replace"),
            "host_size": int(host_size),
            "cert_subject": cert.decode("utf-8", "replace"),
            "cert_subject_size": int(cert_size),
        },
        pos,
    )


def parse_main_migrate_begin(body: bytes) -> dict[str, Any]:
    info, end = parse_main_migration_dst_info(body, 0)
    info["trailing"] = bytes(body[end:])
    return info


def parse_main_migrate_begin_seamless(body: bytes) -> dict[str, Any]:
    info, end = parse_main_migration_dst_info(body, 0)
    if end + 4 > len(body):
        raise ProtocolError("seamless migration source version is truncated")
    info["src_mig_version"] = int(struct.unpack_from("<I", body, end)[0])
    info["trailing"] = bytes(body[end + 4 :])
    return info


def build_main_migrate_dst_do_seamless(src_version: int) -> bytes:
    return struct.pack("<I", int(src_version) & 0xFFFFFFFF)


def parse_main_migrate_dst_do_seamless(body: bytes) -> dict[str, int]:
    if len(body) < 4:
        raise ProtocolError("seamless migration client message is truncated")
    return {"src_version": int(struct.unpack_from("<I", body, 0)[0])}


def parse_agent_body(type_id: int, body: bytes) -> dict[str, Any]:
    """Best-effort typed decoder used by the live session observer."""
    body = bytes(body or b"")
    t = int(type_id)
    try:
        if t == VD_AGENT_ANNOUNCE_CAPABILITIES:
            return parse_announce_capabilities(body)
        if t == VD_AGENT_MONITORS_CONFIG:
            return parse_monitors_config(body)
        if t == VD_AGENT_MYIPADDRESS_RESPONSE:
            return parse_myipaddress_response(body)
        if t == VD_AGENT_VERSION_RESP:
            return parse_version_resp(body)
        if t == VD_AGENT_DISPLAY_CONFIG:
            return parse_display_config(body)
        if t == VD_AGENT_SET_DISPLAY_NUM:
            return parse_set_display_num(body)
        if t == VD_AGENT_DYNAMIC_SCREEN:
            return parse_dynamic_screen(body)
        if t == VD_AGENT_REPLY and len(body) >= 8:
            original, error = struct.unpack_from("<II", body, 0)
            return {"reply_to": int(original), "error": int(error)}
        if t in (VD_AGENT_CLIPBOARD_GRAB, VD_AGENT_CB_FORMAT_LIST):
            return parse_clipboard_grab(body, has_selection=False)
        if t == VD_AGENT_CLIPBOARD_REQUEST:
            return parse_clipboard_request(body, has_selection=False)
        if t == VD_AGENT_CLIPBOARD:
            parsed = parse_clipboard_data(body, has_selection=False)
            if parsed["type"] == CLIPBOARD_FILE_LIST:
                parsed["file_list"] = parse_clipboard_file_list(parsed["data"])
            return parsed
        if t == VD_AGENT_FILE_XFER_STATUS:
            return parse_file_xfer_status(body)
        if t == VD_AGENT_FILE_XFER_DATA:
            return parse_file_xfer_data(body)
        if t == VD_AGENT_FILE_XFER_START and len(body) >= 4:
            task_id = struct.unpack_from("<I", body, 0)[0]
            meta = parse_file_xfer_keyfile(body[4:])
            return {"id": int(task_id), **meta}
        if t == VD_AGENT_TERMINAL_INFO:
            return parse_terminal_info(body)
        if t == VD_AGENT_COMMON_INFO:
            return parse_terminal_info(body)
        if t == VD_AGENT_ALARM_INFO:
            return parse_alarm_info(body)
        if t == VD_AGENT_DPI_SCALING_INFO:
            return parse_dpi_scaling_info(body)
        if t == VD_AGENT_SET_DPI_COMMON and len(body) >= 12:
            display_id, dpi, extend_var = struct.unpack_from("<III", body, 0)
            return {"display_id": int(display_id), "dpi": int(dpi), "extend_var": int(extend_var)}
        if t == VD_AGENT_CLIENT_CLIPBOARD_STATE and len(body) >= 4:
            return {"clipboard_state": int(struct.unpack_from("<I", body, 0)[0])}
        if t == VD_AGENT_PASSTHROUGH_MESSAGE and len(body) >= 8:
            module_id, size = struct.unpack_from("<II", body, 0)
            if size <= len(body) - 8:
                return {"module_id": int(module_id), "data": bytes(body[8 : 8 + size])}
        if t == VD_AGENT_PASSTHROUGH_MESSAGE_NEW and len(body) >= 4:
            size = struct.unpack_from("<I", body, 0)[0]
            if size <= len(body) - 4:
                return {"data": bytes(body[4 : 4 + size])}
        if t == VD_AGENT_ACCESS_TOKEN:
            return parse_access_token(body)
        if t == VD_AGENT_TOKEN:
            return parse_vendor_token(body)
        if t == VD_AGENT_LOGON_INFO:
            return parse_logon_info(body)
        if t == VD_AGENT_GET_THIRD_PARTY_APP_INFO:
            return parse_get_third_party_app_info(body)
        if t == VD_AGENT_GET_THIRD_PARTY_APP_INFO_RES:
            return parse_get_third_party_app_info_res(body)
        if t == VD_AGENT_LAUNCH_THIRD_PARTY_APP:
            return parse_launch_third_party_app(body)
        if t == VD_AGENT_LAUNCH_THIRD_PARTY_APP_RES:
            return parse_launch_third_party_app_result(body)
        if t == VD_AGENT_USB_FROM_CLIENT:
            return parse_usbipc_head(body)
        if t == VD_AGENT_ICE_AVAILABLE:
            return parse_ice_protocol_info(body)
        if t == VD_AGENT_HEARTBEAT and len(body) >= 4:
            return {"value": int(struct.unpack_from("<I", body, 0)[0])}
        if t == VD_AGENT_CLIENT_APPDATA:
            return parse_roaming_info(body)
        if t == VD_AGENT_WATCH_MODE_LOGIN_ACK_REPLY_FROM_NORMAL_CLIENT and len(body) >= 4:
            return {"state": int(struct.unpack_from("<I", body, 0)[0])}
        if t == VD_AGENT_END_WATCH_MODE and len(body) >= 4:
            return {"state": int(struct.unpack_from("<I", body, 0)[0])}
        if t in (VD_AGENT_USER_MODE, VD_AGENT_VM_IS_LOCKED, VD_AGENT_NETWORK_STATUS, VD_AGENT_INPUT_REDIRECT, VD_AGENT_SET_HDR_FLAG, VD_AGENT_SCREEN_REFRESH_RATE) and len(body) >= 4:
            return {"value": int(struct.unpack_from("<I", body, 0)[0])}
    except ProtocolError as exc:
        return {"parse_error": str(exc), "size": len(body)}
    return {"size": len(body), "hex": body[:96].hex()}


def format_display_quality(value: int) -> str:
    names = {0: "auto", 1: "fluency", 2: "standard", 4: "high", 7: "lossless"}
    return names.get(int(value), f"custom:{int(value)}")


def display_quality_flags(
    *,
    disable_wallpaper: bool = False,
    disable_font_smooth: bool = False,
    disable_animation: bool = False,
    color_depth: int | None = None,
) -> tuple[int, int]:
    flags = 0
    if disable_wallpaper:
        flags |= DISPLAY_CONFIG_DISABLE_WALLPAPER
    if disable_font_smooth:
        flags |= DISPLAY_CONFIG_DISABLE_FONT_SMOOTH
    if disable_animation:
        flags |= DISPLAY_CONFIG_DISABLE_ANIMATION
    if color_depth is not None:
        flags |= DISPLAY_CONFIG_SET_COLOR_DEPTH
    return flags, int(color_depth or 32)
