"""Packed usbredir 0.7 wire codec (no libusbredir calls).

The layout follows the upstream ``usbredirproto.h`` definitions used by the
H3C libusbredir shipped with the Ecloud client.  These helpers model the data
plane independently of the local USB kernel/vendor daemon.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Iterable


VERSION = "0.7.1"

SUCCESS = 0
CANCELLED = 1
INVAL = 2
IOERROR = 3
STALL = 4
TIMEOUT = 5
BABBLE = 6

TYPE_CONTROL = 0
TYPE_ISO = 1
TYPE_BULK = 2
TYPE_INTERRUPT = 3
TYPE_INVALID = 255

SPEED_LOW = 0
SPEED_FULL = 1
SPEED_HIGH = 2
SPEED_SUPER = 3
SPEED_UNKNOWN = 255

HELLO = 0
DEVICE_CONNECT = 1
DEVICE_DISCONNECT = 2
RESET = 3
INTERFACE_INFO = 4
EP_INFO = 5
SET_CONFIGURATION = 6
GET_CONFIGURATION = 7
CONFIGURATION_STATUS = 8
SET_ALT_SETTING = 9
GET_ALT_SETTING = 10
ALT_SETTING_STATUS = 11
START_ISO_STREAM = 12
STOP_ISO_STREAM = 13
ISO_STREAM_STATUS = 14
START_INTERRUPT_RECEIVING = 15
STOP_INTERRUPT_RECEIVING = 16
INTERRUPT_RECEIVING_STATUS = 17
ALLOC_BULK_STREAMS = 18
FREE_BULK_STREAMS = 19
BULK_STREAMS_STATUS = 20
CANCEL_DATA_PACKET = 21
FILTER_REJECT = 22
FILTER_FILTER = 23
DEVICE_DISCONNECT_ACK = 24
START_BULK_RECEIVING = 25
STOP_BULK_RECEIVING = 26
BULK_RECEIVING_STATUS = 27
CONTROL_PACKET = 100
BULK_PACKET = 101
ISO_PACKET = 102
INTERRUPT_PACKET = 103
BUFFERED_BULK_PACKET = 104

TYPE_NAMES = {
    HELLO: "hello",
    DEVICE_CONNECT: "device_connect",
    DEVICE_DISCONNECT: "device_disconnect",
    RESET: "reset",
    INTERFACE_INFO: "interface_info",
    EP_INFO: "ep_info",
    SET_CONFIGURATION: "set_configuration",
    GET_CONFIGURATION: "get_configuration",
    CONFIGURATION_STATUS: "configuration_status",
    SET_ALT_SETTING: "set_alt_setting",
    GET_ALT_SETTING: "get_alt_setting",
    ALT_SETTING_STATUS: "alt_setting_status",
    START_ISO_STREAM: "start_iso_stream",
    STOP_ISO_STREAM: "stop_iso_stream",
    ISO_STREAM_STATUS: "iso_stream_status",
    START_INTERRUPT_RECEIVING: "start_interrupt_receiving",
    STOP_INTERRUPT_RECEIVING: "stop_interrupt_receiving",
    INTERRUPT_RECEIVING_STATUS: "interrupt_receiving_status",
    ALLOC_BULK_STREAMS: "alloc_bulk_streams",
    FREE_BULK_STREAMS: "free_bulk_streams",
    BULK_STREAMS_STATUS: "bulk_streams_status",
    CANCEL_DATA_PACKET: "cancel_data_packet",
    FILTER_REJECT: "filter_reject",
    FILTER_FILTER: "filter_filter",
    DEVICE_DISCONNECT_ACK: "device_disconnect_ack",
    START_BULK_RECEIVING: "start_bulk_receiving",
    STOP_BULK_RECEIVING: "stop_bulk_receiving",
    BULK_RECEIVING_STATUS: "bulk_receiving_status",
    CONTROL_PACKET: "control_packet",
    BULK_PACKET: "bulk_packet",
    ISO_PACKET: "iso_packet",
    INTERRUPT_PACKET: "interrupt_packet",
    BUFFERED_BULK_PACKET: "buffered_bulk_packet",
}


class UsbRedirError(ValueError):
    pass


def build_header(packet_type: int, length: int, packet_id: int) -> bytes:
    return struct.pack("<IIQ", int(packet_type) & 0xFFFFFFFF, int(length) & 0xFFFFFFFF, int(packet_id) & 0xFFFFFFFFFFFFFFFF)


def parse_header(data: bytes) -> dict[str, Any]:
    if len(data) < 16:
        raise UsbRedirError("header shorter than 16 bytes")
    packet_type, length, packet_id = struct.unpack_from("<IIQ", data, 0)
    return {
        "type": int(packet_type),
        "type_name": TYPE_NAMES.get(int(packet_type), f"unknown:{int(packet_type)}"),
        "length": int(length),
        "id": int(packet_id),
    }


def build_packet(packet_type: int, payload: bytes = b"", *, packet_id: int = 0) -> bytes:
    body = bytes(payload or b"")
    return build_header(packet_type, len(body), packet_id) + body


def parse_packets(data: bytes) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    pos = 0
    raw = bytes(data or b"")
    while pos < len(raw):
        if len(raw) - pos < 16:
            raise UsbRedirError("trailing bytes shorter than usbredir header")
        head = parse_header(raw[pos : pos + 16])
        end = pos + 16 + head["length"]
        if end > len(raw):
            raise UsbRedirError("truncated usbredir packet")
        head["payload"] = raw[pos + 16 : end]
        out.append(head)
        pos = end
    return out


def build_hello(capabilities: Iterable[int] = (), *, packet_id: int = 0) -> bytes:
    version = VERSION.encode("ascii")[:63].ljust(64, b"\x00")
    caps = [int(x) & 0xFFFFFFFF for x in capabilities]
    return build_packet(HELLO, version + struct.pack("<" + "I" * len(caps), *caps), packet_id=packet_id)


def parse_hello(payload: bytes) -> dict[str, Any]:
    if len(payload) < 64:
        raise UsbRedirError("hello shorter than 64 bytes")
    version = bytes(payload[:64]).split(b"\x00", 1)[0].decode("ascii", "replace")
    tail = bytes(payload[64:])
    caps = list(struct.unpack("<" + "I" * (len(tail) // 4), tail[: len(tail) // 4 * 4])) if tail else []
    return {"version": version, "capabilities": caps, "trailing": tail[len(caps) * 4 :]}


def build_device_connect(
    *,
    speed: int,
    device_class: int,
    device_subclass: int,
    device_protocol: int,
    vendor_id: int,
    product_id: int,
    device_version_bcd: int,
    packet_id: int = 0,
) -> bytes:
    body = struct.pack(
        "<BBBBHHH",
        int(speed) & 0xFF,
        int(device_class) & 0xFF,
        int(device_subclass) & 0xFF,
        int(device_protocol) & 0xFF,
        int(vendor_id) & 0xFFFF,
        int(product_id) & 0xFFFF,
        int(device_version_bcd) & 0xFFFF,
    )
    return build_packet(DEVICE_CONNECT, body, packet_id=packet_id)


def parse_device_connect(payload: bytes) -> dict[str, Any]:
    if len(payload) < 10:
        raise UsbRedirError("device_connect shorter than 10 bytes")
    values = struct.unpack_from("<BBBBHHH", payload, 0)
    keys = ("speed", "device_class", "device_subclass", "device_protocol", "vendor_id", "product_id", "device_version_bcd")
    return dict(zip(keys, (int(x) for x in values)))


def build_interface_info(interfaces: Iterable[Any], *, packet_id: int = 0) -> bytes:
    rows = list(interfaces)[:32]
    iface = [0] * 32
    classes = [0] * 32
    subclasses = [0] * 32
    protocols = [0] * 32
    for index, item in enumerate(rows):
        if isinstance(item, dict):
            iface[index] = int(item.get("interface", index)) & 0xFF
            classes[index] = int(item.get("class", 0)) & 0xFF
            subclasses[index] = int(item.get("subclass", 0)) & 0xFF
            protocols[index] = int(item.get("protocol", 0)) & 0xFF
        else:
            values = list(item)
            iface[index] = int(values[0]) & 0xFF
            classes[index] = int(values[1]) & 0xFF
            subclasses[index] = int(values[2]) & 0xFF
            protocols[index] = int(values[3]) & 0xFF
    body = struct.pack("<I", len(rows)) + bytes(iface + classes + subclasses + protocols)
    return build_packet(INTERFACE_INFO, body, packet_id=packet_id)


def build_ep_info(endpoints: Iterable[Any], *, packet_id: int = 0) -> bytes:
    rows = list(endpoints)[:32]
    types = [0] * 32
    intervals = [0] * 32
    interfaces = [0] * 32
    max_sizes = [0] * 32
    streams = [0] * 32
    for index, item in enumerate(rows):
        vals = item if isinstance(item, (tuple, list)) else (
            item.get("type", 0),
            item.get("interval", 0),
            item.get("interface", 0),
            item.get("max_packet_size", 0),
            item.get("max_streams", 0),
        )
        types[index] = int(vals[0]) & 0xFF
        intervals[index] = int(vals[1]) & 0xFF
        interfaces[index] = int(vals[2]) & 0xFF
        max_sizes[index] = int(vals[3]) & 0xFFFF
        streams[index] = int(vals[4]) & 0xFFFFFFFF
    body = bytes(types + intervals + interfaces) + struct.pack("<32H", *max_sizes) + struct.pack("<32I", *streams)
    return build_packet(EP_INFO, body, packet_id=packet_id)


def build_status(packet_type: int, status: int, endpoint: int = 0, *, packet_id: int = 0) -> bytes:
    return build_packet(packet_type, struct.pack("<BB", int(status) & 0xFF, int(endpoint) & 0xFF), packet_id=packet_id)


def build_control_packet(
    *,
    endpoint: int,
    request: int,
    request_type: int,
    status: int = 0,
    value: int = 0,
    index: int = 0,
    data: bytes = b"",
    packet_id: int = 0,
) -> bytes:
    body = bytes(data or b"")
    header = struct.pack(
        "<BBBBHHH",
        int(endpoint) & 0xFF,
        int(request) & 0xFF,
        int(request_type) & 0xFF,
        int(status) & 0xFF,
        int(value) & 0xFFFF,
        int(index) & 0xFFFF,
        len(body) & 0xFFFF,
    )
    return build_packet(CONTROL_PACKET, header + body, packet_id=packet_id)


def parse_control_packet(payload: bytes) -> dict[str, Any]:
    if len(payload) < 10:
        raise UsbRedirError("control packet shorter than 10 bytes")
    endpoint, request, request_type, status, value, index, length = struct.unpack_from("<BBBBHHH", payload, 0)
    if length > len(payload) - 10:
        raise UsbRedirError("control packet data truncated")
    return {
        "endpoint": int(endpoint),
        "request": int(request),
        "request_type": int(request_type),
        "status": int(status),
        "value": int(value),
        "index": int(index),
        "length": int(length),
        "data": bytes(payload[10 : 10 + length]),
    }


def build_bulk_packet(*, endpoint: int, status: int = 0, stream_id: int = 0, data: bytes = b"", packet_id: int = 0) -> bytes:
    body = bytes(data or b"")
    if len(body) > 0xFFFFFFFF:
        raise UsbRedirError("bulk payload too large")
    header = struct.pack(
        "<BBHIH",
        int(endpoint) & 0xFF,
        int(status) & 0xFF,
        len(body) & 0xFFFF,
        int(stream_id) & 0xFFFFFFFF,
        (len(body) >> 16) & 0xFFFF,
    )
    return build_packet(BULK_PACKET, header + body, packet_id=packet_id)


def parse_bulk_packet(payload: bytes) -> dict[str, Any]:
    if len(payload) < 10:
        raise UsbRedirError("bulk packet shorter than 10 bytes")
    endpoint, status, length_low, stream_id, length_high = struct.unpack_from("<BBHIH", payload, 0)
    length = int(length_low) | (int(length_high) << 16)
    if length > len(payload) - 10:
        raise UsbRedirError("bulk packet data truncated")
    return {
        "endpoint": int(endpoint),
        "status": int(status),
        "stream_id": int(stream_id),
        "length": length,
        "data": bytes(payload[10 : 10 + length]),
    }


def build_interrupt_packet(*, endpoint: int, status: int = 0, data: bytes = b"", packet_id: int = 0) -> bytes:
    body = bytes(data or b"")
    if len(body) > 0xFFFF:
        raise UsbRedirError("interrupt payload too large")
    return build_packet(
        INTERRUPT_PACKET,
        struct.pack("<BBH", int(endpoint) & 0xFF, int(status) & 0xFF, len(body)) + body,
        packet_id=packet_id,
    )


def parse_interrupt_packet(payload: bytes) -> dict[str, Any]:
    if len(payload) < 4:
        raise UsbRedirError("interrupt packet shorter than 4 bytes")
    endpoint, status, length = struct.unpack_from("<BBH", payload, 0)
    if length > len(payload) - 4:
        raise UsbRedirError("interrupt packet data truncated")
    return {"endpoint": int(endpoint), "status": int(status), "length": int(length), "data": bytes(payload[4 : 4 + length])}


def build_set_configuration(configuration: int, *, packet_id: int = 0) -> bytes:
    return build_packet(SET_CONFIGURATION, struct.pack("<B", int(configuration) & 0xFF), packet_id=packet_id)


def build_alt_setting(interface: int, alt: int, *, packet_id: int = 0) -> bytes:
    return build_packet(SET_ALT_SETTING, struct.pack("<BB", int(interface) & 0xFF, int(alt) & 0xFF), packet_id=packet_id)


def build_cancel(packet_id_to_cancel: int, *, packet_id: int = 0) -> bytes:
    """Cancel a queued data packet by putting its id in the packet header."""
    return build_packet(CANCEL_DATA_PACKET, b"", packet_id=int(packet_id_to_cancel))


def build_disconnect_ack(*, packet_id: int = 0) -> bytes:
    return build_packet(DEVICE_DISCONNECT_ACK, b"", packet_id=packet_id)


def build_device_disconnect_ack(*, packet_id: int = 0) -> bytes:
    return build_disconnect_ack(packet_id=packet_id)


def build_start_iso_stream(endpoint: int, pkts_per_urb: int, no_urbs: int, *, packet_id: int = 0) -> bytes:
    return build_packet(START_ISO_STREAM, struct.pack("<BBB", endpoint & 0xFF, pkts_per_urb & 0xFF, no_urbs & 0xFF), packet_id=packet_id)


def build_start_interrupt_receiving(endpoint: int, *, packet_id: int = 0) -> bytes:
    return build_packet(START_INTERRUPT_RECEIVING, struct.pack("<B", endpoint & 0xFF), packet_id=packet_id)


def build_bulk_streams(endpoint_bitmask: int, no_streams: int, *, packet_id: int = 0) -> bytes:
    return build_packet(ALLOC_BULK_STREAMS, struct.pack("<II", endpoint_bitmask & 0xFFFFFFFF, no_streams & 0xFFFFFFFF), packet_id=packet_id)


def build_device_disconnect(*, packet_id: int = 0) -> bytes:
    return build_packet(DEVICE_DISCONNECT, b"", packet_id=packet_id)


def build_reset(*, packet_id: int = 0) -> bytes:
    return build_packet(RESET, b"", packet_id=packet_id)


def build_get_configuration(*, packet_id: int = 0) -> bytes:
    return build_packet(GET_CONFIGURATION, b"", packet_id=packet_id)


def build_configuration_status(status: int, configuration: int, *, packet_id: int = 0) -> bytes:
    return build_packet(
        CONFIGURATION_STATUS,
        struct.pack("<BB", int(status) & 0xFF, int(configuration) & 0xFF),
        packet_id=packet_id,
    )


def parse_configuration_status(payload: bytes) -> dict[str, Any]:
    if len(payload) < 2:
        raise UsbRedirError("configuration_status shorter than 2 bytes")
    status, configuration = struct.unpack_from("<BB", payload, 0)
    return {"status": int(status), "configuration": int(configuration)}


def build_get_alt_setting(interface: int, *, packet_id: int = 0) -> bytes:
    return build_packet(GET_ALT_SETTING, struct.pack("<B", int(interface) & 0xFF), packet_id=packet_id)


def build_alt_setting_status(status: int, interface: int, alt: int, *, packet_id: int = 0) -> bytes:
    return build_packet(
        ALT_SETTING_STATUS,
        struct.pack("<BBB", int(status) & 0xFF, int(interface) & 0xFF, int(alt) & 0xFF),
        packet_id=packet_id,
    )


def parse_alt_setting_status(payload: bytes) -> dict[str, Any]:
    if len(payload) < 3:
        raise UsbRedirError("alt_setting_status shorter than 3 bytes")
    status, interface, alt = struct.unpack_from("<BBB", payload, 0)
    return {"status": int(status), "interface": int(interface), "alt": int(alt)}


def build_stop_iso_stream(endpoint: int, *, packet_id: int = 0) -> bytes:
    return build_packet(STOP_ISO_STREAM, struct.pack("<B", int(endpoint) & 0xFF), packet_id=packet_id)


def build_iso_stream_status(status: int, endpoint: int, *, packet_id: int = 0) -> bytes:
    return build_status(ISO_STREAM_STATUS, status, endpoint, packet_id=packet_id)


def parse_iso_stream_status(payload: bytes) -> dict[str, Any]:
    if len(payload) < 2:
        raise UsbRedirError("iso_stream_status shorter than 2 bytes")
    status, endpoint = struct.unpack_from("<BB", payload, 0)
    return {"status": int(status), "endpoint": int(endpoint)}


def build_stop_interrupt_receiving(endpoint: int, *, packet_id: int = 0) -> bytes:
    return build_packet(STOP_INTERRUPT_RECEIVING, struct.pack("<B", int(endpoint) & 0xFF), packet_id=packet_id)


def build_interrupt_receiving_status(status: int, endpoint: int, *, packet_id: int = 0) -> bytes:
    return build_status(INTERRUPT_RECEIVING_STATUS, status, endpoint, packet_id=packet_id)


def parse_interrupt_receiving_status(payload: bytes) -> dict[str, Any]:
    if len(payload) < 2:
        raise UsbRedirError("interrupt_receiving_status shorter than 2 bytes")
    status, endpoint = struct.unpack_from("<BB", payload, 0)
    return {"status": int(status), "endpoint": int(endpoint)}


def build_free_bulk_streams(endpoint_bitmask: int, *, packet_id: int = 0) -> bytes:
    return build_packet(FREE_BULK_STREAMS, struct.pack("<I", int(endpoint_bitmask) & 0xFFFFFFFF), packet_id=packet_id)


def build_bulk_streams_status(
    endpoint_bitmask: int, no_streams: int, status: int, *, packet_id: int = 0
) -> bytes:
    return build_packet(
        BULK_STREAMS_STATUS,
        struct.pack("<IIB", int(endpoint_bitmask) & 0xFFFFFFFF, int(no_streams) & 0xFFFFFFFF, int(status) & 0xFF),
        packet_id=packet_id,
    )


def parse_bulk_streams_status(payload: bytes) -> dict[str, Any]:
    if len(payload) < 9:
        raise UsbRedirError("bulk_streams_status shorter than 9 bytes")
    endpoints, no_streams, status = struct.unpack_from("<IIB", payload, 0)
    return {"endpoints": int(endpoints), "no_streams": int(no_streams), "status": int(status)}


def build_start_bulk_receiving(
    stream_id: int,
    bytes_per_transfer: int,
    endpoint: int,
    no_transfers: int,
    *,
    packet_id: int = 0,
) -> bytes:
    return build_packet(
        START_BULK_RECEIVING,
        struct.pack(
            "<IIBB",
            int(stream_id) & 0xFFFFFFFF,
            int(bytes_per_transfer) & 0xFFFFFFFF,
            int(endpoint) & 0xFF,
            int(no_transfers) & 0xFF,
        ),
        packet_id=packet_id,
    )


def build_stop_bulk_receiving(stream_id: int, endpoint: int, *, packet_id: int = 0) -> bytes:
    return build_packet(
        STOP_BULK_RECEIVING,
        struct.pack("<IB", int(stream_id) & 0xFFFFFFFF, int(endpoint) & 0xFF),
        packet_id=packet_id,
    )


def build_bulk_receiving_status(
    stream_id: int, endpoint: int, status: int, *, packet_id: int = 0
) -> bytes:
    return build_packet(
        BULK_RECEIVING_STATUS,
        struct.pack("<IBB", int(stream_id) & 0xFFFFFFFF, int(endpoint) & 0xFF, int(status) & 0xFF),
        packet_id=packet_id,
    )


def build_iso_packet(*, endpoint: int, status: int = 0, data: bytes = b"", packet_id: int = 0) -> bytes:
    body = bytes(data or b"")
    if len(body) > 0xFFFF:
        raise UsbRedirError("iso payload too large")
    return build_packet(
        ISO_PACKET,
        struct.pack("<BBH", int(endpoint) & 0xFF, int(status) & 0xFF, len(body)) + body,
        packet_id=packet_id,
    )


def parse_iso_packet(payload: bytes) -> dict[str, Any]:
    if len(payload) < 4:
        raise UsbRedirError("iso packet shorter than 4 bytes")
    endpoint, status, length = struct.unpack_from("<BBH", payload, 0)
    if length > len(payload) - 4:
        raise UsbRedirError("iso packet data truncated")
    return {"endpoint": int(endpoint), "status": int(status), "length": int(length), "data": bytes(payload[4 : 4 + length])}


def build_buffered_bulk_packet(
    *,
    stream_id: int,
    endpoint: int,
    status: int = 0,
    data: bytes = b"",
    packet_id: int = 0,
) -> bytes:
    body = bytes(data or b"")
    if len(body) > 0xFFFFFFFF:
        raise UsbRedirError("buffered bulk payload too large")
    return build_packet(
        BUFFERED_BULK_PACKET,
        struct.pack(
            "<IIBB",
            int(stream_id) & 0xFFFFFFFF,
            len(body),
            int(endpoint) & 0xFF,
            int(status) & 0xFF,
        )
        + body,
        packet_id=packet_id,
    )


def parse_buffered_bulk_packet(payload: bytes) -> dict[str, Any]:
    if len(payload) < 10:
        raise UsbRedirError("buffered bulk packet shorter than 10 bytes")
    stream_id, length, endpoint, status = struct.unpack_from("<IIBB", payload, 0)
    if length > len(payload) - 10:
        raise UsbRedirError("buffered bulk packet data truncated")
    return {
        "stream_id": int(stream_id),
        "length": int(length),
        "endpoint": int(endpoint),
        "status": int(status),
        "data": bytes(payload[10 : 10 + length]),
    }


def build_filter_reject(*, packet_id: int = 0) -> bytes:
    return build_packet(FILTER_REJECT, b"", packet_id=packet_id)


def build_filter_filter(rules: str | Iterable[str], *, packet_id: int = 0) -> bytes:
    """Build the capability-gated NUL-terminated filter rule string."""
    text = rules if isinstance(rules, str) else "|".join(str(rule) for rule in rules)
    return build_packet(FILTER_FILTER, text.encode("utf-8") + b"\x00", packet_id=packet_id)


def parse_filter_filter(payload: bytes) -> dict[str, Any]:
    raw = bytes(payload or b"")
    if not raw or raw[-1:] != b"\x00":
        raise UsbRedirError("filter_filter payload is not NUL terminated")
    text = raw[:-1].decode("utf-8", "replace")
    return {"rules": [item for item in text.split("|") if item], "text": text}


def parse_typed_packet(packet: dict[str, Any]) -> dict[str, Any]:
    """Decode a packet returned by :func:`parse_packets` by type."""
    packet_type = int(packet.get("type") or 0)
    payload = bytes(packet.get("payload") or b"")
    result = dict(packet)
    if packet_type == HELLO:
        result.update(parse_hello(payload))
    elif packet_type == DEVICE_CONNECT:
        result.update(parse_device_connect(payload))
    elif packet_type == SET_CONFIGURATION:
        if len(payload) < 1:
            raise UsbRedirError("set_configuration shorter than 1 byte")
        result["configuration"] = int(payload[0])
    elif packet_type == CONFIGURATION_STATUS:
        result.update(parse_configuration_status(payload))
    elif packet_type == GET_ALT_SETTING:
        if len(payload) < 1:
            raise UsbRedirError("get_alt_setting shorter than 1 byte")
        result["interface"] = int(payload[0])
    elif packet_type == SET_ALT_SETTING:
        if len(payload) < 2:
            raise UsbRedirError("set_alt_setting shorter than 2 bytes")
        result.update(interface=int(payload[0]), alt=int(payload[1]))
    elif packet_type == ALT_SETTING_STATUS:
        result.update(parse_alt_setting_status(payload))
    elif packet_type == START_ISO_STREAM:
        if len(payload) < 3:
            raise UsbRedirError("start_iso_stream shorter than 3 bytes")
        result.update(endpoint=int(payload[0]), pkts_per_urb=int(payload[1]), no_urbs=int(payload[2]))
    elif packet_type == STOP_ISO_STREAM:
        if len(payload) < 1:
            raise UsbRedirError("stop_iso_stream shorter than 1 byte")
        result["endpoint"] = int(payload[0])
    elif packet_type == ISO_STREAM_STATUS:
        result.update(parse_iso_stream_status(payload))
    elif packet_type in (START_INTERRUPT_RECEIVING, STOP_INTERRUPT_RECEIVING):
        if len(payload) < 1:
            raise UsbRedirError("interrupt receiving command shorter than 1 byte")
        result["endpoint"] = int(payload[0])
    elif packet_type == INTERRUPT_RECEIVING_STATUS:
        result.update(parse_interrupt_receiving_status(payload))
    elif packet_type in (ALLOC_BULK_STREAMS, FREE_BULK_STREAMS):
        if len(payload) < (8 if packet_type == ALLOC_BULK_STREAMS else 4):
            raise UsbRedirError("bulk streams command is truncated")
        result["endpoints"] = struct.unpack_from("<I", payload, 0)[0]
        if packet_type == ALLOC_BULK_STREAMS:
            result["no_streams"] = struct.unpack_from("<I", payload, 4)[0]
    elif packet_type == BULK_STREAMS_STATUS:
        result.update(parse_bulk_streams_status(payload))
    elif packet_type == START_BULK_RECEIVING:
        if len(payload) < 10:
            raise UsbRedirError("start_bulk_receiving shorter than 10 bytes")
        stream_id, bytes_per_transfer, endpoint, no_transfers = struct.unpack_from("<IIBB", payload, 0)
        result.update(
            stream_id=int(stream_id),
            bytes_per_transfer=int(bytes_per_transfer),
            endpoint=int(endpoint),
            no_transfers=int(no_transfers),
        )
    elif packet_type == STOP_BULK_RECEIVING:
        if len(payload) < 5:
            raise UsbRedirError("stop_bulk_receiving shorter than 5 bytes")
        stream_id, endpoint = struct.unpack_from("<IB", payload, 0)
        result.update(stream_id=int(stream_id), endpoint=int(endpoint))
    elif packet_type == BULK_RECEIVING_STATUS:
        if len(payload) < 6:
            raise UsbRedirError("bulk_receiving_status shorter than 6 bytes")
        stream_id, endpoint, status = struct.unpack_from("<IBB", payload, 0)
        result.update(stream_id=int(stream_id), endpoint=int(endpoint), status=int(status))
    elif packet_type == CONTROL_PACKET:
        result.update(parse_control_packet(payload))
    elif packet_type == BULK_PACKET:
        result.update(parse_bulk_packet(payload))
    elif packet_type == ISO_PACKET:
        result.update(parse_iso_packet(payload))
    elif packet_type == INTERRUPT_PACKET:
        result.update(parse_interrupt_packet(payload))
    elif packet_type == BUFFERED_BULK_PACKET:
        result.update(parse_buffered_bulk_packet(payload))
    elif packet_type == FILTER_FILTER:
        result.update(parse_filter_filter(payload))
    return result
