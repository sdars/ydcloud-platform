"""ctypes binding for the CMSS record-path Opus encoder.

The UOS 3.7.6 native function ``spice_record_send_data`` sends 960 samples per
encode call to ``opus_encode_float``.  This wrapper is a local codec, analogous
to the already-implemented decoder; all session framing remains pure Python.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import struct
from typing import Iterable


class OpusEncodeError(RuntimeError):
    pass


def _load_opus():
    name = ctypes.util.find_library("opus") or "libopus.so.0"
    try:
        lib = ctypes.CDLL(name)
    except OSError as exc:
        raise OpusEncodeError(f"libopus unavailable: {exc}") from exc
    lib.opus_encoder_create.argtypes = [ctypes.c_int32, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
    lib.opus_encoder_create.restype = ctypes.c_void_p
    lib.opus_encoder_destroy.argtypes = [ctypes.c_void_p]
    lib.opus_encoder_destroy.restype = None
    lib.opus_encode_float.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_float),
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_ubyte),
        ctypes.c_int32,
    ]
    lib.opus_encode_float.restype = ctypes.c_int32
    lib.opus_encoder_ctl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int32]
    lib.opus_encoder_ctl.restype = ctypes.c_int32
    lib.opus_strerror.argtypes = [ctypes.c_int]
    lib.opus_strerror.restype = ctypes.c_char_p
    return lib


OPUS_APPLICATION_AUDIO = 2049
OPUS_SET_BITRATE_REQUEST = 4002


def encode_pcm16(
    pcm: bytes,
    frequency: int = 48000,
    channels: int = 1,
    *,
    frame_size: int = 960,
    bitrate: int = 64000,
) -> list[bytes]:
    """Encode interleaved S16LE PCM into Opus packets.

    A short final frame is zero-padded exactly like a continuous capture
    buffer.  The returned packets are ready for RECORD_CS_MSG.DATA bodies.
    """
    rate = int(frequency)
    nch = int(channels)
    frame = int(frame_size)
    if rate <= 0 or nch <= 0 or frame <= 0:
        raise OpusEncodeError("invalid Opus input format")
    raw = bytes(pcm or b"")
    if len(raw) % 2:
        raise OpusEncodeError("PCM S16LE byte length must be even")
    frame_bytes = frame * nch * 2
    if not raw:
        return []
    lib = _load_opus()
    err = ctypes.c_int()
    encoder = lib.opus_encoder_create(rate, nch, OPUS_APPLICATION_AUDIO, ctypes.byref(err))
    if not encoder or err.value != 0:
        msg = lib.opus_strerror(err.value).decode("utf-8", "replace")
        raise OpusEncodeError(f"opus_encoder_create failed: {msg}")
    result = lib.opus_encoder_ctl(encoder, OPUS_SET_BITRATE_REQUEST, int(bitrate))
    if result < 0:
        msg = lib.opus_strerror(result).decode("utf-8", "replace")
        lib.opus_encoder_destroy(encoder)
        raise OpusEncodeError(f"opus_encoder_ctl failed: {msg}")
    packets: list[bytes] = []
    try:
        for offset in range(0, len(raw), frame_bytes):
            chunk = raw[offset : offset + frame_bytes]
            if len(chunk) < frame_bytes:
                chunk += b"\x00" * (frame_bytes - len(chunk))
            samples = struct.unpack("<" + "h" * (frame * nch), chunk)
            floats = (ctypes.c_float * (frame * nch))(*[x / 32768.0 for x in samples])
            out = (ctypes.c_ubyte * 4096)()
            n = lib.opus_encode_float(encoder, floats, frame, out, len(out))
            if n < 0:
                msg = lib.opus_strerror(n).decode("utf-8", "replace")
                raise OpusEncodeError(f"opus_encode_float failed: {msg}")
            packets.append(bytes(out[:n]))
    finally:
        lib.opus_encoder_destroy(encoder)
    return packets


def encode_frames(packets: Iterable[bytes]) -> list[bytes]:
    return [bytes(p) for p in packets if p]
