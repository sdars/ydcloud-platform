"""Small ctypes binding for decoding SPICE Opus playback packets."""
from __future__ import annotations

import ctypes
import ctypes.util
from typing import Iterable


class OpusError(RuntimeError):
    pass


def _load_opus():
    name = ctypes.util.find_library("opus") or "libopus.so.0"
    try:
        lib = ctypes.CDLL(name)
    except OSError as exc:
        raise OpusError(f"libopus unavailable: {exc}") from exc
    lib.opus_decoder_create.argtypes = [ctypes.c_int32, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
    lib.opus_decoder_create.restype = ctypes.c_void_p
    lib.opus_decoder_destroy.argtypes = [ctypes.c_void_p]
    lib.opus_decoder_destroy.restype = None
    lib.opus_decode.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_ubyte),
        ctypes.c_int32,
        ctypes.POINTER(ctypes.c_int16),
        ctypes.c_int,
        ctypes.c_int32,
    ]
    lib.opus_decode.restype = ctypes.c_int
    lib.opus_strerror.argtypes = [ctypes.c_int]
    lib.opus_strerror.restype = ctypes.c_char_p
    return lib


def decode_packets(packets: Iterable[bytes], frequency: int, channels: int) -> bytes:
    """Decode one Opus frame per SPICE playback packet to interleaved S16LE."""
    rate = int(frequency)
    nch = int(channels)
    if rate <= 0 or nch <= 0:
        raise OpusError("invalid Opus output format")
    lib = _load_opus()
    err = ctypes.c_int()
    decoder = lib.opus_decoder_create(rate, nch, ctypes.byref(err))
    if not decoder or err.value != 0:
        msg = lib.opus_strerror(err.value).decode("utf-8", "replace")
        raise OpusError(f"opus_decoder_create failed: {msg}")
    out = bytearray()
    try:
        max_samples = 5760
        pcm = (ctypes.c_int16 * (max_samples * nch))()
        for packet in packets:
            raw = bytes(packet)
            if not raw:
                continue
            source = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
            n = lib.opus_decode(decoder, source, len(raw), pcm, max_samples, 0)
            if n < 0:
                msg = lib.opus_strerror(n).decode("utf-8", "replace")
                raise OpusError(f"opus_decode failed: {msg}")
            out.extend(ctypes.string_at(pcm, int(n) * nch * 2))
    finally:
        lib.opus_decoder_destroy(decoder)
    return bytes(out)
