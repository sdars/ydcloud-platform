"""Wire codecs used by the standard SPICE display channel.

The LZ and GLZ decoders are independent implementations of the layouts in
``spice-common``/``spice-gtk``.  They do not invoke a vendor client.  QUIC is
loaded from the small, optional native helper built from the same upstream
wire-format implementation; the helper only performs pixel decompression and
has no network or UI code.

The public helpers return RGBA pixels in top-down row order.  Callers should
prefer :meth:`DecodedImage.to_pillow` so that validation and error handling
stay in one place.
"""

from __future__ import annotations

import ctypes
import os
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence


LZ_MAGIC = 0x20205A4C
LZ_VERSION = 0x00010001

LZ_IMAGE_TYPE_INVALID = 0
LZ_IMAGE_TYPE_PLT1_LE = 1
LZ_IMAGE_TYPE_PLT1_BE = 2
LZ_IMAGE_TYPE_PLT4_LE = 3
LZ_IMAGE_TYPE_PLT4_BE = 4
LZ_IMAGE_TYPE_PLT8 = 5
LZ_IMAGE_TYPE_RGB16 = 6
LZ_IMAGE_TYPE_RGB24 = 7
LZ_IMAGE_TYPE_RGB32 = 8
LZ_IMAGE_TYPE_RGBA = 9
LZ_IMAGE_TYPE_XXXA = 10
LZ_IMAGE_TYPE_A8 = 11

QUIC_IMAGE_TYPE_INVALID = 0
QUIC_IMAGE_TYPE_GRAY = 1
QUIC_IMAGE_TYPE_RGB16 = 2
QUIC_IMAGE_TYPE_RGB24 = 3
QUIC_IMAGE_TYPE_RGB32 = 4
QUIC_IMAGE_TYPE_RGBA = 5

_PLT_PIXELS_PER_BYTE = {
    LZ_IMAGE_TYPE_PLT1_LE: 8,
    LZ_IMAGE_TYPE_PLT1_BE: 8,
    LZ_IMAGE_TYPE_PLT4_LE: 2,
    LZ_IMAGE_TYPE_PLT4_BE: 2,
    LZ_IMAGE_TYPE_PLT8: 1,
}

_MAX_PIXELS = 512 * 1024 * 1024
_MAX_IMAGE_DIMENSION = 32768


class SpiceCodecError(ValueError):
    pass


@dataclass(frozen=True)
class DecodedImage:
    width: int
    height: int
    rgba: bytes
    source_type: int
    top_down: bool = True

    def to_pillow(self) -> Any:
        from PIL import Image

        if len(self.rgba) != self.width * self.height * 4:
            raise SpiceCodecError("RGBA buffer size does not match decoded dimensions")
        return Image.frombytes("RGBA", (self.width, self.height), self.rgba)


class _BytesReader:
    __slots__ = ("data", "pos")

    def __init__(self, data: bytes):
        self.data = memoryview(bytes(data or b""))
        self.pos = 0

    def need(self, count: int) -> None:
        if count < 0 or self.pos + count > len(self.data):
            raise SpiceCodecError(
                f"compressed image truncated at {self.pos}, need {count}, "
                f"have {len(self.data) - self.pos}"
            )

    def take(self, count: int) -> bytes:
        self.need(count)
        out = bytes(self.data[self.pos : self.pos + count])
        self.pos += count
        return out

    def u8(self) -> int:
        self.need(1)
        value = self.data[self.pos]
        self.pos += 1
        return int(value)

    def u16_be(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32_be(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64_be(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]


def _validate_image(width: int, height: int) -> None:
    if width <= 0 or height <= 0:
        raise SpiceCodecError("image dimensions must be positive")
    if width > _MAX_IMAGE_DIMENSION or height > _MAX_IMAGE_DIMENSION:
        raise SpiceCodecError("image dimensions exceed the SPICE limit")
    if width * height > _MAX_PIXELS:
        raise SpiceCodecError("image contains too many pixels")


def _rgb_triplet_to_rgba(raw: bytes) -> bytes:
    b, g, r = raw
    return bytes((r, g, b, 255))


def _rgb16_to_rgba(first: int, second: int) -> bytes:
    # SPICE/QUIC RGB16 is a little-endian 5-5-5 word: red occupies bits
    # 10..14, green bits 5..9 and blue bits 0..4.  Expand each five-bit lane
    # by replicating its high bits, matching the upstream RGB16_TO_32 path.
    word = (int(first) & 0xFF) | ((int(second) & 0xFF) << 8)
    r5 = (word >> 10) & 0x1F
    g5 = (word >> 5) & 0x1F
    b5 = word & 0x1F
    r = (r5 << 3) | (r5 >> 2)
    g = (g5 << 3) | (g5 >> 2)
    b = (b5 << 3) | (b5 >> 2)
    return bytes((r, g, b, 255))


def _palette_color(index: int, palette: Sequence[int] | None) -> bytes:
    if not palette:
        value = index & 0xFFFFFF
    else:
        value = int(palette[index % len(palette)]) & 0xFFFFFF
    return bytes(((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF, 255))


def _lz_bias(image_type: int) -> int:
    if image_type in _PLT_PIXELS_PER_BYTE or image_type in (
        LZ_IMAGE_TYPE_RGBA,
        LZ_IMAGE_TYPE_XXXA,
        LZ_IMAGE_TYPE_A8,
    ):
        return 3
    if image_type == LZ_IMAGE_TYPE_RGB16:
        return 2
    return 1


def _lz_units(
    reader: _BytesReader,
    *,
    unit_count: int,
    unit_bytes: int,
    bias: int,
) -> tuple[list[bytes], int]:
    """Decode one LZ token stream into fixed-width source units."""
    if unit_count <= 0:
        raise SpiceCodecError("LZ stream has no output units")
    units: list[bytes] = []
    if reader.pos >= len(reader.data):
        raise SpiceCodecError("LZ token stream is empty")
    ctrl = reader.u8()
    while True:
        if ctrl >= 32:
            length = ctrl >> 5
            distance = (ctrl & 31) << 8
            length -= 1
            if length == 6:
                while True:
                    code = reader.u8()
                    length += code
                    if code != 255:
                        break
            code = reader.u8()
            distance += code
            if code == 255 and distance - code == (31 << 8):
                distance = reader.u16_be()
                distance += 8191
            length += bias
            distance += 1
            if distance > len(units):
                raise SpiceCodecError("LZ dictionary reference is out of bounds")
            if length <= 0 or len(units) + length > unit_count:
                raise SpiceCodecError("LZ dictionary run exceeds the image")
            ref = len(units) - distance
            for i in range(length):
                units.append(units[ref + i])
        else:
            count = ctrl + 1
            if len(units) + count > unit_count:
                raise SpiceCodecError("LZ literal run exceeds the image")
            for _ in range(count):
                units.append(reader.take(unit_bytes) if unit_bytes else b"")
        if len(units) >= unit_count:
            break
        ctrl = reader.u8()
    if len(units) != unit_count:
        raise SpiceCodecError("LZ stream did not produce the expected pixel count")
    return units, reader.pos


def _units_to_rgba(
    units: Sequence[bytes],
    image_type: int,
    *,
    width: int,
    height: int,
    stride: int,
    top_down: bool,
    palette: Sequence[int] | None,
    alpha_units: Sequence[bytes] | None = None,
) -> bytes:
    rows: list[bytes] = []
    if image_type in _PLT_PIXELS_PER_BYTE:
        ppb = _PLT_PIXELS_PER_BYTE[image_type]
        pos = 0
        for _ in range(height):
            row = b"".join(units[pos : pos + stride])
            pos += stride
            row_out = bytearray()
            for byte in row:
                if image_type == LZ_IMAGE_TYPE_PLT1_LE:
                    indices = ((byte >> i) & 1 for i in range(8))
                elif image_type == LZ_IMAGE_TYPE_PLT1_BE:
                    indices = ((byte >> (7 - i)) & 1 for i in range(8))
                elif image_type == LZ_IMAGE_TYPE_PLT4_LE:
                    indices = (byte & 0x0F, (byte >> 4) & 0x0F)
                elif image_type == LZ_IMAGE_TYPE_PLT4_BE:
                    indices = ((byte >> 4) & 0x0F, byte & 0x0F)
                else:
                    indices = (byte,)
                for index in indices:
                    if len(row_out) >= width * 4:
                        break
                    row_out.extend(_palette_color(index, palette))
                if len(row_out) >= width * 4:
                    break
            rows.append(bytes(row_out[: width * 4]))
        del ppb  # The number of units was already validated by the caller.
    elif image_type == LZ_IMAGE_TYPE_A8:
        for row_no in range(height):
            row = units[row_no * width : (row_no + 1) * width]
            rows.append(b"".join(bytes((0, 0, 0, unit[0])) for unit in row))
    elif image_type in (LZ_IMAGE_TYPE_RGB32, LZ_IMAGE_TYPE_RGB24):
        for row_no in range(height):
            row = units[row_no * width : (row_no + 1) * width]
            rows.append(b"".join(_rgb_triplet_to_rgba(unit) for unit in row))
    elif image_type == LZ_IMAGE_TYPE_RGB16:
        for row_no in range(height):
            row = units[row_no * width : (row_no + 1) * width]
            rows.append(b"".join(_rgb16_to_rgba(unit[0], unit[1]) for unit in row))
    elif image_type == LZ_IMAGE_TYPE_RGBA:
        for row_no in range(height):
            row = units[row_no * width : (row_no + 1) * width]
            out = bytearray()
            for index, unit in enumerate(row):
                if image_type == LZ_IMAGE_TYPE_RGBA:
                    out.extend(_rgb_triplet_to_rgba(unit))
                else:
                    out.extend((0, 0, 0, 255))
                if alpha_units is not None:
                    out[-1] = alpha_units[row_no * width + index][0]
            rows.append(bytes(out))
    elif image_type == LZ_IMAGE_TYPE_XXXA:
        for row_no in range(height):
            row = units[row_no * width : (row_no + 1) * width]
            rows.append(b"".join(bytes((0, 0, 0, unit[0])) for unit in row))
    else:
        raise SpiceCodecError(f"unsupported LZ image type {image_type}")
    if not top_down:
        rows.reverse()
    return b"".join(rows)


def decode_lz(payload: bytes, *, palette: Sequence[int] | None = None) -> DecodedImage:
    """Decode the payload of a SPICE ``IMAGE_LZ_RGB``/``IMAGE_LZ_PLT``."""
    reader = _BytesReader(payload)
    if reader.u32_be() != LZ_MAGIC:
        raise SpiceCodecError("bad LZ magic")
    if reader.u32_be() != LZ_VERSION:
        raise SpiceCodecError("unsupported LZ version")
    image_type = reader.u32_be()
    width = reader.u32_be()
    height = reader.u32_be()
    stride = reader.u32_be()
    top_down = bool(reader.u32_be())
    _validate_image(width, height)
    if stride <= 0:
        raise SpiceCodecError("invalid LZ stride")

    unit_bytes = 3 if image_type in (
        LZ_IMAGE_TYPE_RGB24,
        LZ_IMAGE_TYPE_RGB32,
        LZ_IMAGE_TYPE_RGBA,
    ) else 2 if image_type == LZ_IMAGE_TYPE_RGB16 else 1
    if image_type in _PLT_PIXELS_PER_BYTE:
        # Paletted sources are compressed as bytes, not as expanded pixels.
        unit_count = stride * height
    else:
        unit_count = width * height
    units, pos = _lz_units(
        reader,
        unit_count=unit_count,
        unit_bytes=unit_bytes,
        bias=_lz_bias(image_type),
    )
    alpha_units = None
    if image_type == LZ_IMAGE_TYPE_RGBA:
        alpha_reader = _BytesReader(reader.data[pos:])
        alpha_units, alpha_used = _lz_units(
            alpha_reader,
            unit_count=width * height,
            unit_bytes=1,
            bias=3,
        )
        # ``_lz_units`` reports its offset relative to the tail reader.  Keep
        # the original stream offset and advance by that relative value; adding
        # the absolute position (or the tail reader position twice) rejects a
        # valid RGBA stream as trailing data.
        pos += alpha_used
    if pos != len(reader.data):
        raise SpiceCodecError("trailing bytes after the LZ stream")
    rgba = _units_to_rgba(
        units,
        image_type,
        width=width,
        height=height,
        stride=stride,
        top_down=top_down,
        palette=palette,
        alpha_units=alpha_units,
    )
    return DecodedImage(width, height, rgba, image_type, top_down)


class GLZDecoder:
    """Stateful GLZ decoder with the image window required by references."""

    def __init__(self, *, max_images: int = 256) -> None:
        self.max_images = max(1, int(max_images))
        self.window: dict[int, bytes] = {}
        self.order: list[int] = []
        self.images: list[DecodedImage] = []

    def clear(self) -> None:
        self.window.clear()
        self.order.clear()
        self.images.clear()

    def decode(self, payload: bytes, *, palette: Sequence[int] | None = None) -> DecodedImage:
        reader = _BytesReader(payload)
        if reader.u32_be() != LZ_MAGIC:
            raise SpiceCodecError("bad GLZ magic")
        if reader.u32_be() != LZ_VERSION:
            raise SpiceCodecError("unsupported GLZ version")
        type_and_direction = reader.u8()
        image_type = type_and_direction & 0x0F
        top_down = bool(type_and_direction >> 4)
        width = reader.u32_be()
        height = reader.u32_be()
        stride = reader.u32_be()
        image_id = reader.u64_be()
        reader.u32_be()  # win_head_dist
        _validate_image(width, height)
        if image_type not in _PLT_PIXELS_PER_BYTE and image_type not in (
            LZ_IMAGE_TYPE_RGB16,
            LZ_IMAGE_TYPE_RGB24,
            LZ_IMAGE_TYPE_RGB32,
            LZ_IMAGE_TYPE_RGBA,
        ):
            raise SpiceCodecError(f"unsupported GLZ source type {image_type}")
        if image_type in _PLT_PIXELS_PER_BYTE:
            unit_count = stride * height
        else:
            unit_count = width * height
        rgba, pos = self._decode_rgb_stream(
            reader,
            image_type=image_type,
            width=width,
            height=height,
            stride=stride,
            top_down=top_down,
            unit_count=unit_count,
            image_id=image_id,
            palette=palette,
        )
        if image_type == LZ_IMAGE_TYPE_RGBA:
            alpha_reader = _BytesReader(reader.data[pos:])
            alpha_pixels, alpha_used = self._decode_alpha_stream(
                alpha_reader,
                width=width,
                height=height,
                image_id=image_id,
                unit_count=unit_count,
            )
            pos += alpha_used
            rgba = bytearray(rgba)
            for index in range(min(width * height, len(alpha_pixels))):
                rgba[index * 4 + 3] = alpha_pixels[index]
            rgba = bytes(rgba)
        if pos != len(reader.data):
            raise SpiceCodecError("trailing bytes after the GLZ stream")
        decoded = DecodedImage(width, height, rgba, image_type, top_down)
        self.window[image_id] = rgba
        self.order.append(image_id)
        self.images.append(decoded)
        while len(self.order) > self.max_images:
            old = self.order.pop(0)
            self.window.pop(old, None)
        return decoded

    def _decode_rgb_stream(
        self,
        reader: _BytesReader,
        *,
        image_type: int,
        width: int,
        height: int,
        stride: int,
        top_down: bool,
        unit_count: int,
        image_id: int,
        palette: Sequence[int] | None,
    ) -> tuple[bytes, int]:
        pixels, consumed = _glz_tokens(
            reader,
            unit_count=unit_count,
            image_id=image_id,
            window=self.window,
            mode="rgb",
            image_type=image_type,
            output_width=width,
            output_height=height,
            palette=palette,
        )
        rows: list[bytes] = []
        if image_type in _PLT_PIXELS_PER_BYTE:
            for row_no in range(height):
                row = pixels[row_no * stride : (row_no + 1) * stride]
                out = bytearray()
                for byte in row:
                    if image_type == LZ_IMAGE_TYPE_PLT1_LE:
                        indices = ((byte >> i) & 1 for i in range(8))
                    elif image_type == LZ_IMAGE_TYPE_PLT1_BE:
                        indices = ((byte >> (7 - i)) & 1 for i in range(8))
                    elif image_type == LZ_IMAGE_TYPE_PLT4_LE:
                        indices = (byte & 0x0F, (byte >> 4) & 0x0F)
                    elif image_type == LZ_IMAGE_TYPE_PLT4_BE:
                        indices = ((byte >> 4) & 0x0F, byte & 0x0F)
                    else:
                        indices = (byte,)
                    for index in indices:
                        if len(out) >= width * 4:
                            break
                        out.extend(_palette_color(index, palette))
                    if len(out) >= width * 4:
                        break
                rows.append(bytes(out[: width * 4]))
        elif image_type == LZ_IMAGE_TYPE_RGB16:
            for row_no in range(height):
                row = pixels[row_no * width * 2 : (row_no + 1) * width * 2]
                rows.append(b"".join(
                    _rgb16_to_rgba(row[i], row[i + 1])
                    for i in range(0, len(row), 2)
                ))
        elif image_type in (LZ_IMAGE_TYPE_RGB24, LZ_IMAGE_TYPE_RGB32, LZ_IMAGE_TYPE_RGBA):
            for row_no in range(height):
                row = pixels[row_no * width * 3 : (row_no + 1) * width * 3]
                rows.append(b"".join(
                    _rgb_triplet_to_rgba(row[i : i + 3])
                    for i in range(0, len(row), 3)
                ))
        else:
            raise SpiceCodecError(f"unsupported GLZ image type {image_type}")
        if not top_down:
            rows.reverse()
        return b"".join(rows), consumed

    def _decode_alpha_stream(
        self,
        reader: _BytesReader,
        *,
        width: int,
        height: int,
        image_id: int,
        unit_count: int,
    ) -> tuple[bytes, int]:
        alpha, consumed = _glz_tokens(
            reader,
            unit_count=unit_count,
            image_id=image_id,
            window=self.window,
            mode="alpha",
            image_type=LZ_IMAGE_TYPE_RGBA,
            output_width=width,
            output_height=height,
            palette=None,
        )
        return alpha, consumed


def _glz_tokens(
    reader: _BytesReader,
    *,
    unit_count: int,
    image_id: int,
    window: dict[int, bytes],
    mode: str,
    image_type: int,
    output_width: int,
    output_height: int,
    palette: Sequence[int] | None,
) -> tuple[bytes, int]:
    """Decode GLZ tokens into either RGB triplets or alpha bytes.

    ``unit_count`` is the number of *compressed symbols* (bytes for paletted
    sources, pixels for RGB/RGBA sources).  The caller converts the returned
    byte string to RGBA.
    """
    if unit_count <= 0:
        raise SpiceCodecError("GLZ stream has no output units")
    out = bytearray()
    pixels: list[bytes] = []
    ctrl = reader.u8()
    ppb = _PLT_PIXELS_PER_BYTE.get(image_type, 1) if mode == "rgb" else 1
    scale = ppb if image_type in (LZ_IMAGE_TYPE_PLT1_LE, LZ_IMAGE_TYPE_PLT1_BE, LZ_IMAGE_TYPE_PLT4_LE, LZ_IMAGE_TYPE_PLT4_BE) else 1

    def emit_literal() -> None:
        if mode == "alpha":
            out.append(reader.u8())
            return
        if image_type == LZ_IMAGE_TYPE_RGB16:
            out.extend(reader.take(2))
        elif image_type in (LZ_IMAGE_TYPE_RGB24, LZ_IMAGE_TYPE_RGB32, LZ_IMAGE_TYPE_RGBA):
            out.extend(reader.take(3))
        elif image_type in _PLT_PIXELS_PER_BYTE:
            out.append(reader.u8())
        else:
            raise SpiceCodecError(f"unsupported GLZ source type {image_type}")

    while True:
        if ctrl >= 32:
            length = ctrl >> 5
            pixel_flag = (ctrl >> 4) & 1
            pixel_offset = ctrl & 0x0F
            image_flag = 0
            image_distance = 0
            if length == 7:
                while True:
                    code = reader.u8()
                    length += code
                    if code != 255:
                        break
            code = reader.u8()
            pixel_offset += code << 4
            code = reader.u8()
            image_flag = (code >> 6) & 3
            if not pixel_flag:
                image_distance = code & 0x3F
                for i in range(image_flag):
                    image_distance += reader.u8() << (6 + 8 * i)
            else:
                pixel_flag = (code >> 5) & 1
                pixel_offset += (code & 0x1F) << 12
                for i in range(image_flag):
                    image_distance += reader.u8() << (8 * i)
                if pixel_flag:
                    pixel_offset += reader.u8() << 17
            if mode == "alpha":
                length += 2
            elif image_type == LZ_IMAGE_TYPE_RGB16:
                length += 1
            elif image_type in _PLT_PIXELS_PER_BYTE:
                length += 2
            if not image_distance:
                pixel_offset += 1
            pixel_offset *= scale
            length *= scale
            if image_distance:
                source = window.get(image_id - image_distance)
                if source is None:
                    raise SpiceCodecError("GLZ window image is missing")
                if mode == "alpha":
                    if pixel_offset + length > len(source) // 4:
                        raise SpiceCodecError("GLZ alpha window reference is out of bounds")
                    for index in range(length):
                        out.append(source[(pixel_offset + index) * 4 + 3])
                else:
                    if pixel_offset + length > len(source) // 4:
                        raise SpiceCodecError("GLZ window reference is out of bounds")
                    for index in range(length):
                        start = (pixel_offset + index) * 4
                        rgba = source[start : start + 4]
                        out.extend((rgba[2], rgba[1], rgba[0]))
            else:
                if mode == "alpha":
                    current_pixels = len(out)
                    ref = current_pixels - pixel_offset
                    if ref < 0 or ref + length > current_pixels:
                        raise SpiceCodecError("GLZ alpha reference is out of bounds")
                    for index in range(length):
                        out.append(out[ref + index])
                else:
                    symbol_bytes = 2 if image_type == LZ_IMAGE_TYPE_RGB16 else 3 if image_type in (
                        LZ_IMAGE_TYPE_RGB24, LZ_IMAGE_TYPE_RGB32, LZ_IMAGE_TYPE_RGBA
                    ) else 1
                    current_units = len(out) // symbol_bytes
                    ref = current_units - pixel_offset
                    if ref < 0 or ref + length > current_units:
                        raise SpiceCodecError("GLZ same-image reference is out of bounds")
                    for index in range(length):
                        start = (ref + index) * symbol_bytes
                        out.extend(out[start : start + symbol_bytes])
        else:
            count = ctrl + 1
            for _ in range(count):
                emit_literal()
        produced = len(out) if mode == "alpha" else len(out) // (
            2 if image_type == LZ_IMAGE_TYPE_RGB16 else 3 if image_type in (
                LZ_IMAGE_TYPE_RGB24, LZ_IMAGE_TYPE_RGB32, LZ_IMAGE_TYPE_RGBA
            ) else 1
        )
        expected = unit_count
        if produced >= expected:
            if produced != expected:
                raise SpiceCodecError("GLZ stream over-produced pixels")
            break
        ctrl = reader.u8()
    return bytes(out), reader.pos


def decode_glz(
    payload: bytes,
    *,
    palette: Sequence[int] | None = None,
    decoder: GLZDecoder | None = None,
) -> DecodedImage:
    return (decoder or GLZDecoder()).decode(payload, palette=palette)


def decode_zlib_glz(
    payload: bytes,
    *,
    decoder: GLZDecoder | None = None,
    palette: Sequence[int] | None = None,
) -> DecodedImage:
    try:
        decompressed = zlib.decompress(payload)
    except zlib.error as exc:
        raise SpiceCodecError(f"bad zlib GLZ payload: {exc}") from exc
    return decode_glz(decompressed, palette=palette, decoder=decoder)


def _native_library_path() -> Path | None:
    env = os.environ.get("YD_SPICE_CODEC_LIBRARY")
    candidates = []
    if env:
        candidates.append(Path(env))
    here = Path(__file__).resolve().parent
    candidates.extend(
        [
            here / "native" / "libspicecodec.so",
            here / "native" / "libspicecodec.dylib",
        ]
    )
    for path in candidates:
        if path.is_file():
            return path
    return None


class _NativeQuic:
    _instance: "_NativeQuic | None" = None

    def __init__(self) -> None:
        path = _native_library_path()
        if path is None:
            raise SpiceCodecError(
                "QUIC decoder helper is unavailable; set YD_SPICE_CODEC_LIBRARY"
            )
        try:
            self.lib = ctypes.CDLL(str(path))
        except OSError as exc:
            raise SpiceCodecError(f"unable to load QUIC decoder helper: {exc}") from exc
        fn = self.lib.codec_quic_decode
        fn.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_int),
        ]
        fn.restype = ctypes.c_int
        self.fn = fn

    @classmethod
    def get(cls) -> "_NativeQuic":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance


def decode_quic(payload: bytes) -> DecodedImage:
    words = (len(payload) + 3) // 4
    if words <= 0:
        raise SpiceCodecError("empty QUIC payload")
    padded = payload + b"\0" * (words * 4 - len(payload))
    source = ctypes.create_string_buffer(padded)
    capacity = min(max(64, 64 * 1024 * 1024), max(64, len(payload) * 64))
    # The native helper reports the required size only after parsing the QUIC
    # header.  A bounded retry avoids allocating memory based on untrusted
    # image dimensions.
    for _ in range(2):
        out = ctypes.create_string_buffer(capacity)
        values = [ctypes.c_int() for _ in range(5)]
        rc = _NativeQuic.get().fn(
            source,
            words,
            out,
            capacity,
            *[ctypes.byref(value) for value in values],
        )
        if rc == -5 and capacity < 256 * 1024 * 1024:
            capacity = min(256 * 1024 * 1024, capacity * 4)
            continue
        if rc != 0:
            raise SpiceCodecError(f"QUIC decoder failed with code {rc}")
        source_type, width, height, _stride, length = [value.value for value in values]
        _validate_image(width, height)
        raw = out.raw[:length]
        rgba = _quic_to_rgba(raw, source_type, width, height)
        return DecodedImage(width, height, rgba, source_type, True)
    raise SpiceCodecError("QUIC output buffer exceeded the safety limit")


def _quic_to_rgba(raw: bytes, source_type: int, width: int, height: int) -> bytes:
    rows: list[bytes] = []
    if source_type == QUIC_IMAGE_TYPE_RGBA:
        if len(raw) < width * height * 4:
            raise SpiceCodecError("QUIC RGBA output is truncated")
        for row_no in range(height):
            row = raw[row_no * width * 4 : (row_no + 1) * width * 4]
            out = bytearray()
            for index in range(width):
                b, g, r, a = row[index * 4 : index * 4 + 4]
                out.extend((r, g, b, a))
            rows.append(bytes(out))
    elif source_type == QUIC_IMAGE_TYPE_RGB32:
        if len(raw) < width * height * 4:
            raise SpiceCodecError("QUIC RGB32 output is truncated")
        for row_no in range(height):
            row = raw[row_no * width * 4 : (row_no + 1) * width * 4]
            rows.append(b"".join(_rgb_triplet_to_rgba(row[i : i + 3]) for i in range(0, len(row), 4)))
    elif source_type == QUIC_IMAGE_TYPE_RGB24:
        if len(raw) < width * height * 3:
            raise SpiceCodecError("QUIC RGB24 output is truncated")
        for row_no in range(height):
            row = raw[row_no * width * 3 : (row_no + 1) * width * 3]
            rows.append(b"".join(_rgb_triplet_to_rgba(row[i : i + 3]) for i in range(0, len(row), 3)))
    elif source_type == QUIC_IMAGE_TYPE_RGB16:
        if len(raw) < width * height * 2:
            raise SpiceCodecError("QUIC RGB16 output is truncated")
        for row_no in range(height):
            row = raw[row_no * width * 2 : (row_no + 1) * width * 2]
            rows.append(b"".join(_rgb16_to_rgba(row[i], row[i + 1]) for i in range(0, len(row), 2)))
    elif source_type == QUIC_IMAGE_TYPE_GRAY:
        if len(raw) < width * height:
            raise SpiceCodecError("QUIC grayscale output is truncated")
        for row_no in range(height):
            row = raw[row_no * width : (row_no + 1) * width]
            rows.append(b"".join(bytes((v, v, v, 255)) for v in row))
    else:
        raise SpiceCodecError(f"unsupported QUIC image type {source_type}")
    return b"".join(rows)

