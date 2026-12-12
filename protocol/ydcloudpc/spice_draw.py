"""SPICE standard display draw parser and software renderer.

The CMSS desktop stream normally uses the vendor stream-surface path.  The
standard display channel is still part of both shipped clients and is useful
when a server selects non-stream rendering.  This module translates the wire
layouts from spice-common's ``spice.proto`` into Pillow surfaces.  Pointer
fields are 32-bit offsets from the beginning of the message body, exactly as
the generated SPICE demarshallers consume them.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from . import spice_codecs


IMAGE_BITMAP = 0
IMAGE_QUIC = 1
IMAGE_LZ_PLT = 100
IMAGE_LZ_RGB = 101
IMAGE_GLZ_RGB = 102
IMAGE_FROM_CACHE = 103
IMAGE_SURFACE = 104
IMAGE_JPEG = 105
IMAGE_FROM_CACHE_LOSSLESS = 106
IMAGE_ZLIB_GLZ_RGB = 107
IMAGE_JPEG_ALPHA = 108

IMAGE_FLAG_CACHE_ME = 1
IMAGE_FLAG_CACHE_REPLACE_ME = 4
BITMAP_FLAG_PAL_FROM_CACHE = 2
BITMAP_FLAG_TOP_DOWN = 4
MASK_FLAG_INVERS = 1
CLIP_RECTS = 1
BRUSH_NONE = 0
BRUSH_SOLID = 1
BRUSH_PATTERN = 2

SURFACE_FMT_32_XRGB = 32
SURFACE_FMT_16_565 = 80
SURFACE_FMT_32_ARGB = 96

ALPHA_FLAG_DEST_HAS_ALPHA = 1 << 0
ALPHA_FLAG_SRC_SURFACE_HAS_ALPHA = 1 << 1
PIXMAN_OP_OVER = 3

ROPD_INVERS_SRC = 1 << 0
ROPD_INVERS_BRUSH = 1 << 1
ROPD_INVERS_DEST = 1 << 2
ROPD_OP_PUT = 1 << 3
ROPD_OP_OR = 1 << 4
ROPD_OP_AND = 1 << 5
ROPD_OP_XOR = 1 << 6
ROPD_OP_BLACKNESS = 1 << 7
ROPD_OP_WHITENESS = 1 << 8
ROPD_OP_INVERS = 1 << 9
ROPD_INVERS_RES = 1 << 10

# Operand identities used by spice-common's ropd_descriptor_to_rop().  A
# descriptor names its inversion bits by semantic role, not by the two values
# passed to the final binary raster operation.
ROPD_INPUT_SRC = 0
ROPD_INPUT_BRUSH = 1
ROPD_INPUT_DEST = 2

# The 16 canonical binary raster operations selected by a ROPD descriptor.
ROP_COPY = "copy"
ROP_COPY_INVERTED = "copy_inverted"
ROP_OR = "or"
ROP_AND = "and"
ROP_XOR = "xor"
ROP_NAND = "nand"
ROP_NOR = "nor"
ROP_EQUIV = "equiv"
ROP_AND_REVERSE = "and_reverse"
ROP_OR_REVERSE = "or_reverse"
ROP_AND_INVERTED = "and_inverted"
ROP_OR_INVERTED = "or_inverted"
ROP_CLEAR = "clear"
ROP_SET = "set"
ROP_INVERT = "invert"
ROP_NOOP = "noop"

COMPOSITE_OP_MASK = 0xFF
COMPOSITE_SRC_FILTER_SHIFT = 8
COMPOSITE_SRC_FILTER_MASK = 0x7
COMPOSITE_MASK_FILTER_SHIFT = 11
COMPOSITE_MASK_FILTER_MASK = 0x7
COMPOSITE_SRC_REPEAT_SHIFT = 14
COMPOSITE_SRC_REPEAT_MASK = 0x3
COMPOSITE_MASK_REPEAT_SHIFT = 16
COMPOSITE_MASK_REPEAT_MASK = 0x3
COMPOSITE_COMPONENT_ALPHA = 1 << 18
COMPOSITE_HAS_MASK = 1 << 19
COMPOSITE_HAS_SRC_TRANSFORM = 1 << 20
COMPOSITE_HAS_MASK_TRANSFORM = 1 << 21
COMPOSITE_SOURCE_OPAQUE = 1 << 22
COMPOSITE_MASK_OPAQUE = 1 << 23
COMPOSITE_DEST_OPAQUE = 1 << 24

PIXMAN_REPEAT_NONE = 0
PIXMAN_REPEAT_NORMAL = 1
PIXMAN_REPEAT_PAD = 2
PIXMAN_REPEAT_REFLECT = 3


class DisplayDrawError(ValueError):
    pass


@dataclass(frozen=True)
class Rect:
    left: int
    top: int
    right: int
    bottom: int

    @property
    def width(self) -> int:
        return max(0, self.right - self.left)

    @property
    def height(self) -> int:
        return max(0, self.bottom - self.top)

    def intersect(self, other: "Rect") -> "Rect":
        return Rect(
            max(self.left, other.left),
            max(self.top, other.top),
            min(self.right, other.right),
            min(self.bottom, other.bottom),
        )

    def normalized(self) -> "Rect":
        return Rect(min(self.left, self.right), min(self.top, self.bottom), max(self.left, self.right), max(self.top, self.bottom))


@dataclass
class WireImage:
    offset: int
    id: int
    type: int
    flags: int
    width: int
    height: int
    payload_offset: int
    payload_size: int
    format: int = 0
    bitmap_flags: int = 0
    stride: int = 0
    jpeg_size: int = 0
    palette: list[tuple[int, int, int, int]] | None = None
    palette_id: int = 0


@dataclass
class RenderClip:
    type: int = 0
    rects: tuple[Rect, ...] = ()


@dataclass
class DisplayBase:
    surface_id: int
    box: Rect
    clip: RenderClip


@dataclass
class Surface:
    surface_id: int
    width: int
    height: int
    image: Any
    format: int = SURFACE_FMT_32_XRGB


class _Reader:
    def __init__(self, body: bytes):
        self.body = bytes(body or b"")
        self.pos = 0

    def need(self, count: int) -> None:
        if count < 0 or self.pos + count > len(self.body):
            raise DisplayDrawError(f"display draw truncated at {self.pos}, need {count}, have {len(self.body)-self.pos}")

    def u8(self) -> int:
        self.need(1)
        value = self.body[self.pos]
        self.pos += 1
        return value

    def u16(self) -> int:
        self.need(2)
        value = struct.unpack_from("<H", self.body, self.pos)[0]
        self.pos += 2
        return int(value)

    def u32(self) -> int:
        self.need(4)
        value = struct.unpack_from("<I", self.body, self.pos)[0]
        self.pos += 4
        return int(value)

    def i32(self) -> int:
        self.need(4)
        value = struct.unpack_from("<i", self.body, self.pos)[0]
        self.pos += 4
        return int(value)

    def u64(self) -> int:
        self.need(8)
        value = struct.unpack_from("<Q", self.body, self.pos)[0]
        self.pos += 8
        return int(value)


def _read_rect(reader: _Reader) -> Rect:
    # SpiceRect is emitted in top,left,bottom,right order by spice-common.
    top, left, bottom, right = reader.i32(), reader.i32(), reader.i32(), reader.i32()
    return Rect(left, top, right, bottom).normalized()


def _read_clip(reader: _Reader) -> RenderClip:
    clip_type = reader.u8()
    if clip_type != CLIP_RECTS:
        return RenderClip(type=clip_type)
    count = reader.u32()
    if count > 65535:
        raise DisplayDrawError(f"unreasonable clip rectangle count {count}")
    rects = tuple(_read_rect(reader) for _ in range(count))
    return RenderClip(type=clip_type, rects=rects)


def _read_base(reader: _Reader) -> DisplayBase:
    return DisplayBase(surface_id=reader.u32(), box=_read_rect(reader), clip=_read_clip(reader))


def _palette_entries(
    body: bytes, offset: int
) -> tuple[int, list[tuple[int, int, int, int]]]:
    if offset <= 0 or offset + 10 > len(body):
        raise DisplayDrawError("invalid palette pointer")
    unique, count = struct.unpack_from("<QH", body, offset)
    pos = offset + 10
    if pos + count * 4 > len(body):
        raise DisplayDrawError("palette entries truncated")
    colors = []
    for i in range(count):
        value = struct.unpack_from("<I", body, pos + i * 4)[0]
        colors.append(((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF, 0xFF))
    return int(unique), colors


def _palette(body: bytes, offset: int) -> list[tuple[int, int, int, int]]:
    return _palette_entries(body, offset)[1]


def read_image(body: bytes, offset: int) -> WireImage:
    if offset <= 0 or offset + 18 > len(body):
        raise DisplayDrawError("invalid image pointer")
    image_id, image_type, flags, width, height = struct.unpack_from("<QBBII", body, offset)
    pos = offset + 18
    fmt = flags_bm = stride = 0
    jpeg_size = 0
    palette: list[tuple[int, int, int, int]] | None = None
    palette_id = 0
    if image_type == IMAGE_BITMAP:
        if pos + 14 > len(body):
            raise DisplayDrawError("bitmap header truncated")
        fmt, flags_bm, _x, _y, stride = struct.unpack_from("<BBIII", body, pos)
        pos += 14
        if flags_bm & BITMAP_FLAG_PAL_FROM_CACHE:
            if pos + 8 > len(body):
                raise DisplayDrawError("bitmap palette id truncated")
            palette_id = int(struct.unpack_from("<Q", body, pos)[0])
            pos += 8
        else:
            if pos + 4 > len(body):
                raise DisplayDrawError("bitmap palette pointer truncated")
            palette_offset = struct.unpack_from("<I", body, pos)[0]
            pos += 4
            if palette_offset:
                palette_id, palette = _palette_entries(body, palette_offset)
        payload_size = int(stride) * int(height)
        payload_offset = pos
    elif image_type in (IMAGE_QUIC, IMAGE_LZ_RGB, IMAGE_GLZ_RGB, IMAGE_JPEG):
        if pos + 4 > len(body):
            raise DisplayDrawError("image payload header truncated")
        payload_size = struct.unpack_from("<I", body, pos)[0]
        payload_offset = pos + 4
    elif image_type == IMAGE_LZ_PLT:
        if pos + 5 > len(body):
            raise DisplayDrawError("lz palette header truncated")
        flags_bm, payload_size = struct.unpack_from("<BI", body, pos)
        pos += 5
        if flags_bm & BITMAP_FLAG_PAL_FROM_CACHE:
            if pos + 8 > len(body):
                raise DisplayDrawError("lz palette id truncated")
            palette_id = int(struct.unpack_from("<Q", body, pos)[0])
            pos += 8
        else:
            palette_offset = struct.unpack_from("<I", body, pos)[0]
            pos += 4
            if palette_offset:
                palette_id, palette = _palette_entries(body, palette_offset)
        payload_offset = pos
    elif image_type == IMAGE_ZLIB_GLZ_RGB:
        if pos + 8 > len(body):
            raise DisplayDrawError("zlib-glz header truncated")
        _glz_size, payload_size = struct.unpack_from("<II", body, pos)
        payload_offset = pos + 8
    elif image_type == IMAGE_JPEG_ALPHA:
        if pos + 9 > len(body):
            raise DisplayDrawError("jpeg-alpha header truncated")
        flags_bm, jpeg_size, payload_size = struct.unpack_from("<BII", body, pos)
        payload_offset = pos + 9
    elif image_type == IMAGE_SURFACE:
        if pos + 4 > len(body):
            raise DisplayDrawError("surface image truncated")
        payload_size = 4
        payload_offset = pos
    elif image_type in (IMAGE_FROM_CACHE, IMAGE_FROM_CACHE_LOSSLESS):
        payload_size = 0
        payload_offset = pos
    else:
        raise DisplayDrawError(f"unsupported image type {image_type}")
    if payload_offset + payload_size > len(body):
        raise DisplayDrawError("image payload truncated")
    return WireImage(
        offset=offset,
        id=int(image_id),
        type=int(image_type),
        flags=int(flags),
        width=int(width),
        height=int(height),
        payload_offset=payload_offset,
        payload_size=int(payload_size),
        format=int(fmt),
        bitmap_flags=int(flags_bm),
        stride=int(stride),
        jpeg_size=int(jpeg_size),
        palette=palette,
        palette_id=int(palette_id),
    )


def _qx_mask(reader: _Reader) -> tuple[int, int, int, int]:
    flags = reader.u8()
    x, y = reader.i32(), reader.i32()
    bitmap = reader.u32()
    return flags, x, y, bitmap


def _brush(reader: _Reader) -> dict[str, Any]:
    kind = reader.u8()
    if kind == BRUSH_SOLID:
        return {"type": kind, "color": reader.u32()}
    if kind == BRUSH_PATTERN:
        return {"type": kind, "image_offset": reader.u32(), "x": reader.i32(), "y": reader.i32()}
    return {"type": kind}


def _line_attr(reader: _Reader) -> dict[str, Any]:
    flags = reader.u8()
    style_nseg = 0
    style: list[int] = []
    if flags & 0x08:  # SPICE_LINE_FLAGS_STYLED
        style_nseg = reader.u8()
        if style_nseg > 64:
            raise DisplayDrawError("unreasonable dashed line segment count")
        for _ in range(style_nseg):
            style.append(reader.i32())
    return {"flags": flags, "style_nseg": style_nseg, "style": style}


def _path_summary(body: bytes, offset: int) -> dict[str, Any]:
    if offset <= 0 or offset + 4 > len(body):
        raise DisplayDrawError("invalid path pointer")
    count = struct.unpack_from("<I", body, offset)[0]
    if count > 65535:
        raise DisplayDrawError("unreasonable path segment count")
    pos = offset + 4
    segments = []
    for _ in range(count):
        if pos + 8 > len(body):
            raise DisplayDrawError("path segment truncated")
        flags, points_count = struct.unpack_from("<II", body, pos)
        pos += 8
        if points_count > 65535 or pos + points_count * 8 > len(body):
            raise DisplayDrawError("path points truncated")
        points = [struct.unpack_from("<ii", body, pos + i * 8) for i in range(points_count)]
        pos += points_count * 8
        segments.append({"flags": int(flags), "points": points})
    return {"offset": int(offset), "segments": segments, "wire_end": pos}


def _string_summary(body: bytes, offset: int) -> dict[str, Any]:
    if offset <= 0 or offset + 3 > len(body):
        raise DisplayDrawError("invalid string pointer")
    length, flags = struct.unpack_from("<HB", body, offset)
    if length > 65535:
        raise DisplayDrawError("unreasonable string glyph count")
    pos = offset + 3
    glyphs = []
    for _ in range(length):
        if pos + 20 > len(body):
            raise DisplayDrawError("raster glyph header truncated")
        rx, ry, gx, gy = struct.unpack_from("<iiii", body, pos)
        width, height = struct.unpack_from("<HH", body, pos + 16)
        pos += 20
        if flags & 0x01:
            row_bytes = (width + 7) // 8
        elif flags & 0x02:
            row_bytes = (4 * width + 7) // 8
        elif flags & 0x04:
            row_bytes = width
        else:
            raise DisplayDrawError("raster string has no A1/A4/A8 format")
        size = row_bytes * height
        if pos + size > len(body):
            raise DisplayDrawError("raster glyph data truncated")
        glyphs.append(
            {
                "render": (rx, ry),
                "origin": (gx, gy),
                "width": width,
                "height": height,
                "data": bytes(body[pos : pos + size]),
            }
        )
        pos += size
        pos = (pos + 3) & ~3
    return {"offset": int(offset), "length": length, "flags": flags, "glyphs": glyphs, "wire_end": pos}


def _hsl_luminosity(rgb: tuple[float, float, float]) -> float:
    return 0.30 * rgb[0] + 0.59 * rgb[1] + 0.11 * rgb[2]


def _hsl_clip_color(rgb: tuple[float, float, float]) -> tuple[float, float, float]:
    """Clip an RGB colour along the luminosity axis, as used by PDF HSL modes."""
    lum = _hsl_luminosity(rgb)
    low, high = min(rgb), max(rgb)
    out = list(rgb)
    if low < 0.0:
        delta = lum - low
        if delta > 0.0:
            out = [lum + (channel - lum) * lum / delta for channel in out]
    if high > 1.0:
        delta = high - lum
        if delta > 0.0:
            out = [lum + (channel - lum) * (1.0 - lum) / delta for channel in out]
    return tuple(min(1.0, max(0.0, channel)) for channel in out)


def _hsl_set_luminosity(
    rgb: tuple[float, float, float], luminosity: float
) -> tuple[float, float, float]:
    delta = luminosity - _hsl_luminosity(rgb)
    return _hsl_clip_color(tuple(channel + delta for channel in rgb))


def _hsl_saturation(rgb: tuple[float, float, float]) -> float:
    return max(rgb) - min(rgb)


def _hsl_set_saturation(
    rgb: tuple[float, float, float], saturation: float
) -> tuple[float, float, float]:
    low = min(rgb)
    high = max(rgb)
    if high <= low:
        return (0.0, 0.0, 0.0)
    order = sorted(range(3), key=lambda index: rgb[index])
    middle = sum(rgb) - low - high
    middle = (middle - low) * max(0.0, min(1.0, saturation)) / (high - low)
    out = [0.0, 0.0, 0.0]
    out[order[0]] = 0.0
    out[order[1]] = middle
    out[order[2]] = max(0.0, min(1.0, saturation))
    return tuple(out)


def _hsl_blend_pixel(
    code: int, dest_rgb: tuple[int, int, int], src_rgb: tuple[int, int, int]
) -> tuple[int, int, int]:
    """Evaluate one of pixman's four PDF HSL blend modes for an sRGB pixel."""
    dst = tuple(channel / 255.0 for channel in dest_rgb)
    src = tuple(channel / 255.0 for channel in src_rgb)
    if code == 0x3B:  # HSL_HUE
        blended = _hsl_set_luminosity(
            _hsl_set_saturation(src, _hsl_saturation(dst)),
            _hsl_luminosity(dst),
        )
    elif code == 0x3C:  # HSL_SATURATION
        blended = _hsl_set_luminosity(
            _hsl_set_saturation(dst, _hsl_saturation(src)),
            _hsl_luminosity(dst),
        )
    elif code == 0x3D:  # HSL_COLOR
        blended = _hsl_set_luminosity(src, _hsl_luminosity(dst))
    elif code == 0x3E:  # HSL_LUMINOSITY
        blended = _hsl_set_luminosity(dst, _hsl_luminosity(src))
    else:
        blended = src
    return tuple(max(0, min(255, int(round(channel * 255.0)))) for channel in blended)


def parse_draw(message_type: int, body: bytes) -> dict[str, Any]:
    """Parse draw/copy/cache-independent display command semantics."""
    reader = _Reader(body)
    base = _read_base(reader)
    operation = int(message_type)
    out: dict[str, Any] = {"type": operation, "base": base}
    if operation == 302:  # fill
        out["brush"] = _brush(reader)
        out["rop"] = reader.u16()
        mask_flags, mask_x, mask_y, mask_image = _qx_mask(reader)
        out["mask"] = {"flags": mask_flags, "x": mask_x, "y": mask_y, "image_offset": mask_image}
    elif operation in (304, 305):  # copy / blend
        out["src_offset"] = reader.u32()
        out["src_area"] = _read_rect(reader)
        out["rop"] = reader.u16()
        out["scale_mode"] = reader.u8()
        mask_flags, mask_x, mask_y, mask_image = _qx_mask(reader)
        out["mask"] = {"flags": mask_flags, "x": mask_x, "y": mask_y, "image_offset": mask_image}
    elif operation == 303:  # opaque
        out["src_offset"] = reader.u32()
        out["src_area"] = _read_rect(reader)
        out["brush"] = _brush(reader)
        out["rop"] = reader.u16()
        out["scale_mode"] = reader.u8()
        mask_flags, mask_x, mask_y, mask_image = _qx_mask(reader)
        out["mask"] = {"flags": mask_flags, "x": mask_x, "y": mask_y, "image_offset": mask_image}
    elif operation in (306, 307, 308):  # blackness / whiteness / invers
        mask_flags, mask_x, mask_y, mask_image = _qx_mask(reader)
        out["mask"] = {"flags": mask_flags, "x": mask_x, "y": mask_y, "image_offset": mask_image}
    elif operation == 309:  # rop3
        out["src_offset"] = reader.u32()
        out["src_area"] = _read_rect(reader)
        out["brush"] = _brush(reader)
        out["rop3"] = reader.u8()
        out["scale_mode"] = reader.u8()
        mask_flags, mask_x, mask_y, mask_image = _qx_mask(reader)
        out["mask"] = {"flags": mask_flags, "x": mask_x, "y": mask_y, "image_offset": mask_image}
    elif operation == 310:  # stroke
        path_offset = reader.u32()
        out["path"] = _path_summary(reader.body, path_offset)
        out["line_attr"] = _line_attr(reader)
        out["brush"] = _brush(reader)
        out["fore_mode"] = reader.u16()
        out["back_mode"] = reader.u16()
    elif operation == 311:  # text
        out["string_offset"] = reader.u32()
        out["string"] = _string_summary(reader.body, int(out["string_offset"]))
        out["back_area"] = _read_rect(reader)
        out["fore_brush"] = _brush(reader)
        out["back_brush"] = _brush(reader)
        out["fore_mode"] = reader.u16()
        out["back_mode"] = reader.u16()
    elif operation == 312:  # transparent
        out["src_offset"] = reader.u32()
        out["src_area"] = _read_rect(reader)
        out["src_color"] = reader.u32()
        out["true_color"] = reader.u32()
    elif operation == 313:  # alpha blend
        out["alpha_flags"] = reader.u16()
        out["alpha"] = reader.u8()
        out["src_offset"] = reader.u32()
        out["src_area"] = _read_rect(reader)
    elif operation == 318:  # composite
        flags = reader.u32()
        src_offset = reader.u32()
        out["composite_flags"] = flags
        out["src_offset"] = src_offset
        if flags & 0x80000:
            out["mask_offset"] = reader.u32()
        if flags & 0x100000:
            # SpiceTransform fields are 16.16 fixed-point values carried as
            # uint32 on the wire.  Negative translations use two's complement
            # and must be interpreted as signed values by the renderer.
            out["src_transform"] = struct.unpack_from("<6i", reader.body, reader.pos)
            reader.pos += 24
        if flags & 0x200000:
            out["mask_transform"] = struct.unpack_from("<6i", reader.body, reader.pos)
            reader.pos += 24
        out["src_origin"] = struct.unpack_from("<hh", reader.body, reader.pos)
        reader.pos += 4
        out["mask_origin"] = struct.unpack_from("<hh", reader.body, reader.pos)
        reader.pos += 4
    else:
        raise DisplayDrawError(f"unsupported standard draw message {operation}")
    out["trailing_fixed"] = bytes(reader.body[reader.pos :])
    return out


class DisplayRenderer:
    """Small software backend for standard display messages.

    Compressed images are decoded through the pure-Python LZ/GLZ paths or the
    small QUIC helper; Pillow is used only for pixel composition and JPEG
    colour payloads.  Unsupported image types still fail explicitly rather
    than silently drawing a blank frame.  The stream decoder remains the
    preferred path when the server advertises stream surfaces.
    """

    def __init__(self) -> None:
        from PIL import Image, ImageDraw

        self.Image = Image
        self.surfaces: dict[int, Surface] = {}
        self.image_cache: dict[int, Any] = {}
        self.mask_cache: dict[int, Any] = {}
        self.palette_cache: dict[int, list[tuple[int, int, int, int]]] = {}
        self.glz_decoder = spice_codecs.GLZDecoder()
        self.messages = 0
        self.last_error = ""

    def create_surface(
        self, surface_id: int, width: int, height: int, fmt: int = SURFACE_FMT_32_XRGB
    ) -> Surface:
        if width <= 0 or height <= 0 or width > 32768 or height > 32768:
            raise DisplayDrawError("invalid surface dimensions")
        mode = "RGBA"
        image = self.Image.new(mode, (int(width), int(height)), (0, 0, 0, 255))
        surface = Surface(int(surface_id), int(width), int(height), image, int(fmt))
        self.surfaces[int(surface_id)] = surface
        return surface

    def _surface(self, surface_id: int) -> Surface:
        try:
            return self.surfaces[int(surface_id)]
        except KeyError as exc:
            raise DisplayDrawError(f"surface {surface_id} has not been created") from exc

    def _image_surface_format(self, body: bytes, offset: int) -> int | None:
        """Return the source surface format for an IMAGE_SURFACE reference.

        ``SpiceAlphaBlend`` has one flag that reinterprets an xRGB surface's
        alpha byte.  Other image types derive alpha from their own bitmap
        format, so the flag intentionally has no effect on them.
        """
        wire = read_image(body, int(offset))
        if wire.type != IMAGE_SURFACE:
            return None
        surface_id = struct.unpack_from("<I", body, wire.payload_offset)[0]
        return self._surface(surface_id).format

    @staticmethod
    def _surface_has_alpha(fmt: int, reinterpret: bool = False) -> bool:
        fmt = int(fmt)
        if fmt == SURFACE_FMT_32_ARGB:
            return True
        if fmt in (1, 8):
            return True
        if fmt == SURFACE_FMT_32_XRGB:
            return bool(reinterpret)
        if fmt in (16, SURFACE_FMT_16_565):
            return False
        return bool(reinterpret)

    def _decode_bitmap(self, body: bytes, wire: WireImage) -> Any:
        raw = body[wire.payload_offset : wire.payload_offset + wire.payload_size]
        w, h, stride = wire.width, wire.height, wire.stride
        if w <= 0 or h <= 0 or w > 32768 or h > 32768 or stride <= 0:
            raise DisplayDrawError("invalid bitmap dimensions")
        if len(raw) < stride * h:
            raise DisplayDrawError("bitmap data truncated")
        rows = [raw[i * stride : (i + 1) * stride] for i in range(h)]
        if not (wire.bitmap_flags & BITMAP_FLAG_TOP_DOWN):
            rows.reverse()
        fmt = wire.format
        palette = wire.palette
        if wire.bitmap_flags & BITMAP_FLAG_PAL_FROM_CACHE:
            palette = self.palette_cache.get(wire.palette_id)
            if palette is None:
                raise DisplayDrawError(f"cached palette {wire.palette_id} is not present")
        if fmt == 1:  # 1-bit LE
            pixels = []
            for row in rows:
                vals = []
                for byte in row:
                    vals.extend((byte & 1, (byte >> 1) & 1, (byte >> 2) & 1, (byte >> 3) & 1, (byte >> 4) & 1, (byte >> 5) & 1, (byte >> 6) & 1, (byte >> 7) & 1))
                pixels.append(vals[:w])
            return self._indexed(pixels, palette, w, h)
        if fmt in (2, 3, 4):  # 1-bit BE / 4-bit LE or BE
            pixels = []
            for row in rows:
                vals = []
                for byte in row:
                    high, low = (byte >> 4) & 0xF, byte & 0xF
                    if fmt == 2:
                        vals.extend(((byte >> 7) & 1, (byte >> 6) & 1, (byte >> 5) & 1, (byte >> 4) & 1, (byte >> 3) & 1, (byte >> 2) & 1, (byte >> 1) & 1, byte & 1))
                    elif fmt == 3:
                        vals.extend((low, high))
                    else:
                        vals.extend((high, low))
                pixels.append(vals[:w])
            return self._indexed(pixels, palette, w, h)
        if fmt == 5:  # 8-bit palette
            return self._indexed([list(row[:w]) for row in rows], palette, w, h)
        if fmt == 6:  # 5-5-5
            if stride < w * 2:
                raise DisplayDrawError("invalid 16-bit stride")
            pixels = []
            for row in rows:
                vals = []
                for i in range(w):
                    value = struct.unpack_from("<H", row, i * 2)[0]
                    vals.append((((value >> 10) & 0x1F) * 255 // 31, ((value >> 5) & 0x1F) * 255 // 31, (value & 0x1F) * 255 // 31, 255))
                pixels.append(vals)
            return self._rgb_rows(pixels, w, h)
        if fmt == 7:
            if stride < w * 3:
                raise DisplayDrawError("invalid 24-bit stride")
            pixels = []
            for row in rows:
                vals = []
                for i in range(w):
                    b, g, r = row[i * 3 : i * 3 + 3]
                    vals.append((r, g, b, 255))
                pixels.append(vals)
            return self._rgb_rows(pixels, w, h)
        if fmt == 8:
            if stride < w * 4:
                raise DisplayDrawError("invalid 32-bit stride")
            pixels = []
            for row in rows:
                vals = []
                for i in range(w):
                    b, g, r, _x = row[i * 4 : i * 4 + 4]
                    vals.append((r, g, b, 255))
                pixels.append(vals)
            return self._rgb_rows(pixels, w, h)
        if fmt == 9:
            if stride < w * 4:
                raise DisplayDrawError("invalid RGBA stride")
            pixels = []
            for row in rows:
                vals = []
                for i in range(w):
                    b, g, r, a = row[i * 4 : i * 4 + 4]
                    vals.append((r, g, b, a))
                pixels.append(vals)
            return self._rgb_rows(pixels, w, h)
        if fmt == 10:
            if stride < w:
                raise DisplayDrawError("invalid A8 stride")
            pixels = [[(255, 255, 255, row[i]) for i in range(w)] for row in rows]
            return self._rgb_rows(pixels, w, h)
        raise DisplayDrawError(f"unsupported bitmap format {fmt}")

    def _decode_bitmap_mask(self, body: bytes, wire: WireImage) -> Any:
        """Decode a 1-bit SPICE mask as coverage, independent of palette."""
        if wire.format not in (1, 2):
            raise DisplayDrawError("SPICE bitmap masks must use a 1-bit format")
        w, h, stride = wire.width, wire.height, wire.stride
        if w <= 0 or h <= 0 or stride <= 0:
            raise DisplayDrawError("invalid mask dimensions")
        raw = body[wire.payload_offset : wire.payload_offset + wire.payload_size]
        if len(raw) < stride * h:
            raise DisplayDrawError("mask data truncated")
        rows = [raw[index * stride : (index + 1) * stride] for index in range(h)]
        if not (wire.bitmap_flags & BITMAP_FLAG_TOP_DOWN):
            rows.reverse()
        pixels = []
        for row in rows:
            for x in range(w):
                byte = row[x // 8]
                if wire.format == 1:  # LSB-first
                    bit = (byte >> (x & 7)) & 1
                else:  # MSB-first
                    bit = (byte >> (7 - (x & 7))) & 1
                pixels.append(255 if bit else 0)
        image = self.Image.new("L", (w, h))
        image.putdata(pixels)
        return image

    def _indexed(self, rows: list[list[int]], palette: list[tuple[int, int, int, int]] | None, width: int, height: int) -> Any:
        if not palette:
            palette = [(i, i, i, 255) for i in range(256)]
        pixels = [[palette[min(value, len(palette) - 1)] for value in row] for row in rows]
        return self._rgb_rows(pixels, width, height)

    def _rgb_rows(self, rows: list[list[tuple[int, int, int, int]]], width: int, height: int) -> Any:
        image = self.Image.new("RGBA", (width, height))
        image.putdata([pixel for row in rows for pixel in row])
        return image

    def decode_image(self, body: bytes, offset: int) -> Any:
        wire = read_image(body, offset)
        palette = wire.palette
        if wire.bitmap_flags & BITMAP_FLAG_PAL_FROM_CACHE:
            palette = self.palette_cache.get(wire.palette_id)
            if palette is None:
                raise DisplayDrawError(f"cached palette {wire.palette_id} is not present")
            wire.palette = palette
        elif wire.palette is not None and wire.bitmap_flags & 0x01:  # PAL_CACHE_ME
            self.palette_cache[wire.palette_id] = list(wire.palette)
        if wire.type in (IMAGE_FROM_CACHE, IMAGE_FROM_CACHE_LOSSLESS):
            try:
                return self.image_cache[wire.id]
            except KeyError as exc:
                raise DisplayDrawError(f"cached image {wire.id} not present") from exc
        if wire.type == IMAGE_SURFACE:
            sid = struct.unpack_from("<I", body, wire.payload_offset)[0]
            return self._surface(sid).image.copy()
        if wire.type == IMAGE_BITMAP:
            image = self._decode_bitmap(body, wire)
        elif wire.type in (IMAGE_LZ_RGB, IMAGE_LZ_PLT):
            payload = body[wire.payload_offset : wire.payload_offset + wire.payload_size]
            palette_arg = None
            if wire.palette:
                palette_arg = [
                    (r << 16) | (g << 8) | b
                    for r, g, b, _a in wire.palette
                ]
            decoded = spice_codecs.decode_lz(payload, palette=palette_arg)
            if (decoded.width, decoded.height) != (wire.width, wire.height):
                raise DisplayDrawError("LZ dimensions disagree with the image descriptor")
            image = decoded.to_pillow()
        elif wire.type == IMAGE_GLZ_RGB:
            payload = body[wire.payload_offset : wire.payload_offset + wire.payload_size]
            palette_arg = None
            if wire.palette:
                palette_arg = [
                    (r << 16) | (g << 8) | b
                    for r, g, b, _a in wire.palette
                ]
            decoded = self.glz_decoder.decode(payload, palette=palette_arg)
            if (decoded.width, decoded.height) != (wire.width, wire.height):
                raise DisplayDrawError("GLZ dimensions disagree with the image descriptor")
            image = decoded.to_pillow()
        elif wire.type == IMAGE_ZLIB_GLZ_RGB:
            payload = body[wire.payload_offset : wire.payload_offset + wire.payload_size]
            decoded = spice_codecs.decode_zlib_glz(payload, decoder=self.glz_decoder)
            if (decoded.width, decoded.height) != (wire.width, wire.height):
                raise DisplayDrawError("zlib-GLZ dimensions disagree with the image descriptor")
            image = decoded.to_pillow()
        elif wire.type == IMAGE_QUIC:
            payload = body[wire.payload_offset : wire.payload_offset + wire.payload_size]
            decoded = spice_codecs.decode_quic(payload)
            if (decoded.width, decoded.height) != (wire.width, wire.height):
                raise DisplayDrawError("QUIC dimensions disagree with the image descriptor")
            image = decoded.to_pillow()
        elif wire.type == IMAGE_JPEG:
            data = body[wire.payload_offset : wire.payload_offset + wire.payload_size]
            image = self.Image.open(io.BytesIO(data)).convert("RGBA")
        elif wire.type == IMAGE_JPEG_ALPHA:
            data = body[wire.payload_offset : wire.payload_offset + wire.payload_size]
            if wire.jpeg_size <= 0 or wire.jpeg_size > len(data):
                raise DisplayDrawError("invalid JPEG-alpha colour payload size")
            image = self.Image.open(io.BytesIO(data[: wire.jpeg_size])).convert("RGBA")
            alpha = spice_codecs.decode_lz(data[wire.jpeg_size :])
            if (alpha.width, alpha.height) != (wire.width, wire.height):
                raise DisplayDrawError("JPEG-alpha plane dimensions disagree")
            alpha_pixels = alpha.rgba
            plane = self.Image.frombytes("RGBA", (wire.width, wire.height), alpha_pixels)
            image.putalpha(plane.getchannel("A"))
        else:
            raise DisplayDrawError(f"unsupported image type {wire.type}")
        if wire.flags & (IMAGE_FLAG_CACHE_ME | IMAGE_FLAG_CACHE_REPLACE_ME):
            self.image_cache[wire.id] = image.copy()
            if wire.type == IMAGE_BITMAP and wire.format in (1, 2):
                self.mask_cache[wire.id] = self._decode_bitmap_mask(body, wire)
        return image

    def _clip_box(self, base: DisplayBase) -> list[Rect]:
        surface = self._surface(base.surface_id)
        canvas_bounds = Rect(0, 0, surface.width, surface.height)
        box = base.box.normalized().intersect(canvas_bounds)
        if box.width <= 0 or box.height <= 0:
            return []
        if base.clip.type != CLIP_RECTS or not base.clip.rects:
            return [box]
        out = []
        for rect in base.clip.rects:
            hit = box.intersect(rect.normalized())
            if hit.width and hit.height:
                out.append(hit)
        return out

    def _mask(
        self,
        body: bytes,
        spec: dict[str, Any],
        size: tuple[int, int],
        origin: tuple[int, int] = (0, 0),
    ) -> Any | None:
        image_offset = int(spec.get("image_offset") or 0)
        if not image_offset:
            return None
        wire = read_image(body, image_offset)
        if wire.type == IMAGE_BITMAP and wire.format in (1, 2):
            # SPICE masks use the raw 1-bit bitmap, not its optional colour
            # palette.  Treating a palette-less mask as an indexed colour
            # image would make every bit opaque and disable masking entirely.
            mask_alpha = self._decode_bitmap_mask(body, wire)
        elif wire.type in (IMAGE_FROM_CACHE, IMAGE_FROM_CACHE_LOSSLESS) and wire.id in self.mask_cache:
            mask_alpha = self.mask_cache[wire.id].copy()
        else:
            mask = self.decode_image(body, image_offset)
            mask_alpha = mask.convert("RGBA").getchannel("A")
        # SpiceQMask has its own position relative to the draw box.  Pixels
        # outside the mask are clipped out; an incorrectly sized mask must not
        # be stretched across the entire destination (as the old renderer did).
        if int(spec.get("flags") or 0) & MASK_FLAG_INVERS:
            from PIL import ImageOps

            mask_alpha = ImageOps.invert(mask_alpha)
        # Inversion applies only inside the mask image's extents.  Pixels
        # outside the SpiceQMask bitmap remain clipped out; inverting the whole
        # destination-sized canvas would incorrectly paint the whole draw box.
        canvas = self.Image.new("L", size, 0)
        canvas.paste(
            mask_alpha,
            (
                int(spec.get("x") or 0) - int(origin[0]),
                int(spec.get("y") or 0) - int(origin[1]),
            ),
        )
        return canvas

    def _resample(self, scale_mode: int) -> Any:
        """Map SPICE's INTERPOLATE/NEAREST scale modes to Pillow."""
        enum = getattr(self.Image, "Resampling", self.Image)
        return enum.NEAREST if int(scale_mode) == 1 else enum.BICUBIC

    def _pixman_filter(self, filter_index: int) -> Any:
        """Map pixman_filter_t values to their closest Pillow kernel."""
        enum = getattr(self.Image, "Resampling", self.Image)
        value = int(filter_index) & COMPOSITE_SRC_FILTER_MASK
        if value in (0, 3):  # FAST / NEAREST
            return enum.NEAREST
        if value == 4:  # BILINEAR
            return enum.BILINEAR
        return enum.BICUBIC  # GOOD / BEST

    def _repeat_canvas(
        self,
        source: Any,
        repeat: int,
        size: tuple[int, int],
        transform: tuple[int, ...] | None,
        origin: tuple[int, int],
    ) -> tuple[Any, int, int]:
        """Build the finite tile canvas needed by one composite rectangle."""
        from PIL import ImageOps

        src = source.convert("RGBA")
        mode = int(repeat) & COMPOSITE_SRC_REPEAT_MASK
        if mode == PIXMAN_REPEAT_NONE:
            return src, 0, 0
        width, height = src.size
        if width <= 0 or height <= 0:
            raise DisplayDrawError("cannot repeat an empty image")
        a, b, c, d, e, f = (
            (65536, 0, 0, 0, 65536, 0) if transform is None else tuple(int(x) for x in transform)
        )
        points = []
        for x, y in ((0, 0), (size[0], 0), (0, size[1]), (size[0], size[1])):
            sx = (a * x + b * y + c) / 65536.0 + int(origin[0])
            sy = (d * x + e * y + f) / 65536.0 + int(origin[1])
            points.append((sx, sy))
        min_x = min(x for x, _ in points)
        max_x = max(x for x, _ in points)
        min_y = min(y for _, y in points)
        max_y = max(y for _, y in points)
        tile_x0 = int(min_x // width) - 1
        tile_x1 = int(max_x // width) + 1
        tile_y0 = int(min_y // height) - 1
        tile_y1 = int(max_y // height) + 1
        cols = max(1, tile_x1 - tile_x0 + 1)
        rows = max(1, tile_y1 - tile_y0 + 1)
        if cols * rows > 1024:
            raise DisplayDrawError("repeat transform requires too many source tiles")
        canvas = self.Image.new("RGBA", (width * cols, height * rows), (0, 0, 0, 0))
        if mode == PIXMAN_REPEAT_PAD:
            nearest = self._pixman_filter(3)
            left = src.crop((0, 0, 1, height)).resize((width, height), nearest)
            right = src.crop((width - 1, 0, width, height)).resize((width, height), nearest)
            top = src.crop((0, 0, width, 1)).resize((width, height), nearest)
            bottom = src.crop((0, height - 1, width, height)).resize((width, height), nearest)
            corner = lambda box: src.crop(box).resize((width, height), nearest)
            for iy in range(rows):
                for ix in range(cols):
                    absolute_x, absolute_y = tile_x0 + ix, tile_y0 + iy
                    if absolute_x == 0 and absolute_y == 0:
                        tile = src
                    elif absolute_y == 0:
                        tile = left if absolute_x < 0 else right
                    elif absolute_x == 0:
                        tile = top if absolute_y < 0 else bottom
                    else:
                        x0 = 0 if absolute_x < 0 else width - 1
                        y0 = 0 if absolute_y < 0 else height - 1
                        tile = corner((x0, y0, x0 + 1, y0 + 1))
                    canvas.paste(tile, (ix * width, iy * height))
            return canvas, tile_x0 * width, tile_y0 * height
        for iy in range(rows):
            for ix in range(cols):
                absolute_x, absolute_y = tile_x0 + ix, tile_y0 + iy
                tile = src
                if mode == PIXMAN_REPEAT_REFLECT:
                    if absolute_x & 1:
                        tile = ImageOps.mirror(tile)
                    if absolute_y & 1:
                        tile = ImageOps.flip(tile)
                canvas.paste(tile, (ix * width, iy * height))
        return canvas, tile_x0 * width, tile_y0 * height

    def _composite_sample(
        self,
        source: Any,
        size: tuple[int, int],
        *,
        transform: tuple[int, ...] | None = None,
        origin: tuple[int, int] = (0, 0),
        repeat: int = PIXMAN_REPEAT_NONE,
        filter_index: int = 1,
    ) -> Any:
        """Sample a source/mask patch with pixman transform/filter/repeat.

        pixman stores its image transform as a destination-to-source 16.16
        fixed-point affine matrix, which is exactly the coefficient layout
        expected by Pillow's ``Image.Transform.AFFINE`` operation.
        """
        if transform is None:
            a, b, c, d, e, f = 65536, 0, 0, 0, 65536, 0
        else:
            a, b, c, d, e, f = (int(x) for x in transform)
        src, canvas_left, canvas_top = self._repeat_canvas(
            source, repeat, size, transform, origin
        )
        coefficients = (
            a / 65536.0,
            b / 65536.0,
            c / 65536.0 + int(origin[0]) - canvas_left,
            d / 65536.0,
            e / 65536.0,
            f / 65536.0 + int(origin[1]) - canvas_top,
        )
        return src.transform(
            size,
            self.Image.Transform.AFFINE,
            coefficients,
            resample=self._pixman_filter(filter_index),
            fillcolor=(0, 0, 0, 0),
        )

    @staticmethod
    def _with_alpha_factor(image: Any, factor: Any | None) -> Any:
        from PIL import ImageChops

        result = image.convert("RGBA").copy()
        if factor is not None:
            result.putalpha(ImageChops.multiply(result.getchannel("A"), factor.convert("L")))
        return result

    def _prepare_pixman_source(
        self, source: Any, mask: Any | None, component_alpha: bool
    ) -> Any:
        """Apply a pixman mask to straight-alpha source channels.

        A normal mask multiplies source alpha.  Component-alpha masks multiply
        each source channel independently, matching pixman's 32-bit combiner.
        """
        from PIL import ImageChops

        src = source.convert("RGBA")
        if mask is None:
            return src
        if component_alpha:
            mask_rgba = mask.convert("RGBA")
            channels = [
                ImageChops.multiply(src.getchannel(index), mask_rgba.getchannel(index))
                for index in range(4)
            ]
            return self.Image.merge("RGBA", channels)
        alpha = mask.getchannel("A") if mask.mode == "RGBA" else mask.convert("L")
        src.putalpha(ImageChops.multiply(src.getchannel("A"), alpha))
        return src

    @staticmethod
    def _pixman_pd_factors(code: int) -> tuple[str, str] | None:
        """Return scaled Porter-Duff source/destination factors or ``None``.

        Disjoint and conjoint operator namespaces use the same 14 base
        equations; they differ in how mask coverage is accumulated.  With a
        unified-alpha mask the pixel equation is identical to the base op.
        """
        if 0x10 <= code <= 0x1B:
            code -= 0x10
        elif 0x20 <= code <= 0x2B:
            code -= 0x20
        return {
            0: ("0", "0"),  # CLEAR
            1: ("255", "0"),  # SRC
            2: ("0", "255"),  # DST
            3: ("255", "255 - sa"),  # OVER
            4: ("255 - da", "255"),  # OVER_REVERSE
            5: ("da", "0"),  # IN
            6: ("0", "sa"),  # IN_REVERSE
            7: ("255 - da", "0"),  # OUT
            8: ("0", "255 - sa"),  # OUT_REVERSE
            9: ("da", "255 - sa"),  # ATOP
            10: ("255 - da", "sa"),  # ATOP_REVERSE
            11: ("255 - da", "255 - sa"),  # XOR
            12: ("255", "255"),  # ADD
            13: (  # SATURATE
                "(sa > 0) * min((255 - da) * 255 / max(sa, 1), 255)",
                "255",
            ),
        }.get(code)

    def _pixman_porter_duff(self, code: int, src: Any, dst: Any) -> Any:
        from PIL import ImageMath

        factors = self._pixman_pd_factors(code)
        if factors is None:
            factors = self._pixman_pd_factors(3)
        src_factor, dst_factor = factors or ("255", "255 - sa")
        sa = src.getchannel("A")
        da = dst.getchannel("A")
        if code == 0:
            return self.Image.new("RGBA", src.size, (0, 0, 0, 0))

        def eval_image(expression: str, **images: Any) -> Any:
            return ImageMath.unsafe_eval(expression, **images).convert("L")

        if code == 12:  # ADD saturates premultiplied colour and alpha.
            alpha = eval_image(
                "min(max(sa + da, 0), 255)",
                sa=sa,
                da=da,
            )
            denominator = "max(min(sa + da, 255), 1)"
            channels = [
                eval_image(
                    f"min(max((sa * sc + da * dc) / {denominator}, 0), 255)",
                    sa=sa,
                    da=da,
                    sc=src.getchannel(channel),
                    dc=dst.getchannel(channel),
                )
                for channel in range(3)
            ]
            return self.Image.merge("RGBA", [*channels, alpha])

        alpha = eval_image(
            f"min(max((({src_factor}) * sa + ({dst_factor}) * da) / 255, 0), 255)",
            sa=sa,
            da=da,
        )
        denominator = f"max(({src_factor}) * sa + ({dst_factor}) * da, 1)"
        channels = []
        for channel in range(3):
            expression = (
                f"min(max((({src_factor}) * sa * sc + ({dst_factor}) * da * dc) / "
                f"{denominator}, 0), 255)"
            )
            channels.append(
                eval_image(
                    expression,
                    sa=sa,
                    da=da,
                    sc=src.getchannel(channel),
                    dc=dst.getchannel(channel),
                )
            )
        return self.Image.merge("RGBA", [*channels, alpha])

    def _blend_rgb_patch(self, code: int, src: Any, dst: Any) -> Any:
        """Return the PDF blend result B(Cs, Cb) for 0x30..0x3e."""
        from PIL import ImageChops, ImageMath

        source = src.convert("RGB")
        dest = dst.convert("RGB")
        if code == 0x30:
            return ImageChops.multiply(source, dest)
        if code == 0x31:
            return ImageChops.screen(source, dest)
        if code == 0x32:
            return ImageChops.overlay(dest, source)
        if code == 0x33:
            return ImageChops.darker(source, dest)
        if code == 0x34:
            return ImageChops.lighter(source, dest)
        if code == 0x37:
            return ImageChops.hard_light(dest, source)
        if code == 0x38:
            return ImageChops.soft_light(dest, source)
        if code == 0x39:
            return ImageChops.difference(source, dest)
        if code == 0x3A:
            channels = []
            for index in range(3):
                sc, dc = source.getchannel(index), dest.getchannel(index)
                expression = "min(max(sc + dc - 2 * sc * dc / 255, 0), 255)"
                channels.append(ImageMath.unsafe_eval(expression, sc=sc, dc=dc).convert("L"))
            return self.Image.merge("RGB", channels)
        if code == 0x35:  # COLOR_DODGE
            channels = []
            for index in range(3):
                sc, dc = source.getchannel(index), dest.getchannel(index)
                expression = (
                    "(sc >= 255) * 255 + (sc < 255) * "
                    "min(dc * 255 / max(255 - sc, 1), 255)"
                )
                channels.append(ImageMath.unsafe_eval(expression, sc=sc, dc=dc).convert("L"))
            return self.Image.merge("RGB", channels)
        if code == 0x36:  # COLOR_BURN
            channels = []
            for index in range(3):
                sc, dc = source.getchannel(index), dest.getchannel(index)
                expression = (
                    "(sc <= 0) * 0 + (sc > 0) * max(255 - "
                    "min((255 - dc) * 255 / max(sc, 1), 255), 0)"
                )
                channels.append(ImageMath.unsafe_eval(expression, sc=sc, dc=dc).convert("L"))
            return self.Image.merge("RGB", channels)
        if 0x3B <= code <= 0x3E:
            getter = getattr(source, "get_flattened_data", None)
            source_pixels = list(getter() if getter is not None else source.getdata())
            getter = getattr(dest, "get_flattened_data", None)
            dest_pixels = list(getter() if getter is not None else dest.getdata())
            blended = [
                _hsl_blend_pixel(code, dst_pixel, src_pixel)
                for src_pixel, dst_pixel in zip(source_pixels, dest_pixels)
            ]
            image = self.Image.new("RGB", source.size)
            image.putdata(blended)
            return image
        return source

    def _pixman_blend(
        self, code: int, src: Any, dst: Any, blend_patch: Any
    ) -> Any:
        from PIL import ImageMath

        sa = src.getchannel("A")
        da = dst.getchannel("A")
        alpha_scaled = "255 * sa + 255 * da - sa * da"
        alpha = ImageMath.unsafe_eval(
            f"min(max(({alpha_scaled}) / 255, 0), 255)", sa=sa, da=da
        ).convert("L")
        channels = []
        for index in range(3):
            sc = src.getchannel(index)
            dc = dst.getchannel(index)
            bc = blend_patch.getchannel(index)
            numerator = "(255 - sa) * da * dc + (255 - da) * sa * sc + sa * da * bc"
            expression = f"min(max(({numerator}) / max({alpha_scaled}, 1), 0), 255)"
            channels.append(
                ImageMath.unsafe_eval(
                    expression, sa=sa, da=da, sc=sc, dc=dc, bc=bc
                ).convert("L")
            )
        return self.Image.merge("RGBA", [*channels, alpha])

    def _pixman_op_patch(
        self,
        op: int,
        source: Any,
        mask: Any | None,
        dest: Any,
        *,
        component_alpha: bool = False,
    ) -> Any:
        """Apply all pixman operator namespaces used by SPICE composite.

        Codes 0x00..0x0d, 0x10..0x1b and 0x20..0x2b are Porter-Duff
        families.  Codes 0x30..0x3e are the PDF separable and HSL blend modes.
        Source and destination are straight-alpha RGBA; formulas below use
        premultiplied intermediate values and return straight alpha, matching
        pixman's a8r8g8b8 compositing semantics.
        """
        code = int(op) & COMPOSITE_OP_MASK
        src = self._prepare_pixman_source(source, mask, component_alpha)
        dst = dest.convert("RGBA")
        base = code - 0x10 if 0x10 <= code <= 0x1B else code - 0x20 if 0x20 <= code <= 0x2B else code
        if 0 <= base <= 13:
            return self._pixman_porter_duff(code, src, dst)
        if 0x30 <= code <= 0x3E:
            blend_patch = self._blend_rgb_patch(code, src, dst)
            return self._pixman_blend(code, src, dst, blend_patch)
        return self._pixman_porter_duff(3, src, dst)

    def _mask_alpha(
        self,
        body: bytes,
        parsed: dict[str, Any],
        size: tuple[int, int],
        offset: tuple[int, int] = (0, 0),
    ) -> Any | None:
        mask = self._mask(body, parsed.get("mask") or {}, size, offset)
        if mask is None:
            return None
        if mask.mode == "L":
            return mask
        return mask.convert("RGBA").getchannel("A")

    @staticmethod
    def ropd_descriptor_to_rop(
        descriptor: int,
        src_input: int = ROPD_INPUT_SRC,
        dest_input: int = ROPD_INPUT_DEST,
    ) -> str:
        """Translate SPICE's role-relative ROPD bits to a canonical ROP.

        This is a direct Python implementation of spice-common's
        ``ropd_descriptor_to_rop`` including the operand-role remapping used
        by fill (brush/dest), copy (src/dest) and opaque (brush/src) draws.
        """
        old = int(descriptor or 0)
        flags = old & ~(ROPD_INVERS_SRC | ROPD_INVERS_DEST)
        invert_masks = (ROPD_INVERS_SRC, ROPD_INVERS_BRUSH, ROPD_INVERS_DEST)
        if not 0 <= int(src_input) <= 2 or not 0 <= int(dest_input) <= 2:
            raise DisplayDrawError("invalid ROPD operand role")
        if old & invert_masks[int(src_input)]:
            flags |= ROPD_INVERS_SRC
        if old & invert_masks[int(dest_input)]:
            flags |= ROPD_INVERS_DEST

        inverse_src = bool(flags & ROPD_INVERS_SRC)
        inverse_dest = bool(flags & ROPD_INVERS_DEST)
        inverse_result = bool(flags & ROPD_INVERS_RES)
        if flags & ROPD_OP_PUT:
            if inverse_src ^ inverse_result:
                return ROP_COPY_INVERTED
            return ROP_COPY
        if flags & ROPD_OP_OR:
            if inverse_result:
                if inverse_src and inverse_dest:
                    return ROP_AND
                if inverse_src:
                    return ROP_AND_REVERSE
                if inverse_dest:
                    return ROP_AND_INVERTED
                return ROP_NOR
            if inverse_src and inverse_dest:
                return ROP_NAND
            if inverse_src:
                return ROP_OR_INVERTED
            if inverse_dest:
                return ROP_OR_REVERSE
            return ROP_OR
        if flags & ROPD_OP_AND:
            if inverse_result:
                if inverse_src and inverse_dest:
                    return ROP_OR
                if inverse_src:
                    return ROP_OR_REVERSE
                if inverse_dest:
                    return ROP_OR_INVERTED
                return ROP_NAND
            if inverse_src and inverse_dest:
                return ROP_NOR
            if inverse_src:
                return ROP_AND_INVERTED
            if inverse_dest:
                return ROP_AND_REVERSE
            return ROP_AND
        if flags & ROPD_OP_XOR:
            same_input_inversion = inverse_src == inverse_dest
            if inverse_result:
                return ROP_EQUIV if same_input_inversion else ROP_XOR
            return ROP_XOR if same_input_inversion else ROP_EQUIV
        if flags & ROPD_OP_BLACKNESS:
            return ROP_CLEAR
        if flags & ROPD_OP_WHITENESS:
            return ROP_SET
        if flags & ROPD_OP_INVERS:
            return ROP_INVERT
        return ROP_COPY

    @staticmethod
    @lru_cache(maxsize=16)
    def _ropd_expression(rop: str) -> str:
        return {
            ROP_COPY: "a",
            ROP_COPY_INVERTED: "255 - a",
            ROP_OR: "a | b",
            ROP_AND: "a & b",
            ROP_XOR: "a ^ b",
            ROP_NAND: "255 - (a & b)",
            ROP_NOR: "255 - (a | b)",
            ROP_EQUIV: "255 - (a ^ b)",
            ROP_AND_REVERSE: "a & (255 - b)",
            ROP_OR_REVERSE: "a | (255 - b)",
            ROP_AND_INVERTED: "(255 - a) & b",
            ROP_OR_INVERTED: "(255 - a) | b",
            ROP_CLEAR: "0",
            ROP_SET: "255",
            ROP_INVERT: "255 - b",
            ROP_NOOP: "b",
        }[rop]

    def _binary_rop_patch(self, source: Any, dest: Any, rop: str) -> Any:
        from PIL import ImageMath

        src = source.convert("RGBA")
        dst = dest.convert("RGBA")
        expression = self._ropd_expression(rop)
        channels = []
        for index in range(4):
            value = ImageMath.unsafe_eval(
                expression, a=src.getchannel(index), b=dst.getchannel(index)
            )
            if not hasattr(value, "convert"):
                value = self.Image.new("L", src.size, int(value))
            value = value.convert("L")
            channels.append(value)
        return self.Image.merge("RGBA", channels)

    def _rop_patch(
        self,
        source: Any,
        dest: Any,
        ropd: int,
        *,
        src_input: int = ROPD_INPUT_SRC,
        dest_input: int = ROPD_INPUT_DEST,
    ) -> Any:
        """Apply all 11-bit SPICE ROPD descriptors exactly on RGBA data."""
        rop = self.ropd_descriptor_to_rop(ropd, src_input, dest_input)
        return self._binary_rop_patch(source, dest, rop)

    @staticmethod
    @lru_cache(maxsize=256)
    def _rop3_expression(code: int) -> str:
        """Build a three-input Boolean expression from a Windows ROP3 byte.

        Bit ``(p << 2) | (s << 1) | d`` selects the output bit for each
        combination of pattern/source/destination bits.  The resulting
        expression is exact for all 256 ROP3 values, not a hand-picked subset.
        """
        terms = []
        for result_bit in range(8):
            if not (int(code) >> result_bit) & 1:
                continue
            operands = []
            for name, bit in (("p", 4), ("s", 2), ("d", 1)):
                if result_bit & bit:
                    operands.append(name)
                else:
                    operands.append(f"(255 - {name})")
            terms.append("(" + " & ".join(operands) + ")")
        return " | ".join(terms) if terms else "0"

    def _rop3_patch(self, source: Any, pattern: Any, dest: Any, rop3: int) -> Any:
        """Apply any of the 256 Windows ternary raster operations exactly."""
        from PIL import ImageMath

        code = int(rop3) & 0xFF
        src = source.convert("RGBA")
        pat = pattern.convert("RGBA")
        dst = dest.convert("RGBA")
        expression = self._rop3_expression(code)
        channels = []
        for index in range(4):
            value = ImageMath.unsafe_eval(
                expression,
                s=src.getchannel(index),
                p=pat.getchannel(index),
                d=dst.getchannel(index),
            )
            if not hasattr(value, "convert"):
                value = self.Image.new("L", src.size, int(value))
            channels.append(value.convert("L"))
        return self.Image.merge("RGBA", channels)

    def _paste(
        self,
        surface: Surface,
        source: Any,
        dest: Rect,
        source_area: Rect | None = None,
        *,
        blend: bool = True,
        mask: Any | None = None,
        scale_mode: int = 0,
    ) -> None:
        if dest.width <= 0 or dest.height <= 0:
            return
        crop = source
        if source_area and source_area.width and source_area.height:
            crop = source.crop((source_area.left, source_area.top, source_area.right, source_area.bottom))
        if crop.size != (dest.width, dest.height):
            crop = crop.resize((dest.width, dest.height), self._resample(scale_mode))
        crop = crop.convert("RGBA")
        layer = self.Image.new("RGBA", surface.image.size, (0, 0, 0, 0))
        layer.paste(crop, (dest.left, dest.top))
        if mask is not None:
            mask_layer = self.Image.new("L", surface.image.size, 0)
            mask_layer.paste(mask, (dest.left, dest.top))
            alpha = layer.getchannel("A")
            from PIL import ImageChops

            layer.putalpha(ImageChops.multiply(alpha, mask_layer))
        surface.image.alpha_composite(layer)

    def _paint_patch(
        self,
        surface: Surface,
        source: Any,
        dest: Rect,
        *,
        source_area: Rect | None = None,
        source_box: Rect | None = None,
        ropd: int = 0,
        mask: Any | None = None,
        scale_mode: int = 0,
        src_input: int = ROPD_INPUT_SRC,
        dest_input: int = ROPD_INPUT_DEST,
    ) -> None:
        """Paint one destination rectangle with an optional ropd/mask."""
        source = self._crop_patch(
            source,
            source_area,
            (dest.width, dest.height),
            scale_mode,
            source_box=source_box,
            dest_box=dest,
        )
        dest_patch = surface.image.crop(
            (dest.left, dest.top, dest.right, dest.bottom)
        ).convert("RGBA")
        result = self._rop_patch(
            source,
            dest_patch,
            ropd,
            src_input=src_input,
            dest_input=dest_input,
        )
        if mask is not None:
            result = self.Image.composite(result, dest_patch, mask)
        surface.image.paste(result, (dest.left, dest.top))

    def _crop_patch(
        self,
        source: Any,
        source_area: Rect | None,
        size: tuple[int, int],
        scale_mode: int = 0,
        *,
        source_box: Rect | None = None,
        dest_box: Rect | None = None,
    ) -> Any:
        patch = source.convert("RGBA")
        if source_area and source_area.width and source_area.height:
            patch = patch.crop(
                (
                    source_area.left,
                    source_area.top,
                    source_area.right,
                    source_area.bottom,
                )
            )
        if (
            source_box is not None
            and dest_box is not None
            and source_area
            and source_area.width
            and source_area.height
            and source_box.width
            and source_box.height
            and (dest_box.left, dest_box.top, dest_box.right, dest_box.bottom)
            != (source_box.left, source_box.top, source_box.right, source_box.bottom)
        ):
            # A clip rectangle is a subrectangle of the draw box.  Scale the
            # source to the full draw box first, then take the matching local
            # crop.  Resizing the complete source into each clip rectangle
            # would repeat or stretch clipped images.
            full_size = (source_box.width, source_box.height)
            if patch.size != full_size:
                patch = patch.resize(full_size, self._resample(scale_mode))
            local = (
                dest_box.left - source_box.left,
                dest_box.top - source_box.top,
                dest_box.right - source_box.left,
                dest_box.bottom - source_box.top,
            )
            patch = patch.crop(local)
        if patch.size != size:
            patch = patch.resize(size, self._resample(scale_mode))
        return patch

    def _tile_patch(self, source: Any, size: tuple[int, int], origin: tuple[int, int]) -> Any:
        """Tile a brush image into a patch of ``size`` at surface coordinates."""
        source = source.convert("RGBA")
        if source.width <= 0 or source.height <= 0:
            raise DisplayDrawError("pattern brush has invalid dimensions")
        patch = self.Image.new("RGBA", size, (0, 0, 0, 0))
        ox = int(origin[0]) % source.width
        oy = int(origin[1]) % source.height
        for y in range(-oy, size[1], source.height):
            for x in range(-ox, size[0], source.width):
                patch.alpha_composite(source, dest=(x, y))
        return patch

    def _fill_rect(self, surface: Surface, rect: Rect, color: tuple[int, int, int, int]) -> None:
        if rect.width <= 0 or rect.height <= 0:
            return
        from PIL import ImageDraw

        ImageDraw.Draw(surface.image).rectangle((rect.left, rect.top, rect.right - 1, rect.bottom - 1), fill=color)

    def _brush_color(self, brush: dict[str, Any], default: tuple[int, int, int, int] = (0, 0, 0, 255)) -> tuple[int, int, int, int]:
        if int(brush.get("type") or 0) != BRUSH_SOLID:
            return default
        value = int(brush.get("color") or 0)
        return ((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF, 0xFF)

    @staticmethod
    def _surface_rgb_key(surface: Surface, value: int) -> tuple[int, int, int]:
        rgb = ((int(value) >> 16) & 0xFF, (int(value) >> 8) & 0xFF, int(value) & 0xFF)
        if surface.format == 16:  # 16_555
            return tuple(
                ((channel * 31 + 127) // 255) * 255 // 31 for channel in rgb
            )
        if surface.format == SURFACE_FMT_16_565:
            r, g, b = rgb
            return (
                ((r * 31 + 127) // 255) * 255 // 31,
                ((g * 63 + 127) // 255) * 255 // 63,
                ((b * 31 + 127) // 255) * 255 // 31,
            )
        return rgb

    def _quantize_patch_to_surface(self, patch: Any, fmt: int) -> Any:
        """Emulate conversion of source pixels to the destination RGB format."""
        patch = patch.convert("RGBA")
        if int(fmt) not in (16, SURFACE_FMT_16_565):
            return patch
        bits = (31, 31, 31) if int(fmt) == 16 else (31, 63, 31)
        channels = []
        for index, maximum in enumerate(bits):
            table = [((value * maximum + 127) // 255) * 255 // maximum for value in range(256)]
            channels.append(patch.getchannel(index).point(table))
        return self.Image.merge("RGBA", [*channels, patch.getchannel("A")])

    def _draw_glyph_text(
        self, surface: Surface, parsed: dict[str, Any], body: bytes
    ) -> None:
        from PIL import Image, ImageDraw

        text_info = parsed["string"]
        flags = int(text_info["flags"])
        if not (flags & 0x07):
            return
        back = parsed["back_area"]
        back_brush = parsed["back_brush"]
        fore_brush = parsed["fore_brush"]
        if back.width > 0 and back.height > 0 and back_brush.get("type") in (
            BRUSH_NONE,
            BRUSH_SOLID,
            BRUSH_PATTERN,
        ):
            clip_mask = Image.new("L", (back.width, back.height), 0)
            clip_draw = ImageDraw.Draw(clip_mask)
            for rect in self._clip_box(parsed["base"]):
                hit = rect.intersect(back)
                if hit.width and hit.height:
                    clip_draw.rectangle(
                        (
                            hit.left - back.left,
                            hit.top - back.top,
                            hit.right - back.left - 1,
                            hit.bottom - back.top - 1,
                        ),
                        fill=255,
                    )
            if back_brush.get("type") == BRUSH_PATTERN:
                tile = self.decode_image(body, int(back_brush["image_offset"]))
                back_patch = self._tile_patch(
                    tile,
                    (back.width, back.height),
                    (
                        back.left - int(back_brush.get("x") or 0),
                        back.top - int(back_brush.get("y") or 0),
                    ),
                )
            else:
                back_patch = Image.new(
                    "RGBA",
                    (back.width, back.height),
                    self._brush_color(back_brush),
                )
            self._paint_patch(
                surface,
                back_patch,
                back,
                # sw_canvas's text path always fills the back area with
                # SPICE_ROP_COPY; the wire back_mode is not consulted.
                ropd=ROPD_OP_PUT,
                mask=clip_mask,
                src_input=ROPD_INPUT_BRUSH,
                dest_input=ROPD_INPUT_DEST,
            )

        prepared_glyphs = []
        for glyph in text_info["glyphs"]:
            width, height = int(glyph["width"]), int(glyph["height"])
            data = bytes(glyph["data"])
            if width <= 0 or height <= 0:
                continue
            vals: list[int] = []
            if flags & 0x01:
                row_bytes = (width + 7) // 8
                for y in range(height):
                    source_y = y if flags & 0x08 else height - 1 - y
                    row = data[source_y * row_bytes : (source_y + 1) * row_bytes]
                    for x in range(width):
                        vals.append(255 if row[x // 8] & (0x80 >> (x % 8)) else 0)
            elif flags & 0x02:
                row_bytes = (4 * width + 7) // 8
                for y in range(height):
                    source_y = y if flags & 0x08 else height - 1 - y
                    row = data[source_y * row_bytes : (source_y + 1) * row_bytes]
                    for x in range(width):
                        byte = row[(x * 4) // 8]
                        nibble = (byte >> (4 if x % 2 == 0 else 0)) & 0xF
                        vals.append(nibble * 17)
            else:
                rows = [
                    list(data[y * width : (y + 1) * width])
                    for y in range(height)
                ]
                if not (flags & 0x08):
                    rows.reverse()
                vals = [value for row in rows for value in row]
            mask = Image.new("L", (width, height))
            mask.putdata(vals)
            x = int(glyph["render"][0]) + int(glyph["origin"][0])
            y = int(glyph["render"][1]) + int(glyph["origin"][1])
            prepared_glyphs.append((x, y, mask))
        if not prepared_glyphs:
            return

        bounds_left = min(x for x, _y, mask in prepared_glyphs)
        bounds_top = min(y for _x, y, mask in prepared_glyphs)
        bounds_right = max(x + mask.width for x, _y, mask in prepared_glyphs)
        bounds_bottom = max(y + mask.height for _x, y, mask in prepared_glyphs)
        bounds = Rect(bounds_left, bounds_top, bounds_right, bounds_bottom)
        glyph_mask = Image.new("L", (bounds.width, bounds.height), 0)
        from PIL import ImageChops

        for x, y, mask in prepared_glyphs:
            target = Image.new("L", glyph_mask.size, 0)
            target.paste(mask, (x - bounds.left, y - bounds.top))
            glyph_mask = ImageChops.lighter(glyph_mask, target)
        if fore_brush.get("type") == BRUSH_PATTERN:
            tile = self.decode_image(body, int(fore_brush["image_offset"]))
            fore_patch = self._tile_patch(
                tile,
                (bounds.width, bounds.height),
                (
                    bounds.left - int(fore_brush.get("x") or 0),
                    bounds.top - int(fore_brush.get("y") or 0),
                ),
            )
        elif fore_brush.get("type") == BRUSH_SOLID:
            fore_patch = Image.new(
                "RGBA", (bounds.width, bounds.height), self._brush_color(fore_brush)
            )
        else:
            # canvas_get_pixman_brush() returns NULL for BRUSH_TYPE_NONE; the
            # TEXT draw then has no foreground pass at all.
            return
        for rect in self._clip_box(parsed["base"]):
            hit = rect.intersect(bounds)
            if not hit.width or not hit.height:
                continue
            local = (
                hit.left - bounds.left,
                hit.top - bounds.top,
                hit.right - bounds.left,
                hit.bottom - bounds.top,
            )
            self._paint_patch(
                surface,
                fore_patch.crop(local),
                hit,
                # The display server's text draw is PIXMAN_OP_OVER with the
                # glyph mask; fore_mode is not an arbitrary ROP3 selector.
                ropd=ROPD_OP_PUT,
                mask=glyph_mask.crop(local),
                src_input=ROPD_INPUT_BRUSH,
                dest_input=ROPD_INPUT_DEST,
            )

    def _draw_stroke(
        self, surface: Surface, parsed: dict[str, Any], body: bytes
    ) -> None:
        from PIL import Image, ImageChops, ImageDraw

        box = parsed["base"].box.normalized()
        if box.width <= 0 or box.height <= 0:
            return

        def bezier(p0: tuple[float, float], p1: tuple[float, float], p2: tuple[float, float], p3: tuple[float, float]) -> list[tuple[float, float]]:
            return [
                (
                    (1 - t) ** 3 * p0[0] + 3 * (1 - t) ** 2 * t * p1[0] + 3 * (1 - t) * t * t * p2[0] + t**3 * p3[0],
                    (1 - t) ** 3 * p0[1] + 3 * (1 - t) ** 2 * t * p1[1] + 3 * (1 - t) * t * t * p2[1] + t**3 * p3[1],
                )
                for t in (index / 16.0 for index in range(1, 17))
            ]

        polylines: list[list[tuple[float, float]]] = []
        current: list[tuple[float, float]] = []
        for segment in parsed["path"]["segments"]:
            seg_flags = int(segment["flags"])
            raw_points = [(int(x) / 16.0, int(y) / 16.0) for x, y in segment["points"]]
            if seg_flags & 1:  # SPICE_PATH_BEGIN
                if len(current) > 1:
                    polylines.append(current)
                current = []
            if seg_flags & 16:  # SPICE_PATH_BEZIER
                point_index = 0
                while point_index + 2 < len(raw_points):
                    if not current:
                        current.append(raw_points[point_index])
                    current.extend(
                        bezier(
                            current[-1],
                            raw_points[point_index],
                            raw_points[point_index + 1],
                            raw_points[point_index + 2],
                        )
                    )
                    point_index += 3
            else:
                for point in raw_points:
                    if not current or current[-1] != point:
                        current.append(point)
            if seg_flags & 2:  # SPICE_PATH_END
                if seg_flags & 8 and len(current) > 1:  # SPICE_PATH_CLOSE
                    current.append(current[0])
                if len(current) > 1:
                    polylines.append(current)
                current = []
        if len(current) > 1:
            polylines.append(current)

        line_attr = parsed.get("line_attr") or {}
        styled = bool(int(line_attr.get("flags") or 0) & 0x08)
        styles = [max(1, int(abs(int(value)) / 16)) for value in line_attr.get("style") or []]
        start_with_gap = bool(int(line_attr.get("flags") or 0) & 0x04)

        prepared_polylines = []
        for polyline in polylines:
            cumulative = [0.0]
            for start, end in zip(polyline, polyline[1:]):
                cumulative.append(
                    cumulative[-1]
                    + ((end[0] - start[0]) ** 2 + (end[1] - start[1]) ** 2) ** 0.5
                )
            prepared_polylines.append((polyline, cumulative))

        def dash_on_at(distance: float) -> bool:
            if not styled or not styles:
                return True
            pattern = list(styles)
            if start_with_gap and len(pattern) > 1:
                # sw_canvas builds a dash array shifted by one and starts at
                # its first entry, i.e. the second wire dash segment comes
                # first.  Rotate left, not right (they differ for 3+ segments).
                pattern = [*pattern[1:], pattern[0]]
            state = True
            remaining = float(pattern[0])
            index = 0
            while distance >= remaining:
                distance -= remaining
                index = (index + 1) % len(pattern)
                remaining = float(pattern[index])
                state = not state
            return state

        mask = Image.new("L", (box.width, box.height), 0)
        mask_pixels = []
        for local_y in range(box.height):
            py = box.top + local_y + 0.5
            for local_x in range(box.width):
                px = box.left + local_x + 0.5
                covered = False
                for polyline, cumulative in prepared_polylines:
                    for edge_index, (start, end) in enumerate(zip(polyline, polyline[1:])):
                        dx, dy = end[0] - start[0], end[1] - start[1]
                        length_sq = dx * dx + dy * dy
                        if length_sq <= 0:
                            continue
                        raw_t = ((px - start[0]) * dx + (py - start[1]) * dy) / length_sq
                        if raw_t < -1e-9 or raw_t > 1.0 + 1e-9:
                            continue
                        t = min(1.0, max(0.0, raw_t))
                        nearest_x = start[0] + t * dx
                        nearest_y = start[1] + t * dy
                        if (px - nearest_x) ** 2 + (py - nearest_y) ** 2 <= 0.5:
                            distance = cumulative[edge_index] + t * (length_sq ** 0.5)
                            if dash_on_at(distance):
                                covered = True
                                break
                    if covered:
                        break
                mask_pixels.append(255 if covered else 0)
        mask.putdata(mask_pixels)
        clip_mask = Image.new("L", mask.size, 0)
        clip_draw = ImageDraw.Draw(clip_mask)
        for rect in self._clip_box(parsed["base"]):
            clip_draw.rectangle(
                (
                    rect.left - box.left,
                    rect.top - box.top,
                    rect.right - box.left - 1,
                    rect.bottom - box.top - 1,
                ),
                fill=255,
            )
        mask = ImageChops.multiply(mask, clip_mask)
        brush = parsed["brush"]
        brush_type = int(brush.get("type") or 0)
        if brush_type == BRUSH_PATTERN:
            tile = self.decode_image(body, int(brush["image_offset"]))
            patch = self._tile_patch(
                tile,
                (box.width, box.height),
                (
                    box.left - int(brush.get("x") or 0),
                    box.top - int(brush.get("y") or 0),
                ),
            )
        else:
            patch = Image.new(
                "RGBA",
                (box.width, box.height),
                self._brush_color(brush, (0, 0, 0, 255)),
            )
        self._paint_patch(
            surface,
            patch,
            box,
            ropd=int(parsed.get("fore_mode") or 0),
            mask=mask,
            src_input=ROPD_INPUT_BRUSH,
            dest_input=ROPD_INPUT_DEST,
        )

    def apply(self, message_type: int, body: bytes) -> dict[str, Any]:
        parsed = parse_draw(message_type, body)
        base: DisplayBase = parsed["base"]
        surface = self._surface(base.surface_id)
        self.messages += 1
        try:
            if message_type == 302:
                brush = parsed["brush"]
                color = (0, 0, 0, 255)
                if brush["type"] == BRUSH_SOLID:
                    value = int(brush["color"])
                    color = ((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF, 0xFF)
                pattern = None
                if brush["type"] == BRUSH_PATTERN:
                    pattern = self.decode_image(body, int(brush["image_offset"]))
                for rect in self._clip_box(base):
                    if pattern is None:
                        patch = self.Image.new("RGBA", (rect.width, rect.height), color)
                    else:
                        patch = self._tile_patch(
                            pattern,
                            (rect.width, rect.height),
                            (
                                rect.left - int(brush.get("x") or 0),
                                rect.top - int(brush.get("y") or 0),
                            ),
                        )
                    self._paint_patch(
                        surface,
                        patch,
                        rect,
                        ropd=int(parsed.get("rop") or 0),
                        mask=self._mask_alpha(
                            body,
                            parsed,
                            (rect.width, rect.height),
                            (rect.left - base.box.left, rect.top - base.box.top),
                        ),
                        src_input=ROPD_INPUT_BRUSH,
                        dest_input=ROPD_INPUT_DEST,
                    )
            elif message_type in (304, 305):
                src = self.decode_image(body, int(parsed["src_offset"]))
                for rect in self._clip_box(base):
                    self._paint_patch(
                        surface,
                        src,
                        rect,
                        source_area=parsed.get("src_area"),
                        source_box=base.box,
                        ropd=int(parsed.get("rop") or 0),
                        mask=self._mask_alpha(
                            body,
                            parsed,
                            (rect.width, rect.height),
                            (rect.left - base.box.left, rect.top - base.box.top),
                        ),
                        scale_mode=int(parsed.get("scale_mode") or 0),
                        src_input=ROPD_INPUT_SRC,
                        dest_input=ROPD_INPUT_DEST,
                    )
            elif message_type == 303:
                # Opaque draws use the source bitmap as the ROPD source role,
                # but paint the brush.  This mirrors canvas_draw_opaque() in
                # spice-common, which resolves its descriptor as
                # (brush, src) and then calls draw_brush().
                self.decode_image(body, int(parsed["src_offset"]))
                brush = parsed["brush"]
                brush_image = None
                if brush.get("type") == BRUSH_PATTERN:
                    brush_image = self.decode_image(body, int(brush["image_offset"]))
                for rect in self._clip_box(base):
                    if brush_image is not None:
                        patch = self._tile_patch(
                            brush_image,
                            (rect.width, rect.height),
                            (
                                rect.left - int(brush.get("x") or 0),
                                rect.top - int(brush.get("y") or 0),
                            ),
                        )
                    else:
                        patch = self.Image.new(
                            "RGBA",
                            (rect.width, rect.height),
                            self._brush_color(brush),
                        )
                    self._paint_patch(
                        surface,
                        patch,
                        rect,
                        ropd=int(parsed.get("rop") or 0),
                        mask=self._mask_alpha(
                            body,
                            parsed,
                            (rect.width, rect.height),
                            (rect.left - base.box.left, rect.top - base.box.top),
                        ),
                        scale_mode=int(parsed.get("scale_mode") or 0),
                        src_input=ROPD_INPUT_BRUSH,
                        dest_input=ROPD_INPUT_SRC,
                    )
            elif message_type in (306, 307, 308):
                color = (0, 0, 0, 255) if message_type == 306 else (255, 255, 255, 255) if message_type == 307 else None
                for rect in self._clip_box(base):
                    if color is None:
                        pattern = None
                        patch = self.Image.new("RGBA", (rect.width, rect.height), (0, 0, 0, 255))
                        patch = self._rop_patch(patch, surface.image.crop((rect.left, rect.top, rect.right, rect.bottom)), ROPD_OP_INVERS)
                        mask = self._mask_alpha(
                            body,
                            parsed,
                            (rect.width, rect.height),
                            (rect.left - base.box.left, rect.top - base.box.top),
                        )
                        if mask is not None:
                            patch = self.Image.composite(patch, surface.image.crop((rect.left, rect.top, rect.right, rect.bottom)), mask)
                        surface.image.paste(patch, (rect.left, rect.top))
                    else:
                        patch = self.Image.new("RGBA", (rect.width, rect.height), color)
                        mask = self._mask_alpha(
                            body,
                            parsed,
                            (rect.width, rect.height),
                            (rect.left - base.box.left, rect.top - base.box.top),
                        )
                        if mask is not None:
                            patch = self.Image.composite(patch, surface.image.crop((rect.left, rect.top, rect.right, rect.bottom)), mask)
                        surface.image.paste(patch, (rect.left, rect.top))
            elif message_type == 309:
                src = self.decode_image(body, int(parsed["src_offset"])).convert("RGBA")
                brush = parsed["brush"]
                brush_patch = None
                if brush.get("type") == BRUSH_PATTERN:
                    brush_patch = self.decode_image(body, int(brush["image_offset"]))
                for rect in self._clip_box(base):
                    source_patch = self._crop_patch(
                        src,
                        parsed.get("src_area"),
                        (rect.width, rect.height),
                        int(parsed.get("scale_mode") or 0),
                        source_box=base.box,
                        dest_box=rect,
                    )
                    if brush_patch is not None:
                        pattern_patch = self._tile_patch(
                            brush_patch,
                            (rect.width, rect.height),
                            (
                                rect.left - int(brush.get("x") or 0),
                                rect.top - int(brush.get("y") or 0),
                            ),
                        )
                    else:
                        pattern_patch = self.Image.new("RGBA", (rect.width, rect.height), self._brush_color(brush))
                    rop3 = int(parsed.get("rop3") or 0)
                    result = self._rop3_patch(source_patch, pattern_patch, surface.image.crop((rect.left, rect.top, rect.right, rect.bottom)), rop3)
                    mask = self._mask_alpha(
                        body,
                        parsed,
                        (rect.width, rect.height),
                        (rect.left - base.box.left, rect.top - base.box.top),
                    )
                    if mask is not None:
                        result = self.Image.composite(result, surface.image.crop((rect.left, rect.top, rect.right, rect.bottom)), mask)
                    surface.image.paste(result, (rect.left, rect.top))
            elif message_type == 310:
                self._draw_stroke(surface, parsed, body)
            elif message_type == 311:
                self._draw_glyph_text(surface, parsed, body)
            elif message_type == 312:
                from PIL import ImageChops

                src = self.decode_image(body, int(parsed["src_offset"])).convert("RGBA")
                # spice-common converts the QXL true_color into the target
                # surface format and compares the lower 24 RGB bits.  The
                # original src_color is not the key used by the display
                # renderer.
                key = self._surface_rgb_key(surface, int(parsed["true_color"]))

                def equal_channel(channel: Any, value: int) -> Any:
                    solid = self.Image.new("L", channel.size, int(value))
                    return ImageChops.difference(channel, solid).point(
                        lambda difference: 255 if difference == 0 else 0
                    )

                for rect in self._clip_box(base):
                    patch = self._crop_patch(
                        src,
                        parsed.get("src_area"),
                        (rect.width, rect.height),
                        1,  # colorkey_scale_image always uses NEAREST
                        source_box=base.box,
                        dest_box=rect,
                    )
                    patch = self._quantize_patch_to_surface(patch, surface.format)
                    red, green, blue, _alpha = patch.split()
                    matching = ImageChops.multiply(
                        ImageChops.multiply(
                            equal_channel(red, key[0]),
                            equal_channel(green, key[1]),
                        ),
                        equal_channel(blue, key[2]),
                    )
                    # Transparent draws are a raw 32-bit blit: non-key pixels,
                    # including their alpha byte, replace the destination.
                    surface.image.paste(
                        patch,
                        (rect.left, rect.top),
                        ImageChops.invert(matching),
                    )
            elif message_type == 313:
                from PIL import ImageChops

                flags = int(parsed["alpha_flags"])
                overall_alpha = int(parsed["alpha"])
                src = self.decode_image(body, int(parsed["src_offset"])).convert("RGBA")
                source_surface_format = self._image_surface_format(
                    body, int(parsed["src_offset"])
                )
                if source_surface_format is not None and not self._surface_has_alpha(
                    source_surface_format,
                    bool(flags & ALPHA_FLAG_SRC_SURFACE_HAS_ALPHA),
                ):
                    src.putalpha(255)
                if overall_alpha == 0:
                    return parsed
                if overall_alpha != 255:
                    src.putalpha(
                        ImageChops.multiply(
                            src.getchannel("A"),
                            self.Image.new("L", src.size, overall_alpha),
                        )
                    )
                dest_has_alpha = self._surface_has_alpha(
                    surface.format,
                    bool(flags & ALPHA_FLAG_DEST_HAS_ALPHA),
                )
                for rect in self._clip_box(base):
                    patch = self._crop_patch(
                        src,
                        parsed.get("src_area"),
                        (rect.width, rect.height),
                        1,  # alpha-blend scaling uses NEAREST upstream
                        source_box=base.box,
                        dest_box=rect,
                    )
                    dest_patch = surface.image.crop(
                        (rect.left, rect.top, rect.right, rect.bottom)
                    ).convert("RGBA")
                    if not dest_has_alpha:
                        dest_patch.putalpha(255)
                    result = self._pixman_op_patch(
                        PIXMAN_OP_OVER, patch, None, dest_patch
                    )
                    if not dest_has_alpha:
                        # sw_canvas clears the high byte on xRGB surfaces after
                        # OP_OVER because some pixman paths leave 0xff there.
                        result.putalpha(0)
                    surface.image.paste(result, (rect.left, rect.top))
            elif message_type == 318:
                flags = int(parsed.get("composite_flags") or 0)
                src = self.decode_image(body, int(parsed["src_offset"])).convert("RGBA")
                if flags & COMPOSITE_SOURCE_OPAQUE:
                    src.putalpha(255)
                bbox = base.box.normalized()
                if bbox.width <= 0 or bbox.height <= 0:
                    return parsed
                src_patch = self._composite_sample(
                    src,
                    (bbox.width, bbox.height),
                    transform=parsed.get("src_transform"),
                    origin=tuple(parsed.get("src_origin") or (0, 0)),
                    repeat=(flags >> COMPOSITE_SRC_REPEAT_SHIFT) & COMPOSITE_SRC_REPEAT_MASK,
                    filter_index=(flags >> COMPOSITE_SRC_FILTER_SHIFT) & COMPOSITE_SRC_FILTER_MASK,
                )
                mask_patch = None
                component_alpha = bool(flags & COMPOSITE_COMPONENT_ALPHA)
                mask_offset = int(parsed.get("mask_offset") or 0)
                if flags & COMPOSITE_HAS_MASK and mask_offset:
                    mask_image = self.decode_image(body, mask_offset).convert("RGBA")
                    if flags & COMPOSITE_MASK_OPAQUE:
                        mask_image.putalpha(255)
                    mask_patch = self._composite_sample(
                        mask_image,
                        (bbox.width, bbox.height),
                        transform=parsed.get("mask_transform"),
                        origin=tuple(parsed.get("mask_origin") or (0, 0)),
                        repeat=(flags >> COMPOSITE_MASK_REPEAT_SHIFT) & COMPOSITE_MASK_REPEAT_MASK,
                        filter_index=(flags >> COMPOSITE_MASK_FILTER_SHIFT) & COMPOSITE_MASK_FILTER_MASK,
                    )
                dest_patch = surface.image.crop(
                    (bbox.left, bbox.top, bbox.right, bbox.bottom)
                ).convert("RGBA")
                if flags & COMPOSITE_DEST_OPAQUE:
                    dest_patch.putalpha(255)
                result = self._pixman_op_patch(
                    flags & COMPOSITE_OP_MASK,
                    src_patch,
                    mask_patch,
                    dest_patch,
                    component_alpha=component_alpha,
                )
                for rect in self._clip_box(base):
                    local = (
                        rect.left - bbox.left,
                        rect.top - bbox.top,
                        rect.right - bbox.left,
                        rect.bottom - bbox.top,
                    )
                    surface.image.paste(result.crop(local), (rect.left, rect.top))
            else:
                raise DisplayDrawError(f"draw message {message_type} has no software operation")
        except Exception as exc:
            self.last_error = str(exc)
            parsed["render_error"] = str(exc)
        return parsed

    def apply_control(self, message_type: int, body: bytes) -> dict[str, Any]:
        """Apply copy-bits and cache/palette invalidation commands."""
        reader = _Reader(body)
        if message_type == 104:
            base = _read_base(reader)
            src_x, src_y = reader.i32(), reader.i32()
            surface = self._surface(base.surface_id)
            box = base.box.normalized()
            # Snapshot before copying so overlapping tiles cannot read pixels
            # already overwritten by an earlier rectangle.
            source_image = surface.image.copy()
            for rect in self._clip_box(base):
                wanted = (
                    src_x + rect.left - box.left,
                    src_y + rect.top - box.top,
                    src_x + rect.right - box.left,
                    src_y + rect.bottom - box.top,
                )
                clipped = Rect(*wanted).intersect(
                    Rect(0, 0, surface.width, surface.height)
                )
                if clipped.width <= 0 or clipped.height <= 0:
                    continue
                dest_left = rect.left + clipped.left - wanted[0]
                dest_top = rect.top + clipped.top - wanted[1]
                surface.image.paste(
                    source_image.crop(
                        (clipped.left, clipped.top, clipped.right, clipped.bottom)
                    ),
                    (dest_left, dest_top),
                )
            self.messages += 1
            return {"type": message_type, "base": base, "src": (src_x, src_y)}
        if message_type == 105:
            count = reader.u16()
            if count > 65535:
                raise DisplayDrawError("unreasonable invalidation count")
            ids = []
            for _ in range(count):
                _kind, resource_id = reader.u8(), reader.u64()
                ids.append(resource_id)
                self.image_cache.pop(resource_id, None)
                self.mask_cache.pop(resource_id, None)
            return {"type": message_type, "ids": ids}
        if message_type == 106:
            self.image_cache.clear()
            self.mask_cache.clear()
            return {"type": message_type}
        if message_type == 107:
            palette_id = reader.u64()
            self.palette_cache.pop(palette_id, None)
            return {"type": message_type, "palette_id": palette_id}
        if message_type == 108:
            self.palette_cache.clear()
            return {"type": message_type}
        raise DisplayDrawError(f"unsupported display control message {message_type}")

    def reset_display(self) -> None:
        """Apply SPICE_MSG_DISPLAY_RESET display-channel semantics."""
        for surface in self.surfaces.values():
            color = (0, 0, 0, 255) if surface.format in (
                SURFACE_FMT_32_XRGB,
                16,
                SURFACE_FMT_16_565,
            ) else (0, 0, 0, 0)
            surface.image.paste(color, (0, 0, surface.width, surface.height))
        # spice-gtk clears palettes on reset; image cache is channel-scoped and
        # remains valid until INVAL_LIST / INVAL_ALL_PIXMAPS.
        self.palette_cache.clear()

    def png_bytes(self, surface_id: int = 0) -> bytes | None:
        surface = self.surfaces.get(int(surface_id))
        if surface is None and self.surfaces:
            surface = next(iter(self.surfaces.values()))
        if surface is None:
            return None
        image = surface.image
        if surface.format in (SURFACE_FMT_32_XRGB, 16, SURFACE_FMT_16_565):
            # Alpha bytes on xRGB/16-bit surfaces are storage, not display
            # transparency.  Only an alpha-format surface or an explicit
            # ALPHA_FLAGS_DEST_HAS_ALPHA interpretation may expose them.
            image = image.copy()
            image.putalpha(255)
        out = io.BytesIO()
        image.save(out, format="PNG")
        return out.getvalue()
