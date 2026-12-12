"""CMSS ZIP/H.264 display stream decoder and tile compositor.

The CMSS display channel divides a surface into dynamic tiles.  Observed
layouts include four 320x1024 streams and sixteen 160x512 streams for a
1280x1024 desktop; the stream-create rectangles define the active layout.
Type-127 packets are standard SPICE stream-data headers plus a vendor
ZIP/H.264 payload.  The vendor libavcodec exposes the ZIP segment decoder as
a modified H.264 decoder with two extra exported options; the small helper in
``vendor/zipdec`` drives that public ABI without starting the desktop client
or its GUI.
"""
from __future__ import annotations

import io
import os
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Iterable


def _vendor_dir() -> Path:
    return Path(os.environ.get("YD_ZIPDEC_DIR") or (Path(__file__).with_name("vendor") / "zipdec"))


def decoder_available() -> bool:
    d = _vendor_dir()
    return (d / "zipdec").is_file() and os.access(d / "zipdec", os.X_OK)


def _records(packets: Iterable[dict[str, Any]]) -> bytes:
    out = bytearray()
    for pkt in packets:
        data = bytes(pkt.get("data") or b"")
        sid = int(pkt.get("stream_id") or 0)
        # Stream zero is valid.  In particular, fresh sessions can use tile
        # ids 0..3 for the four-column layout; dropping id zero leaves the
        # left quarter of the desktop black.
        if not data or sid < 0:
            continue
        out.extend(struct.pack("<II", sid, len(data)))
        out.extend(data)
    return bytes(out)


def _tile_rgb(path: Path, width: int, height: int):
    """Convert the vendor helper's three packed planes to RGB.

    The custom ZIP decoder dynamically returns either YUV444P (usually for
    the four large streams) or YUV420P (usually for the sixteen half-size
    streams).  The helper copies each plane using the visible width and full
    frame height, which makes the 420P file look superficially like three
    444P planes.  Treating 420P chroma as 444P paints every second half-tile
    bright green.

    For 420P, the helper's U block runs past the real half-height U plane and
    into V.  This gives a deterministic layout signature: the final row of
    the U block equals the middle row of the V block.  Use that to select the
    correct conversion without changing the already validated vendor helper.
    """
    from PIL import Image

    raw = path.read_bytes()
    plane = width * height
    half_w = max(1, width // 2)
    half_h = max(1, height // 2)

    # Current helpers write a small format sidecar and pack the visible part
    # of each plane.  YUV420P/YUV422P therefore use a chroma plane that is
    # half-width (and, for 420, half-height).  Older helper output omitted the
    # sidecar and copied a full visible-width row from the stride-padded
    # frame; retain the layout-signature fallback for those files.
    fmt_info: list[int] = []
    fmt_path = path.with_suffix(".fmt")
    if fmt_path.is_file():
        try:
            fmt_info = [int(x) for x in fmt_path.read_text(encoding="ascii").split()]
        except (OSError, ValueError):
            fmt_info = []

    if len(fmt_info) >= 3:
        pix_fmt = int(fmt_info[0])
        is_420 = pix_fmt in (0, 12)  # AV_PIX_FMT_YUV420P / YUVJ420P
        is_422 = pix_fmt in (4, 13)  # AV_PIX_FMT_YUV422P / YUVJ422P
        cw = half_w if (is_420 or is_422) else width
        ch = half_h if is_420 else height
        u_size = cw * ch
        expected = plane + 2 * u_size
        if len(raw) != expected:
            raise ValueError(
                f"unexpected decoded plane size {len(raw)} for {width}x{height} fmt {pix_fmt}"
            )
        u_block = raw[plane : plane + u_size]
        v_block = raw[plane + u_size : plane + 2 * u_size]
        u = Image.frombytes("L", (cw, ch), u_block)
        v = Image.frombytes("L", (cw, ch), v_block)
        if (cw, ch) != (width, height):
            u = u.resize((width, height), Image.Resampling.BILINEAR)
            v = v.resize((width, height), Image.Resampling.BILINEAR)
    else:
        if len(raw) != plane * 3:
            raise ValueError(f"unexpected decoded plane size {len(raw)} for {width}x{height}")
        u_block = raw[plane : plane * 2]
        v_block = raw[plane * 2 : plane * 3]
        is_420 = (
            width % 2 == 0
            and height % 2 == 0
            and u_block[(height - 1) * width : (height - 1) * width + half_w]
            == v_block[(half_h - 1) * width : (half_h - 1) * width + half_w]
        )
        if is_420:
            u = Image.new("L", (half_w, half_h))
            v = Image.new("L", (half_w, half_h))
            for row in range(half_h):
                start = row * width
                u.paste(Image.frombytes("L", (half_w, 1), u_block[start : start + half_w]), (0, row))
                v.paste(Image.frombytes("L", (half_w, 1), v_block[start : start + half_w]), (0, row))
            u = u.resize((width, height), Image.Resampling.BILINEAR)
            v = v.resize((width, height), Image.Resampling.BILINEAR)
        else:
            u = Image.frombytes("L", (width, height), u_block)
            v = Image.frombytes("L", (width, height), v_block)
    y = Image.frombytes("L", (width, height), raw[:plane])
    return Image.merge("YCbCr", (y, u, v)).convert("RGB")


def decode_frame(
    packets: Iterable[dict[str, Any]],
    streams: dict[int, dict[str, Any]],
    *,
    width: int = 1280,
    height: int = 1024,
):
    """Decode type-127 packets and return a composited Pillow RGB image."""
    from PIL import Image

    vendor = _vendor_dir()
    if not decoder_available():
        raise RuntimeError(f"CMSS ZIP decoder helper not found in {vendor}")
    rec = _records(packets)
    if not rec:
        raise ValueError("no display video packets")
    with tempfile.TemporaryDirectory(prefix="yd-zipdec-") as td:
        root = Path(td)
        src = root / "packets.bin"
        src.write_bytes(rec)
        prefix = root / "tile"
        env = os.environ.copy()
        env["LD_LIBRARY_PATH"] = str(vendor) + (
            ":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else ""
        )
        proc = subprocess.run(
            [str(vendor / "zipdec"), str(src), str(prefix)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
            timeout=90,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                "ZIP decoder failed: " + proc.stderr.decode("utf-8", "replace")[-800:]
            )
        canvas = Image.new("RGB", (max(1, int(width)), max(1, int(height))), "black")
        decoded = []
        for sid, info in (streams or {}).items():
            p = root / f"tile_{int(sid)}.yuv"
            if not p.is_file() or p.stat().st_size == 0:
                continue
            sw = int(info.get("width") or info.get("source_width") or 320)
            sh = int(info.get("height") or info.get("source_height") or 1024)
            tile = _tile_rgb(p, sw, sh)
            left = int(info.get("left") or 0)
            top = int(info.get("top") or 0)
            canvas.paste(tile, (left, top))
            decoded.append({"stream_id": int(sid), "left": left, "top": top, "width": sw, "height": sh})
        if not decoded:
            raise RuntimeError("ZIP decoder returned no complete tile")
        out = io.BytesIO()
        canvas.save(out, format="PNG", optimize=True)
        return out.getvalue(), decoded

