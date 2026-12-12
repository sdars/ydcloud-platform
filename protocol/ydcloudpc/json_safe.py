"""Safe JSON projection for protocol status and diagnostic payloads.

Protocol frames contain both JSON-friendly values and raw bytes.  Status files
and the Rust bridge must never be able to terminate a long-lived helper just
because one diagnostic field happens to be binary.  Keep the conversion
centralized here so every write boundary applies the same rules.
"""
from __future__ import annotations

import dataclasses
import json
import math
from pathlib import Path
from typing import Any


_MAX_DEPTH = 12
_MAX_ITEMS = 4096
_MAX_STRING = 32 * 1024


def _binary_label(value: bytes | bytearray | memoryview) -> str:
    """Describe binary data without serializing or exposing its contents."""
    length = len(value)
    return f"<binary:{length} bytes>"


def to_jsonable(value: Any, *, _depth: int = 0, _seen: set[int] | None = None) -> Any:
    """Convert heterogeneous runtime values into a JSON-serializable tree.

    The output is intentionally diagnostic-only: bytes become a length marker
    rather than hex/base64 data, and oversized collections are bounded.  This
    prevents an unbounded protocol buffer from blocking a status write and
    prevents accidental binary leakage into the operator API.
    """
    if value is None or isinstance(value, (bool, int, str)):
        if isinstance(value, str) and len(value) > _MAX_STRING:
            return value[:_MAX_STRING] + "…<truncated>"
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return _binary_label(value)
    if isinstance(value, Path):
        return str(value)
    if _depth >= _MAX_DEPTH:
        return "<max-depth>"

    seen = _seen if _seen is not None else set()
    identity = id(value)
    if identity in seen:
        return "<recursive>"

    if isinstance(value, dict):
        seen.add(identity)
        out: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_ITEMS:
                out["<truncated>"] = f"{len(value) - _MAX_ITEMS} more items"
                break
            out[str(key)] = to_jsonable(item, _depth=_depth + 1, _seen=seen)
        seen.discard(identity)
        return out

    if isinstance(value, (list, tuple, set, frozenset)):
        seen.add(identity)
        items = list(value)
        if isinstance(value, (set, frozenset)):
            items = sorted(items, key=lambda item: repr(item))
        out = [
            to_jsonable(item, _depth=_depth + 1, _seen=seen)
            for item in items[:_MAX_ITEMS]
        ]
        if len(items) > _MAX_ITEMS:
            out.append(f"<truncated:{len(items) - _MAX_ITEMS} more items>")
        seen.discard(identity)
        return out

    if dataclasses.is_dataclass(value):
        if identity in seen:
            return "<recursive>"
        seen.add(identity)
        out = to_jsonable(
            {field.name: getattr(value, field.name) for field in dataclasses.fields(value)},
            _depth=_depth + 1,
            _seen=seen,
        )
        seen.discard(identity)
        return out

    # Exceptions and other opaque runtime objects are still useful as labels,
    # but must not escape as non-JSON values.
    text = str(value)
    return text[:_MAX_STRING] + ("…<truncated>" if len(text) > _MAX_STRING else "")


def dumps(value: Any, **kwargs: Any) -> str:
    """Serialize a protocol payload after applying :func:`to_jsonable`."""
    kwargs.setdefault("ensure_ascii", False)
    kwargs.setdefault("allow_nan", False)
    return json.dumps(to_jsonable(value), **kwargs)
