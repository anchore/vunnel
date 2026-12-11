from __future__ import annotations

from typing import Any

import pydantic_core

# the one place vunnel's JSON options live: reject NaN/Infinity on read and write them as null,
# matching what vunnel has always written.


def loads(data: bytes | str) -> Any:
    """parse a JSON document. Raises ValueError on invalid JSON (including NaN/Infinity and invalid UTF-8)."""
    return pydantic_core.from_json(data, allow_inf_nan=False)


def dumps(obj: Any, indent: bool = False) -> bytes:
    """serialize obj to compact UTF-8 JSON bytes (2-space indented when indent=True). Dataclasses serialize
    as their declared fields only."""
    return pydantic_core.to_json(obj, indent=2 if indent else None, inf_nan_mode="null")
