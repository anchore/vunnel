from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pydantic_core

if TYPE_CHECKING:
    from pydantic import TypeAdapter

# the one place vunnel's JSON options live: reject NaN/Infinity literals on read, and write NaN/Infinity as null,
# matching what vunnel has always written.


def loads(data: bytes | str) -> Any:
    """parse a JSON document. Raises ValueError on invalid JSON, NaN/Infinity literals, invalid UTF-8 and lone
    surrogates. A number out of double range (1e400) parses as inf, which dumps writes as null."""
    # ponytail: overflow is not rejected (orjson did). A python walk to catch it cost 2-4x the parse.
    return pydantic_core.from_json(_to_bytes(data), allow_inf_nan=False)  # noqa: TID251


def validate_json[T](adapter: TypeAdapter[T], data: bytes | str) -> T:
    """validate a JSON document straight into the adapter's type, rejecting everything loads rejects."""
    data = _to_bytes(data)
    # adapter.validate_json accepts NaN/Infinity literals anywhere: allow_inf_nan=False in a pydantic config only
    # checks float fields, so every document goes through loads first and fails the same way. The loads result is
    # dropped before the adapter runs, so peak memory stays that of one parse.
    loads(data)
    return adapter.validate_json(data)


def dumps(obj: Any, indent: bool = False) -> bytes:
    """serialize obj to compact UTF-8 JSON bytes (2-space indented when indent=True). Dataclasses serialize
    as their declared fields only."""
    return pydantic_core.to_json(obj, indent=2 if indent else None, inf_nan_mode="null")  # noqa: TID251


def _to_bytes(data: bytes | str) -> bytes:
    # a str with a lone surrogate raises UnicodeEncodeError (a ValueError) here; pydantic_core raises TypeError
    return data.encode() if isinstance(data, str) else data

