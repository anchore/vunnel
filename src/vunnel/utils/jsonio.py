from __future__ import annotations

import math
import re
from typing import TYPE_CHECKING, Any

import pydantic_core

if TYPE_CHECKING:
    from pydantic import TypeAdapter

# the one place vunnel's JSON options live: reject on read what orjson rejected, and write NaN/Infinity as null,
# matching what vunnel has always written.

# a number token that could read as inf or NaN: a NaN/Infinity literal, an exponent of 3+ digits, or 200+ integer
# digits (with a 2-digit exponent a double needs 210+ to overflow). A token only follows the start, ":", "," or "[",
# and only ends at ",", "]", "}" or the end, so this never misses one. Requiring the end delimiter keeps sha256
# digests and kernel register dumps inside strings from matching (they hit ~1/3 of RHEL/SLES CSAF bytes without it).
# A match inside a string only costs the extra check below.
_SUSPECT_NUMBER = re.compile(rb"(?:\A|[:,\[])\s*-?(?:NaN|Infinity|\d+(?:\.\d+)?[eE]\+?\d{3,}|\d{200}[\d.eE+-]*)(?=\s*(?:[,\]}]|\Z))")


def loads(data: bytes | str) -> Any:
    """parse a JSON document. Raises ValueError on invalid JSON, NaN/Infinity, numbers out of double range
    (1e400), invalid UTF-8 and lone surrogates."""
    data = _to_bytes(data)
    obj = pydantic_core.from_json(data, allow_inf_nan=False)  # noqa: TID251
    # allow_inf_nan only rejects the literals: an overflowing number still parses, as inf
    if _SUSPECT_NUMBER.search(data) and _has_inf(obj):
        raise ValueError("number out of range for a double")
    return obj


def validate_json[T](adapter: TypeAdapter[T], data: bytes | str) -> T:
    """validate a JSON document straight into the adapter's type, rejecting everything loads rejects."""
    data = _to_bytes(data)
    # adapter.validate_json parses NaN/Infinity/1e400 anywhere: allow_inf_nan=False in a pydantic config only checks
    # float fields. A document with a suspect token goes through loads first so it fails the same way.
    # ponytail: full second parse only for suspect documents, which keeps validate_json's memory win for the rest
    if _SUSPECT_NUMBER.search(data):
        loads(data)
    return adapter.validate_json(data)


def dumps(obj: Any, indent: bool = False) -> bytes:
    """serialize obj to compact UTF-8 JSON bytes (2-space indented when indent=True). Dataclasses serialize
    as their declared fields only."""
    return pydantic_core.to_json(obj, indent=2 if indent else None, inf_nan_mode="null")  # noqa: TID251


def _to_bytes(data: bytes | str) -> bytes:
    # a str with a lone surrogate raises UnicodeEncodeError (a ValueError) here; pydantic_core raises TypeError
    return data.encode() if isinstance(data, str) else data


def _has_inf(obj: Any) -> bool:
    if isinstance(obj, float):
        return math.isinf(obj)
    if isinstance(obj, dict):
        return any(_has_inf(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_has_inf(v) for v in obj)
    return False
