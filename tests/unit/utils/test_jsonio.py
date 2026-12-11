import dataclasses
import math
from typing import Any

import pytest
from pydantic import TypeAdapter

from vunnel import result
from vunnel.utils import jsonio

_ANY = TypeAdapter(Any)

# inputs orjson rejected that jsonio still rejects; loads and validate_json must both raise ValueError on each
REJECTED = [
    pytest.param(b"NaN", id="nan literal"),
    pytest.param(b"[Infinity]", id="infinity literal"),
    pytest.param(b'{"a": -Infinity}', id="negative infinity literal"),
    pytest.param("[NaN]", id="nan literal in str"),
    pytest.param(b'{"version": NaN}', id="nan where a str is expected"),
    pytest.param(b"\xff", id="invalid utf-8"),
    pytest.param(b'"\xed\xa0\x80"', id="lone surrogate in bytes"),
    pytest.param(b'"\\ud800"', id="escaped lone surrogate"),
    pytest.param('"\ud800"', id="lone surrogate in str"),
    pytest.param(b"[" * 1025 + b"]" * 1025, id="depth over orjson's 1024"),
    pytest.param(b"[1,]", id="trailing comma"),
]


@pytest.mark.parametrize("doc", REJECTED)
@pytest.mark.parametrize("parse", [jsonio.loads, lambda d: jsonio.validate_json(_ANY, d)], ids=["loads", "validate_json"])
def test_rejects(parse, doc):
    with pytest.raises(ValueError):
        parse(doc)


@pytest.mark.parametrize("parse", [jsonio.loads, lambda d: jsonio.validate_json(_ANY, d)], ids=["loads", "validate_json"])
def test_depth_250_rejected_unlike_orjson(parse):
    # a known difference: orjson allowed nesting up to 1024, jsonio stops at about 200
    with pytest.raises(ValueError):
        parse(b"[" * 250 + b"]" * 250)


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        pytest.param(b"[1e400]", [math.inf], id="overflow"),
        pytest.param(b"[1, -1e999]", [1, -math.inf], id="negative overflow"),
        pytest.param(b'{"a": {"b": [1E+400]}}', {"a": {"b": [math.inf]}}, id="nested overflow"),
        pytest.param(b"[1" + b"0" * 400 + b".0]", [math.inf], id="overflow without exponent"),
    ],
)
@pytest.mark.parametrize("parse", [jsonio.loads, lambda d: jsonio.validate_json(_ANY, d)], ids=["loads", "validate_json"])
def test_overflow_parses_as_inf_and_dumps_as_null(parse, doc, expected):
    # a known difference: orjson rejected these. Checking for them cost 2-4x the parse, so they parse as inf
    got = parse(doc)
    assert got == expected
    assert b"null" in jsonio.dumps(got)


@pytest.mark.parametrize(
    ("doc", "expected"),
    [
        (b'["NaN", "Infinity", "1e400"]', ["NaN", "Infinity", "1e400"]),
        (b'{"d": "sha256:3e123", "k": "a:1e400"}', {"d": "sha256:3e123", "k": "a:1e400"}),
        (b"[1e308, 1e-400]", [1e308, 0.0]),
    ],
)
@pytest.mark.parametrize("parse", [jsonio.loads, lambda d: jsonio.validate_json(_ANY, d)], ids=["loads", "validate_json"])
def test_accepts_lookalikes(parse, doc, expected):
    assert parse(doc) == expected


@pytest.mark.parametrize("parse", [jsonio.loads, lambda d: jsonio.validate_json(_ANY, d)], ids=["loads", "validate_json"])
def test_401_digit_int_is_exact(parse):
    # a known difference: orjson rejected this int, jsonio returns it exact
    assert parse(b"1" + b"0" * 400) == 10**400


def test_loads_str_and_bytes():
    assert jsonio.loads(b'{"a": [1, "\xc3\xa9"]}') == jsonio.loads('{"a": [1, "é"]}') == {"a": [1, "é"]}


def test_big_ints_round_trip():
    big = [2**64 + 1, -(2**70)]
    assert jsonio.loads(jsonio.dumps(big)) == big
    assert jsonio.dumps(big) == b"[18446744073709551617,-1180591620717411303424]"


def test_dumps_nan_and_infinity_as_null():
    assert jsonio.dumps([float("nan"), float("inf"), float("-inf")]) == b"[null,null,null]"


def test_dumps_non_ascii_as_raw_utf8():
    assert jsonio.dumps({"name": "é 😀"}) == '{"name":"é 😀"}'.encode()


def test_dumps_floats():
    # epss percentiles are small floats; these must not become "7e-05"
    assert jsonio.dumps([0.00007, 9.8, 100.0, 1e16, 1.5e-7]) == b"[0.00007,9.8,100.0,1e+16,1.5e-7]"


def test_dumps_indent():
    assert jsonio.dumps({"a": [1, {"b": None}], "c": {}}, indent=True) == b'{\n  "a": [\n    1,\n    {\n      "b": null\n    }\n  ],\n  "c": {}\n}'


def test_dumps_envelope_with_nested_dataclass():
    @dataclasses.dataclass
    class Fix:
        version: str
        date: str | None = None

    @dataclasses.dataclass
    class Payload:
        id: str
        score: float
        fixes: list[Fix]
        extra: dict[str, object]

    payload = Payload(id="CVE-2024-0001", score=9.8, fixes=[Fix("1.0"), Fix("2.0", "2024-01-02")], extra={"k": [1, None]})
    # non-field attributes are not written
    payload.not_a_field = True  # type: ignore[attr-defined]
    env = result.Envelope(schema="https://example.com/schema.json", identifier="ns/CVE-2024-0001", item=payload)

    # pinned bytes: catches serializer drift on a pydantic-core bump
    assert jsonio.dumps(env) == (
        b'{"schema":"https://example.com/schema.json","identifier":"ns/CVE-2024-0001","item":'
        b'{"id":"CVE-2024-0001","score":9.8,"fixes":[{"version":"1.0","date":null},{"version":"2.0","date":"2024-01-02"}],'
        b'"extra":{"k":[1,null]}}}'
    )
