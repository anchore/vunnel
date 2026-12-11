import dataclasses

import pytest

from vunnel import result
from vunnel.utils import jsonio


@pytest.mark.parametrize("doc", [b"NaN", b"[Infinity]", b'{"a": -Infinity}', "[NaN]", b"\xff", b"[1,]"])
def test_loads_rejects(doc):
    with pytest.raises(ValueError):
        jsonio.loads(doc)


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
