from __future__ import annotations

import dataclasses
import inspect

import pytest

from vunnel.utils import csaf_types
from vunnel.utils.csaf_types import CSAFDoc

CSAF_CLASSES = [c for _, c in inspect.getmembers(csaf_types, inspect.isclass) if dataclasses.is_dataclass(c) and c.__module__ == csaf_types.__name__]


def test_every_default_is_none_or_empty_list():
    # CSAFDoc.to_dict() relies on exclude_defaults dropping exactly the None/[] keys. A field
    # defaulting to anything else would silently vanish from hummingbird payloads when set to it.
    assert len(CSAF_CLASSES) > 20
    for cls in CSAF_CLASSES:
        for f in dataclasses.fields(cls):
            if not f.init:
                continue
            if f.default is not dataclasses.MISSING:
                assert f.default is None, f"{cls.__name__}.{f.name}"
            elif f.default_factory is not dataclasses.MISSING:
                assert f.default_factory is list, f"{cls.__name__}.{f.name}"


DOC = b"""{
  "document": {
    "category": "csaf_vex", "csaf_version": "2.0", "title": "t",
    "publisher": {"category": "vendor", "name": "n", "namespace": "https://example.com"},
    "tracking": {
      "current_release_date": "d", "id": "CVE-1", "initial_release_date": "d", "status": "final", "version": "1",
      "generator": {"date": "d", "engine": {"name": "e", "version": "1"}},
      "revision_history": [{"date": "d", "number": "1", "summary": "s"}]
    }
  },
  "product_tree": {"branches": [{"category": "product_version", "name": "p", "product": {"name": "p", "product_id": "p-1"}}]},
  "vulnerabilities": [{
    "title": "t", "cve": "CVE-1", "references": [],
    "product_status": {"fixed": ["p-1"]},
    "scores": [{"products": ["p-1"], "cvss_v3": {"baseScore": SCORE, "baseSeverity": "HIGH", "vectorString": "v", "version": 3.1}}]
  }]
}"""


def test_round_trip():
    doc = CSAFDoc.from_json(DOC.replace(b"SCORE", b"7"))
    score = doc.vulnerabilities[0].scores[0].cvss_v3
    assert score is not None
    # numbers in str fields are coerced (mashumaro did the same)
    assert (score.base_score, score.version) == (7.0, "3.1")
    # ...but formatted by pydantic, not str(float) like mashumaro: 3.0 becomes "3"
    doc_30 = CSAFDoc.from_json(DOC.replace(b"SCORE", b"7").replace(b'"version": 3.1', b'"version": 3.0'))
    assert doc_30.vulnerabilities[0].scores[0].cvss_v3.version == "3"

    d = doc.to_dict()
    # empty lists and None are omitted, except references which defaults to None
    assert d["product_tree"] == {"branches": [{"category": "product_version", "name": "p", "product": {"name": "p", "product_id": "p-1"}}]}
    assert d["vulnerabilities"][0] == {
        "title": "t",
        "cve": "CVE-1",
        "references": [],
        "product_status": {"fixed": ["p-1"]},
        "scores": [{"products": ["p-1"], "cvss_v3": {"baseScore": 7.0, "baseSeverity": "HIGH", "vectorString": "v", "version": "3.1"}}],
    }
    assert "notes" not in d["document"]
    assert "lang" not in d["document"]


def test_nan_rejected():
    with pytest.raises(ValueError):
        CSAFDoc.from_json(DOC.replace(b"SCORE", b"NaN"))


def test_nan_in_str_field_rejected():
    # coerce_numbers_to_str would read this as "NaN"; jsonio rejects the literal at parse time like orjson did
    with pytest.raises(ValueError):
        CSAFDoc.from_json(DOC.replace(b"SCORE", b"7").replace(b'"version": 3.1', b'"version": NaN'))


def test_overflow_in_float_field_rejected():
    # the adapter's allow_inf_nan=False rejects inf in a float field
    with pytest.raises(ValueError):
        CSAFDoc.from_json(DOC.replace(b"SCORE", b"1e400"))


def test_overflow_in_str_field_reads_as_inf():
    # a known difference: orjson rejected this; coerce_numbers_to_str now reads it as "inf"
    doc = CSAFDoc.from_json(DOC.replace(b"SCORE", b"7").replace(b'"version": 3.1', b'"version": 1e400'))
    assert doc.vulnerabilities[0].scores[0].cvss_v3.version == "inf"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        pytest.param(b'"csaf_version": "2.0", "title": "t"', b'"csaf_version": "2.0", "title": null', id="null in required str"),
        pytest.param(b'"fixed": ["p-1"]', b'"fixed": "p-1"', id="str in list[str]"),
    ],
)
def test_type_mismatch_rejected(old, new):
    doc = DOC.replace(b"SCORE", b"7")
    assert old in doc
    with pytest.raises(ValueError):
        CSAFDoc.from_json(doc.replace(old, new))
