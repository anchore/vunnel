from __future__ import annotations

import functools

import pytest
from vunnel.utils import rpm


@pytest.mark.parametrize(
    ("version1", "version2", "expected"),
    [
        # no epoch tests...
        ("1", "1", 0),
        ("4.19.0a-1.el7_5", "4.19.0c-1.el7", -1),
        ("4.19.0-1.el7_5", "4.21.0-1.el7", -1),
        ("4.19.01-1.el7_5", "4.19.10-1.el7_5", -1),
        ("4.19.0-1.el7_5", "4.19.0-1.el7", 1),
        ("4.19.0-1.el7_5", "4.17.0-1.el7", 1),
        ("4.19.01-1.el7_5", "4.19.1-1.el7_5", 0),
        ("4.19.1-1.el7_5", "4.19.1-01.el7_5", 0),
        ("4.19.1", "4.19.1", 0),
        ("1.2.3-el7_5~snapshot1", "1.2.3-3-el7_5", -1),
        # numeric segments are newer than alpha segments at the same position
        ("1.0.alpha-1.el9", "1.0.1-1.el9", -1),
        ("1.0.1-1.el9", "1.0.alpha-1.el9", 1),
        ("1.0.0-1.el9", "1.0.rc1-1.el9", 1),
        ("1.0.rc1-1.el9", "1.0.0-1.el9", -1),
        ("4.18.0-372.el8", "4.18.0-372.9.1.el8", -1),
        ("4.18.0-372.9.1.el8", "4.18.0-372.el8", 1),
        # same comparisons with the epoch compare_versions receives (#1484)
        ("0:1.0.alpha-1.el9", "0:1.0.1-1.el9", -1),
        ("0:1.0.1-1.el9", "0:1.0.alpha-1.el9", 1),
        ("0:1.0.0-1.el9", "0:1.0.rc1-1.el9", 1),
        ("0:1.0.rc1-1.el9", "0:1.0.0-1.el9", -1),
        ("0:4.18.0-372.el8", "0:4.18.0-372.9.1.el8", -1),
        ("0:4.18.0-372.9.1.el8", "0:4.18.0-372.el8", 1),
        # epoch tests...
        ("1:0", "0:1", 1),
        ("1:0", "1", -1),
        ("1:2", "1", 1),
        ("2:4.19.01-1.el7_5", "4.19.1-1.el7_5", 0),
        ("4.19.01-1.el7_5", "2:4.19.1-1.el7_5", 0),
        ("0:4.19.1-1.el7_5", "2:4.19.1-1.el7_5", -1),
        ("4.19.0-1.el7_5", "12:4.19.0-1.el7", 1),
        ("3:4.19.0-1.el7_5", "4.21.0-1.el7", -1),
        ("4:1.2.3-3-el7_5", "1.2.3-el7_5~snapshot1", 1),
    ],
)
def test_compare_versions(version1, version2, expected):
    assert expected == rpm.compare_versions(version1, version2)


def test_cmp_to_key_orders_mixed_segments_like_the_rpm_parsers():
    # rhel and sles sort fixed EVRs with cmp_to_key(compare_versions). The
    # comparison has to be antisymmetric or that sort depends on input order.
    versions = [
        "0:4.18.0-372.9.1.el8",
        "0:1.0.1-1.el9",
        "0:1.0.alpha-1.el9",
        "0:4.18.0-372.el8",
        "0:1.0.0-1.el9",
        "0:1.0.rc1-1.el9",
    ]
    key = functools.cmp_to_key(rpm.compare_versions)
    forward = sorted(versions, key=key)
    backward = sorted(list(reversed(versions)), key=key)

    assert forward == backward

    def before(older: str, newer: str, ordered: list[str]) -> None:
        assert ordered.index(older) < ordered.index(newer)

    for ordered in (forward, backward):
        before("0:1.0.alpha-1.el9", "0:1.0.1-1.el9", ordered)
        before("0:1.0.rc1-1.el9", "0:1.0.0-1.el9", ordered)
        before("0:4.18.0-372.el8", "0:4.18.0-372.9.1.el8", ordered)
