from __future__ import annotations

import json
import os
import shutil
from unittest.mock import Mock

import pytest

from vunnel import result, workspace
from vunnel.providers.spring import Config, Provider, parser

# real spring.io advisories, one per case:
#   cve-2013-4152  no maven artifacts (pre-2025 style): skipped
#   cve-2018-1259  no CVSS vector, .RELEASE versions
#   cve-2018-1273  edit history, a line with no "introduced"
#   cve-2025-22232 old lines whose only fix is on a later line: last_affected
#   cve-2026-41706 lines fixed by both an enterprise and an oss release


def fake_http(pages: dict[str, dict]) -> Mock:
    def get(url, *args, **kwargs):
        body = json.dumps(pages[url]).encode()
        return Mock(content=body, json=lambda: json.loads(body))

    return Mock(get=get)


def index_page(*slugs: str) -> dict:
    return {"result": {"data": {"cves": {"nodes": [{"fields": {"slug": s}} for s in slugs]}}}}


@pytest.fixture()
def ws(tmpdir):
    return workspace.Workspace(str(tmpdir), "spring", create=True)


def test_download_saves_every_advisory(ws, monkeypatch):
    page = {"result": {"data": {"page": {"fields": {}}}}}
    pages = {
        parser.INDEX_URL: index_page("cve-2026-1", "cve-2026-2"),
        parser.ADVISORY_URL.format("cve-2026-1"): page,
        parser.ADVISORY_URL.format("cve-2026-2"): page,
    }
    monkeypatch.setattr(parser, "http", fake_http(pages))
    p = parser.Parser(ws=ws, fixdater=Mock())
    os.makedirs(p.advisory_dir)
    open(os.path.join(p.advisory_dir, "cve-2000-stale.json"), "w").close()

    p._download()

    assert os.path.exists(os.path.join(ws.input_path, "index.json"))
    assert sorted(os.listdir(p.advisory_dir)) == ["cve-2026-1.json", "cve-2026-2.json"]


@pytest.mark.parametrize(
    "index",
    [
        pytest.param({"result": {"data": {}}}, id="shape-changed"),
        pytest.param(index_page(), id="empty"),
    ],
)
def test_download_fails_loudly_on_bad_index(ws, monkeypatch, index):
    monkeypatch.setattr(parser, "http", fake_http({parser.INDEX_URL: index}))

    with pytest.raises(ValueError, match="spring.io security index"):
        parser.Parser(ws=ws, fixdater=Mock())._download()


def events(versions: list[dict]) -> list[list[dict]]:
    return [r["events"] for r in parser.to_ranges(versions)]


def test_ranges_lowest_fix_wins():
    fixes = [{"version": "7.0.6", "availability": "oss"}, {"version": "7.0.5.1", "availability": "enterprise"}]
    assert events([{"introduced": "7.0.0", "last-affected": "7.0.5", "fixes": fixes}]) == [
        [{"introduced": "7.0.0"}, {"fixed": "7.0.5.1"}],
    ]


def test_ranges_fix_from_a_later_line_stops_at_last_affected():
    later = [{"version": "4.1.6", "availability": "oss"}]
    got = events(
        [
            {"introduced": "4.1.0", "last-affected": "4.1.5", "fixes": later},
            {"introduced": "3.0.0", "last-affected": "3.0.7", "fixes": later},
        ],
    )
    assert got == [
        [{"introduced": "4.1.0"}, {"fixed": "4.1.6"}],
        [{"introduced": "3.0.0"}, {"last_affected": "3.0.7"}],
    ]


def test_ranges_missing_introduced_and_no_fix():
    assert events([{"last-affected": "5.7.23"}]) == [[{"introduced": "0"}, {"last_affected": "5.7.23"}]]


@pytest.mark.parametrize(
    "versions",
    [
        pytest.param([{"introduced": "2.0.0", "last-affected": "1.0.0"}], id="introduced-after-last"),
        pytest.param([{"introduced": "1.0.0", "last-affected": "1.0.5", "fixes": [{"version": "1.0.5"}]}], id="fix-not-after-last"),
        pytest.param([{"introduced": "1.0.0", "last-affected": "1.0.x"}], id="bad-version"),
        pytest.param([], id="no-ranges"),
    ],
)
def test_ranges_reject_untrustworthy_data(versions):
    with pytest.raises(ValueError):
        parser.to_ranges(versions)


def run_provider(helpers, monkeypatch):
    ws = helpers.provider_workspace_helper(name=Provider.name())
    c = Config()
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    p = Provider(root=ws.root, config=c)
    shutil.copytree(helpers.local_dir("test-fixtures/input"), ws.input_dir, dirs_exist_ok=True)
    monkeypatch.setattr(p.parser, "_download", lambda: None)
    p.update(None)
    return ws


def test_provider_schema(helpers, disable_get_requests, auto_fake_fixdate_finder, monkeypatch):
    ws = run_provider(helpers, monkeypatch)

    assert ws.num_result_entries() == 4
    assert ws.result_schemas_valid(require_entries=True)


def test_provider_via_snapshot(helpers, disable_get_requests, auto_fake_fixdate_finder, monkeypatch):
    run_provider(helpers, monkeypatch).assert_result_snapshots()
