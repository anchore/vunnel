import json
import os
import shutil
import zipfile
from unittest.mock import patch

import pytest

from vunnel import result, schema
from vunnel.providers.seal import Config, Provider
from vunnel.providers.seal.parser import Parser


def prepare_workspace(helpers):
    workspace = helpers.provider_workspace_helper(name=Provider.name())
    shutil.copytree(helpers.local_dir("test-fixtures/input"), workspace.input_dir, dirs_exist_ok=True)
    return workspace


def make_parser(workspace, **kwargs):
    config = Config()
    return Parser(
        ws=workspace,
        urls=[config.url, config.renamed_url],
        compatible_schema=Provider.compatible_schema,
        skip_download=kwargs.pop("skip_download", True),
        **kwargs,
    )


def make_provider(workspace):
    config = Config()
    config.runtime.result_store = result.StoreStrategy.FLAT_FILE
    config.runtime.skip_download = True
    return Provider(root=workspace.root, config=config)


def write_record(workspace, feed, filename, content):
    with open(os.path.join(workspace.input_dir, feed, "osv", filename), "w") as f:
        f.write(content if isinstance(content, str) else json.dumps(content))


def test_provider_schema(helpers, auto_fake_fixdate_finder, disable_get_requests):
    workspace = prepare_workspace(helpers)
    provider = make_provider(workspace)

    urls, count = provider.update(None)

    assert urls == [Config().url, Config().renamed_url]
    assert count == 4
    assert workspace.num_result_entries() == 4
    assert workspace.result_schemas_valid(require_entries=True)


def test_provider_via_snapshot(helpers, auto_fake_fixdate_finder, disable_get_requests):
    workspace = prepare_workspace(helpers)
    provider = make_provider(workspace)

    provider.update(None)

    workspace.assert_result_snapshots()


def test_parser_merges_feeds_by_id(helpers, auto_fake_fixdate_finder):
    # both feeds name their records by the upstream vulnerability, so a record of each feed shares an id
    workspace = prepare_workspace(helpers)
    parser = make_parser(workspace)

    records = {vuln_id: record for vuln_id, _, record in parser.get()}

    assert sorted(records) == ["CVE-2005-3745", "CVE-2012-6708", "CVE-2019-10906", "CVE-2026-105239"]
    assert [a["package"]["name"] for a in records["CVE-2012-6708"]["affected"]] == [
        "jquery-ui",
        "jquery",
        "@seal-security/jquery-ui",
        "@seal-security/jquery",
    ]
    # a record of one feed alone is emitted as published
    assert [a["package"]["name"] for a in records["CVE-2026-105239"]["affected"]] == ["log4net"]
    assert parser.skipped == 0


def test_parser_keeps_latest_modified_date_and_drops_repeated_packages(helpers, auto_fake_fixdate_finder):
    workspace = prepare_workspace(helpers)
    with open(os.path.join(workspace.input_dir, "feed-0", "osv", "CVE-2005-3745.json")) as f:
        upstream_named = json.load(f)
    renamed = dict(upstream_named, modified="2030-01-01T00:00:00Z")
    write_record(workspace, "feed-1", "CVE-2005-3745.json", renamed)
    parser = make_parser(workspace)

    records = {vuln_id: record for vuln_id, _, record in parser.get()}

    assert records["CVE-2005-3745"]["modified"] == "2030-01-01T00:00:00Z"
    assert [a["package"]["name"] for a in records["CVE-2005-3745"]["affected"]] == ["struts:struts"]


def test_parser_patches_fix_dates(helpers, auto_fake_fixdate_finder):
    # the record's published date (2005-11-22) is the upstream CVE's, so it must not be taken as the date of
    # the sealed fix
    workspace = prepare_workspace(helpers)
    parser = make_parser(workspace)

    records = {vuln_id: record for vuln_id, _, record in parser.get()}

    struts = records["CVE-2005-3745"]["affected"][0]["ranges"][0]
    assert struts["database_specific"]["anchore"]["fixes"] == [
        {"version": "1.1+sp2p2", "date": "2024-01-01", "kind": "first-observed"},
    ]


def test_parser_passes_every_ecosystem_through(helpers, auto_fake_fixdate_finder):
    # the provider does not judge an affected package: the consumer of the record decides what it means
    workspace = prepare_workspace(helpers)
    parser = make_parser(workspace)

    records = {vuln_id: record for vuln_id, _, record in parser.get()}

    assert [a["package"]["ecosystem"] for a in records["CVE-2019-10906"]["affected"]] == [
        "Seal:Red Hat:7",
        "Seal:PyPI",
        "Seal:Red Hat:7",
        "Seal:PyPI",
    ]


@pytest.mark.parametrize(
    "content, reason",
    [
        ('{"id": "CVE-0000-0001", "affected": []}', "CVE-0000-0001 has no schema_version"),
        ('{"id": "CVE-0000-0001", "schema_version": "2.0.0"}', "CVE-0000-0001 uses unsupported OSV schema version 2.0.0"),
        ('{"id": "CVE-0000-0001", ', "feed-0/osv/CVE-0000-0001.json is not valid JSON"),
        ('["CVE-0000-0001"]', "feed-0/osv/CVE-0000-0001.json is not an OSV record"),
        (
            '{"id": "CVE-0000-0001", "schema_version": "1.4.0", "affected": [null]}',
            "CVE-0000-0001 has an affected package that is not an OSV object",
        ),
    ],
)
def test_parser_skips_invalid_record_and_emits_the_rest(helpers, auto_fake_fixdate_finder, caplog, content, reason):
    workspace = prepare_workspace(helpers)
    write_record(workspace, "feed-0", "CVE-0000-0001.json", content)
    parser = make_parser(workspace)

    records = [vuln_id for vuln_id, _, _ in parser.get()]

    assert records == ["CVE-2005-3745", "CVE-2012-6708", "CVE-2019-10906", "CVE-2026-105239"]
    assert parser.skipped == 1
    assert reason in caplog.text


def test_parser_downloads_and_extracts_each_feed(helpers, tmpdir, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(name=Provider.name())
    fixtures = helpers.local_dir("test-fixtures/input")
    archives = {}
    for feed in ("feed-0", "feed-1"):
        archive = os.path.join(tmpdir, f"{feed}.zip")
        with zipfile.ZipFile(archive, "w") as zf:
            for filename in sorted(os.listdir(os.path.join(fixtures, feed, "osv"))):
                zf.write(os.path.join(fixtures, feed, "osv", filename), filename)
            # an entry escaping the extraction directory is not written
            zf.writestr("../escaped.json", "{}")
        archives[feed] = archive
    config = Config()
    by_url = {config.url: archives["feed-0"], config.renamed_url: archives["feed-1"]}

    def download(url, dest, logger, timeout):
        shutil.copyfile(by_url[url], dest)

    parser = make_parser(workspace, skip_download=False)
    with patch("vunnel.utils.http_wrapper.download_to_file", side_effect=download) as downloaded:
        records = [vuln_id for vuln_id, _, _ in parser.get()]

    assert [call.args[0] for call in downloaded.call_args_list] == [config.url, config.renamed_url]
    assert records == ["CVE-2005-3745", "CVE-2012-6708", "CVE-2019-10906", "CVE-2026-105239"]
    assert not os.path.exists(os.path.join(workspace.input_dir, "feed-0", "escaped.json"))


def test_parser_skip_download_requires_downloaded_feeds(helpers, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(name=Provider.name())
    parser = make_parser(workspace)

    with pytest.raises(RuntimeError, match="Seal feed has not been downloaded"):
        list(parser.get())


def test_provider_fails_when_no_record_is_read(helpers, auto_fake_fixdate_finder, disable_get_requests):
    workspace = prepare_workspace(helpers)
    for feed in ("feed-0", "feed-1"):
        shutil.rmtree(os.path.join(workspace.input_dir, feed, "osv"))
        os.makedirs(os.path.join(workspace.input_dir, feed, "osv"))
    provider = make_provider(workspace)

    with pytest.raises(RuntimeError, match="no Seal record could be read from the feeds"):
        provider.update(None)


@pytest.mark.parametrize("schema_version, expected", [("1.4.0", schema.OSVSchema("1.6.1")), ("1.7.0", schema.OSVSchema("1.6.1")), ("2.0.0", None)])
def test_compatible_schema(schema_version, expected):
    assert Provider.compatible_schema(schema_version) == expected
