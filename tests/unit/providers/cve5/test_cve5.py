import datetime
import glob
import hashlib
import io
import logging
import os
import tarfile
import time
from unittest.mock import MagicMock

import jsonschema
from vunnel.utils import jsonio
import pytest
import requests
import zstandard

from vunnel import result
from vunnel.cli import config
from vunnel.providers import cve5
from vunnel.providers.cve5 import manager
from vunnel.tool import fixdate
from vunnel.tool.fixdate import Result, grype_db_first_observed

from tests.conftest import _validate_json_schema

FIXTURES = os.path.join(os.path.dirname(__file__), "test-fixtures")

# records from the 2026-10-21 publish. CVE-2022-35990 fails the CVE 5 schema, so it is packed only where a test asks for it.
# The two fix-date records are likewise packed only by the tests that read their bounds: CVE-2025-32897 has a CNA package
# bound, an anchoreadp package bound and anchoreadp CPE bounds, and CVE-2026-53424 has only `lessThan "*"` bounds.
INVALID = "CVE-2022-35990.json"
FIX_DATE_RECORDS = ("CVE-2025-32897.json", "CVE-2026-53424.json")
RECORD_FILES = sorted(
    p for p in glob.glob(os.path.join(FIXTURES, "CVE-*.json")) if os.path.basename(p) not in (INVALID, *FIX_DATE_RECORDS)
)
MANIFEST_URL = "https://example.test/cve5/v5/latest.json"
ARCHIVE_PATH = "2026/10/cve-enriched-json-v5_2026-10-21T11:19:58Z.tar.zst"
ARCHIVE_URL = "https://example.test/cve5/v5/" + ARCHIVE_PATH
# the checksum the publish's own manifest carries, which no test-built archive matches
PUBLISHED_CHECKSUM = "sha256:d4b5ae7cd3f08e33592f71c6b88ede624b2a95668d07f49adb3f2e0672d30e08"


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _path_in_publish(name: str) -> str:
    # CVE-2026-85091.json -> data/2026/85/CVE-2026-85091.json
    year, num = name.removesuffix(".json").split("-")[1:]
    return f"data/{year}/{num[:-3] or num[0]}/{name}"


def make_archive(
    exclude: tuple[str, ...] = (),
    include: tuple[str, ...] = (),
    layout=_path_in_publish,
    replace: dict[str, bytes] | None = None,
    records: bool = True,
) -> bytes:
    """pack the fixtures as a tar.zst: records, plus a file that is not a record."""
    replace = replace or {}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        members = {"README.md": b"# enriched CVE 5\n"}
        if records:
            for path in RECORD_FILES + [os.path.join(FIXTURES, n) for n in include]:
                name = os.path.basename(path)
                if name in exclude:
                    continue
                members[layout(name)] = replace.get(name, _read(path))
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return zstandard.ZstdCompressor().compress(buf.getvalue())


def manifest_for(archive: bytes) -> dict:
    return {"status": "active", "built": "2026-10-20T13:54:00Z", "path": ARCHIVE_PATH, "checksum": "sha256:" + hashlib.sha256(archive).hexdigest()}


def _response(payload: bytes) -> MagicMock:
    response = MagicMock(status_code=200, iter_content=lambda chunk_size=None: [payload])  # noqa: ARG005
    response.json.side_effect = lambda: jsonio.loads(payload)
    response.__enter__.return_value = response
    return response


# the real store, kept before the autouse fixture below replaces it
REAL_STORE = fixdate.first_observed.Store
FIX_DATE = datetime.date(2025, 6, 20)
SEATA = "2025/cve-2025-32897"


@pytest.fixture(autouse=True)
def no_observed_dates(fake_fixdate_finder):
    # the store holds no dates unless a test asks for one, so records are written as published
    return fake_fixdate_finder()


@pytest.fixture
def observed_dates(fake_fixdate_finder):
    """a fix-date store that returns FIX_DATE for every lookup, recording what it was asked for."""
    lookups = []

    def respond(vuln_id, cpe_or_package, fix_version, ecosystem):
        lookups.append((vuln_id, cpe_or_package, fix_version, ecosystem))
        return [Result(date=FIX_DATE, kind="first-observed")]

    fake_fixdate_finder(respond)
    return lookups


@pytest.fixture
def serve(mocker):
    """patch the http layer so the provider gets the manifest and archive below instead of using the network. returns the list of requested urls and kwargs."""
    calls = []
    state = {"manifest": b"", "archive": b"", "errors": {}}

    def fake_get(url, logger, **kwargs):  # noqa: ARG001
        calls.append((url, kwargs))
        if url in state["errors"]:
            raise state["errors"][url](url)
        return _response(state["manifest"] if url.endswith("latest.json") else state["archive"])

    mocker.patch("vunnel.utils.http_wrapper.get", side_effect=fake_get)
    mocker.patch.object(time, "sleep")

    def configure(archive: bytes | None = None, manifest: dict | bytes | None = None, errors: dict | None = None):
        """serve `archive` with a matching manifest unless `manifest` overrides it."""
        if archive is not None:
            state["archive"] = archive
            manifest = manifest_for(archive) if manifest is None else manifest
        if manifest is not None:
            state["manifest"] = manifest if isinstance(manifest, bytes) else jsonio.dumps(manifest)
        state["errors"] = errors or {}
        return calls

    configure.calls = calls
    return configure


def new_provider(helpers, store=result.StoreStrategy.SQLITE, **cfg):
    ws = helpers.provider_workspace_helper(name=cve5.Provider.name())
    p = cve5.Provider(root=ws.root, config=cve5.Config(url=MANIFEST_URL, **cfg))
    p.config.runtime.result_store = store
    return ws, p


def stored(ws) -> dict[str, dict]:
    with result.SQLiteReader(str(ws.results_dir / "results.db")) as reader:
        return {e.identifier: e.item for e in reader.read_all()}


def expected_records(exclude: tuple[str, ...] = (), only: tuple[str, ...] = ()) -> dict[str, dict]:
    out = {}
    for path in [os.path.join(FIXTURES, n) for n in only] or RECORD_FILES:
        if os.path.basename(path) in exclude:
            continue
        record = jsonio.loads(_read(path))
        out[manager.cve_to_id(record["cveMetadata"]["cveId"])] = record
    return out


def _without_fix_dates(record: dict) -> dict:
    """the record as published: its containers minus the x_observedFixDates lists the provider adds."""
    containers = record["containers"]
    for container in [containers["cna"], *containers.get("adp", [])]:
        container.pop("x_observedFixDates", None)
    return record


def test_records_written_unchanged(helpers, serve, fake_fixdate_finder):
    fake_fixdate_finder([Result(date=FIX_DATE, kind="first-observed")])
    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)

    # seven records, nothing for README.md, and each is its source file apart from the fix-date lists
    assert {k: _without_fix_dates(v) for k, v in stored(ws).items()} == {
        **expected_records(),
        **expected_records(only=FIX_DATE_RECORDS),
    }
    assert len(stored(ws)) == 7
    assert any(r["cveMetadata"]["state"] == "REJECTED" for r in stored(ws).values())
    for cve in ("2026/cve-2026-85091", "2026/cve-2026-59650", "2026/cve-2026-41608"):
        assert any(c["providerMetadata"]["shortName"] == "anchoreadp" for c in stored(ws)[cve]["containers"]["adp"])
    # the dates were added, so the comparison above is not vacuous
    assert any("x_observedFixDates" in c for c in _containers(stored(ws)[SEATA]).values())


def test_records_with_fix_dates_validate_against_the_cve5_schema(helpers, serve, observed_dates):
    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)

    with result.SQLiteReader(str(ws.results_dir / "results.db")) as reader:
        envelopes = reader.read_all()
    assert len(envelopes) == 7
    assert any("x_observedFixDates" in e.item["containers"]["cna"] for e in envelopes)
    for e in envelopes:
        _validate_json_schema(instance=e.item, schema_url=e.schema)


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("result_store", result.StoreStrategy.FLAT_FILE, "result_store"),
        ("existing_results", result.ResultStatePolicy.DELETE, "existing_results"),
    ],
)
def test_config_that_clears_the_fix_date_store_is_rejected(tmp_path, field, value, match):
    # both settings remove observed-fix-dates.db from the results directory each run
    cfg = cve5.Config()
    setattr(cfg.runtime, field, value)
    with pytest.raises(ValueError, match=match):
        cve5.Provider(root=str(tmp_path), config=cfg)


def test_identifier_matches_nvd(helpers, serve):
    serve(make_archive())
    ws, p = new_provider(helpers)
    urls, count = p.update(None)

    assert "2026/cve-2026-85091" in stored(ws)
    assert urls == [MANIFEST_URL, ARCHIVE_URL]
    assert count == 5


def test_checksum_label_and_hex_case_are_ignored(helpers, serve):
    archive = make_archive()
    serve(archive, manifest={**manifest_for(archive), "checksum": manifest_for(archive)["checksum"].upper()})
    ws, p = new_provider(helpers)
    p.update(None)

    assert len(stored(ws)) == 5


def test_repeated_cve_id_warns_and_keeps_last(helpers, serve, caplog):
    # CVE-2026-41608.json's member holds CVE-2026-85091's record, so that identifier comes up twice
    serve(make_archive(replace={"CVE-2026-41608.json": _read(os.path.join(FIXTURES, "CVE-2026-85091.json"))}))
    ws, p = new_provider(helpers)
    p.update(None)

    assert stored(ws) == expected_records(exclude=("CVE-2026-41608.json",))
    assert "repeats 2026/cve-2026-85091" in caplog.text


def test_oversized_record_fails_and_keeps_previous_results(helpers, serve, mocker):
    ws, p = new_provider(helpers)
    serve(make_archive())
    p.update(None)
    before = stored(ws)

    mocker.patch.object(manager, "MAX_RECORD_SIZE", 100)
    with pytest.raises(ValueError, match="over the 100 byte limit"):
        p.update(None)
    assert stored(ws) == before


@pytest.mark.parametrize("fmt", [tarfile.PAX_FORMAT, tarfile.GNU_FORMAT])
def test_oversized_extension_header_fails_and_keeps_previous_results(helpers, serve, mocker, fmt):
    ws, p = new_provider(helpers)
    serve(make_archive())
    p.update(None)
    before = stored(ws)

    # a member name over 100 characters is written as a pax or GNU long-name header holding the name
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tar:
        tar.addfile(tarfile.TarInfo("data/" + "x" * 300 + "/CVE-2026-1234.json"), io.BytesIO(b""))
    serve(zstandard.ZstdCompressor().compress(buf.getvalue()))

    mocker.patch.object(manager, "MAX_RECORD_SIZE", 100)
    with pytest.raises(ValueError, match="extension header of \\d+ bytes, over the 100 byte limit"):
        p.update(None)
    assert stored(ws) == before


@pytest.mark.parametrize(
    ("fmt", "pax_headers"),
    [
        # old GNU sparse member, type S
        (tarfile.GNU_FORMAT, None),
        # pax sparse 0.0, 0.1 and 1.0, marked by GNU.sparse.* keys
        (tarfile.PAX_FORMAT, {"GNU.sparse.size": "1", "GNU.sparse.offset": "0", "GNU.sparse.numbytes": "1"}),
        (tarfile.PAX_FORMAT, {"GNU.sparse.map": "0,1"}),
        (tarfile.PAX_FORMAT, {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.realsize": "1"}),
    ],
)
def test_sparse_member_fails_and_keeps_previous_results(helpers, serve, fmt, pax_headers):
    ws, p = new_provider(helpers)
    serve(make_archive())
    p.update(None)
    before = stored(ws)

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=fmt) as tar:
        info = tarfile.TarInfo("data/2026/1xxx/CVE-2026-1234.json")
        if pax_headers:
            info.pax_headers = pax_headers
        else:
            info.type = tarfile.GNUTYPE_SPARSE
        # a 1.0 sparse map at the start of the data: zero entries
        info.size = 512
        tar.addfile(info, io.BytesIO(b"0\n".ljust(512, b"\0")))
    serve(zstandard.ZstdCompressor().compress(buf.getvalue()))

    with pytest.raises(ValueError, match="is a sparse file"):
        p.update(None)
    assert stored(ws) == before


def test_default_source():
    assert cve5.Config().url == "https://data.anchore.io/security/cve/enriched/json/v5/latest.json"


def test_default_source_requests(helpers, serve):
    serve(make_archive())
    ws = helpers.provider_workspace_helper(name=cve5.Provider.name())
    p = cve5.Provider(root=ws.root, config=cve5.Config())
    p.update(None)

    assert [url for url, _ in serve.calls] == [
        "https://data.anchore.io/security/cve/enriched/json/v5/latest.json",
        "https://data.anchore.io/security/cve/enriched/json/v5/" + ARCHIVE_PATH,
    ]


def test_user_agent_is_passed_through(helpers, serve):
    serve(make_archive())
    _, p = new_provider(helpers)
    p.update(None)

    assert [url for url, _ in serve.calls] == [MANIFEST_URL, ARCHIVE_URL]
    for _, kwargs in serve.calls:
        assert kwargs["user_agent"].startswith("anchore/vunnel-")


def test_source_from_environment_takes_precedence(helpers, serve, tmp_path, monkeypatch):
    yaml_url = "https://example.test/from-yaml/latest.json"
    env_url = "https://example.test/cve5/latest.json"
    cfg_file = tmp_path / ".vunnel.yaml"
    cfg_file.write_text(f"providers:\n  cve5:\n    url: {yaml_url}\n")

    assert config.load(str(cfg_file)).providers.cve5.url == yaml_url

    monkeypatch.setenv("VUNNEL_PROVIDERS__CVE5__URL", env_url)
    cfg = config.load(str(cfg_file))
    assert cfg.providers.cve5.url == env_url

    # another archive layout: records under cves/<year>/<bucket>xxx/
    serve(make_archive(layout=lambda name: f"cves/{name.split('-')[1]}/{name.split('-')[2][:2]}xxx/{name}"))
    ws = helpers.provider_workspace_helper(name=cve5.Provider.name())
    p = cve5.Provider(root=ws.root, config=cfg.providers.cve5)
    p.update(None)

    assert [url for url, _ in serve.calls] == [env_url, "https://example.test/cve5/" + ARCHIVE_PATH]
    assert stored(ws) == expected_records()


def test_each_run_replaces_results(helpers, serve):
    ws, p = new_provider(helpers)
    serve(make_archive())
    p.update(None)
    assert len(stored(ws)) == 5

    serve(make_archive(exclude=("CVE-2026-41608.json",)))
    p.update(None)
    assert stored(ws) == expected_records(exclude=("CVE-2026-41608.json",))
    assert len(stored(ws)) == 4


def _http_404(url):
    return requests.HTTPError(f"404 Client Error: Not Found for url: {url}")


def _cut(data: bytes) -> bytes:
    return data[:-1500]


FIRST = make_archive()
CUT = _cut(FIRST)
HALF_RECORD = _read(os.path.join(FIXTURES, "CVE-2026-85091.json"))
HALF_RECORD = HALF_RECORD[: len(HALF_RECORD) // 2]


def _with_cve_id(cve_id: str) -> bytes:
    record = jsonio.loads(_read(os.path.join(FIXTURES, "CVE-2026-85091.json")))
    record["cveMetadata"]["cveId"] = cve_id
    return jsonio.dumps(record)


@pytest.mark.parametrize(
    ("name", "setup", "match"),
    [
        ("manifest-404", {"errors": {MANIFEST_URL: _http_404}}, MANIFEST_URL),
        ("archive-404", {"errors": {ARCHIVE_URL: _http_404}}, ARCHIVE_URL),
        # checksum computed over the cut file, so the stream is what fails
        ("truncated", {"archive": CUT}, ARCHIVE_URL),
        ("checksum-mismatch", {"archive": FIRST, "manifest": {**manifest_for(FIRST), "checksum": PUBLISHED_CHECKSUM}}, ARCHIVE_URL),
        ("no-records", {"archive": make_archive(records=False)}, ARCHIVE_URL),
        # a deliberate edit of a real record: half of its bytes, so it is not valid JSON
        ("not-json", {"archive": make_archive(replace={"CVE-2026-85091.json": HALF_RECORD})}, "CVE-2026-85091.json"),
        ("manifest-not-object", {"manifest": b"[]"}, MANIFEST_URL),
        ("manifest-without-path", {"manifest": {"checksum": PUBLISHED_CHECKSUM}}, MANIFEST_URL),
        ("manifest-without-checksum", {"manifest": {"path": ARCHIVE_PATH}}, MANIFEST_URL),
        ("manifest-not-json", {"manifest": b"<html>"}, MANIFEST_URL),
        ("checksum-not-string", {"manifest": {"path": ARCHIVE_PATH, "checksum": 1}}, MANIFEST_URL),
        ("checksum-bare-hex", {"manifest": {**manifest_for(FIRST), "checksum": PUBLISHED_CHECKSUM.removeprefix("sha256:")}}, MANIFEST_URL),
        ("checksum-unknown-label", {"manifest": {**manifest_for(FIRST), "checksum": PUBLISHED_CHECKSUM.replace("sha256", "sha512")}}, MANIFEST_URL),
        # the checksum comes from the same manifest, so an archive elsewhere is refused before it is fetched
        ("archive-other-host", {"manifest": {**manifest_for(FIRST), "path": "https://other.test/" + ARCHIVE_PATH}}, MANIFEST_URL),
        ("archive-other-host-relative", {"manifest": {**manifest_for(FIRST), "path": "//other.test/" + ARCHIVE_PATH}}, MANIFEST_URL),
        ("archive-other-scheme", {"manifest": {**manifest_for(FIRST), "path": "http://example.test/cve5/v5/" + ARCHIVE_PATH}}, MANIFEST_URL),
        ("record-not-object", {"archive": make_archive(replace={"CVE-2026-85091.json": b"[]"})}, "CVE-2026-85091.json"),
        ("record-without-cve-id", {"archive": make_archive(replace={"CVE-2026-85091.json": b'{"foo": 1}'})}, "CVE-2026-85091.json"),
        ("cve-id-without-year", {"archive": make_archive(replace={"CVE-2026-85091.json": _with_cve_id("CVE2026")})}, "CVE-2026-85091.json"),
        # the identifier becomes a flat-file store path, so a traversal must not get that far
        ("cve-id-traversal", {"archive": make_archive(replace={"CVE-2026-85091.json": _with_cve_id("CVE-2026-1/../../../x")})}, "CVE-2026-85091.json"),
    ],
)
def test_bad_source_fails_and_keeps_previous_results(helpers, serve, name, setup, match):  # noqa: ARG001
    ws, p = new_provider(helpers)
    serve(FIRST)
    p.update(None)
    before = stored(ws)
    assert len(before) == 5

    # serve() keeps the first run's archive and manifest unless the case replaces them
    serve(**setup)
    with pytest.raises(Exception, match=match) as exc:
        p.update(None)

    assert match in str(exc.value)
    assert stored(ws) == before


def test_schema_valid_and_snapshot(helpers, serve):
    serve(make_archive())
    ws = helpers.provider_workspace_helper(name=cve5.Provider.name(), snapshot_prefix="records")
    p = cve5.Provider(root=ws.root, config=cve5.Config(url=MANIFEST_URL))
    p.config.runtime.result_store = result.StoreStrategy.FLAT_FILE
    p.update(None)

    assert ws.num_result_entries() == 5
    assert ws.result_schemas_valid(require_entries=True)
    for f in ws.result_files():
        assert jsonio.loads(_read(f))["schema"].endswith("schema/vulnerability/cve5/schema-5.2.0.json")
    ws.assert_result_snapshots()


def test_schema_invalid_record_is_written_unchanged(helpers, serve):
    serve(make_archive(include=(INVALID,)))
    ws, p = new_provider(helpers, store=result.StoreStrategy.FLAT_FILE)
    p.update(None)

    # the run succeeds and the record is stored as published, even though it fails the schema
    assert ws.num_result_entries() == 6
    items = [jsonio.loads(_read(f))["item"] for f in ws.result_files()]
    assert jsonio.loads(_read(os.path.join(FIXTURES, INVALID))) in items
    with pytest.raises(jsonschema.ValidationError):
        ws.result_schemas_valid()


def test_member_name_is_escaped_in_errors(helpers, serve):
    # a newline in a member name must not add a line to the log or error text
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo("data/a\nforged/CVE-2026-1234.json")
        info.size = len(b"not json")
        tar.addfile(info, io.BytesIO(b"not json"))
    serve(zstandard.ZstdCompressor().compress(buf.getvalue()))
    ws, p = new_provider(helpers)

    with pytest.raises(ValueError, match="is not valid JSON") as e:
        p.update(None)
    assert "\n" not in str(e.value)


def _entry(**locator):
    return {**locator, "date": "2025-06-20", "kind": "first-observed"}


def _containers(record: dict) -> dict[str, dict]:
    adp = {c["providerMetadata"]["shortName"]: c for c in record["containers"]["adp"]}
    return {"cna": record["containers"]["cna"], **adp}


def test_cna_package_bound_gets_an_observed_fix_date(helpers, serve, observed_dates):
    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)

    cna = _containers(stored(ws)[SEATA])["cna"]
    assert cna["x_observedFixDates"] == [
        _entry(
            collectionURL="https://repo.maven.apache.org/maven2",
            packageName="org.apache.seata:seata-server",
            fixVersion="2.3.0",
        ),
    ]


def test_anchoreadp_bound_is_dated_on_its_own_container(helpers, serve, observed_dates):
    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)

    containers = _containers(stored(ws)[SEATA])
    package = _entry(packageURL="pkg:maven/org.apache.seata/seata-config-core", fixVersion="2.3.0")
    assert package in containers["anchoreadp"]["x_observedFixDates"]
    assert package not in containers["cna"]["x_observedFixDates"]
    assert all("seata-config-core" not in str(e) for e in containers["cna"]["x_observedFixDates"])


def test_cpe_match_bound_gets_an_entry_keyed_by_criteria(helpers, serve, observed_dates):
    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)

    entries = _containers(stored(ws)[SEATA])["anchoreadp"]["x_observedFixDates"]
    for criteria in (
        "cpe:2.3:a:apache:seata:*:*:*:*:*:maven:*:*",
        "cpe:2.3:a:org.apache.seata:seata-config-core:*:*:*:*:*:maven:*:*",
    ):
        assert _entry(criteria=criteria, fixVersion="2.3.0") in entries
    # one package entry and two CPE entries
    assert len(entries) == 3


@pytest.mark.parametrize(
    "cve",
    [
        # lessThanOrEqual bounds in the CNA and anchoreadp containers
        "2026/cve-2026-85091",
        # lessThan "*" bounds, which state no fix
        "2026/cve-2026-53424",
    ],
)
def test_bounds_with_no_fix_version_get_no_entry(helpers, serve, observed_dates, cve):
    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)

    assert all("x_observedFixDates" not in c for c in _containers(stored(ws)[cve]).values())
    assert not any(vuln_id.lower() == cve.split("/")[1] for vuln_id, *_ in observed_dates)


def test_container_with_no_bound_gets_no_key(helpers, serve, observed_dates):
    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)

    assert "x_observedFixDates" not in _containers(stored(ws)[SEATA])["CISA-ADP"]


def test_lookup_passes_locator_bound_and_purl_type(helpers, serve, observed_dates):
    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)

    seata = {lookup for lookup in observed_dates if lookup[0] == "CVE-2025-32897"}
    assert seata == {
        # a package name alone has no ecosystem
        ("CVE-2025-32897", "org.apache.seata:seata-server", "2.3.0", None),
        # a purl is looked up without a version, by its type (the finder normalizes maven to java-archive)
        ("CVE-2025-32897", "pkg:maven/org.apache.seata/seata-config-core", "2.3.0", "java-archive"),
        ("CVE-2025-32897", "cpe:2.3:a:apache:seata:*:*:*:*:*:maven:*:*", "2.3.0", None),
        ("CVE-2025-32897", "cpe:2.3:a:org.apache.seata:seata-config-core:*:*:*:*:*:maven:*:*", "2.3.0", None),
    }


def test_malformed_purl_is_logged_and_skipped_beside_a_valid_one(helpers, serve, observed_dates, caplog):
    malformed = "pkg:maven"
    record = jsonio.loads(_read(os.path.join(FIXTURES, "CVE-2025-32897.json")))
    adp = next(c for c in record["containers"]["adp"] if c["providerMetadata"]["shortName"] == "anchoreadp")
    adp["affected"].insert(0, {"packageURL": malformed, "versions": [{"version": "0", "status": "affected", "lessThan": "9.9"}]})
    serve(make_archive(include=FIX_DATE_RECORDS, replace={"CVE-2025-32897.json": jsonio.dumps(record)}))
    ws, p = new_provider(helpers)

    with caplog.at_level(logging.WARNING):
        p.update(None)

    # the run goes on to the other records, and the valid purl beside the malformed one is dated
    assert set(stored(ws)) == set(expected_records(exclude=("CVE-2025-32897.json",))) | {SEATA, "2026/cve-2026-53424"}
    entries = _containers(stored(ws)[SEATA])["anchoreadp"]["x_observedFixDates"]
    assert _entry(packageURL="pkg:maven/org.apache.seata/seata-config-core", fixVersion="2.3.0") in entries
    assert all(e.get("packageURL") != malformed for e in entries)
    assert not any(lookup[1] == malformed for lookup in observed_dates)
    assert any("CVE-2025-32897" in r.message and malformed in r.message and r.levelno == logging.WARNING for r in caplog.records)


def test_lookup_key_drops_version_qualifiers_and_subpath_and_keeps_an_unencoded_npm_scope():
    container = {
        "affected": [
            {
                "packageURL": purl,
                "versions": [{"version": "0", "status": "affected", "lessThan": "2.0.0"}],
            }
            for purl in (
                "pkg:npm/@babel/core",
                "pkg:npm/%40babel/core@1.0.0?arch=x86#sub/path",
                "pkg:npm/@babel/parser",
            )
        ]
    }

    bounds = list(manager._bounds(container, "CVE-2026-0001", logging.getLogger()))

    # the locator stays as stated, and both spellings of one scope share a key that does not collide with a sibling package
    assert [b[0]["packageURL"] for b in bounds] == [a["packageURL"] for a in container["affected"]]
    assert [b[1] for b in bounds] == ["pkg:npm/%40babel/core", "pkg:npm/%40babel/core", "pkg:npm/%40babel/parser"]
    assert {b[2] for b in bounds} == {"npm"}


def test_unaffected_version_with_a_less_than_gets_no_bound():
    container = {
        "affected": [
            {
                "packageName": "example",
                "versions": [
                    {"version": "0", "status": "affected", "lessThan": "2.0.0"},
                    {"version": "3.0", "status": "unaffected", "lessThan": "3.1.0"},
                ],
            }
        ]
    }

    assert [b[3] for b in manager._bounds(container, "CVE-2026-0001", logging.getLogger())] == ["2.0.0"]


def _affected(name, less_than):
    return {"packageName": name, "versions": [{"version": "0", "status": "affected", "lessThan": less_than}]}


def _cpe(**overrides):
    return {"vulnerable": True, "criteria": "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.0"} | overrides


@pytest.mark.parametrize(
    "adp",
    [
        None,
        "adp",
        [None, "adp", [], {"affected": None}, {"affected": "affected"}],
        [{"affected": [None, "affected", {"packageName": "a", "versions": None}, {"packageName": "a", "versions": ["v", None]}]}],
        [{"affected": [_affected(["a"], "2.0"), _affected("a", ["2.0"]), _affected("a", {"v": 1}), _affected("a", 5)]}],
        [{"affected": [{**_affected("a", "2.0"), "collectionURL": ["https://example.test"]}]}],
        [{"cpeApplicability": None}, {"cpeApplicability": ["c", {"nodes": None}, {"nodes": ["n", {"cpeMatch": None}]}]}],
        [{"cpeApplicability": [{"nodes": [{"cpeMatch": [None, _cpe(criteria=None), _cpe(criteria=5), _cpe(versionEndExcluding=["2.0"])]}]}]}],
    ],
)
def test_fields_of_the_wrong_type_are_skipped(observed_dates, adp):
    # records are written even when they fail the schema, so a malformed container must not fail the run
    record = {"cveMetadata": {"cveId": "CVE-2026-0001"}, "containers": {"cna": {"affected": [_affected("ok", "1.0")]}, "adp": adp}}
    m = manager.Manager(url=MANIFEST_URL, workspace=None, fixdater=fixdate.default_finder(None))

    m._apply_fix_dates(record)

    lookups = {(lookup, fix) for _, lookup, fix, _ in observed_dates}
    assert ("ok", "1.0") in lookups
    # a name-only bound with a bad collectionURL is still dated, under its name alone, and nothing else reaches the store
    assert all(isinstance(lookup, str) and isinstance(fix, str) for lookup, fix in lookups)
    assert record["containers"]["cna"]["x_observedFixDates"] == [_entry(packageName="ok", fixVersion="1.0")]


@pytest.mark.parametrize("containers", [None, [], "containers", {"cna": None}, {"cna": "cna", "adp": None}])
def test_containers_of_the_wrong_type_leave_the_record_unchanged(observed_dates, containers):
    record = {"cveMetadata": {"cveId": "CVE-2026-0001"}, "containers": containers}
    m = manager.Manager(url=MANIFEST_URL, workspace=None, fixdater=fixdate.default_finder(None))

    assert m._apply_fix_dates(record) == {"cveMetadata": {"cveId": "CVE-2026-0001"}, "containers": containers}
    assert observed_dates == []


def test_date_from_an_earlier_run_is_kept(helpers, serve, monkeypatch):
    # the real store, with no grype-db dataset to download and a clock that moves a day between runs
    monkeypatch.setattr(fixdate.first_observed, "Store", REAL_STORE)
    monkeypatch.setattr(grype_db_first_observed.Store, "download", grype_db_first_observed.Store.skip_download)
    today = [datetime.datetime(2026, 11, 20, tzinfo=datetime.UTC)]

    class Clock(datetime.datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ARG003
            return today[0]

    monkeypatch.setattr(fixdate.first_observed, "datetime", Clock)

    serve(make_archive(include=FIX_DATE_RECORDS))
    ws, p = new_provider(helpers)
    p.update(None)
    first = stored(ws)[SEATA]["containers"]["cna"]["x_observedFixDates"]
    assert [e["date"] for e in first] == ["2026-11-20"]
    # the store sits in the results directory, which the next run keeps
    assert (ws.results_dir / "observed-fix-dates.db").exists()

    today[0] = datetime.datetime(2026, 11, 21, tzinfo=datetime.UTC)
    p = cve5.Provider(root=ws.root, config=cve5.Config(url=MANIFEST_URL))
    p.update(None)

    assert stored(ws)[SEATA]["containers"]["cna"]["x_observedFixDates"] == first
