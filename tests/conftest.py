from __future__ import annotations

import datetime
import functools
import json
import logging
import os
import os.path
import shutil
import subprocess
import time
import uuid
from unittest import mock

import jsonschema
import orjson
import pytest
import sqlalchemy as db
from sqlalchemy.pool import NullPool

from vunnel.tool import fixdate
from vunnel.tool.fixdate.finder import Finder, Result, Strategy
from vunnel.utils import http_wrapper

# Store the original create_engine function
_original_create_engine = db.create_engine


def _create_engine_with_null_pool(*args, **kwargs):
    """Wrapper that forces NullPool for all SQLite engines during tests."""
    # Only force NullPool if not already specified and it's a sqlite connection
    if "poolclass" not in kwargs:
        url = args[0] if args else kwargs.get("url", "")
        if "sqlite" in str(url).lower():
            kwargs["poolclass"] = NullPool
    return _original_create_engine(*args, **kwargs)


@pytest.fixture(scope="session", autouse=True)
def use_null_pool_for_sqlite():
    """Force NullPool for all SQLite connections during tests.

    This ensures connections are closed immediately, making connection
    leaks deterministic and visible during test runs.
    """
    with mock.patch.object(db, "create_engine", _create_engine_with_null_pool):
        yield


@pytest.fixture(autouse=True)
def reset_http_wrapper():
    """Reset http_wrapper state before and after each test."""
    http_wrapper._reset_for_testing()
    yield
    http_wrapper._reset_for_testing()


@pytest.fixture(autouse=True)
def enable_loggers():
    """Re-enable loggers the cli tests' dictConfig disabled.

    dictConfig disables every logger that already exists, and a named logger such as
    "cve5" is shared across tests, so caplog assertions otherwise depend on test order.
    """
    for logger in logging.root.manager.loggerDict.values():
        if isinstance(logger, logging.Logger):
            logger.disabled = False


@pytest.fixture(autouse=True)
def no_retry_backoff(monkeypatch):
    """Don't spend real seconds on retry backoff during tests.

    Retries are exponential (3, 6, 12, 24, 48s), so a single test that exercises a failed
    download costs a minute and a half of wall clock. Tests that assert on the backoff
    schedule patch `time.sleep` themselves; a decorator patch is applied after fixture
    setup, so it still takes precedence over this one.
    """
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)


class FakeLocalStrategy(Strategy):
    """Serves one fixed date, but, like the grype-db store, refuses lookups until download() or skip_download() ran."""

    def __init__(self):
        self.ready = False

    def download(self) -> None:
        self.ready = True

    def skip_download(self) -> None:
        self.ready = True

    def find(self, vuln_id, cpe_or_package, fix_version, ecosystem=None):
        if not self.ready:
            raise RuntimeError("fix date database has not been downloaded")
        return [Result(date=datetime.date(2024, 1, 1), kind="first-observed")]

    def get_changed_vuln_ids_since(self, since_date):
        return set()


class MockFixDateFinder(Finder):
    """Mock finder that prevents actual downloads and allows configurable responses."""

    def __init__(self, responses=None, default_date=..., ids=None):
        # initialize parent Finder with empty strategies and self as first_observed
        super().__init__(strategies=[], first_observed=self)
        # responses can be:
        # - None (returns default result or empty list)
        # - A list of Results (returns same for all calls)
        # - A dict mapping (vuln_id, package) -> list of Results
        # - A callable that takes (vuln_id, cpe_or_package, fix_version, ecosystem) -> list of Results
        self.responses = responses
        # Use ellipsis as sentinel to distinguish between no argument and explicit None
        if default_date is ...:
            self.default_date = datetime.date(2024, 1, 1)
        else:
            self.default_date = default_date
        self.ids = ids or set()

    def __enter__(self) -> MockFixDateFinder:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:  # type: ignore[no-untyped-def]
        return None

    def download(self) -> None:
        # no-op, prevents actual download
        pass

    def skip_download(self) -> None:
        # no-op; this mock stands in as the first_observed strategy of the finder that default_finder
        # builds around it, and that finder calls strategy.skip_download() when its flag is set
        pass

    def find(
        self,
        vuln_id: str,
        cpe_or_package: str,
        fix_version: str | None,
        ecosystem: str | None = None,
    ) -> list[Result]:
        results = []

        if self.responses is None:
            # return empty list by default to make the mock transparent
            # tests that need default results should configure them explicitly
            return []

        if callable(self.responses):
            results = self.responses(vuln_id, cpe_or_package, fix_version, ecosystem)
        elif isinstance(self.responses, list):
            results = self.responses
        elif isinstance(self.responses, dict):
            # try different key combinations for flexibility
            keys_to_try = [
                (vuln_id, cpe_or_package, fix_version, ecosystem),
                (vuln_id, cpe_or_package, fix_version),
                (vuln_id, cpe_or_package),
                vuln_id,
            ]
            for key in keys_to_try:
                if key in self.responses:
                    results = self.responses[key]
                    break

        # Mimic the behavior of the real Store.find() method by setting the version field
        # to the fix_version parameter (this matches what the real Store does)
        adjusted_results = []
        for result in results:
            # Create a new Result with the version set to fix_version if not already set
            if result.version is None:
                adjusted_result = Result(
                    date=result.date,
                    kind=result.kind,
                    version=fix_version,
                    accurate=result.accurate,
                )
                adjusted_results.append(adjusted_result)
            else:
                adjusted_results.append(result)

        return adjusted_results

    def get_changed_vuln_ids_since(self, since_date: datetime.datetime) -> set[str]:
        return self.ids

class WorkspaceHelper:
    def __init__(self, root: str, name: str, snapshot):
        self.root = root
        self.name = name
        self.snapshot = snapshot

    @property
    def metadata_path(self):
        return self.root / self.name / "metadata.json"

    @property
    def input_dir(self):
        return self.root / self.name / "input"

    @property
    def input_path(self) -> str:
        return self.root / self.name / "input"

    @property
    def results_dir(self):
        return self.root / self.name / "results"

    def result_files(self):
        results = []
        for root, _dirs, files in os.walk(self.results_dir):
            for filename in files:
                results.append(os.path.join(root, filename))
        return results

    def _snapshot_files(self):
        snapshot_files = []

        for root, _dirs, files in os.walk(self.snapshot.snapshot_dir):
            for filename in files:
                snapshot_files.append(os.path.join(root, filename))
        return snapshot_files

    def num_result_entries(self):
        return len(self.result_files())

    def result_schemas_valid(self, require_entries: bool = True) -> bool:
        entries_validated = 0
        for result_file in self.result_files():
            with open(result_file) as f:
                envelope = json.load(f)
                schema_url = envelope["schema"]

                _validate_json_schema(instance=envelope["item"], schema_url=schema_url)
                entries_validated += 1

        if require_entries and entries_validated == 0:
            raise ValueError("no entries were validated")

        return True

    def metadata_schema_valid(self) -> bool:
        with open(self.metadata_path) as f:
            item = json.load(f)
            schema_url = item["schema"]["url"]

            _validate_json_schema(instance=item, schema_url=schema_url)

        return True

    def copy_input_fixtures(self, mock_data_path: str):
        shutil.copytree(mock_data_path, self.input_dir, dirs_exist_ok=True)

    def assert_result_snapshots(self):
        expected_files_to_test = set(self._snapshot_files())
        missing_snapshot_files = []

        for result_file in self.result_files():
            # protection against test configuration not swapping to the flat file store strategy
            assert result_file.endswith(".json")

            with open(result_file) as f:
                # result paths are derived from namespaces like "rhel:8"; colons are not portable
                # in file names (and uv refuses to unpack them from an sdist), so swap them out
                snapshot_path = os.path.relpath(result_file, self.results_dir).replace(":", "_")

                snapshot_abs_path = os.path.join(self.snapshot.snapshot_dir, snapshot_path)

                if not self.snapshot._snapshot_update and not os.path.exists(snapshot_abs_path):
                    missing_snapshot_files.append(snapshot_abs_path)
                else:
                    d = orjson.loads(f.read())
                    expected_bytes = orjson.dumps(
                        d, option=orjson.OPT_APPEND_NEWLINE | orjson.OPT_INDENT_2 | orjson.OPT_SORT_KEYS,
                    )
                    self.snapshot.assert_match(expected_bytes, snapshot_path)

                    if snapshot_abs_path in expected_files_to_test:
                        expected_files_to_test.remove(snapshot_abs_path)

        message_lines = []
        if expected_files_to_test:
            message_lines.append("existing snapshot files that were not asserted:")
            for expected_snapshot_path in expected_files_to_test:
                message_lines.append(f"  - {expected_snapshot_path}")

        if missing_snapshot_files:
            if message_lines:
                message_lines.append("")
            message_lines.append("missing snapshot files:")
            for missing_snapshot_file in missing_snapshot_files:
                message_lines.append(f"  - {missing_snapshot_file}")

        if message_lines:
            pytest.fail("\n".join(message_lines), pytrace=False)


@pytest.fixture
def validate_json_schema():
    def apply(content: str):
        doc = json.loads(content)
        schema_url = doc.get("schema", {}).get("url")
        if not schema_url:
            raise ValueError("No schema URL found in document")

        _validate_json_schema(instance=doc, schema_url=schema_url)

    return apply


def load_json_schema(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def get_schema_repo_path(url: str) -> str:
    # e.g. https://raw.githubusercontent.com/anchore/vunnel/main/schema/vulnerability/nvd/schema-{version}.json
    relative_path = url.removeprefix("https://raw.githubusercontent.com/anchore/vunnel/main/")
    if relative_path == url:
        raise ValueError(f"URL {url!r} is not a valid schema URL")
    return os.path.join(git_root(), relative_path)


class Helpers:
    def __init__(self, request, tmpdir, snapshot):
        # current information about the running test
        # docs: https://docs.pytest.org/en/6.2.x/reference.html#std-fixture-request
        self.request = request
        self.tmpdir = tmpdir
        self.snapshot = snapshot

    def local_dir(self, path: str):
        """
        Returns the path of a file relative to the current test file.

        Given the following setup:

            test/unit/providers/centos/
            ├── test-fixtures
            │   ├── mock_data_1
            │   └── mock_data_2
            └── test_centos.py

        The call `local_dir("test-fixtures/mock_data_1")` will return the absolute path to
        the mock data file relative to test_centos.py
        """
        current_test_filepath = os.path.realpath(self.request.module.__file__)
        parent = os.path.realpath(os.path.dirname(current_test_filepath))
        return os.path.join(parent, path)

    def provider_workspace_helper(
        self, name: str, create: bool = True, input_fixture: str | None = None, snapshot_prefix: str = "",
    ) -> WorkspaceHelper:
        root = self.tmpdir
        if create:
            os.makedirs(root / name / "input")
            os.makedirs(root / name / "results")

        # any snapshot tests should be stored in the same place
        snapshot_path = "test-fixtures/snapshots"
        if snapshot_prefix:
            snapshot_path = os.path.join(snapshot_path, snapshot_prefix)
        self.snapshot.snapshot_dir = self.local_dir(snapshot_path)

        h = WorkspaceHelper(root, name, self.snapshot)

        if input_fixture:
            h.copy_input_fixtures(self.local_dir(input_fixture))

        return h


@pytest.fixture
def helpers(request, tmpdir, snapshot):
    """
    Returns a common set of helper functions for tests.
    """
    return Helpers(request, tmpdir, snapshot)


def git_root() -> str:
    return (
        subprocess.Popen(["git", "rev-parse", "--show-toplevel"], stdout=subprocess.PIPE)
        .communicate()[0]
        .rstrip()
        .decode("utf-8")
    )


@pytest.fixture
def dummy_file():
    def apply(d: str, name: str = ""):
        if name == "":
            suffix = str(uuid.uuid4())[:8]
            name = f"random-{suffix}.json"

        path = os.path.join(d, name)
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"name": name}, f)
        return path

    return apply


@pytest.fixture
def disable_get_requests(monkeypatch):
    def disabled(*args, **kwargs):
        raise RuntimeError("requests disabled but HTTP GET attempted")

    from vunnel import utils

    return monkeypatch.setattr(utils.http_wrapper, "get", disabled)


def _validate_json_schema(instance: dict, schema_url: str):
    _schema_validator(schema_url=schema_url).validate(instance=instance)


@functools.lru_cache(maxsize=16)
def _schema_validator(schema_url: str) -> jsonschema.Draft7Validator:
    from referencing import Registry, Resource

    schema = load_json_schema(get_schema_repo_path(schema_url))

    # load up known schema references into a common registry to prevent network calls
    # see https://python-jsonschema.readthedocs.io/en/latest/referencing/ for more details

    paths = {
        "schema/vulnerability/nvd/cvss/schema-v2.0.json": "https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v2.0.json",
        "schema/vulnerability/nvd/cvss/schema-v3.0.json": "https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v3.0.json",
        "schema/vulnerability/nvd/cvss/schema-v3.1.json": "https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v3.1.json",
        "schema/vulnerability/nvd/affected/schema-v1.0.json": "https://csrc.nist.gov/schema/nvd/api/2.0/cve_affected_1.0.json",
        "schema/vulnerability/cve5/imports/cvss/cvss-v2.0.json": "file:imports/cvss/cvss-v2.0.json",
        "schema/vulnerability/cve5/imports/cvss/cvss-v3.0.json": "file:imports/cvss/cvss-v3.0.json",
        "schema/vulnerability/cve5/imports/cvss/cvss-v3.1.json": "file:imports/cvss/cvss-v3.1.json",
        "schema/vulnerability/cve5/imports/cvss/cvss-v4.0.json": "file:imports/cvss/cvss-v4.0.json",
        "schema/vulnerability/cve5/tags/adp-tags.json": "file:tags/adp-tags.json",
        "schema/vulnerability/cve5/tags/cna-tags.json": "file:tags/cna-tags.json",
        "schema/vulnerability/cve5/tags/reference-tags.json": "file:tags/reference-tags.json",
    }

    registry = Registry()
    for path, url in paths.items():
        in_repo_path = os.path.join(git_root(), path)
        schema_resource = Resource.from_contents(load_json_schema(in_repo_path))
        registry = registry.with_resource(url, schema_resource)

    return jsonschema.Draft7Validator(schema, registry=registry)


@pytest.fixture
def auto_fake_fixdate_finder(fake_fixdate_finder):
    return fake_fixdate_finder(responses=[Result(date=datetime.date(2024, 1, 1), kind="first-observed")])


@pytest.fixture
def fake_fixdate_finder(monkeypatch):
    """
    Mock fixture for fixdate.Finder that prevents actual downloads and allows configurable responses.

    This fixture replaces fixdate.default_finder with a mock that:
    - Never performs actual downloads (download() is a no-op)
    - Returns configurable responses for find() calls
    - Prevents network calls to GitHub Container Registry during tests

    Usage Examples:

    1. EASIEST - Default usage returns same date for all find() calls:
       def test_with_default_date(fake_fixdate_finder):
           fake_fixdate_finder()  # no responses configured
           # Any call to fixdate.default_finder().find() will return:
           # [Result(date=datetime.date(2024, 1, 1), kind="first-observed")]

       # Or customize the default date:
       def test_with_custom_default(fake_fixdate_finder):
           fake_fixdate_finder(default_date=datetime.date(2023, 6, 15))
           # All find() calls return the custom date

    2. Return same result for all find() calls:
       def test_with_fixed_date(fake_fixdate_finder):
           fake_fixdate_finder([
               Result(date=datetime.date(2024, 1, 1), kind="first-observed")
           ])
           # All find() calls return the same list of Results

    3. Map specific inputs to different outputs:
       def test_with_mapping(fake_fixdate_finder):
           fake_fixdate_finder({
               ("CVE-2024-1234", "package-name"): [
                   Result(date=datetime.date(2024, 1, 1), kind="first-observed")
               ],
               "CVE-2024-5678": [  # matches any package for this CVE
                   Result(date=datetime.date(2024, 2, 1), kind="first-observed")
               ]
           })
           # find("CVE-2024-1234", "package-name", ...) returns first result
           # find("CVE-2024-5678", ...) returns second result regardless of package
           # find("CVE-2024-9999", ...) returns empty list

    4. Use a function for complex logic:
       def test_with_function(fake_fixdate_finder):
           def custom_responses(vuln_id, cpe_or_package, fix_version, ecosystem):
               if "2024" in vuln_id:
                   return [Result(date=datetime.date(2024, 1, 1), kind="first-observed")]
               if cpe_or_package.startswith("cpe:"):
                   return [Result(date=datetime.date(2023, 1, 1), kind="first-observed")]
               return []

           fake_fixdate_finder(custom_responses)
           # find() calls will use your custom function to determine responses

    The mock finder supports flexible key matching for dict-based responses:
    - (vuln_id, cpe_or_package, fix_version, ecosystem) - exact match
    - (vuln_id, cpe_or_package, fix_version) - match without ecosystem
    - (vuln_id, cpe_or_package) - match by vulnerability and package only
    - vuln_id - match by vulnerability ID only

    Returns:
        MockFixDateFinder: The mock finder instance for inspection if needed
    """
    def apply(responses=None, default_date=None):
        mock_finder = MockFixDateFinder(responses=responses, default_date=default_date)
        monkeypatch.setattr(fixdate.first_observed, "Store", lambda ws: mock_finder)
        return mock_finder
    return apply
