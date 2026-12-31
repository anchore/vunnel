from __future__ import annotations

import gzip
import hashlib
import json
import os
from unittest.mock import MagicMock

import pytest
from vunnel import result, workspace
from vunnel.providers.secureos import Config, Provider
from vunnel.providers.secureos.parser import Parser


class TestParser:
    @pytest.fixture()
    def mock_raw_data(self):
        """
        Returns stringified version of a sample secdb JSON
        """
        data = {
            "apkurl": "{{urlprefix}}/{{arch}}/{{pkg.name}}-{{pkg.ver}}.apk",
            "archs": ["x86_64", "aarch64"],
            "urlprefix": "https://apk.cve0.io",
            "distroversion": "v1",
            "packages": [
                {
                    "pkg": {
                        "name": "libcrypto3",
                        "secfixes": {
                            "0": ["CVE-2025-4575"]
                        }
                    }
                },
                {
                    "pkg": {
                        "name": "busybox",
                        "secfixes": {
                            "0": ["CVE-2025-46394"]
                        }
                    }
                },
                {
                    "pkg": {
                        "name": "redis-8.0",
                        "secfixes": {
                            "0": ["CVE-2022-0543", "CVE-2022-3734"],
                            "8.0.4": ["CVE-2025-49844"]
                        }
                    }
                },
            ],
        }

        return json.dumps(data)

    @pytest.fixture()
    def mock_parsed_data(self):
        """
        Returns the parsed output for mock_raw_data
        """
        release = "rolling"
        dbtype_data_dict = {
            "apkurl": "{{urlprefix}}/{{arch}}/{{pkg.name}}-{{pkg.ver}}.apk",
            "archs": ["x86_64", "aarch64"],
            "urlprefix": "https://apk.cve0.io",
            "distroversion": "v1",
            "packages": [
                {
                    "pkg": {
                        "name": "libcrypto3",
                        "secfixes": {
                            "0": ["CVE-2025-4575"]
                        }
                    }
                },
                {
                    "pkg": {
                        "name": "busybox",
                        "secfixes": {
                            "0": ["CVE-2025-46394"]
                        }
                    }
                },
                {
                    "pkg": {
                        "name": "redis-8.0",
                        "secfixes": {
                            "0": ["CVE-2022-0543", "CVE-2022-3734"],
                            "8.0.4": ["CVE-2025-49844"]
                        }
                    }
                },
            ],
        }
        return release, dbtype_data_dict

    def test_load(self, mock_raw_data, tmpdir):
        p = Parser(
            workspace=workspace.Workspace(tmpdir, "test", create=True),
            url="https://security.secureos.io/v1/latest.json",
            namespace="secureos",
        )

        os.makedirs(p.secdb_dir_path, exist_ok=True)
        b = os.path.join(p.secdb_dir_path, "secdb.json")
        with open(b, "w") as fp:
            fp.write(mock_raw_data)

        # Set the filename since we're bypassing download
        p._db_filename = "secdb.json"

        counter = 0
        for release, dbtype_data_dict in p._load():
            counter += 1
            assert release == "rolling"
            assert isinstance(dbtype_data_dict, dict)
            assert "packages" in dbtype_data_dict

        assert counter == 1

    def test_normalize(self, mock_parsed_data, tmpdir, auto_fake_fixdate_finder):
        p = Parser(
            workspace=workspace.Workspace(tmpdir, "test", create=True),
            url="https://security.secureos.io/v1/latest.json",
            namespace="secureos",
        )
        release = mock_parsed_data[0]
        dbtype_data_dict = mock_parsed_data[1]

        vuln_records = p._normalize(release, dbtype_data_dict)
        assert len(vuln_records) > 0
        assert all("Vulnerability" in x for x in vuln_records.values())
        assert sorted(vuln_records.keys()) == sorted(
            [
                "CVE-2025-4575",
                "CVE-2025-46394",
                "CVE-2022-0543",
                "CVE-2022-3734",
                "CVE-2025-49844",
            ]
        )


    @pytest.fixture()
    def download_parser(self, mock_raw_data, tmpdir, monkeypatch, auto_fake_fixdate_finder):
        """
        Returns a Parser with a stale secdb.json from an earlier run, and a function that serves latest.json and the
        gzipped secdb with the given sha256 (the real one when None)
        """
        p = Parser(
            workspace=workspace.Workspace(tmpdir, "test", create=True),
            url="https://security.secureos.io/v1/latest.json",
            namespace="secureos",
        )
        os.makedirs(p.secdb_dir_path, exist_ok=True)
        with open(os.path.join(p.secdb_dir_path, "secdb.json"), "w") as fp:
            fp.write(json.dumps({"packages": [], "stale": True}))

        def serve(
            sha256: str | None = None,
            latest_url: str = "https://security.secureos.io/v1/secdb.json.gz",
            payload: bytes | None = None,
        ):
            content = payload if payload is not None else gzip.compress(mock_raw_data.encode())
            metadata = {"latest_url": latest_url, "sha256": sha256 or hashlib.sha256(content).hexdigest()}
            monkeypatch.setattr(
                "vunnel.providers.secureos.parser.http.get",
                lambda *args, **kwargs: MagicMock(content=json.dumps(metadata).encode()),
            )

            def download_to_file(url, path, *args, **kwargs):
                with open(path, "wb") as fh:
                    fh.write(content)

            monkeypatch.setattr("vunnel.providers.secureos.parser.http.download_to_file", download_to_file)

        return p, serve

    def test_get_downloads_and_loads_a_verified_secdb(self, download_parser):
        p, serve = download_parser
        serve()

        records = list(p.get())

        assert len(records) == 1
        assert "CVE-2025-49844" in records[0][1]

    def test_get_loads_a_verified_uncompressed_secdb(self, download_parser, mock_raw_data):
        p, serve = download_parser
        serve(latest_url="https://security.secureos.io/v1/secdb.json", payload=mock_raw_data.encode())

        records = list(p.get())

        assert len(records) == 1
        assert "CVE-2025-49844" in records[0][1]
        with open(os.path.join(p.secdb_dir_path, "secdb.json")) as fh:
            assert "stale" not in fh.read()

    def test_get_fails_when_the_sha256_does_not_match(self, download_parser):
        p, serve = download_parser
        serve(sha256="0" * 64)

        with pytest.raises(ValueError, match="SHA256 verification failed"):
            list(p.get())

        assert not os.path.exists(os.path.join(p.secdb_dir_path, "secdb.json.gz"))

    def test_get_does_not_load_an_unverified_uncompressed_secdb(self, download_parser):
        p, serve = download_parser
        serve(sha256="0" * 64, latest_url="https://security.secureos.io/v1/secdb.json")

        with pytest.raises(ValueError, match="SHA256 verification failed"):
            list(p.get())

        assert not os.path.exists(os.path.join(p.secdb_dir_path, "secdb.json"))

    def test_get_fails_when_the_metadata_download_fails(self, download_parser, monkeypatch):
        p, _ = download_parser

        def fail(*args, **kwargs):
            raise RuntimeError("503 Service Unavailable")

        monkeypatch.setattr("vunnel.providers.secureos.parser.http.get", fail)

        with pytest.raises(RuntimeError, match="503"):
            list(p.get())

    def test_get_fails_when_the_metadata_has_no_sha256(self, download_parser, monkeypatch):
        p, _ = download_parser
        monkeypatch.setattr(
            "vunnel.providers.secureos.parser.http.get",
            lambda *args, **kwargs: MagicMock(content=b'{"latest_url": "https://security.secureos.io/v1/secdb.json.gz"}'),
        )

        with pytest.raises(ValueError, match="must contain"):
            list(p.get())

    def test_get_fails_when_the_secdb_download_fails(self, download_parser, monkeypatch):
        p, serve = download_parser
        serve()

        def fail(url, path, *args, **kwargs):
            raise ConnectionError("connection reset")

        monkeypatch.setattr("vunnel.providers.secureos.parser.http.download_to_file", fail)

        with pytest.raises(ConnectionError, match="connection reset"):
            list(p.get())

        with open(os.path.join(p.secdb_dir_path, "secdb.json")) as fh:
            assert json.load(fh)["stale"] is True

    def test_get_does_not_replace_a_good_secdb_with_a_truncated_archive(self, download_parser):
        p, serve = download_parser
        stale_path = os.path.join(p.secdb_dir_path, "secdb.json")
        with open(stale_path, "rb") as fh:
            before = fh.read()
        # gzip magic with no member body: the header opens, then the read fails.
        # SHA-256 matches this payload, so the failure is the extract, not verification.
        serve(payload=b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")

        with pytest.raises(EOFError, match="end-of-stream"):
            list(p.get())

        with open(stale_path, "rb") as fh:
            assert fh.read() == before


def test_provider_schema(helpers, disable_get_requests, monkeypatch, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(
        name=Provider.name(),
        input_fixture="test-fixtures/input",
    )
    c = Config()
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    p = Provider(root=workspace.root, config=c)

    # use the secdb of the input fixture
    monkeypatch.setattr(p.parser, "_download", lambda: None)

    p.update(None)

    assert workspace.num_result_entries() == 17
    assert workspace.result_schemas_valid(require_entries=True)


def test_provider_via_snapshot(helpers, disable_get_requests, monkeypatch, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(
        name=Provider.name(),
        input_fixture="test-fixtures/input",
    )

    c = Config()
    # keep all of the default values for the result store, but override the strategy
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    p = Provider(
        root=workspace.root,
        config=c,
    )

    # use the secdb of the input fixture
    monkeypatch.setattr(p.parser, "_download", lambda: None)

    p.update(None)

    workspace.assert_result_snapshots()
