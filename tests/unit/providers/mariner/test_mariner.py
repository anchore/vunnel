from __future__ import annotations
import logging

import shutil

import pytest
from pytest_unordered import unordered
from vunnel import result, workspace, utils
from vunnel.providers.mariner import Config, Provider, parser
from vunnel.providers.mariner.parser import MarinerXmlFile
from vunnel.utils.vulnerability import Vulnerability, FixedIn, VendorAdvisory, FixAvailability
from datetime import datetime, timezone


@pytest.mark.parametrize(
    ("input_file", "expected"),
    [
        (
            "test-fixtures/mariner-truncated-2.0-oval.xml",
            [
                Vulnerability(
                    Name="CVE-2023-29404",
                    NamespaceName="mariner:2.0",
                    Description="CVE-2023-29404 affecting package golang for versions less than 1.20.7-1. A patched version of the package is available.",
                    Severity="Critical",
                    Link="https://nvd.nist.gov/vuln/detail/CVE-2023-29404",
                    CVSS=[],
                    FixedIn=[
                        FixedIn(
                            Name="golang",
                            NamespaceName="mariner:2.0",
                            VersionFormat="rpm",
                            Version="0:1.20.7-1.cm2",
                            Module=None,
                            VendorAdvisory=None,
                            VulnerableRange="> 0:1.19.0.cm2, < 0:1.20.7-1.cm2",
                            Available=FixAvailability(
                                Date=datetime(2024, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
                                Kind="first-observed"
                            ),
                        )
                    ],
                    Metadata={},
                ),
                Vulnerability(
                    Name="CVE-2023-21980",
                    NamespaceName="mariner:2.0",
                    Description="CVE-2023-21980 affecting package mysql 8.0.32-1. An upgraded version of the package is available that resolves this issue.",
                    Severity="High",
                    Link="https://nvd.nist.gov/vuln/detail/CVE-2023-21980",
                    CVSS=[],
                    FixedIn=[
                        FixedIn(
                            Name="mysql",
                            NamespaceName="mariner:2.0",
                            VersionFormat="rpm",
                            Version="0:8.0.33-1.cm2",
                            VulnerableRange="< 0:8.0.33-1.cm2",
                            Module=None,
                            VendorAdvisory=None,
                            Available=FixAvailability(
                                Date=datetime(2023, 5, 3, 16, 24, 32, tzinfo=timezone.utc),
                                Kind="advisory"
                            ),
                        )
                    ],
                    Metadata={},
                ),
                Vulnerability(
                    Name="CVE-2023-21977",
                    NamespaceName="mariner:2.0",
                    Description="CVE-2023-21977 affecting package mysql 8.0.32-1. An upgraded version of the package is available that resolves this issue.",
                    Severity="Medium",
                    Link="https://nvd.nist.gov/vuln/detail/CVE-2023-21977",
                    CVSS=[],
                    FixedIn=[
                        FixedIn(
                            Name="mysql",
                            NamespaceName="mariner:2.0",
                            VersionFormat="rpm",
                            Version="0:8.0.33-1.cm2",
                            Module=None,
                            VendorAdvisory=None,
                            VulnerableRange="< 0:8.0.33-1.cm2",
                            Available=FixAvailability(
                                Date=datetime(2023, 5, 3, 16, 24, 32, tzinfo=timezone.utc),
                                Kind="advisory"
                            ),
                        )
                    ],
                    Metadata={},
                ),
                Vulnerability(
                    Name="CVE-2022-3736",
                    NamespaceName="mariner:2.0",
                    Description="CVE-2022-3736 affecting package bind 9.16.33-1. No patch is available currently.",
                    Severity="High",
                    Link="https://nvd.nist.gov/vuln/detail/CVE-2022-3736",
                    CVSS=[],
                    FixedIn=[
                        FixedIn(
                            Name="bind",
                            NamespaceName="mariner:2.0",
                            VersionFormat="rpm",
                            Version="None",
                            Module=None,
                            VendorAdvisory=None,
                            VulnerableRange="<= 0:9.16.33-1.cm2",
                            Available=None,
                        ),
                    ],
                ),
            ],
        ),
        (
            "test-fixtures/azure-linux-truncated-3.0-oval.xml",
            [
                Vulnerability(
                    Name="CVE-2024-24258",
                    NamespaceName="mariner:3.0",
                    Description="CVE-2024-24258 affecting package freeglut for versions less than 3.4.0-1. A patched version of the package is available.",
                    Severity="High",
                    Link="https://nvd.nist.gov/vuln/detail/CVE-2024-24258",
                    CVSS=[],
                    FixedIn=[
                        FixedIn(
                            Name="freeglut",
                            NamespaceName="mariner:3.0",
                            VersionFormat="rpm",
                            Version="0:3.4.0-1.azl3",
                            VulnerableRange="< 0:3.4.0-1.azl3",
                            Module="",
                            VendorAdvisory=VendorAdvisory(NoAdvisory=False, AdvisorySummary=[]),
                            Available=FixAvailability(
                                Date=datetime(2024, 4, 17, 22, 2, 46, tzinfo=timezone.utc),
                                Kind="advisory"
                            ),
                        )
                    ],
                    Metadata={},
                ),
                Vulnerability(
                    Name="CVE-2024-24259",
                    NamespaceName="mariner:3.0",
                    Description="CVE-2024-24259 affecting package freeglut for versions less than 3.4.0-1. A patched version of the package is available.",
                    Severity="High",
                    Link="https://nvd.nist.gov/vuln/detail/CVE-2024-24259",
                    CVSS=[],
                    FixedIn=[
                        FixedIn(
                            Name="freeglut",
                            NamespaceName="mariner:3.0",
                            VersionFormat="rpm",
                            Version="0:3.4.0-1.azl3",
                            VulnerableRange="< 0:3.4.0-1.azl3",
                            Module="",
                            VendorAdvisory=VendorAdvisory(NoAdvisory=False, AdvisorySummary=[]),
                            Available=FixAvailability(
                                Date=datetime(2024, 4, 17, 22, 2, 46, tzinfo=timezone.utc),
                                Kind="advisory"
                            ),
                        )
                    ],
                    Metadata={},
                ),
                Vulnerability(
                    Name="CVE-2020-27304",
                    NamespaceName="mariner:3.0",
                    Description="CVE-2020-27304 affecting package ceph for versions less than 18.2.1-1. An upgraded version of the package is available that resolves this issue.",
                    Severity="Critical",
                    Link="https://nvd.nist.gov/vuln/detail/CVE-2020-27304",
                    CVSS=[],
                    FixedIn=[
                        FixedIn(
                            Name="ceph",
                            NamespaceName="mariner:3.0",
                            VersionFormat="rpm",
                            Version="0:18.2.1-1.azl3",
                            VulnerableRange="< 0:18.2.1-1.azl3",
                            Module="",
                            VendorAdvisory=VendorAdvisory(NoAdvisory=False, AdvisorySummary=[]),
                            Available=FixAvailability(
                                Date=datetime(2024, 4, 17, 22, 2, 46, tzinfo=timezone.utc),
                                Kind="advisory"
                            ),
                        )
                    ],
                    Metadata={},
                ),
            ],
        ),
    ],
)
def test_parse(tmpdir, helpers, input_file, expected, auto_fake_fixdate_finder):
    mock_data_path = helpers.local_dir(input_file)
    subject = MarinerXmlFile(mock_data_path, logger=logging.getLogger("test_pariner"), fixdater=auto_fake_fixdate_finder)

    vulnerabilities = [v for v in subject.vulnerabilities()]
    assert len(vulnerabilities) == len(expected)
    assert vulnerabilities == expected


def test_parser_merges_packages_of_the_same_cve(helpers, disable_get_requests, monkeypatch, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(name=Provider.name())
    p = Provider(root=workspace.root, config=Config(allow_versions=["3.0"]))

    mock_data_path = helpers.local_dir("test-fixtures/azure-linux-multiple-packages-3.0-oval.xml")
    monkeypatch.setattr(p.parser, "_download", lambda *args, **kwargs: [mock_data_path])

    actual = {
        name: (payload["Vulnerability"]["Severity"], [f["Name"] for f in payload["Vulnerability"]["FixedIn"]])
        for _, name, payload in p.parser.get()
    }

    # the record gets the highest severity of its definitions
    assert actual == {
        "CVE-2026-107493": ("High", ["openssl", "edk2"]),
        "CVE-2026-109619": ("Critical", ["php-cli", "php"]),
    }


def test_merge_by_id_skips_repeated_entries(helpers, auto_fake_fixdate_finder):
    mock_data_path = helpers.local_dir("test-fixtures/azure-linux-truncated-3.0-oval.xml")
    subject = MarinerXmlFile(mock_data_path, logger=logging.getLogger("test_pariner"), fixdater=auto_fake_fixdate_finder)

    merged = parser.merge_by_id([*subject.vulnerabilities(), *subject.vulnerabilities()])

    assert merged == list(subject.vulnerabilities())


def test_provider_schema(helpers, disable_get_requests, monkeypatch, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(name=Provider.name())

    c = Config(allow_versions=["2.0"])
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    p = Provider(root=workspace.root, config=c)

    mock_data_path = helpers.local_dir("test-fixtures/mariner-truncated-2.0-oval.xml")
    shutil.copy(mock_data_path, workspace.input_dir / "mariner-truncated-2.0-oval.xml")

    def mock_download(*args, **kwargs):
        return [mock_data_path]

    monkeypatch.setattr(p.parser, "_download", mock_download)

    p.update(None)

    assert 4 == workspace.num_result_entries()
    assert workspace.result_schemas_valid(require_entries=True)


def test_provider_via_snapshot(helpers, disable_get_requests, monkeypatch, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(name=Provider.name())

    c = Config(allow_versions=["2.0"])
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    p = Provider(root=workspace.root, config=c)

    mock_data_path = helpers.local_dir("test-fixtures/mariner-truncated-2.0-oval.xml")
    shutil.copy(mock_data_path, workspace.input_dir / "mariner-truncated-2.0-oval.xml")

    def mock_download(*args, **kwargs):
        return [mock_data_path]

    monkeypatch.setattr(p.parser, "_download", mock_download)

    p.update(None)

    workspace.assert_result_snapshots()
