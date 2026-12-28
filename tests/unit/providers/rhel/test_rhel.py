from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import pytest

from vunnel import result, workspace
from vunnel.providers.rhel import Config, Provider
from vunnel.providers.rhel.parser import Advisory, AffectedRelease, FixedIn, Parser, StreamAdvisory
from vunnel.providers.rhel.rhsa_provider import RHSAProvider
from vunnel.tool.fixdate.finder import Finder

from tests.conftest import FakeLocalStrategy


class FakeRHSAProvider(RHSAProvider):
    """A test double for an RHSAProvider backed by an in-memory dict.

    It mirrors the (rhsa_id, platform) -> FixedIn lookup the parser relies on, so tests can
    exercise the parser's version/FixedIn/module semantics without a live CSAF or OVAL source.
    """

    def __init__(self, rhsa_dict):
        self.rhsa_dict = rhsa_dict

    @classmethod
    def from_rhsa_dict(cls, rhsa_dict) -> "FakeRHSAProvider":
        return cls(rhsa_dict)

    def get_fixed_version_and_module(self, cve_id, ar, override_package_name):
        _, p = self.rhsa_dict.get((ar.rhsa_id, ar.platform), (None, None))
        package_name = override_package_name or ar.name
        if p:
            return next(
                (
                    (item["Version"], item.get("Module"), item.get("ProductID"), item.get("Channels", []))
                    for item in p["Vulnerability"]["FixedIn"]
                    if item["Name"] == package_name
                ),
                (None, None, None, []),
            )
        return None, None, None, []


class TestParser:
    # flake8: noqa: E501
    @pytest.fixture
    def mock_cve(self):
        return {
            "threat_severity": "Low",
            "public_date": "2019-03-21T00:00:00Z",
            "bugzilla": {
                "description": "CVE-2019-9755 ntfs-3g: heap-based buffer overflow leads to local root privilege escalation",
                "id": "1691624",
                "url": "https://bugzilla.redhat.com/show_bug.cgi?id=1691624",
            },
            "cvss3": {
                "cvss3_base_score": "3.3",
                "cvss3_scoring_vector": "CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L",
                "status": "verified",
            },
            "cwe": "CWE-122",
            "details": [
                "An integer underflow issue exists in ntfs-3g 2017.3.23. A local attacker could potentially exploit this by running /bin/ntfs-3g with specially crafted arguments from a specially crafted directory to cause a heap buffer overflow, resulting in a crash or the ability to execute arbitrary code. In installations where /bin/ntfs-3g is a setuid-root binary, this could lead to a local escalation of privileges."
            ],
            "statement": "This flaw has a lower impact on Red Hat Enterprise Linux because the ntfs-3g tool is run in a supermin appliance, which is similar to a virtual machine instantiated on the fly, and it does not have the SUID bit set. Thus an attacker is very limited on what he can do to the vulnerable system.",
            "affected_release": [
                {
                    "product_name": "Advanced Virtualization for RHEL 8.1.0",
                    "release_date": "2019-11-06T00:00:00Z",
                    "advisory": "RHBA-2019:3723",
                    "cpe": "cpe:/a:redhat:advanced_virtualization:8.1::el8",
                },
                {
                    "product_name": "Red Hat Enterprise Linux 7",
                    "release_date": "2019-08-06T00:00:00Z",
                    "advisory": "RHSA-2019:2308",
                    "cpe": "cpe:/o:redhat:enterprise_linux:7",
                    "package": "libguestfs-winsupport-7.2-3.el7",
                },
                {
                    "product_name": "Red Hat Enterprise Linux 8",
                    "release_date": "2019-11-05T00:00:00Z",
                    "advisory": "RHSA-2019:3345",
                    "cpe": "cpe:/a:redhat:enterprise_linux:8",
                    "package": "virt:rhel-8010020190916153839.cdc1202b",
                },
            ],
            "package_state": [
                {
                    "product_name": "Red Hat Enterprise Linux 8 Advanced Virtualization",
                    "fix_state": "Affected",
                    "package_name": "virt:8.0.0/libguestfs-winsupport",
                    "cpe": "cpe:/a:redhat:advanced_virtualization:8::el8",
                },
                {
                    "product_name": "Red Hat Enterprise Linux 6",
                    "fix_state": "Will not fix",
                    "package_name": "libguestfs-winsupport",
                    "cpe": "cpe:/o:redhat:enterprise_linux:6",
                },
            ],
            "references": ["https://www.debian.org/security/2019/dsa-4413"],
            "name": "CVE-2019-9755",
        }

    # flake8: noqa: E501
    @pytest.fixture
    def mock_eus_cve(self):
        return {
            "threat_severity" : "Moderate",
            "public_date" : "2024-01-18T00:00:00Z",
            "bugzilla" : {
                "description" : "kernel: ext4: kernel bug in ext4_write_inline_data_end()",
                "id" : "2261976",
                "url" : "https://bugzilla.redhat.com/show_bug.cgi?id=2261976"
            },
            "cvss3" : {
                "cvss3_base_score" : "6.7",
                "cvss3_scoring_vector" : "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H",
                "status" : "verified"
            },
            "cwe" : "CWE-190",
            "details" : [ "Integer Overflow or Wraparound vulnerability in openEuler kernel on Linux (filesystem modules) allows Forced Integer Overflow.This issue affects openEuler kernel: from 4.19.90 before 4.19.90-2401.3, from 5.10.0-60.18.0 before 5.10.0-183.0.0.", "A flaw was found in the openEuler kernel in Linux filesystem modules that allows an integer overflow via mounting a corrupted filesystem. This issue affects the openEuler kernel in versions from 4.19.90 through 4.19.90-2401.3 and 5.10.0-60.18.0 through 5.10.0-183.0.0." ],
            "statement" : "Red Hat has protection mechanisms in place against buffer overflows, such as FORTIFY_SOURCE, Position Independent Executables or Stack Smashing Protection.",
            "affected_release" : [ {
                "product_name" : "Red Hat Enterprise Linux 8",
                "release_date" : "2024-04-02T00:00:00Z",
                "advisory" : "RHSA-2024:1614",
                "cpe" : "cpe:/a:redhat:enterprise_linux:8::nfv",
                "package" : "kernel-rt-0:4.18.0-513.24.1.rt7.326.el8_9"
            }, {
                "product_name" : "Red Hat Enterprise Linux 8",
                "release_date" : "2024-04-02T00:00:00Z",
                "advisory" : "RHSA-2024:1607",
                "cpe" : "cpe:/o:redhat:enterprise_linux:8",
                "package" : "kernel-0:4.18.0-513.24.1.el8_9"
            }, {
                "product_name" : "Red Hat Enterprise Linux 8.6 Extended Update Support",
                "release_date" : "2024-04-03T00:00:00Z",
                "advisory" : "RHSA-2024:1653",
                "cpe" : "cpe:/o:redhat:rhel_eus:8.6",
                "package" : "kernel-0:4.18.0-372.98.1.el8_6"
            }, {
                "product_name" : "Red Hat Enterprise Linux 8.8 Extended Update Support",
                "release_date" : "2024-04-30T00:00:00Z",
                "advisory" : "RHSA-2024:2621",
                "cpe" : "cpe:/o:redhat:rhel_eus:8.8",
                "package" : "kernel-0:4.18.0-477.55.1.el8_8"
            }, {
                "product_name" : "Red Hat Enterprise Linux 9",
                "release_date" : "2023-05-09T00:00:00Z",
                "advisory" : "RHSA-2023:2458",
                "cpe" : "cpe:/a:redhat:enterprise_linux:9",
                "package" : "kernel-0:5.14.0-284.11.1.el9_2"
            }, {
                "product_name" : "Red Hat Enterprise Linux 9",
                "release_date" : "2023-05-09T00:00:00Z",
                "advisory" : "RHSA-2023:2148",
                "cpe" : "cpe:/a:redhat:enterprise_linux:9::nfv",
                "package" : "kernel-rt-0:5.14.0-284.11.1.rt14.296.el9_2"
            }, {
                "product_name" : "Red Hat Enterprise Linux 9",
                "release_date" : "2023-05-09T00:00:00Z",
                "advisory" : "RHSA-2023:2458",
                "cpe" : "cpe:/o:redhat:enterprise_linux:9",
                "package" : "kernel-0:5.14.0-284.11.1.el9_2"
            }, {
                "product_name" : "Red Hat Enterprise Linux 9.0 Extended Update Support",
                "release_date" : "2024-04-16T00:00:00Z",
                "advisory" : "RHSA-2024:1836",
                "cpe" : "cpe:/a:redhat:rhel_eus:9.0",
                "package" : "kernel-0:5.14.0-70.97.1.el9_0"
            }, {
                "product_name" : "Red Hat Enterprise Linux 9.0 Extended Update Support",
                "release_date" : "2024-04-16T00:00:00Z",
                "advisory" : "RHSA-2024:1840",
                "cpe" : "cpe:/a:redhat:rhel_eus:9.0::nfv",
                "package" : "kernel-rt-0:5.14.0-70.97.1.rt21.169.el9_0"
            }, {
                "product_name" : "Red Hat Virtualization 4 for Red Hat Enterprise Linux 8",
                "release_date" : "2024-04-03T00:00:00Z",
                "advisory" : "RHSA-2024:1653",
                "cpe" : "cpe:/o:redhat:rhev_hypervisor:4.4::el8",
                "package" : "kernel-0:4.18.0-372.98.1.el8_6"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/cluster-logging-operator-bundle:v5.7.13-16"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/cluster-logging-rhel8-operator:v5.7.13-7"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/elasticsearch6-rhel8:v6.8.1-408"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/elasticsearch-operator-bundle:v5.7.13-19"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/elasticsearch-proxy-rhel8:v1.0.0-480"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/elasticsearch-rhel8-operator:v5.7.13-9"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/eventrouter-rhel8:v0.4.0-248"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/fluentd-rhel8:v1.14.6-215"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/kibana6-rhel8:v6.8.1-431"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/log-file-metric-exporter-rhel8:v1.1.0-228"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/logging-curator5-rhel8:v5.8.1-471"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/logging-loki-rhel8:v2.9.6-15"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/logging-view-plugin-rhel8:v5.7.13-3"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/loki-operator-bundle:v5.7.13-27"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/loki-rhel8-operator:v5.7.13-12"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/lokistack-gateway-rhel8:v0.1.0-527"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/opa-openshift-rhel8:v0.1.0-225"
            }, {
                "product_name" : "RHOL-5.7-RHEL-8",
                "release_date" : "2024-05-01T00:00:00Z",
                "advisory" : "RHSA-2024:2093",
                "cpe" : "cpe:/a:redhat:logging:5.7::el8",
                "package" : "openshift-logging/vector-rhel8:v0.28.1-57"
            } ],
            "package_state" : [ {
                "product_name" : "Red Hat Enterprise Linux 6",
                "fix_state" : "Out of support scope",
                "package_name" : "kernel",
                "cpe" : "cpe:/o:redhat:enterprise_linux:6"
            }, {
                "product_name" : "Red Hat Enterprise Linux 7",
                "fix_state" : "Out of support scope",
                "package_name" : "kernel",
                "cpe" : "cpe:/o:redhat:enterprise_linux:7"
            }, {
                "product_name" : "Red Hat Enterprise Linux 7",
                "fix_state" : "Out of support scope",
                "package_name" : "kernel-rt",
                "cpe" : "cpe:/o:redhat:enterprise_linux:7"
            } ],
            "references" : [ "https://www.cve.org/CVERecord?id=CVE-2021-33631\nhttps://nvd.nist.gov/vuln/detail/CVE-2021-33631\nhttps://seclists.org/oss-sec/2024/q1/65" ],
            "name" : "CVE-2021-33631",
            "mitigation" : {
                "value" : "Mitigation for this issue is either not available or the currently available options do not meet the Red Hat Product Security criteria comprising ease of use and deployment, applicability to widespread installation base or stability.",
                "lang" : "en:us"
            },
            "csaw" : False
        }

    # noqa: E501
    @pytest.fixture
    def mock_rhsa_dict(self):
        return {
            ("RHSA-2019:2308", "7"): (
                "632",
                {
                    "Vulnerability": {
                        "Severity": "Low",
                        "NamespaceName": "7",
                        "FixedIn": [
                            {
                                "Name": "libguestfs-winsupport",
                                "Version": "0:7.2-3.el7",
                                "VersionFormat": "rpm",
                                "NamespaceName": "7",
                            }
                        ],
                        "Link": "https://access.redhat.com/errata/RHSA-2019:2308",
                        "Description": "",
                        "Metadata": {
                            "Issued": "2019-08-06",
                            "Updated": "2019-08-06",
                            "RefId": "RHSA-2019:2308",
                            "CVE": [
                                {
                                    "Name": "CVE-2019-9755",
                                    "Link": "https://access.redhat.com/security/cve/CVE-2019-9755",
                                }
                            ],
                        },
                        "Name": "RHSA-2019:2308",
                        "CVSS": [],
                    }
                },
            )
        }

    # flake8: noqa: E501
    @pytest.fixture
    def mock_rhsa_dict_2(self):
        return {
            ("RHSA-2019:2308", "7"): (
                "632",
                {
                    "Vulnerability": {
                        "Severity": "Low",
                        "NamespaceName": "7",
                        "FixedIn": [
                            {
                                "Name": "libguestfs-winsupport",
                                "Version": "0:7.2-3.el7",
                                "VersionFormat": "rpm",
                                "NamespaceName": "7",
                            }
                        ],
                        "Link": "https://access.redhat.com/errata/RHSA-2019:2308",
                        "Name": "RHSA-2019:2308",
                    }
                },
            ),
            ("RHSA-2019:3345", "8"): (
                "765",
                {
                    "Vulnerability": {
                        "Severity": "Low",
                        "NamespaceName": "8",
                        "FixedIn": [
                            {
                                "Name": "libguestfs-winsupport",
                                "Version": "0:7.2-3.el8",
                                "VersionFormat": "rpm",
                                "NamespaceName": "8",
                            }
                        ],
                        "Link": "https://access.redhat.com/errata/RHSA-2019:3345",
                        "Name": "RHSA-2019:3345",
                    }
                },
            ),
        }

    # flake8: noqa: E501
    @pytest.fixture
    def mock_cve_partial_fix(self):
        return {
            "threat_severity": "Important",
            "public_date": "2017-11-24T00:00:00Z",
            "bugzilla": {
                "description": "CVE-2017-16939 Kernel: ipsec: xfrm: use-after-free leading to potential privilege escalation",
                "id": "1517220",
                "url": "https://bugzilla.redhat.com/show_bug.cgi?id=1517220",
            },
            "cvss": {
                "cvss_base_score": "6.2",
                "cvss_scoring_vector": "AV:L/AC:H/Au:N/C:C/I:C/A:C",
                "status": "verified",
            },
            "cvss3": {
                "cvss3_base_score": "8.1",
                "cvss3_scoring_vector": "CVSS:3.0/AV:L/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
                "status": "verified",
            },
            "cwe": "CWE-416",
            "details": [
                "The XFRM dump policy implementation in net/xfrm/xfrm_user.c in the Linux kernel before 4.13.11 allows local users to gain privileges or cause a denial of service (use-after-free) via a crafted SO_RCVBUF setsockopt system call in conjunction with XFRM_MSG_GETPOLICY Netlink messages.",
                "The Linux kernel is vulerable to a use-after-free flaw when Transformation User configuration interface(CONFIG_XFRM_USER) compile-time configuration were enabled. This vulnerability occurs while closing a xfrm netlink socket in xfrm_dump_policy_done. A user/process could  abuse this flaw to potentially escalate their privileges on a system.",
            ],
            "statement": "This issue does not affect the versions of Linux kernel as shipped with Red Hat Enterprise Linux 5 and Red Hat Enterprise Linux 6.\nThis issue affects the version of the kernel package as shipped with Red Hat Enterprise Linux 7 and Red Hat Enterprise MRG 2. Future kernel updates for Red Hat Enterprise Linux 7 and Red Hat Enterprise MRG 2 may address this issue.",
            "affected_release": [
                {
                    "product_name": "Red Hat Enterprise Linux 7",
                    "release_date": "2018-05-08T00:00:00Z",
                    "advisory": "RHSA-2018:1355",
                    "cpe": "cpe:/a:redhat:rhel_extras_rt:7",
                    "package": "kernel-rt-0:3.10.0-862.2.3.rt56.806.el7",
                },
                {
                    "product_name": "Red Hat Enterprise Linux 7",
                    "release_date": "2018-05-08T00:00:00Z",
                    "advisory": "RHSA-2018:1318",
                    "cpe": "cpe:/o:redhat:enterprise_linux:7",
                    "package": "kernel-0:3.10.0-862.2.3.el7",
                },
            ],
            "package_state": [
                {
                    "product_name": "Red Hat Enterprise Linux 7",
                    "fix_state": "Affected",
                    "package_name": "kernel",
                    "cpe": "cpe:/o:redhat:enterprise_linux:7",
                }
            ],
            "name": "CVE-2017-16939",
        }

    @pytest.mark.parametrize(
        "state,expected_wont_fix",
        [
            ("Affected", False),
            ("Fix deferred", False),
            ("Will not fix", True),
            ("Out of support scope", True),
            ("Not affected", None),
            ("New", None),
            ("Under investigation", None),
        ],
    )
    def test_parse_eap74_package_states(self, tmpdir, state, expected_wont_fix):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        content = {
            "package_state": [
                {
                    "product_name": (
                        "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 8"
                    ),
                    "cpe": (
                        "cpe:/a:redhat:jboss_enterprise_application_platform:7.4::el8"
                    ),
                    "package_name": "eap7-hibernate-validator",
                    "fix_state": state,
                }
            ]
        }

        results = driver._parse_package_state("CVE-2025-35036", content)

        if expected_wont_fix is None:
            assert results == []
        else:
            assert len(results) == 1
            record = results[0]
            assert record.platform == "8"
            assert record.package == "eap7-hibernate-validator"
            assert record.version == "None"
            assert record.advisory.wont_fix is expected_wont_fix

    def test_parse_affected_releases_eus(self, mock_eus_cve, tmpdir):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        driver.rhsa_provider = FakeRHSAProvider.from_rhsa_dict({})

        results = driver._parse_affected_release(mock_eus_cve.get("name"), mock_eus_cve)

        assert results and isinstance(results, list) and len(results) == 8

        # see https://access.redhat.com/security/cve/cve-2021-33631
        expected = [
            FixedIn(package='kernel-rt', platform='8', version='0:4.18.0-513.24.1.rt7.326.el8_9', module=None, advisory=Advisory(wont_fix=False, rhsa_id='RHSA-2024:1614', link='https://access.redhat.com/errata/RHSA-2024:1614', severity=None)),
            FixedIn(package='kernel', platform='8', version='0:4.18.0-513.24.1.el8_9', module=None, advisory=Advisory(wont_fix=False, rhsa_id='RHSA-2024:1607', link='https://access.redhat.com/errata/RHSA-2024:1607', severity=None)),
            FixedIn(package='kernel', platform='8.6+eus', version='0:4.18.0-372.98.1.el8_6', module=None, advisory=Advisory(wont_fix=False, rhsa_id='RHSA-2024:1653', link='https://access.redhat.com/errata/RHSA-2024:1653', severity=None)),
            FixedIn(package='kernel', platform='8.8+eus', version='0:4.18.0-477.55.1.el8_8', module=None, advisory=Advisory(wont_fix=False, rhsa_id='RHSA-2024:2621', link='https://access.redhat.com/errata/RHSA-2024:2621', severity=None)),
            FixedIn(package='kernel', platform='9', version='0:5.14.0-284.11.1.el9_2', module=None, advisory=Advisory(wont_fix=False, rhsa_id='RHSA-2023:2458', link='https://access.redhat.com/errata/RHSA-2023:2458', severity=None)),
            FixedIn(package='kernel-rt', platform='9', version='0:5.14.0-284.11.1.rt14.296.el9_2', module=None, advisory=Advisory(wont_fix=False, rhsa_id='RHSA-2023:2148', link='https://access.redhat.com/errata/RHSA-2023:2148', severity=None)),
            FixedIn(package='kernel', platform='9.0+eus', version='0:5.14.0-70.97.1.el9_0', module=None, advisory=Advisory(wont_fix=False, rhsa_id='RHSA-2024:1836', link='https://access.redhat.com/errata/RHSA-2024:1836', severity=None)),
            FixedIn(package='kernel-rt', platform='9.0+eus', version='0:5.14.0-70.97.1.rt21.169.el9_0', module=None, advisory=Advisory(wont_fix=False, rhsa_id='RHSA-2024:1840', link='https://access.redhat.com/errata/RHSA-2024:1840', severity=None)),
        ]

        assert expected == results

    def test_parse_affected_releases_0(self, mock_cve, tmpdir):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        driver.rhsa_provider = FakeRHSAProvider.from_rhsa_dict({})

        results = driver._parse_affected_release(mock_cve.get("name"), mock_cve)

        assert results and isinstance(results, list) and len(results) == 1
        fixed_in = results[0]
        assert fixed_in.platform == "7"
        assert fixed_in.package == "libguestfs-winsupport"
        assert fixed_in.version == "7.2-3.el7"
        assert fixed_in.advisory.rhsa_id == "RHSA-2019:2308"

    @pytest.mark.parametrize(
        "affected_releases,fixed_ins",
        [
            (
                {
                    "affected_release": [
                        {
                            "product_name": "Red Hat Enterprise Linux 7",
                            "advisory": "RHSA-2019:2308",
                            "package": "libguestfs-winsupport-7.2-3.el7",
                        },
                        {
                            "product_name": "Red Hat Enterprise Linux 8",
                            "advisory": "RHSA-2019:3345",
                            # "package": "virt:rhel-8010020190916153839.cdc1202b" Deliberately skipping version
                        },
                    ],
                    "name": "CVE-2019-9755",
                },
                [
                    FixedIn(
                        module=None,
                        package="libguestfs-winsupport",
                        platform="7",
                        version="0:7.2-3.el7",
                        advisory=Advisory(
                            wont_fix=False,
                            rhsa_id="RHSA-2019:2308",
                            severity=None,
                            link="https://access.redhat.com/errata/RHSA-2019:2308",
                        ),
                    ),
                    FixedIn(
                        module=None,
                        package="libguestfs-winsupport",
                        platform="8",
                        version="0:7.2-3.el8",
                        advisory=Advisory(
                            wont_fix=False,
                            rhsa_id="RHSA-2019:3345",
                            severity=None,
                            link="https://access.redhat.com/errata/RHSA-2019:3345",
                        ),
                    ),
                ],
            ),
            (
                {
                    "affected_release": [
                        {
                            "product_name": "Red Hat Enterprise Linux 7",
                            "advisory": "RHSA-2019:2308",
                            "package": "libguestfs-winsupport-7.2-3.el7",
                        },
                        {
                            "product_name": "Red Hat Enterprise Linux 8",
                            "advisory": "RHSA-2019:3345",
                            "package": "virt:rhel-8010020190916153839.cdc1202b",
                            # package name lookup using RHSA and other packages shouldn't yield any results
                        },
                    ],
                    "name": "CVE-2019-9755",
                },
                [
                    FixedIn(
                        module=None,
                        package="libguestfs-winsupport",
                        platform="7",
                        version="0:7.2-3.el7",
                        advisory=Advisory(
                            wont_fix=False,
                            rhsa_id="RHSA-2019:2308",
                            severity=None,
                            link="https://access.redhat.com/errata/RHSA-2019:2308",
                        ),
                    )
                ],
            ),
            (
                {
                    "affected_release": [
                        {
                            "product_name": "Red Hat Enterprise Linux 7",
                            "advisory": "RHSA-2019:1234",
                            "package": "libguestfs-winsupport-7.2-3.el7",
                        },
                        {
                            "product_name": "Red Hat Enterprise Linux 8",
                            "advisory": "RHSA-2019:5678",
                            "package": "virt:rhel-8010020190916153839.cdc1202b",
                            # RHSA lookup shouldn't yield results
                        },
                    ],
                    "name": "CVE-2019-9755",
                },
                [
                    FixedIn(
                        module=None,
                        package="libguestfs-winsupport",
                        platform="7",
                        version="7.2-3.el7",
                        advisory=Advisory(
                            wont_fix=False,
                            rhsa_id="RHSA-2019:1234",
                            severity=None,
                            link="https://access.redhat.com/errata/RHSA-2019:1234",
                        ),
                    )
                ],
            ),
            (
                {
                    "affected_release": [
                        {
                            "product_name": "Red Hat Enterprise Linux 7",
                            "package": "libguestfs-winsupport-7.2-3.el7",
                        }
                    ],
                    "name": "CVE-2019-9755",
                },
                [
                    FixedIn(
                        module=None,
                        package="libguestfs-winsupport",
                        platform="7",
                        version="7.2-3.el7",
                        advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                    )
                ],
            ),
            (
                # same package and platform, different versions - streams
                {
                    "affected_release": [
                        {
                            "product_name": "Red Hat Enterprise Linux 7",
                            "package": "libguestfs-winsupport-7.2-3.el7",
                        },
                        {
                            "product_name": "Red Hat Enterprise Linux 7",
                            "package": "libguestfs-winsupport-7.2-3.el7.1",
                        },
                    ],
                    "name": "CVE-2019-9755",
                },
                [
                    FixedIn(
                        module=None,
                        package="libguestfs-winsupport",
                        platform="7",
                        version="7.2-3.el7.1",
                        advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                        # same-base multi-stream (el7 vs el7.1): the stream-aware advisories table carries
                        # both builds. minor is None here because these package-only inputs have no CSAF
                        # product_id to recover the target minor from.
                        advisories=(
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="7.2-3.el7.1",
                                minor=None,
                                channels=[],
                            ),
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="7.2-3.el7",
                                minor=None,
                                channels=[],
                            ),
                        ),
                    )
                ],
            ),
            (
                # same package and platform, different versions across distinct upstream bases
                # (10.19.0 / 11.19.1 / 12.16.1). These are genuinely different streams, so a
                # VulnerableRange is emitted partitioning each stream below its own fix. The
                # reported Version remains the newest stream's fix (single-constraint fallback).
                {
                    "affected_release": [
                        {
                            "product_name": "Red Hat Enterprise Linux 8",
                            "package": "nodejs-1:11.19.1-2.module+el8.1.0+6118+5aaa808b",
                        },
                        {
                            "product_name": "Red Hat Enterprise Linux 8",
                            "package": "nodejs-1:10.19.0-2.module+el8.1.0+6118+5aaa808b",
                        },
                        {
                            "product_name": "Red Hat Enterprise Linux 8",
                            "package": "nodejs-1:12.16.1-2.module+el8.1.0+6117+b25a342c",
                        },
                    ],
                    "name": "CVE-2019-9755",
                },
                [
                    FixedIn(
                        module=None,
                        package="nodejs",
                        platform="8",
                        version="1:12.16.1-2.module+el8.1.0+6117+b25a342c",
                        advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                        vulnerable_range=(
                            "< 1:10.19.0-2.module+el8.1.0+6118+5aaa808b "
                            "|| >= 1:11.19.1, < 1:11.19.1-2.module+el8.1.0+6118+5aaa808b "
                            "|| >= 1:12.16.1, < 1:12.16.1-2.module+el8.1.0+6117+b25a342c"
                        ),
                        # three distinct streams -> the stream-aware advisories table carries all three
                        # builds (newest first), independent of the VulnerableRange representation.
                        advisories=(
                            # no FPI on these CVE-path records, but the modular "+el8.1.0" dist tag
                            # supplies the minor (1) via the dist-tag fallback.
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="1:12.16.1-2.module+el8.1.0+6117+b25a342c",
                                minor=1,
                                channels=[],
                            ),
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="1:11.19.1-2.module+el8.1.0+6118+5aaa808b",
                                minor=1,
                                channels=[],
                            ),
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="1:10.19.0-2.module+el8.1.0+6118+5aaa808b",
                                minor=1,
                                channels=[],
                            ),
                        ),
                    )
                ],
            ),
            (
                # same package and platform, different versions - release, stream
                {
                    "affected_release": [
                        {
                            "product_name": "Red Hat Enterprise Linux 6",
                            "package": "qemu-kvm-2:0.12.1.2-2.160.el6_1.9",
                        },
                        {
                            "product_name": "Red Hat Enterprise Linux 6",
                            "package": "qemu-kvm-2:0.12.1.2-2.209.el6_2.1",
                        },
                    ],
                    "name": "CVE-2019-9755",
                },
                [
                    FixedIn(
                        module=None,
                        package="qemu-kvm",
                        platform="6",
                        version="2:0.12.1.2-2.209.el6_2.1",
                        advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                        # same-base multi-stream (el6_1.9 vs el6_2.1) -> both carried in advisories.
                        # No FPI on these CVE-path records, but the ".el6_M" dist tags supply the
                        # minors (2 and 1) via the dist-tag fallback.
                        advisories=(
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="2:0.12.1.2-2.209.el6_2.1",
                                minor=2,
                                channels=[],
                            ),
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="2:0.12.1.2-2.160.el6_1.9",
                                minor=1,
                                channels=[],
                            ),
                        ),
                    )
                ],
            ),
            (
                # glibc CVE-2023-4813 shape: two distinct fix builds on the SAME upstream base (2.34),
                # resolved off the CVE/Hydra path so they carry NO FPI/product_id. The minor must still
                # be recovered from each build's own ".elN_M" dist tag (the dist-tag fallback):
                #   0:2.34-60.el9_2.7 -> minor 2 (Z-stream), 0:2.34-100.el9 -> GA, minor stays None.
                {
                    "affected_release": [
                        {
                            "product_name": "Red Hat Enterprise Linux 9",
                            "package": "glibc-0:2.34-60.el9_2.7",
                        },
                        {
                            "product_name": "Red Hat Enterprise Linux 9",
                            "package": "glibc-0:2.34-100.el9",
                        },
                    ],
                    "name": "CVE-2023-4813",
                },
                [
                    FixedIn(
                        module=None,
                        package="glibc",
                        platform="9",
                        version="0:2.34-100.el9",
                        advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                        advisories=(
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="0:2.34-100.el9",
                                # bare GA ".el9" tag carries no minor; only the FPI could supply one.
                                minor=None,
                                channels=[],
                            ),
                            StreamAdvisory(
                                advisory=Advisory(wont_fix=False, rhsa_id=None, link=None, severity=None),
                                version="0:2.34-60.el9_2.7",
                                # ".el9_2" Z-stream tag -> minor 2 via the dist-tag fallback.
                                minor=2,
                                channels=[],
                            ),
                        ),
                    )
                ],
            ),
        ],
        ids=["case1" , "case2", "case3", "case4", "case5", "case6", "case7", "case8"],
    )
    def test_parse_affected_releases(self, tmpdir, affected_releases, fixed_ins, mock_rhsa_dict_2):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        driver.rhsa_provider = FakeRHSAProvider.from_rhsa_dict(mock_rhsa_dict_2)

        results = driver._parse_affected_release(affected_releases.get("name"), affected_releases)
        assert isinstance(results, list)
        results.sort(key=lambda x: x.platform)
        fixed_ins.sort(key=lambda x: x.platform)
        assert results == fixed_ins

    def test_parse_package_state(self, tmpdir, mock_cve):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        results = driver._parse_package_state(mock_cve.get("name"), mock_cve)

        assert results and isinstance(results, list) and len(results) == 1
        fixed_in = results[0]
        assert fixed_in.platform == "6"
        assert fixed_in.package == "libguestfs-winsupport"
        assert fixed_in.version == "None"
        assert fixed_in.advisory.wont_fix is True

    def test_parse_package_state_not_affected_with_module(self, tmpdir):
        """A 'Not affected' entry with RPM modularity (e.g. python38:3.8/python-lxml)
        should emit a FixedIn with version '0' and the module preserved."""
        cve = {
            "name": "CVE-2099-0001",
            "package_state": [
                {
                    "product_name": "Red Hat Enterprise Linux 8",
                    "fix_state": "Not affected",
                    "package_name": "python38:3.8/python-lxml",
                    "cpe": "cpe:/o:redhat:enterprise_linux:8",
                },
                {
                    "product_name": "Red Hat Enterprise Linux 8",
                    "fix_state": "Not affected",
                    "package_name": "python-lxml",
                    "cpe": "cpe:/o:redhat:enterprise_linux:8",
                },
            ],
        }
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        results = driver._parse_package_state(cve["name"], cve)

        assert len(results) == 2

        # modular entry
        modular = [r for r in results if r.module == "python38:3.8"]
        assert len(modular) == 1
        assert modular[0].package == "python-lxml"
        assert modular[0].platform == "8"
        assert modular[0].version == "0"
        assert modular[0].advisory.wont_fix is False

        # non-modular entry
        bare = [r for r in results if r.module is None]
        assert len(bare) == 1
        assert bare[0].package == "python-lxml"
        assert bare[0].platform == "8"
        assert bare[0].version == "0"
        assert bare[0].advisory.wont_fix is False

    def test_parse_cve(self, tmpdir, mock_cve, auto_fake_fixdate_finder):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        driver.rhsa_provider = FakeRHSAProvider.from_rhsa_dict({})

        results = driver._parse_cve(mock_cve.get("name"), mock_cve)
        assert results and isinstance(results, list) and len(results) == 2
        assert sorted([item.namespace for item in results]) == ["rhel:6", "rhel:7"]
        payloads = [item.payload.get("Vulnerability", {}) for item in results]
        assert all(payload.get("Name") == mock_cve.get("name") for payload in payloads)
        assert all(payload.get("Severity") == "Low" for payload in payloads)

    def test_parse_cve_partial_fix(self, tmpdir, mock_cve_partial_fix, auto_fake_fixdate_finder):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        driver.rhsa_provider = FakeRHSAProvider.from_rhsa_dict({})

        results = driver._parse_cve(mock_cve_partial_fix.get("name"), mock_cve_partial_fix)
        assert results and isinstance(results, list) and len(results) == 1
        fixed_ins = results[0].payload.get("Vulnerability").get("FixedIn")
        assert fixed_ins and isinstance(fixed_ins, list) and len(fixed_ins) == 2
        assert sorted([item.get("Name") for item in fixed_ins]) == [
            "kernel",
            "kernel-rt",
        ]
        kernel_record = next(item for item in fixed_ins if item.get("Name") == "kernel")
        assert kernel_record and kernel_record.get("Version") == "None"

    @pytest.mark.parametrize(
        "test_id,test_p,test_pkg,expected",
        [
            ("RHSA-2019:2308", "7", "libguestfs-winsupport", ("0:7.2-3.el7", None, None, [])),
            ("foo", "0", "bar", (None, None, None, [])),
        ],
    )
    def test_fetch_rhsa_fix_version(self, tmpdir, mock_rhsa_dict, test_id, test_p, test_pkg, expected):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        driver.rhsa_provider = FakeRHSAProvider.from_rhsa_dict(mock_rhsa_dict)

        ar_obj = AffectedRelease(rhsa_id=test_id, platform=test_p, name=test_pkg)

        assert driver._fetch_rhsa_fix_version("cve-123-123", ar_obj) == expected

    @pytest.mark.parametrize(
        "package,name,version",
        [
            ("haproxy-0:1.8.15-6.el8_1.1", "haproxy", "0:1.8.15-6.el8_1.1"),
            (
                "java-1.8.0-openjdk-1:1.8.0.252.b09-2.el8_1",
                "java-1.8.0-openjdk",
                "1:1.8.0.252.b09-2.el8_1",
            ),
            ("container-tools:rhel8-801002019092709091", "container-tools", None),
            ("0:libsndfile-1.0.28-10.el8", "libsndfile", "0:1.0.28-10.el8"),
            ("kernel-rt", "kernel-rt", None),
            ("libjpeg-6b-38", "libjpeg", "6b-38"),
        ],
    )
    def test_get_name_version(self, package, name, version):
        assert Parser._get_name_version(package) == (name, version)

    @pytest.mark.parametrize(
        "product_name,expected_platform",
        [
            ("Red Hat Enterprise Linux 8", "8"),
            (
                "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 8",
                None,
            ),
        ],
        ids=["rhel8-recognized", "eap74-rhel8-unrecognized"],
    )
    def test_parse_platform_eap_scope(self, tmpdir, product_name, expected_platform):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))

        assert driver._parse_platform(product_name) == expected_platform

    @pytest.mark.parametrize(
        "product_name,rhel_version,advisory",
        [
            (
                "Red Hat JBoss Enterprise Application Platform 7.4 on RHEL 7",
                "7",
                "RHSA-2025:10924",
            ),
            (
                "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 8",
                "8",
                "RHSA-2025:10925",
            ),
            (
                "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 9",
                "9",
                "RHSA-2025:10926",
            ),
        ],
    )
    def test_parse_eap74_rpm_fixed_release(
        self, tmpdir, mocker, product_name, rhel_version, advisory
    ):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        version = f"0:6.0.23-3.SP2_redhat_00001.1.el{rhel_version}eap"
        cpe = (
            "cpe:/a:redhat:jboss_enterprise_application_platform:"
            f"7.4::el{rhel_version}"
        )
        lookup = mocker.patch.object(
            driver,
            "_fetch_rhsa_fix_version",
            return_value=(version, None, None, []),
        )
        content = {
            "affected_release": [
                {
                    "product_name": product_name,
                    "cpe": cpe,
                    "package": f"eap7-hibernate-validator-{version}",
                    "advisory": advisory,
                }
            ]
        }

        results = driver._parse_affected_release("CVE-2025-35036", content)

        assert len(results) == 1
        assert results[0].platform == rhel_version
        assert results[0].package == "eap7-hibernate-validator"
        assert results[0].version == version
        assert results[0].advisory.rhsa_id == advisory
        lookup.assert_called_once()
        assert lookup.call_args.args[1].platform_cpe == cpe

    @pytest.mark.parametrize(
        "changes",
        [
            {"cpe": "cpe:/a:redhat:jboss_enterprise_application_platform:7.4::el9"},
            {"cpe": None},
            {"package": "eap7-hibernate-validator-0:6.0.23-3.SP2_redhat_00001.1.el9eap"},
            {"package": "hibernate-validator-0:6.0.23-3.SP2_redhat_00001.1.el8eap"},
            {"package": None},
            {
                "product_name":
                    "Red Hat JBoss Enterprise Application Platform 7.3 for RHEL 8"
            },
        ],
        ids=[
            "wrong-cpe-platform",
            "missing-cpe",
            "wrong-rpm-platform",
            "non-eap-rpm",
            "missing-package",
            "unsupported-eap-stream",
        ],
    )
    def test_parse_eap74_rejects_invalid_release(self, tmpdir, mocker, changes):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        lookup = mocker.patch.object(driver, "_fetch_rhsa_fix_version")

        entry = {
            "product_name": (
                "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 8"
            ),
            "cpe": "cpe:/a:redhat:jboss_enterprise_application_platform:7.4::el8",
            "package": (
                "eap7-hibernate-validator-"
                "0:6.0.23-3.SP2_redhat_00001.1.el8eap"
            ),
            "advisory": "RHSA-2025:10925",
        }
        entry.update(changes)

        results = driver._parse_affected_release(
            "CVE-2025-35036",
            {"affected_release": [entry]},
        )

        assert results == []
        lookup.assert_not_called()

    def test_parse_cve_eap74_with_real_csaf(
        self, tmpdir, mocker, auto_fake_fixdate_finder
    ):
        from pathlib import Path

        from vunnel.providers.rhel.csaf_parser import CSAFParser
        from vunnel.utils.csaf_types import from_path

        ws = workspace.Workspace(tmpdir, "test", create=True)
        driver = Parser(workspace=ws)

        fixture_path = (
            Path(__file__).parent
            / "test-fixtures/csaf/advisories/rhsa-2025_10925.json"
        )
        client = mocker.Mock()
        client.csaf_doc_for_rhsa.return_value = from_path(fixture_path)

        csaf_parser = CSAFParser(
            workspace=ws,
            client=client,
            logger=mocker.Mock(),
            download_timeout=125,
        )

        rhsa_provider = mocker.Mock(spec=RHSAProvider)

        def get_fix(cve_id, ar, override_package_name):
            return csaf_parser.get_fix_info(
                cve_id,
                ar.as_dict(),
                override_package_name or ar.name,
            )

        rhsa_provider.get_fixed_version_and_module.side_effect = get_fix
        driver.rhsa_provider = rhsa_provider

        # Synthetic older Hydra version verifies that CSAF supplies the fix;
        # this is not a captured SP1 affected_release record.
        content = {
            "name": "CVE-2025-35036",
            "threat_severity": "Important",
            "details": ["Hibernate Validator Expression Language injection."],
            "affected_release": [
                {
                    "product_name": (
                        "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 8"
                    ),
                    "cpe": (
                        "cpe:/a:redhat:jboss_enterprise_application_platform:7.4::el8"
                    ),
                    "package": (
                        "eap7-hibernate-validator-"
                        "0:6.0.23-2.SP1_redhat_00001.1.el8eap"
                    ),
                    "advisory": "RHSA-2025:10925",
                }
            ],
        }

        results = driver._parse_cve(content["name"], content)

        assert len(results) == 1
        assert results[0].namespace == "rhel:8"

        vulnerability = results[0].payload["Vulnerability"]
        assert vulnerability["Name"] == "CVE-2025-35036"
        assert vulnerability["Severity"] == "High"

        assert len(vulnerability["FixedIn"]) == 1
        fixed_in = vulnerability["FixedIn"][0]
        assert fixed_in["Name"] == "eap7-hibernate-validator"
        assert fixed_in["NamespaceName"] == "rhel:8"
        assert fixed_in["Version"] == "0:6.0.23-3.SP2_redhat_00001.1.el8eap"
        assert fixed_in["VersionFormat"] == "rpm"
        assert fixed_in["VendorAdvisory"]["AdvisorySummary"] == [
            {
                "ID": "RHSA-2025:10925",
                "Link": "https://access.redhat.com/errata/RHSA-2025:10925",
            }
        ]
        client.csaf_doc_for_rhsa.assert_called_once_with("RHSA-2025:10925")

    @pytest.mark.parametrize(
        "state_changes,expected_version",
        [
            ({}, "None"),
            (
                {"package_name": "eap7-other-package"},
                "0:6.0.23-3.SP2_redhat_00001.1.el8eap",
            ),
            (
                {
                    "product_name": (
                        "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 9"
                    ),
                    "cpe": (
                        "cpe:/a:redhat:jboss_enterprise_application_platform:7.4::el9"
                    ),
                },
                "0:6.0.23-3.SP2_redhat_00001.1.el8eap",
            ),
            (
                {"fix_state": "Not affected"},
                "0:6.0.23-3.SP2_redhat_00001.1.el8eap",
            ),
        ],
        ids=["same-package", "different-package", "different-platform", "not-affected"],
    )


    def test_eap74_affected_state_takes_precedence_over_fix(
        self, tmpdir, mocker, auto_fake_fixdate_finder,
        state_changes, expected_version,
    ):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        version = "0:6.0.23-3.SP2_redhat_00001.1.el8eap"
        product = "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 8"
        cpe = "cpe:/a:redhat:jboss_enterprise_application_platform:7.4::el8"

        mocker.patch.object(
            driver,
            "_fetch_rhsa_fix_version",
            return_value=(version, None, None, []),
        )

        content = {
            "affected_release": [
                {
                    "product_name": product,
                    "cpe": cpe,
                    "package": f"eap7-hibernate-validator-{version}",
                    "advisory": "RHSA-2025:10925",
                }
            ],
            "package_state": [
                {
                    "product_name": product,
                    "cpe": cpe,
                    "package_name": "eap7-hibernate-validator",
                    "fix_state": "Affected",
                }
            ],
        }
        content["package_state"][0].update(state_changes)

        results = driver._parse_cve("CVE-2025-35036", content)

        rhel8 = [record for record in results if record.namespace == "rhel:8"]
        assert len(rhel8) == 1

        fixed_ins = rhel8[0].payload["Vulnerability"]["FixedIn"]
        target = [
            entry
            for entry in fixed_ins
            if entry["Name"] == "eap7-hibernate-validator"
        ]
        assert len(target) == 1
        assert target[0]["Version"] == expected_version

    @pytest.mark.parametrize(
        "changes",
        [
            {"cpe": None},
            {
                "cpe": (
                    "cpe:/a:redhat:"
                    "jboss_enterprise_application_platform:7.4::el9"
                ),
            },
            {"package_name": None},
            {"package_name": "hibernate-validator"},
            {
                "product_name": (
                    "Red Hat JBoss Enterprise Application Platform 7.3 "
                    "for RHEL 8"
                ),
            },
        ],
        ids=[
            "missing-cpe",
            "wrong-cpe-platform",
            "missing-package",
            "non-eap-package",
            "unsupported-eap-stream",
        ],
    )
    def test_parse_eap74_rejects_invalid_package_state(self, tmpdir, changes):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        entry = {
            "product_name": (
                "Red Hat JBoss Enterprise Application Platform 7.4 for RHEL 8"
            ),
            "cpe": "cpe:/a:redhat:jboss_enterprise_application_platform:7.4::el8",
            "package_name": "eap7-hibernate-validator",
            "fix_state": "Affected",
        }
        entry.update(changes)

        assert driver._parse_package_state(
            "CVE-2025-35036",
            {"package_state": [entry]},
        ) == []

    def test_eap74_skips_disclosed_cross_stream_conflict(self, tmpdir, mocker):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        mocker.patch.object(
            driver,
            "_fetch_rhsa_fix_version",
            return_value=(None, None, None, []),
        )

        content = {
            "affected_release": [
                {
                    "product_name": (
                        "Red Hat JBoss Enterprise Application Platform "
                        "7.3 EUS for RHEL 7"
                    ),
                    "cpe": (
                        "cpe:/a:redhat:"
                        "jboss_enterprise_application_platform_eus:7.3::el7"
                    ),
                    "package": (
                        "eap7-hal-console-"
                        "0:3.2.17-1.Final_redhat_00001.1.el7eap"
                    ),
                    "advisory": "RHSA-2025:1747",
                },
                {
                    "product_name": (
                        "Red Hat JBoss Enterprise Application Platform "
                        "7.4 on RHEL 7"
                    ),
                    "cpe": (
                        "cpe:/a:redhat:"
                        "jboss_enterprise_application_platform:7.4::el7"
                    ),
                    "package": (
                        "eap7-hal-console-"
                        "0:3.3.13-1.Final_redhat_00001.1.el7eap"
                    ),
                    "advisory": "RHSA-2022:5892",
                },
            ],
        }

        # A single RHEL threshold would flag the disclosed fixed EAP 7.3 RPM.
        # Defer this package instead of importing only its EAP 7.4 threshold.
        assert driver._parse_affected_release("CVE-2021-44906", content) == []
        driver._fetch_rhsa_fix_version.assert_not_called()


    def test_eap74_conflict_does_not_drop_rhel_release(self, tmpdir, mocker):
        driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True))
        lookup = mocker.patch.object(
            driver, "_fetch_rhsa_fix_version", return_value=(None, None, None, []),
        )
        releases = []
        for stream, version in (
            ("7.3", "0:3.2.17-1.Final_redhat_00001.1.el7eap"),
            ("7.4", "0:3.3.13-1.Final_redhat_00001.1.el7eap"),
        ):
            releases.append({
                "product_name": f"Red Hat JBoss Enterprise Application Platform {stream} on RHEL 7",
                "cpe": f"cpe:/a:redhat:jboss_enterprise_application_platform:{stream}::el7",
                "package": f"eap7-hal-console-{version}",
                "advisory": "RHSA-2022:5892",
            })
        releases.append({
            "product_name": "Red Hat Enterprise Linux 7",
            "cpe": "cpe:/o:redhat:enterprise_linux:7",
            "package": "kernel-0:3.10.0-862.2.3.el7",
            "advisory": "RHSA-2018:1318",
        })

        records = driver._parse_affected_release(
            "CVE-2021-44906", {"affected_release": releases},
        )

        assert len(records) == 1
        assert records[0].package == "kernel"
        assert records[0].version == "0:3.10.0-862.2.3.el7"
        lookup.assert_called_once()
        assert lookup.call_args.args[1].name == "kernel"


def test_provider_schema(helpers, disable_get_requests, monkeypatch, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(
        name=Provider.name(),
        input_fixture="test-fixtures/oval/input",
    )

    c = Config()
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    p = Provider(root=workspace.root, config=c)

    def mock_sync_cves(*args, **kwargs):
        return os.path.join(p.parser.cve_dir_path, p.parser.__full_dir_name__)

    def mock_init_rhsa_data(*args, **kwargs):
        p.parser.rhsa_provider = FakeRHSAProvider.from_rhsa_dict({})

    monkeypatch.setattr(p.parser, "_sync_cves", mock_sync_cves)
    monkeypatch.setattr(p.parser, "_init_rhsa_data", mock_init_rhsa_data)

    p.update(None)

    assert workspace.num_result_entries() == 74
    # < test results directory >
    # ├── rhel:5
    # │   ├── cve-2017-3509.json
    # │   ├── cve-2017-3511.json
    # │   ├── cve-2017-3526.json
    # │   ├── cve-2017-3533.json
    # │   ├── cve-2017-3539.json
    # │   └── cve-2017-3544.json
    # ├── rhel:6
    # │   ├── cve-2017-3509.json
    # │   ├── cve-2017-3511.json
    # │   ├── cve-2017-3526.json
    # │   ├── cve-2017-3533.json
    # │   ├── cve-2017-3539.json
    # │   ├── cve-2017-3544.json
    # │   ├── cve-2019-25059.json
    # │   ├── cve-2020-16587.json
    # │   ├── cve-2020-16588.json
    # │   ├── cve-2021-20298.json
    # │   ├── cve-2021-20299.json
    # │   ├── cve-2022-1921.json
    # │   ├── cve-2022-1922.json
    # │   ├── cve-2022-1923.json
    # │   ├── cve-2022-1924.json
    # │   ├── cve-2022-1925.json
    # │   ├── cve-2023-4863.json
    # │   ├── cve-2023-5129.json
    # │   └── cve-2023-5217.json
    # ├── rhel:7
    # │   ├── cve-2017-3509.json
    # │   ├── cve-2017-3511.json
    # │   ├── cve-2017-3526.json
    # │   ├── cve-2017-3533.json
    # │   ├── cve-2017-3539.json
    # │   ├── cve-2017-3544.json
    # │   ├── cve-2019-25059.json
    # │   ├── cve-2020-16587.json
    # │   ├── cve-2020-16588.json
    # │   ├── cve-2021-20298.json
    # │   ├── cve-2021-20299.json
    # │   ├── cve-2022-1921.json
    # │   ├── cve-2022-1922.json
    # │   ├── cve-2022-1923.json
    # │   ├── cve-2022-1924.json
    # │   ├── cve-2022-1925.json
    # │   ├── cve-2023-4863.json
    # │   ├── cve-2023-5129.json
    # │   └── cve-2023-5217.json
    # ├── rhel:8
    # │   ├── cve-2019-25059.json
    # │   ├── cve-2020-16587.json
    # │   ├── cve-2020-16588.json
    # │   ├── cve-2021-20298.json
    # │   ├── cve-2021-20299.json
    # │   ├── cve-2022-1921.json
    # │   ├── cve-2022-1922.json
    # │   ├── cve-2022-1923.json
    # │   ├── cve-2022-1924.json
    # │   ├── cve-2022-1925.json
    # │   ├── cve-2022-2309.json
    # │   ├── cve-2023-4863.json
    # │   ├── cve-2023-5129.json
    # │   └── cve-2023-5217.json
    # ├── rhel:8.6+eus
    # │   ├── cve-2023-4863.json
    # │   ├── cve-2023-5129.json
    # │   └── cve-2023-5217.json
    # ├── rhel:9
    # │   ├── cve-2019-25059.json
    # │   ├── cve-2022-1921.json
    # │   ├── cve-2022-1922.json
    # │   ├── cve-2022-1923.json
    # │   ├── cve-2022-1924.json
    # │   ├── cve-2022-1925.json
    # │   ├── cve-2022-2309.json
    # │   ├── cve-2023-4863.json
    # │   ├── cve-2023-5129.json
    # │   └── cve-2023-5217.json
    # └── rhel:9.0+eus
    #     ├── cve-2023-4863.json
    #     ├── cve-2023-5129.json
    #     └── cve-2023-5217.json

    assert workspace.result_schemas_valid(require_entries=True)


def test_provider_via_snapshot(helpers, disable_get_requests, monkeypatch, auto_fake_fixdate_finder):
    workspace = helpers.provider_workspace_helper(
        name=Provider.name(),
        input_fixture="test-fixtures/oval/input",
    )

    c = Config()
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    c.rhsa_source = "OVAL"
    p = Provider(root=workspace.root, config=c)

    def mock_sync_cves(*args, **kwargs):
        return os.path.join(p.parser.cve_dir_path, p.parser.__full_dir_name__)

    def mock_init_rhsa_data(*args, **kwargs):
        p.parser.rhsa_provider = FakeRHSAProvider.from_rhsa_dict({})

        return {}

    monkeypatch.setattr(p.parser, "_sync_cves", mock_sync_cves)
    monkeypatch.setattr(p.parser, "_init_rhsa_data", mock_init_rhsa_data)

    p.update(None)

    workspace.assert_result_snapshots()


@pytest.mark.parametrize("rhsa_source", ["OVAL", "oval", "CSAF"])
def test_init_rhsa_data_always_uses_csaf(tmpdir, monkeypatch, rhsa_source):
    """The legacy rhsa_source field is honored for loading, but CSAF is the only runtime path.

    An OVAL value logs a warning and still produces a CSAFRHSAProvider; a CSAF value is a no-op.
    """
    from unittest.mock import Mock

    import vunnel.providers.rhel.parser as rhel_parser

    fake_csaf_provider = Mock(name="CSAFRHSAProvider-instance")
    csaf_ctor = Mock(return_value=fake_csaf_provider)
    monkeypatch.setattr(rhel_parser, "CSAFRHSAProvider", csaf_ctor)

    mock_logger = Mock()
    driver = Parser(
        workspace=workspace.Workspace(tmpdir, "test", create=True),
        rhsa_provider_type=rhsa_source,
        logger=mock_logger,
    )

    driver._init_rhsa_data()

    # CSAF is always the runtime provider regardless of the configured source
    assert driver.rhsa_provider is fake_csaf_provider
    assert csaf_ctor.call_count == 1

    warning_messages = " ".join(str(call.args[0]) for call in mock_logger.warning.call_args_list)
    if rhsa_source.lower() == "oval":
        assert "OVAL" in warning_messages and "CSAF" in warning_messages
    else:
        assert "OVAL" not in warning_messages


@patch("vunnel.providers.rhel.Parser._sync_cves")
def test_rhel_provider_supports_skip_download(mock_sync_cves, helpers, auto_fake_fixdate_finder):
    assert Provider.supports_skip_download()

    workspace = helpers.provider_workspace_helper(
        name=Provider.name(),
        input_fixture="test-fixtures/csaf/input",
    )

    mock_sync_cves.side_effect = RuntimeError("should not be called")

    c = Config()
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    c.runtime.skip_download = True
    c.rhsa_source = "CSAF"
    p = Provider(root=workspace.root, config=c)

    with pytest.raises(RuntimeError) as e:
        p.update(None)
        assert e.match("skip download used on empty workspace")
    assert mock_sync_cves.call_count == 0

@patch("vunnel.providers.rhel.parser.http.get")
def test_rhel_provider_supports_ignore_hydra_errors(mock_http_get, helpers, auto_fake_fixdate_finder):

    workspace = helpers.provider_workspace_helper(
        name=Provider.name(),
        input_fixture="test-fixtures/csaf/input",
    )

    mock_http_get.side_effect = RuntimeError("simulate HTTP error")

    c = Config()
    c.runtime.result_store = result.StoreStrategy.FLAT_FILE
    c.ignore_hydra_errors = True
    c.rhsa_source = "CSAF"
    p = Provider(root=workspace.root, config=c)

    # don't do unnecessary work in the sync
    p.parser.enumerate_minimal_cve_pages = lambda: []

    # succeed with results from the cache
    p.parser._sync_cves()

    c.ignore_hydra_errors = False
    p = Provider(root=workspace.root, config=c)

    # API failures result in sync failure
    with pytest.raises(RuntimeError) as e:
        p.parser._sync_cves()


class TestExtendedSupportInference:
    """
    Tests for inferring that a package is affected in regular RHEL when it's
    only explicitly listed as fixed in an Extended Support edition.

    See: https://access.redhat.com/security/cve/cve-2021-25220
    The Hydra API only shows "Red Hat Enterprise Linux 6 Extended Lifecycle Support - EXTENSION"
    but if they're fixing it in extended support for RHEL 6, it must have been vulnerable
    in regular RHEL 6 too. Currently this causes false negatives.
    """

    @pytest.fixture
    def extended_support_cve(self):
        """
        CVE-2021-25220 Hydra API response - only shows extended support edition,
        not regular RHEL 6.
        """
        from vunnel.utils import jsonio
        from pathlib import Path
        fixture_path = Path(__file__).parent / "test-fixtures" / "csaf" / "hydra" / "cve-2021-25220.json"
        with open(fixture_path, "rb") as f:
            return jsonio.loads(f.read())

    @pytest.fixture
    def extended_support_csaf_doc(self):
        """RHSA-2025:23414 CSAF document that fixes CVE-2021-25220 in RHEL 6 ELS Extension."""
        from pathlib import Path
        from vunnel.utils.csaf_types import from_path
        fixture_path = Path(__file__).parent / "test-fixtures" / "csaf" / "advisories" / "2025" / "rhsa-2025_23414.json"
        return from_path(fixture_path)

    def test_extended_support_implies_base_rhel_affected(self, extended_support_cve, extended_support_csaf_doc, tmpdir, auto_fake_fixdate_finder):
        """
        When a CVE is fixed in RHEL Extended Support (e.g., RHEL 6 ELS Extension),
        we should infer that the base RHEL version (RHEL 6) is also affected.

        This test currently fails because the CSAF parser doesn't infer this.
        The Hydra API response for CVE-2021-25220 only shows:
        - "Red Hat Enterprise Linux 6 Extended Lifecycle Support - EXTENSION"

        But we should also emit a vulnerability for rhel:6 showing bind is affected.
        """
        from unittest.mock import Mock
        from vunnel.providers.rhel.parser import Parser
        from vunnel.providers.rhel.csaf_parser import CSAFParser
        from vunnel.providers.rhel.csaf_client import CSAFClient
        from vunnel.providers.rhel.rhsa_provider import CSAFRHSAProvider

        # Create a mock CSAF client that returns our test document
        mock_client = Mock(spec=CSAFClient)
        mock_client.csaf_doc_for_rhsa.return_value = extended_support_csaf_doc

        # Create the parser with mocked workspace
        ws = workspace.Workspace(tmpdir, "test", create=True)
        driver = Parser(workspace=ws, skip_namespaces=[])

        # Create a CSAF parser with our mock client
        csaf_parser = CSAFParser(
            workspace=ws,
            client=mock_client,
            logger=Mock(),
            download_timeout=125,
        )

        # Create a mock CSAF RHSA provider that uses our csaf_parser
        mock_rhsa_provider = Mock(spec=CSAFRHSAProvider)
        mock_rhsa_provider.get_fixed_version_and_module.side_effect = lambda cve_id, ar, override_pkg: \
            csaf_parser.get_fix_info(cve_id, ar.as_dict(), override_pkg or ar.name)

        driver.rhsa_provider = mock_rhsa_provider

        # Parse the CVE
        cve_id = extended_support_cve.get("name")
        results = driver._parse_cve(cve_id, extended_support_cve)

        # Extract namespaces from results
        namespaces = sorted([r.namespace for r in results])

        # Currently this will likely only have extended support namespaces.
        # We want it to ALSO include rhel:6 (the base RHEL version).
        # This assertion should FAIL until we implement the fix.
        assert "rhel:6" in namespaces, (
            f"Expected rhel:6 in namespaces but got {namespaces}. "
            "When a CVE is fixed in RHEL 6 Extended Support, we should infer "
            "that regular RHEL 6 is also affected."
        )

        # Additionally verify that we have a bind package entry for rhel:6
        rhel6_results = [r for r in results if r.namespace == "rhel:6"]
        assert len(rhel6_results) > 0, "Expected at least one result for rhel:6"

        rhel6_payload = rhel6_results[0].payload
        fixed_in = rhel6_payload.get("Vulnerability", {}).get("FixedIn", [])
        bind_entries = [f for f in fixed_in if f.get("Name") == "bind"]
        assert len(bind_entries) > 0, (
            "Expected bind package in rhel:6 FixedIn list. "
            "The package is fixed in RHEL 6 ELS Extension, so it should be marked as affected in regular RHEL 6."
        )

        # Verify that ELS namespaces are NOT emitted (they cause unique constraint
        # violations in older clients that strip the +els suffix)
        els_results = [r for r in results if "+els" in r.namespace]
        assert len(els_results) == 0, (
            f"ELS namespaces should not be emitted, but found: {[r.namespace for r in els_results]}. "
            "Old clients strip +els and get unique constraint violations with the base namespace."
        )


def test_skip_download_prepares_fix_dates(tmpdir, monkeypatch):
    # a real Finder in skip mode over a strategy that raises "has not been downloaded" until prepared
    strategy = FakeLocalStrategy()
    finder = Finder(strategies=[], first_observed=strategy, skip_download=True)
    driver = Parser(workspace=workspace.Workspace(tmpdir, "test", create=True), fixdater=finder, skip_download=True)
    os.makedirs(os.path.join(driver.cve_dir_path, driver.__full_dir_name__))
    sync_cves = MagicMock()
    monkeypatch.setattr(driver, "_sync_cves", sync_cves)
    monkeypatch.setattr(driver, "_init_rhsa_data", lambda **kwargs: None)

    assert list(driver.get()) == []

    sync_cves.assert_not_called()
    assert strategy.ready


def test_parser_default_finder_gets_skip_download(tmpdir, monkeypatch):
    default_finder = MagicMock()
    monkeypatch.setattr("vunnel.providers.rhel.parser.fixdate.default_finder", default_finder)
    ws = workspace.Workspace(tmpdir, "test", create=True)

    Parser(workspace=ws, skip_download=True)

    default_finder.assert_called_once_with(ws, skip_download=True)
