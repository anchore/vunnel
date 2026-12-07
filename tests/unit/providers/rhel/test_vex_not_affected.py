from __future__ import annotations

import os
import shutil
from pathlib import Path
from unittest.mock import MagicMock

import orjson
import pytest

from vunnel import workspace
from vunnel.providers.rhel import Config, Provider
from vunnel.providers.rhel.parser import Parser
from vunnel.providers.rhel.vex_not_affected import NotAffectedBinary, not_affected_binaries, platform_from_cpe
from vunnel.utils.csaf_types import CSAFDoc, from_path
from vunnel.utils.csaf_vex_client import VEX_FEED_LATEST_URL

VEX_FIXTURES = Path(__file__).parent / "test-fixtures" / "vex"


def vex_doc(cve_id: str) -> CSAFDoc:
    year = cve_id.split("-")[1]
    return from_path(str(VEX_FIXTURES / year / f"{cve_id.lower()}.json"))


class TestPlatformFromCPE:
    @pytest.mark.parametrize(
        ("cpe", "platform"),
        [
            ("cpe:/o:redhat:enterprise_linux:9::baseos", "9"),
            ("cpe:/a:redhat:enterprise_linux:9::appstream", "9"),
            ("cpe:/o:redhat:enterprise_linux:9", "9"),
            # RHEL 10 main-stream products carry the minor in the CPE version
            ("cpe:/o:redhat:enterprise_linux:10.3", "10"),
            ("cpe:/o:redhat:rhel_eus:9.8::baseos", "9.8+eus"),
            ("cpe:/a:redhat:rhel_eus:9.8::appstream", "9.8+eus"),
            ("cpe:/o:redhat:enterprise_linux_eus:10.2", "10.2+eus"),
            ("cpe:/o:redhat:rhel_eus_long_life:8.4::baseos", "8.4+eus"),
        ],
    )
    def test_rhel_platforms(self, cpe, platform):
        assert platform_from_cpe(cpe) == platform

    @pytest.mark.parametrize(
        "cpe",
        [
            # streams the provider has no namespace for
            "cpe:/o:redhat:rhel_e4s:9.4::baseos",
            "cpe:/o:redhat:rhel_aus:8.4::baseos",
            "cpe:/o:redhat:rhel_tus:8.8::baseos",
            "cpe:/o:redhat:rhel_els:7",
            # an EUS product names a minor
            "cpe:/o:redhat:rhel_eus:9::baseos",
            # layered products
            "cpe:/a:redhat:enterprise_linux_ai:1.5",
            "cpe:/a:redhat:hummingbird:1",
            "cpe:/a:redhat:openshift:4",
            "cpe:/a:redhat:rhel_extras_rt_els:7",
            "cpe:/o:fedoraproject:enterprise_linux:9",
            "not-a-cpe",
            "",
            None,
        ],
    )
    def test_other_products_have_no_platform(self, cpe):
        assert platform_from_cpe(cpe) is None


class TestNotAffectedBinaries:
    def test_binary_not_affected_on_every_build_of_a_platform(self):
        # vim-minimal ships no runtime plugins, so the netrw bug is absent from it; vim and
        # vim-common are fixed, the debug packages are skipped, as are RHEL 7 ELS and a layered product
        assert not_affected_binaries(vex_doc("CVE-2026-43961"), "CVE-2026-43961") == {
            "9": {NotAffectedBinary("vim-minimal", None)},
            "9.8+eus": {NotAffectedBinary("vim-minimal", None)},
            "10": {NotAffectedBinary("vim-minimal", None)},
            "10.2+eus": {NotAffectedBinary("vim-minimal", None)},
        }

    def test_component_known_affected_yields_nothing(self):
        # before a fix ships, the binary is listed only as an affected component of the product
        assert not_affected_binaries(vex_doc("CVE-2021-3927"), "CVE-2021-3927") == {}

    def test_verdicts_kept_per_platform(self):
        # vim-minimal is not affected on the RHEL 9 and 10 main streams, but fixed on 9.6 EUS and
        # 10.0 EUS (and on 9.4 E4S, a stream the provider has no namespace for)
        assert not_affected_binaries(vex_doc("CVE-2026-35177"), "CVE-2026-35177") == {
            "9": {NotAffectedBinary("vim-minimal", None)},
            "10": {NotAffectedBinary("vim-minimal", None)},
        }

    def test_builds_disagreeing_on_a_platform_yield_nothing(self):
        # vim-common is fixed in the 9.7 build and not affected in the 9.8 build, both main stream
        assert not_affected_binaries(vex_doc("CVE-2026-34982"), "CVE-2026-34982") == {}

    def test_missing_justification_yields_nothing(self):
        assert not_affected_binaries(vex_doc("CVE-2026-0915"), "CVE-2026-0915") == {}

    def test_other_justifications_yield_nothing(self):
        # vulnerable_code_not_in_execute_path says the code ships, so another version could reach it
        assert not_affected_binaries(vex_doc("CVE-2025-11083"), "CVE-2025-11083") == {}

    def test_module_binaries_carry_their_module_stream(self):
        assert not_affected_binaries(vex_doc("CVE-2024-12718"), "CVE-2024-12718") == {
            "8": {
                NotAffectedBinary("python3-PyMySQL", "python36:3.6"),
                NotAffectedBinary("python36", "python36:3.6"),
            },
        }

    def test_extended_stream_split_by_arch_yields_nothing(self):
        # the same 9.2 E4S build is fixed on x86_64 and not affected on i686
        assert not_affected_binaries(vex_doc("CVE-2025-9230"), "CVE-2025-9230") == {}

    def test_other_cve_in_document_yields_nothing(self):
        assert not_affected_binaries(vex_doc("CVE-2026-43961"), "CVE-2026-0001") == {}

    def test_document_without_product_tree_yields_nothing(self):
        doc = vex_doc("CVE-2026-43961")
        doc.product_tree = None

        assert not_affected_binaries(doc, "CVE-2026-43961") == {}


# the Hydra API's view of CVE-2026-43961, trimmed to the fields the parser reads
HYDRA_CVE_2026_43961 = {
    "name": "CVE-2026-43961",
    "threat_severity": "Important",
    "details": ["A flaw was found in the netrw plugin of vim."],
    "affected_release": [
        {
            "product_name": "Red Hat Enterprise Linux 9",
            "advisory": "RHSA-2026:100487",
            "cpe": "cpe:/a:redhat:enterprise_linux:9",
            "package": "vim-2:8.2.2637-44.el9_9",
        },
        {
            "product_name": "Red Hat Enterprise Linux 9.8 Extended Update Support",
            "advisory": "RHSA-2026:99166",
            "cpe": "cpe:/a:redhat:rhel_eus:9.8",
            "package": "vim-2:8.2.2637-44.el9_8",
        },
    ],
    "package_state": [
        {
            "product_name": "Red Hat Enterprise Linux 8",
            "fix_state": "Affected",
            "package_name": "vim",
            "cpe": "cpe:/o:redhat:enterprise_linux:8",
        },
    ],
}


def vim_minimal_not_affected(namespace: str) -> dict:
    return {
        "Name": "vim-minimal",
        "Version": "0",
        "Module": None,
        "VersionFormat": "rpm",
        "NamespaceName": namespace,
        "VendorAdvisory": {"NoAdvisory": False, "AdvisorySummary": []},
    }


def place_vex_document(ws: workspace.Workspace, cve_id: str) -> str:
    year = cve_id.split("-")[1]
    target = os.path.join(ws.input_path, "vex", "advisories", year, f"{cve_id.lower()}.json")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    shutil.copy(VEX_FIXTURES / year / f"{cve_id.lower()}.json", target)
    return target


def no_rhsa_data() -> MagicMock:
    rhsa_provider = MagicMock()
    rhsa_provider.get_fixed_version_and_module.return_value = (None, None, None, [])
    return rhsa_provider


def fixed_ins_by_namespace(results) -> dict[str, list[dict]]:
    return {r.namespace: r.payload["Vulnerability"]["FixedIn"] for r in results}


class TestParserVEXNotAffected:
    @pytest.fixture
    def ws(self, tmpdir) -> workspace.Workspace:
        return workspace.Workspace(tmpdir, "test", create=True)

    def parse(self, ws: workspace.Workspace, content: dict, enabled: bool = True):
        driver = Parser(workspace=ws, vex_binary_not_affected=enabled, skip_download=True)
        driver.rhsa_provider = no_rhsa_data()
        driver._init_vex_data()
        results = driver._parse_cve(content["name"], content)
        driver._add_vex_not_affected(content["name"], results)
        return fixed_ins_by_namespace(results)

    def test_not_affected_binary_added_to_records_of_its_platforms(self, ws, auto_fake_fixdate_finder):
        place_vex_document(ws, "CVE-2026-43961")

        fixed_ins = self.parse(ws, HYDRA_CVE_2026_43961)

        assert [f["Name"] for f in fixed_ins["rhel:9"]] == ["vim", "vim-minimal"]
        assert fixed_ins["rhel:9"][1] == vim_minimal_not_affected("rhel:9")
        assert [f["Name"] for f in fixed_ins["rhel:9.8+eus"]] == ["vim", "vim-minimal"]
        assert fixed_ins["rhel:9.8+eus"][1] == vim_minimal_not_affected("rhel:9.8+eus")

    def test_platform_without_verdict_unchanged(self, ws, auto_fake_fixdate_finder):
        # the trimmed document has no RHEL 8 products
        place_vex_document(ws, "CVE-2026-43961")

        fixed_ins = self.parse(ws, HYDRA_CVE_2026_43961)

        assert [f["Name"] for f in fixed_ins["rhel:8"]] == ["vim"]

    def test_no_record_created_for_platform_hydra_does_not_list(self, ws, auto_fake_fixdate_finder):
        # the document holds vim-minimal not affected on RHEL 10, but no record there names vim
        place_vex_document(ws, "CVE-2026-43961")

        fixed_ins = self.parse(ws, HYDRA_CVE_2026_43961)

        assert sorted(fixed_ins) == ["rhel:8", "rhel:9", "rhel:9.8+eus"]

    def test_package_the_record_names_keeps_its_entry(self, ws, auto_fake_fixdate_finder):
        place_vex_document(ws, "CVE-2026-43961")
        content = orjson.loads(orjson.dumps(HYDRA_CVE_2026_43961))
        content["package_state"].append(
            {
                "product_name": "Red Hat Enterprise Linux 9",
                "fix_state": "Affected",
                "package_name": "vim-minimal",
                "cpe": "cpe:/o:redhat:enterprise_linux:9",
            },
        )

        fixed_ins = self.parse(ws, content)

        vim_minimal = [f for f in fixed_ins["rhel:9"] if f["Name"] == "vim-minimal"]
        assert [f["Version"] for f in vim_minimal] == ["None"]

    def test_disabled_by_default(self, ws, auto_fake_fixdate_finder):
        place_vex_document(ws, "CVE-2026-43961")

        fixed_ins = self.parse(ws, HYDRA_CVE_2026_43961, enabled=False)

        assert [f["Name"] for f in fixed_ins["rhel:9"]] == ["vim"]
        assert VEX_FEED_LATEST_URL not in Parser(workspace=ws, skip_download=True).urls

    def test_cve_without_document_unchanged(self, ws, auto_fake_fixdate_finder):
        fixed_ins = self.parse(ws, HYDRA_CVE_2026_43961)

        assert [f["Name"] for f in fixed_ins["rhel:9"]] == ["vim"]

    def test_unreadable_document_leaves_records_unchanged(self, ws, auto_fake_fixdate_finder):
        path = place_vex_document(ws, "CVE-2026-43961")
        with open(path, "w") as fh:
            fh.write("{not json")

        fixed_ins = self.parse(ws, HYDRA_CVE_2026_43961)

        assert [f["Name"] for f in fixed_ins["rhel:9"]] == ["vim"]

    def test_get_adds_not_affected_binaries(self, ws, monkeypatch, auto_fake_fixdate_finder):
        place_vex_document(ws, "CVE-2026-43961")
        driver = Parser(workspace=ws, vex_binary_not_affected=True, skip_download=True)
        full_dir = os.path.join(driver.cve_dir_path, driver.__full_dir_name__)
        os.makedirs(full_dir)
        with open(os.path.join(full_dir, "CVE-2026-43961"), "wb") as fh:
            fh.write(orjson.dumps(HYDRA_CVE_2026_43961))

        def init_rhsa_data(**kwargs):
            driver.rhsa_provider = no_rhsa_data()

        monkeypatch.setattr(driver, "_init_rhsa_data", init_rhsa_data)

        records = {ns: payload["Vulnerability"]["FixedIn"] for ns, _, payload in driver.get()}

        assert vim_minimal_not_affected("rhel:9") in records["rhel:9"]
        assert VEX_FEED_LATEST_URL in driver.urls


def test_provider_passes_vex_option_to_parser(tmpdir):
    config = Config(vex_binary_not_affected=True)

    p = Provider(root=str(tmpdir), config=config)

    assert p.parser.vex_binary_not_affected
    assert Config().vex_binary_not_affected is False
