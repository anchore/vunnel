"""Binary rpm "not affected" verdicts from Red Hat's CSAF VEX documents.

The RHEL records name source packages, and grype matches a binary rpm through its source rpm, so
every binary built from a source inherits the source's CVEs. Red Hat's VEX document for a CVE
gives each binary rpm of each product its own status once a fix ships, and marks some binaries
``known_not_affected``: ``vim-minimal`` ships without the vim runtime plugins, so a bug in one of
those plugins is not present in it. This module reads those statuses and returns, per RHEL
platform of the provider ("9", "9.6+eus"), the binaries Red Hat holds not affected.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, NamedTuple

from packageurl import PackageURL

from vunnel.providers.rhel.csaf_parser import resolve_module_name_from_purl

if TYPE_CHECKING:
    from vunnel.utils.csaf_types import CSAFDoc, ProductStatus, ProductTree, Relationship

# justifications saying the binary does not contain the vulnerable code at all, a property of what
# the binary is built from rather than of the one build Red Hat examined
ACCEPTED_JUSTIFICATIONS = frozenset({"component_not_present", "vulnerable_code_not_present"})

# RHEL product CPEs: a main stream ("cpe:/o:redhat:enterprise_linux:9::baseos", and for RHEL 10
# "cpe:/o:redhat:enterprise_linux:10.3") and the EUS streams. E4S, AUS, TUS and ELS products, and
# layered products, have no namespace in this provider.
_MAIN_STREAM_PRODUCT = "enterprise_linux"
_EUS_PRODUCTS = frozenset({"rhel_eus", "rhel_eus_long_life", "enterprise_linux_eus"})
_MAIN_STREAM_VERSION = re.compile(r"(?P<major>\d+)(?:\.\d+)?")
_EUS_VERSION = re.compile(r"\d+\.\d+")

# debug packages carry no code an install runs
_DEBUG_SUFFIXES = ("-debuginfo", "-debugsource")


class NotAffectedBinary(NamedTuple):
    name: str
    # "name:stream" of the module the rpm ships in, None for a non-modular rpm
    module: str | None


def platform_from_cpe(cpe: str | None) -> str | None:
    """Return the provider platform of a RHEL product CPE: the major version for a main stream
    ("9", "10") and "{major}.{minor}+eus" for an EUS stream; None for any other product."""
    parts = (cpe or "").split(":")
    if len(parts) < 5 or parts[0] != "cpe" or parts[2] != "redhat":
        return None
    product, version = parts[3], parts[4]

    if product == _MAIN_STREAM_PRODUCT:
        main = _MAIN_STREAM_VERSION.fullmatch(version)
        return main.group("major") if main else None

    if product in _EUS_PRODUCTS and _EUS_VERSION.fullmatch(version):
        return f"{version}+eus"

    return None


def not_affected_binaries(doc: CSAFDoc, cve_id: str) -> dict[str, set[NotAffectedBinary]]:
    """Return, per platform, the binary rpms the document lists only as not affected by cve_id.

    A binary qualifies on a platform when every status the document gives it there -- for every
    build, architecture and repository, and as a component of the product with no build -- is
    ``known_not_affected`` with an accepted justification. Any other status there (fixed, affected,
    under investigation, or not affected with another justification or none) means some build carried
    the vulnerable code, or Red Hat has not said, so the binary gets no verdict on that platform.
    Source rpms and debug packages are left out.
    """
    tree = doc.product_tree
    vulnerability = next((v for v in doc.vulnerabilities if v.cve == cve_id), None)
    if tree is None or vulnerability is None or vulnerability.product_status is None:
        return {}

    platforms = _platforms_by_product_id(tree)
    relationships = {r.full_product_name.product_id: r for r in tree.relationships}
    justifications = {product_id: flag.label for flag in vulnerability.flags for product_id in flag.product_ids}

    qualifies: dict[tuple[str, NotAffectedBinary], bool] = {}
    for status, product_ids in _statuses(vulnerability.product_status):
        for product_id in product_ids:
            located = _locate_binary(tree, platforms, relationships.get(product_id))
            if located is None:
                continue
            not_affected = status == "known_not_affected" and justifications.get(product_id) in ACCEPTED_JUSTIFICATIONS
            qualifies[located] = qualifies.get(located, True) and not_affected

    binaries: dict[str, set[NotAffectedBinary]] = {}
    for (platform, binary), qualified in qualifies.items():
        if qualified:
            binaries.setdefault(platform, set()).add(binary)
    return binaries


def _platforms_by_product_id(tree: ProductTree) -> dict[str, str]:
    platforms = {}
    for product_id, cpe in tree.product_id_to_cpe.items():
        platform = platform_from_cpe(cpe)
        if platform:
            platforms[product_id] = platform
    return platforms


def _statuses(product_status: ProductStatus) -> list[tuple[str, list[str]]]:
    return [
        ("first_affected", product_status.first_affected),
        ("first_fixed", product_status.first_fixed),
        ("fixed", product_status.fixed),
        ("known_affected", product_status.known_affected),
        ("known_not_affected", product_status.known_not_affected),
        ("last_affected", product_status.last_affected),
        ("recommended", product_status.recommended),
        ("under_investigation", product_status.under_investigation),
    ]


def _locate_binary(
    tree: ProductTree,
    platforms: dict[str, str],
    relationship: Relationship | None,
) -> tuple[str, NotAffectedBinary] | None:
    """Return the platform and binary rpm a product status is about, or None when it is about
    anything else: a product of no provider platform, a source or debug rpm, or no rpm at all."""
    if relationship is None:
        return None
    platform = platforms.get(relationship.relates_to_product_reference)
    purl_string = tree.purl_for_product_id(relationship.product_reference)
    if platform is None or purl_string is None:
        return None

    try:
        purl = PackageURL.from_string(purl_string)
    except ValueError:
        return None
    qualifiers = purl.qualifiers if isinstance(purl.qualifiers, dict) else {}
    if purl.type != "rpm" or qualifiers.get("arch") == "src" or purl.name.endswith(_DEBUG_SUFFIXES):
        return None

    return platform, NotAffectedBinary(purl.name, resolve_module_name_from_purl(purl))
