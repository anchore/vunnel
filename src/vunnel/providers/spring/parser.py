from __future__ import annotations

import glob
import html
import logging
import os
import re
import shutil
from typing import TYPE_CHECKING, Any

from vunnel.tool import fixdate
from vunnel.utils import http_wrapper as http
from vunnel.utils import jsonio, osv

if TYPE_CHECKING:
    from collections.abc import Generator
    from types import TracebackType

    from vunnel import workspace

# spring.io has no API: these are the JSON files its own site loads to render /security and each advisory page.
# The index lists every advisory that has a project, which are the only ones with structured affected data
# (the Atom feed only covers the newest 50 and adds nothing the index lacks).
INDEX_URL = "https://spring.io/page-data/security/page-data.json"
ADVISORY_URL = "https://spring.io/page-data/security/{}/page-data.json"
PAGE_URL = "https://spring.io/security/{}"

OSV_SCHEMA_VERSION = "1.5.0"
ID_PREFIX = "SPRING-"
VERSION = re.compile(r"\d+(\.\d+)*(\.RELEASE)?")
ARTIFACT = re.compile(r"[\w.-]+:[\w.-]+")


def version_key(version: str) -> tuple[int, ...]:
    """Sortable form of a Spring version: 7.0.10.1, 5.2.27.RELEASE. Anything else is an error, not a guess."""
    if not VERSION.fullmatch(version):
        raise ValueError(f"unexpected version {version!r}")
    return tuple(int(c) for c in version.removesuffix(".RELEASE").split("."))


def to_ranges(versions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One OSV range per release line Spring lists."""
    ranges = []
    for v in versions:
        introduced = v.get("introduced") or "0"
        last = v["last-affected"]
        fixes = [f["version"] for f in v.get("fixes") or []]
        if version_key(introduced) > version_key(last) or any(version_key(f) <= version_key(last) for f in fixes):
            raise ValueError(f"inconsistent range {v!r}")

        # A line can be fixed by both an enterprise (7.0.10.1) and an oss (7.0.11) release: the lowest keeps both
        # unaffected. A line without a fix of its own can list one from a later line (3.0.7 -> 4.1.6); using that as
        # the limit would cover the lines in between, fixed versions included, so stop at last-affected instead.
        fix = min(fixes, key=version_key) if fixes else None
        if fix and any(version_key(last) < version_key(o.get("introduced") or "0") < version_key(fix) for o in versions):
            fix = None
        end = {"fixed": fix} if fix else {"last_affected": last}
        ranges.append({"type": "ECOSYSTEM", "events": [{"introduced": introduced}, end]})
    if not ranges:
        raise ValueError("no version ranges")
    return ranges


def to_text(markup: str) -> str:
    text = re.sub(r"</(p|li|pre|h\d)>", "\n", markup)
    text = html.unescape(re.sub(r"<[^>]+>", "", text))
    return re.sub(r"\s*\n\s*\n\s*", "\n\n", text).strip()


def to_osv(page: dict[str, Any]) -> dict[str, Any]:
    """Convert one spring.io advisory page into an OSV record. Raises ValueError on data it can't trust."""
    fields = page["fields"]
    slug = fields["slug"]
    affected_data = jsonio.loads(fields["affected"])
    ranges = to_ranges(affected_data["versions"])

    affected = []
    for artifact in affected_data["artifacts"]:
        if not ARTIFACT.fullmatch(artifact):
            raise ValueError(f"unexpected maven artifact {artifact!r}")
        group, name = artifact.split(":")
        affected.append(
            {
                "package": {"ecosystem": "Maven", "name": artifact, "purl": f"pkg:maven/{group}/{name}"},
                "ranges": ranges,
            },
        )
    if not affected:
        raise ValueError("no maven artifacts")

    published = fields["publishedAtRaw"]
    history = jsonio.loads(fields["history"]) if fields.get("history") else []
    modified = max([published, *(h["date"] for h in history)])

    record: dict[str, Any] = {
        "schema_version": OSV_SCHEMA_VERSION,
        "id": ID_PREFIX + slug.upper(),
        "aliases": [slug.upper()],
        "summary": fields["title"],
        "details": to_text(page.get("html") or ""),
        "published": f"{published}T00:00:00Z",
        "modified": f"{modified}T00:00:00Z",
        "affected": affected,
        "references": [
            {"type": "ADVISORY", "url": PAGE_URL.format(slug)},
            *({"type": "WEB", "url": u} for u in jsonio.loads(fields["references"] or "[]")),
        ],
        "database_specific": {"severity": fields["severity"], "project": fields["project"]},
    }
    if fields.get("cvssVector"):
        record["severity"] = [{"type": "CVSS_V3", "score": f"CVSS:{fields['cvssVersion']}/{fields['cvssVector']}"}]
    return record


class Parser:
    def __init__(
        self,
        ws: workspace.Workspace,
        download_timeout: int = 125,
        fixdater: fixdate.Finder | None = None,
        logger: logging.Logger | None = None,
    ):
        self.workspace = ws
        self.fixdater = fixdater or fixdate.default_finder(ws)
        self.download_timeout = download_timeout
        self.urls: list[str] = [INDEX_URL]
        self.advisory_dir = os.path.join(ws.input_path, "advisories")
        self.logger = logger or logging.getLogger(self.__class__.__name__)

    def __enter__(self) -> Parser:
        self.fixdater.__enter__()
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_val: BaseException | None, exc_tb: TracebackType | None) -> None:
        self.fixdater.__exit__(exc_type, exc_val, exc_tb)

    def _get_json(self, url: str, path: str) -> dict[str, Any]:
        r = http.get(url, self.logger, timeout=self.download_timeout)
        with open(path, "wb") as f:
            f.write(r.content)
        return r.json()

    def _slugs(self) -> list[str]:
        index = self._get_json(INDEX_URL, os.path.join(self.workspace.input_path, "index.json"))
        try:
            slugs = [n["fields"]["slug"] for n in index["result"]["data"]["cves"]["nodes"]]
        except (KeyError, TypeError) as e:
            raise ValueError("spring.io security index changed shape: no result.data.cves.nodes[].fields.slug") from e
        if not slugs:
            raise ValueError("spring.io security index lists no advisories")
        return slugs

    def _download(self) -> None:
        """Fetch every advisory. Starts clean and re-downloads each run: Spring edits advisories in place."""
        slugs = self._slugs()
        shutil.rmtree(self.advisory_dir, ignore_errors=True)
        os.makedirs(self.advisory_dir)
        self.logger.info(f"downloading {len(slugs)} spring advisories")
        for slug in slugs:
            self._get_json(ADVISORY_URL.format(slug), os.path.join(self.advisory_dir, f"{slug}.json"))

    def get(self) -> Generator[tuple[str, dict[str, Any]]]:
        self._download()
        self.fixdater.download()
        no_artifacts = 0
        for path in sorted(glob.glob(os.path.join(self.advisory_dir, "*.json"))):
            with open(path, "rb") as f:
                page = jsonio.loads(f.read())["result"]["data"]["page"]
            if "artifacts" not in jsonio.loads(page["fields"].get("affected") or "{}"):
                # pre-2025 advisories name only the project, not the maven artifacts; GHSA and NVD cover those
                no_artifacts += 1
                continue
            try:
                record = to_osv(page)
            except (KeyError, TypeError, ValueError) as e:
                # one malformed advisory shouldn't drop the other 500; the warning names it for a follow-up
                self.logger.warning(f"skipping spring advisory {os.path.basename(path)}: {e!r}")
                continue
            # the fix-date cache is keyed by CVE, not our SPRING- id (same as ubuntu's UBUNTU-CVE- records)
            osv.patch_fix_date(record, self.fixdater, vuln_id_override=record["aliases"][0])
            yield record["id"], record
        self.logger.info(f"skipped {no_artifacts} spring advisories that list no maven artifacts")
