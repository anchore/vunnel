from __future__ import annotations

import io
import logging
import zipfile
from typing import TYPE_CHECKING, Any

import orjson

from vunnel.tool import fixdate
from vunnel.utils import http_wrapper as http
from vunnel.utils import osv

if TYPE_CHECKING:
    from collections.abc import Generator
    from types import TracebackType

    from vunnel.workspace import Workspace

# Only ingest advisories with affected entries in these ecosystems.
# The Echo OSV feed also contains "Echo" ecosystem entries for OS-level
# packages, which are already handled by the existing "echo" OS provider.
_LANGUAGE_ECOSYSTEMS = frozenset(
    {
        "Echo:PyPI",
        "Echo:PyPi",  # legacy spelling retained for older feed records
        "Echo:npm",
        "Echo:Maven",
        "Echo:NuGet",
        "Echo:Go",
    },
)


class Parser:
    def __init__(
        self,
        ws: Workspace,
        url: str,
        fixdater: fixdate.Finder | None = None,
        download_timeout: int = 125,
        logger: logging.Logger | None = None,
    ):
        if not fixdater:
            fixdater = fixdate.default_finder(ws)
        self.fixdater = fixdater
        self.workspace = ws
        self.url = url
        self.download_timeout = download_timeout

        if not logger:
            logger = logging.getLogger(self.__class__.__name__)
        self.logger = logger

    def __enter__(self) -> Parser:
        self.fixdater.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.fixdater.__exit__(exc_type, exc_val, exc_tb)

    def _download(self) -> bytes:
        self.logger.info(f"downloading Echo OSV archive from {self.url}")
        r = http.get(self.url, self.logger, stream=True, timeout=self.download_timeout)
        return r.content

    def _load(self, archive_bytes: bytes) -> Generator[dict[str, Any]]:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            for name in sorted(zf.namelist()):
                if not name.endswith(".json"):
                    continue
                with zf.open(name) as f:
                    yield orjson.loads(f.read())

    @staticmethod
    def _has_language_ecosystem(entry: dict[str, Any]) -> bool:
        """Return True if at least one affected entry targets a language ecosystem."""
        for affected in entry.get("affected") or []:
            eco = affected.get("package", {}).get("ecosystem", "")
            if eco in _LANGUAGE_ECOSYSTEMS:
                return True
        return False

    @staticmethod
    def _filter_language_affected(entry: dict[str, Any]) -> dict[str, Any]:
        """Return a copy of the entry with only language-ecosystem affected entries."""
        filtered = [
            affected
            for affected in entry.get("affected") or []
            if affected.get("package", {}).get("ecosystem", "") in _LANGUAGE_ECOSYSTEMS
        ]
        result = dict(entry)
        result["affected"] = filtered
        return result

    def _normalize(
        self,
        entry: dict[str, Any],
    ) -> tuple[str, str, dict[str, Any]] | None:
        vuln_id = entry.get("id", "")
        if not vuln_id:
            return None

        # OSV permits withdrawn records with no affected entries. Keep these
        # source-level tombstones so downstream databases can reject stale Echo
        # language advisories even though their former ecosystem is no longer
        # present in the record. OS-only records that still carry affected
        # entries remain excluded below.
        withdrawn_without_affected = (
            vuln_id.startswith("ECHO-") and bool(entry.get("withdrawn")) and not entry.get("affected")
        )
        if not self._has_language_ecosystem(entry) and not withdrawn_without_affected:
            return None

        record = self._filter_language_affected(entry)

        vuln_schema = record.get("schema_version", "1.9.1")

        # Mark the records as advisories for downstream consumers. The OSV
        # ranges describe vulnerable versions ending at Echo's fixed build;
        # Grype derives unaffected ranges from those boundaries.
        database_specific = record.get("database_specific") or {}
        anchore = database_specific.get("anchore") or {}
        anchore["record_type"] = "advisory"
        database_specific["anchore"] = anchore
        record["database_specific"] = database_specific

        # Merge OSV 1.7 `upstream` into `aliases` (deduped, preserving order).
        # Keep this compatibility merge for consumers that do not yet read the
        # OSV 1.7 `upstream` field directly.
        upstream = record.get("upstream") or []
        if upstream:
            existing = record.get("aliases") or []
            record["aliases"] = list(dict.fromkeys([*existing, *upstream]))

        return vuln_id, vuln_schema, record

    def get(self) -> Generator[tuple[str, str, dict[str, Any]]]:
        archive_bytes = self._download()
        self.fixdater.download()

        for entry in self._load(archive_bytes):
            result = self._normalize(entry)
            if result is not None:
                vuln_id, vuln_schema, record = result
                osv.patch_fix_date(record, self.fixdater)
                yield vuln_id, vuln_schema, record
