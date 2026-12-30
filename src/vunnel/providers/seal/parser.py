from __future__ import annotations

import logging
import os
import shutil
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from vunnel.tool import fixdate
from vunnel.utils import http_wrapper as http
from vunnel.utils import jsonio, osv

if TYPE_CHECKING:
    from collections.abc import Callable, Generator
    from types import TracebackType

    from vunnel import schema
    from vunnel.workspace import Workspace


class Parser:
    def __init__(  # noqa: PLR0913
        self,
        ws: Workspace,
        urls: list[str],
        compatible_schema: Callable[[str], schema.Schema | None],
        download_timeout: int = 125,
        skip_download: bool = False,
        fixdater: fixdate.Finder | None = None,
        logger: logging.Logger | None = None,
    ):
        if not fixdater:
            fixdater = fixdate.default_finder(ws)
        self.fixdater = fixdater
        self.workspace = ws
        self.urls = urls
        self.compatible_schema = compatible_schema
        self.download_timeout = download_timeout
        self.skip_download = skip_download
        self.logger = logger or logging.getLogger(self.__class__.__name__)
        self.skipped = 0

    def __enter__(self) -> Parser:
        self.fixdater.__enter__()
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_val: BaseException | None, exc_tb: TracebackType | None) -> None:
        self.fixdater.__exit__(exc_type, exc_val, exc_tb)

    def _feed_dir(self, index: int) -> str:
        # one directory per feed, in the order of the urls, since every feed names its archive the same
        return os.path.join(self.workspace.input_path, f"feed-{index}")

    def _download(self, url: str, feed_dir: str) -> None:
        os.makedirs(feed_dir, exist_ok=True)
        self.logger.info(f"downloading Seal vulnerability feed from {url}")
        # no need to remove the previous zip first: download_to_file publishes atomically
        http.download_to_file(url, os.path.join(feed_dir, "vulnerabilities.zip"), self.logger, timeout=self.download_timeout)

    def _extract(self, feed_dir: str) -> None:
        extract_dir = os.path.join(feed_dir, "osv")
        shutil.rmtree(extract_dir, ignore_errors=True)
        os.makedirs(extract_dir, exist_ok=True)
        dest_root = Path(os.path.abspath(extract_dir))
        with zipfile.ZipFile(os.path.join(feed_dir, "vulnerabilities.zip")) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                target = Path(os.path.normpath(os.path.join(dest_root, info.filename)))
                if dest_root != target and dest_root not in target.parents:
                    self.logger.warning(f"skipping zip entry outside destination: {info.filename!r}")
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as dst:
                    shutil.copyfileobj(src, dst)

    def _load(self, feed_dir: str) -> Generator[dict[str, Any]]:
        extract_dir = os.path.join(feed_dir, "osv")
        if not os.path.isdir(extract_dir):
            raise RuntimeError(f"Seal feed has not been downloaded: {extract_dir}")
        for root, dirs, files in os.walk(extract_dir):
            dirs.sort()
            for filename in sorted(files):
                if not filename.endswith(".json"):
                    continue
                path = os.path.join(root, filename)
                with open(path, "rb") as f:
                    content = f.read()
                try:
                    record = jsonio.loads(content)
                except ValueError as e:
                    self._skip(f"{os.path.relpath(path, self.workspace.input_path)} is not valid JSON: {e}")
                    continue
                if not isinstance(record, dict) or not isinstance(record.get("id"), str):
                    self._skip(f"{os.path.relpath(path, self.workspace.input_path)} is not an OSV record")
                    continue
                yield record

    def _skip(self, reason: str) -> None:
        # one malformed record must not fail the run for every other record
        self.skipped += 1
        self.logger.warning(f"skipping Seal record: {reason}")

    def _merge(self) -> dict[str, dict[str, Any]]:
        """Combine the records of every feed by id.

        Seal names its records by the upstream vulnerability (e.g. CVE-2023-1234), so both feeds publish a
        record of the same id: one for the upstream-named packages and one for the renamed packages. The
        merged record carries the affected packages of both, and the latest modified date.
        """
        merged: dict[str, dict[str, Any]] = {}
        for index in range(len(self.urls)):
            for record in self._load(self._feed_dir(index)):
                vuln_id = record["id"]
                existing = merged.get(vuln_id)
                if existing is None:
                    merged[vuln_id] = record
                    continue
                affected = existing.get("affected") or []
                affected.extend(a for a in record.get("affected") or [] if a not in affected)
                existing["affected"] = affected
                if record.get("modified", "") > existing.get("modified", ""):
                    existing["modified"] = record["modified"]
        return merged

    def _accept(self, record: dict[str, Any]) -> tuple[str, schema.Schema, dict[str, Any]] | None:
        """Return what to emit for a Seal record, or None after logging why the record is skipped."""
        vuln_id: str = record["id"]
        schema_version = record.get("schema_version")
        if not isinstance(schema_version, str):
            self._skip(f"{vuln_id} has no schema_version")
            return None
        vuln_schema = self.compatible_schema(schema_version)
        if vuln_schema is None:
            self._skip(f"{vuln_id} uses unsupported OSV schema version {schema_version}")
            return None
        # the affected packages are passed through as published: the consumer decides what an entry means.
        # Fix dates are the one thing added to them. A record's published date is the upstream
        # vulnerability's, often years before the sealed fix, so it is not offered as a fix date: the
        # ranges are patched in place through a copy of the record without it.
        try:
            osv.patch_fix_date({k: v for k, v in record.items() if k != "published"}, self.fixdater)
        except (AttributeError, TypeError) as e:
            self._skip(f"{vuln_id} has an affected package that is not an OSV object: {e}")
            return None
        return vuln_id, vuln_schema, record

    def get(self) -> Generator[tuple[str, schema.Schema, dict[str, Any]]]:
        self.skipped = 0
        if self.skip_download:
            self.logger.info("skipping download, using the previously downloaded Seal feeds")
        else:
            for index, url in enumerate(self.urls):
                self._download(url, self._feed_dir(index))
                self._extract(self._feed_dir(index))

        self.fixdater.download()

        for _, record in sorted(self._merge().items()):
            accepted = self._accept(record)
            if accepted is not None:
                yield accepted
