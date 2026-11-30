from __future__ import annotations

import fnmatch
import logging
import os
import re
import tarfile
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlparse

import orjson
import zstandard

from vunnel.utils import hasher
from vunnel.utils import http_wrapper as http

if TYPE_CHECKING:
    from collections.abc import Generator
    from typing import Any

    from vunnel.workspace import Workspace

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)
# published records are kilobytes; the cap stops a crafted tar header from exhausting memory
MAX_RECORD_SIZE = 16 * 1024 * 1024


class Manager:
    __file_name__ = "cve5.tar.zst"

    def __init__(
        self,
        url: str,
        workspace: Workspace,
        download_timeout: int = 125,
        user_agent: str | None = None,
        logger: logging.Logger | None = None,
    ):
        self.url = url
        self.urls = [url]
        self.workspace = workspace
        self.download_timeout = download_timeout
        self.user_agent = user_agent
        if not logger:
            logger = logging.getLogger(self.__class__.__name__)
        self.logger = logger

    def _manifest(self) -> tuple[str, str]:
        """fetch the manifest at self.url and return (archive url, expected labeled digest)."""
        response = http.get(self.url, self.logger, timeout=self.download_timeout, user_agent=self.user_agent)
        try:
            manifest = response.json()
        except ValueError as e:
            raise ValueError(f"manifest at {self.url} is not valid JSON") from e
        if not isinstance(manifest, dict) or not all(isinstance(manifest.get(k), str) for k in ("path", "checksum")):
            raise ValueError(f"manifest at {self.url} is not a JSON object with string 'path' and 'checksum'")

        # the checksum comes from the same manifest, so it cannot vouch for an archive on another host
        archive_url = urljoin(self.url, manifest["path"])
        if urlparse(archive_url)[:2] != urlparse(self.url)[:2]:
            raise ValueError(f"manifest at {self.url} names archive {archive_url} on another scheme or host")

        checksum = manifest["checksum"].strip().lower()
        try:
            method = hasher.Method.parse(checksum)
        except ValueError as e:
            raise ValueError(f"manifest at {self.url} has checksum {checksum!r} without a known digest label") from e
        self.logger.info(f"manifest at {self.url} names archive {archive_url} built {manifest.get('built')}")
        return archive_url, method.value + ":" + checksum.partition(":")[2]

    def _download(self) -> tuple[str, str]:
        """download the archive the manifest names and return (local path, archive url)."""
        archive_url, checksum = self._manifest()
        path = os.path.join(self.workspace.input_path, self.__file_name__)
        http.download_to_file(archive_url, path, self.logger, timeout=self.download_timeout, user_agent=self.user_agent)
        actual = hasher.Method.parse(checksum).digest(path)
        if actual != checksum:
            raise ValueError(f"checksum mismatch for archive {archive_url}: manifest has {checksum}, downloaded file has {actual}")
        self.urls = [self.url, archive_url]
        return path, archive_url

    def get(self) -> Generator[tuple[str, dict[str, Any]]]:
        """download the archive named by the manifest and yield (identifier, record) for each CVE-*.json member, unchanged."""
        path, archive_url = self._download()
        seen: set[str] = set()
        try:
            # stream mode reads the archive once without extracting it to disk
            with (
                open(path, "rb") as ifh,
                zstandard.ZstdDecompressor(max_window_size=2147483648).stream_reader(ifh, read_across_frames=True) as reader,
                tarfile.open(fileobj=reader, mode="r|") as tar,
            ):
                for member in tar:
                    if not member.isfile() or not fnmatch.fnmatch(os.path.basename(member.name), "CVE-*.json"):
                        continue
                    if member.size > MAX_RECORD_SIZE:
                        raise ValueError(f"{member.name} in {archive_url} is {member.size} bytes, over the {MAX_RECORD_SIZE} byte limit")
                    fh = tar.extractfile(member)
                    if fh is None:
                        continue
                    try:
                        record = orjson.loads(fh.read())
                    except orjson.JSONDecodeError as e:
                        raise ValueError(f"{member.name} in {archive_url} is not valid JSON") from e
                    identifier = _identifier(record, f"{member.name} in {archive_url}")
                    if identifier in seen:
                        self.logger.warning(f"{member.name} in {archive_url} repeats {identifier}, replacing the earlier record")
                    seen.add(identifier)
                    yield identifier, record
        except (tarfile.TarError, EOFError, zstandard.ZstdError) as e:
            raise ValueError(f"unable to read archive from {archive_url}: {e}") from e

        if not seen:
            raise ValueError(f"no CVE-*.json records found in archive from {archive_url}")


def _identifier(record: Any, where: str) -> str:
    """return the storage identifier for a record, rejecting a cveId that is missing or not CVE-YYYY-NNNN.

    The identifier becomes a path under the flat-file store, so the cveId must not carry separators.
    """
    meta = record.get("cveMetadata") if isinstance(record, dict) else None
    cve = meta.get("cveId") if isinstance(meta, dict) else None
    if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
        raise ValueError(f"{where} has no valid cveMetadata.cveId (got {cve!r})")
    return cve_to_id(cve)


def cve_to_id(cve: str) -> str:
    """convert a CVE identifier to the hierarchical storage path the nvd provider uses.

    Example: CVE-2023-1234 -> "2023/cve-2023-1234"
    """
    year = cve.split("-")[1]
    return os.path.join(year, cve).lower()
