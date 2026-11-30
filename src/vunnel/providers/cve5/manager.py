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
from packageurl import PackageURL

from vunnel.tool import fixdate
from vunnel.utils import hasher
from vunnel.utils import http_wrapper as http

if TYPE_CHECKING:
    from collections.abc import Generator
    from types import TracebackType
    from typing import Any

    from vunnel.workspace import Workspace

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)
# published records are kilobytes; the cap stops a crafted tar header from exhausting memory
MAX_RECORD_SIZE = 16 * 1024 * 1024
# pax and GNU long-name/long-link headers, whose bodies tarfile reads whole before a member exists
_EXTENSION_HEADERS = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)


class _CappedTarInfo(tarfile.TarInfo):
    """reject an extension header over MAX_RECORD_SIZE before tarfile reads its body into memory."""

    # _proc_member is the per-header hook tarfile documents for subclasses. frombuf is not: newer CPython
    # patch releases build headers through a private _frombuf and never call it
    def _proc_member(self, tar: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type in _EXTENSION_HEADERS and self.size > MAX_RECORD_SIZE:
            # not a HeaderError: tarfile reads that as the end of the archive and the run would stop with partial results
            raise ValueError(f"tar extension header of {self.size} bytes, over the {MAX_RECORD_SIZE} byte limit")
        # an old GNU sparse member reads extension blocks and builds its sparse map with no limit. cve5 archives never hold one
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise ValueError(f"tar member {self.name!r} is a sparse file, which a cve5 archive never holds")
        return super()._proc_member(tar)  # type: ignore[misc]

    # pax sparse 0.0, 0.1 and 1.0, set by GNU.sparse.* keys. 1.0 reads its map from the member data with no limit
    def _refuse_pax_sparse(self, next_member: tarfile.TarInfo, *_: Any) -> None:
        raise ValueError(f"tar member {next_member.name!r} is a sparse file, which a cve5 archive never holds")

    _proc_gnusparse_00 = _proc_gnusparse_01 = _proc_gnusparse_10 = _refuse_pax_sparse


class Manager:
    __file_name__ = "cve5.tar.zst"

    def __init__(  # noqa: PLR0913
        self,
        url: str,
        workspace: Workspace,
        download_timeout: int = 125,
        user_agent: str | None = None,
        logger: logging.Logger | None = None,
        fixdater: fixdate.Finder | None = None,
    ):
        self.url = url
        self.urls = [url]
        self.workspace = workspace
        self.download_timeout = download_timeout
        self.user_agent = user_agent
        self.fixdater = fixdater or fixdate.default_finder(workspace)
        if not logger:
            logger = logging.getLogger(self.__class__.__name__)
        self.logger = logger

    def __enter__(self) -> Manager:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_val: BaseException | None, exc_tb: TracebackType | None) -> None:
        self.fixdater.__exit__(exc_type, exc_val, exc_tb)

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
        if not checksum.startswith("sha256:"):
            raise ValueError(f"manifest at {self.url} has checksum {checksum!r}, expected a sha256: label")
        self.logger.info(f"manifest at {self.url} names archive {archive_url} built {manifest.get('built')!r}")
        return archive_url, checksum

    def _download(self) -> tuple[str, str]:
        """download the archive the manifest names and return (local path, archive url)."""
        archive_url, checksum = self._manifest()
        path = os.path.join(self.workspace.input_path, self.__file_name__)
        http.download_to_file(archive_url, path, self.logger, timeout=self.download_timeout, user_agent=self.user_agent)
        actual = hasher.Method.SHA256.digest(path)
        if actual != checksum:
            raise ValueError(f"checksum mismatch for archive {archive_url}: manifest has {checksum}, downloaded file has {actual}")
        self.urls = [self.url, archive_url]
        return path, archive_url

    def get(self) -> Generator[tuple[str, dict[str, Any]]]:
        """download the archive named by the manifest and yield (identifier, record) for each CVE-*.json member.

        Records are unchanged apart from the x_observedFixDates lists added to their containers.
        """
        self.fixdater.download()
        path, archive_url = self._download()
        seen: set[str] = set()
        try:
            # stream mode reads the archive once without extracting it to disk. The default 128 MiB zstd window
            # covers the published archives (4 MiB) and refuses a frame that asks for more. stream=True stops
            # TarFile from keeping every TarInfo it reads in tar.members, none of which we look back at (the
            # typeshed stubs do not have the 3.13 stream argument yet)
            with (
                open(path, "rb") as ifh,
                zstandard.ZstdDecompressor().stream_reader(ifh, read_across_frames=True) as reader,
                tarfile.open(fileobj=reader, mode="r|", stream=True, tarinfo=_CappedTarInfo) as tar,  # type: ignore[call-overload]
            ):
                for member in tar:
                    if not member.isfile() or not fnmatch.fnmatch(os.path.basename(member.name), "CVE-*.json"):
                        continue
                    if member.size > MAX_RECORD_SIZE:
                        raise ValueError(f"{member.name!r} in {archive_url} is {member.size} bytes, over the {MAX_RECORD_SIZE} byte limit")
                    fh = tar.extractfile(member)
                    if fh is None:
                        continue
                    try:
                        record = orjson.loads(fh.read())
                    except orjson.JSONDecodeError as e:
                        raise ValueError(f"{member.name!r} in {archive_url} is not valid JSON") from e
                    identifier = _identifier(record, f"{member.name!r} in {archive_url}")
                    if identifier in seen:
                        self.logger.warning(f"{member.name!r} in {archive_url} repeats {identifier}, replacing the earlier record")
                    seen.add(identifier)
                    yield identifier, self._apply_fix_dates(record)
        except (tarfile.TarError, EOFError, zstandard.ZstdError) as e:
            raise ValueError(f"unable to read archive from {archive_url}: {e}") from e

        if not seen:
            raise ValueError(f"no CVE-*.json records found in archive from {archive_url}")

    def _apply_fix_dates(self, record: dict[str, Any]) -> dict[str, Any]:
        """add an x_observedFixDates list to each container with a fix bound.

        The bounds are the affected versions[] items with a lessThan (other than "*") and the vulnerable
        cpeApplicability matches with a versionEndExcluding. A lessThanOrEqual states no fix, so it gets no entry.
        """
        cve_id = record["cveMetadata"]["cveId"]
        containers = record.get("containers")
        if not isinstance(containers, dict):
            return record
        for container in _dicts([containers.get("cna"), *_dicts(containers.get("adp"))]):
            entries = [e for bound in _bounds(container, cve_id, self.logger) if (e := self._observed(cve_id, *bound))]
            if entries:
                container["x_observedFixDates"] = entries
        return record

    def _observed(self, cve_id: str, locator: dict[str, str], lookup: str, ecosystem: str | None, fix_version: str) -> dict[str, str] | None:
        result = self.fixdater.best(vuln_id=cve_id, cpe_or_package=lookup, fix_version=fix_version, ecosystem=ecosystem)
        if not result or not result.date:
            return None
        return {**locator, "fixVersion": fix_version, "date": result.date.isoformat(), "kind": result.kind}


def _bounds(container: dict[str, Any], cve_id: str, logger: logging.Logger) -> Generator[tuple[dict[str, str], str, str | None, str]]:
    """yield (locator as stated, lookup key, ecosystem, fix version) for each fix bound in a container."""
    for affected in _dicts(container.get("affected")):
        purl = affected.get("packageURL")
        name = affected.get("packageName")
        if purl:
            # the purl is the locator as stated; the lookup key drops its version (the bound's job), qualifiers and subpath
            locator = {"packageURL": purl}
            try:
                parsed = PackageURL.from_string(purl)
            except ValueError as e:
                # a CNA's malformed purl must not stop the run, it just has nothing to date
                logger.warning(f"skipping fix dates for unparseable purl {purl!r} in {cve_id}: {e}")
                continue
            lookup = parsed._replace(version=None, qualifiers=None, subpath=None).to_string()
            ecosystem = parsed.type
        elif isinstance(name, str) and name:
            locator = {"packageName": name}
            if isinstance(url := affected.get("collectionURL"), str) and url:
                locator["collectionURL"] = url
            lookup, ecosystem = name, None
        else:
            # nothing to key a date by (kernel commit ranges, for one)
            continue
        for version in _dicts(affected.get("versions")):
            fix_version = version.get("lessThan")
            # an unaffected item states no vulnerable range, so it has no fix to date
            if version.get("status") == "affected" and isinstance(fix_version, str) and fix_version and fix_version != "*":
                yield locator, lookup, ecosystem, fix_version

    yield from _cpe_bounds(container)


def _cpe_bounds(container: dict[str, Any]) -> Generator[tuple[dict[str, str], str, str | None, str]]:
    """yield a bound for each vulnerable cpeApplicability match with a versionEndExcluding, keyed by its criteria."""
    for config in _dicts(container.get("cpeApplicability")):
        for node in _dicts(config.get("nodes")):
            for match in _dicts(node.get("cpeMatch")):
                criteria = match.get("criteria")
                fix_version = match.get("versionEndExcluding")
                if not (isinstance(criteria, str) and isinstance(fix_version, str)):
                    continue
                if match.get("vulnerable") and fix_version and criteria.startswith("cpe:"):
                    yield {"criteria": criteria}, criteria, None, fix_version


def _dicts(value: Any) -> list[dict[str, Any]]:
    """the dict items of a list, and nothing for any other type.

    Records are written even when they fail the schema, so a field of the wrong type leaves its bounds undated
    instead of failing the run.
    """
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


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
