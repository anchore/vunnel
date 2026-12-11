from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
from typing import TYPE_CHECKING, Any

from vunnel import utils
from vunnel.tool import fixdate
from vunnel.utils import jsonio, osv

if TYPE_CHECKING:
    from collections.abc import Callable, Generator
    from types import TracebackType

    from vunnel import schema
    from vunnel.workspace import Workspace


class Parser:
    advisory_id_prefix = "DHI-"

    def __init__(  # noqa: PLR0913
        self,
        ws: Workspace,
        repository_url: str,
        repository_branch: str,
        advisories_path: str,
        compatible_schema: Callable[[str], schema.Schema | None],
        skip_download: bool = False,
        fixdater: fixdate.Finder | None = None,
        logger: logging.Logger | None = None,
    ):
        if not fixdater:
            fixdater = fixdate.default_finder(ws)
        self.fixdater = fixdater
        self.workspace = ws
        self.repository_url = repository_url
        self.repository_branch = repository_branch
        self.advisories_path = advisories_path
        self.compatible_schema = compatible_schema
        self.skip_download = skip_download
        self.logger = logger or logging.getLogger(self.__class__.__name__)
        self.checkout_path = os.path.join(self.workspace.input_path, "advisories")
        self.urls = [repository_url]
        self.skipped = 0
        git_executable = shutil.which("git")
        if git_executable is None:
            raise RuntimeError("git executable is required by the DHI provider")
        self.git_executable = git_executable

    def __enter__(self) -> Parser:
        self.fixdater.__enter__()
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_val: BaseException | None, exc_tb: TracebackType | None) -> None:
        self.fixdater.__exit__(exc_type, exc_val, exc_tb)

    def _git(self, *args: str) -> str:
        cmd = [self.git_executable, *args]
        try:
            # S603 disable explanation: running git commands by design
            return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout  # noqa: S603
        except subprocess.CalledProcessError as e:
            self.logger.error(f"git command failed: {' '.join(cmd)}\n{e.stderr.strip()}")
            raise

    def _clone(self) -> None:
        if self.skip_download:
            if not os.path.isdir(self.checkout_path):
                raise RuntimeError(f"DHI advisory checkout does not exist: {self.checkout_path}")
            self.logger.info(f"skipping download, using existing checkout at {self.checkout_path}")
            return
        self._clone_repo()

    @utils.retry_with_backoff()
    def _clone_repo(self) -> None:
        self.logger.info(f"cloning {self.repository_url} branch {self.repository_branch} to {self.checkout_path}")
        shutil.rmtree(self.checkout_path, ignore_errors=True)
        self._git("clone", "--depth", "1", "--branch", self.repository_branch, self.repository_url, self.checkout_path)

    def _record_source_revision(self) -> None:
        revision = self._git("-C", self.checkout_path, "rev-parse", "HEAD").strip()
        if revision:
            self.logger.info(f"using advisory repository revision {revision}")
            self.urls.append(f"{self.repository_url.removesuffix('.git')}/tree/{revision}/{self.advisories_path}")

    def _load(self) -> Generator[dict[str, Any]]:
        root_path = os.path.join(self.checkout_path, self.advisories_path)
        if not os.path.isdir(root_path):
            raise RuntimeError(f"DHI advisory path does not exist: {root_path}")
        for root, dirs, files in os.walk(root_path):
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
                    self._skip(f"{os.path.relpath(path, self.checkout_path)} is not valid JSON: {e}")
                    continue
                if isinstance(record, dict):
                    yield record

    def _skip(self, reason: str) -> None:
        # one malformed upstream record must not fail the run for every other record
        self.skipped += 1
        self.logger.warning(f"skipping DHI record: {reason}")

    def _accept(self, record: dict[str, Any]) -> tuple[str, schema.Schema, dict[str, Any]] | None:
        """Return what to emit for a DHI record, or None after logging why the record is skipped."""
        vuln_id: str = record["id"]
        schema_version = record.get("schema_version")
        if not isinstance(schema_version, str):
            self._skip(f"{vuln_id} has no schema_version")
            return None
        vuln_schema = self.compatible_schema(schema_version)
        if vuln_schema is None:
            self._skip(f"{vuln_id} uses unsupported OSV schema version {schema_version}")
            return None
        # the affected packages are passed through as published: the consumer decides what an entry means,
        # and a withdrawn advisory is published with none. Fix dates are the one thing added to them.
        if isinstance(record.get("affected"), list):
            try:
                osv.patch_fix_date(record, self.fixdater)
            except (AttributeError, TypeError) as e:
                self._skip(f"{vuln_id} has an affected package that is not an OSV object: {e}")
                return None
        return vuln_id, vuln_schema, record

    def get(self) -> Generator[tuple[str, schema.Schema, dict[str, Any]]]:
        self.skipped = 0
        self._clone()
        self._record_source_revision()
        self.fixdater.download()
        # an id is recorded once a record with it is accepted, so a skipped record does not block a later one
        seen: dict[str, bytes] = {}
        for record in self._load():
            vuln_id = record.get("id")
            if not isinstance(vuln_id, str) or not vuln_id.startswith(self.advisory_id_prefix):
                continue
            # stdlib json for sort_keys; this is only compared in memory, never written
            normalized = json.dumps(record, sort_keys=True).encode()  # noqa: TID251
            previous = seen.get(vuln_id)
            if previous is not None:
                if previous != normalized:
                    self._skip(f"{vuln_id} conflicts with a record of the same id that was already emitted")
                continue
            accepted = self._accept(record)
            if accepted is None:
                continue
            seen[vuln_id] = normalized
            yield accepted
