from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from vunnel import provider, result, schema
from vunnel.utils import timer
from vunnel.utils.concurrency import resolve_workers

from .parser import Parser

if TYPE_CHECKING:
    import datetime


@dataclass
class Config:
    runtime: provider.RuntimeConfig = field(
        default_factory=lambda: provider.RuntimeConfig(
            result_store=result.StoreStrategy.SQLITE,
            existing_results=result.ResultStatePolicy.DELETE_BEFORE_WRITE,
        ),
    )
    request_timeout: int = 125
    # this parallelism controls the rate at which the Hydra API is queried. That API
    # can be a bit touchy, so it is hard coded to a pretty low value.
    parallelism: int = 4
    # the csaf_parallelism controls the amount of concurrency used when re-downloading CSAF
    # files that have changed since the last archive. That file server seems very tolerant of
    # highly concurrent download, so oversubscribe CPUs with 20 http requests / core
    # for this download. Sometimes thousands of changes need to be processed, and each
    # concurrent process is logically.
    csaf_parallelism: int | str = "20x"
    full_sync_interval: int = 2  # in days
    skip_namespaces: list[str] = field(default_factory=lambda: ["rhel:3", "rhel:4"])
    # legacy field, kept so existing configs still load. The OVAL source has been removed;
    # CSAF is the only RHSA source now. A value of "OVAL" logs a warning and falls back to CSAF.
    rhsa_source: str = "CSAF"
    ignore_hydra_errors: bool = False
    # read Red Hat's CSAF VEX feed and add a not-affected entry for each binary rpm it lists only as
    # not affected on a platform. Off by default: it adds the VEX feed archive (~870 MB compressed in
    # December 2026) to every run.
    vex_binary_not_affected: bool = False


class Provider(provider.Provider):
    # RHEL emits the additive Advisories field (the per-stream fix table for same-base multi-minor
    # RHSAs), introduced in OS schema 1.1.2 (additive on top of upstream's 1.1.1 Arch addition).
    # Pinned here rather than bumping the shared OS_SCHEMA_VERSION default so only this provider
    # advances and other OS providers don't churn.
    __schema__ = schema.OSSchema("1.1.2")
    __distribution_version__ = int(__schema__.major_version)

    def __init__(self, root: str, config: Config | None = None):
        if not config:
            config = Config()
        super().__init__(root, runtime_cfg=config.runtime)
        self.config = config

        self.logger.debug(f"config: {config}")

        self.parser = Parser(
            workspace=self.workspace,
            download_timeout=self.config.request_timeout,
            max_workers=self.config.parallelism,
            csaf_max_workers=resolve_workers(
                self.config.csaf_parallelism,
            ),
            full_sync_interval=self.config.full_sync_interval,
            rhsa_provider_type=self.config.rhsa_source,
            ignore_hydra_errors=self.config.ignore_hydra_errors,
            skip_namespaces=self.config.skip_namespaces,
            logger=self.logger,
            skip_download=self.config.runtime.skip_download,
            vex_binary_not_affected=self.config.vex_binary_not_affected,
        )

    @classmethod
    def name(cls) -> str:
        return "rhel"

    @classmethod
    def tags(cls) -> list[str]:
        return [
            "vulnerability",
            "os",
            "incremental",
            # this generates a large dataset and historically can take a while to process (long wall clock time)
            "large",
        ]

    @classmethod
    def supports_skip_download(cls) -> bool:
        return True

    def update(self, last_updated: datetime.datetime | None) -> tuple[list[str], int]:
        with timer(self.name(), self.logger):
            with self.results_writer() as writer, self.parser:
                for namespace, vuln_id, record in self.parser.get(skip_if_exists=self.config.runtime.skip_if_exists):
                    namespace = namespace.lower()
                    vuln_id = vuln_id.lower()
                    writer.write(
                        identifier=os.path.join(namespace, vuln_id),
                        schema=self.__schema__,
                        payload=record,
                    )
            if len(writer) == 0 and self.config.runtime.skip_download:
                raise RuntimeError("skip download used on empty workspace")
            return self.parser.urls, len(writer)
