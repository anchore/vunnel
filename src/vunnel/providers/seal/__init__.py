from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from vunnel import provider, result, schema
from vunnel.utils import timer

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
    # Seal publishes its sealed packages under two naming schemes, each with its own feed: the upstream
    # name with a sealed version (e.g. django 4.2.8+sp1), and a renamed package (e.g. seal-django)
    url: str = "https://vulnfeed.sealsecurity.io/v1/osv/vulnerabilities.zip"
    renamed_url: str = "https://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip"


class Provider(provider.Provider):
    __schema__ = schema.OSVSchema(version="1.6.1")
    __distribution_version__ = int(__schema__.major_version)

    def __init__(self, root: str, config: Config | None = None):
        if config is None:
            config = Config()
        super().__init__(root, runtime_cfg=config.runtime)
        self.config = config
        self.logger.debug(f"config: {config}")

        self.parser = Parser(
            ws=self.workspace,
            urls=[config.url, config.renamed_url],
            compatible_schema=self.compatible_schema,
            download_timeout=config.request_timeout,
            skip_download=config.runtime.skip_download,
            logger=self.logger,
        )

        # this provider requires the previous state from former runs
        provider.disallow_existing_input_policy(config.runtime)

    @classmethod
    def name(cls) -> str:
        return "seal"

    @classmethod
    def tags(cls) -> list[str]:
        return ["vulnerability", "language"]

    @classmethod
    def supports_skip_download(cls) -> bool:
        return True

    @classmethod
    def compatible_schema(cls, schema_version: str) -> schema.Schema | None:
        # OSV minor versions only add optional fields, so a record of any 1.x version is valid under the
        # schema vunnel ships; the feed's own minor version (e.g. 1.4.0) may have no schema file here
        if schema.OSVSchema(schema_version).major_version == cls.__schema__.major_version:
            return cls.__schema__
        return None

    def update(self, last_updated: datetime.datetime | None) -> tuple[list[str], int]:
        with timer(self.name(), self.logger):
            with self.results_writer() as writer, self.parser:
                for vuln_id, vuln_schema, record in self.parser.get():
                    writer.write(identifier=vuln_id.lower(), schema=vuln_schema, payload=record)
                if self.parser.skipped:
                    self.logger.warning(f"skipped {self.parser.skipped} Seal records, each with a warning above")
                if len(writer) == 0:
                    # a feed with no usable record is a failed run, so the previous results are not left in
                    # place as if they were current
                    raise RuntimeError("no Seal record could be read from the feeds")
            return self.parser.urls, len(writer)
