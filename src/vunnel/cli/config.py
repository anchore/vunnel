from __future__ import annotations

import logging
import os
from contextvars import ContextVar
from dataclasses import dataclass, field, fields, is_dataclass
from typing import TYPE_CHECKING, Any

from pydantic import model_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict, YamlConfigSettingsSource

from vunnel import provider, providers

if TYPE_CHECKING:
    from collections.abc import Generator, Iterable

logger = logging.getLogger(__name__)

# the yaml path for the current load() call. Only load() sets it, so a bare Application() never reads a yaml file.
_config_path: ContextVar[str | None] = ContextVar("vunnel_config_path", default=None)


@dataclass
class ImportResults:
    """
    These are the defaults for all providers. Corresponding
    fields on specific providers override these values.

    If a path is "" or None, path will be set to "providers/{provider_name}/listing.json".
    If an empty path is needed, specify "/".
    """

    __default_path__ = "providers/{provider_name}/listing.json"
    host: str = ""
    path: str = __default_path__
    enabled: bool = False
    skip_newer_archive_check: bool = False

    def __post_init__(self) -> None:
        if not self.path:
            self.path = self.__default_path__


@dataclass
class CommonProviderConfig:
    import_results: ImportResults = field(default_factory=ImportResults)
    user_agent: str | None = None


@dataclass
class Providers:
    alma: providers.alma.Config = field(default_factory=providers.alma.Config)
    alpine: providers.alpine.Config = field(default_factory=providers.alpine.Config)
    amazon: providers.amazon.Config = field(default_factory=providers.amazon.Config)
    arch: providers.arch.Config = field(default_factory=providers.arch.Config)
    bitnami: providers.bitnami.Config = field(default_factory=providers.bitnami.Config)
    chainguard: providers.chainguard.Config = field(default_factory=providers.chainguard.Config)
    chainguard_libraries: providers.chainguard_libraries.Config = field(default_factory=providers.chainguard_libraries.Config)
    cve5: providers.cve5.Config = field(default_factory=providers.cve5.Config)
    debian: providers.debian.Config = field(default_factory=providers.debian.Config)
    dhi: providers.dhi.Config = field(default_factory=providers.dhi.Config)
    echo: providers.echo.Config = field(default_factory=providers.echo.Config)
    eol: providers.eol.Config = field(default_factory=providers.eol.Config)
    epss: providers.epss.Config = field(default_factory=providers.epss.Config)
    fedora: providers.fedora.Config = field(default_factory=providers.fedora.Config)
    github: providers.github.Config = field(default_factory=providers.github.Config)
    govulndb: providers.govulndb.Config = field(default_factory=providers.govulndb.Config)
    hummingbird: providers.hummingbird.Config = field(default_factory=providers.hummingbird.Config)
    kev: providers.kev.Config = field(default_factory=providers.kev.Config)
    lightwell: providers.lightwell.Config = field(default_factory=providers.lightwell.Config)
    mariner: providers.mariner.Config = field(default_factory=providers.mariner.Config)
    minimos: providers.minimos.Config = field(default_factory=providers.minimos.Config)
    nvd: providers.nvd.Config = field(default_factory=providers.nvd.Config)
    oracle: providers.oracle.Config = field(default_factory=providers.oracle.Config)
    photon: providers.photon.Config = field(default_factory=providers.photon.Config)
    rapidfort: providers.rapidfort.Config = field(default_factory=providers.rapidfort.Config)
    rhel: providers.rhel.Config = field(default_factory=providers.rhel.Config)
    rocky: providers.rocky.Config = field(default_factory=providers.rocky.Config)
    secureos: providers.secureos.Config = field(default_factory=providers.secureos.Config)
    sles: providers.sles.Config = field(default_factory=providers.sles.Config)
    ubuntu: providers.ubuntu.Config = field(default_factory=providers.ubuntu.Config)
    wolfi: providers.wolfi.Config = field(default_factory=providers.wolfi.Config)

    common: CommonProviderConfig = field(default_factory=CommonProviderConfig)

    def get(self, name: str) -> Any | None:
        for candidate in self.provider_names():
            if self._normalize_name(candidate) == self._normalize_name(name):
                return getattr(self, candidate)
        return None

    @staticmethod
    def provider_names() -> Generator[str]:
        for f in fields(Providers):
            if f.name == "common":
                continue
            yield f.name

    @staticmethod
    def _normalize_name(name: str) -> str:
        return name.lower().replace("-", "_")


@dataclass
class Log:
    slim: bool = False
    level: str = "INFO"
    show_timestamp: bool = False
    show_level: bool = True

    def __post_init__(self) -> None:
        self.level = self.level.upper()


class Application(BaseSettings):
    """
    Values come from (highest precedence first): init kwargs, VUNNEL_* env vars, the yaml file passed to load(),
    then defaults. Env var names are VUNNEL_ + the field path joined with "_", for example VUNNEL_LOG_LEVEL or
    VUNNEL_PROVIDERS_NVD_RUNTIME_ON_ERROR_RETRY_COUNT. Lists and dicts can't be set from env.
    """

    model_config = SettingsConfigDict(
        # unknown keys are ignored (e.g. grype-db's .vunnel.yaml still sets providers.ubuntu.max_workers)
        extra="ignore",
        # yaml numbers in str fields (e.g. allow_versions: [13]) stay valid
        coerce_numbers_to_str=True,
        # yaml and env are deep-merged onto the full default tree, so a partial nvd.runtime keeps nvd's own defaults
        nested_model_default_partial_update=True,
        # a validation error names the field but not its value, which may be a secret
        hide_input_in_errors=True,
    )

    root: str = "./data"
    log: Log = Log()
    # an instance, not a factory: nested_model_default_partial_update only reads field defaults
    providers: Providers = Providers()

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,  # noqa: ARG003
        dotenv_settings: PydanticBaseSettingsSource,  # noqa: ARG003
        file_secret_settings: PydanticBaseSettingsSource,  # noqa: ARG003
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # no dotenv or secrets dir: only kwargs, VUNNEL_* env and the yaml file
        return init_settings, _EnvSource(settings_cls), YamlConfigSettingsSource(settings_cls, yaml_file=_config_path.get())

    @model_validator(mode="after")
    def _propagate_common(self) -> Application:
        # this runs after every source is merged. Doing it while the default Providers() is built would bake the
        # common defaults into every runtime and hide common.* values from yaml or env.
        common = self.providers.common
        for name in self.providers.provider_names():
            runtime_cfg = getattr(getattr(self.providers, name), "runtime", None)
            if not isinstance(runtime_cfg, provider.RuntimeConfig):
                continue
            if runtime_cfg.import_results_enabled is None:
                runtime_cfg.import_results_enabled = common.import_results.enabled
            if not runtime_cfg.import_results_host:
                runtime_cfg.import_results_host = common.import_results.host
            if not runtime_cfg.import_results_path:
                runtime_cfg.import_results_path = common.import_results.path
            if runtime_cfg.skip_newer_archive_check is None:
                runtime_cfg.skip_newer_archive_check = common.import_results.skip_newer_archive_check
            if runtime_cfg.user_agent is None:
                runtime_cfg.user_agent = common.user_agent
        return self


class _EnvSource(PydanticBaseSettingsSource):
    """
    Reads VUNNEL_ + the field path joined with "_" (VUNNEL_PROVIDERS_NVD_REQUEST_TIMEOUT). pydantic-settings can't
    split these names itself since field names contain "_" too, so the names are derived from the default config
    tree instead, the same way vunnel did before pydantic-settings.
    """

    def get_field_value(self, field: Any, field_name: str) -> tuple[Any, str, bool]:
        # unused: __call__ builds the whole tree
        return None, field_name, False

    def __call__(self) -> dict[str, Any]:
        return _env_values("VUNNEL", ((name, info.default) for name, info in self.settings_cls.model_fields.items()))


def _env_values(prefix: str, items: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in items:
        env_name = f"{prefix}_{name}".upper()
        if is_dataclass(value):
            nested = _env_values(env_name, ((f.name, getattr(value, f.name)) for f in fields(value)))
            if nested:
                out[name] = nested
        elif not isinstance(value, (list, dict)) and env_name in os.environ:
            out[name] = os.environ[env_name]
    return out


def load(path: str = ".vunnel.yaml") -> Application:
    # a missing or empty file means defaults (plus env)
    token = _config_path.set(path)
    try:
        return Application()
    finally:
        _config_path.reset(token)
