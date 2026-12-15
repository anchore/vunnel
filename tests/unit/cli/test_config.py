from __future__ import annotations

from dataclasses import fields, is_dataclass

import pytest
from pydantic import ValidationError
from vunnel import provider, providers, result
from vunnel.cli import config


def test_minimal_config(helpers):
    cfg_path = helpers.local_dir("test-fixtures/minimal.yaml")
    cfg = config.load(path=cfg_path)
    assert cfg == config.Application(log=config.Log(slim=False, level="TRACE"))


def test_full_config(helpers):
    cfg_path = helpers.local_dir("test-fixtures/full.yaml")
    cfg = config.load(path=cfg_path)

    runtime_cfg = provider.RuntimeConfig(
        result_store=result.StoreStrategy.SQLITE,
        existing_input=provider.InputStatePolicy.KEEP,
        existing_results=provider.ResultStatePolicy.KEEP,
        on_error=provider.OnErrorConfig(
            action=provider.OnErrorAction.SKIP,
            retry_count=9,
            retry_delay=12,
            input=provider.InputStatePolicy.DELETE,
            results=provider.ResultStatePolicy.DELETE,
        ),
    )

    assert cfg == config.Application(
        root="/tmp/all-the-dataz",
        log=config.Log(
            slim=True,
            level="trace",
            show_level=False,
            show_timestamp=True,
        ),
        providers=config.Providers(
            alpine=providers.alpine.Config(
                runtime=runtime_cfg,
                request_timeout=20,
            ),
            amazon=providers.amazon.Config(
                security_advisories={
                    # this is what we added in the config
                    42: "https://alas.aws.amazon.com/AL2/alas-42.rss",
                    # this is the defaults...
                    2: "https://alas.aws.amazon.com/AL2/alas.rss",
                    2022: "https://alas.aws.amazon.com/AL2022/alas.rss",
                    2023: "https://alas.aws.amazon.com/AL2023/alas.rss",
                },
                runtime=runtime_cfg,
                request_timeout=20,
                max_allowed_alas_http_403=33,
            ),
            chainguard=providers.chainguard.Config(
                runtime=runtime_cfg,
                request_timeout=20,
            ),
            debian=providers.debian.Config(
                releases={
                    # this is the defaults...
                    "duke": "15",
                    "forky": "14",
                    "trixie": "13",
                    "bookworm": "12",
                    "bullseye": "11",
                    "buster": "10",
                    "stretch": "9",
                    "jessie": "8",
                    "wheezy": "7",
                    "sid": "unstable",
                    # this is what we added in the config
                    "jinx": 87,
                },
                runtime=runtime_cfg,
                request_timeout=20,
            ),
            epss=providers.epss.Config(
                runtime=runtime_cfg,
                dataset="2025-03-04",
                url_template="https://localhost/epss_scores-{}.csv.gz",
                request_timeout=20,
            ),
            github=providers.github.Config(
                # env: refs are resolved by the provider, not at load time
                token="env:SOMETHING_MADE_UP",
                api_url="https://api.gitlab.com/graphql",
                runtime=runtime_cfg,
                request_timeout=20,
            ),
            kev=providers.kev.Config(
                runtime=runtime_cfg,
                url="https://anchore.com/kev/data.json",
                request_timeout=20,
            ),
            minimos=providers.minimos.Config(
                runtime=runtime_cfg,
                request_timeout=20,
            ),
            nvd=providers.nvd.Config(
                runtime=runtime_cfg,
                request_timeout=20,
                request_retry_count=50,
                overrides_enabled=True,
                overrides_url="https://github.com/anchore/nvd-data-overrides/SOMEWHEREELSE/main.tar.gz",
            ),
            oracle=providers.oracle.Config(
                runtime=runtime_cfg,
                request_timeout=20,
            ),
            rhel=providers.rhel.Config(
                runtime=runtime_cfg,
                request_timeout=20,
                parallelism=7,
                full_sync_interval=22,
                skip_namespaces=["rhel:8"],
            ),
            sles=providers.sles.Config(
                runtime=runtime_cfg,
                request_timeout=20,
                allow_versions=[13],
            ),
            ubuntu=providers.ubuntu.Config(
                runtime=runtime_cfg,
                request_timeout=20,
            ),
            wolfi=providers.wolfi.Config(
                runtime=runtime_cfg,
                request_timeout=20,
            ),
        ),
    )


@pytest.mark.parametrize(
    "common_enabled,provider_enabled,want",
    [
        # default wins if provider is None
        (True, None, True),
        (False, None, False),
        # provider always overrides default
        (True, False, False),
        (False, True, True),
        # if everything agrees, that's the answer
        (True, True, True),
        (False, False, False),
    ],
)
def test_import_results_enabled(common_enabled: bool, provider_enabled: bool | None, want: bool):
    cfg = config.Application(
        providers=config.Providers(
            common=config.CommonProviderConfig(
                import_results=config.ImportResults(
                    enabled=common_enabled,
                )
            ),
            nvd=providers.nvd.Config(
                runtime=provider.RuntimeConfig(
                    import_results_enabled=provider_enabled,
                )
            ),
        )
    )
    assert cfg.providers.nvd.runtime.import_results_enabled == want


@pytest.mark.parametrize(
    "common_path,provider_path,want",
    [
        ("default_value", None, "default_value"),
        ("default_value", "specific_value", "specific_value"),
        ("default_value", "", "default_value"),
        ("default_value", "/", "/"),
    ],
)
def test_import_results_path(common_path: str, provider_path: str | None, want: str):
    cfg = config.Application(
        providers=config.Providers(
            common=config.CommonProviderConfig(
                import_results=config.ImportResults(
                    path=common_path,
                )
            ),
            nvd=providers.nvd.Config(
                runtime=provider.RuntimeConfig(
                    import_results_path=provider_path,
                )
            ),
        )
    )
    assert cfg.providers.nvd.runtime.import_results_path == want


@pytest.mark.parametrize(
    "common_host,provider_host,want",
    [
        ("default-host", None, "default-host"),
        ("default-host", "specific-host", "specific-host"),
        ("default-host", "", "default-host"),  # TODO: should this be "default-host"?
    ],
)
def test_import_results_host(common_host: str, provider_host: str | None, want: str):
    cfg = config.Application(
        providers=config.Providers(
            common=config.CommonProviderConfig(
                import_results=config.ImportResults(
                    host=common_host,
                )
            ),
            nvd=providers.nvd.Config(
                runtime=provider.RuntimeConfig(
                    import_results_host=provider_host,
                )
            ),
        )
    )
    assert cfg.providers.nvd.runtime.import_results_host == want


def test_env_vars_override_yaml_config(helpers, monkeypatch):
    # this tests the 12-factor config precedence: env vars should win over YAML
    cfg_path = helpers.local_dir("test-fixtures/minimal.yaml")

    # the YAML file has log.level = "trace", we override via env var
    monkeypatch.setenv("VUNNEL_LOG_LEVEL", "WARNING")
    monkeypatch.setenv("VUNNEL_ROOT", "/env/override/path")
    monkeypatch.setenv("VUNNEL_LOG_SLIM", "true")

    cfg = config.load(path=cfg_path)

    # env vars should take precedence
    assert cfg.log.level == "WARNING"
    assert cfg.root == "/env/override/path"
    assert cfg.log.slim is True


def _write(tmp_path, content: str) -> str:
    p = tmp_path / "vunnel.yaml"
    p.write_text(content)
    return str(p)


def test_partial_nested_yaml_keeps_provider_defaults(tmp_path):
    # only on_error is set, so the rest of nvd's runtime must keep nvd's own defaults (not RuntimeConfig's)
    path = _write(tmp_path, "providers:\n  nvd:\n    runtime:\n      on_error:\n        retry_count: 7\n")
    cfg = config.load(path=path)

    assert cfg.providers.nvd.runtime.on_error.retry_count == 7
    assert cfg.providers.nvd.runtime.result_store == result.StoreStrategy.SQLITE
    assert cfg.providers.nvd.runtime.existing_results == result.ResultStatePolicy.KEEP


def test_partial_dict_yaml_merges_with_defaults(tmp_path):
    path = _write(tmp_path, "providers:\n  amazon:\n    security_advisories:\n      42: https://example.com/42.rss\n")
    cfg = config.load(path=path)

    assert cfg.providers.amazon.security_advisories["42"] == "https://example.com/42.rss"
    assert cfg.providers.amazon.security_advisories["2023"] == providers.amazon.Config().security_advisories["2023"]


def test_common_import_results_from_yaml_propagates(tmp_path):
    path = _write(
        tmp_path,
        "providers:\n  common:\n    user_agent: my-agent\n    import_results:\n      enabled: true\n      host: https://example.com\n",
    )
    cfg = config.load(path=path)

    assert cfg.providers.nvd.runtime.import_results_enabled is True
    assert cfg.providers.nvd.runtime.import_results_host == "https://example.com"
    assert cfg.providers.nvd.runtime.user_agent == "my-agent"


def test_common_import_results_from_env_propagates(monkeypatch):
    monkeypatch.setenv("VUNNEL_PROVIDERS_COMMON_IMPORT_RESULTS_ENABLED", "true")
    monkeypatch.setenv("VUNNEL_PROVIDERS_COMMON_IMPORT_RESULTS_SKIP_NEWER_ARCHIVE_CHECK", "true")
    monkeypatch.setenv("VUNNEL_PROVIDERS_NVD_RUNTIME_SKIP_NEWER_ARCHIVE_CHECK", "false")
    cfg = config.load(path="/does/not/exist.yaml")

    assert cfg.providers.alpine.runtime.import_results_enabled is True
    assert cfg.providers.alpine.runtime.skip_newer_archive_check is True
    # a provider's own value wins over common
    assert cfg.providers.nvd.runtime.skip_newer_archive_check is False


def test_unknown_yaml_key_is_ignored(tmp_path):
    # grype-db's .vunnel.yaml still sets ubuntu.max_workers, which no longer exists
    path = _write(tmp_path, "providers:\n  ubuntu:\n    max_workers: 4\n    request_timeout: 9\n")
    cfg = config.load(path=path)

    assert cfg.providers.ubuntu.request_timeout == 9
    assert not hasattr(cfg.providers.ubuntu, "max_workers")


def test_nested_env_var_beats_yaml(tmp_path, monkeypatch):
    path = _write(tmp_path, "providers:\n  nvd:\n    request_timeout: 20\n    request_retry_count: 50\n")
    monkeypatch.setenv("VUNNEL_PROVIDERS_NVD_REQUEST_TIMEOUT", "30")
    monkeypatch.setenv("VUNNEL_PROVIDERS_NVD_RUNTIME_ON_ERROR_RETRY_COUNT", "8")
    cfg = config.load(path=path)

    assert cfg.providers.nvd.request_timeout == 30
    assert cfg.providers.nvd.request_retry_count == 50
    assert cfg.providers.nvd.runtime.on_error.retry_count == 8
    assert cfg.providers.nvd.runtime.result_store == result.StoreStrategy.SQLITE


def test_invalid_bool_env_value_errors(monkeypatch):
    monkeypatch.setenv("VUNNEL_PROVIDERS_NVD_OVERRIDES_ENABLED", "nope")

    with pytest.raises(ValidationError, match="providers.nvd.overrides_enabled") as err:
        config.load(path="/does/not/exist.yaml")
    # the rejected value is not echoed (it could be a secret)
    assert "nope" not in str(err.value)


def test_float_for_int_yaml_value_errors(tmp_path):
    path = _write(tmp_path, "providers:\n  nvd:\n    request_timeout: 1.5\n")

    with pytest.raises(ValidationError, match="providers.nvd.request_timeout"):
        config.load(path=path)


@pytest.mark.parametrize("value", ["2.5", "'2.5'", "abc"])
def test_bad_csaf_parallelism_yaml_value_errors(tmp_path, value):
    path = _write(tmp_path, f"providers:\n  rhel:\n    csaf_parallelism: {value}\n")

    with pytest.raises(ValidationError, match="providers.rhel.csaf_parallelism"):
        config.load(path=path)


@pytest.mark.parametrize(("value", "expected"), [("8", 8), ("'16'", "16"), ("2.5x", "2.5x"), ("auto", "auto")])
def test_csaf_parallelism_yaml_values_load(tmp_path, value, expected):
    path = _write(tmp_path, f"providers:\n  rhel:\n    csaf_parallelism: {value}\n")

    assert config.load(path=path).providers.rhel.csaf_parallelism == expected


def test_no_path_ignores_local_yaml(tmp_path, monkeypatch):
    # only load() reads yaml, a bare Application() must not pick up a stray .vunnel.yaml from cwd
    (tmp_path / ".vunnel.yaml").write_text("root: /from/yaml\n")
    monkeypatch.chdir(tmp_path)

    assert config.load().root == "/from/yaml"
    assert config.Application().root == "./data"


def test_every_provider_is_configurable():
    assert set(config.Providers.provider_names()) == {n.replace("-", "_") for n in providers.names()}


def test_double_underscore_env_is_not_read(monkeypatch):
    # only main's single "_" names are config; "__" was never a released form
    monkeypatch.setenv("VUNNEL_PROVIDERS__NVD__REQUEST_TIMEOUT", "5")
    cfg = config.load(path="/does/not/exist.yaml")

    assert cfg.providers.nvd.request_timeout == providers.nvd.Config().request_timeout


def test_env_var_names_are_unique():
    # names are joined with "_", which field names also contain, so two paths could collide on one env var
    def walk(prefix, items):
        for name, value in items:
            env_name = f"{prefix}_{name}".upper()
            if is_dataclass(value):
                yield from walk(env_name, ((f.name, getattr(value, f.name)) for f in fields(value)))
            elif not isinstance(value, (list, dict)):
                yield env_name

    names = list(walk("VUNNEL", ((n, i.default) for n, i in config.Application.model_fields.items())))
    dupes = {n for n in names if names.count(n) > 1}

    assert not dupes
