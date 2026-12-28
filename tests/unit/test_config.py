"""Tests for TOML configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

import ip_finder.config as config_module
from ip_finder.config import (
    CONFIG_SCHEMA_VERSION,
    AppConfig,
    AsnSettings,
    ConfigError,
    DnsSettings,
    DohEndpoint,
    default_config_path,
    load_config,
    load_config_file,
)
from ip_finder.contracts import CaptureOptions, ProxyConfig

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _write(tmp_path: Path, text: str, name: str = "config.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_default_config_values() -> None:
    config = AppConfig()

    assert config.schema_version == CONFIG_SCHEMA_VERSION == 1
    assert config.proxy is None
    assert config.capture == CaptureOptions()
    assert config.dns.system_fallback is True
    assert config.dns.timeout_s == 5.0
    assert [endpoint.name for endpoint in config.dns.doh_endpoints] == ["cloudflare", "google"]
    assert [endpoint.url for endpoint in config.dns.doh_endpoints] == [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query",
    ]
    assert [endpoint.format for endpoint in config.dns.doh_endpoints] == ["json", "json"]
    assert config.asn.success_ttl_days == 30
    assert config.asn.error_ttl_hours == 1.0
    assert config.asn.timeout_s == 5.0
    assert config.asn.ripestat_url == "https://stat.ripe.net/data/prefix-overview/data.json"
    assert config.export.clash_proxy_group == "PROXY"
    assert config.rulesets_dir is None


def test_default_config_path_targets_user_config_file() -> None:
    path = default_config_path()

    assert path.name == "config.toml"
    assert path.parent.name == "ip-finder"


def test_example_config_matches_defaults() -> None:
    config = load_config_file(PROJECT_ROOT / "examples" / "config.toml")

    assert config == AppConfig()


def test_load_config_uses_default_path_only_when_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "missing" / "config.toml"
    monkeypatch.setattr(config_module, "default_config_path", lambda: missing)
    assert load_config() == AppConfig()

    default_file = _write(tmp_path, "[capture]\nscroll_steps = 0\n")
    monkeypatch.setattr(config_module, "default_config_path", lambda: default_file)
    assert load_config().capture.scroll_steps == 0

    explicit_file = _write(tmp_path, "[capture]\nscroll_steps = 3\n", name="explicit.toml")
    assert load_config(explicit_file).capture.scroll_steps == 3
    assert load_config(str(explicit_file)).capture.scroll_steps == 3


def test_load_config_file_accepts_utf8_bom(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_bytes(b"\xef\xbb\xbf" + b"[capture]\nscroll_steps = 2\n")

    config = load_config_file(path)

    assert config.capture.scroll_steps == 2


def test_load_config_file_read_errors(tmp_path: Path) -> None:
    missing = tmp_path / "missing.toml"
    with pytest.raises(ConfigError, match="Cannot read config file"):
        load_config_file(missing)

    invalid_toml = _write(tmp_path, "not = [valid", name="invalid.toml")
    with pytest.raises(ConfigError, match="Invalid TOML"):
        load_config_file(invalid_toml)

    invalid_utf8 = tmp_path / "invalid-utf8.toml"
    invalid_utf8.write_bytes(b"\xff\xfe\x00\x00")
    with pytest.raises(ConfigError, match="not valid UTF-8"):
        load_config_file(invalid_utf8)


def test_load_config_file_reports_all_validation_errors(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "[capture]\nscroll_steps = -1\n[asn]\nsuccess_ttl_days = 4000\n",
    )

    with pytest.raises(ConfigError) as exc_info:
        load_config_file(path)

    message = str(exc_info.value)
    assert str(path) in message
    assert "capture.scroll_steps" in message
    assert "asn.success_ttl_days" in message
    assert "; " in message


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("unknown_key = 1\n", "Extra inputs are not permitted"),
        ("schema_version = 2\n", "schema_version"),
        ("[capture]\nnavigation_timeout_s = 0\n", "capture.navigation_timeout_s"),
        ("rulesets_dir = '   '\n", "rulesets_dir must not be blank"),
        ("[dns]\ntimeout_s = 0\n", "dns.timeout_s"),
        ("[asn]\nerror_ttl_hours = -1\n", "asn.error_ttl_hours"),
    ],
)
def test_load_config_file_rejects_invalid_schema(tmp_path: Path, text: str, expected: str) -> None:
    path = _write(tmp_path, text)

    with pytest.raises(ConfigError, match=expected):
        load_config_file(path)


def test_relative_rulesets_dir_is_resolved_from_config_location(tmp_path: Path) -> None:
    config_dir = tmp_path / "configs"
    config_dir.mkdir()
    path = _write(config_dir, "rulesets_dir = '../my-rules'\n")

    config = load_config_file(path)

    assert config.rulesets_dir == (config_dir / "../my-rules").resolve()


def test_absolute_rulesets_dir_is_kept(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    path = _write(tmp_path, f"rulesets_dir = '{rules_dir.as_posix()}'\n")

    config = load_config_file(path)

    assert config.rulesets_dir == rules_dir


def test_proxy_requires_disabling_dns_fallback(tmp_path: Path) -> None:
    proxy_only = _write(
        tmp_path,
        "[proxy]\nserver = 'socks5://127.0.0.1:1080'\n",
        name="proxy-only.toml",
    )
    with pytest.raises(ConfigError, match="dns.system_fallback must be false"):
        load_config_file(proxy_only)

    explicit_true = _write(
        tmp_path,
        ("[proxy]\nserver = 'socks5://127.0.0.1:1080'\n[dns]\nsystem_fallback = true\n"),
        name="proxy-fallback.toml",
    )
    with pytest.raises(ConfigError, match="dns.system_fallback must be false"):
        load_config_file(explicit_true)

    valid = _write(
        tmp_path,
        (
            "[proxy]\nserver = 'socks5://127.0.0.1:1080'\nusername = 'user'\n"
            "password = 's3cret'\n"
            "[dns]\nsystem_fallback = false\n"
        ),
        name="proxy-valid.toml",
    )
    config = load_config_file(valid)
    assert config.proxy is not None
    assert config.proxy.server == "socks5://127.0.0.1:1080"
    assert config.proxy.password is not None
    assert config.proxy.password.get_secret_value() == "s3cret"
    assert config.dns.system_fallback is False
    assert "s3cret" not in config.model_dump_json()
    assert '"password":"**********"' in config.model_dump_json()

    with pytest.raises(ConfigError, match="scheme must be http, https or socks5"):
        load_config_file(
            _write(
                tmp_path,
                ("[proxy]\nserver = 'ftp://127.0.0.1:21'\n[dns]\nsystem_fallback = false\n"),
                name="proxy-bad.toml",
            )
        )


def test_app_config_enforces_proxy_dns_policy_directly() -> None:
    proxy = ProxyConfig(server="http://127.0.0.1:3128")
    with pytest.raises(ValidationError, match="dns.system_fallback must be false"):
        AppConfig(proxy=proxy)

    valid = AppConfig(proxy=proxy, dns=DnsSettings(system_fallback=False))
    assert valid.proxy == proxy


def test_dns_settings_validation() -> None:
    with pytest.raises(ValidationError):
        DnsSettings(doh_endpoints=())

    with pytest.raises(ValidationError, match="DoH endpoint names must be unique"):
        DnsSettings(
            doh_endpoints=(
                DohEndpoint(name="same", url="https://one.example.com/dns-query"),
                DohEndpoint(name="same", url="https://two.example.com/dns-query"),
            )
        )

    with pytest.raises(ValidationError, match="DoH endpoint URLs must be unique"):
        DnsSettings(
            doh_endpoints=(
                DohEndpoint(name="one", url="https://same.example.com/dns-query"),
                DohEndpoint(name="two", url="https://same.example.com/dns-query"),
            )
        )

    with pytest.raises(ValidationError, match="must use https"):
        DohEndpoint(name="plain", url="http://dns.example.com/dns-query")

    with pytest.raises(ValidationError):
        DohEndpoint(name="Bad Name", url="https://dns.example.com/dns-query")

    assert DohEndpoint(name="json", url="https://dns.example.com/dns-query").format == "json"
    assert (
        DohEndpoint(name="wire", url="https://dns.example.com/dns-query", format="wire").format
        == "wire"
    )
    with pytest.raises(ValidationError):
        DohEndpoint.model_validate(
            {
                "name": "bad",
                "url": "https://dns.example.com/dns-query",
                "format": "grpc",
            }
        )

    for timeout in (0, 60.1):
        with pytest.raises(ValidationError):
            DnsSettings(timeout_s=timeout)


def test_load_config_file_reads_doh_endpoint_format(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        (
            "[dns]\n"
            "system_fallback = false\n"
            "[[dns.doh_endpoints]]\n"
            'name = "wire"\n'
            'url = "https://dns.example.com/dns-query"\n'
            'format = "wire"\n'
        ),
    )

    config = load_config_file(path)

    assert config.dns.doh_endpoints == (
        DohEndpoint(
            name="wire",
            url="https://dns.example.com/dns-query",
            format="wire",
        ),
    )


def test_asn_settings_validation() -> None:
    with pytest.raises(ValidationError):
        AsnSettings(success_ttl_days=-1)
    with pytest.raises(ValidationError):
        AsnSettings(success_ttl_days=3651)
    with pytest.raises(ValidationError):
        AsnSettings(error_ttl_hours=-0.1)
    with pytest.raises(ValidationError):
        AsnSettings(error_ttl_hours=8760.1)
    with pytest.raises(ValidationError):
        AsnSettings(timeout_s=0)
    with pytest.raises(ValidationError):
        AsnSettings(timeout_s=61)
    with pytest.raises(ValidationError, match="must use https"):
        AsnSettings(ripestat_url="http://stat.ripe.net/data/prefix-overview/data.json")


def test_export_settings_validation(tmp_path: Path) -> None:
    from ip_finder.config import ExportSettings

    assert ExportSettings().clash_proxy_group == "PROXY"
    for value in ("", "  PROXY", "bad,group", "bad\ngroup"):
        with pytest.raises(ValidationError):
            ExportSettings(clash_proxy_group=value)

    path = _write(tmp_path, '[export]\nclash_proxy_group = "VPN"\n')
    assert load_config_file(path).export.clash_proxy_group == "VPN"
