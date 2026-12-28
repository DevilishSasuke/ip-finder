"""TOML configuration loading and validation."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Final, Literal

from platformdirs import user_config_path
from pydantic import Field, ValidationError, field_validator, model_validator

from ip_finder.contracts import CaptureOptions, ContractModel, HttpsUrl, ProxyConfig, RuleId

CONFIG_SCHEMA_VERSION: Final[Literal[1]] = 1


class ConfigError(Exception):
    """Raised when a configuration file cannot be read or validated."""


class DohEndpoint(ContractModel):
    name: RuleId
    url: HttpsUrl
    format: Literal["json", "wire"] = "json"


DEFAULT_DOH_ENDPOINTS: tuple[DohEndpoint, ...] = (
    DohEndpoint(name="cloudflare", url="https://cloudflare-dns.com/dns-query"),
    DohEndpoint(name="google", url="https://dns.google/dns-query"),
)


class DnsSettings(ContractModel):
    doh_endpoints: tuple[DohEndpoint, ...] = Field(default=DEFAULT_DOH_ENDPOINTS, min_length=1)
    system_fallback: bool = True
    timeout_s: float = Field(default=5.0, gt=0, le=60)

    @model_validator(mode="after")
    def _check_endpoints(self) -> DnsSettings:
        names = [endpoint.name for endpoint in self.doh_endpoints]
        urls = [endpoint.url for endpoint in self.doh_endpoints]
        if len(set(names)) != len(names):
            raise ValueError("DoH endpoint names must be unique")
        if len(set(urls)) != len(urls):
            raise ValueError("DoH endpoint URLs must be unique")
        return self


class AsnSettings(ContractModel):
    success_ttl_days: int = Field(default=30, ge=0, le=3650)
    error_ttl_hours: float = Field(default=1.0, ge=0, le=8760)
    timeout_s: float = Field(default=5.0, gt=0, le=60)
    ripestat_url: HttpsUrl = "https://stat.ripe.net/data/prefix-overview/data.json"


class ExportSettings(ContractModel):
    clash_proxy_group: str = "PROXY"

    @field_validator("clash_proxy_group")
    @classmethod
    def _validate_clash_proxy_group(cls, value: str) -> str:
        if not value or value != value.strip():
            raise ValueError("clash_proxy_group must be non-empty and trimmed")
        if any(char in value for char in ",\r\n"):
            raise ValueError("clash_proxy_group must not contain commas or newlines")
        return value


class AppConfig(ContractModel):
    schema_version: Literal[1] = CONFIG_SCHEMA_VERSION
    proxy: ProxyConfig | None = None
    capture: CaptureOptions = Field(default_factory=CaptureOptions)
    dns: DnsSettings = Field(default_factory=DnsSettings)
    asn: AsnSettings = Field(default_factory=AsnSettings)
    export: ExportSettings = Field(default_factory=ExportSettings)
    rulesets_dir: Path | None = None

    @field_validator("rulesets_dir", mode="before")
    @classmethod
    def _reject_blank_rulesets_dir(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            raise ValueError("rulesets_dir must not be blank")
        return value

    @model_validator(mode="after")
    def _check_proxy_dns_policy(self) -> AppConfig:
        if self.proxy is not None and self.dns.system_fallback:
            raise ValueError(
                "dns.system_fallback must be false when a proxy is configured "
                "to prevent DNS leaks outside the proxy"
            )
        return self


def default_config_path() -> Path:
    """Return the per-user configuration path used when --config is omitted."""
    return Path(user_config_path("ip-finder", appauthor=False)) / "config.toml"


def _format_validation_error(exc: ValidationError) -> str:
    parts: list[str] = []
    for error in exc.errors(include_url=False, include_input=False, include_context=False):
        location = ".".join(str(part) for part in error["loc"]) or "<root>"
        parts.append(f"{location}: {error['msg']}")
    return "; ".join(parts)


def load_config_file(path: str | Path) -> AppConfig:
    """Read and validate a TOML config file, resolving relative rulesets_dir."""
    config_path = Path(path)
    try:
        raw = config_path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"Cannot read config file {config_path}: {exc}") from exc
    try:
        data = tomllib.loads(raw.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Config file {config_path} is not valid UTF-8: {exc}") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {config_path}: {exc}") from exc
    try:
        config = AppConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(
            f"Invalid config in {config_path}: {_format_validation_error(exc)}"
        ) from exc
    if config.rulesets_dir is not None and not config.rulesets_dir.is_absolute():
        resolved = (config_path.parent / config.rulesets_dir).resolve()
        config = config.model_copy(update={"rulesets_dir": resolved})
    return config


def load_config(path: str | Path | None = None) -> AppConfig:
    """Load an explicit config, or the default user config if it exists."""
    if path is not None:
        return load_config_file(path)
    default_path = default_config_path()
    if default_path.is_file():
        return load_config_file(default_path)
    return AppConfig()
