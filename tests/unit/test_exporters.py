from __future__ import annotations

import ast
import inspect
from pathlib import Path

import pytest
import yaml

from ip_finder.contracts import (
    ExportBundle,
    ExportLayout,
    ExportMode,
    ExportOptions,
    ExportPolicy,
    HostCategory,
    RuleItem,
    RuleKind,
    SitePolicy,
)
from ip_finder.exporters import (
    ClashExporter,
    KeeneticBatExporter,
    PlainExporter,
    UnknownExporterError,
    UnsupportedLayoutError,
    get_exporter,
    list_exporter_names,
)
from tests.unit.factories import make_bundle, make_rule_item

GOLDEN_DIR = Path(__file__).resolve().parents[1] / "golden" / "exporters"


def _golden(name: str) -> str:
    return (GOLDEN_DIR / name).read_text(encoding="utf-8")


def _split_items() -> tuple[RuleItem, ...]:
    return (
        make_rule_item(RuleKind.DOMAIN, "login.example.com", category=HostCategory.AUTH_CAPTCHA),
        make_rule_item(RuleKind.DOMAIN_SUFFIX, "example.com"),
        make_rule_item(RuleKind.IPV4_CIDR, "93.184.216.0/24"),
        make_rule_item(RuleKind.IPV4_HOST, "93.184.216.34"),
        make_rule_item(RuleKind.IPV6_CIDR, "2606:2800:220::/48"),
        make_rule_item(RuleKind.IPV6_HOST, "2606:2800:220:1:248:1893:25c8:1946"),
    )


def _split_bundle() -> ExportBundle:
    return make_bundle(
        options=ExportOptions(include_bgp_prefixes=True),
        items=_split_items(),
    )


def _combined_bundle() -> ExportBundle:
    return make_bundle(
        options=ExportOptions(
            include_bgp_prefixes=True,
            policy=ExportPolicy.ALL,
            layout=ExportLayout.COMBINED,
        ),
        items=(
            make_rule_item(
                RuleKind.DOMAIN,
                "login.example.com",
                category=HostCategory.AUTH_CAPTCHA,
                action=SitePolicy.DIRECT,
            ),
            make_rule_item(RuleKind.DOMAIN_SUFFIX, "example.com", action=SitePolicy.PROXY),
            make_rule_item(
                RuleKind.IPV4_CIDR,
                "93.184.216.0/24",
                action=SitePolicy.PROXY,
            ),
            make_rule_item(
                RuleKind.IPV4_HOST,
                "93.184.216.34",
                action=SitePolicy.PROXY,
            ),
            make_rule_item(
                RuleKind.IPV6_CIDR,
                "2606:2800:220::/48",
                action=SitePolicy.DIRECT,
            ),
            make_rule_item(
                RuleKind.IPV6_HOST,
                "2606:2800:220:1:248:1893:25c8:1946",
                action=SitePolicy.PROXY,
            ),
        ),
    )


def test_clash_split_golden_and_yaml_valid() -> None:
    result = ClashExporter().render(_split_bundle())

    assert len(result.artifacts) == 1
    artifact = result.artifacts[0]
    assert artifact.relative_name == "rules.yaml"
    assert artifact.content == _golden("clash_split.yaml")
    payload = yaml.safe_load(artifact.content)
    assert payload["payload"][0] == "DOMAIN,login.example.com"
    assert any(line.endswith(",no-resolve") for line in payload["payload"])
    assert result.warnings == ()


def test_clash_combined_golden_actions_and_custom_proxy_group() -> None:
    exporter = ClashExporter()
    result = exporter.render(_combined_bundle())

    assert result.artifacts[0].relative_name == "rules.yaml"
    assert result.artifacts[0].content == _golden("clash_combined.yaml")
    parsed = yaml.safe_load(result.artifacts[0].content)
    assert parsed["rules"][0] == "DOMAIN,login.example.com,DIRECT"
    assert "IP-CIDR,93.184.216.34/32,PROXY,no-resolve" in parsed["rules"]

    custom = exporter.render(_combined_bundle(), proxy_group="VPN")
    assert "DOMAIN-SUFFIX,example.com,VPN" in custom.artifacts[0].content
    assert "DOMAIN-SUFFIX,example.com,PROXY" not in custom.artifacts[0].content

    with pytest.raises(Exception, match="proxy group"):
        exporter.render(_combined_bundle(), proxy_group="bad,group")


def test_clash_empty_bundle_is_valid_yaml() -> None:
    split = ClashExporter().render(
        make_bundle(
            options=ExportOptions(policy=ExportPolicy.DIRECT),
            items=(),
        )
    )
    assert yaml.safe_load(split.artifacts[0].content) == {"payload": []}

    combined = ClashExporter().render(
        make_bundle(
            options=ExportOptions(
                policy=ExportPolicy.ALL,
                layout=ExportLayout.COMBINED,
            ),
            items=(),
        )
    )
    assert yaml.safe_load(combined.artifacts[0].content) == {"rules": []}


def test_keenetic_bat_golden_skips_ipv6_with_warning() -> None:
    result = KeeneticBatExporter().render(_split_bundle())

    artifact = result.artifacts[0]
    assert artifact.relative_name == "routes.bat"
    assert artifact.content == _golden("keenetic.bat")
    assert {warning.rule for warning in result.warnings} == {
        "ipv6_cidr:2606:2800:220::/48",
        "ipv6_host:2606:2800:220:1:248:1893:25c8:1946",
    }
    assert all(warning.code.value == "ipv6_unsupported" for warning in result.warnings)


def test_plain_golden_has_deterministic_lists() -> None:
    result = PlainExporter().render(_split_bundle())

    artifacts = {artifact.relative_name: artifact.content for artifact in result.artifacts}
    assert artifacts == {
        "domains.txt": _golden("domains.txt"),
        "cidrs.txt": _golden("cidrs.txt"),
    }
    assert all("http" not in content and "?" not in content for content in artifacts.values())


# Build a combined bundle with a different policy label for layout rejection tests.
_COMBINED_ALL = ExportOptions(
    policy=ExportPolicy.ALL,
    layout=ExportLayout.COMBINED,
)


def _combined_for_rejection() -> ExportBundle:
    item = make_rule_item(action=SitePolicy.PROXY)
    bundle = make_bundle(options=_COMBINED_ALL, items=(item,))
    assert bundle.mode is ExportMode.ALL
    return bundle


@pytest.mark.parametrize("exporter", [KeeneticBatExporter(), PlainExporter()])
def test_flat_exporters_reject_combined_layout(
    exporter: KeeneticBatExporter | PlainExporter,
) -> None:
    with pytest.raises(UnsupportedLayoutError, match="combined"):
        exporter.render(_combined_for_rejection())


def test_registry_names_and_unknown_exporter() -> None:
    assert list_exporter_names() == ("clash", "keenetic_bat", "plain")
    assert get_exporter("clash").name == "clash"
    assert get_exporter("plain").name == "plain"
    with pytest.raises(UnknownExporterError, match="Unknown export format"):
        get_exporter("wireguard")


def test_exporters_accept_only_bundle_and_proxy_group() -> None:
    for exporter_type in (ClashExporter, KeeneticBatExporter, PlainExporter):
        parameters = list(inspect.signature(exporter_type.render).parameters)
        assert parameters == ["self", "bundle", "proxy_group"]


def test_exporter_modules_import_neither_storage_nor_network() -> None:
    exporters_dir = Path(__file__).resolve().parents[2] / "src" / "ip_finder" / "exporters"
    forbidden = (
        "ip_finder.storage",
        "ip_finder.services",
        "ip_finder.core",
        "ip_finder.cli",
        "ip_finder.reporters",
        "sqlite3",
        "httpx",
        "requests",
        "socket",
        "urllib",
        "playwright",
        "aiohttp",
    )
    checked: set[str] = set()
    for module_path in sorted(exporters_dir.glob("*.py")):
        tree = ast.parse(module_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                modules = [node.module]
            for module_name in modules:
                checked.add(module_name)
                assert not module_name.startswith(forbidden), (
                    f"{module_path.name} imports forbidden module {module_name}"
                )
                if module_name.startswith("ip_finder"):
                    assert module_name.startswith(("ip_finder.contracts", "ip_finder.exporters")), (
                        f"{module_path.name} imports {module_name}"
                    )
    assert "ip_finder.contracts" in checked
