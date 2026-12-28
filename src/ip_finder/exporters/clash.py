"""Clash rule-provider (split) and action-bearing rules (combined) renderer."""

from __future__ import annotations

from ip_finder.contracts import (
    ExportArtifact,
    ExportBundle,
    ExportLayout,
    ExportWarning,
    RuleItem,
    RuleKind,
    SitePolicy,
)
from ip_finder.exporters.protocol import ExporterError, ExportRenderResult


def _classical_rule(item: RuleItem) -> str:
    match item.kind:
        case RuleKind.DOMAIN_SUFFIX:
            return f"DOMAIN-SUFFIX,{item.value}"
        case RuleKind.DOMAIN:
            return f"DOMAIN,{item.value}"
        case RuleKind.IPV4_HOST:
            return f"IP-CIDR,{item.value}/32,no-resolve"
        case RuleKind.IPV6_HOST:
            return f"IP-CIDR6,{item.value}/128,no-resolve"
        case RuleKind.IPV4_CIDR:
            return f"IP-CIDR,{item.value},no-resolve"
        case RuleKind.IPV6_CIDR:
            return f"IP-CIDR6,{item.value},no-resolve"


def _action_target(action: SitePolicy | None, proxy_group: str) -> str:
    if action is SitePolicy.PROXY:
        return proxy_group
    if action is SitePolicy.DIRECT:
        return "DIRECT"
    raise ExporterError("combined Clash rules require an action on every rule")


def _combined_rule(item: RuleItem, proxy_group: str) -> str:
    target = _action_target(item.action, proxy_group)
    match item.kind:
        case RuleKind.DOMAIN_SUFFIX:
            return f"DOMAIN-SUFFIX,{item.value},{target}"
        case RuleKind.DOMAIN:
            return f"DOMAIN,{item.value},{target}"
        case RuleKind.IPV4_HOST:
            return f"IP-CIDR,{item.value}/32,{target},no-resolve"
        case RuleKind.IPV6_HOST:
            return f"IP-CIDR6,{item.value}/128,{target},no-resolve"
        case RuleKind.IPV4_CIDR:
            return f"IP-CIDR,{item.value},{target},no-resolve"
        case RuleKind.IPV6_CIDR:
            return f"IP-CIDR6,{item.value},{target},no-resolve"


def _validate_proxy_group(value: str) -> str:
    if not value or value != value.strip() or any(char in value for char in ",\r\n"):
        raise ExporterError(
            "Clash proxy group must be non-empty, trimmed and contain no comma or newline"
        )
    return value


class ClashExporter:
    """Render Clash classical rule-provider YAML or combined action rules."""

    name = "clash"
    supports_combined = True

    def render(
        self,
        bundle: ExportBundle,
        *,
        proxy_group: str = "PROXY",
    ) -> ExportRenderResult:
        group = _validate_proxy_group(proxy_group)
        items = sorted(bundle.items, key=lambda item: item.key)
        if bundle.options.layout is ExportLayout.COMBINED:
            rules = [_combined_rule(item, group) for item in items]
            if rules:
                content = "rules:\n" + "\n".join(f"  - {rule}" for rule in rules) + "\n"
            else:
                content = "rules: []\n"
        else:
            rules = [_classical_rule(item) for item in items]
            if rules:
                content = "payload:\n" + "\n".join(f"  - {rule}" for rule in rules) + "\n"
            else:
                content = "payload: []\n"
        artifact = ExportArtifact(relative_name="rules.yaml", content=content)
        warnings: tuple[ExportWarning, ...] = ()
        return ExportRenderResult(artifacts=(artifact,), warnings=warnings)
