"""Keenetic IPv4 BAT exporter."""

from __future__ import annotations

import ipaddress

from ip_finder.contracts import (
    ExportArtifact,
    ExportBundle,
    ExportLayout,
    ExportWarning,
    ExportWarningCode,
    RuleItem,
    RuleKind,
)
from ip_finder.exporters.protocol import (
    ExportRenderResult,
    UnsupportedLayoutError,
)


def _ipv4_rule(item: RuleItem) -> str | None:
    if item.kind is RuleKind.IPV4_HOST:
        network = ipaddress.IPv4Network(f"{item.value}/32")
    elif item.kind is RuleKind.IPV4_CIDR:
        network = ipaddress.IPv4Network(item.value)
    else:
        return None
    return f"route ADD {network.network_address} MASK {network.netmask} 0.0.0.0"


class KeeneticBatExporter:
    """Render IPv4 Keenetic route commands; IPv6 rules are skipped with a warning."""

    name = "keenetic_bat"
    supports_combined = False

    def render(
        self,
        bundle: ExportBundle,
        *,
        proxy_group: str = "PROXY",
    ) -> ExportRenderResult:
        del proxy_group
        if bundle.options.layout is ExportLayout.COMBINED:
            raise UnsupportedLayoutError(
                "combined layout is not supported by keenetic_bat exporter"
            )
        items = sorted(bundle.items, key=lambda item: item.key)
        lines: list[str] = []
        warnings: list[ExportWarning] = []
        for item in items:
            line = _ipv4_rule(item)
            if line is not None:
                lines.append(line)
                continue
            if item.kind in {RuleKind.IPV6_HOST, RuleKind.IPV6_CIDR}:
                warnings.append(
                    ExportWarning(
                        code=ExportWarningCode.IPV6_UNSUPPORTED,
                        message=(
                            f"IPv6 rule {item.key} is not supported by Keenetic BAT and was skipped"
                        ),
                        rule=item.key,
                    )
                )
        content = "".join(f"{line}\n" for line in lines)
        artifact = ExportArtifact(relative_name="routes.bat", content=content)
        return ExportRenderResult(artifacts=(artifact,), warnings=tuple(warnings))
