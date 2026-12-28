"""Plain domain and CIDR list exporter."""

from __future__ import annotations

from ip_finder.contracts import (
    ExportArtifact,
    ExportBundle,
    ExportLayout,
    RuleKind,
)
from ip_finder.exporters.protocol import ExportRenderResult, UnsupportedLayoutError


class PlainExporter:
    """Render separate deterministic domains and CIDR lists."""

    name = "plain"
    supports_combined = False

    def render(
        self,
        bundle: ExportBundle,
        *,
        proxy_group: str = "PROXY",
    ) -> ExportRenderResult:
        del proxy_group
        if bundle.options.layout is ExportLayout.COMBINED:
            raise UnsupportedLayoutError("combined layout is not supported by plain exporter")
        domains: set[str] = set()
        cidrs: set[str] = set()
        for item in bundle.items:
            if item.kind in {RuleKind.DOMAIN_SUFFIX, RuleKind.DOMAIN}:
                domains.add(item.value)
            elif item.kind is RuleKind.IPV4_HOST:
                cidrs.add(f"{item.value}/32")
            elif item.kind is RuleKind.IPV6_HOST:
                cidrs.add(f"{item.value}/128")
            else:
                cidrs.add(item.value)
        domains_text = "".join(f"{value}\n" for value in sorted(domains))
        cidrs_text = "".join(f"{value}\n" for value in sorted(cidrs))
        artifacts = (
            ExportArtifact(relative_name="domains.txt", content=domains_text),
            ExportArtifact(relative_name="cidrs.txt", content=cidrs_text),
        )
        return ExportRenderResult(artifacts=artifacts)
