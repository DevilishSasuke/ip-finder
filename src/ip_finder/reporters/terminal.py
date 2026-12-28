"""Rich terminal tree renderer for report models."""

from __future__ import annotations

from io import StringIO

from rich.console import Console
from rich.text import Text
from rich.tree import Tree

from ip_finder.contracts import EvidenceSource
from ip_finder.reporters.model import (
    CATEGORY_LABELS,
    ReportEvidence,
    ReportHost,
    ReportIp,
    ReportModel,
    ReportWarning,
)


def _evidence_label(evidence: ReportEvidence) -> Text:
    if evidence.source is EvidenceSource.OBSERVED:
        target = evidence.url or "<no url>"
        prefix = f"[{evidence.source.value}/{evidence.kind.value}]"
    else:
        target = evidence.detail or evidence.url or "<no detail>"
        prefix = f"[{evidence.source.value}/{evidence.kind.value}]"
    parts = [prefix, " ", target]
    if evidence.resource_type is not None:
        parts.extend([" (", evidence.resource_type, ")"])
    if evidence.seen_count > 1:
        parts.append(f" x{evidence.seen_count}")
    return Text("".join(parts))


def _ip_label(ip: ReportIp) -> Text:
    text = Text()
    text.append(ip.address, style="bold")
    scope = "public" if ip.is_public else ip.scope.value
    text.append(f" [{scope}]")
    if ip.asn is not None:
        asn = f"AS{ip.asn}"
        if ip.asn_name:
            asn = f"{asn} {ip.asn_name}"
        text.append(f" [{asn}]")
    if ip.bgp_prefix is not None:
        text.append(f" [BGP {ip.bgp_prefix}]")
    if ip.is_shared_cdn:
        provider = ip.cdn_provider_name or ip.cdn_provider_id or "unknown"
        matches = ", ".join(match.value for match in ip.cdn_matched_by)
        provider_label = f"{provider} ({matches})" if matches else provider
        text.append(f" [SHARED CDN: {provider_label}]", style="bold yellow")
    if ip.sources:
        source_labels = ", ".join(
            f"{source.transport.value}/{source.provider}" for source in ip.sources
        )
        text.append(f" DNS: {source_labels}", style="dim")
    return text


def _populate_host(host_node: Tree, host: ReportHost) -> None:
    status_parts = [
        f"Status: {host.disposition.value}",
        f"category: {host.category.value}",
    ]
    if host.canonical_key != host.hostname:
        status_parts.append(f"canonical: {host.canonical_key}")
    host_node.add(Text(" | ".join(status_parts), style="dim"))
    if host.matched_rule is not None:
        host_node.add(Text(f"Matched rule: {host.matched_rule}"))
    if host.cname_chain:
        host_node.add(Text(f"CNAME chain: {' -> '.join(host.cname_chain)}"))
    evidence_node = host_node.add(Text(f"Evidence ({len(host.evidence)})", style="bold"))
    for evidence in host.evidence:
        evidence_node.add(_evidence_label(evidence))
    ip_node = host_node.add(Text(f"IPs ({len(host.ips)})", style="bold"))
    if not host.ips:
        ip_node.add(Text("No resolved IPs", style="dim"))
    for ip in host.ips:
        ip_node.add(_ip_label(ip))


def _warning_label(warning: ReportWarning) -> Text:
    text = Text()
    text.append(f"[{warning.severity.value}]", style="bold yellow")
    text.append(f" {warning.code.value}: {warning.message}")
    context: list[str] = []
    if warning.host is not None:
        context.append(f"host={warning.host}")
    if warning.address is not None:
        context.append(f"ip={warning.address}")
    if context:
        text.append(f" ({', '.join(context)})", style="dim")
    return text


def build_terminal_tree(report: ReportModel) -> Tree:
    """Build a collapsible-ready Rich tree for one scan report."""
    root = Tree(Text(f"Scan report: {report.site_key}", style="bold cyan"))

    scan_node = root.add(Text("Scan", style="bold"))
    scan_node.add(Text(f"ID: {report.scan_id}"))
    scan_node.add(Text(f"Mode: {report.mode.value}"))
    scan_node.add(Text(f"Started: {report.started_at}"))
    scan_node.add(Text(f"Finished: {report.finished_at}"))
    scan_node.add(Text(f"Requested URL: {report.requested_url}"))
    if report.final_url is not None:
        scan_node.add(Text(f"Final URL: {report.final_url}"))
    scan_node.add(Text(f"Engine: {report.engine_version} | Rulesets: {report.ruleset_version}"))
    scan_node.add(
        Text(
            "Summary: "
            f"{report.total_host_count} hosts | "
            f"included {report.included_host_count} | "
            f"passive {report.passive_host_count} | "
            f"trackers {report.tracker_host_count} | "
            f"public IPs {report.public_ip_count}",
            style="bold",
        )
    )

    warnings_node = root.add(Text(f"Warnings ({len(report.warnings)})", style="bold"))
    if not report.warnings:
        warnings_node.add(Text("No warnings", style="dim"))
    for warning in report.warnings:
        warnings_node.add(_warning_label(warning))

    categories_node = root.add(Text("Categories", style="bold"))
    if not report.categories:
        categories_node.add(Text("No hosts captured", style="dim"))
    for category in report.categories:
        category_node = categories_node.add(
            Text(f"{category.label} ({len(category.hosts)})", style="bold")
        )
        for host in category.hosts:
            host_node = category_node.add(Text(host.hostname, style="bold"))
            _populate_host(host_node, host)

    passive_node = root.add(
        Text(f"Passive candidates ({len(report.passive_candidates)})", style="bold")
    )
    if not report.passive_candidates:
        passive_node.add(Text("No passive candidates", style="dim"))
    for candidate in report.passive_candidates:
        candidate_node = passive_node.add(Text(candidate.hostname, style="bold"))
        candidate_node.add(
            Text(
                f"Category: {CATEGORY_LABELS[candidate.category]} | "
                f"Canonical: {candidate.canonical_key}",
                style="dim",
            )
        )
        provenance_node = candidate_node.add(
            Text(f"Provenance ({len(candidate.evidence)})", style="bold")
        )
        if not candidate.evidence:
            provenance_node.add(Text("No passive provenance", style="dim"))
        for evidence in candidate.evidence:
            provenance_node.add(_evidence_label(evidence))

    cdn_node = root.add(Text(f"Shared CDN ({len(report.shared_cdn)})", style="bold"))
    if not report.shared_cdn:
        cdn_node.add(Text("No shared CDN IPs", style="dim"))
    for entry in report.shared_cdn:
        matches = ", ".join(match.value for match in entry.matched_by)
        cdn_node.add(
            Text(
                f"{entry.address} — {entry.provider_name} "
                f"[{entry.provider_id}; {matches}] (hosts: {', '.join(entry.hosts)})"
            )
        )

    trackers_node = root.add(
        Text(
            f"Trackers & ads (excluded from export) ({len(report.trackers)})",
            style="bold",
        )
    )
    if not report.trackers:
        trackers_node.add(Text("No trackers or ads", style="dim"))
    for host in report.trackers:
        host_node = trackers_node.add(Text(host.hostname, style="bold"))
        _populate_host(host_node, host)

    return root


def render_terminal_text(report: ReportModel, *, width: int = 120) -> str:
    """Render the terminal tree to plain text without ANSI escape sequences."""
    buffer = StringIO()
    console = Console(
        file=buffer,
        force_terminal=False,
        color_system=None,
        width=width,
        legacy_windows=False,
    )
    console.print(build_terminal_tree(report))
    return buffer.getvalue().rstrip("\n")
