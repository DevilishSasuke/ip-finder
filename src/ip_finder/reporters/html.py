"""Self-contained dark HTML report renderer."""

from __future__ import annotations

from html import escape

from ip_finder.contracts import EvidenceSource
from ip_finder.reporters.model import (
    CATEGORY_LABELS,
    ReportEvidence,
    ReportHost,
    ReportIp,
    ReportModel,
    ReportWarning,
)

_STYLE = """
:root {
  color-scheme: dark;
  --bg: #0b1020;
  --panel: #111827;
  --panel-2: #0f172a;
  --border: #253046;
  --text: #e6edf3;
  --muted: #9aa7bd;
  --accent: #58a6ff;
  --ok: #3fb950;
  --warn: #d29922;
  --bad: #f85149;
  --cdn: #c084fc;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: "Segoe UI", Tahoma, Arial, sans-serif;
  font-size: 14px;
  line-height: 1.5;
}
code, .mono { font-family: Consolas, "Cascadia Mono", "Courier New", monospace; }
code {
  background: #1d2638;
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 1px 5px;
  overflow-wrap: anywhere;
}
.topbar {
  position: sticky;
  top: 0;
  z-index: 5;
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  justify-content: space-between;
  padding: 14px 22px;
  background: #0d1426;
  border-bottom: 1px solid var(--border);
}
.topbar h1 { margin: 0; font-size: 18px; }
.site { margin: 2px 0 0; color: var(--muted); }
.actions { display: flex; gap: 8px; }
button {
  background: #1b2740;
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 6px 10px;
  cursor: pointer;
  font: inherit;
}
button:hover { border-color: var(--accent); }
main { max-width: 1280px; margin: 0 auto; padding: 18px 22px 48px; }
.panel, .card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  margin: 0 0 14px;
}
.card { padding: 12px 14px; }
.section-title {
  margin: 0 0 10px;
  font-size: 15px;
  color: var(--accent);
}
.stats {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}
.stat {
  background: var(--panel-2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
}
.stat .value { font-size: 20px; font-weight: 700; }
.stat .label { color: var(--muted); font-size: 12px; text-transform: uppercase; }
details.panel, details.collapsible {
  border: 1px solid var(--border);
  border-radius: 6px;
  background: var(--panel-2);
  margin: 8px 0;
}
details > summary {
  cursor: pointer;
  padding: 8px 10px;
  font-weight: 600;
  list-style-position: inside;
}
details > summary:hover { color: var(--accent); }
details[open] > summary { border-bottom: 1px solid var(--border); }
.details-body { padding: 10px 12px; }
.stack { display: flex; flex-direction: column; gap: 10px; }
.node {
  border-left: 2px solid #2c3b57;
  padding: 2px 0 2px 10px;
  margin-top: 8px;
}
.subsection-title { margin: 10px 0 5px; font-size: 13px; color: var(--muted); }
.badge {
  display: inline-block;
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 1px 8px;
  font-size: 11px;
  margin: 1px 3px 1px 0;
  background: #182238;
}
.badge.ok { color: var(--ok); border-color: #1f5c2e; }
.badge.warn { color: var(--warn); border-color: #6b4e17; }
.badge.cdn { color: var(--cdn); border-color: #5b3a85; }
.badge.tracker { color: var(--bad); border-color: #6b2520; }
.badge.muted { color: var(--muted); }
.badge.passive { color: var(--accent); border-color: #234a75; }
.empty { color: var(--muted); font-style: italic; }
ul.clean { list-style: none; padding-left: 0; margin: 0; }
ul.clean li { margin: 4px 0; }
.ip-card {
  background: #0d1527;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px 10px;
  margin: 6px 0;
}
.ip-head { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
.muted { color: var(--muted); }
.warning-item {
  border-left: 3px solid var(--warn);
  padding: 6px 10px;
  margin: 6px 0;
  background: #171a24;
}
.warning-item.error { border-left-color: var(--bad); }
.warning-item.info { border-left-color: var(--accent); }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-size: 12px; text-transform: uppercase; }
dl.meta { display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; margin: 0; }
dl.meta dt { color: var(--muted); }
dl.meta dd { margin: 0; overflow-wrap: anywhere; }
.hint { color: var(--muted); margin: 0 0 8px; }
"""

_SCRIPT = """
(function () {
  function setAll(open) {
    var nodes = document.querySelectorAll("details.collapsible");
    for (var i = 0; i < nodes.length; i += 1) {
      nodes[i].open = open;
    }
  }
  var expand = document.getElementById("expand-all");
  var collapse = document.getElementById("collapse-all");
  if (expand) { expand.addEventListener("click", function () { setAll(true); }); }
  if (collapse) { collapse.addEventListener("click", function () { setAll(false); }); }
})();
"""


def _esc(value: object) -> str:
    return escape(str(value), quote=True)


def _badge(label: str, css_class: str = "") -> str:
    classes = "badge" if not css_class else f"badge {css_class}"
    return f'<span class="{classes}">{_esc(label)}</span>'


def _evidence_item(evidence: ReportEvidence) -> str:
    if evidence.source is EvidenceSource.OBSERVED:
        source_class = "ok"
        target = evidence.url or "<no url>"
        target_html = f"<code>{_esc(target)}</code>"
    else:
        source_class = "passive"
        target = evidence.detail or evidence.url or "<no detail>"
        target_html = f"<code>{_esc(target)}</code>"
    extras: list[str] = []
    if evidence.resource_type is not None:
        extras.append(_badge(evidence.resource_type, "muted"))
    if evidence.seen_count > 1:
        extras.append(_badge(f"seen x{evidence.seen_count}", "muted"))
    return (
        "<li>"
        f"{_badge(evidence.source.value, source_class)} "
        f"{_badge(evidence.kind.value, 'muted')} "
        f"{target_html} {' '.join(extras)}"
        "</li>"
    )


def _ip_card(ip: ReportIp) -> str:
    badges: list[str] = []
    badges.append(
        _badge("public" if ip.is_public else ip.scope.value, "ok" if ip.is_public else "muted")
    )
    if ip.asn is not None:
        asn_label = f"AS{ip.asn}"
        if ip.asn_name:
            asn_label = f"{asn_label} {ip.asn_name}"
        badges.append(_badge(asn_label, "muted"))
    if ip.bgp_prefix is not None:
        badges.append(_badge(f"BGP {ip.bgp_prefix}", "muted"))
    if ip.is_shared_cdn:
        provider = ip.cdn_provider_name or ip.cdn_provider_id or "unknown"
        matches = ", ".join(match.value for match in ip.cdn_matched_by)
        label = f"Shared CDN: {provider}"
        if matches:
            label = f"{label} ({matches})"
        badges.append(_badge(label, "cdn"))
    sources: list[str] = []
    for source in ip.sources:
        sources.append(f"{source.transport.value}/{source.provider}")
    sources_html = (
        f'<div class="muted">DNS sources: {_esc(", ".join(sources))}</div>' if sources else ""
    )
    return (
        '<div class="ip-card">'
        f'<div class="ip-head"><code>{_esc(ip.address)}</code>{"".join(badges)}</div>'
        f"{sources_html}"
        "</div>"
    )


def _host_node(host: ReportHost) -> str:
    badges = [
        _badge(
            host.disposition.value, "tracker" if host.category.value == "trackers_ads" else "muted"
        )
    ]
    badges.append(_badge(host.category.value, "muted"))
    if any(ip.is_shared_cdn for ip in host.ips):
        badges.append(_badge("Shared CDN", "cdn"))
    details: list[str] = []
    if host.canonical_key != host.hostname:
        details.append(f"<div>Canonical: <code>{_esc(host.canonical_key)}</code></div>")
    if host.matched_rule is not None:
        details.append(f"<div>Matched rule: <code>{_esc(host.matched_rule)}</code></div>")
    if host.cname_chain:
        chain = " → ".join(_esc(item) for item in host.cname_chain)
        details.append(f"<div>CNAME chain: {chain}</div>")
    evidence_items = "".join(_evidence_item(item) for item in host.evidence)
    if evidence_items:
        evidence_html = f'<ul class="clean">{evidence_items}</ul>'
    else:
        evidence_html = '<p class="empty">No evidence</p>'
    if host.ips:
        ip_html = "".join(_ip_card(ip) for ip in host.ips)
    else:
        ip_html = '<p class="empty">No resolved IPs</p>'
    return (
        '<details class="collapsible">'
        f'<summary><span class="mono">{_esc(host.hostname)}</span> '
        f"{''.join(badges)}</summary>"
        '<div class="details-body">'
        f"{''.join(details)}"
        f'<h4 class="subsection-title">Evidence ({len(host.evidence)})</h4>'
        f"{evidence_html}"
        f'<h4 class="subsection-title">IPs ({len(host.ips)})</h4>'
        f"{ip_html}"
        "</div>"
        "</details>"
    )


def _warning_html(warning: ReportWarning) -> str:
    sev = warning.severity.value
    context: list[str] = []
    if warning.host is not None:
        context.append(f"host={warning.host}")
    if warning.address is not None:
        context.append(f"ip={warning.address}")
    context_html = f' <span class="muted">({_esc(", ".join(context))})</span>' if context else ""
    severity_class = "warn" if sev == "warning" else ("tracker" if sev == "error" else "muted")
    return (
        f'<div class="warning-item {_esc(sev)}">'
        f"{_badge(sev, severity_class)} "
        f"{_badge(warning.code.value, 'muted')} "
        f"{_esc(warning.message)}{context_html}"
        "</div>"
    )


def render_html(report: ReportModel) -> str:
    """Render a report model as a standalone dark HTML document."""
    meta_rows = [
        ("Scan ID", report.scan_id),
        ("Mode", report.mode.value),
        ("Started", report.started_at),
        ("Finished", report.finished_at),
        ("Requested URL", report.requested_url),
    ]
    if report.final_url is not None:
        meta_rows.append(("Final URL", report.final_url))
    meta_rows.extend(
        [
            ("Engine version", report.engine_version),
            ("Ruleset version", report.ruleset_version),
        ]
    )
    meta_html = "".join(
        f"<dt>{_esc(label)}</dt><dd><code>{_esc(value)}</code></dd>" for label, value in meta_rows
    )

    warnings_html: list[str] = []
    if report.warnings:
        for warning in report.warnings:
            warnings_html.append(_warning_html(warning))
    else:
        warnings_html.append('<p class="empty">No warnings</p>')

    categories_html: list[str] = []
    for category in report.categories:
        hosts_html = "".join(_host_node(host) for host in category.hosts)
        categories_html.append(
            f'<details class="collapsible" open><summary>{_esc(category.label)} '
            f"({len(category.hosts)})</summary>"
            f'<div class="details-body"><div class="stack">{hosts_html}</div></div>'
            "</details>"
        )
    if not categories_html:
        categories_html.append('<p class="empty">No hosts captured</p>')

    passive_html: list[str] = []
    if not report.passive_candidates:
        passive_html.append('<p class="empty">No passive candidates</p>')
    for candidate in report.passive_candidates:
        provenance = "".join(_evidence_item(item) for item in candidate.evidence)
        if not provenance:
            provenance = '<p class="empty">No passive provenance</p>'
        else:
            provenance = f'<ul class="clean">{provenance}</ul>'
        passive_html.append(
            '<details class="collapsible">'
            f'<summary><span class="mono">{_esc(candidate.hostname)}</span> '
            f"{_badge('passive candidate', 'passive')}</summary>"
            '<div class="details-body">'
            f"<div>Category: {_esc(CATEGORY_LABELS[candidate.category])} | "
            f"Canonical: <code>{_esc(candidate.canonical_key)}</code></div>"
            f'<h4 class="subsection-title">Provenance ({len(candidate.evidence)})</h4>'
            f"{provenance}"
            "</div>"
            "</details>"
        )

    cdn_html: list[str] = []
    if report.shared_cdn:
        rows = "".join(
            "<tr>"
            f"<td><code>{_esc(entry.address)}</code></td>"
            f"<td>{_esc(entry.provider_name)} "
            f'<span class="muted">({_esc(entry.provider_id)})</span></td>'
            f"<td>{_esc(', '.join(match.value for match in entry.matched_by))}</td>"
            f"<td>{_esc(', '.join(entry.hosts))}</td>"
            "</tr>"
            for entry in report.shared_cdn
        )
        cdn_html.append(
            "<table><thead><tr><th>Address</th><th>Provider</th>"
            "<th>Matched by</th><th>Hosts</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    else:
        cdn_html.append('<p class="empty">No shared CDN IPs</p>')

    trackers_html: list[str] = []
    if report.trackers:
        trackers_html.extend(_host_node(host) for host in report.trackers)
    else:
        trackers_html.append('<p class="empty">No trackers or ads</p>')

    stats = [
        ("Hosts", report.total_host_count),
        ("Included", report.included_host_count),
        ("Passive", report.passive_host_count),
        ("Trackers / ads", report.tracker_host_count),
        ("Public IPs", report.public_ip_count),
        ("Warnings", len(report.warnings)),
    ]
    stats_html = "".join(
        f'<div class="stat"><div class="value">{_esc(value)}</div>'
        f'<div class="label">{_esc(label)}</div></div>'
        for label, value in stats
    )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>ip-finder report: {_esc(report.site_key)}</title>\n"
        f"<style>{_STYLE}</style>\n"
        "</head>\n"
        "<body>\n"
        '<header class="topbar">\n'
        f'<div><h1>ip-finder report</h1><p class="site">{_esc(report.site_key)}</p></div>\n'
        '<div class="actions">'
        '<button type="button" id="expand-all">Expand all</button>'
        '<button type="button" id="collapse-all">Collapse all</button>'
        "</div>\n"
        "</header>\n"
        "<main>\n"
        f'<div class="stats">{stats_html}</div>\n'
        '<details class="panel collapsible" open><summary>Scan metadata</summary>'
        f'<div class="details-body"><dl class="meta">{meta_html}</dl></div>'
        "</details>\n"
        '<section class="card">'
        f'<h2 class="section-title">Warnings ({len(report.warnings)})</h2>'
        f"{''.join(warnings_html)}"
        "</section>\n"
        '<section class="card">'
        '<h2 class="section-title">Categories</h2>'
        f"{''.join(categories_html)}"
        "</section>\n"
        '<section class="card">'
        f'<h2 class="section-title">Passive candidates ({len(report.passive_candidates)})</h2>'
        f"{''.join(passive_html)}"
        "</section>\n"
        '<section class="card">'
        f'<h2 class="section-title">Shared CDN ({len(report.shared_cdn)})</h2>'
        f"{''.join(cdn_html)}"
        "</section>\n"
        '<section class="card">'
        f'<h2 class="section-title">Trackers &amp; ads — excluded from export '
        f"({len(report.trackers)})</h2>"
        '<p class="hint">Tracker and advertising hosts are shown for diagnostics only '
        "and are filtered out of routing exports.</p>"
        f"{''.join(trackers_html)}"
        "</section>\n"
        "</main>\n"
        f"<script>{_SCRIPT}</script>\n"
        "</body>\n"
        "</html>\n"
    )
