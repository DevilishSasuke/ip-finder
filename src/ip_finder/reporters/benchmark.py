"""Terminal and standalone HTML renderers for benchmark summaries."""

from __future__ import annotations

from html import escape
from io import StringIO

from rich.console import Console
from rich.text import Text
from rich.tree import Tree

from ip_finder.contracts import (
    BenchmarkError,
    BenchmarkSiteSummary,
    BenchmarkSummary,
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
.meta { margin: 2px 0 0; color: var(--muted); }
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
.card {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px 14px;
  margin: 0 0 14px;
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
details.collapsible {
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
.badge.bad { color: var(--bad); border-color: #6b2520; }
.badge.cdn { color: var(--cdn); border-color: #5b3a85; }
.badge.muted { color: var(--muted); }
.empty { color: var(--muted); font-style: italic; }
ul.clean { list-style: none; padding-left: 0; margin: 0; }
ul.clean li { margin: 4px 0; }
.error-item {
  border-left: 3px solid var(--bad);
  padding: 6px 10px;
  margin: 6px 0;
  background: #171a24;
}
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-size: 12px; text-transform: uppercase; }
.subsection-title { margin: 10px 0 5px; font-size: 13px; color: var(--muted); }
.muted { color: var(--muted); }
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


def _error_context(error: BenchmarkError) -> str:
    parts: list[str] = []
    if error.host is not None:
        parts.append(f"host={error.host}")
    if error.address is not None:
        parts.append(f"address={error.address}")
    return f" ({', '.join(parts)})" if parts else ""


def _pattern_text(
    pattern: str,
    required: bool,
    matched: bool,
    matched_hosts: tuple[str, ...],
) -> str:
    kind = "required" if required else "optional"
    state = "matched" if matched else "unmatched"
    suffix = f": {', '.join(matched_hosts)}" if matched_hosts else ""
    return f"{pattern} [{kind}] — {state}{suffix}"


def _site_error_lines(site: BenchmarkSiteSummary) -> list[str]:
    lines: list[str] = []
    for error in site.errors:
        lines.append(f"[{error.code.value}] {error.message}{_error_context(error)}")
    return lines


def build_benchmark_terminal_tree(summary: BenchmarkSummary) -> Tree:
    """Build a structured Rich tree for a benchmark summary."""
    root = Tree(Text("Benchmark report", style="bold cyan"))

    overview = root.add(Text("Overall", style="bold"))
    overview.add(
        Text(
            f"Sites: {summary.sites_total} | completed {summary.sites_completed} | "
            f"failed {summary.sites_failed}"
        )
    )
    overview.add(
        Text(
            f"Required: {summary.required_found}/{summary.required_total} | "
            f"optional: {summary.optional_found}/{summary.optional_total} | "
            f"coverage: {summary.coverage_percent:.2f}%",
            style="bold",
        )
    )
    overview.add(Text(f"Generated: {summary.generated_at.isoformat()}"))

    sites_node = root.add(Text(f"Sites ({len(summary.sites)})", style="bold"))
    for site in summary.sites:
        status_style = "bold green" if site.status.value == "completed" else "bold red"
        site_label = Text(f"{site.name} [{site.site_id}] — ", style="bold")
        site_label.append(site.status.value, style=status_style)
        site_node = sites_node.add(site_label)
        site_node.add(Text(f"URL: {site.url}"))
        site_node.add(
            Text(
                f"Coverage: {site.coverage_percent:.2f}% | "
                f"required {site.required_found}/{site.required_total} | "
                f"optional {site.optional_found}/{site.optional_total}"
            )
        )
        site_node.add(
            Text(
                f"Observed hosts: {site.observed_hosts} | "
                f"resolved IPs: {site.resolved_ips} | public IPs: {site.public_ips} | "
                f"shared CDN IPs: {site.shared_cdn_ips}"
            )
        )

        patterns_node = site_node.add(Text(f"Patterns ({len(site.patterns)})", style="bold"))
        for pattern in site.patterns:
            patterns_node.add(
                Text(
                    _pattern_text(
                        pattern.pattern,
                        pattern.required,
                        pattern.matched,
                        pattern.matched_hosts,
                    )
                )
            )

        unexpected_node = site_node.add(
            Text(f"Unexpected hosts ({len(site.unexpected_hosts)})", style="bold")
        )
        if site.unexpected_hosts:
            for hostname in site.unexpected_hosts:
                unexpected_node.add(Text(hostname, style="yellow"))
        else:
            unexpected_node.add(Text("None", style="dim"))

        errors_node = site_node.add(Text(f"Errors ({len(site.errors)})", style="bold"))
        if site.errors:
            for line in _site_error_lines(site):
                errors_node.add(Text(line, style="red"))
        else:
            errors_node.add(Text("None", style="dim"))

    return root


def render_benchmark_terminal_text(summary: BenchmarkSummary, *, width: int = 120) -> str:
    """Render a benchmark summary to plain text without ANSI escape sequences."""
    buffer = StringIO()
    console = Console(
        file=buffer,
        force_terminal=False,
        color_system=None,
        width=width,
        legacy_windows=False,
    )
    console.print(build_benchmark_terminal_tree(summary))
    return buffer.getvalue().rstrip("\n")


def _site_html(site: BenchmarkSiteSummary) -> str:
    status_class = "ok" if site.status.value == "completed" else "bad"
    empty_hosts = '<span class="empty">None</span>'
    pattern_rows_list: list[str] = []
    for pattern in site.patterns:
        kind_badge = _badge("required" if pattern.required else "optional", "muted")
        state_class = "ok" if pattern.matched else "warn"
        state_badge = _badge("matched" if pattern.matched else "unmatched", state_class)
        hosts_cell = (
            _esc(", ".join(pattern.matched_hosts)) if pattern.matched_hosts else empty_hosts
        )
        pattern_rows_list.append(
            "<tr>"
            f"<td><code>{_esc(pattern.pattern)}</code></td>"
            f"<td>{kind_badge}</td>"
            f"<td>{state_badge}</td>"
            f"<td>{hosts_cell}</td>"
            "</tr>"
        )
    pattern_rows = "".join(pattern_rows_list)
    if site.unexpected_hosts:
        unexpected_html = (
            '<ul class="clean">'
            + "".join(
                f"<li><code>{_esc(hostname)}</code></li>" for hostname in site.unexpected_hosts
            )
            + "</ul>"
        )
    else:
        unexpected_html = '<p class="empty">None</p>'
    if site.errors:
        errors_html = "".join(
            '<div class="error-item">'
            f"{_badge(error.code.value, 'bad')} {_esc(error.message)}"
            f'<span class="muted">{_esc(_error_context(error))}</span>'
            "</div>"
            for error in site.errors
        )
    else:
        errors_html = '<p class="empty">None</p>'
    return (
        '<details class="collapsible" open>'
        "<summary>"
        f'<span class="mono">{_esc(site.name)}</span> '
        f'<span class="muted">[{_esc(site.site_id)}]</span> '
        f"{_badge(site.status.value, status_class)} "
        f'<span class="muted">coverage {_esc(f"{site.coverage_percent:.2f}%")}</span>'
        "</summary>"
        '<div class="details-body">'
        f"<div>URL: <code>{_esc(site.url)}</code></div>"
        '<div class="stats">'
        f'<div class="stat"><div class="value">{site.required_found}/{site.required_total}</div>'
        '<div class="label">Required</div></div>'
        f'<div class="stat"><div class="value">{site.optional_found}/{site.optional_total}</div>'
        '<div class="label">Optional</div></div>'
        f'<div class="stat"><div class="value">{site.observed_hosts}</div>'
        '<div class="label">Observed hosts</div></div>'
        f'<div class="stat"><div class="value">{site.resolved_ips}</div>'
        '<div class="label">Resolved IPs</div></div>'
        f'<div class="stat"><div class="value">{site.public_ips}</div>'
        '<div class="label">Public IPs</div></div>'
        f'<div class="stat"><div class="value">{site.shared_cdn_ips}</div>'
        '<div class="label">Shared CDN IPs</div></div>'
        "</div>"
        f'<h4 class="subsection-title">Patterns ({len(site.patterns)})</h4>'
        "<table><thead><tr><th>Pattern</th><th>Kind</th><th>Result</th>"
        f"<th>Matched hosts</th></tr></thead><tbody>{pattern_rows}</tbody></table>"
        f'<h4 class="subsection-title">Unexpected hosts ({len(site.unexpected_hosts)})</h4>'
        f"{unexpected_html}"
        f'<h4 class="subsection-title">Errors ({len(site.errors)})</h4>'
        f"{errors_html}"
        "</div>"
        "</details>"
    )


def render_benchmark_html(summary: BenchmarkSummary) -> str:
    """Render a benchmark summary as a standalone dark HTML document."""
    stats = [
        ("Sites", summary.sites_total),
        ("Completed", summary.sites_completed),
        ("Failed", summary.sites_failed),
        ("Required", f"{summary.required_found}/{summary.required_total}"),
        ("Optional", f"{summary.optional_found}/{summary.optional_total}"),
        ("Coverage", f"{summary.coverage_percent:.2f}%"),
    ]
    stats_html = "".join(
        f'<div class="stat"><div class="value">{_esc(value)}</div>'
        f'<div class="label">{_esc(label)}</div></div>'
        for label, value in stats
    )
    sites_html = "".join(_site_html(site) for site in summary.sites)
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>ip-finder benchmark</title>\n"
        f"<style>{_STYLE}</style>\n"
        "</head>\n"
        "<body>\n"
        '<header class="topbar">\n'
        "<div><h1>ip-finder benchmark</h1>"
        f'<p class="meta">Generated: {_esc(summary.generated_at.isoformat())}</p></div>\n'
        '<div class="actions">'
        '<button type="button" id="expand-all">Expand all</button>'
        '<button type="button" id="collapse-all">Collapse all</button>'
        "</div>\n"
        "</header>\n"
        "<main>\n"
        f'<div class="stats">{stats_html}</div>\n'
        '<section class="card">'
        f'<h2 class="subsection-title">Sites ({summary.sites_total})</h2>'
        f"{sites_html}"
        "</section>\n"
        "</main>\n"
        f"<script>{_SCRIPT}</script>\n"
        "</body>\n"
        "</html>\n"
    )
