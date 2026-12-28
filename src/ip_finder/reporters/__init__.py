"""Terminal and HTML reporters that consume canonical contracts only."""

from ip_finder.reporters.benchmark import (
    build_benchmark_terminal_tree,
    render_benchmark_html,
    render_benchmark_terminal_text,
)
from ip_finder.reporters.html import render_html
from ip_finder.reporters.model import (
    CATEGORY_LABELS,
    CATEGORY_ORDER,
    CategoryReport,
    PassiveCandidateReport,
    ReportEvidence,
    ReportHost,
    ReportIp,
    ReportModel,
    ReportWarning,
    SharedCdnReport,
    build_report,
)
from ip_finder.reporters.terminal import build_terminal_tree, render_terminal_text

__all__ = [
    "CATEGORY_LABELS",
    "CATEGORY_ORDER",
    "CategoryReport",
    "PassiveCandidateReport",
    "ReportEvidence",
    "ReportHost",
    "ReportIp",
    "ReportModel",
    "ReportWarning",
    "SharedCdnReport",
    "build_benchmark_terminal_tree",
    "build_report",
    "build_terminal_tree",
    "render_benchmark_html",
    "render_benchmark_terminal_text",
    "render_html",
    "render_terminal_text",
]
