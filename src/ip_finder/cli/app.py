"""Command-line interface for ip-finder."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.table import Table

from ip_finder import __version__
from ip_finder import paths as runtime_paths
from ip_finder.config import AppConfig, ConfigError, load_config
from ip_finder.contracts import (
    ExportDisposition,
    ExportLayout,
    ExportMode,
    ExportPolicy,
    ExportWarning,
    OverlapStrategy,
    ScanMode,
    ScanResult,
    ScanWarning,
    SitePolicy,
)
from ip_finder.services.backup import backup_database, restore_database
from ip_finder.services.benchmark import BenchmarkService, load_benchmark_spec
from ip_finder.services.browser import install_browser
from ip_finder.services.errors import (
    BenchmarkLoadError,
    BenchmarkOutputError,
    BrowserInstallError,
    ExportValidationError,
    ReportError,
    ReportValidationError,
    ServiceError,
)
from ip_finder.services.export import ExportResult, ExportService
from ip_finder.services.library import (
    LibraryService,
    SiteSummary,
    default_database_path,
)
from ip_finder.services.portability import (
    export_library as export_library_file,
)
from ip_finder.services.portability import (
    import_library as import_library_file,
)
from ip_finder.services.refresh import RefreshReport, RefreshService
from ip_finder.services.report import ReportService
from ip_finder.services.scan import ScanService

app = typer.Typer(
    name="ip-finder",
    help="Collect domains, IPs and CIDRs for split-tunnel routing.",
    no_args_is_help=True,
    add_completion=False,
)


@dataclass(frozen=True, slots=True)
class CliState:
    config: AppConfig
    db_path: Path
    verbose: bool


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"ip-finder {__version__}")
        raise typer.Exit()


def _fail(message: str, *, code: int = 1) -> NoReturn:
    typer.echo(f"Error: {message}", err=True)
    raise typer.Exit(code=code)


def _state(context: typer.Context) -> CliState:
    state = context.obj
    if not isinstance(state, CliState):
        _fail("CLI context is not initialized")
    return state


@app.callback()
def root(
    context: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="Path to a TOML configuration file."),
    ] = None,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Path to the SQLite library database."),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show additional scan details."),
    ] = False,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Show the version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Collect domains, IPs and CIDRs for split-tunnel routing."""
    del version
    try:
        runtime_paths.prepare_runtime()
    except OSError as exc:
        _fail(f"Cannot prepare runtime directories: {exc}")
    try:
        loaded = load_config(config)
    except ConfigError as exc:
        _fail(str(exc))
    context.obj = CliState(
        config=loaded,
        db_path=db if db is not None else default_database_path(),
        verbose=verbose,
    )


def _public_ip_count(scan: ScanResult) -> int:
    return len(
        {
            ip.address
            for host in scan.hosts
            if host.disposition is ExportDisposition.INCLUDED
            for ip in host.ips
            if ip.is_public
        }
    )


def _included_host_count(scan: ScanResult) -> int:
    return sum(1 for host in scan.hosts if host.disposition is ExportDisposition.INCLUDED)


def _format_scan_warning(warning: ScanWarning) -> str:
    context: list[str] = []
    if warning.host is not None:
        context.append(f"host={warning.host}")
    if warning.address is not None:
        context.append(f"ip={warning.address}")
    suffix = f" ({', '.join(context)})" if context else ""
    return f"  warning [{warning.code.value}]: {warning.message}{suffix}"


def _format_export_warning(warning: ExportWarning) -> str:
    suffix = f" (rule={warning.rule})" if warning.rule is not None else ""
    return f"  warning [{warning.code.value}]: {warning.message}{suffix}"


def _print_scan_summary(scan: ScanResult, *, label: str, verbose: bool) -> None:
    typer.echo(f"{label} {scan.site_key} (scan {scan.scan_id})")
    typer.echo(
        "Hosts: "
        f"{len(scan.hosts)} (included {_included_host_count(scan)}), "
        f"public IPs: {_public_ip_count(scan)}, "
        f"warnings: {len(scan.warnings)}"
    )
    if verbose:
        typer.echo(f"Rulesets: {scan.ruleset_version}")
    for warning in scan.warnings:
        typer.echo(_format_scan_warning(warning))


@app.command("install-browser")
def install_browser_command(context: typer.Context) -> None:
    """Install Playwright Chromium into the active runtime browser location."""
    _state(context)
    try:
        exit_code = install_browser()
    except BrowserInstallError as exc:
        _fail(str(exc))
    if exit_code != 0:
        typer.echo(
            f"Error: Chromium installation failed with exit code {exit_code}.",
            err=True,
        )
        raise typer.Exit(code=exit_code)
    typer.echo("Chromium installation completed.")


@app.command("add")
def add_command(
    context: typer.Context,
    url: Annotated[str, typer.Argument(help="Site URL to add.")],
    policy: Annotated[
        SitePolicy,
        typer.Option("--policy", help="Split-tunnel routing policy for the site."),
    ] = SitePolicy.PROXY,
) -> None:
    """Add a site URL to the library."""
    state = _state(context)
    try:
        with LibraryService(state.db_path, config=state.config) as service:
            entry = service.add_site(url, policy=policy)
    except ServiceError as exc:
        _fail(str(exc))
    typer.echo(f"Added site {entry.site_key} ({entry.url}) [{entry.policy.value}]")


@app.command("set-policy")
def set_policy_command(
    context: typer.Context,
    site_key: Annotated[str, typer.Argument(help="Library site key to update.")],
    policy: Annotated[
        SitePolicy,
        typer.Argument(help="New split-tunnel routing policy."),
    ],
) -> None:
    """Change the routing policy of an existing library site."""
    state = _state(context)
    try:
        with LibraryService(state.db_path, config=state.config) as service:
            entry = service.set_policy(site_key, policy)
    except ServiceError as exc:
        _fail(str(exc))
    typer.echo(f"Updated site {entry.site_key} policy to {entry.policy.value}")


@app.command("scan")
def scan_command(
    context: typer.Context,
    site_key: Annotated[str, typer.Argument(help="Library site key to scan.")],
    interactive: Annotated[
        bool,
        typer.Option("--interactive", help="Open a visible browser window."),
    ] = False,
    profile_dir: Annotated[
        Path | None,
        typer.Option("--profile-dir", help="Persistent Chromium profile directory."),
    ] = None,
) -> None:
    """Capture, enrich and save a new scan for a library site."""
    state = _state(context)
    mode = ScanMode.INTERACTIVE if interactive else ScanMode.HEADLESS
    try:
        with ScanService(state.db_path, config=state.config) as service:
            scan = asyncio.run(
                service.scan_site(
                    site_key,
                    mode=mode,
                    profile_dir=None if profile_dir is None else str(profile_dir),
                )
            )
    except ServiceError as exc:
        _fail(str(exc))
    _print_scan_summary(scan, label="Scan completed:", verbose=state.verbose)


@app.command("remove")
def remove_command(
    context: typer.Context,
    site_key: Annotated[str, typer.Argument(help="Library site key to remove.")],
) -> None:
    """Remove a site and its current state from the library."""
    state = _state(context)
    try:
        with LibraryService(state.db_path, config=state.config) as service:
            canonical = service.remove_site(site_key)
    except ServiceError as exc:
        _fail(str(exc))
    typer.echo(f"Removed site {canonical}")


def _render_library(summaries: tuple[SiteSummary, ...]) -> None:
    if not summaries:
        typer.echo("No sites in library.")
        return
    table = Table(title="ip-finder library")
    table.add_column("Site")
    table.add_column("Policy")
    table.add_column("Status")
    table.add_column("Scan")
    table.add_column("Last scan")
    table.add_column("Hosts", justify="right")
    table.add_column("IPs", justify="right")
    table.add_column("Warnings", justify="right")
    table.add_column("URL")
    for summary in summaries:
        site = summary.site
        scan_label = "-" if site.last_scan_id is None else site.last_scan_id[:8]
        last_scan = (
            "-" if site.last_scan_at is None else site.last_scan_at.isoformat(timespec="seconds")
        )
        table.add_row(
            site.site_key,
            site.policy.value,
            site.status,
            scan_label,
            last_scan,
            str(summary.included_host_count),
            str(summary.public_ip_count),
            str(summary.warning_count),
            site.url,
        )
    Console(width=140).print(table)


@app.command("list")
def list_command(
    context: typer.Context,
    policy: Annotated[
        SitePolicy | None,
        typer.Option("--policy", help="Show only sites with this routing policy."),
    ] = None,
) -> None:
    """List library sites, scan statuses and effective record counts."""
    state = _state(context)
    try:
        with LibraryService(state.db_path, config=state.config) as service:
            summaries = service.list_sites(policy=policy)
    except ServiceError as exc:
        _fail(str(exc))
    _render_library(summaries)


@app.command("export-library")
def export_library_command(
    context: typer.Context,
    output: Annotated[Path, typer.Argument(help="Destination JSON file.")],
) -> None:
    """Export library sites (URL and policy) to a versioned JSON file."""
    state = _state(context)
    try:
        path = export_library_file(
            state.db_path,
            output,
            config=state.config,
        )
        with LibraryService(state.db_path, config=state.config) as service:
            count = len(service.list_sites())
    except ServiceError as exc:
        _fail(str(exc))
    typer.echo(f"Exported {count} sites to {path}")


@app.command("import-library")
def import_library_command(
    context: typer.Context,
    source: Annotated[Path, typer.Argument(help="JSON file produced by export-library.")],
) -> None:
    """Import library sites without overwriting existing site policies."""
    state = _state(context)
    try:
        report = import_library_file(
            state.db_path,
            source,
            config=state.config,
        )
    except ServiceError as exc:
        _fail(str(exc))
    typer.echo(
        "Import completed: "
        f"{len(report.added)} added, "
        f"{len(report.already_present)} already present, "
        f"{len(report.policy_mismatches)} policy mismatches."
    )
    for mismatch in report.policy_mismatches:
        typer.echo(
            f"  policy mismatch {mismatch.site_key}: "
            f"kept {mismatch.existing.value}, incoming {mismatch.incoming.value}",
            err=True,
        )


@app.command("backup")
def backup_command(
    context: typer.Context,
    destination: Annotated[Path, typer.Argument(help="Destination SQLite backup file.")],
) -> None:
    """Create a consistent SQLite backup via the backup API."""
    state = _state(context)
    try:
        path = backup_database(state.db_path, destination)
    except ServiceError as exc:
        _fail(str(exc))
    typer.echo(f"Backup written to {path}")


@app.command("restore")
def restore_command(
    context: typer.Context,
    source: Annotated[Path, typer.Argument(help="SQLite backup file to restore.")],
    force: Annotated[
        bool,
        typer.Option("--force", help="Replace an existing target database."),
    ] = False,
) -> None:
    """Validate and atomically restore a SQLite backup into the configured database."""
    state = _state(context)
    try:
        path = restore_database(source, state.db_path, force=force)
    except ServiceError as exc:
        _fail(str(exc))
    typer.echo(f"Restored database to {path}")


def _render_refresh(report: RefreshReport, *, verbose: bool) -> None:
    if not report.results:
        typer.echo("No sites in library.")
        return
    for item in report.results:
        if item.ok and item.scan is not None:
            _print_scan_summary(item.scan, label="Refreshed", verbose=verbose)
        else:
            typer.echo(
                f"Failed {item.site_key}: {item.error or 'scan failed'}",
                err=True,
            )
    typer.echo(f"Refresh completed: {report.succeeded} succeeded, {report.failed} failed.")


@app.command("refresh")
def refresh_command(
    context: typer.Context,
    site_key: Annotated[
        str | None,
        typer.Argument(help="Library site key to refresh."),
    ] = None,
    all_sites: Annotated[
        bool,
        typer.Option("--all", help="Refresh every site in the library."),
    ] = False,
) -> None:
    """Rescan a site or all library sites, replacing effective state."""
    state = _state(context)
    if (site_key is None) == (not all_sites):
        _fail("Specify either a site key or --all.", code=2)
    keys = () if site_key is None else (site_key,)
    try:
        with RefreshService(state.db_path, config=state.config) as service:
            report = asyncio.run(service.refresh(keys, all_sites=all_sites))
    except ServiceError as exc:
        _fail(str(exc))
    _render_refresh(report, verbose=state.verbose)
    if report.failed:
        raise typer.Exit(code=1)


def _render_export(result: ExportResult) -> None:
    typer.echo(
        f"Export completed: {result.exporter} "
        f"mode={result.mode.value} policy={result.options.policy.value} "
        f"layout={result.options.layout.value}"
    )
    for exported in result.policies:
        files = ", ".join(artifact.relative_name for artifact in exported.artifacts)
        typer.echo(
            f"  {exported.policy.value}: {exported.manifest.item_count} rule(s), "
            f"removed {exported.manifest.removed_count}; files: {files}"
        )
        if exported.removed_artifact is not None:
            typer.echo(f"    removed rules: {exported.removed_artifact.relative_name}")
    for path in result.written_paths:
        typer.echo(f"  wrote {path}")
    for warning in result.warnings:
        typer.echo(_format_export_warning(warning))
    for item in result.removed:
        typer.echo(f"  removed rule: {item.key}")


@app.command("export")
def export_command(
    context: typer.Context,
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Directory for rendered export artifacts."),
    ],
    sites: Annotated[
        list[str] | None,
        typer.Argument(help="Optional site keys to export (default: all matching sites)."),
    ] = None,
    site: Annotated[
        list[str] | None,
        typer.Option("--site", help="Site key to export; may be repeated."),
    ] = None,
    format_name: Annotated[
        str,
        typer.Option("--format", "-f", help="Export format: clash, keenetic_bat or plain."),
    ] = "clash",
    mode: Annotated[
        ExportMode,
        typer.Option("--mode", help="Export all effective rules or only the diff."),
    ] = ExportMode.ALL,
    policy: Annotated[
        ExportPolicy,
        typer.Option("--policy", help="Routing policy set to export."),
    ] = ExportPolicy.PROXY,
    layout: Annotated[
        ExportLayout,
        typer.Option("--layout", help="Split policy files or one combined action file."),
    ] = ExportLayout.SPLIT,
    overlap: Annotated[
        OverlapStrategy,
        typer.Option("--overlap", help="How proxy/direct rule overlaps are handled."),
    ] = OverlapStrategy.WARN,
    proxy_group: Annotated[
        str | None,
        typer.Option("--proxy-group", help="Clash proxy group name for combined rules."),
    ] = None,
    include_passive: Annotated[
        bool,
        typer.Option("--include-passive", help="Include passive-only domain candidates."),
    ] = False,
    include_bgp_prefixes: Annotated[
        bool,
        typer.Option("--include-bgp-prefixes", help="Include BGP CIDR prefixes."),
    ] = False,
    force_shared_cdn: Annotated[
        bool,
        typer.Option("--force-shared-cdn", help="Include public IPs/ranges of shared CDNs."),
    ] = False,
) -> None:
    """Export effective rules for the library as routing artifacts."""
    state = _state(context)
    requested_sites = [*(sites or ()), *(site or ())]
    try:
        with ExportService(state.db_path, config=state.config) as service:
            result = service.export(
                output_dir=output,
                exporter=format_name,
                mode=mode,
                policy=policy,
                layout=layout,
                overlap=overlap,
                include_passive=include_passive,
                include_bgp_prefixes=include_bgp_prefixes,
                force_shared_cdn=force_shared_cdn,
                proxy_group=proxy_group,
                sites=requested_sites,
            )
    except ExportValidationError as exc:
        _fail(str(exc), code=2)
    except ServiceError as exc:
        _fail(str(exc))
    _render_export(result)


@app.command("report")
def report_command(
    context: typer.Context,
    site_key: Annotated[
        str | None,
        typer.Argument(help="Library site key to report (current or latest scan)."),
    ] = None,
    scan_id: Annotated[
        str | None,
        typer.Option("--scan", "--scan-id", help="Specific scan UUID to report."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Path to write a standalone HTML report."),
    ] = None,
) -> None:
    """Render a terminal scan report and optionally an autonomous HTML file."""
    state = _state(context)
    try:
        with ReportService(state.db_path, config=state.config) as service:
            result = service.report(
                site_key=site_key,
                scan_id=scan_id,
                output=output,
            )
    except ReportValidationError as exc:
        _fail(str(exc), code=2)
    except ReportError as exc:
        _fail(str(exc))
    except ServiceError as exc:
        _fail(str(exc))
    Console().print(result.terminal)
    if result.output_path is not None:
        typer.echo(f"Report written to {result.output_path}")


def _print_benchmark_progress(message: str) -> None:
    print(message, flush=True)


@app.command("benchmark")
def benchmark_command(
    context: typer.Context,
    benchmarks_yaml: Annotated[
        Path,
        typer.Argument(help="Path to a benchmarks.yaml specification file."),
    ] = Path("benchmarks.yaml"),
    output: Annotated[
        Path,
        typer.Option(
            "--output",
            "-o",
            help="Path to the HTML report file or a directory for benchmark-report.html.",
        ),
    ] = Path("benchmark-report.html"),
    interactive: Annotated[
        bool,
        typer.Option("--interactive", help="Open visible browser windows during scans."),
    ] = False,
    profile_dir: Annotated[
        Path | None,
        typer.Option("--profile-dir", help="Persistent Chromium profile directory."),
    ] = None,
) -> None:
    """Scan benchmark sites and write HTML plus benchmark-summary.json."""
    state = _state(context)
    mode = ScanMode.INTERACTIVE if interactive else ScanMode.HEADLESS
    try:
        spec = load_benchmark_spec(benchmarks_yaml)
        service = BenchmarkService(config=state.config)
        result = asyncio.run(
            service.benchmark(
                spec,
                output=output,
                mode=mode,
                profile_dir=None if profile_dir is None else str(profile_dir),
                progress=_print_benchmark_progress,
            )
        )
    except BenchmarkLoadError as exc:
        _fail(str(exc), code=2)
    except BenchmarkOutputError as exc:
        _fail(str(exc))
    except ServiceError as exc:
        _fail(str(exc))
    Console().print(result.terminal)
    typer.echo(f"Benchmark HTML written to {result.html_path}")
    typer.echo(f"Benchmark summary written to {result.summary_path}")
    if result.summary.sites_failed:
        raise typer.Exit(code=1)


@app.command("web")
def web_command(
    context: typer.Context,
    host: Annotated[
        str,
        typer.Option("--host", help="Bind host for the local web server."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", help="Bind port for the local web server."),
    ] = 8765,
    no_browser: Annotated[
        bool,
        typer.Option("--no-browser", help="Do not open the browser automatically."),
    ] = False,
) -> None:
    """Start the optional local web interface."""
    state = _state(context)
    from ip_finder.web.context import default_web_context
    from ip_finder.web.errors import WebError
    from ip_finder.web.server import run_web

    try:
        web_context = default_web_context(config=state.config, db_path=state.db_path)
        run_web(
            web_context,
            host=host,
            port=port,
            open_browser=not no_browser,
        )
    except WebError as exc:
        _fail(str(exc))


def main() -> None:
    """Run the ip-finder CLI."""
    app()
