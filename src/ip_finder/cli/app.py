"""Command-line entry point for ip-finder."""

from typing import Annotated

import typer

from ip_finder import __version__

app = typer.Typer(
    name="ip-finder",
    help="Collect domains, IPs and CIDRs for split-tunnel routing.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"ip-finder {__version__}")
        raise typer.Exit()


@app.callback()
def root(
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


def main() -> None:
    """Run the ip-finder CLI."""
    app()
