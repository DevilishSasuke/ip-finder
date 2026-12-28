from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from uuid import uuid4

from typer.testing import CliRunner, Result

from ip_finder.cli.app import app
from ip_finder.contracts import HostRecord, SitePolicy
from ip_finder.storage import Database, ScanRepository, SiteRepository
from tests.unit.factories import (
    FIXED_END,
    FIXED_START,
    make_host_record,
    make_ip_record,
    make_scan_result,
)

runner = CliRunner()


def _text(result: Result) -> str:
    return result.output + str(getattr(result, "stderr", "") or "")


def _invoke(
    db_path: Path,
    *args: str,
    config: Path | None = None,
) -> Result:
    cli_args = ["--db", str(db_path)]
    if config is not None:
        cli_args.extend(["--config", str(config)])
    cli_args.extend(args)
    return runner.invoke(app, cli_args)


def _seed_db(
    db_path: Path,
    specs: Iterable[tuple[str, SitePolicy, tuple[HostRecord, ...]]],
) -> None:
    with Database(db_path) as database:
        database.migrate()
        sites = SiteRepository(database)
        scans = ScanRepository(database)
        for site_key, policy, hosts in specs:
            sites.add(site_key, f"https://{site_key}/", policy=policy, now=FIXED_START)
            scan = make_scan_result(
                hosts=hosts,
                site_key=site_key,
                requested_url=f"https://{site_key}/",
                final_url=f"https://{site_key}/",
                scan_id=uuid4(),
                started_at=FIXED_START,
                finished_at=FIXED_END,
            )
            scans.save_scan(scan, now=FIXED_START)


def _replace_scan(db_path: Path, site_key: str, hosts: tuple[HostRecord, ...]) -> None:
    with Database(db_path) as database:
        database.migrate()
        scan = make_scan_result(
            hosts=hosts,
            site_key=site_key,
            requested_url=f"https://{site_key}/",
            final_url=f"https://{site_key}/",
            scan_id=uuid4(),
            started_at=FIXED_START,
            finished_at=FIXED_END,
        )
        ScanRepository(database).save_scan(scan, now=FIXED_END)


def test_cli_export_all_then_diff_reports_removed_rules(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.db"
    site = "cli.example"
    _seed_db(
        db_path,
        [
            (
                site,
                SitePolicy.PROXY,
                (
                    make_host_record(
                        "www.cli.example",
                        canonical_key=site,
                        ips=(make_ip_record("93.184.216.34"),),
                    ),
                ),
            )
        ],
    )
    output = tmp_path / "out"

    first = _invoke(
        db_path,
        "export",
        "--output",
        str(output),
        "--format",
        "clash",
        "--policy",
        "proxy",
        "--mode",
        "all",
    )
    assert first.exit_code == 0, _text(first)
    first_text = _text(first)
    assert "Export completed: clash" in first_text
    assert "proxy: 2 rule(s)" in first_text
    assert "rules.yaml" in first_text
    assert (output / "rules.yaml").read_text(encoding="utf-8") == (
        "payload:\n  - DOMAIN-SUFFIX,cli.example\n  - IP-CIDR,93.184.216.34/32,no-resolve\n"
    )

    _replace_scan(
        db_path,
        site,
        (
            make_host_record(
                "www.cli.example",
                canonical_key=site,
                ips=(make_ip_record("93.184.216.35"),),
            ),
        ),
    )
    second = _invoke(
        db_path,
        "export",
        "-o",
        str(output),
        "--format",
        "clash",
        "--policy",
        "proxy",
        "--mode",
        "diff",
    )
    assert second.exit_code == 0, _text(second)
    second_text = _text(second)
    assert "removed rule: ipv4_host:93.184.216.34" in second_text
    assert "removed rules: rules.yaml.removed.txt" in second_text
    assert "warning [removed_rules_present]" in second_text
    assert (output / "rules.yaml").read_text(encoding="utf-8") == (
        "payload:\n  - IP-CIDR,93.184.216.35/32,no-resolve\n"
    )
    assert (output / "rules.yaml.removed.txt").read_text(encoding="utf-8") == (
        "ipv4_host:93.184.216.34\n"
    )


def test_cli_export_warning_includes_rule_context(tmp_path: Path) -> None:
    db_path = tmp_path / "cli-warning.db"
    address = "2606:2800:220:1:248:1893:25c8:1946"
    _seed_db(
        db_path,
        [
            (
                "ipv6.example",
                SitePolicy.PROXY,
                (
                    make_host_record(
                        "www.ipv6.example",
                        canonical_key="ipv6.example",
                        ips=(make_ip_record(address),),
                    ),
                ),
            )
        ],
    )
    output = tmp_path / "keenetic"
    result = _invoke(
        db_path,
        "export",
        "-o",
        str(output),
        "--format",
        "keenetic_bat",
        "--policy",
        "proxy",
    )
    assert result.exit_code == 0, _text(result)
    text = _text(result)
    assert "warning [ipv6_unsupported]" in text
    assert f"(rule=ipv6_host:{address})" in text
    assert (output / "routes.bat").read_text(encoding="utf-8") == ""


def test_cli_export_combined_uses_flag_and_config_proxy_group(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.db"
    _seed_db(
        db_path,
        [
            (
                "a.example",
                SitePolicy.PROXY,
                (
                    make_host_record(
                        "www.a.example",
                        canonical_key="a.example",
                        ips=(make_ip_record("93.184.216.34"),),
                    ),
                ),
            ),
            (
                "b.example",
                SitePolicy.DIRECT,
                (
                    make_host_record(
                        "www.b.example",
                        canonical_key="b.example",
                        ips=(make_ip_record("93.184.216.40"),),
                    ),
                ),
            ),
        ],
    )
    flag_output = tmp_path / "flag"
    flagged = _invoke(
        db_path,
        "export",
        "-o",
        str(flag_output),
        "--format",
        "clash",
        "--policy",
        "all",
        "--layout",
        "combined",
        "--overlap",
        "prefer-direct",
        "--proxy-group",
        "VPN",
    )
    assert flagged.exit_code == 0, _text(flagged)
    assert "VPN" in (flag_output / "rules.yaml").read_text(encoding="utf-8")
    assert "DIRECT" in (flag_output / "rules.yaml").read_text(encoding="utf-8")
    assert "mode=all policy=all layout=combined" in _text(flagged)

    config_path = tmp_path / "config.toml"
    config_path.write_text(
        '[export]\nclash_proxy_group = "CfgGroup"\n',
        encoding="utf-8",
    )
    config_output = tmp_path / "config"
    configured = _invoke(
        db_path,
        "export",
        "-o",
        str(config_output),
        "--format",
        "clash",
        "--policy",
        "all",
        "--layout",
        "combined",
        "--overlap",
        "prefer-direct",
        config=config_path,
    )
    assert configured.exit_code == 0, _text(configured)
    content = (config_output / "rules.yaml").read_text(encoding="utf-8")
    assert "DOMAIN-SUFFIX,a.example,CfgGroup" in content
    assert "DOMAIN-SUFFIX,b.example,DIRECT" in content


def test_cli_export_selects_sites_by_option_and_positional_argument(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.db"

    def host(site_key: str) -> tuple[HostRecord, ...]:
        return (
            make_host_record(
                f"www.{site_key}",
                canonical_key=site_key,
                ips=(make_ip_record("93.184.216.34"),),
            ),
        )

    _seed_db(
        db_path,
        [
            ("a.example", SitePolicy.PROXY, host("a.example")),
            ("b.example", SitePolicy.PROXY, host("b.example")),
        ],
    )
    option_output = tmp_path / "option"
    option_result = _invoke(
        db_path,
        "export",
        "-o",
        str(option_output),
        "--format",
        "plain",
        "--policy",
        "proxy",
        "--site",
        "a.example",
    )
    assert option_result.exit_code == 0, _text(option_result)
    assert (option_output / "domains.txt").read_text(encoding="utf-8") == "a.example\n"
    assert "proxy: 2 rule(s)" in _text(option_result)

    positional_output = tmp_path / "positional"
    positional_result = _invoke(
        db_path,
        "export",
        "-o",
        str(positional_output),
        "--format",
        "plain",
        "--policy",
        "proxy",
        "b.example",
    )
    assert positional_result.exit_code == 0, _text(positional_result)
    assert (positional_output / "domains.txt").read_text(encoding="utf-8") == "b.example\n"


def test_cli_export_validation_errors_and_no_partial_output(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.db"
    _seed_db(
        db_path,
        [
            (
                "a.example",
                SitePolicy.PROXY,
                (
                    make_host_record(
                        "www.a.example",
                        canonical_key="a.example",
                        ips=(make_ip_record("93.184.216.34"),),
                    ),
                ),
            ),
        ],
    )

    for exporter in ("plain", "keenetic_bat"):
        output = tmp_path / f"combined-{exporter}"
        result = _invoke(
            db_path,
            "export",
            "-o",
            str(output),
            "--format",
            exporter,
            "--policy",
            "all",
            "--layout",
            "combined",
        )
        assert result.exit_code == 2, _text(result)
        assert "Error:" in _text(result)
        assert "combined" in _text(result)
        assert not output.exists()

    wrong_policy = _invoke(
        db_path,
        "export",
        "-o",
        str(tmp_path / "wrong-policy"),
        "--format",
        "clash",
        "--policy",
        "proxy",
        "--layout",
        "combined",
    )
    assert wrong_policy.exit_code == 2, _text(wrong_policy)
    assert "combined layout requires policy=all" in _text(wrong_policy)

    unknown_format = _invoke(
        db_path,
        "export",
        "-o",
        str(tmp_path / "unknown"),
        "--format",
        "wireguard",
    )
    assert unknown_format.exit_code == 2, _text(unknown_format)
    assert "Unknown export format" in _text(unknown_format)

    bad_group = _invoke(
        db_path,
        "export",
        "-o",
        str(tmp_path / "bad-group"),
        "--format",
        "clash",
        "--policy",
        "all",
        "--layout",
        "combined",
        "--proxy-group",
        "bad,group",
    )
    assert bad_group.exit_code == 2, _text(bad_group)
    assert "proxy group" in _text(bad_group)

    missing_site = _invoke(
        db_path,
        "export",
        "-o",
        str(tmp_path / "missing"),
        "--site",
        "missing.example",
    )
    assert missing_site.exit_code == 1, _text(missing_site)
    assert "missing.example" in _text(missing_site)
