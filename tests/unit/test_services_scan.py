from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from pydantic import SecretStr

from ip_finder.config import AppConfig, AsnSettings, DnsSettings
from ip_finder.contracts import (
    ProxyConfig,
    RulesBundle,
    ScanMode,
    ScanRequest,
    ScanResult,
)
from ip_finder.core import (
    BrowserSessionFactory,
    EnrichmentOptions,
    HostCollapser,
)
from ip_finder.services.errors import (
    DatabaseError,
    InvalidSiteError,
    RulesetFailure,
    ScanError,
    SiteDoesNotExistError,
)
from ip_finder.services.library import LibraryService
from ip_finder.services.scan import (
    ScanService,
    enrichment_options_from_config,
)
from ip_finder.storage import (
    Database,
    ScanRepository,
    SiteRepository,
    SqliteEnrichmentCache,
)
from tests.unit.factories import (
    FIXED_START,
    make_host_record,
    make_ip_record,
    make_scan_result,
)


class _Clock:
    def __init__(self, start: datetime = FIXED_START) -> None:
        self.value = start

    def __call__(self) -> datetime:
        current = self.value
        self.value += timedelta(seconds=10)
        return current


def _capture_fake(
    clock: _Clock,
    captured: list[ScanRequest],
    *,
    error: Exception | None = None,
) -> Callable[..., ScanResult]:
    def capture(
        request: ScanRequest,
        *,
        rules: RulesBundle,
        collapser: HostCollapser,
        session_factory: BrowserSessionFactory | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> ScanResult:
        del rules, session_factory
        captured.append(request)
        if error is not None:
            raise error
        timestamp = clock() if now is None else now()
        hostname = urlsplit(request.url).hostname
        assert hostname is not None
        site_key = collapser.collapse(hostname)
        host = make_host_record(
            hostname,
            canonical_key=site_key,
            ips=(make_ip_record("93.184.216.34"),),
        )
        return make_scan_result(
            hosts=(host,),
            site_key=site_key,
            requested_url=request.url,
            mode=request.mode,
            scan_id=uuid4(),
            started_at=timestamp,
            finished_at=timestamp + timedelta(seconds=1),
        )

    return capture


def _enrich_fake(
    calls: list[dict[str, object]],
    *,
    error: Exception | None = None,
    write_cache: bool = False,
) -> Callable[..., Awaitable[ScanResult]]:
    async def enrich(scan: ScanResult, **kwargs: object) -> ScanResult:
        calls.append(kwargs)
        if error is not None:
            raise error
        if write_cache:
            cache = kwargs.get("asn_cache")
            clock = kwargs.get("now")
            if isinstance(cache, SqliteEnrichmentCache) and callable(clock):
                cache.put_success(
                    "asn:93.184.216.34",
                    address="93.184.216.34",
                    asn=15133,
                    asn_name="Example Edge",
                    bgp_prefix="93.184.216.0/24",
                    now=clock(),
                    success_ttl_days=3,
                )
        return scan

    return enrich


def _add_site(
    db_path: Path,
    *,
    config: AppConfig,
    rules: RulesBundle,
    collapser: HostCollapser,
    url: str = "https://www.example.com/path",
    now: Callable[[], datetime] | None = None,
) -> None:
    with LibraryService(
        db_path,
        config=config,
        rules=rules,
        collapser=collapser,
        now=now,
    ) as library:
        library.add_site(url)


def test_scan_service_captures_enriches_saves_and_uses_sqlite_cache(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    config = AppConfig(
        proxy=ProxyConfig(
            server="socks5://127.0.0.1:1080",
            username="user",
            password=SecretStr("super-secret-password"),
        ),
        dns=DnsSettings(system_fallback=False, timeout_s=2.5),
        asn=AsnSettings(success_ttl_days=3, error_ttl_hours=2.0, timeout_s=3.5),
    )
    db_path = tmp_path / "scan.db"
    clock = _Clock()
    _add_site(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    )

    captured: list[ScanRequest] = []
    enrich_calls: list[dict[str, object]] = []
    service = ScanService(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    )
    with service:
        scan = asyncio.run(
            service.scan_site(
                "example.com",
                mode=ScanMode.INTERACTIVE,
                capture_fn=_capture_fake(clock, captured),
                enrich_fn=_enrich_fake(enrich_calls, write_cache=True),
            )
        )

    assert len(captured) == 1
    request = captured[0]
    assert request.url == "https://www.example.com/path"
    assert request.mode is ScanMode.INTERACTIVE
    assert request.capture == config.capture
    assert request.proxy is not None
    assert request.proxy.server == "socks5://127.0.0.1:1080"
    assert request.proxy.password is not None
    assert request.proxy.password.get_secret_value() == "super-secret-password"

    assert len(enrich_calls) == 1
    enrich_kwargs = enrich_calls[0]
    assert enrich_kwargs["rules"] is bundled_rules
    assert enrich_kwargs["options"] == enrichment_options_from_config(config)
    assert isinstance(enrich_kwargs["asn_cache"], SqliteEnrichmentCache)
    assert enrich_kwargs["now"] is clock

    options = enrichment_options_from_config(config)
    assert isinstance(options, EnrichmentOptions)
    assert options.proxy_configured is True
    assert options.system_fallback is False
    assert options.dns_timeout_s == 2.5
    assert options.asn_timeout_s == 3.5
    assert options.success_ttl_days == 3
    assert options.error_ttl_hours == 2.0
    assert options.enrich_passive is False

    database = Database(db_path)
    database.migrate()
    try:
        scans = ScanRepository(database)
        assert scans.get_current("example.com") == scan
        assert scans.history_count("example.com") == 1
        assert scans.latest_history("example.com") == scan
        site = SiteRepository(database).require("example.com")
        assert site.status == "ok"
        assert site.last_scan_id == str(scan.scan_id)
        assert site.last_error is None
        rows = database.connection().execute("SELECT payload_json FROM current_state").fetchall()
        assert rows
        payload = str(rows[0][0])
        assert "super-secret-password" not in payload
        assert "secret" not in payload

        cache = SqliteEnrichmentCache(database, now=clock)
        cached = cache.get(
            "asn:93.184.216.34",
            now=FIXED_START + timedelta(days=1),
        )
        assert cached is not None
        assert cached.asn == 15133
        assert cached.bgp_prefix == "93.184.216.0/24"
    finally:
        database.close()


def test_scan_service_repeated_scans_preserve_history_and_replace_current(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    config = AppConfig()
    db_path = tmp_path / "repeat.db"
    clock = _Clock()
    _add_site(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    )
    captured: list[ScanRequest] = []
    enrich_calls: list[dict[str, object]] = []
    with ScanService(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    ) as service:
        first = asyncio.run(
            service.scan_site(
                "example.com",
                capture_fn=_capture_fake(clock, captured),
                enrich_fn=_enrich_fake(enrich_calls),
            )
        )
        second = asyncio.run(
            service.scan_site(
                "www.example.com",
                capture_fn=_capture_fake(clock, captured),
                enrich_fn=_enrich_fake(enrich_calls),
            )
        )

    assert first.scan_id != second.scan_id
    database = Database(db_path)
    database.migrate()
    try:
        scans = ScanRepository(database)
        history = scans.get_history("example.com")
        assert [item.scan_id for item in history] == [second.scan_id, first.scan_id]
        assert scans.get_scan(first.scan_id) == first
        assert scans.get_current("example.com") == second
        assert scans.history_count("example.com") == 2
        assert SiteRepository(database).require("example.com").status == "ok"
    finally:
        database.close()


def test_scan_service_failure_marks_error_and_keeps_previous_state(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    config = AppConfig()
    db_path = tmp_path / "failure.db"
    clock = _Clock()
    _add_site(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    )
    captured: list[ScanRequest] = []
    calls: list[dict[str, object]] = []
    with ScanService(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    ) as service:
        first = asyncio.run(
            service.scan_site(
                "example.com",
                capture_fn=_capture_fake(clock, captured),
                enrich_fn=_enrich_fake(calls),
            )
        )
        with pytest.raises(ScanError, match="capture broke"):
            asyncio.run(
                service.scan_site(
                    "example.com",
                    capture_fn=_capture_fake(
                        clock,
                        captured,
                        error=RuntimeError("capture broke"),
                    ),
                    enrich_fn=_enrich_fake(calls),
                )
            )
        with pytest.raises(ScanError, match="enrich broke"):
            asyncio.run(
                service.scan_site(
                    "example.com",
                    capture_fn=_capture_fake(clock, captured),
                    enrich_fn=_enrich_fake(
                        calls,
                        error=RuntimeError("enrich broke"),
                    ),
                )
            )
        latest = asyncio.run(
            service.scan_site(
                "example.com",
                capture_fn=_capture_fake(clock, captured),
                enrich_fn=_enrich_fake(calls),
            )
        )

    database = Database(db_path)
    database.migrate()
    try:
        site = SiteRepository(database).require("example.com")
        scans = ScanRepository(database)
        assert site.status == "ok"
        assert site.last_error is None
        assert site.last_scan_id == str(latest.scan_id)
        assert scans.history_count("example.com") == 2
        assert scans.get_scan(first.scan_id) == first
        assert scans.get_current("example.com") == latest
    finally:
        database.close()


def test_scan_service_failure_status_preserved_when_no_new_scan(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    config = AppConfig()
    db_path = tmp_path / "first-failure.db"
    clock = _Clock()
    _add_site(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    )
    with (
        ScanService(
            db_path,
            config=config,
            rules=bundled_rules,
            collapser=host_collapser,
            now=clock,
        ) as service,
        pytest.raises(ScanError, match="capture broke"),
    ):
        asyncio.run(
            service.scan_site(
                "example.com",
                capture_fn=_capture_fake(
                    clock,
                    [],
                    error=RuntimeError("capture broke"),
                ),
                enrich_fn=_enrich_fake([]),
            )
        )
    database = Database(db_path)
    database.migrate()
    try:
        site = SiteRepository(database).require("example.com")
        assert site.status == "error"
        assert site.last_error is not None
        assert "capture broke" in site.last_error
        assert ScanRepository(database).get_current("example.com") is None
        assert ScanRepository(database).history_count("example.com") == 0
    finally:
        database.close()


def test_scan_service_runs_capture_without_running_event_loop(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    config = AppConfig()
    db_path = tmp_path / "capture-thread.db"
    clock = _Clock()
    _add_site(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    )
    captured: list[ScanRequest] = []
    base_capture = _capture_fake(clock, captured)
    loop_errors: list[RuntimeError] = []

    def capture(
        request: ScanRequest,
        *,
        rules: RulesBundle,
        collapser: HostCollapser,
        session_factory: BrowserSessionFactory | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> ScanResult:
        try:
            asyncio.get_running_loop()
        except RuntimeError as exc:
            loop_errors.append(exc)
        else:
            raise AssertionError("capture_impl ran inside an active asyncio loop")
        return base_capture(
            request,
            rules=rules,
            collapser=collapser,
            session_factory=session_factory,
            now=now,
        )

    with ScanService(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
        now=clock,
    ) as service:
        scan = asyncio.run(
            service.scan_site(
                "example.com",
                capture_fn=capture,
                enrich_fn=_enrich_fake([]),
            )
        )

    assert scan.site_key == "example.com"
    assert len(captured) == 1
    assert len(loop_errors) == 1


def test_scan_service_missing_invalid_database_and_ruleset_errors(
    tmp_path: Path,
    bundled_rules: RulesBundle,
    host_collapser: HostCollapser,
) -> None:
    config = AppConfig()
    db_path = tmp_path / "errors.db"
    _add_site(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
    )
    with ScanService(
        db_path,
        config=config,
        rules=bundled_rules,
        collapser=host_collapser,
    ) as service:
        with pytest.raises(SiteDoesNotExistError):
            asyncio.run(
                service.scan_site(
                    "missing.org",
                    capture_fn=_capture_fake(_Clock(), []),
                    enrich_fn=_enrich_fake([]),
                )
            )
        with pytest.raises(InvalidSiteError):
            asyncio.run(service.scan_site("bad key"))

    unavailable = ScanService(
        tmp_path,
        config=AppConfig(),
        rules=bundled_rules,
        collapser=host_collapser,
    )
    with pytest.raises(DatabaseError, match="directory"):
        asyncio.run(unavailable.scan_site("example.com"))
    unavailable.close()

    rules_failure = ScanService(
        tmp_path / "rules-failure.db",
        config=AppConfig(rulesets_dir=tmp_path / "missing-rules"),
    )
    with pytest.raises(RulesetFailure, match="does not exist"):
        asyncio.run(rules_failure.scan_site("example.com"))
    rules_failure.close()
