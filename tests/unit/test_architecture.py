from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def test_import_boundaries_are_respected() -> None:
    executable_name = "lint-imports.exe" if os.name == "nt" else "lint-imports"
    executable = Path(sys.executable).with_name(executable_name)

    completed = subprocess.run(
        [str(executable)],
        cwd=PROJECT_ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )

    output = f"{completed.stdout}\n{completed.stderr}"
    assert completed.returncode == 0, output
    for expected in (
        "Layers: cli | web -> services -> domain layers -> contracts KEPT",
        "Core, storage, exporters and reporters are independent KEPT",
        "CLI must not import domain layers directly KEPT",
        "Web must not import CLI or domain layers KEPT",
        "Domain layers depend only on contracts KEPT",
        "Config depends only on contracts and paths KEPT",
        "Ruleset data package has no ip_finder imports KEPT",
        "Paths is an independent leaf module KEPT",
    ):
        assert expected in output
    assert "0 broken" in output


def test_public_core_and_contracts_api_exports_resolve() -> None:
    from ip_finder import contracts, core

    for exported in (contracts.__all__, core.__all__):
        assert len(exported) == len(set(exported))
    for name in contracts.__all__:
        assert hasattr(contracts, name)
    for name in core.__all__:
        assert hasattr(core, name)

    expected_core = {
        "DEFAULT_DOH_ENDPOINTS",
        "DEFAULT_RIPESTAT_URL",
        "AsnClient",
        "AsnLookupError",
        "AsnLookupResult",
        "CachedAsnResolver",
        "DnsLookupResult",
        "DnsResolver",
        "DohClient",
        "DohEndpoint",
        "DohEndpointLike",
        "DohQueryError",
        "DohResolver",
        "EnrichmentCache",
        "EnrichmentOptions",
        "FallbackAsnClient",
        "MemoryEnrichmentCache",
        "ResolvedAddress",
        "RipestatAsnClient",
        "SystemLookup",
        "TeamCymruAsnClient",
        "asn_cache_key",
        "canonical_ip",
        "classify_ip_scope",
        "enrich_scan_result",
        "is_fake_ip",
        "is_public_ip",
        "match_shared_cdn",
        "require_aware_utc",
        "utc_now",
        "validate_bgp_prefix",
    }
    assert expected_core <= set(core.__all__)
    assert "AsnCacheEntry" in contracts.__all__
