"""Shared fixtures for offline unit tests."""

from __future__ import annotations

from collections.abc import Iterator
from importlib import resources

import pytest

from ip_finder.contracts import RulesBundle
from ip_finder.core import HostCollapser, TldextractPslResolver
from ip_finder.services.rulesets import load_rulesets


@pytest.fixture(scope="session")
def bundled_rules() -> RulesBundle:
    return load_rulesets()


@pytest.fixture(scope="session")
def psl_resolver() -> Iterator[TldextractPslResolver]:
    snapshot = resources.files("ip_finder.rulesets").joinpath("public_suffix_list.dat")
    with resources.as_file(snapshot) as snapshot_path:
        yield TldextractPslResolver.from_snapshot_uri(snapshot_path.as_uri())


@pytest.fixture(scope="session")
def host_collapser(
    psl_resolver: TldextractPslResolver,
    bundled_rules: RulesBundle,
) -> HostCollapser:
    return HostCollapser(psl_resolver, bundled_rules.collapse)
