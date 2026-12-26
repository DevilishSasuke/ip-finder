"""Load bundled rulesets and apply optional user overlays."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Hashable, Iterator
from contextlib import contextmanager
from importlib import resources
from pathlib import Path
from typing import TypeVar

import yaml
from pydantic import BaseModel, ValidationError

from ip_finder.contracts import (
    CategoriesOverlay,
    CategoryRules,
    CdnOverlay,
    CdnRules,
    CollapseOverlay,
    CollapseRules,
    PslSnapshotInfo,
    RulesBundle,
    TrackerRules,
    TrackersOverlay,
)
from ip_finder.core import HostCollapser, TldextractPslResolver

_BUILTIN_PACKAGE = "ip_finder.rulesets"
_PSL_FILENAME = "public_suffix_list.dat"
_OVERLAY_FILENAMES = ("trackers.yaml", "categories.yaml", "collapse.yaml", "cdn.yaml")

_ModelT = TypeVar("_ModelT", bound=BaseModel)
_ItemT = TypeVar("_ItemT")
_KeyT = TypeVar("_KeyT", bound=Hashable)


class RulesetError(Exception):
    """Raised when bundled or overlay ruleset data is missing or invalid."""


def _validation_details(exc: ValidationError) -> str:
    parts: list[str] = []
    for error in exc.errors(include_url=False, include_input=False, include_context=False):
        location = ".".join(str(part) for part in error["loc"]) or "<root>"
        parts.append(f"{location}: {error['msg']}")
    return "; ".join(parts)


def _parse_yaml(text: str, source: str) -> object:
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RulesetError(f"Invalid YAML in {source}: {exc}") from exc


def _validate(model: type[_ModelT], data: object, source: str) -> _ModelT:
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise RulesetError(f"Invalid ruleset {source}: {_validation_details(exc)}") from exc


def _read_builtin_text(filename: str) -> str:
    resource = resources.files(_BUILTIN_PACKAGE).joinpath(filename)
    try:
        return resource.read_text(encoding="utf-8")
    except OSError as exc:
        raise RulesetError(f"Cannot read bundled ruleset {filename}: {exc}") from exc


def _read_builtin_bytes(filename: str) -> bytes:
    resource = resources.files(_BUILTIN_PACKAGE).joinpath(filename)
    try:
        return resource.read_bytes()
    except OSError as exc:
        raise RulesetError(f"Cannot read bundled ruleset {filename}: {exc}") from exc


def _load_builtin_model(model: type[_ModelT], filename: str) -> _ModelT:
    source = f"rulesets/{filename}"
    data = _parse_yaml(_read_builtin_text(filename), source)
    return _validate(model, data, source)


def load_psl_info() -> PslSnapshotInfo:
    """Load PSL metadata and verify that the bundled snapshot matches it."""
    info = _load_builtin_model(PslSnapshotInfo, "psl.yaml")
    snapshot = _read_builtin_bytes(_PSL_FILENAME)
    digest = hashlib.sha256(snapshot).hexdigest()
    if digest != info.sha256:
        raise RulesetError(
            f"Bundled PSL snapshot sha256 mismatch: expected {info.sha256}, got {digest}"
        )
    header = snapshot[:4096].decode("utf-8", errors="replace")
    if f"// VERSION: {info.version}" not in header:
        raise RulesetError("Bundled PSL snapshot version does not match psl.yaml")
    if f"// COMMIT: {info.commit}" not in header:
        raise RulesetError("Bundled PSL snapshot commit does not match psl.yaml")
    return info


def _merge_keyed(
    base_items: tuple[_ItemT, ...],
    additions: tuple[_ItemT, ...],
    disabled: tuple[_KeyT, ...],
    key_of: Callable[[_ItemT], _KeyT],
    label: str,
) -> tuple[_ItemT, ...]:
    merged: dict[_KeyT, _ItemT] = {key_of(item): item for item in base_items}
    added_keys = {key_of(item) for item in additions}
    for item in additions:
        merged[key_of(item)] = item
    for identifier in disabled:
        if identifier in added_keys:
            raise RulesetError(f"{label} {identifier!r} cannot be added and disabled together")
        if identifier not in merged:
            raise RulesetError(f"Cannot disable unknown {label} {identifier!r}")
        del merged[identifier]
    return tuple(merged.values())


def _rebuild(model: type[_ModelT], **data: object) -> _ModelT:
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise RulesetError(
            f"Invalid merged ruleset {model.__name__}: {_validation_details(exc)}"
        ) from exc


def _read_overlay(path: Path) -> object:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise RulesetError(f"Cannot read ruleset overlay {path}: {exc}") from exc
    return _parse_yaml(text, str(path))


def _check_overlay_entries(overlay_dir: Path) -> None:
    if not overlay_dir.exists():
        raise RulesetError(f"Ruleset overlay directory does not exist: {overlay_dir}")
    if not overlay_dir.is_dir():
        raise RulesetError(f"Ruleset overlay path is not a directory: {overlay_dir}")
    unknown = sorted(
        path.name for path in overlay_dir.iterdir() if path.name not in _OVERLAY_FILENAMES
    )
    if unknown:
        raise RulesetError("Unknown files in ruleset overlay directory: " + ", ".join(unknown))


def load_rulesets(overrides_dir: Path | None = None) -> RulesBundle:
    """Load bundled rulesets and merge optional overlay files from a directory."""
    psl = load_psl_info()
    trackers = _load_builtin_model(TrackerRules, "trackers.yaml")
    categories = _load_builtin_model(CategoryRules, "categories.yaml")
    collapse = _load_builtin_model(CollapseRules, "collapse.yaml")
    cdn = _load_builtin_model(CdnRules, "cdn.yaml")

    overlay_files: list[str] = []
    if overrides_dir is not None:
        overlay_dir = Path(overrides_dir)
        _check_overlay_entries(overlay_dir)

        trackers_path = overlay_dir / "trackers.yaml"
        if trackers_path.exists():
            trackers_overlay = _validate(
                TrackersOverlay, _read_overlay(trackers_path), str(trackers_path)
            )
            merged_trackers = _merge_keyed(
                trackers.rules,
                trackers_overlay.rules,
                trackers_overlay.disabled,
                key_of=lambda rule: rule.id,
                label="tracker rule",
            )
            trackers = _rebuild(TrackerRules, version=trackers.version, rules=merged_trackers)
            overlay_files.append("trackers.yaml")

        categories_path = overlay_dir / "categories.yaml"
        if categories_path.exists():
            categories_overlay = _validate(
                CategoriesOverlay, _read_overlay(categories_path), str(categories_path)
            )
            merged_categories = _merge_keyed(
                categories.rules,
                categories_overlay.rules,
                categories_overlay.disabled,
                key_of=lambda rule: rule.id,
                label="category rule",
            )
            categories = _rebuild(
                CategoryRules, version=categories.version, rules=merged_categories
            )
            overlay_files.append("categories.yaml")

        collapse_path = overlay_dir / "collapse.yaml"
        if collapse_path.exists():
            collapse_overlay = _validate(
                CollapseOverlay, _read_overlay(collapse_path), str(collapse_path)
            )
            merged_exceptions = _merge_keyed(
                collapse.exceptions,
                collapse_overlay.exceptions,
                collapse_overlay.disabled,
                key_of=lambda rule: rule.base,
                label="collapse exception",
            )
            collapse = _rebuild(
                CollapseRules, version=collapse.version, exceptions=merged_exceptions
            )
            overlay_files.append("collapse.yaml")

        cdn_path = overlay_dir / "cdn.yaml"
        if cdn_path.exists():
            cdn_overlay = _validate(CdnOverlay, _read_overlay(cdn_path), str(cdn_path))
            merged_providers = _merge_keyed(
                cdn.providers,
                cdn_overlay.providers,
                cdn_overlay.disabled,
                key_of=lambda provider: provider.id,
                label="CDN provider",
            )
            cdn = _rebuild(CdnRules, version=cdn.version, providers=merged_providers)
            overlay_files.append("cdn.yaml")

    return _rebuild(
        RulesBundle,
        psl=psl,
        trackers=trackers,
        categories=categories,
        collapse=collapse,
        cdn=cdn,
        overlay_files=tuple(overlay_files),
    )


@contextmanager
def open_psl_resolver() -> Iterator[TldextractPslResolver]:
    """Yield an offline PSL resolver backed by the bundled snapshot resource."""
    snapshot = resources.files(_BUILTIN_PACKAGE).joinpath(_PSL_FILENAME)
    try:
        with resources.as_file(snapshot) as snapshot_path:
            yield TldextractPslResolver.from_snapshot_uri(snapshot_path.as_uri())
    except (OSError, ValueError) as exc:
        raise RulesetError(f"Cannot open bundled PSL snapshot: {exc}") from exc


@contextmanager
def open_host_collapser(rules: RulesBundle) -> Iterator[HostCollapser]:
    """Yield a host collapser bound to the bundled PSL snapshot and rules."""
    with open_psl_resolver() as resolver:
        yield HostCollapser(resolver, rules.collapse)
