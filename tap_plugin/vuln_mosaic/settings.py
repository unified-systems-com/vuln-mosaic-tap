"""Operator settings: one file on the operator's filesystem, validated at load (req-vuln-mosaic-settings).

Deliberately free of any grid or Django import (req-vuln-mosaic-settings-3).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

import jsonschema

from tap_plugin.vuln_mosaic.home import resolve_home

SOURCES = ("cvelist", "kev", "epss", "nvd", "osv", "ghsa", "csaf_vex", "ubuntu_cve_tracker", "debian_security_tracker")
#: The distribution trackers, whose ``releases`` are required when enabled (req-vuln-mosaic-distro-tracker).
TRACKERS = ("ubuntu_cve_tracker", "debian_security_tracker")
DEFAULT_MAX_AGE_DAYS = 3
_DEFAULT_ENABLED = {
    "cvelist": True,
    "kev": True,
    "epss": True,
    "nvd": False,
    "osv": False,
    "ghsa": False,
    "csaf_vex": False,
    "ubuntu_cve_tracker": False,
    "debian_security_tracker": False,
}


class SettingsError(ValueError):
    """The settings file is unreadable or violates its schema; the run must not start."""


@dataclass(frozen=True)
class CsafFeed:
    """One CSAF publisher the ``csaf_vex`` source reads, every part named by the operator (req-vuln-mosaic-csaf-vex-1)."""

    name: str
    provider_metadata_url: str
    vex_directory_url: str
    product_mapper: str
    #: The publisher's directory of advisory documents, read to resolve advisory ids on the grid
    #: (req-vuln-mosaic-alias-6; George, Q486a, via atc2, 2026-12-31). Not stated: advisories are not read.
    advisory_directory_url: str | None = None

    @property
    def hosts(self) -> frozenset[str]:
        urls = (self.provider_metadata_url, self.vex_directory_url, self.advisory_directory_url)
        return frozenset(urlsplit(u).hostname or "" for u in urls if u is not None)


@dataclass(frozen=True)
class SourceSettings:
    enabled: bool
    max_age_days: int = DEFAULT_MAX_AGE_DAYS
    mode: str = "wanted"
    ecosystems: tuple[str, ...] = ()
    feeds: tuple[CsafFeed, ...] = ()
    releases: tuple[str, ...] = ()


DEFAULT_GRID_TYPES = ("compliance_core__compliance_vulnerability",)



@dataclass(frozen=True)
class GridSettings:
    enabled: bool = True
    vulnerability_types: tuple[str, ...] = DEFAULT_GRID_TYPES
    enrich: bool = True
    #: Opt-in: write the source package of installed binaries the statements name (req-vuln-mosaic-source-links).
    package_matching: bool = False


@dataclass(frozen=True)
class Settings:
    sources: Mapping[str, SourceSettings]
    grid: GridSettings = field(default_factory=GridSettings)
    immediate_fetch: bool = False
    mirror: Mapping[str, Path] = field(default_factory=lambda: MappingProxyType({}))


def load_schema(name: str) -> dict[str, Any]:
    text = resources.files("tap_plugin.vuln_mosaic").joinpath("schemas", name).read_text()
    return json.loads(text)


def _defaults() -> dict[str, SourceSettings]:
    return {name: SourceSettings(enabled=_DEFAULT_ENABLED[name]) for name in SOURCES}


def parse_settings(data: Mapping[str, Any]) -> Settings:
    given_sources = data.get("sources")
    if isinstance(given_sources, Mapping) and "alas" in given_sources:
        # Named, not just refused by the schema: an operator who had it on needs to know where its claims went.
        raise SettingsError(
            "settings invalid at sources.alas: the alas source was removed; Amazon Linux's claims come from the "
            "csaf_vex source and its amazon_linux feed (req-vuln-mosaic-csaf-vex-9). Remove sources.alas."
        )
    given_grid = data.get("grid")
    given_enrich = given_grid.get("enrich") if isinstance(given_grid, Mapping) else None
    if isinstance(given_enrich, Mapping) and "max_nodes_per_run" in given_enrich:
        # Named, not just refused by the schema, and never ignored: a limit an operator set by hand must not quietly
        # become "no limit" (req-vuln-mosaic-enrich-22; explicit over silent, Q85c).
        raise SettingsError(
            "settings invalid at grid.enrich.max_nodes_per_run: the limit moved to the refresh run configuration "
            "(req-vuln-mosaic-enrich-22). Remove grid.enrich.max_nodes_per_run from settings.json; to keep a limit, "
            "set max_nodes_per_run in the run configuration. A run configuration without it patches every node."
        )
    try:
        jsonschema.validate(dict(data), load_schema("settings.schema.json"))
    except jsonschema.ValidationError as exc:
        where = ".".join(str(p) for p in exc.absolute_path) or "(top level)"
        raise SettingsError(f"settings invalid at {where}: {exc.message}") from None
    sources = _defaults()
    for name, given in (data.get("sources") or {}).items():
        base = sources[name]
        sources[name] = SourceSettings(
            enabled=given.get("enabled", base.enabled),
            max_age_days=given.get("max_age_days", base.max_age_days),
            mode=given.get("mode", base.mode),
            ecosystems=tuple(given.get("ecosystems", base.ecosystems)),
            feeds=tuple(CsafFeed(**feed) for feed in given.get("feeds", ())),
            releases=tuple(given.get("releases", base.releases)),
        )
    _check_csaf(sources)
    _check_trackers(sources)
    mirror = {name: Path(path) for name, path in (data.get("mirror") or {}).items()}
    given_grid = data.get("grid") or {}
    grid = GridSettings(
        enabled=given_grid.get("enabled", True),
        vulnerability_types=tuple(given_grid.get("vulnerability_types", DEFAULT_GRID_TYPES)),
        enrich=(given_grid.get("enrich") or {}).get("enabled", True),
        package_matching=(given_grid.get("package_matching") or {}).get("enabled", False),
    )
    return Settings(
        sources=MappingProxyType(sources),
        grid=grid,
        immediate_fetch=bool(data.get("immediate_fetch", False)),
        mirror=MappingProxyType(mirror),
    )


def _check_csaf(sources: Mapping[str, SourceSettings]) -> None:
    """Explicit over silent: an enabled CSAF source names its feeds (req-vuln-mosaic-csaf-vex-1)."""
    csaf = sources["csaf_vex"]
    if not csaf.enabled:
        return
    if not csaf.feeds:
        raise SettingsError("settings invalid at sources.csaf_vex.feeds: an enabled csaf_vex source names its feeds")
    names = [feed.name for feed in csaf.feeds]
    if len(set(names)) != len(names):
        raise SettingsError("settings invalid at sources.csaf_vex.feeds: two feeds share a name")
    urls = [feed.provider_metadata_url for feed in csaf.feeds]
    if len(set(urls)) != len(urls):
        raise SettingsError("settings invalid at sources.csaf_vex.feeds: two feeds read one publisher's metadata")


def _check_trackers(sources: Mapping[str, SourceSettings]) -> None:
    """Explicit over silent (Q85c): an enabled tracker names the releases it reads; none is assumed (Q366e)."""
    for name in TRACKERS:
        if sources[name].enabled and not sources[name].releases:
            raise SettingsError(f"settings invalid at sources.{name}.releases: an enabled {name} source names its releases")


def load_settings(home: str | Path | None = None) -> Settings:
    """Load ``<home>/settings.json``; absent means the documented defaults."""
    path = resolve_home(home) / "settings.json"
    if path.is_symlink():
        raise SettingsError("settings.json is a symlink")
    try:
        text = path.read_text()
    except FileNotFoundError:
        return parse_settings({})
    except OSError as exc:
        raise SettingsError(f"settings.json unreadable: {exc}") from None
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SettingsError(f"settings.json is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise SettingsError("settings.json must be a JSON object")
    return parse_settings(data)
