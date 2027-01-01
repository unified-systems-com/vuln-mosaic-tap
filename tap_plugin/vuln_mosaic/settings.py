"""Settings: where data is fetched from, in one file on the operator's filesystem, and what a run does, in the
refresh run configuration (req-vuln-mosaic-settings, req-vuln-mosaic-run-policy).

The file (``<home>/settings.json``) holds the locations: the CSAF feeds, the mirrors, and ``immediate_fetch``.
A run's policy (which sources are on, how old each may get, the cvelist mode, the OSV ecosystems, the tracker
releases) is the run configuration's. Each run writes the policy it used to ``<home>/run-policy.json``, and a
caller outside a run (a lookup, a panel, the management command) reads that file.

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
#: Where each run writes the policy it used (req-vuln-mosaic-run-policy-3).
RUN_POLICY_FILE = "run-policy.json"
#: The keys of one source that are a run's policy, not a location. ``feeds`` alone stays in the file.
POLICY_KEYS = ("enabled", "max_age_days", "mode", "ecosystems", "releases")
#: The age a caller outside a run uses while no run has written its policy: none is assumed, so every dataset
#: reads stale (req-vuln-mosaic-run-policy-4). Not a default for any run.
NO_POLICY_MAX_AGE_DAYS = 0
NO_POLICY = "no refresh run has written its policy yet"
#: What settings.json meant, up to run configuration version 5, where it left a key out. Read ONLY by the upgrade of
#: a version 5 run configuration (``former_file_policy``); nothing else defaults a policy value.
FORMER_MAX_AGE_DAYS = 3
FORMER_ENABLED = {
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


class NoRunPolicy(SettingsError):
    """A refresh was asked for outside a collector run, and no run has written its policy yet."""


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
    max_age_days: int
    mode: str = "wanted"
    ecosystems: tuple[str, ...] = ()
    feeds: tuple[CsafFeed, ...] = ()
    releases: tuple[str, ...] = ()


@dataclass(frozen=True)
class GridSettings:
    """What one refresh run does with the grid. Every field is the run configuration's (req-vuln-mosaic-enrich-23),
    and the settings file holds none of them. The first three have no default. ``package_matching`` is the one
    optional choice: a configuration that does not state it has it off (George, Q484, via atc2, 2026-12-31)."""

    enabled: bool
    vulnerability_types: tuple[str, ...]
    enrich: bool
    package_matching: bool = False


@dataclass(frozen=True)
class Settings:
    sources: Mapping[str, SourceSettings]
    #: The run configuration's grid choices, set by the collector for its run. ``None`` on settings read from the
    #: file alone: such a caller (the management command, a lookup, a panel) does no grid work.
    grid: GridSettings | None = None
    immediate_fetch: bool = False
    mirror: Mapping[str, Path] = field(default_factory=lambda: MappingProxyType({}))
    #: Which run configuration's policy ``sources`` holds: its id, as the run wrote it, or the run's own while it
    #: runs. ``None`` when no run has written a policy: every source then reads off and every dataset stale.
    policy_from: str | None = None


@dataclass(frozen=True)
class FileSettings:
    """What settings.json holds: locations, and the lookup path's ``immediate_fetch``."""

    feeds: tuple[CsafFeed, ...] = ()
    immediate_fetch: bool = False
    mirror: Mapping[str, Path] = field(default_factory=lambda: MappingProxyType({}))


def run_grid(settings: Settings) -> GridSettings:
    """The grid choices of the run these settings belong to. Raises when there are none: grid work was asked of
    settings read from the file alone, which state no grid choice, and nothing here assumes one."""
    if settings.grid is None:
        raise SettingsError(
            "no grid choices: the grid read and write are a refresh run configuration's (grid_enabled, "
            "grid_vulnerability_types, grid_enrich_enabled), and these settings come from no run"
        )
    return settings.grid


def load_schema(name: str) -> dict[str, Any]:
    text = resources.files("tap_plugin.vuln_mosaic").joinpath("schemas", name).read_text()
    return json.loads(text)


_AGE = {"type": "integer", "minimum": 1}


def _source_schema(title: str, enabled: str, age: str, more: Mapping[str, Any] | None = None) -> dict[str, Any]:
    properties: dict[str, Any] = {
        "enabled": {"type": "boolean", "title": "Enabled", "description": enabled},
        "max_age_days": {**_AGE, "title": "Maximum age, in days", "description": age},
        **(more or {}),
    }
    return {"type": "object", "title": title, "additionalProperties": False, "required": list(properties), "properties": properties}


_ON = "Whether a run fetches this source."
_OLD = "A dataset checked longer ago than this is stale."
_RELEASES = "Required and not empty when the source is enabled; no release is assumed. A claim on a release not listed is not written, and one already written is withdrawn the next time its CVE is read."
#: The run configuration's ``sources`` object, and the shape of the policy file's (req-vuln-mosaic-run-policy-1).
#: Every source and every key is required: nothing is defaulted.
SOURCES_SCHEMA: dict[str, Any] = {
    "type": "object",
    "title": "Sources",
    "description": "What a run fetches: each source on or off, how old it may get, and what it reads. Where a source "
    "is fetched from (the CSAF feeds, the mirrors) is settings.json's, in the plugin data directory.",
    "additionalProperties": False,
    "required": list(SOURCES),
    "properties": {
        "cvelist": _source_schema(
            "cvelist: CVE records",
            _ON,
            _OLD,
            {
                "mode": {
                    "enum": ["wanted", "full"],
                    "title": "Mode",
                    "description": "wanted holds only the ids consumers and the grid name; full holds every record (about 0.7 GB).",
                }
            },
        ),
        "kev": _source_schema("kev: CISA Known Exploited Vulnerabilities", _ON, _OLD),
        "epss": _source_schema("epss: FIRST EPSS scores", _ON, _OLD),
        "nvd": _source_schema("nvd: NVD API 2.0", _ON, _OLD),
        "osv": _source_schema(
            "osv: OSV advisories",
            _ON + " Large: one whole zip per ecosystem, and two builds are kept.",
            _OLD,
            {
                "ecosystems": {
                    "type": "array",
                    "title": "Ecosystems",
                    "description": "Ecosystem names to hold, each of which must also appear in the bucket's ecosystems.txt.",
                    "uniqueItems": True,
                    "items": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9 ._:-]{0,63}(?![\\s\\S])"},
                }
            },
        ),
        "ghsa": _source_schema("ghsa: GitHub Security Advisories", _ON, _OLD),
        "csaf_vex": _source_schema(
            "csaf_vex: CSAF VEX publishers",
            _ON + " On, settings.json must name at least one feed, or a run refuses the configuration.",
            "The dataset is stale once its last whole check is older than this.",
        ),
        "ubuntu_cve_tracker": _source_schema(
            "ubuntu_cve_tracker: Ubuntu CVE Tracker",
            _ON,
            _OLD + " A held tracker file is read again once its last check is older than this.",
            {
                "releases": {
                    "type": "array",
                    "title": "Releases",
                    "description": "The tracker release keys to read: a codename (jammy, noble), or a pocket and a codename (esm-infra/focal). " + _RELEASES,
                    "uniqueItems": True,
                    "items": {"type": "string", "pattern": "^[a-z][a-z0-9-]*(/[a-z][a-z0-9-]*)?(?![\\s\\S])"},
                }
            },
        ),
        "debian_security_tracker": _source_schema(
            "debian_security_tracker: Debian security tracker",
            _ON,
            _OLD,
            {
                "releases": {
                    "type": "array",
                    "title": "Releases",
                    "description": "The Debian codenames to read (bookworm, trixie). " + _RELEASES,
                    "uniqueItems": True,
                    "items": {"type": "string", "pattern": "^[a-z][a-z0-9-]*(?![\\s\\S])"},
                }
            },
        ),
    },
}


def moved_keys(data: Mapping[str, Any]) -> list[str]:
    """The run-policy keys a settings file still carries, dotted (``sources.kev.enabled``), in file order."""
    sources = data.get("sources")
    if not isinstance(sources, Mapping):
        return []
    return [f"sources.{name}.{key}" for name, given in sources.items() if isinstance(given, Mapping) for key in given if key in POLICY_KEYS]


def moved_problem(data: Mapping[str, Any], run_sources: Mapping[str, Any] | None = None) -> str | None:
    """The sentence refusing a settings file that still carries a run's policy, or None (req-vuln-mosaic-run-policy-2).
    Each key is named with the value the file gives it and, inside a run, the value its run configuration holds."""
    keys = moved_keys(data)
    if not keys:
        return None

    def one(key: str) -> str:
        _, name, field_name = key.split(".")
        said = f"{key} = {json.dumps(data['sources'][name][field_name])}"
        held = (run_sources or {}).get(name)
        if not isinstance(held, Mapping) or field_name not in held:
            return said
        return f"{said} (the run configuration holds {json.dumps(held[field_name])})"

    named = "; ".join(one(key) for key in keys)
    return (
        f"settings invalid at {keys[0]}: the sources' run policy moved to the refresh run configuration (version 6), "
        f"under sources.<name>, key for key. settings.json still carries: {named}. Check each against the run "
        "configuration, which an upgrade from version 5 filled from this file, then remove them from settings.json. "
        "Only sources.csaf_vex.feeds, mirror and immediate_fetch stay in the file."
    )


def parse_file(data: Mapping[str, Any], run_sources: Mapping[str, Any] | None = None) -> FileSettings:
    """The settings file's content, validated. A key that moved to the run configuration is refused, never ignored."""
    given_sources = data.get("sources")
    if isinstance(given_sources, Mapping) and "alas" in given_sources:
        # Named, not just refused by the schema: an operator who had it on needs to know where its claims went.
        raise SettingsError(
            "settings invalid at sources.alas: the alas source was removed; Amazon Linux's claims come from the "
            "csaf_vex source and its amazon_linux feed (req-vuln-mosaic-csaf-vex-9). Remove sources.alas."
        )
    if "grid" in data:
        # Named, not just refused by the schema, and never ignored: a grid read or write an operator turned off by
        # hand must not quietly come back on (req-vuln-mosaic-enrich-23; explicit over silent, Q85c).
        raise SettingsError(
            "settings invalid at grid: the grid settings moved to the refresh run configuration "
            "(req-vuln-mosaic-enrich-23). Remove grid from settings.json and state grid_enabled, "
            "grid_vulnerability_types and grid_enrich_enabled in the run configuration, which requires all three; "
            "max_nodes_per_run, if it was set here, is the run configuration's optional field of the same name."
        )
    moved = moved_problem(data, run_sources)
    if moved is not None:
        # Named, never ignored: a source an operator believes is on, or off, must not be decided somewhere else unseen.
        raise SettingsError(moved)
    try:
        jsonschema.validate(dict(data), load_schema("settings.schema.json"))
    except jsonschema.ValidationError as exc:
        where = ".".join(str(p) for p in exc.absolute_path) or "(top level)"
        raise SettingsError(f"settings invalid at {where}: {exc.message}") from None
    feeds = tuple(CsafFeed(**feed) for feed in ((data.get("sources") or {}).get("csaf_vex") or {}).get("feeds", ()))
    names = [feed.name for feed in feeds]
    if len(set(names)) != len(names):
        raise SettingsError("settings invalid at sources.csaf_vex.feeds: two feeds share a name")
    urls = [feed.provider_metadata_url for feed in feeds]
    if len(set(urls)) != len(urls):
        raise SettingsError("settings invalid at sources.csaf_vex.feeds: two feeds read one publisher's metadata")
    mirror = {name: Path(path) for name, path in (data.get("mirror") or {}).items()}
    return FileSettings(feeds=feeds, immediate_fetch=bool(data.get("immediate_fetch", False)), mirror=MappingProxyType(mirror))


def parse_policy(sources: Any, where: str = "the run configuration") -> dict[str, SourceSettings]:
    """A run's policy from the ``sources`` object of a run configuration or of the policy file, validated: every
    source and every key stated."""
    try:
        jsonschema.validate(sources, SOURCES_SCHEMA)
    except jsonschema.ValidationError as exc:
        at = ".".join(str(p) for p in ("sources", *exc.absolute_path))
        raise SettingsError(f"{where} is invalid at {at}: {exc.message}") from None
    return {
        name: SourceSettings(
            enabled=given["enabled"],
            max_age_days=given["max_age_days"],
            mode=given.get("mode", "wanted"),
            ecosystems=tuple(given.get("ecosystems", ())),
            releases=tuple(given.get("releases", ())),
        )
        for name, given in sources.items()
    }


def combine(file: FileSettings, policy: Mapping[str, SourceSettings], policy_from: str) -> Settings:
    """One run's settings: its policy, with the file's locations. Refuses a policy the file cannot serve."""
    sources = dict(policy)
    sources["csaf_vex"] = SourceSettings(
        enabled=policy["csaf_vex"].enabled, max_age_days=policy["csaf_vex"].max_age_days, feeds=file.feeds
    )
    _check_csaf(sources)
    _check_trackers(sources)
    return Settings(
        sources=MappingProxyType(sources), immediate_fetch=file.immediate_fetch, mirror=file.mirror, policy_from=policy_from
    )


def _no_policy(file: FileSettings) -> Settings:
    """Settings while no run has written its policy: nothing is on and no age is assumed."""
    sources = {name: SourceSettings(enabled=False, max_age_days=NO_POLICY_MAX_AGE_DAYS) for name in SOURCES}
    sources["csaf_vex"] = SourceSettings(enabled=False, max_age_days=NO_POLICY_MAX_AGE_DAYS, feeds=file.feeds)
    return Settings(sources=MappingProxyType(sources), immediate_fetch=file.immediate_fetch, mirror=file.mirror)


def policy_document(sources: Mapping[str, Any], run_configuration: str, written_at: str) -> dict[str, Any]:
    return {"version": 1, "written_at": written_at, "run_configuration": run_configuration, "sources": dict(sources)}


def policy_text(sources: Mapping[str, Any], run_configuration: str, written_at: str) -> str:
    """The policy file's content. A run publishes it with ``files.publish_run_policy``, through a stage core hands out."""
    return json.dumps(policy_document(sources, run_configuration, written_at), indent=2, sort_keys=True) + "\n"


def read_policy(home: str | Path | None = None) -> tuple[dict[str, SourceSettings], str] | None:
    """The policy the last run wrote and the run configuration it names, or None when no run has written one."""
    path = resolve_home(home) / RUN_POLICY_FILE
    if path.is_symlink():
        raise SettingsError(f"{RUN_POLICY_FILE} is a symlink")
    try:
        text = path.read_text()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SettingsError(f"{RUN_POLICY_FILE} unreadable: {exc}") from None
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SettingsError(f"{RUN_POLICY_FILE} is not valid JSON: {exc}") from None
    # Exactly the document ``policy_document`` builds: its four keys and nothing else (req-vuln-mosaic-run-policy-3).
    written = (
        isinstance(data, dict)
        and set(data) == {"version", "written_at", "run_configuration", "sources"}
        and data["version"] == 1
        and isinstance(data["written_at"], str)
        and isinstance(data["run_configuration"], str)
    )
    if not written:
        raise SettingsError(f"{RUN_POLICY_FILE} is not a policy a refresh run wrote")
    return parse_policy(data.get("sources"), RUN_POLICY_FILE), data["run_configuration"]


def _read_file(home: str | Path | None) -> dict[str, Any]:
    path = resolve_home(home) / "settings.json"
    if path.is_symlink():
        raise SettingsError("settings.json is a symlink")
    try:
        text = path.read_text()
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise SettingsError(f"settings.json unreadable: {exc}") from None
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise SettingsError(f"settings.json is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise SettingsError("settings.json must be a JSON object")
    return data


def load_file(home: str | Path | None = None, run_sources: Mapping[str, Any] | None = None) -> FileSettings:
    """Load ``<home>/settings.json``; absent means no feed, no mirror and no immediate fetch."""
    return parse_file(_read_file(home), run_sources)


def run_settings(home: str | Path | None, run_sources: Any, run_configuration: str) -> Settings:
    """One run's settings: the file's locations and the ``sources`` object of the run's configuration."""
    return combine(load_file(home, run_sources if isinstance(run_sources, Mapping) else None), parse_policy(run_sources), run_configuration)


def former_file_policy(home: str | Path | None = None) -> dict[str, Any]:
    """The ``sources`` object a version 5 run configuration is upgraded with: what settings.json says for each moved
    key, and where it says nothing, what the file meant by that up to version 5 (req-vuln-mosaic-run-policy-5).
    Reads the file as it is, moved keys and all; an unreadable file raises and the upgrade is refused."""
    data = _read_file(home)
    # Only a key the file does not have "says nothing". A key holding another shape than the file's (a list or a
    # word where an object belongs, a word where a list belongs) is an invalid file, and filling in what silence
    # meant would turn it into sources switched on: refused, naming the key.
    given = _former_object(data, "sources", "sources")
    sources: dict[str, Any] = {}
    for name in SOURCES:
        said = _former_object(given, name, f"sources.{name}")
        entry: dict[str, Any] = {
            "enabled": said.get("enabled", FORMER_ENABLED[name]),
            "max_age_days": said.get("max_age_days", FORMER_MAX_AGE_DAYS),
        }
        if name == "cvelist":
            entry["mode"] = said.get("mode", "wanted")
        if name == "osv":
            entry["ecosystems"] = _former_list(said, "ecosystems", f"sources.{name}.ecosystems")
        if name in TRACKERS:
            entry["releases"] = _former_list(said, "releases", f"sources.{name}.releases")
        sources[name] = entry
    parse_policy(sources, "settings.json")
    return sources


def _former_object(holder: Mapping[str, Any], key: str, where: str) -> Mapping[str, Any]:
    if key not in holder:
        return {}
    value = holder[key]
    if not isinstance(value, Mapping):
        raise SettingsError(f"settings invalid at {where}: settings.json holds {json.dumps(value)} where an object belongs")
    return value


def _former_list(holder: Mapping[str, Any], key: str, where: str) -> list[Any]:
    if key not in holder:
        return []
    value = holder[key]
    if not isinstance(value, list):
        raise SettingsError(f"settings invalid at {where}: settings.json holds {json.dumps(value)} where a list belongs")
    return list(value)


def _check_csaf(sources: Mapping[str, SourceSettings]) -> None:
    """Explicit over silent: an enabled CSAF source names its feeds (req-vuln-mosaic-csaf-vex-1)."""
    csaf = sources["csaf_vex"]
    if not csaf.enabled:
        return
    if not csaf.feeds:
        raise SettingsError(
            "settings invalid at sources.csaf_vex.feeds: the run configuration turns csaf_vex on, and settings.json "
            "names no feed for it. Name the feeds in settings.json, or turn sources.csaf_vex.enabled off."
        )


def _check_trackers(sources: Mapping[str, SourceSettings]) -> None:
    """Explicit over silent (Q85c): an enabled tracker names the releases it reads; none is assumed (Q366e)."""
    for name in TRACKERS:
        if sources[name].enabled and not sources[name].releases:
            raise SettingsError(
                f"the run configuration is invalid at sources.{name}.releases: an enabled {name} source names its releases"
            )


def load_settings(home: str | Path | None = None) -> Settings:
    """Settings for a caller outside a run: the file's locations with the policy the last run wrote. With no
    policy written, nothing is on and every dataset reads stale (``policy_from`` is None)."""
    file = load_file(home)
    held = read_policy(home)
    if held is None:
        return _no_policy(file)
    policy, run_configuration = held
    return combine(file, policy, run_configuration)
