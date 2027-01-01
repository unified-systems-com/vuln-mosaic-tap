"""VulnMosaicRefreshCollector: keep the local vulnerability datasets current (req-vuln-mosaic-refresh).

Registered as ``vuln_mosaic:refresh``. It writes the stores under the plugin's data directory, patches the
vulnerability nodes already on the grid, and lands at most ONE GRIFT batch: the issuer rating nodes the grid
write gathered (req-vuln-mosaic-ratings). It reports only through the run context core hands to ``run(self, ctx)`` (tap 0.6.4,
req-tap-cares-run-report): one scope per phase, each given its terminal status the moment that phase
finishes, with counts set as the work happens, so the run page shows progress mid-run
(req-tap-cares-run-progress, req-vuln-mosaic-refresh-progress). A run in which any source failed or is stale
concludes ``partial`` or ``failed`` naming those sources, never ``complete``.
"""

from __future__ import annotations

import functools
import shutil
import uuid
from dataclasses import replace
from typing import TYPE_CHECKING, Any, ClassVar

from tap_plugin.vuln_mosaic.collectors.refresh.gridread import read_grid_ids
from tap_plugin.vuln_mosaic.collectors.refresh.gridwrite import enrich_grid
from tap_plugin.vuln_mosaic import files, vex_delta
from tap_plugin.vuln_mosaic.csaf_cvss import PREFIX as CSAF_PREFIX
from tap_plugin.vuln_mosaic.csaf_cvss import held_namespaces, namespace_problem, ranked, settings_problem
from tap_plugin.vuln_mosaic.enrich import CVSS_SOURCES, precedence_conflicts
from tap_plugin.vuln_mosaic.home import resolve_home
from tap_plugin.vuln_mosaic.locking import LockBusy
from tap_plugin.vuln_mosaic.outcome import RunReport
from tap_plugin.vuln_mosaic.progress import (
    COMPLETE,
    CSAF_PLAN,
    FAILED,
    GRID_ENRICH,
    GRID_READ,
    MALICIOUS_PACKAGES,
    NOT_ATTEMPTED,
    PARTIAL,
    RETIRE_ALAS,
    SOURCE_LINKS,
    STATEMENTS,
    TRACKER_PLANS,
    Progress,
    source_phase,
)
from tap_plugin.vuln_mosaic.refresh import ORDER, run_refresh
from tap_plugin.vuln_mosaic.settings import (
    SOURCES_SCHEMA,
    GridSettings,
    Settings,
    SettingsError,
    former_file_policy,
    run_grid,
    policy_text,
    run_settings,
)
from tap_plugin.vuln_mosaic.staleness import utcnow
from tap_plugin.vuln_mosaic.sources import (
    csaf_vex,
    cvelist,
    debian_security_tracker,
    epss,
    ghsa,
    kev,
    nvd,
    osv,
    ubuntu_cve_tracker,
)

from tap_cares.collectors.base import CollectorBase
from tap_cares.collectors.config import CollectorConfig
from tap_cares.collectors.readiness import (
    CollectorReadinessStatus,
    CollectorSelfTestResult,
    check_fail,
    check_pass,
    check_skip,
)
from tap_cares.run_report import Scope
from tap_plugins import PluginDataDirectoryError

if TYPE_CHECKING:
    from tap_cares.run_context import CollectionContext

# record_* call-site tokens (minted via scripts/log-site-id; unique within this file).
# The sources' and the grid write's own messages carry their own modules' tokens, through progress.Progress.
_SITE_STARTED = "3bd9"
_SITE_SETTINGS = "5431"
_SITE_HOME = "7c0e"
_SITE_POLICY = "4a7d"
_SITE_BUSY = "c2f7"
_SITE_FINISHED = "f2d3"
_SITE_GRID_WRITE_FAILED = "3e88"
_SITE_PRECEDENCE = "9d41"
_SITE_GRID_CHOICES = "fc6b"
_SITE_CSAF_SOURCE = "b6e0"
_SITE_STATEMENTS_REJECTED = "6b0c"
_SITE_STATEMENTS_SUBMIT = "d1d3"
_SITE_CLAIMS_REFUSED = "a94e"
_SITE_DOCUMENT_REFUSED = "c27b"

_HOSTS = {
    "cvelist": cvelist.HOSTS,
    "kev": kev.HOSTS,
    "epss": epss.HOSTS,
    "nvd": nvd.HOSTS,
    "osv": osv.HOSTS,
    "ghsa": ghsa.HOSTS,
    "ubuntu_cve_tracker": ubuntu_cve_tracker.HOSTS,
    "debian_security_tracker": debian_security_tracker.HOSTS,
}



def _hosts(name: str, settings: Settings) -> frozenset[str]:
    """A source's egress: fixed per source, except the CSAF feeds, whose hosts the operator names."""
    return csaf_vex.hosts(settings) if name == csaf_vex.SOURCE else _HOSTS[name]


# The run's scopes (req-tap-cares-run-conclusion), one per phase, named "<kind>:<key>" after it (progress.py). Plain
# names only: the report's sanitizer masks any envelope value inside a scope key, and these are fixed words, never a
# host or a URL. The statements scope is the node-creating write: one GRIFT batch per run.
STATEMENTS_BATCH_NAME = "vuln_mosaic statements"


#: One ``cvss_source_precedence`` entry: a fixed source, or a CSAF VEX publisher by namespace (req-vuln-mosaic-enrich-18).
#: A pattern, not an enum: core's form-safe schema subset has no anyOf, and the namespaces are the operator's feeds.
#: It ends in a lookahead for no character at all, not ``$``, which also matches before a final newline ("CNA\n").
_PRECEDENCE_ENTRY = "^(?:" + "|".join(CVSS_SOURCES) + "|" + CSAF_PREFIX + r"\S+)(?![\s\S])"


#: The run configuration's schema (req-vuln-mosaic-enrich-10). Everything a run does with the grid lives here: whether
#: it reads it, which types, whether it writes, and the write policy (req-vuln-mosaic-enrich-23). The dataset and
#: mirror settings stay in the operator settings file (settings.py), because the lookups and panels read them too.
#: ``max_nodes_per_run`` is the one optional field: leaving it out is the stated choice "no limit"
#: (req-vuln-mosaic-enrich-22), so it has no default and no maximum.
#: An entity-type slug, as core spells one: ``<plugin>__<type>``.
_TYPE_SLUG = "^[a-z][a-z0-9_]{0,63}__[a-z][a-z0-9_]{0,63}(?![\\s\\S])"
REFRESH_CONFIG_SCHEMA: dict[str, Any] = {
    "$id": "https://github.com/unified-systems-com/vuln-mosaic-tap/schemas/refresh.config.v6.json",
    "title": "vuln_mosaic refresh",
    "description": "What the refresh reads from the grid, and how it writes what it holds onto the grid's vulnerability records.",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "sources",
        "grid_enabled",
        "grid_vulnerability_types",
        "grid_enrich_enabled",
        "cvss_overwrite_sources",
        "cvss_source_precedence",
        "csaf_vex_max_concurrent_requests",
    ],
    "properties": {
        "sources": SOURCES_SCHEMA,
        "grid_enabled": {
            "type": "boolean",
            "title": "Read vulnerability ids from the grid",
            "description": "Whether a run reads the vulnerability nodes already on the grid to learn which ids to hold. "
            "Off, a run refreshes only the ids its consumers' wanted files name, and writes nothing to the grid.",
        },
        "grid_vulnerability_types": {
            "type": "array",
            "title": "Vulnerability types",
            "description": "The entity types whose nodes carry a vuln_id, by slug (e.g. "
            "\"compliance_core__compliance_vulnerability\"). A run reads ids from these and fills facts on these. A type "
            "that is not installed is named in the run record and skipped. At least one when the grid read is on.",
            "uniqueItems": True,
            "items": {"type": "string", "pattern": _TYPE_SLUG},
        },
        "grid_enrich_enabled": {
            "type": "boolean",
            "title": "Write facts to the grid",
            "description": "Whether a run fills the facts the grid's vulnerability nodes lack (CVSS, CWE, SSVC, KEV, EPSS, "
            "aliases, record dates and text) from the local datasets, and lands the issuers' ratings and VEX statements. "
            "It never creates or deletes a vulnerability node. Needs the grid read: a run refuses a configuration that "
            "turns this on with the grid read off.",
        },
        "grid_package_matching_enabled": {
            "type": "boolean",
            "title": "Match installed packages",
            "description": "Optional; left out, it is off. On, a run also joins what this plugin holds to the packages "
            "installed on the grid. (1) For an installed package that a current fixed CSAF VEX statement names among its "
            "binary packages, it writes the source package node and the derives-from edge computing_core defines; this "
            "part needs the csaf_vex source. (2) For a language package on the grid, whether or not a host installs it, "
            "that a held OpenSSF malicious-package record names, it writes a finding from this plugin's scanner, with one scan run per refresh; this part needs "
            "the osv source with those ecosystems held. Needs the grid read and the grid write.",
        },
        "cvss_source_precedence": {
            "type": "array",
            "title": "CVSS source precedence",
            "description": "Where this collector's CVSS score comes from, first choice first: the first of these that "
            "offers a whole metric (score and vector) for a CVE is used. \"CNA\" is the CVE record's assigning "
            "authority, \"CISA-ADP\" CISA's enrichment in the same record, \"NVD\" NVD's own (Primary) analysis, and "
            "\"CSAF:<namespace>\" the CVSS a configured CSAF VEX publisher gives, named by the publisher namespace its "
            "provider metadata states (e.g. \"CSAF:https://alas.aws.amazon.com\"); the csaf_vex source must be enabled "
            "with that publisher's feed, or a run refuses it. A source left out is never used. Every source ranked below "
            "another must also be in CVSS sources to overwrite, or a held score from it could never be replaced; a run "
            "refuses a configuration where it is not.",
            "minItems": 1,
            "uniqueItems": True,
            "items": {"type": "string", "pattern": _PRECEDENCE_ENTRY},
        },
        "ubuntu_cve_tracker_max_concurrent_requests": {
            "type": "integer",
            "title": "Ubuntu CVE Tracker concurrent requests",
            "description": "How many Ubuntu CVE Tracker files the refresh fetches at once. 1 is one at a time. Results "
            "are applied in CVE order whatever finishes first, and a 403 or 429 still stops the source for the run. "
            "Required when the ubuntu_cve_tracker source is enabled, and only then: nothing defaults it, and a run "
            "with that source on and this left out fails that source and says so, while everything else runs "
            "(George, Q485).",
            "minimum": 1,
        },
        "csaf_vex_max_concurrent_requests": {
            "type": "integer",
            "title": "CSAF VEX concurrent requests",
            "description": "How many CSAF VEX documents the refresh fetches at once from one publisher (each a document "
            "and its .sha512). 1 is one at a time. Every document is still checked against its digest, and results are "
            "applied in CVE order whatever finishes first. Required even when the csaf_vex source is off: nothing "
            "defaults it (George, Q59).",
            "minimum": 1,
        },
        "cvss_overwrite_sources": {
            "type": "array",
            "title": "CVSS sources to overwrite",
            "description": "The cvss_source values (matched exactly, case-sensitively) whose CVSS score, vector and "
            "version this collector replaces with the CVE record's primary metric when they differ, e.g. "
            "\"Qualys knowledge base\", \"CNA\", \"CISA-ADP\", \"CSAF:https://alas.aws.amazon.com\". Empty: only empty "
            "CVSS fields are filled.",
            "uniqueItems": True,
            "items": {"type": "string", "minLength": 1},
        },
        "max_nodes_per_run": {
            "type": "integer",
            "title": "Nodes patched per run, at most",
            "description": "Optional. Left out, a run has no limit: it patches every vulnerability node that lacks a "
            "fact the local datasets hold, reading and writing them a batch at a time until none is left. Set, a run "
            "stops once it has patched this many nodes and says so; the rest wait for the next run.",
            "minimum": 1,
        },
    },
}


class VulnMosaicRefreshError(RuntimeError):
    """The run finished with a failed or stale source; ``str(exc)`` names them."""


class PrecedenceRefusedError(RuntimeError):
    """The configuration ranks a source over one the overwrite list does not name (req-vuln-mosaic-enrich-14)."""


class GridChoicesRefusedError(RuntimeError):
    """The configuration turns the grid write on with the read off, or the read on with no type (req-vuln-mosaic-enrich-23)."""


class CvssSourceRefusedError(RuntimeError):
    """The configuration ranks a CSAF VEX publisher while the csaf_vex source is off (req-vuln-mosaic-enrich-19)."""


def _require_precedence(settings: dict[str, Any]) -> dict[str, Any]:
    """Step 1->2: version 2 adds ``cvss_source_precedence``, which nothing may default (George, Q27a, 2026-12-10).

    A configuration at version 1 cannot be migrated: the run refuses it and the editor shows it invalid until an
    operator declares the order and saves it at version 2."""
    raise ValueError("declare cvss_source_precedence (an ordered list of CNA, CISA-ADP and NVD); version 2 has no default for it")


def _require_csaf_concurrency(settings: dict[str, Any]) -> dict[str, Any]:
    """Step 2->3: version 3 adds ``csaf_vex_max_concurrent_requests``, which nothing may default (George, Q59, 2026-12-12;
    explicit over silent, Q85c). A version 2 configuration is refused until an operator declares it and saves it at 3."""
    raise ValueError(
        "declare csaf_vex_max_concurrent_requests (an integer, 1 or more: how many CSAF VEX documents are fetched at once); "
        "version 3 has no default for it"
    )


def precedence_problem(settings: dict[str, Any]) -> str | None:
    """The sentence refusing a configuration whose precedence and overwrite list disagree, or None (`-14`)."""
    conflicts = precedence_conflicts(settings["cvss_source_precedence"], settings["cvss_overwrite_sources"])
    if not conflicts:
        return None
    pairs = "; ".join(f"{higher} is ranked over {lower}, but {lower} is not in cvss_overwrite_sources" for higher, lower in conflicts)
    return f"cvss_source_precedence and cvss_overwrite_sources disagree: {pairs}. Add each to cvss_overwrite_sources, or drop it from the precedence."


def grid_problem(settings: dict[str, Any]) -> str | None:
    """The sentence refusing a configuration whose grid choices contradict each other, or None (`-23`)."""
    if settings["grid_enrich_enabled"] and not settings["grid_enabled"]:
        return (
            "grid_enrich_enabled is true while grid_enabled is false: the grid write fills the nodes the grid read "
            "finds, so it cannot run without it. Turn grid_enabled on, or grid_enrich_enabled off."
        )
    if settings["grid_enabled"] and not settings["grid_vulnerability_types"]:
        return (
            "grid_enabled is true while grid_vulnerability_types is empty: there is no type to read. Name at least "
            "one type (e.g. compliance_core__compliance_vulnerability), or turn grid_enabled off."
        )
    if settings.get("grid_package_matching_enabled") and not (settings["grid_enabled"] and settings["grid_enrich_enabled"]):
        return (
            "grid_package_matching_enabled is true while grid_enabled or grid_enrich_enabled is false: package matching "
            "reads the grid's packages and writes what it finds, so it would do nothing. Turn both on, or turn "
            "grid_package_matching_enabled off."
        )
    return None


def grid_settings(settings: dict[str, Any]) -> GridSettings:
    """The run configuration's grid choices, each required by the schema (v5), none defaulted."""
    return GridSettings(
        enabled=bool(settings["grid_enabled"]),
        vulnerability_types=tuple(settings["grid_vulnerability_types"]),
        enrich=bool(settings["grid_enrich_enabled"]),
        package_matching=bool(settings.get("grid_package_matching_enabled", False)),  # optional: absent is off
    )


def _require_grid_choices(settings: dict[str, Any]) -> dict[str, Any]:
    """Step 4->5: version 5 adds ``grid_enabled``, ``grid_vulnerability_types`` and ``grid_enrich_enabled``, which
    nothing may default (explicit over silent, Q85c): they were the settings file's, where leaving them out meant on.
    A version 4 configuration is refused until an operator states all three and saves it at 5."""
    raise ValueError(
        "declare grid_enabled (true or false), grid_vulnerability_types (a list of entity-type slugs, e.g. "
        "compliance_core__compliance_vulnerability) and grid_enrich_enabled (true or false); they moved here from "
        "settings.json's grid block, and version 5 has no default for them"
    )


def _copy_file_policy(settings: dict[str, Any]) -> dict[str, Any]:
    """Step 5->6: version 6 adds ``sources``, the run policy that was settings.json's (req-vuln-mosaic-run-policy-5;
    George, Q476, 2026-12-31). The step copies what the file in the plugin data directory says for each moved key and,
    where the file says nothing, what that meant up to version 5 (cvelist, kev and epss on, the rest off, 3 days,
    mode wanted, no ecosystem, no release). It reads that file, which no earlier step did: the values exist nowhere
    else. A step has nowhere to print, so the copied values are named by the first run after it, which refuses the
    file while it still carries the moved keys and lists each with the value held here."""
    return {**settings, "sources": former_file_policy()}


def _carry_forward(settings: dict[str, Any]) -> dict[str, Any]:
    """Step 3->4: version 4 adds the optional ``max_nodes_per_run`` (req-vuln-mosaic-enrich-22). A version 3
    configuration is valid as it stands, and not setting the field means no limit, so nothing is added to it."""
    return dict(settings)


class VulnMosaicRefreshCollector(CollectorBase):
    # Configurable (req-vuln-mosaic-enrich-10): the grid-write policy, every setting required except the per-run
    # limit, whose absence means none (req-vuln-mosaic-enrich-22); no secret. A
    # configurable collector's configurations are an operator's (req-tap-cares-runconfig-seed-guard-2): the editor,
    # the API or a boot profile `configurations` entry, never this plugin's seed. The dataset and mirror settings
    # stay in the operator settings file.
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 6
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = REFRESH_CONFIG_SCHEMA
    CONFIG_MIGRATIONS: ClassVar[dict[int, Any]] = {
        2: _require_precedence,
        3: _require_csaf_concurrency,
        4: _carry_forward,
        5: _require_grid_choices,
        6: _copy_file_policy,
    }
    # One run at a time (req-tap-cares-runconfig-concurrency-1): overlapping runs would race the same
    # grid writes, whichever configuration each runs.
    OVERLAP_WITHIN_CONFIGURATION = False
    OVERLAP_ACROSS_CONFIGURATIONS = False

    def run(self, ctx: CollectionContext) -> None:
        """One refresh, reported only through ``ctx`` (req-tap-cares-run-report, req-vuln-mosaic-refresh).

        Scopes: one ``source:<name>`` per enabled source and, when the grid write is on, ``grid:enrich``. A failed
        source is a failed scope, a stale one a partial scope, so a run with either concludes ``partial`` or
        ``failed``, never ``complete``. Invalid settings raise before any scope is declared: nothing ran.
        """
        ctx.declare_no_surfaces()
        ctx.report.info(_SITE_STARTED, "RUN_STARTED", "Refreshing the local vulnerability datasets.")
        contradiction = grid_problem(self.config.settings)
        if contradiction is not None:
            # Before any source or grid work: a write that could not run is refused, never silently skipped (-23).
            ctx.report.set_summary(contradiction[:400])
            ctx.report.error(_SITE_GRID_CHOICES, "GRID_CHOICES_DISAGREE", contradiction)
            raise GridChoicesRefusedError(contradiction)
        refused = precedence_problem(self.config.settings)
        if refused is not None:
            # Before any source or grid work: a ranking that would silently not apply is refused, never run (-14).
            ctx.report.set_summary(refused[:400])
            ctx.report.error(_SITE_PRECEDENCE, "PRECEDENCE_DISAGREES_WITH_OVERWRITE", refused)
            raise PrecedenceRefusedError(refused)
        try:
            configuration = str(self.config.run_configuration_entity_id)
            settings = replace(run_settings(None, self.config.settings["sources"], configuration), grid=grid_settings(self.config.settings))
        except PluginDataDirectoryError as exc:
            # Core hands the directory out and provisions it at boot; this plugin never creates it (req-vuln-mosaic-data-home).
            ctx.report.set_summary(f"The plugin data directory is not available; no source was fetched: {exc}"[:400])
            ctx.report.error(_SITE_HOME, "HOME_UNAVAILABLE", str(exc))
            raise VulnMosaicRefreshError(ctx.report.summary) from None
        except SettingsError as exc:
            ctx.report.set_summary(f"Settings invalid; no source was fetched: {exc}"[:400])
            ctx.report.error(_SITE_SETTINGS, "SETTINGS_INVALID", str(exc))
            raise VulnMosaicRefreshError(ctx.report.summary) from None
        csaf_refused = settings_problem(self.config.settings["cvss_source_precedence"], settings)
        if csaf_refused is not None:
            # Before any source or grid work, as -14: a ranked publisher with no feed to read is refused, never skipped.
            ctx.report.set_summary(csaf_refused[:400])
            ctx.report.error(_SITE_CSAF_SOURCE, "CVSS_SOURCE_NOT_CONFIGURED", csaf_refused)
            raise CvssSourceRefusedError(csaf_refused)

        scopes = _declared_scopes(settings)
        if scopes:
            ctx.report.declare_scopes(list(scopes.values()))
        else:
            ctx.report.declare_no_scopes()
        # Every phase finishes its own scope as it ends, and sets its counts as it goes (req-vuln-mosaic-refresh-progress).
        progress = Progress(ctx.report, scopes)

        sources = tuple(self.config.settings["cvss_overwrite_sources"])  # required by the schema
        precedence = tuple(self.config.settings["cvss_source_precedence"])  # required by the schema (v2)
        limit = self.config.settings.get("max_nodes_per_run")  # optional (v4): absent is no limit, never a default
        # The patches land through the run's own context, a GRIFT `updates` document at a time, so they are the
        # run's results and count in results_written (req-vuln-mosaic-enrich-24). A refused document is returned,
        # not raised: the write names the node the grid refused and goes on.
        writer = functools.partial(
            enrich_grid,
            submit=functools.partial(ctx.submit_grift, on_rejection="return"),
            overwrite_sources=sources,
            precedence=precedence,
            max_nodes_per_run=limit,
            progress=progress,
        )
        concurrency = int(self.config.settings["csaf_vex_max_concurrent_requests"])  # required by the schema (v3)
        try:
            report = run_refresh(
                settings=settings, grid_reader=read_grid_ids, grid_writer=writer, progress=progress,
                csaf_max_concurrent_requests=concurrency,
                # What this run does, for the callers outside it: lookups, panels and the management command read
                # this file, never the grid (req-vuln-mosaic-run-policy-3). The refresh writes it once it holds the
                # writer lock, so a run refused above or locked out leaves the last run's policy as it was.
                policy=policy_text(self.config.settings["sources"], configuration, utcnow().isoformat()),
                # Optional in the schema, required by the source when it is on (George, Q485): absent is passed on
                # as absent, and the ubuntu_cve_tracker source then fails with the setting's name. Nothing defaults it.
                ubuntu_max_concurrent_requests=self.config.settings.get("ubuntu_cve_tracker_max_concurrent_requests"),
            )
        except files.RunPolicyUnwritten as exc:
            ctx.report.set_summary(f"The run policy could not be written to the plugin data directory; no source was fetched: {exc}"[:400])
            ctx.report.error(_SITE_POLICY, "RUN_POLICY_UNWRITTEN", str(exc))
            progress.finish_remaining("run_policy_unwritten")
            raise VulnMosaicRefreshError(ctx.report.summary) from None
        except LockBusy:
            summary = "Another refresh holds the writer lock; this run did nothing."
            ctx.report.set_summary(summary)
            ctx.report.error(_SITE_BUSY, "REFRESH_ALREADY_RUNNING", summary)
            progress.finish_remaining("refresh_already_running")
            ctx.report.conclude("failed", reason="refresh_already_running")
            return

        if report.enrich is not None and report.enrich.broken and not report.enrich.raised:
            ctx.report.error(_SITE_GRID_WRITE_FAILED, "GRID_WRITE_FAILED", "Enriching the vulnerability nodes failed outright: every patch was refused; the sources were refreshed.")
        if STATEMENTS in scopes:
            _submit_statements(ctx, report, progress)
        # A grid phase that never ended (the write raised part-way) is failed if it began and not attempted if not.
        progress.finish_remaining("grid_write_failed")
        _record_counts(ctx, report)
        ctx.report.set_summary(report.summary()[:400])
        ctx.report.info(_SITE_FINISHED, "RUN_FINISHED", ctx.report.summary, message_data=_report_data(report))

    @classmethod
    def self_test(cls, config: CollectorConfig) -> CollectorSelfTestResult:
        checks = []
        home = None
        grid_keys = ("grid_enabled", "grid_vulnerability_types", "grid_enrich_enabled")
        contradiction = grid_problem(config.settings) if all(key in config.settings for key in grid_keys) else None
        if contradiction is not None:
            checks.append(check_fail("GRID_CHOICES_DISAGREE", contradiction, readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        elif all(key in config.settings for key in grid_keys):
            checks.append(check_pass("GRID_CHOICES_AGREE", "The grid read and the grid write are configured consistently."))
        refused = precedence_problem(config.settings) if "cvss_source_precedence" in config.settings else None
        if refused is not None:
            checks.append(check_fail("PRECEDENCE_DISAGREES_WITH_OVERWRITE", refused, readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        elif "cvss_source_precedence" in config.settings:
            checks.append(check_pass("PRECEDENCE_AGREES_WITH_OVERWRITE", "Every source ranked below another may be overwritten."))
        try:
            # Core provisions the directory at boot; the accessor creates nothing, so a missing one is reported here.
            home = resolve_home()
            probe = home / ".self-test"
            probe.write_text("ok")
            probe.unlink()
            checks.append(check_pass("HOME_WRITABLE", f"{home} is writable."))
        except PluginDataDirectoryError as exc:
            checks.append(
                check_fail("HOME_UNAVAILABLE", f"the plugin data directory is not available: {exc}", readiness_status=CollectorReadinessStatus.MISCONFIGURED)
            )
        except OSError as exc:
            checks.append(
                check_fail("HOME_UNWRITABLE", f"{home} is not writable: {exc}", readiness_status=CollectorReadinessStatus.MISCONFIGURED)
            )
        settings = None
        if home is not None:
            try:
                settings = run_settings(home, config.settings.get("sources"), str(config.run_configuration_entity_id))
                checks.append(check_pass("SETTINGS_VALID", "settings.json (or its absence) and the run configuration's sources agree."))
            except SettingsError as exc:
                checks.append(check_fail("SETTINGS_INVALID", str(exc), readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        if settings is not None and home is not None and ranked(config.settings.get("cvss_source_precedence") or ()):
            checks.append(_csaf_source_check(config.settings["cvss_source_precedence"], settings, home))
        if shutil.which("git"):
            checks.append(check_pass("GIT_PRESENT", "git is on PATH."))
        else:
            checks.append(
                check_fail("GIT_MISSING", "git is not on PATH.", readiness_status=CollectorReadinessStatus.MISCONFIGURED)
            )
        if settings is not None:
            for name, cfg in settings.sources.items():
                if not cfg.enabled:
                    checks.append(check_skip(f"SOURCE_{name.upper()}_DISABLED", f"{name} is disabled."))
                elif name in settings.mirror:
                    checks.append(check_pass(f"SOURCE_{name.upper()}_MIRROR", f"{name} imports from {settings.mirror[name]}; no egress."))
                else:
                    checks.append(
                        check_pass(f"SOURCE_{name.upper()}_HOST", f"{name} egress host: {', '.join(sorted(_hosts(name, settings)))}.")
                    )
        return CollectorSelfTestResult.from_checks(checks, summary="vuln_mosaic self-test")


def _csaf_source_check(precedence: list[str], settings: Settings, home: Any) -> Any:
    """Whether each ranked CSAF publisher names an enabled feed (req-vuln-mosaic-enrich-19). Unknown until each feed's
    provider metadata has been read once, so before that it is reported unverified, not passed or failed."""
    problem = settings_problem(precedence, settings)
    if problem is not None:
        return check_fail("CVSS_SOURCE_NOT_CONFIGURED", problem, readiness_status=CollectorReadinessStatus.MISCONFIGURED)
    namespaces = held_namespaces(home, settings)
    problem = namespace_problem(precedence, namespaces)
    if problem is None:
        return check_pass("CVSS_SOURCE_CONFIGURED", "Every ranked CSAF publisher names an enabled feed.")
    if any(ns is None for ns in namespaces.values()):
        return check_skip("CVSS_SOURCE_UNVERIFIED", f"Not verifiable until every feed has been read: {problem}")
    return check_fail("CVSS_SOURCE_NOT_CONFIGURED", problem, readiness_status=CollectorReadinessStatus.MISCONFIGURED)


def _scope(phase: str) -> Scope:
    kind, _, key = phase.partition(":")
    return Scope(kind, key)


def _declared_scopes(settings: Settings) -> dict[str, Scope]:
    """What this run will do, known before it starts, in run order, by phase name: the grid read, each enabled
    source, then the grid write's phases (the CSAF plan only when that source is on) and the statements import."""
    grid = run_grid(settings)
    phases: list[str] = [GRID_READ] if grid.enabled else []
    phases.extend(source_phase(name) for name in ORDER if settings.sources[name].enabled)
    if grid.enabled and grid.enrich:
        phases.extend((GRID_ENRICH, RETIRE_ALAS))
        if settings.sources["csaf_vex"].enabled:
            phases.append(CSAF_PLAN)
        phases.extend(phase for name, phase in TRACKER_PLANS.items() if settings.sources[name].enabled)
        if grid.package_matching:
            phases.extend((SOURCE_LINKS, MALICIOUS_PACKAGES))
        phases.append(STATEMENTS)
    return {phase: _scope(phase) for phase in phases}


def statements_document(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> dict[str, Any]:
    """One GRIFT batch of the nodes and edges the grid write gathered (req-vuln-mosaic-ratings-5)."""
    from tap_grid.grift.upgrade import build_header

    doc: dict[str, Any] = {
        "_reserved": {},
        "batches": [
            {
                "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": STATEMENTS_BATCH_NAME, "dimensions": {}},
                "batch_node": {
                    "source": "tap_plugin.vuln_mosaic",
                    "name": STATEMENTS_BATCH_NAME,
                    "description": "Issuer ratings of the vulnerabilities on the grid, from the local copies of public vulnerability data.",
                },
                "nodes": nodes,
                "edges": edges,
            }
        ],
    }
    return {"metadata": build_header(doc), **doc}


def _submit_statements(ctx: CollectionContext, report: RunReport, progress: Progress) -> None:
    """Land what the grid write left to send, one document per source (VM-22). A source the grid refuses is sent
    again in halves, split between CVEs, until the claims it refuses are one CVE's: those are named and everything
    else lands. A plan that could not be made fails its own phase (grid:retire_alas, grid:csaf_vex_plan), not this
    one."""
    enrich = report.enrich
    if enrich is None or enrich.raised:
        progress.end(STATEMENTS, NOT_ATTEMPTED, reason="grid_write_failed")
        return
    nodes, edges = len(enrich.grift_nodes), len(enrich.grift_edges)
    documents = len(enrich.batches)
    progress.begin(
        STATEMENTS, f"Importing {nodes} node(s) and {edges} edge(s), a document per source ({documents}).",
        {"nodes": nodes, "edges": edges, "documents": documents},
    )
    if not enrich.batches:
        progress.end(STATEMENTS, COMPLETE)
        return
    progress.set("statements.nodes_submitted", nodes)
    progress.set("statements.edges_submitted", edges)
    landed = refused = 0
    reasons: list[str] = []
    for label, claims in enrich.batches:
        ok, bad = _land_claims(ctx, label, _groups(claims), progress, reasons)
        landed += ok
        refused += bad
        progress.set("statements.claims_landed", landed)
        progress.set("statements.claims_refused", refused)
    if not refused:
        progress.info(
            _SITE_STATEMENTS_SUBMIT, "STATEMENTS_IMPORTED", f"Imported {nodes} node(s) and {edges} edge(s) in {documents} document(s).",
            {"nodes": nodes, "edges": edges, "documents": documents},
        )
        progress.end(STATEMENTS, COMPLETE)
        return
    text = "; ".join(reasons[:5])[:400]
    if not landed:
        progress.error(
            _SITE_STATEMENTS_REJECTED, "STATEMENTS_BATCH_REJECTED", f"The issuer ratings and VEX statements were not written: {text}"
        )
        progress.end(STATEMENTS, FAILED, reason="statements_rejected", message=text)
        report.statements = f"failed: {text}"
    else:
        report.statements = f"partial: {refused} claim(s) were refused and {landed} landed"
        progress.end(
            STATEMENTS, PARTIAL, reason="statements_refused",
            message=f"{refused} claim(s) were refused and {landed} landed: {text}"[:400],
        )


def _names_records(errors: Any) -> bool:
    """Whether a refusal points at records of the document: an error whose path is under the batch's ``nodes`` or
    ``edges``, or that carries the id of an entity or of an edge's end. Core's record-level issues carry both
    (*read* ``tap_grid/grift/importer.py``, ``GriftIssue``); a whole-document issue carries neither."""
    for error in errors:
        path = str(getattr(error, "path", "") or "")
        if ".nodes[" in path or ".edges[" in path:
            return True
        if any(getattr(error, name, None) for name in ("entity_id", "from_entity_id", "to_entity_id", "edge_entity_id")):
            return True
    return False


def _groups(claims: list[Any]) -> list[list[Any]]:
    """The claims of one source, a list per CVE (a withdrawal alone), in a fixed order: what a document is split
    between, so a CVE's statements, ratings and edges always travel together."""
    by_group: dict[str, list[Any]] = {}
    for claim in claims:
        by_group.setdefault(claim.group, []).append(claim)
    return [by_group[name] for name in sorted(by_group)]


def _land_claims(ctx: CollectionContext, label: str, groups: list[list[Any]], progress: Progress, reasons: list[str]) -> tuple[int, int]:
    """Land ``groups`` as one document; ``(claims landed, claims refused)``. A refused document wrote nothing.
    When the grid's refusal names records, a bad claim is somewhere inside, so the document is sent again as two,
    half the CVEs each; there is no size to choose, and the halving ends at one CVE, whose claims are then named
    with the grid's reason. When the refusal names no record (the header, the schema, a floor the whole document
    fails), a smaller document would be refused the same way: nothing is split and every claim counts refused,
    with that reason, at once."""
    claims = [claim for group in groups for claim in group]
    nodes, edges = vex_delta.envelopes_of(claims)
    result = ctx.submit_grift(statements_document(nodes, edges), on_rejection="return")
    progress.add("statements.documents_submitted")
    if not result.errors:
        return len(claims), 0
    text = "; ".join(str(getattr(e, "message", e)) for e in list(result.errors)[:5])[:300]
    if not _names_records(result.errors):
        reasons.append(f"{label}: {text}")
        progress.warn(
            _SITE_DOCUMENT_REFUSED, "STATEMENTS_DOCUMENT_REFUSED",
            f"{label}: the grid refused the document of {len(claims)} claim(s) for a reason that names no record, so it was not split: {text}"[:500],
            {"source": label, "claims": len(claims), "reason": text},
        )
        return 0, len(claims)
    if len(groups) > 1:
        progress.add("statements.documents_split")
        half = len(groups) // 2
        first = _land_claims(ctx, label, groups[:half], progress, reasons)
        second = _land_claims(ctx, label, groups[half:], progress, reasons)
        return first[0] + second[0], first[1] + second[1]
    reason = f"{label}: {claims[0].group}: {text}"
    reasons.append(reason)
    progress.warn(
        _SITE_CLAIMS_REFUSED, "STATEMENTS_CLAIMS_REFUSED",
        f"{label}: the grid refused the {len(claims)} claim(s) of {claims[0].group}; they were not written, the rest were: {text}"[:500],
        {"source": label, "group": claims[0].group, "claims": len(claims), "reason": text},
    )
    return 0, len(claims)


def _record_counts(ctx: CollectionContext, report: RunReport) -> None:
    ctx.report.count("grid_ids", report.grid_ids)
    ctx.report.count("spooled", len(report.spooled))
    if report.enrich is not None:
        ctx.report.count("nodes_patched", report.enrich.patched)
        ctx.report.count("nodes_unchanged", report.enrich.unchanged)
        ctx.report.count("nodes_refused", report.enrich.failed)
        ctx.report.count("fields_written", report.enrich.fields)
        ctx.report.count("ratings_current", report.enrich.ratings_current)
        ctx.report.count("ratings_withdrawn", report.enrich.ratings_withdrawn)
        ctx.report.count("vex_current", report.enrich.vex_current)
        ctx.report.count("vex_withdrawn", report.enrich.vex_withdrawn)
        ctx.report.count("vex_unchanged", report.enrich.vex_unchanged)
        ctx.report.count("ratings_unchanged", report.enrich.ratings_unchanged)


def _report_data(report: RunReport) -> dict[str, Any]:
    return {
        "failed": report.failed_sources,
        "incomplete": report.incomplete_sources,
        "stale": report.stale_sources,
        "spooled": report.spooled,
        "grid_ids": report.grid_ids,
        "enrich": (
            None
            if report.enrich is None
            else {
                "patched": report.enrich.patched,
                "unchanged": report.enrich.unchanged,
                "failed": report.enrich.failed,
                "stopped_early": report.enrich.stopped_early,
                "unresolved": report.enrich.unresolved,
                "fields": report.enrich.fields,
                "ratings_current": report.enrich.ratings_current,
                "ratings_withdrawn": report.enrich.ratings_withdrawn,
                "vex_current": report.enrich.vex_current,
                "vex_withdrawn": report.enrich.vex_withdrawn,
                "vex_unchanged": report.enrich.vex_unchanged,
                "ratings_unchanged": report.enrich.ratings_unchanged,
            }
        ),
        "sources": [o.line() for o in report.outcomes],
    }
