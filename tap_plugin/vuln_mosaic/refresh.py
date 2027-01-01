"""The refresh orchestration, Django-free so the collector and the tests share it (req-vuln-mosaic-refresh).

Each phase says so as it starts and ends (req-vuln-mosaic-refresh-progress): the grid read, every enabled source in
``ORDER``, then the grid write's phases. A source's scope is finished the moment that source returns.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from tap_plugin.vuln_mosaic.fetch import Fetcher
from tap_plugin.vuln_mosaic.files import publish_run_policy
from tap_plugin.vuln_mosaic.gitops import Git
from tap_plugin.vuln_mosaic.home import resolve_home
from tap_plugin.vuln_mosaic.locking import writer_lock
from tap_plugin.vuln_mosaic.outcome import (
    GRID_READ_FAILED,
    GRID_READ_OFF,
    NO_GRID_READER,
    EnrichResult,
    GridRead,
    RunContext,
    RunReport,
    SourceOutcome,
)
from tap_plugin.vuln_mosaic.progress import COMPLETE, FAILED, GRID_READ, PARTIAL, Progress, source_phase
from tap_plugin.vuln_mosaic.settings import NO_POLICY, NoRunPolicy, Settings, load_settings, run_grid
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
from tap_plugin.vuln_mosaic.staleness import utcnow
from tap_plugin.vuln_mosaic.store import RecordStore
from tap_plugin.vuln_mosaic.wanted import ingest_grid, ingest_spool

# ghsa runs before cvelist so the CVE ids it aliases are wanted by cvelist in the same run.
ORDER = ("ghsa", "cvelist", "kev", "epss", "nvd", "osv", "csaf_vex", "ubuntu_cve_tracker", "debian_security_tracker")

# Call-site tokens for this module's messages (unique within the file).
_SITE_SOURCE_OK = "db95"
_SITE_SOURCE_STALE = "f009"
_SITE_SOURCE_FAILED = "e326"
_SITE_SOURCE_INCOMPLETE = "a61c"
_SITE_GRID_PROBLEM = "b3eb"
_SITE_GRID_UNREADABLE = "9fba"
_SITE_GRID_PROBLEM_INGEST = "7377"
_SITE_WANTED_PROBLEM = "5f67"
_SITE_GRID_WRITE_RAISED = "bc7f"


def run_refresh(
    home: str | Path | None = None,
    *,
    settings: Settings | None = None,
    now: Callable[[], datetime] = utcnow,
    fetcher_factory: Callable[[frozenset[str]], Fetcher] = Fetcher,
    git_factory: Callable[..., Git] = Git,
    sleep: Callable[[float], None] | None = None,
    grid_reader: Callable[[Settings], GridRead] | None = None,
    grid_writer: Callable[[Settings, Path], EnrichResult] | None = None,
    progress: Progress | None = None,
    csaf_max_concurrent_requests: int | None = None,
    policy: str | None = None,
    ubuntu_max_concurrent_requests: int | None = None,
) -> RunReport:
    """Run every enabled source once under the writer lock. One source failing never skips the rest.

    ``policy`` is the policy file's text for a collector run (``settings.policy_text``): it is written as the first
    act under the lock, so a run that never got the lock, or was refused before this call, leaves the last run's
    policy in place (req-vuln-mosaic-run-policy-3). Raises ``files.RunPolicyUnwritten`` when it cannot be written.
    """
    root = resolve_home(home)
    settings = settings or load_settings(root)
    if settings.policy_from is None:
        # Outside a collector run there is no run configuration: the policy is the one the last run wrote, and with
        # none written nothing says which sources to fetch. Refused, never guessed (req-vuln-mosaic-run-policy-4).
        raise NoRunPolicy(
            f"{NO_POLICY}: which sources a refresh fetches is the vuln_mosaic:refresh run configuration's, and this "
            "refresh uses the policy the last collector run wrote. Run the collector once first."
        )
    progress = progress or Progress()
    report = RunReport()
    with writer_lock(root):
        if policy is not None:
            # Only a run that holds the lock and passed every start check says what "the last run" did.
            publish_run_policy(root, policy)
        # Read the grid only once this run holds the lock, so a busy lock costs no grid query.
        grid_ids = _read_grid(settings, grid_reader, report, progress)
        ctx = RunContext(root, settings, now, fetcher_factory, git_factory, grid_ids, progress, csaf_max_concurrent_requests, ubuntu_max_concurrent_requests)
        for name in ORDER:
            if not settings.sources[name].enabled:
                continue
            phase = source_phase(name)
            progress.begin(phase, f"Reading {name}.", {"source": name})
            try:
                outcome = _run_source(name, _labelled(ctx, name), report, sleep)
            except Exception as exc:
                outcome = SourceOutcome(name, ok=False, error=f"{type(exc).__name__}: {exc}"[:500])
            report.outcomes.append(outcome)
            _source_done(progress, phase, outcome)
        _enrich_grid(settings, grid_writer, root, report, progress)
    return report


def _labelled(ctx: RunContext, name: str) -> RunContext:
    """The context one source runs with: its fetchers and git calls count their requests under its name."""

    def fetcher(hosts: frozenset[str]) -> Fetcher:
        made = ctx.fetcher_factory(hosts)
        _attach(made, ctx.progress, name)
        return made

    def git(*args: Any, **kwargs: Any) -> Git:
        made = ctx.git_factory(*args, **kwargs)
        _attach(made, ctx.progress, name)
        return made

    return dataclasses.replace(ctx, fetcher_factory=fetcher, git_factory=git)


def _attach(tool: Any, progress: Progress, name: str) -> None:
    try:
        tool.progress, tool.label = progress, name
    except AttributeError:  # a test double that takes no attributes counts nothing
        pass


def source_status(outcome: SourceOutcome) -> tuple[str, str]:
    """A failed source is a failed scope; one that worked but left single items unfetched is partial
    (``items_failed``, vuln-mosaic-tap#106); a stale one is partial (fetched, but older than its bound)."""
    if not outcome.ok:
        return FAILED, "source_failed"
    if outcome.incomplete:
        return PARTIAL, "items_failed"
    if outcome.stale and not outcome.skipped:
        return PARTIAL, "source_stale"
    return COMPLETE, ""


def _source_done(progress: Progress, phase: str, outcome: SourceOutcome) -> None:
    for key, value in sorted(outcome.counts.items()):
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            progress.set(f"{outcome.source}.{key}", value)
    data: dict[str, Any] = {
        "source": outcome.source,
        "source_version": outcome.source_version,
        "stale": outcome.stale,
        "counts": outcome.counts,
        "notes": outcome.notes,
        "as_of": outcome.facts.as_of,
        "checked_at": outcome.facts.checked_at,
    }
    if outcome.items_failed:
        data["items_failed"] = outcome.items_failed
    if not outcome.ok:
        data["reason"] = outcome.error
        progress.error(_SITE_SOURCE_FAILED, "SOURCE_FAILED", outcome.line(), data)
    elif outcome.incomplete:
        progress.warn(_SITE_SOURCE_INCOMPLETE, "SOURCE_INCOMPLETE", outcome.line(), data)
    elif outcome.stale:
        progress.warn(_SITE_SOURCE_STALE, "SOURCE_STALE", outcome.line(), data)
    else:
        progress.info(_SITE_SOURCE_OK, "SOURCE_REFRESHED", outcome.line(), data)
    status, reason = source_status(outcome)
    progress.end(phase, status, reason=reason, message=_scope_message(outcome, status))


def _scope_message(outcome: SourceOutcome, status: str) -> str:
    if status == FAILED:
        return outcome.error or ""
    if outcome.incomplete:
        # One request asks for many CVEs (vuln-mosaic-tap#116), so the count is of CVEs, not requests. The message
        # names at most twenty, as the grid read does for refused values; the SOURCE_INCOMPLETE warning carries all.
        failed = outcome.items_failed
        more = f", and {len(failed) - 20} more" if len(failed) > 20 else ""
        return f"{len(failed)} CVE(s) not fetched, their request failed; the rest completed: {', '.join(failed[:20])}{more}"
    return ""


def _read_grid(
    settings: Settings, reader: Callable[[Settings], GridRead] | None, report: RunReport, progress: Progress
) -> tuple[str, ...]:
    """Ask the grid which vulnerabilities it holds. Any failure is reported and the run carries on without."""
    if reader is None or not run_grid(settings).enabled:  # no reader: a caller that does no grid work (the command)
        report.grid_unread = NO_GRID_READER if reader is None else GRID_READ_OFF
        return ()
    progress.begin(GRID_READ, "Reading the vulnerability ids the grid holds.")
    try:
        read = reader(settings)
    except Exception as exc:  # the grid being unreadable must never stop the sources refreshing
        note = f"grid: {type(exc).__name__}: {exc}"[:300]
        report.grid_problems.append(note)
        progress.warn(_SITE_GRID_UNREADABLE, "GRID_READ_PROBLEM", note)
        progress.end(GRID_READ, FAILED, reason="grid_read_failed", message=note)
        report.grid_unread = GRID_READ_FAILED
        return ()
    report.grid_problems.extend(read.problems)
    report.grid_ids = len(read.ids)
    progress.set("grid_ids", report.grid_ids)
    for note in read.problems:  # values the grid holds that are not ids, a type not installed: warned, not failed
        progress.warn(_SITE_GRID_PROBLEM, "GRID_READ_PROBLEM", note)
    progress.end(GRID_READ)
    return tuple(read.ids)


def _enrich_grid(
    settings: Settings,
    writer: Callable[[Settings, Path], EnrichResult] | None,
    root: Path,
    report: RunReport,
    progress: Progress,
) -> None:
    """Write what the datasets now hold back to the grid. Runs last, so it sees this run's fetches; a failure is only reported."""
    if writer is None or not (run_grid(settings).enabled and run_grid(settings).enrich):
        return
    try:
        report.enrich = writer(settings, root)
    except Exception as exc:  # the grid refusing a write must never turn a good refresh into a failed one
        note = f"grid write: {type(exc).__name__}: {exc}"[:300]
        report.enrich = EnrichResult(raised=True, problems=[note])
        progress.error(_SITE_GRID_WRITE_RAISED, "GRID_WRITE_FAILED", note)


def _run_source(name: str, ctx: RunContext, report: RunReport, sleep: Callable[[float], None] | None) -> SourceOutcome:
    if name == "csaf_vex":
        store = RecordStore.open_writer(ctx.home, name)
        try:
            outcome = csaf_vex.refresh(ctx, store)
            # The CVEs a held advisory document names become wanted by cvelist (alias-8). cvelist ran earlier in
            # this run (``ORDER``), so a CVE first wanted here has its record fetched by the next run.
            # Only where a feed states its advisory directory: otherwise no advisory document is read or held.
            if any(feed.advisory_directory_url is not None for feed in ctx.settings.sources[name].feeds):
                cvelist_store = RecordStore.open_writer(ctx.home, "cvelist")
                try:
                    with cvelist_store.transaction():
                        outcome.counts["aliases_wanted"] = csaf_vex.want_advisory_aliases(ctx.settings, store, cvelist_store)
                finally:
                    cvelist_store.close()
            return outcome
        finally:
            store.close()
    if name == "ubuntu_cve_tracker":
        store = RecordStore.open_writer(ctx.home, name)
        try:
            return ubuntu_cve_tracker.refresh(ctx, store)
        finally:
            store.close()
    if name in ("cvelist", "nvd", "ghsa"):
        store = RecordStore.open_writer(ctx.home, name)
        try:
            if name == "ghsa":
                report.spooled += ingest_spool(ctx.home, store, kind="ghsa")
                _take_grid(ctx, store, "ghsa", report)
                outcome = ghsa.refresh(ctx, store)
                cvelist_store = RecordStore.open_writer(ctx.home, "cvelist")
                try:
                    with cvelist_store.transaction():
                        outcome.counts["aliases_wanted"] = ghsa.want_aliases(store, cvelist_store)
                finally:
                    cvelist_store.close()
                return outcome
            if name == "cvelist":
                report.spooled += ingest_spool(ctx.home, store)
                _take_grid(ctx, store, "cve", report)
                outcome = cvelist.refresh(ctx, store)
                report.wanted_problems = [n for n in outcome.notes if n.startswith("wanted/")]
                for note in report.wanted_problems:
                    ctx.progress.warn(_SITE_WANTED_PROBLEM, "WANTED_FILE_PROBLEM", note)
                return outcome
            _take_grid(ctx, store, "cve", report)
            return nvd.refresh(ctx, store, sleep) if sleep else nvd.refresh(ctx, store)
        finally:
            store.close()
    return {"kev": kev, "epss": epss, "osv": osv, "debian_security_tracker": debian_security_tracker}[name].refresh(ctx)


def _take_grid(ctx: RunContext, store: RecordStore, kind: str, report: RunReport) -> None:
    if not ctx.grid_ids:
        return
    with store.transaction():
        _, problems = ingest_grid(store, ctx.grid_ids, kind=kind)
    for note in problems:
        if note not in report.grid_problems:
            report.grid_problems.append(note)
            ctx.progress.warn(_SITE_GRID_PROBLEM_INGEST, "GRID_READ_PROBLEM", note)
