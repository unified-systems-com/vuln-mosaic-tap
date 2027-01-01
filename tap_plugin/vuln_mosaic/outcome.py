"""What a source's refresh reports back, and the run's shape (req-vuln-mosaic-refresh)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from tap_plugin.vuln_mosaic.fetch import Fetcher
from tap_plugin.vuln_mosaic.gitops import Git
from tap_plugin.vuln_mosaic.progress import Progress
from tap_plugin.vuln_mosaic.settings import Settings
from tap_plugin.vuln_mosaic.staleness import DatasetFacts


@dataclass
class GridRead:
    """What reading the grid produced: the ids, and a plain sentence for each thing that went wrong."""

    ids: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


@dataclass
class EnrichResult:
    """What writing the facts back to the grid did: nodes patched, left alone, and a sentence per problem."""

    patched: int = 0
    unchanged: int = 0
    stopped_early: bool = False  # the per-run bound was reached; the rest wait for the next run
    raised: bool = False  # the write phase itself failed, as opposed to single nodes being refused
    failed: int = 0
    lists_deferred: int = 0  # nodes whose list-valued facts (cwes, aliases) the grid's patch could not take
    unresolved: int = 0  # nodes keyed by a GO or ALAS id that no held dataset resolves (req-vuln-mosaic-alias-5)
    fields: int = 0
    problems: list[str] = field(default_factory=list)
    # GRIFT node and edge objects this run asks to land in one batch beside the patches (req-vuln-mosaic-ratings):
    # the issuer ratings, and anything else a source makes nodes of. The collector submits them once.
    grift_nodes: list[dict[str, Any]] = field(default_factory=list)
    grift_edges: list[dict[str, Any]] = field(default_factory=list)
    ratings_current: int = 0
    ratings_withdrawn: int = 0
    vex_current: int = 0  # VEX statements written current this run (req-vuln-mosaic-csaf-vex)
    vex_withdrawn: int = 0
    # Claims the grid already held exactly as planned, with their edges, and so not sent again (VM-22).
    vex_unchanged: int = 0
    ratings_unchanged: int = 0
    # What is left to send, a source at a time: ``(label, claims)``, each claim a ``vex_delta.Claim``. The collector
    # lands one document per source, so a refusal costs one source's claims and never another's.
    batches: list[tuple[str, list[Any]]] = field(default_factory=list)
    alas_retirement_not_planned: bool = False  # the removed alas source's claims could not be read: scope partial
    csaf_vex_not_planned: bool = False  # the CSAF VEX plan could not be made: the statements scope is partial
    malicious_packages_not_planned: bool = False  # the matching reads failed: nothing written, its scope failed
    source_links_not_planned: bool = False  # the package-matching reads failed: no link written, its scope failed
    # The current CSAF statements this run planned, as node fields: what the package-matching stage reads.
    csaf_statements: list[dict[str, Any]] | None = None
    trackers_not_planned: list[str] = field(default_factory=list)  # distribution trackers whose plan could not be made


    @property
    def broken(self) -> bool:
        """The write phase did not work at all: it raised, or every node it tried was refused."""
        return self.raised or (self.failed > 0 and self.patched == 0)


@dataclass
class SourceOutcome:
    source: str
    ok: bool = True
    skipped: bool = False
    stale: bool | None = None
    source_version: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    error: str | None = None
    facts: DatasetFacts = field(default_factory=DatasetFacts)
    # Single items whose request failed while the source as a whole worked (vuln-mosaic-tap#106): the source is
    # incomplete, never complete, and never failed for these alone. ``error`` is for a failure of the whole source.
    items_failed: list[str] = field(default_factory=list)

    @property
    def incomplete(self) -> bool:
        return self.ok and not self.skipped and bool(self.items_failed)

    def line(self) -> str:
        counts = ", ".join(f"{k}={v}" for k, v in sorted(self.counts.items()))
        state = "skipped" if self.skipped else ("ok" if self.ok else f"FAILED: {self.error}")
        if self.incomplete:
            state = f"INCOMPLETE: {len(self.items_failed)} item(s) failed"
        stale = {None: "unobserved", True: "STALE", False: "fresh"}[self.stale]
        return f"{self.source}: {state}; {stale}; version={self.source_version}; {counts}".rstrip("; ")


@dataclass
class RunContext:
    home: Path
    settings: Settings
    now: Callable[[], datetime]
    fetcher_factory: Callable[[frozenset[str]], Fetcher]
    git_factory: Callable[..., Git]  # (repo, home, remote=None); remote None is cvelistV5
    grid_ids: tuple[str, ...] = ()  # vulnerability ids read from the grid for this run (req-vuln-mosaic-wanted-7)
    progress: Progress = field(default_factory=Progress)
    # The run configuration's csaf_vex_max_concurrent_requests (George, Q59). None when no configuration stated it (a
    # bare call): the csaf_vex source then refuses to run rather than pick a number.
    csaf_max_concurrent_requests: int | None = None  # what the run says while it runs (req-vuln-mosaic-refresh-progress)
    # The run configuration's ubuntu_cve_tracker_max_concurrent_requests (George, Q485). None when no configuration
    # stated it: the ubuntu_cve_tracker source then fails rather than pick a number.
    ubuntu_max_concurrent_requests: int | None = None


#: Why a run read no vulnerability ids from the grid (``RunReport.grid_unread``).
NO_GRID_READER = "this command reads no grid; a run of the vuln_mosaic:refresh collector does"
GRID_READ_OFF = "the settings file has the grid read off"
GRID_READ_FAILED = "the grid read failed"
#: Sources that work only from this run's grid ids: with no grid read they fetch nothing at all.
GRID_ONLY_SOURCES = ("csaf_vex", "ubuntu_cve_tracker")
#: Sources that add the grid's ids to the wanted list: with no grid read they serve the wanted list alone.
GRID_FED_SOURCES = ("cvelist", "ghsa", "nvd")


@dataclass
class RunReport:
    outcomes: list[SourceOutcome] = field(default_factory=list)
    wanted_problems: list[str] = field(default_factory=list)
    spooled: list[str] = field(default_factory=list)
    grid_ids: int = 0  # ids the grid supplied this run
    enrich: EnrichResult | None = None
    grid_problems: list[str] = field(default_factory=list)
    # Why no vulnerability id was read from the grid this run; empty when the grid was read (VM-23).
    grid_unread: str = ""
    # How the statements write ended when it did not land whole: "partial: ..." or "failed: ..."; empty otherwise.
    statements: str = ""

    def _ran(self, names: tuple[str, ...]) -> list[str]:
        return [o.source for o in self.outcomes if o.source in names and not o.skipped]

    @property
    def unserved_sources(self) -> list[str]:
        """Enabled sources that fetched nothing because the run read no grid (VM-23)."""
        return self._ran(GRID_ONLY_SOURCES) if self.grid_unread else []

    def grid_notes(self) -> list[str]:
        """One line per enabled source the missing grid read cost something, saying what and why."""
        if not self.grid_unread:
            return []
        notes = [f"{s}: nothing fetched: {self.grid_unread}; this source works only from the grid's vulnerability ids" for s in self.unserved_sources]
        notes += [f"{s}: served the wanted list only, no grid ids: {self.grid_unread}" for s in self._ran(GRID_FED_SOURCES)]
        return notes

    @property
    def failed_sources(self) -> list[str]:
        return [o.source for o in self.outcomes if not o.ok]

    @property
    def stale_sources(self) -> list[str]:
        return [o.source for o in self.outcomes if o.ok and not o.skipped and o.stale]

    @property
    def incomplete_sources(self) -> list[str]:
        """Sources that worked but left single items unfetched (``SourceOutcome.items_failed``)."""
        return [o.source for o in self.outcomes if o.incomplete]

    @property
    def clean(self) -> bool:
        return (
            not self.failed_sources
            and not self.incomplete_sources
            and not self.stale_sources
            and not (self.enrich and self.enrich.broken)
            and not self.unserved_sources
            and not self.statements
        )

    def summary(self) -> str:
        if self.clean:
            return "all enabled sources refreshed and fresh"
        parts = []
        if self.failed_sources:
            parts.append("failed: " + ", ".join(self.failed_sources))
        if self.incomplete_sources:
            parts.append(
                "incomplete: "
                + ", ".join(f"{o.source} ({len(o.items_failed)} failed)" for o in self.outcomes if o.incomplete)
            )
        if self.stale_sources:
            parts.append("stale: " + ", ".join(self.stale_sources))
        if self.enrich and self.enrich.broken:
            parts.append("grid write failed")
        if self.unserved_sources:
            parts.append("no grid read: " + ", ".join(self.unserved_sources) + " not served")
        if self.statements:
            parts.append("statements write " + self.statements)
        return "; ".join(parts)
