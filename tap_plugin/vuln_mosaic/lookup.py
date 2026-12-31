"""The read function other modules call (req-vuln-mosaic-lookup). Plain Python, no Django import."""

from __future__ import annotations

import contextvars
import json
import zipfile
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from tap_plugin.vuln_mosaic import files
from tap_plugin.vuln_mosaic.home import resolve_home
from tap_plugin.vuln_mosaic.advisories import ParsedAdvisory, extract_advisory
from tap_plugin.vuln_mosaic.ids import MAL_ID_RE, validate_cve_id, validate_ghsa_id, validate_osv_id
from tap_plugin.vuln_mosaic.locking import LockBusy, writer_lock
from tap_plugin.vuln_mosaic.settings import NO_POLICY, NO_POLICY_MAX_AGE_DAYS, SettingsError, load_settings
from tap_plugin.vuln_mosaic.staleness import DatasetFacts, is_stale
from tap_plugin.vuln_mosaic.store import RecordStore, fetch_record
from tap_plugin.vuln_mosaic.wanted import request_id

FOUND, NOT_FETCHED, REJECTED = "found", "not-fetched", "rejected"
IMMEDIATE_BUDGET = 10.0


@dataclass(frozen=True)
class DatasetInfo:
    as_of: str | None
    checked_at: str | None
    source_version: str | None
    stale: bool | None  # None is unobserved, never "fresh"
    #: Why a held dataset reads stale when no maximum age is known: no age is assumed (req-vuln-mosaic-run-policy-4).
    stale_reason: str | None = None


@dataclass(frozen=True)
class LookupResult:
    state: str
    record: dict[str, Any] | None
    dataset: DatasetInfo
    reason: str | None = None


#: Stand-ins for a maximum age when none is known. Either reads every observed dataset as stale; neither is a default.
_UNREADABLE_MAX_AGE_DAYS = -1
_NO_AGE = {NO_POLICY_MAX_AGE_DAYS: NO_POLICY, _UNREADABLE_MAX_AGE_DAYS: "the settings or the run policy are unreadable"}


def _info(facts: DatasetFacts, max_age_days: int) -> DatasetInfo:
    stale = is_stale(facts.checked_at, max_age_days)
    return DatasetInfo(facts.as_of, facts.checked_at, facts.source_version, stale, _NO_AGE.get(max_age_days) if stale else None)


def _max_age(home: Path, source: str = "cvelist") -> int:
    cache = _run_cache(home)
    if cache is not None:
        return cache.max_age(source)
    try:
        return load_settings(home).sources[source].max_age_days
    except SettingsError:
        return _UNREADABLE_MAX_AGE_DAYS


EPSS_ARTIFACT = "epss_scores.csv.gz"
KEV_ARTIFACT = "known_exploited_vulnerabilities.json"


class RunCache:
    """What one enrich run reads once instead of once per node (vuln-mosaic-tap#92, VM-8).

    The operator settings and the KEV catalog are read once per run. EPSS scores are read for the ids the run is about
    to ask for, one pass of the scores file per page of nodes (``prime_epss``). Each pass replaces the last page's
    scores, so memory stays bounded by the page, as the grid read is, instead of growing with the run. Open only inside ``run_cache``; outside one, every lookup reads
    as before. ``reads`` counts each file read, for the tests."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.reads = {"settings": 0, "kev": 0, "epss": 0}
        self._settings: Any = None
        self._infos: dict[str, DatasetInfo] = {}
        self._kev: dict[str, dict[str, Any]] | None = None
        self._kev_read = False
        self._epss: dict[str, tuple[float, float]] = {}
        self._epss_asked: set[str] = set()
        self._epss_header: tuple[str | None, str | None] = (None, None)
        self._epss_held: bool | None = None
        # The held OSV zips this run opened, by ecosystem, and the ids already looked up in them: opening a zip reads
        # its whole directory, so a run with many OSV-keyed nodes opens each zip once, not once per node.
        self._osv_archives: dict[str, tuple[Any, zipfile.ZipFile] | None] = {}
        self.osv_results: dict[str, Any] = {}

    def osv_archive(self, eco: str) -> zipfile.ZipFile | None:
        """The held zip of ``eco``, opened once for the run, or None when it is not held or not readable."""
        if eco not in self._osv_archives:
            self.reads["osv"] = self.reads.get("osv", 0) + 1
            try:
                handle = files.open_current(self.root, f"osv/{eco}", "all.zip")
            except (FileNotFoundError, ValueError):
                self._osv_archives[eco] = None
            else:
                try:
                    self._osv_archives[eco] = (handle, zipfile.ZipFile(handle))
                except (zipfile.BadZipFile, OSError):
                    handle.close()
                    self._osv_archives[eco] = None
        held = self._osv_archives[eco]
        return held[1] if held is not None else None

    def close(self) -> None:
        for held in self._osv_archives.values():
            if held is not None:
                held[1].close()
                held[0].close()
        self._osv_archives.clear()

    def max_age(self, source: str) -> int:
        if self._settings is None:
            self.reads["settings"] += 1
            try:
                self._settings = load_settings(self.root)
            except SettingsError as exc:
                self._settings = exc
        return _UNREADABLE_MAX_AGE_DAYS if isinstance(self._settings, SettingsError) else self._settings.sources[source].max_age_days

    def file_info(self, source: str) -> DatasetInfo:
        if source not in self._infos:
            self._infos[source] = _info(files.read_facts(self.root, source), self.max_age(source))
        return self._infos[source]

    def kev_catalog(self) -> dict[str, dict[str, Any]] | None:
        """The held catalog by CVE id (the first entry for an id, as the per-call scan finds it), or None if none."""
        if not self._kev_read:
            self._kev_read = True
            self.reads["kev"] += 1
            try:
                handle = files.open_current(self.root, "kev", KEV_ARTIFACT)
            except FileNotFoundError:
                return None
            with handle:
                try:
                    catalog = json.load(handle)
                except ValueError:
                    return None
            self._kev = {}
            for entry in catalog.get("vulnerabilities", []):
                if isinstance(entry, dict) and isinstance(entry.get("cveID"), str):
                    self._kev.setdefault(entry["cveID"], entry)
        return self._kev

    def prime_epss(self, ids: Iterable[str], *, new_page: bool = True) -> None:
        """Read the scores of ``ids`` not yet asked for, in one pass of the held file. A new page replaces the scores
        held; ``new_page=False`` adds to them (one id asked for outside its page)."""
        import gzip

        asked = set(ids)
        if new_page:
            # The last page's scores are done with: kept only for the ids this page asks again (one id under two
            # vulnerability types can straddle pages), dropped otherwise, never held for the whole run.
            self._epss = {i: v for i, v in self._epss.items() if i in asked}
            self._epss_asked &= asked
        wanted = asked - self._epss_asked
        if not wanted or self._epss_held is False:
            return
        self.reads["epss"] += 1
        try:
            handle = files.open_current(self.root, "epss", EPSS_ARTIFACT)
        except FileNotFoundError:
            self._epss_held = False
            return
        self._epss_held = True
        keys = {i.encode(): i for i in wanted}
        with handle, gzip.open(handle, "rb") as rows:
            first = rows.readline().decode().strip()
            if first.startswith("#"):
                parts = dict(p.split(":", 1) for p in first[1:].split(",") if ":" in p)
                self._epss_header = (parts.get("model_version"), parts.get("score_date"))
            for line in rows:
                cve, _, rest = line.partition(b",")
                if cve in keys:
                    epss, percentile = rest.decode().strip().split(",")
                    self._epss[keys[cve]] = (float(epss), float(percentile))
        self._epss_asked |= wanted

    def epss(self, cve_id: str) -> EpssResult:
        if cve_id not in self._epss_asked:
            self.prime_epss((cve_id,), new_page=False)  # an id the run did not prime: read for it alone, as before
        info = self.file_info("epss")
        if not self._epss_held:
            return EpssResult(NOT_FETCHED, None, None, None, None, info)
        model_version, score_date = self._epss_header
        if cve_id in self._epss:
            epss, percentile = self._epss[cve_id]
            return EpssResult(SCORED, epss, percentile, model_version, score_date, info)
        return EpssResult(NOT_SCORED, None, None, model_version, score_date, info)


_CACHE: contextvars.ContextVar[RunCache | None] = contextvars.ContextVar("vuln_mosaic_run_cache", default=None)


@contextmanager
def run_cache(home: Path | None = None) -> Iterator[RunCache]:
    """Read the settings, KEV and EPSS once for the lookups made inside the block (one enrich run)."""
    cache = RunCache(resolve_home(home))
    token = _CACHE.set(cache)
    try:
        yield cache
    finally:
        _CACHE.reset(token)
        cache.close()


def _run_cache(root: Path) -> RunCache | None:
    cache = _CACHE.get()
    return cache if cache is not None and cache.root == root else None


def get_cve(cve_id: str, *, home: Path | None = None, queue: bool = True) -> LookupResult:
    """Return found, rejected or not-fetched. Raises ``ValueError`` for a malformed id before any I/O.

    ``queue=False`` makes a miss a pure read: nothing is written and the immediate fetch is not tried.
    """
    validate_cve_id(cve_id)
    root = resolve_home(home)
    age = _max_age(root)
    stored, facts = fetch_record(root, "cvelist", cve_id)
    if stored is not None:
        dataset = _info(facts, age)
        if stored.state == "REJECTED":
            return LookupResult(REJECTED, None, dataset)
        return LookupResult(FOUND, json.loads(stored.raw), dataset)
    if not queue:
        return LookupResult(NOT_FETCHED, None, _info(facts, age), "not held; not queued")
    queued = request_id(root, cve_id)
    reason = "queued for the next refresh" if queued else "already queued, or the queue is full"
    try:
        settings = load_settings(root)
    except SettingsError as exc:
        return LookupResult(NOT_FETCHED, None, _info(facts, age), f"settings invalid: {exc}")
    if settings.immediate_fetch:
        fetched = _immediate(root, cve_id)
        if isinstance(fetched, LookupResult):
            return fetched
        reason = fetched
    return LookupResult(NOT_FETCHED, None, _info(facts, age), reason)


def _immediate(root: Path, cve_id: str) -> LookupResult | str:
    """Fetch inside the call through the collector's own fetch function, under the writer lock."""
    from tap_plugin.vuln_mosaic.gitops import Git, GitError
    from tap_plugin.vuln_mosaic.sources import cvelist

    try:
        with writer_lock(root, wait_seconds=1.0):
            git = Git(cvelist.repo_path(root), root, timeout=IMMEDIATE_BUDGET)
            git.ensure_repo()
            store = RecordStore.open_writer(root, "cvelist")
            try:
                store.add_wanted(cve_id, "immediate")
                stored, bad, _ = cvelist.fetch_ids(git, store, [cve_id])
            finally:
                store.close()
    except LockBusy:
        return "a refresh is running; queued for it"
    except GitError as exc:
        return f"immediate fetch failed: {exc}"
    if not stored:
        return "quarantined by verification" if bad else "not present upstream"
    stored_rec, facts = fetch_record(root, "cvelist", cve_id)
    if stored_rec is None:  # pragma: no cover - just written
        return "stored record not readable"
    dataset = _info(facts, _max_age(root))
    if stored_rec.state == "REJECTED":
        return LookupResult(REJECTED, None, dataset)
    return LookupResult(FOUND, json.loads(stored_rec.raw), dataset)


# ---------------------------------------------------------------------------------------------
# NVD API 2.0 objects (req-vuln-mosaic-nvd; read back by req-vuln-mosaic-enrich-12)
# ---------------------------------------------------------------------------------------------

NVD_REJECTED = "Rejected"  # NVD's vulnStatus for a rejected CVE, stored as the row's state (integrity-5)


def get_nvd(cve_id: str, *, home: Path | None = None) -> LookupResult:
    """Return found, rejected or not-fetched from the held NVD store. A pure read: nothing is queued or fetched.

    The NVD source fetches only ids already wanted, so a miss here is the source being off or not yet run.
    Raises ``ValueError`` for a malformed id before any I/O."""
    validate_cve_id(cve_id)
    root = resolve_home(home)
    stored, facts = fetch_record(root, "nvd", cve_id)
    dataset = _info(facts, _max_age(root, "nvd"))
    if stored is None:
        return LookupResult(NOT_FETCHED, None, dataset, "not held")
    if stored.state == NVD_REJECTED:
        return LookupResult(REJECTED, None, dataset)
    return LookupResult(FOUND, json.loads(stored.raw), dataset)


# ---------------------------------------------------------------------------------------------
# GitHub Security Advisories (req-vuln-mosaic-ghsa)
# ---------------------------------------------------------------------------------------------

WITHDRAWN = "withdrawn"


@dataclass(frozen=True)
class GhsaResult:
    """``state`` is ``found``, ``withdrawn`` or ``not-fetched``.

    ``advisory`` is set for ``found`` and ``withdrawn`` (a withdrawn advisory is kept so its
    aliases and withdrawal date can be read; it is never presented as live). Its ``cve_ids`` are
    the CVEs it aliases: read their CNA records with ``get_cve``.
    """

    state: str
    advisory: ParsedAdvisory | None
    dataset: DatasetInfo
    reason: str | None = None


def get_ghsa(ghsa_id: str, *, home: Path | None = None, queue: bool = True) -> GhsaResult:
    """Return found, withdrawn or not-fetched. Raises ``ValueError`` for a malformed id before any I/O.

    ``queue=False`` makes a miss a pure read: nothing is written and the immediate fetch is not tried.
    """
    validate_ghsa_id(ghsa_id)
    root = resolve_home(home)
    age = _max_age(root, "ghsa")
    stored, facts = fetch_record(root, "ghsa", ghsa_id)
    if stored is not None:
        return _ghsa_result(stored.state, stored.raw, _info(facts, age))
    if not queue:
        return GhsaResult(NOT_FETCHED, None, _info(facts, age), "not held; not queued")
    try:
        settings = load_settings(root)
    except SettingsError as exc:
        return GhsaResult(NOT_FETCHED, None, _info(facts, age), f"settings invalid: {exc}")
    if settings.policy_from is None:
        return GhsaResult(NOT_FETCHED, None, _info(facts, age), f"{NO_POLICY}; not queued")
    if not settings.sources["ghsa"].enabled:
        # Nothing would ever drain the spool entry, and the spool is bounded and shared with CVE misses.
        return GhsaResult(NOT_FETCHED, None, _info(facts, age), "the ghsa source is not enabled; not queued")
    queued = request_id(root, ghsa_id)
    reason = "queued for the next refresh" if queued else "already queued, or the queue is full"
    if settings.immediate_fetch:
        fetched = _immediate_ghsa(root, ghsa_id)
        if isinstance(fetched, GhsaResult):
            return fetched
        reason = fetched
    return GhsaResult(NOT_FETCHED, None, _info(facts, age), reason)


def _ghsa_result(state: str, raw: bytes, dataset: DatasetInfo) -> GhsaResult:
    advisory = extract_advisory(json.loads(raw))
    return GhsaResult(WITHDRAWN if state == "WITHDRAWN" else FOUND, advisory, dataset)


def _immediate_ghsa(root: Path, ghsa_id: str) -> GhsaResult | str:
    from tap_plugin.vuln_mosaic.gitops import Git, GitError
    from tap_plugin.vuln_mosaic.sources import ghsa

    try:
        with writer_lock(root, wait_seconds=1.0):
            git = Git(ghsa.repo_path(root), root, remote=ghsa.REMOTE, timeout=IMMEDIATE_BUDGET)
            git.ensure_repo(blobless=True)
            store = RecordStore.open_writer(root, "ghsa")
            try:
                store.add_wanted(ghsa_id, "immediate")
                stored, bad, _ = ghsa.fetch_ids(git, store, [ghsa_id])
            finally:
                store.close()
    except LockBusy:
        return "a refresh is running; queued for it"
    except GitError as exc:
        return f"immediate fetch failed: {exc}"
    if not stored:
        return "quarantined by verification" if bad else "not present upstream"
    record, facts = fetch_record(root, "ghsa", ghsa_id)
    if record is None:  # pragma: no cover - just written
        return "stored record not readable"
    return _ghsa_result(record.state, record.raw, _info(facts, _max_age(root, "ghsa")))


# ---------------------------------------------------------------------------------------------
# OSV malicious-package advisories (req-vuln-mosaic-osv-mal)
# ---------------------------------------------------------------------------------------------

MAX_OSV_MEMBER_BYTES = 8 * 1024 * 1024  # one advisory; the zip check already bounds members at 64 MB


@dataclass(frozen=True)
class OsvResult:
    """``state`` is ``found``, ``withdrawn`` or ``not-fetched``.

    ``not-fetched`` means no held ecosystem zip contains the id; it never means the advisory does not exist.
    ``ecosystem`` names the held zip the advisory was read from; ``malware`` is True for a ``MAL-`` id.
    """

    state: str
    advisory: ParsedAdvisory | None
    dataset: DatasetInfo
    ecosystem: str | None = None
    malware: bool = False
    reason: str | None = None


def _held_osv_ecosystems(root: Path) -> list[str]:
    try:
        base = files.source_dir(root, "osv")
        return sorted(e.name for e in base.iterdir() if e.is_dir() and not e.name.startswith("."))
    except OSError:
        return []


def get_osv(osv_id: str, *, home: Path | None = None) -> OsvResult:
    """Read a malicious-package advisory (``MAL-YYYY-N``) or a Go vulnerability database record (``GO-YYYY-N``)
    from the OSV ecosystem zips this plugin holds.

    Raises ``ValueError`` for a malformed id before any I/O. A pure read: nothing is queued or fetched,
    because OSV is held as whole ecosystem zips (the operator opts ecosystems in; ``req-vuln-mosaic-osv-1``).
    The member is found by name in the zip's directory, so the cost is one lookup per held ecosystem. Inside a
    ``run_cache`` each zip is opened once for the run and an id is looked up once."""
    validate_osv_id(osv_id)
    root = resolve_home(home)
    cache = _run_cache(root)
    if cache is not None and osv_id in cache.osv_results:
        return cache.osv_results[osv_id]
    result = _get_osv(osv_id, root, cache)
    if cache is not None:
        cache.osv_results[osv_id] = result
    return result


def _osv_member(root: Path, eco: str, name: str, cache: RunCache | None) -> Any:
    """The parsed member ``name`` of the held zip of ``eco``, or None when it is not there or not readable."""
    if cache is not None:
        archive = cache.osv_archive(eco)
        if archive is None:
            return None
        try:
            with archive.open(archive.getinfo(name)) as member:
                return json.loads(member.read(MAX_OSV_MEMBER_BYTES + 1))  # a larger member is cut and fails to parse
        except (KeyError, zipfile.BadZipFile, ValueError, OSError):
            return None
    try:
        handle = files.open_current(root, f"osv/{eco}", "all.zip")
    except (FileNotFoundError, ValueError):
        return None
    with handle:
        try:
            with zipfile.ZipFile(handle) as archive:
                with archive.open(archive.getinfo(name)) as member:
                    body = member.read(MAX_OSV_MEMBER_BYTES + 1)  # a larger member is cut and fails to parse
                return json.loads(body)
        except (KeyError, zipfile.BadZipFile, ValueError, OSError):
            return None  # not in this zip, or this zip is unreadable: the next ecosystem may hold it


def _get_osv(osv_id: str, root: Path, cache: RunCache | None) -> OsvResult:
    age = _max_age(root, "osv")
    held = _held_osv_ecosystems(root)
    name = f"{osv_id}.json"
    malware = bool(MAL_ID_RE.fullmatch(osv_id))
    for eco in held:
        record = _osv_member(root, eco, name, cache)
        if not isinstance(record, dict) or record.get("id") != osv_id:
            continue
        try:
            advisory = extract_advisory(record)
        except (TypeError, ValueError, AttributeError, KeyError):
            continue  # upstream data of an unexpected shape costs this member, not the search
        info_ = _info(files.read_facts(root, f"osv/{eco}"), age)
        return OsvResult(WITHDRAWN if advisory.withdrawn else FOUND, advisory, info_, eco, malware)
    reason = "no OSV ecosystem is held" if not held else f"not in the {len(held)} held OSV ecosystem(s)"
    return OsvResult(NOT_FETCHED, None, DatasetInfo(None, None, None, None), None, malware, reason)


# ---------------------------------------------------------------------------------------------
# Whole-file datasets: KEV and EPSS (req-vuln-mosaic-kev, req-vuln-mosaic-epss)
# ---------------------------------------------------------------------------------------------

LISTED, NOT_LISTED = "listed", "not-listed"
SCORED, NOT_SCORED = "scored", "not-scored"


@dataclass(frozen=True)
class KevResult:
    """``state`` is ``listed``, ``not-listed`` or ``not-fetched`` (no catalog is held yet).

    ``entry`` is the catalog entry as published (cveID, vendorProject, product, vulnerabilityName,
    dateAdded, shortDescription, requiredAction, dueDate, knownRansomwareCampaignUse, notes, cwes
    where present); ``not-listed`` is a statement about the catalog held, not about the CVE.
    """

    state: str
    entry: dict[str, Any] | None
    dataset: DatasetInfo


@dataclass(frozen=True)
class EpssResult:
    """``state`` is ``scored``, ``not-scored`` or ``not-fetched``. Only the current day is held."""

    state: str
    epss: float | None
    percentile: float | None
    model_version: str | None
    score_date: str | None
    dataset: DatasetInfo


def _file_info(root: Path, source: str) -> DatasetInfo:
    cache = _run_cache(root)
    if cache is not None:
        return cache.file_info(source)
    try:
        age = load_settings(root).sources[source].max_age_days
    except SettingsError:
        age = _UNREADABLE_MAX_AGE_DAYS
    return _info(files.read_facts(root, source), age)


def get_kev(cve_id: str, *, home: Path | None = None) -> KevResult:
    """Look an id up in the held CISA KEV catalog. Raises ``ValueError`` for a malformed id."""
    validate_cve_id(cve_id)
    root = resolve_home(home)
    info = _file_info(root, "kev")
    cache = _run_cache(root)
    if cache is not None:
        catalog = cache.kev_catalog()
        if catalog is None:
            return KevResult(NOT_FETCHED, None, info)
        entry = catalog.get(cve_id)
        return KevResult(LISTED, entry, info) if entry is not None else KevResult(NOT_LISTED, None, info)
    try:
        handle = files.open_current(root, "kev", "known_exploited_vulnerabilities.json")
    except FileNotFoundError:
        return KevResult(NOT_FETCHED, None, info)
    with handle:
        try:
            catalog = json.load(handle)
        except ValueError:
            return KevResult(NOT_FETCHED, None, info)
    for entry in catalog.get("vulnerabilities", []):
        if isinstance(entry, dict) and entry.get("cveID") == cve_id:
            return KevResult(LISTED, entry, info)
    return KevResult(NOT_LISTED, None, info)


def get_epss(cve_id: str, *, home: Path | None = None) -> EpssResult:
    """Look an id up in the held EPSS scores (current day only). Raises ``ValueError`` for a malformed id."""
    import gzip

    validate_cve_id(cve_id)
    root = resolve_home(home)
    cache = _run_cache(root)
    if cache is not None:
        return cache.epss(cve_id)
    info = _file_info(root, "epss")
    try:
        handle = files.open_current(root, "epss", EPSS_ARTIFACT)
    except FileNotFoundError:
        return EpssResult(NOT_FETCHED, None, None, None, None, info)
    prefix = f"{cve_id},".encode()
    with handle, gzip.open(handle, "rb") as rows:
        first = rows.readline().decode().strip()
        model_version = score_date = None
        if first.startswith("#"):
            parts = dict(p.split(":", 1) for p in first[1:].split(",") if ":" in p)
            model_version, score_date = parts.get("model_version"), parts.get("score_date")
        for line in rows:
            if line.startswith(prefix):
                _, epss, percentile = line.decode().strip().split(",")
                return EpssResult(SCORED, float(epss), float(percentile), model_version, score_date, info)
    return EpssResult(NOT_SCORED, None, None, model_version, score_date, info)
