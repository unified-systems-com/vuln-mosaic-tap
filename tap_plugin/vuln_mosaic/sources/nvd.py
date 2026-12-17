"""NVD API 2.0 records for the wanted ids (req-vuln-mosaic-nvd).

GATED. NVD's own documentation pages render only through JavaScript and could not be read here
(2026-10-19); the limits below come from secondary sources (nvd-api on PyPI, nvdlib) and are used
conservatively: unauthenticated, one request per 6.5 s (documented as 5 per rolling 30 s), windows
of at most 120 days. The source is off by default and ``req-vuln-mosaic-nvd-1`` stays Proposed
until the official terms are read. No API key is used.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from urllib.parse import urlencode

from tap_plugin.vuln_mosaic.fetch import FetchError, TransportError
from tap_plugin.vuln_mosaic.ids import validate_cve_id
from tap_plugin.vuln_mosaic.integrity import IntegrityError, check_nvd_object
from tap_plugin.vuln_mosaic.outcome import RunContext, SourceOutcome
from tap_plugin.vuln_mosaic.staleness import is_stale, parse_time, to_iso
from tap_plugin.vuln_mosaic.store import RecordStore
from tap_plugin.vuln_mosaic.wanted import scan_wanted_files, wanted_set

SOURCE = "nvd"
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HOSTS = frozenset({"services.nvd.nist.gov"})
MIN_INTERVAL = 6.5
MAX_WINDOW = timedelta(days=119)
PAGE = 2000
MAX_BODY = 64 * 1024 * 1024
MAX_PAGES = 50
BACKOFF = (30.0, 60.0, 120.0)
# Consecutive by-id transport failures, with no NVD request of the run answered yet, after which NVD reads as
# unreachable and the by-id pass stops (George, Q212b and Q214, 2026-12-17). Any answer resets the count, and once
# one request has answered the rule cannot trip.
UNREACHABLE_AFTER = 5

# Call-site tokens for this module's messages (unique within the file).
_SITE_RETRY = "8fe6"
_SITE_QUARANTINED = "4428"
_SITE_BY_ID = "848b"
_SITE_WINDOWS = "8532"
_SITE_BY_ID_FAILED = "3d0e"


class _Throttle:
    def __init__(self, sleep: Callable[[float], None]) -> None:
        self._sleep, self._last = sleep, 0.0

    def wait(self) -> None:
        gap = MIN_INTERVAL - (time.monotonic() - self._last)
        if gap > 0:
            self._sleep(gap)
        self._last = time.monotonic()


def _query(ctx: RunContext, throttle: _Throttle, params: dict[str, str], sleep: Callable[[float], None]) -> dict:
    url = f"{BASE}?{urlencode(params)}"
    for delay in (*BACKOFF, None):
        throttle.wait()
        try:
            body, _ = ctx.fetcher_factory(HOSTS).get_bytes(url, max_bytes=MAX_BODY)
            return json.loads(body)
        except FetchError as exc:
            if exc.status in (403, 429) and delay is not None:
                ctx.progress.add(f"{SOURCE}.retries")
                ctx.progress.warn(
                    _SITE_RETRY, "NVD_REQUEST_RETRIED",
                    f"NVD answered HTTP {exc.status}; waiting {delay:.0f} s and retrying",
                    {"status": exc.status, "wait_s": delay},
                )
                sleep(delay)
                continue
            raise
        except ValueError as exc:
            raise IntegrityError(f"NVD answered non-JSON: {exc}") from None
    raise FetchError("NVD kept refusing after backoff")  # pragma: no cover


def _store(
    ctx: RunContext, store: RecordStore, items: list[dict], wanted: set[str] | None, requested: str | None = None
) -> tuple[int, int]:
    """Verify and store NVD objects. For a by-id request (``requested``) every object must be that
    id: a foreign answer is quarantined, never silently skipped. For a window query (``wanted``) objects
    outside the held/wanted set are simply not ours and are skipped."""
    stored = bad = 0
    with store.transaction():
        for item in items:
            cve_id = (item.get("cve") or {}).get("id")
            if requested is None and wanted is not None and cve_id not in wanted:
                continue
            raw = json.dumps(item, sort_keys=True).encode()
            try:
                checked = check_nvd_object(raw, requested or str(cve_id))
            except IntegrityError as exc:
                store.quarantine(requested or str(cve_id), str(exc))
                bad += 1
                ctx.progress.warn(
                    _SITE_QUARANTINED, "NVD_RECORD_QUARANTINED",
                    f"NVD {requested or cve_id}: quarantined: {exc}"[:500],
                    {"cve": str(requested or cve_id), "reason": str(exc)[:300]},
                )
                continue
            store.put(cve_id, checked.state, checked.date_updated, raw)
            stored += 1
    ctx.progress.add(f"{SOURCE}.stored", stored)
    if bad:
        ctx.progress.add(f"{SOURCE}.quarantined", bad)
    return stored, bad


def refresh(ctx: RunContext, store: RecordStore, sleep: Callable[[float], None] = time.sleep) -> SourceOutcome:
    cfg = ctx.settings.sources[SOURCE]
    outcome = SourceOutcome(SOURCE)
    now_dt = ctx.now()
    now = to_iso(now_dt)
    if ctx.settings.mirror.get(SOURCE):
        outcome.ok = False
        outcome.error = "an NVD mirror import is not implemented in v0"
        return outcome
    throttle = _Throttle(sleep)
    scan = scan_wanted_files(ctx.home)
    wanted = wanted_set(scan, store)
    held = store.held_ids()
    stored = bad = 0
    # The changes pass runs first (vuln-mosaic-tap#106): it keeps the records already held current whatever happens
    # to the by-id requests, and it is the one query of the API's base endpoint, so its failing by transport is what
    # "NVD unreachable" means when it runs.
    last_end = store.get_meta("last_mod_end")
    answered = 0  # requests of this run that answered (changes pages, then by-id): above zero, NVD is reachable
    if last_end and held:
        try:
            s, b, answered = _changes_pass(ctx, throttle, store, held | wanted, str(last_end), now_dt, sleep)
        except TransportError as exc:
            outcome.ok = False
            outcome.error = f"NVD unreachable: the changes query failed: {exc}"[:500]
            return _finish(outcome, store, cfg.max_age_days, now_dt, stored, bad)
        stored, bad = stored + s, bad + b
    # Read after the changes pass: a wanted CVE it returned is held now, and is not asked for again by id.
    missing = sorted(wanted - store.held_ids())
    ctx.progress.info(
        _SITE_BY_ID, "NVD_BY_ID_PASS",
        f"NVD: {len(missing)} wanted CVE(s) not held, one request each, at least {MIN_INTERVAL} s apart "
        f"(about {len(missing) * MIN_INTERVAL / 60:.0f} min)",
        {"missing": len(missing), "min_interval_s": MIN_INTERVAL},
    )
    failed: list[str] = []
    consecutive = 0
    for index, cve_id in enumerate(missing):
        try:
            data = _query(ctx, throttle, {"cveId": validate_cve_id(cve_id)}, sleep)
        except TransportError as exc:
            # One CVE's request got no answer: record it and go on. The id stays missing, so the next run asks again.
            failed.append(cve_id)
            consecutive += 1
            ctx.progress.add(f"{SOURCE}.by_id_failed")
            ctx.progress.warn(
                _SITE_BY_ID_FAILED, "NVD_REQUEST_FAILED",
                f"NVD {cve_id}: the request failed and the rest carry on: {exc}"[:500],
                {"cve": cve_id, "reason": str(exc)[:300]},
            )
            if consecutive >= UNREACHABLE_AFTER and not answered:
                # Nothing of this run has answered and the last UNREACHABLE_AFTER requests failed: NVD is unreachable.
                not_attempted = len(missing) - index - 1
                outcome.counts.update(by_id_failed=len(failed), by_id_not_attempted=not_attempted)
                outcome.items_failed = failed
                outcome.ok = False
                outcome.error = (
                    f"NVD unreachable: the first {consecutive} request(s) failed with no answer; "
                    f"{not_attempted} CVE(s) not asked this run"
                )
                return _finish(outcome, store, cfg.max_age_days, now_dt, stored, bad)
            continue
        consecutive = 0
        answered += 1
        ctx.progress.add(f"{SOURCE}.by_id_queried")
        items = data.get("vulnerabilities", [])
        s, b = _store(ctx, store, items, None, requested=cve_id)
        if not items:
            outcome.counts["absent_upstream"] = outcome.counts.get("absent_upstream", 0) + 1
            ctx.progress.set(f"{SOURCE}.absent_upstream", outcome.counts["absent_upstream"])
        stored, bad = stored + s, bad + b
    outcome.counts["by_id_failed"] = len(failed)
    outcome.items_failed = failed
    if failed and len(failed) == len(missing) and not answered:
        # Every request this run made failed by transport: that is NVD unreachable, not single items failing.
        outcome.ok = False
        outcome.error = f"NVD unreachable: all {len(failed)} request(s) failed; the first: {failed[0]}"[:500]
        return _finish(outcome, store, cfg.max_age_days, now_dt, stored, bad)
    if not bad and not failed:
        # A quarantined object, or a by-id request that failed, is an unresolved failure: neither the incremental
        # cursor nor the freshness facts advance, so the same window is read again and the dataset ages toward stale.
        with store.transaction():
            store.set_meta("last_mod_end", now)
            store.set_facts(as_of=now, checked_at=now, source_version=now, fetched_at=now)
    if bad:
        outcome.ok, outcome.error = False, f"{bad} NVD object(s) failed verification"
    return _finish(outcome, store, cfg.max_age_days, now_dt, stored, bad)


def _changes_pass(
    ctx: RunContext,
    throttle: _Throttle,
    store: RecordStore,
    ours: set[str],
    last_end: str,
    now_dt: datetime,
    sleep: Callable[[float], None],
) -> tuple[int, int, int]:
    """Read every record changed since ``last_end``, in windows of at most ``MAX_WINDOW``, and store the ones
    held or wanted. Returns the records stored, those quarantined, and the pages answered (zero when the cursor
    is not behind ``now_dt``, so no query was made)."""
    ctx.progress.info(
        _SITE_WINDOWS, "NVD_CHANGES_PASS",
        f"NVD: reading the records changed since {last_end}, in windows of at most {MAX_WINDOW.days} days",
        {"since": last_end},
    )
    stored = bad = pages = 0
    start = parse_time(last_end)
    while start is not None and start < now_dt:
        end = min(start + MAX_WINDOW, now_dt)
        index = 0
        for _ in range(MAX_PAGES):
            data = _query(
                ctx, throttle,
                {
                    "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "resultsPerPage": str(PAGE), "startIndex": str(index),
                },
                sleep,
            )
            ctx.progress.add(f"{SOURCE}.window_pages")
            pages += 1
            s, b = _store(ctx, store, data.get("vulnerabilities", []), ours)
            stored, bad = stored + s, bad + b
            index += int(data.get("resultsPerPage", PAGE))
            if index >= int(data.get("totalResults", 0)):
                break
        else:
            raise FetchError("NVD window exceeded the page bound")
        start = end
    return stored, bad, pages


def _finish(
    outcome: SourceOutcome, store: RecordStore, max_age_days: int, now_dt: datetime, stored: int, bad: int
) -> SourceOutcome:
    outcome.counts.update(stored=stored, quarantined=bad)
    outcome.facts = store.facts()
    outcome.source_version = outcome.facts.source_version
    outcome.stale = is_stale(outcome.facts.checked_at, max_age_days, now_dt)
    return outcome


__all__ = ["HOSTS", "SOURCE", "datetime", "refresh"]
