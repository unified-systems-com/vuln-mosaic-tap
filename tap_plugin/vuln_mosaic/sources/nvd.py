"""NVD API 2.0 records for the wanted ids (req-vuln-mosaic-nvd).

The limits below are NVD's documented ones, read on 2026-12-30 from its developer pages through a rendering
service (the pages load only with JavaScript; the spec says how each was read): unauthenticated, 5 requests per
rolling 30 seconds, so one request per 6.5 s here; date windows of at most 120 days; at most 100 CVE ids in one
``cveIds`` request. The source is off by default. No API key is used.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from urllib.parse import urlencode

from tap_plugin.vuln_mosaic.fetch import FetchError, TransportError
from tap_plugin.vuln_mosaic.ids import CVE_ID_RE, validate_cve_id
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
# CVE ids asked for in one by-id request: the maximum NVD documents for ``cveIds`` ("This list is limited to a
# maximum of 100 CVE IDs"). The API's bound, not ours; the rate limit counts requests, so a pass over the missing
# ids takes a hundredth of the requests one id each took (vuln-mosaic-tap#116).
IDS_PER_REQUEST = 100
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
    url = f"{BASE}?{urlencode(params, safe=',')}"  # cveIds is a comma separated list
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
    ctx: RunContext, store: RecordStore, items: list[dict], wanted: set[str] | None,
    requested: frozenset[str] | None = None,
) -> tuple[int, int]:
    """Verify and store NVD objects. For a by-id request (``requested``, the ids it asked for) every object must
    be one of those ids: a foreign answer is quarantined, never silently skipped or stored. For a window query
    (``wanted``) objects outside the held/wanted set are simply not ours and are skipped."""
    stored = bad = 0
    with store.transaction():
        for item in items:
            cve_id = (item.get("cve") or {}).get("id") if isinstance(item, dict) else None
            if requested is None and wanted is not None and cve_id not in wanted:
                continue
            raw = json.dumps(item, sort_keys=True).encode()
            try:
                if requested is not None and cve_id not in requested:
                    raise IntegrityError(f"NVD id {cve_id!r} is not among the ids requested")
                checked = check_nvd_object(raw, str(cve_id))
            except IntegrityError as exc:
                # The key is never free text from the answer: the id the object claims when that is a well-formed CVE
                # id, else (a by-id answer naming none, or something that is not an id) the first id of its request.
                if isinstance(cve_id, str) and CVE_ID_RE.fullmatch(cve_id):
                    key = cve_id
                else:
                    key = min(requested) if requested else "unidentified"
                store.quarantine(key, str(exc))  # the reason is stored whole; only the warning line is cut
                bad += 1
                ctx.progress.warn(
                    _SITE_QUARANTINED, "NVD_RECORD_QUARANTINED",
                    f"NVD {key}: quarantined: {exc}"[:500],
                    {"cve": str(key), "reason": str(exc)[:300]},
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
    missing = sorted(validate_cve_id(cve_id) for cve_id in wanted - store.held_ids())
    batches = [missing[i : i + IDS_PER_REQUEST] for i in range(0, len(missing), IDS_PER_REQUEST)]
    ctx.progress.info(
        _SITE_BY_ID, "NVD_BY_ID_PASS",
        f"NVD: {len(missing)} wanted CVE(s) not held, up to {IDS_PER_REQUEST} per request, {len(batches)} request(s) "
        f"at least {MIN_INTERVAL} s apart (about {len(batches) * MIN_INTERVAL / 60:.0f} min)",
        {"missing": len(missing), "requests": len(batches), "ids_per_request": IDS_PER_REQUEST, "min_interval_s": MIN_INTERVAL},
    )
    failed: list[str] = []
    consecutive = asked = 0
    for batch in batches:
        asked += len(batch)
        try:
            data = _query(ctx, throttle, {"cveIds": ",".join(batch)}, sleep)
        except TransportError as exc:
            # One request got no answer: every id it asked for is recorded and the pass goes on. The ids stay
            # missing, so the next run asks again.
            failed.extend(batch)
            consecutive += 1
            ctx.progress.add(f"{SOURCE}.by_id_failed", len(batch))
            ctx.progress.add(f"{SOURCE}.by_id_requests_failed")
            ctx.progress.warn(
                _SITE_BY_ID_FAILED, "NVD_REQUEST_FAILED",
                f"NVD {batch[0]}{f' and {len(batch) - 1} more' if len(batch) > 1 else ''}: the request failed: {exc}"[:500],
                {"cve": batch[0], "cves": len(batch), "reason": str(exc)[:300]},
            )
            if consecutive >= UNREACHABLE_AFTER and not answered:
                # Nothing of this run has answered and the last UNREACHABLE_AFTER requests failed: NVD is unreachable.
                not_attempted = len(missing) - asked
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
        ctx.progress.add(f"{SOURCE}.by_id_queried", len(batch))
        ctx.progress.add(f"{SOURCE}.by_id_requests")
        items = data.get("vulnerabilities", [])
        if not isinstance(items, list):
            raise IntegrityError("NVD answered a by-id request without a list of vulnerabilities")
        total = data.get("totalResults")
        if not isinstance(total, int) or isinstance(total, bool) or total != len(items):
            # A by-id answer holds at most IDS_PER_REQUEST objects, far under one page, so it carries every object
            # it counts. One whose count is missing, is not a number, or differs from what it carries is not a whole
            # answer: an id it left out must not read as absent upstream, so the source ends here (fail closed).
            raise IntegrityError(
                f"NVD answered a by-id request with {len(items)} object(s) and totalResults {total!r}; "
                "a by-id answer is never paged, so the two must match"
            )
        s, b = _store(ctx, store, items, None, requested=frozenset(batch))
        returned = {(i.get("cve") or {}).get("id") for i in items if isinstance(i, dict)}
        absent = len(set(batch) - returned)
        if absent:
            outcome.counts["absent_upstream"] = outcome.counts.get("absent_upstream", 0) + absent
            ctx.progress.set(f"{SOURCE}.absent_upstream", outcome.counts["absent_upstream"])
        stored, bad = stored + s, bad + b
    outcome.counts["by_id_failed"] = len(failed)
    outcome.items_failed = failed
    if failed and len(failed) == len(missing) and not answered:
        # Every request this run made failed by transport: that is NVD unreachable, not single items failing.
        outcome.ok = False
        outcome.error = f"NVD unreachable: all {len(batches)} request(s) failed ({len(failed)} CVE(s)); the first: {failed[0]}"[:500]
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
