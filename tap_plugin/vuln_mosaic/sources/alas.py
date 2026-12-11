"""Amazon Linux Security Center CVE records for the CVEs the grid holds (req-vuln-mosaic-alas).

One GET per CVE id to ``https://explore.alas.aws.amazon.com/<CVE>.json``, one at a time, with no pacing of
its own (George via atc2, Q24a, 2026-12-10: no pacing limit or other cap without his say). The basis for
fetching is the Security Center's own footer, "downloading this site or portions of it is permitted"
(accepted by George, Q24a). The source is off by default.

Only ids the grid holds are read: the CVEs on this run's grid read (req-vuln-mosaic-wanted-7), never the
whole catalogue and never an id a consumer merely asked about. An id is read again once its last check is
older than ``max_age_days``. A 404 is Amazon having no record for that CVE, kept as ``absent`` so it is not
asked again until it ages, and so statements made from an earlier record are withdrawn (req-vuln-mosaic-alas-8).
Amazon refusing (403 or 429) stops the source for this run, so it is not asked again and again while refusing.
"""

from __future__ import annotations

from tap_plugin.vuln_mosaic.alas import HOST, check_alas_record
from tap_plugin.vuln_mosaic.fetch import FetchError
from tap_plugin.vuln_mosaic.ids import validate_cve_id
from tap_plugin.vuln_mosaic.integrity import MAX_RECORD_BYTES, IntegrityError
from tap_plugin.vuln_mosaic.outcome import RunContext, SourceOutcome
from tap_plugin.vuln_mosaic.staleness import is_stale, parse_time, to_iso
from tap_plugin.vuln_mosaic.store import RecordStore

SOURCE = "alas"
BASE = f"https://{HOST}"
HOSTS = frozenset({HOST})
PUBLISHED = "published"
ABSENT = "absent"
REFUSED = frozenset({403, 429})


def _checked_key(cve_id: str) -> str:
    return f"checked:{cve_id}"


def due(store: RecordStore, cve_id: str, max_age_days: int, ctx: RunContext) -> bool:
    """Never checked, or checked longer ago than the source's bound."""
    checked = store.get_meta(_checked_key(cve_id))
    return parse_time(checked) is None or bool(is_stale(checked, max_age_days, ctx.now()))


def refresh(ctx: RunContext, store: RecordStore) -> SourceOutcome:
    cfg = ctx.settings.sources[SOURCE]
    outcome = SourceOutcome(SOURCE)
    if ctx.settings.mirror.get(SOURCE):
        outcome.ok = False
        outcome.error = "an Amazon Linux mirror import is not implemented"
        return outcome
    ids = sorted({i for i in ctx.grid_ids if _is_cve(i)})
    counts = {"published": 0, "absent": 0, "unchanged": 0, "failed": 0, "quarantined": 0, "not_due": 0}
    refused: str | None = None
    fetcher = ctx.fetcher_factory(HOSTS)
    for cve_id in ids:
        if not due(store, cve_id, cfg.max_age_days, ctx):
            counts["not_due"] += 1
            continue
        now = to_iso(ctx.now())
        try:
            raw, _ = fetcher.get_bytes(f"{BASE}/{cve_id}.json", max_bytes=MAX_RECORD_BYTES)
        except FetchError as exc:
            if exc.status == 404:
                with store.transaction():
                    store.put(cve_id, ABSENT, None, b"")
                    store.set_meta(_checked_key(cve_id), now)
                counts["absent"] += 1
                continue
            if exc.status in REFUSED:
                refused = f"Amazon refused with HTTP {exc.status} at {cve_id}; stopped for this run"
                break
            counts["failed"] += 1
            if len(outcome.notes) < 20:
                outcome.notes.append(f"{cve_id}: {exc}"[:200])
            continue
        try:
            record = check_alas_record(raw, cve_id)
        except IntegrityError as exc:
            with store.transaction():
                store.quarantine(cve_id, str(exc))
            counts["quarantined"] += 1
            continue
        held = store.get(cve_id)
        with store.transaction():
            if held is not None and held.state == PUBLISHED and held.raw == raw:
                counts["unchanged"] += 1
            else:
                modified = record.get("modified_date")
                store.put(cve_id, PUBLISHED, modified if isinstance(modified, str) else None, raw)
                counts["published"] += 1
            store.set_meta(_checked_key(cve_id), now)
    failures = counts["failed"] + counts["quarantined"]
    if refused is None and not failures:
        now = to_iso(ctx.now())
        with store.transaction():
            store.set_facts(as_of=now, checked_at=now, source_version=now, fetched_at=now)
    outcome.counts.update(counts, grid_ids=len(ids))
    outcome.facts = store.facts()
    outcome.source_version = outcome.facts.source_version
    outcome.stale = is_stale(outcome.facts.checked_at, cfg.max_age_days, ctx.now())
    if refused is not None:
        outcome.ok, outcome.error = False, refused
    elif failures:
        outcome.ok, outcome.error = False, f"{failures} Amazon Linux record(s) could not be read"
    return outcome


def _is_cve(value: str) -> bool:
    try:
        validate_cve_id(value)
    except ValueError:
        return False
    return True


__all__ = ["ABSENT", "HOSTS", "PUBLISHED", "SOURCE", "due", "refresh"]
