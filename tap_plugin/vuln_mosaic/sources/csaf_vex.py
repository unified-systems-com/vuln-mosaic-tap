"""CSAF 2.0 VEX documents for the CVEs the grid holds, from each configured publisher (req-vuln-mosaic-csaf-vex).

Per feed and run (design vuln-mosaic-tap#74; George via atc2, Q33a/b, Q35, Q36a, 2026-12-11):

1. One GET of the publisher's ``provider-metadata.json``. Its ``canonical_url`` must be the configured URL, and it
   must list the configured VEX directory; the publisher's namespace and name are kept for the plan.
2. One GET of ``changes.csv``. It lists every document with its path and last change time. The path is taken from
   it and never built from the CVE id, because the directory year is not always the CVE's.
3. For each CVE the grid holds (req-vuln-mosaic-wanted-7): listed and changed since the stored copy, one GET of the
   document and one of its ``.sha512``, and the document is checked against it before it is read; listed and
   unchanged, no request. Not listed is not proof of absence, since the list carries no digest or signature
   (George via atc2, Q46b, 2026-12-11): a CVE whose document is held is ``absent`` only when that document's own
   path answers 404, one GET per newly unlisted CVE, and only then are statements made from it withdrawn. A CVE
   never held has no known path, so an unlisted one is left unobserved and nothing is withdrawn for it.

One request at a time, with no pacing or cap (Q35a, Q35b). A 403 or 429 stops the source for the run. A document
that fails its digest or cannot be read whole is quarantined and the held copy kept, so a failure never reads as a
withdrawal. The OpenPGP signature is not checked yet (Q33c, vuln-mosaic-tap#75). Off by default.
"""

from __future__ import annotations

from tap_plugin.vuln_mosaic.csaf import (
    Publisher,
    check_integrity,
    check_provider_metadata,
    parse_changes,
    parse_document,
)
from tap_plugin.vuln_mosaic.fetch import Fetcher, FetchError
from tap_plugin.vuln_mosaic.ids import validate_cve_id
from tap_plugin.vuln_mosaic.integrity import MAX_RECORD_BYTES, IntegrityError
from tap_plugin.vuln_mosaic.outcome import RunContext, SourceOutcome
from tap_plugin.vuln_mosaic.settings import CsafFeed, Settings
from tap_plugin.vuln_mosaic.staleness import is_stale, parse_time, to_iso
from tap_plugin.vuln_mosaic.store import RecordStore, StoredRecord

SOURCE = "csaf_vex"
PUBLISHED = "published"
ABSENT = "absent"
REFUSED = frozenset({403, 429})
#: The digest file is one line, ``<128 hex>  <name>``; this bounds what is read of it.
SHA512_BYTES = 4096


class Refused(Exception):
    """The publisher refused (403/429): stop the source for this run."""


def record_id(feed: CsafFeed, cve_id: str) -> str:
    return f"{feed.name}/{cve_id}"


def path_key(feed: CsafFeed, cve_id: str) -> str:
    """Where the held document was served from: the only path a 404 can prove absent (Q46b)."""
    return f"path:{record_id(feed, cve_id)}"


def checked_key(feed: CsafFeed, cve_id: str) -> str:
    """When an unlisted held document was last found still served; empty once the CVE is listed again."""
    return f"unlisted_checked:{record_id(feed, cve_id)}"


def namespace_key(feed: CsafFeed) -> str:
    return f"namespace:{feed.name}"


def author_key(feed: CsafFeed) -> str:
    return f"author:{feed.name}"


def hosts(settings: Settings) -> frozenset[str]:
    """Every host the configured feeds name: the source's whole egress."""
    out: set[str] = set()
    for feed in settings.sources[SOURCE].feeds:
        out |= feed.hosts
    return frozenset(out)


def stored_publisher(store: RecordStore, feed: CsafFeed) -> Publisher | None:
    namespace, author = store.get_meta(namespace_key(feed)), store.get_meta(author_key(feed))
    return Publisher(namespace, author) if namespace and author else None


def _get(fetcher: Fetcher, url: str, max_bytes: int = MAX_RECORD_BYTES) -> bytes:
    try:
        body, _ = fetcher.get_bytes(url, max_bytes=max_bytes)
    except FetchError as exc:
        if exc.status in REFUSED:
            raise Refused(f"the publisher refused with HTTP {exc.status} at {url}; stopped for this run") from None
        raise
    return body


def refresh(ctx: RunContext, store: RecordStore) -> SourceOutcome:
    cfg = ctx.settings.sources[SOURCE]
    outcome = SourceOutcome(SOURCE)
    if ctx.settings.mirror.get(SOURCE):
        outcome.ok, outcome.error = False, "a CSAF mirror import is not implemented"
        return outcome
    ids = sorted({i for i in ctx.grid_ids if _is_cve(i)})
    counts = {
        "published": 0,
        "absent": 0,
        "unchanged": 0,
        "failed": 0,
        "quarantined": 0,
        "feeds_failed": 0,
        "unlisted_unconfirmed": 0,  # not listed, but not shown absent by a 404 of its own path: nothing withdrawn
    }
    refused: str | None = None
    for feed in cfg.feeds:
        try:
            _refresh_feed(ctx, store, feed, ids, counts, outcome)
        except Refused as exc:
            refused = str(exc)
            break
    failures = counts["failed"] + counts["quarantined"] + counts["feeds_failed"]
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
        outcome.ok, outcome.error = False, f"{failures} CSAF feed(s) or document(s) could not be read"
    return outcome


def _note(outcome: SourceOutcome, text: str) -> None:
    if len(outcome.notes) < 20:
        outcome.notes.append(text[:200])


def _refresh_feed(
    ctx: RunContext, store: RecordStore, feed: CsafFeed, ids: list[str], counts: dict[str, int], outcome: SourceOutcome
) -> None:
    fetcher = ctx.fetcher_factory(feed.hosts)
    try:
        publisher = check_provider_metadata(_get(fetcher, feed.provider_metadata_url), feed)
        changes = parse_changes(_get(fetcher, feed.vex_directory_url + "changes.csv"))
    except (FetchError, IntegrityError) as exc:
        # Without the metadata and the full list nothing can be told absent: the held documents stay as they are.
        counts["feeds_failed"] += 1
        _note(outcome, f"{feed.name}: {exc}")
        return
    with store.transaction():
        store.set_meta(namespace_key(feed), publisher.namespace)
        store.set_meta(author_key(feed), publisher.name)
    for cve_id in ids:
        key = record_id(feed, cve_id)
        held = store.get(key)
        change = changes.get(cve_id)
        if change is None:
            _unlisted(ctx, fetcher, store, feed, cve_id, held, counts, outcome)
            continue
        if store.get_meta(checked_key(feed, cve_id)):  # listed again: a later omission is new, and checked at once
            with store.transaction():
                store.set_meta(checked_key(feed, cve_id), "")
        if held is not None and held.state == PUBLISHED and held.date_updated == change.changed_at:
            counts["unchanged"] += 1
            continue
        url = feed.vex_directory_url + change.path
        try:
            raw = _get(fetcher, url)
            digest = _get(fetcher, url + ".sha512", SHA512_BYTES)
        except FetchError as exc:  # listed but not served: a failure, never an absence
            counts["failed"] += 1
            _note(outcome, f"{cve_id}: {exc}")
            continue
        try:
            check_integrity(raw, digest)
            parse_document(raw, cve_id, publisher, feed.product_mapper)
        except IntegrityError as exc:
            with store.transaction():
                store.quarantine(key, str(exc))
            counts["quarantined"] += 1
            _note(outcome, f"{cve_id}: quarantined: {exc}")
            continue
        with store.transaction():
            store.put(key, PUBLISHED, change.changed_at, raw)
            store.set_meta(path_key(feed, cve_id), change.path)
        counts["published"] += 1


def _unlisted(
    ctx: RunContext,
    fetcher: Fetcher,
    store: RecordStore,
    feed: CsafFeed,
    cve_id: str,
    held: StoredRecord | None,
    counts: dict[str, int],
    outcome: SourceOutcome,
) -> None:
    """A held CVE the change list leaves out. The list alone never withdraws (Q46b): a held document is absent only
    when its own path answers 404; a document still served, or a CVE with no held document or no known path, stays
    as it is. A refusal stops the run like any other. A document found still served is checked again only once that
    check is older than the source's ``max_age_days``, so a CVE left unlisted is one GET when newly unlisted and
    one per age period after, never one per run (review round 2 on #80)."""
    if held is not None and held.state == ABSENT:
        counts["absent"] += 1
        return
    path = store.get_meta(path_key(feed, cve_id)) if held is not None else None
    if path is None:
        counts["unlisted_unconfirmed"] += 1
        return
    last = store.get_meta(checked_key(feed, cve_id))
    if (
        last
        and parse_time(last) is not None
        and not is_stale(last, ctx.settings.sources[SOURCE].max_age_days, ctx.now())
    ):
        counts["unlisted_unconfirmed"] += 1
        return
    try:
        _get(fetcher, feed.vex_directory_url + path)
    except FetchError as exc:
        if exc.status == 404:
            with store.transaction():
                store.put(record_id(feed, cve_id), ABSENT, None, b"")
            counts["absent"] += 1
            return
        counts["failed"] += 1
        _note(outcome, f"{cve_id}: unlisted, and its document could not be checked: {exc}")
        return
    with store.transaction():
        store.set_meta(checked_key(feed, cve_id), to_iso(ctx.now()))
    counts["unlisted_unconfirmed"] += 1
    _note(outcome, f"{cve_id}: not in changes.csv but its document is still served; kept")


def _is_cve(value: str) -> bool:
    try:
        validate_cve_id(value)
    except ValueError:
        return False
    return True


__all__ = ["ABSENT", "PUBLISHED", "SOURCE", "hosts", "record_id", "refresh", "stored_publisher"]
