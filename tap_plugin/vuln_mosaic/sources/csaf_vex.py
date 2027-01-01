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

Each feed reads its listed documents first, then runs the absence pass over the held CVEs it leaves out; every
step, document and skip is reported as it happens (req-vuln-mosaic-refresh-progress).

Listed documents are fetched N at a time, N being the run configuration's ``csaf_vex_max_concurrent_requests`` (George,
Q59, 2026-12-12; required, no default, no ceiling of the plugin's own), and applied in CVE order whatever finishes
first, so results, counts and messages are the same at any N. No pacing (Q35a, Q35b). A 403 or 429 stops the source for the run. A document
that fails its digest or cannot be read whole is quarantined and the held copy kept, so a failure never reads as a
withdrawal. The OpenPGP signature is not checked yet (Q33c, vuln-mosaic-tap#75). Off by default.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from tap_plugin.vuln_mosaic.csaf import (
    Publisher,
    check_integrity,
    check_provider_metadata,
    parse_advisory,
    parse_advisory_changes,
    parse_changes,
    parse_document,
)
from tap_plugin.vuln_mosaic.fetch import Fetcher, FetchError, TooLarge
from tap_plugin.vuln_mosaic.ids import ALAS_ID_RE, validate_cve_id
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

# Call-site tokens for this module's messages (unique within the file).
_SITE_METADATA = "cea6"
_SITE_CHANGES = "dce9"
_SITE_FEED_FAILED = "179b"
_SITE_DOCUMENT_FAILED = "176b"
_SITE_QUARANTINED = "fac9"
_SITE_REFUSED = "88c4"
_SITE_ABSENCE_SWEEP = "b3a8"
_SITE_ABSENT = "7dd6"
_SITE_ABSENCE_CHECK_FAILED = "3e98"
_SITE_STILL_SERVED = "77a1"
_SITE_UNLISTED_UNHELD = "fdd6"
_SITE_ADVISORY_LIST = "5b1e"
_SITE_ADVISORY_LIST_FAILED = "c07d"
_SITE_ADVISORY_FAILED = "94a2"
_SITE_ADVISORY_QUARANTINED = "e6f3"
_SITE_ADVISORY_TOO_LARGE = "2d8a"


class Refused(Exception):
    """The publisher refused (403/429): stop the source for this run."""


def record_id(feed: CsafFeed, cve_id: str) -> str:
    return f"{feed.name}/{cve_id}"


def advisory_record_id(feed: CsafFeed, advisory_id: str) -> str:
    """The store key of a held advisory document. A feed's name has no colon, so this never starts with a feed's
    own ``<name>/`` prefix, under which its CVE documents are kept and scanned."""
    return f"advisory:{feed.name}/{advisory_id}"


def want_advisory_aliases(settings: Settings, store: RecordStore, cvelist_store: RecordStore) -> int:
    """Ask cvelist for each CVE a held advisory document names, so its record, and so its CWEs, are there when the
    advisory's node is written (req-vuln-mosaic-alias-8; the rule ``ghsa.want_aliases`` applies to GitHub
    advisories). Only a feed that states its advisory directory is read, as everywhere. Returns the ids added."""
    added = 0
    known = cvelist_store.wanted_ids() | cvelist_store.held_ids()
    held = sorted(store.held_ids())
    for feed in settings.sources[SOURCE].feeds:
        publisher = stored_publisher(store, feed) if feed.advisory_directory_url is not None else None
        if publisher is None:
            continue
        prefix = advisory_record_id(feed, "")
        for key in held:
            if not key.startswith(prefix):
                continue
            stored = store.get(key)
            if stored is None or stored.state != PUBLISHED:
                continue
            try:
                cve_ids = parse_advisory(stored.raw, key[len(prefix) :], publisher).cve_ids
            except IntegrityError:
                continue  # a held document that can no longer be read names nothing
            for cve_id in sorted(cve_ids):
                if cve_id not in known:
                    cvelist_store.add_wanted(cve_id, "alas-alias")
                    known.add(cve_id)
                    added += 1
    return added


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
    if ctx.csaf_max_concurrent_requests is None or ctx.csaf_max_concurrent_requests < 1:
        # Explicit over silent (Q85c): no number is picked for the operator; nothing is fetched.
        outcome.ok = False
        outcome.error = (
            "csaf_vex_max_concurrent_requests is not set: declare it in the run configuration (an integer, 1 or more), "
            "or pass --csaf-max-concurrent-requests to the command; nothing was fetched"
        )
        return outcome
    ids = sorted({i for i in ctx.grid_ids if _is_cve(i)})
    advisory_ids = sorted({i for i in ctx.grid_ids if ALAS_ID_RE.fullmatch(i)})
    counts = {
        "published": 0,
        "absent": 0,
        "unchanged": 0,
        "failed": 0,
        "quarantined": 0,
        "feeds_failed": 0,
        "unlisted_unconfirmed": 0,  # not listed, but not shown absent by a 404 of its own path: nothing withdrawn
        # The advisory documents of the advisory ids on the grid, for a feed that states an advisory directory.
        "advisories_published": 0,
        "advisories_unchanged": 0,
        "advisories_unlisted": 0,  # on the grid, and the publisher's list does not name it: a held copy is kept
        "advisories_failed": 0,
        "advisories_quarantined": 0,
        "advisory_lists_failed": 0,
    }
    ctx.progress.set(f"{SOURCE}.grid_ids", len(ids))
    refused: str | None = None
    for feed in cfg.feeds:
        try:
            _refresh_feed(ctx, store, feed, ids, advisory_ids, counts, outcome)
        except Refused as exc:
            refused = str(exc)
            ctx.progress.warn(_SITE_REFUSED, "CSAF_PUBLISHER_REFUSED", refused, {"feed": feed.name})
            break
    failures = counts["failed"] + counts["quarantined"] + counts["feeds_failed"]
    if refused is None and not failures:
        now = to_iso(ctx.now())
        with store.transaction():
            store.set_facts(as_of=now, checked_at=now, source_version=now, fetched_at=now)
    outcome.counts.update(counts, grid_ids=len(ids), grid_advisory_ids=len(advisory_ids))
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


def _bump(ctx: RunContext, counts: dict[str, int], key: str) -> None:
    """One more of ``key``, on the outcome's counts and on the run's progress at once."""
    counts[key] += 1
    ctx.progress.set(f"{SOURCE}.{key}", counts[key])


def _refresh_feed(
    ctx: RunContext, store: RecordStore, feed: CsafFeed, ids: list[str], advisory_ids: list[str], counts: dict[str, int],
    outcome: SourceOutcome,
) -> None:  # fmt: skip
    progress = ctx.progress
    fetcher = ctx.fetcher_factory(feed.hosts)
    try:
        progress.info(_SITE_METADATA, "CSAF_READING_METADATA", f"{feed.name}: reading the provider metadata.", {"feed": feed.name, "url": feed.provider_metadata_url})
        publisher = check_provider_metadata(_get(fetcher, feed.provider_metadata_url), feed)
        changes = parse_changes(_get(fetcher, feed.vex_directory_url + "changes.csv"))
    except (FetchError, IntegrityError) as exc:
        # Without the metadata and the full list nothing can be told absent: the held documents stay as they are.
        _bump(ctx, counts, "feeds_failed")
        _note(outcome, f"{feed.name}: {exc}")
        progress.warn(
            _SITE_FEED_FAILED, "CSAF_FEED_SKIPPED",
            f"{feed.name}: the provider metadata or changes.csv could not be read; the feed is skipped this run and "
            f"nothing held is withdrawn: {exc}"[:500],
            {"feed": feed.name, "reason": str(exc)[:300], "status": getattr(exc, "status", None)},
        )
        return
    with store.transaction():
        store.set_meta(namespace_key(feed), publisher.namespace)
        store.set_meta(author_key(feed), publisher.name)
    listed = [cve_id for cve_id in ids if cve_id in changes]
    progress.add(f"{SOURCE}.changes_listed", len(changes))
    progress.info(
        _SITE_CHANGES, "CSAF_CHANGES_READ",
        f"{feed.name}: changes.csv lists {len(changes)} document(s); {len(listed)} of the grid's {len(ids)} CVE(s) are "
        f"listed, {len(ids) - len(listed)} are not",
        {"feed": feed.name, "listed": len(changes), "grid_listed": len(listed), "grid_unlisted": len(ids) - len(listed)},
    )
    unlisted: list[str] = []
    planned: list[tuple[str, str, Any]] = []  # (cve_id, store key, change), in CVE order
    for cve_id in ids:
        key = record_id(feed, cve_id)
        change = changes.get(cve_id)
        if change is None:
            unlisted.append(cve_id)
            continue
        held = store.get(key)
        if store.get_meta(checked_key(feed, cve_id)):  # listed again: a later omission is new, and checked at once
            with store.transaction():
                store.set_meta(checked_key(feed, cve_id), "")
        if held is not None and held.state == PUBLISHED and held.date_updated == change.changed_at:
            _bump(ctx, counts, "unchanged")
            continue
        planned.append((cve_id, key, change))
    for (cve_id, key, change), got in zip(planned, _fetch_documents(ctx, feed, [c.path for _, _, c in planned]), strict=False):
        if isinstance(got.error, Refused):
            raise got.error  # 403/429: the source stops for the run, as before; nothing after it is applied
        if got.error is not None:  # listed but not served: a failure, never an absence
            exc = got.error
            _bump(ctx, counts, "failed")
            _note(outcome, f"{cve_id}: {exc}")
            progress.warn(
                _SITE_DOCUMENT_FAILED, "CSAF_DOCUMENT_SKIPPED",
                f"{feed.name}: {cve_id}: listed but not fetched; the held copy is kept: {exc}"[:500],
                {"feed": feed.name, "cve": cve_id, "reason": str(exc)[:300], "status": getattr(exc, "status", None)},
            )
            continue
        progress.add(f"{SOURCE}.documents_fetched")
        try:
            check_integrity(got.raw, got.digest)
            parse_document(got.raw, cve_id, publisher, feed.product_mapper)
        except IntegrityError as exc:
            with store.transaction():
                store.quarantine(key, str(exc))
            _bump(ctx, counts, "quarantined")
            _note(outcome, f"{cve_id}: quarantined: {exc}")
            progress.warn(
                _SITE_QUARANTINED, "CSAF_DOCUMENT_QUARANTINED",
                f"{feed.name}: {cve_id}: quarantined, the held copy is kept: {exc}"[:500],
                {"feed": feed.name, "cve": cve_id, "reason": str(exc)[:300]},
            )
            continue
        with store.transaction():
            store.put(key, PUBLISHED, change.changed_at, got.raw)
            store.set_meta(path_key(feed, cve_id), change.path)
        _bump(ctx, counts, "published")
    progress.info(
        _SITE_ABSENCE_SWEEP, "CSAF_ABSENCE_PASS",
        f"{feed.name}: absence pass over {len(unlisted)} grid CVE(s) changes.csv does not list",
        {"feed": feed.name, "unlisted": len(unlisted)},
    )
    for cve_id in unlisted:
        _unlisted(ctx, fetcher, store, feed, cve_id, store.get(record_id(feed, cve_id)), counts, outcome)
    _refresh_advisories(ctx, fetcher, store, feed, publisher, advisory_ids, counts, outcome)


def _refresh_advisories(
    ctx: RunContext, fetcher: Fetcher, store: RecordStore, feed: CsafFeed, publisher: Publisher, ids: list[str],
    counts: dict[str, int], outcome: SourceOutcome,
) -> None:  # fmt: skip
    """The publisher's own document for each advisory id the grid holds (req-vuln-mosaic-alias-6; George, Q486a).

    Only for a feed that states an advisory directory, and only when the grid holds such an id: otherwise no
    request is made. One GET of that directory's ``changes.csv``; then, for each id it lists whose held copy is not
    the listed change, the document and its ``.sha512``, checked before it is read, fetched at the width the VEX
    documents are. An id the list does not name is counted and its held copy, if any, is kept: nothing here
    withdraws. A document that fails its digest, is not that advisory's, or cannot be read whole is quarantined
    and the held copy kept.

    A failure here ends only this pass (atc2, 2026-12-31): the advisory is named in ``items_failed``, so the source
    is incomplete, never failed, and what the feed's CVE documents gave this run stands and the source's check time
    moves. Only a 403/429 stops the source, as everywhere: the publisher has refused further requests."""
    base = feed.advisory_directory_url
    if base is None or not ids:
        return
    progress = ctx.progress
    try:
        changes = parse_advisory_changes(_get(fetcher, base + "changes.csv"))
    except (FetchError, IntegrityError) as exc:
        _bump(ctx, counts, "advisory_lists_failed")
        outcome.items_failed.extend(ids)  # each advisory this feed was asked for: none of them was read
        _note(outcome, f"{feed.name}: advisories: {exc}")
        progress.warn(
            _SITE_ADVISORY_LIST_FAILED, "CSAF_ADVISORY_LIST_SKIPPED",
            f"{feed.name}: the advisory directory's changes.csv could not be read; no advisory is read this run and "
            f"the held copies are kept: {exc}"[:500],
            {"feed": feed.name, "reason": str(exc)[:300], "status": getattr(exc, "status", None)},
        )
        return
    planned: list[tuple[str, str, Any]] = []  # (advisory id, store key, change), in id order
    unlisted = 0  # for this feed alone: the count on the outcome runs across feeds
    for advisory_id in ids:
        change = changes.get(advisory_id)
        if change is None:
            _bump(ctx, counts, "advisories_unlisted")
            unlisted += 1
            continue
        key = advisory_record_id(feed, advisory_id)
        held = store.get(key)
        if held is not None and held.state == PUBLISHED and held.date_updated == change.changed_at:
            _bump(ctx, counts, "advisories_unchanged")
            continue
        planned.append((advisory_id, key, change))
    progress.info(
        _SITE_ADVISORY_LIST, "CSAF_ADVISORY_LIST_READ",
        f"{feed.name}: the advisory list names {len(changes)} document(s); {len(ids) - unlisted} of "
        f"the grid's {len(ids)} advisory id(s) are listed, {len(planned)} to fetch",
        {
            "feed": feed.name, "listed": len(changes), "grid_ids": len(ids), "grid_listed": len(ids) - unlisted,
            "to_fetch": len(planned),
        },  # fmt: skip
    )
    fetched = _fetch_documents(ctx, feed, [c.path for _, _, c in planned], base)
    for (advisory_id, key, change), got in zip(planned, fetched, strict=False):
        if isinstance(got.error, Refused):
            raise got.error  # 403/429: the source stops for the run; nothing after it is applied
        if isinstance(got.error, TooLarge):
            # Over the record limit (atc2, Q486b, 2026-12-31): quarantined and named with the size it exceeds; the
            # advisory stays unresolved unless a copy is already held. Reading stops at the limit, so the document's
            # full size is not known.
            reason = f"larger than the {MAX_RECORD_BYTES}-byte record limit"
            with store.transaction():
                store.quarantine(key, reason)
            _bump(ctx, counts, "advisories_quarantined")
            outcome.items_failed.append(advisory_id)
            _note(outcome, f"{advisory_id}: quarantined: {reason}")
            progress.warn(
                _SITE_ADVISORY_TOO_LARGE, "CSAF_ADVISORY_QUARANTINED",
                f"{feed.name}: {advisory_id}: quarantined, {reason}; it is not read and the held copy, if any, is kept",
                {"feed": feed.name, "advisory": advisory_id, "limit_bytes": MAX_RECORD_BYTES, "reason": reason},
            )
            continue
        if got.error is not None:  # listed but not served: the held copy is kept
            exc = got.error
            _bump(ctx, counts, "advisories_failed")
            outcome.items_failed.append(advisory_id)
            _note(outcome, f"{advisory_id}: {exc}")
            progress.warn(
                _SITE_ADVISORY_FAILED, "CSAF_ADVISORY_SKIPPED",
                f"{feed.name}: {advisory_id}: listed but not fetched; the held copy is kept: {exc}"[:500],
                {"feed": feed.name, "advisory": advisory_id, "reason": str(exc)[:300], "status": getattr(exc, "status", None)},
            )
            continue
        progress.add(f"{SOURCE}.advisories_fetched")
        try:
            check_integrity(got.raw, got.digest)
            parse_advisory(got.raw, advisory_id, publisher)
        except IntegrityError as exc:
            with store.transaction():
                store.quarantine(key, str(exc))
            _bump(ctx, counts, "advisories_quarantined")
            outcome.items_failed.append(advisory_id)
            _note(outcome, f"{advisory_id}: quarantined: {exc}")
            progress.warn(
                _SITE_ADVISORY_QUARANTINED, "CSAF_ADVISORY_QUARANTINED",
                f"{feed.name}: {advisory_id}: quarantined ({len(got.raw)} bytes), the held copy is kept: {exc}"[:500],
                {"feed": feed.name, "advisory": advisory_id, "bytes": len(got.raw), "reason": str(exc)[:300]},
            )
            continue
        with store.transaction():
            store.put(key, PUBLISHED, change.changed_at, got.raw)
        _bump(ctx, counts, "advisories_published")


@dataclass
class _Fetched:
    """One document and its digest as a worker fetched them, or the error that stopped it, with what it cost."""

    raw: bytes = b""
    digest: bytes = b""
    error: Exception | None = None
    requests: int = 0
    failed: int = 0
    received: int = 0
    ms: int = 0


def _fetch_one(ctx: RunContext, feed: CsafFeed, path: str, refused: threading.Event, base: str | None = None) -> _Fetched:
    """A worker's fetch of one document and its .sha512. Network only: the store, the report and the progress are
    touched on the run's own thread, from the result. A 403/429 sets ``refused``, so no new document is started."""
    if refused.is_set():  # queued before the refusal was seen, starting after it: no request is sent (round 2, #96)
        return _Fetched()
    fetcher = ctx.fetcher_factory(feed.hosts)
    try:
        fetcher.progress = None  # counted on the run's thread by _account, never from a worker
    except AttributeError:  # a test double
        pass
    out, started = _Fetched(), time.monotonic()
    url = (feed.vex_directory_url if base is None else base) + path
    try:
        out.requests += 1
        out.raw = _get(fetcher, url)
        out.requests += 1
        out.digest = _get(fetcher, url + ".sha512", SHA512_BYTES)
    except Refused as exc:
        refused.set()
        out.error, out.failed = exc, 1
    except FetchError as exc:
        out.error, out.failed = exc, 1
    out.received = len(out.raw) + len(out.digest)
    out.ms = max(0, int((time.monotonic() - started) * 1000))
    return out


def _fetch_documents(ctx: RunContext, feed: CsafFeed, paths: list[str], base: str | None = None) -> Iterator[_Fetched]:
    """Each path's fetch under ``base`` (the feed's VEX directory unless another is given), yielded in the order given, with up to ``csaf_max_concurrent_requests`` in flight: a sliding
    window, so a new fetch starts as each result is taken, and nothing beyond the window is held.

    Once any worker is refused (403/429), no further document is started: the documents already in flight finish (a
    request cannot be recalled) and are counted, but are not yielded past the refusal. Every request made is counted
    here, on the run's own thread, whether or not its result is used (review round 1 on #96)."""
    width = ctx.csaf_max_concurrent_requests
    if width is None or width < 1:
        raise ConcurrencyUndeclared(
            "csaf_vex_max_concurrent_requests is not set: the run configuration declares it (George, Q59); nothing defaults it"
        )
    if not paths:
        return
    base = feed.vex_directory_url if base is None else base
    pool = ThreadPoolExecutor(max_workers=width, thread_name_prefix="csaf-vex-fetch")
    refused = threading.Event()
    window: deque[Future[_Fetched]] = deque()
    pending = iter(paths)
    try:
        for path in pending:
            window.append(pool.submit(_fetch_one, ctx, feed, path, refused, base))
            if len(window) >= width:
                break
        while window:
            got = window.popleft().result()
            _account(ctx.progress, got)
            if not refused.is_set():
                nxt = next(pending, None)
                if nxt is not None:
                    window.append(pool.submit(_fetch_one, ctx, feed, nxt, refused, base))
            yield got
            if isinstance(got.error, Refused):
                return
    finally:
        try:
            for future in window:  # in flight when the run stopped: finished, counted, never applied
                if not future.cancel():
                    _account(ctx.progress, future.result())
        finally:
            pool.shutdown(wait=True)


def _account(progress: Any, got: _Fetched) -> None:
    """A worker's HTTP costs, counted on the run's thread under the same names Fetcher uses."""
    progress.add(f"{SOURCE}.http.requests", got.requests)
    if got.failed:
        progress.add(f"{SOURCE}.http.failed", got.failed)
    if got.received:
        progress.add(f"{SOURCE}.http.bytes", got.received)
    progress.add(f"{SOURCE}.http.ms", got.ms)


class ConcurrencyUndeclared(RuntimeError):
    """The run gave no csaf_vex_max_concurrent_requests: the source refuses to pick one."""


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
        _bump(ctx, counts, "absent")
        return
    path = store.get_meta(path_key(feed, cve_id)) if held is not None else None
    if path is None:
        _bump(ctx, counts, "unlisted_unconfirmed")
        if held is not None:  # a document held from before its path was kept: nothing can prove it absent
            ctx.progress.warn(
                _SITE_UNLISTED_UNHELD, "CSAF_ABSENCE_UNCHECKABLE",
                f"{feed.name}: {cve_id}: unlisted, and the held document's path is unknown; nothing is withdrawn",
                {"feed": feed.name, "cve": cve_id},
            )
        return
    last = store.get_meta(checked_key(feed, cve_id))
    if (
        last
        and parse_time(last) is not None
        and not is_stale(last, ctx.settings.sources[SOURCE].max_age_days, ctx.now())
    ):
        _bump(ctx, counts, "unlisted_unconfirmed")
        return
    ctx.progress.add(f"{SOURCE}.absence_checked")
    try:
        _get(fetcher, feed.vex_directory_url + path)
    except FetchError as exc:
        if exc.status == 404:
            with store.transaction():
                store.put(record_id(feed, cve_id), ABSENT, None, b"")
            _bump(ctx, counts, "absent")
            ctx.progress.info(
                _SITE_ABSENT, "CSAF_DOCUMENT_ABSENT",
                f"{feed.name}: {cve_id}: unlisted and its document answers 404; its claims will be withdrawn",
                {"feed": feed.name, "cve": cve_id, "status": 404},
            )
            return
        _bump(ctx, counts, "failed")
        _note(outcome, f"{cve_id}: unlisted, and its document could not be checked: {exc}")
        ctx.progress.warn(
            _SITE_ABSENCE_CHECK_FAILED, "CSAF_ABSENCE_CHECK_SKIPPED",
            f"{feed.name}: {cve_id}: unlisted, and its document could not be checked; nothing is withdrawn: {exc}"[:500],
            {"feed": feed.name, "cve": cve_id, "reason": str(exc)[:300], "status": exc.status},
        )
        return
    with store.transaction():
        store.set_meta(checked_key(feed, cve_id), to_iso(ctx.now()))
    _bump(ctx, counts, "unlisted_unconfirmed")
    _note(outcome, f"{cve_id}: not in changes.csv but its document is still served; kept")
    ctx.progress.info(
        _SITE_STILL_SERVED, "CSAF_UNLISTED_STILL_SERVED",
        f"{feed.name}: {cve_id}: not in changes.csv but its document is still served; kept",
        {"feed": feed.name, "cve": cve_id},
    )


def _is_cve(value: str) -> bool:
    try:
        validate_cve_id(value)
    except ValueError:
        return False
    return True


__all__ = ["ABSENT", "PUBLISHED", "SOURCE", "hosts", "record_id", "refresh", "stored_publisher"]
