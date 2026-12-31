"""The Ubuntu CVE Tracker's file for each CVE the grid holds (req-vuln-mosaic-distro-tracker).

One GET per CVE, for only the CVE ids this run's grid read returned (req-vuln-mosaic-wanted-7), never the whole
tracker (George, Q365a, 2026-12-28). The file is the tracker's own text at
``https://git.launchpad.net/ubuntu-cve-tracker/plain/<dir>/<CVE>``, where ``<dir>`` is ``active``, ``retired`` or
``ignored``. A file moves between them over its life, so the directory is found, not derived: the one it was last
served from is tried first, then the others in that order. A CVE is ``absent`` only when all three answer 404;
only then are claims made from it withdrawn. Any other failure keeps the held copy and withdraws nothing.

Before the first file of a run is asked for, the tracker's own listings of the three directories are read
(vuln-mosaic-tap#149; George, Q473 C, 2026-12-31), so a file is asked for only where a listing names it and a CVE
in no listing costs no request. Most CVEs on a grid have no tracker file, and without the listings each costs
three requests that answer 404. The listings are believed only when all three were read whole; with any one
unread the run says so and asks file by file as above. A listing never withdraws a claim on its own: a CVE whose
file is held and that no listing names is confirmed file by file before it is ``absent``. The listing pages give
no ``ETag``, and their ``Last-Modified`` is the time the page was generated (*ran* 2026-12-31: it moves with every
request, and ``If-Modified-Since`` answers 200), so they are read in full, once per run that has a file due.

A held file is read again only once its last check is older than ``max_age_days``. Requests go one at a time with
no pacing (George, Q366a), and a 403 or 429 stops the source for the run. A file that cannot be read whole is
quarantined and the held copy kept. Off by default; the tracker states no rate limit and no data licence
(Q366d: local use, recorded in the spec).
"""

from __future__ import annotations

import re
from collections import Counter

from tap_plugin.vuln_mosaic.fetch import FetchError
from tap_plugin.vuln_mosaic.ids import validate_cve_id
from tap_plugin.vuln_mosaic.integrity import MAX_RECORD_BYTES, IntegrityError
from tap_plugin.vuln_mosaic.outcome import RunContext, SourceOutcome
from tap_plugin.vuln_mosaic.staleness import is_stale, to_iso
from tap_plugin.vuln_mosaic.store import RecordStore
from tap_plugin.vuln_mosaic.tracker_ubuntu import parse_uct

SOURCE = "ubuntu_cve_tracker"
BASE = "https://git.launchpad.net/ubuntu-cve-tracker/plain/"
HOSTS = frozenset({"git.launchpad.net"})
DIRECTORIES = ("active", "retired", "ignored")
#: The tracker's web view of one directory: every file it holds, on one page (*ran* 2026-12-31: ``active`` is
#: 16.5 MB and names 48,069 CVE files, with no paging).
LISTING = "https://git.launchpad.net/ubuntu-cve-tracker/tree/"
#: The most one listing page may be: 256 MB (George, Q475a, 2026-12-31), the size ``gitops`` allows a git output.
#: A page past it counts as unread: the run says so and asks file by file, so nothing is withdrawn or lost.
MAX_LISTING_BYTES = 256 * 1024 * 1024
#: One entry of a listing: its mode cell, then its link, whose class says file or directory and whose target is under
#: the tracker's tree. ``_ROW`` counts the entries the page holds, ``_ENTRY`` the ones this parser can read.
_ROW = re.compile(rb"<td class='ls-mode'>")
_ENTRY = re.compile(rb"<td class='ls-mode'>[^<]*</td><td><a class='ls-(?:blob|dir)[^']*' href='/ubuntu-cve-tracker/tree/([a-z]+)/([^'/]+)'>")
_CVE_FILE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}(?![\s\S])")
_PAGER = re.compile(rb"class=['\"]pager['\"]")
_TABLE, _FOOTER, _END = b"<table summary='tree listing'", b"<div class='footer'>", b"</html>"
PUBLISHED, ABSENT = "published", "absent"
REFUSED = frozenset({403, 429})

_SITE_REFUSED = "e5a1"
_SITE_FAILED = "0b6c"
_SITE_QUARANTINED = "f1d4"
_SITE_ABSENT = "3c7e"
_SITE_START = "9a20"
_SITE_ALL_FAILED = "5e09"
_SITE_LISTING_UNREAD = "7d3b"
_SITE_LISTINGS_READ = "b84f"


class Refused(Exception):
    """The tracker refused (403/429): stop the source for this run."""


def path_key(cve_id: str) -> str:
    return f"dir:{cve_id}"


def checked_key(cve_id: str) -> str:
    return f"checked:{cve_id}"


def listed(body: bytes, directory: str) -> set[str] | None:
    """The CVE files a directory's listing page names, or None when the page was not read whole. Whole means the
    listing table began and the page ran to its footer and its closing tag, AND every entry on it was read: a page
    cut short is not a list of everything, and neither is a page whose rows this parser does not understand. Either
    must never read as "the tracker has none of these files" (vuln-mosaic-tap#149).

    So a page is unread when it holds no entry at all (git keeps no empty directory, so that is never a true
    answer), when any entry is not a file or directory link of this directory in the shape read here (the page
    changed, or is another directory's), or when it carries a pager (it is one page of several)."""
    if _TABLE not in body or _FOOTER not in body or not body.rstrip().endswith(_END) or _PAGER.search(body):
        return None
    entries = _ENTRY.findall(body)
    if not entries or len(entries) != len(_ROW.findall(body)) or any(where.decode() != directory for where, _ in entries):
        return None
    names = (name.decode("utf-8", "replace") for _, name in entries)
    return {name for name in names if _CVE_FILE.match(name)}


def read_listings(ctx: RunContext, fetcher: object) -> dict[str, str] | None:
    """Which directory names each CVE file, from the three listings; None when any one was not read whole, and
    the rest are then not read. Raises ``Refused`` on a 403 or 429, as a file does."""
    where: dict[str, str] = {}
    for directory in DIRECTORIES:
        why, names = None, None
        try:
            body, _ = fetcher.get_bytes(f"{LISTING}{directory}", max_bytes=MAX_LISTING_BYTES)  # type: ignore[attr-defined]
        except FetchError as exc:
            if exc.status in REFUSED:
                raise Refused(f"the Ubuntu CVE Tracker refused with HTTP {exc.status}; stopped for this run") from None
            why = str(exc)[:300]
        else:
            names = listed(body, directory)
            if names is None:
                why = "the page did not run to its end"
        if why is not None:
            ctx.progress.warn(
                _SITE_LISTING_UNREAD, "UBUNTU_TRACKER_LISTING_UNREAD",
                f"{SOURCE}: the listing of {directory}/ was not read whole, so no listing is used and each file is asked for: {why}"[:500],
                {"directory": directory, "reason": why},
            )
            return None
        for name in names or ():
            where.setdefault(name, directory)  # a file two listings name is asked for in the earlier directory
    ctx.progress.info(_SITE_LISTINGS_READ, "UBUNTU_TRACKER_LISTINGS_READ", f"{SOURCE}: the listings name {len(where)} CVE file(s).", {"listed": len(where)})
    ctx.progress.set(f"{SOURCE}.listed", len(where))
    return where


def refresh(ctx: RunContext, store: RecordStore) -> SourceOutcome:
    cfg = ctx.settings.sources[SOURCE]
    outcome = SourceOutcome(SOURCE)
    if ctx.settings.mirror.get(SOURCE):
        outcome.ok, outcome.error = False, "an Ubuntu CVE Tracker mirror import is not implemented"
        return outcome
    ids = sorted({i for i in ctx.grid_ids if _is_cve(i)})
    counts = {"published": 0, "absent": 0, "unchanged": 0, "quarantined": 0, "failed": 0}
    ctx.progress.set(f"{SOURCE}.grid_ids", len(ids))
    ctx.progress.info(_SITE_START, "UBUNTU_TRACKER_READING", f"{SOURCE}: {len(ids)} grid CVE(s) to check, one file each.", {"grid_ids": len(ids)})
    fetcher = ctx.fetcher_factory(HOSTS)
    refused: str | None = None
    answers: Counter[str] = Counter()  # how each per-file request ended: "ok", "404", or the failing HTTP status
    listings: dict[str, str] | None = None
    asked = False  # the listings are read once, before the first file that is due
    for cve_id in ids:
        last = store.get_meta(checked_key(cve_id))
        held = store.get(cve_id)
        if last and held is not None and not is_stale(last, cfg.max_age_days, ctx.now()):
            _bump(ctx, counts, "unchanged")
            continue
        try:
            if not asked:
                asked, listings = True, read_listings(ctx, fetcher)
            if listings is None or cve_id in listings or (held is not None and held.state == PUBLISHED):
                # Unlisted but held: the listing alone withdraws nothing, the files are asked for.
                _one(ctx, fetcher, store, cve_id, counts, outcome, answers, first=(listings or {}).get(cve_id))
            else:
                _absent(ctx, store, cve_id, counts, "no listing of active, retired or ignored names it")
        except Refused as exc:
            refused = str(exc)
            ctx.progress.warn(_SITE_REFUSED, "UBUNTU_TRACKER_REFUSED", refused, {"cve": cve_id})
            break
    if refused is None:  # a refusal ended the run on a request of another kind: "all requests" would be untrue
        _say_once(ctx, answers)
    if refused is None and not counts["failed"] and not counts["quarantined"]:
        now = to_iso(ctx.now())
        with store.transaction():
            store.set_facts(as_of=now, checked_at=now, source_version=now, fetched_at=now)
    outcome.counts.update(counts, grid_ids=len(ids))
    outcome.facts = store.facts()
    outcome.source_version = outcome.facts.source_version
    outcome.stale = is_stale(outcome.facts.checked_at, cfg.max_age_days, ctx.now())
    if refused is not None:
        outcome.ok, outcome.error = False, refused
    elif counts["quarantined"]:
        outcome.ok, outcome.error = False, f"{counts['quarantined']} tracker file(s) could not be read whole"
    return outcome


def _say_once(ctx: RunContext, answers: Counter[str]) -> None:
    """When every file request of the run failed with one HTTP status, say so once (the listing reads are not
    file requests and are not counted: one that failed has its own warning, and the sentence names what it counts): that is the server or the
    connection, not the CVEs (vuln-mosaic-tap#150, after #138, where every file answered 421). The per-file
    warnings stay, nothing stops early, and one failed request alone is already said by its own warning."""
    made = sum(answers.values())
    if made < 2 or len(answers) != 1:
        return
    (status,) = answers
    if not status.isdigit() or status == "404":
        return
    ctx.progress.warn(
        _SITE_ALL_FAILED, "UBUNTU_TRACKER_ALL_REQUESTS_FAILED",
        f"{SOURCE}: all {made} file requests failed with HTTP {status}; this points at the server or the connection, not at the CVEs",
        {"requests": made, "status": int(status)},
    )


def _one(
    ctx: RunContext,
    fetcher: object,
    store: RecordStore,
    cve_id: str,
    counts: dict[str, int],
    outcome: SourceOutcome,
    answers: Counter[str],
    first: str | None = None,
) -> None:
    """Ask for one CVE's file: where a listing names it (``first``) or where it was last served, then the other
    directories, since a file can move between a listing and its request."""
    held_dir = first or store.get_meta(path_key(cve_id))
    order = ([held_dir] if held_dir in DIRECTORIES else []) + [d for d in DIRECTORIES if d != held_dir]
    for directory in order:
        try:
            body, _ = fetcher.get_bytes(f"{BASE}{directory}/{cve_id}", max_bytes=MAX_RECORD_BYTES)  # type: ignore[attr-defined]
        except FetchError as exc:
            if exc.status in REFUSED:
                raise Refused(f"the Ubuntu CVE Tracker refused with HTTP {exc.status}; stopped for this run") from None
            answers[str(exc.status) if exc.status is not None else "no answer"] += 1
            if exc.status == 404:
                continue
            # Not an answer about the file: the held copy is kept and nothing is withdrawn (vuln-mosaic-tap#106).
            _bump(ctx, counts, "failed")
            outcome.items_failed.append(cve_id)
            ctx.progress.warn(
                _SITE_FAILED, "UBUNTU_TRACKER_FILE_SKIPPED",
                f"{SOURCE}: {cve_id}: not fetched; the held copy is kept: {exc}"[:500],
                {"cve": cve_id, "reason": str(exc)[:300], "status": exc.status},
            )
            return
        answers["ok"] += 1
        try:
            parse_uct(body, cve_id)
        except IntegrityError as exc:
            with store.transaction():
                store.quarantine(cve_id, str(exc))
            _bump(ctx, counts, "quarantined")
            ctx.progress.warn(
                _SITE_QUARANTINED, "UBUNTU_TRACKER_FILE_QUARANTINED",
                f"{SOURCE}: {cve_id}: quarantined, the held copy is kept: {exc}"[:500],
                {"cve": cve_id, "reason": str(exc)[:300]},
            )
            return
        with store.transaction():
            store.put(cve_id, PUBLISHED, None, body)
            store.set_meta(path_key(cve_id), directory)
            store.set_meta(checked_key(cve_id), to_iso(ctx.now()))
        _bump(ctx, counts, "published")
        return
    # Every directory answered 404: the tracker holds no file for this CVE.
    _absent(ctx, store, cve_id, counts, "no tracker file in active, retired or ignored")


def _absent(ctx: RunContext, store: RecordStore, cve_id: str, counts: dict[str, int], why: str) -> None:
    with store.transaction():
        store.put(cve_id, ABSENT, None, b"")
        store.set_meta(path_key(cve_id), "")
        store.set_meta(checked_key(cve_id), to_iso(ctx.now()))
    _bump(ctx, counts, "absent")
    ctx.progress.info(_SITE_ABSENT, "UBUNTU_TRACKER_ABSENT", f"{SOURCE}: {cve_id}: {why}", {"cve": cve_id})


def _bump(ctx: RunContext, counts: dict[str, int], key: str) -> None:
    counts[key] += 1
    ctx.progress.set(f"{SOURCE}.{key}", counts[key])


def _is_cve(value: str) -> bool:
    try:
        validate_cve_id(value)
    except ValueError:
        return False
    return True


__all__ = ["ABSENT", "HOSTS", "PUBLISHED", "SOURCE", "refresh"]
