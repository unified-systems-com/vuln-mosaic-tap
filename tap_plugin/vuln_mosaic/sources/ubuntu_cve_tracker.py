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

A held file is read again only once its last check is older than ``max_age_days``. Files are asked for N at a time,
N being the run configuration's ``ubuntu_cve_tracker_max_concurrent_requests`` (George, Q485, 2026-12-31): nothing
defaults it, and a run that has a file due and no N fails this source (a run with nothing due asks nothing, and
needs no N). Results are applied in CVE order on the run's own thread, whatever finishes first. There is no pacing
(George, Q366a), and a 403 or 429 stops the source for the run: no further file is started; the answers for CVEs
ordered before the refused one are applied, as they were one at a time; files in flight for CVEs ordered after it
finish and are counted, and are not applied. A file that cannot be read whole is
quarantined and the held copy kept. Off by default; the tracker states no rate limit and no data licence
(Q366d: local use, recorded in the spec).
"""

from __future__ import annotations

import re
import threading
import time
from collections import Counter, deque
from collections.abc import Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from html.parser import HTMLParser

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
_CVE_FILE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}(?![\s\S])")
_TABLE, _FOOTER, _END = b"<table summary='tree listing'", b"<div class='footer'>", b"</html>"
_TREE = "/ubuntu-cve-tracker/tree/"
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
_SITE_WIDTH_UNDECLARED = "2c6a"


class Refused(Exception):
    """The tracker refused (403/429): stop the source for this run."""


class WidthUndeclared(RuntimeError):
    """A file is due and the run gave no ubuntu_cve_tracker_max_concurrent_requests: the source refuses to pick one."""


def path_key(cve_id: str) -> str:
    return f"dir:{cve_id}"


def checked_key(cve_id: str) -> str:
    return f"checked:{cve_id}"


class _Listing(HTMLParser):
    """One listing page, read with the standard library's parser, so quoting, case and attribute order are the
    parser's business and not a pattern's. It keeps what ``listed`` needs to say the page was read whole:

    - ``tables``: how many listing tables the page holds, and ``closed``, whether the one read was closed;
    - ``rows``: one item per row of that table, each the links of an entry (class ``ls-blob`` or ``ls-dir``) the row
      holds, or ``None`` for a row of header cells only;
    - ``paged``: whether anything on the page is marked as a pager.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tables = 0
        self.closed = False
        self.paged = False
        self.nested = False  # a table inside the listing table: its rows are not read, so the page is not either
        self.rows: list[list[str] | None] = []
        self.files: set[str] = set()  # the links that are files (``ls-blob``): a directory is an entry, not a CVE file
        self._depth = 0  # table nesting inside the listing table; 0 is outside it
        self._data_cells = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        given = dict(attrs)
        classes = (given.get("class") or "").split()
        if "pager" in classes:
            self.paged = True
        if tag == "table":
            if self._depth:
                self._depth += 1
                self.nested = True
            elif given.get("summary") == "tree listing":
                self.tables += 1
                self._depth = 1
            return
        if self._depth != 1:
            return
        if tag == "tr":
            self._end_row()
            self.rows.append([])
            self._data_cells = 0
        elif tag == "td" and self.rows:
            self._data_cells += 1
        elif tag == "a" and self.rows and ("ls-blob" in classes or "ls-dir" in classes):
            links = self.rows[-1]
            if links is not None:  # the open row is always a list; only a finished header row is None
                links.append(given.get("href") or "")
                if "ls-blob" in classes:
                    self.files.add(given.get("href") or "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "table" and self._depth:
            self._depth -= 1
            if not self._depth:
                self._end_row()
                self.closed = True

    def _end_row(self) -> None:
        """A row with no data cell and no entry link is a header row."""
        if self.rows and self.rows[-1] == [] and not self._data_cells:
            self.rows[-1] = None


def listed(body: bytes, directory: str) -> set[str] | None:
    """The CVE files a directory's listing page names, or None when the page was not read whole. Whole means the
    listing table began and the page ran to its footer and its closing tag, AND every entry on it was read: a page
    cut short is not a list of everything, and neither is a page whose rows are not all understood. Either must
    never read as "the tracker has none of these files" (vuln-mosaic-tap#149).

    So a page is unread unless all of this holds: it has exactly one listing table, closed, with no table inside it
    (rows in one would go unread); no pager (it would be one
    page of several); the table's first row, and only that row, is a header; every other row holds exactly one
    entry link, to a name directly under this directory; and there is at least one such row (git keeps no empty
    directory, so none is never a true answer). One row in any other shape among thousands makes the page unread."""
    if _TABLE not in body or _FOOTER not in body or not body.rstrip().endswith(_END):
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None  # a byte replaced inside a link would change a name, and the entry would go unread
    page = _Listing()
    page.feed(text)
    page.close()
    if page.tables != 1 or not page.closed or page.paged or page.nested or len(page.rows) < 2 or page.rows[0] is not None:
        return None
    prefix = f"{_TREE}{directory}/"
    names: set[str] = set()
    for links in page.rows[1:]:
        if links is None or len(links) != 1 or not links[0].startswith(prefix):
            return None
        name = links[0][len(prefix) :]
        if not name or "/" in name:
            return None
        if links[0] in page.files:  # a directory named like a CVE is accounted for as a row, and is no CVE file
            names.add(name)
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
    width = ctx.ubuntu_max_concurrent_requests
    fetcher = ctx.fetcher_factory(HOSTS)
    refused: str | None = None
    answers: Counter[str] = Counter()  # how each per-file request ended: "ok", "404", or the failing HTTP status
    at = ""  # the CVE whose request, or whose listing read, is being made or applied: named if the tracker refuses

    def due() -> Iterator[_Got | tuple[str, list[str]]]:
        """Each CVE that is due, in order: the directories to ask, or the answer when no request is needed. Runs on
        the run's own thread: it reads the store and, before the first file that is due, the listings."""
        nonlocal at
        listings: dict[str, str] | None = None
        asked = False  # the listings are read once, before the first file that is due
        for cve_id in ids:
            last = store.get_meta(checked_key(cve_id))
            held = store.get(cve_id)
            if last and held is not None and not is_stale(last, cfg.max_age_days, ctx.now()):
                _bump(ctx, counts, "unchanged")
                continue
            if not asked:
                at = cve_id
                if width is None or width < 1:
                    # The first file that is due, and no number to ask with: nothing picks one (George, Q485).
                    raise WidthUndeclared(
                        "ubuntu_cve_tracker_max_concurrent_requests is not set: declare it in the run configuration (an "
                        "integer, 1 or more: how many tracker files are fetched at once); nothing was fetched"
                    )
                asked, listings = True, read_listings(ctx, fetcher)
            if listings is None or cve_id in listings or (held is not None and held.state == PUBLISHED):
                # Unlisted but held: the listing alone withdraws nothing, the files are asked for.
                held_dir = (listings or {}).get(cve_id) or store.get_meta(path_key(cve_id))
                yield cve_id, ([held_dir] if held_dir in DIRECTORIES else []) + [d for d in DIRECTORIES if d != held_dir]
            else:
                yield _Got(cve_id, absent="no listing of active, retired or ignored names it")

    # A sliding window, as the CSAF source's: up to ``width`` files in flight, a new one started as each result is
    # taken, results applied here in CVE order. The store, the counts and the progress are touched on this thread only.
    pool = ThreadPoolExecutor(max_workers=width or 1, thread_name_prefix="ubuntu-tracker-fetch")
    stop = threading.Event()
    window: deque[Future[_Got] | _Got] = deque()
    pending = due()

    def start() -> bool:
        task = next(pending, None)
        if task is None:
            return False
        window.append(task if isinstance(task, _Got) else pool.submit(_fetch_file, ctx, task[0], task[1], stop))
        return True

    try:
        try:
            while len(window) < (width or 1) and start():
                pass
            while window:
                head = window.popleft()
                got = head.result() if isinstance(head, Future) else head
                at = got.cve_id
                _account(ctx, got)
                if got.refused is not None:
                    raise Refused(f"the Ubuntu CVE Tracker refused with HTTP {got.refused}; stopped for this run")
                if not got.skipped:
                    _apply(ctx, store, got, counts, outcome, answers)
                if not stop.is_set():
                    start()
        except Refused as exc:
            refused = str(exc)
            ctx.progress.warn(_SITE_REFUSED, "UBUNTU_TRACKER_REFUSED", refused, {"cve": at})
        except WidthUndeclared as exc:
            refused = str(exc)  # like a refusal, the source stops here and says why; no request was made
            ctx.progress.warn(_SITE_WIDTH_UNDECLARED, "UBUNTU_TRACKER_WIDTH_UNDECLARED", f"{SOURCE}: {refused}", {"cve": at})
    finally:
        try:
            for waiting in window:  # in flight when the source stopped: finished, counted, never applied
                if isinstance(waiting, Future) and not waiting.cancel():
                    _account(ctx, waiting.result())
        finally:
            pool.shutdown(wait=True)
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


@dataclass
class _Got:
    """One CVE's answer as a worker fetched it, or as the listings gave it, with what it cost."""

    cve_id: str
    directory: str | None = None  # where the file was served
    body: bytes = b""
    error: FetchError | None = None  # not an answer about the file: the held copy is kept
    refused: int | None = None  # the 403 or 429 that stops the source
    absent: str | None = None  # why there is no file, when no request was needed to know
    skipped: bool = False  # never started: a refusal came first
    answers: list[str] = field(default_factory=list)  # how each request ended, in the order made
    requests: int = 0
    failed: int = 0
    received: int = 0
    ms: int = 0


def _fetch_file(ctx: RunContext, cve_id: str, order: list[str], stop: threading.Event) -> _Got:
    """A worker's fetch of one CVE's file: where a listing names it or where it was last served, then the other
    directories, since a file can move between a listing and its request. Network only: the store, the counts and
    the progress are touched on the run's own thread, from the result. A 403/429 sets ``stop``."""
    got = _Got(cve_id)
    if stop.is_set():  # queued before the refusal was seen, starting after it: no request is sent
        got.skipped = True
        return got
    fetcher = ctx.fetcher_factory(HOSTS)
    try:
        fetcher.progress = None  # counted on the run's thread by _account, never from a worker
    except AttributeError:  # a test double
        pass
    started = time.monotonic()
    for directory in order:
        got.requests += 1
        try:
            body, _ = fetcher.get_bytes(f"{BASE}{directory}/{cve_id}", max_bytes=MAX_RECORD_BYTES)
        except FetchError as exc:
            got.failed += 1
            if exc.status in REFUSED:
                stop.set()
                got.refused = exc.status
                break
            got.answers.append(str(exc.status) if exc.status is not None else "no answer")
            if exc.status == 404:
                continue
            got.error = exc
            break
        got.answers.append("ok")
        got.directory, got.body, got.received = directory, body, len(body)
        break
    got.ms = max(0, int((time.monotonic() - started) * 1000))
    return got


def _account(ctx: RunContext, got: _Got) -> None:
    """A worker's HTTP costs, counted on the run's thread under the same names Fetcher uses."""
    if not got.requests:
        return
    ctx.progress.add(f"{SOURCE}.http.requests", got.requests)
    if got.failed:
        ctx.progress.add(f"{SOURCE}.http.failed", got.failed)
    if got.received:
        ctx.progress.add(f"{SOURCE}.http.bytes", got.received)
    ctx.progress.add(f"{SOURCE}.http.ms", got.ms)


def _apply(ctx: RunContext, store: RecordStore, got: _Got, counts: dict[str, int], outcome: SourceOutcome, answers: Counter[str]) -> None:
    """Write one CVE's answer to the store, on the run's own thread."""
    cve_id = got.cve_id
    answers.update(got.answers)
    if got.absent is not None:
        _absent(ctx, store, cve_id, counts, got.absent)
        return
    if got.error is not None:
        # Not an answer about the file: the held copy is kept and nothing is withdrawn (vuln-mosaic-tap#106).
        _bump(ctx, counts, "failed")
        outcome.items_failed.append(cve_id)
        ctx.progress.warn(
            _SITE_FAILED, "UBUNTU_TRACKER_FILE_SKIPPED",
            f"{SOURCE}: {cve_id}: not fetched; the held copy is kept: {got.error}"[:500],
            {"cve": cve_id, "reason": str(got.error)[:300], "status": got.error.status},
        )
        return
    if got.directory is None:
        # Every directory answered 404: the tracker holds no file for this CVE.
        _absent(ctx, store, cve_id, counts, "no tracker file in active, retired or ignored")
        return
    try:
        parse_uct(got.body, cve_id)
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
        store.put(cve_id, PUBLISHED, None, got.body)
        store.set_meta(path_key(cve_id), got.directory)
        store.set_meta(checked_key(cve_id), to_iso(ctx.now()))
    _bump(ctx, counts, "published")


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
