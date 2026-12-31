"""Read the Debian security tracker's JSON (req-vuln-mosaic-distro-tracker).

Pure: it turns the held file into what vuln_mosaic writes, and touches no network, store or grid.

The file is ``https://security-tracker.debian.org/tracker/data/json``: ``{source package: {CVE or TEMP id:
{description, scope, debianbug, releases: {codename: {status, repositories, fixed_version, urgency, nodsa,
nodsa_reason, next_point_update}}}}}``. It is generated from the tracker's ``data/CVE/list`` (its
``lib/python/bugs.py``): ``<not-affected>`` becomes ``resolved`` with ``fixed_version`` ``"0"``, ``<end-of-life>``
becomes ``open`` with urgency ``end-of-life``, ``<no-dsa>``, ``<postponed>`` and ``<ignored>`` become ``open`` with
the ``nodsa`` text and ``nodsa_reason`` ``""``, ``postponed`` or ``ignored``, ``<unfixed>`` and ``<removed>`` become
``open``, and ``<undetermined>`` becomes ``undetermined``. The tracker's tag names are this plugin's words for the
claims, so a reviewer reads Debian's own vocabulary.

The file is kept gzipped, as received. Reading it decompresses at most ``MAX_EXPANDED_BYTES`` (George, Q366b,
2026-12-28): a guard on the download and its expansion, and the only bound here.

It is read as a stream, one entry (a source package's record of one id) at a time, and only the rows of the CVEs
the grid holds on the listed releases are kept (George, Q462, 2026-12-30; vuln-mosaic-tap#113). So memory follows
what is kept and not the size of the file: the kept rows, the names needed to refuse a duplicate (every source
package's name, and the ids of the package being read), and the one entry being read. A real entry is about a
kilobyte, but nothing here limits one, so a file whose single entry is as large as the bound allows is held as it
was before this change. Measured 2026-12-31 in the tap-web container on the real file
(106,010,528 bytes expanded, 4,362 packages, 93,416 entries), peak resident memory and time of ``read_tracker``:
keeping nothing 26 MiB and 1.0 s (24 MiB is the interpreter with this module imported), keeping the rows of 5,000
CVEs on five releases 34 MiB and 1.0 s, of 50,000 CVEs 107 MiB and 1.5 s; the whole-document parse this replaces
took 421 MiB and 1.3 s. The standard library's decoder reads each entry; there is no streaming-parser dependency.
"""

from __future__ import annotations

import codecs
import gzip
import io
import json
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from typing import IO, Any

from tap_plugin.vuln_mosaic.ids import CVE_ID_RE
from tap_plugin.vuln_mosaic.integrity import IntegrityError, _BoundedReader

#: About four times the measured file (George, Q366b, 2026-12-28): 17,980,343 bytes gzipped and 105,020,675
#: bytes expanded on 2026-12-28. A download past the first, or an expansion past the second, is refused and the
#: held build keeps serving.
MAX_DOWNLOAD_BYTES = 72 * 1000 * 1000
MAX_EXPANDED_BYTES = 420 * 1000 * 1000
#: The release-entry statuses the JSON carries (observed 2026-12-28: resolved 285,949, open 33,365,
#: undetermined 693; the generator's whole set).
STATUSES = frozenset({"resolved", "open", "undetermined"})
#: ``fixed_version`` ``"0"`` is the tracker's ``<not-affected>``.
NOT_AFFECTED_VERSION = "0"
GZIP_MAGIC = b"\x1f\x8b"
#: How much of the file is read into the text buffer at a time. A buffer size, not a limit: an entry longer than
#: this is read with further refills, and nothing is refused for its size here.
READ_BYTES = 1 << 20
_WHITESPACE = " \t\n\r"


@dataclass(frozen=True)
class Row:
    """One source package on one release for one CVE, with the tracker's word for the claim."""

    cve_id: str
    release: str
    package: str
    word: str  # fixed, not-affected, ignored, postponed, no-dsa, end-of-life, unfixed, undetermined
    fixed_version: str | None
    urgency: str
    nodsa: str | None
    scope: str | None


def word_for(entry: Mapping[str, Any]) -> str:
    """The tracker's tag for one release entry."""
    status = entry["status"]
    if status == "resolved":
        return "not-affected" if entry.get("fixed_version") == NOT_AFFECTED_VERSION else "fixed"
    if status == "undetermined":
        return "undetermined"
    reason = entry.get("nodsa_reason")
    if reason in ("ignored", "postponed"):
        return str(reason)
    if "nodsa" in entry:
        return "no-dsa"
    if entry.get("urgency") == "end-of-life":
        return "end-of-life"
    return "unfixed"


@dataclass(frozen=True)
class Tracker:
    """What one read of the file gives: the rows kept, by CVE, and how much the file held."""

    rows: dict[str, list[Row]]
    packages: int
    ids: int


def read_tracker(stream: IO[bytes], cve_ids: Collection[str], releases: Collection[str]) -> Tracker:
    """Read the held file (gzipped as received, or plain) as a stream, check the shape of every entry, and keep
    every row of the given CVEs on the given releases, by CVE; a CVE the tracker does not hold has none.

    Any surprise anywhere is an IntegrityError and nothing read before it is returned, so a changed format refuses
    the whole file rather than reading part of it."""
    wanted, on = set(cve_ids), set(releases)
    rows: dict[str, list[Row]] = {}
    packages: set[str] = set()
    ids = 0
    for package, vuln_id, entry in iter_entries(stream):
        packages.add(package)
        ids += 1
        check_entry(package, vuln_id, entry)
        if vuln_id not in wanted or not CVE_ID_RE.fullmatch(vuln_id):
            continue
        scope = entry.get("scope") if isinstance(entry.get("scope"), str) else None
        for release, rel in sorted(entry["releases"].items()):
            if release not in on:
                continue
            rows.setdefault(vuln_id, []).append(
                Row(vuln_id, release, package, word_for(rel), rel.get("fixed_version"), rel["urgency"], rel.get("nodsa"), scope)
            )
    if not packages:
        raise IntegrityError("the Debian tracker file is not a non-empty object of source packages")
    return Tracker(rows, len(packages), ids)


def check_entry(package: str, vuln_id: str, entry: Any) -> None:
    if not isinstance(entry, dict) or not isinstance(entry.get("releases"), dict):
        raise IntegrityError(f"{package}/{str(vuln_id)[:40]}: no releases object")
    for release, rel in entry["releases"].items():
        where = f"{package}/{vuln_id}/{release}"
        if not isinstance(rel, dict) or rel.get("status") not in STATUSES:
            raise IntegrityError(f"{where}: status {rel.get('status') if isinstance(rel, dict) else rel!r} is not one the tracker defines")
        if not isinstance(rel.get("urgency"), str) or not rel["urgency"]:
            raise IntegrityError(f"{where}: no urgency")
        if rel["status"] == "resolved" and not isinstance(rel.get("fixed_version"), str):
            raise IntegrityError(f"{where}: resolved with no fixed_version")
        for key in ("nodsa", "nodsa_reason"):
            if key in rel and not isinstance(rel[key], str):
                raise IntegrityError(f"{where}: {key} is not text")


def iter_entries(stream: IO[bytes]) -> Iterator[tuple[str, str, Any]]:
    """Every ``(source package, id, entry)`` of the file, in the file's order, holding about one read of its text.

    The two outer objects (packages, then a package's ids) are walked here; each entry, about a kilobyte, is decoded
    by the standard library. A name given twice, a cut-off file, text after the closing brace and anything that is
    not the documented shape are IntegrityErrors: ``json.load`` kept the last of two equal names silently, and a
    duplicate means the format is not the one this reads (ruled 2026-12-31, vuln-mosaic-tap#113)."""
    head = stream.read(2)
    rest = io.BufferedReader(_Prefixed(head, stream))
    body: IO[bytes] = gzip.GzipFile(fileobj=rest) if head == GZIP_MAGIC else rest
    reader = _Text(io.BufferedReader(_BoundedReader(body, MAX_EXPANDED_BYTES)))
    try:
        packages: set[str] = set()
        for package in reader.names("the Debian tracker file", "source packages"):
            if not package or package in packages:
                raise IntegrityError(f"source package {package[:80]!r} is empty or given twice")
            packages.add(package)
            ids: set[str] = set()
            for vuln_id in reader.names(f"source package {package[:80]!r}", "ids"):
                if vuln_id in ids:
                    raise IntegrityError(f"{package}/{vuln_id[:40]}: given twice")
                ids.add(vuln_id)
                yield package, vuln_id, reader.value()
        if reader.peek():
            raise IntegrityError("the Debian tracker file has text after its closing brace")
    except IntegrityError:
        raise
    except (OSError, EOFError, ValueError) as exc:
        raise IntegrityError(f"the Debian tracker file is unreadable: {exc}") from None


class _Text:
    """The file's text, a read at a time, with a cursor: what the walk in ``iter_entries`` needs and no more."""

    def __init__(self, raw: IO[bytes]) -> None:
        self._raw = raw
        self._decode = codecs.getincrementaldecoder("utf-8")()
        self._json = json.JSONDecoder()
        self._buf, self._pos, self._eof = "", 0, False
        self.attempts = 0  # decodes tried, counted so a test can hold the work to the size of what is read

    def _fill(self, size: int | None = None) -> bool:
        """Drop the text already read and add the next read. False when the file has ended."""
        if self._eof:
            return False
        raw = self._raw.read(size or READ_BYTES)
        self._eof = not raw
        self._buf = self._buf[self._pos :] + self._decode.decode(raw, final=self._eof)
        self._pos = 0
        return True

    def peek(self) -> str:
        """The next character that is not whitespace, not consumed; ``""`` at the end of the file."""
        while True:
            while self._pos < len(self._buf) and self._buf[self._pos] in _WHITESPACE:
                self._pos += 1
            if self._pos < len(self._buf):
                return self._buf[self._pos]
            if not self._fill():
                return ""

    def value(self) -> Any:
        """Decode the one JSON value at the cursor, reading more of the file while it is incomplete.

        An incomplete value is decoded again from its start, so each further read for the same value is twice the
        last: a value of any size is then decoded a number of times that grows with the logarithm of its size, and
        the work stays in proportion to it. This is how much is read at a time, never a limit on a value."""
        self.peek()
        more = READ_BYTES
        while True:
            self.attempts += 1
            try:
                got, end = self._json.raw_decode(self._buf, self._pos)
            except ValueError as exc:
                if not self._fill(more):
                    raise IntegrityError(f"the Debian tracker file is cut off or malformed: {str(exc)[:120]}") from None
                more *= 2
                continue
            # A number or literal ending exactly where the text read so far ends may be cut; a string, object or
            # array carries its own end. The names and entries read here are strings and objects, and anything
            # else at the buffer's end is read again with more text.
            if end == len(self._buf) and not isinstance(got, (str, dict, list)) and self._fill():
                continue
            self._pos = end
            return got

    def names(self, what: str, of: str) -> Iterator[str]:
        """The member names of the object at the cursor, one at a time; the caller reads each member's value
        before asking for the next name."""
        if self.peek() != "{":
            raise IntegrityError(f"{what} is not an object of {of}")
        self._pos += 1
        first = True
        while True:
            ch = self.peek()
            if ch == "}":
                self._pos += 1
                return
            if not first:
                if ch != ",":
                    raise IntegrityError(f"{what}: expected ',' or '}}', found {ch!r}" if ch else f"{what} is cut off")
                self._pos += 1
                ch = self.peek()
            first = False
            if ch != '"':
                raise IntegrityError(f"{what}: expected a name, found {ch!r}" if ch else f"{what} is cut off")
            name = self.value()
            if self.peek() != ":":
                raise IntegrityError(f"{what}: no ':' after {str(name)[:80]!r}")
            self._pos += 1
            yield name


class _Prefixed(io.RawIOBase):
    """``head`` and then the rest of ``inner``: the two bytes read to tell a gzip file from a plain one."""

    def __init__(self, head: bytes, inner: IO[bytes]) -> None:
        self._head, self._inner = head, inner

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        if self._head:
            n = min(len(buffer), len(self._head))
            buffer[:n] = self._head[:n]
            self._head = self._head[n:]
            return n
        data = self._inner.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


__all__ = ["MAX_DOWNLOAD_BYTES", "MAX_EXPANDED_BYTES", "Row", "Tracker", "check_entry", "iter_entries", "read_tracker", "word_for"]
