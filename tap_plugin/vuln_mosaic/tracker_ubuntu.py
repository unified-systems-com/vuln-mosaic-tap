"""Read one Ubuntu CVE Tracker file (req-vuln-mosaic-distro-tracker).

Pure: it turns the bytes of one ``active/``, ``retired/`` or ``ignored/`` file into what vuln_mosaic writes, and
touches no network, store or grid.

The file is the tracker's own text, one per CVE (``git.launchpad.net/ubuntu-cve-tracker``, its README's "Package
Status" and "Ubuntu Priorities"). The lines read here are:

- ``Candidate: <CVE>``, which must be the CVE asked for;
- ``Priority: <word>``, the CVE-wide priority, and ``Priority_<source package>: <word>``, a per-package override;
- ``<release>_<source package>: <status> (<version or note>)``, one per release and package, inside the
  ``Patches_<source package>:`` blocks.

Every other header and every indented continuation line is left alone. A status line that does not parse, or a
status word outside the tracker's nine (README, "Package Status"), refuses the whole file: a skipped line would
read as the tracker taking that claim back.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from tap_plugin.vuln_mosaic.integrity import MAX_RECORD_BYTES, IntegrityError

#: The tracker's status words (README, "Package Status").
STATUSES = frozenset(
    {"DNE", "ignored", "not-affected", "needs-triage", "needed", "in-progress", "deferred", "pending", "released"}
)
_CANDIDATE = re.compile(r"^Candidate:\s*(\S+)\s*$")
_PRIORITY = re.compile(r"^Priority:\s*(\S*)\s*$")
_PRIORITY_PKG = re.compile(r"^Priority_([^\s:]+):\s*(\S*)\s*$")
_PATCHES = re.compile(r"^Patches_([^\s:]+):\s*$")
#: A per-package tag line (``Tags_<package>: ...``): metadata, not a status.
_TAGS_PKG = re.compile(r"^Tags_[^\s:]+:")
#: Any line shaped like a status row, wherever it sits: ``<release>_<package>: <status word>``, indented or not.
_STATUS_SHAPED = re.compile(r"^\s*\S+_\S+:\s*(" + "|".join(re.escape(s) for s in sorted(STATUSES)) + r")(?:\s|\(|$)")

@dataclass(frozen=True)
class Row:
    """One package on one release, as the tracker states it."""

    release: str
    package: str
    status: str
    note: str | None


@dataclass(frozen=True)
class UctRecord:
    cve_id: str
    priority: str | None
    priority_overrides: dict[str, str]
    rows: tuple[Row, ...]


def parse_uct(raw: bytes, cve_id: str) -> UctRecord:
    """The record for ``cve_id``; any line it cannot place whole is an IntegrityError."""
    if len(raw) > MAX_RECORD_BYTES:
        raise IntegrityError(f"tracker file larger than {MAX_RECORD_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrityError(f"tracker file is not UTF-8: {exc}") from None
    candidate: str | None = None
    priority: str | None = None
    overrides: dict[str, str] = {}
    rows: list[Row] = []
    package: str | None = None
    seen: set[tuple[str, str]] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            package = None  # a blank line ends a Patches_ block
            continue
        if line[0].isspace():
            if _STATUS_SHAPED.match(line):  # an indented status row would otherwise read as withdrawn (review round 2)
                raise IntegrityError(f"line {number}: an indented status line: {line[:120]!r}")
            continue  # a continuation of the field above (a description line, an ``upstream:`` patch link)
        if (m := _CANDIDATE.match(line)) is not None:
            candidate = m.group(1)
            continue
        if (m := _PRIORITY.match(line)) is not None:
            priority = m.group(1) or None
            continue
        if (m := _PRIORITY_PKG.match(line)) is not None:
            if m.group(2):
                overrides[m.group(1)] = m.group(2)
            continue
        if (m := _PATCHES.match(line)) is not None:
            package = m.group(1)
            continue
        if _TAGS_PKG.match(line):
            continue
        if package is None:
            if _STATUS_SHAPED.match(line):  # a status row outside a Patches_ block (after a blank line, say)
                raise IntegrityError(f"line {number}: a status line outside a Patches_ block: {line[:120]!r}")
            continue  # another header (References:, Notes:, CVSS: ...): not ours to read
        suffix = f"_{package}:"
        if suffix not in line:
            raise IntegrityError(f"line {number}: not a status line for {package!r}: {line[:120]!r}")
        release, _, rest = line.partition(suffix)
        m = re.match(r"^\s*(\S+)(?:\s+\((.*)\))?\s*$", rest)
        if not release or m is None:
            raise IntegrityError(f"line {number}: a status line that does not parse: {line[:120]!r}")
        status, note = m.group(1), m.group(2)
        if status not in STATUSES:
            raise IntegrityError(f"line {number}: unknown status {status!r} for {release}_{package}")
        if (release, package) in seen:
            raise IntegrityError(f"line {number}: {release}_{package} is stated twice")
        seen.add((release, package))
        rows.append(Row(release, package, status, note.strip() if note and note.strip() else None))
    if candidate != cve_id:
        raise IntegrityError(f"the file is for {candidate!r}, not {cve_id}")
    return UctRecord(cve_id, priority, overrides, tuple(rows))


def split_release(release: str) -> tuple[str, str]:
    """``(codename, repository)`` for a release key: ``jammy`` is ``(jammy, archive)``, ``esm-infra/focal`` is
    ``(focal, esm-infra)``, and the older ``trusty/esm`` is ``(trusty, esm)``. ``archive`` names the release's main
    archive, stated, never an empty value (req-computing-core-package-stream-2)."""
    first, slash, second = release.partition("/")
    if not slash:
        return release, ARCHIVE
    if second == "esm":
        return first, second
    return second, first


#: The repository token for a release's main archive (George, Q366e, 2026-12-28).
ARCHIVE = "archive"


__all__ = ["ARCHIVE", "STATUSES", "Row", "UctRecord", "parse_uct", "split_release"]
