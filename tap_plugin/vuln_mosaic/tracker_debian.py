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
2026-12-28). One whole parse peaked at about 405 MiB of resident memory in the tap-web container (measured
2026-12-28 on a 105,020,675-byte file, 1.1 s), which is why it is parsed once per run and only the CVEs the grid
holds are kept.
"""

from __future__ import annotations

import gzip
import io
import json
from collections.abc import Collection, Mapping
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


def open_tracker(stream: IO[bytes]) -> dict[str, Any]:
    """Parse the held file (gzipped as received, or plain), bounded, and check its whole shape. Any surprise is
    an IntegrityError, so a changed format refuses the file rather than reading part of it."""
    head = stream.read(2)
    rest = io.BufferedReader(_Prefixed(head, stream))
    body: IO[bytes] = gzip.GzipFile(fileobj=rest) if head == GZIP_MAGIC else rest
    try:
        data = json.load(io.BufferedReader(_BoundedReader(body, MAX_EXPANDED_BYTES)))
    except IntegrityError:
        raise
    except (OSError, EOFError, ValueError) as exc:
        raise IntegrityError(f"the Debian tracker file is unreadable: {exc}") from None
    check_shape(data)
    return data


def check_shape(data: Any) -> None:
    if not isinstance(data, dict) or not data:
        raise IntegrityError("the Debian tracker file is not a non-empty object of source packages")
    for package, ids in data.items():
        if not isinstance(package, str) or not package or not isinstance(ids, dict):
            raise IntegrityError(f"source package {str(package)[:80]!r} is not an object of ids")
        for vuln_id, entry in ids.items():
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


def rows_for(data: Mapping[str, Any], cve_ids: Collection[str], releases: Collection[str]) -> dict[str, list[Row]]:
    """Every row of the given CVEs on the given releases, by CVE; a CVE the tracker does not hold has none."""
    wanted, on = set(cve_ids), set(releases)
    out: dict[str, list[Row]] = {}
    for package, ids in data.items():
        for vuln_id, entry in ids.items():
            if vuln_id not in wanted or not CVE_ID_RE.fullmatch(vuln_id):
                continue
            scope = entry.get("scope") if isinstance(entry.get("scope"), str) else None
            for release, rel in sorted(entry["releases"].items()):
                if release not in on:
                    continue
                out.setdefault(vuln_id, []).append(
                    Row(
                        vuln_id,
                        release,
                        package,
                        word_for(rel),
                        rel.get("fixed_version"),
                        rel["urgency"],
                        rel.get("nodsa"),
                        scope,
                    )
                )
    return out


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


__all__ = ["MAX_DOWNLOAD_BYTES", "MAX_EXPANDED_BYTES", "Row", "check_shape", "open_tracker", "rows_for", "word_for"]
