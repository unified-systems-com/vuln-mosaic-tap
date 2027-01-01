"""Which CVEs a distribution advisory covers, read from the CSAF documents this plugin holds (req-vuln-mosaic-alias-4).

A scanner can key a vulnerability node by a distribution advisory id (``ALAS2-2026-3122``) instead of a CVE id. No
held dataset is keyed by that id, but a publisher's CSAF document for a CVE names, in each fixed statement, the
advisory that shipped the fix (``csaf.Statement.advisories``). Read the other way round, the held documents say which
CVEs an advisory covers. Nothing is fetched here: the answer is only as complete as the documents held, and those
are fetched for the CVEs the grid holds (req-vuln-mosaic-csaf-vex), so an advisory none of whose CVEs is on the grid
resolves to nothing from them.

The publisher's own document about the advisory, when the feed states an advisory directory and the document is
held, answers first (req-vuln-mosaic-alias-6): it names the advisory's CVEs whether or not any is on the grid, and
carries the advisory's description, dates and address.

Django-free. Built lazily, at most once per run, the first time an advisory id is asked for.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from tap_plugin.vuln_mosaic.home import resolve_home
from tap_plugin.vuln_mosaic.integrity import IntegrityError


class AdvisoryIndex:
    """Advisory id -> the CVE ids the held CSAF documents tie to it, sorted."""

    def __init__(self, home: Path | None, settings: Any) -> None:
        self._home, self._settings = home, settings
        self._index: dict[str, tuple[str, ...]] | None = None
        self._records: dict[str, Any] = {}
        #: Held documents that could not be parsed while building; their advisories are missing from the index.
        self.unreadable = 0
        self.documents = 0

    def cves(self, advisory_id: str) -> tuple[str, ...]:
        """The CVE ids tied to ``advisory_id``: the ones its own held document names, or, with no such document,
        the ones whose held CVE documents name it; ``()`` when nothing held names it. A held own document is the
        whole answer even when it names no CVE: the CVE documents are not asked as well (review round 1)."""
        own = self.record(advisory_id)
        if own is not None:
            return tuple(sorted(own.cve_ids))
        if self._index is None:
            self._index = self._build()
        return self._index.get(advisory_id, ())

    def record(self, advisory_id: str) -> Any:
        """The publisher's own held document about ``advisory_id`` (``csaf.AdvisoryRecord``), or ``None`` when
        none is held or it cannot be read (req-vuln-mosaic-alias-6). Read by key: nothing is scanned. The first
        feed that holds one answers. A held document that can no longer be read is counted in ``unreadable``."""
        if advisory_id in self._records:
            return self._records[advisory_id]
        from tap_plugin.vuln_mosaic.csaf import parse_advisory
        from tap_plugin.vuln_mosaic.sources import csaf_vex
        from tap_plugin.vuln_mosaic.store import RecordStore

        found = None
        source = self._settings.sources[csaf_vex.SOURCE]
        reader = RecordStore.open_reader(resolve_home(self._home), csaf_vex.SOURCE) if source.enabled else None
        if reader is not None:
            try:
                for feed in source.feeds:
                    if feed.advisory_directory_url is None:
                        continue  # not stated: advisories are not read, and a copy held from when it was is not used
                    publisher = csaf_vex.stored_publisher(reader, feed)
                    stored = reader.get(csaf_vex.advisory_record_id(feed, advisory_id)) if publisher is not None else None
                    if stored is None or stored.state != csaf_vex.PUBLISHED:
                        continue
                    try:
                        found = parse_advisory(stored.raw, advisory_id, publisher)
                    except IntegrityError:
                        self.unreadable += 1
                        continue
                    break
            finally:
                reader.close()
        self._records = {advisory_id: found}  # the one last asked for: a page asks for its CVEs, then its facts
        return found

    def _build(self) -> dict[str, tuple[str, ...]]:
        from tap_plugin.vuln_mosaic.csaf import parse_document
        from tap_plugin.vuln_mosaic.sources import csaf_vex
        from tap_plugin.vuln_mosaic.store import RecordStore

        source = self._settings.sources[csaf_vex.SOURCE]
        if not source.enabled:
            return {}
        found: dict[str, set[str]] = {}
        reader = RecordStore.open_reader(resolve_home(self._home), csaf_vex.SOURCE)
        if reader is None:
            return {}
        try:
            held_ids = sorted(reader.held_ids())
            for feed in source.feeds:
                publisher = csaf_vex.stored_publisher(reader, feed)
                if publisher is None:  # the feed's metadata was never read: nothing of it is held
                    continue
                prefix = f"{feed.name}/"
                for key in held_ids:
                    if not key.startswith(prefix):
                        continue
                    stored = reader.get(key)
                    if stored is None or stored.state != csaf_vex.PUBLISHED:
                        continue
                    cve_id = key[len(prefix) :]
                    try:
                        record = parse_document(stored.raw, cve_id, publisher, feed.product_mapper)
                    except (IntegrityError, ValueError, TypeError, KeyError, AttributeError):
                        # One document of an unexpected shape costs its own advisories, not every other one's. The
                        # CSAF plan reads the same document later in the run and fails its own phase on it, loudly.
                        self.unreadable += 1
                        continue
                    self.documents += 1
                    for statement in record.statements:
                        for advisory_id in statement.advisories:
                            found.setdefault(advisory_id, set()).add(cve_id)
        finally:
            reader.close()
        return {advisory_id: tuple(sorted(cve_ids)) for advisory_id, cve_ids in found.items()}
