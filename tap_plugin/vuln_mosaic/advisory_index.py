"""Which CVEs a distribution advisory covers, read from the CSAF documents this plugin holds (req-vuln-mosaic-alias-4).

A scanner can key a vulnerability node by a distribution advisory id (``ALAS2-2026-3122``) instead of a CVE id. No
held dataset is keyed by that id, but a publisher's CSAF document for a CVE names, in each fixed statement, the
advisory that shipped the fix (``csaf.Statement.advisories``). Read the other way round, the held documents say which
CVEs an advisory covers. Nothing is fetched here: the answer is only as complete as the documents held, and those
are fetched for the CVEs the grid holds (req-vuln-mosaic-csaf-vex), so an advisory none of whose CVEs is on the grid
resolves to nothing.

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
        #: Held documents that could not be parsed while building; their advisories are missing from the index.
        self.unreadable = 0
        self.documents = 0

    def cves(self, advisory_id: str) -> tuple[str, ...]:
        """The CVE ids tied to ``advisory_id``, or ``()`` when no held document names it."""
        if self._index is None:
            self._index = self._build()
        return self._index.get(advisory_id, ())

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
