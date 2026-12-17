"""A CSAF publisher's CVSS as a source the vulnerability record's own CVSS may come from (req-vuln-mosaic-enrich-18..21).

The ``csaf_vex`` source already keeps each publisher's CVSS as an issuer rating node (``csaf:<namespace>:<CVE>``,
req-vuln-mosaic-csaf-vex). This module lets ``cvss_source_precedence`` rank that same metric for the record's own
``cvss_*`` slot, spelled ``CSAF:<namespace>``: the publisher's namespace as its provider metadata states it, the
identity the rating node is keyed by. The record's ``cvss_source`` is written with the same string, so it says
whose score it carries. Nothing here ranks a publisher on its own: an operator lists it, or it is never used.

Explicit over silent (Q85c): a ranked ``CSAF:<namespace>`` that names no enabled feed is refused, never skipped.
What can be known from ``settings.json`` alone (the ``csaf_vex`` source enabled) is checked at run start; which
publisher a feed is becomes known only once its provider metadata has been read, so the namespace itself is
checked when the grid write starts, after this run's sources, and a ranking that names no feed refuses that write.

Pure apart from reading the ``csaf_vex`` store: no Django, no grid.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType

from tap_plugin.vuln_mosaic.csaf import Publisher, parse_document
from tap_plugin.vuln_mosaic.integrity import IntegrityError
from tap_plugin.vuln_mosaic.records import CvssMetric
from tap_plugin.vuln_mosaic.settings import CsafFeed, Settings
from tap_plugin.vuln_mosaic.sources.csaf_vex import PUBLISHED, SOURCE, record_id, stored_publisher
from tap_plugin.vuln_mosaic.store import RecordStore

PREFIX = "CSAF:"
#: The CvssMetric container a publisher's metric is read as.
CONTAINER = "csaf"


class CsafSourceError(ValueError):
    """``cvss_source_precedence`` ranks a CSAF source that names no enabled, configured feed."""


def source_name(namespace: str) -> str:
    """The ``cvss_source_precedence`` entry, and the ``cvss_source`` written, for a publisher's namespace."""
    return f"{PREFIX}{namespace}"


def namespace_of(source: str) -> str | None:
    """The publisher namespace a ``CSAF:<namespace>`` entry names, or None for any other entry."""
    if isinstance(source, str) and source.startswith(PREFIX) and source[len(PREFIX) :].strip():
        return source[len(PREFIX) :]
    return None


def ranked(precedence: Sequence[str]) -> list[str]:
    """The CSAF entries of a precedence, in its order."""
    return [source for source in precedence if namespace_of(source) is not None]


def settings_problem(precedence: Sequence[str], settings: Settings) -> str | None:
    """The sentence refusing a precedence that ranks a CSAF source while ``csaf_vex`` is off, or None."""
    names = ranked(precedence)
    csaf = settings.sources["csaf_vex"]
    if not names or (csaf.enabled and csaf.feeds):
        return None
    return (
        f"cvss_source_precedence ranks {', '.join(names)}, but the csaf_vex source is not enabled in settings.json. "
        "Enable it with the publisher's feed, or drop the entry from the precedence."
    )


def held_namespaces(home: Path, settings: Settings) -> dict[str, str | None]:
    """Each enabled feed's publisher namespace as last read from its provider metadata; None for one never read."""
    csaf = settings.sources["csaf_vex"]
    feeds = csaf.feeds if csaf.enabled else ()
    reader = RecordStore.open_reader(home, SOURCE)
    if reader is None:
        return {feed.name: None for feed in feeds}
    try:
        return {feed.name: (p.namespace if (p := stored_publisher(reader, feed)) else None) for feed in feeds}
    finally:
        reader.close()


def namespace_problem(precedence: Sequence[str], namespaces: Mapping[str, str | None]) -> str | None:
    """The sentence refusing each ranked CSAF source that no enabled feed's publisher namespace matches, or None.

    ``namespaces`` is ``held_namespaces``: feed name -> namespace, None for a feed whose metadata was never read."""
    known = {ns for ns in namespaces.values() if ns}
    missing = [source for source in ranked(precedence) if namespace_of(source) not in known]
    if not missing:
        return None
    read = "; ".join(f"{name} = {ns}" for name, ns in namespaces.items() if ns) or "none"
    unread = ", ".join(name for name, ns in namespaces.items() if not ns)
    tail = f"; feeds whose provider metadata has not been read: {unread}" if unread else ""
    return (
        f"cvss_source_precedence ranks {', '.join(missing)}, but no enabled csaf_vex feed's publisher has that "
        f"namespace (feeds read: {read}{tail}). Spell it CSAF:<the publisher namespace>, or drop it from the precedence."
    )


@dataclass
class CsafCvss:
    """The ranked publishers' metrics for one run, read from the held ``csaf_vex`` documents.

    ``feeds`` maps each ranked namespace to its enabled feeds in settings order; the first feed whose held document
    gives a CVSS is the publisher's, as the rating node takes the first (``vex_csaf.add_ratings``)."""

    reader: RecordStore | None
    feeds: dict[str, list[tuple[CsafFeed, Publisher]]] = field(default_factory=dict)

    def metric(self, cve_id: str, namespace: str) -> CvssMetric | None:
        """The publisher's whole metric for ``cve_id``: newest CVSS version its document gives (``csaf._cvss``)."""
        if self.reader is None:
            return None
        for feed, publisher in self.feeds.get(namespace, ()):
            stored = self.reader.get(record_id(feed, cve_id))
            if stored is None or stored.state != PUBLISHED:
                continue  # not held, or shown absent: the publisher states nothing for it now
            try:
                rating = parse_document(stored.raw, cve_id, publisher, feed.product_mapper).rating
            except IntegrityError:
                continue  # the CSAF plan names an unreadable held document; it offers no metric here
            if rating is not None:
                return CvssMetric(CONTAINER, rating.cvss_version, rating.cvss_score, rating.rating, rating.cvss_vector, primary=True)
        return None

    def close(self) -> None:
        if self.reader is not None:
            self.reader.close()
            self.reader = None

    def __enter__(self) -> CsafCvss:
        return self

    def __exit__(self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        self.close()


def open_csaf_cvss(home: Path, settings: Settings, precedence: Sequence[str]) -> CsafCvss:
    """The reader for the CSAF sources ``precedence`` ranks; raises ``CsafSourceError`` naming any that names no
    enabled feed. Call it once per run, after the sources, so this run's reading of each feed's metadata counts."""
    problem = settings_problem(precedence, settings) or namespace_problem(precedence, held_namespaces(home, settings))
    if problem is not None:
        raise CsafSourceError(problem)
    wanted = {namespace_of(source) for source in ranked(precedence)}
    reader = RecordStore.open_reader(home, SOURCE)
    out = CsafCvss(reader)
    if reader is None:
        return out
    for feed in settings.sources["csaf_vex"].feeds:
        publisher = stored_publisher(reader, feed)
        if publisher is not None and publisher.namespace in wanted:
            out.feeds.setdefault(publisher.namespace, []).append((feed, publisher))
    return out


__all__ = [
    "CONTAINER",
    "PREFIX",
    "CsafCvss",
    "CsafSourceError",
    "held_namespaces",
    "namespace_of",
    "namespace_problem",
    "open_csaf_cvss",
    "ranked",
    "settings_problem",
    "source_name",
]
