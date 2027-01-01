"""What the local datasets can add to a vulnerability node already on the grid (req-vuln-mosaic-enrich).

Django-free and pure apart from reading the local stores: ``facts_for`` gathers candidate values for
one id, ``plan_patch`` decides which of them may be written onto a node that already has the values in
``current``. Nothing here touches the grid; ``collectors/refresh/gridwrite.py`` does the reading and writing.

The rules, in one place:

- A fact the node does not have yet (``None``) is filled. A fact the node has is left alone, whoever
  wrote it: another producer's value is not this plugin's to overwrite.
- The CVSS fields are one group (they describe a single metric) and are written together or not at all.
- The one configured exception: a CVSS group whose ``cvss_source`` is exactly one of the run
  configuration's ``cvss_overwrite_sources`` is replaced by ours whenever ours differs. Ours is the
  record's primary metric, whatever its version, and only a whole one (with its vector), as for a fill.
  With no whole metric of ours the held group stays: our missing fact is no evidence against theirs.
- Which CVSS metric is ours is the run configuration's ``cvss_source_precedence``: the first of "CNA", "CISA-ADP",
  "NVD" and any ``CSAF:<namespace>``, in the order given, that offers a whole metric (score and vector). A source left
  out of the list is never used. NVD's is its own (Primary) metric from the held NVD store, read only when the order
  reaches it; a CSAF publisher's is the CVSS its held VEX document gives, read the same way (``csaf_cvss``); a record
  cvelistV5 rejected adds none (``req-vuln-mosaic-enrich-12``, ``-13``, ``-18``).
- A CNA's own non-CVSS rating is not a CVSS fact: it is carried on ``Facts.ratings`` for the grid writer, which
  keeps it as an issuer rating node (``req-vuln-mosaic-ratings``).
- KEV and EPSS change daily, so each is a group that is rewritten only when the local dataset is newer
  than the one the node's values came from, never because the values merely differ.
- A KEV or EPSS dataset past its staleness limit, or never checked, adds nothing: "not listed" read from an
  old catalog would be a false statement about today.
- Withdrawn advisories and rejected records add nothing.
- A node keyed by an id that is not a CVE id (a GitHub advisory, a Go vulnerability database id, an Amazon Linux
  advisory) is resolved to the CVE ids it aliases, and its KEV and EPSS groups are looked up through those
  (``req-vuln-mosaic-alias``). With several CVE aliases: KEV is listed when any of them is, with the details of the
  one listed earliest; EPSS is the highest-scoring one's. No node field says which alias a group came from. Its
  title and CVSS are never inherited: they are claims about that CVE, not about this advisory.
- The one inherited list: a distribution advisory, whose own document names no CWE, is given the CWE ids of the
  CVEs it covers, marked ``cwes_source = "inherited"`` (``req-vuln-mosaic-alias-7``). A list so marked is this
  plugin's: it is recomputed on every write, and cleared with its mark when the CVEs name none. A list with no
  mark, or another mark, is never touched.
- ``aliases`` only grows: ids we hold that the node lacks are added after the ones it has, and none is removed.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tap_plugin.vuln_mosaic.advisories import ParsedAdvisory
from tap_plugin.vuln_mosaic.csaf_cvss import CsafCvss, namespace_of
from tap_plugin.vuln_mosaic.ids import ALAS_ID_RE, CVE_ID_RE, GHSA_ID_RE, GO_ID_RE, MAL_ID_RE
from tap_plugin.vuln_mosaic.integrity import version_tuple
from tap_plugin.vuln_mosaic.lookup import (
    FOUND,
    LISTED,
    NOT_LISTED,
    REJECTED,
    SCORED,
    get_cve,
    get_epss,
    get_ghsa,
    get_kev,
    get_nvd,
    get_osv,
)
from tap_plugin.vuln_mosaic.records import CISA_ADP, CnaRating, CvssMetric, ParsedRecord, extract_record, nvd_cwes, nvd_primary_cvss

# Every node field this module may write. A node is read for exactly these.
FIELDS = (
    "title", "description", "published_at", "cvss_score", "cvss_vector", "cvss_version", "cvss_source",
    "cwes", "cwes_source", "aliases", "ssvc_exploitation", "ssvc_automatable", "ssvc_technical_impact", "ssvc_assessed_at",
    "kev", "kev_added", "kev_catalog_version", "kev_due_date", "kev_required_action", "kev_ransomware_use",
    "epss_score", "epss_percentile", "epss_date", "record_url", "record_updated_at",
)  # fmt: skip

CVSS_GROUP = ("cvss_score", "cvss_vector", "cvss_version", "cvss_source")
KEV_GROUP = ("kev", "kev_added", "kev_catalog_version", "kev_due_date", "kev_required_action", "kev_ransomware_use")
EPSS_GROUP = ("epss_score", "epss_percentile", "epss_date")
#: Written by its own rule in ``plan_patch`` (it only grows), not by the fill rule.
ALIASES = "aliases"
#: Filled when the node has none, and when the list it has is empty (``_no_cwe``).
CWES = "cwes"
#: Where the ``cwes`` list came from (compliance_core 0.10.1 on). Written only with ``INHERITED``, and only on a
#: distribution advisory's node; null on every other node: the list is the record's own.
CWES_SOURCE = "cwes_source"
INHERITED = "inherited"
_GROUPED = {*CVSS_GROUP, *KEV_GROUP, *EPSS_GROUP, ALIASES, CWES, CWES_SOURCE}
MAX_TEXT = 20_000


@dataclass
class Facts:
    """Candidate values by node field name, with the dataset stamps the recency rules compare."""

    values: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    # The CVE record's lookup state (FOUND, REJECTED, ...), None for an id that is not a CVE. The grid writer
    # withdraws a CNA rating only where the record was read this run.
    record_state: str | None = None
    # The CNA's own ratings from a FOUND record; None when the record was not read or has no CNA container.
    ratings: tuple[CnaRating, ...] | None = None
    # True for an id of a family that is never fetched per id (GO, ALAS) when nothing held resolves it: the grid
    # writer counts and names these instead of leaving them silent.
    unresolved: bool = False


def _clip(value: object) -> str | None:
    return value.strip()[:MAX_TEXT] if isinstance(value, str) and value.strip() else None


def _day(value: object) -> str | None:
    """``YYYY-MM-DD`` from a date or timestamp string, else ``None``."""
    if isinstance(value, str) and len(value) >= 10 and value[4] == "-" and value[7] == "-":
        return value[:10]
    return None


def _cna_text(record: dict[str, Any]) -> tuple[str | None, str | None]:
    containers = record.get("containers")
    cna = containers.get("cna") if isinstance(containers, dict) else None
    if not isinstance(cna, dict):
        return None, None
    description = None
    for entry in cna.get("descriptions") or []:
        if isinstance(entry, dict) and str(entry.get("lang", "")).lower().startswith("en"):
            description = _clip(entry.get("value"))
            break
    return _clip(cna.get("title")), description


def _score(metric: CvssMetric | None, source: str) -> dict[str, Any]:
    if metric is None or metric.base_score is None or not 0 <= metric.base_score <= 10:
        return {}
    out: dict[str, Any] = {"cvss_score": float(metric.base_score), "cvss_version": metric.version, "cvss_source": source}
    if metric.vector:
        out["cvss_vector"] = metric.vector
    return out


def _cve_facts(cve_id: str, home: Path | None, facts: Facts) -> ParsedRecord | None:
    """The held record's facts other than CVSS; returns the parsed record, or None when none was read."""
    result = get_cve(cve_id, home=home, queue=False)
    facts.record_state = result.state
    if result.state != FOUND or result.record is None:
        return None
    parsed = extract_record(result.record)
    facts.ratings = parsed.cna_ratings
    title, description = _cna_text(result.record)
    values: dict[str, Any] = {"title": title, "description": description}
    values["published_at"] = _clip(parsed.date_published)
    values["record_updated_at"] = _clip(parsed.date_updated)
    values["record_url"] = f"https://cveawg.mitre.org/api/cve/{cve_id}"
    if parsed.cwes:  # a problem-type block naming no CWE id is not a CWE list: nothing is written (VM-24)
        values["cwes"] = list(parsed.cwes)
    if parsed.ssvc is not None:
        values["ssvc_exploitation"] = parsed.ssvc.exploitation
        values["ssvc_automatable"] = parsed.ssvc.automatable
        values["ssvc_technical_impact"] = parsed.ssvc.technical_impact
        values["ssvc_assessed_at"] = parsed.ssvc.timestamp
    facts.values.update({k: v for k, v in values.items() if v is not None})
    return parsed


CNA_SOURCE = "CNA"  # the cvss_source a CNA container's metric is written with
NVD_SOURCE = "NVD"  # the cvss_source an NVD Primary metric is written with
#: The fixed sources cvss_source_precedence may rank, each spelled as the cvss_source it is written with (`-13`).
#: A configured CSAF VEX publisher may be ranked too, as ``CSAF:<namespace>`` (``csaf_cvss``, `-18`).
CVSS_SOURCES = (CNA_SOURCE, CISA_ADP, NVD_SOURCE)


def _container_metric(parsed: ParsedRecord | None, container: str) -> CvssMetric | None:
    """The container's first metric, which is its newest scoring version (records.py orders them so)."""
    return next((m for m in (parsed.cvss if parsed else None) or () if m.container == container), None)


def _nvd_cwe_facts(cve_id: str, home: Path | None, facts: Facts) -> None:
    """NVD's CWE ids, when the CVE record states none (``req-vuln-mosaic-nvd-12``).

    The CVE record's own CWEs always win: this reads NVD only when the record gave no CWE id (it has no problem
    types, or lists none), and writes only a non-empty list, so a CVE NVD has not analysed stays unobserved. A
    record cvelistV5 rejected adds none, and neither does one NVD rejected or does not hold. Like every fact it
    only fills: a ``cwes`` list the node already has is left alone. An empty list is not one: it names no CWE, so it
    is unobserved and is filled (``plan_patch``, VM-24)."""
    if facts.record_state == REJECTED or facts.values.get("cwes"):
        return
    result = get_nvd(cve_id, home=home)
    if result.state != FOUND or result.record is None:
        return
    cwes = nvd_cwes(result.record)
    if cwes:
        facts.values["cwes"] = cwes


def _inherited_cwes(cve_ids: Sequence[str], home: Path | None) -> list[str]:
    """The CWE ids of the held records of ``cve_ids``, each by the rule its own node is filled by, as one sorted list.

    The CVE record's own CWEs, else NVD's (``_nvd_cwe_facts``). A CVE whose record is not held, or is rejected,
    gives none. Reads only: nothing is queued here (the refresh makes an advisory's CVEs wanted, ``alias-8``)."""
    found: set[str] = set()
    for cve_id in cve_ids:
        own = Facts()
        _cve_facts(cve_id, home, own)
        _nvd_cwe_facts(cve_id, home, own)
        found.update(own.values.get(CWES) or ())
    return sorted(found)


def _nvd_metric(cve_id: str, home: Path | None) -> CvssMetric | None:
    result = get_nvd(cve_id, home=home)
    if result.state != FOUND or result.record is None:
        return None  # not held, or rejected by NVD
    return nvd_primary_cvss(result.record)


def _cvss_facts(
    cve_id: str, home: Path | None, parsed: ParsedRecord | None, precedence: Sequence[str], facts: Facts, csaf: CsafCvss | None
) -> None:
    """Ours is the first source in ``precedence`` that offers a whole metric (`req-vuln-mosaic-enrich-13`).

    Whole means a score in range and a vector, the test a fill applies (`-2`), so a partial metric never shadows a
    whole one further down the order and the group written is always one observation. NVD and a CSAF publisher are
    read only when the order reaches them. A record cvelistV5 rejected adds none, NVD's and a publisher's included
    (`-12`, `-18`)."""
    if facts.record_state == REJECTED:
        return
    for source in precedence:
        if source == CNA_SOURCE:
            metric = _container_metric(parsed, "cna")
        elif source == CISA_ADP:
            metric = _container_metric(parsed, CISA_ADP)
        elif source == NVD_SOURCE:
            metric = _nvd_metric(cve_id, home)
        elif (namespace := namespace_of(source)) is not None:
            if csaf is None:  # the caller opens the CSAF store for a ranked publisher; never skipped (`-19`)
                raise ValueError(f"cvss_source_precedence names {source!r}, but no CSAF VEX store was opened for it")
            metric = csaf.metric(cve_id, namespace)
        else:
            raise ValueError(
                f"cvss_source_precedence names {source!r}, which is not one of {', '.join(CVSS_SOURCES)} or CSAF:<namespace>"
            )
        ours = _score(metric, source)
        if "cvss_vector" in ours:
            facts.values.update(ours)
            return


def _kev_values(kev: Any) -> dict[str, Any]:
    """The KEV group one lookup result gives, or ``{}`` when it may say nothing."""
    if kev.state not in (LISTED, NOT_LISTED) or kev.dataset.stale is not False:
        return {}  # never read, never checked, or past its limit: say nothing
    version = kev.dataset.source_version
    values: dict[str, Any] = {"kev": kev.state == LISTED}
    if version:
        values["kev_catalog_version"] = version
    if kev.entry:
        values.update(
            kev_added=_day(kev.entry.get("dateAdded")),
            kev_due_date=_day(kev.entry.get("dueDate")),
            kev_required_action=_clip(kev.entry.get("requiredAction")),
            kev_ransomware_use=_clip(kev.entry.get("knownRansomwareCampaignUse")),
        )
    return {k: v for k, v in values.items() if v is not None}


def _kev_facts(cve_id: str, home: Path | None, facts: Facts) -> None:
    facts.values.update(_kev_values(get_kev(cve_id, home=home)))


def _epss_values(epss: Any) -> dict[str, Any]:
    """The EPSS group one lookup result gives, or ``{}`` when it may say nothing."""
    if epss.state != SCORED or epss.dataset.stale is not False or epss.epss is None or epss.percentile is None:
        return {}  # the group is written whole: a score without its percentile would leave a mixed observation
    day = _day(epss.score_date)
    if day is None:
        return {}  # an undated score cannot be compared with the node's, so it is not written
    return {"epss_score": epss.epss, "epss_percentile": epss.percentile, "epss_date": day}


def _epss_facts(cve_id: str, home: Path | None, facts: Facts) -> None:
    facts.values.update(_epss_values(get_epss(cve_id, home=home)))


def _alias_facts(aliases: Sequence[str], cve_ids: Sequence[str], home: Path | None, facts: Facts) -> None:
    """What a node keyed by a non-CVE id takes from the ids it aliases (``req-vuln-mosaic-alias-1``, ``-2``).

    ``aliases`` is written as given. KEV and EPSS are looked up for each CVE alias under the rules a CVE node's own
    are: a dataset never read, never checked or past its limit says nothing, so ``kev`` is never false by default.
    KEV: listed when any alias is, with the details of the alias listed earliest (the lower id breaks a tie); not
    listed only when the catalog was read and lists none of them. EPSS: the highest-scoring alias's group (the
    lower id breaks a tie). Nothing else of an alias is taken."""
    listed = [a for a in dict.fromkeys(aliases) if isinstance(a, str) and a.strip()]
    if listed:
        facts.values[ALIASES] = listed
    cve_ids = tuple(dict.fromkeys(cve_ids))  # an advisory may list one CVE twice; it is one candidate
    kev = [(cve_id, values) for cve_id in cve_ids if (values := _kev_values(get_kev(cve_id, home=home)))]
    if kev:
        named = [(values.get("kev_added") or "9999-99-99", cve_id, values) for cve_id, values in kev if values["kev"]]
        facts.values.update(min(named)[2] if named else kev[0][1])
    epss = [(-values["epss_score"], cve_id, values) for cve_id in cve_ids if (values := _epss_values(get_epss(cve_id, home=home)))]
    if epss:
        facts.values.update(min(epss)[2])


def _advisory_facts(ghsa_id: str, home: Path | None, facts: Facts) -> ParsedAdvisory | None:
    """The held advisory's own facts; returns it, or None when it is not held or is withdrawn."""
    result = get_ghsa(ghsa_id, home=home, queue=False)
    advisory: ParsedAdvisory | None = result.advisory
    if result.state != FOUND or advisory is None:
        return None  # not held, or withdrawn: a withdrawn advisory is not presented as live
    values: dict[str, Any] = {
        "title": _clip(advisory.summary),
        "description": _clip(advisory.details),
        "published_at": _clip(advisory.published),
        "record_updated_at": _clip(advisory.modified),
        "record_url": f"https://github.com/advisories/{ghsa_id}",
        "cwes": list(advisory.cwe_ids) or None,  # an advisory naming no CWE writes no list (VM-24)
    }
    values.update(_score(advisory.best_cvss, "GitHub advisory"))
    facts.values.update({k: v for k, v in values.items() if v is not None})
    return advisory


MALWARE_CWE = "CWE-506"  # Embedded Malicious Code: OSV's MAL- records carry no CWE; this is our mapping for the kind


def _osv_facts(osv_id: str, home: Path | None, facts: Facts) -> ParsedAdvisory | None:
    """The held OSV record's own facts; returns it, or None when it is not held or is withdrawn.

    A ``MAL-`` record with no CWE is given CWE-506, our mapping for the kind. A ``GO-`` record with none is given
    none: it is a vulnerability, not a malicious package (``req-vuln-mosaic-alias-3``)."""
    result = get_osv(osv_id, home=home)
    advisory = result.advisory
    if result.state != FOUND or advisory is None:
        return None  # not held, or withdrawn: a withdrawn advisory is not presented as live
    malware = bool(MAL_ID_RE.fullmatch(osv_id))
    values: dict[str, Any] = {
        "title": _clip(advisory.summary),
        "description": _clip(advisory.details),
        "published_at": _clip(advisory.published),
        "record_updated_at": _clip(advisory.modified),
        "record_url": f"https://osv.dev/vulnerability/{osv_id}" if malware else f"https://pkg.go.dev/vuln/{osv_id}",
        "cwes": (list(advisory.cwe_ids) or [MALWARE_CWE]) if malware else (list(advisory.cwe_ids) or None),
    }
    facts.values.update({k: v for k, v in values.items() if v is not None})
    return advisory


def alias_cves(vuln_id: str, home: Path | None = None, *, advisories: Any = None) -> tuple[str, ...]:
    """The CVE ids ``vuln_id`` aliases, by what is held; ``()`` for a CVE id, a ``MAL-`` id, or anything unresolved.

    The grid writer asks this for a page of nodes before their facts, so the EPSS scores of the aliases are read in
    the page's one pass of the scores file. ``advisories`` is the run's ``advisory_index.AdvisoryIndex``."""
    if GHSA_ID_RE.fullmatch(vuln_id):
        result = get_ghsa(vuln_id, home=home, queue=False)
        return result.advisory.cve_ids if result.state == FOUND and result.advisory is not None else ()
    if GO_ID_RE.fullmatch(vuln_id):
        found = get_osv(vuln_id, home=home)
        return found.advisory.cve_ids if found.state == FOUND and found.advisory is not None else ()
    if ALAS_ID_RE.fullmatch(vuln_id) and advisories is not None:
        return tuple(advisories.cves(vuln_id))
    return ()


def facts_for(
    vuln_id: str, home: Path | None = None, *, precedence: Sequence[str], csaf: CsafCvss | None = None, advisories: Any = None
) -> Facts:
    """Everything the local datasets hold about ``vuln_id`` that a node could carry. Reads, never writes.

    ``precedence`` is the run configuration's ``cvss_source_precedence``, required: nothing defaults it (`-13`).
    ``csaf`` reads the publishers it ranks as ``CSAF:<namespace>`` (``csaf_cvss.open_csaf_cvss``); required when it
    ranks one. ``advisories`` is the run's ``advisory_index.AdvisoryIndex``, which resolves a distribution advisory
    id to its CVEs; without one such an id is unresolved."""
    facts = Facts()
    if CVE_ID_RE.fullmatch(vuln_id):
        parsed = _cve_facts(vuln_id, home, facts)
        _nvd_cwe_facts(vuln_id, home, facts)
        _cvss_facts(vuln_id, home, parsed, precedence, facts, csaf)
        _kev_facts(vuln_id, home, facts)
        _epss_facts(vuln_id, home, facts)
    elif GHSA_ID_RE.fullmatch(vuln_id):
        advisory = _advisory_facts(vuln_id, home, facts)
        if advisory is not None:
            _alias_facts(advisory.aliases, advisory.cve_ids, home, facts)
    elif MAL_ID_RE.fullmatch(vuln_id):
        _osv_facts(vuln_id, home, facts)
    elif GO_ID_RE.fullmatch(vuln_id):
        record = _osv_facts(vuln_id, home, facts)
        if record is None:
            facts.unresolved = True
        else:
            _alias_facts(record.aliases, record.cve_ids, home, facts)
    elif ALAS_ID_RE.fullmatch(vuln_id):
        cve_ids = tuple(advisories.cves(vuln_id)) if advisories is not None else ()
        own = advisories.record(vuln_id) if advisories is not None else None
        if own is not None:
            # The advisory's own document (req-vuln-mosaic-alias-6): its description, dates and address. No title:
            # the document's is only the id again. No CWE of its own and no CVSS: the document carries none.
            values = {
                "description": _clip(own.description), "published_at": own.published,
                "record_updated_at": own.updated, "record_url": _clip(own.url),
            }  # fmt: skip
            facts.values.update({k: v for k, v in values.items() if v is not None})
        if cve_ids:
            _alias_facts(cve_ids, cve_ids, home, facts)
        elif own is None:
            facts.unresolved = True
        if cve_ids or own is not None:
            # Resolved: the CWEs of its CVEs, marked inherited (alias-7). An empty list is offered too: it is what
            # clears a list this plugin wrote earlier (``_cwe_patch``); it is never written as a list.
            facts.values[CWES] = _inherited_cwes(cve_ids, home)
            facts.values[CWES_SOURCE] = INHERITED
    return facts


def _newer(ours: object, theirs: object) -> bool:
    """True when ``ours`` sorts after ``theirs``. Versions and ISO dates compare as strings; either missing is False."""
    return isinstance(ours, str) and isinstance(theirs, str) and ours > theirs


def _newer_version(ours: object, theirs: object) -> bool:
    """True when dotted-integer version ``ours`` is above ``theirs``, compared as the KEV refresh compares them.

    A version that is not dotted integers is never newer: it cannot be ordered, so it moves nothing."""
    try:
        return version_tuple(str(ours)) > version_tuple(str(theirs))
    except (ValueError, TypeError):
        return False


def _group_may_move(
    current: Mapping[str, Any], group: tuple[str, ...], stamp: str, ours: object, newer: Callable[[object, object], bool] = _newer
) -> bool:
    """A KEV or EPSS group is written when the node has none of it, or when ours is stamped newer than theirs.

    A node with part of a group but no stamp is another writer's and is left, and a node stamped newer than
    our dataset is never moved back, whatever else it lacks."""
    theirs = current.get(stamp)
    if theirs is not None:
        return newer(ours, theirs)
    return all(current.get(name) is None for name in group)


def _cvss_overwrite(current: Mapping[str, Any], facts: Mapping[str, Any], overwrite_sources: Collection[str]) -> dict[str, Any]:
    """Our whole CVSS group over a held one whose source is listed, when they differ; else nothing.

    The match is exact and case-sensitive (`req-vuln-mosaic-enrich-8`). Ours must be whole, vector included, the
    same test a fill applies (`-2`), so the written group is always one observation.
    """
    held = current.get("cvss_source")
    if not isinstance(held, str) or held not in overwrite_sources:
        return {}
    if any(facts.get(name) is None for name in CVSS_GROUP):
        return {}  # no whole metric of ours: the held one stays (`-9`)
    ours = {name: facts[name] for name in CVSS_GROUP}
    return ours if any(not _same(current.get(name), value) for name, value in ours.items()) else {}


def _same(held: object, ours: object) -> bool:
    """Equal as the grid holds it: a number read back through Gryphon is text (``"8.1"``), ours is a float.

    ``req-vuln-mosaic-enrich-11``: without this, every listed node with an identical score was planned as a patch."""
    if isinstance(ours, float) and isinstance(held, str):
        try:
            return float(held) == ours
        except ValueError:
            return False
    return held == ours


def _grown_aliases(held: object, ours: object) -> list[str] | None:
    """The alias list to write, or None for no change (``req-vuln-mosaic-alias-1``).

    A node with none takes ours as listed. A node with a list keeps every id it has, in its order, and gains the ids
    of ours it lacks: an advisory is often published before its CVE is assigned, and another producer's alias is not
    ours to drop. A held value that is not a list of strings is left alone: it cannot be merged safely."""
    if not isinstance(ours, list) or not ours:
        return None
    if held is None:
        return list(ours)
    if isinstance(held, str):
        try:
            held = json.loads(held)  # a list read back through Gryphon may be its JSON text
        except ValueError:
            return None
    if not isinstance(held, list) or not all(isinstance(item, str) for item in held):
        return None
    missing = [item for item in ours if item not in held]
    return [*held, *missing] if missing else None


def _no_cwe(held: object) -> bool:
    """True for a held ``cwes`` that names no CWE: an empty list, or its JSON text as Gryphon may hand it back.

    Such a list is unobserved, not an observation that the vulnerability has no weakness: no source this plugin
    reads says that, and one written before a source had the CWE would otherwise block it for good (VM-24)."""
    if isinstance(held, str):
        try:
            held = json.loads(held)
        except ValueError:
            return False
    return isinstance(held, list) and not held


def _cwe_list(held: object) -> object:
    """A held ``cwes`` as a list when it is one, or its JSON text as Gryphon may hand it back; else as it is."""
    if isinstance(held, str):
        try:
            return json.loads(held)
        except ValueError:
            return held
    return held


def _cwe_patch(current: Mapping[str, Any], facts: Mapping[str, Any]) -> dict[str, Any]:
    """What to write to ``cwes`` and ``cwes_source``; empty for nothing.

    A record's own list (``facts`` carry no source) only fills: it is written when the node has no list, or an
    empty one (VM-24), and the source is left as it is. An inherited list (``alias-7``) is written with its mark
    under the same fill test when the node's source is null. Where the node's source is already exactly
    ``inherited`` the list is this plugin's: it is rewritten when it differs, and both fields are cleared when
    the CVEs name no CWE. A list whose source is anything else is another writer's and is never touched. An empty
    list is never written, whichever source offered it."""
    ours, held = facts.get(CWES), current.get(CWES)
    unfilled = held is None or _no_cwe(held)
    if facts.get(CWES_SOURCE) != INHERITED:
        return {CWES: ours} if ours and unfilled else {}
    if current.get(CWES_SOURCE) == INHERITED:
        if not ours:
            return {CWES: None, CWES_SOURCE: None}
        return {} if _cwe_list(held) == ours else {CWES: ours}
    if current.get(CWES_SOURCE) is None and ours and unfilled:
        return {CWES: ours, CWES_SOURCE: INHERITED}
    return {}


def plan_patch(
    current: Mapping[str, Any], facts: Mapping[str, Any], *, overwrite_sources: Collection[str] = ()
) -> dict[str, Any]:
    """The fields to write onto a node whose present values are ``current``; empty when there is nothing to add.

    ``overwrite_sources`` are the ``cvss_source`` values whose CVSS group ours may replace; empty keeps fill-only.
    """
    patch: dict[str, Any] = {}
    for name in FIELDS:
        if name in _GROUPED or name not in facts or facts[name] is None:
            continue
        if current.get(name) is None:
            patch[name] = facts[name]
    patch.update(_cwe_patch(current, facts))
    if all(name in facts for name in CVSS_GROUP) and all(current.get(name) is None for name in CVSS_GROUP):
        patch.update({name: facts[name] for name in CVSS_GROUP if name in facts})
    else:
        patch.update(_cvss_overwrite(current, facts, overwrite_sources))
    grown = _grown_aliases(current.get(ALIASES), facts.get(ALIASES))
    if grown is not None:
        patch[ALIASES] = grown
    if "kev" in facts and _group_may_move(current, KEV_GROUP, "kev_catalog_version", facts.get("kev_catalog_version"), _newer_version):
        group = {name: facts[name] for name in KEV_GROUP if name in facts}
        # The group is one observation of one catalog: a detail this catalog does not carry (a delisting,
        # or a listing without a due date) is cleared, never left from an earlier catalog's entry.
        group.update({name: None for name in KEV_GROUP if name != "kev" and name not in group and current.get(name) is not None})
        if any(current.get(name) != value for name, value in group.items()):
            patch.update(group)
    if all(name in facts for name in EPSS_GROUP) and _group_may_move(current, EPSS_GROUP, "epss_date", facts.get("epss_date")):
        group = {name: facts[name] for name in EPSS_GROUP if name in facts}
        if any(current.get(name) != value for name, value in group.items()):
            patch.update(group)
    return patch


def precedence_conflicts(precedence: Sequence[str], overwrite_sources: Collection[str]) -> list[tuple[str, str]]:
    """Every pair ``(higher, lower)`` the precedence ranks where ``lower`` is not in ``cvss_overwrite_sources``.

    Ranking X over Y promises that X replaces a held Y group; the overwrite list is what permits a replacement
    (`-8`), so without Y in it the ranking would silently not apply (`req-vuln-mosaic-enrich-14`). Empty: agree."""
    return [
        (higher, lower)
        for i, higher in enumerate(precedence)
        for lower in precedence[i + 1 :]
        if lower not in overwrite_sources
    ]
