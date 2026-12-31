"""Parse a stored CVE Record v5 into the facts consumers want (req-vuln-mosaic-records).

Standard library only (req-vuln-mosaic-records-4). Parsing happens at read time over the stored
record; nothing here changes what is kept. ``None`` is unobserved (the container or field is
not in the record); an empty list is observed-empty.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

CISA_ADP = "CISA-ADP"
# Newest first: within one container the most recent scoring version is preferred as primary.
_CVSS_KEYS = (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0"))


@dataclass(frozen=True)
class CvssMetric:
    container: str
    version: str
    base_score: float | None
    severity: str | None
    vector: str | None
    primary: bool = False


@dataclass(frozen=True)
class Ssvc:
    exploitation: str | None
    automatable: str | None
    technical_impact: str | None
    version: str | None
    timestamp: str | None


@dataclass(frozen=True)
class CnaRating:
    """A CNA's own rating of its CVE: an "other" metric in the CNA container that is not SSVC (req-vuln-mosaic-ratings).

    ``rating`` is the issuer's word exactly as published, from ``content.text`` or, in the second shape seen,
    ``content.other``; ``scale`` is the metric's ``type`` as published (often the URL of the CNA's policy)."""

    org_id: str
    issuer: str
    rating: str
    scale: str | None


@dataclass(frozen=True)
class Reference:
    url: str
    tags: tuple[str, ...]  # e.g. vendor-advisory, patch, exploit, mailing-list; empty when the record gives none


@dataclass(frozen=True)
class AffectedVersion:
    version: str | None
    status: str | None
    less_than: str | None
    less_than_or_equal: str | None
    version_type: str | None
    changes: tuple[tuple[str | None, str | None], ...]  # (at, status) transitions inside the range


@dataclass(frozen=True)
class AffectedProduct:
    vendor: str | None
    product: str | None
    package_name: str | None
    default_status: str | None
    cpes: tuple[str, ...]
    versions: tuple[AffectedVersion, ...]
    # Versions where the record itself says an affected range ends: a "changes" transition to
    # unaffected, or the "lessThan" bound of an affected range (the first version not affected) unless
    # another affected range of the same product starts at exactly that version. This is the record's
    # own bounds, not a remediation guarantee: versions are not compared, so a bound may still sit inside
    # a different range the record words differently. Order of appearance, duplicates removed; empty
    # means the record names none.
    fixed_versions: tuple[str, ...]
    # Versions the record lists with status "unaffected". Not claimed to be fixes: such a version can
    # predate the vulnerable range.
    unaffected_versions: tuple[str, ...]


@dataclass(frozen=True)
class ParsedRecord:
    cve_id: str | None
    state: str | None
    date_published: str | None
    date_updated: str | None
    cvss: tuple[CvssMetric, ...] | None
    cwes: tuple[str, ...] | None
    ssvc: Ssvc | None
    affected: tuple[dict[str, Any], ...] | None
    references: tuple[str, ...] | None
    reference_details: tuple[Reference, ...] | None
    affected_products: tuple[AffectedProduct, ...] | None
    # The CNA's own non-CVSS ratings; None when the record has no CNA container or the CNA names no orgId.
    cna_ratings: tuple[CnaRating, ...] | None = None


def _as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _adp_containers(record: dict[str, Any]) -> list[dict[str, Any]]:
    adp = _as_dict(record.get("containers")).get("adp")
    return [c for c in adp if isinstance(c, dict)] if isinstance(adp, list) else []


def _cisa_adp(record: dict[str, Any]) -> dict[str, Any] | None:
    for container in _adp_containers(record):
        if _as_dict(container.get("providerMetadata")).get("shortName") == CISA_ADP:
            return container
    return None


def _cvss_from(container: dict[str, Any] | None, name: str) -> list[CvssMetric] | None:
    if container is None:
        return None
    metrics = container.get("metrics")
    if not isinstance(metrics, list):
        return None
    found: list[CvssMetric] = []
    for entry in metrics:
        if not isinstance(entry, dict):
            continue
        for key, version in _CVSS_KEYS:
            block = entry.get(key)
            if isinstance(block, dict):
                found.append(
                    CvssMetric(
                        container=name,
                        version=str(block.get("version", version)),
                        base_score=block.get("baseScore"),
                        severity=block.get("baseSeverity"),
                        vector=block.get("vectorString"),
                    )
                )
    return found


def _cwes_from(container: dict[str, Any] | None) -> list[str] | None:
    if container is None:
        return None
    problem_types = container.get("problemTypes")
    if not isinstance(problem_types, list):
        return None
    cwes: list[str] = []
    for problem in problem_types:
        for description in _as_dict(problem).get("descriptions", []) or []:
            cwe = _as_dict(description).get("cweId")
            if isinstance(cwe, str) and cwe not in cwes:
                cwes.append(cwe)
    return cwes


def _ssvc(container: dict[str, Any] | None) -> Ssvc | None:
    if container is None:
        return None
    for metric in container.get("metrics", []) or []:
        other = _as_dict(_as_dict(metric).get("other"))
        if other.get("type") != "ssvc":
            continue
        content = _as_dict(other.get("content"))
        points: dict[str, str] = {}
        for option in content.get("options", []) or []:
            if isinstance(option, dict):
                for key, value in option.items():
                    if isinstance(value, str):
                        points[key] = value
        return Ssvc(
            exploitation=points.get("Exploitation"),
            automatable=points.get("Automatable"),
            technical_impact=points.get("Technical Impact"),
            version=content.get("version"),
            timestamp=content.get("timestamp"),
        )
    return None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _cna_ratings(cna: dict[str, Any] | None) -> tuple[CnaRating, ...] | None:
    """Every non-SSVC "other" metric of the CNA container that carries a rating word, verbatim, in order.

    Two published shapes: ``{"type": <policy URL>, "content": {"text": "Moderate"}}`` and
    ``{"type": "unknown", "content": {"other": "<rating>"}}``. A metric with neither word is not a rating."""
    if cna is None:
        return None
    meta = _as_dict(cna.get("providerMetadata"))
    org_id, issuer = _text(meta.get("orgId")), _text(meta.get("shortName"))
    if not org_id or not org_id.strip():
        return None  # no stable issuer id to key the rating on
    found: list[CnaRating] = []
    for metric in cna.get("metrics", []) or []:
        other = _as_dict(_as_dict(metric).get("other"))
        kind = other.get("type")
        if not other or kind == "ssvc":
            continue
        content = _as_dict(other.get("content"))
        word = next((w for w in (content.get("text"), content.get("other")) if isinstance(w, str) and w.strip()), None)
        if word is None:
            continue
        scale = kind if isinstance(kind, str) and kind.strip() else None
        rating = CnaRating(org_id=org_id, issuer=issuer if issuer and issuer.strip() else org_id, rating=word, scale=scale)
        if rating not in found:
            found.append(rating)
    return tuple(found)


def _wildcardish(bound: str) -> bool:
    # A "lessThan" such as "log4j-core*" names a package, not a version.
    return "*" in bound or bound.lower() in {"unspecified", "n/a"}


def _affected_product(entry: dict[str, Any]) -> AffectedProduct:
    versions: list[AffectedVersion] = []
    fixed: list[str] = []
    unaffected: list[str] = []
    bounds: list[str] = []
    starts = {
        str(v.get("version"))
        for v in entry.get("versions", []) or []
        if isinstance(v, dict) and v.get("status") == "affected" and v.get("version") is not None
    }

    def add(target: list[str], value: object) -> None:
        text = _text(value)
        if text and not _wildcardish(text) and text not in target:
            target.append(text)

    for raw in entry.get("versions", []) or []:
        if not isinstance(raw, dict):
            continue
        changes = tuple(
            (_text(c.get("at")), _text(c.get("status"))) for c in raw.get("changes", []) or [] if isinstance(c, dict)
        )
        versions.append(
            AffectedVersion(
                version=_text(raw.get("version")),
                status=_text(raw.get("status")),
                less_than=_text(raw.get("lessThan")),
                less_than_or_equal=_text(raw.get("lessThanOrEqual")),
                version_type=_text(raw.get("versionType")),
                changes=changes,
            )
        )
        if raw.get("status") == "unaffected":
            add(unaffected, raw.get("version"))
        for at, status in changes:
            if status == "unaffected":
                add(fixed, at)
        if raw.get("status") == "affected":
            add(bounds, raw.get("lessThan"))
    for bound in bounds:
        if bound not in starts:  # a bound that another affected range starts at is not a fix
            add(fixed, bound)
    cpes = entry.get("cpes")
    return AffectedProduct(
        vendor=_text(entry.get("vendor")),
        product=_text(entry.get("product")),
        package_name=_text(entry.get("packageName")),
        default_status=_text(entry.get("defaultStatus")),
        cpes=tuple(c for c in cpes if isinstance(c, str)) if isinstance(cpes, list) else (),
        versions=tuple(versions),
        fixed_versions=tuple(fixed),
        unaffected_versions=tuple(unaffected),
    )


def extract_record(record: dict[str, Any]) -> ParsedRecord:
    meta = _as_dict(record.get("cveMetadata"))
    containers = _as_dict(record.get("containers"))
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else None
    adp = _cisa_adp(record)

    cna_cvss = _cvss_from(cna, "cna")
    adp_cvss = _cvss_from(adp, CISA_ADP)
    cvss: tuple[CvssMetric, ...] | None
    if cna_cvss is None and adp_cvss is None:
        cvss = None
    else:
        combined = [*(cna_cvss or []), *(adp_cvss or [])]
        cvss = tuple(
            CvssMetric(m.container, m.version, m.base_score, m.severity, m.vector, primary=(i == 0))
            for i, m in enumerate(combined)
        )

    cna_cwes, adp_cwes = _cwes_from(cna), _cwes_from(adp)
    if cna_cwes is None and adp_cwes is None:
        cwes = None
    elif cna_cwes:
        cwes = tuple(cna_cwes)
    else:
        cwes = tuple(adp_cwes or [])

    affected = cna.get("affected") if cna else None
    refs = cna.get("references") if cna else None
    return ParsedRecord(
        cve_id=meta.get("cveId"),
        state=meta.get("state"),
        date_published=meta.get("datePublished"),
        date_updated=meta.get("dateUpdated"),
        cvss=cvss,
        cwes=cwes,
        ssvc=_ssvc(adp),
        affected=tuple(a for a in affected if isinstance(a, dict)) if isinstance(affected, list) else None,
        references=(
            tuple(r["url"] for r in refs if isinstance(r, dict) and isinstance(r.get("url"), str))
            if isinstance(refs, list)
            else None
        ),
        reference_details=(
            tuple(
                Reference(r["url"], tuple(t for t in r.get("tags", []) or [] if isinstance(t, str)))
                for r in refs
                if isinstance(r, dict) and isinstance(r.get("url"), str)
            )
            if isinstance(refs, list)
            else None
        ),
        affected_products=(
            tuple(_affected_product(a) for a in affected if isinstance(a, dict)) if isinstance(affected, list) else None
        ),
        cna_ratings=_cna_ratings(cna),
    )


# NVD API 2.0 metric lists, newest first, as for a CVE record's container (req-vuln-mosaic-enrich-12).
_NVD_CVSS_KEYS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))
NVD_PRIMARY = "Primary"  # NVD's own analysis; "Secondary" entries are other scorers' metrics NVD republishes


def nvd_primary_cvss(item: dict[str, Any]) -> CvssMetric | None:
    """NVD's own (``type`` Primary) CVSS metric from an NVD API 2.0 vulnerability object, newest version first.

    ``None`` when NVD has not scored it. The field names are *documented* (NVD API 2.0), not yet observed."""
    metrics = _as_dict(_as_dict(item.get("cve")).get("metrics"))
    for key, version in _NVD_CVSS_KEYS:
        entries = metrics.get(key)
        for entry in entries if isinstance(entries, list) else ():
            if not isinstance(entry, dict) or entry.get("type") != NVD_PRIMARY:
                continue
            data = _as_dict(entry.get("cvssData"))
            score = data.get("baseScore")
            return CvssMetric(
                container="nvd",
                version=str(data.get("version") or version),
                base_score=score if isinstance(score, int | float) and not isinstance(score, bool) else None,
                severity=_text(data.get("baseSeverity") or entry.get("baseSeverity")),
                vector=_text(data.get("vectorString")),
                primary=True,
            )
    return None


_NVD_CWE_RE = re.compile(r"^CWE-[0-9]{1,7}$")
NVD_SECONDARY = "Secondary"


def nvd_cwes(item: dict[str, Any]) -> list[str]:
    """The CWE ids an NVD API 2.0 vulnerability object states, or ``[]`` (``req-vuln-mosaic-nvd-12``).

    ``cve.weaknesses`` is a list of entries, each with a ``source``, a ``type`` (``Primary`` or ``Secondary``) and
    ``description`` values such as ``CWE-362`` (*documented* by NVD and *observed* 2026-12-30). The ``Primary``
    entries' ids are taken; only when they give none are the ``Secondary`` entries' taken. NVD's placeholders
    (``NVD-CWE-Other``, ``NVD-CWE-noinfo``) and anything else not shaped ``CWE-<digits>`` are dropped: they say
    that no specific weakness is assigned, which is not a CWE. Order is NVD's, without repeats."""
    entries = _as_dict(item.get("cve")).get("weaknesses")
    by_type: dict[str, list[str]] = {NVD_PRIMARY: [], NVD_SECONDARY: []}
    for entry in entries if isinstance(entries, list) else ():
        if not isinstance(entry, dict) or entry.get("type") not in by_type:
            continue
        found = by_type[entry["type"]]
        descriptions = entry.get("description")
        for description in descriptions if isinstance(descriptions, list) else ():
            value = description.get("value") if isinstance(description, dict) else None
            if isinstance(value, str) and _NVD_CWE_RE.fullmatch(value) and value not in found:
                found.append(value)
    return by_type[NVD_PRIMARY] or by_type[NVD_SECONDARY]

