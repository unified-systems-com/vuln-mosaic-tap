"""TEST ORACLE: the removed ``alas`` source's parser, kept verbatim for the tests only.

Two uses, both in ``test_vuln_mosaic_csaf.py``: the CSAF reader's claims are compared row by row with what this
independent parser reads from Amazon's per-CVE JSON (req-vuln-mosaic-csaf-vex-3), and the claims the removed
source left on a grid are rebuilt so their retirement can be tested (req-vuln-mosaic-csaf-vex-9). Nothing in
the plugin imports it.

Read one Amazon Linux Security Center CVE record (formerly req-vuln-mosaic-alas, now Retired).

The record is the JSON Amazon serves per CVE at ``explore.alas.aws.amazon.com/<CVE>.json``. It carries
Amazon's severity on its own scale, Amazon's CVSS group (``source: AMAZON_LINUX``, beside a copy of NVD's
that is not Amazon's word and is not read here), and one status row per (platform, package, opt-in
repository) with the advisories that fixed it. This module is pure: it turns stored bytes into the
statements and the rating vuln_mosaic writes, and touches no network, store or grid.

Status words (Amazon's FAQ, https://alas.aws.amazon.com/faqs.html, read 2026-12-10) map to OpenVEX's
(George via atc2, Q23b, 2026-12-10): Fixed -> fixed, NotAffected -> not_affected, PendingFix and
NoFixPlanned -> affected. Amazon's own word is kept verbatim in ``status_notes``, and a word Amazon adds
later is kept verbatim as the status, never dropped or guessed. ``justification`` stays null: Amazon's
NotAffected covers a package not shipped, a fix landed before first release and code disabled at build
time, and does not say which.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from tap_plugin.vuln_mosaic.ids import validate_cve_id
from tap_plugin.vuln_mosaic.integrity import MAX_RECORD_BYTES, IntegrityError

#: The record JSON's own host, the only one the source fetches from.
HOST = "explore.alas.aws.amazon.com"
#: The issuer's name, as vuln_mosaic writes it on the rating and as the statements' author.
ISSUER = "Amazon Linux"
#: Where Amazon defines its severity scale and its status words.
SCALE = "https://alas.aws.amazon.com/faqs.html"
#: The CVSS ``source`` Amazon gives its own score; the record also copies NVD's, which is not Amazon's word.
AMAZON_SCORE_SOURCE = "AMAZON_LINUX"
#: The repository a row with no opt-in repository ships from. Amazon's record leaves it null; the platform
#: names on the advisory pages call it "Core" ("Amazon Linux 2 - Core") and the AL2023 user guide names
#: the repository ``core``. Stated here so an empty value never stands for it (req-vuln-mosaic-alas-6).
CORE_REPOSITORY = "core"
#: The package-URL type of every Amazon Linux package.
ECOSYSTEM = "rpm"

STATUS_MAP = {
    "Fixed": "fixed",
    "NotAffected": "not_affected",
    "PendingFix": "affected",
    "NoFixPlanned": "affected",
}
#: Amazon's FAQ wording for NotAffected, kept as the statement's impact statement.
NOT_AFFECTED_MEANING = (
    "Amazon Linux has not shipped the package affected by the security issue on this platform "
    "(including a fix landed before first release, or vulnerable code disabled at build time)."
)
PENDING_FIX_ACTION = "Amazon Linux: a fix will be published in an upcoming repository push."


@dataclass(frozen=True)
class Statement:
    """One status row: Amazon's claim about one package stream."""

    cve_id: str
    platform: str
    repository: str
    package: str
    vendor_status: str
    status: str
    advisories: tuple[str, ...]
    stated_at: str | None

    @property
    def source_key(self) -> str:
        """The claim itself, status included (req-compliance-core-vex-statement-11): a status change is a new claim."""
        return json.dumps(["alas", self.cve_id, self.platform, self.repository, self.package, self.vendor_status])

    @property
    def stream_key(self) -> dict[str, str]:
        return {"ecosystem": ECOSYSTEM, "distro": self.platform, "repository": self.repository, "name": self.package}

    @property
    def locator(self) -> str:
        """The stream as Amazon's record names it: platform, opt-in repository (or core) and package."""
        return f"{self.platform}/{self.repository}/{self.package}"


@dataclass(frozen=True)
class Rating:
    cve_id: str
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    cvss_version: str | None


@dataclass(frozen=True)
class AlasRecord:
    cve_id: str
    modified: str | None
    evaluation: str | None
    rating: Rating | None
    statements: tuple[Statement, ...]


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _score(value: Any) -> float | None:
    """A CVSS base score, which Amazon serves as a string ("6.5"); anything that is not 0..10 is None."""
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        return None
    try:
        score = float(value)
    except ValueError:
        return None
    return score if 0.0 <= score <= 10.0 else None


def _cvss(scores: Any) -> tuple[float | None, str | None, str | None]:
    """Amazon's own CVSS group, newest CVSS version first; NVD's copy is ignored."""
    best: tuple[float | None, str | None, str | None] = (None, None, None)
    for entry in scores if isinstance(scores, list) else []:
        if not isinstance(entry, dict) or entry.get("source") != AMAZON_SCORE_SOURCE:
            continue
        vector = _text(entry.get("vector"))
        score = _score(entry.get("score"))
        if score is None or vector is None:
            continue
        version = vector.split("/", 1)[0].removeprefix("CVSS:") if vector.startswith("CVSS:") else None
        if best[2] is None or (version or "") > (best[2] or ""):
            best = (score, vector, version)
    return best


def check_alas_record(raw: bytes, expected_id: str) -> dict[str, Any]:
    """The record's shape: a JSON object naming the CVE asked for, with a list of status rows."""
    if len(raw) > MAX_RECORD_BYTES:
        raise IntegrityError(f"record larger than {MAX_RECORD_BYTES} bytes")
    try:
        record = json.loads(raw)
    except ValueError as exc:
        raise IntegrityError(f"not valid JSON: {exc}") from None
    if not isinstance(record, dict):
        raise IntegrityError("record is not a JSON object")
    if record.get("cve_id") != expected_id:
        raise IntegrityError(f"record names {record.get('cve_id')!r}, not {expected_id}")
    if not isinstance(record.get("affected_packages"), list):
        raise IntegrityError("record has no affected_packages list")
    # Every row must be whole: a row skipped while the record is stored would read as Amazon withdrawing that
    # claim, so one malformed row quarantines the whole record and the held one stays (review round 2).
    for i, row in enumerate(record["affected_packages"]):
        if not isinstance(row, dict):
            raise IntegrityError(f"affected_packages[{i}] is not an object")
        for name in ("platform", "name", "status"):
            if _text(row.get(name)) is None:
                raise IntegrityError(f"affected_packages[{i}] has no {name}")
        if row.get("opt_in_repo") is not None and _text(row.get("opt_in_repo")) is None:
            raise IntegrityError(f"affected_packages[{i}] has an opt_in_repo that is not a name")
        advisories = row.get("advisories")
        if advisories is not None and not (
            isinstance(advisories, list) and all(isinstance(a, dict) and _text(a.get("id")) for a in advisories)
        ):
            raise IntegrityError(f"affected_packages[{i}] has advisories without ids")
    return record


def parse_record(raw: bytes, expected_id: str) -> AlasRecord:
    """Statements and rating from one stored record; a record with any malformed row is refused whole."""
    validate_cve_id(expected_id)
    record = check_alas_record(raw, expected_id)
    statements: dict[str, Statement] = {}
    for row in record["affected_packages"]:
        platform, package, word = str(row["platform"]), str(row["name"]), str(row["status"])
        advisories = list(row.get("advisories") or [])
        dates = sorted(d for a in advisories if (d := _text(a.get("release_date"))))
        statement = Statement(
            cve_id=expected_id,
            platform=platform,
            repository=_text(row.get("opt_in_repo")) or CORE_REPOSITORY,
            package=package,
            vendor_status=word,
            status=STATUS_MAP.get(word, word),
            advisories=tuple(a["id"] for a in advisories),
            stated_at=dates[0] if dates else None,
        )
        statements.setdefault(statement.source_key, statement)  # a repeated row is one claim
    severity = _text(record.get("severity"))
    score, vector, version = _cvss(record.get("scores"))
    rating = Rating(expected_id, severity, score, vector, version) if severity else None
    return AlasRecord(
        cve_id=expected_id,
        modified=_text(record.get("modified_date")),
        evaluation=_text(record.get("evaluation")),
        rating=rating,
        statements=tuple(statements.values()),
    )
