"""CVE id validation: the one place untrusted text becomes a key (req-vuln-mosaic-lookup)."""

from __future__ import annotations

import re

CVE_ID_PATTERN = r"^CVE-[0-9]{4}-[0-9]{4,}$"
CVE_ID_RE = re.compile(CVE_ID_PATTERN)


def validate_cve_id(value: object) -> str:
    """Return ``value`` if it is a well-formed CVE id, else raise ``ValueError``.

    ``fullmatch`` on a ``str`` only: a bytes value, a trailing newline or a lookalike
    never passes, and the result is safe to place in a path or a command argument.
    """
    if not isinstance(value, str) or not CVE_ID_RE.fullmatch(value):
        raise ValueError("not a CVE id")
    return value


GHSA_ID_PATTERN = r"^GHSA(-[2-9cfghjmpqrvwx]{4}){3}$"
GHSA_ID_RE = re.compile(GHSA_ID_PATTERN)


def validate_ghsa_id(value: object) -> str:
    """Return ``value`` if it is a well-formed GitHub advisory id, else raise ``ValueError``."""
    if not isinstance(value, str) or not GHSA_ID_RE.fullmatch(value):
        raise ValueError("not a GHSA id")
    return value


# OSV's id for a malicious package (OpenSSF malicious-packages), e.g. MAL-2023-1234. Only this prefix of
# the OSV id space is accepted: other OSV ids (PYSEC-, RUSTSEC-, ...) are not what a grid vulnerability
# node is keyed by here.
MAL_ID_PATTERN = r"^MAL-[0-9]{4}-[0-9]{1,9}$"
MAL_ID_RE = re.compile(MAL_ID_PATTERN)


def validate_mal_id(value: object) -> str:
    """Return ``value`` if it is a well-formed OSV malicious-package id, else raise ``ValueError``."""
    if not isinstance(value, str) or not MAL_ID_RE.fullmatch(value):
        raise ValueError("not a MAL id")
    return value


# The Go vulnerability database's id, e.g. GO-2024-2687: held in OSV's Go ecosystem zip, one member per id.
GO_ID_PATTERN = r"^GO-[0-9]{4}-[0-9]{1,9}$"
GO_ID_RE = re.compile(GO_ID_PATTERN)

# An Amazon Linux advisory id as Amazon writes it: ALAS-2024-1234, ALAS2-2026-3122, ALAS2023-2026-123, and the
# extras forms such as ALAS2KERNEL-5.10-2026-123. Capitals, digits and dots between hyphens, a year, a number.
# Other distributions' advisory ids are not accepted: no held source names them (req-vuln-mosaic-alias-4).
ALAS_ID_PATTERN = r"^(?=.{1,80}$)ALAS[0-9A-Z.]{0,32}(-[0-9A-Z.]{1,32}){0,3}-[0-9]{4}-[0-9]{1,6}$"
ALAS_ID_RE = re.compile(ALAS_ID_PATTERN)


def validate_osv_id(value: object) -> str:
    """Return ``value`` if it is an id read from the held OSV zips (``MAL-`` or ``GO-``), else raise ``ValueError``."""
    if isinstance(value, str) and (MAL_ID_RE.fullmatch(value) or GO_ID_RE.fullmatch(value)):
        return value
    raise ValueError("not a MAL or GO id")


def validate_grid_id(value: object) -> str:
    """An id a grid vulnerability node may be keyed by and this plugin reads: everything ``validate_vuln_id``
    takes, a Go vulnerability database id, or an Amazon Linux advisory id. Anything else raises ``ValueError``.

    Wider than ``validate_vuln_id`` on purpose: the two added families are resolved from datasets already held
    (req-vuln-mosaic-alias), never fetched per id, so the wanted files and the ``want`` command do not take them."""
    if isinstance(value, str) and (GO_ID_RE.fullmatch(value) or ALAS_ID_RE.fullmatch(value)):
        return value
    try:
        return validate_vuln_id(value)
    except ValueError:
        raise ValueError("not a CVE, GHSA, MAL, GO or ALAS id") from None


def validate_vuln_id(value: object) -> str:
    """A CVE id, a GHSA id or an OSV malicious-package id; anything else raises ``ValueError``."""
    if isinstance(value, str) and (CVE_ID_RE.fullmatch(value) or GHSA_ID_RE.fullmatch(value) or MAL_ID_RE.fullmatch(value)):
        return value
    raise ValueError("not a CVE, GHSA or MAL id")


def id_kind(value: str) -> str | None:
    """``cve``, ``ghsa``, ``osv`` or ``advisory`` for a well-formed id, else ``None``. ``osv`` ids (``MAL-``,
    ``GO-``) have no wanted table: OSV is held as whole ecosystem zips, so nothing is fetched per id. Nor have
    ``advisory`` ids (``ALAS…``): they are resolved from the held CSAF documents."""
    if CVE_ID_RE.fullmatch(value):
        return "cve"
    if GHSA_ID_RE.fullmatch(value):
        return "ghsa"
    if MAL_ID_RE.fullmatch(value) or GO_ID_RE.fullmatch(value):
        return "osv"
    if ALAS_ID_RE.fullmatch(value):
        return "advisory"
    return None


def record_path(cve_id: str) -> str:
    """The repository path of an id's record in cvelistV5: ``cves/<year>/<n>xxx/<id>.json``."""
    validate_cve_id(cve_id)
    _, year, number = cve_id.split("-")
    return f"cves/{year}/{int(number) // 1000}xxx/{cve_id}.json"


_PATH_RE = re.compile(r"^cves/[0-9]{4}/[0-9]+xxx/(CVE-[0-9]{4}-[0-9]{4,})\.json$")


def id_from_record_path(path: str) -> str | None:
    """The CVE id a cvelistV5 path names, or ``None`` for anything not a record path."""
    match = _PATH_RE.fullmatch(path)
    return match.group(1) if match else None


_ADVISORY_PATH_RE = re.compile(
    r"^advisories/(github-reviewed|unreviewed)/[0-9]{4}/[0-9]{2}/(GHSA(?:-[2-9cfghjmpqrvwx]{4}){3})/\2\.json$"
)


def id_from_advisory_path(path: str) -> str | None:
    """The GHSA id an advisory-database path names, or ``None`` for anything else.

    The year and month directories come from the advisory's publication date, which the id does not
    carry, so a path cannot be derived from an id: it is found by listing the tree (req-vuln-mosaic-ghsa-1).
    """
    match = _ADVISORY_PATH_RE.fullmatch(path)
    return match.group(2) if match else None


def is_reviewed_path(path: str) -> bool:
    return path.startswith("advisories/github-reviewed/")
