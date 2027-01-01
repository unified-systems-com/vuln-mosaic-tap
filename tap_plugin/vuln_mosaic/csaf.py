"""Read a CSAF 2.0 VEX feed: provider metadata, changes.csv and one VEX document (req-vuln-mosaic-csaf-vex).

Pure: it turns fetched bytes into what vuln_mosaic writes, and touches no network, store or grid.

A CSAF publisher names its feed in ``provider-metadata.json`` and lists every document with its last change
time in ``changes.csv`` beside the documents. Each document has a ``.sha512`` beside it, checked before the
document is read (George via atc2, Q36a, 2026-12-11). Its OpenPGP signature is not checked yet: that, and
pinning the signing key, are backlogged (Q33c, Q36b; vuln-mosaic-tap#75), and ``check_integrity`` is where they
go.

Status mapping (design vuln-mosaic-tap#74, George via atc2 Q33a/Q35, 2026-12-11): ``fixed`` -> fixed,
``known_not_affected`` -> not_affected, ``known_affected`` -> affected, ``under_investigation`` ->
under_investigation. The publisher's own status, and for an affected product the remediation category that
tells Amazon's PendingFix (``none_available``) from NoFixPlanned (``no_fix_planned``), is kept in the key and in
``status_notes``. ``justification`` is the document's flag for the product, and null when it gives none, as
Amazon does. The rating is the CVSS only, with no severity word (Q35c).

Product ids become package streams through a per-publisher mapper named in settings, never guessed. The only
one built is Amazon Linux's: the product's ``default_component_of`` relationship names the platform, and the
package's purl names the package and its opt-in repository. A fixed status is listed against versioned binary
packages, and the stream is the source package (``arch=src``) fixed beside them, which on every sample read
matched the package Amazon's per-CVE JSON names (#74). The binary package names the document pairs with that
source, at its version-release, are kept on its statement (#101); no other status lists any binary.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from tap_plugin.vuln_mosaic.ids import ALAS_ID_RE, CVE_ID_RE, validate_cve_id
from tap_plugin.vuln_mosaic.integrity import MAX_RECORD_BYTES, IntegrityError
from tap_plugin.vuln_mosaic.settings import CsafFeed

#: Amazon Linux's CSAF namespace: the only one the ``amazon_linux`` mapper reads.
AMAZON_LINUX_NAMESPACE = "https://alas.aws.amazon.com"
STATUS_MAP = {
    "fixed": "fixed",
    "known_not_affected": "not_affected",
    "known_affected": "affected",
    "under_investigation": "under_investigation",
}
#: The package-URL type and namespace of an Amazon Linux package.
_AMAZON_PURL = "pkg:rpm/amazonlinux/"
ECOSYSTEM = "rpm"
#: A package with no opt-in repository ships from ``core``, stated, never empty: Amazon's advisory pages name it
#: "Core" ("Amazon Linux 2 - Core") and the AL2023 user guide names the repository ``core``.
CORE_REPOSITORY = "core"
CVSS_SCALE = "CVSS v{version} qualitative severity rating (FIRST)"
_INSTANT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_PATH = re.compile(r"^(\d{4})/(cve-\d{4}-\d{4,})\.json$")
_ADVISORY = re.compile(r"/(ALAS[A-Za-z0-9.\-]*)\.html")
_SHA512 = re.compile(r"^([0-9a-fA-F]{128})(\s|$)")


# -- provider metadata and changes.csv ------------------------------------------------------------------------


@dataclass(frozen=True)
class Publisher:
    namespace: str
    name: str


def _json_object(raw: bytes, what: str) -> dict[str, Any]:
    if len(raw) > MAX_RECORD_BYTES:
        raise IntegrityError(f"{what} larger than {MAX_RECORD_BYTES} bytes")
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise IntegrityError(f"{what} is not valid JSON: {exc}") from None
    if not isinstance(data, dict):
        raise IntegrityError(f"{what} is not a JSON object")
    return data


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def check_provider_metadata(raw: bytes, feed: CsafFeed) -> Publisher:
    """The publisher, from metadata that names this feed's URL as canonical and lists its VEX directory."""
    return _closed(_check_provider_metadata, raw, feed)


def _check_provider_metadata(raw: bytes, feed: CsafFeed) -> Publisher:
    data = _json_object(raw, "provider metadata")
    if data.get("canonical_url") != feed.provider_metadata_url:
        raise IntegrityError(f"provider metadata names {data.get('canonical_url')!r} as canonical, not the feed's URL")
    publisher = data.get("publisher")
    namespace = _text(publisher.get("namespace")) if isinstance(publisher, dict) else None
    name = _text(publisher.get("name")) if isinstance(publisher, dict) else None
    if namespace is None or name is None:
        raise IntegrityError("provider metadata has no publisher namespace and name")
    distributions = data.get("distributions")
    listed = (
        [d.get("directory_url") for d in distributions if isinstance(d, dict)]
        if isinstance(distributions, list)
        else []
    )
    if feed.vex_directory_url not in listed:
        raise IntegrityError("provider metadata does not list the feed's VEX directory")
    if feed.advisory_directory_url is not None and feed.advisory_directory_url not in listed:
        raise IntegrityError("provider metadata does not list the feed's advisory directory")
    if feed.product_mapper == "amazon_linux" and (
        namespace != AMAZON_LINUX_NAMESPACE or feed.hosts != {urlsplit(AMAZON_LINUX_NAMESPACE).hostname}
    ):
        # The Amazon Linux mapper writes Amazon Linux's claims, so it reads only Amazon's own feed, on Amazon's own
        # host, never a feed that merely names Amazon's namespace (review round 1).
        raise IntegrityError("the amazon_linux mapper reads only Amazon Linux's own feed on its own host")
    return Publisher(namespace, name)


@dataclass(frozen=True)
class Change:
    path: str
    changed_at: str


def parse_changes(raw: bytes) -> dict[str, Change]:
    """See ``_parse_changes``; any unexpected shape is an IntegrityError."""
    return _closed(_parse_changes, raw)


def _parse_changes(raw: bytes) -> dict[str, Change]:
    """Every listed CVE document: CVE id -> (path, last change). The path comes from here, never from the id:
    Amazon files 6,746 of 39,070 documents under a year that is not the CVE's (#74). One bad row refuses the
    whole file, since a row skipped would read as the publisher having no document for that CVE."""
    if len(raw) > MAX_RECORD_BYTES:
        raise IntegrityError(f"changes.csv larger than {MAX_RECORD_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrityError(f"changes.csv is not UTF-8: {exc}") from None
    out: dict[str, Change] = {}
    for n, row in enumerate(csv.reader(io.StringIO(text)), start=1):
        if not row:
            continue
        if len(row) != 2:
            raise IntegrityError(f"changes.csv row {n} has {len(row)} fields, not 2")
        path, changed_at = row
        match = _PATH.match(path)
        if match is None or not _INSTANT.match(changed_at):
            raise IntegrityError(f"changes.csv row {n} is not a CVE document path and a time")
        cve_id = match.group(2).upper()
        held = out.get(cve_id)
        if held is not None and held.path != path:
            raise IntegrityError(f"changes.csv lists {cve_id} at two paths")
        if held is None or changed_at > held.changed_at:
            out[cve_id] = Change(path, changed_at)
    return out


_ADVISORY_PATH = re.compile(r"^(\d{4})/(alas[a-z0-9.\-]*)\.json$")


def parse_advisory_changes(raw: bytes) -> dict[str, Change]:
    """See ``_parse_advisory_changes``; any unexpected shape is an IntegrityError."""
    return _closed(_parse_advisory_changes, raw)


def _parse_advisory_changes(raw: bytes) -> dict[str, Change]:
    """Every listed advisory document: advisory id -> (path, last change), from the advisory directory's
    ``changes.csv`` (req-vuln-mosaic-alias-6). The publisher names each file by the advisory id in lower case; the
    id is read from that name and the path is kept as listed, never built from an id. One bad row refuses the whole
    file, as for the VEX list."""
    if len(raw) > MAX_RECORD_BYTES:
        raise IntegrityError(f"changes.csv larger than {MAX_RECORD_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IntegrityError(f"changes.csv is not UTF-8: {exc}") from None
    out: dict[str, Change] = {}
    for n, row in enumerate(csv.reader(io.StringIO(text)), start=1):
        if not row:
            continue
        if len(row) != 2:
            raise IntegrityError(f"changes.csv row {n} has {len(row)} fields, not 2")
        path, changed_at = row
        match = _ADVISORY_PATH.match(path)
        advisory_id = match.group(2).upper() if match is not None else ""
        if not ALAS_ID_RE.fullmatch(advisory_id) or not _INSTANT.match(changed_at):
            raise IntegrityError(f"changes.csv row {n} is not an advisory document path and a time")
        held = out.get(advisory_id)
        if held is not None and held.path != path:
            raise IntegrityError(f"changes.csv lists {advisory_id} at two paths")
        if held is None or changed_at > held.changed_at:
            out[advisory_id] = Change(path, changed_at)
    return out


@dataclass(frozen=True)
class AdvisoryRecord:
    """What a publisher's own advisory document says of the advisory (req-vuln-mosaic-alias-6)."""

    advisory_id: str
    cve_ids: tuple[str, ...]  # in the document's order, each once
    description: str | None
    published: str | None
    updated: str | None
    url: str | None


def parse_advisory(raw: bytes, advisory_id: str, publisher: Publisher) -> AdvisoryRecord:
    """See ``_parse_advisory``; any unexpected shape is an IntegrityError."""
    return _closed(_parse_advisory, raw, advisory_id, publisher)


def _parse_advisory(raw: bytes, advisory_id: str, publisher: Publisher) -> AdvisoryRecord:
    """The advisory a CSAF security-advisory document is about: it must be this publisher's, and its tracking id
    must be ``advisory_id``, so a document served at another advisory's path is refused. Its CVE ids are the
    ``cve`` of each vulnerability entry; an entry with none is skipped, one that is not a CVE id refuses the
    document. The description is the document's first description note; the document's title is only the id
    again and is not read. The document carries no CWE and no CVSS."""
    data = _json_object(raw, "advisory document")
    document = data.get("document")
    if not isinstance(document, dict):
        raise IntegrityError("advisory document has no document section")
    if document.get("category") != "csaf_security_advisory":
        raise IntegrityError(f"not a CSAF security advisory: category {document.get('category')!r}")
    issuer = document.get("publisher")
    if not isinstance(issuer, dict) or issuer.get("namespace") != publisher.namespace:
        raise IntegrityError("the advisory document is not this publisher's")
    tracking = document.get("tracking")
    if not isinstance(tracking, dict) or tracking.get("id") != advisory_id:
        raise IntegrityError(f"the advisory document is about {tracking.get('id') if isinstance(tracking, dict) else None!r}, not {advisory_id}")
    vulnerabilities = data.get("vulnerabilities")
    if vulnerabilities is not None and not isinstance(vulnerabilities, list):
        raise IntegrityError("the advisory document's vulnerabilities are not a list")
    cve_ids: list[str] = []
    for entry in vulnerabilities or []:
        if not isinstance(entry, dict):
            raise IntegrityError("the advisory document has a vulnerability that is not an object")
        cve = entry.get("cve")
        if cve is None:
            continue
        if not isinstance(cve, str) or not CVE_ID_RE.fullmatch(cve):
            raise IntegrityError("the advisory document names a vulnerability that is not a CVE id")
        if cve not in cve_ids:
            cve_ids.append(cve)
    description = None
    notes = document.get("notes")
    for note in notes if isinstance(notes, list) else []:
        if isinstance(note, dict) and note.get("category") == "description" and _text(note.get("text")):
            description = note["text"]
            break
    url = None
    references = document.get("references")
    for reference in references if isinstance(references, list) else []:
        if isinstance(reference, dict) and reference.get("category") == "self":
            candidate = _text(reference.get("url"))
            if candidate is not None and candidate.startswith("https://"):
                url = candidate
                break
    return AdvisoryRecord(
        advisory_id, tuple(cve_ids), description, _instant(tracking.get("initial_release_date")),
        _instant(tracking.get("current_release_date")), url,
    )  # fmt: skip


def parse_sha512(raw: bytes) -> str:
    """The digest in a ``.sha512`` file (``<hex>  <name>``), lower-cased."""
    match = _SHA512.match(raw.decode("ascii", "replace").strip())
    if match is None:
        raise IntegrityError("the .sha512 file holds no SHA-512 digest")
    return match.group(1).lower()


def check_integrity(raw: bytes, sha512: bytes) -> None:
    """Every check a document passes before it is read: its SHA-512 today (Q36a). The OpenPGP signature check and
    the key pin go here when built (vuln-mosaic-tap#75). A failure quarantines the document, never withdraws."""
    if hashlib.sha512(raw).hexdigest() != parse_sha512(sha512):
        raise IntegrityError("the document does not match its .sha512")


# -- one VEX document -----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Purl:
    name: str
    version: str | None
    arch: str | None
    repository: str | None


def parse_amazon_purl(purl: Any) -> Purl | None:
    if not isinstance(purl, str) or not purl.startswith(_AMAZON_PURL):
        return None
    rest = urlsplit(purl[len(_AMAZON_PURL) :])
    name, _, version = rest.path.partition("@")
    query = parse_qs(rest.query)

    def one(key: str) -> str | None:
        values = query.get(key) or []
        return values[0] if len(values) == 1 and values[0] else None

    name = unquote(name)
    return Purl(name, unquote(version) or None, one("arch"), one("repository_id")) if name else None


@dataclass(frozen=True)
class Statement:
    """One publisher claim about one package stream."""

    cve_id: str
    namespace: str
    author: str
    platform: str
    repository: str
    package: str
    claim: str  # the publisher's status, with the remediation category for an affected product
    status: str
    justification: str | None
    impact_statement: str | None
    action_statement: str | None
    advisories: tuple[str, ...]
    stated_at: str | None
    revised_at: str | None
    #: A fixed statement: the binary package names the document pairs with this source package (``[]`` when it
    #: pairs none). Any other status: None, because the document pairs no binary with its source (#101).
    binary_packages: tuple[str, ...] | None

    @property
    def source_key(self) -> str:
        """The claim itself, status included (req-compliance-core-vex-statement-11): a changed claim is a new one."""
        return json.dumps(
            ["csaf", self.namespace, self.cve_id, self.platform, self.repository, self.package, self.claim]
        )

    @property
    def stream_key(self) -> dict[str, str]:
        return {"ecosystem": ECOSYSTEM, "distro": self.platform, "repository": self.repository, "name": self.package}

    @property
    def locator(self) -> str:
        return f"{self.platform}/{self.repository}/{self.package}"


@dataclass(frozen=True)
class Rating:
    cve_id: str
    rating: str
    scale: str
    cvss_score: float
    cvss_vector: str
    cvss_version: str


@dataclass(frozen=True)
class CsafRecord:
    cve_id: str
    namespace: str
    author: str
    revised: str | None
    rating: Rating | None
    statements: tuple[Statement, ...]


def _instant(value: Any) -> str | None:
    return value if isinstance(value, str) and _INSTANT.match(value) else None


def _product_purls(branches: Any, out: dict[str, Any], platforms: set[str]) -> None:
    """Every product id with its purl; ``platforms`` gains the ids declared as ``product_name`` branches."""
    for branch in branches if isinstance(branches, list) else []:
        if not isinstance(branch, dict):
            continue
        product = branch.get("product")
        if isinstance(product, dict) and isinstance(product.get("product_id"), str):
            if product["product_id"] in out:  # a second definition would silently redefine the first (#78)
                raise IntegrityError(f"product {product['product_id']!r} is defined twice")
            helper = product.get("product_identification_helper")
            out[product["product_id"]] = helper.get("purl") if isinstance(helper, dict) else None
            if branch.get("category") == "product_name":
                platforms.add(product["product_id"])
        _product_purls(branch.get("branches"), out, platforms)


def _by_product(entries: Any, key: str = "product_ids") -> dict[str, list[dict[str, Any]]]:
    out: dict[str, list[dict[str, Any]]] = {}
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            raise IntegrityError("an entry that is not an object")
        pids = entry.get(key) or []
        if not isinstance(pids, list) or not all(isinstance(pid, str) for pid in pids):
            raise IntegrityError(f"{key} that is not a list of product ids")  # a string would be read letter by letter
        for pid in pids:
            out.setdefault(pid, []).append(entry)
    return out


def _cvss(scores: Any, cve_id: str) -> Rating | None:
    """The CVSS the publisher gives, newest version present; two different vectors at that version give none."""
    found: dict[str, set[tuple[float, str, str]]] = {}
    for entry in scores if isinstance(scores, list) else []:
        for group in ("cvss_v3", "cvss_v2"):
            cvss = entry.get(group) if isinstance(entry, dict) else None
            if not isinstance(cvss, dict):
                continue
            score, vector = cvss.get("baseScore"), _text(cvss.get("vectorString"))
            version, word = _text(cvss.get("version")), _text(cvss.get("baseSeverity"))
            if isinstance(score, bool) or not isinstance(score, int | float) or vector is None or version is None:
                continue
            if word is None or not 0 <= score <= 10:
                continue
            found.setdefault(version, set()).add((float(score), vector, word))
    if not found:
        return None
    version = max(found)
    if len(found[version]) != 1:
        return None
    score, vector, word = next(iter(found[version]))
    return Rating(cve_id, word, CVSS_SCALE.format(version=version), score, vector, version)


def parse_document(raw: bytes, cve_id: str, publisher: Publisher, mapper: str) -> CsafRecord:
    """Statements and rating from one VEX document. Any part the mapper cannot place refuses the whole document:
    a claim skipped while the document is stored would read as the publisher withdrawing it."""
    validate_cve_id(cve_id)
    return _closed(_parse_document, raw, cve_id, publisher, mapper)


def _closed[T](read: Callable[..., T], *args: Any) -> T:
    """Fail closed: a document or list of an unexpected shape is an IntegrityError, which quarantines it, never
    another exception that would stop the source and skip the rest of the run (review round 1)."""
    try:
        return read(*args)
    except IntegrityError:
        raise
    except (TypeError, AttributeError, KeyError, IndexError, ValueError, RecursionError, csv.Error) as exc:
        raise IntegrityError(f"unexpected shape: {type(exc).__name__}: {str(exc)[:120]}") from None


def _name_binaries(
    statements: dict[str, Statement],
    fixed_binaries: list[tuple[str, str, str, Purl]],
    fixed_sources: dict[str, tuple[str, str]],
    source_versions: dict[str, str | None],
    source_statements: dict[str, str],
    remediations: dict[str, list[dict[str, Any]]],
) -> None:
    """Put on each fixed source's statement the binary package names the document pairs with it (#101).

    A binary is paired with a source only where one ``vendor_fix`` entry lists both, on the same platform and
    repository, at the same version-release. A binary at another version (a subpackage versioned on its own, a
    livepatch) is named on no statement, and so is one that two of the entry's sources could equally claim:
    nothing is inferred. A binary built for several architectures is one name. The names come only from fixed
    entries, so no other status gets any."""
    paired: dict[str, set[str]] = {}
    for pid, platform, repository, purl in fixed_binaries:
        for r in remediations.get(pid, []):
            if r.get("category") != "vendor_fix":
                continue
            keys = {
                source_statements[other]
                for other in r.get("product_ids") or []
                if fixed_sources.get(other) == (platform, repository) and source_versions.get(other) == purl.version
            }
            if len(keys) == 1:
                paired.setdefault(keys.pop(), set()).add(purl.name)
    for key, names in paired.items():
        statements[key] = replace(statements[key], binary_packages=tuple(sorted(names)))


def _parse_document(raw: bytes, cve_id: str, publisher: Publisher, mapper: str) -> CsafRecord:
    if mapper != "amazon_linux":
        raise IntegrityError(f"no product mapper {mapper!r}")
    doc = _json_object(raw, "document")
    meta = doc.get("document")
    if not isinstance(meta, dict) or meta.get("category") != "csaf_vex" or meta.get("csaf_version") != "2.0":
        raise IntegrityError("not a CSAF 2.0 VEX document")
    doc_publisher = meta.get("publisher") if isinstance(meta.get("publisher"), dict) else {}
    if doc_publisher.get("namespace") != publisher.namespace:
        raise IntegrityError(f"document publisher {doc_publisher.get('namespace')!r} is not the feed's")
    tracking = meta.get("tracking") if isinstance(meta.get("tracking"), dict) else {}
    vulns = doc.get("vulnerabilities")
    if (
        not isinstance(vulns, list)
        or len(vulns) != 1
        or not isinstance(vulns[0], dict)
        or vulns[0].get("cve") != cve_id
    ):
        raise IntegrityError(f"document does not hold exactly one vulnerability, {cve_id}")
    vuln = vulns[0]
    tree = doc.get("product_tree") if isinstance(doc.get("product_tree"), dict) else {}
    purls: dict[str, Any] = {}
    platforms: set[str] = set()
    _product_purls(tree.get("branches"), purls, platforms)
    relations: dict[str, tuple[str, str]] = {}
    for rel in tree.get("relationships") or []:
        name = rel.get("full_product_name") if isinstance(rel, dict) else None
        pid = name.get("product_id") if isinstance(name, dict) else None
        if rel.get("category") != "default_component_of" or not isinstance(pid, str):
            raise IntegrityError("a product relationship that is not a default component")
        component, platform = _text(rel.get("product_reference")), _text(rel.get("relates_to_product_reference"))
        if component is None or platform is None:
            raise IntegrityError(f"relationship {pid!r} names no component or platform")
        if platform not in platforms:  # the stream's distro is this id, so it must be a declared platform (round 2)
            raise IntegrityError(f"relationship {pid!r} relates to {platform!r}, not a declared platform")
        if pid in relations or pid in purls:  # a second definition would silently remap the product (#78)
            raise IntegrityError(f"relationship {pid!r} is defined twice")
        relations[pid] = (component, platform)
    status = vuln.get("product_status")
    if not isinstance(status, dict):
        raise IntegrityError("no product_status")
    unknown = set(status) - set(STATUS_MAP)
    if unknown:
        raise IntegrityError(f"a status this reader does not map: {sorted(unknown)}")
    if not any(isinstance(ids, list) and ids for ids in status.values()):
        # A document that states nothing about any product is not the publisher withdrawing every claim: refused,
        # so the held copy stands (review round 3). An unlisted CVE is how a publisher says it has no document.
        raise IntegrityError("the document states no product status")
    flags = _by_product(vuln.get("flags"))
    threats = _by_product(vuln.get("threats"))
    remediations = _by_product(vuln.get("remediations"))
    first, revised = _instant(tracking.get("initial_release_date")), _instant(tracking.get("current_release_date"))
    statements: dict[str, Statement] = {}
    fixed_binaries: list[tuple[str, str, str, Purl]] = []  # (product id, platform, repository, package URL)
    fixed_sources: dict[str, tuple[str, str]] = {}  # source product id -> (platform, repository)
    source_versions: dict[str, str | None] = {}  # source product id -> its version-release
    source_statements: dict[str, str] = {}  # source product id -> the key of the statement it makes
    for csaf_status in sorted(status):
        pids = status[csaf_status]
        if not isinstance(pids, list):
            raise IntegrityError(f"{csaf_status} is not a list")
        for pid in pids:
            if pid not in relations:
                raise IntegrityError(f"product {pid!r} has no relationship")
            component, platform = relations[pid]
            purl = parse_amazon_purl(purls.get(component))
            if purl is None:
                raise IntegrityError(f"product {pid!r} has no Amazon Linux package URL")
            repository = purl.repository or CORE_REPOSITORY
            if csaf_status == "fixed" and purl.version is not None and purl.arch != "src":
                fixed_binaries.append((pid, platform, repository, purl))  # covered by the source fixed beside it
                continue
            if csaf_status != "fixed" and purl.version is not None:
                raise IntegrityError(f"{csaf_status} product {pid!r} is a versioned package, not a stream")
            if csaf_status == "fixed":
                fixed_sources[pid] = (platform, repository)
                source_versions[pid] = purl.version
            fixes = [r for r in remediations.get(pid, []) if r.get("category") == "vendor_fix"]
            others = [r for r in remediations.get(pid, []) if r.get("category") != "vendor_fix"]
            claim = csaf_status
            if csaf_status != "fixed" and others:
                claim += "/" + "+".join(sorted({str(r.get("category")) for r in others}))
            labels = sorted({str(f.get("label")) for f in flags.get(pid, [])})
            if len(labels) > 1:
                raise IntegrityError(f"product {pid!r} carries two justifications")
            impact = "\n".join(
                str(t["details"])
                for t in threats.get(pid, [])
                if t.get("category") == "impact" and _text(t.get("details"))
            )
            advisories = tuple(
                sorted({m.group(1) for r in fixes if (m := _ADVISORY.search(str(r.get("details") or "")))})
            )
            if csaf_status == "fixed":
                action = (
                    f"Update {purl.name} on {platform} to the release in {', '.join(advisories)}."
                    if advisories
                    else "\n".join(str(r["details"]) for r in fixes if _text(r.get("details"))) or None
                )
                dates = sorted(d for r in fixes if (d := _instant(r.get("date"))))
                stated = dates[0] if dates else first
            else:
                action = "\n".join(f"{r.get('category')}: {r.get('details')}" for r in others) or None
                stated = first
            statement = Statement(
                cve_id=cve_id,
                namespace=publisher.namespace,
                author=publisher.name,
                platform=platform,
                repository=repository,
                package=purl.name,
                claim=claim,
                status=STATUS_MAP[csaf_status],
                justification=labels[0] if labels else None,
                impact_statement=impact or None,
                action_statement=action,
                advisories=advisories,
                stated_at=stated,
                revised_at=revised,
                binary_packages=() if csaf_status == "fixed" else None,  # filled from the pairing below
            )
            if csaf_status == "fixed":
                source_statements[pid] = statement.source_key
            held = statements.get(statement.source_key)
            if held is not None:  # one stream fixed by several source builds is one claim, citing every advisory
                merged = tuple(sorted(set(held.advisories) | set(statement.advisories)))
                times = sorted(t for t in (held.stated_at, statement.stated_at) if t)
                statement = replace(
                    held,
                    advisories=merged,
                    stated_at=times[0] if times else None,
                    action_statement=(
                        f"Update {purl.name} on {platform} to the release in {', '.join(merged)}."
                        if merged
                        else held.action_statement
                    ),
                )
            statements[statement.source_key] = statement
    # A fixed binary is covered only by a source package fixed by the same advisory, on its platform and repository:
    # the stream written is that source's, so a binary its advisory does not tie to one is refused (review round 1).
    uncovered = [
        pid
        for pid, platform, repository, _purl in fixed_binaries
        if not any(
            fixed_sources.get(other) == (platform, repository)
            for r in remediations.get(pid, [])
            if r.get("category") == "vendor_fix"
            for other in r.get("product_ids") or []
        )
    ]
    if uncovered:
        raise IntegrityError(f"fixed packages with no fixed source package in their advisory: {uncovered[:5]}")
    _name_binaries(statements, fixed_binaries, fixed_sources, source_versions, source_statements, remediations)
    return CsafRecord(
        cve_id=cve_id,
        namespace=publisher.namespace,
        author=publisher.name,
        revised=revised,
        rating=_cvss(vuln.get("scores"), cve_id),
        statements=tuple(statements.values()),
    )


__all__ = [
    "AMAZON_LINUX_NAMESPACE",
    "Change",
    "CsafRecord",
    "Publisher",
    "Rating",
    "Statement",
    "check_integrity",
    "check_provider_metadata",
    "parse_amazon_purl",
    "parse_changes",
    "parse_document",
    "parse_sha512",
]
