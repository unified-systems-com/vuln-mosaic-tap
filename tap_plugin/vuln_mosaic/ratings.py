"""An issuer's own rating of a CVE, as GRIFT for compliance_core's rating node (req-vuln-mosaic-ratings).

Shared by every vuln_mosaic source that carries an issuer's rating: the CNA's own (this module's first
producer) and a CSAF publisher's (req-vuln-mosaic-csaf-vex). One builder, so both write the same shape. Pure: no grid read, no Django.

The node is ``compliance_core__compliance_vulnerability_rating`` keyed ``(source, source_key)``; ``source`` is
always this plugin, and ``source_key`` names the issuer's container and the CVE (``cna:<orgId>:<CVE>``,
``csaf:<namespace>:<CVE>``; ``alas:<CVE>`` for the removed per-CVE source), never the rating, which is what changes. The edge ``RATES_COMPLIANCE_VULNERABILITY`` names
the vulnerability by its natural key, so it lands only on a vulnerability the grid already holds.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SOURCE = "vuln_mosaic"
RATING_TYPE = "compliance_core__compliance_vulnerability_rating"
VULNERABILITY_TYPE = "compliance_core__compliance_vulnerability"
RATES = "RATES_COMPLIANCE_VULNERABILITY__compliance_core"
CURRENT, WITHDRAWN = "current", "withdrawn"
NAME_BOUND = 255  # the node's reviewer label is ours; the issuer's values themselves are unbounded (Q91)


@dataclass(frozen=True)
class Rating:
    """One issuer's rating of one CVE, ready to write. ``cvss_*`` are the issuer's own, or None."""

    source_key: str
    cve_id: str
    issuer: str
    rating: str
    scale: str | None
    state: str = CURRENT
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None


def cna_key(org_id: str, cve_id: str, scale: str | None) -> str:
    """``cna:<orgId>:<CVE>#<scale>``: one node per scale, so a CNA rating one CVE on two scales keeps both.

    The scale, not the word, is the discriminator: the word is what changes, and a changed word under the same
    scale is the same rating re-rated. No scale is the empty scale. A CNA id and a CVE id carry neither ``:``
    nor ``#``, so ``cve_of`` reads the CVE back whatever the scale holds."""
    return f"cna:{org_id}:{cve_id}#{scale or ''}"


def cve_of(cna_source_key: str) -> str:
    """The CVE id inside a ``cna_key``."""
    return cna_source_key.removeprefix("cna:").split(":", 1)[-1].split("#", 1)[0]


def envelopes(rating: Rating, ref: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The rating's GRIFT node and its RATES edge; ``ref`` must be unique within the batch."""
    name = f"{rating.issuer} rates {rating.cve_id} {rating.rating}"[:NAME_BOUND]
    node: dict[str, Any] = {
        "source": SOURCE,
        "source_key": rating.source_key,
        "name": name,
        "state": rating.state,
        "issuer": rating.issuer,
        "rating": rating.rating,
        # A GRIFT node under an existing key replaces the row (Issue# 1071 - tap), so every field is sent.
        "scale": rating.scale,
        "cvss_score": rating.cvss_score,
        "cvss_vector": rating.cvss_vector,
        "cvss_version": rating.cvss_version,
    }
    return (
        {"entity": {"ref": ref, "entity_type": RATING_TYPE, "name": name, "dimensions": {}}, "node": node},
        {
            "entity": {"ref": f"{ref}.rates", "entity_type": "edge", "name": RATES, "dimensions": {}},
            "edge": {
                "from_ref": ref,
                "to_key": {"entity_type": VULNERABILITY_TYPE, "key": {"vuln_id": rating.cve_id}},
                "edge_type": RATES,
                "properties": {},
            },
        },
    )
