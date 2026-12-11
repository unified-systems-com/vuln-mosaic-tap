"""NVD-scored CVSS reaches a vulnerability record the CVE record left unscored (req-vuln-mosaic-enrich-12, VM-1).

Issue# 60 - vuln-mosaic-tap: the NVD store was written and never read back, so enabling NVD changed no node.
Every id, vendor and score here is invented, in the issue's scenario.
"""

from __future__ import annotations

import json

import pytest
from tap_plugin.vuln_mosaic.enrich import FIELDS, NVD_SOURCE, facts_for, plan_patch
from tap_plugin.vuln_mosaic.lookup import FOUND, NOT_FETCHED, REJECTED, get_nvd
from tap_plugin.vuln_mosaic.records import nvd_primary_cvss
from tap_plugin.vuln_mosaic.store import RecordStore

#: The order the code applied before cvss_source_precedence was configurable (req-vuln-mosaic-enrich-13).
LEGACY_ORDER = ("CNA", "CISA-ADP", "NVD")

CVE = "CVE-2099-0001"
NVD_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H"
CHECKED = "2099-01-01T00:00:00Z"
SCANNER = {
    **dict.fromkeys(FIELDS),
    "cvss_score": "9.8",  # as Gryphon returns a FloatField
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "cvss_version": "3.1",
    "cvss_source": "Example scanner",
}


@pytest.fixture
def home(data_home):
    return data_home


def _metric(kind: str = "Primary", score: float = 5.5, vector: str | None = NVD_VECTOR, version: str = "3.1") -> dict:
    data = {"version": version, "baseScore": score, "baseSeverity": "MEDIUM"}
    if vector is not None:
        data["vectorString"] = vector
    return {"source": "nvd@nist.gov" if kind == "Primary" else "cna@example.com", "type": kind, "cvssData": data}


def _nvd(status: str = "Analyzed", **metrics: list) -> dict:
    return {"cve": {"id": CVE, "vulnStatus": status, "lastModified": "2099-01-02T00:00:00.000", "metrics": metrics}}


def _seed(home, source: str, state: str, record: dict) -> None:
    with RecordStore.open_writer(home, source) as store:
        store.put(CVE, state, None, json.dumps(record).encode())
        store.set_facts(as_of=CHECKED, checked_at=CHECKED, source_version="x", fetched_at=CHECKED)


def _cvelist(metrics: list | None = None) -> dict:
    """A CNA container with no CVSS (as the Linux kernel CNA publishes) and an ADP container holding SSVC only."""
    cna: dict = {"providerMetadata": {"orgId": "o"}, "descriptions": [{"lang": "en", "value": "A flaw."}]}
    if metrics is not None:
        cna["metrics"] = metrics
    ssvc = {"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "none"}]}}}
    adp = {"providerMetadata": {"orgId": "a", "shortName": "CISA-ADP"}, "metrics": [ssvc]}
    return {"cveMetadata": {"cveId": CVE, "state": "PUBLISHED"}, "containers": {"cna": cna, "adp": [adp]}}


@pytest.mark.spec("req-vuln-mosaic-enrich-12")
class TestTheParser:
    def test_the_primary_metric_newest_version_first(self) -> None:
        item = _nvd(cvssMetricV2=[_metric(score=4.9, vector="AV:L/AC:L/Au:N/C:N/I:N/A:C", version="2.0")],
                    cvssMetricV31=[_metric("Secondary", 9.8), _metric()])  # fmt: skip
        m = nvd_primary_cvss(item)
        assert m is not None and (m.base_score, m.vector, m.version, m.primary) == (5.5, NVD_VECTOR, "3.1", True)

    def test_only_secondary_or_no_metrics_is_none(self) -> None:
        assert nvd_primary_cvss(_nvd(cvssMetricV31=[_metric("Secondary", 9.8)])) is None
        assert nvd_primary_cvss(_nvd()) is None
        assert nvd_primary_cvss({"cve": {"metrics": "garbage"}}) is None


@pytest.mark.spec("req-vuln-mosaic-enrich-12")
class TestTheReader:
    def test_found_rejected_and_not_held(self, home) -> None:
        assert get_nvd(CVE, home=home).state == NOT_FETCHED
        _seed(home, "nvd", "Analyzed", _nvd(cvssMetricV31=[_metric()]))
        assert get_nvd(CVE, home=home).state == FOUND
        _seed(home, "nvd", "Rejected", _nvd("Rejected"))
        assert get_nvd(CVE, home=home).state == REJECTED

    def test_a_malformed_id_raises_before_any_read(self, home) -> None:
        with pytest.raises(ValueError):
            get_nvd("not-a-cve", home=home)


@pytest.mark.spec("req-vuln-mosaic-enrich-12")
class TestTheFallback:
    def test_the_issue_scenario_nvd_replaces_a_listed_scanner_score(self, home) -> None:
        _seed(home, "cvelist", "PUBLISHED", _cvelist())
        _seed(home, "nvd", "Analyzed", _nvd(cvssMetricV31=[_metric()]))
        facts = facts_for(CVE, home, precedence=LEGACY_ORDER).values
        group = {k: facts[k] for k in ("cvss_score", "cvss_vector", "cvss_version", "cvss_source")}
        assert group == {"cvss_score": 5.5, "cvss_vector": NVD_VECTOR, "cvss_version": "3.1", "cvss_source": NVD_SOURCE}
        patch = plan_patch(SCANNER, facts, overwrite_sources=("Example scanner",))
        assert {k: patch[k] for k in group} == group
        assert not {k for k in plan_patch(SCANNER, facts) if k.startswith("cvss")}, "unlisted: fill-only, as before"

    def test_an_unscored_node_is_filled_from_nvd_with_no_cvelist_record(self, home) -> None:
        _seed(home, "nvd", "Analyzed", _nvd(cvssMetricV31=[_metric()]))
        assert plan_patch(dict.fromkeys(FIELDS), facts_for(CVE, home, precedence=LEGACY_ORDER).values)["cvss_source"] == NVD_SOURCE

    def test_a_whole_record_metric_wins_over_nvd(self, home) -> None:
        cna = [{"cvssV3_1": {"version": "3.1", "baseScore": 7.1, "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"}}]
        _seed(home, "cvelist", "PUBLISHED", _cvelist(cna))
        _seed(home, "nvd", "Analyzed", _nvd(cvssMetricV31=[_metric()]))
        facts = facts_for(CVE, home, precedence=LEGACY_ORDER).values
        assert (facts["cvss_score"], facts["cvss_source"]) == (7.1, "CNA")

    def test_a_partial_record_metric_is_replaced_whole_never_mixed(self, home) -> None:
        _seed(home, "cvelist", "PUBLISHED", _cvelist([{"cvssV3_1": {"version": "3.1", "baseScore": 9.9}}]))
        _seed(home, "nvd", "Analyzed", _nvd(cvssMetricV31=[_metric()]))
        facts = facts_for(CVE, home, precedence=LEGACY_ORDER).values
        assert (facts["cvss_score"], facts["cvss_vector"], facts["cvss_source"]) == (5.5, NVD_VECTOR, NVD_SOURCE)

    def test_nvd_without_a_vector_adds_nothing(self, home) -> None:
        _seed(home, "cvelist", "PUBLISHED", _cvelist())
        _seed(home, "nvd", "Analyzed", _nvd(cvssMetricV31=[_metric(vector=None)]))
        assert not {k for k in facts_for(CVE, home, precedence=LEGACY_ORDER).values if k.startswith("cvss")}

    @pytest.mark.parametrize("rejected_by", ["cvelist", "nvd"])
    def test_a_rejected_record_adds_no_nvd_score(self, home, rejected_by) -> None:
        if rejected_by == "cvelist":
            with RecordStore.open_writer(home, "cvelist") as store:
                store.put(CVE, "REJECTED", None, b"{}")
                store.set_facts(as_of=CHECKED, checked_at=CHECKED, source_version="x", fetched_at=CHECKED)
            _seed(home, "nvd", "Analyzed", _nvd(cvssMetricV31=[_metric()]))
        else:
            _seed(home, "nvd", "Rejected", _nvd("Rejected", cvssMetricV31=[_metric()]))
        assert "cvss_score" not in facts_for(CVE, home, precedence=LEGACY_ORDER).values

    def test_an_identical_nvd_group_read_back_is_not_rewritten(self, home) -> None:
        _seed(home, "nvd", "Analyzed", _nvd(cvssMetricV31=[_metric()]))
        held = {**SCANNER, "cvss_score": 5.5, "cvss_vector": NVD_VECTOR, "cvss_source": NVD_SOURCE}
        assert plan_patch(held, facts_for(CVE, home, precedence=LEGACY_ORDER).values, overwrite_sources=(NVD_SOURCE,)) == {}
