"""The binary package names a CSAF "fixed" entry pairs with its source package (req-vuln-mosaic-csaf-vex-11).

A distribution builds several binary packages from one source package. Its CSAF VEX document lists, under
"fixed", one ``vendor_fix`` per advisory naming the fixed binaries and the source (``arch=src``) at the same
version-release. The reader keeps those names on the source's statement, exactly as the document pairs them,
and infers nothing (vuln-mosaic-tap#101).

The scenario documents below are invented (CVE-2099-0009, publisher "Example Linux"). They use the Amazon Linux
package-URL type because ``amazon_linux`` is the only product mapper built; the publisher check is the
document-level one, against the publisher passed in.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from tap_plugin.vuln_mosaic import csaf, vex, vex_csaf

from .test_vuln_mosaic_csaf import doc, parse


SCENARIO_CVE = "CVE-2099-0009"
EXAMPLE = csaf.Publisher("https://security.example.com", "Example Linux")
FIXED_ON = "el9"  # "Example Linux 9": widget fixed in 1.2-3.el9
AFFECTED_ON = "el8"  # "Example Linux 8": widget affected, no fix yet; the document names only the source stream


def _purl(name: str, version: str | None = None, arch: str | None = None) -> str:
    out = f"pkg:rpm/amazonlinux/{name}"
    if version:
        out += f"@{version}"
    return out + (f"?arch={arch}" if arch else "")


def widget_document(fixed: list[tuple[str, str, str]] | None = None, entries: list[list[str]] | None = None) -> bytes:
    """CVE-2099-0009 as issue #101 tells it: on el9 the product tree lists widget's source and three binaries at
    1.2-3.el9, and ``fixed`` names all four with one ``vendor_fix`` covering all four. On el8 the source stream is
    ``known_affected``. ``fixed`` and ``entries`` replace the el9 packages (name, version, arch) and how the
    ``vendor_fix`` entries group them (lists of indexes into ``fixed``)."""
    fixed = fixed or [
        ("widget", "1.2-3.el9", "src"),
        ("widget", "1.2-3.el9", "x86_64"),
        ("widget-tools", "1.2-3.el9", "x86_64"),
        ("widget-headers", "1.2-3.el9", "noarch"),
    ]
    entries = entries or [[str(n) for n in range(len(fixed))]]
    packages = [
        {"category": "product_version", "name": f"{n}-{v}.{a}", "product": {
            "product_id": f"{n}-{v}.{a}", "name": f"{n}-{v}.{a}",
            "product_identification_helper": {"purl": _purl(n, v, a)},
        }}
        for n, v, a in fixed
    ]
    packages.append({"category": "product_version", "name": "widget", "product": {
        "product_id": "widget", "name": "widget", "product_identification_helper": {"purl": _purl("widget")},
    }})
    platforms = [
        {"category": "product_name", "name": p, "product": {"product_id": p, "name": p}} for p in (FIXED_ON, AFFECTED_ON)
    ]
    relationships = [
        {
            "category": "default_component_of",
            "full_product_name": {"product_id": f"{platform}:{pid}", "name": f"{pid} on {platform}"},
            "product_reference": pid,
            "relates_to_product_reference": platform,
        }
        for platform, pid in [(FIXED_ON, p["product"]["product_id"]) for p in packages[:-1]] + [(AFFECTED_ON, "widget")]
    ]
    ids = [f"{FIXED_ON}:{p['product']['product_id']}" for p in packages[:-1]]
    document = {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "publisher": {"namespace": EXAMPLE.namespace, "name": EXAMPLE.name, "category": "vendor"},
            "tracking": {"initial_release_date": "2099-01-02T00:00:00Z", "current_release_date": "2099-01-09T00:00:00Z"},
        },
        "product_tree": {
            "branches": [{"category": "vendor", "name": "Example Linux", "branches": platforms + packages}],
            "relationships": relationships,
        },
        "vulnerabilities": [{
            "cve": SCENARIO_CVE,
            "product_status": {"fixed": ids, "known_affected": [f"{AFFECTED_ON}:widget"]},
            "remediations": [
                {
                    "category": "vendor_fix",
                    "details": f"Visit https://security.example.com/EXLSA-2099-{n}.html to apply this fix.",
                    "date": "2099-01-09T00:00:00Z",
                    "product_ids": [ids[int(i)] for i in group],
                }
                for n, group in enumerate(entries)
            ] + [{"category": "none_available", "details": "Pending fix", "product_ids": [f"{AFFECTED_ON}:widget"]}],
        }],
    }
    return json.dumps(document).encode()


def _statements(raw: bytes) -> dict[tuple[str, str], csaf.Statement]:
    record = csaf.parse_document(raw, SCENARIO_CVE, EXAMPLE, "amazon_linux")
    return {(st.platform, st.package): st for st in record.statements}


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-11")
class TestScenario:
    def test_widget_tools_and_widget_headers_are_named_on_widgets_fixed_statement(self) -> None:
        """Issue #101's scenario: one statement for source package widget, carrying the binaries it pairs with."""
        sts = _statements(widget_document())
        assert set(sts) == {(FIXED_ON, "widget"), (AFFECTED_ON, "widget")}
        fixed = sts[(FIXED_ON, "widget")]
        assert fixed.status == "fixed"
        assert fixed.binary_packages == ("widget", "widget-headers", "widget-tools")
        assert vex_csaf.statement_fields(fixed)["binary_packages"] == ["widget", "widget-headers", "widget-tools"]

    def test_a_status_other_than_fixed_gets_no_names(self) -> None:
        """known_affected names only the source stream, so it carries none, not the fixed entry's (null, not [])."""
        affected = _statements(widget_document())[(AFFECTED_ON, "widget")]
        assert affected.status == "affected" and affected.binary_packages is None
        assert vex_csaf.statement_fields(affected)["binary_packages"] is None

    def test_each_binary_is_one_name_whatever_its_architectures(self) -> None:
        packages = [
            ("widget", "1.2-3.el9", "src"),
            ("widget-tools", "1.2-3.el9", "x86_64"),
            ("widget-tools", "1.2-3.el9", "aarch64"),
            ("widget-tools", "1.2-3.el9", "i686"),
        ]
        assert _statements(widget_document(packages))[(FIXED_ON, "widget")].binary_packages == ("widget-tools",)

    def test_a_binary_at_another_version_release_is_not_named(self) -> None:
        """Listed in the same fix but not at the source's version-release: not paired, so named nowhere."""
        packages = [
            ("widget", "1.2-3.el9", "src"),
            ("widget-tools", "1.2-3.el9", "x86_64"),
            ("widget-plugin", "0.4-1.el9", "x86_64"),
        ]
        assert _statements(widget_document(packages))[(FIXED_ON, "widget")].binary_packages == ("widget-tools",)

    def test_a_binary_two_sources_could_claim_is_named_on_neither(self) -> None:
        """Two sources in one entry at the binary's version-release: the document does not say which built it."""
        packages = [
            ("widget", "1.2-3.el9", "src"),
            ("widget-compat", "1.2-3.el9", "src"),
            ("widget-tools", "1.2-3.el9", "x86_64"),
        ]
        sts = _statements(widget_document(packages))
        assert sts[(FIXED_ON, "widget")].binary_packages == ()
        assert sts[(FIXED_ON, "widget-compat")].binary_packages == ()

    def test_a_binary_is_paired_only_within_its_own_fix_entry(self) -> None:
        """Two advisories, each fixing one source and its binaries at one version-release: no name crosses."""
        packages = [
            ("widget", "1.2-3.el9", "src"),
            ("widget-tools", "1.2-3.el9", "x86_64"),
            ("gadget", "1.2-3.el9", "src"),
            ("gadget-libs", "1.2-3.el9", "x86_64"),
        ]
        sts = _statements(widget_document(packages, entries=[["0", "1"], ["2", "3"]]))
        assert sts[(FIXED_ON, "widget")].binary_packages == ("widget-tools",)
        assert sts[(FIXED_ON, "gadget")].binary_packages == ("gadget-libs",)

    def test_a_source_fixed_alone_states_an_empty_list(self) -> None:
        sts = _statements(widget_document([("widget", "1.2-3.el9", "src")]))
        assert sts[(FIXED_ON, "widget")].binary_packages == ()
        assert vex_csaf.statement_fields(sts[(FIXED_ON, "widget")])["binary_packages"] == []

    def test_the_names_do_not_change_the_statement_key(self) -> None:
        """The key is the claim; a document that lists one more binary later revises the same statement."""
        one = _statements(widget_document([("widget", "1.2-3.el9", "src"), ("widget-tools", "1.2-3.el9", "x86_64")]))
        assert one[(FIXED_ON, "widget")].source_key == _statements(widget_document())[(FIXED_ON, "widget")].source_key

    def test_no_package_node_and_no_derives_from_edge_is_planned(self) -> None:
        """CSAF gives the fix release, not an installed version, so nothing here keys a package (#101 b)."""
        record = csaf.parse_document(widget_document(), SCENARIO_CVE, EXAMPLE, "amazon_linux")
        plan = vex_csaf.plan([record], [(EXAMPLE.namespace, SCENARIO_CVE)], [], [SCENARIO_CVE])
        types = {e["entity"]["entity_type"] for e in plan.envelopes}
        assert types == {vex.STATEMENT_TYPE, vex.STREAM_TYPE, "edge"}
        slugs = {e["edge"]["edge_type"] for e in plan.envelopes if "edge" in e}
        assert slugs == {vex.ASSESSES, vex.SCOPED_TO}
        streams = [e["node"]["name"] for e in plan.envelopes if e["entity"]["entity_type"] == vex.STREAM_TYPE]
        assert streams == ["widget", "widget"]  # one per platform: no stream is written for a binary


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-11")
class TestAmazonDocuments:
    """Amazon Linux's own documents (``corpus/csaf``), read 2026-12-11."""

    def test_openssh_names_its_binaries_once_each_and_not_the_separately_versioned_pam_module(self) -> None:
        """CVE-2024-6387: ALAS2023-2024-649 lists 18 openssh binaries (9 names, aarch64 and x86_64) at the source's
        8.7p1-8.amzn2023.0.11, and pam_ssh_agent_auth at its own 0.10.4-4.8.amzn2023.0.11, which is not paired."""
        fixed = next(s for s in parse(doc("CVE-2024-6387"), "CVE-2024-6387").statements if s.status == "fixed")
        assert fixed.package == "openssh"
        assert fixed.binary_packages == (
            "openssh",
            "openssh-clients",
            "openssh-clients-debuginfo",
            "openssh-debuginfo",
            "openssh-debugsource",
            "openssh-keycat",
            "openssh-keycat-debuginfo",
            "openssh-server",
            "openssh-server-debuginfo",
        )

    def test_a_livepatch_listed_beside_a_kernel_is_not_named_on_it(self) -> None:
        """CVE-2026-89550: each kernel advisory lists a kernel-livepatch package at 1.0-0.amzn2023, not the
        kernel's version-release, so no kernel statement carries it."""
        sts = parse(doc("CVE-2026-89550"), "CVE-2026-89550").statements
        fixed = {s.package: s.binary_packages for s in sts if s.status == "fixed"}
        assert fixed and all(names for names in fixed.values())
        assert not any(n.startswith("kernel-livepatch-") for names in fixed.values() for n in names or ())
        assert "bpftool6.18" in fixed["kernel6.18"] and "kernel6.18" in fixed["kernel6.18"]
        assert all(s.binary_packages is None for s in sts if s.status != "fixed")

    def test_three_sources_in_one_advisory_each_keep_only_their_own_binaries(self) -> None:
        """CVE-2021-44228: ALAS-2021-1553 fixes three Java sources on amzn1 in one entry, each at its own version."""
        sts = {
            (s.platform, s.package): s.binary_packages
            for s in parse(doc("CVE-2021-44228"), "CVE-2021-44228").statements
            if s.status == "fixed"
        }
        assert sts[("amzn1", "java-1.6.0-openjdk")] == (
            "java-1.6.0-openjdk",
            "java-1.6.0-openjdk-debuginfo",
            "java-1.6.0-openjdk-demo",
            "java-1.6.0-openjdk-devel",
            "java-1.6.0-openjdk-javadoc",
            "java-1.6.0-openjdk-src",
        )
        for (_platform, package), names in sts.items():
            assert names and all(n.startswith(package) for n in names), (package, names)

    def test_a_document_with_no_fixed_status_names_nothing(self) -> None:
        assert all(s.binary_packages is None for s in parse(doc()).statements)


def _withdrawn(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    plan = vex_csaf.plan([], [(EXAMPLE.namespace, SCENARIO_CVE)], rows, [SCENARIO_CVE])
    return [e["node"] for e in plan.envelopes if e["entity"]["entity_type"] == vex.STATEMENT_TYPE]


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-11")
def test_a_withdrawal_keeps_the_names_as_stored() -> None:
    record = csaf.parse_document(widget_document(), SCENARIO_CVE, EXAMPLE, "amazon_linux")
    current = [vex_csaf.statement_fields(st) for st in record.statements]
    withdrawn = {n["source_key"]: n for n in _withdrawn(current)}
    assert len(withdrawn) == 2
    for row in current:
        assert withdrawn[row["source_key"]] == {**row, "state": vex.WITHDRAWN}


@pytest.mark.django_db
@pytest.mark.spec("req-vuln-mosaic-csaf-vex-11")
def test_the_scenario_lands_on_a_real_grid() -> None:
    """Through ``grift_import``: widget's fixed statement holds the three names, the affected one holds null; a rerun
    keeps one node each; and the grid gains no ``computing_core__package`` and no DERIVES_FROM_SOURCE_PACKAGE."""
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.models import Edge
    from tap_grid.registry import get_model_class
    from tap_grid.services import create_node

    assert create_node(vex.VULNERABILITY_TYPE, {"vuln_id": SCENARIO_CVE}).success
    record = csaf.parse_document(widget_document(), SCENARIO_CVE, EXAMPLE, "amazon_linux")
    plan = vex_csaf.plan([record], [(EXAMPLE.namespace, SCENARIO_CVE)], [], [SCENARIO_CVE])
    nodes = [e for e in plan.envelopes if e["entity"]["entity_type"] != "edge"]
    edges = [e for e in plan.envelopes if e["entity"]["entity_type"] == "edge"]
    for _ in range(2):
        result = grift_import(statements_document(nodes, edges))
        assert result.success, result.errors
    statements = get_model_class(vex.STATEMENT_TYPE).objects.live()
    assert statements.count() == 2
    assert {s.status: s.binary_packages for s in statements} == {
        "fixed": ["widget", "widget-headers", "widget-tools"],
        "affected": None,
    }
    assert get_model_class("computing_core__package").objects.live().count() == 0
    assert not Edge.objects.live().filter(edge_type__startswith="DERIVES_FROM_SOURCE_PACKAGE").exists()
