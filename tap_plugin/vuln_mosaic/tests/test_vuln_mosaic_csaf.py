"""The CSAF 2.0 VEX source and its statements (req-vuln-mosaic-csaf-vex).

The documents under ``corpus/csaf`` are Amazon Linux's own, read 2026-12-11 from
``alas.aws.amazon.com/data/csaf/v2/vex/``, beside Amazon's per-CVE JSON for the same CVEs
(``alas-<CVE>.json``, from ``explore.alas.aws.amazon.com``) so the two can be compared row by row, through the
removed ``alas`` source's parser kept as a test oracle (``alas_oracle.py``).
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import timedelta
from pathlib import Path

import pytest
from tap_plugin.vuln_mosaic import csaf, ratings, vex, vex_csaf
from tap_plugin.vuln_mosaic.integrity import IntegrityError
from tap_plugin.vuln_mosaic.settings import SettingsError, parse_file
from tap_plugin.vuln_mosaic.sources import csaf_vex as source
from tap_plugin.vuln_mosaic.store import RecordStore

from . import alas_oracle
from .conftest import GRID_ON, FakeOpener, as_submit, fetcher_for, make_context, run_settings

CORPUS = Path(__file__).parent / "corpus" / "csaf"
METADATA_URL = "https://alas.aws.amazon.com/.well-known/csaf/provider-metadata.json"
VEX_DIR = "https://alas.aws.amazon.com/data/csaf/v2/vex/"
FEED = {
    "name": "amazon",
    "provider_metadata_url": METADATA_URL,
    "vex_directory_url": VEX_DIR,
    "product_mapper": "amazon_linux",
}
AMAZON = csaf.Publisher(csaf.AMAZON_LINUX_NAMESPACE, "Amazon Linux")
SAMPLES = ("CVE-2024-6387", "CVE-2026-89550", "CVE-2026-124333", "CVE-2021-44228")
CVE = "CVE-2026-124333"  # amzn2 NotAffected, amzn2023 and amzn2027 PendingFix
PATH = "2026/cve-2026-124333.json"
DOC_URL = VEX_DIR + PATH


def doc(cve_id: str = CVE) -> bytes:
    return (CORPUS / f"{cve_id.lower()}.json").read_bytes()


def amazon_json(cve_id: str = CVE) -> bytes:
    return (CORPUS / f"alas-{cve_id}.json").read_bytes()


def sha(raw: bytes, name: str = "x.json") -> bytes:
    return f"{hashlib.sha512(raw).hexdigest()}  {name}\n".encode()


def parse(raw: bytes, cve_id: str = CVE) -> csaf.CsafRecord:
    return csaf.parse_document(raw, cve_id, AMAZON, "amazon_linux")


def mutate(change) -> bytes:  # type: ignore[no-untyped-def]
    data = json.loads(doc())
    change(data)
    return json.dumps(data).encode()


def _settings(**extra: object):  # type: ignore[no-untyped-def]
    return run_settings({"sources": {"csaf_vex": {"enabled": True, "feeds": [FEED], **extra}}})


# -- settings -------------------------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-1")
class TestSettings:
    def test_off_by_default_and_named_feeds_when_on(self) -> None:
        assert run_settings({}).sources["csaf_vex"].enabled is False
        feed = _settings().sources["csaf_vex"].feeds[0]
        assert (feed.name, feed.product_mapper, feed.hosts) == (
            "amazon",
            "amazon_linux",
            frozenset({"alas.aws.amazon.com"}),
        )
        assert source.hosts(_settings()) == frozenset({"alas.aws.amazon.com"})

    def test_an_enabled_source_names_its_feeds(self) -> None:
        with pytest.raises(SettingsError, match=r"sources\.csaf_vex\.feeds: the run configuration turns csaf_vex on, and settings.json names no feed"):
            run_settings({"sources": {"csaf_vex": {"enabled": True}}})

    @pytest.mark.spec("req-vuln-mosaic-csaf-vex-9")
    @pytest.mark.parametrize("given", [{"enabled": True}, {"enabled": False}, {}])
    def test_the_removed_alas_key_is_refused_by_name(self, given: dict) -> None:
        """Explicit over silent: a settings file that still names the removed source says where its claims went."""
        with pytest.raises(SettingsError, match=r"sources\.alas: the alas source was removed.*csaf_vex"):
            parse_file({"sources": {"alas": given}})

    @pytest.mark.parametrize(
        "bad",
        [
            {**FEED, "product_mapper": "red_hat"},
            {**FEED, "vex_directory_url": "https://alas.aws.amazon.com/data/csaf/v2/vex"},
            {**FEED, "provider_metadata_url": "http://alas.aws.amazon.com/.well-known/csaf/provider-metadata.json"},
            {k: v for k, v in FEED.items() if k != "product_mapper"},
        ],
    )
    def test_a_feed_missing_or_misnaming_a_part_is_refused(self, bad: dict) -> None:
        with pytest.raises(SettingsError):
            run_settings({"sources": {"csaf_vex": {"enabled": True, "feeds": [bad]}}})

    def test_two_feeds_reading_one_publisher_are_refused(self) -> None:
        with pytest.raises(SettingsError, match="one publisher's metadata"):
            run_settings({"sources": {"csaf_vex": {"enabled": True, "feeds": [FEED, {**FEED, "name": "amazon-b"}]}}})

    def test_two_feeds_with_one_name_are_refused(self) -> None:
        with pytest.raises(SettingsError, match="share a name"):
            run_settings(
                {
                    "sources": {
                        "csaf_vex": {
                            "enabled": True,
                            "feeds": [
                                FEED,
                                {**FEED, "product_mapper": "amazon_linux", "vex_directory_url": VEX_DIR + "x/"},
                            ],
                        }
                    }
                }
            )


# -- the feed's index files -----------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-2")
class TestFeedFiles:
    def test_the_metadata_names_the_publisher(self) -> None:
        pub = csaf.check_provider_metadata(
            (CORPUS / "provider-metadata.json").read_bytes(), _settings().sources["csaf_vex"].feeds[0]
        )
        assert pub == AMAZON

    @pytest.mark.parametrize(
        "change",
        [
            lambda d: d.update(canonical_url="https://example.invalid/provider-metadata.json"),
            lambda d: d.update(
                distributions=[{"directory_url": "https://alas.aws.amazon.com/data/csaf/v2/advisories/"}]
            ),
            lambda d: d.pop("publisher"),
        ],
    )
    def test_metadata_for_another_feed_is_refused(self, change) -> None:  # type: ignore[no-untyped-def]
        data = json.loads((CORPUS / "provider-metadata.json").read_bytes())
        change(data)
        with pytest.raises(IntegrityError):
            csaf.check_provider_metadata(json.dumps(data).encode(), _settings().sources["csaf_vex"].feeds[0])

    def test_the_amazon_mapper_reads_only_amazons_own_host(self) -> None:
        """A feed elsewhere that names Amazon's namespace would own the alas claims at the cut-over (review round 1)."""
        url = "https://mirror.example.invalid/.well-known/csaf/provider-metadata.json"
        directory = "https://mirror.example.invalid/vex/"
        data = json.loads((CORPUS / "provider-metadata.json").read_bytes())
        data.update(canonical_url=url, distributions=[{"directory_url": directory}])
        elsewhere = {**FEED, "provider_metadata_url": url, "vex_directory_url": directory}
        feed = run_settings({"sources": {"csaf_vex": {"enabled": True, "feeds": [elsewhere]}}}).sources["csaf_vex"]
        with pytest.raises(IntegrityError, match="Amazon Linux's own feed"):
            csaf.check_provider_metadata(json.dumps(data).encode(), feed.feeds[0])

    def test_metadata_of_an_unexpected_shape_is_refused_not_raised(self) -> None:
        data = json.loads((CORPUS / "provider-metadata.json").read_bytes())
        data["distributions"] = [{"directory_url": {"not": "a string"}}]
        with pytest.raises(IntegrityError):
            csaf.check_provider_metadata(json.dumps(data).encode(), _settings().sources["csaf_vex"].feeds[0])

    def test_paths_come_from_the_list_never_from_the_id(self) -> None:
        got = csaf.parse_changes(
            b'"2010/cve-2009-3743.json","2026-01-02T03:04:05Z"\n"2026/cve-2026-124333.json","2026-12-11T10:00:00Z"\n'
        )
        assert got["CVE-2009-3743"] == csaf.Change("2010/cve-2009-3743.json", "2026-01-02T03:04:05Z")
        assert got[CVE].path == PATH

    def test_the_latest_change_of_a_repeated_row_is_kept(self) -> None:
        got = csaf.parse_changes(
            b'"2026/cve-2026-124333.json","2026-12-10T00:00:00Z"\n"2026/cve-2026-124333.json","2026-12-11T00:00:00Z"\n'
        )
        assert got[CVE].changed_at == "2026-12-11T00:00:00Z"

    @pytest.mark.parametrize(
        "raw",
        [
            b'"2026/cve-2026-124333.json"\n',
            b'"2026/cve-2026-124333.json","yesterday"\n',
            b'"../etc/passwd","2026-12-11T00:00:00Z"\n',
            b'"2026/cve-2026-124333.json","2026-12-11T00:00:00Z"\n"2025/cve-2026-124333.json","2026-12-11T00:00:00Z"\n',
        ],
    )
    def test_one_bad_row_refuses_the_whole_list(self, raw: bytes) -> None:
        with pytest.raises(IntegrityError):
            csaf.parse_changes(b'"2024/cve-2024-6387.json","2024-07-04T00:00:00Z"\n' + raw)


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-5")
class TestIntegrity:
    def test_a_document_matching_its_digest_passes(self) -> None:
        csaf.check_integrity(doc(), sha(doc()))

    def test_a_tampered_body_fails(self) -> None:
        tampered = doc().replace(b"known_not_affected", b"fixed")
        with pytest.raises(IntegrityError, match="does not match"):
            csaf.check_integrity(tampered, sha(doc()))

    @pytest.mark.parametrize("digest", [b"", b"not a digest", b"abc123  x.json"])
    def test_a_digest_file_with_no_digest_fails(self, digest: bytes) -> None:
        with pytest.raises(IntegrityError):
            csaf.check_integrity(doc(), digest)

    def test_amazons_published_digest_matches_its_document(self) -> None:
        # The real .sha512 Amazon serves beside 2024/cve-2024-6387.json, read 2026-12-11.
        published = b"2643d301d0fc5aea455d4687eaf5794c32ed14a24d03544d0e114cd7e647e56b050fd276d728baebb7dfee316c6d49c8843fa28e142da4afc11b027ecf9b8813  cve-2024-6387.json\n"
        csaf.check_integrity(doc("CVE-2024-6387"), published)


# -- one document ---------------------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-3")
class TestParse:
    @pytest.mark.parametrize("cve_id", SAMPLES)
    def test_a_sample_cves_statements_match_amazons_per_cve_record(self, cve_id: str) -> None:
        """The CSAF claims are Amazon's per-CVE JSON claims, row for row: opt-in repositories, livepatch packages,
        all four status words and a new platform (amzn2027)."""
        ours = {(s.platform, s.repository, s.package, s.status) for s in parse(doc(cve_id), cve_id).statements}
        theirs = {
            (s.platform, s.repository, s.package, s.status)
            for s in alas_oracle.parse_record(amazon_json(cve_id), cve_id).statements
        }
        assert ours == theirs and ours

    def test_the_claim_keeps_the_csaf_status_and_its_remediation(self) -> None:
        claims = {(s.platform, s.claim, s.status) for s in parse(doc()).statements}
        assert claims == {
            ("amzn2", "known_not_affected", "not_affected"),
            ("amzn2023", "known_affected/none_available", "affected"),
            ("amzn2027", "known_affected/none_available", "affected"),
        }
        no_fix = {s.claim for s in parse(doc("CVE-2026-89550"), "CVE-2026-89550").statements if s.status == "affected"}
        assert no_fix == {"known_affected/no_fix_planned"}

    def test_the_status_is_part_of_the_statement_key(self) -> None:
        st = next(s for s in parse(doc()).statements if s.platform == "amzn2")
        assert json.loads(st.source_key) == [
            "csaf",
            csaf.AMAZON_LINUX_NAMESPACE,
            CVE,
            "amzn2",
            "core",
            "curl",
            "known_not_affected",
        ]
        assert st.stream_key == {"ecosystem": "rpm", "distro": "amzn2", "repository": "core", "name": "curl"}

    def test_justification_only_from_a_flag_and_impact_from_the_threat(self) -> None:
        sts = {s.platform: s for s in parse(doc()).statements}
        assert all(s.justification is None for s in sts.values())  # Amazon gives no flag
        assert sts["amzn2"].impact_statement.startswith("Amazon Linux has not shipped the package")
        flagged = mutate(
            lambda d: d["vulnerabilities"][0].update(
                flags=[{"label": "component_not_present", "product_ids": ["amzn2:curl"]}]
            )
        )
        assert {s.platform: s.justification for s in parse(flagged).statements}["amzn2"] == "component_not_present"

    def test_times_are_the_documents_instants(self) -> None:
        sts = parse(doc("CVE-2024-6387"), "CVE-2024-6387").statements
        fixed = next(s for s in sts if s.status == "fixed")
        assert fixed.stated_at == "2024-06-26T00:00:00Z" and fixed.revised_at == "2024-07-04T00:00:00Z"
        assert fixed.advisories == ("ALAS2023-2024-649",)
        assert fixed.action_statement == "Update openssh on amzn2023 to the release in ALAS2023-2024-649."
        assert next(s for s in sts if s.status == "not_affected").stated_at == "2024-07-01T00:00:00Z"

    def test_the_rating_is_the_cvss_only(self) -> None:
        """No Amazon severity word (Q35c): the rating is the CVSS group's own, on the CVSS scale."""
        rating = parse(doc("CVE-2021-44228"), "CVE-2021-44228").rating
        assert rating == csaf.Rating(
            "CVE-2021-44228",
            "CRITICAL",
            "CVSS v3.1 qualitative severity rating (FIRST)",
            9.8,
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "3.1",
        )
        assert json.loads(amazon_json("CVE-2021-44228"))["severity"] == "Critical"  # Amazon's own word, not written

    def test_two_different_scores_at_one_version_give_no_rating(self) -> None:
        def two(d):  # type: ignore[no-untyped-def]
            extra = copy.deepcopy(d["vulnerabilities"][0]["scores"][0])
            extra["cvss_v3"]["baseScore"], extra["cvss_v3"]["vectorString"] = (
                9.0,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            )
            d["vulnerabilities"][0]["scores"].append(extra)

        assert parse(mutate(two)).rating is None

    @pytest.mark.parametrize(
        "change",
        [
            lambda d: d["document"].update(category="csaf_security_advisory"),
            lambda d: d["document"]["publisher"].update(namespace="https://example.invalid"),
            lambda d: d["vulnerabilities"][0].update(cve="CVE-2026-1"),
            lambda d: d["vulnerabilities"][0]["product_status"].update(first_fixed=["amzn2:curl"]),
            lambda d: d["vulnerabilities"][0]["product_status"]["known_affected"].append("amzn9:curl"),
            lambda d: d["product_tree"]["relationships"][0].update(category="optional_component_of"),
            lambda d: d["product_tree"]["relationships"][0].update(relates_to_product_reference="not-amazon-linux"),
            lambda d: d["vulnerabilities"][0].update(product_status={}),
            lambda d: d["product_tree"]["relationships"].append(copy.deepcopy(d["product_tree"]["relationships"][0])),
            lambda d: d["product_tree"]["branches"][0]["branches"].append(
                copy.deepcopy(d["product_tree"]["branches"][0]["branches"][-1])
            ),
            lambda d: d["vulnerabilities"][0].update(product_status={"fixed": [], "known_affected": []}),
            lambda d: d["product_tree"]["branches"][0]["branches"][-1]["product"].update(
                product_identification_helper={"purl": "pkg:rpm/redhat/curl"}
            ),
            lambda d: d["vulnerabilities"][0].update(
                flags=[{"label": "a", "product_ids": ["amzn2:curl"]}, {"label": "b", "product_ids": ["amzn2:curl"]}]
            ),
        ],
    )
    def test_a_document_the_mapper_cannot_place_whole_is_refused(self, change) -> None:  # type: ignore[no-untyped-def]
        with pytest.raises(IntegrityError):
            parse(mutate(change))

    def test_a_fixed_binary_with_no_fixed_source_refuses_the_document(self) -> None:
        def drop_src(d):  # type: ignore[no-untyped-def]
            status = d["vulnerabilities"][0]["product_status"]
            status["fixed"] = [p for p in status["fixed"] if not p.endswith(".src")]

        with pytest.raises(IntegrityError, match="no fixed source package"):
            parse(_mutate_doc("CVE-2024-6387", drop_src), "CVE-2024-6387")

    def test_a_fixed_binary_is_covered_only_by_a_source_its_own_advisory_fixes(self) -> None:
        """Another source fixed on the same platform and repository does not cover it (review round 1)."""
        cve_id = "CVE-2026-89550"

        def drop_one_advisorys_source(d):  # type: ignore[no-untyped-def]
            vuln = d["vulnerabilities"][0]
            group = next(
                r
                for r in vuln["remediations"]
                if any("kernel6.12-" in p and p.endswith(".src") for p in r["product_ids"])
            )
            src = {p for p in group["product_ids"] if p.endswith(".src")}
            group["product_ids"] = [p for p in group["product_ids"] if p not in src]
            vuln["product_status"]["fixed"] = [p for p in vuln["product_status"]["fixed"] if p not in src]

        assert any(s.platform == "amzn2023" for s in parse(doc(cve_id), cve_id).statements if s.status == "fixed")
        with pytest.raises(IntegrityError, match="no fixed source package in their advisory"):
            parse(_mutate_doc(cve_id, drop_one_advisorys_source), cve_id)

    @pytest.mark.parametrize(
        "change",
        [
            lambda d: d["product_tree"].update(relationships=[None]),
            lambda d: d["vulnerabilities"][0].update(flags=[{"label": "x", "product_ids": [["unhashable"]]}]),
            lambda d: d["vulnerabilities"][0].update(remediations=["not an object"]),
            lambda d: d["vulnerabilities"][0].update(flags=[{"label": "x", "product_ids": "amzn2:curl"}]),
            lambda d: d["vulnerabilities"][0]["product_status"].update(known_affected=[{"pid": 1}]),
        ],
    )
    def test_an_unexpected_shape_is_refused_never_raised_otherwise(self, change) -> None:  # type: ignore[no-untyped-def]
        with pytest.raises(IntegrityError):
            parse(mutate(change))

    def test_nesting_too_deep_to_read_is_refused(self) -> None:
        def deep(d):  # type: ignore[no-untyped-def]
            node: dict = {"category": "vendor", "name": "x"}
            top = node
            for _ in range(5000):
                child: dict = {"category": "vendor", "name": "x"}
                node["branches"] = [child]
                node = child
            d["product_tree"]["branches"] = [top]

        data = json.loads(doc())
        deep(data)
        try:
            body = json.dumps(data).encode()
        except RecursionError:
            pytest.skip("this interpreter cannot even serialise the nesting")
        with pytest.raises(IntegrityError):
            parse(body)


def _mutate_doc(cve_id: str, change) -> bytes:  # type: ignore[no-untyped-def]
    data = json.loads(doc(cve_id))
    change(data)
    return json.dumps(data).encode()


# -- the source -----------------------------------------------------------------------------------------------


def _changes(*rows: tuple[str, str]) -> bytes:
    return "".join(f'"{p}","{t}"\n' for p, t in rows).encode()


def _routes(body: bytes | None = None, changed: str = "2026-12-11T10:00:00Z", digest: bytes | None = None) -> dict:
    body = doc() if body is None else body
    return {
        METADATA_URL: ((CORPUS / "provider-metadata.json").read_bytes(), {}),
        VEX_DIR + "changes.csv": (_changes((PATH, changed), ("2024/cve-2024-6387.json", "2024-07-04T00:00:00Z")), {}),
        DOC_URL: (body, {}),
        DOC_URL + ".sha512": (digest if digest is not None else sha(body), {}),
    }


def _ctx(home, clock, opener, ids=(CVE,)):  # type: ignore[no-untyped-def]
    ctx = make_context(home, None, clock, _settings(), fetcher_for(opener))
    ctx.grid_ids = tuple(ids)
    ctx.csaf_max_concurrent_requests = 1
    return ctx


def _store(home):  # type: ignore[no-untyped-def]
    return RecordStore.open_writer(home, source.SOURCE)


def _urls(opener: FakeOpener) -> list[str]:
    return [url for url, _ in opener.requests]


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-2")
class TestSource:
    def test_reads_held_cves_only_and_an_unlisted_unheld_cve_is_left_unobserved(self, home, clock) -> None:
        opener = FakeOpener(_routes())
        with _store(home) as store:
            out = source.refresh(_ctx(home, clock, opener, ids=(CVE, "CVE-2099-0001", "GHSA-2222-3333-4444")), store)
            assert out.ok, out.error
            assert _urls(opener) == [METADATA_URL, VEX_DIR + "changes.csv", DOC_URL, DOC_URL + ".sha512"]
            assert (out.counts["published"], out.counts["absent"], out.counts["unlisted_unconfirmed"]) == (1, 0, 1)
            assert store.get(f"amazon/{CVE}").date_updated == "2026-12-11T10:00:00Z"
            assert store.get("amazon/CVE-2099-0001") is None  # no known path, so nothing can prove it absent (Q46b)
            assert source.stored_publisher(store, _settings().sources["csaf_vex"].feeds[0]) == AMAZON

    def test_an_unchanged_document_is_not_fetched_again(self, home, clock) -> None:
        with _store(home) as store:
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)
            again = FakeOpener(_routes())
            out = source.refresh(_ctx(home, clock, again), store)
            assert DOC_URL not in _urls(again) and out.counts["unchanged"] == 1
            newer = FakeOpener(_routes(changed="2026-12-12T00:00:00Z"))
            assert source.refresh(_ctx(home, clock, newer), store).counts["published"] == 1

    @pytest.mark.parametrize("status", [403, 429])
    def test_a_refusal_stops_the_source_for_the_run(self, home, clock, status) -> None:
        routes = _routes()
        routes[DOC_URL] = status
        with _store(home) as store:
            out = source.refresh(_ctx(home, clock, FakeOpener(routes)), store)
        assert not out.ok and f"HTTP {status}" in out.error

    def test_a_listed_document_not_served_is_a_failure_not_an_absence(self, home, clock) -> None:
        routes = _routes()
        routes[DOC_URL] = 404
        with _store(home) as store:
            out = source.refresh(_ctx(home, clock, FakeOpener(routes)), store)
            assert not out.ok and out.counts["failed"] == 1 and store.get(f"amazon/{CVE}") is None

    def test_an_unreadable_feed_marks_nothing_absent(self, home, clock) -> None:
        routes = _routes()
        routes[VEX_DIR + "changes.csv"] = 500
        with _store(home) as store:
            out = source.refresh(_ctx(home, clock, FakeOpener(routes), ids=(CVE, "CVE-2099-0001")), store)
            assert not out.ok and out.counts["feeds_failed"] == 1 and store.held_ids() == set()


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-5")
class TestSourceIntegrity:
    def test_a_tampered_body_is_quarantined_and_the_held_copy_kept(self, home, clock) -> None:
        with _store(home) as store:
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)
            tampered = doc().replace(b"known_not_affected", b"fixed")
            routes = _routes(body=tampered, changed="2026-12-12T00:00:00Z", digest=sha(doc()))
            out = source.refresh(_ctx(home, clock, FakeOpener(routes)), store)
            assert not out.ok and out.counts["quarantined"] == 1
            held = store.get(f"amazon/{CVE}")
            assert held.raw == doc() and held.date_updated == "2026-12-11T10:00:00Z"
            assert any("does not match" in reason for _, reason in store.quarantined())

    def test_a_document_that_cannot_be_read_whole_is_quarantined(self, home, clock) -> None:
        bad = mutate(lambda d: d["vulnerabilities"][0]["product_status"].update(first_fixed=["amzn2:curl"]))
        with _store(home) as store:
            out = source.refresh(_ctx(home, clock, FakeOpener(_routes(body=bad))), store)
            assert out.counts["quarantined"] == 1 and store.get(f"amazon/{CVE}") is None

    def test_a_document_of_an_unexpected_shape_is_quarantined_and_the_run_goes_on(self, home, clock) -> None:
        """A non-object relationship quarantines the one document; the source still reaches its other CVEs."""
        bad = mutate(lambda d: d["product_tree"].update(relationships=[None]))
        with _store(home) as store:
            out = source.refresh(_ctx(home, clock, FakeOpener(_routes(body=bad)), ids=(CVE, "CVE-2099-0001")), store)
            assert (out.counts["quarantined"], out.counts["unlisted_unconfirmed"]) == (1, 1)
            assert store.get(f"amazon/{CVE}") is None


# -- the plan and the cut-over --------------------------------------------------------------------------------


def _current(p: vex.Plan) -> list[dict]:
    return [e["node"] for e in p.envelopes if e["entity"]["entity_type"] == vex.STATEMENT_TYPE]


def _legacy_alas(cve_id: str = CVE) -> vex.Plan:
    """What the removed ``alas`` source wrote for a CVE, in its own shapes: one stream, statement and two edges per
    row, keyed ``["alas", CVE, platform, repository, package, Amazon status]``, and Amazon's rating ``alas:<CVE>``
    with its RATES edge. Rebuilt through the oracle so the retirement is tested on what was really on grids."""
    record = alas_oracle.parse_record(amazon_json(cve_id), cve_id)
    out = vex.Plan()
    streams: dict[str, str] = {}
    for n, st in enumerate(record.statements):
        stream_id = json.dumps([st.platform, st.repository, st.package])
        if stream_id not in streams:
            streams[stream_id] = f"legacy-stream-{cve_id}-{len(streams)}"
            out.envelopes.append(
                vex._node(streams[stream_id], vex.STREAM_TYPE, st.package, st.stream_key, vex.STREAM_DIMENSIONS)
            )
        ref = f"legacy-statement-{cve_id}-{n}"
        name = f"{st.cve_id} · {st.package} on {st.platform}/{st.repository}: {st.vendor_status}"
        fields = {
            "source": vex.PRODUCER,
            "source_key": st.source_key,
            "name": name,
            "state": vex.CURRENT,
            "status": st.status,
            "justification": None,
            "status_notes": f"Amazon Linux status: {st.vendor_status}",
            "impact_statement": None,
            "action_statement": None,
            "author": alas_oracle.ISSUER,
            "stated_at": None,
            "revised_at": None,
            "binary_packages": None,  # never written by the removed source, so null on every grid
        }
        out.envelopes.append(vex._node(ref, vex.STATEMENT_TYPE, name, fields, vex.STATEMENT_DIMENSIONS))
        out.envelopes.append(
            vex._edge(
                f"{ref}-assesses",
                vex.ASSESSES,
                ref,
                {"entity_type": vex.VULNERABILITY_TYPE, "key": {"vuln_id": cve_id}},
            )
        )
        out.envelopes.append(
            vex._edge(
                f"{ref}-product",
                vex.SCOPED_TO,
                ref,
                {"ref": streams[stream_id]},
                {"role": "product", "locator": f"rpm:{st.locator}"},
            )
        )
        out.written += 1
    r = record.rating
    assert r is not None
    node, edge = ratings.envelopes(
        ratings.Rating(
            f"{vex.RATING_PREFIX}{cve_id}",
            cve_id,
            alas_oracle.ISSUER,
            r.severity,
            alas_oracle.SCALE,
            cvss_score=r.cvss_score,
            cvss_vector=r.cvss_vector,
            cvss_version=r.cvss_version,
        ),
        f"legacy-rating-{cve_id}",
    )
    out.envelopes.extend((node, edge))
    out.ratings_current += 1
    return out


def _alas_ratings(p: vex.Plan) -> dict[str, dict]:
    return {
        e["node"]["source_key"]: e["node"] for e in p.envelopes if e["entity"]["entity_type"] == ratings.RATING_TYPE
    }


OBSERVED = [(csaf.AMAZON_LINUX_NAMESPACE, CVE)]


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-4")
class TestPlan:
    def test_statements_streams_and_edges_in_the_shared_shapes(self) -> None:
        p = vex_csaf.plan([parse(doc())], OBSERVED, [], [CVE])
        nodes = _current(p)
        assert p.written == 3 and {n["status"] for n in nodes} == {"not_affected", "affected"}
        assert all(n["source"] == "vuln_mosaic" and n["author"] == "Amazon Linux" for n in nodes)
        assert all(n["stated_at"] and n["revised_at"] for n in nodes)
        slugs = [e["edge"]["edge_type"] for e in p.envelopes if e["entity"]["entity_type"] == "edge"]
        assert slugs.count(vex.ASSESSES) == 3 and slugs.count(vex.SCOPED_TO) == 3

    def test_the_csaf_plan_never_touches_an_alas_claim(self) -> None:
        """The removed source's claims are the retirement's (req-vuln-mosaic-csaf-vex-9), never withdrawn twice."""
        legacy = _legacy_alas()
        p = vex_csaf.plan([parse(doc())], OBSERVED, _current(legacy), [CVE])
        vex_csaf.add_ratings(p, [parse(doc())], OBSERVED, _alas_ratings(legacy), [CVE])
        assert (p.written, p.withdrawn, p.ratings_current, p.ratings_withdrawn) == (3, 0, 1, 0)

    def test_a_changed_claim_withdraws_the_old_and_writes_the_new(self) -> None:
        first = vex_csaf.plan([parse(doc())], OBSERVED, [], [CVE])
        changed = mutate(
            lambda d: d["vulnerabilities"][0]["remediations"][0].update(
                category="no_fix_planned", details="Will not fix"
            )
        )
        p = vex_csaf.plan([parse(changed)], OBSERVED, _current(first), [CVE])
        assert p.withdrawn == 2 and p.written == 3

    def test_not_observed_not_held_or_another_publisher_is_never_withdrawn(self) -> None:
        rows = _current(vex_csaf.plan([parse(doc())], OBSERVED, [], [CVE]))
        other = [
            {**rows[0], "source_key": json.dumps(["csaf", "https://example.invalid", CVE, "a", "b", "c", "fixed"])}
        ]
        assert vex_csaf.plan([], [], rows, [CVE]).withdrawn == 0  # not observed
        assert vex_csaf.plan([], OBSERVED, rows, []).withdrawn == 0  # the vulnerability read left it out
        assert vex_csaf.plan([], OBSERVED, other, [CVE]).withdrawn == 0  # another publisher's claim
        assert vex_csaf.plan([], OBSERVED, rows, [CVE]).withdrawn == 3  # absent: every claim taken back

    def test_one_claim_read_twice_is_written_once(self) -> None:
        """Two records of one publisher's document (two feeds) never put one key twice in the batch (review round 2)."""
        p = vex_csaf.plan([parse(doc()), parse(doc())], OBSERVED, [], [CVE])
        vex_csaf.add_ratings(p, [parse(doc()), parse(doc())], OBSERVED, {}, [CVE])
        keys = [
            e["node"]["source_key"]
            for e in p.envelopes
            if e["entity"]["entity_type"] != "edge" and "source_key" in e["node"]
        ]
        assert len(keys) == len(set(keys)) and (p.written, p.ratings_current) == (3, 1)

    def test_no_statement_for_a_cve_no_vulnerability_node_holds(self) -> None:
        p = vex_csaf.plan([parse(doc())], OBSERVED, [], [])
        assert p.envelopes == [] and p.skipped_no_vulnerability == 3

    def test_the_two_key_readers_know_only_csaf_keys(self) -> None:
        csaf_key = json.dumps(["csaf", csaf.AMAZON_LINUX_NAMESPACE, CVE, "amzn2", "core", "curl", "fixed"])
        assert vex_csaf.owner_of_statement(csaf_key) == OBSERVED[0]
        assert vex_csaf.owner_of_statement(json.dumps(["alas", CVE, "amzn2", "core", "curl", "NotAffected"])) is None
        assert vex_csaf.owner_of_rating(f"csaf:{csaf.AMAZON_LINUX_NAMESPACE}:{CVE}") == OBSERVED[0]
        assert vex_csaf.owner_of_rating(f"alas:{CVE}") is None
        assert vex_csaf.owner_of_rating(f"cna:mitre:{CVE}#") is None


# -- retiring the removed alas source's claims (Q51b) ----------------------------------------------------------

REPLACED = CVE  # Amazon's CSAF document for it is in the store
UNREPLACED = "CVE-2024-6387"  # no CSAF document for it is in the store


def _states(envelopes: list[dict], entity_type: str) -> dict[str, str]:
    return {e["node"]["source_key"]: e["node"]["state"] for e in envelopes if e["entity"]["entity_type"] == entity_type}


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-9")
class TestRetirement:
    def test_every_alas_claim_is_withdrawn_replaced_or_not(self) -> None:
        """Both sides: the CVE a CSAF document replaced ends with its CSAF claims current and its alas ones withdrawn;
        the CVE no CSAF document replaced ends with its alas claims withdrawn and nothing current."""
        legacy = [_legacy_alas(REPLACED), _legacy_alas(UNREPLACED)]
        statements = [row for p in legacy for row in _current(p)]
        rated = {k: v for p in legacy for k, v in _alas_ratings(p).items()}
        retired = vex.retire_alas(statements, rated)
        cut = vex_csaf.plan([parse(doc())], OBSERVED, [], [REPLACED, UNREPLACED])
        vex_csaf.add_ratings(cut, [parse(doc())], OBSERVED, {}, [REPLACED, UNREPLACED])
        before = {row["source_key"]: row["state"] for row in statements}
        after = {**before, **_states(retired.envelopes + cut.envelopes, vex.STATEMENT_TYPE)}
        current = {k for k, state in after.items() if state == vex.CURRENT}
        assert {json.loads(k)[0] for k in current} == {"csaf"} and len(current) == 3
        assert {json.loads(k)[2] for k in current} == {REPLACED}
        withdrawn = {json.loads(k)[1] for k, state in after.items() if state == vex.WITHDRAWN}
        assert withdrawn == {REPLACED, UNREPLACED} and retired.withdrawn == len(statements)
        rating_states = {
            **_states(retired.envelopes, ratings.RATING_TYPE),
            **_states(cut.envelopes, ratings.RATING_TYPE),
        }
        assert rating_states == {
            f"alas:{REPLACED}": "withdrawn",
            f"alas:{UNREPLACED}": "withdrawn",
            f"csaf:{csaf.AMAZON_LINUX_NAMESPACE}:{REPLACED}": "current",
        }

    def test_a_withdrawal_resends_every_field_as_stored_and_no_edge(self) -> None:
        legacy = _legacy_alas(UNREPLACED)
        retired = vex.retire_alas(_current(legacy), _alas_ratings(legacy))
        assert all(e["entity"]["entity_type"] != "edge" for e in retired.envelopes)
        before = {n["source_key"]: n for n in _current(legacy)}
        for node in _current(retired):
            assert node == {**before[node["source_key"]], "state": vex.WITHDRAWN}
        (rating,) = [e["node"] for e in retired.envelopes if e["entity"]["entity_type"] == ratings.RATING_TYPE]
        assert rating == {**_alas_ratings(legacy)[f"alas:{UNREPLACED}"], "state": "withdrawn"}

    def test_only_alas_keys_are_retired(self) -> None:
        csaf_rows = _current(vex_csaf.plan([parse(doc())], OBSERVED, [], [CVE]))
        others = {f"csaf:{csaf.AMAZON_LINUX_NAMESPACE}:{CVE}": {"source_key": "x"}, f"cna:mitre:{CVE}#": {}}
        retired = vex.retire_alas(csaf_rows, others)
        assert retired.envelopes == [] and (retired.withdrawn, retired.ratings_withdrawn) == (0, 0)


class CsafGrid:
    def __init__(self, held=(CVE,), statements=(), rated=(), fail_on: str | None = None):  # type: ignore[no-untyped-def]
        self.held, self.statements, self.rated, self.fail_on = list(held), list(statements), list(rated), fail_on

    def execute(self, query, inputs):  # type: ignore[no-untyped-def]
        if self.fail_on and self.fail_on in query:
            raise RuntimeError("grid down")
        after = inputs.get("after", "")
        if vex.STATEMENT_TYPE in query:
            return {"rows": [r for r in self.statements if r["source_key"] > after]}
        if ratings.RATING_TYPE in query:
            return {"rows": [r for r in self.rated if r["source_key"] > after]}
        if "AS id" in query:
            return {"rows": [{"id": v} for v in sorted(self.held) if v > after]}
        return {"rows": []}

    def batch(self, ops, **kw):  # type: ignore[no-untyped-def]
        raise AssertionError("no patch expected")


def _seeded(home):  # type: ignore[no-untyped-def]
    feed = _settings().sources["csaf_vex"].feeds[0]
    with _store(home) as store, store.transaction():
        store.put(source.record_id(feed, CVE), source.PUBLISHED, "2026-12-11T10:00:00Z", doc())
        store.set_meta(f"namespace:{feed.name}", AMAZON.namespace)
        store.set_meta(f"author:{feed.name}", AMAZON.name)
    return home


def _enrich(home, grid, enabled=True):  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite

    settings = _settings() if enabled else run_settings({})
    return gridwrite.enrich_grid(
        settings, home, execute=grid.execute, submit=as_submit(grid.batch), overwrite_sources=(), precedence=("CNA",)
    )


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-6")
class TestHook:
    def test_statements_streams_and_rating_join_the_one_batch(self, home) -> None:
        legacy = _legacy_alas()
        out = _enrich(_seeded(home), CsafGrid(statements=_current(legacy), rated=_alas_ratings(legacy).values()))
        types = [n["entity"]["entity_type"] for n in out.grift_nodes]
        assert types.count(vex.STATEMENT_TYPE) == 6 and types.count(vex.STREAM_TYPE) == 3
        assert types.count(ratings.RATING_TYPE) == 2
        assert (out.vex_current, out.vex_withdrawn, out.ratings_current, out.ratings_withdrawn) == (3, 3, 1, 1)
        refs = [e["entity"]["ref"] for e in out.grift_nodes + out.grift_edges]
        assert len(refs) == len(set(refs)) and all(r.startswith(("csaf-", "alas-")) for r in refs)
        assert not out.csaf_vex_not_planned and not out.alas_retirement_not_planned

    def test_a_failed_read_plans_nothing_and_is_named(self, home) -> None:
        out = _enrich(_seeded(home), CsafGrid(fail_on=vex.STATEMENT_TYPE))
        assert out.grift_nodes == [] and out.csaf_vex_not_planned and out.alas_retirement_not_planned
        assert any(p.startswith("csaf_vex: no statement or rating was written") for p in out.problems)
        assert any(p.startswith("alas retirement: nothing was withdrawn") for p in out.problems)

    @pytest.mark.spec("req-vuln-mosaic-csaf-vex-9")
    def test_off_writes_no_csaf_claim_and_still_retires_the_alas_ones(self, home) -> None:
        """The retirement runs whatever sources are enabled: no source restates an alas claim any more."""
        legacy = _legacy_alas(UNREPLACED)
        grid = CsafGrid(held=(UNREPLACED,), statements=_current(legacy), rated=_alas_ratings(legacy).values())
        out = _enrich(_seeded(home), grid, enabled=False)
        assert {n["node"]["state"] for n in out.grift_nodes} == {"withdrawn"} and out.grift_edges == []
        assert (out.vex_current, out.vex_withdrawn, out.ratings_withdrawn) == (0, legacy.written, 1)
        assert not out.csaf_vex_not_planned and not out.problems

    def test_a_grid_with_no_alas_claims_retires_nothing(self, home) -> None:
        out = _enrich(_seeded(home), CsafGrid(), enabled=False)
        assert out.grift_nodes == [] and not out.problems and not out.alas_retirement_not_planned


@pytest.mark.django_db
@pytest.mark.spec("req-vuln-mosaic-csaf-vex-7")
@pytest.mark.spec("req-vuln-mosaic-csaf-vex-9")
def test_the_cut_over_lands_on_a_real_grid() -> None:
    """The removed source's claims for two CVEs are on the grid. A run with Amazon's CSAF document for one of them
    leaves that CVE's CSAF statements current on the same streams, and every alas claim withdrawn, the replaced
    CVE's and the unreplaced one's: no stream is left with two current statements for a CVE."""
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.models import Edge
    from tap_grid.registry import get_model_class
    from tap_grid.services import create_node

    for cve_id in (REPLACED, UNREPLACED):
        assert create_node(vex.VULNERABILITY_TYPE, {"vuln_id": cve_id}).success

    def land(envelopes: list[dict]) -> None:
        nodes = [e for e in envelopes if e["entity"]["entity_type"] != "edge"]
        edges = [e for e in envelopes if e["entity"]["entity_type"] == "edge"]
        result = grift_import(statements_document(nodes, edges))
        assert result.success, result.errors

    legacy = [_legacy_alas(REPLACED), _legacy_alas(UNREPLACED)]
    land([e for p in legacy for e in p.envelopes])
    statement = get_model_class(vex.STATEMENT_TYPE)
    rating = get_model_class(ratings.RATING_TYPE)
    streams = get_model_class(vex.STREAM_TYPE)
    legacy_count = sum(p.written for p in legacy)
    assert statement.objects.live().filter(state="current").count() == legacy_count
    stream_count = streams.objects.live().count()

    def as_row(row):  # type: ignore[no-untyped-def]
        out = {name: getattr(row, name) for name in vex.STATEMENT_FIELDS}
        for name in ("stated_at", "revised_at"):
            out[name] = out[name].isoformat() if out[name] is not None else None
        return out

    def held_ratings(prefix: str) -> dict[str, dict]:
        return {
            r.source_key: {
                n: getattr(r, n)
                for n in ("source_key", "issuer", "rating", "scale", "cvss_score", "cvss_vector", "cvss_version")
            }
            for r in rating.objects.live().filter(state="current", source_key__startswith=prefix)
        }

    current = [as_row(r) for r in statement.objects.live().filter(state="current")]
    record = parse(doc())
    held = [REPLACED, UNREPLACED]
    cut = vex_csaf.plan([record], OBSERVED, [r for r in current if vex_csaf.owner_of_statement(r["source_key"])], held)
    vex_csaf.add_ratings(cut, [record], OBSERVED, held_ratings("csaf:"), held)
    retired = vex.retire_alas(current, held_ratings(vex.RATING_PREFIX))
    land(cut.envelopes + retired.envelopes)
    land(cut.envelopes + retired.envelopes)  # a rerun keeps one node each

    live = statement.objects.live()
    assert live.filter(state="current").count() == 3 and live.filter(state="withdrawn").count() == legacy_count
    assert all(
        json.loads(s.source_key)[:3] == ["csaf", csaf.AMAZON_LINUX_NAMESPACE, REPLACED]
        for s in live.filter(state="current")
    )
    assert {json.loads(s.source_key)[1] for s in live.filter(state="withdrawn")} == {REPLACED, UNREPLACED}
    assert all(json.loads(s.source_key)[0] == "alas" for s in live.filter(state="withdrawn"))
    assert all(s.stated_at is not None for s in live.filter(state="current"))
    assert streams.objects.live().count() == stream_count  # the same streams, keyed the same way
    for stream in streams.objects.live():
        on_it = Edge.objects.live().filter(to_entity=stream.entity, edge_type=vex.SCOPED_TO)
        assert live.filter(entity__in=[e.from_entity for e in on_it], state="current").count() <= 1
    assert {r.source_key: r.state for r in rating.objects.live()} == {
        f"alas:{REPLACED}": "withdrawn",
        f"alas:{UNREPLACED}": "withdrawn",
        f"csaf:{csaf.AMAZON_LINUX_NAMESPACE}:{REPLACED}": "current",
    }
    # The withdrawn alas rating keeps its RATES edge from when it was written: the retirement re-sends no edge.
    assert Edge.objects.live().filter(edge_type=ratings.RATES).count() == 3


# -- absence is proved by the document's own 404, never by the list alone (Q46b) ------------------------------


def _unlisted_routes(doc_status: int | None = None) -> dict:
    """A second run whose change list leaves the CVE out; its held document answers 200 or ``doc_status``."""
    routes = _routes()
    routes[VEX_DIR + "changes.csv"] = (_changes(("2024/cve-2024-6387.json", "2024-07-04T00:00:00Z")), {})
    if doc_status is not None:
        routes[DOC_URL] = doc_status
    return routes


def _csaf_current() -> list[dict]:
    return _current(vex_csaf.plan([parse(doc())], OBSERVED, [], [CVE]))


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-8")
class TestAbsence:
    def test_a_truncated_list_withdraws_nothing(self, home, clock) -> None:
        with _store(home) as store:
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)
            opener = FakeOpener(_unlisted_routes())
            out = source.refresh(_ctx(home, clock, opener), store)
            assert DOC_URL in _urls(opener) and DOC_URL + ".sha512" not in _urls(opener)  # one GET, to check it
            assert (out.counts["absent"], out.counts["unlisted_unconfirmed"]) == (0, 1)
            assert store.get(f"amazon/{CVE}").state == source.PUBLISHED
        enriched = _enrich(home, CsafGrid(statements=_csaf_current()))
        # Nothing withdrawn; the three statements are as the grid holds them, so none is sent again (VM-22).
        assert (enriched.vex_withdrawn, enriched.vex_current, enriched.vex_unchanged) == (0, 0, 3)

    def test_an_empty_list_withdraws_nothing(self, home, clock) -> None:
        with _store(home) as store:
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)
            routes = _routes()
            routes[VEX_DIR + "changes.csv"] = (b"", {})
            source.refresh(_ctx(home, clock, FakeOpener(routes)), store)
            assert store.get(f"amazon/{CVE}").state == source.PUBLISHED
        assert _enrich(home, CsafGrid(statements=_csaf_current())).vex_withdrawn == 0

    def test_a_real_404_of_its_own_path_withdraws(self, home, clock) -> None:
        with _store(home) as store:
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)
            out = source.refresh(_ctx(home, clock, FakeOpener(_unlisted_routes(404))), store)
            assert out.ok and out.counts["absent"] == 1 and store.get(f"amazon/{CVE}").state == source.ABSENT
            again = FakeOpener(_unlisted_routes(404))
            source.refresh(_ctx(home, clock, again), store)
            assert DOC_URL not in _urls(again)  # once absent, not asked again while unlisted
        enriched = _enrich(home, CsafGrid(statements=_csaf_current()))
        assert (enriched.vex_withdrawn, enriched.vex_current) == (3, 0)

    @pytest.mark.parametrize("status", [500, 403])
    def test_a_check_that_does_not_answer_404_withdraws_nothing(self, home, clock, status) -> None:
        with _store(home) as store:
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)
            out = source.refresh(_ctx(home, clock, FakeOpener(_unlisted_routes(status))), store)
            assert not out.ok and store.get(f"amazon/{CVE}").state == source.PUBLISHED

    def test_a_held_document_with_no_known_path_is_kept_without_a_request(self, home, clock) -> None:
        """A document stored before its path was recorded cannot be checked, so it stays as held."""
        feed = _settings().sources["csaf_vex"].feeds[0]
        with _store(home) as store:
            with store.transaction():
                store.put(source.record_id(feed, CVE), source.PUBLISHED, "2026-12-11T10:00:00Z", doc())
            opener = FakeOpener(_unlisted_routes(404))
            out = source.refresh(_ctx(home, clock, opener), store)
            assert DOC_URL not in _urls(opener) and out.counts["unlisted_unconfirmed"] == 1
            assert store.get(f"amazon/{CVE}").state == source.PUBLISHED

    @pytest.mark.parametrize("status", [403, 429])
    def test_a_refusal_while_checking_stops_the_run_before_the_next_cve(self, home, clock, status) -> None:
        """The check GET goes through the same refusal path as every other request (review round 1 on #80)."""
        other_url = VEX_DIR + "2024/cve-2024-6387.json"
        first = _routes()
        first[other_url] = (doc("CVE-2024-6387"), {})
        first[other_url + ".sha512"] = (sha(doc("CVE-2024-6387")), {})
        ids = ("CVE-2024-6387", CVE)
        with _store(home) as store:
            assert source.refresh(_ctx(home, clock, FakeOpener(first), ids=ids), store).counts["published"] == 2
            second = _routes()
            second[VEX_DIR + "changes.csv"] = (b"", {})
            second[other_url] = status
            opener = FakeOpener(second)
            out = source.refresh(_ctx(home, clock, opener, ids=ids), store)
            assert not out.ok and f"HTTP {status}" in out.error
            assert other_url in _urls(opener) and DOC_URL not in _urls(opener)  # stopped before the next CVE
            assert {store.get(f"amazon/{c}").state for c in ids} == {source.PUBLISHED}

    def test_a_document_still_served_is_checked_again_only_once_the_check_ages(self, home, clock) -> None:
        """Newly unlisted: one GET. Still unlisted: none until max_age_days passes (review round 2 on #80)."""
        with _store(home) as store:
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)
            first = FakeOpener(_unlisted_routes())
            source.refresh(_ctx(home, clock, first), store)
            again = FakeOpener(_unlisted_routes())
            assert source.refresh(_ctx(home, clock, again), store).counts["unlisted_unconfirmed"] == 1
            assert DOC_URL in _urls(first) and DOC_URL not in _urls(again)
            later = lambda: clock() + timedelta(days=4)  # noqa: E731  past the default max_age_days of 3
            aged = FakeOpener(_unlisted_routes(404))
            assert source.refresh(_ctx(home, later, aged), store).counts["absent"] == 1
            assert DOC_URL in _urls(aged)

    def test_listed_again_then_unlisted_is_checked_at_once(self, home, clock) -> None:
        with _store(home) as store:
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)
            source.refresh(_ctx(home, clock, FakeOpener(_unlisted_routes())), store)
            source.refresh(_ctx(home, clock, FakeOpener(_routes())), store)  # listed again, unchanged
            dropped = FakeOpener(_unlisted_routes(404))
            assert source.refresh(_ctx(home, clock, dropped), store).counts["absent"] == 1


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-3")
def test_a_relationship_reusing_a_product_id_is_refused() -> None:
    """Otherwise whole and placeable: only the reused id is wrong (review round 3 on #80)."""

    def reuse(d):  # type: ignore[no-untyped-def]
        d["product_tree"]["relationships"][0]["full_product_name"]["product_id"] = "curl"
        status = d["vulnerabilities"][0]["product_status"]
        status["known_not_affected"] = ["curl" if p == "amzn2:curl" else p for p in status["known_not_affected"]]

    with pytest.raises(IntegrityError, match="defined twice"):
        parse(mutate(reuse))


# -- X5: one sample CVE's statements match Amazon's document, field by field ----------------------------------------

SAMPLE = "CVE-2021-47635"  # served at 2025/cve-2021-47635.json; recorded 2026-12-12, sha512 dbd35abe...61264
NOT_SHIPPED = (
    "Amazon Linux has not shipped the package affected by the security issue on this platform. It could also mean "
    "that the issue was already fixed by the time the platform was first released or that the vulnerable code path "
    "is disabled at build time."
)
# Read by hand from the recorded document's product_status, remediations and threats; it carries no flags.
SAMPLE_ROWS = {
    ("amzn2", "core", "kernel"): ("affected", None, None, "no_fix_planned: Will not fix"),
    ("amzn2", "kernel-5.4", "kernel"): ("affected", None, None, "no_fix_planned: Will not fix"),
    ("amzn2", "kernel-5.10", "kernel"): ("not_affected", None, NOT_SHIPPED, None),
    ("amzn2", "kernel-5.15", "kernel"): ("not_affected", None, NOT_SHIPPED, None),
    ("amzn2023", "core", "kernel"): ("not_affected", None, NOT_SHIPPED, None),
}


def _independent_rows(raw: bytes) -> dict[tuple[str, str, str], tuple]:
    """The same claims read straight from the CSAF JSON, sharing no code with csaf.py."""
    data = json.loads(raw)
    vuln = data["vulnerabilities"][0]
    words = {"known_affected": "affected", "known_not_affected": "not_affected", "fixed": "fixed"}
    rows = {}
    for kind, product_ids in vuln["product_status"].items():
        for pid in product_ids:
            platform, _, rest = pid.partition(":")
            repository, package = rest.split("/", 1) if "/" in rest else ("core", rest)
            action = next((f"{r['category']}: {r['details']}" for r in vuln.get("remediations", []) if pid in r["product_ids"]), None)
            impact = next((t["details"] for t in vuln.get("threats", []) if t["category"] == "impact" and pid in t["product_ids"]), None)
            flag = next((f["label"] for f in vuln.get("flags", []) if pid in f.get("product_ids", [])), None)
            rows[(platform, repository, package)] = (words[kind], flag, impact, action)
    return rows


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-2")
def test_a_sample_cves_statements_match_its_document_field_by_field() -> None:
    """X5's hit condition, pinned: CVE-2021-47635's statements match Amazon's document (status, platform,
    repository, package, justification, impact, action), read three ways that must agree."""
    raw = doc(SAMPLE)
    assert _independent_rows(raw) == SAMPLE_ROWS
    record = parse(raw, SAMPLE)
    assert record.author == "Amazon Linux" and {st.revised_at for st in record.statements} == {"2025-10-08T00:00:00Z"}
    planned = {
        (st.platform, st.repository, st.package): (st.status, st.justification, st.impact_statement, st.action_statement)
        for st in record.statements
    }
    assert planned == SAMPLE_ROWS


@pytest.mark.django_db
@pytest.mark.spec("req-vuln-mosaic-csaf-vex-6")
def test_the_sample_lands_on_a_real_grid_as_its_document_says() -> None:
    """The sample's plan imported into a real grid: each current statement, read back with the stream it is SCOPED_TO
    and the vulnerability it ASSESSES, matches the document."""
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.models import Edge
    from tap_grid.registry import get_model_class
    from tap_grid.services import create_node

    assert create_node(vex.VULNERABILITY_TYPE, {"vuln_id": SAMPLE}).success
    plan = vex_csaf.plan([parse(doc(SAMPLE), SAMPLE)], [(csaf.AMAZON_LINUX_NAMESPACE, SAMPLE)], [], [SAMPLE])
    nodes = [e for e in plan.envelopes if e["entity"]["entity_type"] != "edge"]
    edges = [e for e in plan.envelopes if e["entity"]["entity_type"] == "edge"]
    assert grift_import(statements_document(nodes, edges)).success
    statements = get_model_class(vex.STATEMENT_TYPE).objects.live().filter(state="current")
    streams = get_model_class(vex.STREAM_TYPE)
    vulnerability = get_model_class(vex.VULNERABILITY_TYPE).objects.live().get(vuln_id=SAMPLE)
    on_grid = {}
    for s in statements:
        out = Edge.objects.live().filter(from_entity=s.entity)
        stream = streams.objects.live().get(entity=out.get(edge_type=vex.SCOPED_TO).to_entity)
        assert out.get(edge_type=vex.ASSESSES).to_entity == vulnerability.entity
        assert (stream.ecosystem, s.author) == ("rpm", "Amazon Linux")
        on_grid[(stream.distro, stream.repository, stream.name)] = (s.status, s.justification, s.impact_statement, s.action_statement)
    assert on_grid == SAMPLE_ROWS


# -- Q59: documents fetched N at a time, applied in CVE order -------------------------------------------------------

PARALLEL = ("CVE-2021-44228", "CVE-2021-47635", "CVE-2024-6387", "CVE-2026-124333", "CVE-2026-89550")


def _ppath(cve_id: str) -> str:
    return f"{cve_id[4:8]}/{cve_id.lower()}.json"


class _Tracking(FakeOpener):
    """Serves the routes slowly enough that fetches overlap, and records how many were in flight at once."""

    def __init__(self, routes) -> None:  # type: ignore[no-untyped-def]
        import threading

        super().__init__(routes)
        self.lock, self.in_flight, self.peak = threading.Lock(), 0, 0

    def open(self, request, timeout):  # type: ignore[no-untyped-def]
        import time as _time

        with self.lock:
            self.in_flight += 1
            self.peak = max(self.peak, self.in_flight)
        try:
            _time.sleep(0.05)
            return super().open(request, timeout)
        finally:
            with self.lock:
                self.in_flight -= 1


def _parallel_routes(**override: object) -> dict:
    rows = [(_ppath(c), "2026-12-12T00:00:00Z") for c in PARALLEL]
    routes = {
        METADATA_URL: ((CORPUS / "provider-metadata.json").read_bytes(), {}),
        VEX_DIR + "changes.csv": (_changes(*rows), {}),
    }
    for cve_id in PARALLEL:
        url = VEX_DIR + _ppath(cve_id)
        routes[url] = (doc(cve_id), {})
        routes[url + ".sha512"] = (sha(doc(cve_id)), {})
    routes.update(override)
    return routes


def _run_at(home, clock, routes, width):  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic.progress import Progress

    from tap_cares.run_report import RunReport

    report = RunReport()
    opener = _Tracking(routes)
    ctx = _ctx(home, clock, opener, ids=PARALLEL)
    ctx.csaf_max_concurrent_requests = width
    ctx.progress = Progress(report)
    with _store(home) as store:
        out = source.refresh(ctx, store)
        held = {cve_id: store.get(f"amazon/{cve_id}") for cve_id in PARALLEL}
    return out, held, report, opener


@pytest.mark.spec("req-vuln-mosaic-csaf-vex-10")
class TestConcurrentFetch:
    def test_n_at_once_all_verified_and_the_same_as_one_at_a_time(self, tmp_path, clock, monkeypatch) -> None:
        results = {}
        for width in (1, 4):
            home = tmp_path / f"w{width}"
            home.mkdir()
            out, held, report, opener = _run_at(home, clock, _parallel_routes(), width)
            assert out.ok, out.error
            assert all(h is not None and h.state == source.PUBLISHED and h.raw == doc(c) for c, h in held.items())
            assert opener.peak == width, f"{opener.peak} in flight at width {width}"
            results[width] = (out.counts, [(e["message_code"], e["message_data"]) for e in report.entries("info") + report.entries("warn")])
        assert results[1] == results[4], "the counts and the messages are the same at any width, in the same order"

    def test_one_failure_does_not_hide_the_others(self, home, clock) -> None:
        bad_digest = VEX_DIR + _ppath(PARALLEL[1]) + ".sha512"
        not_served = VEX_DIR + _ppath(PARALLEL[3])
        out, held, report, _ = _run_at(home, clock, _parallel_routes(**{bad_digest: (sha(b"other"), {}), not_served: 503}), 4)
        assert (out.counts["published"], out.counts["quarantined"], out.counts["failed"]) == (3, 1, 1)
        assert held[PARALLEL[1]] is None and held[PARALLEL[3]] is None
        assert all(held[c] is not None for c in (PARALLEL[0], PARALLEL[2], PARALLEL[4]))
        warned = [(e["message_code"], e["message_data"]["cve"]) for e in report.entries("warn")]
        assert warned == [("CSAF_DOCUMENT_QUARANTINED", PARALLEL[1]), ("CSAF_DOCUMENT_SKIPPED", PARALLEL[3])], "in CVE order"
        assert "does not match" in report.entries("warn")[0]["message_data"]["reason"]
        assert report.entries("warn")[1]["message_data"]["status"] == 503

    def test_a_refusal_stops_the_source_and_nothing_after_it_is_applied(self, home, clock) -> None:
        refused = VEX_DIR + _ppath(PARALLEL[2])
        out, held, report, opener = _run_at(home, clock, _parallel_routes(**{refused: 429}), 4)
        assert not out.ok and "HTTP 429" in out.error
        assert [c for c in PARALLEL if held[c] is not None] == list(PARALLEL[:2]), "the ones before it, in CVE order, only"
        # Review round 1 (#96): no document is started once Amazon has refused; the ones already in flight finish and
        # are counted with every other request, so the count is what was actually sent.
        requested = [url for url, _ in opener.requests]
        assert VEX_DIR + _ppath(PARALLEL[4]) not in requested, "the fifth document was started after the 429"
        documents = [u for u in requested if u not in (METADATA_URL, VEX_DIR + "changes.csv")]  # those two: the feed's fetcher
        assert report.progress()["counts"]["csaf_vex.http.requests"] == len(documents)

    def test_an_undeclared_width_is_refused_naming_the_key_and_nothing_is_fetched(self, home, clock) -> None:
        opener = FakeOpener(_parallel_routes())
        ctx = _ctx(home, clock, opener, ids=PARALLEL)
        ctx.csaf_max_concurrent_requests = None
        with _store(home) as store:
            out = source.refresh(ctx, store)
        assert not out.ok and "csaf_vex_max_concurrent_requests" in out.error and opener.requests == []


@pytest.mark.spec("req-vuln-mosaic-enrich-17")
def test_a_version_2_configuration_is_refused_until_the_width_is_declared() -> None:
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import VulnMosaicRefreshCollector as cls

    from tap_cares.run_configuration import check_declaration, validation_errors

    with pytest.raises(ValueError, match="csaf_vex_max_concurrent_requests"):
        cls.CONFIG_MIGRATIONS[3]({"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA"]})
    declaration = check_declaration(cls)
    base = {"cvss_overwrite_sources": [], "cvss_source_precedence": ["CNA"], **GRID_ON}
    assert validation_errors(declaration, base), "required: nothing defaults it"
    assert validation_errors(declaration, {**base, "csaf_vex_max_concurrent_requests": 0})
    assert validation_errors(declaration, {**base, "csaf_vex_max_concurrent_requests": 1}) == []
    assert validation_errors(declaration, {**base, "csaf_vex_max_concurrent_requests": 64}) == [], "no ceiling of our own"


def test_a_document_starting_after_a_refusal_sends_no_request(home, clock) -> None:
    """Review round 2 (#96): a worker that starts once the refusal is known sends nothing."""
    import threading

    from tap_plugin.vuln_mosaic.sources.csaf_vex import _fetch_one

    opener = FakeOpener(_parallel_routes())
    ctx = _ctx(home, clock, opener, ids=PARALLEL)
    refused = threading.Event()
    refused.set()
    got = _fetch_one(ctx, csaf_settings_feed(), _ppath(PARALLEL[0]), refused)
    assert (got.requests, got.error, opener.requests) == (0, None, [])


def csaf_settings_feed():  # type: ignore[no-untyped-def]
    return _settings().sources["csaf_vex"].feeds[0]
