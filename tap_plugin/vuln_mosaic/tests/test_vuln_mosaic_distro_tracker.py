"""The Ubuntu and Debian security trackers as VEX statements and ratings (req-vuln-mosaic-distro-tracker).

The files under ``corpus/trackers`` are real, read 2026-12-28: two Ubuntu CVE Tracker files from
``git.launchpad.net/ubuntu-cve-tracker/plain/`` (one ``active``, one ``retired``) and a slice of the Debian
security tracker's ``/tracker/data/json`` holding six (package, CVE) entries whole. Issue #111's scenario
(CVE-2099-0012, ``examplelib``) is invented in the tracker's own formats.
"""

from __future__ import annotations

import gzip
import json
import re
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from tap_plugin.vuln_mosaic import files, ratings, vex, vex_distro
from tap_plugin.vuln_mosaic.integrity import IntegrityError
from tap_plugin.vuln_mosaic.settings import SettingsError
from tap_plugin.vuln_mosaic.staleness import DatasetFacts
from tap_plugin.vuln_mosaic.sources import debian_security_tracker as debian_source
from tap_plugin.vuln_mosaic.sources import ubuntu_cve_tracker as ubuntu_source
from tap_plugin.vuln_mosaic.store import RecordStore
from tap_plugin.vuln_mosaic.tracker_debian import MAX_DOWNLOAD_BYTES, read_tracker, word_for
from tap_plugin.vuln_mosaic.tracker_ubuntu import parse_uct, split_release

from .conftest import FakeOpener, as_submit, fetcher_for, make_context, run_settings

CORPUS = Path(__file__).parent / "corpus" / "trackers"
OPENSSL = "CVE-2026-95690"  # active: needs-triage, deferred, needed, not-affected and DNE in one file
LOG4SHELL = "CVE-2021-44228"  # retired: released, ignored, not-affected, DNE
SCENARIO = "CVE-2099-0012"
UBUNTU_RELEASES = ["jammy", "noble", "esm-apps/jammy", "esm-infra/focal", "fips-updates/jammy"]
DEBIAN_RELEASES = ["bookworm", "trixie"]


def uct(name: str) -> bytes:
    return (CORPUS / name).read_bytes()


def debian_slice() -> dict[str, Any]:
    return json.loads((CORPUS / "debian-tracker-slice.json").read_text())


def scenario_uct(word: str = "deferred", priority: str = "low") -> bytes:
    return (
        f"Candidate: {SCENARIO}\nPublicDate: 2099-01-02 00:00:00 UTC\nReferences:\nDescription:\n An invented issue.\n"
        f"Notes:\nBugs:\nPriority: {priority}\nDiscovered-by:\nAssigned-to:\nCVSS:\n\n"
        f"Patches_examplelib:\nupstream_examplelib: needs-triage\njammy_examplelib: {word} (waiting on upstream)\n"
        "noble_examplelib: DNE\n"
    ).encode()


def scenario_debian(word_entry: dict[str, Any] | None = None) -> dict[str, Any]:
    entry = word_entry or {
        "status": "open",
        "repositories": {"bookworm": "1.0-1"},
        "urgency": "low",
        "nodsa": "Minor issue; the fix would change the library's behaviour",
        "nodsa_reason": "ignored",
    }
    return {"examplelib": {SCENARIO: {"description": "invented", "scope": "local", "releases": {"bookworm": entry}}}}


def settings(**sources: dict[str, Any]):  # type: ignore[no-untyped-def]
    return run_settings({"sources": sources})


def both():  # type: ignore[no-untyped-def]
    return settings(
        ubuntu_cve_tracker={"enabled": True, "releases": UBUNTU_RELEASES},
        debian_security_tracker={"enabled": True, "releases": DEBIAN_RELEASES},
    )


# -- settings ----------------------------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-1")
class TestSettings:
    def test_off_by_default(self) -> None:
        s = run_settings({})
        assert not s.sources["ubuntu_cve_tracker"].enabled and not s.sources["debian_security_tracker"].enabled

    @pytest.mark.parametrize("name", ["ubuntu_cve_tracker", "debian_security_tracker"])
    @pytest.mark.parametrize("given", [{"enabled": True}, {"enabled": True, "releases": []}])
    def test_an_enabled_tracker_names_its_releases(self, name: str, given: dict[str, Any]) -> None:
        with pytest.raises(SettingsError, match=f"sources.{name}.releases"):
            settings(**{name: given})

    @pytest.mark.parametrize(
        ("name", "bad"),
        [
            ("ubuntu_cve_tracker", "Jammy"),
            ("ubuntu_cve_tracker", "a/b/c"),
            ("ubuntu_cve_tracker", "../jammy"),
            ("debian_security_tracker", "esm-infra/bookworm"),
            ("debian_security_tracker", "bookworm\n"),
        ],
    )
    def test_a_malformed_release_is_refused(self, name: str, bad: str) -> None:
        with pytest.raises(SettingsError, match="releases"):
            settings(**{name: {"enabled": True, "releases": [bad]}})

    def test_releases_are_kept_as_written(self) -> None:
        s = both()
        assert s.sources["ubuntu_cve_tracker"].releases == tuple(UBUNTU_RELEASES)
        assert s.sources["debian_security_tracker"].releases == tuple(DEBIAN_RELEASES)

    @pytest.mark.parametrize("name", ["ubuntu_cve_tracker", "debian_security_tracker"])
    def test_no_mirror_in_this_version(self, name: str) -> None:
        with pytest.raises(SettingsError, match="mirror"):
            run_settings({"mirror": {name: "/somewhere"}})


# -- Ubuntu: the file, the source -------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-4")
@pytest.mark.spec("req-vuln-mosaic-distro-tracker-14")
class TestUbuntuFile:
    def test_a_real_file_is_read_whole(self) -> None:
        record = parse_uct(uct(f"uct-active-{OPENSSL}"), OPENSSL)
        assert record.priority == "medium" and record.priority_overrides == {}
        rows = {(r.release, r.package): (r.status, r.note) for r in record.rows}
        assert rows[("jammy", "openssl")] == ("deferred", "https://github.com/openssl/openssl/pull/33620")
        assert rows[("esm-infra/bionic", "openssl")] == ("needs-triage", None)
        assert rows[("jammy", "nodejs")] == ("needed", None)
        assert rows[("noble", "nodejs")] == ("not-affected", "uses system openssl")
        assert rows[("jammy", "openssl-fips")] == ("DNE", None)

    def test_a_retired_file_with_patch_links_is_read_whole(self) -> None:
        record = parse_uct(uct(f"uct-retired-{LOG4SHELL}"), LOG4SHELL)
        rows = {(r.release, r.package): (r.status, r.note) for r in record.rows}
        assert record.priority == "high"
        assert rows[("xenial", "apache-log4j2")] == ("ignored", "end of standard support")
        assert rows[("focal", "apache-log4j2")] == ("released", "2.15.0-0.20.04.1")
        assert rows[("trusty/esm", "apache-log4j2")] == ("DNE", None)

    def test_every_word_maps_and_is_kept(self) -> None:
        for word, status in vex_distro.UBUNTU_STATUS.items():
            record = parse_uct(scenario_uct(word), SCENARIO)
            claims, dne = vex_distro.ubuntu_claims(record, ["jammy", "noble"])
            assert [c.word for c in claims] == [word] and claims[0].status == status and dne == 1
            assert json.loads(claims[0].source_key) == ["ubuntu-uct", SCENARIO, "jammy", "examplelib", word]
            assert f"Ubuntu CVE Tracker status: {word}" in vex_distro.statement_fields(claims[0])["status_notes"]

    @pytest.mark.parametrize(
        "raw",
        [
            scenario_uct("fixed-ish"),  # an unknown word
            scenario_uct().replace(b"jammy_examplelib", b"jammy-examplelib"),  # a status line that does not parse
            scenario_uct() + b"jammy_examplelib: needed\n",  # stated twice, after the blank line ends the block
            scenario_uct().replace(b"Candidate: " + SCENARIO.encode(), b"Candidate: CVE-2099-0013"),
            b"\xff\xfe not utf-8",
            # Review round 2 on #112: a status row the parser would otherwise skip, and so read as withdrawn.
            scenario_uct().replace(b"jammy_examplelib:", b" jammy_examplelib:"),  # indented
            scenario_uct() + b"\njammy_examplelib: needed\n",  # outside a block, and stated twice
            scenario_uct() + b"\njammy_otherlib: fixed-ish\n",  # outside a block, an unknown word
            scenario_uct() + b"\njammy_otherlib:\n",  # outside a block, no word
            scenario_uct() + b"\nJammy_otherlib: needed\n",  # outside a block, a status word under a key that is no release key
            scenario_uct() + b"\n jammy_otherlib: needed\n",  # outside a block, indented
        ],
    )
    def test_a_file_that_cannot_be_placed_whole_is_refused(self, raw: bytes) -> None:
        with pytest.raises(IntegrityError):
            parse_uct(raw, SCENARIO)

    def test_a_status_line_outside_a_patches_block_is_read_as_it_states(self) -> None:
        """The tracker's older files have no ``Patches_`` line: their status lines follow the headers, and each
        names its own release and package. They are read, not refused, so one line for a release that ended
        years ago does not cost the CVE its statements on the listed releases (VM-27)."""
        old = (
            f"PublicDate: 2099-01-02 00:00:00 UTC\nCandidate: {SCENARIO}\nReferences:\nDescription:\n An invented issue.\n"
            "Notes:\nPriority: medium\nDiscovered-by:\nAssigned-to:\nCVSS:\n\nBugs:\n"
            "dapper_examplelib: ignored (end of life)\nesm-infra/focal_examplelib: released (1.0-2)\n"
            "upstream_examplelib: needs-triage\n"
        ).encode()
        rows = {(r.release, r.package): (r.status, r.note) for r in parse_uct(old, SCENARIO).rows}
        assert rows == {
            ("dapper", "examplelib"): ("ignored", "end of life"),
            ("esm-infra/focal", "examplelib"): ("released", "1.0-2"),
            ("upstream", "examplelib"): ("needs-triage", None),
        }
        after_blank = scenario_uct().replace(b"\njammy_examplelib:", b"\n\njammy_examplelib:")
        assert parse_uct(after_blank, SCENARIO).rows == parse_uct(scenario_uct(), SCENARIO).rows
        claims, _dne = vex_distro.ubuntu_claims(parse_uct(old, SCENARIO), ["esm-infra/focal"])
        assert [(c.release, c.word) for c in claims] == [("esm-infra/focal", "released")], "a release not listed writes nothing"

    def test_a_per_package_priority_override_is_read(self) -> None:
        raw = scenario_uct().replace(b"Priority: low\n", b"Priority: low\nPriority_examplelib: high\n")
        assert parse_uct(raw, SCENARIO).priority_overrides == {"examplelib": "high"}


URL = ubuntu_source.BASE


TREE = "https://git.launchpad.net/ubuntu-cve-tracker/tree/"
# The directory listings unread (the first answers 500): the source falls back to asking for each file, which
# is the path the per-file tests below are about.
LISTINGS_DOWN = {f"{TREE}{d}": 500 for d in ubuntu_source.DIRECTORIES}


def _listing(directory: str, names=(), whole: bool = True) -> tuple[bytes, dict[str, str]]:
    """A directory's listing page, in the shape the tracker's web view serves; ``whole=False`` cuts it short."""
    rows = "".join(
        f"<tr><td class='ls-mode'>-rw-r--r--</td><td><a class='ls-blob' href='/ubuntu-cve-tracker/tree/{directory}/{n}'>{n}</a></td></tr>\n"
        for n in (*names, "Makefile")
    )
    head = "<tr class='nohover'><th class='left'>Mode</th><th class='left'>Name</th></tr>\n"
    page = f"<html><body><div id='cgit'><table summary='tree listing' class='list'>\n{head}{rows}</table>\n"
    if whole:
        page += "<div class='footer'>generated by cgit</div>\n</div>\n</body>\n</html>\n"
    return page.encode(), {}


def _listings(active=(), retired=(), ignored=()) -> dict[str, Any]:
    return {f"{TREE}active": _listing("active", active), f"{TREE}retired": _listing("retired", retired), f"{TREE}ignored": _listing("ignored", ignored)}


def _files(opener) -> list[str]:  # type: ignore[no-untyped-def]
    """The per-file requests made, without the listing reads."""
    return [u for u, _ in opener.requests if not u.startswith(TREE)]


def _ubuntu_ctx(home, clock, routes, ids=(OPENSSL,), s=None):  # type: ignore[no-untyped-def]
    opener = FakeOpener({**LISTINGS_DOWN, **routes})
    ctx = make_context(home, None, clock, settings=s or both(), fetcher=fetcher_for(opener))
    return replace(ctx, grid_ids=tuple(ids)), opener


def _ubuntu_store(home):  # type: ignore[no-untyped-def]
    return RecordStore.open_writer(home, ubuntu_source.SOURCE)


def _refresh_ubuntu(ctx):  # type: ignore[no-untyped-def]
    with _ubuntu_store(ctx.home) as store:
        return ubuntu_source.refresh(ctx, store)


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-2")
class TestUbuntuPerCve:
    def test_only_the_grids_cves_one_file_each(self, home, clock) -> None:
        routes = {f"{URL}active/{OPENSSL}": (uct(f"uct-active-{OPENSSL}"), {})}
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=(OPENSSL, "GHSA-2222-3333-4444", "MAL-2026-1"))
        out = _refresh_ubuntu(ctx)
        assert out.ok and out.counts["published"] == 1
        assert _files(opener) == [f"{URL}active/{OPENSSL}"]

    def test_a_held_file_is_read_again_only_once_it_ages(self, home, clock) -> None:
        routes = {f"{URL}active/{OPENSSL}": (uct(f"uct-active-{OPENSSL}"), {})}
        ctx, opener = _ubuntu_ctx(home, clock, routes)
        _refresh_ubuntu(ctx)
        _refresh_ubuntu(ctx)
        assert len(opener.requests) == 2, "the first run: one listing read and one file; the second: nothing is due, nothing is asked"
        later = replace(ctx, now=lambda: clock() + timedelta(days=4))
        assert _refresh_ubuntu(later).counts["published"] == 1 and len(_files(opener)) == 2


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-15")
class TestUbuntuListings:
    def test_a_cve_the_tracker_lacks_costs_no_request(self, home, clock) -> None:
        ctx, opener = _ubuntu_ctx(home, clock, _listings(active=(OPENSSL,)), ids=(SCENARIO, LOG4SHELL))
        out = _refresh_ubuntu(ctx)
        assert out.ok and out.counts["absent"] == 2 and _files(opener) == []
        assert [u for u, _ in opener.requests] == [f"{TREE}active", f"{TREE}retired", f"{TREE}ignored"]
        with _ubuntu_store(home) as store:
            assert store.get(SCENARIO).state == ubuntu_source.ABSENT

    def test_a_listed_file_is_asked_for_where_it_is_listed(self, home, clock) -> None:
        routes = {**_listings(retired=(LOG4SHELL,)), f"{URL}retired/{LOG4SHELL}": (uct(f"uct-retired-{LOG4SHELL}"), {})}
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=(LOG4SHELL,))
        assert _refresh_ubuntu(ctx).counts["published"] == 1
        assert _files(opener) == [f"{URL}retired/{LOG4SHELL}"], "one request, and none to active/ first"

    def test_nothing_due_reads_no_listing(self, home, clock) -> None:
        routes = {**_listings(active=(OPENSSL,)), f"{URL}active/{OPENSSL}": (uct(f"uct-active-{OPENSSL}"), {})}
        ctx, opener = _ubuntu_ctx(home, clock, routes)
        _refresh_ubuntu(ctx)
        opener.requests.clear()
        _refresh_ubuntu(ctx)
        assert opener.requests == []

    @pytest.mark.parametrize("broken", [500, "cut short"])
    def test_a_listing_not_read_whole_falls_back_and_withdraws_nothing(self, home, clock, broken) -> None:
        routes = {**_listings(), f"{URL}active/{SCENARIO}": (scenario_uct(), {})}
        routes[f"{TREE}retired"] = 500 if broken == 500 else _listing("retired", whole=False)
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=(SCENARIO,))
        out = _refresh_ubuntu(ctx)
        # active/ lists nothing, and that is not believed: one listing is unread, so none is used.
        assert out.counts["published"] == 1 and out.counts["absent"] == 0 and _files(opener) == [f"{URL}active/{SCENARIO}"]
        assert f"{TREE}ignored" not in [u for u, _ in opener.requests], "the rest are not read once one is unread"

    def test_a_held_file_gone_from_the_listings_is_confirmed_file_by_file_before_it_is_absent(self, home, clock) -> None:
        routes = {**_listings(active=(SCENARIO,)), f"{URL}active/{SCENARIO}": (scenario_uct(), {})}
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=(SCENARIO,))
        _refresh_ubuntu(ctx)
        later = replace(ctx, now=lambda: clock() + timedelta(days=4))
        opener.routes.update(_listings())  # the listings no longer name it, and the file still answers
        opener.requests.clear()
        assert _refresh_ubuntu(later).counts["published"] == 1, "a listing alone withdraws nothing"
        assert _files(opener) == [f"{URL}active/{SCENARIO}"]
        with _ubuntu_store(home) as store:
            assert store.get(SCENARIO).state == ubuntu_source.PUBLISHED
        opener.routes.update({f"{URL}{d}/{SCENARIO}": 404 for d in ubuntu_source.DIRECTORIES})
        opener.requests.clear()
        again = replace(ctx, now=lambda: clock() + timedelta(days=8))
        assert _refresh_ubuntu(again).counts["absent"] == 1 and len(_files(opener)) == 3
        with _ubuntu_store(home) as store:
            assert store.get(SCENARIO).state == ubuntu_source.ABSENT

    def test_a_listed_file_that_has_moved_since_is_still_found(self, home, clock) -> None:
        routes = {**_listings(active=(LOG4SHELL,)), f"{URL}active/{LOG4SHELL}": 404, f"{URL}retired/{LOG4SHELL}": (uct(f"uct-retired-{LOG4SHELL}"), {})}
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=(LOG4SHELL,))
        assert _refresh_ubuntu(ctx).counts["published"] == 1
        assert _files(opener) == [f"{URL}active/{LOG4SHELL}", f"{URL}retired/{LOG4SHELL}"]

    @pytest.mark.parametrize("status", [403, 429])
    def test_a_refused_listing_stops_the_source(self, home, clock, status: int) -> None:
        ctx, opener = _ubuntu_ctx(home, clock, {**_listings(), f"{TREE}active": status}, ids=(SCENARIO,))
        out = _refresh_ubuntu(ctx)
        assert not out.ok and "refused" in (out.error or "") and _files(opener) == []

    def test_only_a_cve_named_file_is_a_listed_cve(self) -> None:
        body, _ = _listing("active", ("CVE-2099-0012", "CVE-2099-0012.orig", "README"))
        assert ubuntu_source.listed(body, "active") == {"CVE-2099-0012"}
        assert ubuntu_source.listed(_listing("active", ("CVE-2099-0012",), whole=False)[0], "active") is None
        assert ubuntu_source.listed(_listing("retired", ("CVE-2099-0012",))[0], "active") is None, "another directory's rows are not this one's"

    def test_a_row_quoted_another_way_is_still_read(self) -> None:
        """The page is read by the standard HTML parser, so quoting, case and attribute order do not hide an entry."""
        page, _ = _listing("active", ("CVE-2099-0012",))
        other = b'<TR><TD class="ls-mode">-rw-r--r--</TD><td><a href="/ubuntu-cve-tracker/tree/active/CVE-2099-0044" class="txt ls-blob">CVE-2099-0044</a></td></TR>\n</table>'
        assert ubuntu_source.listed(page.replace(b"</table>", other), "active") == {"CVE-2099-0012", "CVE-2099-0044"}

    def test_a_directory_named_like_a_cve_is_an_entry_and_not_a_cve_file(self, home, clock) -> None:
        """Review of the 0.14 backport: only a CVE-named file is a listed CVE (-15). A directory with such a name
        is a row the page accounts for, and nothing asks for it as a file."""
        page, headers = _listing("active", ("CVE-2099-0012",))
        folder = b"<tr><td class='ls-mode'>d---------</td><td><a class='ls-dir' href='/ubuntu-cve-tracker/tree/active/CVE-2099-0044'>CVE-2099-0044</a></td></tr>\n</table>"
        assert ubuntu_source.listed(page.replace(b"</table>", folder), "active") == {"CVE-2099-0012"}

    @pytest.mark.parametrize(
        "change",
        [
            lambda page: page.replace(b"'", b'"'),  # the same page with double-quoted attributes
            lambda page: page.replace(b"class='ls-blob'", b"class='entry'"),  # a renamed link class
            lambda page: re.sub(rb"<tr>.*?</tr>\n", b"", page),  # a whole page that names no entry at all
            # One row in another shape among rows read: the page is whole, and one entry is not accounted for.
            lambda page: page.replace(b"</table>", b"<TR><td>-rw-r--r--</td><td>CVE-2099-0044</td></TR>\n</table>"),
            lambda page: page.replace(b"</table>", b"<tr><td><a class='ls-blob' href='/ubuntu-cve-tracker/tree/active/a'>a</a><a class='ls-blob' href='/ubuntu-cve-tracker/tree/active/b'>b</a></td></tr>\n</table>"),
            lambda page: page.replace(b"</table>", b"<tr><td><a class='ls-blob' href='/ubuntu-cve-tracker/tree/active/sub/CVE-2099-0044'>x</a></td></tr>\n</table>"),
            lambda page: page.replace(b"</table>", b"<tr><th>more</th></tr>\n</table>"),
            lambda page: page.replace(b"</table>", b"</table><table summary='tree listing'><tr><th>Mode</th></tr></table>"),
            lambda page: page.replace(b"</table>", b""),
            lambda page: page.replace(b"tree/active/CVE-2099-0012'", b"tree/active/CVE-2099-00\xff12'"),  # a byte that is not UTF-8 inside a link
            # A table inside the listing table, holding an entry row: its rows are not read, so the page is not.
            lambda page: page.replace(b"</table>", b"<tr><td><table><tr><td><a class='ls-blob' href='/ubuntu-cve-tracker/tree/active/CVE-2099-0044'>x</a></td></tr></table></td></tr>\n</table>"),
            lambda page: page.replace(b"</table>", b"<table><tr><td><a class='ls-blob' href='/ubuntu-cve-tracker/tree/active/CVE-2099-0044'>x</a></td></tr></table></table>"),
            lambda page: page.replace(b"<div class='footer'>", b"<ul class='pager'><li><a href='?ofs=100'>[next]</a></li></ul><div class='footer'>"),
        ],
        ids=["double-quoted", "renamed-class", "no-rows", "one-row-no-link", "one-row-two-links", "one-row-deeper", "second-header", "second-table", "table-not-closed", "undecodable", "nested-table-in-a-row", "nested-table", "paged"],
    )
    def test_a_whole_page_the_parser_does_not_account_for_is_unread(self, home, clock, change) -> None:
        """vuln-mosaic-tap#149 review: a page that runs to its end but whose rows the parser cannot read, each and
        every one, is not a list of everything. It must never read as "the tracker has none of these files"."""
        page, headers = _listing("active", ("CVE-2099-0012",))
        assert ubuntu_source.listed(page, "active") == {"CVE-2099-0012"}
        assert ubuntu_source.listed(change(page), "active") is None
        warned: list[str] = []
        routes = {**_listings(), f"{TREE}active": (change(page), headers), f"{URL}active/{OPENSSL}": 404, f"{URL}retired/{OPENSSL}": 404, f"{URL}ignored/{OPENSSL}": 404}
        ctx, opener = _ubuntu_ctx(home, clock, routes)
        ctx.progress.warn = lambda site, code, text, data=None: warned.append(code)  # type: ignore[method-assign]
        _refresh_ubuntu(ctx)
        assert "UBUNTU_TRACKER_LISTING_UNREAD" in warned and len(_files(opener)) == 3, "absent only on three 404s"


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-3")
class TestUbuntuPath:
    def test_a_moved_file_is_found_and_its_directory_kept(self, home, clock) -> None:
        routes = {
            f"{URL}active/{LOG4SHELL}": 404,
            f"{URL}retired/{LOG4SHELL}": (uct(f"uct-retired-{LOG4SHELL}"), {}),
        }
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=(LOG4SHELL,))
        assert _refresh_ubuntu(ctx).counts["published"] == 1
        with _ubuntu_store(home) as store:
            assert store.get_meta(ubuntu_source.path_key(LOG4SHELL)) == "retired"
        opener.requests.clear()
        _refresh_ubuntu(replace(ctx, now=lambda: clock() + timedelta(days=4)))
        assert _files(opener) == [f"{URL}retired/{LOG4SHELL}"]  # the held directory first

    def test_absent_only_when_all_three_answer_404(self, home, clock) -> None:
        routes = {f"{URL}{d}/{SCENARIO}": 404 for d in ubuntu_source.DIRECTORIES}
        ctx, _ = _ubuntu_ctx(home, clock, routes, ids=(SCENARIO,))
        out = _refresh_ubuntu(ctx)
        assert out.ok and out.counts["absent"] == 1
        with _ubuntu_store(home) as store:
            assert store.get(SCENARIO).state == ubuntu_source.ABSENT

    @pytest.mark.parametrize("status", [500, 502])
    def test_any_other_answer_keeps_the_held_copy(self, home, clock, status: int) -> None:
        ctx, opener = _ubuntu_ctx(home, clock, {f"{URL}active/{SCENARIO}": (scenario_uct(), {})}, ids=(SCENARIO,))
        _refresh_ubuntu(ctx)
        opener.routes[f"{URL}active/{SCENARIO}"] = status
        out = _refresh_ubuntu(replace(ctx, now=lambda: clock() + timedelta(days=4)))
        assert out.incomplete and out.items_failed == [SCENARIO]
        with _ubuntu_store(home) as store:
            assert store.get(SCENARIO).state == ubuntu_source.PUBLISHED

    def test_every_request_failing_the_same_way_is_said_once(self, home, clock) -> None:
        warned: list[tuple[str, str]] = []
        routes = {f"{URL}active/{c}": 421 for c in (OPENSSL, SCENARIO, LOG4SHELL)}
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=(OPENSSL, SCENARIO, LOG4SHELL))
        ctx.progress.warn = lambda site, code, text, data=None: warned.append((code, text))  # type: ignore[method-assign]
        out = _refresh_ubuntu(ctx)
        assert len(_files(opener)) == 3 and len(out.items_failed) == 3, "nothing stops early, each file is still named"
        said = [text for code, text in warned if code == "UBUNTU_TRACKER_ALL_REQUESTS_FAILED"]
        assert said == ["ubuntu_cve_tracker: all 3 file requests failed with HTTP 421; this points at the server or the connection, not at the CVEs"]
        # The listing read failed another way (500) in this run. It is not a file request: the sentence counts file
        # requests and says so, and the listing has its own warning beside it.
        assert [code for code, _ in warned].count("UBUNTU_TRACKER_LISTING_UNREAD") == 1 and len(opener.requests) == 4
        assert [code for code, _ in warned].count("UBUNTU_TRACKER_FILE_SKIPPED") == 3

    @pytest.mark.parametrize("other", [(scenario_uct(), {}), 404, 500])
    def test_one_request_that_ended_another_way_says_nothing(self, home, clock, other) -> None:
        warned: list[str] = []
        routes = {f"{URL}active/{OPENSSL}": 421, f"{URL}active/{LOG4SHELL}": 421, f"{URL}active/{SCENARIO}": other}
        routes.update({f"{URL}{d}/{SCENARIO}": other for d in ("retired", "ignored")} if other == 404 else {})
        ctx, _ = _ubuntu_ctx(home, clock, routes, ids=(OPENSSL, SCENARIO, LOG4SHELL))
        ctx.progress.warn = lambda site, code, text, data=None: warned.append(code)  # type: ignore[method-assign]
        _refresh_ubuntu(ctx)
        assert "UBUNTU_TRACKER_ALL_REQUESTS_FAILED" not in warned

    def test_a_run_a_refusal_stopped_says_nothing_of_all_requests(self, home, clock) -> None:
        warned: list[str] = []
        ids = sorted((OPENSSL, SCENARIO, LOG4SHELL))
        routes = {f"{URL}active/{ids[0]}": 421, f"{URL}active/{ids[1]}": 421, f"{URL}active/{ids[2]}": 403}
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=ids)
        ctx.progress.warn = lambda site, code, text, data=None: warned.append(code)  # type: ignore[method-assign]
        out = _refresh_ubuntu(ctx)
        assert not out.ok and len(_files(opener)) == 3
        # Two requests failed alike and a third was refused: "all requests failed with HTTP 421" would be untrue.
        assert "UBUNTU_TRACKER_REFUSED" in warned and "UBUNTU_TRACKER_ALL_REQUESTS_FAILED" not in warned

    @pytest.mark.parametrize("status", [403, 429])
    def test_a_refusal_stops_the_source(self, home, clock, status: int) -> None:
        routes = {f"{URL}active/{OPENSSL}": status, f"{URL}active/{SCENARIO}": (scenario_uct(), {})}
        ctx, opener = _ubuntu_ctx(home, clock, routes, ids=(OPENSSL, SCENARIO))
        out = _refresh_ubuntu(ctx)
        assert not out.ok and "refused" in (out.error or "")
        assert _files(opener) == [f"{URL}active/{OPENSSL}"]

    def test_a_file_that_cannot_be_read_whole_is_quarantined_and_the_held_copy_kept(self, home, clock) -> None:
        ctx, opener = _ubuntu_ctx(home, clock, {f"{URL}active/{SCENARIO}": (scenario_uct(), {})}, ids=(SCENARIO,))
        _refresh_ubuntu(ctx)
        opener.routes[f"{URL}active/{SCENARIO}"] = (scenario_uct("fixed-ish"), {})
        out = _refresh_ubuntu(replace(ctx, now=lambda: clock() + timedelta(days=4)))
        assert not out.ok and out.counts["quarantined"] == 1
        with _ubuntu_store(home) as store:
            assert store.get(SCENARIO).raw == scenario_uct()


# -- Debian: the file, the source -------------------------------------------------------------------------------


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-6")
@pytest.mark.spec("req-vuln-mosaic-distro-tracker-14")
class TestDebianFile:
    def test_every_tag_of_the_real_slice(self) -> None:
        data = debian_slice()
        words = {(r.cve_id, r.release, r.package): r.word for rows in rows_for(data, _ids(data), ["bookworm", "trixie", "forky"]).values() for r in rows}
        assert words[("CVE-2026-125742", "bookworm", "7zip")] == "postponed"
        assert words[("CVE-2026-130067", "bookworm", "7zip")] == "ignored"
        assert words[("CVE-2026-125742", "trixie", "7zip")] == "no-dsa"
        assert words[("CVE-2026-130067", "trixie", "7zip")] == "unfixed"
        assert words[("CVE-2026-110875", "bookworm", "adplug")] == "undetermined"
        assert words[("CVE-2012-0833", "bookworm", "389-ds-base")] == "not-affected"
        assert words[("CVE-2023-44487", "bookworm", "dnsdist")] == "end-of-life"
        assert words[("CVE-2023-44487", "trixie", "dnsdist")] == "fixed"

    def test_every_word_maps_to_an_openvex_status(self) -> None:
        data = debian_slice()
        claims = vex_distro.debian_claims(r for rows in rows_for(data, _ids(data), DEBIAN_RELEASES).values() for r in rows)
        assert {c.word: c.status for c in claims} == {w: vex_distro.DEBIAN_STATUS[w] for w in {c.word for c in claims}}
        fixed = next(c for c in claims if c.word == "fixed")
        assert vex_distro.statement_fields(fixed)["action_statement"] == "Fixed in 1.8.2-2."

    def test_resolved_precedes_a_no_dsa_note(self) -> None:
        assert word_for({"status": "resolved", "fixed_version": "1.0", "urgency": "low", "nodsa": "x", "nodsa_reason": ""}) == "fixed"
        assert word_for({"status": "undetermined", "urgency": "low", "nodsa": "x", "nodsa_reason": "ignored"}) == "undetermined"

    @pytest.mark.parametrize(
        "change",
        [
            lambda d: d.update({"x": []}),
            lambda d: d["7zip"]["CVE-2026-125742"]["releases"]["bookworm"].update(status="pending"),
            lambda d: d["7zip"]["CVE-2026-125742"]["releases"]["bookworm"].pop("urgency"),
            lambda d: d["dnsdist"]["CVE-2023-44487"]["releases"]["trixie"].pop("fixed_version"),
            lambda d: d["7zip"]["CVE-2026-125742"]["releases"]["bookworm"].update(nodsa_reason=1),
            lambda d: d.clear(),
        ],
    )
    def test_a_changed_shape_refuses_the_whole_file(self, change) -> None:  # type: ignore[no-untyped-def]
        data = debian_slice()
        change(data)
        with pytest.raises(IntegrityError):
            read_tracker(_gz_stream(data), (), ())

    @pytest.mark.parametrize(
        ("text", "named"),
        [
            ('{"a": {"CVE-2099-0001": {"releases": {}}}, "a": {}}', "given twice"),
            ('{"a": {"CVE-2099-0001": {"releases": {}}, "CVE-2099-0001": {"releases": {}}}}', "given twice"),
            ('{"a": {"CVE-2099-0001": {"releases": {}}}} x', "text after its closing brace"),
            ('{"a": {"CVE-2099-0001": {"releases": {}}}', "cut off"),
            ('{"a": {"CVE-2099-0001": {"releases": {', "cut off"),
            ('{"a": {"CVE-2099-0001": 7}}', "no releases object"),
            ('{"a": [1]}', "is not an object of ids"),
            ('{"": {}}', "empty or given twice"),
            ("[]", "is not an object of source packages"),
            ("{}", "not a non-empty object"),
            ("", "is not an object of source packages"),
        ],
    )
    def test_what_a_whole_parse_let_through_or_hid_is_refused_by_name(self, text, named) -> None:  # type: ignore[no-untyped-def]
        """Read as a stream, these have to be said: a name given twice (the whole parse kept the last, silently),
        text after the end, and a file cut off at any depth."""
        import io

        with pytest.raises(IntegrityError, match=named):
            read_tracker(io.BytesIO(text.encode()), (), ())

    @pytest.mark.parametrize("read_bytes", [1, 7, 64, 1 << 20])
    def test_the_streamed_read_keeps_exactly_the_rows_a_whole_parse_gives(self, monkeypatch, read_bytes) -> None:  # type: ignore[no-untyped-def]
        """Whatever the size of a read (down to a byte, so every entry and every multi-byte character straddles
        one): the same rows, in the same order, as walking the whole parsed document."""
        from tap_plugin.vuln_mosaic import tracker_debian

        data = debian_slice()
        data["examplelib"] = {"CVE-2099-0001": {"description": "naïve — ünïcode ✓", "releases": {"bookworm": {"status": "open", "urgency": "low"}}}}
        ids, releases = _ids(data), ["bookworm", "trixie"]
        expected: dict[str, list[tracker_debian.Row]] = {}
        for package, entries in data.items():
            for vuln_id, entry in entries.items():
                if not vuln_id.startswith("CVE-"):
                    continue
                for release, rel in sorted(entry["releases"].items()):
                    if release in releases:
                        expected.setdefault(vuln_id, []).append(
                            tracker_debian.Row(vuln_id, release, package, word_for(rel), rel.get("fixed_version"), rel["urgency"], rel.get("nodsa"), entry.get("scope"))
                        )
        monkeypatch.setattr(tracker_debian, "READ_BYTES", read_bytes)
        got = read_tracker(_gz_stream(data), ids, releases)
        assert got.rows == expected and expected, "the same rows in the same order"
        assert (got.packages, got.ids) == (len(data), sum(len(v) for v in data.values()))
        assert read_tracker(_gz_stream(data), (), ()).rows == {}, "the download check keeps nothing"

    def test_an_entry_far_longer_than_one_read_is_read_in_doubling_steps(self, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        """Nothing limits an entry. One far longer than a read is still read whole and right, and the times it is
        decoded grow with the logarithm of its size, so the work stays in proportion to it (vuln-mosaic-tap#113)."""
        import io

        from tap_plugin.vuln_mosaic import tracker_debian

        monkeypatch.setattr(tracker_debian, "READ_BYTES", 64)
        long = "x" * 200_000  # 3,125 reads of 64 bytes, were each refill one read
        data = {"examplelib": {"CVE-2099-0001": {"description": long, "releases": {"bookworm": {"status": "open", "urgency": "low"}}}}}
        reader = tracker_debian._Text(io.BytesIO(json.dumps(data).encode()))
        entries = []
        for package in reader.names("the file", "source packages"):
            for vuln_id in reader.names(package, "ids"):
                entries.append((package, vuln_id, reader.value()))
        assert entries == [("examplelib", "CVE-2099-0001", data["examplelib"]["CVE-2099-0001"])]
        assert reader.attempts <= 20, f"{reader.attempts} decodes for one long entry: the reads must double"
        got = read_tracker(_gz_stream(data), ["CVE-2099-0001"], ["bookworm"])
        assert [r.release for r in got.rows["CVE-2099-0001"]] == ["bookworm"]

    def test_an_expansion_past_the_bound_is_refused(self, monkeypatch) -> None:  # type: ignore[no-untyped-def]
        from tap_plugin.vuln_mosaic import tracker_debian

        monkeypatch.setattr(tracker_debian, "MAX_EXPANDED_BYTES", 100)
        with pytest.raises(IntegrityError, match="exceeds the bound"):
            read_tracker(_gz_stream(debian_slice()), (), ())

    def test_the_bounds_are_the_ruled_ones(self) -> None:
        from tap_plugin.vuln_mosaic import tracker_debian

        assert (tracker_debian.MAX_DOWNLOAD_BYTES, tracker_debian.MAX_EXPANDED_BYTES) == (72_000_000, 420_000_000)


def _ids(data: dict[str, Any]) -> set[str]:
    return {c for cves in data.values() for c in cves}


def rows_for(data: dict[str, Any], cve_ids, releases):  # type: ignore[no-untyped-def]
    """The rows the plugin's own read of this file keeps: the streamed read, as a run makes it."""
    return read_tracker(_gz_stream(data), cve_ids, releases).rows


def _gz(data: dict[str, Any]) -> bytes:
    return gzip.compress(json.dumps(data).encode(), mtime=0)


def _gz_stream(data: dict[str, Any]):  # type: ignore[no-untyped-def]
    import io

    return io.BytesIO(_gz(data))


@pytest.fixture
def data_dir(data_home):  # type: ignore[no-untyped-def]
    """The Debian source stages through core, which stages only in the plugin's data directory."""
    return data_home


LM = "Mon, 28 Dec 2026 17:45:00 GMT"


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-5")
class TestDebianWholeFile:
    def _ctx(self, home, clock, opener):  # type: ignore[no-untyped-def]
        return make_context(home, None, clock, settings=both(), fetcher=fetcher_for(opener))

    def test_swapped_then_unchanged_on_304(self, data_dir, clock) -> None:
        opener = FakeOpener({debian_source.URL: (_gz(debian_slice()), {"Last-Modified": LM, "Content-Encoding": "gzip"})})
        ctx = self._ctx(data_dir, clock, opener)
        first = debian_source.refresh(ctx)
        assert first.ok and first.counts["packages"] == 5 and first.source_version == LM
        assert opener.requests[0][1].get("Accept-encoding") == "gzip"
        opener.routes[debian_source.URL] = 304
        later = replace(ctx, now=lambda: clock() + timedelta(hours=1))
        second = debian_source.refresh(later)
        assert second.ok and second.counts["unchanged"] == 1
        assert opener.requests[1][1].get("If-modified-since") == LM
        assert files.read_facts(data_dir, debian_source.SOURCE).source_version == LM

    def test_a_malformed_file_leaves_the_held_build_serving(self, data_dir, clock) -> None:
        opener = FakeOpener({debian_source.URL: (_gz(debian_slice()), {"Last-Modified": LM})})
        ctx = self._ctx(data_dir, clock, opener)
        debian_source.refresh(ctx)
        build = files.current_build(data_dir, debian_source.SOURCE)
        opener.routes[debian_source.URL] = (_gz({"x": []}), {})
        with pytest.raises(IntegrityError):
            debian_source.refresh(ctx)
        assert files.current_build(data_dir, debian_source.SOURCE) == build

    def test_a_download_past_the_bound_is_refused(self, data_dir, clock) -> None:
        opener = FakeOpener({debian_source.URL: (b"", {"Content-Length": str(MAX_DOWNLOAD_BYTES + 1)})})
        out = debian_source.refresh(self._ctx(data_dir, clock, opener))
        assert not out.ok and "exceeds" in (out.error or "")
        assert files.current_build(data_dir, debian_source.SOURCE) is None


# -- the plan -----------------------------------------------------------------------------------------------------


def _ubuntu_plan(raw: bytes, cve: str, releases=tuple(UBUNTU_RELEASES), current=(), rated=None, held=None, observed=None):  # type: ignore[no-untyped-def]
    record = parse_uct(raw, cve)
    claims, _ = vex_distro.ubuntu_claims(record, releases)
    return vex_distro.plan(
        vex_distro.UBUNTU, claims, vex_distro.ratings_for(vex_distro.UBUNTU, cve, claims, record.priority),
        observed or [cve], list(current), dict(rated or {}), held or [cve],
    )


def _nodes(p: vex.Plan, entity_type: str) -> list[dict[str, Any]]:
    return [e["node"] for e in p.envelopes if e["entity"]["entity_type"] == entity_type]


def _edges(p: vex.Plan, slug: str) -> list[dict[str, Any]]:
    return [e["edge"] for e in p.envelopes if e["entity"]["entity_type"] == "edge" and e["edge"]["edge_type"] == slug]


def _as_current(p: vex.Plan) -> list[dict[str, Any]]:
    return [{k: n.get(k) for k in vex.STATEMENT_FIELDS} for n in _nodes(p, vex.STATEMENT_TYPE) if n["state"] == "current"]


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-7")
class TestReleaseFilter:
    def test_unlisted_releases_are_not_written(self) -> None:
        p = _ubuntu_plan(uct(f"uct-active-{OPENSSL}"), OPENSSL, releases=["jammy"])
        assert {json.loads(n["source_key"])[2] for n in _nodes(p, vex.STATEMENT_TYPE)} == {"jammy"}
        assert "upstream" not in {json.loads(n["source_key"])[2] for n in _nodes(p, vex.STATEMENT_TYPE)}

    def test_dropping_a_release_withdraws_its_claims(self) -> None:
        both_releases = _ubuntu_plan(uct(f"uct-active-{OPENSSL}"), OPENSSL, releases=["jammy", "noble"])
        only_jammy = _ubuntu_plan(uct(f"uct-active-{OPENSSL}"), OPENSSL, releases=["jammy"], current=_as_current(both_releases))
        withdrawn = [n for n in _nodes(only_jammy, vex.STATEMENT_TYPE) if n["state"] == "withdrawn"]
        assert withdrawn and {json.loads(n["source_key"])[2] for n in withdrawn} == {"noble"}


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-8")
class TestStreams:
    @pytest.mark.parametrize(
        ("release", "expected"),
        [("jammy", ("jammy", "archive")), ("esm-infra/focal", ("focal", "esm-infra")), ("fips-updates/jammy", ("jammy", "fips-updates")), ("trusty/esm", ("trusty", "esm"))],
    )
    def test_release_keys_split_into_codename_and_repository(self, release: str, expected: tuple[str, str]) -> None:
        assert split_release(release) == expected

    def test_each_claim_is_scoped_to_its_source_package_stream(self) -> None:
        p = _ubuntu_plan(uct(f"uct-active-{OPENSSL}"), OPENSSL)
        streams = {(n["distro"], n["repository"], n["name"]) for n in _nodes(p, vex.STREAM_TYPE)}
        assert ("jammy", "archive", "openssl") in streams and ("focal", "esm-infra", "openssl") in streams
        assert ("jammy", "esm-apps", "nodejs") in streams
        assert all(n["ecosystem"] == "deb" for n in _nodes(p, vex.STREAM_TYPE))
        locators = {e["properties"]["locator"] for e in _edges(p, vex.SCOPED_TO)}
        assert "deb:ubuntu/esm-infra/focal/openssl" in locators and "deb:ubuntu/jammy/openssl" in locators
        assert all(e["properties"]["role"] == "product" for e in _edges(p, vex.SCOPED_TO))

    def test_debian_streams_are_the_codename_and_the_archive(self) -> None:
        data = debian_slice()
        claims = vex_distro.debian_claims(r for rows in rows_for(data, _ids(data), ["bookworm"]).values() for r in rows)
        p = vex_distro.plan(vex_distro.DEBIAN, claims, [], [], [], {}, _ids(data))
        assert {(n["distro"], n["repository"]) for n in _nodes(p, vex.STREAM_TYPE)} == {("bookworm", "archive")}
        assert "deb:debian/bookworm/7zip" in {e["properties"]["locator"] for e in _edges(p, vex.SCOPED_TO)}


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-9")
class TestRatings:
    def test_ubuntus_priority_is_one_rating_of_the_whole_cve(self) -> None:
        p = _ubuntu_plan(uct(f"uct-active-{OPENSSL}"), OPENSSL)
        rated = _nodes(p, ratings.RATING_TYPE)
        assert [(r["source_key"], r["issuer"], r["rating"]) for r in rated] == [(f"ubuntu-uct:{OPENSSL}", "Ubuntu", "medium")]
        assert _edges(p, vex_distro.SCOPED_TO_RATED) == []

    def test_a_package_override_is_its_own_rating_scoped_to_each_stream(self) -> None:
        raw = scenario_uct().replace(b"Priority: low\n", b"Priority: low\nPriority_examplelib: high\n")
        p = _ubuntu_plan(raw, SCENARIO, releases=["jammy"])
        keys = {r["source_key"]: r["rating"] for r in _nodes(p, ratings.RATING_TYPE)}
        assert keys == {f"ubuntu-uct:{SCENARIO}": "low", f"ubuntu-uct:{SCENARIO}:jammy:examplelib": "high"}
        scoped = _edges(p, vex_distro.SCOPED_TO_RATED)
        assert len(scoped) == 1 and scoped[0]["properties"] == {"locator": "deb:ubuntu/jammy/examplelib"}

    def test_debian_urgency_is_scoped_and_not_yet_assigned_is_no_rating(self) -> None:
        data = debian_slice()
        claims = vex_distro.debian_claims(r for rows in rows_for(data, _ids(data), DEBIAN_RELEASES).values() for r in rows)
        rated = [r for c in {c.cve_id for c in claims} for r in vex_distro.ratings_for(vex_distro.DEBIAN, c, [x for x in claims if x.cve_id == c])]
        p = vex_distro.plan(vex_distro.DEBIAN, claims, rated, [], [], {}, _ids(data))
        words = {r["source_key"]: r["rating"] for r in _nodes(p, ratings.RATING_TYPE)}
        assert words == {
            "debian-tracker:CVE-2012-0833:bookworm:389-ds-base": "unimportant",
            "debian-tracker:CVE-2012-0833:trixie:389-ds-base": "unimportant",
            "debian-tracker:CVE-2023-44487:bookworm:dnsdist": "end-of-life",
        }
        assert len(_edges(p, vex_distro.SCOPED_TO_RATED)) == 3

    def test_a_rating_no_longer_published_is_withdrawn(self) -> None:
        held = {f"ubuntu-uct:{SCENARIO}:jammy:examplelib": {"source_key": f"ubuntu-uct:{SCENARIO}:jammy:examplelib", "issuer": "Ubuntu", "rating": "high", "scale": vex_distro.UBUNTU_SCALE}}
        p = _ubuntu_plan(scenario_uct(), SCENARIO, releases=["jammy"], rated=held)
        assert {r["source_key"]: r["state"] for r in _nodes(p, ratings.RATING_TYPE)} == {
            f"ubuntu-uct:{SCENARIO}": "current",
            f"ubuntu-uct:{SCENARIO}:jammy:examplelib": "withdrawn",
        }


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-10")
class TestWithdrawal:
    def test_a_changed_word_withdraws_the_old_and_writes_the_new(self) -> None:
        before = _ubuntu_plan(scenario_uct("needed"), SCENARIO, releases=["jammy"])
        after = _ubuntu_plan(scenario_uct("released"), SCENARIO, releases=["jammy"], current=_as_current(before))
        states = {json.loads(n["source_key"])[4]: n["state"] for n in _nodes(after, vex.STATEMENT_TYPE)}
        assert states == {"released": "current", "needed": "withdrawn"}
        withdrawn = next(n for n in _nodes(after, vex.STATEMENT_TYPE) if n["state"] == "withdrawn")
        assert {k: v for k, v in withdrawn.items() if k != "state"} == {k: v for k, v in _as_current(before)[0].items() if k != "state"}

    def test_a_cve_not_observed_or_not_held_is_left_alone(self) -> None:
        before = _ubuntu_plan(scenario_uct("needed"), SCENARIO, releases=["jammy"])
        for observed, held in (([OPENSSL], [SCENARIO, OPENSSL]), ([SCENARIO], [OPENSSL])):
            p = vex_distro.plan(vex_distro.UBUNTU, [], [], observed, _as_current(before), {}, held)
            assert p.withdrawn == 0

    def test_another_trackers_keys_are_never_touched(self) -> None:
        before = _ubuntu_plan(scenario_uct("needed"), SCENARIO, releases=["jammy"])
        p = vex_distro.plan(vex_distro.DEBIAN, [], [], [SCENARIO], _as_current(before), {}, [SCENARIO])
        assert p.withdrawn == 0
        assert vex_distro.owner_of_statement('["csaf","ns","CVE-2099-0012","p","r","x","fixed"]', vex_distro.UBUNTU) is None


# -- the hook -------------------------------------------------------------------------------------------------------


class Grid:
    def __init__(self, held=(SCENARIO,), statements=(), rated=(), fail_on: str | None = None):  # type: ignore[no-untyped-def]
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


def _seed(home, clock) -> None:  # type: ignore[no-untyped-def]
    with _ubuntu_store(home) as store, store.transaction():
        store.put(SCENARIO, ubuntu_source.PUBLISHED, None, scenario_uct())
    with files.stage(home) as staging:
        (staging / debian_source.ARTIFACT).write_bytes(_gz(scenario_debian()))
        files.publish(home, debian_source.SOURCE, "b1", staging, DatasetFacts(checked_at="2026-12-28T00:00:00Z"))


def _enrich(home, grid, s=None):  # type: ignore[no-untyped-def]
    from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite

    return gridwrite.enrich_grid(s or both(), home, execute=grid.execute, submit=as_submit(grid.batch), overwrite_sources=(), precedence=("CNA",))


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-11")
class TestHook:
    def test_both_trackers_join_the_one_batch(self, data_dir, clock) -> None:
        _seed(data_dir, clock)
        out = _enrich(data_dir, Grid())
        types = [n["entity"]["entity_type"] for n in out.grift_nodes]
        assert types.count(vex.STATEMENT_TYPE) == 2 and types.count(vex.STREAM_TYPE) == 2
        assert out.vex_current == 2 and not out.trackers_not_planned
        refs = [e["entity"]["ref"] for e in out.grift_nodes + out.grift_edges]
        assert len(refs) == len(set(refs)) and all(r.startswith(("ubuntu-uct-", "debian-tracker-")) for r in refs)

    def test_a_failed_read_plans_nothing_and_is_named(self, data_dir, clock) -> None:
        _seed(data_dir, clock)
        out = _enrich(data_dir, Grid(fail_on=vex.STATEMENT_TYPE))
        assert not [n for n in out.grift_nodes if n["entity"]["entity_type"] == vex.STATEMENT_TYPE]
        assert sorted(out.trackers_not_planned) == ["debian_security_tracker", "ubuntu_cve_tracker"]
        assert any(p.startswith("ubuntu_cve_tracker: no statement or rating was written") for p in out.problems)

    def test_off_reads_and_writes_nothing_of_them(self, data_dir, clock) -> None:
        _seed(data_dir, clock)
        out = _enrich(data_dir, Grid(), s=run_settings({}))
        assert out.grift_nodes == [] and not out.trackers_not_planned

    def test_a_tracker_scope_is_declared_only_when_enabled(self) -> None:
        from tap_plugin.vuln_mosaic.collectors.refresh.collector import _declared_scopes

        assert "grid:ubuntu_cve_tracker_plan" in _declared_scopes(both())
        assert "grid:debian_security_tracker_plan" not in _declared_scopes(settings(ubuntu_cve_tracker={"enabled": True, "releases": ["jammy"]}))


@pytest.mark.spec("req-vuln-mosaic-distro-tracker-13")
class TestEgress:
    def test_each_source_names_one_host(self) -> None:
        from tap_plugin.vuln_mosaic.collectors.refresh.collector import _hosts

        assert _hosts("ubuntu_cve_tracker", both()) == frozenset({"git.launchpad.net"})
        assert _hosts("debian_security_tracker", both()) == frozenset({"security-tracker.debian.org"})

    def test_a_redirect_off_the_host_is_refused(self, home, clock) -> None:
        class Redirected(FakeOpener):
            def open(self, request, timeout):  # type: ignore[no-untyped-def]
                response = super().open(request, timeout)
                response.url = "https://elsewhere.example.com/x"
                return response

        opener = Redirected({**LISTINGS_DOWN, f"{URL}active/{SCENARIO}": (scenario_uct(), {})})
        ctx = replace(make_context(home, None, clock, settings=both(), fetcher=fetcher_for(opener)), grid_ids=(SCENARIO,))
        out = _refresh_ubuntu(ctx)
        assert out.items_failed == [SCENARIO]


# The plan reads the grid through Gryphon, which uses the read-only search connection; it sees committed rows only.
@pytest.mark.django_db(transaction=True, databases=["default", "search_readonly"])
@pytest.mark.spec("req-vuln-mosaic-distro-tracker-12")
def test_the_issue_scenario_lands_on_a_real_grid(data_dir, clock) -> None:
    """CVE-2099-0012 / examplelib: Ubuntu says deferred with priority low on jammy; Debian 12 says ignored, with a
    note and urgency low. The grid then holds both distributions' words, their priority and urgency, tied to the
    tracker; a rerun keeps one node each, and a changed word withdraws the old statement."""
    from tap_plugin.vuln_mosaic.collectors.refresh.collector import statements_document

    from tap_grid.grift import grift_import
    from tap_grid.gryphon import execute_gryphon_raw
    from tap_grid.models import Edge
    from tap_grid.registry import get_model_class
    from tap_grid.services import create_node

    assert create_node(vex.VULNERABILITY_TYPE, {"vuln_id": SCENARIO}).success
    _seed(data_dir, clock)

    def land() -> Any:
        from tap_plugin.vuln_mosaic.collectors.refresh import gridwrite

        result = gridwrite.enrich_grid(
            both(), data_dir, execute=execute_gryphon_raw, submit=grift_import, overwrite_sources=(), precedence=("CNA",)
        )
        landed = grift_import(statements_document(result.grift_nodes, result.grift_edges))
        assert landed.success, landed.errors
        return result

    land()
    land()  # a rerun keeps one node each
    statement = get_model_class(vex.STATEMENT_TYPE)
    rating = get_model_class(ratings.RATING_TYPE)
    current = {json.loads(s.source_key)[0]: s for s in statement.objects.live().filter(state="current")}
    assert set(current) == {"ubuntu-uct", "debian-tracker"} and statement.objects.live().count() == 2
    ubuntu, debian = current["ubuntu-uct"], current["debian-tracker"]
    assert (ubuntu.status, ubuntu.author, ubuntu.status_notes) == ("affected", "Ubuntu Security Team", "Ubuntu CVE Tracker status: deferred (waiting on upstream)")
    assert json.loads(ubuntu.source_key) == ["ubuntu-uct", SCENARIO, "jammy", "examplelib", "deferred"]
    assert (debian.status, debian.author) == ("affected", "Debian Security Team")
    assert json.loads(debian.source_key) == ["debian-tracker", SCENARIO, "bookworm", "examplelib", "ignored"]
    assert "no-dsa: Minor issue" in debian.status_notes and "urgency low" in debian.status_notes
    assert {(r.source_key, r.rating) for r in rating.objects.live().filter(state="current")} == {
        (f"ubuntu-uct:{SCENARIO}", "low"),
        (f"debian-tracker:{SCENARIO}:bookworm:examplelib", "low"),
    }
    urgency = rating.objects.live().get(source_key=f"debian-tracker:{SCENARIO}:bookworm:examplelib")
    scoped = Edge.objects.live().filter(from_entity=urgency.entity, edge_type=vex_distro.SCOPED_TO_RATED)
    assert scoped.count() == 1
    stream = get_model_class(vex.STREAM_TYPE).objects.live().get(entity=scoped.get().to_entity)
    assert (stream.ecosystem, stream.distro, stream.repository, stream.name) == ("deb", "bookworm", "archive", "examplelib")
    whole = rating.objects.live().get(source_key=f"ubuntu-uct:{SCENARIO}")
    assert not Edge.objects.live().filter(from_entity=whole.entity, edge_type=vex_distro.SCOPED_TO_RATED).exists()

    with _ubuntu_store(data_dir) as store, store.transaction():
        store.put(SCENARIO, ubuntu_source.PUBLISHED, None, scenario_uct("released"))
    land()
    states = {json.loads(s.source_key)[4]: s.state for s in statement.objects.live().filter(source_key__startswith='["ubuntu-uct"')}
    assert states == {"deferred": "withdrawn", "released": "current"}
