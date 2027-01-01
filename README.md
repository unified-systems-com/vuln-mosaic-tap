# vuln-mosaic-tap

**TAP Vuln Mosaic: fetches public vulnerability data into local stores that tooling reads without any live lookup.**

> Status: in development. The specification is `specs/spec-vuln-mosaic-v0.md`; requirements flip to `Implemented` as they land.

## What this plugin owns

A standalone, near-pure-Python collector that keeps local copies of public vulnerability data (CVE
records, the CISA KEV catalog, EPSS scores, GitHub advisories, NVD and OSV records) and a small read function for other
modules. It does not scan, match, or write findings.

## Skills it carries

`tap_plugin/vuln_mosaic/skills/build-vulnerability-collector/` is the procedure for building a TAP
collector for a vulnerability-management product, drawn from anchore-tap, tenable-tap and qualys-tap.
It is documentation only; nothing in the plugin imports it. A TAP session that checks this plugin out
under `_dev-plugins/` gets it as a slash command through `scripts/wire-skills.sh`; elsewhere, read it
by path. Lessons from each use are appended to its `LESSONS.md` by PR.

## What lives elsewhere

- Scanning and matching: grype-tap. KEV for vulnerabilities Grype matched stays with grype-tap.
- The vulnerability vocabulary on the grid: compliance_core.

## Read first

`specs/spec-vuln-mosaic-v0.md`. The decisions and their evidence are in it; this README does not repeat them.

## Standing it up

Develop against a TAP session: `scripts/spawn-session.sh <label> --from 'git+https://github.com/unified-systems-com/vuln-mosaic-tap@<commit>#ci' --dev-plugins vuln_mosaic`, then run `pytest --pyargs tap_plugin.vuln_mosaic` inside the session's `web` container.

## Where it keeps things

The stores, the clones, the whole-file datasets, `settings.json` and the wanted lists live in the plugin's data
directory, which core owns (`[data_directory]` in the manifest, `req-vuln-mosaic-data-home`). It is declared
`durability = "state"` because of the settings and the lists, so the instance must have a plugin data volume
(`TAP_PLUGIN_DATA_ROOT`; TAP's own compose files enable one) or boot refuses, naming this plugin. There is no
`VULN_MOSAIC_HOME` any more.

## Runs and their report (tap 0.6.4 on)

The refresh implements `run(self, ctx)` and reports only through the run report: one scope per enabled source (`source:cvelist`, `source:kev`, ...) and `grid:enrich` when the grid write is on, each with its own terminal status. A failed source is a failed scope and a stale one a partial scope, so a run with either concludes `partial` or `failed`, never `complete`. This needs tap 0.6.4; the floor is now tap 0.7.1 (`requires_tap = ">=0.7.1"`), whose `data_dir_stage` the whole-file sources stage through (tap#1760); v0.9.0 and earlier call `run(self)` and fail every run on 0.6.4.

## Ubuntu and Debian security trackers

Two sources read the distributions' own per-release status for each CVE the grid holds, and write it as VEX statements and ratings (`req-vuln-mosaic-distro-tracker`). Both are off by default. Each one names the releases it reads, and nothing defaults that list. They are set in `settings.json`, not in the run configuration:

```json
{
  "sources": {
    "ubuntu_cve_tracker": {"enabled": true, "releases": ["jammy", "noble", "esm-apps/jammy"]},
    "debian_security_tracker": {"enabled": true, "releases": ["bookworm", "trixie"]}
  }
}
```

- `ubuntu_cve_tracker` fetches the Ubuntu CVE Tracker's file for each grid CVE from `git.launchpad.net`, as many at once as the run configuration's `ubuntu_cve_tracker_max_concurrent_requests` says.
- `debian_security_tracker` fetches the Debian tracker's JSON once per run, conditionally (about 18 MB gzipped), from `security-tracker.debian.org`.

The tracker's own word (`deferred`, `ignored`, `postponed`, `no-dsa`, ...) is kept beside the OpenVEX status. That is how a reviewer tells "waiting on a fix" from "never" from "not affected". **Upgrade order:** these sources need compliance_core 0.9.11 or later. Upgrade compliance_core first.

## Nodes keyed by an advisory id

A vulnerability node whose id is a GitHub advisory (`GHSA-…`), a Go vulnerability database id (`GO-YYYY-N`) or an Amazon Linux advisory (`ALAS…`) is resolved to the CVE ids it aliases, from data already held. The node's `aliases` gain those ids (ids already there are kept), and its KEV and EPSS fields are filled through them: listed in KEV when any alias is, with the details of the alias listed earliest, and the EPSS group of the highest-scoring alias. No title, CVSS or CWE is copied from an alias CVE. Nothing is fetched for this.

- A `GO-` id needs the `osv` source with the `Go` ecosystem enabled.
- An `ALAS…` id needs `csaf_vex` enabled with the Amazon Linux feed. With the feed's optional `advisory_directory_url` set (for Amazon Linux, `https://alas.aws.amazon.com/data/csaf/v2/advisories/`), each refresh reads that directory's list and fetches the advisory document of every `ALAS…` id on the grid, checked against its `.sha512`, at the width `csaf_vex_max_concurrent_requests` gives. The node then gets the advisory's description, published and updated times, its address and its CVE ids as aliases, whether or not any of those CVEs is on the grid. It gets no title (the document's is only the id), and no CWE or CVSS (the document has none). An id the publisher's list does not name stays unresolved. A document over the 50 MiB record limit is quarantined with a warning naming it, and that advisory stays unresolved.
- Without `advisory_directory_url`, an `ALAS…` id resolves only through the CVE documents held (an advisory document held from when the setting was on is kept but not used; turning the setting off stops new writes, and fields already written to a node stay until something else writes them), which are fetched for the CVEs on the grid: an advisory none of whose CVEs is on the grid as its own node is not resolved.
- Ids that nothing held resolves are left alone, counted (`unresolved`) and named in one warning per run.

The spec is `req-vuln-mosaic-alias`.

## The NVD source

The `nvd` source is off by default. Enabled, it holds NVD's record for each wanted CVE, asked for up to 100 CVE ids per request at one request per 6.5 seconds with no API key, and kept current by a last-modified window. Enrichment uses a held record for NVD's own CVSS (when `NVD` is in `cvss_source_precedence`) and for NVD's CWE ids when the CVE record states none.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

The CVE panel shows the same notice wherever it shows NVD data.

## Configuring the refresh

## Package matching (opt-in)

Off by default. Set `"grid": {"package_matching": {"enabled": true}}` in `settings.json` and each refresh also links installed packages to their source packages (`req-vuln-mosaic-source-links`): for a `computing_core__package` that a current fixed CSAF statement names among its binary packages, on the release its host runs and the repository its purl names, it writes the `computing_core__source_package` node and the `DERIVES_FROM_SOURCE_PACKAGE__computing_core` edge. It needs the `csaf_vex` source on and computing_core 0.16.0 or later.

Nothing is written on a guess: a package that already has a source edge, a host whose operating system is not one of Amazon Linux 1, 2 or 2023, and a package two source names claim all write no link, and the run counts each (`source_links.*`) under scope `grid:source_links`. A grid that cannot be read writes no link either; that run has no counts, and the scope ends `failed` with the reason. A link is not removed when a publisher later stops naming the binary.

The same switch also compares the language packages on the grid (npm, PyPI, crates.io, RubyGems, NuGet, Go, Maven) with the OpenSSF malicious-package records in the OSV copies you hold (`req-vuln-mosaic-mal-match`). Each match is written as a finding from the scanner "OpenSSF malicious packages (via vuln-mosaic)", carried by the package, with one scan run per refresh, under scope `grid:malicious_packages`. This is the one case where this plugin writes findings and creates vulnerability nodes (for matched `MAL-` ids only). A finding that no longer matches is marked `withdrawn` (`not_returned`). Turn the `osv` source on and list the ecosystems of the packages on your grid: an ecosystem with packages on the grid that the `osv` source is off for or does not list, or that has no held copy, is not compared and closes nothing, and the run warns of it by name with the number of packages not compared. A copy still on disk from an earlier setting is not read. A held copy that cannot be read in full makes the run partial. A record that names a package only by a version range other than "every version" is not evaluated; the run counts and names those.

`vuln_mosaic:refresh` is a configurable collector (v0.9.0 on), and the plugin seeds no run configuration and no schedule. A deployment creates both: a boot profile `configurations` entry, then a schedule targeting it (suggested cron `41 * * * *`). The configuration is at version 4. The three settings below are required, and nothing defaults any of them. A fourth, `max_nodes_per_run`, is optional: leave it out and a run patches every vulnerability node it can, a batch at a time; set it and a run stops after patching that many and leaves the rest for the next run. Up to v0.14.5 this limit was `grid.enrich.max_nodes_per_run` in `settings.json` with a default of 2000; a `settings.json` that still names it is refused, so remove that line (and set `max_nodes_per_run` in the run configuration if you want a limit):

```json
{
  "cvss_overwrite_sources": ["Qualys knowledge base", "CNA", "CISA-ADP"],
  "cvss_source_precedence": ["CNA", "CISA-ADP", "NVD"],
  "csaf_vex_max_concurrent_requests": 4
}
```

- `ubuntu_cve_tracker_max_concurrent_requests`: how many Ubuntu CVE Tracker files are fetched at once. It's an integer of 1 or more, and 10 is a reasonable place to start. It is required only when the `ubuntu_cve_tracker` source is on, and it has no default: a run with that source on, a file due and this left out fails that source with a message naming the setting, and every other source still runs. Adding it changes no configuration version, so a saved configuration keeps working; **if you use the Ubuntu source, add this setting when you upgrade**, or that source stops refreshing. A 403 or 429 from the tracker still stops the source for the run, and more requests at once make one more likely.
- `csaf_vex_max_concurrent_requests` (v3, George Q59): how many CSAF VEX documents are fetched at once from one publisher. It's an integer of 1 or more, required even when `csaf_vex` is off. **Upgrading from v0.13.x:** every existing configuration is at version 2 and is refused at run start until it's re-saved at version 3 with this key.
- `cvss_source_precedence` (v2): the order in which CVSS sources are preferred: `CNA`, `CISA-ADP`, `NVD`, and a configured CSAF VEX publisher as `CSAF:<namespace>`, the namespace its provider metadata states. A publisher is used only when listed here, and the record's `cvss_source` is then that same string. The `csaf_vex` source must be enabled with that publisher's feed, or the run refuses the configuration. For example, to take Amazon Linux's score only where the CVE record and NVD give none, rank it last and, since it is ranked below the others, list every source below the first in `cvss_overwrite_sources` (`req-vuln-mosaic-enrich-14`):

  ```json
  {
    "cvss_overwrite_sources": ["CISA-ADP", "NVD", "CSAF:https://alas.aws.amazon.com"],
    "cvss_source_precedence": ["CNA", "CISA-ADP", "NVD", "CSAF:https://alas.aws.amazon.com"],
    "csaf_vex_max_concurrent_requests": 4
  }
  ```

  Allowing a publisher in the order needed no new configuration version: every version 3 configuration stays valid and behaves as before.
- `cvss_overwrite_sources`: the `cvss_source` values (matched exactly) whose CVSS score, vector and version the refresh replaces with the CVE record's primary metric when they differ. `[]` keeps the old fill-only behaviour. Grids upgraded from v0.8.x still hold the old `not_configurable` configuration and its schedule: that configuration is refused at run start, so disable or retarget the old schedule (spec, `req-vuln-mosaic-refresh`).
