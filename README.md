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

### Nothing prunes the stores

Nothing prunes: no command or setting exists for it. Every vulnerability id the plugin has ever been asked for (an
id on a grid node of a configured type, an id in a consumer's wanted file, an id a lookup missed) stays wanted, and
its record stays held and is refreshed on every run, whether or not anything still asks for it.

A run removes a held record in one case only, and that case is upstream's own: when the CVE list or the GitHub
advisory database removes a record, the next run deletes the copy held (its id stays wanted). That is rare, so in
practice the stores grow. This is a decision, not a gap (`req-vuln-mosaic-wanted-5`; Issue# 128 - vuln-mosaic-tap).

What that means for sizing:

- Disk follows the number of distinct ids ever wanted, not the number the grid holds today. Each store takes the
  ids of its own kind and holds one gzipped record for each that its upstream publishes: a CVE id in `cvelist`,
  and in `nvd` when that source is on; a GHSA id in `ghsa`. On a grid whose vulnerabilities turn over, plan the
  plugin data volume for the total seen over time.
- All run configurations of the refresh collector share the one data directory, so the stores hold the union of
  what every configuration's types have ever held.
- With `nvd` on, every wanted CVE id is also asked of NVD, and NVD is the slow source: CVE ids not yet held are
  asked for at up to 100 ids per request, one request per 6.5 seconds without an API key. A first run over
  100,000 new CVE ids is 1,000 requests, about 1 hour 50 minutes for NVD alone. Records already held are kept current by NVD's
  last-modified window and are not asked for one by one again.

## Runs and their report (tap 0.6.4 on)

The refresh implements `run(self, ctx)` and reports only through the run report: one scope per enabled source (`source:cvelist`, `source:kev`, ...) and `grid:enrich` when the grid write is on, each with its own terminal status. A failed source is a failed scope and a stale one a partial scope, so a run with either concludes `partial` or `failed`, never `complete`. This needs tap 0.6.4; the floor is now tap 0.7.1 (`requires_tap = ">=0.7.1"`), whose `data_dir_stage` the whole-file sources stage through (tap#1760); v0.9.0 and earlier call `run(self)` and fail every run on 0.6.4.

## Ubuntu and Debian security trackers

Two sources read the distributions' own per-release status for each CVE the grid holds, and write it as VEX statements and ratings (`req-vuln-mosaic-distro-tracker`). Each one names the releases it reads, and nothing defaults that list. From v0.16 they are set in the run configuration's `sources`, not in `settings.json`:

```json
{
  "sources": {
    "ubuntu_cve_tracker": {"enabled": true, "max_age_days": 3, "releases": ["jammy", "noble", "esm-apps/jammy"]},
    "debian_security_tracker": {"enabled": true, "max_age_days": 3, "releases": ["bookworm", "trixie"]}
  }
}
```

(The other seven sources are stated beside them; see *Configuring the refresh*.)

- `ubuntu_cve_tracker` fetches the Ubuntu CVE Tracker's file for each grid CVE from `git.launchpad.net`, as many at once as the run configuration's `ubuntu_cve_tracker_max_concurrent_requests` says.
- `debian_security_tracker` fetches the Debian tracker's JSON once per run, conditionally (about 18 MB gzipped), from `security-tracker.debian.org`.

The tracker's own word (`deferred`, `ignored`, `postponed`, `no-dsa`, ...) is kept beside the OpenVEX status. That is how a reviewer tells "waiting on a fix" from "never" from "not affected". **Upgrade order:** these sources need compliance_core 0.9.11 or later. Upgrade compliance_core first.

## Nodes keyed by an advisory id

A vulnerability node whose id is a GitHub advisory (`GHSA-…`), a Go vulnerability database id (`GO-YYYY-N`) or an Amazon Linux advisory (`ALAS…`) is resolved to the CVE ids it aliases, from data already held. The node's `aliases` gain those ids (ids already there are kept), and its KEV and EPSS fields are filled through them: listed in KEV when any alias is, with the details of the alias listed earliest, and the EPSS group of the highest-scoring alias. No title or CVSS is copied from an alias CVE, and no CWE either, except onto an Amazon Linux advisory's node, which is given its CVEs' CWE ids marked as inherited (below). Nothing is fetched for this.

- A `GO-` id needs the `osv` source with the `Go` ecosystem enabled.
- An `ALAS…` id needs `csaf_vex` enabled with the Amazon Linux feed. With the feed's optional `advisory_directory_url` set (for Amazon Linux, `https://alas.aws.amazon.com/data/csaf/v2/advisories/`), each refresh reads that directory's list and fetches the advisory document of every `ALAS…` id on the grid, checked against its `.sha512`, at the width `csaf_vex_max_concurrent_requests` gives. The node then gets the advisory's description, published and updated times, its address and its CVE ids as aliases, whether or not any of those CVEs is on the grid. It gets no title (the document's is only the id) and no CVSS (the document has none). The document names no CWE either, so the node is given the CWE ids of the advisory's CVEs, marked `cwes_source: inherited` and recomputed on every run; this needs compliance_core 0.10.1 or later. The advisory's CVEs that are not on the grid are asked of `cvelist` on the following run, so their CWEs arrive one run after the advisory is first read; NVD's CWEs are used only for CVEs NVD already holds. An id the publisher's list does not name stays unresolved. A document over the 50 MiB record limit is quarantined with a warning naming it, and that advisory stays unresolved.
- Without `advisory_directory_url`, an `ALAS…` id resolves only through the CVE documents held (an advisory document held from when the setting was on is kept but not used; turning the setting off stops new writes, and fields already written to a node stay until something else writes them), which are fetched for the CVEs on the grid: an advisory none of whose CVEs is on the grid as its own node is not resolved.
- Ids that nothing held resolves are left alone, counted (`unresolved`) and named in one warning per run.

The spec is `req-vuln-mosaic-alias`.

## The NVD source

The `nvd` source is off by default. Enabled, it holds NVD's record for each wanted CVE, asked for up to 100 CVE ids per request at one request per 6.5 seconds with no API key, and kept current by a last-modified window. Enrichment uses a held record for NVD's own CVSS (when `NVD` is in `cvss_source_precedence`) and for NVD's CWE ids when the CVE record states none.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

The CVE panel shows the same notice wherever it shows NVD data.

## Package matching (opt-in)

Off by default. Set `"grid_package_matching_enabled": true` in the run configuration and each refresh also links installed packages to their source packages (`req-vuln-mosaic-source-links`): for a `computing_core__package` that a current fixed CSAF statement names among its binary packages, on the release its host runs and the repository its purl names, it writes the `computing_core__source_package` node and the `DERIVES_FROM_SOURCE_PACKAGE__computing_core` edge. It needs the `csaf_vex` source on and computing_core 0.16.0 or later.

Nothing is written on a guess: a package that already has a source edge, a host whose operating system is not one of Amazon Linux 1, 2 or 2023, and a package two source names claim all write no link, and the run counts each (`source_links.*`) under scope `grid:source_links`. A grid that cannot be read writes no link either; that run has no counts, and the scope ends `failed` with the reason. A link is not removed when a publisher later stops naming the binary.

The same switch also compares the language packages on the grid (npm, PyPI, crates.io, RubyGems, NuGet, Go, Maven) with the OpenSSF malicious-package records in the OSV copies you hold (`req-vuln-mosaic-mal-match`). Each match is written as a finding from the scanner "OpenSSF malicious packages (via vuln-mosaic)", carried by the package, with one scan run per refresh, under scope `grid:malicious_packages`. This is the one case where this plugin writes findings and creates vulnerability nodes (for matched `MAL-` ids only). A finding that no longer matches is marked `withdrawn` (`not_returned`). Turn the `osv` source on and list the ecosystems of the packages on your grid: an ecosystem with packages on the grid that the `osv` source is off for or does not list, or that has no held copy, is not compared and closes nothing, and the run warns of it by name with the number of packages not compared. A copy still on disk from an earlier configuration is not read. A held copy that cannot be read in full makes the run partial. A record that names a package only by a version range other than "every version" is not evaluated; the run counts and names those.

## Configuring the refresh

`vuln_mosaic:refresh` is a configurable collector (v0.9.0 on), and the plugin seeds no run configuration and no schedule. A deployment creates both: a boot profile `configurations` entry, then a schedule targeting it (suggested cron `41 * * * *`). The configuration is at version 6. Seven of the settings below are required, and nothing defaults any of them. Three are optional: `grid_package_matching_enabled`, off when left out; `ubuntu_cve_tracker_max_concurrent_requests`, needed only when the `ubuntu_cve_tracker` source is on; and `max_nodes_per_run`: leave it out and a run patches every vulnerability node it can, a batch at a time; set it and a run stops after patching that many and leaves the rest for the next run.

**Upgrading from v0.15.x (breaking): the sources' switches moved from `settings.json` to the run configuration.** Which sources are on, each one's `max_age_days`, `cvelist`'s `mode`, `osv`'s `ecosystems` and the trackers' `releases` are now the run configuration's `sources` object (version 6), key for key. `settings.json` keeps only `sources.csaf_vex.feeds`, `mirror` and `immediate_fetch`.

1. **When `settings.json` holds any moved key, the first run after upgrading is refused, by design.** At its start the run configuration is upgraded to version 6 and saved: each moved key is copied from `settings.json`. The run then stops, because the file still carries those keys, and its error lists every one with the value in the file and the value now in the run configuration. When there is no `settings.json`, or it holds none of the moved keys, nothing is left to remove: the upgrade fills in what that meant (point 3) and the first run proceeds.
2. **Check that list, then remove those keys from `settings.json`.** The next run proceeds.
3. **Do not remove the keys before that first run.** The upgrade copies from the file. Where the file says nothing it fills in what that used to mean: `cvelist`, `kev` and `epss` on; `nvd`, `osv`, `ghsa`, `csaf_vex` and both trackers off; `max_age_days` 3; `mode` `wanted`; no ecosystem; no release. A source you had turned on in the file would be off if its key were gone before the copy.
4. A new run configuration is created at version 6 and states every value itself.
5. Lookups, panels and the `vuln_mosaic_refresh` command read the policy the last run wrote (`run-policy.json` in the data directory). Until a run has written one, held datasets read stale, a GHSA miss is not queued, and the command refuses to run. A lookup used to assume 3 days when the settings were unreadable; it no longer assumes any age.

**Upgrading from v0.14.x (breaking).** This release needs tap 0.10 and runs on a fresh 0.10 grid only. What a run does with the grid moved out of `settings.json` into the run configuration: `grid.enabled` is now `grid_enabled`, `grid.vulnerability_types` is `grid_vulnerability_types`, and `grid.enrich.enabled` is `grid_enrich_enabled`. In `settings.json` leaving them out meant on, for `compliance_core__compliance_vulnerability`; the run configuration has no default for any of them, so state all three. A `settings.json` that still has a `grid` block is refused, so remove the block. A configuration at version 4 is refused at run start until it is re-saved at version 5 with the three fields. A run also refuses `grid_enrich_enabled: true` with `grid_enabled: false` (that combination used to write nothing, silently), and `grid_enabled: true` with an empty type list.

```json
{
  "sources": {
    "cvelist": {"enabled": true, "max_age_days": 3, "mode": "wanted"},
    "kev": {"enabled": true, "max_age_days": 3},
    "epss": {"enabled": true, "max_age_days": 3},
    "nvd": {"enabled": false, "max_age_days": 3},
    "osv": {"enabled": false, "max_age_days": 3, "ecosystems": []},
    "ghsa": {"enabled": false, "max_age_days": 3},
    "csaf_vex": {"enabled": false, "max_age_days": 3},
    "ubuntu_cve_tracker": {"enabled": false, "max_age_days": 3, "releases": []},
    "debian_security_tracker": {"enabled": false, "max_age_days": 3, "releases": []}
  },
  "grid_enabled": true,
  "grid_vulnerability_types": ["compliance_core__compliance_vulnerability"],
  "grid_enrich_enabled": true,
  "cvss_overwrite_sources": ["Qualys knowledge base", "CNA", "CISA-ADP"],
  "cvss_source_precedence": ["CNA", "CISA-ADP", "NVD"],
  "csaf_vex_max_concurrent_requests": 4
}
```

- `sources` (v6): every source, each with `enabled` and `max_age_days` (a dataset checked longer ago is stale), plus `cvelist`'s `mode` (`wanted` or `full`), `osv`'s `ecosystems` and each tracker's `releases`. All of it is required. `csaf_vex` on needs at least one feed in `settings.json`, and a tracker on needs at least one release, or the run refuses the configuration (`req-vuln-mosaic-run-policy`).
- `grid_package_matching_enabled`: optional, and off when left out; see *Package matching* above. It is the one grid choice a configuration may leave unstated, and adding it raised no configuration version.
- `grid_enabled`, `grid_vulnerability_types`, `grid_enrich_enabled` (v5): whether a run reads the vulnerability ids on the grid, from which entity types, and whether it then fills the facts those nodes lack. The read and the write have no limit of their own: a run reads every node of every listed type, a page at a time. If the grid ever returns a page that does not move the read forward, the read ends there and the run report says so (`GRID_WRITE_READ_STALLED`, `RATINGS_READ_STALLED`), so a part read is never shown as a whole one. Two costs grow with the grid and nothing caps them: the ids read are held in memory for the run (about 100 bytes an id), and every id the grid has ever held stays wanted and is refreshed on every run, even after its node is gone.
- The facts are written as GRIFT updates through the run, so they are the run's results: the run's written count includes them, and a node that changed or was deleted between the read and the write is refused alone, named in the run report, and picked up by the next run.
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
