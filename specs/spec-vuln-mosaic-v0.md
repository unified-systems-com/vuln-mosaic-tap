# Vuln Mosaic Plugin Specification

**Vuln Mosaic is a standalone, near-pure-Python collector that keeps local copies of public vulnerability data (CVE records, the CISA KEV catalog, EPSS scores, GitHub advisories, NVD and OSV records) in stores it owns, plus a small read function for other modules, so that a running TAP instance reads vulnerability facts from local files and makes no lookup at use time.**

## Plugin Identity

| Field | Value |
| --- | --- |
| Slug | `vuln_mosaic` |
| Display name | TAP Vuln Mosaic |
| Description | Fetches public vulnerability data into local stores, and serves it to tooling and other modules without any live lookup. |
| Kind | Leaf plugin that defines no TAP-managed types (not a `*_core` substrate). It imports no other plugin; grype-tap (later), CI-side SBOM enrichment and any module that needs a CVE record import it. |

This plugin ships no TAP-managed types, so there are no default dimensions to declare. The only graph objects it touches are tap_cares' own `collection_job` records and the `schedule` node it seeds.

## Philosophy

Every other vulnerability tool in the stack answers a question from a dataset it was handed. Grype matches against a database Anchore builds; Trivy and OSV-Scanner do the same with theirs. What none of them does is keep the *records* (the CNA text, the CISA-ADP decision tree, the references) where other modules can read them. This plugin exists to hold that data locally and to say, every time it is read, how old it is.

Three consequences shape v0:

1. **The data comes from the source, as received.** Records are stored in the form upstream published them. A projection chosen today goes stale and consumers differ, so parsing is a function in `vuln_mosaic.records` that runs at read time over the stored record, never a transformation applied on the way in.
2. **A running instance makes no lookup at use time, by default.** A read of a CVE that is not held returns *not fetched* and queues the id for the next scheduled run. Fetching on the spot exists, but it is an operator switch that is off by default, because a blocking network call inside another module's request is a latency and failure surface, and because some deployments allow no egress at all.
3. **Three states, never two.** A CVE that has not been fetched is *not fetched* (unobserved), never "no such CVE". A dataset past its limit is *stale*, never silently current. A source that could not be reached ends the run failed, never clean. Absence of a record is not a finding of absence.

**What it deliberately does not do.** It does not scan, match or write findings (grype-tap does that); it does not make vulnerability records into grid nodes, though it fills the facts it holds onto vulnerability nodes that scanners already put there; it ships no pages or panels in v0. Grype stays the source of KEV status for the vulnerabilities it matched; the KEV file here is a lookup for CVEs Grype never matched. It does not build or serve a vulnerability vocabulary (compliance_core owns that).

**Prior art, and what it changed.** Grype and Trivy ship a single database file plus a metadata file and refresh by staged swap; this plugin takes the staged swap, the validation before use, the age rule measured from the source's own time, and the operator mirror, and rejects shipping a prebuilt database because the upstream records are already per-record JSON. OSV-Scanner keeps per-ecosystem zip files in a cache directory and has an explicit offline mode; this plugin takes the per-ecosystem opt-in and the offline switch. Dependency-Track and dependency-check keep a persistent local copy of NVD data and refresh it from a modified-since feed; this plugin takes the persistent store and the incremental refresh. Every project that builds its own local copy of upstream records uses a database as the working store, which is why record sources are SQLite files here and only whole-file sources are plain files. The fetch-on-the-spot read has no precedent in the scanners surveyed, which all pre-fetch; that is why it is off by default.

**Provenance markers.** Claims marked *observed* were measured on 2026-10-16. Claims marked *documented* come from the named source's own documentation, not re-read in full. Everything else is *designed*.

*Observed:* cvelistV5's hourly delta zip is cumulative since 00:00Z (the 1500Z zip held 1,855 files and 1,855 of the 1,856 ids that `deltaLog.json` lists for 00:00 to 15:00Z). Three of those 1,855 records were `REJECTED`. A blobless, shallow, bare clone of cvelistV5 was 11 MB and listed 409,194 paths at HEAD; a fetch eight minutes later took 1.1 s, added 0.08 MiB, and `git diff --name-status` listed 13 changes. `deltaLog.json` held 2,356 entries reaching 30 days back. In that 1,855-record sample, 1,736 carried a CISA-ADP container with SSVC metrics, and CISA-ADP carried CVSS on 38 and CWE on 28, against the CNA container's 1,799 and 1,825. KEV was 1.7 MB; EPSS was a 2.7 MB gzip CSV; OSV all-zip sizes were Wolfi 300 MB, Chainguard 1.07 GB, Ubuntu 777 MB, Debian 76 MB, PyPI 36 MB.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | Local And Offline | Every record, score and catalog this plugin serves is read from a store on the instance; reading never reaches the network unless the operator enables it. |
| 2 | Honest Age | Every read carries the dataset's own as-of time and whether it is stale; an unreachable or old source is never reported as current or complete. |
| 3 | Fetch Only What Is Wanted | By default the plugin fetches the CVE ids that consumers name, so disk and egress track use, with a full-corpus mode as an operator choice. |
| 4 | Fail Closed | Nothing upstream is applied before it is verified; a bad download or a malformed record leaves the previous copy serving. |
| 5 | Foundational | The plugin imports no other plugin's vocabulary; consumers depend on it through a plain file and a small read function. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | :---: | --- |
| req-vuln-mosaic-settings | [Operator Settings](#operator-settings) | Implemented | One validated settings file on the operator's filesystem: the CSAF feeds, the mirrors and `immediate_fetch` |
| req-vuln-mosaic-run-policy | [A Run's Policy Is The Run Configuration's](#a-runs-policy-is-the-run-configurations) | Implemented | Which sources are on, how old each may get and what each reads is the run configuration's; each run writes the policy it used for callers outside a run |
| req-vuln-mosaic-store | [The Stores](#the-stores) | Implemented | One SQLite file per record source, plain files for whole-file sources, in a directory the plugin owns |
| req-vuln-mosaic-staleness | [Staleness Is Derived](#staleness-is-derived) | Implemented | As-of and checked-at per source; `stale` computed at read time against the limit |
| req-vuln-mosaic-cvelist | [CVE Records From cvelistV5](#cve-records-from-cvelistv5) | Implemented | Blobless shallow git fetch; incremental by tree diff; REJECTED kept as state |
| req-vuln-mosaic-wanted | [The Wanted-Ids Contract](#the-wanted-ids-contract) | Implemented | The vulnerability ids on the grid, a file the consumer may write, a request spool, and the wanted and full modes |
| req-vuln-mosaic-lookup | [The Read Function](#the-read-function) | Implemented | `get_cve`: record, not fetched or rejected; deferred by default, immediate by operator switch |
| req-vuln-mosaic-records | [The Record Parser](#the-record-parser) | Implemented | `vuln_mosaic.records`: CVSS CNA-first, CWE, SSVC; stdlib only |
| req-vuln-mosaic-integrity | [Integrity, Fail Closed](#integrity-fail-closed) | Implemented | Verify before apply; quarantine a malformed record; nothing upstream is signed |
| req-vuln-mosaic-refresh | [The Refresh Collector](#the-refresh-collector) | Implemented | `vuln_mosaic:refresh`; configurable, scheduled by its operator; one GRIFT document per source of the statements and ratings it has left to send (`req-vuln-mosaic-ratings-5`, `-7`, `-8`); one scope per phase in the collection job's run report |
| req-vuln-mosaic-refresh-progress | [Progress While It Runs](#progress-while-it-runs) | Implemented | Each phase finishes its scope as it ends; counts, request totals and phase times are set as the work happens; every skip or retry is a warning with its reason, on the report and the log stream |
| req-vuln-mosaic-kev | [CISA KEV Catalog](#cisa-kev-catalog) | Implemented | Whole-file source; a lookup for CVEs Grype never matched |
| req-vuln-mosaic-epss | [FIRST EPSS Scores](#first-epss-scores) | Implemented | Whole-file source; keeps the model version and score date |
| req-vuln-mosaic-nvd | [NVD API 2.0](#nvd-api-20) | Implemented | By CVE id (up to 100 per request) and by last-modified window for wanted ids; off by default |
| req-vuln-mosaic-osv | [OSV, Per Ecosystem](#osv-per-ecosystem) | Implemented | Opt-in per ecosystem; whole zip swapped; the large ecosystems named |
| req-vuln-mosaic-osv-mal | [OSV Malicious Packages](#osv-malicious-packages) | Implemented | `get_osv` reads a `MAL-` advisory from the held ecosystem zips; `MAL-` ids are accepted from the grid and enriched with CWE-506 |
| req-vuln-mosaic-ghsa | [GitHub Security Advisories](#github-security-advisories) | Implemented | GHSA ids to their CVE aliases, with a CVSS v3 base score computed from the vector; off by default; no mirror yet |
| req-vuln-mosaic-alas | [Amazon Linux Security Center](#amazon-linux-security-center) | Retired | Removed 2026-12-11 (Q51b): Amazon Linux's claims come from `req-vuln-mosaic-csaf-vex`, and the claims this source left are withdrawn (`-csaf-vex-9`) |
| req-vuln-mosaic-alas-vex | [Amazon Linux Statuses As VEX Statements](#amazon-linux-statuses-as-vex-statements) | Retired | Removed 2026-12-11 with its source (Q51b); the statement shapes live on in `req-vuln-mosaic-csaf-vex` |
| req-vuln-mosaic-csaf-vex | [CSAF VEX Feeds](#csaf-vex-feeds) | Implemented | A publisher's CSAF 2.0 VEX documents for the CVEs the grid holds, each checked against its SHA-512, written as VEX statements (a fixed source with the binary package names its document pairs with it) and a CVSS rating; replaced the removed `alas` source, whose remaining claims it withdraws |
| req-vuln-mosaic-distro-tracker | [Distribution Security Trackers](#distribution-security-trackers) | Implemented | The Ubuntu CVE Tracker (one file per grid CVE) and the Debian security tracker's JSON (one conditional whole file) as VEX statements per CVE, release and source package, with the tracker's own word kept, and the distribution's priority or urgency as ratings, a per-product one scoped to its stream; releases named by the operator |
| req-vuln-mosaic-mirror | [The Operator Mirror](#the-operator-mirror) | Implemented | No-egress fallback: an artifact copy plus a sha256 manifest, verified before use |
| req-vuln-mosaic-fips | [FIPS Declaration](#fips-declaration) | Implemented | `[fips]` table; stdlib crypto uses the image's OpenSSL; git's TLS path to be verified |
| req-vuln-mosaic-corpus | [The Corpus Proof](#the-corpus-proof) | Implemented | Tests from real committed records, an egress-blocked run and a negative test per fail-closed path |
| req-vuln-mosaic-panel-cve | [The CVE Panel](#the-cve-panel) | Implemented | One panel type showing a CVE's record, KEV entry and EPSS score from the local datasets, structured, no prose |
| req-vuln-mosaic-commands | [Operator Commands](#operator-commands) | Implemented | `vuln_mosaic_want` writes a consumer's wanted file; `vuln_mosaic_refresh` runs a refresh now |
| req-vuln-mosaic-enrich | [Enriching Vulnerability Nodes](#enriching-vulnerability-nodes) | Implemented | After the sources refresh, fills unobserved facts on existing vulnerability nodes from the local copies; patches only; overwrites only a CVSS group whose source the run configuration lists; the CVSS source is the configured precedence's first whole metric, which may rank a configured CSAF VEX publisher |
| req-vuln-mosaic-ratings | [Issuer Ratings](#issuer-ratings) | Implemented | A CNA's own non-CVSS rating of its CVE kept verbatim as compliance_core's issuer rating node, for vulnerabilities already on the grid; withdrawn when the record stops carrying it; one GRIFT batch per run |
| req-vuln-mosaic-nongoals | [Non-Goals](#non-goals) | Implemented | No scanning, matching or findings; no records as nodes; no pages in v0 |
| req-vuln-mosaic-osv-incremental | [OSV Increments](#osv-increments) | Backlog | Apply OSV's modified-id list instead of swapping whole zips |
| req-vuln-mosaic-nvd-pacing | [NVD Pacing And Attribution](#nvd-pacing-and-attribution) | Backlog | Two-hour spacing between NVD refreshes and the NVD notice when NVD data is shown; gates enabling NVD |
| req-vuln-mosaic-data-home | [A Platform Data Directory](#a-platform-data-directory) | Implemented | The stores live in core's plugin data directory, declared `state`; no environment variable, no default path |
| req-vuln-mosaic-status-panel | [A Dataset Status Panel](#a-dataset-status-panel) | Backlog | A page or panel showing each source's age and last outcome |
| req-vuln-mosaic-grift-bridge | [Records As Graph Nodes](#records-as-graph-nodes) | Backlog | The default ruling is no; recorded so the question has a home |

### Operator Settings

----
RID: `req-vuln-mosaic-settings`

Status: `Implemented`

Where data is fetched from lives in one file, `<home>/settings.json`, on the operator's filesystem: the CSAF feeds, the mirrors, and the lookup path's `immediate_fetch`. What a run does (which sources are on, how old each may get, the cvelist mode, the OSV ecosystems, the tracker releases) is not the file's: it is the refresh run configuration's (`req-vuln-mosaic-run-policy`; up to v0.15 it was this file's). The file is never read from the grid and no operator-only value sits on a grid node, so anyone who can write the file is the operator by construction. The file ships with a JSON Schema and the loader validates against it at load; an invalid or unparseable file fails loud and the run does not start.

#### Implementation

`<home>` is the plugin's data directory, which core owns and hands out (`req-vuln-mosaic-data-home`). The plugin reads it from no environment variable and builds no default. Before core offered one, `<home>` defaulted to `~/.local/share/tap/vuln-mosaic` under the runtime user's `HOME`, overridable by `VULN_MOSAIC_HOME` (*observed* 2026-10-19: the first draft's `/var/lib/tap/vuln-mosaic` could not be created by the runtime user in the tap-web image); that placement is retired (Issue# 25 - vuln-mosaic-tap).

`tap_plugin/vuln_mosaic/schemas/settings.schema.json` (with a description on the top level and on every property) defines:

- `sources.csaf_vex.feeds`: the CSAF publishers the `csaf_vex` source reads (`req-vuln-mosaic-csaf-vex-1`). It is the only key under `sources`. Any other key there is refused: one that moved to the run configuration by name, with where it went (`req-vuln-mosaic-run-policy-2`).
- `immediate_fetch`: boolean, default `false` (`req-vuln-mosaic-lookup`).
- `mirror`: an object keyed by source name whose values are directory paths (`req-vuln-mosaic-mirror`).

When the file is absent there is no feed, no mirror and no immediate fetch. Code reads settings only through `tap_plugin/vuln_mosaic/settings.py`, which returns a frozen object.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-settings-1 | Schema Validated | Implemented | A settings file that violates the schema (an unknown key, a wrong type, or a key that moved to the run configuration) stops the run before any fetch and names the offending key. | |
| req-vuln-mosaic-settings-2 | Absent Means No Location | Implemented | With no settings file the loader returns no feed, no mirror and `immediate_fetch` off, and the run proceeds on its run configuration. It supplies no run policy. | Retitled at v0.16: the file no longer holds the sources' switches. |
| req-vuln-mosaic-settings-3 | Never From The Grid | Implemented | No setting is read from a node, a dimension or a tag; the loader has no grid import. | Asserted by an import test. |

### A Run's Policy Is The Run Configuration's

----
RID: `req-vuln-mosaic-run-policy`

Status: `Implemented`

What a refresh run does is stated in its run configuration, where an operator who schedules the collector can see and change it, and where two configurations can differ. Where data is fetched from stays in `settings.json` (`req-vuln-mosaic-settings`, `req-vuln-mosaic-mirror`). Reported from the field as VM-25 (vuln-mosaic-tap#142); ruled by George, Q476, 2026-12-31.

#### Implementation

**The split, key for key.**

| Was in `settings.json` | Now | Why |
| --- | --- | --- |
| `sources.<name>.enabled` | run configuration `sources.<name>.enabled` | It decides what a run does. |
| `sources.<name>.max_age_days` | run configuration `sources.<name>.max_age_days` | It decides when a run reads again. |
| `sources.cvelist.mode` | run configuration `sources.cvelist.mode` | It selects what is read. |
| `sources.osv.ecosystems` | run configuration `sources.osv.ecosystems` | It selects what is read, not where from. |
| `sources.<tracker>.releases` | run configuration `sources.<tracker>.releases` | The same. |
| `sources.csaf_vex.feeds` | stays in the file | The URLs are fetch locations; a feed's name and mapper belong to them. |
| `mirror.<source>` | stays in the file | A fetch location (`req-vuln-mosaic-mirror`). |
| `immediate_fetch` | stays in the file | It governs lookups, which happen outside any run. |

**The run configuration (version 6)** gains one required object, `sources`, holding all nine sources. Every source states `enabled` and `max_age_days`; `cvelist` also `mode`, `osv` also `ecosystems`, each tracker also `releases`. Nothing is defaulted, and no value has a maximum of the plugin's own. The schema is `settings.SOURCES_SCHEMA`, in the shape core's configuration form draws.

**The policy file.** Lookups, panels and the management command run outside any run and may read no setting from the grid (`req-vuln-mosaic-settings-3`). So each run writes the `sources` object it runs with to `<home>/run-policy.json`, with the id of its run configuration and the time, whole or not at all (written in a stage core hands out and renamed over the file). It writes it as its first act under the writer lock: after every start check has passed, and before the grid is read or any source starts. A run that is refused at its start, or finds the lock held, writes nothing, so the file is always the policy of the last run that did run. A policy that cannot be written stops the run (`RUN_POLICY_UNWRITTEN`) before any source. `settings.load_settings` gives a caller outside a run the file's locations with that policy. A lookup therefore follows a change to the run configuration from the next run on. With two run configurations over one data directory, a source is refreshed when the running configuration enables it, and the policy file is the last run's; it names which.

**No policy yet.** Until a run has written one, nothing says which sources are on or how old a dataset may get, and none is assumed: every source reads off, a held dataset reads stale with the reason `no refresh run has written its policy yet` (`DatasetInfo.stale_reason`), held records are still returned, a GHSA miss is not queued, and the `vuln_mosaic_refresh` command refuses to run and says why. An unreadable settings or policy file reads stale the same way. (Before v0.16 a lookup fell back to 3 days when the settings were unreadable; that silent value is gone.)

**The upgrade from version 5** (`CONFIG_MIGRATIONS[6]`) copies, for each moved key, what `settings.json` in the data directory says, and where the file says nothing, what that meant up to version 5: `cvelist`, `kev` and `epss` on and the rest off, 3 days, mode `wanted`, no ecosystem, no release. It is the one place a policy value is filled in, and it reads the file because the values exist nowhere else. A file it cannot read refuses the upgrade, and so does a moved key holding another shape than the file's (a list or a word where an object belongs, a word where a list belongs): only a key the file does not have says nothing. Core saves the upgraded configuration at the first run's start, and a step has nowhere to print, so the copied values are named by that first run: when the file holds any moved key it is refused, by design, because the file still carries them, and its error lists each key with the value the file gives and the value the run configuration now holds. The operator checks them, removes the keys from the file, and the next run proceeds. With no file, or a file holding no moved key, there is nothing to remove and the first run proceeds on the values filled in.

**The hazard in that sequence, accepted (George's explicit-over-silent rule weighed against it, 2026-12-31).** The configuration editor previews an upgrade without saving it. An operator who deletes the moved keys from the file before any run or save has stored the upgraded configuration leaves the step nothing to copy, and it fills in the former defaults above, so a source they had on would be off. The step cannot detect this. It is accepted because the instruction to remove the keys appears only in the refusal that follows the stored copy, because 0.10 is fresh-grid only so a version 5 configuration exists only on a release-candidate install, and because a new configuration is created at version 6 with every value stated. The README's upgrade note names the defaults this path can fill.

**Refused at run start**, before any source or grid work, since the schema cannot say them: `csaf_vex` on while the file names no feed; a tracker on with no release.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-run-policy-1 | Every Source Stated, Nothing Defaulted | Implemented | The run configuration (version 6) requires `sources`, every one of the nine sources in it, and every key of each; a wrong type, a non-positive age, an unknown mode, source or key is refused; no age has a maximum. The configuration form draws it. | |
| req-vuln-mosaic-run-policy-2 | A Moved Key Left In The File Is Refused By Name | Implemented | A `settings.json` that still carries `enabled`, `max_age_days`, `mode`, `ecosystems` or `releases` under a source stops the run before any scope, naming each key with the file's value and the value the run configuration holds, and says to remove them. The feeds, the mirrors and `immediate_fetch` are still read from the file. A refused run writes no policy. | Never ignored: a source believed on, or off, is not decided unseen. |
| req-vuln-mosaic-run-policy-3 | Each Run Writes The Policy It Uses | Implemented | Holding the writer lock, after every start check and before the grid read or any source, the run writes `run-policy.json` (version, time, run configuration id, `sources`), whole or not at all; a run refused at its start or locked out writes none, and one that cannot write it stops; a caller outside a run reads it with the file's locations; over a shared directory the last run's is read and names its configuration; a policy file no run wrote is refused: it must hold exactly those four keys, with a text time. The self-test reads the configuration's sources. | |
| req-vuln-mosaic-run-policy-4 | No Policy, No Assumed Value | Implemented | With no policy written: a held record is returned and its dataset reads stale with the reason; a GHSA miss is not queued; a refresh outside a run (`run_refresh`, the `vuln_mosaic_refresh` command) refuses and starts nothing. An unreadable policy reads stale with its own reason. | Removes the silent 3 days a lookup used when settings were unreadable. |
| req-vuln-mosaic-run-policy-5 | The Upgrade Copies The File | Implemented | Migrating a version 5 configuration copies each moved key from `settings.json`, fills what the file left out with what that meant up to version 5, touches no other field and changes no file; a file it cannot read, or a value it holds that is invalid, refuses the upgrade. The upgraded configuration is then refused while the file carries the keys, naming each, and runs once they are removed. | |
| req-vuln-mosaic-run-policy-6 | A Policy That Cannot Be Served Is Refused | Implemented | A run whose configuration turns `csaf_vex` on while the file names no feed, or a tracker on with no release, fails before any scope and writes no policy; with the feeds in the file, `csaf_vex` on runs. | |

### The Stores

----
RID: `req-vuln-mosaic-store`

Status: `Implemented`

Each record source is one SQLite file with a single writer, the refresh collector. Whole-file sources are plain files published by staged swap. Everything lives under `<home>`, the plugin's data directory (`req-vuln-mosaic-data-home`).

#### Implementation

Layout under `<home>`:

- `stores/<source>.sqlite` for `cvelist` and `nvd`. Table `records(id TEXT PRIMARY KEY, state TEXT NOT NULL, date_updated TEXT, record_gz BLOB NOT NULL)` holds each record exactly as received, gzipped. Table `meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)` holds the dataset facts of `req-vuln-mosaic-staleness`. Table `wanted(id TEXT PRIMARY KEY, first_wanted TEXT NOT NULL, origin TEXT NOT NULL)` holds spool-added ids (`req-vuln-mosaic-wanted`). Table `quarantine(id TEXT NOT NULL, seen_at TEXT NOT NULL, reason TEXT NOT NULL)` holds records refused by `req-vuln-mosaic-integrity`. WAL journal mode, a busy timeout, and the standard library `sqlite3` module only.
- `files/<source>/<build>/<artifact>` plus a symlink `files/<source>/current` for `kev`, `epss` and each `osv/<ecosystem>`. A refresh stages in a stage core hands out, `tap_plugins.data_dir_stage("vuln_mosaic")` (tap's `req-tap-plugin-datadir-staging`, from v0.7.1): `<home>/.tap-staging/<id>/`, held under core's lock for the block. It validates there, moves the stage onto `<build>` with `os.replace` inside the block, atomically repoints `current`, and keeps the two newest builds. Whatever is left when the block exits (an unchanged source, a refused download, an exception) is removed by core on the way out, and a stage whose refresh was killed is removed by core's sweep once its lock is free, so a killed refresh no longer leaves a download behind. Up to v0.11.x the stage was `files/<source>/.staging-incoming-<pid>/`, which nothing swept. The stage must be inside `<home>`, because the publish is a rename within one filesystem: a `<home>` that is not this plugin's data directory is refused (`StagingError`) before anything is fetched. Nothing in a stage block forks without exec (core's rule for a held stage); the whole-file sources only download and copy there. The plugin's own prune of old builds still skips dot-names, and `.tap-staging` is core's, outside `files/`. A reader resolves `current` once and opens the artifact immediately, then reads through that descriptor; it never re-resolves a saved path later.
- `<home>/.lock`: the writer holds an exclusive `flock` for the whole refresh and never waits for readers. SQLite readers need no lock. The one other writer is an immediate lookup (`req-vuln-mosaic-lookup`), which takes the same lock without waiting past its 10 s budget; if the refresh holds it, the lookup answers *not fetched* and queues the id.

The directory is declared `"state"`, so it is on the instance's plugin data volume and survives a container recreate (`req-vuln-mosaic-data-home`). A new or purged directory is empty: the first run afterwards bootstraps from upstream, and until then every read answers *not fetched*. Wanted-ids mode keeps that bootstrap small; full mode is about 0.7 GB (*inferred* from the 8.5 times expansion measured on the delta sample; the expanded baseline itself is NOT measured). Only code running in the collector's container can read the stores; the collector and grype-tap's scan both run in `tap-web`, where the scheduler process runs (maintainer ruling, 2026-10-16).

Whether SQLite WAL reads work between two processes in that container, and what the read-only open requires of the `-shm` file, was tested across two processes (`test_cross_process_reader_sees_consistent_data`: a reader process polled while the writer committed 300 transactions, with no inconsistent read), on Linux in the tap-web container (*ran* 2026-10-19). Read-only opens of a WAL database worked because the reader's user owns the directory.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-store-1 | Records Kept As Received | Implemented | A record read back from a store, once gunzipped, is byte-identical to the record fetched. | |
| req-vuln-mosaic-store-2 | Atomic Publish | Implemented | A reader that opens a whole-file source while a refresh swaps `current` sees either the old build or the new build in full, never a mixture, and a reader that has opened its file keeps reading it across two further publications. A build is staged in core's `<home>/.tap-staging/` and nothing of a stage is left after its block, whether it published, found the source unchanged or failed. | Concurrency test; the reader holds an open descriptor, not a saved path. Staging: `tests/test_vuln_mosaic_store.py` `test_the_stage_is_cores_inside_the_data_directory`, `test_failed_stage_leaves_current`, `test_a_home_that_is_not_the_data_directory_is_refused`; `tests/test_vuln_mosaic_files_sources.py` `test_the_download_lands_in_cores_stage_and_nothing_is_left`. |
| req-vuln-mosaic-store-3 | Single Writer | Implemented | A second refresh started while one is running refuses to start and says so. | |
| req-vuln-mosaic-store-4 | Empty Store Reads Not Fetched | Implemented | With `<home>` empty, a read of any id returns *not fetched* and raises nothing. | Covers a recreated container. |

### Staleness Is Derived

----
RID: `req-vuln-mosaic-staleness`

Status: `Implemented`

Every dataset carries two times, and `stale` is computed from them at read time, never stored. A dataset past its limit reads stale; one with no time at all reads unobserved; none is ever reported as current or complete without that comparison.

#### Implementation

Dataset facts per source, kept in `meta` (record sources) or an `index.json` beside `current` (whole-file sources): `as_of` (the source's own build or release time: for `cvelist`, the committer time of the last-applied commit; for `kev`, `dateReleased`; for `epss`, `score_date`; for `osv`, the artifact's last-modified time), `checked_at` (the last time something vouched that the data matched upstream), `source_version` (the commit, `catalogVersion`, `model_version`, or build id), and `fetched_at`.

`checked_at` is the staleness clock, and it is the source's word, not the install's: for a live fetch it is the time of the successful fetch, including a fetch that found nothing new (so a catalog that legitimately did not change for several days is not reported stale); for an operator mirror import it is the artifact's own build time from its manifest, so a late import of an old artifact does not read fresh. `stale = now - checked_at > max_age_days`. If `checked_at` is absent, `stale` is `None` (unobserved), not `false`.

A run in which a source could not be reached, or whose newest data is past its limit, ends failed naming that source (`req-vuln-mosaic-refresh`); the previous data keeps serving, flagged stale once its age passes the limit.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-staleness-1 | Stale Is Computed | Implemented | The same stored dataset reads not stale before `max_age_days` and stale after it, with no write in between. | A clock-injected test; strictly greater than the limit is stale. |
| req-vuln-mosaic-staleness-2 | No-Change Fetch Refreshes The Clock | Implemented | A fetch that finds the source unchanged advances `checked_at` and leaves `as_of` untouched. | |
| req-vuln-mosaic-staleness-3 | Mirror Age From Build Time | Implemented | A mirror import of an artifact built five days ago reads stale at a three-day limit, however recent the import. | |
| req-vuln-mosaic-staleness-4 | Unobserved Is Not Fresh | Implemented | A dataset with no `checked_at` reads `stale = None`, and no code path renders `None` as current. | |

### CVE Records From cvelistV5

----
RID: `req-vuln-mosaic-cvelist`

Status: `Implemented`

The CVE records come from the CVE Program's cvelistV5 repository, fetched with git as a blobless, shallow, bare clone, then kept current by diffing trees. A tree diff gives the exact changed paths since any past point, deletions included, with one egress host and no 26 MB change log read per run.

#### Implementation

Constants: remote `https://github.com/CVEProject/cvelistV5.git`, branch `main`, bare repository at `<home>/git/cvelistV5.git`. The remote is a constant in code, never read from the grid or from a record. Every git call is an argument list with no shell, a scrubbed environment (`GIT_TERMINAL_PROMPT=0`, `GIT_ALLOW_PROTOCOL=https`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_NO_LAZY_FETCH=1`, a `HOME` under `<home>/git-home`, no hooks), `transfer.fsckObjects=true`, a timeout and an output cap.

- **Bootstrap:** `git fetch --depth 1 --filter=blob:none origin main` into the bare repository (*observed*: 2.7 s and 11 MB, 409,194 paths). The last-applied commit is kept under `refs/applied/last` so a later fetch cannot prune it.
- **Wanted mode (default):** records whose path is `cves/<year>/<bucket>xxx/CVE-<year>-<n>.json` for an id in the wanted set are read from the repository and written to the store. Blobs are fetched for many ids in one round trip: `git fetch` of up to 1,000 object ids at a time with `fetch.negotiationAlgorithm=noop`. The 1,000 is George's ruling (Q58a, 2026-12-12) on measurements made that day against GitHub, fetching 5,000 wanted ids from a fresh clone: 13.2 s at 200 per fetch (the earlier value), 5.1 s at 1,000 and 3.4 s at 5,000, and GitHub accepted 5,000 object ids in one fetch (*observed* against GitHub 2026-10-19, four blobs in 0.7 s; without `noop`, a local upstream refused a bare blob want once `refs/applied/last` existed, *ran* in the tests). Blob ids come from the trees, which a blobless clone holds, through `git ls-tree` of the wanted paths; incremental ids come from `git diff --raw --no-abbrev`. No git read fetches a missing object on demand (`GIT_NO_LAZY_FETCH=1`): blobs arrive only through the batched fetch above. `git cat-file --batch-check` was used here until 0.13.0, and in a blobless clone it fetched every wanted blob alone. One lookup took about 8 s against the public remote, so a fresh store timed the source out at the 600 s bound (vuln-mosaic-tap#86, VM-7). The collector runs `git gc --auto` after a run that stored many records.
- **Full mode (operator switch):** fetches without the blob filter and streams every record path into the store.
- **Incremental:** after `git fetch`, `git diff --name-status refs/applied/last FETCH_HEAD` lists added, modified and deleted paths since the last applied commit, whatever the gap (*observed*: 13 changes after eight minutes). Only paths matching the record pattern are considered, in wanted mode only wanted ids, and `cves/delta.json` and `cves/deltaLog.json` are ignored. After a successful apply `refs/applied/last` moves to the fetched commit and `meta` records it as `source_version`.
- **REJECTED:** a record whose `cveMetadata.state` is `REJECTED` is stored with that state and surfaced by `req-vuln-mosaic-lookup` as rejected, never as a live CVE (*observed*: 3 of 1,855 records in one day's changes).
- **Deleted upstream:** a path deleted upstream removes the row, and the read answers *not fetched*. Upstream deleting a record, as opposed to rejecting it, was NOT observed on the live repository; the deletion path is tested against a local upstream (*ran* 2026-10-19).

Egress host: `github.com` only.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-cvelist-1 | Bootstrap And Increment | Implemented | A bootstrap followed by a fetch applies exactly the paths `git diff --name-status` reports between the two commits. | Against a local fixture repository, no network. |
| req-vuln-mosaic-cvelist-2 | Catch-Up From Any Gap | Implemented | Applying after a gap of many commits yields the same store as applying each commit in turn. | |
| req-vuln-mosaic-cvelist-3 | Rejected Kept As State | Implemented | A rejected record is stored with state `REJECTED` and is never returned as a live record. | Fixture from a real REJECTED record. |
| req-vuln-mosaic-cvelist-4 | Non-Records Ignored | Implemented | Changes to `delta.json`, `deltaLog.json` and paths outside the record pattern never reach the store. | |
| req-vuln-mosaic-cvelist-5 | Subprocess Hygiene | Implemented | Git runs with an argument list, a scrubbed environment, `https` only, a timeout and an output cap; no grid or record text enters a command line. | |
| req-vuln-mosaic-cvelist-6 | Locating Fetches No Blob | Implemented | In a blobless clone, finding the blob ids of wanted paths adds no object to the repository, and a wanted refresh on an empty store fetches blobs only through the batched by-id fetch. | vuln-mosaic-tap#86 (VM-7). Against a local upstream. |

### The Wanted-Ids Contract

----
RID: `req-vuln-mosaic-wanted`

Status: `Implemented`

The plugin learns which CVE and GHSA ids matter by reading the vulnerability nodes already on the grid; a consumer may also write a plain file, and the plugin imports nothing from either. A request spool carries single ids asked for at read time. The default mode fetches only those ids; full mode, an operator switch, fetches everything.

#### Implementation

- **Grid path (the run configuration's `grid_enabled`):** at the start of a run the collector reads `v.data.vuln_id` from every node of each entity type in the run configuration's `grid_vulnerability_types` through the grid's read path under the collector's own actor, paged by id, and adds each value that is exactly a CVE or GHSA id to the `wanted` table with origin `grid`. The read is read-only. The type slug is query text checked by the run configuration's schema; the ids are untrusted text, validated by the same pattern as every other id, and never reach a command line. A type that is not installed, or a grid that cannot be read, is named in the run record and the sources refresh without it. `grid_enabled: false` turns it off. Neither field has a default (`req-vuln-mosaic-enrich-23`); a slug names another plugin's type as a string and nothing is imported from it (`req-vuln-mosaic-wanted-4`). The reader lives outside the Django-free refresh core and is handed in. The read has no bound of its own (`req-vuln-mosaic-wanted-9`): each type is read a page of 2,000 at a time until a page comes back short, and every valid id is taken. Two costs follow, stated here because nothing limits them. The ids are held as one list for the run, about 100 bytes an id, so about 100 MB at a million distinct ids. And like the spool, ids it adds stay wanted (nothing prunes, see the wanted set below): the `wanted` table keeps every id the grid has ever held, and each is refreshed from every enabled source on every run, whether or not the grid still holds it. Until v0.14.x a run kept at most 200,000 ids and scanned at most 1,000,000 rows, and a store held at most 200,000 grid-origin ids; past those, ids were silently never fetched. The grid is read after the writer lock is taken.
- **Batch path:** each consumer has its own file `<home>/wanted/<consumer>.json`, one file per consumer so writers never race. The file is written by this plugin's own command, `manage.py vuln_mosaic_want <consumer>` (`req-vuln-mosaic-commands`), because the owning plugin is the only writer of its data directory (`req-tap-plugin-datadir-sharing`); another plugin does not open the directory and write the file itself. `<consumer>` matches `^[a-z][a-z0-9_]{0,63}$` (a plugin slug); the collector ignores, and names in its run record, any file in `wanted/` whose name does not, and never builds a path from an unvalidated name. A `wanted/` entry that is a symlink is ignored and named; files are opened with `O_NOFOLLOW`. The file validates against `tap_plugin/vuln_mosaic/schemas/wanted.schema.json` (a top-level `description` string and an `ids` array of strings, each a CVE id matching `^CVE-[0-9]{4}-[0-9]{4,}$` or a GHSA id matching `^GHSA(-[2-9cfghjmpqrvwx]{4}){3}$`, each with a described property; `cvelist` reads the CVE ids and `ghsa` the GHSA ids, and each ignores the other kind). A file that fails validation is ignored for that run and named in the run's results; it never aborts the run.
- **Spool path:** a read that misses (`req-vuln-mosaic-lookup`, `req-vuln-mosaic-ghsa-6`) creates `<home>/spool/<CVE-id or GHSA-id>` with `O_CREAT | O_EXCL`, so concurrent requests for one id are one file. The collector ingests each spool file into the `wanted` table of the store, fetches the record, and deletes the file. Ids added this way stay wanted and are refreshed with the rest; v0 does not prune the set (its size is bounded by the ids ever asked about).
- **Wanted set** for a run is the union of every valid `wanted/*.json` file, the `wanted` table, and every id already held in the store. A record once stored is therefore kept, and refreshed on every run, for as long as the store exists, so a consumer dropping an id from its file, or the grid no longer holding it, cannot leave an old copy reading as fresh. **Nothing prunes.** No command or setting exists for it, and no row ever leaves `wanted`. A run removes a row from `records` in one case only: the `cvelist` and `ghsa` sources delete a record that upstream itself removed. The `wanted` table therefore never shrinks, and a store shrinks only by those upstream removals; the stores and the work of a run otherwise grow with every id ever wanted. This is accepted and documented, not an omission (Issue# 128 - vuln-mosaic-tap): pruning the `wanted` table alone would change nothing while the record is held, and removing records automatically would delete data that the CVE panel and other plugins' lookups read, from one store that every run configuration shares. An earlier text here called pruning an operator act that removes the row from `records`; no command ever did that.
- **Modes:** `wanted` fetches and refreshes only the wanted set; `full` is the run configuration's `sources.cvelist.mode = "full"` (`req-vuln-mosaic-run-policy`) and fetches every record. The mode applies to `cvelist`; `nvd` is always wanted-ids.
- A consumer, such as grype-tap, hands its list to `vuln_mosaic_want` and calls the read function; it does not open this plugin's directory or import its internals, and this plugin does not import the consumer's vocabulary. A Python function for handing over a list (the command's body, published) is not built; no consumer needs one yet.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-wanted-1 | Only Wanted Ids Fetched | Implemented | In wanted mode, a run stores a record for each wanted id present upstream and for no other id. | |
| req-vuln-mosaic-wanted-2 | Bad File Does Not Abort | Implemented | A schema-invalid wanted file is skipped and named in the results; the other files and the run proceed. | |
| req-vuln-mosaic-wanted-3 | Spool Is Idempotent | Implemented | Two requests for one id leave one spool file, and a fetched id is deleted from the spool and added to `wanted`. | |
| req-vuln-mosaic-wanted-4 | No Consumer Vocabulary | Implemented | The package imports no other plugin; a test fails if `tap_plugin.*` other than its own is imported. | |
| req-vuln-mosaic-wanted-5 | Held Records Stay Fresh | Implemented | A record already stored is refreshed on a later run although no wanted file lists its id any more. | |
| req-vuln-mosaic-wanted-6 | Consumer Name Validated | Implemented | A file named `../x.json` or `A B.json` in `wanted/`, or a symlink there pointing outside it, is ignored and named in the run record, and no path outside `wanted/` is opened. | |
| req-vuln-mosaic-wanted-7 | Grid Ids Are Wanted | Implemented | A vulnerability id held on a grid node of a configured type is fetched on the next run with no wanted file, a GHSA id goes to the ghsa store and a CVE id to the cvelist store, and the grid is read in pages by id. | Ran against a real grid with compliance_core v0.8.5 (2026-10-21): five nodes read in order, also with a page size of 2. |
| req-vuln-mosaic-wanted-8 | Grid Is Untrusted And Optional | Implemented | A grid value that is not exactly an id this plugin reads (a CVE, GHSA or MAL id, or a GO or ALAS id, `req-vuln-mosaic-alias-4`) is refused and named, never stored; an unreadable grid or an uninstalled type is named and the sources still refresh; `grid_enabled: false` reads nothing; the grid is read only once the writer lock is held, so a busy lock costs no grid query; the refresh core imports neither Django nor tap_grid. | |
| req-vuln-mosaic-wanted-9 | Every Id Is Read, With No Bound | Implemented | The id read has no bound on ids or rows: each configured type is read a page at a time until a page comes back short, and every valid id is returned once. A full page that holds no string id, or whose last id does not advance, ends its type and is named, so a read that is not ordered as asked cannot repeat for ever. The `wanted` table has no bound on grid-origin ids and nothing removes one: it keeps every id the grid has ever held. The ids are one list in memory for the run (about 100 bytes an id). | Ruled 2026-12-30 (George's "paginate, don't refuse"; atc2: keep the list and state its cost, remove the table's bound and file pruning separately). `::test_the_id_read_has_no_bound_and_reads_every_type_to_its_end`, `::test_a_page_that_does_not_advance_ends_its_type_and_is_named`, `::test_malformed_values_are_named_and_the_real_ids_kept`, `::test_grid_origin_rows_have_no_bound_and_are_never_removed` |

### The Read Function

----
RID: `req-vuln-mosaic-lookup`

Status: `Implemented`

`vuln_mosaic.lookup.get_cve` is how another module asks for a CVE. It is plain Python with no Django import. On a miss it queues the id and answers *not fetched*; only where the operator has enabled immediate fetch does it go to the network inside the call.

#### Implementation

```python
get_cve(cve_id: str, *, home: Path | None = None) -> LookupResult
```

`LookupResult` is a frozen dataclass: `state` (`"found"`, `"not-fetched"` or `"rejected"`), `record` (the parsed JSON object, or `None`), and `dataset` (the facts of `req-vuln-mosaic-staleness`: `as_of`, `checked_at`, `source_version`, `stale`).

- The id is validated against `^CVE-[0-9]{4}-[0-9]{4,}$` before anything else; a malformed id raises `ValueError`. Untrusted text never reaches a path or command.
- **Found:** the record, with the dataset facts and its `stale` flag. A stale dataset still returns its record, flagged.
- **Rejected:** state `REJECTED` returns `rejected` and no live record.
- **Miss, deferred (always available):** returns `not-fetched` and creates the spool file of `req-vuln-mosaic-wanted`.
- **Miss, immediate (only if `settings.immediate_fetch` is true):** calls the same fetch function the collector uses, with a timeout of 10 s, validates it (`req-vuln-mosaic-integrity`), takes `<home>/.lock` (see `req-vuln-mosaic-store`), stores it and returns it; on any failure, including the lock being held by a refresh, it returns `not-fetched` with the reason in the result and still queues the id. There is one fetch function, so the two paths cannot drift.
- A read that finds a record takes no lock and writes nothing. A miss writes only the spool file, or, in immediate mode, the one record under the writer lock.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-lookup-1 | Three Outcomes | Implemented | A held id returns found, a held REJECTED id returns rejected, an unheld id returns not-fetched; none returns an absent record as an empty one. | |
| req-vuln-mosaic-lookup-2 | Miss Queues | Implemented | With immediate fetch off, a miss makes no network connection and leaves one spool file. | Asserted with egress blocked. |
| req-vuln-mosaic-lookup-3 | Immediate Uses The Shared Fetch | Implemented | With immediate fetch on, a miss stores and returns the record through the collector's own fetch function; a failure returns not-fetched and queues the id. | |
| req-vuln-mosaic-lookup-4 | No Django | Implemented | Importing `vuln_mosaic.lookup` imports no Django module. | Import-blocked test. |
| req-vuln-mosaic-lookup-5 | Malformed Id Refused | Implemented | An id that does not match the pattern raises `ValueError` before any file or network access. | |
| req-vuln-mosaic-lookup-6 | Immediate Respects The Writer Lock | Implemented | With a refresh holding `.lock`, an immediate lookup does not write, answers not-fetched and queues the id. | A concurrency test. |

### The Record Parser

----
RID: `req-vuln-mosaic-records`

Status: `Implemented`

`vuln_mosaic.records` turns a stored CVE JSON 5 record into the facts consumers want. It is standard library only and lives here because this plugin owns the record format; CI-side enrichment can use the same module.

#### Implementation

`extract_record(record: dict) -> ParsedRecord` returns a frozen dataclass with: `cve_id`, `state`, `reference_details` (each reference's URL with its tags, such as `vendor-advisory`, `patch`, `exploit`, `mailing-list`; an empty tuple when the record gives none) and `affected_products` (vendor, product, package name, default status, CPEs, the version ranges as given, `fixed_versions`: a transition to unaffected inside a range, or the `lessThan` bound of an affected range unless another affected range of the product starts at exactly that version, wildcard package names excluded; the record's own bounds, not a remediation guarantee, since versions are not compared; and `unaffected_versions`: versions listed with status unaffected, which can predate the vulnerable range and are not claimed as fixes), the CVSS metrics found in the CNA container first and in the CISA-ADP container as a fallback (each with its source container, version, base score, severity and vector), CWE ids from the `problemTypes` of the CNA container then CISA-ADP, the SSVC decision points (exploitation, automatable, technical impact, with version and timestamp) from the CISA-ADP metrics entry of type `ssvc`, dates, the `affected` entries and reference URLs. The SSVC entry location (`metrics[].other.type == "ssvc"`) was *observed* on 1,736 of 1,855 sampled records; the exact shape of its options is *documented* and is confirmed against the corpus fixtures.

Absent data uses the three states: `None` is unobserved (the container or field is not in the record), an empty list or empty object is observed-empty. The CNA-first rule is evidence-backed: in the sample the CNA carried CVSS on 1,799 records and CWE on 1,825, and CISA-ADP carried CVSS on 38 and CWE on 28.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-records-1 | CNA First | Implemented | When both the CNA and CISA-ADP carry CVSS, both are returned and the CNA's is marked primary; when only CISA-ADP carries it, that is primary. | |
| req-vuln-mosaic-records-2 | SSVC From CISA-ADP | Implemented | A record with a CISA-ADP SSVC entry yields its three decision points, version and timestamp; one without yields `None`. | |
| req-vuln-mosaic-records-3 | Three States | Implemented | A record with no `problemTypes` yields `None` CWEs; one with an empty list yields an empty list. | |
| req-vuln-mosaic-records-4 | Standard Library Only | Implemented | The module imports nothing outside the standard library. | Import test. |
| req-vuln-mosaic-records-5 | Reference Tags Parsed | Implemented | Each reference is returned with its URL and its tags; a reference without tags has an empty tuple, a record without references has `None`. | Added 2026-10-19 at the maintainer's request, via rampart-pg-ui. |
| req-vuln-mosaic-records-6 | Fixed Versions Parsed | Implemented | `fixed_versions` lists the range-end versions a record names (change to unaffected, or `lessThan` bound not starting another affected range); explicit unaffected entries go to `unaffected_versions`; a record naming none gives empty tuples. | Checked on the Log4Shell and snipe-it corpus records. |

### Integrity, Fail Closed

----
RID: `req-vuln-mosaic-integrity`

Status: `Implemented`

Nothing fetched is applied until it has been verified, and a failure leaves what was already serving untouched. Nothing upstream is signed, so verification proves shape and transport integrity, not the publisher's identity.

#### Implementation

- **What cannot be verified.** cvelistV5 releases and commits are not signed by a key this plugin can check; git's content hashing and `transfer.fsckObjects` catch corruption, and the digest GitHub reports for a release asset proves the download matches GitHub's copy. None of these authenticates the publisher, and the spec does not claim otherwise.
- **Per record, cvelist:** the JSON parses and is under a size cap (8 MiB); `dataType` is `CVE_RECORD`; the major of `dataVersion` is 5; `cveMetadata.cveId` equals the file name and the requested key; `state` is one of `PUBLISHED` or `REJECTED`.
- **Per record, nvd:** NVD API 2.0 objects are not CVE Record v5, so the v5 checks do not apply. The JSON parses and is under the same size cap; `id` matches the CVE-id pattern and equals the requested key; `vulnStatus` is a string, and is stored as the row's `state`. The field names are *documented*, not yet *observed* against a response, and are confirmed against the recorded fixture of `req-vuln-mosaic-nvd-2` before that requirement moves.
- **A record that fails** either set goes to `quarantine` with the reason, the previous good copy stays, and the run ends failed naming the count.
- **Per download:** TLS verification on (the default context, never disabled), HTTP/1.1 offered by ALPN (some hosts answer a connection that offers no protocol with HTTP 421), redirects followed only to HTTPS hosts on the source's allow-list, a timeout, a body size cap per source, and no decompression beyond a stated bound.
- **Zip** (`osv`): a member-count cap, a per-member size cap, member names matching `^[A-Za-z0-9_.-]+\.json$` (no absolute paths, no `..`), and every member parsed as JSON in a stream, one member in memory at a time, so a malformed member anywhere in the archive refuses the whole zip.
- **A failure never partially applies:** a bad whole-file download leaves `current` where it was; a bad record batch rolls back the transaction for that source.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-integrity-1 | Malformed Record Quarantined | Implemented | A record with a wrong `dataType`, a mismatched `cveId` or an unknown `state` is quarantined with a reason, the earlier copy keeps serving, and the run ends failed. | |
| req-vuln-mosaic-integrity-2 | Bad Download Leaves Current | Implemented | A truncated, oversized or invalid whole-file download leaves `current` and the previous build unchanged. | |
| req-vuln-mosaic-integrity-3 | Zip Limits | Implemented | A zip with too many members, an oversized member, a member name containing `..`, or one malformed JSON member at any position is refused. | |
| req-vuln-mosaic-integrity-4 | TLS And Redirect Allow-List | Implemented | A redirect to a host outside a source's allow-list, or to plain HTTP, is refused. | |
| req-vuln-mosaic-integrity-5 | NVD Record Validated By NVD Rules | Implemented | An NVD object with a missing or mismatched `id` is quarantined, and a well-formed NVD object is not rejected for lacking CVE Record v5 fields. | |

### The Refresh Collector

----
RID: `req-vuln-mosaic-refresh`

Status: `Implemented`

One collector, `vuln_mosaic:refresh`, runs every enabled source when its operator's schedule fires. It writes the stores, lands the statements and ratings the grid does not already hold as one GRIFT document per source (`req-vuln-mosaic-ratings-5`, `-7`, `-8`), and reports each source as a scope with its terminal status in the tap_cares collection job's run report.

#### Implementation

`VulnMosaicRefreshCollector(CollectorBase)` in `tap_plugin/vuln_mosaic/collectors/refresh/collector.py`, registered in `apps.py` `ready()` with `register_collector(key="refresh", scope="vuln_mosaic", cls=..., name=..., description=...)`; the scope is the plugin slug, never inferred from the module path, because the derived entity id is a durable grid key and a hardcoded schedule target (the same reason zizmor-tap gives).

- **Schedule:** none seeded. The collector is configurable (`req-vuln-mosaic-enrich-10`), and a configurable collector's configurations are an operator's (`req-tap-cares-runconfig-seed-guard-2`), so the schedules that target them are too: a boot profile `configurations` entry creates the configuration, and the instance's own bundle or an operator creates a `schedule` targeting it. The suggested cron is `41 * * * *` (off the hour; cvelistV5 commits roughly every ten minutes, *observed* 2026-10-16), one active run. Up to v0.8.x this plugin seeded a `not_configurable` configuration (`01a222e8-7608-72a1-98b1-9cdee32a84ee`) and a schedule on it (`01a1547e-b315-7798-8d20-ae5ffa2b9831`); on a grid that still holds them, that configuration contradicts the declaration and is refused at run start (`req-tap-cares-runconfig-mode-switch-2`), so the old schedule's every fire fails, naming it, until the operator disables or retargets that schedule.
- **`run(self, ctx)`:** (tap 0.6.4 on, `req-tap-cares-run-report`) loads the operator settings, then declares the run's scopes on `ctx.report` before any work, one per phase in run order (`req-vuln-mosaic-refresh-progress`): `grid:read_ids` when the grid read is on, one `source:<name>` per enabled source in the fixed run order, and when the grid write is on `grid:enrich`, `grid:retire_alas`, `grid:csaf_vex_plan` (only with `csaf_vex` enabled) and `grid:statements` (`req-vuln-mosaic-enrich-7`, `req-vuln-mosaic-ratings-5`); before that it refuses a configuration whose precedence and overwrite list disagree (`req-vuln-mosaic-enrich-14`); a run with nothing enabled calls `declare_no_scopes()`. Scope keys are fixed words, never a host or URL, because the report's sanitizer masks envelope values inside a scope key. It then takes the writer lock, ingests the spool, and for each enabled source in that order fetches, verifies (`req-vuln-mosaic-integrity`) and applies. One source failing never skips the rest. Each source ends its scope: `complete` when refreshed and fresh (or skipped with nothing to do, as `osv` with no ecosystems), `partial` / `items_failed` when the source worked but single items' requests failed (`req-vuln-mosaic-nvd-6`; the message gives the count and the ids), `partial` / `source_stale` when fetched but older than its bound, `failed` / `source_failed` with the reason when it failed. `grid:read_ids` is `failed` / `grid_read_failed` only when the read raised; values that are not ids, or a type not installed, stay warnings. `grid:enrich` is `failed` / `grid_write_failed` when the write phase broke outright (`EnrichResult.broken`), otherwise `complete`; single refused nodes stay warnings. `grid:retire_alas` and `grid:csaf_vex_plan` are `failed` / `alas_retirement_not_planned` and `csaf_vex_not_planned` when their plan could not be made (until v0.13.x this made `grid:statements` partial instead). `grid:statements` is `failed` / `statements_rejected` when the batch is refused. A phase never reached because the write raised is `not_attempted` / `grid_write_failed`, and the one that raised is `failed`. Each source's outcome is also an `info`, `warn` or `error` diagnostic carrying the source, the `source_version`, counts and, on failure, the reason; the run's counts are `grid_ids`, `spooled` and the write's `nodes_patched`, `nodes_unchanged`, `nodes_refused`, `fields_written`; the summary names the sources that failed, those left incomplete (`incomplete: nvd (3 failed)`) and those that are stale. Core derives the conclusion from the scopes, so a run in which any source failed or is stale concludes `partial` or `failed`, never `complete`. A held writer lock marks every scope `not_attempted` / `refresh_already_running` and concludes `failed`. Invalid settings raise before any scope is declared (the run closes `failed` / `error`, nothing fetched). `submit_grift` is called at most once, for the gathered rating nodes (`req-vuln-mosaic-ratings-5`); `ctx.declare_no_surfaces()` says on the record that no listing surface was read, and nothing is reported through the instance. Up to v0.9.x the collector implemented `run(self)` and recorded through attributes of its own; tap 0.6.4 removed that shape, so those releases fail every run there.
- **`self_test`:** core can hand out `<home>` (`HOME_UNAVAILABLE` when it cannot) and it is writable, the settings file validates, the `git` binary is present, and each enabled source's host is named; a reachability check is read-only.
- **Gate (resolved):** the tap_cares task body accepts a run that lands zero batches. *Ran* 2026-10-19 in a dev stack: the collector fired through `fire_collector_and_await` ended `SUCCESSFUL` with its results and summary recorded and no batch.
- **Actor:** the collector runs as the `tap_cares.collector` program actor that the task body binds (*read* in `tap_cares/tasks.py`) and creates no grid object but the rating nodes it is the source for and their edges (`req-vuln-mosaic-ratings`); its grid footprint is the job record, read-only queries for the vulnerability ids it should hold (`req-vuln-mosaic-wanted-7`) and its held ratings, patches that fill unobserved facts on existing vulnerability nodes (`req-vuln-mosaic-enrich`), and that one batch.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-refresh-1 | No Seeded Schedule | Implemented | The plugin ships no GRIFT: no run configuration and no schedule. An operator's schedule on an operator's configuration runs the collector. | Changed in v0.9.0, when the collector became configurable (`req-vuln-mosaic-enrich-10`). |
| req-vuln-mosaic-refresh-2 | Zero Batches Accepted | Implemented | A run that submits no GRIFT batch reaches a terminal state with its report (scopes, diagnostics, summary) recorded and no produced batch. | The gate above; the report replaced results in tap 0.6.4. |
| req-vuln-mosaic-refresh-3 | One Source Failing | Implemented | With one source failing and others healthy, the healthy sources are applied, their scopes end `complete`, the failed source's scope ends `failed` / `source_failed`, and the run concludes `partial` with a summary naming the failed one. | Was "the job fails" before the tap 0.6.4 run report. |
| req-vuln-mosaic-refresh-4 | Stable Scope | Implemented | The collector's registry scope is the literal `vuln_mosaic`, independent of the module path. | |
| req-vuln-mosaic-refresh-5 | Self-Test Reports | Implemented | `self_test` fails when `<home>` is unavailable or unwritable, the settings are invalid or `git` is absent, and names which. | |

### Progress While It Runs

----
RID: `req-vuln-mosaic-refresh-progress`

Status: `Implemented`

A refresh says what it is doing while it does it, through core's existing channels only (vuln-mosaic-tap#85; George via atc2, 2026-12-11: "we need visibility into wtf it's doing"). Each phase is a scope finished the moment the phase ends. Counts are set as the work happens. Every skip and retry is a warning that carries its reason. Nothing here adds a channel of the plugin's own.

#### Implementation

`tap_plugin/vuln_mosaic/progress.py` (`Progress`), Django-free, handed to `run_refresh`, to every source through `RunContext.progress`, and to the grid write. The collector builds it on `ctx.report` with the declared scopes.

- **Run progress** (`req-tap-cares-run-progress`, tap 0.7.1). `begin(phase)` / `end(phase, status)` per phase. `end` calls `scope_done` at once, and `finish_remaining(reason)` gives any declared phase still open its status: `failed` if it began, `not_attempted` if not. `count` is called on every change, and core publishes progress on each `scope_done` and `count`, with no interval of the plugin's own (cares-config Q54c). Core's snapshot carries scope totals, not scope names. The names read as a checklist in the sealed report, and in flight through the `<phase>.elapsed_ms` counts that appear as each phase ends.
- **Counts.**
  - Each phase's wall time: `<phase>.elapsed_ms`.
  - Per source, HTTP from `Fetcher`: `<source>.http.requests`, `.bytes`, `.failed`, `.ms`.
  - Per git step (`fetch_tip`, `blob_ids`, `prefetch`, `read_blobs`): `<source>.git.<step>.calls`, `.objects`, `.ms`. The store write: `<source>.store_write.ms`.
  - Each source's outcome counts: `<source>.<count>`. `csaf_vex` sets them per document (`published`, `unchanged`, `failed`, `quarantined`, `absent`, `unlisted_unconfirmed`), plus `documents_fetched`, `changes_listed` and `absence_checked`. NVD sets `by_id_queried`, `by_id_failed`, `window_pages` and `retries`.
  - The CSAF plan: `csaf_vex_plan.*`, with the statements and ratings built and withdrawn.
  - The grid write: `nodes_patched`, `nodes_unchanged`, `nodes_refused`, `fields_written`, `ratings_*`, `vex_*`, `alas.*` and `statements.*`.
- **Messages.** `info` / `warn` / `error` go to the report with the calling module's site token, a `message_code` and `message_data`. They go to the log stream too, as the same message, code and data in `extra` (`req-tap-logging-message-object`), put through core's report sanitizer first, because core's scrubbing formatter masks the rendered line but not `message_data` (`req-tap-logging-message-object-5`). The log record's own site is `progress.py`'s forwarding call, one per level. Every phase start is `PHASE_STARTED`. A phase ending complete is `PHASE_FINISHED`, and one ending otherwise is a `PHASE_NOT_COMPLETE` warning.
- **Warnings, each with its reason:**
  - CSAF: `CSAF_FEED_SKIPPED` (metadata or changes.csv unreadable), `CSAF_DOCUMENT_SKIPPED` (listed but not fetched: 404 or another status), `CSAF_DOCUMENT_QUARANTINED` (sha512 mismatch or parse failure), `CSAF_PUBLISHER_REFUSED` (403/429), `CSAF_ABSENCE_CHECK_SKIPPED`, `CSAF_ABSENCE_UNCHECKABLE`.
  - NVD: `NVD_REQUEST_RETRIED` (with the wait), `NVD_RECORD_QUARANTINED`, `NVD_REQUEST_FAILED` (one per CVE whose request failed, with the id).
  - Any source left incomplete: `SOURCE_INCOMPLETE`, with `items_failed` (the ids) in its data, beside the counts.
  - The git sources: `RECORD_QUARANTINED`.
  - OSV: `OSV_ECOSYSTEM_SKIPPED`, `OSV_ECOSYSTEM_FAILED`.
  - The grid write: `GRID_BATCH_RETRIED`, `GRID_NODE_REFUSED`, `GRID_WRITE_STOPPED_EARLY`, `GRID_TYPE_UNREADABLE`, `GRID_NODE_GONE`, `GRID_WRITE_READ_STALLED`, `RATINGS_READ_STALLED`, `STATEMENTS_READ_STALLED`, `RATING_SKIPPED_DUPLICATE`, `RATINGS_WITHDRAWAL_SKIPPED`, `ALAS_RETIREMENT_SKIPPED`, `CSAF_PLAN_SKIPPED`, `CSAF_STATEMENTS_SKIPPED*`.
  - The grid read and the wanted files: `GRID_READ_PROBLEM`, `WANTED_FILE_PROBLEM`.
- **The CSAF source's order.** For each feed: the provider metadata, then changes.csv, then the listed documents one at a time, then the absence pass over the held CVEs the list leaves out. Until v0.13.x the absence checks were interleaved with the documents. The order changes nothing a document or a check decides. It changes only what is left undone when a refusal (403/429) stops the source part-way: a refusal during the documents now skips the whole absence pass, so nothing is withdrawn that run, and a refusal during the absence pass no longer strands listed documents.
- **No secret** is in any message. The sources use no credential, and what they report is public: feed URLs, ids, HTTP statuses and digest verdicts. Core's sanitizer masks the report and the progress as well.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-refresh-progress-1 | A Scope Per Phase, Finished As It Ends | Implemented | The collector declares one scope per phase in run order, and each is finished before the next phase starts its work, with its elapsed time as a count. | Against core's RunReport with an `on_progress` hook. |
| req-vuln-mosaic-refresh-progress-2 | Counts Move During A Run | Implemented | Counts are published while a source runs (a document published is visible before the next is fetched), not only at the end. | |
| req-vuln-mosaic-refresh-progress-3 | Every Skip And Retry Warned | Implemented | Each skip or retry path warns with a code and its reason, on the report and on the log stream with the same `message_code` and `message_data`. An absence recheck deferred because the last check is younger than `max_age_days` is scheduling, not a skip: it is counted under `unlisted_unconfirmed` and not warned, or every run would warn once per unlisted CVE. | One test per path. Deferral clarified in review round 2 on #89. |
| req-vuln-mosaic-refresh-progress-4 | Site Tokens Unique | Implemented | Every site token is 4-hex and unique within its file, and every report call names a `_SITE_*` constant. | |

### CISA KEV Catalog

----
RID: `req-vuln-mosaic-kev`

Status: `Implemented`

The CISA Known Exploited Vulnerabilities catalog is held as a whole file, as a lookup for CVEs Grype never matched. grype-tap remains the source of KEV status for the vulnerabilities Grype matched; this file does not replace or duplicate that, it covers ids no scan has touched.

#### Implementation

URL `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` (*observed*: about 1.7 MB, `catalogVersion` such as `2026.10.15`, `dateReleased`, `count`). Staged, validated and swapped into `files/kev/<build>/known_exploited_vulnerabilities.json` with `current` repointed. Validation: a JSON object with `catalogVersion`, `dateReleased`, `count` and a `vulnerabilities` array whose length equals `count`; each entry's `cveID` matches the id pattern; `catalogVersion` is not lower than the installed one (compared as dotted integers) and `dateReleased` is not in the future. The catalog has no delta, so a refresh downloads the whole file and an unchanged `catalogVersion` advances only `checked_at`. Egress host: `www.cisa.gov`. Consumers read `files/kev/current/known_exploited_vulnerabilities.json` and the dataset facts beside it, or call `vuln_mosaic.lookup.get_kev(cve_id)`, which returns `listed`, `not-listed` or `not-fetched`, the catalog entry as published (dateAdded, dueDate, requiredAction, knownRansomwareCampaignUse and the rest) and the dataset facts.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-kev-1 | Swap On New Version | Implemented | A catalog with a higher `catalogVersion` becomes `current`; the same version only advances `checked_at`. | |
| req-vuln-mosaic-kev-2 | Rollback And Count Refused | Implemented | A lower `catalogVersion`, a future `dateReleased`, or a `count` that disagrees with the array is refused and `current` is unchanged. | |
| req-vuln-mosaic-kev-3 | Entry Readable By Id | Implemented | `get_kev` returns the published entry for a listed id, `not-listed` for an unlisted one, and `not-fetched` with `stale = None` before any catalog is held. | |

### FIRST EPSS Scores

----
RID: `req-vuln-mosaic-epss`

Status: `Implemented`

The FIRST EPSS daily scores are held as a whole file, keeping the model version and score date their header carries.

#### Implementation

URL `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`, which redirects (same host) to a dated file `epss_scores-YYYY-MM-DD.csv.gz` (*observed*: 2.7 MB; first line `#model_version:v2026.06.15,score_date:2026-10-16T12:02:51Z`, then the header `cve,epss,percentile`). Staged, validated and swapped into `files/epss/<build>/` with `current`. Validation: gzip decompresses within a bound; the first line parses into `model_version` and `score_date`; the header row is exactly `cve,epss,percentile`; every row has a CVE id and two numbers in `[0, 1]` (the file is read in full, streamed); `score_date` is not earlier than the installed one and not in the future. `as_of` is `score_date`; `source_version` is `model_version`. Only the current day is held (no history). `vuln_mosaic.lookup.get_epss(cve_id)` returns `scored`, `not-scored` or `not-fetched`, the score, the percentile, the model version and the score date, and the dataset facts. Egress host: `epss.empiricalsecurity.com`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-epss-1 | Header Kept | Implemented | The stored dataset facts carry the file's `model_version` and `score_date`. | |
| req-vuln-mosaic-epss-2 | Invalid File Refused | Implemented | A file with a wrong header, an earlier `score_date`, or an out-of-range score on any row (first, last or middle) is refused and `current` is unchanged. | |
| req-vuln-mosaic-epss-3 | Score Readable By Id | Implemented | `get_epss` returns the current score and percentile for a scored id, `not-scored` for an absent one, and `not-fetched` before any file is held. | |

### NVD API 2.0

----
RID: `req-vuln-mosaic-nvd`

Status: `Implemented`

NVD records add what cvelistV5 lacks, chiefly CPE applicability and NVD-scored CVSS. The held objects are read back by `lookup.get_nvd`, and enrichment takes NVD's own CVSS metric where the CVE record has none (`req-vuln-mosaic-enrich-12`) and NVD's CWE ids where the CVE record states none (`-12` below); CPE applicability is not read yet. They are fetched by CVE id for wanted ids, up to 100 ids per request, and kept current by a last-modified window. The source stays off by default.

**The gate, and how it was lifted.** This requirement was Proposed until NVD's terms and limits were read from NVD itself. They were read on 2026-12-30 from `nvd.nist.gov/developers/start-here` and `nvd.nist.gov/developers/vulnerabilities`, not directly: those pages load only with JavaScript, so they were read through a third-party rendering service (`r.jina.ai`), and the vulnerabilities page came back cut after the CVE API section. One anonymous request to the live API then confirmed the `cveIds` parameter (*observed*: two ids asked, HTTP 200, `totalResults` 2, each object carrying `metrics` and `weaknesses`). The owner ruled on that reading (George, Q460, 2026-12-30: "lift it and proceed"). What was read: the rate limit is "5 requests in a rolling 30 second window" without an API key and 50 with one, with a recommended six seconds between requests; "the maximum allowable range when using any date range parameters is 120 consecutive days"; `resultsPerPage` defaults to and is capped at 2,000; `cveIds` "is limited to a maximum of 100 CVE IDs" and `cveId` is deprecated in its favour; and an application is asked to display, prominently, "This product uses data from the NVD API but is not endorsed or certified by the NVD." The limit is stated in requests; nothing read says ids are counted.

#### Implementation

Base URL `https://services.nvd.nist.gov/rest/json/cves/2.0`, queried with `cveIds=` (a comma separated list, `IDS_PER_REQUEST` = 100, NVD's documented maximum and not a bound of this plugin's) for the wanted ids not held and with `lastModStartDate` and `lastModEndDate` for increments (*observed*: an unauthenticated one-hour window answered 200 with `totalResults` 2,048 and `resultsPerPage` 2,000, so pagination is required). Stored in `stores/nvd.sqlite` in the shape of `req-vuln-mosaic-store`, the vulnerability object as received. The code uses one request per 6.5 s, windows under 120 days, no key, and backs off 30, 60 and 120 s on a 403 or 429. The code is tested against invented fixtures in NVD's documented shape, and the source stays disabled by default. If an API key is used, it is a TAP secret and its handling is reviewed under the `manage-secret` skill before this requirement is approved; no key is specified here. Egress host: `services.nvd.nist.gov`. Disabled unless the operator enables it.

**Many ids per request (vuln-mosaic-tap#116).** The by-id pass sorts the wanted ids not held and asks for them a hundred at a time at the same pace, so 5,000 missing CVEs take 50 requests and about five and a half minutes where one id per request took about nine hours. Every object in the answer must be one of the ids asked for: one that is not is quarantined, never stored, under the id it claims when that is a well-formed CVE id and otherwise under the first id of its request, so the quarantine key is never free text from the answer. An id asked for and not returned is counted `absent_upstream`, as an empty answer to a single id was. A by-id answer whose `totalResults` is missing, is not a number, or differs from the number of objects it carries ends the source (a by-id answer is far under one page, so it is never paged; an id left out of a short or malformed answer must not read as absent, so this fails closed). Everything below about one request failing holds per request: the ids of a request that got no answer are all recorded as failed and asked again next run, `nvd.by_id_failed` counts CVEs and `nvd.by_id_requests_failed` counts requests, and the stop rule's five is five consecutive requests, which is now up to 500 CVEs.

**CWE from NVD (`-12`).** `records.nvd_cwes` reads `cve.weaknesses` of the held object: entries carry a `source`, a `type` (`Primary` or `Secondary`) and `description` values. The ids of the `Primary` entries are taken, and the `Secondary` entries' only when the `Primary` ones give none; NVD's placeholders (`NVD-CWE-Other`, `NVD-CWE-noinfo`) and any value not shaped `CWE-<digits>` are dropped. The placeholders say that NVD assigned no specific weakness, which is not a CWE id, so they are never written. Enrichment uses the result only when the CVE record gives no CWE id, and writes only a non-empty list, under the fill rule (`req-vuln-mosaic-enrich-2`): a `cwes` list the node already has is not replaced. An empty list is not one (VM-24, vuln-mosaic-tap#141): it names no CWE, so it is unobserved. No step writes an empty `cwes` (a CVE record whose problem types name no CWE id, or an advisory that lists none, writes nothing), and one a node already holds, from an earlier release or another producer, is filled when a source has a CWE for it. `cwes` has no source field, so this rule is the record of where an NVD-filled list came from. A record rejected by cvelistV5 or by NVD adds none.

**The notice (`-13`).** NVD's terms ask for its notice to be displayed prominently in the application. The CVE panel shows a card of what the held NVD object says (analysis status, NVD's CVSS, NVD's CWE ids) whenever one is held for the CVE shown, with the notice in NVD's wording under it; with no NVD object held neither appears. The README carries the notice too. Fields on a grid node that came from NVD (`cvss_source` `NVD`, or a CWE list filled from it) are shown by other plugins' pages, which this plugin does not control.

**One request failing (vuln-mosaic-tap#106; George via atc2, Q210).** Until v0.14.x the first by-id request that failed ended the source: every CVE after it in that run was skipped, and the changes pass never ran, so held records stopped receiving updates for as long as each run met one failure. The source now separates three things:

- **A by-id request that gets no answer** (a timeout, a refused or reset connection, a TLS or name failure, a connection broken mid-body: `fetch.TransportError`) is that CVE's failure only. Its id is recorded, `nvd.by_id_failed` is counted, an `NVD_REQUEST_FAILED` warning carries the id and the reason, and the loop goes on to the next CVE. The CVE stays missing, so the next run asks for it again. Nothing is retried within the run. An answer that is a refusal (an HTTP status, including a 403 or 429 still refused after the existing backoff), a non-JSON body or a page-bound overrun is not a transport failure and still ends the source as before.
- **The changes pass** (`lastModStartDate` windows over the held records) runs first, before the by-id pass, whenever there is a cursor and a held record, so held records are kept current whatever the by-id requests do; a wanted CVE it returns is held by the time the by-id pass starts, and is not asked for again.
- **NVD unreachable** is a failure of the whole source. It is one of three things: the changes pass, which is the one query of the API's base endpoint, fails by transport (the by-id pass is then not attempted, since the same host gave no answer); or the by-id pass reaches `UNREACHABLE_AFTER` (5) consecutive transport failures before any NVD request of the run has answered, and stops there (below); or every request the run made failed by transport (all by-id requests failed, fewer than `UNREACHABLE_AFTER` of them, and no changes query answered, including a changes pass that made no request because the cursor was not behind the run's time). Either way the scope is `failed` / `source_failed` and the reason begins `NVD unreachable:`. If the changes pass answered, the endpoint is reachable, so by-id failures alone, even all of them, are per-CVE failures.

**The scope's status when some by-id requests failed and the rest completed** is `partial`, with the reason code `items_failed` and the message `N CVE(s) not fetched, their request failed; the rest completed: <ids>` (at most twenty ids named, then the number of the rest; the `SOURCE_INCOMPLETE` warning carries them all). Core's scope vocabulary is fixed (`complete`, `partial`, `failed`, `not_attempted`) and its reason codes are an open list a component documents in its own spec (`req-tap-cares-run-conclusion`), so this uses `partial` and adds only a reason code. It does not hide the failures (the scope, the `SOURCE_INCOMPLETE` warning with every id, the `nvd.by_id_failed` count and the summary all carry them) and does not claim success: core concludes a run with a `partial` scope `partial` / `scope_partial`, and `RunReport.clean` is false, so the command line exits non-zero. When the same run also quarantined an object, the scope stays `failed` as before.

**The cursor and the freshness facts** do not advance while a by-id request failed, the same rule a quarantined object already follows: nothing unresolved advances them. A failed CVE is never held, so the cursor does not govern it. Ruled by the owner (George, Q212a, 2026-12-17): they do not advance while by-id failures remain.

**The stop rule for an outage** (George, Q212b and Q214, 2026-12-17: "five works for me"). `sources/nvd.py` `UNREACHABLE_AFTER = 5`, a module constant like `MIN_INTERVAL` and `BACKOFF`, not an operator setting. The by-id pass counts consecutive transport failures; any answered request resets the count to zero. When the count reaches 5 and no NVD request of this run has answered yet (neither a changes-query page nor a by-id request), the pass stops: the five ids are recorded in `items_failed` and `by_id_failed`, the CVEs after them are not asked and are counted in `by_id_not_attempted`, and the scope is `failed` / `source_failed` with a reason beginning `NVD unreachable:`. Once any request of the run has answered, the rule can no longer trip, so a healthy run with scattered failures, or a run whose endpoint answered and then failed, carries on exactly as above and ends `partial` / `items_failed`. What the limit costs when it is hit: at most five requests before an unreachable NVD is reported (five paced requests, each up to the 60 s socket timeout when requests hang), and the CVEs not asked wait for the next run, which asks for them again because they stay missing. Until v0.14.3 a first-load outage asked for every missing CVE before reading as unreachable.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-nvd-1 | Terms And Limits Read | Implemented | The spec's Implementation names NVD's rate limits and terms, taken from NVD's own documentation, and says how they were read. | The gate. Read 2026-12-30 through a rendering service, the vulnerabilities page cut after the CVE API section; lifted by the owner (George, Q460). |
| req-vuln-mosaic-nvd-2 | By Id And By Window | Implemented | A wanted id is fetched by `cveIds`, and changed records by a last-modified window, with pagination followed to the end. | `tests/test_vuln_mosaic_files_sources.py::test_nvd_by_id_paginates_and_rate_limits`; invented fixtures, not a recording. |
| req-vuln-mosaic-nvd-3 | Rate Limited | Implemented | A run never exceeds the documented request rate and backs off on a 429 or 403. | `::test_nvd_backs_off_on_429` |
| req-vuln-mosaic-nvd-4 | One CVE Failing Never Stops The Rest | Implemented | With three missing CVEs and the middle one's request timing out (before the answer or while its body is read), the CVEs after it are still requested and stored, the failed one is not held, and its id is recorded and counted in `by_id_failed`. A refusal (an HTTP status) still ends the source. | Issue# 106 - vuln-mosaic-tap. `tests/test_vuln_mosaic_nvd_failures.py::test_one_cve_timing_out_mid_loop_leaves_the_rest_fetched`, `::test_a_refusal_still_ends_the_source` |
| req-vuln-mosaic-nvd-5 | The Changes Pass Always Runs | Implemented | With a held record and a cursor, the changes pass is requested before the by-id pass and brings the held record current in a run where a by-id request fails; a wanted CVE the changes pass stored is not requested by id. | `::test_the_changes_pass_runs_even_when_a_cve_failed`, `::test_a_cve_the_changes_pass_stored_is_not_asked_for_by_id` |
| req-vuln-mosaic-nvd-6 | Per-CVE Failures Reported Apart | Implemented | A run with one by-id request failing ends `source:nvd` `partial` / `items_failed`, its message naming the count and the id; a `SOURCE_INCOMPLETE` warning carries the ids and counts; the report's counts carry `nvd.by_id_failed`; the summary reads `incomplete: nvd (1 failed)`; no `SOURCE_FAILED` error is raised; and the run concludes `partial`, never `complete`. | `::test_the_counts_and_ids_are_in_the_run_report` |
| req-vuln-mosaic-nvd-7 | Unresolved Requests Hold The Cursor | Implemented | A by-id failure leaves the cursor and the freshness facts where they were. | George, Q212a (2026-12-17). `::test_one_cve_timing_out_mid_loop_leaves_the_rest_fetched` |
| req-vuln-mosaic-nvd-8 | Unreachable Is The Whole Source | Implemented | Every request of the run failing by transport, or the changes query failing by transport, ends the scope `failed` / `source_failed` with a reason beginning `NVD unreachable:`; after a failed changes query no by-id request is made. When the changes query answered, by-id failures alone, even all of them, are `partial` / `items_failed`. | `::test_every_request_failing_reads_as_unreachable`, `::test_the_changes_query_failing_reads_as_unreachable`, `::test_by_id_all_failing_is_not_unreachable_when_the_changes_query_answered`, `::test_a_changes_pass_that_made_no_request_proves_nothing` |
| req-vuln-mosaic-nvd-9 | One Shape For A Transport Failure | Implemented | A timeout or reset while the body is read raises the same `fetch.TransportError` (a `FetchError` with no status) as one before the answer, with the same message and ` (reading the body)` appended; it is counted as a failed request. | `::test_a_body_read_failure_is_the_same_transport_error`; `tests/test_vuln_mosaic_progress.py::test_a_body_that_fails_mid_read_is_counted_failed` |
| req-vuln-mosaic-nvd-10 | Five Failures Before Any Answer Stop The Pass | Implemented | With no changes pass and ten missing CVEs whose requests all fail by transport, the pass stops after the fifth (`UNREACHABLE_AFTER`): five requests are made, `by_id_failed` is 5, `by_id_not_attempted` is 5, and the scope is `failed` / `source_failed` with `NVD unreachable:`. Four failures then an answered request do not stop it, and neither do five or more consecutive failures after an earlier request answered; both end `partial` / `items_failed` with every CVE asked. | George, Q212b and Q214 (2026-12-17). `::test_the_stop_rule_is_five`, `::test_five_consecutive_failures_before_any_answer_stop_the_pass`, `::test_four_failures_then_an_answer_carry_on`, `::test_failures_after_an_answer_never_stop_the_pass` |
| req-vuln-mosaic-nvd-11 | A Hundred Ids Per Request | Implemented | The wanted ids not held are asked for in order, `IDS_PER_REQUEST` (100) per `cveIds` request. 250 missing ids make three requests and are all stored. An id not returned is `absent_upstream`; an object not asked for is quarantined and never stored; an answer whose `totalResults` is missing, not a number or different from what it carries ends the source. A request that gets no answer fails its own ids only, the next request is made, and the scope is `partial` / `items_failed`; five consecutive failed requests before any answer stop the pass, with 500 CVEs failed and the rest not attempted. | Issue# 116 - vuln-mosaic-tap. `tests/test_vuln_mosaic_nvd_batch.py`: `test_missing_ids_are_asked_a_hundred_per_request_in_order`, `test_an_id_nvd_does_not_return_is_absent_upstream_and_the_rest_are_stored`, `test_an_object_not_asked_for_is_quarantined_and_the_asked_ones_kept`, `test_a_by_id_answer_that_says_more_exist_than_it_carries_ends_the_source`, `test_one_request_failing_fails_its_ids_only_and_the_next_request_is_made`, `test_the_stop_rule_counts_requests_not_ids` |
| req-vuln-mosaic-nvd-12 | CWE From NVD Where The Record States None | Implemented | A CVE whose record gives no CWE id gets the held NVD object's: `Primary` entries first, `Secondary` only when those give none, placeholders and malformed values dropped, nothing written when none remain. The CVE record's own CWEs win; a rejected record on either side adds none; a `cwes` list the node has is not replaced, and an empty one is unobserved: never written, and filled when held. | `test_primary_first_else_secondary_and_placeholders_dropped`, `test_nvd_fills_cwes_only_when_the_cve_record_states_none`, `test_nothing_from_nvd_when_it_has_none_or_either_side_is_rejected`, `test_the_fill_never_replaces_a_cwe_list_the_node_has`, `test_a_record_naming_no_cwe_writes_no_cwe_list`, `test_an_empty_cwe_list_on_a_node_is_filled_by_nvd`, `test_nvd_placeholders_alone_leave_an_empty_list_as_it_is` |
| req-vuln-mosaic-nvd-13 | NVD's Notice Where NVD Data Shows | Implemented | The CVE panel shows NVD's notice, in NVD's wording, with the card of NVD data, exactly when an NVD object is held for the CVE shown; the README carries it. | `test_the_panel_shows_nvds_notice_exactly_when_it_shows_nvd_data` |

### OSV, Per Ecosystem

----
RID: `req-vuln-mosaic-osv`

Status: `Implemented`

OSV advisories are held per ecosystem as the whole zip OSV publishes, opt-in per ecosystem because they are large. Package-keyed advisories cover ecosystems and ids that have no CVE.

#### Implementation

URL `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` (ecosystem names URL-encoded; the list is `ecosystems.txt` at the bucket root). *Observed* sizes: Wolfi 300 MB, Chainguard 1.07 GB, Ubuntu 777 MB, Debian 76 MB, Red Hat 27.6 MB, PyPI 36 MB, Go 12 MB, Alpine 6.7 MB, Rocky Linux 5.2 MB, npm 218 MB. Each enabled ecosystem is staged, validated (`req-vuln-mosaic-integrity` zip rules) and swapped into `files/osv/<ecosystem>/<build>/all.zip` with `current`; the two kept builds mean the on-disk cost is about twice the sum of the enabled zips. Change detection uses the response's `Last-Modified` or `ETag` where present (a HEAD request returns no length on this bucket, *observed*, so size comes from a ranged GET's `Content-Range`); where neither is present the zip is downloaded. The data license is NOT read. Egress host: `osv-vulnerabilities.storage.googleapis.com`. Disabled unless the operator enables an ecosystem.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-osv-1 | Opt-In Per Ecosystem | Implemented | Only ecosystems listed in settings are fetched; a default install fetches none; a name such as `../x` is refused before any path is built. | |
| req-vuln-mosaic-osv-2 | Whole Zip Swapped | Implemented | A new zip becomes `current` only after validation; an unchanged one advances `checked_at`. | |
| req-vuln-mosaic-osv-3 | Disk Budget Stated | Implemented | The settings documentation states the two-build cost of each enabled ecosystem and names Wolfi, Chainguard and Ubuntu as the largest. | |

### OSV Malicious Packages

----
RID: `req-vuln-mosaic-osv-mal`

Status: `Implemented`

OSV's `MAL-YYYY-N` advisories (OpenSSF malicious-packages) name a package as malicious. They sit in the per-ecosystem zips this plugin already holds (`req-vuln-mosaic-osv`), so reading one needs no new download, no new store and no wanted table. This requirement adds the id, a read function and the enrichment of a grid node that carries such an id; it fetches nothing and creates no node.

#### Implementation

`ids.MAL_ID_RE` accepts exactly `MAL-` followed by a four-digit year, a dash and one to nine digits; `validate_vuln_id` accepts it beside CVE and GHSA ids, and `ids.id_kind` names the kind (`cve`, `ghsa`, `osv`) so each wanted table takes only its own ids. A `MAL-` id from the grid or the spool is therefore never added to the cvelist or ghsa wanted tables and is not reported as a problem.

`lookup.get_osv(osv_id, home=None)` looks the member `<id>.json` up by name in the `current` zip of every held `osv/<ecosystem>` directory, reads at most 8 MB of it, parses it with the advisory parser already used for GHSA (OSV format), and returns `found`, `withdrawn` or `not-fetched` with the ecosystem it came from and that ecosystem's dataset times and staleness. The member's own `id` must equal the requested id. It is a pure read: nothing is queued or fetched. `not-fetched` means no held zip has it, never that the advisory does not exist.

The enrichment (`req-vuln-mosaic-enrich`) fills a `MAL-` node from the advisory: title, description, published and updated times, `record_url` `https://osv.dev/vulnerability/<id>`, and `cwes`. OSV malicious-package records carry no CWE; `CWE-506` (Embedded Malicious Code) is this plugin's mapping for the kind, used only when the record lists none. It is written only to a node whose `cwes` is unobserved. Like the cvelist and GHSA records, an OSV advisory is written whatever the age of the zip it was read from (`req-vuln-mosaic-enrich-3` limits the staleness rule to KEV and EPSS); the dataset times ride on the `get_osv` result for a caller that wants them. *Not observed:* a real OSV ecosystem zip holding `MAL-` records; the tests build zips of the documented shape.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-osv-mal-1 | The Id | Implemented | A `MAL-YYYY-N` id validates; anything else (a lowercase prefix, a trailing newline, a path, another OSV prefix) is refused; a `MAL-` id is never taken into the cvelist or ghsa wanted tables. | |
| req-vuln-mosaic-osv-mal-2 | Read From Held Zips | Implemented | `get_osv` returns the advisory from whichever held ecosystem zip has it, marks a withdrawn one withdrawn, returns not-fetched for a miss, skips a broken zip or member, bounds the member read and queues nothing. | |
| req-vuln-mosaic-osv-mal-3 | Enrich With CWE-506 | Implemented | A node with a `MAL-` id is filled from the advisory with `CWE-506` as its `cwes` when the record lists none; a withdrawn or unheld advisory adds nothing; a `cwes` the node already has is kept. | |

### GitHub Security Advisories

----
RID: `req-vuln-mosaic-ghsa`

Status: `Implemented`

A GHSA id is not a CVE id and does not appear in a CVE record, so an advisory GitHub has scored but whose id a consumer holds only as `GHSA-…` cannot be read through `get_cve`. This source holds GitHub's own advisory records for the GHSA ids consumers ask for, so a consumer can map a GHSA id to the CVE ids it aliases and read a CVSS base score without a live lookup. It was added at the maintainer's request on 2026-10-19 (relayed from rampart-pg-ui), for five demo vulnerabilities that carried no `cvss_score`.

#### Implementation

Remote `https://github.com/github/advisory-database.git`, branch `main`, bare repository at `<home>/git/advisory-database.git`, fetched exactly as `req-vuln-mosaic-cvelist` fetches: blobless, shallow, incremental by `git diff --raw --no-abbrev` from `refs/applied/last`, blobs fetched by object id in batches, the same scrubbed environment and bounds. Egress host: `github.com` only. Records are stored as received in `<home>/stores/ghsa.sqlite` (the same SQLite store, `state` being `PUBLISHED`, or `WITHDRAWN` when the advisory has a `withdrawn` date). Off by default.

*Observed* 2026-10-19: a blobless depth-1 clone was 48 MB in 5.6 s and listed 391,144 paths under `advisories/`, 36,910 of them under `github-reviewed/` and the rest under `unreviewed/`. The layout is `advisories/<github-reviewed|unreviewed>/<year>/<month>/<GHSA id>/<GHSA id>.json`, records are OSV-format (`schema_version` 1.4.0). All five ids in the originating request were in `unreviewed/`, so the source reads both trees. A real run against GitHub for those five ids stored five records and a second run took 13 s with nothing new to fetch (*ran*).

- **Path is found, not derived.** The year and month directories are the advisory's publication date, which the id does not carry. A wanted id's path is found by listing the tree at the fetched commit, which a blobless clone holds, and the blob id comes from that listing. If an id appears under both trees the `github-reviewed` copy wins. An advisory promoted from `unreviewed/` to `github-reviewed/` is a delete and an add of one id in one diff and is applied as an update, not a deletion.
- **Wanted ids.** GHSA ids come from the same consumer files, the same spool and the same held-ids rule as CVE ids (`req-vuln-mosaic-wanted`); the `ghsa` source reads the GHSA kind and `cvelist` the CVE kind.
- **Aliases feed cvelist.** The refresh runs `ghsa` before `cvelist` and adds every CVE id that a held advisory aliases to the `cvelist` wanted table (origin `ghsa-alias`), so the CNA record for the alias is held the same run. This is how a consumer goes from `GHSA-…` to the CVE record, KEV entry and EPSS score it already can read.
- **CVSS.** The advisory carries a vector string in `severity[].score` and no number (*observed*: `CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:L` with no base score). `vuln_mosaic.cvss` computes the v3.0 and v3.1 base score from the vector with the FIRST specification's formulas, stdlib only. It does not compute v2 or v4 scores: such a vector is kept with `base_score = None`, and `best_cvss` never returns it as a v3 number. One of the five originating advisories (the Python `tarfile` link-extraction fallback) carries only a v4 vector (*observed*), so it reads as unscored here until v4 scoring exists or the alias's CVE record carries a number.
- **Read function.** `get_ghsa(ghsa_id, *, home=None, queue=True)` returns `found`, `withdrawn` or `not-fetched` with the parsed advisory (aliases, CVE ids, summary, details, GitHub's severity label, CWE ids, CVSS metrics, reference urls with their type, and affected packages with the range ends the advisory names), and the dataset facts. A malformed id raises `ValueError` before any I/O, and a CVE id is malformed for it as a GHSA id is for `get_cve`. A miss queues the id when the `ghsa` source is enabled; when it is not, nothing is queued and the reason says so, because no refresh would drain the entry and the spool is bounded and shared with CVE misses.
- **Licence.** The data licence is NOT read here; it must be read before a deployment redistributes the data. Egress is one host the plugin already uses for cvelistV5.
- **No mirror in this version.** `mirror.ghsa` is refused by the settings schema; an offline deployment cannot use this source yet.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-ghsa-1 | Path Found By Listing | Implemented | A wanted id is located by listing the tree at the fetched commit, whatever its year and month directory, and a reviewed copy wins over an unreviewed one. | Real advisories in a local upstream. |
| req-vuln-mosaic-ghsa-2 | Increment And Promotion | Implemented | A later fetch applies exactly the changes to held advisories; an advisory moved between trees is updated, not deleted; a changed or deleted copy is resolved against the tip so a reviewed copy still wins and a remaining copy is kept; a row goes only when no copy remains; an id absent upstream is counted, not a failure; a first refresh re-aligns every wanted id with the tip, including one held from an immediate lookup. | The same first-refresh alignment applies to cvelist. |
| req-vuln-mosaic-ghsa-3 | Verified Before Applied | Implemented | An advisory whose `id` differs from its key, whose `schema_version` is not major 1, or that lacks `modified` or has a non-list field is quarantined, the good records of the batch are kept, and the dataset facts and applied ref do not advance. | |
| req-vuln-mosaic-ghsa-4 | Score Computed, Never Guessed | Implemented | The v3.0 and v3.1 base scores equal the published scores for known vectors (including the five originating advisories' values as read from GitHub's API); an incomplete, duplicated, unknown or v2/v4 vector yields no score. | |
| req-vuln-mosaic-ghsa-5 | Wanted And Aliases | Implemented | A wanted file or spool entry holding a GHSA id is read by `ghsa` only; a malformed GHSA id invalidates its file; a held advisory's CVE aliases become wanted by `cvelist` in the same run, once. | |
| req-vuln-mosaic-ghsa-6 | Three States | Implemented | `get_ghsa` returns found, withdrawn (never as live) or not-fetched with unobserved staleness, queues a miss only when the source is enabled and `queue` is true, and refuses a CVE id. | |
| req-vuln-mosaic-ghsa-7 | Off By Default | Implemented | A default install does not fetch this source. | |

### Amazon Linux Security Center

----
RID: `req-vuln-mosaic-alas`

Status: `Retired`

**Retired 2026-12-11.** George via atc2, Q51: "nobody's using this right now, so b just to be safe." The source, its store reader, its settings key and its parser were removed, and a settings file that still names `sources.alas` is refused with a message that names `csaf_vex` (`req-vuln-mosaic-csaf-vex-9`). Amazon Linux's claims come from its CSAF feed (`req-vuln-mosaic-csaf-vex`). Every claim this source left current on a grid is withdrawn, whether or not a CSAF document replaced it. The text below is kept as the record of what it read and wrote. Its parser survives only as a test oracle (`tests/alas_oracle.py`), for the CSAF row-for-row comparison and the retirement tests. A store file `stores/alas.sqlite` left in the data directory is no longer opened.

An operating-system vendor's own assessment of its build never reached the grid (vuln-mosaic-tap#63, VM-5): its CVSS score and vector, its severity on its own scale, and the fix status per platform release. Amazon Linux is the first such source. Amazon publishes one JSON record per CVE at `https://explore.alas.aws.amazon.com/<CVE>.json` (read 2026-12-10: keys `cve_id`, `public_date`, `modified_date`, `description`, `evaluation`, `severity`, `scores`, `affected_packages`). Each `affected_packages` row has `name`, `platform` (`amzn1`, `amzn2`, `amzn2023`), `advisories` (id, url, release date), `status` and `opt_in_repo`. `scores` holds Amazon's own CVSS group (`source: AMAZON_LINUX`, the score as a string) beside a copy of NVD's. Amazon defines its statuses and severity scale at `https://alas.aws.amazon.com/faqs.html`.

**Terms.** The AWS Site Terms exclude "data mining, robots, or similar data gathering and extraction tools". The Security Center's own footer says "Site terms apply, and downloading this site or portions of it is permitted". George accepted the footer as the basis (via atc2, Q24a, 2026-12-10). No rate limit is published, and none is invented: the source fetches as many documents at once as the run configuration's `csaf_vex_max_concurrent_requests` says (George, Q59, 2026-12-12), adds no pacing of its own, and stops for the run when Amazon refuses. Any pacing or cap is George's to set.

#### Implementation

`sources/alas.py`, the store `stores/alas.sqlite` (`req-vuln-mosaic-store`), the pure parser `alas.py`, settings key `sources.alas` (`enabled`, default false; `max_age_days`, default 3). It runs last in the refresh order, after every source that grows the held ids. Egress host: `explore.alas.aws.amazon.com`.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-alas-1 | Only The Grid's CVEs, One Request Each | Retired | The source reads only CVE ids on this run's grid read (`req-vuln-mosaic-wanted-7`); a GHSA or other id is never asked for, and each due CVE is one GET of its JSON. A 404 is kept in the store as `absent`. | Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-2 | Read Again When It Ages; Stop When Refused | Retired | A CVE is read again only once its last check is older than `max_age_days`. A 403 or 429 stops the source for the run and fails it; another error fails that CVE, keeps its held record and moves on. | Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-3 | Status Words Map To OpenVEX, Amazon's Word Kept | Retired | Fixed -> `fixed`, NotAffected -> `not_affected`, PendingFix and NoFixPlanned -> `affected`; a word Amazon adds later is kept verbatim as the status. | George via atc2, Q23b, 2026-12-10. Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-4 | Amazon's Own Score, Never NVD's Copy | Retired | The rating takes Amazon's severity and only the `AMAZON_LINUX` CVSS group, its score a float; NVD's copy in the same record is ignored. | Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-5 | Fail Closed On A Bad Record | Retired | A body that is not a JSON object naming the CVE asked for, with an `affected_packages` list whose every row is whole (an object with a non-empty `platform`, `name` and `status`, an `opt_in_repo` that is null or a name, and advisories that each carry an id), is quarantined and not stored, and fails the source; the record already held stays. A malformed row is never skipped, because a skipped row would read as Amazon withdrawing that claim. | Review round 2 on PR# 69 - vuln-mosaic-tap. Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-6 | The Core Repository Is Named | Retired | A row with no `opt_in_repo` ships from the repository `core`, stated here, never an empty value. Amazon's advisory pages name it "Core" ("Amazon Linux 2 - Core") and the AL2023 user guide names the repository `core`. An opt-in repository (`kernel-5.10`) is its own stream. | Explicit over silent defaults (`req-computing-core-package-stream-2`). Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |

### Amazon Linux Statuses As VEX Statements

----
RID: `req-vuln-mosaic-alas-vex`

Status: `Retired`

**Retired 2026-12-11** with its source (Q51b). The shapes it defined are the ones the CSAF reader writes (`req-vuln-mosaic-csaf-vex`), which now states them. Its statements and rating still current on a grid are withdrawn by `req-vuln-mosaic-csaf-vex-9`.

A vendor's statement that its build is not affected is the strongest evidence that a finding is a false positive, and it must be citable and must show when the vendor takes it back (vuln-mosaic-tap#64, VM-6). Each Amazon Linux status row becomes one `compliance_core__compliance_vex_statement`, written by `vex.py`:

- `source` is `vuln_mosaic`. `source_key` is the JSON array `["alas", CVE, platform, repository, package, Amazon status]`. The status is part of the key because Amazon gives no statement id (`req-compliance-core-vex-statement-11`; George via atc2, Q23c, 2026-12-10).
- `author` is `Amazon Linux`. `status_notes` is `Amazon Linux status: <word>`. `justification` is always null: Amazon's NotAffected covers a package not shipped, a fix before first release and code disabled at build time, without saying which.
- `impact_statement` is Amazon's NotAffected definition. `action_statement` names the fixing advisories (Fixed), says a fix is coming (PendingFix), or carries Amazon's `evaluation` text (NoFixPlanned).
- `stated_at` and `revised_at` stay null. Amazon gives dates (the first advisory's release date, the record's `modified_date`), the statement's time fields hold instants only, and writing midnight would invent a time of day. Both dates are kept in `status_notes`.
- `ASSESSES_COMPLIANCE_VULNERABILITY` points to the `compliance_vulnerability` by `vuln_id`. `SCOPED_TO_COMPLIANCE_VEX_PRODUCT` points to a `computing_core__package_stream` keyed `(rpm, platform, repository, package)`, with `role: product` and `locator: rpm:<platform>/<repository>/<package>`.

The host-to-stream join is a VDR's, so no `ADDRESSES_COMPLIANCE_FINDING` is written (Q23a).

#### Implementation

`vex.plan_from_store` builds the plan from the store: every CVE it holds counts as observed, because the store keeps each CVE's last whole read. Each run re-sends every current claim, which is idempotent and heals a run whose submit failed. It reads the grid three times: the held `compliance_vulnerability` ids, vuln_mosaic's current Amazon Linux statements (every owned field, paged by key), and its current Amazon Linux ratings (`alas:<CVE>`). Amazon's rating goes through the shared rating builder (`req-vuln-mosaic-ratings`). `gridwrite.enrich_grid` calls the plan last, only when `sources.alas` is enabled, and adds its envelopes to the run's one statements batch. A plan that cannot be made adds nothing, names why, and leaves the `grid:statements` scope partial (`alas_not_planned`); the CNA ratings and the patches still land. `computing_core` >= 0.14.1 is a declared dependency for `package_stream`, beside `compliance_core` >= 0.9.5.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-alas-vex-1 | One Statement Per Row, With Its Two Edges | Retired | Each row of a held CVE is one current statement with one `ASSESSES` edge to the vulnerability by `vuln_id` and one `SCOPED_TO` edge to its stream, `role: product`. | Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-vex-2 | Streams Keyed By The Four Parts | Retired | Each stream is written once per run, keyed `(ecosystem, distro, repository, name)` and told apart by that whole key, never a joined string. A claim whose package name or status is longer than its type holds (`package_stream.name` 255, the statement's `status` 64) is skipped and named, and never withdrawn, so one unstorable envelope cannot refuse the shared batch. | Review round 3 on PR# 69 - vuln-mosaic-tap. Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-vex-3 | No Justification Or Time Guessed | Retired | `justification` is null on every statement, and so are `stated_at` and `revised_at`, because Amazon gives dates and not instants. Amazon's word, its definitions and both dates are kept in the text fields. | Q23b. Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-vex-4 | A Changed Or Removed Claim Is Withdrawn | Retired | For a CVE read whole, a current statement whose claim Amazon no longer makes is re-sent with every owned field as stored and `state: withdrawn`: on a status change, and for every claim when the record answers 404. | Q23c. Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-vex-5 | Not Read, Or Not Returned, Is Not Withdrawn | Retired | A CVE not in the store keeps its statements untouched, and so does a CVE this run's vulnerability read did not return (a partial read never withdraws), for its statements and its rating alike. A statement from another producer or with another key prefix is never withdrawn. | Review round 1 on PR# 69 - vuln-mosaic-tap. Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-vex-6 | Only Held Vulnerabilities; No Finding Binding | Retired | A CVE no `compliance_vulnerability` holds gets no statement, and no vulnerability node is created. No `ADDRESSES_COMPLIANCE_FINDING` edge is written. | Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-vex-7 | One Batch, All Or Nothing | Retired | With the source enabled, the statements, streams and Amazon's rating join the run's one statements batch with refs that cannot collide. A failed grid read plans nothing, names why and leaves `grid:statements` partial. With the source off, nothing is read or written. | Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |
| req-vuln-mosaic-alas-vex-8 | Lands On A Real Grid | Retired | Through `grift_import` with compliance_core >= 0.9.5 and computing_core >= 0.14.1 installed: statements, streams, both edges and the rating land; a rerun keeps one node each; a status change withdraws the old statement and writes the new one. | Retired 2026-12-11: the per-CVE `alas` source was removed (George via atc2, Q51b), so nothing reads this record any more; what it left on grids is withdrawn by `req-vuln-mosaic-csaf-vex-9`. Its tests left with it. |

### CSAF VEX Feeds

----
RID: `req-vuln-mosaic-csaf-vex`

Status: `Implemented`

Amazon publishes the same per-stream claims as a CSAF 2.0 VEX feed, which is documented, hashed, signed and listed on CSAF aggregators (design vuln-mosaic-tap#74). It is read through a generic CSAF reader with Amazon Linux as its first feed, which replaced the per-CVE JSON source `alas` (George via atc2, Q33a/b, 2026-12-11; removed by Q51b). On four sampled CVEs the two gave the same (platform, repository, package, status) rows, 29 of 29.

- **Feeds** are named by the operator, every part of each: the provider-metadata URL, the VEX directory and the product mapper. None is assumed. Its `canonical_url` must be the configured URL, and it must list the configured directory.
- **Reads**, per feed and run: provider metadata, then `changes.csv`, which lists every document with its path and last change time. For each CVE the grid holds: listed and changed since the stored copy, the document and its `.sha512`; listed and unchanged, nothing. Not listed is not proof of absence, because the list has no digest or signature (George via atc2, Q46b): a held document is `absent` only when its own path answers 404, at one GET per newly unlisted CVE. A CVE never held has no known path, so when unlisted it is left unobserved. A path always comes from the list, because Amazon files 6,746 of 39,070 documents under a year that is not the CVE's. Listed documents are fetched `csaf_vex_max_concurrent_requests` at a time (the run configuration's, required, an integer of 1 or more with no ceiling of the plugin's own; George, Q59, 2026-12-12), through a sliding window, so a new fetch starts as each result is taken. Results are applied in CVE order whatever finishes first: the sha512 check, quarantine, the store write, the counts and every message happen in that order on the run's own thread, so they are the same at any width. A 403 or 429 still stops the source for the run: from the moment any fetch is refused no new document is started, the documents already in flight finish (a sent request cannot be recalled) and are counted but never applied, and no document after the refused one in CVE order is applied. At most the width less one documents can be in flight past a refusal. The absence checks stay one at a time. No pacing (Q35a, Q35b).
- **Integrity**: each document must match its `.sha512` before it is read (Q36a). The OpenPGP signature check and a pinned key fingerprint are backlogged (Q33c, Q36b; vuln-mosaic-tap#75), and `csaf.check_integrity` is where they go.
- **Statements** are one `compliance_core__compliance_vex_statement` per (CVE, platform, repository, package, claim), `source` `vuln_mosaic`, keyed `["csaf", publisher namespace, CVE, platform, repository, package, claim]`. Each has one `ASSESSES_COMPLIANCE_VULNERABILITY` edge to the `compliance_vulnerability` by `vuln_id`, and one `SCOPED_TO_COMPLIANCE_VEX_PRODUCT` edge to a `computing_core__package_stream` keyed `(rpm, platform, repository, package)`, with `role: product` and `locator: rpm:<platform>/<repository>/<package>`. No `ADDRESSES_COMPLIANCE_FINDING` edge is written: the host-to-stream join is a VDR's (Q23a). The claim is the CSAF status, plus the remediation category for an affected product (`known_affected/none_available` is Amazon's PendingFix, `known_affected/no_fix_planned` its NoFixPlanned). Status maps `fixed` -> fixed, `known_not_affected` -> not_affected, `known_affected` -> affected, `under_investigation` -> under_investigation. `justification` comes from the document's flag for the product (Amazon gives none, so null). `impact_statement` comes from its impact threat, and `action_statement` from its remediations. `stated_at` and `revised_at` are the document's own instants.
- **The rating** is the CVSS only (Q35c): the publisher's CVSS group, with the group's own qualitative severity as the rating on the CVSS scale. Amazon's severity word is not in its VEX documents and is not written. Keyed `csaf:<namespace>:<CVE>`.
- **Amazon Linux's mapper** reads only Amazon's own namespace from Amazon's own host. A product's `default_component_of` relationship names the platform. The package URL `pkg:rpm/amazonlinux/<name>?repository_id=<repo>` names the package and its opt-in repository: `core` when there is none, stated, never empty. Amazon's advisory pages name it "Core" ("Amazon Linux 2 - Core") and the AL2023 user guide names the repository `core`. A fixed status lists versioned binary packages, and the stream is the source package (`arch=src`) that the same advisory fixes on that platform and repository.
- **Binary package names** (vuln-mosaic-tap#101; George via atc2, Q194a, 2026-12-16): a fixed statement carries, in compliance_core's `binary_packages`, the names of the binary packages the document pairs with its source package, exactly as the document spells them. A binary is paired with a source only where one `vendor_fix` entry lists both, on the same platform and repository, at the same version-release (the package URL's version; the `epoch` qualifier is not compared). Nothing is inferred: a binary listed beside the source at another version-release (Amazon's `pam_ssh_agent_auth` beside `openssh`, a `kernel-livepatch-…` package beside its kernel) is named on no statement, and so is a binary that two sources in one entry could equally claim. A binary package is one name whatever architectures the document lists it for. Its architectures are not kept: a host's installed package carries its own, and the pairing does not depend on them. The names are sorted, so a rerun sends the same list, and a fixed source the document pairs no binary with carries `[]`. Every other status carries `null`: for `known_affected`, `known_not_affected` and `under_investigation` the document lists only the source stream and gives no binary names, and names from a fixed entry are never carried over to them. The names are not part of the statement key, so a document that later lists a different set revises the same statement, and a withdrawal re-sends them as stored. They live on the statement, not on the `package_stream`: they are what one document says for one release, and the stream is shared by every CVE and producer that names it. No `computing_core__package` node and no `DERIVES_FROM_SOURCE_PACKAGE` edge is written from them: CSAF gives the fix release, not an installed version, so it cannot key either.
- **Cut-over** (Q35f: withdraw and rewrite; Q51b): the CSAF claims are written under their own keys on the same package streams the per-CVE `alas` source used. That source is removed, so nothing restates its claims, and every `alas` statement and rating still current is withdrawn with its fields as stored, on every run until none is left (`-9`). A claim a CSAF document replaced is then current only under its `csaf` key, and a claim no CSAF document replaced is withdrawn with nothing in its place (George via atc2, Q51: "nobody's using this right now, so b just to be safe").

#### Implementation

The pure reader is `csaf.py`; `sources/csaf_vex.py` fetches into the store `stores/csaf_vex.sqlite`, with ids `<feed>/<CVE>`; `vex_csaf.py` plans. Its feeds are the settings file's `sources.csaf_vex.feeds`; whether it is on and its `max_age_days` are the run configuration's (`req-vuln-mosaic-run-policy`). It runs last in the refresh order. `gridwrite.enrich_grid` adds its plan to the run's one statements batch, and a plan that cannot be made leaves `grid:statements` partial (`csaf_vex_not_planned`). Egress hosts are those the feeds name. The statement shapes and the grid reads are `vex.py`. `vex.retire_alas` plans the retirement of the removed source's claims; `gridwrite` runs it on every grid write, whichever sources are enabled, and a read that fails withdraws nothing and leaves `grid:statements` partial (`alas_retirement_not_planned`). `computing_core` >= 0.14.1 is a declared dependency for `package_stream`, beside `compliance_core` >= 0.9.9, the first release whose statement has `binary_packages` (`req-compliance-core-vex-statement-12`; `-11`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-csaf-vex-1 | Feeds Named, Never Assumed | Implemented | Off by default. Enabled, it requires at least one feed, each with a name, an https provider-metadata URL, a VEX directory ending in `/`, and a known product mapper, and no two feeds share a name or a provider-metadata URL. One claim read through two feeds is written once. | `tests/test_vuln_mosaic_csaf.py::TestSettings` |
| req-vuln-mosaic-csaf-vex-2 | Metadata, Then The Change List, Then Only Changed Held CVEs | Implemented | Metadata for another feed is refused, and the `amazon_linux` mapper reads only Amazon's own namespace on Amazon's own host, since it writes Amazon Linux's claims. Paths come from `changes.csv`, never from the id, and one bad row refuses the whole list. Only CVEs the grid holds are read, and only when changed since the stored copy. A 403 or 429 stops the run. A listed document not served is a failure, never an absence. An unreadable feed marks nothing absent. Absence is `-8`. | `::TestFeedFiles`, `::TestSource`. Host pin: review round 1 on PR# 76 - vuln-mosaic-tap. |
| req-vuln-mosaic-csaf-vex-3 | Amazon's Claims, Row For Row | Implemented | For four real CVEs, the statements equal those Amazon's per-CVE JSON gives. The claim keeps the CSAF status and remediation. Justification comes only from a flag. Times are the document's instants. The rating is the CVSS only. A document the mapper cannot place whole is refused (another category, publisher or CVE; an unmapped status; an unknown product; a relationship to a platform the document does not declare; no product status at all, which would otherwise read as every claim withdrawn; product ids that are not a list; a product id defined twice, whether as two products, two relationships, or a product and a relationship; a foreign package URL; two justifications; a fixed binary whose own advisory fixes no source package on its platform and repository). A document, metadata or list of any unexpected shape is refused as an integrity failure, never another error, so it is quarantined and the run reaches its other CVEs. | George via atc2, Q35c. `::TestParse`, `::TestSourceIntegrity::test_a_document_of_an_unexpected_shape_is_quarantined_and_the_run_goes_on`. Advisory-bound coverage and fail-closed shapes: review round 1 on PR# 76 - vuln-mosaic-tap. |
| req-vuln-mosaic-csaf-vex-4 | Cut-Over By Withdraw And Rewrite | Implemented | For an observed (publisher, CVE) the grid holds, the CSAF claims and rating are written. A changed claim withdraws the old one. Nothing is withdrawn for a CVE not observed, a CVE the vulnerability read left out, or another publisher's claim. An `alas` claim is never this plan's: its withdrawal is `-9`'s, so no key is sent twice in one batch. | Q35f. `::TestPlan` |
| req-vuln-mosaic-csaf-vex-5 | Checked Against Its Digest | Implemented | A document that does not match its `.sha512`, or whose digest file holds no digest, is quarantined and the held copy kept. Amazon's published digest matches its document. The signature check is backlogged on vuln-mosaic-tap#75. | Q36a. `::TestIntegrity`, `::TestSourceIntegrity` |
| req-vuln-mosaic-csaf-vex-6 | A Document Per Publisher | Implemented | Enabled, the statements, streams and ratings the grid does not already hold (`req-vuln-mosaic-ratings-7`) are one document per publisher, with `csaf-` refs. A failed grid read plans nothing, names why and leaves `grid:statements` partial. Off, nothing of it is read or written; the retirement (`-9`) still runs. | `::TestHook` |
| req-vuln-mosaic-csaf-vex-7 | The Cut-Over Lands On A Real Grid | Implemented | Through `grift_import`: the per-CVE source's claims for two CVEs land. A run with Amazon's CSAF document for one of them leaves only that CVE's CSAF statements current, on the same streams, and no stream with two current statements. Every `alas` statement and both `alas` ratings are withdrawn, beside one current CSAF rating, and each withdrawn rating keeps its `RATES` edge. A rerun keeps one node each. | `::test_the_cut_over_lands_on_a_real_grid` |
| req-vuln-mosaic-csaf-vex-8 | Absent Only On The Document's Own 404 | Implemented | A change list that leaves out a held CVE withdraws nothing on its own. Its held document's recorded path is fetched once: a 404 makes it `absent`, and its claims are withdrawn. A document still served is kept. Any other answer fails the run and keeps it. A refusal stops the run. A truncated or empty list withdraws nothing. A held document with no recorded path, and a CVE never held, are kept without a request. An absent CVE is not asked again while unlisted. A document found still served is checked again only once that check is older than `max_age_days`, and at once if it is listed again and then dropped. Stores written before this version recorded no paths, so their held documents cannot be proved absent until they change or the store is reloaded. | George via atc2, Q46b, 2026-12-11; vuln-mosaic-tap#78. `::TestAbsence`. Age-bound recheck: review round 2 on PR# 80 - vuln-mosaic-tap. |
| req-vuln-mosaic-csaf-vex-10 | Documents Fetched N At A Time, Applied In Order | Implemented | Listed documents are fetched `csaf_vex_max_concurrent_requests` at a time. Each is still checked against its own `.sha512` before it is stored. One that fails to fetch or verify is warned with its reason and the others are still applied. Counts and messages come out in CVE order and are the same at any width. A refusal stops the source with nothing after it applied. A run that gives no width fetches nothing and fails the source, naming the key. | George via atc2, Q59 ("parallel now, make it a configurable setting in the collector"), 2026-12-12. `::TestConcurrentFetch` |
| req-vuln-mosaic-csaf-vex-9 | The Removed Source's Claims Are All Withdrawn | Implemented | Every grid write reads vuln_mosaic's current `alas` statements (`["alas", …]`) and ratings (`alas:<CVE>`) and re-sends each withdrawn, with every owned field as stored and no edge, whichever sources are enabled. A claim a CSAF document replaced and a claim none replaced are both withdrawn; the CSAF claim that replaced one stays current. No other key is touched. Once none is current, nothing is sent. A read that fails withdraws nothing, names why and leaves `grid:statements` partial. A read of the current statements or ratings that stops advancing (a full page that is not past the last one) ends there, and the grid write names it with how far it got (`STATEMENTS_READ_STALLED`, `RATINGS_READ_STALLED`): the part read is used, a claim not read is not withdrawn that run, and no row is handed on twice. The same two reads serve the CSAF VEX plan and the distribution tracker plans, which name a stall the same way under their own source's name (vuln-mosaic-tap#129; a part read withdraws less and never writes a wrong claim, since the current claims are read only to withdraw against). A settings file that still names `sources.alas` is refused with a message naming `csaf_vex`. | George via atc2, Q51b, 2026-12-11. `::TestRetirement`, `test_vuln_mosaic_claim_reads.py`, `::TestHook::test_off_writes_no_csaf_claim_and_still_retires_the_alas_ones`, `::TestSettings::test_the_removed_alas_key_is_refused_by_name`, `::test_the_cut_over_lands_on_a_real_grid` |
| req-vuln-mosaic-csaf-vex-11 | A Fixed Source Carries The Binary Names Its Document Pairs With It | Implemented | A fixed statement's `binary_packages` is the sorted names of the fixed binaries that share a `vendor_fix` entry, a platform, a repository and a version-release with its source, each name once whatever its architectures; `[]` when there are none. A binary at another version-release, or one two of the entry's sources could claim, is named on no statement. Every other status carries `null`. The names leave the statement key unchanged and a withdrawal keeps them. Issue #101's scenario (CVE-2099-0009: widget with widget-tools and widget-headers) gives widget's fixed statement those names and its affected statement `null`, and lands on a real grid with no `computing_core__package` node and no `DERIVES_FROM_SOURCE_PACKAGE` edge. On Amazon's own documents, openssh names its nine binaries and not `pam_ssh_agent_auth`, no kernel names its livepatch, and three Java sources in one advisory each keep only their own binaries. | George via atc2, Q194a, 2026-12-16. Issue# 101 - vuln-mosaic-tap. Needs compliance_core >= 0.9.9 (`req-compliance-core-vex-statement-12`). `tests/test_vuln_mosaic_csaf_binaries.py` |

### Distribution Security Trackers

----
RID: `req-vuln-mosaic-distro-tracker`

Status: `Implemented`

A scanner often reports a package in an Ubuntu- or Debian-based image as vulnerable with no fix version. That one state covers very different situations:

- the distribution is working on a fix;
- it has deferred the fix;
- it has decided not to fix;
- its build is not affected.

Each distribution's security tracker says which, per CVE, release and source package, with its own priority. Without that, a finding waiting on a patch cannot be told from one that will never get one (vuln-mosaic-tap#111). Two sources read the trackers and write what they say as the same VEX statement, package stream and rating shapes the CSAF reader writes (`req-vuln-mosaic-csaf-vex`).

**Which feed (George via atc2, Q365a/b, 2026-12-28).** Every feed was read on 2026-12-28.

- Neither distribution publishes CSAF.
- Canonical's OpenVEX folds `needs-triage` and `deferred` into `under_investigation`, and folds `needed` and `ignored` into `affected`.
- Both distributions' OSV and OVAL feeds keep only affected and fixed.

So none of them can say what this requirement is for. Two feeds keep every word:

- **Ubuntu: the Ubuntu CVE Tracker's own text, one file per CVE.**
  - URL: `https://git.launchpad.net/ubuntu-cve-tracker/plain/<dir>/<CVE>`, where `<dir>` is `active`, `retired` or `ignored`. A file was about 5 KB and took 0.65 to 0.8 s.
  - It is preferred to the Ubuntu Security API's per-CVE JSON for two reasons. The API took 6 to 18 s on a cache miss and sent no ETag. It also does not carry the per-package `Priority_<package>` override.
  - Fetches are targeted, per CVE, never the whole tracker, because pulling the whole of Ubuntu's data is slow.
- **Debian: the security tracker's JSON, `https://security-tracker.debian.org/tracker/data/json`.**
  - Debian has no per-CVE machine-readable status: the per-CVE and per-package pages are HTML, and the JSON ignores a `cve` parameter.
  - The file is 17,980,343 bytes gzipped and 105,020,675 bytes expanded. It is regenerated about hourly, answers `If-Modified-Since` with 304, and sends no ETag.
  - It is fetched once per run, conditionally. Only the grid's CVEs on the listed releases are planned from it.

**Terms (Q366d).** Neither tracker states a data licence: the UCT repository's tooling is GPL-3.0-only, and the Debian tracker repository has no licence file. Neither publishes a rate limit or fair-use figure. The data is used locally and is not redistributed beyond the instance. That is recorded here, as for OSV and GHSA.

#### Implementation

**Ubuntu** (`sources/ubuntu_cve_tracker.py`, `tracker_ubuntu.py`, store `stores/ubuntu_cve_tracker.sqlite`).

- **What is fetched.** The file of each CVE the grid holds that the tracker has (`req-vuln-mosaic-wanted-7`): one GET where the file is where it is looked for first, up to three when it has moved since; a GHSA or MAL id is never asked for.
- **The listings first** (vuln-mosaic-tap#149; George, Q473 C, 2026-12-31). Before the first file of a run is asked for, the source reads the tracker's own listing page of each directory (`https://git.launchpad.net/ubuntu-cve-tracker/tree/<dir>`), in the order `active`, `retired`, `ignored`. A file is then asked for where a listing names it, and a CVE no listing names costs no request and is recorded `absent`. Most CVEs on a grid have no tracker file, and without the listings each costs three requests that answer 404 (*ran* 2026-12-31: about 1.5 s a request, so about 4.4 s for each such CVE). A run with no file due reads no listing.
- **A listing is believed only when all three were read whole.** Whole means the listing table began, the page ran to its footer and its closing tag, and every entry on it was read: the page holds at least one entry (git keeps no empty directory), each entry is a file or directory link of that directory in the shape the parser reads, and the page carries no pager. The page is read with the standard library's HTML parser, not a pattern: it must hold exactly one listing table, closed, with no table inside it, whose first row alone is a header and whose every other row holds exactly one entry link to a name directly under that directory. One row in any other shape makes the page unread. Before the parser runs, the page must also carry the table's opening tag, the footer and the closing tag as the tracker's web view writes them today, single-quoted; a page that writes them another way is unread, and so is a page that is not valid UTF-8. A page that runs to its end but whose rows the parser cannot account for, each and every one, is unread, so a change in the tracker's web view slows the run and withdraws nothing. **The accepted limit (George Q477 a):** if a later change in the web view gets a page past these checks with an entry unread, a CVE not held as published reads `absent` while it lasts, one never held or one held as `absent` that the tracker has since added. That is a missing Ubuntu statement, never a wrong one; a held published file still needs its three 404s. With any one unread (an error, a page cut short, or a page not accounted for), an `UBUNTU_TRACKER_LISTING_UNREAD` warning names the directory, the remaining listings are not read, and the run asks file by file as below. A missing or short listing never reads as "every CVE is absent". A 403 or 429 on a listing stops the source, as on a file.
- **A listing alone withdraws nothing.** A CVE whose file the store holds and that no listing names is asked for file by file, and is `absent` only on three 404s as below. Only a CVE never held, or already held absent, is recorded absent from the listings. A listed file that answers 404 where it is listed is looked for in the other directories, since a file can move between a listing and its request.
- **No conditional read.** The listing pages give no `ETag`, and their `Last-Modified` is the time the page was generated (*ran* 2026-12-31: it equals the footer's time, moves with every request, and `If-Modified-Since` answers 200). They are read in full, once per run that has a file due.
- **The listing ceiling.** One listing page may be at most 256 MB (George, Q475a, 2026-12-31; the size `gitops` allows a git output). `active` was 16.5 MB naming 48,069 CVE files when read 2026-12-31, on one page with no paging. A page past the ceiling counts as unread: the run says so and asks file by file, so nothing is withdrawn or lost.
- **Finding the file.** A file moves between the three directories over its life, so its directory is found, not derived. The directory a listing names, or without listings the one it was last served from, is tried first, then the others in the order `active`, `retired`, `ignored`. A CVE is `absent` in two ways and no other: all three directories answer 404 for it, or, for a CVE the store holds no published file of, the three listings were read whole and none names it (below). Only an `absent` CVE has its claims withdrawn, and a held published file only ever becomes absent the first way.
- **Other answers.** Any other error keeps the held copy and withdraws nothing. The CVE is an incomplete item, as for NVD (vuln-mosaic-tap#106).
- **Refusal.** A 403 or 429 stops the source for the run.
- **Re-reading.** A held file, or a CVE found absent, is read again only once its last check is older than `max_age_days`.
- **Pacing.** Requests go one at a time with no pacing (George, Q366a). There is therefore no new run-configuration key, and the configuration stays at version 3.
- **Parsing** (`parse_uct`). The parser reads:
  - `Candidate:`, which must equal the CVE asked for;
  - `Priority:`, and `Priority_<package>:` overrides;
  - every `<release>_<package>: <status> (<note>)` line: inside a `Patches_<package>:` block in the tracker's current files, and after the headers with no such line in its older ones. A line outside a block names its own release and package and is read as it states.

  Other headers and indented continuation lines are left alone. A status line that does not parse, a word outside the tracker's nine (`DNE`, `ignored`, `not-affected`, `needs-triage`, `needed`, `in-progress`, `deferred`, `pending`, `released`; its README, "Package Status"), a (release, package) stated twice, an indented line shaped like a status row, or a file for another CVE is quarantined whole, and the held copy is kept. A skipped line would read as the tracker taking that claim back.

**Debian** (`sources/debian_security_tracker.py`, `tracker_debian.py`, whole file `files/debian_security_tracker/<build>/tracker.json.gz` with `current`).

- **Fetching.** One GET with `Accept-Encoding: gzip` and, once a build is held, `If-Modified-Since`. A 304 advances `checked_at` only.
- **Bounds (Q366b).** The download is refused past 72,000,000 bytes, and the parse past 420,000,000 expanded bytes: about four times the measured file.
- **Publishing.** The file is kept as received and swapped in by staged swap (`req-vuln-mosaic-store`) only after its whole shape checks out. Every release entry must carry a status of `resolved`, `open` or `undetermined`, text urgency, and a `fixed_version` when resolved. Any other shape refuses the file, and the held build keeps serving.
- **Memory (Q462, 2026-12-30; vuln-mosaic-tap#113).** The file is read as a stream, one entry at a time, and only the rows of the CVEs the grid holds on the listed releases are kept, so memory follows the kept rows and not the size of the file: it is the kept rows, the names needed to refuse a duplicate (every source package's name, and the ids of the package being read), and the one entry being read. A real entry is about a kilobyte, but nothing limits an entry, so a file whose single entry is as large as the bound below allows is held whole, as the whole parse held it; an entry longer than one read is read in doubling steps, so the work stays in proportion to its size. Measured 2026-12-31 in the tap-web container on the real file (106,010,528 bytes expanded, 4,362 source packages, 93,416 entries), peak resident memory and time of the plugin's own read, each in its own process: keeping nothing, as the download check does, 26 MiB and 1.0 s (the interpreter with the module imported is 24 MiB); keeping the rows of 5,000 CVEs on five releases (20,547 rows), 34 MiB and 1.0 s; keeping the rows of 50,000 CVEs (212,557 rows, more than half the file), 107 MiB and 1.5 s. The whole-document parse this replaces peaked at 421 MiB and took 1.3 s. Each entry is decoded by the standard library; no parser dependency was added. The text is read 1 MiB at a time, which is a buffer size and not a limit. The 420,000,000 byte bound above is unchanged and is the only bound: a guard on the download and its expansion. Not measured: a file near that bound. Read as a stream, three things the whole parse let through or hid are refused by name: a source package or id given twice (the whole parse kept the last one silently), text after the closing brace, and a file cut off at any depth.

**Claims** (`vex_distro.py`). Each claim is one `compliance_core__compliance_vex_statement`:

- It is keyed `["ubuntu-uct", CVE, release key, source package, word]` or `["debian-tracker", CVE, codename, source package, word]`. Neither tracker gives a statement id, so the claim is the key (Q23c).
- It has an `ASSESSES_COMPLIANCE_VULNERABILITY` edge by `vuln_id`, and a `SCOPED_TO_COMPLIANCE_VEX_PRODUCT` edge to a `computing_core__package_stream` (`role: product`).
- `status` is the OpenVEX word, and the tracker's own word is kept in the key and in `status_notes`.
- `justification` is null: the trackers give a note, never a label, and none is inferred from the note.
- `action_statement` carries the tracker's own definition of the word, plus the note or the fixed version. `impact_statement` carries the not-affected definition and note.
- `author` is `Ubuntu Security Team` or `Debian Security Team`.
- `stated_at`, `revised_at` and `binary_packages` are null: neither tracker gives an instant for a claim, or pairs binaries with a source.

The tracker words map as follows.

| Tracker | Word | OpenVEX `status` |
| --- | --- | --- |
| Ubuntu | `released` | `fixed` |
| Ubuntu | `not-affected` | `not_affected` |
| Ubuntu | `needs-triage` | `under_investigation` |
| Ubuntu | `needed`, `in-progress`, `pending`, `deferred`, `ignored` | `affected` |
| Ubuntu | `DNE` | nothing written; counted (Q366e) |
| Debian | `fixed` (`resolved`, a version) | `fixed` |
| Debian | `not-affected` (`resolved`, `fixed_version` `"0"`) | `not_affected` |
| Debian | `undetermined` | `under_investigation` |
| Debian | `ignored`, `postponed` (from `nodsa_reason`), `no-dsa` (a `nodsa` note with no reason), `end-of-life` (urgency), `unfixed` (any other `open`) | `affected` |

`resolved` and `undetermined` take precedence over a `nodsa` note. `<removed>` reads as `unfixed`, because the JSON cannot tell the two apart (Q366e).

**Streams.** A stream is `(deb, codename, repository, source package)`; both trackers speak source packages (`req-computing-core-package-stream`).

- **Codename.** It is the tracker's own spelling (`jammy`, `bookworm`). Ubuntu's and Debian's codenames do not collide.
- **Repository.** It is `archive` for a release's main archive, a stated token, never empty (George, Q366e). For an Ubuntu key with a pocket it is the pocket: `esm-infra/focal` is `(focal, esm-infra)`, `fips-updates/jammy` is `(jammy, fips-updates)`, and the older `trusty/esm` is `(trusty, esm)`.
- **Locator.** It is `deb:ubuntu/<release key>/<package>` or `deb:debian/<codename>/<package>`, so the distribution is named on the edge.

Joining a host's installed package to a stream is the reader's (fedramp-20x-vdr-tap#150: release tokens and the deb repository default). A binary named unlike its source reaches its source's stream only through `DERIVES_FROM_SOURCE_PACKAGE` (vuln-mosaic-tap#102).

**Ratings (George, Q365c).** All ratings go through the shared builder (`req-vuln-mosaic-ratings`).

- **Ubuntu's CVE-wide `Priority:`** is one `compliance_vulnerability_rating`, keyed `ubuntu-uct:<CVE>`. Its issuer is `Ubuntu`, and its scale is `Ubuntu CVE Tracker priority`. The word is kept verbatim (Q91), so the label names the scale and does not promise its values (review round 2 on PR# 112 - vuln-mosaic-tap).
- **Per-product ratings.** A `Priority_<package>:` override, and Debian's urgency per package and release, are ratings of one product. Each is its own rating, keyed `ubuntu-uct:<CVE>:<release key>:<package>` or `debian-tracker:<CVE>:<codename>:<package>`. Each is scoped to its stream by compliance_core's `SCOPED_TO_COMPLIANCE_RATED_PRODUCT`, with the stream's locator. A rating with no such edge is about the CVE as a whole.
- **No rating yet.** `not yet assigned` (Debian) and `untriaged` (Ubuntu) are the trackers' words for no rating yet, so they write no node.

**Releases (Q366e).** `releases` is required and not empty for an enabled tracker, and nothing defaults it.

- A claim, or a per-product rating, on a release not listed is not written.
- One already written is withdrawn the next time its CVE is read, as a claim no longer made.
- Ubuntu's `upstream` and `devel` keys are read only if listed.

**Withdrawal.** A current statement or rating of a tracker is withdrawn only when all of these hold:

- the tracker was read whole for its CVE: a held or absent Ubuntu file, or a held Debian file, which covers every grid CVE;
- this run's vulnerability read returned the CVE;
- the claim is no longer made.

A statement is re-sent with every field as stored and `state: withdrawn`. Another tracker's keys, the CSAF keys and the CNA keys are never touched.

**Wiring.**

- **Plans.** `gridwrite.enrich_grid` adds each enabled tracker's plan, less what the grid already holds (`req-vuln-mosaic-ratings-7`), as that tracker's own document, with its own scope: `grid:ubuntu_cve_tracker_plan`, `grid:debian_security_tracker_plan`. A plan that cannot be made writes nothing for that tracker, names why, and fails its scope. Everything else still lands.
- **Run order.** The two sources run last in the refresh order.
- **Egress hosts.** `git.launchpad.net` and `security-tracker.debian.org`.
- **Mirror.** None in this version (Q366e). `mirror.<source>` is refused by the schema.
- **Dependency.** `compliance_core` >= 0.9.11 is a declared dependency for `SCOPED_TO_COMPLIANCE_RATED_PRODUCT` (`req-compliance-core-vulnerability-rating-9`). This is a breaking upgrade order: a grid upgrades compliance_core first.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-distro-tracker-1 | Off By Default; Releases Named | Implemented | A default install fetches neither tracker. Enabled with no `releases`, an empty list, or a release that is not a lower-case key (a trailing newline included), the settings are refused naming the key. A mirror for either is refused. | `tests/test_vuln_mosaic_distro_tracker.py::TestSettings` |
| req-vuln-mosaic-distro-tracker-2 | Ubuntu: The Grid's CVEs, One File Each | Implemented | Only the CVE ids the grid read returns are requested, one file each (and none for a CVE the listings do not name, `-15`); a GHSA or MAL id never is; a held file is read again only once its check is older than `max_age_days`. | `::TestUbuntuPerCve` |
| req-vuln-mosaic-distro-tracker-3 | Ubuntu: The Directory Is Found; Asked File By File, Absent Only On Three 404s | Implemented | A file moved from `active/` to `retired/` is found and its directory kept, then tried first. Asked file by file, three 404s make the CVE `absent` and nothing less does; the one other way to `absent` is the listings' (`-15`), which never applies to a held published file. Any other answer keeps the held copy and marks the CVE incomplete. When a run made two or more per-file requests and every one failed with the same HTTP status (the listing reads are not counted, and the sentence says "file requests"; a listing that failed has its own warning), one `UBUNTU_TRACKER_ALL_REQUESTS_FAILED` warning says so beside the per-file ones; the warning itself stops nothing. A 404 is an answer and not a failure, so a run of 404s says nothing; a single failed request is already said by its own warning; a request that got no HTTP answer has no status to share; and a run that a 403 or 429 stopped says nothing of all requests, since the refused request ended another way and the refusal has its own warning. A 403 or 429 stops the source. A file that cannot be read whole is quarantined and the held copy kept. | George, Q366a. `::TestUbuntuPath` |
| req-vuln-mosaic-distro-tracker-4 | Ubuntu: Every Word Verbatim | Implemented | Each of the tracker's words maps as the table says, with the word in the key and notes. DNE writes nothing and is counted. An unknown word, an unparseable status line, a row stated twice, a status-shaped line that is indented (so it would otherwise be skipped and read as withdrawn), a file for another CVE or one that is not UTF-8 is refused whole. A status line outside a `Patches_` block is read as it states, so a file in the tracker's older layout is not refused. Outside a block a line keyed `<release>_<package>:` is a status line whatever follows the colon, so one with an unknown or missing word refuses the file and is not skipped. A `Priority_<package>` override is read. | George, Q366e (DNE). Misplaced status lines: review round 2 on PR# 112 - vuln-mosaic-tap. `::TestUbuntuFile` |
| req-vuln-mosaic-distro-tracker-5 | Debian: One Conditional Whole File | Implemented | The file is published after its shape checks out, and the next request carries `If-Modified-Since`. A 304 advances `checked_at` only. A malformed file leaves the held build serving. A download declared past 72,000,000 bytes is refused before it is read. | George, Q365b, Q366b. `::TestDebianWholeFile` |
| req-vuln-mosaic-distro-tracker-6 | Debian: Every Tag Verbatim | Implemented | On real entries: postponed, ignored, no-dsa, unfixed, undetermined, not-affected, end-of-life and fixed map as the table says. Resolved and undetermined take precedence over a no-dsa note. A changed shape refuses the whole file. An expansion past the bound is refused. The bounds are the ruled ones. The file is read as a stream that keeps only the asked CVEs' rows on the asked releases, and gives exactly the rows a whole parse gives whatever the size of a read; a name given twice, text after the end and a cut-off file are refused by name (vuln-mosaic-tap#113). | `::TestDebianFile` |
| req-vuln-mosaic-distro-tracker-7 | Only Listed Releases; A Dropped Release Withdraws | Implemented | Claims on releases not listed (`upstream` included) are not written. Dropping a listed release withdraws its current claims. | George, Q366e. `::TestReleaseFilter` |
| req-vuln-mosaic-distro-tracker-8 | Streams By Codename, Repository And Source Package | Implemented | A release key splits into codename and repository (`archive`, or the pocket). Each claim scopes to `(deb, codename, repository, source package)` with the distribution's locator and `role: product`. | George, Q366e (`archive`). `::TestStreams` |
| req-vuln-mosaic-distro-tracker-9 | Priority And Urgency As Ratings | Implemented | Ubuntu's priority is one rating of the whole CVE, with no product edge. A `Priority_<package>` override and Debian's urgency are each their own rating, scoped to their stream with its locator. `not yet assigned` and `untriaged` write none. A rating no longer published is withdrawn. | George, Q365c. Needs compliance_core >= 0.9.11. `::TestRatings` |
| req-vuln-mosaic-distro-tracker-10 | A Changed Word Withdraws And Rewrites | Implemented | A changed word withdraws the old statement, with every field as stored, and writes the new one. A CVE not observed or not held is left alone. Another tracker's keys are never touched. | Q23c. `::TestWithdrawal` |
| req-vuln-mosaic-distro-tracker-11 | Its Own Document, Its Own Scope | Implemented | Enabled, each tracker's statements, streams and ratings are its own document, with refs that cannot collide. A failed grid read plans nothing, names why, and records the tracker as not planned. Off, nothing of them is read or written. The scope is declared only when the tracker is enabled. | `::TestHook` |
| req-vuln-mosaic-distro-tracker-12 | The Issue Scenario Lands On A Real Grid | Implemented | CVE-2099-0012 / `examplelib`: Ubuntu `deferred` with priority `low` on jammy, Debian 12 `ignored` with a note and urgency `low`. Through `grift_import`, the grid holds both statements with their words and notes, Ubuntu's rating of the whole CVE and Debian's urgency scoped to the `(deb, bookworm, archive, examplelib)` stream. A rerun keeps one node each, and a change to `released` withdraws `deferred`. | Issue# 111 - vuln-mosaic-tap. `::test_the_issue_scenario_lands_on_a_real_grid` |
| req-vuln-mosaic-distro-tracker-13 | One Host Each | Implemented | Each source's egress is one host, and a redirect off it is refused. | `::TestEgress` |
| req-vuln-mosaic-distro-tracker-15 | Ubuntu: The Listings First | Implemented | With the three listings read whole, a CVE none names costs no request and is `absent`; a listed file is asked for where it is listed, and found elsewhere if it has moved since. A listing that answers an error, is cut short, or holds an entry the parser cannot read (or none, or a pager) falls back to file by file, withdraws nothing, and the remaining listings are not read. A held file gone from the listings is confirmed file by file before it is `absent`. A run with nothing due reads no listing. A refused listing stops the source. Only a CVE-named file of that directory is a listed CVE. | `::TestUbuntuListings` |
| req-vuln-mosaic-distro-tracker-14 | Real Records In The Corpus | Implemented | The parsers are tested on two real Ubuntu tracker files (one active, one retired) and a slice of the real Debian JSON, committed under `tests/corpus/trackers`. | Read 2026-12-28. |

### The Operator Mirror

----
RID: `req-vuln-mosaic-mirror`

Status: `Implemented`

An instance with no egress is fed by an operator who copies each source's artifact into a mirror directory. The refresh then imports from the mirror and makes no network connection. The mirror is a copy of the artifact, not of a service.

#### Implementation

`settings.mirror.<source>` names a directory. It holds the artifact (for `cvelist`, a `git bundle` file; for `kev` and `epss` the downloaded file; for `osv` the zip; for `nvd` a JSON export of the stored records) beside `manifest.json` with `archive` (file name), `sha256`, `built` (the artifact's own build time) and `source`. The refresh refuses an artifact whose digest differs from its manifest, one built earlier than the installed dataset (no rollback), one stamped in the future, a symlink, and a malformed manifest; `checked_at` becomes the manifest's `built` (`req-vuln-mosaic-staleness`). A `git bundle` is imported into a non-blobless repository (the bundle carries its blobs); *ran* against a local bundle 2026-10-19. The NVD mirror (a JSON export) is not implemented in v0 and the refresh says so when one is configured. **Trust boundary, stated plainly:** anyone who can write the mirror directory (artifact and manifest together) or `settings.json` can substitute a dataset, and the checksum only catches accident and half-substitution; both are operator-writable only and neither is on the grid.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-mirror-1 | No Network | Implemented | With a mirror set for a source, that source's refresh makes no connection. | Asserted with egress blocked. |
| req-vuln-mosaic-mirror-2 | Digest, Rollback, Future Refused | Implemented | An artifact whose sha256 differs, one older than the installed dataset, and one built in the future are each refused and the installed dataset keeps serving. | |
| req-vuln-mosaic-mirror-3 | Symlink And Manifest Refused | Implemented | A symlinked artifact or a malformed manifest is refused. | |

### FIPS Declaration

----
RID: `req-vuln-mosaic-fips`

Status: `Implemented`

The plugin declares its crypto posture in the manifest `[fips]` table. Its own code uses only the standard library's TLS and hashing, which use the image's OpenSSL; the open question is the TLS library the `git` binary links.

#### Implementation

The collector's HTTPS fetches use `urllib` and `ssl`, and digests use `hashlib`; both resolve to the system OpenSSL, which in a FIPS image is the validated provider (unified-systems-com/tap `specs/spec-fips.md`). SQLite carries no cryptography. The `git` subprocess performs TLS through whichever library the Wolfi `git` package links, which is NOT verified. The manifest declares `status = "compatible"` if and only if the `crypto-providers` conformance check, run against the installed `git`, finds only the validated provider; otherwise it declares `status = "uses-nonvalidated"` with `providers` and a `reason`, and the operator may waive per plugin in the boot profile. The declaration is not a self-exemption (`req-tap-plugin-manifest-v0-fips`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-fips-1 | Declaration Present | Implemented | The manifest carries a `[fips]` table with a `status`, and a `reason` whenever the status is `uses-nonvalidated`. | |
| req-vuln-mosaic-fips-2 | Declaration Verified | Implemented | The `crypto-providers` check passes against the plugin's artifacts and the installed `git`, and the declared status matches what it finds. | A false `compatible` fails the check. |

### The Corpus Proof

----
RID: `req-vuln-mosaic-corpus`

Status: `Implemented`

The tests run over real records committed to the repository, with the network blocked, and each fail-closed path has a test that proves it fails.

#### Implementation

`tap_plugin/vuln_mosaic/tests/corpus/` holds real CVE JSON 5 records taken from cvelistV5 on a recorded commit: a PUBLISHED record with CISA-ADP SSVC, one with CNA-only CVSS, one with no CPE, one with no CISA-ADP container, and a REJECTED record. Fixture repositories for the git tests are built in a temporary directory from those records. Tests: the parser against each record; the store round trip; a bootstrap-then-increment and a multi-commit catch-up against a local git repository; the wanted and spool paths; the staleness arithmetic with an injected clock; every `req-vuln-mosaic-integrity` failure path; the mirror refusals; a run with egress blocked that completes from a mirror; and a cross-process test in which one process holds a refresh while another reads (the SQLite WAL question of `req-vuln-mosaic-store`), run on Linux in the container. Fixtures never ship in the wheel's runtime data and never seed a live grid.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-corpus-1 | Real Records | Implemented | The corpus contains real records covering PUBLISHED, REJECTED, CNA-only CVSS, no CISA-ADP and no CPE, and the parser tests use them. | |
| req-vuln-mosaic-corpus-2 | Egress Blocked | Implemented | The suite's fetch tests pass with all network access blocked. | |
| req-vuln-mosaic-corpus-3 | Cross-Process Read | Implemented | A reader in a second process reads consistent data while the writer refreshes, on Linux in the container. | Resolves the open WAL question. |
| req-vuln-mosaic-corpus-4 | Negative Per Path | Implemented | Each fail-closed path in `req-vuln-mosaic-integrity` has a test that injects the fault and asserts the previous data is unchanged. | |

### The CVE Panel

----
RID: `req-vuln-mosaic-panel-cve`

Status: `Implemented`

One panel type, `vuln-mosaic-cve`, shows what the local datasets hold about one vulnerability id, so an analyst does not leave the page. It is a reversal of the 2026-10-16 ruling "no pages or panels in v0", made at the maintainer's request on 2026-10-19 (relayed through the rampart-pg sessions): the panel is the only surface, `req-vuln-mosaic-status-panel` stays Backlog, and no page ships. A consumer plugin mounts an instance and owns the page.

#### Implementation

`tap_plugin/vuln_mosaic/panels/cve/__init__.py` defines `VulnMosaicCvePanelType` (slug `vuln-mosaic-cve`, view `vuln_mosaic/panels/cve.html`, css `vuln_mosaic/css/cve.css`), registered in `apps.py` `ready()` on `tap_web.registry.panel_type_registry`. The page forwards its query parameters to the panel request (*observed* 2026-10-19: the page's `hx-get` carries `?vuln_id=…`), and the panel reads the one named by the config key `vuln_id_var` (default `vuln_id`).

Config (`CVE_PANEL_CONFIG_SCHEMA`, every property described, unknown keys refused): `vuln_id_var` (string), `hide_header` (boolean), `queue_misses` (boolean, default true: a request for an id the stores do not hold queues it for the next refresh, which is a write on a read, so it is bounded to 5,000 spool entries and can be turned off), `max_references_per_tag` (integer, default 8), `sections` (array of `header`, `cards`, `cvss`, `cvss_breakdown`, `affected`, `references`, `freshness`: which sections render, the page order fixed whatever the array order; absent means every section but `cvss_breakdown`). An instance is a `panel` node whose `view` is `vuln_mosaic/panels/cve.html` and whose `config` is that object.

The panel calls `get_cve`, `get_kev` and `get_epss` inside the request. The stores are local files, so the request path makes no network call (the module imports no HTTP, socket or subprocess module). Sections, all structured and without generated prose: record state and outside links; CISA KEV (listed, dateAdded, dueDate, ransomware flag, requiredAction as given); EPSS (score, percentile, model version, score date); record (published, updated, CWE); SSVC; CVSS from the CNA and CISA-ADP containers with the vector split into metric chips; affected products with `fixed_versions` only; references grouped by tag; and a dataset table (as of, checked, version, freshness). Colours are the stat-card tokens (red for KEV and critical/high, yellow for medium and stale, grey for zero, low, not listed and unobserved), with the same dark-mode selectors, and a tone is always paired with a word.

States: no id selected; invalid config; a CVE id (record found, rejected, or not fetched, where the id is queued by `get_cve` and the panel shows an unobserved placeholder); a GitHub advisory id (a note and advisory and OSV links, no CVE lookup, no error); anything else (a note, no links). A dataset with no `checked_at` reads *unobserved*, never fresh. Outside links are built only for ids of the owning source, and each form returned 200 on 2026-10-19: `https://www.cve.org/CVERecord?id=<CVE>`, `https://nvd.nist.gov/vuln/detail/<CVE>`, `https://github.com/advisories/<GHSA>`, `https://osv.dev/vulnerability/<id>`, `https://www.first.org/epss/` and `https://www.cisa.gov/known-exploited-vulnerabilities-catalog`. A reference URL from a record is linked only if it is http or https, and all record text is escaped.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-panel-cve-1 | Registered With A Described Config | Implemented | The panel type is on the panel registry under `vuln-mosaic-cve`, and its config schema describes every property and refuses unknown keys. | |
| req-vuln-mosaic-panel-cve-2 | Local Datasets Only | Implemented | Rendering a held CVE shows its KEV entry, EPSS score and record sections, and the panel module imports no network module. | |
| req-vuln-mosaic-panel-cve-3 | Unobserved Is Not Fresh | Implemented | A dataset with no `checked_at` renders as unobserved, a not-fetched record renders a placeholder and is queued, and neither reads as fresh. | |
| req-vuln-mosaic-panel-cve-4 | Foreign Ids Handled | Implemented | A GHSA id renders a note and its own links without any CVE lookup and without an error; an unrecognised id renders a note with no links; links exist only for ids of the owning source. | |
| req-vuln-mosaic-panel-cve-5 | Only Range Ends As Fixes | Implemented | `unaffected_versions` never appear in the output; `fixed_versions` do. | |
| req-vuln-mosaic-panel-cve-6 | Hostile Record Text | Implemented | A `javascript:` reference is not linked and record-supplied markup is escaped. | |
| req-vuln-mosaic-panel-cve-7 | Follows The Page Theme | Implemented | Loose text inherits the page's colour, and surfaces, rules and muted text are tints of it; the four tone colours take their dark values only under `:root[data-theme="dark"]`, with the stat-card values. The stylesheet has no `prefers-color-scheme` rule. | v0.3.0 switched on the OS preference and painted light text on a light page when the OS was dark and the platform page was not (reported by rampart-pg, reproduced in headless Chrome 2026-10-20 by forcing the old rule on, and fixed in v0.4.1). Checked in headless Chrome on a light and a dark page; a real TAP page in a real browser is NOT OBSERVED by this session. |
| req-vuln-mosaic-panel-cve-9 | Sections Are Chosen | Implemented | `sections` selects which sections render; absent keeps today's layout exactly (without `cvss_breakdown`); an unknown name, an empty array or a duplicate is a bad config, not a crash; the order of the array does not change the order on the page. `affected` carries one line above its table: "Versions in these ranges are affected; upgrade to a fixed-in version." | Requested by rampart-pg for a reader-facing page whose top it builds from the grid (relayed from the maintainer, 2026-10-20). |
| req-vuln-mosaic-panel-cve-10 | CVSS In Plain English | Implemented | `cvss_breakdown` shows the primary CVSS metric as a source line ("Scored by CISA-ADP, CVSS 3.1 · 10.0 Critical") and one row per metric (name, value, what it means) for v2, v3.0/3.1 and v4.0 vectors. The meanings are constants in `panels/cve/cvss_text.py`, not fetched or computed. Base metrics have meanings. An unknown metric or value shows its raw code and never blanks or throws; a threat, environmental or temporal metric with a defined value (for example `E:A`) is shown as its raw code, and one published as `X` (not defined) is skipped, while an unrecognised key published as `X` is still shown; a non-numeric stored score reads as unscored; the text is escaped. | The maintainer asked for constants; they are Python dictionaries the template renders, so no script is needed. Wording follows the FIRST specifications, NOT re-read word for word here. |
| req-vuln-mosaic-panel-cve-8 | Queue Bounded And Optional | Implemented | With `queue_misses` false a miss writes nothing; with it true the spool never grows past its bound. | |

### Operator Commands

----
RID: `req-vuln-mosaic-commands`

Status: `Implemented`

Two Django management commands let an operator prime a stack without writing files by hand.

#### Implementation

`manage.py vuln_mosaic_want <consumer> [ids…] [--from-file F]` validates the consumer name (`^[a-z][a-z0-9_]{0,63}$`) and every id, skips malformed ids with a message, and writes `<home>/wanted/<consumer>.json` atomically, replacing that consumer's earlier list and touching no other consumer's file. `manage.py vuln_mosaic_refresh` runs one refresh in the calling process under the writer lock and prints each source's outcome; it exits non-zero whenever the run is not clean (a source failed, left items unfetched or is stale, the grid write failed, an enabled source was not served for want of a grid read, or the statements write did not land whole), or when the lock is held. The command refreshes the local copies only: it reads no grid and writes none (the grid choices live only in a run configuration, `req-vuln-mosaic-enrich-23`, and a grid read needs a reading identity, so a grid-aware run is a run of the `vuln_mosaic:refresh` collector and there is no second entry point for it). A source that works only from this run's grid ids (`csaf_vex`, `ubuntu_cve_tracker`) therefore fetches nothing under the command, and the ones the grid feeds (`cvelist`, `ghsa`, `nvd`) serve the wanted list alone. The command prints one line for each such enabled source saying which and why, and a run with an enabled source that fetched nothing for want of a grid read is not clean: its summary reads `no grid read: <sources> not served`, never `all enabled sources refreshed and fresh` (VM-23). The same holds for a collector run whose configuration has the grid read off, and for one whose grid read failed. The summary also names a statements write that did not land whole (`statements write partial: …` or `failed: …`). Neither makes a network call except the refresh itself.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-commands-1 | Want Writes A Valid File | Implemented | The command writes a file the wanted scan accepts, drops duplicates and malformed ids, replaces its own earlier list, and refuses a bad consumer name or an empty list. | |
| req-vuln-mosaic-commands-2 | Refresh Reports | Implemented | The refresh command prints each outcome and fails when the run is not clean. | |
| req-vuln-mosaic-commands-3 | A Source The Missing Grid Read Cost Is Named | Implemented | With `csaf_vex` or `ubuntu_cve_tracker` enabled, the command names each as having fetched nothing and why, names `cvelist`, `ghsa` and `nvd` as serving the wanted list only, exits non-zero, and its summary is `no grid read: … not served`. With only grid-free sources enabled its output is unchanged. A run records why it read no grid: no reader, the read off, or the read failed. The summary names a statements write that ended partial or failed. | `tests/test_vuln_mosaic_commands.py` |

### Enriching Vulnerability Nodes

----
RID: `req-vuln-mosaic-enrich`

Status: `Implemented`

Scanners and collectors put a vulnerability on the grid with whatever they happen to know about it, and often not its CVSS score, CWE, SSVC decision, KEV listing or EPSS score. This plugin already holds those facts locally, so after the sources refresh it fills the ones a node lacks. The maintainer ruled on 2026-10-21 that writing the enriched data to the grid is allowed; it was on by default until v0.14.x; since the 0.10 release the run configuration states it (`grid_enrich_enabled`, required, no default: `req-vuln-mosaic-enrich-23`). On 2026-11-29 the maintainer added one configured exception: a deployment may name the CVSS sources whose score this plugin replaces, for example a scanner's own score (`Qualys knowledge base`) and the scores this plugin wrote before (`CNA`, `CISA-ADP`), so a CVE record's primary metric supersedes them. On 2026-12-10 the maintainer made the source of our metric configurable too (`cvss_source_precedence`, Q27a) and required the two settings to agree (Q27b): Issue# 61 - vuln-mosaic-tap (VM-2). On 2026-12-16 the maintainer let the precedence rank a configured CSAF VEX publisher, by namespace, so a publisher's full vector reaches the record when the operator chooses it (George via atc2, Q193a): Issue# 98 - vuln-mosaic-tap.

#### Implementation

- **Where:** `enrich.py` decides (Django-free: `facts_for` reads the local datasets, `plan_patch` applies the rules); `collectors/refresh/gridwrite.py` reads the nodes and writes the result. Both run inside the refresh, last, under the writer lock, so a run's own fetches are visible to it.
- **Which nodes:** every node of the run configuration's `grid_vulnerability_types` (the same types the id read uses), read in pages with the fields enrichment may fill and the node's version. A node is never created or deleted.
- **Rules:** a fact the node does not have (`null`; an empty list is an observation) is filled; a fact it has is left alone, whoever wrote it. The CVSS fields (score, vector, version, source) are one group and are written together or not at all; a metric with no vector writes none of them. The one exception is configured: a node whose `cvss_source` is exactly (case-sensitively) one of the run configuration's `cvss_overwrite_sources` has its whole CVSS group replaced by ours whenever any of the four values differ, compared as the grid holds them (`-11`). Ours is the first source in the run configuration's `cvss_source_precedence` that offers a whole metric, whatever its version (`-13`), and must be whole, vector included, as for a fill; with no whole metric of ours the held group stays, and an identical group is not rewritten. An unlisted source, or an empty list, is fill-only as before. The KEV group and the EPSS group are rewritten only when the local dataset is newer than the one the node's values came from (KEV catalog version, EPSS score date); a group is filled only when the node has none of it, a node with part of a group and no stamp is another writer's and is left, and a node stamped newer than the local dataset is never moved back, whatever else it lacks. A KEV write is one observation of one catalog, so any detail that catalog does not carry (a delisting, or a listing without a due date) is cleared if the node holds it. A KEV or EPSS dataset that was never checked or is past its staleness limit contributes nothing, so "not listed" is never read from an old catalog. Withdrawn advisories, rejected records and a CVSS v4-only advisory (no computed score) contribute nothing for the fact they lack.
- **Facts:** from the CVE record: title, description, publication and modification dates, `record_url` (the CVE Services record), CWE ids, SSVC, and the CNA's own ratings (`req-vuln-mosaic-ratings`, carried to the grid write, not patched). CVSS comes from the first of `cvss_source_precedence` that offers a whole metric: `CNA` (the CNA container's newest metric), `CISA-ADP` (the CISA-ADP container's newest), `NVD` (the held NVD object's own `type` Primary metric, newest CVSS version first, read only when the order reaches it, `-12`); each is written with that word as its source. `CSAF:<namespace>` is a configured CSAF VEX publisher's CVSS (`-18` to `-21`, `csaf_cvss.py`): the metric its held VEX document gives, the same one its rating node carries, written with `CSAF:<namespace>` as its source. From KEV and EPSS: the listing and its dates, ransomware use, score, percentile and score date. For a GHSA-only node: the advisory's summary, details, dates, CWE ids and computed v3 score (source `GitHub advisory`).
- **Writing:** GRIFT `updates` only (`req-vuln-mosaic-enrich-24`), submitted through the collector's context, so the patches are the run's results: they are attributed to it and counted in its `results_written`. Fifty patches go in one document, one batch named "vuln_mosaic enrichment" whose `updates` section holds a record per node: the node's `entity_id` and type, the version it was read at (`entity_expected_version`), and only the fields being written. The section's knobs are stated, as GRIFT requires: `on_other_source: overwrite` (the fields a record carries are written; which fields those are is this plugin's fill rule, decided on what was read and guarded by the version) and `on_missing: warn` (a record for a node no longer on the grid is skipped and reported, never created). A document the grid refuses wrote nothing, and its patches are sent again one document each, so one conflict costs one node, named and retried on the next run. *Ran* 2026-12-30 on core 0.10.0-rc.1: a record carrying a version for a node deleted since the read is refused as a version conflict, so with the version always carried a vanished node is refused and named like a changed one; `on_missing: warn` is what a record without a version gets, and the write handles its warning the same way (`GRID_NODE_GONE`). A run has no limit on the nodes it patches unless its run configuration sets `max_nodes_per_run` (`req-vuln-mosaic-enrich-22`): without it the write works through every node, a page read and a document written at a time, until none is left. With it the run stops when that many patches have been written, or after five times that many attempts, so nodes the grid keeps refusing cannot starve the ones after them, and warns `GRID_WRITE_STOPPED_EARLY`. Until v0.14.x the write called `tap_grid.services.write_batch` with `patch_node` operations: those patches joined the run's batch but were not in `results_written`, so a run killed part-way was not known to have written anything (vuln-mosaic-tap#54).
- **Reading:** the node read has no bound of its own (`req-vuln-mosaic-enrich-25`): each type is read a page of 500 at a time, one page in memory, until a page comes back short. It is paged on `(vuln_id, entity_id)`, because several nodes may carry one `vuln_id` (the same id under different dimensions), and a page ending among them must go on with the rest of them. Until v0.14.x it was paged on `vuln_id` alone, which skipped those nodes, and stopped after 1,000,000 nodes with a warning. The read of the held CNA ratings is paged the same way with no bound, and a page's withdrawals are made as it is read, so memory is a page of ratings, not all of them. Either read ends if a full page does not advance past the last one, and says so (`GRID_WRITE_READ_STALLED`, `RATINGS_READ_STALLED`), naming how far it got.
- **List facts:** a list fact (`cwes`, `aliases`) is written like any other: an `updates` record replaces a list whole (*ran* 2026-12-30 on core 0.10.0-rc.1). Until v0.14.x a patch carrying a list was refused by core's PATCH and the plugin deferred list facts; that workaround, its `GRID_LISTS_DEFERRED` warning and its `lists_deferred` count are removed.
- **Failure:** an unreadable type or a refused node is named in the run record. If the write phase itself raises, no configured type can be read, or every node it tried was refused, the run ends not clean ("grid write failed"), though the sources have already refreshed; a grid that cannot patch lists is a warning, not a failure.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-enrich-1 | Facts From Local Datasets | Implemented | For a CVE id the facts come from the held record, the held NVD object (CVSS only, `-12`), KEV and EPSS; for a GHSA id from the held advisory; for a `GO-` id or a distribution advisory id as `req-vuln-mosaic-alias` says; for a `MAL-` id from the held OSV advisory (`req-vuln-mosaic-osv-mal`); nothing held means no facts. | |
| req-vuln-mosaic-enrich-2 | Fill, Never Overwrite | Implemented | A fact the node already has is not written, and the CVSS fields are written whole or not at all; the configured CVSS overwrite (`-8`) is the one exception. An empty `cwes` list does not count as held: it is unobserved, never written, and filled when a source has a CWE (VM-24). | Mutation-checked: breaking the rule fails four tests. |
| req-vuln-mosaic-enrich-3 | Volatile Facts Only Move Forward | Implemented | KEV is rewritten only for a newer catalog version (compared as dotted integers, as the KEV refresh does) and EPSS only for a newer score date, a group is filled only when none of it is held, a node stamped newer is never moved back, a delisting clears the details, and a stale or unchecked KEV or EPSS dataset contributes nothing. A record dataset (cvelist, GHSA, OSV) is not held to that: its facts do not change day to day, so they are written whatever the dataset's age, and a record the upstream has since withdrawn is the case that age can get wrong. | |
| req-vuln-mosaic-enrich-4 | Withdrawn And Rejected Add Nothing | Implemented | A withdrawn advisory and a rejected record produce no facts. | |
| req-vuln-mosaic-enrich-5 | Patch Only, At The Version Read | Implemented | Writes are `updates` records (`-24`) carrying the node's version and only the fields being added; a node with no version, or nothing to add, is not written. | Ran against a real grid with compliance_core v0.8.5: the Log4Shell node gained score, vector, source, KEV, EPSS and URL; a node with its own title and a Vendor score kept both; a second run changed nothing. |
| req-vuln-mosaic-enrich-6 | Failures Named, Bounded | Implemented | A refused patch costs only its node; an unreadable type is named; ids that are not ids are never looked up; the grid is read lazily and refused nodes cannot starve later ones. | |
| req-vuln-mosaic-enrich-7 | Optional, Last, Visible | Implemented | It runs once, after the sources, only when the run configuration's `grid_enabled` and `grid_enrich_enabled` are both true; a write phase that raises or has every node refused makes the run not clean while the sources stay refreshed; the enrichment logic imports neither Django nor tap_grid. | |
| req-vuln-mosaic-enrich-8 | Configured CVSS Overwrite | Implemented | A node whose `cvss_source` exactly equals an entry of `cvss_overwrite_sources` gets our whole CVSS group when any of the four values differ, whatever our metric's version; an identical group, an unlisted source or a near match (case, spacing) is not written. | Ruled 2026-11-29 (Q159b, d). |
| req-vuln-mosaic-enrich-9 | Held Without Ours | Implemented | With no whole metric of ours (no score, or no vector), a listed node's CVSS group is left as it is, never cleared. | Ruled 2026-11-29 (Q159c). |
| req-vuln-mosaic-enrich-10 | The Run Configuration States It | Implemented | `vuln_mosaic:refresh` is configurable (`CONFIG_SCHEMA_VERSION` 6): `sources` is required, whole (`req-vuln-mosaic-run-policy-1`); `grid_enabled`, `grid_vulnerability_types` and `grid_enrich_enabled` are required (`-23`); `cvss_overwrite_sources` is required, a list of unique non-empty strings, `[]` meaning fill-only; `cvss_source_precedence` is required (`-13`); `csaf_vex_max_concurrent_requests` is required, an integer of 1 or more (`req-vuln-mosaic-csaf-vex-10`, `-17`); `max_nodes_per_run` is optional (`-22`); no other setting is accepted. The plugin seeds no run configuration and no schedule. The dataset and mirror settings stay in `settings.json`, which the lookups and panels read too. | Ruled 2026-11-29 (Q159a). |
| req-vuln-mosaic-enrich-11 | Equal As The Grid Holds It | Implemented | A held value is compared with ours as the grid returns it: a number read back as text (`"8.1"`) equals the same float, so an identical listed CVSS group plans no patch and a second run over it writes nothing; text that is not a number differs. The KEV and EPSS groups move only on a strictly newer stamp, so a value's type alone never plans them. | Issue# 62 - vuln-mosaic-tap (VM-4): every listed node with an equal score was counted patched on every refresh. |
| req-vuln-mosaic-enrich-12 | NVD Scores What The Record Does Not | Implemented | Where `cvss_source_precedence` puts NVD after the record's sources (the order before `-13`): for a CVE id whose held record gives no whole CVSS metric (none, or a score without a vector), NVD's own Primary metric from the held NVD store is ours, whole, with `cvss_source` `NVD`, newest CVSS version first; it replaces the record's partial group rather than mixing with it. A whole record metric wins over NVD. NVD's metric without a vector adds nothing, and a record rejected by cvelistV5 or by NVD (`vulnStatus` Rejected) adds no NVD score. The fill and overwrite rules (`-2`, `-8`, `-9`) apply unchanged, so a node whose source is listed gets NVD's group. The read is a pure read of what the NVD source already holds (`req-vuln-mosaic-nvd`, off by default); NVD's metric field names are *documented*, not yet observed. | Issue# 60 - vuln-mosaic-tap (VM-1): the NVD store was written and never read back. |
| req-vuln-mosaic-enrich-13 | The Configured Order Picks The Score | Implemented | `cvss_source_precedence` is an ordered, non-empty list of unique entries from `CNA`, `CISA-ADP`, `NVD` and `CSAF:<namespace>` (`-18`). Ours is the first entry that offers a whole metric (score in range and a vector); a partial metric never shadows a whole one below it; an entry left out is never used; NVD is read only when the order reaches it; a record cvelistV5 rejected adds no score from any source; any other entry is refused, never skipped. With the order `NVD` over `CISA-ADP` and `CISA-ADP` overwritable, a node holding the ADP group gets NVD's. | George, Q27a (2026-12-10). Issue# 61 - vuln-mosaic-tap (VM-2, D2): the order was fixed in code. `tests/test_vuln_mosaic_ratings_precedence.py::TestPrecedence` |
| req-vuln-mosaic-enrich-14 | Precedence Agrees With Overwrite | Implemented | A configuration that ranks X over Y while Y is not in `cvss_overwrite_sources` is refused, naming every such pair: a run raises before any source or grid work, with the sentence as its summary and a `PRECEDENCE_DISAGREES_WITH_OVERWRITE` error, and `self_test` reports it misconfigured. | George, Q27b (a, 2026-12-10). The issue's 2026-12-09 amendment: a ranked source silently did not apply. Checked at run start, not at save: the schema cannot express the pair. `::TestPrecedenceAgreesWithOverwrite` |
| req-vuln-mosaic-enrich-16 | Datasets Read Once Per Run | Implemented | One enrich run reads the operator settings and the KEV catalog once, and the EPSS scores once per page of nodes it reads, holding only that page's scores (each page replaces the last), never once per node. Every node's facts are what an uncached lookup gives. Outside a run (the panel, the commands), each lookup still reads for itself. | vuln-mosaic-tap#92 (VM-8). Before this, each node re-streamed the 425,631-row EPSS file, re-parsed KEV and loaded the settings three times: 38.1 s for 300 unchanged nodes on a stack, 0.73 s after. `lookup.run_cache`; `::test_one_enrich_run_reads_epss_kev_and_settings_once_not_per_node` |
| req-vuln-mosaic-enrich-17 | Version 2 Is Refused Until The Width Is Declared | Implemented | The 2->3 migration step raises, naming `csaf_vex_max_concurrent_requests`, so a version 2 configuration is invalid (the run ends `misconfigured`, the editor shows it invalid) until an operator declares the width and saves it at version 3. It is required even when `csaf_vex` is off; nothing defaults it, and the schema sets no ceiling. | George via atc2, Q59, 2026-12-12; explicit over silent (Q85c). `::test_a_version_2_configuration_is_refused_until_the_width_is_declared` |
| req-vuln-mosaic-enrich-18 | A CSAF Publisher May Be Ranked | Implemented | `cvss_source_precedence` and `cvss_overwrite_sources` may name a configured CSAF VEX publisher as `CSAF:<namespace>`, the publisher namespace its provider metadata states, which is also the identity its rating node is keyed by (`csaf:<namespace>:<CVE>`). Ranked, its metric is the CVSS its held published document gives for the CVE, newest version first (`cvss_v3`, else `cvss_v2`, as the rating node takes it), whole (a score in range and a vector, `-2`), written with `cvss_source` `CSAF:<namespace>`. Of two feeds of one publisher, the first in settings order whose document gives a metric is the publisher's, as for the rating node. The fill and overwrite rules (`-2`, `-8`, `-9`) and the precedence rules (`-13`, `-14`) apply unchanged, so a filled slot is replaced only when its source is listed. Read only when the order reaches it; a record cvelistV5 rejected adds no publisher score. A document absent, unreadable, or giving no metric offers none, and the order moves on. The rating node is written exactly as before, ranked or not. Not ranked, nothing changes: an existing configuration behaves as before. | George via atc2, Q193a (2026-12-16). Issue# 98 - vuln-mosaic-tap. CSAF 2.0 has no `cvss_v4`, and a document that is not CSAF 2.0 is refused (`req-vuln-mosaic-csaf-vex-3`), so no publisher metric is v4 today. `tests/test_vuln_mosaic_csaf_cvss.py::TestRanked` |
| req-vuln-mosaic-enrich-19 | A Ranked Publisher With No Feed Is Refused | Implemented | A precedence that ranks `CSAF:<namespace>` while the `csaf_vex` source is not enabled is refused at run start, before any source or grid work, with a `CVSS_SOURCE_NOT_CONFIGURED` error and the sentence as the summary. Which publisher a feed is becomes known only once its provider metadata has been read, so the namespace is checked when the grid write starts, after this run's sources: one that no enabled feed's publisher has fails `grid:enrich` with `cvss_source_not_configured` and a `CVSS_SOURCE_NOT_CONFIGURED` error naming the feeds read and those never read, and the write raises before any node is read, so nothing is written under it. `self_test` reports either misconfigured, and the namespace unverified while a feed has never been read. | Explicit over silent (Q85c). `::TestRefused` |
| req-vuln-mosaic-enrich-20 | No New Configuration Version | Implemented | The precedence's items are a pattern (exactly `CNA`, `CISA-ADP`, `NVD`, or `CSAF:` and a namespace with no whitespace, a trailing newline included), not an enum, because core's form-safe subset has no `anyOf`. The configuration stayed at version 3 for this: every version 3 configuration is valid under it and behaves as before, and it adds no field that needs declaring, so no migration step is owed. Any other entry is still refused at save. | `::test_the_schema_accepts_a_publisher_and_still_refuses_anything_else` |
| req-vuln-mosaic-enrich-21 | The Issue Scenario | Implemented | A CVE (CVE-2099-0008) whose CNA container has no metric, with no CISA-ADP container and an NVD record "Received" with no metric, and a CSAF feed (publisher "Example Linux") whose document gives `cvss_v3` 5.5 `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`: with the precedence `CNA`, `CISA-ADP`, `NVD` the record's CVSS stays empty, as before; with `CSAF:<namespace>` ranked last, the empty record gets score 5.5, that vector, version `3.1` and source `CSAF:<namespace>`, and the rating node is written the same both ways. | Issue# 98 - vuln-mosaic-tap. `::test_the_issue_scenario_cve_2099_0008` |
| req-vuln-mosaic-enrich-22 | No Limit Unless The Run Configuration Sets One | Implemented | The run configuration (version 4) takes an optional `max_nodes_per_run`, an integer of 1 or more with no maximum and no default. A configuration without it has no limit: the grid write patches every node that lacks a fact the datasets hold, and applies no attempt bound. With it the write stops at that many patched nodes (or five times that many attempts) and warns, naming the run configuration. A version 3 configuration carries forward unchanged, meaning no limit. `settings.json` no longer takes `grid.enrich.max_nodes_per_run`: a file with a `grid` block is refused by name, pointing at the run configuration, never ignored (`-23`). The read bounds this row once warned about are gone (`-25`). | Field report VM-13; George via atc2, 2026-12-30 ("no limit unless set"; refused by name per explicit over silent, Q85c). `::test_a_run_configuration_without_a_limit_patches_every_node`, `::test_the_per_run_bound_leaves_the_rest_for_the_next_run`, `::test_the_limit_is_optional_and_a_version_3_configuration_carries_forward`, `::test_a_grid_block_in_the_settings_file_is_refused_by_name`, `::test_refused_nodes_do_not_starve_the_ones_after_them` |
| req-vuln-mosaic-enrich-23 | The Run Configuration States What A Run Does With The Grid | Implemented | The run configuration (version 5) requires `grid_enabled` (whether a run reads vulnerability ids from the grid), `grid_vulnerability_types` (the entity-type slugs, unique, with no maximum count) and `grid_enrich_enabled` (whether it writes). None has a default: they were `grid.enabled`, `grid.vulnerability_types` and `grid.enrich.enabled` in `settings.json`, where leaving them out meant on. A version 4 configuration is refused until an operator states all three and saves it at 5. A `grid` block in `settings.json`, whatever it holds, is refused by name, pointing at the three fields. A run refuses, before any source or grid work, a configuration with `grid_enrich_enabled` true and `grid_enabled` false (which silently wrote nothing before) and one with `grid_enabled` true and no type (`GRID_CHOICES_DISAGREE`); the self-test reports the same. Settings read from the file alone carry no grid choice, and grid work asked of them is refused: the management command does none. | Ruled 2026-12-30 (George via atc2: the three settings move as required fields; atc2: refuse both contradictions, drop the old schema's maximum of 8 types). `::test_the_three_grid_choices_are_required_and_nothing_defaults_them`, `::test_a_grid_block_in_the_settings_file_is_refused_by_name`, `::test_grid_work_asked_of_settings_from_no_run_is_refused`, `::test_a_contradictory_grid_configuration_is_refused_before_any_work` |
| req-vuln-mosaic-enrich-24 | Patches Are GRIFT Updates, The Run's Results | Implemented | The grid write submits its field patches through the collector's context as GRIFT documents whose one batch carries an `updates` section, `on_missing: warn` and `on_other_source: overwrite`, a record per node with its `entity_id`, type, `entity_expected_version` and only the fields written; nothing is in `nodes`, `edges` or a removal list. The run's `results_written` rises by the nodes patched. A list fact lands whole. A node changed or deleted since the read is refused alone and named, the rest of its document lands on the retry, and a deleted node is never created. No call to `tap_grid.services.write_batch` or `patch_node` remains. | vuln-mosaic-tap#54. Ran on a real grid, core 0.10.0-rc.1 (2026-12-30): `test_vuln_mosaic_grid_updates.py`. Also `::test_the_patches_are_one_grift_updates_document_that_never_creates`, `::test_a_node_gone_since_the_read_is_named_and_the_rest_of_its_document_lands`. Knobs ruled by atc2, 2026-12-30. |
| req-vuln-mosaic-enrich-25 | Every Node Is Read, With No Bound | Implemented | The node read and the read of the held CNA ratings have no bound of their own: each goes on, a page in memory at a time, until a page comes back short. The node read is paged on `(vuln_id, entity_id)`, so nodes sharing one `vuln_id` across a page boundary are all read. A full page whose last key does not advance ends its read, so a read that is not ordered as asked cannot repeat for ever, and the stop is named with its count (`GRID_WRITE_READ_STALLED`, `RATINGS_READ_STALLED`): the nodes or ratings after it were not read, a rating not read is not withdrawn, and the run is never reported as whole. | Ruled 2026-12-30 (George's "paginate, don't refuse"; atc2: page on both keys). `::test_the_node_read_has_no_bound_and_ends_at_a_short_page`, `::test_nodes_sharing_one_id_across_a_page_boundary_are_all_read`, `::test_a_read_that_does_not_advance_ends_and_is_named`, `::test_a_held_ratings_read_that_does_not_advance_ends_and_is_named`, `::test_the_held_ratings_are_read_a_page_at_a_time_with_no_bound`, `::test_every_node_is_read_across_pages_on_a_real_grid` |
| req-vuln-mosaic-enrich-15 | Version 1 Is Refused Until Declared | Implemented | The 1->2 migration step raises, naming `cvss_source_precedence`, so a version 1 configuration is invalid (the run ends `misconfigured`, the editor shows it invalid) until an operator declares the order and saves it at version 2; nothing defaults it. | George, Q27a; explicit over silent (Q85c). `::test_a_version_1_configuration_is_refused_until_precedence_is_declared` |

### Ids That Alias CVEs

----
RID: `req-vuln-mosaic-alias`

Status: `Implemented`

A scanner often keys a vulnerability node by an id that is not a CVE id: a GitHub advisory (`GHSA-…`), a Go vulnerability database id (`GO-YYYY-N`), or a distribution's advisory (`ALAS2-2026-3122`). KEV and EPSS are keyed by CVE id only, so such a node had neither, and a Go or Amazon Linux advisory id was refused as "not an id" and got nothing at all. Each of these ids names one or more CVEs in a dataset this plugin already holds. This requirement resolves the id to those CVEs, writes them as the node's `aliases`, and reads KEV and EPSS through them. Nothing new is fetched.

#### Implementation

- **Where:** `enrich.py` (`facts_for`, `_alias_facts`, `alias_cves`, `_grown_aliases`), `advisory_index.py`, `ids.py` (`GO_ID_PATTERN`, `ALAS_ID_PATTERN`, `validate_grid_id`), `lookup.get_osv`; the grid write (`collectors/refresh/gridwrite.py`) calls them for every node of the configured types.
- **Where the CVEs come from:** a GHSA id: the held advisory's `aliases`. A `GO-` id: the member `<id>.json` of a held OSV zip (in practice `osv/Go`, which the operator opts in to like any ecosystem); its `aliases`. An `ALAS…` id: the held CSAF VEX documents (`req-vuln-mosaic-csaf-vex`), each of which names, in a fixed statement's remediation, the advisory that shipped the fix; the CVEs of every held document that names the advisory. That last answer is only as complete as the documents held, and those are fetched for the CVEs the grid holds: an advisory none of whose CVEs is on the grid as its own node is not resolved. Resolving an advisory id directly from the publisher is not built (vuln-mosaic-tap#74).
- **`aliases`:** every alias the record lists, in its order (for an advisory id, its CVE ids sorted). The field only grows. A node with no list takes ours; a node with a list keeps every id it has, in its order, and gains the ids of ours it lacks, so a CVE assigned after the advisory was first read arrives, and an alias another producer wrote is never removed (the maintainer's "maximize information" rule; approved for this field on 2026-12-30). A held value that is not a list of strings is left alone. The `aliases` of a CVE-keyed node are not touched by this requirement.
- **KEV and EPSS through aliases:** each CVE alias is looked up under the rules a CVE node's own are (`req-vuln-mosaic-enrich-3`): a dataset never read, never checked or past its limit says nothing. With several CVE aliases the node's one KEV group and one EPSS group are chosen by rule. KEV: the node is listed when any alias is, and carries the details (`kev_added`, due date, required action, ransomware use) of the alias listed earliest, the lower CVE id breaking a tie; it is not listed only when a fresh catalog lists none of them. EPSS: the group (score, percentile, date) of the highest-scoring alias, the lower CVE id breaking a tie. The node has no field for which alias a group came from (the KEV and EPSS fields belong to `compliance_core` and have no room for one), so this rule is the record of it; the node's `aliases` name the candidates. A node with no CVE alias gets neither group, and `kev` is never written false by default. Both groups then move forward on later runs as any node's do.
- **Nothing else is inherited:** an alias CVE's title, description, CVSS, CWEs and SSVC are claims about that CVE, not about the advisory, and are not copied. A GHSA node keeps the advisory's own; a `GO-` node gets the Go record's summary, details, dates and `record_url` `https://pkg.go.dev/vuln/<id>`, and `cwes` only when the record lists some (`CWE-506` stays the mapping for `MAL-` ids alone, `req-vuln-mosaic-osv-mal-3`); an advisory-keyed node gets `aliases`, KEV and EPSS only.
- **Which ids:** only the families seen on a grid and resolvable from held data. `GO_ID_PATTERN` is `GO-`, a four-digit year, a dash, one to nine digits. `ALAS_ID_PATTERN` takes Amazon's forms (`ALAS-2021-1553`, `ALAS2-2026-3122`, `ALAS2023-2024-649`, extras such as `ALAS2KERNEL-5.10-2026-123`): `ALAS`, up to 32 capitals, digits or dots, up to three more such parts, a four-digit year and a number of up to six digits, 80 characters at most. The lengths are those of the id's own format, as the CVE and MAL patterns bound theirs. Other distributions' advisory ids (RHSA, USN, DSA, ELSA) stay refused: no held source resolves them. `validate_grid_id` is what the grid read and the grid write accept; `validate_vuln_id`, which the wanted files, the spool and the `want` command use, is unchanged, because nothing is fetched per id for either new family and neither joins a wanted table.
- **Cost:** the CVE aliases of a page of nodes are primed with the page, so their EPSS scores are read in that page's one pass of the scores file (`req-vuln-mosaic-enrich` VM-8). Inside a run each held OSV zip is opened once and each OSV id looked up once. The advisory index is built once per run, on the first advisory id, by parsing every held CSAF document of the configured feeds; a run with no advisory-keyed node never builds it.
- **Unresolved ids:** a `GO-` id in no held zip (or withdrawn) and an advisory id no held document names write nothing; the run counts them (`unresolved` in the run's enrichment counts, `grid_write.ids_unresolved`) and warns once (`GRID_IDS_UNRESOLVED`), naming at most twenty and the number of the rest, as the id read does for refused values. It is a warning, not a run problem: the dataset that would resolve them may be one the install does not hold. A held CSAF document that cannot be parsed while the index is built costs only the advisories it alone names and is warned once (`ADVISORY_DOCUMENTS_UNREAD`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-alias-1 | Aliases Are Written And Only Grow | Implemented | A GHSA, `GO-` or `ALAS…` node gets the aliases the held data gives it. A node with no `aliases` (or an empty list) takes them; a node with a list keeps every id already there, in order, and gains the ones it lacks; nothing is removed; a value that is not a list of strings is left alone; a second run writes nothing. | `test_vuln_mosaic_alias.py`: `test_aliases_only_grow`, `test_a_second_run_writes_nothing_and_held_values_are_left_alone`, `test_the_grid_write_fills_all_three_families_in_one_run` |
| req-vuln-mosaic-alias-2 | KEV And EPSS Through The CVE Aliases | Implemented | KEV: listed when any CVE alias is, with the details of the alias listed earliest; not listed only when a fresh catalog lists none. EPSS: the highest-scoring alias's score, percentile and date. A stale or unread dataset adds nothing; a node with no CVE alias gets neither group; no title, CVSS or CWE is taken from an alias CVE; values the node holds move only for a newer catalog or score date. | `test_several_aliases_any_listed_earliest_details_and_the_highest_score`, `test_not_listed_needs_a_fresh_catalog_that_lists_none_of_them`, `test_a_stale_kev_or_epss_adds_nothing_through_an_alias`, `test_no_cve_alias_means_no_kev_or_epss_and_nothing_else_is_inherited`, `test_held_kev_and_epss_on_the_node_move_only_for_a_newer_dataset` |
| req-vuln-mosaic-alias-3 | Go Vulnerability Database Ids | Implemented | `get_osv` reads a `GO-YYYY-N` id from the held OSV zips as it reads a `MAL-` id (`malware` false). The node gets the record's title, description, dates, `record_url` `https://pkg.go.dev/vuln/<id>`, its own CWEs if it lists any (never `CWE-506`), its aliases, and KEV and EPSS through them. One run opens each held zip once and looks an id up once. | `test_a_go_node_gets_the_record_its_aliases_and_kev_and_epss`, `test_a_go_record_keeps_its_own_cwe_and_a_malware_record_keeps_ours`, `test_one_run_opens_each_held_zip_once_and_looks_an_id_up_once`, `test_an_osv_lookup_takes_a_go_id_and_nothing_else_new` |
| req-vuln-mosaic-alias-4 | Advisory Ids From Held CSAF Documents, And Which Ids Are Taken | Implemented | An `ALAS…` id resolves to the sorted CVE ids of the held, published CSAF documents whose fixed statements name it; with `csaf_vex` off nothing is read. An unreadable document costs only its own advisories. The grid read and write take CVE, GHSA, MAL, GO and ALAS ids and refuse every other value by name; GO and ALAS ids join no wanted table and are refused by `validate_vuln_id`. | `test_an_advisory_id_resolves_to_the_cves_of_the_held_documents_that_name_it`, `test_an_advisory_covering_several_held_cves_lists_them_sorted`, `test_an_unreadable_held_document_costs_only_its_own_advisories`, `test_the_observed_families_are_ids_the_grid_read_takes`, `test_anything_else_is_still_refused`, `test_the_new_ids_are_read_from_the_grid_and_join_no_wanted_table` |
| req-vuln-mosaic-alias-5 | Unresolved Ids Are Counted And Named Once | Implemented | A `GO-` id no held zip has (or a withdrawn one) and an advisory id no held document names write nothing to their nodes; the run counts them and warns once, naming at most twenty and the number of the rest; the run is not failed by it. | `test_unresolved_ids_are_counted_and_named_once_and_their_nodes_left_alone`, `test_a_go_id_not_held_or_withdrawn_is_unresolved_and_adds_nothing`, `test_an_advisory_id_nothing_held_names_is_unresolved` |

### Issuer Ratings

----
RID: `req-vuln-mosaic-ratings`

Status: `Implemented`

A CNA often rates the CVE it assigned on its own scale ("Moderate" under its security policy) and publishes no CVSS, as a metric of format "other" in the CNA container. Up to v0.11.x enrichment read "other" metrics only when their type was SSVC, so the vendor's own rating was dropped without a note, and the record showed only a third party's CVSS (Issue# 61 - vuln-mosaic-tap, VM-2, D1). The maintainer ruled on 2026-12-10 that a rating lives on compliance_core's per-(issuer, CVE) rating node (Q26a, option b; `req-compliance-core-vulnerability-rating`, compliance_core 0.9.5) and that this plugin may create and retire the nodes it is the source for, and nothing else (Q26b).

#### Implementation

- **Parse** (`records.py`, `CnaRating`): every non-SSVC "other" metric of the CNA container that carries a word, in the two published shapes: `content.text` (`{"type": <policy URL>, "content": {"text": "Moderate"}}`) and `content.other` (`{"type": "unknown", "content": {"other": "<rating>"}}`). The word and the metric's `type` (the scale) are kept verbatim, never normalised; the issuer is the CNA's `shortName` (its `orgId` when it gives none). A CNA with no `orgId` gives no rating: there is no stable key for it.
- **Build** (`ratings.py`): one shared builder for every source that carries an issuer's rating, the CNA's and a CSAF publisher's (`req-vuln-mosaic-csaf-vex`), so both write one shape. `source` is `vuln_mosaic`; `source_key` names the issuer's container and the CVE, `cna:<orgId>:<CVE>#<scale>` here: one node per scale, so a CNA rating one CVE on two scales keeps both, and a changed word on the same scale re-rates the same node. Two different words on one scale for one CVE keep the first, and the run names the one it did not keep. Every field is sent, because a GRIFT node under an existing key replaces the row (Issue# 1071 - tap). `RATES_COMPLIANCE_VULNERABILITY` names the vulnerability by its natural key, `vuln_id`, so it lands only on a vulnerability the grid already holds; no vulnerability node is created. The issuer's values are written whole: compliance_core stores them unbounded (George, Q91); only the node's reviewer label, which is ours, is cut to 255 characters.
- **Gather** (`collectors/refresh/gridwrite.py`): for each node of type `compliance_core__compliance_vulnerability` the grid write reads, whose record was read this run, the CNA's ratings are gathered as GRIFT objects on `EnrichResult.grift_nodes` / `grift_edges`, one per key. Afterwards this plugin's current `cna:` ratings on the grid are read, and each whose CVE was read this run but no longer carries it is re-sent `withdrawn`, keeping its held words. If the held ratings cannot be read, nothing is withdrawn. Another producer's keys (`alas:`) are never touched here.
- **Dependency:** compliance_core is declared in `depends_on` (atc2, 2026-12-10), at `>= 0.9.9` since the statement's `binary_packages` (`req-vuln-mosaic-csaf-vex-11`); 0.9.5 was the first release with the rating node. It is not skipped when absent: a grid on an older compliance_core fails at boot rather than silently getting no ratings (explicit over silent, Q85c). It is written by slug through GRIFT and never imported.
- **Land** (`collectors/refresh/collector.py`): the collector submits what is left to send as one document per source (the CNA ratings, each tracker, each CSAF publisher, the retired `alas` source's withdrawals; a CSAF claim's key names its publisher, and two feeds of one publisher state a claim once, so the publisher is what its claims are told apart by), each one batch ("vuln_mosaic statements") through `ctx.submit_grift(..., on_rejection="return")`, under scope `grid:statements`. Nothing left to send submits nothing. A write phase that failed outright marks the scope `not_attempted`. Counts: `ratings_current`, `ratings_withdrawn`, `vex_current`, `vex_withdrawn` (what was sent), `ratings_unchanged`, `vex_unchanged` (what was not).
- **Unchanged claims are not sent** (`vex_delta.py`, VM-22). A claim is one statement or rating node, the edges that leave it and the package streams they point at. It is unchanged when the grid holds a current node under its `source_key` with every owned field equal *and* every edge the claim carries is on the grid. The edges are part of the test: a vulnerability deleted and created again takes the edge with it, and a statement skipped on its fields alone would stay unlinked. The edges are read only for the claims whose fields are equal, one edge type at a time, a window of 500 keys per read (the page the claims are read with); a traversal takes no `ORDER BY` or `LIMIT` in Gryphon (`WORKAROUND(unified-systems-com/tap#298)`), so each read asks for the range of keys its window spans. A range also returns this producer's other current claims whose keys fall inside it: the window caps how many keys one read is asked about, not how many rows it returns, which are at most this producer's current claims of the kind. Edges are counted per type, not matched to their targets: a claim's key names its CVE and its stream, so a claim under one key always points at the same things. Edges that cannot be read skip nothing: every claim is sent and a `CLAIM_LINKS_UNREAD` warning says so. A withdrawal is always sent. *Ran* 2026-12-31 on core 0.10.0-rc.1: an identical document imported twice leaves every node at version 1 with the same row and edge counts, while core counts every node and edge of the second import as upserted, so a re-send changes nothing and still costs the import.
- **A refusal costs one CVE** (VM-22). A document the grid refuses wrote nothing. When the refusal names records (an error whose path is under the batch's `nodes` or `edges`, or that carries an entity's id), a bad claim is somewhere inside, so the document is sent again as two, half its CVEs each, until the refused document holds one CVE's claims: those are named with the grid's reason in a `STATEMENTS_CLAIMS_REFUSED` warning and everything else lands. A CVE's statements, ratings and edges always travel together, a withdrawal with the claim that replaces it (its CVE is read from its key). The halving has no size to configure and no retry of a refused document as it was. When some claims were refused the scope ends `partial` (`statements_refused`); when nothing landed it ends `failed` with the `STATEMENTS_BATCH_REJECTED` error. The sources and patches stand either way. When the refusal names no record (the header, the schema, a floor the whole document fails), a smaller document would be refused the same way: nothing is split, every claim of that document counts refused, and a `STATEMENTS_DOCUMENT_REFUSED` warning carries the grid's reason.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-ratings-1 | The CNA's Word, Verbatim | Implemented | Both published shapes give a rating with the word and the scale as written; SSVC, a word-less metric and a CVSS block give none; no `orgId` or no CNA container gives none; the facts carry the ratings beside the record's lookup state. | `tests/test_vuln_mosaic_ratings_precedence.py::TestTheCnaRating` |
| req-vuln-mosaic-ratings-2 | A Node And An Edge For A Held Vulnerability | Implemented | A rated CVE whose compliance_core vulnerability node the write reads gets one rating node (`source` `vuln_mosaic`, key `cna:<orgId>:<CVE>#<scale>`, `state` current) and one `RATES` edge by `vuln_id`; two scales give two nodes, and a second word on one scale is named, not written; another vulnerability type gets none; an 8 KB rating, a 4 KB issuer and a 4 KB scale are written whole, and only the label is cut to 255. | `::TestTheGridWrite` |
| req-vuln-mosaic-ratings-3 | Withdrawn When No Longer Published | Implemented | A held current CNA rating whose CVE was read this run and no longer carries it is re-sent `withdrawn` with its held words; one still published stays current (sent again only when it differs or has lost its edge, `-7`); an unread CVE's rating and another producer's key are left; an unreadable held list withdraws nothing. | `::TestWithdrawal` |
| req-vuln-mosaic-ratings-4 | One Shape For Every Issuer | Implemented | The shared builder carries an issuer's own CVSS group on its rating, for the issuers that publish one. | `::TestOneSharedShape` |
| req-vuln-mosaic-ratings-5 | A Document Per Source, Its Own Scope | Implemented | Each source's claims land as one submitted document with `on_rejection="return"`, two sources as two, and the CSAF claims one per publisher; nothing left to send submits nothing and the scope is `complete`; when the grid refuses everything `grid:statements` fails while `grid:enrich` stays `complete`. | `::TestTheCollectorSubmitsOnce`, `tests/test_vuln_mosaic_statements_delta.py::test_two_sources_go_as_two_documents`, `::test_csaf_claims_go_a_document_per_publisher`, `::test_when_the_grid_refuses_everything_the_scope_fails` |
| req-vuln-mosaic-ratings-6 | It Lands On A Real Grid | Implemented | Through `grift_import`, with compliance_core 0.9.5 installed: the rating lands with its edge to the held vulnerability, a re-rating and a withdrawal update the one node under its key. | Runs in the plugin's own `ci` record, which installs compliance_core at its declared floor (0.9.9). `::test_the_batch_lands_on_a_real_grid_and_a_rerun_keeps_one_node` |
| req-vuln-mosaic-ratings-7 | An Unchanged Claim Is Not Sent | Implemented | A statement or rating the grid holds current under its key, with every owned field equal and as many edges of each type as it carries present, is counted unchanged and not sent: a second run with nothing changed submits no document. One changed claim is sent alone with its edges and stream, beside the withdrawal of the claim it replaces. A claim whose edge is gone is sent again, which restores the edge. Edges that cannot be read skip nothing. A number or a list read back as text is not a change, and neither is a time read back as the instant the grid holds: a statement's times are compared as instants, however each is spelt. A withdrawal re-sends a time as text. | `tests/test_vuln_mosaic_statements_delta.py::test_a_second_run_with_nothing_changed_sends_nothing`, `::test_a_changed_claim_is_sent_alone_with_its_edges_and_stream`, `::test_a_statement_that_lost_its_edge_is_sent_again_and_relinked`, `::test_a_cna_rating_held_with_its_edge_is_unchanged_and_one_without_is_sent`, `::test_a_claim_with_fewer_edges_of_a_type_than_it_carries_is_sent`, `::test_edges_that_cannot_be_read_skip_nothing`, `::test_a_number_or_a_list_read_back_as_text_is_not_a_change`, `::test_a_second_run_sends_no_csaf_claim_that_carries_times`, `::test_a_time_is_compared_as_an_instant_however_it_is_spelt`, `::test_a_csaf_claim_the_document_takes_back_is_withdrawn_on_the_grid` |
| req-vuln-mosaic-ratings-8 | One Refused Claim Does Not Lose The Rest | Implemented | A refused document is sent again in halves, split between CVEs, until the refused one holds a single CVE's claims; those are named once with the grid's reason, every other claim lands, and `grid:statements` ends `partial`. A refusal that names no record is not split: one submission, and the document's claims count refused with the grid's reason. | `tests/test_vuln_mosaic_statements_delta.py::test_one_refused_claim_is_named_and_every_other_claim_lands`, `::test_a_refusal_that_names_no_record_is_not_split`, `::test_a_withdrawal_travels_with_the_claim_that_replaces_it` |

### Source Links For Installed Packages

----
RID: `req-vuln-mosaic-source-links`

Status: `Implemented`

A vendor's fixed statement is about a source package on one release and repository, and names the binary packages built from it (`req-vuln-mosaic-csaf-vex-11`). A scanner reports the binary it found installed. A reader that groups findings by source package, to meet a statement, has needed computing_core's `DERIVES_FROM_SOURCE_PACKAGE__computing_core` edge from the installed package, which only an SBOM reader wrote. The maintainer ruled on 2026-12-31 (Q482a, Q483, Q484, via atc2) that this plugin writes that edge from what the statements say, as an opt-in stage, in this plugin only.

#### Implementation

- **Opt-in** (`collectors/refresh/collector.py`): `grid_package_matching_enabled` in the run configuration. It is the one optional grid choice: a configuration that does not state it has it off, and adding it raised no configuration version (George, Q484, via atc2, 2026-12-31). It needs `grid_enabled`, `grid_enrich_enabled` and the `csaf_vex` source. On, the run declares scope `grid:source_links`, before `grid:malicious_packages` and `grid:statements`.
- **What names a binary** (`source_links.py`, `named_sources`): this run's planned CSAF statements that are `current` and `fixed`. A statement's release, repository and source package are read from its key, its binaries from `binary_packages`. The result maps (ecosystem `rpm`, release, repository, binary name) to the source names that claim it.
- **Reads** (`read_packages`, `read_releases`, `read_linked`): every `computing_core__package` of the ecosystem, paged by entity id 500 at a time, keeping only the named ones; then, for those, the hosts that install them (`INSTALLS_PACKAGE__computing_core`), those hosts' operating systems (`RUNS_OPERATING_SYSTEM__computing_core`) and the packages that already have a source edge. The three traversals are each asked for a batch of 500 ids by name (`IN [...]`), never a range between two ids, since the named packages are few among many and a traversal takes no `ORDER BY` or `LIMIT` (Issue# 298 - tap).
- **The release** (`RELEASE_TOKENS`): an operating system's `(os_id, version_id)` maps to the release token the statements use: `amzn 2018.03` to `amzn1`, `amzn 2` to `amzn2`, `amzn 2023` to `amzn2023`. The list is open; a row is added with the statement writer's spelling as its evidence. A host gives a token only when every operating system it runs is listed and they agree on one.
- **The repository** (`repository_of`): the package purl's `repository_id`, else `core`, the rule the statements' streams and their readers use.
- **Fail closed** (`plan`): a link is written only when the package has no `DERIVES_FROM_SOURCE_PACKAGE` edge, whoever wrote one; at least one host that installs it gives a release token; a statement on one of those releases and on the package's repository names it; and every such statement names the same source. Two names write nothing and the package is named in a warning.
- **What is written**: the `computing_core__source_package` node (ecosystem, the package's distro, the source name, the binary's own version, as computing_core's SBOM reader writes it) and the edge from the package, named by its key. They land as their own document (`source_links`) through the collector's submit, a source node with its edges in one group.
- **Not taken back.** A link stays when a publisher later stops naming the binary. Removing one is by hand.
- **Unread means unknown.** With no CSAF plan this run, or a grid read that fails, no link is written, the scope ends `failed` with reason `source_links_not_planned`, and everything else lands.
- **Dependency:** computing_core `>= 0.16.0`, the first release whose source package is keyed by ecosystem, distro, name and version. The plugin's declared floor on this line is already higher (`tap-plugin.toml`), so the stage moves no dependency here.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-source-links-1 | Only A Current Fixed CSAF Statement Names A Binary | Implemented | `named_sources` maps each name in a current fixed CSAF statement's `binary_packages` to the statement's source package, on the statement's release and repository. A list read back as JSON text gives the same. A statement that is not fixed, is withdrawn, names no binary, or is not a CSAF statement names nothing. | `tests/test_vuln_mosaic_source_links.py::TestNamedSources` |
| req-vuln-mosaic-source-links-2 | A Named Installed Package Gets Its Source Node And Edge | Implemented | For an installed package a statement names on a release its host runs, the stage builds one source package node per (ecosystem, distro, source name, version) and one edge per package, named by the package's key. On a real grid the edge lands, the package read pages past one page, a traversal read returns rows for the named packages only, and the grid write hands the links to the collector as document `source_links` with counts `source_links.candidates`, `.links`, `.sources`. A source node and its edges are one group. | `::TestPlan`, `::test_an_installed_binary_a_statement_names_is_linked_to_its_source_on_the_grid`, `::test_the_package_read_pages_through_more_packages_than_a_page_holds`, `::test_a_traversal_read_asks_for_the_named_packages_only`, `::test_the_grid_write_hands_the_links_to_the_collector_as_their_own_document` |
| req-vuln-mosaic-source-links-3 | Nothing Is Written On A Guess | Implemented | No link is written for a package that already has a source edge (a second run writes nothing), that no host places on a listed release (an unlisted release, no operating system, two releases, no host), that is named only on another release or repository, or that two source names claim; each is counted (`already_linked`, `no_release`, `not_named_on_release`, `ambiguous`) and an ambiguous package is named. A grid that cannot be read, or a run with no CSAF plan, writes no link and says so. | `::TestPlan`, `::test_a_second_run_finds_the_links_and_writes_nothing`, `::test_nothing_is_written_on_a_guess`, `::test_no_csaf_plan_or_no_grid_read_writes_no_link_and_says_so`, `::test_a_grid_that_cannot_be_read_raises_and_plans_nothing` |
| req-vuln-mosaic-source-links-4 | The Release And Repository Rules Are Pinned | Implemented | `RELEASE_TOKENS` is exactly the three Amazon Linux rows, and the repository is the purl's `repository_id` or `core`. A changed row fails a test, so it is a decision. | `::TestTheReadersRules` |
| req-vuln-mosaic-source-links-5 | Off Unless Asked For | Implemented | A run configuration that does not state `grid_package_matching_enabled` has it off, and the schema does not require it. Off, the stage reads nothing from the grid, adds nothing and declares no scope; on, `grid:source_links` is declared before `grid:statements`. | `::test_the_stage_is_off_unless_asked_for`, `::test_with_the_switch_off_the_grid_is_not_read_and_nothing_is_added`, `::test_the_stage_has_its_own_scope_only_when_on` |

### Malicious Packages Among The Installed

----
RID: `req-vuln-mosaic-mal-match`

Status: `Implemented`

OSV's `MAL-` records name a package, and the versions of it, as malicious. This plugin already holds them (`req-vuln-mosaic-osv-mal`) and the grid already holds package nodes. What is compared is the packages on the grid: a package node no host installs is compared too, and its finding is carried by the package, so a reader decides where it applies. The maintainer ruled on 2026-12-31 (Q484, Q487, via atc2) that the opt-in package matching also compares the two and writes each match as a finding from a scanner, in compliance_core's own shapes, so a reader that counts findings on hosts counts these too. This amends "writes no finding" and "creates no vulnerability node" (`req-vuln-mosaic-nongoals`) for this scanner only, and only with the switch on.

#### Implementation

- **Opt-in**: the same switch as the source links, `grid_package_matching_enabled`, off unless the run configuration states it. On, the run declares scope `grid:malicious_packages`, just before `grid:statements`. It does not need the `csaf_vex` source. It needs `grid_enabled` and `grid_enrich_enabled`: a configuration that turns it on with either off is refused, naming them, since it would do nothing (`grid_problem`). It reads the copies of the OSV ecosystems the run's `osv` source is on for and lists, and no other: a copy left on disk by an earlier configuration is no longer refreshed, so it is not matched.
- **What is compared** (`mal_match.py`, `ECOSYSTEMS`): `computing_core__package` nodes whose `distro` is `none` (a language ecosystem), for the OSV ecosystems `npm`, `PyPI`, `crates.io`, `RubyGems`, `NuGet`, `Go` and `Maven`, against the `MAL-` members of that ecosystem's held zip. A record's package ecosystem may carry a qualifier after a colon, as OSV allows; it is still that ecosystem. Each ecosystem has its own name rule: PyPI names are compared as PEP 503 normalises them, npm and NuGet names without regard to case, a Maven `group:artifact` as the purl's `group/artifact`, the rest exactly. The list is a table in code, not a bound on what may be compared: an ecosystem is added as one row (the OSV directory name, computing_core's `ecosystem` for it, and the name rule), with both spellings of a real package name as its evidence and a case in the name-rule test. An ecosystem not listed is not compared.
- **Versions** (`Record.matches`): a version matches when the record lists it exactly in `versions`, or when the record's only range is every version (`introduced: 0` and no other event). A record does not say for certain which versions it names when it gives some other range, with or without a list, or gives no version and no range at all. For a version it does not list, such a record is not a match and is not known to be none: it is counted (`malicious_packages.not_evaluated`) and named in a warning, and it closes no finding whose package is still on the grid. A finding whose package is gone from the grid closes whatever the record, the copy or the `osv` setting says: that is a fact about the grid, which was read in full or the run wrote nothing. A withdrawn record matches nothing.
- **Reads**: the packages of the compared ecosystems, paged by entity id 500 at a time; every `MAL-` member of each needed zip, keeping only the records that name a package on the grid; this scanner's findings; the `MAL-` vulnerability nodes that exist.
- **What is written**, as one document (`malicious_packages`) through the collector's submit:
  - one `compliance_scanner`, `source` `vuln_mosaic`, `scanner_key` `openssf-malicious-packages`, named "OpenSSF malicious packages (via vuln-mosaic)";
  - one `compliance_scan_run` per refresh, `run_key` a fresh UUID, with `observed_at`, `outcome` (`ok`, or `partial` when a copy was not read in full), `results_count` and, when it fits the type's 128 characters, the read copies' versions as `data_version`; and `PERFORMS_COMPLIANCE_SCAN_RUN` from the scanner;
  - one `compliance_finding` per matching package, `source` `vuln_mosaic`, `source_key` the JSON list of the `MAL-` id, the package type and the package's four key fields, `status` `open`, `first_detected_at` the run's time. A key longer than the type's 512 characters is not written, and is counted;
  - `CARRIES_COMPLIANCE_FINDING` from the package, named by its key, and `CONCERNS_COMPLIANCE_VULNERABILITY` to the `MAL-` vulnerability, both written with the finding; `REPORTS_COMPLIANCE_FINDING` from each run to every finding it saw;
  - a `compliance_vulnerability` node for a matched `MAL-` id that has none, with the record's summary as its title. A node that exists is never sent again, so nothing it holds is replaced.
- **No found-on edge.** The package is the place. A reader reaches the hosts through `INSTALLS_PACKAGE__computing_core`, and a found-on edge would stop it doing so.
- **An open finding already on the grid is not sent again**; the new run reports it by its key.
- **Closing** (`req-compliance-core-finding-status`): a finding open on the grid that this run did not match is sent `withdrawn`, with `withdrawal_reason` `not_returned` and `withdrawn_at` the run's time, keeping every other field it held. One that matches again is sent `open`, with the reason and time cleared and its first `first_detected_at` kept. Neither line of this plugin declares anything for this: the status is the producer's to write on every core this plugin supports.
- **Unread means unknown.** A finding whose package is still on the grid is withdrawn only in a run that read its ecosystem's whole copy. When a held copy cannot be opened, or a member of it cannot be read or is not the shape of a `MAL-` record (an object with a `MAL-` id, that names at least one package unless it is withdrawn, whose affected entries each name a package and, when they give them, list versions as text and give ranges as a list of objects, and whose `withdrawn`, when given, is text), that ecosystem's open findings are left as they are (`malicious_packages.not_closed`), the run node says `partial`, the scope ends `partial` and a warning names the ecosystem and why. An ecosystem with packages on the grid that the `osv` source is off for or does not list, or that has no held copy, is not a failure, since the operator chooses which ecosystems to hold: its packages are not compared, its open findings are left as they are, a warning names it and how many packages were not compared (`malicious_packages.not_compared`), and the run and scope are not made partial by it. A held copy with no `MAL-` member at all closes nothing either, since seeing nothing never proves a thing is gone: it is counted (`malicious_packages.empty_copy`) and warned of by name, and when that ecosystem has open findings the run and scope are `partial`. A grid read that fails writes nothing at all and the scope ends `failed`.
- **Dependency:** compliance_core, already declared; its scanner, scan run and finding types are written by slug through GRIFT and never imported.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-mal-match-1 | What A Record Names | Implemented | A listed version matches and another does not; "every version" is the one range read; any other range with no list is not evaluable and matches nothing; a withdrawn record, another ecosystem's package, an unlisted ecosystem and an id that is not `MAL-` give nothing. Each ecosystem's name rule is applied to both sides, and the seven compared ecosystems are pinned. Reading a held copy keeps only the records that name a package on the grid. | `tests/test_vuln_mosaic_mal_match.py::TestRecords`, `::TestHeld::test_only_the_records_that_name_an_installed_package_are_kept`, `::TestPlan::test_a_record_in_a_folder_of_the_copy_is_still_read` |
| req-vuln-mosaic-mal-match-2 | A Match Is A Finding From A Scanner | Implemented | One match plans one scanner, one run, one open finding, one vulnerability node and the four edges, with no found-on edge, as one claim. A vulnerability node that exists is not written; an open finding is reported by the new run and not written again. On a real grid the first run lands all of it, a second run adds a run and a reports edge and nothing else, and the grid write hands the run to the collector as document `malicious_packages` with its counts. | `::TestPlan`, `::test_a_match_lands_is_reported_again_is_withdrawn_and_comes_back`, `::test_the_grid_write_hands_the_run_to_the_collector_as_its_own_document` |
| req-vuln-mosaic-mal-match-3 | Closed When No Longer Matched, And Only When Known | Implemented | A finding that no longer matches is sent `withdrawn` / `not_returned` with the run's time and its other fields kept; one that matches again is `open` with its first time kept. A held copy that cannot be opened, or with a member that cannot be read, is `unread`, never "not held": its findings are not closed, the run is `partial`. An ecosystem with no held copy, or one the `osv` source is off for or does not list, is counted and warned of, closes nothing, and leaves the run `ok`; a copy still on disk for it is not read. A grid that cannot be read writes nothing and says so. All of it is shown on a real grid. | `::TestPlan`, `::TestHeld::test_a_copy_with_a_broken_record_is_unread_and_one_not_held_is_not_held`, `::TestHeld::test_a_held_copy_that_cannot_be_opened_is_unread_never_not_held`, `::TestHeld::test_a_record_of_another_shape_is_unread_and_stops_nothing_else`, `::test_a_match_lands_is_reported_again_is_withdrawn_and_comes_back`, `::test_a_copy_with_a_record_that_cannot_be_read_closes_nothing`, `::test_a_held_copy_with_no_record_at_all_closes_nothing_and_the_run_is_partial`, `::test_a_copy_the_osv_source_is_not_on_for_is_not_read_and_closes_nothing`, `::TestPlan::test_a_finding_whose_package_is_gone_closes_whatever_the_copy_says`, `::TestPlan::test_a_withdrawn_record_may_name_no_package_and_is_still_read`, `::test_a_grid_that_cannot_be_read_writes_nothing_and_says_so` |
| req-vuln-mosaic-mal-match-4 | Not Matched On A Guess | Implemented | A record with a range this stage does not read is counted and named, never matched, and so is one that lists other versions beside such a range, or gives no version and no range. None of them closes a finding whose package is on the grid. A distribution package is not compared. A match whose key would be longer than 512 characters is not written, and is counted. | `::TestPlan::test_a_range_this_stage_does_not_read_is_counted_and_named_never_matched`, `::TestPlan::test_a_record_that_turns_into_a_range_this_stage_does_not_read_closes_nothing`, `::TestPlan::test_a_record_that_gives_no_version_and_no_range_closes_nothing`, `::TestPlan::test_a_distribution_package_and_a_key_too_long_are_not_matched` |
| req-vuln-mosaic-mal-match-5 | Off Unless Asked For | Implemented | With the switch off the grid is not read, nothing is added and no scope is declared; on, `grid:malicious_packages` is declared just before `grid:statements`. A configuration that turns it on with the grid read or the grid write off is refused. | `::test_off_unless_asked_for_and_its_own_scope_when_on`, `::test_matching_on_with_the_grid_read_or_write_off_is_refused` |

### Non-Goals

----
RID: `req-vuln-mosaic-nongoals`

Status: `Implemented`

Things this plugin is not going to do, stated so a later change cannot grow into them unnoticed.

#### Implementation

- **No scanning, matching or findings, with one opt-in exception named below.** It does not decide which packages are affected by which CVE, and by default writes no finding. The opt-in package-matching stage (`req-vuln-mosaic-source-links`) is not that: it records which source package an installed binary was built from, as a publisher's statement names it, and says nothing about whether the package is affected. Its other half (`req-vuln-mosaic-mal-match`) is an exception the maintainer ruled (Q487, 2026-12-31): with the switch on, this plugin is the scanner for OpenSSF malicious-package records, writes a finding for each installed package one names, and creates the vulnerability node of a matched `MAL-` id that has none. It matches nothing else. Scanning and matching belong to grype-tap; the vulnerability vocabulary belongs to compliance_core.
- **No vulnerability records as graph nodes** (`req-vuln-mosaic-grift-bridge` records the question), with the one exception above: the vulnerability node of a matched `MAL-` id that has none, with the package-matching switch on (`req-vuln-mosaic-mal-match`). The issuer ratings are not vulnerability records: they are nodes this plugin is the source for, written only for vulnerabilities already on the grid (George, Q26b, 2026-12-10; `req-vuln-mosaic-ratings`).
- **No pages, and one panel type** (`req-vuln-mosaic-panel-cve`, added 2026-10-19 at the maintainer's request); a dataset status view stays Backlog (`req-vuln-mosaic-status-panel`).
- **KEV is a lookup, not a status source.** The KEV file is for CVEs Grype never matched; KEV status for matched vulnerabilities stays with grype-tap.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-nongoals-1 | No Findings Written, But For The Opt-In Malicious-Package Scanner | Implemented | With package matching off, the default, a full run writes no finding, does no matching, and creates and deletes no vulnerability node; on, the only exception is the malicious-package scanner named below. The only other nodes it creates and retires are the ones it is the source for: issuer ratings, which it re-sends withdrawn rather than deleting (`req-vuln-mosaic-ratings`). Its grid footprint is the collection job, read-only queries for the vulnerability ids and ratings it holds, patches that fill unobserved facts on existing vulnerability nodes or replace a CVSS group whose source its configuration lists (`req-vuln-mosaic-enrich`), and at most one GRIFT batch of those nodes and their edges. With `grid_package_matching_enabled` on it also writes `computing_core__source_package` nodes and the edges to them from installed packages (`req-vuln-mosaic-source-links`), and the scanner, scan run, findings and `MAL-` vulnerability nodes of `req-vuln-mosaic-mal-match`; off, the default, it writes none of these. | Amended 2026-12-31 by Q484 and Q487 (the opt-in package-matching stage; findings and vulnerability nodes for matched malicious-package records only). Amended 2026-12-10 by George's Q26b: "vuln_mosaic may create and retire the nodes it is the source for, and nothing else." |
| req-vuln-mosaic-nongoals-2 | No Pages Shipped | Implemented | The package ships no page, and the manifest declares no pages; its one panel type is registered in code. | |

### OSV Increments

----
RID: `req-vuln-mosaic-osv-incremental`

Status: `Backlog`

Apply OSV's per-ecosystem `modified_id.csv` (lines of `timestamp,id`, newest first, *observed* 2026-10-16) as increments to a stored ecosystem instead of swapping the whole zip. Blocked on deciding the stored shape for OSV records (the v0 form is the zip as received).

### NVD Pacing And Attribution

----
RID: `req-vuln-mosaic-nvd-pacing`

Status: `Backlog`

Two things NVD's documentation asks for that the NVD source does not yet do, read from NVD's own pages on 2026-10-21. Pacing: after the first load, update with last-modified windows "no more than once every two hours"; the seeded refresh runs hourly and the NVD source has no spacing of its own (it does pace requests at one per 6.5 seconds). Attribution: a service that uses the API shows "This product uses data from the NVD API but is not endorsed or certified by the NVD." prominently; no panel shows NVD data today, only a link, so the notice is due the day NVD data is shown. Enabling NVD is gated on the first; the second on the first panel that shows NVD data. Not read: the documented ceiling on the date-window size (the spec's 120 days still comes from client libraries). Backlogged by the maintainer on 2026-10-30.

### A Platform Data Directory

----
RID: `req-vuln-mosaic-data-home`

Status: `Implemented`

Everything the plugin keeps on disk lives in one directory that core owns. The plugin declares the directory in its manifest and asks core for the path (tap's `tap_plugins/specs/spec-tap-plugin-data-directory.md`); it resolves nothing itself. This requirement was Backlog from 2026-10-16 ("a thin core convention for operator-owned data directories ... it belongs in a core spec, not in this plugin"); core's specification is that convention, and Issue# 25 - vuln-mosaic-tap moved the plugin onto it.

#### Implementation

**The declaration** (`tap_plugin/vuln_mosaic/tap-plugin.toml`):

```toml
[data_directory]
purpose = "Local copies of public vulnerability datasets (SQLite stores, git clones, whole files), the operator's settings.json and the wanted-id lists."
durability = "state"
max_bytes = 12884901888
```

- **`durability = "state"`.** The stores, the git clones and the whole-file datasets can all be fetched again, and on their own would be a cache. The directory also holds what nothing can re-create: the operator's `settings.json` (`req-vuln-mosaic-settings`), the consumers' wanted lists (`wanted/<consumer>.json`), and the ids a missed read queued (the stores' `wanted` table and `spool/`, `req-vuln-mosaic-wanted`). Core's rule is that a directory holding both is `"state"` (`req-tap-plugin-datadir-manifest`), so that is what is declared. Two consequences follow from core's mount gate: an instance with no plugin data volume refuses to boot while this plugin is installed, naming it; and core writes no `CACHEDIR.TAG`, so a backup does not skip the settings and the lists. Issue# 25 - vuln-mosaic-tap asked for `"cache"` and for the plugin to keep working, ephemerally, with no volume; the spec review's note on that issue and the contents of the directory say `"state"`, and the core spec wins, so that part of the issue is not met. Moving the settings and the wanted lists out of the directory would make it a cache again; that is not designed here.
- **`max_bytes` = 12 GiB**, the size with every source on and every OSV ecosystem held. Measured 2026-12-05 from the OSV bucket's own `Content-Length` headers: the 48 `all.zip` files that `ecosystems.txt` lists total 3,645,787,854 bytes, the largest (Chainguard) 1,283,588,570. Two builds of each are kept and one is staged at a time, so OSV peaks at 2 × 3.65 GB + 1.28 GB, about 8.6 GB. The rest: `cvelist` in full mode about 0.7 GB (the inference in `req-vuln-mosaic-store`, not measured), the two blobless clones 11 MB and 48 MB before the blobs of wanted records, KEV 1.7 MB and EPSS 2.9 MB a build (EPSS *measured* 2026-12-05: 2,938,242 bytes). That is about 9.4 GB, and 12 GiB leaves room for growth. The Debian security tracker, when enabled, adds two builds of about 18 MB gzipped (measured 2026-12-28) and one stage; the Ubuntu tracker store holds about 5 KB per grid CVE (`req-vuln-mosaic-distro-tracker`). Not measured: the NVD store, and the GHSA store with every advisory wanted. With the default settings (wanted-mode `cvelist`, KEV, EPSS) the directory holds tens of megabytes. Core records and reports the figure and enforces nothing (`req-tap-plugin-datadir-size-use`).
- **No `executes`.** The plugin runs the image's `git`, never a program from its directory, and marks no file in it executable. `git init` would copy its sample hooks, which carry the executable bit, so the bare repositories are created from an empty template (`--template=`); hooks were already off (`core.hooksPath=/dev/null`).

**The path.** `tap_plugin/vuln_mosaic/home.py` `resolve_home(home=None)` returns `tap_plugins.data_dir("vuln_mosaic")`: no environment variable, no default. An explicit `home` argument is still honoured, for the tests and for the Django-free functions that are handed a directory (`run_refresh(home)`, `get_cve(..., home=...)`). The one exception is staging: a whole-file source always stages through core (`req-vuln-mosaic-store`), so with a `home` that is not core's directory those sources fail with `StagingError` and the record sources run as before. Core creates the directory at boot; the plugin never creates it. When core cannot hand it out (the directory is not provisioned, or the volume is missing or fails its mount test), the accessor raises `PluginDataDirectoryError` and each surface says so in its own terms: the collector's run ends failed with `HOME_UNAVAILABLE` before any scope is declared and fetches nothing, its self-test reports `HOME_UNAVAILABLE` as `misconfigured`, the two management commands exit with the reason, and a read function called without `home` raises (the CVE panel already turns a failed read into "Not observed"). A missing directory is a broken instance, not an empty store, so it is never answered *not fetched*.

**The layout inside the directory is unchanged** (v0.16 adds `run-policy.json`, `req-vuln-mosaic-run-policy-3`): `settings.json`, `run-policy.json`, `stores/`, `files/`, `git/`, `git-home/`, `wanted/`, `spool/`, `.lock`. The whole-file datasets stay here and do not move to the file store, which deletes nothing while these are replaced hourly. The staged swap of whole-file builds stages through core's `data_dir_stage` from v0.7.1 (`req-tap-plugin-datadir-staging`, tap#1760), which is the one name beginning `.tap-` in the directory: core makes `.tap-staging/`, and core alone removes from it. The plugin's other helpers stay the plugin's: the single-writer `flock` on `<home>/.lock` and the dataset age rule, which core still lists as Backlog (`req-tap-plugin-datadir-helpers`). The plugin itself creates no name beginning `.tap-` and no `CACHEDIR.TAG`, which are core's.

**No data is moved.** No deployment holds an old home worth carrying (ruled 2026-11-13: reload over backfill), so there is no migration: the first refresh after the upgrade bootstraps into the new directory. An operator who had written `settings.json` or wanted lists in the old home writes them again.

**Other plugins.** grype-tap has its own directory under the same root and the two share nothing on disk. A plugin that wants what this one holds calls the read functions (`req-vuln-mosaic-lookup`) and hands its wanted list to `vuln_mosaic_want`; it does not open this directory, and only this plugin writes it (`req-tap-plugin-datadir-sharing`). The earlier idea of read-only mounts for consumers is dropped: core's directory is reached only by code in the container that mounts the volume.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | :---: | --- | --- |
| req-vuln-mosaic-data-home-1 | Declared In The Manifest | Implemented | The manifest carries `[data_directory]` with a purpose, `durability = "state"` and `max_bytes` 12884901888, declares no `executes`, and `validate_plugin --strict` passes on the floor release of TAP; with no plugin data volume enabled the accessor refuses the directory, naming the unset root. | `tests/test_vuln_mosaic_home.py`; `tests/test_vuln_mosaic_manifest.py`. The boot abort itself is core's (`req-tap-plugin-datadir-mount-gate-1`). |
| req-vuln-mosaic-data-home-2 | The Path Comes From Core | Implemented | With no `home` argument the settings loader, the read functions, the collector and the commands use the canonical path of `<root>/vuln_mosaic` from core's accessor; `VULN_MOSAIC_HOME` is ignored; no module of the plugin reads an environment variable or builds a default for the directory; an explicit `home` is used as given without asking core for the path; the whole-file sources still take their stage from core and refuse a `home` that is not core's directory (`req-vuln-mosaic-store`). | `tests/test_vuln_mosaic_home.py`; the collector, command and panel tests run on the accessor's directory. |
| req-vuln-mosaic-data-home-3 | Nothing Executable | Implemented | After a refresh that creates a git repository, a store and whole-file builds, no regular file in the directory carries an executable bit. | `tests/test_vuln_mosaic_refresh.py` `test_a_refresh_leaves_no_executable_file_in_the_directory`. |
| req-vuln-mosaic-data-home-4 | An Unavailable Directory Is Said, Not Created | Implemented | With the directory not provisioned, the run ends failed with `HOME_UNAVAILABLE` and no scope declared, the self-test names `HOME_UNAVAILABLE`, both commands exit with the reason, a read without `home` raises, and none of them creates the directory. | `tests/test_vuln_mosaic_refresh.py`, `tests/test_vuln_mosaic_commands.py`, `tests/test_vuln_mosaic_home.py`. |
| req-vuln-mosaic-data-home-5 | Survives A Recreate | Proposed | With the volume enabled, the stores are still there after the container is recreated. | Follows from core placing a `"state"` directory on the volume; not observed for this plugin in a running stack. |

### A Dataset Status Panel

----
RID: `req-vuln-mosaic-status-panel`

Status: `Backlog`

A page or panel showing each source's `as_of`, `checked_at`, `stale` and last run outcome. v0 exposes these only through the collection job and the read function.

### Records As Graph Nodes

----
RID: `req-vuln-mosaic-grift-bridge`

Status: `Backlog`

The default ruling is that vulnerability records stay files and consumers read them; the facts a vulnerability node can carry are written onto nodes that already exist (`req-vuln-mosaic-enrich`), but a record is never a node of its own. If a future need arises for CVE records to be queryable on the grid, this requirement is where that question is decided; it is not scheduled.

## Reference data

Records are fetched, never seeded, and no GRIFT document ships: the refresh collector is configurable, so its run configuration and its schedule are the operator's (`req-vuln-mosaic-enrich-10`).
