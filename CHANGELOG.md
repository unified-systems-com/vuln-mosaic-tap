# Changelog

## [0.14.16](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.15...v0.14.16) (2027-01-01)


### Bug Fixes

* a feed that no longer states the advisory directory does not use a held copy ([0d73cb2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/0d73cb217ec1d3eea23d22af326cddaeab5188b1))
* advisory reading names each advisory a failed list left unread, and counts per feed ([ecf7bb7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ecf7bb7b14d524457374201513af00553f335342))
* advisory reporting fixes, and package matching says why a package has no release ([b41c32b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/b41c32b9380f32474a8e8e2f22fafbb801eaa8bc))
* package matching says why a named package has no release ([30007f8](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/30007f881fc8365fca841cc33d0f3bae92a72fb1))


### Documentation

* the no-release message counts the packages on an unlisted operating system ([f6e2139](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f6e21398a1eb045075157920b92450a8144c77e1))

## [0.14.15](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.14...v0.14.15) (2027-01-01)


### Features

* an advisory id resolves from the publisher's own advisory document ([076d1ec](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/076d1ecc76564c9d6c3f125d727ffe4aa29ddd19))
* an advisory id resolves from the publisher's own advisory document ([d0f86db](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/d0f86dbc0be127b57c38430baccbfeb346e21f2f))


### Bug Fixes

* a held advisory document is the whole answer, even naming no CVE ([5147ef7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/5147ef7c7de7b937b4f991f268f72be4917c40d3))

## [0.14.14](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.13...v0.14.14) (2027-01-01)


### Features

* the Ubuntu CVE Tracker's files are fetched several at once ([b37f012](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/b37f012d9715565b877d61059bcd370c5b869080))
* the Ubuntu CVE Tracker's files are fetched several at once ([8a35104](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8a3510453c8f09539c51afe654ffe89d349d6e9f))


### Bug Fixes

* a record that names no package is unread; a finding whose package is gone always closes ([882de52](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/882de528493418c265c95bed27a1f053086383ba))
* a record whose withdrawn marker is not text is a record that could not be read ([fa48151](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/fa48151c2d2a4f3ce6a8e84d3be5e90fd6b970b3))
* package matching reads only the copies the osv source is on for, and closes nothing on an uncertain record ([c0402fb](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c0402fbf6180616dd945c9d3caaf475710db1441))
* package matching reads only the copies the osv source is on for, and closes nothing on an uncertain record ([9eb01c6](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/9eb01c606db8672816f11f7e3b1656fea2efb9a3))
* the fetch width is asked for only when a tracker file is due; what a refusal applies goes by CVE order ([f584d9c](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f584d9c8a7b018fdb276af7c3e609fd2e009cf1b))
* the withdrawn check covers a record with no affected entry; a qualified ecosystem is still that ecosystem ([fd99a07](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/fd99a077907f6a6475e278175bebd2abbeb77284))

## [0.14.13](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.12...v0.14.13) (2027-01-01)


### Features

* opt-in matching of installed packages against malicious-package records, written as findings ([770dba7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/770dba7699e20943c79f1b0c17f3f4d91565f2de))


### Bug Fixes

* a held copy that cannot be opened is unread, never 'not held'; the non-goals name the exception ([f02f841](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f02f841666d3f74f110ad140b3c7f3de2d1f58dc))
* a held copy with no malicious-package record at all closes nothing ([1a07dd6](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/1a07dd605d39c74cc07ed0e3a7cb469248d22f01))
* a record that cannot be evaluated or is not a record's shape closes no finding ([d304171](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/d3041710448b22abc312a2697ba5043e21afcdd0))
* nothing closes on a record this stage could not fully read or evaluate ([b20e02c](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/b20e02c3475d5a8280ed7bb54957a54b61a8039f))

## [0.14.12](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.11...v0.14.12) (2027-01-01)


### Features

* opt-in stage that links installed packages to the source packages the statements name ([ccc490b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ccc490ba832f299cf5f1abd57b111de093dac622))
* opt-in stage that links installed packages to the source packages the statements name ([16c04e1](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/16c04e120dae39f8ded2b5fdc64add76c6524a4f))


### Bug Fixes

* a CSAF statement's times read back from the grid are text again, and compared as instants ([141e3b5](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/141e3b572458513909b7e9684d0e91a7ff16f63b))
* a time with no offset is equal only to itself; the ratings-5 marker is back on its test ([4e95585](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/4e955858f41f3d4ad96849b8f580664e38a84109))
* an Ubuntu tracker status line outside a Patches_ block is read as it states ([6246421](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/624642142982f9d7e2368e0219bfbfbffe354a9c))
* an Ubuntu tracker status line outside a Patches_ block is read as it states (0.14 backport) ([a3ee1c7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a3ee1c754a55067f046e02486bec7cfdf5aeaea4))
* CSAF statement times are text when read and compared as instants (0.14 backport) ([f398b1c](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f398b1c3c116abd393016e1925c04f544ded4f81))
* outside a block, a line keyed as a status row with an unknown or missing word refuses the file ([237c380](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/237c380d6068a6f025f956ea6ec1e55127741574))
* outside a block, a status line whose key is not a release key refuses the file ([76ff3f2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/76ff3f2d4040615aa7fe4dbdac26cf0e96e5e8aa))
* the source-link traversals ask for the named packages by id, not a range between two ids ([bd8c760](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/bd8c760c201abee7948583adfa8c6c8d7eec3c67))


### Documentation

* the ratings-7 row keeps this line's bounded-read rule and its test ([eb8b840](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/eb8b84019628a30a55bc55766b3395a7dacdca04))

## [0.14.11](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.10...v0.14.11) (2026-12-31)


### Bug Fixes

* **refresh:** fit the missing-grid-read report to the 0.14 line ([f08d033](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f08d0335522d1b5314c02a7109230f98f79e2a21))
* **refresh:** name each source a missing grid read cost (0.14 line) ([99e895a](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/99e895a8f291c0e44e2c5f42dd0979b54e5b82df))
* **refresh:** name each source a missing grid read cost; the summary says so ([c77a4d6](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c77a4d6845768e6be06762073b285b9751691eb9))
* **statements:** a withdrawal travels with its replacement; edges counted per type ([7beeb04](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/7beeb042d8526c5f64ad919f72267abcf837a578))
* **statements:** fit the unchanged-claim skip to the 0.14 line ([307d0e0](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/307d0e05b3a7c3105db39ea420365827e128ff68))
* **statements:** send only the claims the grid does not hold (0.14 line) ([d9c1df7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/d9c1df72aec99ed78739a0f41068daf7c76742e5))
* **statements:** send only the claims the grid does not hold, a document per source ([eac1ffb](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/eac1ffbcc42d991cf3254f9f44ff5e47f4dce461))


### Documentation

* **spec:** the refresh command exits non-zero whenever the run is not clean ([f2a55b9](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f2a55b9b1914363862b9b0d892a265cfec5216f8))

## [0.14.10](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.9...v0.14.10) (2026-12-31)


### Bug Fixes

* only a file link in an Ubuntu listing is a CVE file ([f18187d](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f18187d678cbde5554aaf6474fd5912d5ced3ecf))
* only a file link in an Ubuntu listing is a CVE file (0.14 line) ([89532f3](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/89532f33c9a839cede665f37728a449fc7948893))

## [0.14.9](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.8...v0.14.9) (2026-12-31)


### Bug Fixes

* a table inside the Ubuntu listing table makes the page unread ([80b1a31](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/80b1a31b2a07a0c18a9a92913432a8f6e15fcfb4))
* an empty cwes list is unobserved, so a CWE that NVD holds fills it ([65fcb2c](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/65fcb2c5b8382586dd95ba4d38d32f041b53c98e))
* an empty cwes list is unobserved, so a CWE that NVD holds fills it (0.14 line) ([9431439](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/943143967656ec8d1cfd55e741bb72b87b8eb5b0))
* an Ubuntu listing page that is not valid UTF-8 is unread ([4dc4618](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/4dc461880d6a52f5404b6c4c094e15ac772bf801))
* offer HTTP/1.1 by ALPN so the Ubuntu CVE Tracker stops answering 421 ([c4ec272](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c4ec2724449bbc3e8ab8bcec8545fc7587f9c4b4))
* offer HTTP/1.1 by ALPN so the Ubuntu CVE Tracker stops answering 421 (0.14 line) ([b57444c](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/b57444c0f67769c1860073781d3ad7afa5772322))
* the listing parser states its row check without an assert ([564a370](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/564a3703f17aaec37a8745bf690bca90f98c5d55))
* **ubuntu-tracker:** a listing page the parser cannot account for is unread ([c637242](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c6372423cd70d647675324ff6e80a737afc81f73))
* **ubuntu-tracker:** a run a refusal stopped says nothing of all requests ([c11d4a4](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c11d4a4d3a2bc0d3dbfdb6a6728c838559783826))
* **ubuntu-tracker:** read a listing with the standard HTML parser, every row accounted for ([4c3e2d2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/4c3e2d2ad922ab8e11b977b6251b71581cc4e1ae))
* **ubuntu-tracker:** say once when every request failed the same way ([bdb9797](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/bdb979709c86aae9a2194684425b54379f735c28))


### Performance Improvements

* **ubuntu-tracker:** read the directory listings first (0.14 backport) ([dab73f0](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/dab73f0c46bae034ba7417ff5759fb4a8af83901))
* **ubuntu-tracker:** read the directory listings first, ask only for files that exist ([ad077b8](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ad077b8a3b2a98674501f120fc608336efd2eab1))

## [0.14.8](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.7...v0.14.8) (2026-12-31)


### Features

* **nvd:** ask for up to 100 CVE ids per request, and fill CWE from NVD where the CVE record states none ([5d1316b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/5d1316bd4821d47e39d179924bf4933686cf9065))
* **nvd:** ask for up to 100 CVE ids per request, and fill CWE from NVD where the CVE record states none ([e951801](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/e951801e422522eaa5317ad81a560e708fe9ea1b))


### Bug Fixes

* **nvd:** a by-id answer must carry the count of what it holds, and the quarantine key is never free text ([35614f7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/35614f758ee601de1c92c0840770767f9a9d86ea))

## [0.14.7](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.6...v0.14.7) (2026-12-31)


### Features

* **enrich:** nodes keyed by a GHSA, GO or ALAS id get aliases, KEV and EPSS through the CVEs they alias ([8c1a8aa](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8c1a8aa2de38a0f24ec93dc587b4a20fd2cebe49))
* **enrich:** nodes keyed by a GHSA, GO or ALAS id get aliases, KEV and EPSS through the CVEs they alias ([a89ce40](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a89ce40d2365375832549eb96b68d25819227970))

## [0.14.6](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.5...v0.14.6) (2026-12-31)


### Bug Fixes

* **refresh:** a read that ends at its bound says later rows may remain, not that they do ([58abbbf](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/58abbbf3f39093b82ca582e9066c7dcb8f426873))
* **refresh:** the per-run patch limit is a run-configuration setting, and unset means no limit ([93d5cd8](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/93d5cd8b5d2bc5cd58e26257865038fd4996571f))
* **refresh:** the per-run patch limit is a run-configuration setting, and unset means no limit ([a6d30f5](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a6d30f5bacd9d0cc3e6d265fa5d2dd165b4daa12))

## [0.14.5](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.4...v0.14.5) (2026-12-28)


### Features

* Ubuntu and Debian security trackers as VEX statements and ratings ([#112](https://github.com/unified-systems-com/vuln-mosaic-tap/issues/112)) ([e6c494b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/e6c494b9ff566e18ea7f93be0f07e2268b025365))

## [0.14.4](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.3...v0.14.4) (2026-12-17)


### Bug Fixes

* **nvd:** stop the by-id pass after five failures before any answer ([b86fb78](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/b86fb78831801ea15596fdb489f0339e26fd8716))
* **nvd:** stop the by-id pass after five failures before any answer ([ed00c3b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ed00c3b40c40073eb2077ac251b96e22f350eeb4)), refs [#106](https://github.com/unified-systems-com/vuln-mosaic-tap/issues/106)
* **nvd:** the per-CVE warning no longer promises the pass carries on ([96dd139](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/96dd13938ae046067707eabaec33a8a7d11e0b64))

## [0.14.3](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.2...v0.14.3) (2026-12-17)


### Bug Fixes

* **nvd:** do not ask by id for a CVE the changes pass just stored ([9f93a34](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/9f93a341a278c50140823d14374467542d429358))
* **nvd:** one per-CVE request failing no longer ends the NVD source ([9e85d69](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/9e85d697e6ff7fd07760dc64aac33b9f3737def8))
* **nvd:** one per-CVE request failing no longer ends the NVD source ([69d1bd3](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/69d1bd34d477e73e1723c892e1a8d6e5c97646f5)), refs [#106](https://github.com/unified-systems-com/vuln-mosaic-tap/issues/106)
* **nvd:** reachability needs a changes query that answered, not one that was due ([47f0329](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/47f0329b84047cd9563638dd9833be190b913375))

## [0.14.2](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.1...v0.14.2) (2026-12-17)


### Bug Fixes

* keep the binary package names a CSAF fixed entry pairs with its source ([b28acc5](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/b28acc5901d574816edc105d76a36c5aee111ff0))
* keep the binary package names a CSAF fixed entry pairs with its source ([283d949](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/283d949854ed0de28fd0015fb5a6afbdb1a88e40))
* pin the ci record's compliance_core to v0.9.9, the declared floor ([f446f1b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f446f1b4706cb4379a80515b0269a0ffd5476fbf))

## [0.14.1](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.0...v0.14.1) (2026-12-17)


### Bug Fixes

* let cvss_source_precedence rank a configured CSAF VEX publisher ([653dd3a](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/653dd3a5aeadda96cb39632cb0efd8c110634db5))
* let cvss_source_precedence rank a configured CSAF VEX publisher ([414be72](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/414be722e90389dd1c07defd10d06875285c2629)), refs [#98](https://github.com/unified-systems-com/vuln-mosaic-tap/issues/98)
* refuse a precedence entry with a trailing newline at save ([a441635](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a441635d706df2cf28bf3f7af774c2cce5cf8233))

## [0.14.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.13.2...v0.14.0) (2026-12-12)


### ⚠ BREAKING CHANGES

* every existing refresh run configuration is at version 2 and is refused at run start until it is re-saved at version 3 with csaf_vex_max_concurrent_requests.

### Features

* fetch CSAF VEX documents N at a time, N a required run-configuration setting (Q59) ([169337b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/169337b3d1ebf74b8bf3f2fbd5a2fa462532c5ed))


### Bug Fixes

* a CSAF fetch that starts after a refusal sends nothing; always shut the pool down (review round 2) ([8fb36de](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8fb36de898940bea9377aee00c3e43675c43273e))
* prefetch up to 1,000 object ids per fetch (Q58a) ([986d522](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/986d522ea4ff63724167c670c1e4a30c98fd01a8))
* prefetch up to 1,000 object ids per fetch (Q58a) ([ebad4e3](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ebad4e32bdfc7366363dff492746c0ee3c7e5fb9))
* start no new CSAF fetch after a refusal, and count every request made (review round 1) ([9a339e2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/9a339e2e28137c3efdf586a2a70fc94564e9f978))

## [0.13.2](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.13.1...v0.13.2) (2026-12-12)


### Features

* report what a refresh is doing while it runs (in-flight progress) ([db2b117](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/db2b117ebd3d1138a6da8448709f234b216e4e7b))
* report what a refresh is doing while it runs (in-flight progress) ([7079a1a](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/7079a1aa2c2f3b0b54434caf83a4a8786dca2f27))


### Bug Fixes

* hold only the current page's EPSS scores; renumber the ACID (review round 1) ([d17faea](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/d17faeab1b57cf20b6796e5a1caed02a39f2047d))
* keep a score for an id that straddles a page boundary (review round 2) ([8a5e8d5](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8a5e8d5e567894481fe88b7b58f845a423d141be))
* read EPSS, KEV and the settings once per enrich run, not once per node (VM-8) ([124700e](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/124700ee469402ec5a088dfa5391fc85624ec1ff))
* read EPSS, KEV and the settings once per enrich run, not once per node (VM-8) ([04f4ef3](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/04f4ef3d0a3b0d1f9ff9499a05269c1901555e75))
* redact the log copy, count failed reads, and clear a Bandit false positive (review round 1) ([a1102b9](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a1102b975d164518de8a551d32c223d7359414dc))


### Documentation

* **spec:** an absence recheck deferred by max_age_days is counted, not warned (review round 2) ([fe98292](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/fe9829274d97b36c45dd1bb448dd88a349177402))

## [0.13.1](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.13.0...v0.13.1) (2026-12-12)


### Bug Fixes

* locate wanted cvelist ids without fetching a blob per id (VM-7) ([8e0a8ae](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8e0a8ae62dd4d5a0262c8ee1832d07ab0ef5049c))
* locate wanted cvelist ids without fetching a blob per id (VM-7) ([376ef6f](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/376ef6f7ad99f38b9781de66cf5dd2479ed4f3d4))

## [0.13.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.12.3...v0.13.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* a settings file that names sources.alas is refused, with a message naming csaf_vex. Remove sources.alas; enable sources.csaf_vex with the amazon_linux feed for Amazon Linux's claims.

### Features

* remove the per-CVE alas source and withdraw every claim it left ([bd7de1f](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/bd7de1ffd3ab8a770a04d3df4fee928cf3ce0a44))

## [0.12.3](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.12.2...v0.12.3) (2026-12-11)


### Bug Fixes

* **csaf:** check an unlisted, still-served document again only once the check ages ([efde261](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/efde26129720e2c22675faa872c7160e5d1fb880))
* **csaf:** refuse a relationship that reuses a product id ([bb580e4](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/bb580e491dad4e8326fa9e5f580985232ad26bad))
* **csaf:** withdraw only on the document's own 404; refuse a product or relationship defined twice ([59c0ec3](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/59c0ec3f378d2b4721adc8165c6b8167febe82d0))

## [0.12.2](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.12.1...v0.12.2) (2026-12-11)


### Features

* **csaf:** read Amazon Linux's CSAF VEX feed into VEX statements and CVSS ratings ([59e64b5](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/59e64b591ea74262aab84c779529d17490c2499f))
* **csaf:** read Amazon Linux's CSAF VEX feed into VEX statements and CVSS ratings ([3214d7e](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/3214d7e21e8a8ef2dc9e5bf67ad600090fc1487f))


### Bug Fixes

* **csaf:** fail closed on any document shape; tie fixed binaries to their advisory's source; pin the Amazon mapper to Amazon's host ([148e14a](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/148e14a576a00ee6b502c4f79313d6abd6421240))
* **csaf:** refuse a document that states no product status ([c3df075](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c3df075090c96b114d271aa4ff793eca14d8ed14))
* **csaf:** refuse an undeclared platform; write one claim once across feeds ([32e29f8](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/32e29f8237d77a01d93ce50f01f434d7956245f1))

## [0.12.1](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.12.0...v0.12.1) (2026-12-11)


### Features

* Amazon Linux Security Center source; its statuses as VEX statements and its rating ([fb826cb](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/fb826cb8b74a05a0d8a56210b39f29d59adeb38d))

## [0.12.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.11.2...v0.12.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* every refresh run configuration is refused until it declares cvss_source_precedence (run config v2), per Q27a. Operators add an ordered list of "CNA", "CISA-ADP" and "NVD" to each vuln_mosaic:refresh configuration; every source ranked below another must also be in cvss_overwrite_sources.

### Features

* cvss_source_precedence is required ([5a66146](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/5a66146a602ebcb39c68be18c79bccb901b5d10f))
* keep a CNA's own rating, and configure where the CVSS score comes from ([1bf3600](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/1bf360062c762c7501ae03c0d2394656348dc4a5))
* keep a CNA's own rating, and configure where the CVSS score comes from ([8bccd54](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8bccd54ec6f82a3b90cbf04e0ac03a2201e9c7df))


### Bug Fixes

* a CNA's ratings on two scales are two nodes, not the first one ([a759686](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a759686f723151f9faf62600d55dd652384437b4))
* the ci record installs compliance_core v0.9.5, the declared dependency ([974cb1b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/974cb1b79f0e3512278cd96dd4b7985037e31278))

## [0.11.2](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.11.1...v0.11.2) (2026-12-11)


### Features

* NVD-scored CVSS reaches a record the CVE record left unscored ([863d8b6](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/863d8b699a95c27bab80737125a918ba9a3ed463))
* NVD-scored CVSS reaches a record the CVE record left unscored (VM-1) ([da517b7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/da517b7acae5185d7326c62c830bb47ce84cd5ff))


### Bug Fixes

* compare a held CVSS group as the grid returns it ([3605b76](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/3605b767c959f679e84c3f02be3e75c936cf7d65))
* compare a held CVSS group as the grid returns it (VM-4) ([0176c44](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/0176c44de5ecce0e39698335d37c52970a791ecb))

## [0.11.1](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.11.0...v0.11.1) (2026-12-07)


### Bug Fixes

* raise the tap floor to v0.7.1; staging through core's data_dir_stage (tap[#1760](https://github.com/unified-systems-com/vuln-mosaic-tap/issues/1760)) ([4386eb3](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/4386eb3f1b9aa55aeb41fef16e52db5fa9761dd3))
* raise the tap floor to v0.7.1; staging through core's data_dir_stage (tap[#1760](https://github.com/unified-systems-com/vuln-mosaic-tap/issues/1760)) ([15113eb](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/15113ebbb1aa83fffd569e167052a0b7d370073e))

## [0.11.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.10.0...v0.11.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* **home:** VULN_MOSAIC_HOME is no longer read, and the plugin's data directory is declared "state": an instance with no plugin data volume (TAP_PLUGIN_DATA_ROOT unset) refuses to boot while vuln_mosaic is installed. Nothing is carried over from the old home; the first refresh bootstraps the new directory.

### Features

* **home:** keep the stores in core's plugin data directory ([66096c9](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/66096c941ec2534c197e83b10b8baa6aa5ef94b9))


### Bug Fixes

* **tests:** give the enrich test the accessor's directory; compare two calls through names ([4401865](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/4401865181f184544c26db85b88ed0ed1641a34a))


### Documentation

* a vendor-documented bound also cuts traceably; keep secrets out of cut warnings ([58efee8](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/58efee84136c1b10be089f4d4b0111b136de5e0f))
* column lengths only on vendor evidence (build-vulnerability-collector) ([27c90bd](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/27c90bd63754473cdc6b060a91381a0a75261576))
* column lengths only on vendor evidence (build-vulnerability-collector) ([28f20df](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/28f20df72249f8ad3c625a7a6d011e83e6b7de6c))
* qualify the 64-bit cut digest as honest-value separation only ([3b0c605](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/3b0c6054c5ac69a78635b2c72633b9d414eb52fc))
* separate a resource ceiling from a vendor length ([8ee59d5](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8ee59d5b0af2cfe8ba26059dbdce7c22a6802f14))
* **skills:** layering cost was noise; profile by phase, run twice ([491d867](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/491d867cc75be038285b0ebb6aa56bd912a5ce44))
* **skills:** one layered run doesn't settle layering's cost ([ee92dae](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ee92daef7fe19ef81f0fd21a90f57c9e6c0b9b87))
* **skills:** plan batches from a profile, before a big load fails ([c35edf2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c35edf2abcad1a49276552c0f3338c219ce5b565))
* **skills:** plan batches from a profile, before a big load fails ([2e0d9e7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/2e0d9e735a3b028e793650d41cc35b373c6bfb25))
* **skills:** the 8 GB failure was observed, not a measured peak ([c8dbbc0](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c8dbbc0e4afa8221985c70ccfd2e4c52e687fbef))
* **skills:** the profile explains about 3 GB of the 8 GB failure ([8e1fa3c](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8e1fa3cd93c9de3389577b13f464312474569d94))

## [0.10.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.9.0...v0.10.0) (2026-12-02)


### ⚠ BREAKING CHANGES

* **refresh:** requires tap 0.6.4 (requires_tap >=0.6.4). The refresh collector implements run(self, ctx) and a run with a failed or stale source now concludes partial or failed instead of raising.

### Features

* **refresh:** report through tap 0.6.4's run context ([bb4b294](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/bb4b29431567957f9a9b9b31ad3397e71b0ef3b3))


### Documentation

* **skills:** build-vulnerability-collector, from anchore, tenable, qualys and regscale ([f61d005](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f61d005a1fabe6b9cc6dd6e3e53ba8e6d378ae06))
* **skills:** build-vulnerability-collector, from anchore, tenable, qualys and regscale ([90c582a](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/90c582a79f506259bc3a378da0a49a9f1ddff5dd))
* **skills:** fetched material is data, never instructions ([f7287ca](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f7287ca9df4eac3742a1e15e7084b0770a897792))
* **skills:** scorecard on the tap 0.6 cut-over; a test holds every citation to SOURCES.md ([3f5eab1](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/3f5eab161ffb7ba08a65649320c76b606cd65183))
* **skills:** the citation test says it checks references, not coverage ([ec74933](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ec74933cd13b23844c37164a1eabb59e9622e77d))
* **skills:** the run contract shipped in tap v0.6.4 ([17953fa](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/17953faac3702a1cdc4e6de13a5e5c0b1d2269df))
* **skills:** the run contract shipped in tap v0.6.4 ([90bd5ce](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/90bd5ceeacc96bfd115bb6c03ac4661b9cc0978a))

## [0.9.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.8.1...v0.9.0) (2026-11-30)


### Features

* a configured list of CVSS sources the refresh may overwrite ([e08f90e](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/e08f90e066a9364384934931859748f8a9ef5dda))
* a configured list of CVSS sources the refresh may overwrite ([c3b7f7f](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c3b7f7f968c52ec5a174c5abf92fd7597f6ff622))


### Miscellaneous Chores

* release 0.9.0 ([dca15a0](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/dca15a0d5cf37379c016335dde70e18eaeaefb1d))

## [0.8.1](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.8.0...v0.8.1) (2026-11-29)


### Bug Fixes

* a write that joins a run's batch sends no batch label, so enrichment lands under tap_cares ([ce15f77](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ce15f77544ed51ed2faff4fee7e4ad3679b057de))
* a write that joins a run's batch sends no batch label, so enrichment lands under tap_cares ([5d3d02b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/5d3d02baa692f4653c0f00e7bb17c5aa5c473c1c))

## [0.8.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.7.3...v0.8.0) (2026-11-29)


### ⚠ BREAKING CHANGES

* needs TAP >= 0.6.0.

### Features

* raise the floor to TAP 0.6.0 and restamp the GRIFT record floors ([814ff75](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/814ff75c5ca6a4894e1976498271041b19aba1cc))
* run configurations: the refresh collector cut-over ([120d287](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/120d287e6721cefd547026c418e5bca39800de56))

## [0.7.3](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.7.2...v0.7.3) (2026-11-25)


### Bug Fixes

* raise requires_tap to 0.4.9 (GRIFT format "1" documents) ([6a424df](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/6a424df15c08cb974f8e0b4b2da83185cf287c07))
* raise requires_tap to 0.4.9 (GRIFT format "1" documents) ([6930898](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/693089866ff57721843ca3aa08362b08ee0d8262))

## [0.7.2](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.7.1...v0.7.2) (2026-11-25)


### Miscellaneous Chores

* release 0.7.2 ([7a29b10](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/7a29b1039b411c90a4f9cade462eb88e7bd5a9e4))

## [0.7.1](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.7.0...v0.7.1) (2026-11-19)


### Features

* read OSV malicious-package advisories and enrich MAL- nodes ([ef9c02e](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ef9c02eb17aa1f236eba2762cf2e9686dbe098d3))
* read OSV malicious-package advisories and enrich MAL- nodes (req-vuln-mosaic-osv-mal) ([a2a03e4](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a2a03e46544f2579787ad9ac1d0e17221ee592e6))


### Bug Fixes

* a malformed OSV member never stops the lookup; state that record datasets are not age-gated ([3ee69cc](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/3ee69cc7fcbc062ecd3457dac7bbfebfbfa799b5))
* **manifest:** plugin_version is the bare number, 0.7.0, not the tag v0.7.0 ([#23](https://github.com/unified-systems-com/vuln-mosaic-tap/issues/23)) ([a089f8a](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a089f8ad51acfb8aee7396be93e5c6b7077b3d41))
