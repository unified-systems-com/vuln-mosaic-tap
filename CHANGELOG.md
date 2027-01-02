# Changelog

## [0.16.10](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.9...v0.16.10) (2027-01-02)


### Bug Fixes

* require tap 0.10.0 ([0ff6f36](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/0ff6f361d45931f596864070a87a28b7525c0b8e))
* require tap 0.10.0 ([248539f](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/248539f1ea2a8f5cba1078cb51110040bab0050d))

## [0.16.9](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.8...v0.16.9) (2027-01-01)


### Features

* a distribution advisory's node inherits its CVEs' CWEs, marked inherited ([be88635](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/be8863587c316549c346323c7bb95b5914e27c25))
* a distribution advisory's node inherits its CVEs' CWEs, marked inherited ([d6e1d52](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/d6e1d5244a9e9d425daec616a4f9b4695c120cf2))


### Documentation

* three older sentences say which node takes CWEs from its CVEs ([c4f9638](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c4f9638025d329131b5dee10ca07a50e8a161f0d))

## [0.16.8](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.7...v0.16.8) (2027-01-01)


### Bug Fixes

* the record limit is 50 MiB ([82d50b1](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/82d50b1a7137f8a719cd44d832e86deb06ded8d6))
* the record limit is 50 MiB ([6ca38af](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/6ca38aff3566a979aca72808dfaee4790da179ed))


### Documentation

* the spec says a record is at most 50 MiB ([bc16697](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/bc166978156a8580aaa0a94463ed8b68528b03fc))

## [0.16.7](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.6...v0.16.7) (2027-01-01)


### Bug Fixes

* package matching says why a named package has no release ([5682e2f](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/5682e2fbd7028faa448a8358c5bbb0e776f9a8a9))
* package matching says why a named package has no release ([98c9298](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/98c9298a84149995eb98ef326b10e9768504f13c))


### Documentation

* the no-release message counts the packages on an unlisted operating system ([be91078](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/be9107888159ebda05bb7da8f0738898d6a326c8))

## [0.16.6](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.5...v0.16.6) (2027-01-01)


### Features

* an advisory id resolves from the publisher's own advisory document ([8fd4e18](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/8fd4e18f16af735b67062e92b30a19bd838d49f2))
* an advisory id resolves from the publisher's own advisory document ([157620c](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/157620c022a07b62e54d06403a8b6523e151a849))


### Bug Fixes

* a feed that no longer states the advisory directory does not use a held copy ([4fbded0](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/4fbded05fd5ba85b8a88b7f0d7c2b803d31aa6ea))
* advisory reading names each advisory a failed list left unread, and counts per feed ([0ab4ab7](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/0ab4ab7c2da87fa74b59d80426545993e7963f27))

## [0.16.5](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.4...v0.16.5) (2027-01-01)


### Features

* the Ubuntu tracker source fetches several files at once ([808a3c4](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/808a3c4111f1e3e41a31b76ee768adb40547148a))

## [0.16.4](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.3...v0.16.4) (2027-01-01)


### Features

* opt-in package matching: source links and malicious-package findings for installed packages ([e4d7d23](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/e4d7d230d2ddca821ffc72b1fb311e34ff541d10))
* opt-in package matching: source links and malicious-package findings for installed packages ([78644e2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/78644e2db08fda2c4428aa8ac66fe976bc8b56ab))


### Bug Fixes

* a record that names no package is unread; a finding whose package is gone always closes ([d42d6a9](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/d42d6a9b19b95f2f49e97100b8ee6efa101d46c7))
* a record whose withdrawn marker is not text is a record that could not be read ([a30af9b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a30af9b3f499a0488c0105a2b2cdc708fce29f61))
* package matching reads only the copies the osv source is on for, and closes nothing on an uncertain record ([e5b1b41](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/e5b1b410da523236ed306581547e704dae6e22cb))
* the withdrawn check covers a record with no affected entry; a qualified ecosystem is still that ecosystem ([70bc440](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/70bc440ef029903113eb01b29ac5aa6f330db7c9))

## [0.16.3](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.2...v0.16.3) (2027-01-01)


### Bug Fixes

* an Ubuntu tracker status line outside a Patches_ block is read as it states ([e25b826](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/e25b826716e069aecd94b896289e0e18b5b7c211))

## [0.16.2](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.1...v0.16.2) (2027-01-01)


### Bug Fixes

* a CSAF statement's times read back from the grid are text again, and compared as instants ([da016be](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/da016be99c680d43d81b581a313d254aa096bc84))
* a CSAF statement's times read back from the grid are text again, and compared as instants ([270d0c3](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/270d0c37f441df1219ed7a9d78df4e4142ca677b))
* a time with no offset is equal only to itself; the ratings-5 marker is back on its test ([feb81ef](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/feb81ef912b8cf66f83a55f0b2e8592e37c796ac))

## [0.16.1](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.16.0...v0.16.1) (2026-12-31)


### Bug Fixes

* only a file link in an Ubuntu listing is a CVE file ([d1452ad](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/d1452adb2bc49c9bc334cbeac81f6fff6327ffac))

## [0.16.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.9...v0.16.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* the sources' enabled, max_age_days, cvelist mode, osv ecosystems and tracker releases leave settings.json for the run configuration (version 6), and a settings.json still holding one is refused. Upgrading: when settings.json holds any moved key, the first run after upgrading is refused by design; it copies each value into the run configuration and lists them; check the list, remove those keys from settings.json, and run again. Do not remove the keys before that first run: where the file says nothing the upgrade fills in what that meant (cvelist, kev and epss on, the rest off, 3 days, mode wanted, no ecosystem, no release). The vuln_mosaic_refresh command now needs a collector run to have written its policy first. A record that states a vuln_mosaic:refresh configuration must re-state it at version 6 with the whole sources object.

### Features

* refresh policy moves into the run configuration (VM-25) ([ca6caaa](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ca6caaae9eac98721725fc891befd02c9179bc0f))

## [0.15.9](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.8...v0.15.9) (2026-12-31)


### Bug Fixes

* an Ubuntu listing page that is not valid UTF-8 is unread ([c43640f](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/c43640f4d96721d9552815148ecff5b379427368))

## [0.15.8](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.7...v0.15.8) (2026-12-31)


### Bug Fixes

* a table inside the Ubuntu listing table makes the page unread ([72cc572](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/72cc57280e0ede01b093ff361f01e99d9d14b4d2))
* the listing parser states its row check without an assert ([a8f23a9](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a8f23a9d21761b256b8c5cc35437e551dacf3e72))
* **ubuntu-tracker:** a listing page the parser cannot account for is unread ([bf429e2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/bf429e27926cd0ea6839eacb712606c6c1f81796))
* **ubuntu-tracker:** read a listing with the standard HTML parser, every row accounted for ([073c3f8](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/073c3f8d83b439382a9f5648929b7464b961c10e))


### Performance Improvements

* **ubuntu-tracker:** read the directory listings first, ask only for files that exist ([33d99c4](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/33d99c477b773c93a0d27abfdc1750c328224ba6))
* **ubuntu-tracker:** read the directory listings first, ask only for files that exist ([f8057ff](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f8057ffbb536fc98bc001db61223a003c827ae19))

## [0.15.7](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.6...v0.15.7) (2026-12-31)


### Bug Fixes

* **ubuntu-tracker:** say once when every request failed the same way ([6dc3bcf](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/6dc3bcfa8627609ea21709bab887f920e153f5dc))

## [0.15.6](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.5...v0.15.6) (2026-12-31)


### Bug Fixes

* **refresh:** name each source a missing grid read cost; the summary says so ([731c9c4](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/731c9c4ea33f53bf3800e07801369dc6ad8291d5))


### Documentation

* **spec:** the refresh command exits non-zero whenever the run is not clean ([13d561b](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/13d561b307451623122a2d62705004955e5b8b9f))

## [0.15.5](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.4...v0.15.5) (2026-12-31)


### Bug Fixes

* **statements:** a withdrawal travels with its replacement; edges counted per type ([6415d21](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/6415d21a6a8f9a5cf9c5ad583cd5164622c8d1ec))
* **statements:** send only the claims the grid does not hold, a document per source ([f590ec9](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/f590ec9c484611dfce7755492c6dd000248b98c6))
* **statements:** send only the claims the grid does not hold, a document per source ([ac50c9f](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/ac50c9f32bdd40e492b0db75bd8f8a66b47cad8e))

## [0.15.4](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.3...v0.15.4) (2026-12-31)


### Bug Fixes

* an empty cwes list is unobserved, so a CWE that NVD holds fills it ([e804915](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/e8049153078d47d32b2f4f2199ac52bede62c193))

## [0.15.3](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.2...v0.15.3) (2026-12-31)


### Bug Fixes

* offer HTTP/1.1 by ALPN so the Ubuntu CVE Tracker stops answering 421 ([7ca82be](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/7ca82be875b909d5d9d1a4a756f0f9a2f6bda394))
* offer HTTP/1.1 by ALPN so the Ubuntu CVE Tracker stops answering 421 ([e67b1e2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/e67b1e2da5ade801a4f35046abc5b0d46a6a3e41))


### Documentation

* a run does remove a record upstream removed; say so plainly ([4e75b61](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/4e75b61345082196ba59b7cc46ebf8f0d485ea91))
* held records are kept and refreshed; nothing prunes ([b559559](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/b559559f1f2993c40d9877fcc9f14fa1ff127367))
* held records are kept and refreshed; nothing prunes ([a6d3cc2](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/a6d3cc283fa7760bf085072a667e2201ec95293e))
* say what does shrink a store, and which ids each store holds ([1153401](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/1153401902506012957840f23b246da50c7384d0))

## [0.15.2](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.1...v0.15.2) (2026-12-31)


### Bug Fixes

* a stalled read's message counts the rows read, not the repeated page ([71655c8](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/71655c88a315dae6204d4198a29ca8268d19b06a))
* a statement or rating read that stops advancing is named ([21302d1](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/21302d170ce721b26b88eded70f5c5293badcf7e))
* a statement or rating read that stops advancing is named ([1459f47](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/1459f470a90dd5d58733b2f5c606f73ec47dd7dc))

## [0.15.1](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.15.0...v0.15.1) (2026-12-31)


### Bug Fixes

* an entry longer than one read is read in doubling steps ([af82c75](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/af82c759ca91753d3fa8095be3440baa9d888a74))
* read the Debian tracker file as a stream ([617fa90](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/617fa909da1fe6620da910fa681e54162e31b8cf))
* read the Debian tracker file as a stream ([aa131c3](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/aa131c319145cfe210aa97d523ff8a6f7db65d11))

## [0.15.0](https://github.com/unified-systems-com/vuln-mosaic-tap/compare/v0.14.8...v0.15.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* needs tap 0.10 (a fresh 0.10 grid), compliance_core 0.10.0 and computing_core 0.17.0. What a run does with the grid moved from settings.json into the refresh run configuration, which is now at version 5 and requires grid_enabled, grid_vulnerability_types and grid_enrich_enabled with no default. A settings.json that still has a grid block is refused by name, and a version 4 configuration is refused until it is re-saved with the three fields. A run refuses grid_enrich_enabled true with grid_enabled false, and grid_enabled true with no type.

### Bug Fixes

* a grid read that stops advancing is named, and hands nothing on twice ([1c95281](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/1c95281b3a2e0df803241decf74f5bb421c64b21))
* run on tap 0.10, with the grid write as GRIFT updates and no read bounds ([73c0a47](https://github.com/unified-systems-com/vuln-mosaic-tap/commit/73c0a475a2b0f84a5dd3bf1486312dc870264c08))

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
