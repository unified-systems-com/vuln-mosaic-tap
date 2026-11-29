# Changelog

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
