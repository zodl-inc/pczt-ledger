# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0-pre.1] - 2026-12-15

### Changed
- Builds against the librustzcash NU8 backport (`pczt` 0.10.0, `zcash_protocol`
  0.11.0, and the crates they pin).
- The minimum supported Rust version is now 1.91.

### Fixed
- A PCZT whose consensus branch is NU8 is refused before the first APDU is
  queued: no Ledger app version signs NU8.

## [0.1.0-pre.0] - 2026-10-02

Initial release.
