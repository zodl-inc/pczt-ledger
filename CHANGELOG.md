# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `pczt_ledger::limits::DeviceBounds::nu8_branch`. `false` on every known app
  version, so a PCZT on the NU8 consensus branch is refused before the first
  APDU with `LimitViolation::BranchIdUnsupportedByDevice`.

### Changed
- MSRV: 1.88 -> 1.91.
- Dependencies move to the next librustzcash generation: `pczt` 0.10.0-pre.0 ->
  0.10, `zcash_protocol` 0.11.0-pre.0 -> 0.11, `zcash_transparent`
  0.11.0-pre.0 -> 0.12, `zcash_address` 0.14.0-pre.0 -> 0.14, `orchard` 0.16 ->
  =0.17.0-pre.0. New dependency: `zcash_keys` 0.17, which now provides the
  transparent account keys that were in `zcash_transparent::keys`.
- Until those crates are released, they are resolved from one librustzcash
  revision through `[patch.crates-io]`. The patch is removed once they are
  published.
- Dependencies move to the pre-release generation of the librustzcash crates on
  `main`: `zcash_protocol` 0.12.0-pre.0, `zcash_transparent` 0.13.0-pre.0,
  `zcash_address` 0.15.0-pre.0, `zcash_encoding` 0.6.0-pre.0, `zcash_keys`
  0.18.0-pre.0 and, for the tests, `zcash_primitives` 0.32.0-pre.0, all
  resolved from one librustzcash revision (`15e2d9cb`) through
  `[patch.crates-io]`. `zcash_script` moves to 0.7.0-pre.0 through
  `zcash_transparent`. The public API and the bytes sent to the device are
  unchanged.
- A unified address that holds a post-quantum P2SH receiver (typecode `0x04`,
  Revision 2) now decodes as such in the `zcash_address` types that
  `pairing::parse_unified_address` returns. That function still accepts only
  the Revision 0 addresses the device produces, so it rejects such an address
  as an unsupported revision.

## [0.1.0-pre.0] - 2026-10-02

Initial release.
