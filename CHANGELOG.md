# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `pczt_ledger::limits::BranchSupport`.
- `pczt_ledger::limits::DeviceBounds::branch_support`.

### Changed
- MSRV: 1.88 -> 1.91.
- `pczt_ledger::limits::DeviceBounds::nu7_branch() -> bool` is replaced by
  `DeviceBounds::branch_support(BranchId::Nu7) -> BranchSupport`: `true` is
  `BranchSupport::Accepted` and `false` is `BranchSupport::RefusedAtHeader`.
- A PCZT on the NU8 consensus branch (`0x42E13092`) now builds a plan and is
  refused before the first APDU with
  `LimitViolation::BranchIdUnsupportedByDevice`; it used to be refused with
  `PlanError::UnknownBranchId`. `DeviceBounds::branch_support(BranchId::Nu8)`
  is `BranchSupport::RefusedAtHeader` on every known app version.
- Dependencies move to the next librustzcash generation: `pczt` 0.10.0-pre.0 ->
  0.10, `zcash_protocol` 0.11.0-pre.0 -> 0.11, `zcash_transparent`
  0.11.0-pre.0 -> 0.12, `zcash_address` 0.14.0-pre.0 -> 0.14, `orchard` 0.16 ->
  =0.17.0-pre.0. New dependency: `zcash_keys` 0.17, which now provides the
  transparent account keys that were in `zcash_transparent::keys`.
- Until those crates are released, they are resolved from one librustzcash
  revision through `[patch.crates-io]`. The patch is removed once they are
  published.
- Dependencies move to the pre-release generation of the librustzcash crates on
  `main`: `zcash_protocol` 0.12.0-pre.1, `zcash_transparent` 0.13.0-pre.0,
  `zcash_address` 0.15.0-pre.0, `zcash_encoding` 0.6.0-pre.0, `zcash_keys`
  0.18.0-pre.0 and, for the tests, `zcash_primitives` 0.32.0-pre.0, all resolved
  from one librustzcash revision (`5cb957bc`) through `[patch.crates-io]`.
  `zcash_script` moves to 0.7.0-pre.0 through `zcash_transparent`. The public
  API and the bytes sent to the device are unchanged, but what the pairing
  parsers accept from the device changes; see the next two bullets.
- A post-quantum P2SH receiver (typecode `0x04`) in a Revision 0 unified address
  now comes back from `pairing::parse_unified_address` as `Receiver::PqP2sh`
  instead of `Receiver::Unknown`. Such an address is now refused with
  `PairingError::UnifiedAddress` when that receiver has the wrong length, has no
  Orchard receiver beside it, or sits beside a P2PKH, P2SH or Sapling receiver.
  A `pairing::VkExchange` export now refuses a Revision 0 unified full viewing
  key that holds a `0x04` item, with `PairingError::UnifiedViewingKey`. The
  pinned app produces none of these. Revision 2 addresses and keys are still
  refused with `PairingError::UnsupportedUnifiedRevision`.
- An all-uppercase reply now decodes: `pairing::parse_unified_address` returns
  an all-uppercase unified address, and a `pairing::VkExchange` export accepts
  an all-uppercase unified full viewing key and hands it back in uppercase, as
  the device sent it. Both were refused before, with
  `PairingError::UnifiedAddress` and `PairingError::UnifiedViewingKey`. The
  pinned app sends lowercase.

## [0.1.0-pre.0] - 2026-10-02

Initial release.
