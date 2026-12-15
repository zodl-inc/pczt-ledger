# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `pczt_ledger::limits::BranchSupport`.
- `pczt_ledger::limits::DeviceBounds::branch_support`.
- `pczt_ledger::plan::PlanError::InvalidPczt`
- `pczt_ledger::shape::ShapeError::InvalidPczt`
- `pczt_ledger::apply::ApplyError::InvalidPczt`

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
- Dependencies move to the generation of the librustzcash crates on `main`:
  `pczt` 0.10.0-pre.0 -> 0.10, `zcash_protocol` 0.11.0-pre.0 -> 0.12,
  `zcash_transparent` 0.11.0-pre.0 -> 0.13, `zcash_address` 0.14.0-pre.0 ->
  0.15, `zcash_encoding` 0.5 -> 0.6 and `orchard` 0.16 -> 0.17. New
  dependency: `zcash_keys` 0.18, which now provides the transparent account
  keys that were in `zcash_transparent::keys`. For the tests,
  `zcash_primitives` 0.31.0-pre.0 -> 0.32 and `sapling-crypto` 0.9 -> 0.10.
  `zcash_script` moves to 0.7 through `zcash_transparent`. Until a `pczt`
  built on this generation is published, every librustzcash crate is
  resolved from one librustzcash revision (`46dd0a78`) through
  `[patch.crates-io]`, which is removed then. Types from these crates in this
  crate's API, such as `zcash_protocol::consensus::BranchId` and
  `zcash_address::unified::Address`, are the new versions'. The bytes sent to
  the device are unchanged, but what the pairing parsers accept from the device
  changes; see the next three bullets.
- A post-quantum P2SH receiver (typecode `0x04`) in a Revision 0 unified address
  now comes back from `pairing::parse_unified_address` as `Receiver::PqP2sh`
  instead of `Receiver::Unknown`. Such an address is now refused with
  `PairingError::UnifiedAddress` when that receiver has the wrong length, has no
  Orchard receiver beside it, or sits beside a P2PKH, P2SH or Sapling receiver.
  The pinned app produces none of these. Revision 2 addresses and keys are still
  refused with `PairingError::UnsupportedUnifiedRevision`.
- An all-uppercase reply now decodes: `pairing::parse_unified_address` returns
  an all-uppercase unified address, and a `pairing::VkExchange` export accepts
  an all-uppercase unified full viewing key and hands it back in uppercase, as
  the device sent it. Both were refused before, with
  `PairingError::UnifiedAddress` and `PairingError::UnifiedViewingKey`. The
  pinned app sends lowercase.
- A reply whose Bech32m padding bits are not all zero, or are more than 4, is
  now refused: `pairing::parse_unified_address` refuses it with
  `PairingError::UnifiedAddress`, and a `pairing::VkExchange` export with
  `PairingError::UnifiedViewingKey`. Before, such padding bits were ignored.
- `pczt::Pczt::parse` now refuses a PCZT with a transaction version before 5
  (`pczt::ParseError::UnsupportedTxVersion`, ahead of `PlanError::UnsupportedTxVersion`), two
  transparent inputs that spend the same outpoint, and reserved `tx_modifiable` bits (both
  `pczt::ParseError::InvalidPczt`). `LedgerSignSession::new` reports each as
  `SessionError::Parse`.
- `apply::apply_device_signatures` now returns `ApplyError::InvalidPczt` where it returned
  `ApplyError::Signer` when the `pczt` Signer role refuses the PCZT as invalid, such as a spend
  that still carries its dummy spending key. Every other Signer refusal is still
  `ApplyError::Signer`.

## [0.1.0-pre.0] - 2026-10-02

Initial release.
