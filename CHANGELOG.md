# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `plan::PlanError::InvalidPczt`, `shape::ShapeError::InvalidPczt`, and
  `apply::ApplyError::InvalidPczt`.
- `plan::PlanError::UserAddressRefused` and `plan::UserAddressRefusal`.
- `shape::ShapeError::Encoding` and `shape::PcztEncodingReason`.
- `limits::LimitViolation::{ShieldedPathMismatch, ShieldedValueSumMismatch}`.
- `limits::LimitViolation::{ShieldedOutputAuthenticationRequired, ZeroValuedOutputNotReviewed}`.
- `limits::{BranchSupport, FIRMWARE_PIN, MIN_VERSION_NU7, MIN_VERSION_NU8,
  MIN_VERSION_SPLIT_CHANGE, MIN_VERSION_USER_ADDRESS}`,
  `limits::DeviceBounds::{branch_support, V3_12_0}`, and
  `limits::DeviceCaps::{account_extension, user_address_extension}`.
- `limits::DeviceBounds::retained_shielded_outputs`.
- `limits::LimitViolation::{TooManyTransparentChangeOutputs, MixedTransparentAndShieldedChange,
  TooManyRetainedShieldedOutputs, TooManyRevealedChangeOutputs}`.
- `apdu::encode::{OutputExtension, UserAddress, OUTPUT_EXTENSION_USER_ADDRESS}`,
  `apdu::encode::ShieldedActionRecord::extension`,
  and `limits::LimitViolation::{OutputExtensionUnsupported, OutputExtensionUnsupportedByBounds}`.
- `plan::PlanError::ShapedOutputCountChanged`.
- `viewing::OtherAccount`, `viewing::OtherAccountError`, and
  `viewing::AccountViewingKeys::with_other_accounts`.
- `apdu::encode::OutputExtension::DestinationAccount`,
  `limits::DeviceBounds::declared_accounts`, `plan::PlanError::DeclaredAccountIsSpent`,
  and `limits::LimitViolation::{DeclaredOutputUnreadable, TooManyDeclaredAccounts}`.
- `ceremony::run_session_with_user_action` and
  `ceremony::sign_with_user_action`.
- `transport::speculos::SpeculosTransport::from_stream`.

### Changed

- MSRV: Rust 1.88 → 1.91. Downstream crates passing a `Pczt` must use `pczt`
  0.11; transparent key types are now from `zcash_keys::keys::transparent`.
- Preflight checks each supplied `user_address` against the paid receiver and
  network. Invalid PCZT invariants in serialized input are reported as
  `SessionError::Validation` with `PlanError::InvalidPczt`.
  Coin type 1 uses Testnet address validation in both planning and signature
  application; Regtest-encoded Unified Addresses in `user_address` are refused
  when using the Testnet app against regtest.
- Address decoding via `zcash_address` accepts uppercase Bech32 and Bech32m
  encodings, including paired UFVKs; mixed case remains invalid. Unified
  Address decoding interprets typecode `0x04` as post-quantum P2SH, including
  in Revision 0, and rejects invalid lengths or receiver combinations.
- V7 transactions are refused before streaming, including transactions with
  post-quantum transparent components. V5 and V6 must fit their respective
  PCZT encodings.
- Record and PCZT preflight enforce the transaction version's consensus branch,
  reject Orchard deposits from NU6.3, and validate derivation paths according
  to their record section. Sessions check the stamped path when shaping
  replaces an existing change derivation. Ironwood deposits remain allowed.
  Raw shielded records must share a single ZIP 32 path, and each bundle
  trailer must match its recorded spends less outputs.
- Ledger preflight reuses shielded output classifications after stamping
  derivation metadata.
- A validated `user_address` on a zero-valued shielded output requires
  preflight to establish that the device will display the payment. On apps
  that skip undeclared zero-valued shielded outputs, a nonempty authenticated
  internal memo or authenticated sender recovery also identifies a payment
  that would go unreviewed. Those apps also refuse all-zero shielded reviews
  without transparent outputs, which preflight checks even without viewing
  keys.
- Signing profiles track exact Ledger Zcash app releases from v3.9.2
  through v3.12.0 (`3cabb654`), including NU7 from v3.10.0 and NU8 from
  v3.12.0. The legacy profile retains compatibility with v3.6.0 through
  the pre-v3.9.2 range and recognizes branches through NU6.2. Newer gaps
  and versions above the pin require explicit fallback bounds, limited by
  historical introductions. `MOST_RESTRICTIVE` covers branches through
  NU6.2 only; select a later profile for V6 or a later consensus branch.
- App v3.11.1 and later use authenticated shielded change and exclude zero-value
  outputs from review. A final-review `Deny` still returns
  `session::SessionError::UserRejected`; the message now reflects that the
  user may have declined or the device may have refused.
- With shielded viewing keys, preflight and signing sessions allow split
  shielded change on v3.10.0 and later profiles: at most six shielded outputs
  are retained across Orchard and Ironwood, and at most four are displayed,
  including revealed change on all-change transfers. Transparent change is
  limited to one output and cannot be mixed with shielded change. Older
  profiles still allow one change output across all pools.
  `limits::DeviceBounds::change_outputs` returns the upper bound of six for
  split-change profiles; the displayed and retained budgets determine how
  much of that bound is available in a given transaction.
- From app v3.11.0, eligible payments can show the PCZT's original Unified
  Address instead of the paid receiver. Unsupported firmware or address formats
  and shielded outputs without a confirmed review classification retain the
  legacy display.
- From app v3.10.0, eligible shielded payments to other accounts of the same
  seed can be declared and confirmed on the device. Older apps continue to
  review these payments through ordinary sender recovery. Preflight refuses
  identifiable zero-valued sibling payments on apps that would skip them.
  Bounds-only `validate_for_ledger_with_keys` requires sender recovery for
  sibling payments; declarations require an account-aware signing session.
- From app v3.11.3, an authenticated external-scope payment to another
  account can combine its destination declaration with a complete,
  representable Unified Address. `ShieldedActionRecord::extension()` continues
  to expose the destination account on such outputs.
- `session::UserAction` adds `CheckAccount { account }`. Exhaustive matches
  must handle it separately from `ReviewTransaction`. The existing blocking
  `run_session` and `sign` callbacks still report transaction review only.
  Callers that supply sibling accounts should use `run_session_with_user_action`
  or `sign_with_user_action` to receive the account-check prompt.

## [0.1.0-pre.0] - 2026-10-02

Initial release.
