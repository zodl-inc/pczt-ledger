# Changelog
All notable changes to this library will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this library adheres to Rust's notion of
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `pczt_ledger::limits::BranchSupport`.
- `pczt_ledger::limits::DeviceBounds::branch_support`.
- `pczt_ledger::limits::{FIRMWARE_PIN, MIN_VERSION_SPLIT_CHANGE, MIN_VERSION_USER_ADDRESS,
  MIN_VERSION_ZERO_VALUE_DUMMIES}`
- `pczt_ledger::limits::{MAX_RETAINED_SHIELDED_OUTPUTS, MAX_SPLIT_CHANGE_OUTPUTS,
  MAX_TRANSPARENT_CHANGE_OUTPUTS, MAX_DECLARED_ACCOUNTS}`
- `pczt_ledger::limits::DeviceBounds::{V3_10_0, V3_11_1, V3_12_0}`
- `pczt_ledger::limits::{MIN_VERSION_ACCOUNT_WITH_USER_ADDRESS, MIN_VERSION_NU7, MIN_VERSION_NU8}`
- `pczt_ledger::limits::DeviceCaps::branch_support`
- `pczt_ledger::limits::LimitViolation::OrchardPoolClosedToDeposits`
- `pczt_ledger::limits::LimitViolation::ZeroValuedOutputNotReviewed`
- `pczt_ledger::limits::DeviceBounds::{retained_shielded_outputs, declared_accounts,
  user_address_extension, zero_valued_outputs_reviewed, zero_valued_outputs_fill_review,
  split_change}`
- `pczt_ledger::limits::DeviceCaps::{account_extension, user_address_extension}`
- `pczt_ledger::limits::LimitViolation::{TransparentAndShieldedChange,
  TooManyRetainedShieldedOutputs, TooManyRevealedChangeOutputs}`
- `pczt_ledger::plan::Plan::zero_valued_displayed_outputs`
- `pczt_ledger::apdu::encode::{OutputExtension, UserAddressReceiver, UserAddressReceivers,
  UserAddressReceiversError, PaidOutputKind, TransparentUserAddressError}`
- `pczt_ledger::apdu::encode::{OUTPUT_EXTENSION_ACCOUNT, OUTPUT_EXTENSION_ACCOUNT_LEN,
  OUTPUT_EXTENSION_USER_ADDRESS, MAX_DECLARED_ACCOUNT_INDEX, UA_TYPECODE_P2PKH, UA_TYPECODE_P2SH,
  UA_TYPECODE_SAPLING, UA_TYPECODE_ORCHARD, UA_TRANSPARENT_RECEIVER_LEN, UA_SHIELDED_RECEIVER_LEN,
  UA_MAX_TRANSPORTED_RECEIVERS}`
- `pczt_ledger::apdu::encode::ShieldedActionRecord::extension`
- `pczt_ledger::apdu::encode::TransparentOutputRecord::{with_user_address, user_address}`
- `pczt_ledger::limits::fit_extensions_to_device`
- `pczt_ledger::limits::Network::from_coin_type`
- `pczt_ledger::limits::LimitViolation::OutputExtensionUnsupported`
- `pczt_ledger::limits::LimitViolation::{UserAddressOnChangeOutput, DeclaredAccountIndexOutOfRange,
  UserAddressNotForOutput, UserAddressOnZeroValuedOutput}`
- `pczt_ledger::plan::PlanError::UserAddressRefused`
- `pczt_ledger::plan::UserAddressRefusal`
- `pczt_ledger::viewing::{OtherAccount, OtherAccountError}`
- `pczt_ledger::viewing::AccountViewingKeys::{with_other_accounts, other_accounts}`
- `pczt_ledger::limits::LimitViolation::{TooManyDeclaredAccounts, DeclaredOutputUnreadable}`
- `pczt_ledger::plan::PlanError::DeclaredAccountIsSpent`
- `pczt_ledger::session::UserAction::CheckAccount`
- `pczt_ledger::session::SessionError::DeclaredAccountOutOfRange`
- `pczt_ledger::limits::DeviceBounds::{V3_11_3, account_with_user_address}`
- `pczt_ledger::limits::DeviceCaps::account_with_user_address`
- `pczt_ledger::limits::LimitViolation::{AccountWithUserAddressUnsupported,
  UserAddressOnInternalDeclaredOutput}`
- `pczt_ledger::apdu::encode::ShieldedActionRecord::paired_user_address`
- `pczt_ledger::viewing::OtherAccountNote`
- `pczt_ledger::plan::PlanError::InvalidPczt`
- `pczt_ledger::shape::ShapeError::InvalidPczt`
- `pczt_ledger::apply::ApplyError::InvalidPczt`

### Changed
- MSRV: 1.88 -> 1.92.
- A zero-valued shielded output the account's external OVK opens, on an app
  that does not review zero-valued outputs (from v3.11.1, and under
  `DeviceBounds::MOST_RESTRICTIVE`), is now refused with
  `LimitViolation::ZeroValuedOutputNotReviewed`, with or without a memo
  (previously skipped from the review). Requires the account's viewing keys.
- `pczt_ledger::limits::DeviceBounds::nu7_branch() -> bool` is replaced by
  `DeviceBounds::branch_support(BranchId::Nu7) -> BranchSupport`: `true` is
  `BranchSupport::Accepted` and `false` is `BranchSupport::RefusedAtHeader`.
- Requires `pczt` 0.12.0-pre.0, and with it one generation of the librustzcash
  crates: `pczt` 0.10.0-pre.0 -> 0.12.0-pre.0, `zcash_protocol` 0.11.0-pre.0 ->
  0.13.0-pre.0, `zcash_transparent` 0.11.0-pre.0 -> 0.13.2, `zcash_address`
  0.14.0-pre.0 -> 0.16.0-pre.0, `zcash_encoding` 0.5 -> 0.6.1 and `orchard`
  0.16 -> 0.17. New dependency: `zcash_keys` 0.19.0-pre.0, which now provides
  the transparent account keys that were in `zcash_transparent::keys`. For the
  tests, `zcash_primitives` 0.31.0-pre.0 -> 0.33.0-pre.0 and `sapling-crypto`
  0.9 -> 0.10. `zcash_script` moves to 0.7 through `zcash_transparent`. A
  consumer must resolve these crates to the same versions as this crate does, or
  their types do not interconvert. Types from these crates in this crate's API,
  such as `zcash_protocol::consensus::BranchId` and
  `zcash_address::unified::Address`, are the new versions'. The bytes sent to
  the device are unchanged, but what the pairing parsers accept from the device
  changes; see the next four bullets and the one on Bech32m padding bits.
- A post-quantum P2SH receiver (typecode `0x04`) in a Revision 0 unified address
  now comes back from `pairing::parse_unified_address` as `Receiver::Zip273`
  instead of `Receiver::Unknown`. Such an address is now refused with
  `PairingError::UnifiedAddress` when that receiver has the wrong length, has no
  Orchard receiver beside it, or sits beside a P2PKH, P2SH or Sapling receiver.
  A `pairing::VkExchange` export of a Revision 0 unified full viewing key with
  an item of that typecode is now refused with
  `PairingError::UnifiedViewingKey`. The pinned app produces none of these.
  Revision 2 addresses and keys are still refused with
  `PairingError::UnsupportedUnifiedRevision`.
- A Revision 0 unified address or unified full viewing key that holds only
  transparent and unknown items is now refused, with
  `PairingError::UnifiedAddress` or `PairingError::UnifiedViewingKey`. An item
  of an unknown typecode counted as a shielded one before. The pinned app sends
  neither.
- An all-uppercase reply now decodes: `pairing::parse_unified_address` returns
  an all-uppercase unified address, and a `pairing::VkExchange` export accepts
  an all-uppercase unified full viewing key and hands it back in uppercase, as
  the device sent it. Both were refused before, with
  `PairingError::UnifiedAddress` and `PairingError::UnifiedViewingKey`. The
  pinned app sends lowercase.
- A birthday height item (typecode `0xC0`) is no longer part of the address
  `pairing::parse_unified_address` returns, where it was an unknown metadata
  item, and a `pairing::VkExchange` export whose unified full viewing key holds
  such an item with other than 4 bytes of data is now refused with
  `PairingError::UnifiedViewingKey`.
- The firmware pin moves from `LedgerHQ/app-zcash` v3.9.4 to v3.12.0. `DeviceBounds::for_caps`
  now returns `V3_10_0` for v3.10.0 and v3.11.0, `V3_11_1` for v3.11.1 and v3.11.2, `V3_11_3` for
  v3.11.3, and `V3_12_0` for v3.12.0, where it returned `None` before; v3.9.5, v3.10.1 and anything above
  v3.12.0 still return `None`.
- A PCZT on the NU8 consensus branch (`0x42E13092`) now builds a plan, where it was refused with
  `PlanError::UnknownBranchId`. `validate_plan` and `validate_for_ledger`, which read the bounds
  alone, refuse it before the first APDU with `LimitViolation::BranchIdUnsupportedByDevice` for an
  app before v3.12.0 and under `DeviceBounds::MOST_RESTRICTIVE`, and accept it for a v3.12.0 app
  and under `DeviceBounds::MOST_PERMISSIVE`: `DeviceBounds::branch_support(BranchId::Nu8)` is
  `BranchSupport::Accepted` on `DeviceBounds::V3_12_0` and `MOST_PERMISSIVE` and
  `BranchSupport::RefusedAtHeader` on every other set.
- A session (`LedgerSignSession::new`, `preflight`) decides the NU7 and NU8 branches from the
  connected app's version (`DeviceCaps::branch_support`: NU7 from `MIN_VERSION_NU7`, v3.10.0, and
  NU8 from `MIN_VERSION_NU8`, v3.12.0) in place of the bounds set's `DeviceBounds::branch_support`. For a version without a set
  of its own, held to `SessionParams::with_unknown_version_bounds`, NU7 and NU8 are now accepted
  above the pin under `MOST_RESTRICTIVE`, where they were refused, and refused below v3.10.0 and
  v3.12.0 respectively under `MOST_PERMISSIVE`, where they were accepted.
- `limits::validate_records`, and so `plan::validate_plan`, `session::validate_for_ledger` and a
  session, now refuse an Orchard bundle whose `value_sum` is negative under the NU6.3, NU7 or NU8
  consensus branch (`LimitViolation::OrchardPoolClosedToDeposits`), where it was accepted and
  refused by the device mid-stream.
- `DeviceBounds::MOST_PERMISSIVE` now splits change (`change_outputs` 5) under the retained-output
  budget (`retained_shielded_outputs` 6), accepts NU7 and NU8, declares up to four accounts, sends
  a user address beside a declaration, and does not count zero-valued outputs against its budgets,
  but does count them as outputs on the review.
  `DeviceBounds::MOST_RESTRICTIVE` gains the retained-output budget, and `validate_plan` under it no
  longer counts a zero-valued output as an output on the review when it refuses an empty review
  (`NoReviewableOutputs`) or reveals change (`TooManyRevealedChangeOutputs`).
- `validate_plan`: for a set with `split_change`, transparent change is limited to one output and
  refused beside shielded change, shielded change to `change_outputs`, and displayed outputs plus
  shielded change to `retained_shielded_outputs`; a transaction with no external output must have
  its change fit the displayed budget. Under `zero_valued_outputs_reviewed == false`, zero-valued
  outputs no longer count against the displayed budget or the memo budget, and a zero-valued note
  to the account's internal scope no longer counts as shielded change.
- `limits::LimitViolation::TooManyChangeOutputs` raised by `validate_plan` for transparent change
  under a set with `split_change` now reports `shielded: Some(0)`, where it reported the plan's
  shielded change count (`None` without viewing keys); `shielded` counts the shielded outputs among
  `got`. Its `Display` now names the pool it counted and says which limit applies, where it said
  the app accepts at most `max` across all pools and refuses the next one mid-stream.
- An output's ZIP 374 `user_address` is now checked: an address that is not a Zcash address, is
  for another network, or does not contain the receiver the output pays is refused
  (`PlanError::UserAddressRefused`). A valid Revision 0 unified address, with no receiver but
  P2PKH, P2SH, Sapling and Orchard ones, on a displayed, nonzero output that is not declared to
  another account is sent as the user address
  output extension, if it encodes back to the entered string (letter case and surrounding
  whitespace aside), on a shielded output only when the plan is built with the account's viewing
  keys, which rule out change. A declared output carries its declaration first; when it pays an
  external address of the declared account, its user address follows the declaration for an app
  from v3.11.3, and for an older app takes the declaration's place only when a session removes the
  declaration for an app that reads the user address. A session removes the user address for an
  app older than v3.11.0, and for a version above the pin held to a set without
  `DeviceBounds::user_address_extension` (`MOST_RESTRICTIVE`), and sends no user address beside a
  declaration under a set without `DeviceBounds::account_with_user_address`.
  `validate_against_caps` refuses an extension the app does not read, and a user address beside a
  declaration for an app older than v3.11.3.
- With `AccountViewingKeys::with_other_accounts`, a nonzero shielded output that is not change and
  opens under one of the listed accounts is sent with the destination-account output extension to
  an app from v3.10.0, which shows it as that account; `validate_plan` refuses more distinct
  accounts than `DeviceBounds::declared_accounts`, and a declared output the external OVK does not
  open when the app would not receive its declaration. Whether it receives one is read off the
  bounds alone by `validate_for_ledger`, and by a session off the bounds held to the app's caps.
- The stream packet carrying the first declaration of each destination account now waits on the
  user: for it, `LedgerSignSession::pending_user_action` returns
  `Some(UserAction::CheckAccount { account })` where it returned `None`,
  `LedgerSignSession::next_deadline` returns `Deadline::UserReview` where it returned
  `Deadline::Normal`, and the reply before it reports `SessionStatus::AwaitingUserAction` where it
  reported `MoreApdus`. A rejection there is `SessionError::UserRejected` in `Stage::Streaming`.
  `UserAction` gains the `CheckAccount` variant, so an exhaustive `match` on `UserAction` needs an
  arm for it. A caller that took `pending_user_action().is_some()` or
  `SessionStatus::AwaitingUserAction` to mean the review is next must now match
  `UserAction::ReviewTransaction`, since an account check is announced the same way mid-stream.
- `session::SessionError::UserRejected` in `Stage::Streaming` now also covers, from app v3.11.1,
  the app's own refusal of a shielded output it could not verify: the app shows `Transaction cannot
  be verified` where the review would start and answers that packet `Deny`, which the host cannot
  tell from a rejected review. A caller that shows this error as the user's decision should word
  it so that it also fits a refusal by the device. Its `Display` now says the device answered Deny;
  in `Stage::Streaming` it says the user declined an account check or the transaction review, or,
  at the review on an app from v3.11.1, the app refused a transaction it could not verify, where it
  said the user declined. The `Display` of `plan::PlanError::UndecryptableOutput` no longer says the
  device refuses the output mid-stream, and the `Display` of
  `limits::LimitViolation::MemoRetentionBudgetExceeded` now says the device refuses the memo
  mid-stream or, on an app from v3.11.1, by answering the review Deny, where it said mid-stream.
- `ceremony::run_session` and `ceremony::sign` take `on_user_action: FnMut(UserAction)`, called
  before each packet that raises a prompt (each account check, then the review), where they took
  `on_review: FnMut()`, called before the review packet only. Migrate `|| notify()` to
  `|_| notify()`, or match on the action.
- `viewing::AccountViewingKeys` equality now compares the full viewing key and the ordered list of
  other accounts (`AccountViewingKeys::other_accounts`), where it compared the full viewing key
  only: two keys over the same full viewing key with different other accounts are now unequal.
- The `Display` of `session::SessionError::UnknownDeviceVersion` now says a version above the pin
  is newer than the pin, naming it, and an unreleased version below the pin is not a released
  version the crate has been checked against, where it called every such version newer than any
  version checked.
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
- `apply::apply_device_signatures` now returns `ApplyError::Signer` for a PCZT whose `coin_type`
  names no network, and for one with an output whose ZIP 374 `user_address` is not an address of
  the PCZT's network holding the output's receiver: the `pczt` Signer role checks
  every `user_address` against the network it is given, which here is the one
  the PCZT's `coin_type` names. A plan already refuses both, so only a PCZT that skipped the plan
  reaches them.
- `apply::apply_device_signatures` now also checks, in the `pczt` Signer role,
  the note commitment of an output with a `user_address`, and returns
  `ApplyError::Signer` when it does not match. A plan already refuses the PCZTs that could fail it,
  so only a PCZT that skipped the plan reaches it.

### Fixed
- `session::LedgerSignSession::pending_user_action` now returns `None` once the session has ended
  (`Stage::Complete` or `Stage::Failed`), where after a `Deny` it kept returning the declined
  `UserAction::ReviewTransaction` or `UserAction::CheckAccount`; `next_deadline` follows it, so a
  session that failed before the review now answers `Deadline::Normal`.

## [0.1.0-pre.0] - 2026-10-02

Initial release.
